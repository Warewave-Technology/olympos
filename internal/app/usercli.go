package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/localauth"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// UserCommand runs `olympos-server user …` (docs/design/local-auth.md §8):
// the first admin and the recovery path when every admin is locked out. It
// talks to the database directly, with the server's config and identity
// (the HMAC key in Key Vault). Every action is an activity row of actor
// cli@<hostname>.
func UserCommand(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(userUsage)
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("olympos-server user "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", DefaultConfigPath(), "path to config file (YAML)")
	username := fs.String("username", "", "username")
	display := fs.String("display-name", "", "display name (create)")
	email := fs.String("email", "", "email (create, optional)")
	admin := fs.Bool("admin", false, "create: also grant admin with scope all")
	password := fs.Bool("password", false, "reset: the password")
	mfa := fs.Bool("mfa", false, "reset: two-step verification")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch sub {
	case "create", "reset", "unlock", "list":
	default:
		return fmt.Errorf("unknown user command %q\n%s", sub, userUsage)
	}
	if sub != "list" && *username == "" {
		return fmt.Errorf("--username is required")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.Auth.Mode != config.AuthLocal {
		// Allowed, so that a local admin exists before a switch to local
		// mode (auth set-mode refuses without one).
		fmt.Fprintf(stderr, "Note: auth.mode is %s. Local users can sign in once it is local (olympos-server auth set-mode local).\n", cfg.Auth.Mode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	svc, closeFn, err := cliService(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeFn()
	host, _ := os.Hostname()
	by := localauth.CLIActor(host)
	switch sub {
	case "list":
		return listUsers(ctx, svc, stdout)
	case "create":
		u, link, err := svc.CreateUser(ctx, localauth.NewUser{Username: *username, DisplayName: *display, Email: *email, Admin: *admin}, by)
		if err != nil {
			return cliError(err)
		}
		role := ""
		if *admin {
			role = " with admin (scope all)"
		}
		fmt.Fprintf(stdout, "Created %s (%s)%s.\n\n", u.Username, u.DisplayName, role)
		printLink(stdout, link, svc.Cfg.InviteTTL, "sets a password and an authenticator")
		return nil
	case "reset":
		u, err := localauth.UserByUsername(ctx, svc.DB, *username)
		if err != nil {
			return cliError(err)
		}
		if *password == *mfa && u.Status != "invited" {
			return errors.New("reset: give exactly one of --password and --mfa (an invited user just gets a new link)")
		}
		purpose, what := "password_reset", "sets a new password; the authenticator stays"
		if *mfa {
			purpose, what = "mfa_reset", "enrolls a new authenticator and gets new recovery codes; the password stays"
		}
		if u.Status == "invited" {
			purpose, what = "invite", "sets a password and an authenticator"
		}
		link, err := svc.IssueLink(ctx, u.ID, purpose, by)
		if err != nil {
			return cliError(err)
		}
		fmt.Fprintf(stdout, "Reset %s: their sessions ended and earlier links stopped working.\n\n", u.Username)
		printLink(stdout, link, svc.Cfg.InviteTTL, what)
		return nil
	case "unlock":
		u, err := localauth.UserByUsername(ctx, svc.DB, *username)
		if err != nil {
			return cliError(err)
		}
		if err := svc.Unlock(ctx, u.ID, by); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Unlocked %s.\n", u.Username)
		return nil
	}
	return nil
}

const userUsage = `usage:
  olympos-server user create --username NAME [--display-name "Full Name"] [--email ADDRESS] [--admin]
  olympos-server user reset  --username NAME (--password | --mfa)
  olympos-server user unlock --username NAME
  olympos-server user list
All take -config FILE.`

// DefaultConfigPath is OLYMPOS_CONFIG, else /etc/olympos/config.yaml when
// present (packages install it there).
func DefaultConfigPath() string {
	if v := os.Getenv("OLYMPOS_CONFIG"); v != "" {
		return v
	}
	if _, err := os.Stat("/etc/olympos/config.yaml"); err == nil {
		return "/etc/olympos/config.yaml"
	}
	return ""
}

func printLink(w io.Writer, link string, ttl time.Duration, what string) {
	fmt.Fprintf(w, "One-time setup link (valid %s, works once, shown only now):\n\n  %s\n\n", localauth.ShortDuration(ttl), link)
	fmt.Fprintf(w, "Pass it on through a channel you trust: Olympos never emails it. Whoever opens it %s.\n", what)
}

func cliError(err error) error {
	var fe *localauth.FieldError
	switch {
	case errors.As(err, &fe):
		return fmt.Errorf("--%s: %s", strings.ReplaceAll(fe.Field, "_", "-"), fe.Message)
	case errors.Is(err, store.ErrNotFound):
		return errors.New("no such user")
	case errors.Is(err, localauth.ErrState):
		return errors.New("the user's state does not allow this (disabled users must be enabled in Settings › Users first)")
	}
	return err
}

func listUsers(ctx context.Context, svc *localauth.Service, w io.Writer) error {
	users, err := localauth.ListUsers(ctx, svc.DB)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		fmt.Fprintln(w, "No users yet. Create the first admin: olympos-server user create --username NAME --admin")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "USERNAME\tNAME\tSTATUS\tMFA\tLAST SIGN-IN")
	for _, u := range users {
		st := u.Status
		if u.Locked {
			st += ", locked until " + u.LockedUntil.Local().Format(time.DateTime)
		}
		last := "never"
		if u.LastLoginAt != nil {
			last = u.LastLoginAt.Local().Format(time.DateTime)
		}
		mfa := "not set up"
		if u.MFAEnrolled {
			mfa = "TOTP"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", u.Username, u.DisplayName, st, mfa, last)
	}
	return tw.Flush()
}

// cliService opens what the CLI needs: the database (already migrated by
// the server) and the HMAC key from Key Vault.
func cliService(ctx context.Context, cfg *config.Server) (*localauth.Service, func(), error) {
	d := &Deps{Cfg: cfg, Log: NewLogger(slog.LevelWarn)}
	if err := d.initKeyVault(); err != nil {
		return nil, nil, err
	}
	if err := d.openDatabase(ctx, 0); err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*localauth.Service, func(), error) { d.DB.Close(); return nil, nil, err }
	// The same migrations the server applies at start (a CLI run right
	// after an upgrade, before the server restarted).
	if err := store.Migrate(ctx, d.DB); err != nil {
		return fail(err)
	}
	hk, err := d.KV.GetSecret(ctx, cfg.KeyVault.Name, cfg.KeyVault.HMACSecretName)
	if err != nil {
		return fail(fmt.Errorf("load hmac key: %w (the CLI needs the server's identity)", err))
	}
	if d.HMAC, err = secrets.NewFingerprinter(hk); err != nil {
		return fail(err)
	}
	d.Envelope = &secrets.Envelope{KV: d.KV}
	svc, err := d.localAuth()
	if err != nil {
		return fail(err)
	}
	return svc, d.DB.Close, nil
}
