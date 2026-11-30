package app

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// AuthCommand runs `olympos-server auth set-mode local|entra [--yes]`
// (docs/design/local-auth.md §8). It checks that the target mode has a
// usable admin, prints what stops authorizing, and with --yes writes
// auth.mode into the config file. The server applies it at its next start
// and records auth.mode_changed then.
func AuthCommand(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "set-mode" {
		return errors.New(authUsage)
	}
	args = args[1:]
	target := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("olympos-server auth set-mode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", DefaultConfigPath(), "path to config file (YAML)")
	yes := fs.Bool("yes", false, "apply: write auth.mode into the config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target != config.AuthLocal && target != config.AuthEntra {
		return errors.New(authUsage)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.Auth.Mode == target {
		fmt.Fprintf(stdout, "auth.mode is already %s.\n", target)
		return nil
	}
	next := *cfg
	next.Auth.Mode = target
	if err := next.Validate(); err != nil {
		return fmt.Errorf("the config is not valid with auth.mode: %s: %w", target, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	d := &Deps{Cfg: cfg, Log: NewLogger(slog.LevelWarn)}
	if err := d.initKeyVault(); err != nil {
		return err
	}
	if err := d.openDatabase(ctx, 0); err != nil {
		return err
	}
	defer d.DB.Close()
	if err := store.Migrate(ctx, d.DB); err != nil {
		return err
	}
	from, to := issuerOf(cfg), issuerOf(&next)
	admins, how, err := targetAdmins(ctx, d.DB, &next, to)
	if err != nil {
		return err
	}
	if admins == 0 {
		if target == config.AuthLocal {
			return errors.New("refused: no local admin could sign in after the switch. Create one first (it works in either mode): " +
				"olympos-server user create --username NAME --admin")
		}
		return errors.New("refused: no Entra ID admin could sign in after the switch. Set entra.tenantID, entra.clientID and " +
			"bootstrapAdmins (Entra object IDs) in the config, or keep an Entra admin grant")
	}
	fmt.Fprintf(stdout, "Switching auth.mode from %s to %s.\n\n", cfg.Auth.Mode, target)
	fmt.Fprintf(stdout, "Can sign in as admin afterwards: %s.\n", how)
	stop, err := grantsOf(ctx, d.DB, from)
	if err != nil {
		return err
	}
	if len(stop) == 0 {
		fmt.Fprintf(stdout, "Stops authorizing: nothing (no grants in %s mode).\n", cfg.Auth.Mode)
	} else {
		fmt.Fprintf(stdout, "Stops authorizing (%d people of %s mode; their grants stay, shown as inactive, and work again if you switch back):\n", len(stop), cfg.Auth.Mode)
		for i, p := range stop {
			if i == 15 {
				fmt.Fprintf(stdout, "  … and %d more\n", len(stop)-i)
				break
			}
			fmt.Fprintf(stdout, "  %s: %s\n", p.name, strings.Join(p.roles, ", "))
		}
	}
	fmt.Fprintln(stdout)
	if !*yes {
		fmt.Fprintln(stdout, "Nothing changed. Re-run with --yes to write auth.mode into "+*cfgPath+".")
		return nil
	}
	if err := writeAuthMode(*cfgPath, target); err != nil {
		return fmt.Errorf("not applied: %w. If this config comes from the Helm chart, set olympos.auth.mode=%s in your values "+
			"and run helm upgrade instead", err, target)
	}
	host, _ := os.Hostname()
	if err := activity.Record(ctx, d.DB, activity.Entry{ActorKind: "cli", Action: "auth.set_mode", ObjectType: "server",
		Details: map[string]any{"actor": "cli@" + host, "from": cfg.Auth.Mode, "to": target}}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote auth.mode: %s to %s. Restart the server to apply it (systemd: sudo systemctl restart olympos-server).\n", target, *cfgPath)
	return nil
}

const authUsage = `usage: olympos-server auth set-mode local|entra [--yes] [-config FILE]`

// issuerOf is the issuer whose principals the install authorizes, the
// HTTP server's (server.Server.Issuer): the reports scheduler checks each
// run's owner against the grants of this issuer, so the two must agree.
func issuerOf(c *config.Server) string {
	if c.Auth.Mode == config.AuthEntra {
		return authz.EntraIssuer(entraTenant(c))
	}
	return authz.IssuerLocal
}

// devTenantID is the Entra tenant of a dev-mode install that names none:
// the dev login's principals belong to it.
const devTenantID = "00000000-0000-0000-0000-000000000000"

// entraTenant is the install's Entra tenant ID, lower case.
func entraTenant(c *config.Server) string {
	if c.Entra.TenantID == "" && c.DevMode {
		return devTenantID
	}
	return strings.ToLower(c.Entra.TenantID)
}

// targetAdmins counts who could sign in as admin with scope all in the
// target mode, and says how.
func targetAdmins(ctx context.Context, db *store.DB, next *config.Server, issuer string) (int, string, error) {
	if next.Auth.Mode == config.AuthLocal {
		var n int
		var names []string
		rows, err := db.Query(ctx, `SELECT DISTINCT u.username, u.status FROM grants g JOIN principals p ON p.id = g.principal_id
			JOIN local_users u ON u.principal_id = p.id
			WHERE g.role = 'admin' AND g.scope_selector = 'all' AND g.revoked_at IS NULL AND NOT g.stale
			  AND p.issuer = 'local' AND p.account_enabled AND u.status IN ('active', 'invited') ORDER BY 1`)
		if err != nil {
			return 0, "", err
		}
		defer rows.Close()
		for rows.Next() {
			var u, st string
			if err := rows.Scan(&u, &st); err != nil {
				return 0, "", err
			}
			n++
			if st == "invited" {
				u += " (invited: completes their setup link first)"
			}
			names = append(names, u)
		}
		return n, "local admins " + strings.Join(names, ", "), rows.Err()
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT count(DISTINCT p.id) FROM grants g JOIN principals p ON p.id = g.principal_id
		WHERE g.role = 'admin' AND g.scope_selector = 'all' AND g.revoked_at IS NULL AND NOT g.stale
		  AND p.issuer = $1 AND p.account_enabled
		  AND lower(p.user_type) <> 'guest' AND upper(p.upn_snapshot) NOT LIKE '%#EXT#%'`, issuer).Scan(&n); err != nil {
		return 0, "", err
	}
	if n > 0 {
		return n, fmt.Sprintf("%d Entra admin grant(s) with scope all", n), nil
	}
	var ever bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM grants g JOIN principals p ON p.id = g.principal_id WHERE p.issuer = $1)`, issuer).Scan(&ever); err != nil {
		return 0, "", err
	}
	if len(next.BootstrapAdmins) > 0 && !ever {
		return len(next.BootstrapAdmins), fmt.Sprintf("the %d bootstrapAdmins of the config, at their first sign-in", len(next.BootstrapAdmins)), nil
	}
	return 0, "", nil
}

type grantee struct {
	name  string
	roles []string
}

// grantsOf lists the people of issuer whose grants authorize today.
func grantsOf(ctx context.Context, db *store.DB, issuer string) ([]grantee, error) {
	rows, err := db.Query(ctx, `SELECT COALESCE(NULLIF(p.display_name_snapshot, ''), NULLIF(p.upn_snapshot, ''), p.subject),
		array_agg(g.role || CASE WHEN g.scope_selector = 'all' THEN '' ELSE '@' || g.scope_selector END ORDER BY g.role)
		FROM grants g JOIN principals p ON p.id = g.principal_id
		WHERE g.revoked_at IS NULL AND NOT g.stale AND p.account_enabled AND p.issuer = $1
		GROUP BY p.id, 1 ORDER BY 1`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grantee
	for rows.Next() {
		var g grantee
		if err := rows.Scan(&g.name, &g.roles); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// writeAuthMode sets olympos.auth.mode (or auth.mode in a file without the
// olympos: wrapper) in a YAML file, keeping its comments, and replaces the
// file atomically with the same permissions.
func writeAuthMode(path, mode string) error {
	if path == "" {
		return errors.New("no config file (-config)")
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("the config file is not a YAML mapping")
	}
	root := doc.Content[0]
	if o := mapGet(root, "olympos"); o != nil && o.Kind == yaml.MappingNode {
		root = o
	}
	auth := mapGet(root, "auth")
	if auth == nil || auth.Kind != yaml.MappingNode {
		auth = &yaml.Node{Kind: yaml.MappingNode}
		mapSet(root, "auth", auth)
	}
	auth.Style = 0
	mapSet(auth, "mode", &yaml.Node{Kind: yaml.ScalarNode, Value: mode})
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(st.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func mapGet(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func mapSet(m *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v.HeadComment, v.LineComment = m.Content[i+1].HeadComment, m.Content[i+1].LineComment
			m.Content[i+1] = v
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, v)
}

// RecordAuthMode compares the sign-in mode with the one the server last
// started with (settings key auth_mode) and, when it changed, records
// auth.mode_changed in the activity log and as an event. Every switch is
// seen, whether set-mode, a Helm upgrade or an edit made it.
func RecordAuthMode(ctx context.Context, db *store.DB, mode string, log *slog.Logger) error {
	return store.Tx(ctx, db, func(tx pgx.Tx) error {
		var prev string
		err := tx.QueryRow(ctx, `SELECT value #>> '{}' FROM settings WHERE key = 'auth_mode' FOR UPDATE`).Scan(&prev)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if prev == mode {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value) VALUES ('auth_mode', to_jsonb($1::text))
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, mode); err != nil {
			return err
		}
		if prev == "" {
			// The first start of a version that records it: entra before
			// v0.5 for any install that has Entra grants.
			var entra bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM principals WHERE issuer LIKE 'entra:%')`).Scan(&entra); err != nil {
				return err
			}
			if !entra || mode == config.AuthEntra {
				return nil
			}
			prev = config.AuthEntra
		}
		log.Warn("sign-in mode changed", "from", prev, "to", mode)
		if err := activity.Record(ctx, tx, activity.Entry{Action: "auth.mode_changed", ObjectType: "server",
			Details: map[string]any{"from": prev, "to": mode}}); err != nil {
			return err
		}
		return notify.Emit(ctx, tx, notify.Event{Type: notify.AuthModeChanged, Title: fmt.Sprintf("Sign-in mode changed: %s → %s", prev, mode),
			Link: "/settings", Fields: map[string]string{"from": prev, "to": mode}})
	})
}
