// Package localauth implements local accounts: users managed in Olympos
// with a password and a mandatory TOTP (docs/design/local-auth.md). It holds
// the user store, one-time setup links, the two-step sign-in with lockout,
// and the CLI's operations. HTTP handlers live in internal/server.
package localauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Config are the auth.local settings the service uses.
type Config struct {
	PublicURL       string
	InviteTTL       time.Duration // one-time links, default 24h
	InactivityStale time.Duration // default 90 days
	PendingTTL      time.Duration // between the two sign-in steps, 5 min
	SetupClaimTTL   time.Duration // a claimed link's flow, 30 min
}

func (c *Config) defaults() {
	if c.InviteTTL == 0 {
		c.InviteTTL = 24 * time.Hour
	}
	if c.InactivityStale == 0 {
		c.InactivityStale = 90 * 24 * time.Hour
	}
	if c.PendingTTL == 0 {
		c.PendingTTL = 5 * time.Minute
	}
	if c.SetupClaimTTL == 0 {
		c.SetupClaimTTL = 30 * time.Minute
	}
}

// Service is the local-accounts logic.
type Service struct {
	DB       *store.DB
	Log      *slog.Logger
	Hasher   *Hasher
	Envelope *secrets.Envelope
	HMAC     *secrets.Fingerprinter
	Limiter  *IPLimiter
	Cfg      Config
	Now      func() time.Time
}

// New returns a service with the spec's defaults filled in.
func New(s Service) *Service {
	s.Cfg.defaults()
	if s.Limiter == nil {
		s.Limiter = NewIPLimiter()
	}
	if s.Now == nil {
		s.Now = time.Now
	}
	return &s
}

// User is a local user as the admin and the CLI see it. No secret is in it.
type User struct {
	ID              uuid.UUID  `json:"id"`
	PrincipalID     uuid.UUID  `json:"principal_id"`
	Username        string     `json:"username"`
	DisplayName     string     `json:"display_name"`
	Email           string     `json:"email"`
	Status          string     `json:"status"` // invited | active | stale | disabled
	Locked          bool       `json:"locked"`
	LockedUntil     *time.Time `json:"locked_until"`
	FailedCount     int        `json:"failed_count"`
	MFAEnrolled     bool       `json:"mfa_enrolled"`
	PasswordSet     bool       `json:"password_set"`
	PasswordChanged *time.Time `json:"password_changed_at"`
	LastLoginAt     *time.Time `json:"last_login_at"`
	CreatedAt       time.Time  `json:"created_at"`
	CreatedByName   string     `json:"created_by_name"`
	DisabledAt      *time.Time `json:"disabled_at"`
	DisabledByName  string     `json:"disabled_by_name"`
	// LinkExpiresAt is the expiry of the user's open one-time link, if any.
	LinkExpiresAt *time.Time `json:"link_expires_at"`
	LinkPurpose   string     `json:"link_purpose"`
	RecoveryLeft  int        `json:"recovery_codes_left"`
}

const userSelect = `SELECT u.id, u.principal_id, u.username, u.display_name, COALESCE(u.email, ''), u.status,
	COALESCE(u.locked_until > now(), false), u.locked_until, u.failed_count, u.totp_secret IS NOT NULL, u.password_hash IS NOT NULL,
	u.password_changed_at, u.last_login_at, u.created_at, COALESCE(cb.display_name_snapshot, ''), u.disabled_at,
	COALESCE(db.display_name_snapshot, ''),
	(SELECT max(t.expires_at) FROM local_setup_tokens t WHERE t.user_id = u.id AND t.used_at IS NULL AND t.voided_at IS NULL),
	COALESCE((SELECT t.purpose FROM local_setup_tokens t WHERE t.user_id = u.id AND t.used_at IS NULL AND t.voided_at IS NULL
	          ORDER BY t.created_at DESC LIMIT 1), ''),
	(SELECT count(*) FROM local_recovery_codes c WHERE c.user_id = u.id AND c.used_at IS NULL)
	FROM local_users u LEFT JOIN principals cb ON cb.id = u.created_by LEFT JOIN principals db ON db.id = u.disabled_by`

func scanUser(row pgx.Row) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.PrincipalID, &u.Username, &u.DisplayName, &u.Email, &u.Status, &u.Locked, &u.LockedUntil,
		&u.FailedCount, &u.MFAEnrolled, &u.PasswordSet, &u.PasswordChanged, &u.LastLoginAt, &u.CreatedAt, &u.CreatedByName,
		&u.DisabledAt, &u.DisabledByName, &u.LinkExpiresAt, &u.LinkPurpose, &u.RecoveryLeft)
	if !u.Locked {
		u.LockedUntil = nil
	}
	return u, err
}

// ListUsers returns every local user, by username.
func ListUsers(ctx context.Context, q store.Querier) ([]User, error) {
	rows, err := q.Query(ctx, userSelect+` ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// GetUser loads one user by ID.
func GetUser(ctx context.Context, q store.Querier, id uuid.UUID) (User, error) {
	u, err := scanUser(q.QueryRow(ctx, userSelect+` WHERE u.id = $1`, id))
	return u, store.NotFound(err)
}

// UserByUsername loads one user by username.
func UserByUsername(ctx context.Context, q store.Querier, username string) (User, error) {
	u, err := scanUser(q.QueryRow(ctx, userSelect+` WHERE u.username = $1`, strings.ToLower(strings.TrimSpace(username))))
	return u, store.NotFound(err)
}

// UserByPrincipal loads the local user of a principal.
func UserByPrincipal(ctx context.Context, q store.Querier, pid uuid.UUID) (User, error) {
	u, err := scanUser(q.QueryRow(ctx, userSelect+` WHERE u.principal_id = $1`, pid))
	return u, store.NotFound(err)
}

// Actor is who performs an admin action: a signed-in admin or the CLI.
type Actor struct {
	PrincipalID *uuid.UUID
	Name        string // display name, for messages
	CLIHost     string // set for the CLI: actor "cli@<host>"
}

// CLIActor is the CLI on host.
func CLIActor(host string) Actor { return Actor{Name: "cli@" + host, CLIHost: host} }

func (a Actor) entry(e activity.Entry) activity.Entry {
	if a.CLIHost != "" {
		e.ActorKind = "cli"
		if e.Details == nil {
			e.Details = map[string]any{}
		}
		e.Details["actor"] = "cli@" + a.CLIHost
	} else {
		e.ActorID = a.PrincipalID
	}
	return e
}

// FieldError is invalid input for one field (422 in the API).
type FieldError struct{ Field, Message string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Message }

// Errors of admin actions.
var (
	ErrLastAdmin = errors.New("this is the last active admin with scope all")
	ErrSelf      = errors.New("you cannot do this to your own account here; use your account page, another admin, or the server CLI")
	ErrState     = errors.New("the user is not in a state that allows this")
)

// NewUser is a user to create.
type NewUser struct {
	Username    string
	DisplayName string
	Email       string
	// Admin also grants admin with scope all (the CLI's --admin).
	Admin bool
}

func (n *NewUser) validate() error {
	n.Username = strings.TrimSpace(n.Username)
	n.DisplayName = strings.TrimSpace(n.DisplayName)
	n.Email = strings.ToLower(strings.TrimSpace(n.Email))
	if !UsernameRE.MatchString(n.Username) {
		return &FieldError{"username", "2 to 32 characters: lowercase letters, digits, dot, dash or underscore, starting with a letter."}
	}
	if n.DisplayName == "" {
		n.DisplayName = n.Username
	}
	if utf8.RuneCountInString(n.DisplayName) > 128 || strings.ContainsAny(n.DisplayName, "\r\n\t") {
		return &FieldError{"display_name", "At most 128 characters, on one line."}
	}
	if n.Email != "" {
		a, err := mail.ParseAddress(n.Email)
		if err != nil || a.Address != n.Email || a.Name != "" {
			return &FieldError{"email", "Enter one email address, like name@example.com."}
		}
	}
	return nil
}

// ShortDuration is a policy duration as people write it: 30m, 8h, 24h, 90d
// (days from three on).
func ShortDuration(d time.Duration) string {
	switch {
	case d >= 72*time.Hour && d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d >= time.Minute && d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

// SetupLink is the one-time link for a token.
func (s *Service) SetupLink(token string) string {
	return strings.TrimRight(s.Cfg.PublicURL, "/") + "/setup#k=" + token
}

// CreateUser creates an invited user and returns it with its one-time setup
// link (shown once, never stored). With Admin it also grants admin, scope
// all.
func (s *Service) CreateUser(ctx context.Context, n NewUser, by Actor) (User, string, error) {
	if err := n.validate(); err != nil {
		return User{}, "", err
	}
	var id uuid.UUID
	var link string
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM local_users WHERE username = $1)`, n.Username).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return &FieldError{"username", "This username exists or existed; usernames are never reused."}
		}
		if n.Email != "" {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM local_users WHERE email = $1)`, n.Email).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return &FieldError{"email", "Another user has this email."}
			}
		}
		id = uuid.New()
		p, err := authz.UpsertPrincipal(ctx, tx, authz.Principal{Issuer: authz.IssuerLocal, Subject: id.String(), UPN: n.Username,
			DisplayName: n.DisplayName, AccountEnabled: true})
		if err != nil {
			return err
		}
		var email *string
		if n.Email != "" {
			email = &n.Email
		}
		if _, err := tx.Exec(ctx, `INSERT INTO local_users (id, principal_id, username, display_name, email, created_by)
			VALUES ($1, $2, $3, $4, $5, $6)`, id, p.ID, n.Username, n.DisplayName, email, by.PrincipalID); err != nil {
			return err
		}
		if n.Admin {
			all, _ := authz.ParseScope("all")
			gid, err := authz.CreateGrant(ctx, tx, p, authz.RoleAdmin, all, by.PrincipalID)
			if err != nil {
				return err
			}
			if err := activity.Record(ctx, tx, by.entry(activity.Entry{Action: "grant.created", ObjectType: "grant", ObjectID: gid.String(),
				Details: map[string]any{"principal_issuer": p.Issuer, "principal_subject": p.Subject, "principal": p.DisplayName,
					"role": authz.RoleAdmin, "scope": "all"}})); err != nil {
				return err
			}
			if err := notify.Emit(ctx, tx, notify.Event{Type: notify.GrantChanged, Key: "grant.changed:created:" + gid.String(),
				Title: fmt.Sprintf("Access granted: %s → admin (all)", p.DisplayName), Link: "/settings",
				Fields: map[string]string{"principal": p.DisplayName, "role": "admin", "scope": "all", "by": by.Name}}); err != nil {
				return err
			}
		}
		token, err := s.issue(ctx, tx, id, "invite", by)
		if err != nil {
			return err
		}
		link = s.SetupLink(token)
		if err := activity.Record(ctx, tx, by.entry(activity.Entry{Action: "user.created", ObjectType: "local_user", ObjectID: id.String(),
			Details: map[string]any{"username": n.Username, "display_name": n.DisplayName, "email": n.Email, "admin": n.Admin}})); err != nil {
			return err
		}
		return notify.Emit(ctx, tx, notify.Event{Type: notify.UserCreated, Key: "user.created:" + id.String(),
			Title: fmt.Sprintf("Local user created: %s (%s)", n.DisplayName, n.Username), Link: "/settings/users",
			Fields: map[string]string{"username": n.Username, "by": by.Name}})
	})
	if err != nil {
		return User{}, "", err
	}
	u, err := GetUser(ctx, s.DB, id)
	return u, link, err
}

// issue creates a one-time link of purpose for a user, voiding the user's
// other open links (§3.3). It returns the token; only its HMAC is stored.
func (s *Service) issue(ctx context.Context, tx pgx.Tx, userID uuid.UUID, purpose string, by Actor) (string, error) {
	if _, err := tx.Exec(ctx, `UPDATE local_setup_tokens SET voided_at = now()
		WHERE user_id = $1 AND used_at IS NULL AND voided_at IS NULL`, userID); err != nil {
		return "", err
	}
	token := NewToken()
	_, err := tx.Exec(ctx, `INSERT INTO local_setup_tokens (token_hmac, user_id, purpose, expires_at, created_by)
		VALUES ($1, $2, $3, $4, $5)`, tokenHMAC(s.HMAC, token), userID, purpose, s.Now().Add(s.Cfg.InviteTTL), by.PrincipalID)
	return token, err
}

// endSessions ends every session of a user's principal.
func endSessions(ctx context.Context, tx pgx.Tx, principalID uuid.UUID) error {
	_, err := tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, principalID)
	return err
}

// lockedUser loads a user row for update.
func lockedUser(ctx context.Context, tx pgx.Tx, id uuid.UUID) (User, error) {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM local_users WHERE id = $1 FOR UPDATE`, id); err != nil {
		return User{}, err
	}
	return GetUser(ctx, tx, id)
}

// IssueLink is New link, Reset password and Reset two-step verification
// (§3.3). purpose invite is only for invited users. A reset ends the
// user's sessions and makes the old password (password_reset) or the old
// authenticator and recovery codes (mfa_reset) stop working at once.
func (s *Service) IssueLink(ctx context.Context, userID uuid.UUID, purpose string, by Actor) (string, error) {
	var link string
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		u, err := lockedUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if by.PrincipalID != nil && *by.PrincipalID == u.PrincipalID {
			return ErrSelf
		}
		action, event := "user.invite_reissued", notify.UserInviteReissued
		switch {
		case purpose == "invite" && u.Status == "invited":
		case purpose == "password_reset" && u.Status != "invited" && u.Status != "disabled":
			action, event = "user.password_reset", notify.UserPasswordReset
			if _, err := tx.Exec(ctx, `UPDATE local_users SET previous_password_hash = COALESCE(password_hash, previous_password_hash),
				password_hash = NULL WHERE id = $1`, userID); err != nil {
				return err
			}
		case purpose == "mfa_reset" && u.Status != "invited" && u.Status != "disabled":
			action, event = "user.mfa_reset", notify.UserMFAReset
			if _, err := tx.Exec(ctx, `UPDATE local_users SET totp_secret = NULL, totp_dek = NULL, totp_kek_version = '',
				totp_enrolled_at = NULL, totp_last_step = -1 WHERE id = $1`, userID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM local_recovery_codes WHERE user_id = $1`, userID); err != nil {
				return err
			}
		default:
			return ErrState
		}
		if err := endSessions(ctx, tx, u.PrincipalID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM local_pending_auth WHERE user_id = $1`, userID); err != nil {
			return err
		}
		token, err := s.issue(ctx, tx, userID, purpose, by)
		if err != nil {
			return err
		}
		link = s.SetupLink(token)
		if err := activity.Record(ctx, tx, by.entry(activity.Entry{Action: action, ObjectType: "local_user", ObjectID: userID.String(),
			Details: map[string]any{"username": u.Username}})); err != nil {
			return err
		}
		return notify.Emit(ctx, tx, notify.Event{Type: event, Title: fmt.Sprintf("%s: %s (%s)", eventTitle[event], u.DisplayName, u.Username),
			Link: "/settings/users", Fields: map[string]string{"username": u.Username, "by": by.Name}})
	})
	return link, err
}

var eventTitle = map[string]string{
	notify.UserInviteReissued:           "New setup link",
	notify.UserPasswordReset:            "Password reset",
	notify.UserMFAReset:                 "Two-step verification reset",
	notify.UserUnlocked:                 "User unlocked",
	notify.UserDisabled:                 "User disabled",
	notify.UserEnabled:                  "User enabled",
	notify.UserStale:                    "User stale after inactivity",
	notify.UserRecoveryCodesRegenerated: "Recovery codes regenerated",
	notify.UserRecoveryCodeUsed:         "Recovery code used to sign in",
	notify.AuthLocked:                   "Account locked after failed sign-ins",
}

// Unlock clears a user's failure counters and lock (§3.4).
func (s *Service) Unlock(ctx context.Context, userID uuid.UUID, by Actor) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		u, err := lockedUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE local_users SET failed_count = 0, lock_count = 0, locked_until = NULL WHERE id = $1`, userID); err != nil {
			return err
		}
		if err := activity.Record(ctx, tx, by.entry(activity.Entry{Action: "user.unlocked", ObjectType: "local_user", ObjectID: userID.String(),
			Details: map[string]any{"username": u.Username}})); err != nil {
			return err
		}
		return notify.Emit(ctx, tx, notify.Event{Type: notify.UserUnlocked, Title: fmt.Sprintf("%s: %s (%s)", eventTitle[notify.UserUnlocked], u.DisplayName, u.Username),
			Link: "/settings/users", Fields: map[string]string{"username": u.Username, "by": by.Name}})
	})
}

// ActiveAdmins counts usable local admins with scope all, other than
// except (uuid.Nil for none).
func ActiveAdmins(ctx context.Context, q store.Querier, except uuid.UUID) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(DISTINCT p.id) FROM grants g JOIN principals p ON p.id = g.principal_id
		JOIN local_users u ON u.principal_id = p.id
		WHERE g.role = 'admin' AND g.scope_selector = 'all' AND g.revoked_at IS NULL AND NOT g.stale
		  AND p.account_enabled AND p.issuer = 'local' AND u.status = 'active' AND p.id <> $1`, except).Scan(&n)
	return n, err
}
