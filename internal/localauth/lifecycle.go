package localauth

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Edit is an admin's change of a user's display name or email (spec §3:
// username never changes; email admin only).
type Edit struct {
	DisplayName *string
	Email       *string
}

// UpdateUser applies an admin's edit.
func (s *Service) UpdateUser(ctx context.Context, userID uuid.UUID, e Edit, by Actor) (User, error) {
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		u, err := lockedUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		changed := map[string]any{"username": u.Username}
		if e.DisplayName != nil {
			name, err := validDisplayName(*e.DisplayName)
			if err != nil {
				return err
			}
			if err := setDisplayName(ctx, tx, u, name); err != nil {
				return err
			}
			changed["display_name"] = name
		}
		if e.Email != nil {
			email := strings.ToLower(strings.TrimSpace(*e.Email))
			var v *string
			if email != "" {
				a, err := mail.ParseAddress(email)
				if err != nil || a.Address != email || a.Name != "" {
					return &FieldError{"email", "Enter one email address, like name@example.com."}
				}
				var taken bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM local_users WHERE email = $1 AND id <> $2)`, email, userID).Scan(&taken); err != nil {
					return err
				}
				if taken {
					return &FieldError{"email", "Another user has this email."}
				}
				v = &email
			}
			if _, err := tx.Exec(ctx, `UPDATE local_users SET email = $2 WHERE id = $1`, userID, v); err != nil {
				return err
			}
			changed["email"] = email
		}
		return activity.Record(ctx, tx, by.entry(activity.Entry{Action: "user.updated", ObjectType: "local_user", ObjectID: userID.String(), Details: changed}))
	})
	if err != nil {
		return User{}, err
	}
	return GetUser(ctx, s.DB, userID)
}

func validDisplayName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > 128 || strings.ContainsAny(s, "\r\n\t") {
		return "", &FieldError{"display_name", "1 to 128 characters, on one line."}
	}
	return s, nil
}

func setDisplayName(ctx context.Context, tx pgx.Tx, u User, name string) error {
	if _, err := tx.Exec(ctx, `UPDATE local_users SET display_name = $2 WHERE id = $1`, u.ID, name); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE principals SET display_name_snapshot = $2 WHERE id = $1`, u.PrincipalID, name)
	return err
}

// guardLastAdmin refuses a change that leaves no active local admin with
// scope all (spec §3).
func guardLastAdmin(ctx context.Context, tx pgx.Tx, u User) error {
	var admin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM grants WHERE principal_id = $1 AND role = 'admin'
		AND scope_selector = 'all' AND revoked_at IS NULL AND NOT stale)`, u.PrincipalID).Scan(&admin); err != nil {
		return err
	}
	if !admin || u.Status != "active" {
		return nil
	}
	n, err := ActiveAdmins(ctx, tx, u.PrincipalID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLastAdmin
	}
	return nil
}

// Disable ends the user's sessions at once; their grants stop authorizing
// (spec §3.5). The user stays, disabled, so history stays readable and the
// username is never reused.
func (s *Service) Disable(ctx context.Context, userID uuid.UUID, by Actor) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		u, err := lockedUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if by.PrincipalID != nil && *by.PrincipalID == u.PrincipalID {
			return ErrSelf
		}
		if u.Status == "disabled" {
			return ErrState
		}
		if err := guardLastAdmin(ctx, tx, u); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE local_users SET status = 'disabled', disabled_at = now(), disabled_by = $2 WHERE id = $1`, userID, by.PrincipalID); err != nil {
			return err
		}
		if err := s.afterStateChange(ctx, tx, u); err != nil {
			return err
		}
		return s.record(ctx, tx, u, by, "user.disabled", notify.UserDisabled, nil)
	})
}

// Enable brings a disabled user back, and Reactivate a stale one: both
// become active again (an invited user who was disabled goes back to
// invited). They still sign in with their password and authenticator.
func (s *Service) Enable(ctx context.Context, userID uuid.UUID, by Actor) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		u, err := lockedUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		if u.Status != "disabled" && u.Status != "stale" {
			return ErrState
		}
		next := "active"
		if !u.PasswordSet || !u.MFAEnrolled {
			next = "invited"
		}
		// last_login_at moves so a reactivated user is not stale again at once.
		if _, err := tx.Exec(ctx, `UPDATE local_users SET status = $2, disabled_at = NULL, disabled_by = NULL, stale_at = NULL,
			last_login_at = CASE WHEN status = 'stale' THEN now() ELSE last_login_at END, failed_count = 0, locked_until = NULL
			WHERE id = $1`, userID, next); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE principals SET account_enabled = true WHERE id = $1`, u.PrincipalID); err != nil {
			return err
		}
		return s.record(ctx, tx, u, by, "user.enabled", notify.UserEnabled, map[string]any{"was": u.Status})
	})
}

// afterStateChange makes a disabled or stale user's grants stop
// authorizing and ends what they had open.
func (s *Service) afterStateChange(ctx context.Context, tx pgx.Tx, u User) error {
	if _, err := tx.Exec(ctx, `UPDATE principals SET account_enabled = false WHERE id = $1`, u.PrincipalID); err != nil {
		return err
	}
	if err := endSessions(ctx, tx, u.PrincipalID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE local_setup_tokens SET voided_at = now() WHERE user_id = $1 AND used_at IS NULL AND voided_at IS NULL`, u.ID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM local_pending_auth WHERE user_id = $1`, u.ID)
	return err
}

func (s *Service) record(ctx context.Context, tx pgx.Tx, u User, by Actor, action, event string, extra map[string]any) error {
	d := map[string]any{"username": u.Username}
	for k, v := range extra {
		d[k] = v
	}
	if err := activity.Record(ctx, tx, by.entry(activity.Entry{Action: action, ObjectType: "local_user", ObjectID: u.ID.String(), Details: d})); err != nil {
		return err
	}
	f := map[string]string{"username": u.Username}
	if by.Name != "" {
		f["by"] = by.Name
	}
	return notify.Emit(ctx, tx, notify.Event{Type: event, Title: fmt.Sprintf("%s: %s (%s)", eventTitle[event], u.DisplayName, u.Username),
		Link: "/settings/users", Fields: f})
}

// SignOutEverywhere ends every session of a user.
func (s *Service) SignOutEverywhere(ctx context.Context, userID uuid.UUID, by Actor) (int64, error) {
	var n int64
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		u, err := GetUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, u.PrincipalID)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return activity.Record(ctx, tx, by.entry(activity.Entry{Action: "user.signed_out", ObjectType: "local_user", ObjectID: userID.String(),
			Details: map[string]any{"username": u.Username, "sessions": n}}))
	})
	return n, err
}

// ErrFactors is the account page's one answer for a wrong password, a wrong
// or used code and a locked account (review v0.5 #1).
var ErrFactors = errors.New("The password or the code is incorrect, or the code was already used")

// verifyFactors checks a user's own password and a TOTP code (the account
// page's changes need both, spec §4). Failures count toward the lockout,
// and a locked account is refused before either is checked, so a session
// alone is no oracle for them. Every failure is ErrFactors.
func (s *Service) verifyFactors(ctx context.Context, u User, password, code string, at Attempt) error {
	if !s.Limiter.Allow(at.IP) {
		return ErrRateLimited
	}
	row, err := s.loadLogin(ctx, s.DB, "id = $1", u.ID)
	if err != nil {
		return err
	}
	if row == nil {
		return ErrFactors
	}
	if row.locked {
		return s.failFactors(ctx, row, "account-locked", at)
	}
	h := ""
	if row.hash != nil {
		h = *row.hash
	}
	ok, _, err := s.Hasher.Verify(ctx, Normalize(password), h)
	if errors.Is(err, ErrBusy) || errors.Is(err, context.Canceled) {
		return err
	}
	if !ok {
		return s.failFactors(ctx, row, "account-password", at)
	}
	failed := false
	err = store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var secret, dek []byte
		var kekVer string
		var last int64
		var locked bool
		// The row lock orders this with sign-in and other account-page
		// requests, so a code is accepted once (review v0.5 #20).
		if err := tx.QueryRow(ctx, `SELECT totp_secret, totp_dek, totp_kek_version, totp_last_step, COALESCE(locked_until > now(), false)
			FROM local_users WHERE id = $1 FOR UPDATE`, u.ID).Scan(&secret, &dek, &kekVer, &last, &locked); err != nil {
			return err
		}
		if locked || secret == nil {
			failed = true
			return nil
		}
		plain, err := s.Envelope.Open(ctx, secrets.Sealed{Ciphertext: secret, WrappedDEK: dek, KEKVersion: kekVer}, totpAAD(u.ID))
		if err != nil {
			return err
		}
		step, ok := VerifyTOTP(plain, code, last, s.Now())
		secrets.Zero(plain)
		if !ok {
			failed = true
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE local_users SET totp_last_step = GREATEST(totp_last_step, $2), failed_count = 0 WHERE id = $1`, u.ID, step)
		return err
	})
	if err != nil {
		return err
	}
	if failed {
		return s.failFactors(ctx, row, "account-code", at)
	}
	return nil
}

// failFactors records an account-page failure like a sign-in failure and
// answers ErrFactors.
func (s *Service) failFactors(ctx context.Context, row *loginRow, step string, at Attempt) error {
	if err := s.fail(ctx, row, "", step, at); !errors.Is(err, ErrCodeInvalid) {
		return err
	}
	return ErrFactors
}

// ChangePassword is the account page's password change: current password
// and a TOTP code, the policy, and every other session of the user ends.
func (s *Service) ChangePassword(ctx context.Context, principalID uuid.UUID, keepSession, current, code, next string, at Attempt) error {
	u, err := UserByPrincipal(ctx, s.DB, principalID)
	if err != nil {
		return err
	}
	if err := s.verifyFactors(ctx, u, current, code, at); err != nil {
		return err
	}
	h, err := s.newPasswordHash(ctx, u.ID, next, u.Username, u.DisplayName)
	if err != nil {
		var pe *PolicyError
		if errors.As(err, &pe) {
			return &FieldError{"new_password", pe.Reason}
		}
		return err
	}
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE local_users SET previous_password_hash = password_hash, password_hash = $2, password_changed_at = now()
			WHERE id = $1`, u.ID, h); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1 AND id <> $2`, principalID, keepSession); err != nil {
			return err
		}
		pid := principalID
		return activity.Record(ctx, tx, activity.Entry{ActorID: &pid, Action: "user.password_changed", ObjectType: "local_user", ObjectID: u.ID.String(),
			Details: map[string]any{"username": u.Username}})
	})
}

// RegenerateCodes replaces the user's recovery codes (password and TOTP
// code required); the old ones stop working.
func (s *Service) RegenerateCodes(ctx context.Context, principalID uuid.UUID, password, code string, at Attempt) ([]string, error) {
	u, err := UserByPrincipal(ctx, s.DB, principalID)
	if err != nil {
		return nil, err
	}
	if err := s.verifyFactors(ctx, u, password, code, at); err != nil {
		return nil, err
	}
	var codes []string
	err = store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		if codes, err = replaceRecoveryCodes(ctx, tx, s.HMAC, u.ID); err != nil {
			return err
		}
		return s.record(ctx, tx, u, Actor{PrincipalID: &principalID, Name: u.DisplayName}, "user.recovery_codes_regenerated", notify.UserRecoveryCodesRegenerated, nil)
	})
	return codes, err
}

// SetOwnDisplayName is the account page's display name change.
func (s *Service) SetOwnDisplayName(ctx context.Context, principalID uuid.UUID, name string) error {
	name, err := validDisplayName(name)
	if err != nil {
		return err
	}
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		u, err := UserByPrincipal(ctx, tx, principalID)
		if err != nil {
			return err
		}
		if err := setDisplayName(ctx, tx, u, name); err != nil {
			return err
		}
		pid := principalID
		return activity.Record(ctx, tx, activity.Entry{ActorID: &pid, Action: "user.updated", ObjectType: "local_user", ObjectID: u.ID.String(),
			Details: map[string]any{"username": u.Username, "display_name": name}})
	})
}

// MarkStale makes active users who have not signed in for
// Cfg.InactivityStale stale (spec §3.5): their grants stop authorizing.
// A user who never signed in counts from activation.
func (s *Service) MarkStale(ctx context.Context) (int, error) {
	n := 0
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM local_users WHERE status = 'active'
			AND COALESCE(last_login_at, activated_at, created_at) < now() - $1::interval FOR UPDATE`,
			fmt.Sprintf("%d seconds", int(s.Cfg.InactivityStale.Seconds())))
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		days := int(s.Cfg.InactivityStale.Hours() / 24)
		for _, id := range ids {
			u, err := GetUser(ctx, tx, id)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE local_users SET status = 'stale', stale_at = now() WHERE id = $1`, id); err != nil {
				return err
			}
			if err := s.afterStateChange(ctx, tx, u); err != nil {
				return err
			}
			if err := s.record(ctx, tx, u, Actor{}, "user.stale", notify.UserStale, map[string]any{"inactive_days": days}); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// LoginFailedDigest sends one auth.login_failed message per username for
// the failures of each closed 10-minute window (decision 27); unknown
// usernames are summed as one line. Windows are keyed, so each sends at
// most once. It looks back an hour, enough for a missed run or two.
func (s *Service) LoginFailedDigest(ctx context.Context) error {
	const window = 10 * time.Minute
	end := s.Now().Truncate(window)
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT to_timestamp(floor(extract(epoch FROM at) / 600) * 600) AS w,
			COALESCE(details->>'username', '') AS u, count(*)
			FROM activity_log WHERE action = 'auth.login_failed' AND at >= $1 AND at < $2
			GROUP BY 1, 2 ORDER BY 1, 2`, end.Add(-time.Hour), end)
		if err != nil {
			return err
		}
		type row struct {
			w time.Time
			u string
			n int
		}
		var rs []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.w, &r.u, &r.n); err != nil {
				rows.Close()
				return err
			}
			rs = append(rs, r)
		}
		rows.Close()
		for _, r := range rs {
			who, key := "`"+r.u+"`", r.u
			if r.u == "" {
				who, key = "unknown usernames", "(unknown)"
			}
			if err := notify.Emit(ctx, tx, notify.Event{Type: notify.AuthLoginFailed,
				Key:    fmt.Sprintf("auth.login_failed:%s:%d", key, r.w.Unix()),
				Title:  fmt.Sprintf("%d failed sign-ins for %s in 10 min", r.n, who),
				Link:   "/activity?q=auth.login_failed",
				Fields: map[string]string{"username": key, "count": fmt.Sprint(r.n), "window": r.w.UTC().Format(time.RFC3339)}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Tick is the leader job of local accounts, every 10 minutes: the failed
// sign-in digest of the closed windows and the stale check.
func (s *Service) Tick(ctx context.Context) error {
	if err := s.LoginFailedDigest(ctx); err != nil {
		return fmt.Errorf("failed sign-in digest: %w", err)
	}
	if _, err := s.MarkStale(ctx); err != nil {
		return fmt.Errorf("stale check: %w", err)
	}
	return nil
}
