package localauth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Sign-in errors. ErrInvalid is the one generic answer for every failure:
// unknown user, wrong password or code, locked, invited, stale or disabled
// (spec §3.4).
var (
	ErrInvalid     = errors.New("Username or password is incorrect")
	ErrCodeInvalid = errors.New("The code is incorrect or expired")
	ErrRateLimited = errors.New("Too many sign-in attempts from your address; wait a minute and try again")
	ErrPending     = errors.New("Your sign-in expired; start again with your username and password")
)

// Lockout (spec §3.4, decision 21).
const (
	maxFailures    = 5
	firstLock      = 15 * time.Minute
	maxLock        = 24 * time.Hour
	maxCodeAttempt = 5
)

func lockFor(lockCount int) time.Duration {
	d := firstLock
	for i := 0; i < lockCount && d < maxLock; i++ {
		d *= 2
	}
	return min(d, maxLock)
}

// Attempt is where a sign-in attempt comes from, for limits and activity.
type Attempt struct {
	IP        string
	UserAgent string
}

type loginRow struct {
	id, principalID uuid.UUID
	username, name  string
	status          string
	hash            *string
	locked          bool
	lockCount       int
}

func (s *Service) loadLogin(ctx context.Context, q store.Querier, where string, arg any) (*loginRow, error) {
	var r loginRow
	err := q.QueryRow(ctx, `SELECT id, principal_id, username, display_name, status, password_hash,
		COALESCE(locked_until > now(), false), lock_count FROM local_users WHERE `+where, arg).
		Scan(&r.id, &r.principalID, &r.username, &r.name, &r.status, &r.hash, &r.locked, &r.lockCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// PasswordStep is the first sign-in step. On success it returns the value
// of the pending cookie; the second step needs it within 5 minutes. An
// unknown username takes the same work as a known one: a verification
// against the dummy hash and the same database round trips (decision 23).
func (s *Service) PasswordStep(ctx context.Context, username, password string, at Attempt) (string, error) {
	if !s.Limiter.Allow(at.IP) {
		return "", ErrRateLimited
	}
	password = Normalize(password)
	u, err := s.loadLogin(ctx, s.DB, "username = $1", NormalizeUsername(username))
	if err != nil {
		return "", err
	}
	var phc string
	if u != nil && u.hash != nil {
		phc = *u.hash
	}
	ok, rehash, err := s.Hasher.Verify(ctx, password, phc)
	if errors.Is(err, ErrBusy) || errors.Is(err, context.Canceled) {
		return "", err
	}
	if err != nil {
		s.Log.Error("stored password hash is invalid", "user_id", u.id, "err", err)
	}
	usable := u != nil && ok && u.status == "active" && !u.locked
	if !usable {
		return "", s.fail(ctx, u, username, "password", at)
	}
	if rehash {
		if h, err := s.Hasher.Hash(ctx, password); err == nil {
			_, _ = s.DB.Exec(ctx, `UPDATE local_users SET password_hash = $2 WHERE id = $1`, u.id, h)
		}
	}
	cookie := NewToken()
	if _, err := s.DB.Exec(ctx, `INSERT INTO local_pending_auth (cookie_hmac, user_id, expires_at) VALUES ($1, $2, $3)`,
		cookieHMAC(s.HMAC, "pending", cookie), u.id, s.Now().Add(s.Cfg.PendingTTL)); err != nil {
		return "", err
	}
	return cookie, nil
}

// fail records a failed attempt: an activity row, and for a known user the
// failure counter, which locks the account at the fifth (doubling each time,
// at most 24 h). It returns the generic error.
func (s *Service) fail(ctx context.Context, u *loginRow, typed, step string, at Attempt) error {
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		d := map[string]any{"step": step, "ip": at.IP}
		e := activity.Entry{Action: "auth.login_failed", ObjectType: "session", Details: d}
		if u == nil {
			// The typed name is not recorded: it is often a password typed
			// into the wrong field.
			d["user"] = "unknown"
			if err := activity.Record(ctx, tx, e); err != nil {
				return err
			}
			// The same round trip as a known user's counter update, which
			// matches no row: the answer takes the same time (decision 23).
			_, err := tx.Exec(ctx, `UPDATE local_users SET failed_count = failed_count + 1 WHERE id = $1
				RETURNING failed_count, lock_count`, uuid.Nil)
			return err
		}
		d["username"] = u.username
		e.ObjectType, e.ObjectID = "local_user", u.id.String()
		pid := u.principalID
		e.ActorID = &pid
		if err := activity.Record(ctx, tx, e); err != nil {
			return err
		}
		if u.locked || u.status != "active" {
			return nil
		}
		var failed, locks int
		if err := tx.QueryRow(ctx, `UPDATE local_users SET failed_count = failed_count + 1 WHERE id = $1
			RETURNING failed_count, lock_count`, u.id).Scan(&failed, &locks); err != nil {
			return err
		}
		if failed < maxFailures {
			return nil
		}
		dur := lockFor(locks)
		if _, err := tx.Exec(ctx, `UPDATE local_users SET failed_count = 0, lock_count = lock_count + 1, locked_until = $2 WHERE id = $1`,
			u.id, s.Now().Add(dur)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM local_pending_auth WHERE user_id = $1`, u.id); err != nil {
			return err
		}
		if err := activity.Record(ctx, tx, activity.Entry{Action: "auth.locked", ObjectType: "local_user", ObjectID: u.id.String(),
			Details: map[string]any{"username": u.username, "for": ShortDuration(dur), "ip": at.IP}}); err != nil {
			return err
		}
		return notify.Emit(ctx, tx, notify.Event{Type: notify.AuthLocked,
			Title:  fmt.Sprintf("%s: %s (%s) for %s", eventTitle[notify.AuthLocked], u.name, u.username, ShortDuration(dur)),
			Link:   "/settings/users",
			Fields: map[string]string{"username": u.username, "locked_for": ShortDuration(dur)}})
	})
	if err != nil {
		return err
	}
	if step == "password" {
		return ErrInvalid
	}
	return ErrCodeInvalid
}

// SignedIn is a completed sign-in.
type SignedIn struct {
	UserID, PrincipalID uuid.UUID
	Username            string
	RecoveryCodeUsed    bool
}

// MFAStep is the second sign-in step: a TOTP code or a recovery code for
// the pending sign-in of cookie. On success start runs in the same
// transaction (it creates the session); an error from start, such as a user
// without grants, is returned as is and the sign-in is not counted.
func (s *Service) MFAStep(ctx context.Context, cookie, code, recovery string, at Attempt,
	start func(tx pgx.Tx, in SignedIn) error) (SignedIn, error) {
	if !s.Limiter.Allow(at.IP) {
		return SignedIn{}, ErrRateLimited
	}
	key := cookieHMAC(s.HMAC, "pending", cookie)
	var uid uuid.UUID
	var attempts int
	err := s.DB.QueryRow(ctx, `UPDATE local_pending_auth SET attempts = attempts + 1
		WHERE cookie_hmac = $1 AND expires_at > now() RETURNING user_id, attempts`, key).Scan(&uid, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return SignedIn{}, ErrPending
	}
	if err != nil {
		return SignedIn{}, err
	}
	var out SignedIn
	var failed bool
	err = store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var secret, dek []byte
		var kekVer string
		var lastStep int64
		u, err := s.loadLogin(ctx, tx, "id = $1 FOR UPDATE", uid)
		if err != nil || u == nil {
			return errors.Join(err, ErrPending)
		}
		if err := tx.QueryRow(ctx, `SELECT totp_secret, totp_dek, totp_kek_version, totp_last_step FROM local_users WHERE id = $1`, uid).
			Scan(&secret, &dek, &kekVer, &lastStep); err != nil {
			return err
		}
		if u.status != "active" || u.locked || secret == nil {
			failed = true
			return nil
		}
		ok, step, usedRecovery := false, int64(0), false
		if recovery != "" {
			tag, err := tx.Exec(ctx, `UPDATE local_recovery_codes SET used_at = now()
				WHERE user_id = $1 AND code_hmac = $2 AND used_at IS NULL`, uid, recoveryHMAC(s.HMAC, recovery))
			if err != nil {
				return err
			}
			ok, usedRecovery = tag.RowsAffected() == 1, true
		} else {
			plain, err := s.Envelope.Open(ctx, secrets.Sealed{Ciphertext: secret, WrappedDEK: dek, KEKVersion: kekVer}, totpAAD(uid))
			if err != nil {
				return fmt.Errorf("open totp secret: %w", err)
			}
			step, ok = VerifyTOTP(plain, code, lastStep, s.Now())
			secrets.Zero(plain)
		}
		if !ok {
			failed = true
			return nil
		}
		if !usedRecovery {
			if _, err := tx.Exec(ctx, `UPDATE local_users SET totp_last_step = $2 WHERE id = $1`, uid, step); err != nil {
				return err
			}
		}
		out = SignedIn{UserID: uid, PrincipalID: u.principalID, Username: u.username, RecoveryCodeUsed: usedRecovery}
		if err := start(tx, out); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE local_users SET failed_count = 0, lock_count = 0, locked_until = NULL, last_login_at = now()
			WHERE id = $1`, uid); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM local_pending_auth WHERE cookie_hmac = $1`, key); err != nil {
			return err
		}
		method := "local · password + TOTP"
		if usedRecovery {
			method = "local · password + recovery code"
		}
		pid := u.principalID
		if err := activity.Record(ctx, tx, activity.Entry{ActorID: &pid, Action: "auth.login", ObjectType: "session",
			Details: map[string]any{"method": method, "ip": at.IP}}); err != nil {
			return err
		}
		if err := notify.Emit(ctx, tx, notify.Event{Type: notify.AuthLogin, Title: fmt.Sprintf("Signed in: %s (%s)", u.name, u.username),
			Link: "/activity", Fields: map[string]string{"username": u.username, "method": method, "ip": at.IP}}); err != nil {
			return err
		}
		if !usedRecovery {
			return nil
		}
		if err := activity.Record(ctx, tx, activity.Entry{ActorID: &pid, Action: "user.recovery_code_used", ObjectType: "local_user",
			ObjectID: uid.String(), Details: map[string]any{"username": u.username}}); err != nil {
			return err
		}
		return notify.Emit(ctx, tx, notify.Event{Type: notify.UserRecoveryCodeUsed,
			Title: fmt.Sprintf("%s: %s (%s)", eventTitle[notify.UserRecoveryCodeUsed], u.name, u.username),
			Link:  "/settings/users", Fields: map[string]string{"username": u.username}})
	})
	if err != nil {
		return SignedIn{}, err
	}
	if !failed {
		return out, nil
	}
	u, err := s.loadLogin(ctx, s.DB, "id = $1", uid)
	if err != nil {
		return SignedIn{}, err
	}
	if attempts >= maxCodeAttempt {
		_, _ = s.DB.Exec(ctx, `DELETE FROM local_pending_auth WHERE cookie_hmac = $1`, key)
	}
	return SignedIn{}, s.fail(ctx, u, "", "code", at)
}

func totpAAD(userID uuid.UUID) []byte { return []byte("local_users:" + userID.String()) }
