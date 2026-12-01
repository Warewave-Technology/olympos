package localauth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rsc.io/qr"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// ErrLink is the one answer for a link that cannot be used: unknown,
// expired, used, voided, or already opened in another browser.
var ErrLink = errors.New("This link is not valid any more. Ask an Olympos admin for a new one.")

// Setup is the state of a claimed one-time link, what the setup page shows.
type Setup struct {
	Purpose       string    `json:"purpose"` // invite | password_reset | mfa_reset
	Username      string    `json:"username"`
	DisplayName   string    `json:"display_name"`
	NeedsPassword bool      `json:"needs_password"`
	NeedsTOTP     bool      `json:"needs_totp"`
	PasswordSet   bool      `json:"password_set"`
	TOTPConfirmed bool      `json:"totp_confirmed"`
	ExpiresAt     time.Time `json:"expires_at"`

	userID     uuid.UUID
	tokenHMAC  string
	principal  uuid.UUID
	pendingSec secrets.Sealed
}

func (st *Setup) done() bool {
	return (!st.NeedsPassword || st.PasswordSet) && (!st.NeedsTOTP || st.TOTPConfirmed)
}

// ClaimLink opens a one-time link in this browser: it binds the link to a
// new claim cookie, whose value it returns. A link already claimed by
// another browser is refused, so a link that leaked after the person opened
// it is worthless. A browser that claimed it may claim it again (a reload).
func (s *Service) ClaimLink(ctx context.Context, token, prevClaim string) (Setup, string, error) {
	var st Setup
	claim := NewToken()
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var claimed *string
		var ok bool
		err := tx.QueryRow(ctx, `SELECT claim_hmac, expires_at > now() AND used_at IS NULL AND voided_at IS NULL
			FROM local_setup_tokens WHERE token_hmac = $1 FOR UPDATE`, tokenHMAC(s.HMAC, token)).Scan(&claimed, &ok)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !ok) {
			return ErrLink
		}
		if err != nil {
			return err
		}
		if claimed != nil && (prevClaim == "" || *claimed != cookieHMAC(s.HMAC, "setup", prevClaim)) {
			return ErrLink
		}
		if _, err := tx.Exec(ctx, `UPDATE local_setup_tokens SET claim_hmac = $2, claimed_at = now(),
			expires_at = least(expires_at, now() + $3::interval) WHERE token_hmac = $1`,
			tokenHMAC(s.HMAC, token), cookieHMAC(s.HMAC, "setup", claim), fmt.Sprintf("%d seconds", int(s.Cfg.SetupClaimTTL.Seconds()))); err != nil {
			return err
		}
		st, err = loadSetup(ctx, tx, cookieHMAC(s.HMAC, "setup", claim))
		return err
	})
	return st, claim, err
}

func loadSetup(ctx context.Context, q store.Querier, claimHMAC string) (Setup, error) {
	var st Setup
	var sec, dek []byte
	err := q.QueryRow(ctx, `SELECT t.token_hmac, t.purpose, t.expires_at, t.password_set, t.totp_confirmed,
		t.totp_secret, t.totp_dek, t.totp_kek_version, u.id, u.principal_id, u.username, u.display_name
		FROM local_setup_tokens t JOIN local_users u ON u.id = t.user_id
		WHERE t.claim_hmac = $1 AND t.expires_at > now() AND t.used_at IS NULL AND t.voided_at IS NULL
		  AND u.status <> 'disabled'`, claimHMAC).
		Scan(&st.tokenHMAC, &st.Purpose, &st.ExpiresAt, &st.PasswordSet, &st.TOTPConfirmed, &sec, &dek, &st.pendingSec.KEKVersion,
			&st.userID, &st.principal, &st.Username, &st.DisplayName)
	if errors.Is(err, pgx.ErrNoRows) {
		return st, ErrLink
	}
	st.pendingSec.Ciphertext, st.pendingSec.WrappedDEK = sec, dek
	st.NeedsPassword = st.Purpose != "mfa_reset"
	st.NeedsTOTP = st.Purpose != "password_reset"
	return st, err
}

// SetupState is the claimed link's state.
func (s *Service) SetupState(ctx context.Context, claim string) (Setup, error) {
	return loadSetup(ctx, s.DB, cookieHMAC(s.HMAC, "setup", claim))
}

// SetupPassword sets the password of a claimed invite or password reset.
// A password reset is complete with it (done).
func (s *Service) SetupPassword(ctx context.Context, claim, password string) (done bool, err error) {
	st, err := s.SetupState(ctx, claim)
	if err != nil {
		return false, err
	}
	if !st.NeedsPassword {
		return false, ErrState
	}
	h, err := s.newPasswordHash(ctx, st.userID, password, st.Username, st.DisplayName)
	if err != nil {
		return false, err
	}
	return st.Purpose == "password_reset", store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE local_users SET previous_password_hash = COALESCE(password_hash, previous_password_hash),
			password_hash = $2, password_changed_at = now(), failed_count = 0, lock_count = 0, locked_until = NULL WHERE id = $1`, st.userID, h); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE local_setup_tokens SET password_set = true WHERE token_hmac = $1`, st.tokenHMAC); err != nil {
			return err
		}
		st.PasswordSet = true
		if st.done() {
			return s.finish(ctx, tx, st)
		}
		return nil
	})
}

// newPasswordHash applies the password rules, refuses the previous
// password, and hashes the new one.
func (s *Service) newPasswordHash(ctx context.Context, userID uuid.UUID, password, username, displayName string) (string, error) {
	password = Normalize(password)
	if err := CheckPassword(password, username, displayName); err != nil {
		return "", err
	}
	var prev, cur *string
	if err := s.DB.QueryRow(ctx, `SELECT previous_password_hash, password_hash FROM local_users WHERE id = $1`, userID).Scan(&prev, &cur); err != nil {
		return "", err
	}
	for _, h := range []*string{cur, prev} {
		if h == nil {
			continue
		}
		same, _, err := s.Hasher.Verify(ctx, password, *h)
		if errors.Is(err, ErrBusy) {
			return "", err
		}
		if same {
			return "", &PolicyError{"Choose a password you have not used before."}
		}
	}
	return s.Hasher.Hash(ctx, password)
}

// TOTPEnrollment is what the setup page shows to enroll an authenticator:
// the key typed in, the otpauth URI and its QR code as a PNG data URL.
type TOTPEnrollment struct {
	Key   string `json:"key"`
	URI   string `json:"uri"`
	QRPNG string `json:"qr_png"`
}

// SetupTOTP makes a new authenticator secret for the claimed link (sealed
// in the link's row until a code confirms it) and returns it, once.
func (s *Service) SetupTOTP(ctx context.Context, claim string) (TOTPEnrollment, error) {
	st, err := s.SetupState(ctx, claim)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	if !st.NeedsTOTP || st.TOTPConfirmed || (st.NeedsPassword && !st.PasswordSet) {
		return TOTPEnrollment{}, ErrState
	}
	secret := NewTOTPSecret()
	defer secrets.Zero(secret)
	sealed, err := s.Envelope.Seal(ctx, secret, setupAAD(st.tokenHMAC))
	if err != nil {
		return TOTPEnrollment{}, err
	}
	if _, err := s.DB.Exec(ctx, `UPDATE local_setup_tokens SET totp_secret = $2, totp_dek = $3, totp_kek_version = $4 WHERE token_hmac = $1`,
		st.tokenHMAC, sealed.Ciphertext, sealed.WrappedDEK, sealed.KEKVersion); err != nil {
		return TOTPEnrollment{}, err
	}
	uri := TOTPURI(secret, "Olympos", st.Username+"@"+hostOf(s.Cfg.PublicURL))
	img, err := qrPNG(uri)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	return TOTPEnrollment{Key: TOTPKey(secret), URI: uri, QRPNG: "data:image/png;base64," + base64.StdEncoding.EncodeToString(img)}, nil
}

// qrScale is the pixels per QR module: a 49-module code (an otpauth URI)
// is 342 px with its quiet zone, sharp when the page shows it at 200 px.
const qrScale = 6

// qrPNG is the QR code of uri as a PNG, scaled and with the 4-module quiet
// zone. It uses the library's own encoder: its Image's Bounds are scaled but
// its At is not, so encoding Image drew the code at 1 px per module in the
// corner of an otherwise white image, too small to scan.
func qrPNG(uri string) ([]byte, error) {
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return nil, err
	}
	code.Scale = qrScale
	return code.PNG(), nil
}

func setupAAD(tokenHMAC string) []byte { return []byte("local_setup_tokens:" + tokenHMAC) }

func hostOf(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.IndexAny(u, "/:"); i >= 0 {
		u = u[:i]
	}
	return u
}

// ConfirmTOTP checks a code against the enrolled secret, moves the secret to
// the user, and returns 10 new recovery codes (shown once; earlier codes
// are voided).
func (s *Service) ConfirmTOTP(ctx context.Context, claim, code string) ([]string, error) {
	st, err := s.SetupState(ctx, claim)
	if err != nil {
		return nil, err
	}
	if !st.NeedsTOTP || st.TOTPConfirmed || len(st.pendingSec.Ciphertext) == 0 {
		return nil, ErrState
	}
	plain, err := s.Envelope.Open(ctx, st.pendingSec, setupAAD(st.tokenHMAC))
	if err != nil {
		return nil, err
	}
	defer secrets.Zero(plain)
	step, ok := VerifyTOTP(plain, code, -1, s.Now())
	if !ok {
		return nil, ErrCodeInvalid
	}
	sealed, err := s.Envelope.Seal(ctx, plain, totpAAD(st.userID))
	if err != nil {
		return nil, err
	}
	var codes []string
	err = store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE local_users SET totp_secret = $2, totp_dek = $3, totp_kek_version = $4, totp_last_step = $5,
			totp_enrolled_at = now() WHERE id = $1`, st.userID, sealed.Ciphertext, sealed.WrappedDEK, sealed.KEKVersion, step); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE local_setup_tokens SET totp_secret = NULL, totp_dek = NULL, totp_kek_version = '',
			totp_confirmed = true WHERE token_hmac = $1`, st.tokenHMAC); err != nil {
			return err
		}
		codes, err = replaceRecoveryCodes(ctx, tx, s.HMAC, st.userID)
		return err
	})
	return codes, err
}

// SetupRecoveryCodes replaces the recovery codes of a claimed link whose
// authenticator is confirmed: for a page reloaded before the codes were
// saved.
func (s *Service) SetupRecoveryCodes(ctx context.Context, claim string) ([]string, error) {
	st, err := s.SetupState(ctx, claim)
	if err != nil {
		return nil, err
	}
	if !st.TOTPConfirmed {
		return nil, ErrState
	}
	var codes []string
	err = store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		codes, err = replaceRecoveryCodes(ctx, tx, s.HMAC, st.userID)
		return err
	})
	return codes, err
}

func replaceRecoveryCodes(ctx context.Context, tx pgx.Tx, fp *secrets.Fingerprinter, userID uuid.UUID) ([]string, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM local_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return nil, err
	}
	codes := NewRecoveryCodes(RecoveryCodes)
	for _, c := range codes {
		if _, err := tx.Exec(ctx, `INSERT INTO local_recovery_codes (user_id, code_hmac) VALUES ($1, $2)`, userID, recoveryHMAC(fp, c)); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

// FinishSetup completes a claimed link once its steps are done and the
// person confirmed they saved the recovery codes: an invited user becomes
// active (spec §3.3).
func (s *Service) FinishSetup(ctx context.Context, claim string) error {
	st, err := s.SetupState(ctx, claim)
	if err != nil {
		return err
	}
	if !st.done() {
		return ErrState
	}
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error { return s.finish(ctx, tx, st) })
}

func (s *Service) finish(ctx context.Context, tx pgx.Tx, st Setup) error {
	if _, err := tx.Exec(ctx, `UPDATE local_setup_tokens SET used_at = now() WHERE token_hmac = $1`, st.tokenHMAC); err != nil {
		return err
	}
	if st.Purpose == "invite" {
		if _, err := tx.Exec(ctx, `UPDATE local_users SET status = 'active', activated_at = now() WHERE id = $1 AND status = 'invited'`, st.userID); err != nil {
			return err
		}
	}
	pid := st.principal
	return activity.Record(ctx, tx, activity.Entry{ActorID: &pid, Action: "user.setup_completed", ObjectType: "local_user",
		ObjectID: st.userID.String(), Details: map[string]any{"username": st.Username, "purpose": st.Purpose}})
}
