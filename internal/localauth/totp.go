package localauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP per RFC 6238 (spec §3.2): HMAC-SHA1, 6 digits, 30 s steps, ±1 step.
const (
	totpPeriod  = 30
	totpDigits  = 6
	totpSkew    = 1
	totpSecretN = 20
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns 20 random bytes.
func NewTOTPSecret() []byte {
	b := make([]byte, totpSecretN)
	_, _ = rand.Read(b)
	return b
}

// TOTPKey is the secret as authenticator apps take it typed in: base32 in
// groups of four.
func TOTPKey(secret []byte) string {
	s := b32.EncodeToString(secret)
	var parts []string
	for len(s) > 4 {
		parts, s = append(parts, s[:4]), s[4:]
	}
	return strings.Join(append(parts, s), " ")
}

// TOTPURI is the otpauth:// URI the QR code holds.
func TOTPURI(secret []byte, issuer, account string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{"secret": {b32.EncodeToString(secret)}, "issuer": {issuer}, "algorithm": {"SHA1"},
		"digits": {fmt.Sprint(totpDigits)}, "period": {fmt.Sprint(totpPeriod)}}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPStep is the time step of t.
func TOTPStep(t time.Time) int64 { return t.Unix() / totpPeriod }

func totpAt(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// VerifyTOTP checks code against the steps around now. A code of lastStep
// or earlier is refused (replay protection, spec §3.2): the caller stores
// the returned step as the new last step. lastStep is -1 when no code was
// ever accepted.
func VerifyTOTP(secret []byte, code string, lastStep int64, now time.Time) (step int64, ok bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	cur := TOTPStep(now)
	found := int64(-1)
	for s := cur - totpSkew; s <= cur+totpSkew; s++ {
		// Every candidate is compared, so the time does not tell which
		// step matched.
		if subtle.ConstantTimeCompare([]byte(totpAt(secret, s)), []byte(code)) == 1 && found < 0 {
			found = s
		}
	}
	if found < 0 || found <= lastStep {
		return 0, false
	}
	return found, true
}

// TOTPCodeForTest is the code of a base32 key (as TOTPKey prints it) at t,
// what an authenticator app shows. For tests and the lab.
func TOTPCodeForTest(key string, t time.Time) string {
	secret, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(key, " ", "")))
	if err != nil {
		return ""
	}
	return totpAt(secret, TOTPStep(t))
}
