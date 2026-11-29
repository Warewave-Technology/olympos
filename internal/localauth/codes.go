package localauth

import (
	"crypto/rand"
	"encoding/base64"
	"strings"

	"github.com/Warewave-Technology/olympos/internal/secrets"
)

// Recovery codes (spec §3.2): 10 codes XXXX-XXXX of Crockford base32, 40
// bits each, stored as HMACs, single use.
const RecoveryCodes = 10

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewRecoveryCodes returns n fresh codes.
func NewRecoveryCodes(n int) []string {
	out := make([]string, n)
	for i := range out {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		var sb strings.Builder
		for j, x := range b {
			if j == 4 {
				sb.WriteByte('-')
			}
			sb.WriteByte(crockford[x&31])
		}
		out[i] = sb.String()
	}
	return out
}

// NormalizeRecoveryCode makes a typed code comparable: upper case, no
// spaces or dashes, and Crockford's look-alikes (O → 0, I and L → 1).
func NormalizeRecoveryCode(s string) string {
	r := strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1")
	return r.Replace(strings.ToUpper(strings.TrimSpace(s)))
}

// Lookup keys are full HMACs with the server key, each in its own domain so
// a value of one kind never matches another kind's row.
func recoveryHMAC(fp *secrets.Fingerprinter, code string) string {
	return fp.Sum("local-recovery", []byte(NormalizeRecoveryCode(code)))
}

func tokenHMAC(fp *secrets.Fingerprinter, token string) string {
	return fp.Sum("local-setup", []byte(token))
}

func cookieHMAC(fp *secrets.Fingerprinter, kind, cookie string) string {
	return fp.Sum("local-cookie-"+kind, []byte(cookie))
}

// NewToken returns 32 random bytes, base64url: setup links and the pending
// sign-in cookie.
func NewToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
