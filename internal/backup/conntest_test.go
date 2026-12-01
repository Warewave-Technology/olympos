package backup

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/targettls"
)

// A failed connection test says it was TLS for an untrusted CA, no CA at
// all, an invalid certificate or another name, wrapped or not; not for
// anything else.
func TestIsTLSError(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"no CA trusted", fmt.Errorf("clickhouse: %w", targettls.ErrNoRoots), true},
		{"unknown authority", fmt.Errorf("connect: %w", x509.UnknownAuthorityError{}), true},
		{"expired", x509.CertificateInvalidError{Reason: x509.Expired}, true},
		{"other name", fmt.Errorf("x: %w", x509.HostnameError{Host: "pg.example"}), true},
		{"verification", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, true},
		{"refused", errors.New("dial tcp: connection refused"), false},
		{"password", errors.New("password authentication failed"), false},
	} {
		if got := IsTLSError(c.err); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
