package backup

import (
	"crypto/tls"
	"crypto/x509"
	"errors"

	"github.com/Warewave-Technology/olympos/internal/targettls"
)

// The kinds of a failed connection test (ConnectionTest.ErrorKind), so the
// UI says what to check: the CAs, the credential or the agent. Empty for
// any other failure.
const (
	ConnErrTLS     = "tls"
	ConnErrAuth    = "auth"
	ConnErrOffline = "offline"
)

// IsTLSError: err is a certificate the server does not trust (or no CA is
// trusted for targets at all), or a certificate for another name.
func IsTLSError(err error) bool {
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var hn x509.HostnameError
	var cv *tls.CertificateVerificationError
	return errors.Is(err, targettls.ErrNoRoots) || errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &hn) || errors.As(err, &cv)
}
