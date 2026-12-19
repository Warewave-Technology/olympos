// Package azure is the Azure provider of Clouds (SPEC §22): the identity,
// the reads of subscriptions, role assignments and inventory, and the
// self-check. Every call goes through internal/clouds/azure/arm.
package azure

import (
	"context"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // the certificate thumbprint as Entra shows it, not a security check
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
)

// Kinds of identity (SPEC §22.2). There is no client secret kind.
const (
	ManagedIdentity  = "managed_identity"
	Certificate      = "certificate"
	WorkloadIdentity = "workload_identity"
)

// DefaultTokenFile is where the Azure workload identity webhook projects
// the service account token.
const DefaultTokenFile = "/var/run/secrets/azure/tokens/azure-identity-token"

// tokenFileRoot is the only directory a token file may be under (tests
// change it).
var tokenFileRoot = "/var/run/secrets/"

// maxTokenFile is the largest token file read.
const maxTokenFile = 16 << 10

// Identity is the Clouds identity as an admin configures it.
type Identity struct {
	Kind     string
	TenantID string
	ClientID string
	// CertificatePEM: the certificate and its unencrypted private key
	// (Certificate only), opened from its seal for the moment it is used.
	CertificatePEM []byte
	// TokenFile (WorkloadIdentity only).
	TokenFile string
}

var guidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsGUID reports whether s is a lower- or upper-case GUID.
func IsGUID(s string) bool { return guidRE.MatchString(strings.ToLower(s)) }

// Validate checks the identity, with serverClientIDs the client IDs of the
// server's own identities, which Clouds never uses. It returns errors by
// field (the API's field names). hasSealed says a certificate is already
// sealed, so the PEM may be left out.
func (i Identity) Validate(serverClientIDs []string, hasSealed bool) map[string]string {
	f := map[string]string{}
	if !IsGUID(i.TenantID) {
		f["tenant_id"] = "A tenant ID (a GUID)."
	}
	if !IsGUID(i.ClientID) {
		f["client_id"] = "A client ID (a GUID)."
	}
	for _, s := range serverClientIDs {
		if s != "" && strings.EqualFold(strings.TrimSpace(s), i.ClientID) {
			f["client_id"] = "This is the Olympos server's own identity. Clouds needs an identity of its own."
		}
	}
	switch i.Kind {
	case ManagedIdentity:
	case Certificate:
		if len(i.CertificatePEM) == 0 && !hasSealed {
			f["certificate_pem"] = "The certificate and its private key, in PEM."
		} else if len(i.CertificatePEM) > 0 {
			if _, _, _, err := ParseCertificate(i.CertificatePEM); err != nil {
				f["certificate_pem"] = err.Error()
			}
		}
	case WorkloadIdentity:
		if err := checkTokenPath(i.TokenFile); err != nil {
			f["token_file"] = err.Error()
		}
	default:
		f["kind"] = "managed_identity, certificate or workload_identity."
	}
	return f
}

// CertInfo is what is shown of a certificate.
type CertInfo struct {
	Thumbprint string // SHA-1, upper-case hex, as Entra shows it
	NotAfter   time.Time
}

// ParseCertificate reads a PEM with a certificate and an unencrypted
// private key.
func ParseCertificate(pemBytes []byte) (CertInfo, []byte, any, error) {
	certs, key, err := azidentity.ParseCertificates(pemBytes, nil)
	if err != nil || len(certs) == 0 || key == nil {
		return CertInfo{}, nil, nil, errors.New("A PEM with the certificate and its unencrypted private key.")
	}
	// Entra signs client assertions with RSA keys only.
	if _, ok := key.(*rsa.PrivateKey); !ok {
		return CertInfo{}, nil, nil, errors.New("The private key must be an RSA key.")
	}
	sum := sha1.Sum(certs[0].Raw) //nolint:gosec
	return CertInfo{Thumbprint: strings.ToUpper(hex.EncodeToString(sum[:])), NotAfter: certs[0].NotAfter}, certs[0].Raw, key, nil
}

// checkTokenPath: absolute, clean, under tokenFileRoot.
func checkTokenPath(p string) error {
	msg := errors.New("An absolute path under " + tokenFileRoot + ", such as " + DefaultTokenFile + ".")
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.Contains(p, "..") || !strings.HasPrefix(p, tokenFileRoot) {
		return msg
	}
	return nil
}

var jwtRE = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)

// readTokenFile reads a projected service account token. Its content is
// never put in an error or a log.
func readTokenFile(p string) (string, error) {
	if err := checkTokenPath(p); err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", errors.New("the token file cannot be read")
	}
	if !strings.HasPrefix(real, tokenFileRoot) && !strings.HasPrefix(real, evalRoot()) {
		return "", errors.New("the token file leads outside " + tokenFileRoot)
	}
	f, err := os.Open(real)
	if err != nil {
		return "", errors.New("the token file cannot be read")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil {
		return "", errors.New("the token file cannot be read")
	}
	if len(b) > maxTokenFile {
		return "", errors.New("the token file is over 16 KiB")
	}
	s := strings.TrimSpace(string(b))
	if !jwtRE.MatchString(s) {
		return "", errors.New("the token file does not hold a token")
	}
	return s, nil
}

func evalRoot() string {
	r, err := filepath.EvalSymlinks(tokenFileRoot)
	if err != nil {
		return tokenFileRoot
	}
	return strings.TrimSuffix(r, "/") + "/"
}

// Credential builds the token credential of the identity. tokenInner
// replaces the HTTP transport under the token guard (tests); nil is the
// package's own. Every credential asks the Entra authority or the managed
// identity endpoint only (arm.TokenTransport).
func (i Identity) Credential(tokenInner http.RoundTripper) (azcore.TokenCredential, error) {
	opts := azcore.ClientOptions{Transport: arm.TokenTransport(tokenInner)}
	switch i.Kind {
	case ManagedIdentity:
		return azidentity.NewManagedIdentityCredential(&azidentity.ManagedIdentityCredentialOptions{
			ClientOptions: opts, ID: azidentity.ClientID(i.ClientID)})
	case Certificate:
		certs, key, err := azidentity.ParseCertificates(i.CertificatePEM, nil)
		if err != nil {
			return nil, errors.New("the stored certificate does not parse")
		}
		return azidentity.NewClientCertificateCredential(i.TenantID, i.ClientID, certs, key,
			&azidentity.ClientCertificateCredentialOptions{ClientOptions: opts, DisableInstanceDiscovery: true})
	case WorkloadIdentity:
		path := i.TokenFile
		return azidentity.NewClientAssertionCredential(i.TenantID, i.ClientID,
			func(context.Context) (string, error) { return readTokenFile(path) },
			&azidentity.ClientAssertionCredentialOptions{ClientOptions: opts, DisableInstanceDiscovery: true})
	}
	return nil, fmt.Errorf("unknown identity kind %q", i.Kind)
}

// Claims are the token claims Clouds keeps: the identity's object ID and
// its tenant.
type Claims struct {
	OID string `json:"oid"`
	TID string `json:"tid"`
}

// TokenClaims asks cred for an ARM token and reads its oid and tid. The
// token itself is not kept.
func TokenClaims(ctx context.Context, cred azcore.TokenCredential) (Claims, error) {
	tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{arm.Scope}})
	if err != nil {
		return Claims{}, fmt.Errorf("token: %w", err)
	}
	parts := strings.Split(tok.Token, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("token: not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return Claims{}, errors.New("token: claims do not decode")
	}
	var c Claims
	if err := json.Unmarshal(b, &c); err != nil || !IsGUID(c.OID) {
		return Claims{}, errors.New("token: no object ID")
	}
	c.OID, c.TID = strings.ToLower(c.OID), strings.ToLower(c.TID)
	return c, nil
}
