package azure

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testTenant = "11111111-2222-4333-8444-555555555555"
	testClient = "6c1e0000-1111-4222-8333-444444449a02"
	serverMI   = "99999999-8888-4777-8666-555555555555"
)

func testPEM(t *testing.T, encryptKey bool) []byte { return testPEMKey(t, encryptKey, false) }

func testPEMKey(t *testing.T, encryptKey, ec bool) []byte {
	t.Helper()
	var key crypto.Signer
	var err error
	if ec {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "olympos-clouds"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: kb}
	if encryptKey {
		//nolint:staticcheck // an encrypted PEM is what must be refused
		block, err = x509.EncryptPEMBlock(rand.Reader, "PRIVATE KEY", kb, []byte("pw"), x509.PEMCipherAES256)
		if err != nil {
			t.Fatal(err)
		}
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(block)...)
}

func TestValidate(t *testing.T) {
	root := t.TempDir() + "/"
	old := tokenFileRoot
	tokenFileRoot = root
	t.Cleanup(func() { tokenFileRoot = old })
	server := []string{serverMI, ""}
	good := testPEM(t, false)
	cases := []struct {
		name  string
		id    Identity
		field string // "" = valid
	}{
		{"managed identity", Identity{Kind: ManagedIdentity, TenantID: testTenant, ClientID: testClient}, ""},
		{"certificate", Identity{Kind: Certificate, TenantID: testTenant, ClientID: testClient, CertificatePEM: good}, ""},
		{"workload identity", Identity{Kind: WorkloadIdentity, TenantID: testTenant, ClientID: testClient, TokenFile: root + "azure/token"}, ""},
		{"the server's managed identity", Identity{Kind: ManagedIdentity, TenantID: testTenant, ClientID: serverMI}, "client_id"},
		{"the server's, upper case", Identity{Kind: Certificate, TenantID: testTenant, ClientID: strings.ToUpper(serverMI), CertificatePEM: good}, "client_id"},
		{"the server's, federated", Identity{Kind: WorkloadIdentity, TenantID: testTenant, ClientID: serverMI, TokenFile: root + "t"}, "client_id"},
		{"client secret is no kind", Identity{Kind: "client_secret", TenantID: testTenant, ClientID: testClient}, "kind"},
		{"no kind", Identity{TenantID: testTenant, ClientID: testClient}, "kind"},
		{"tenant not a GUID", Identity{Kind: ManagedIdentity, TenantID: "contoso.onmicrosoft.com", ClientID: testClient}, "tenant_id"},
		{"client not a GUID", Identity{Kind: ManagedIdentity, TenantID: testTenant, ClientID: "x"}, "client_id"},
		{"certificate without PEM", Identity{Kind: Certificate, TenantID: testTenant, ClientID: testClient}, "certificate_pem"},
		{"encrypted key", Identity{Kind: Certificate, TenantID: testTenant, ClientID: testClient, CertificatePEM: testPEM(t, true)}, "certificate_pem"},
		{"EC key", Identity{Kind: Certificate, TenantID: testTenant, ClientID: testClient, CertificatePEM: testPEMKey(t, false, true)}, "certificate_pem"},
		{"garbage PEM", Identity{Kind: Certificate, TenantID: testTenant, ClientID: testClient, CertificatePEM: []byte("x")}, "certificate_pem"},
		{"token file relative", Identity{Kind: WorkloadIdentity, TenantID: testTenant, ClientID: testClient, TokenFile: "token"}, "token_file"},
		{"token file outside", Identity{Kind: WorkloadIdentity, TenantID: testTenant, ClientID: testClient, TokenFile: "/etc/olympos/config.yaml"}, "token_file"},
		{"token file dot dot", Identity{Kind: WorkloadIdentity, TenantID: testTenant, ClientID: testClient, TokenFile: root + "../etc/passwd"}, "token_file"},
	}
	for _, c := range cases {
		f := c.id.Validate(server, false)
		if c.field == "" && len(f) != 0 || c.field != "" && f[c.field] == "" {
			t.Errorf("%s: %v", c.name, f)
		}
	}
	if f := (Identity{Kind: Certificate, TenantID: testTenant, ClientID: testClient}).Validate(server, true); len(f) != 0 {
		t.Errorf("sealed certificate kept: %v", f)
	}
}

func TestParseCertificate(t *testing.T) {
	info, _, _, err := ParseCertificate(testPEM(t, false))
	if err != nil || len(info.Thumbprint) != 40 || info.Thumbprint != strings.ToUpper(info.Thumbprint) || info.NotAfter.Before(time.Now()) {
		t.Fatalf("%+v %v", info, err)
	}
}

func TestReadTokenFile(t *testing.T) {
	dir := t.TempDir()
	old := tokenFileRoot
	tokenFileRoot = dir + "/"
	t.Cleanup(func() { tokenFileRoot = old })
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2EifQ.c2ln"
	if got, err := readTokenFile(write("token", jwt+"\n")); err != nil || got != jwt {
		t.Fatalf("%q %v", got, err)
	}
	secret := "password=hunter2"
	if _, err := readTokenFile(write("config", secret)); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("non-token: %v", err)
	}
	if _, err := readTokenFile(write("big", strings.Repeat("a", maxTokenFile+1))); err == nil {
		t.Fatal("over 16 KiB read")
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte(jwt), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokenFile(link); err == nil {
		t.Fatal("a symlink out of the root was read")
	}
}

// A certificate credential asks only the Entra authority, through the
// token transport, and the token's oid is read.
func TestCertificateCredentialTokenGoesToTheAuthorityOnly(t *testing.T) {
	var mu sync.Mutex
	var hosts []string
	tok := "eyJhbGciOiJub25lIn0." + b64(`{"oid":"5B0F1A2C-3D4E-4F50-8A6B-7C8D9E0F1A2B","tid":"`+testTenant+`"}`) + ".c2ln"
	inner := rt(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		hosts = append(hosts, r.URL.Host)
		mu.Unlock()
		body := `{"token_type":"Bearer","expires_in":3600,"ext_expires_in":3600,"access_token":"` + tok + `"}`
		if strings.Contains(r.URL.Path, "openid-configuration") {
			body = `{"token_endpoint":"https://login.microsoftonline.com/` + testTenant + `/oauth2/v2.0/token","authorization_endpoint":"https://login.microsoftonline.com/` + testTenant + `/oauth2/v2.0/authorize","issuer":"https://login.microsoftonline.com/` + testTenant + `/v2.0"}`
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Request: r,
			Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	id := Identity{Kind: Certificate, TenantID: testTenant, ClientID: testClient, CertificatePEM: testPEM(t, false)}
	cred, err := id.Credential(inner)
	if err != nil {
		t.Fatal(err)
	}
	c, err := TokenClaims(context.Background(), cred)
	if err != nil || c.OID != "5b0f1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b" || c.TID != testTenant {
		t.Fatalf("%+v %v", c, err)
	}
	for _, h := range hosts {
		if h != "login.microsoftonline.com" {
			t.Fatalf("token request to %s", h)
		}
	}
	if len(hosts) == 0 {
		t.Fatal("no token request")
	}
}

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func b64(s string) string {
	return strings.TrimRight(base64URL([]byte(s)), "=")
}
