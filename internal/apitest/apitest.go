//go:build dev

// Package apitest spins up the HTTP API against a fresh database for
// integration tests, with helpers to sign in as principals with grants.
package apitest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	"github.com/Warewave-Technology/olympos/internal/inventory"
	"github.com/Warewave-Technology/olympos/internal/localauth"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// TenantID used by test principals.
const TenantID = "00000000-0000-0000-0000-0000000000aa"

// Env is a running API.
type Env struct {
	T        testing.TB
	DB       *store.DB
	Srv      *httptest.Server
	Gateway  *gateway.Gateway
	CA       *pki.CA
	KV       *secrets.LocalKeyVault
	Envelope *secrets.Envelope
	HMAC     *secrets.Fingerprinter
	Log      *slog.Logger
	LogBuf   *LogBuffer
	// Local is the local-accounts service (Mode local).
	Local *localauth.Service
}

// LogBuffer is a buffer that handlers may log into from their own
// goroutines while a test reads it.
type LogBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *LogBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *LogBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Options customize New.
type Options struct {
	// Modules builds extra API modules given the env (DB, gateway, ...).
	Modules func(e *Env) []server.Module
	// Directory overrides the principal directory (default: local DB).
	Directory server.Directory
	// Inventory adjusts the inventory API (dashboard, clusters) before it
	// is mounted.
	Inventory func(a *inventory.API)
	// Mode is the sign-in mode (default entra: Login uses the dev login,
	// which emulates Entra ID).
	Mode string
	// HashParams are local mode's argon2id parameters; default cheap ones,
	// so tests do not spend 64 MiB per sign-in.
	HashParams *localauth.Params
}

// New starts the API. Logs are captured in LogBuf (redacted) for canary checks.
func New(t testing.TB, opt Options) *Env {
	t.Helper()
	db := testutil.DB(t)
	buf := &LogBuffer{}
	log := slog.New(secrets.NewRedactingHandler(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	kv := &secrets.LocalKeyVault{Dir: t.TempDir()}
	fp, _ := secrets.NewFingerprinter(bytes.Repeat([]byte{42}, 32))
	e := &Env{T: t, DB: db, CA: pki.NewForTest(), KV: kv, Envelope: &secrets.Envelope{KV: kv}, HMAC: fp, Log: log, LogBuf: buf}
	e.Gateway = gateway.New(db, e.CA, log)
	dir := opt.Directory
	if dir == nil {
		dir = server.LocalDirectory{DB: db}
	}
	mode := opt.Mode
	if mode == "" {
		mode = config.AuthEntra
	}
	// Browsers send their address as X-Forwarded-For, like an ingress.
	s := &server.Server{DB: db, Log: log, Mode: mode, TenantID: TenantID, DevMode: true, InsecureCookies: true, Directory: dir, ProxyHops: 1,
		SPA: fstest.MapFS{"index.html": {Data: []byte("<html>spa</html>")}}}
	if mode == config.AuthLocal {
		params := localauth.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1}
		if opt.HashParams != nil {
			params = *opt.HashParams
		}
		h, err := localauth.NewHasher(params, 4, 0)
		if err != nil {
			t.Fatal(err)
		}
		e.Local = localauth.New(localauth.Service{DB: db, Log: log, Hasher: h, Envelope: e.Envelope, HMAC: fp,
			Cfg: localauth.Config{PublicURL: "https://olympos.test"}})
		s.Local = e.Local
	}
	inv := &inventory.API{DB: db, Log: log, Gateway: e.Gateway, CA: e.CA, GatewayURL: "gw.test:8443"}
	if opt.Inventory != nil {
		opt.Inventory(inv)
	}
	s.Modules = append(s.Modules, inv)
	if opt.Modules != nil {
		s.Modules = append(s.Modules, opt.Modules(e)...)
	}
	e.Srv = httptest.NewServer(s.Handler())
	t.Cleanup(e.Srv.Close)
	return e
}

// Principal creates a principal with the given grants ("role" or "role@scope").
func (e *Env) Principal(name string, userType string, grants ...string) authz.Principal {
	e.T.Helper()
	ctx := context.Background()
	p, err := authz.UpsertPrincipal(ctx, e.DB, authz.Principal{TenantID: TenantID, ObjectID: uuid.NewString(), UPN: name + "@contoso.com",
		DisplayName: name, UserType: userType, AccountEnabled: true})
	if err != nil {
		e.T.Fatal(err)
	}
	e.grant(p, grants)
	return p
}

func (e *Env) grant(p authz.Principal, grants []string) {
	e.T.Helper()
	ctx := context.Background()
	for _, g := range grants {
		role, scope := g, "all"
		for i := range g {
			if g[i] == '@' {
				role, scope = g[:i], g[i+1:]
			}
		}
		sc, err := authz.ParseScope(scope)
		if err != nil {
			e.T.Fatal(err)
		}
		if _, err := e.DB.Exec(ctx, `INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1,$2,$3)`, p.ID, role, sc.String()); err != nil {
			e.T.Fatal(err)
		}
	}
}

// LocalPrincipal creates a local user's principal (issuer local) with the
// given grants, like Principal.
func (e *Env) LocalPrincipal(name string, grants ...string) authz.Principal {
	e.T.Helper()
	p, err := authz.UpsertPrincipal(context.Background(), e.DB, authz.Principal{Issuer: authz.IssuerLocal, Subject: uuid.NewString(),
		UPN: name, DisplayName: name, AccountEnabled: true})
	if err != nil {
		e.T.Fatal(err)
	}
	e.grant(p, grants)
	return p
}

// Session signs p in without a login flow: it inserts a session row, as a
// completed sign-in of either mode would. For principals the configured
// mode cannot sign in (another issuer, local users before their flow).
func (e *Env) Session(p authz.Principal) *Client {
	e.T.Helper()
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	cookie, csrf := hex.EncodeToString(b), uuid.NewString()
	h := sha256.Sum256([]byte(cookie))
	if _, err := e.DB.Exec(context.Background(), `INSERT INTO sessions (id, principal_id, expires_at, csrf_token) VALUES ($1, $2, now() + interval '8 hours', $3)`,
		hex.EncodeToString(h[:]), p.ID, csrf); err != nil {
		e.T.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(e.Srv.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: "olympos_session", Value: cookie, Path: "/"}, {Name: "olympos_csrf", Value: csrf, Path: "/"}})
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{e: e, HTTP: hc, CSRF: csrf, P: p}
}

// Client is a signed-in browser session.
type Client struct {
	e    *Env
	HTTP *http.Client
	CSRF string
	P    authz.Principal
	// Header is added to every request (X-Forwarded-For, Origin).
	Header http.Header
}

// Login signs in via the dev login and returns a client with cookies + CSRF.
func (e *Env) Login(p authz.Principal) *Client {
	e.T.Helper()
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(e.Srv.URL + "/auth/dev-login?oid=" + url.QueryEscape(p.ObjectID))
	if err != nil {
		e.T.Fatal(err)
	}
	resp.Body.Close()
	c := &Client{e: e, HTTP: hc, P: p}
	u, _ := url.Parse(e.Srv.URL)
	for _, ck := range jar.Cookies(u) {
		if ck.Name == "olympos_csrf" {
			c.CSRF = ck.Value
		}
	}
	return c
}

// Do sends a JSON request and decodes the response into out (if non-nil).
func (c *Client) Do(method, path string, body, out any) int {
	c.e.T.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.e.Srv.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if c.CSRF != "" {
		req.Header.Set("X-CSRF-Token", c.CSRF)
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		c.e.T.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			c.e.T.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode
}

// Raw returns status and body.
func (c *Client) Raw(method, path string, body any) (int, string) {
	var m json.RawMessage
	code := c.Do(method, path, body, &m)
	return code, string(m)
}
