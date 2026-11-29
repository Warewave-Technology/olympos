//go:build dev

package apitest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/localauth"
)

// LocalAccount is a local user set up through its one-time link, with what
// it signs in with.
type LocalAccount struct {
	User     localauth.User
	Password string
	// Key is the authenticator key (base32, as typed into an app).
	Key           string
	RecoveryCodes []string
	Principal     authz.Principal
}

// Browser is an HTTP client with its own cookie jar that speaks the local
// sign-in endpoints (pre-session CSRF included).
type Browser struct {
	e    *Env
	HTTP *http.Client
	CSRF string
	// Header is added to every request.
	Header http.Header
}

// NewBrowser starts a browser and fetches the login page's CSRF token.
func (e *Env) NewBrowser() *Browser {
	e.T.Helper()
	jar, _ := cookiejar.New(nil)
	// Each browser has an address of its own, so tests do not share the
	// per-IP sign-in limit by accident.
	ip := fmt.Sprintf("10.%d.%d.%d", rand.IntN(256), rand.IntN(256), 1+rand.IntN(254))
	b := &Browser{e: e, HTTP: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Header: http.Header{"X-Forwarded-For": {ip}}}
	var st struct {
		CSRF string `json:"csrf_token"`
	}
	if code := b.Do("GET", "/auth/local/state", nil, &st); code != http.StatusOK {
		e.T.Fatalf("/auth/local/state: %d", code)
	}
	b.CSRF = st.CSRF
	return b
}

// Do sends a JSON request with the login CSRF header.
func (b *Browser) Do(method, path string, body, out any) int {
	b.e.T.Helper()
	c := &Client{e: b.e, HTTP: b.HTTP, CSRF: b.CSRF, Header: b.Header}
	return c.Do(method, path, body, out)
}

// Session turns the browser into a signed-in Client (after /auth/local/mfa).
func (b *Browser) Session() *Client {
	u, _ := url.Parse(b.e.Srv.URL)
	c := &Client{e: b.e, HTTP: b.HTTP}
	for _, ck := range b.HTTP.Jar.Cookies(u) {
		if ck.Name == "olympos_csrf" {
			c.CSRF = ck.Value
		}
	}
	return c
}

// LocalUser creates a local user (with the given grants), and sets it up
// through its link as the person would: password, authenticator, codes.
func (e *Env) LocalUser(username string, grants ...string) LocalAccount {
	e.T.Helper()
	u, link, err := e.Local.CreateUser(context.Background(), localauth.NewUser{Username: username, DisplayName: strings.ToUpper(username[:1]) + username[1:]},
		localauth.CLIActor("test"))
	if err != nil {
		e.T.Fatal(err)
	}
	p, err := authz.GetPrincipal(context.Background(), e.DB, u.PrincipalID)
	if err != nil {
		e.T.Fatal(err)
	}
	e.grant(p, grants)
	a := LocalAccount{User: u, Password: fmt.Sprintf("correct horse battery staple %d", rand.IntN(1_000_000)), Principal: p}
	a.Key, a.RecoveryCodes = e.CompleteSetup(link, a.Password)
	return a
}

// CompleteSetup runs a link's setup flow in a fresh browser. password is
// used when the link needs one. It returns the new authenticator key and
// recovery codes when the link enrolls an authenticator.
func (e *Env) CompleteSetup(link, password string) (key string, codes []string) {
	e.T.Helper()
	b := e.NewBrowser()
	token := link[strings.Index(link, "#k=")+3:]
	var st localauth.Setup
	if code := b.Do("POST", "/auth/local/setup/claim", map[string]string{"token": token}, &st); code != http.StatusOK {
		e.T.Fatalf("claim: %d", code)
	}
	if st.NeedsPassword {
		if code := b.Do("POST", "/auth/local/setup/password", map[string]string{"password": password}, nil); code != http.StatusOK {
			e.T.Fatalf("setup password: %d", code)
		}
	}
	if !st.NeedsTOTP {
		return "", nil
	}
	var en localauth.TOTPEnrollment
	if code := b.Do("POST", "/auth/local/setup/totp", nil, &en); code != http.StatusOK {
		e.T.Fatalf("setup totp: %d", code)
	}
	var out struct {
		Codes []string `json:"recovery_codes"`
	}
	if code := b.Do("POST", "/auth/local/setup/totp/confirm", map[string]string{"code": TOTPCode(en.Key, time.Now())}, &out); code != http.StatusOK {
		e.T.Fatalf("confirm totp: %d", code)
	}
	if code := b.Do("POST", "/auth/local/setup/finish", nil, nil); code != http.StatusOK {
		e.T.Fatalf("finish: %d", code)
	}
	return en.Key, out.Codes
}

// SignIn runs both sign-in steps with a TOTP code at, or a recovery code
// when recovery is set. It returns the browser and the second step's
// status (the first step must pass).
func (e *Env) SignIn(a LocalAccount, at time.Time, recovery string) (*Browser, int) {
	e.T.Helper()
	b := e.NewBrowser()
	if code := b.Do("POST", "/auth/local/password", map[string]string{"username": a.User.Username, "password": a.Password}, nil); code != http.StatusOK {
		e.T.Fatalf("password step for %s: %d", a.User.Username, code)
	}
	body := map[string]string{"code": TOTPCode(a.Key, at)}
	if recovery != "" {
		body = map[string]string{"recovery_code": recovery}
	}
	return b, b.Do("POST", "/auth/local/mfa", body, nil)
}

// LocalLogin signs a in and returns the session client. It uses the code
// of the next time step: setup accepted the current one, and a code is
// never accepted twice. A second sign-in in the same 30 s needs a recovery
// code (SignIn).
func (e *Env) LocalLogin(a LocalAccount) *Client {
	e.T.Helper()
	b, code := e.SignIn(a, time.Now().Add(30*time.Second), "")
	if code != http.StatusOK {
		e.T.Fatalf("mfa step for %s: %d", a.User.Username, code)
	}
	return b.Session()
}

// TOTPCode is the code of a base32 key (with or without spaces) at t.
func TOTPCode(key string, t time.Time) string { return localauth.TOTPCodeForTest(key, t) }
