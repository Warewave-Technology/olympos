//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/localauth"
)

// The file sorts after the other milestones and before mz_*: it switches the
// lab server to local mode and back, so it runs after TestM3 configured the
// lab Vault and before the tests that sign in with the dev login again.

var setupLinkRe = regexp.MustCompile(`https?://\S+/setup#k=([A-Za-z0-9_-]{43})`)

// localBrowser speaks the local sign-in endpoints like the SPA: the
// pre-session CSRF token, then the session cookies.
type localBrowser struct {
	t    *testing.T
	http *http.Client
	csrf string
}

func newLocalBrowser(t *testing.T) *localBrowser {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	b := &localBrowser{t: t, http: &http.Client{Jar: jar, Timeout: 60 * time.Second}}
	var st struct {
		CSRF string `json:"csrf_token"`
	}
	if code, raw := b.do("GET", "/auth/local/state", nil, &st); code != 200 {
		t.Fatalf("/auth/local/state: %d %s", code, raw)
	}
	b.csrf = st.CSRF
	return b
}

func (b *localBrowser) do(method, path string, body, out any) (int, string) {
	b.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, baseURL()+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", b.csrf)
	resp, err := b.http.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode < 300 && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			b.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return resp.StatusCode, string(raw)
}

func (b *localBrowser) must(method, path string, body, out any) {
	b.t.Helper()
	if code, raw := b.do(method, path, body, out); code != 200 {
		b.t.Fatalf("%s %s: %d %s", method, path, code, raw)
	}
}

// session turns the browser into an API client after the second step.
func (b *localBrowser) session() *client {
	u, _ := url.Parse(baseURL())
	c := &client{t: b.t, http: b.http}
	for _, ck := range b.http.Jar.Cookies(u) {
		if ck.Name == "olympos_csrf" {
			c.csrf = ck.Value
		}
	}
	if c.csrf == "" {
		b.t.Fatal("no session after the code step")
	}
	return c
}

// setUp completes a one-time link as its person would: a password, an
// authenticator, the recovery codes. It returns the authenticator key.
func setUp(t *testing.T, link, password string) string {
	t.Helper()
	m := setupLinkRe.FindStringSubmatch(link)
	if m == nil {
		t.Fatalf("no setup link in %q", link)
	}
	b := newLocalBrowser(t)
	b.must("POST", "/auth/local/setup/claim", map[string]string{"token": m[1]}, nil)
	b.must("POST", "/auth/local/setup/password", map[string]string{"password": password}, nil)
	var en localauth.TOTPEnrollment
	b.must("POST", "/auth/local/setup/totp", nil, &en)
	var codes struct {
		Codes []string `json:"recovery_codes"`
	}
	b.must("POST", "/auth/local/setup/totp/confirm", map[string]string{"code": localauth.TOTPCodeForTest(en.Key, time.Now())}, &codes)
	if len(codes.Codes) != 10 {
		t.Fatalf("%d recovery codes", len(codes.Codes))
	}
	b.must("POST", "/auth/local/setup/finish", nil, nil)
	// A used link is refused.
	if code, _ := newLocalBrowser(t).do("POST", "/auth/local/setup/claim", map[string]string{"token": m[1]}, nil); code != http.StatusGone {
		t.Fatalf("used link: %d, want 410", code)
	}
	return en.Key
}

// signIn runs both steps with the code of the next time step (setup used
// the current one; a code is never accepted twice).
func signIn(t *testing.T, username, password, key string) *client {
	t.Helper()
	b := newLocalBrowser(t)
	b.must("POST", "/auth/local/password", map[string]string{"username": username, "password": password}, nil)
	b.must("POST", "/auth/local/mfa", map[string]string{"code": localauth.TOTPCodeForTest(key, time.Now().Add(30*time.Second))}, nil)
	return b.session()
}

// setAuthMode switches the lab server's sign-in mode with Helm and waits
// until the new pod answers in that mode.
func setAuthMode(t *testing.T, mode string) {
	t.Helper()
	run(t, "helm", "upgrade", "olympos", "deploy/helm/olympos-server", "-n", "olympos", "--reuse-values",
		"--set", "olympos.auth.mode="+mode, "--wait", "--timeout", "5m")
	run(t, "kubectl", "-n", "olympos", "rollout", "status", "deploy/olympos", "--timeout=180s")
	eventually(t, 3*time.Minute, "server in "+mode+" mode", func() (bool, string) {
		r, err := http.Get(baseURL() + "/auth/mode")
		if err != nil {
			return false, err.Error()
		}
		defer r.Body.Close()
		var m struct {
			Mode string `json:"mode"`
		}
		_ = json.NewDecoder(r.Body).Decode(&m)
		return m.Mode == mode, m.Mode
	})
}

func serverCLI(t *testing.T, args ...string) string {
	t.Helper()
	return run(t, "kubectl", append([]string{"-n", "olympos", "exec", "deploy/olympos", "--", "/olympos-server"}, args...)...)
}

// TestM11LocalAccounts is spec §10's local-mode e2e (docs/design/local-auth.md):
// the server CLI creates an admin, the admin sets up through the link and
// signs in with both steps, invites a user who sets up too, grants them
// vault-maker, the user opens a change request on the lab Vault, and the
// admin approves it. Then the lab goes back to entra mode.
func TestM11LocalAccounts(t *testing.T) {
	if labClusterID == "" {
		t.Skip("needs TestM1EnrollInventoryDiscovery")
	}
	entraAdmin := login(t, devAdminOID, "Lab Admin")
	var vs struct {
		Items []struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
			Status   string `json:"status"`
			Target   struct {
				Service string `json:"service"`
			} `json:"target"`
		} `json:"items"`
	}
	entraAdmin.must("GET", "/vaults", nil, &vs, 200)
	vaultID := ""
	for _, v := range vs.Items {
		if v.Target.Service == "vault" && v.Provider == "hashicorp" && v.Status == "configured" {
			vaultID = v.ID
		}
	}
	if vaultID == "" {
		t.Skip("needs the lab Vault configured by TestM3VaultMakerChecker")
	}
	suffix := uuid.NewString()[:6]
	adminName, makerName := "e2e-admin-"+suffix, "e2e-maker-"+suffix
	adminPw, makerPw := "correct horse battery "+suffix+" staple", "purple orchid lantern "+suffix+" river"

	// 1. The first local admin from the CLI, while the lab is still in entra
	// mode; set-mode's dry run finds it and lists what stops authorizing.
	out := serverCLI(t, "user", "create", "--username", adminName, "--display-name", "E2E Local Admin", "--admin")
	adminLink := setupLinkRe.FindString(out)
	if adminLink == "" || !strings.Contains(out, "never emails") {
		t.Fatalf("user create:\n%s", out)
	}
	plan := serverCLI(t, "auth", "set-mode", "local")
	if !strings.Contains(plan, adminName+" (invited") || !strings.Contains(plan, "Stops authorizing") || !strings.Contains(plan, "Nothing changed") {
		t.Fatalf("set-mode dry run:\n%s", plan)
	}
	if out, err := runOK(t, "kubectl", "-n", "olympos", "exec", "deploy/olympos", "--", "/olympos-server", "auth", "set-mode", "local", "--yes"); err == nil ||
		!strings.Contains(out, "helm upgrade") {
		t.Fatalf("set-mode --yes on the chart's read-only config must say to use Helm: %v\n%s", err, out)
	}

	// 2. Local mode.
	setAuthMode(t, "local")
	t.Cleanup(func() { setAuthMode(t, "entra") })
	if r, err := http.Get(baseURL() + "/auth/dev-login?oid=" + devAdminOID); err != nil || r.StatusCode != http.StatusNotFound {
		t.Fatalf("the dev login in local mode: %v %v", err, r)
	}
	adminKey := setUp(t, adminLink, adminPw)
	admin := signIn(t, adminName, adminPw, adminKey)
	var me struct {
		AuthMode  string                  `json:"auth_mode"`
		Principal struct{ Issuer string } `json:"principal"`
	}
	admin.must("GET", "/me", nil, &me, 200)
	if me.AuthMode != "local" || me.Principal.Issuer != "local" {
		t.Fatalf("/me: %+v", me)
	}
	// The Entra grants stay, inactive.
	var grants struct {
		Items []struct {
			Inactive  bool                    `json:"inactive"`
			Principal struct{ Issuer string } `json:"principal"`
		} `json:"items"`
	}
	admin.must("GET", "/grants", nil, &grants, 200)
	inactive := 0
	for _, g := range grants.Items {
		if g.Principal.Issuer != "local" {
			if !g.Inactive {
				t.Fatalf("an Entra grant is active in local mode: %+v", g)
			}
			inactive++
		}
	}
	if inactive == 0 {
		t.Fatal("the lab's Entra grants must be listed as inactive")
	}

	// 3. The admin invites the maker, who sets up; the admin grants vault-maker.
	var created struct {
		User      localauth.User `json:"user"`
		SetupLink string         `json:"setup_link"`
	}
	admin.must("POST", "/users", map[string]any{"username": makerName, "display_name": "E2E Maker"}, &created, 201)
	makerKey := setUp(t, created.SetupLink, makerPw)
	admin.must("POST", "/grants", map[string]any{"principal_id": created.User.PrincipalID, "roles": []string{"vault-maker"}, "scope": "env=lab"}, nil, 201)
	maker := signIn(t, makerName, makerPw, makerKey)

	// 4. The maker opens a change request; the admin, another person, approves.
	root := vaultRootToken(t)
	path := "app/local-" + suffix
	vaultCLI(t, root, "kv", "put", "secret/"+path, "password=CANARY-local-old", "user=orders")
	// The mode switch restarted the server: wait for the lab agent to dial in
	// again before the vault index can refresh through its tunnel.
	eventually(t, 3*time.Minute, "lab agent reconnected", func() (bool, string) {
		var c struct {
			Status string `json:"status"`
		}
		admin.must("GET", "/clusters/"+labClusterID, nil, &c, 200)
		return c.Status == "online", c.Status
	})
	var sec struct {
		Keys           []string `json:"keys"`
		CurrentVersion int      `json:"current_version"`
	}
	last := time.Time{}
	eventually(t, 3*time.Minute, "secret indexed", func() (bool, string) {
		if time.Since(last) > 20*time.Second {
			admin.must("POST", "/vaults/"+vaultID+"/refresh", nil, nil, 202)
			last = time.Now()
		}
		code, raw := maker.do("GET", "/vaults/"+vaultID+"/secrets/"+path+"?mount=secret/", nil, &sec)
		return code == 200 && len(sec.Keys) == 2, raw
	})
	var cr struct {
		ID         string `json:"id"`
		Status     string `json:"status"`
		CanApprove bool   `json:"can_approve"`
	}
	maker.must("POST", "/change-requests", map[string]any{
		// env=lab is not production: the confirmation is harmless here.
		"vault_id": vaultID, "justification": "Rotate the orders password (local accounts e2e)", "production_confirmed": true,
		"items": []map[string]any{{"mount": "secret/", "path": path, "key": "password", "op": "replace", "value": "CANARY-local-new", "base_version": sec.CurrentVersion}},
	}, &cr, 201)
	if code, _ := maker.do("POST", "/change-requests/"+cr.ID+"/approve", map[string]any{"comment": "self"}, nil); code != 403 {
		t.Fatalf("the maker approves their own request: %d", code)
	}
	admin.must("POST", "/change-requests/"+cr.ID+"/approve", map[string]any{"comment": "LGTM (local)"}, &cr, 200)
	if cr.Status != "applied" {
		t.Fatalf("change request: %s", cr.Status)
	}
	if got := vaultCLI(t, root, "kv", "get", "-format=json", "secret/"+path); !strings.Contains(got, "CANARY-local-new") {
		t.Fatalf("vault after apply: %s", got)
	}

	// 5. The activity log names the method; no password, code or link in the logs.
	var acts struct {
		Items []struct {
			Action  string         `json:"action"`
			Details map[string]any `json:"details"`
		} `json:"items"`
	}
	admin.must("GET", "/activity?action=auth.login&limit=20", nil, &acts, 200)
	if len(acts.Items) < 2 || fmt.Sprint(acts.Items[0].Details["method"]) != "local · password + TOTP" {
		t.Fatalf("auth.login activity: %+v", acts.Items)
	}
	logs := run(t, "kubectl", "-n", "olympos", "logs", "deploy/olympos", "--tail=-1")
	for _, s := range []string{adminPw, makerPw, setupLinkRe.FindStringSubmatch(adminLink)[1], setupLinkRe.FindStringSubmatch(created.SetupLink)[1], "CANARY-local-new"} {
		if strings.Contains(logs, s) {
			t.Fatal("a password, setup token or secret value is in the server log")
		}
	}
}
