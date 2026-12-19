//go:build dev

package app

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/displays"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// TestDisplayCannotReachTheAPI (SPEC §23.8, docs/security-model.md ›
// Displays) walks EVERY /api/v1 route of the production module wiring with
// a display credential, as TestAuthzMatrix walks them with roles, and
// expects 403 from each: with a paired display's token in the cookie, as a
// bearer, and with the cookie next to an admin's session. A route added
// later is covered without a change here. The same token reads its own
// /display/api/v1/me, and a session alone does not.
func TestDisplayCannotReachTheAPI(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	h := wiredHandler(t, db)
	ts := httptest.NewServer(h)
	defer ts.Close()

	// An admin with a session, and a paired display.
	p, err := authz.UpsertPrincipal(ctx, db, authz.Principal{TenantID: matrixTenant, ObjectID: uuid.NewString(), UPN: "admin@contoso.com",
		DisplayName: "admin", UserType: "Member", AccountEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'admin', 'all')`, p.ID); err != nil {
		t.Fatal(err)
	}
	// The display's owner: an operator of the install's issuer (the
	// wired config's sign-in mode is local; the session above is the
	// matrix's Entra dev login).
	owner, err := authz.UpsertPrincipal(ctx, db, authz.Principal{Issuer: authz.IssuerLocal, Subject: uuid.NewString(), DisplayName: "owner",
		AccountEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'operator', 'all')`, owner.ID); err != nil {
		t.Fatal(err)
	}
	tok := displays.NewToken()
	if _, err := db.Exec(ctx, `INSERT INTO displays (name, playlist, rotation_seconds, scope, created_by, owner_id, token_hash,
		token_expires_at, paired_at, paired_by) VALUES ('NOC wall', '[{"dashboard":"war-room","range":"1h"}]', 30, 'all', $1, $1, $2,
		now() + interval '90 days', now(), $1)`, owner.ID, displays.Hash(tok)); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := admin.Get(ts.URL + "/auth/dev-login?oid=" + p.ObjectID)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	u, _ := url.Parse(ts.URL)
	var csrf string
	for _, c := range jar.Cookies(u) {
		if c.Name == "olympos_csrf" {
			csrf = c.Value
		}
	}

	var routes [][2]string
	if err := chi.Walk(h.(chi.Routes), func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if strings.HasPrefix(pattern, "/api/v1/") {
			routes = append(routes, [2]string{method, pattern})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(routes) < 60 {
		t.Fatalf("only %d routes walked", len(routes))
	}
	walked := map[string]bool{}
	for _, r := range routes {
		walked[r[0]+" "+r[1]] = true
	}
	for _, want := range []string{"GET /api/v1/me", "GET /api/v1/metrics/displays", "POST /api/v1/metrics/displays/{id}/pair",
		"GET /api/v1/metrics/dashboards/{id}/panels/{panel}", "POST /api/v1/metrics/explore/query"} {
		if !walked[want] {
			t.Fatalf("route %s not wired", want)
		}
	}

	ids := seedProd(t, db)
	call := func(c *http.Client, method, path string, set func(*http.Request)) (int, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		set(req)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	plain := &http.Client{CheckRedirect: admin.CheckRedirect}
	ways := []struct {
		name   string
		client *http.Client
		set    func(*http.Request)
	}{
		{"cookie", plain, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: server.DisplayCookie, Value: tok}) }},
		{"bearer", plain, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }},
		{"cookie and an admin's session", admin, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: server.DisplayCookie, Value: tok}) }},
		{"bearer and an admin's session", admin, func(r *http.Request) { r.Header.Set("Authorization", "bearer "+tok) }},
		{"a cookie that is not a token", admin, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: server.DisplayCookie, Value: "x"}) }},
	}
	for _, way := range ways {
		for _, r := range routes {
			path := fill(r[1], ids)
			if code, body := call(way.client, r[0], path, way.set); code != http.StatusForbidden || !strings.Contains(body, "display") {
				t.Errorf("%s %s with a display credential (%s): %d %s", r[0], path, way.name, code, body)
			}
		}
	}

	// Positive control: the token reads its own API, and the admin's
	// session without it does not, nor does the session reach /api/v1
	// refused for its own sake.
	if code, body := call(plain, "GET", "/display/api/v1/me", ways[0].set); code != 200 || !strings.Contains(body, "NOC wall") {
		t.Fatalf("display me: %d %s", code, body)
	}
	if code, _ := call(admin, "GET", "/display/api/v1/me", func(*http.Request) {}); code != http.StatusUnauthorized {
		t.Fatalf("display me with a session only: %d", code)
	}
	if code, _ := call(admin, "GET", "/api/v1/me", func(*http.Request) {}); code != 200 {
		t.Fatalf("admin me: %d", code)
	}
	// Unknown paths under /display/api are 404 JSON, never the SPA.
	if code, body := call(plain, "GET", "/display/api/v2/me", func(*http.Request) {}); code != 404 || strings.Contains(body, "spa") {
		t.Fatalf("display api v2: %d %s", code, body)
	}
}
