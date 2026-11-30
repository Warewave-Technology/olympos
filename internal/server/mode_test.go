//go:build dev

package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/server"
)

func status(t *testing.T, e *apitest.Env, method, path string) int {
	t.Helper()
	req, _ := http.NewRequest(method, e.Srv.URL+path, nil)
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Mode exclusivity (local-auth §1, §10): in local mode the OIDC routes and
// the dev login (an Entra emulation) do not exist; in entra mode they do.
func TestModeExclusiveRoutes(t *testing.T) {
	local := apitest.New(t, apitest.Options{Mode: config.AuthLocal})
	for _, p := range []string{"/auth/login", "/auth/callback?state=x", "/auth/dev-login?oid=00000000-0000-0000-0000-000000000001"} {
		if code := status(t, local, "GET", p); code != http.StatusNotFound {
			t.Errorf("local mode: GET %s = %d, want 404", p, code)
		}
	}
	entra := apitest.New(t, apitest.Options{})
	for _, p := range []string{"/auth/login", "/auth/callback?state=x"} {
		if code := status(t, entra, "GET", p); code != http.StatusFound {
			t.Errorf("entra mode: GET %s = %d, want a redirect", p, code)
		}
	}
	var m struct {
		Mode string `json:"mode"`
	}
	for _, c := range []struct {
		e    *apitest.Env
		want string
	}{{local, "local"}, {entra, "entra"}} {
		resp, err := http.Get(c.e.Srv.URL + "/auth/mode")
		if err != nil {
			t.Fatal(err)
		}
		if err := decodeJSON(resp, &m); err != nil || m.Mode != c.want {
			t.Fatalf("/auth/mode: %+v %v, want %s", m, err, c.want)
		}
	}
}

// Grants of the other sign-in mode's issuer never authorize: a seeded Entra
// admin with a live session is refused in local mode, its grant is listed
// as inactive, and it does not count as the last admin (local-auth
// decision 10).
func TestForeignIssuerGrantsDoNotAuthorize(t *testing.T) {
	e := apitest.New(t, apitest.Options{Mode: config.AuthLocal})
	entraAdmin := e.Principal("old-admin", "Member", "admin")
	if code := e.Session(entraAdmin).Do("GET", "/api/v1/me", nil, nil); code != http.StatusForbidden {
		t.Fatalf("Entra admin in local mode: /me = %d, want 403", code)
	}
	admin := e.Session(e.LocalPrincipal("yigit", "admin"))
	var me struct {
		AuthMode  string          `json:"auth_mode"`
		Principal authz.Principal `json:"principal"`
	}
	if code := admin.Do("GET", "/api/v1/me", nil, &me); code != http.StatusOK || me.AuthMode != "local" || me.Principal.Issuer != "local" {
		t.Fatalf("local admin /me: %d %+v", code, me)
	}
	var list struct {
		Items []authz.GrantRow `json:"items"`
	}
	if code := admin.Do("GET", "/api/v1/grants", nil, &list); code != http.StatusOK || len(list.Items) != 2 {
		t.Fatalf("grants: %d %+v", code, list)
	}
	var localGrant, foreignGrant string
	for _, g := range list.Items {
		switch g.Principal.ID {
		case entraAdmin.ID:
			foreignGrant = g.ID.String()
			if !g.Inactive {
				t.Error("the Entra admin's grant must be inactive in local mode")
			}
		default:
			localGrant = g.ID.String()
			if g.Inactive {
				t.Error("the local admin's grant is active")
			}
		}
	}
	// The local admin is the last admin of this mode, whatever the inactive
	// Entra grant says; the inactive grant itself can be revoked.
	if code := admin.Do("DELETE", "/api/v1/grants/"+localGrant, nil, nil); code != http.StatusConflict {
		t.Fatalf("revoking the last local admin: %d, want 409", code)
	}
	if code := admin.Do("DELETE", "/api/v1/grants/"+foreignGrant, nil, nil); code != http.StatusNoContent {
		t.Fatalf("revoking the inactive Entra grant: %d", code)
	}

	// And the other way round: in entra mode a local admin is refused.
	ent := apitest.New(t, apitest.Options{})
	if code := ent.Session(ent.LocalPrincipal("can", "admin")).Do("GET", "/api/v1/me", nil, nil); code != http.StatusForbidden {
		t.Fatalf("local admin in entra mode: /me = %d, want 403", code)
	}
	if code := ent.Login(ent.Principal("ada", "Member", "viewer")).Do("GET", "/api/v1/me", nil, nil); code != http.StatusOK {
		t.Fatalf("Entra viewer in entra mode: %d", code)
	}
}

// In local mode a grant names a local user's principal; an Entra object ID
// or an Entra principal is refused.
func TestLocalModeGrantsNameLocalPrincipals(t *testing.T) {
	e := apitest.New(t, apitest.Options{Mode: config.AuthLocal})
	admin := e.Session(e.LocalPrincipal("yigit", "admin"))
	selin := e.LocalPrincipal("selin")
	if code := admin.Do("POST", "/api/v1/grants", map[string]any{"principal_id": selin.ID, "roles": []string{"vault-maker"}, "scope": "all"}, nil); code != http.StatusCreated {
		t.Fatalf("grant to a local user: %d", code)
	}
	foreign := e.Principal("ada", "Member")
	for _, body := range []map[string]any{
		{"principal_id": foreign.ID, "roles": []string{"viewer"}},
		{"object_id": foreign.ObjectID, "roles": []string{"viewer"}},
	} {
		if code := admin.Do("POST", "/api/v1/grants", body, nil); code != http.StatusUnprocessableEntity && code != http.StatusBadRequest {
			t.Fatalf("grant %v in local mode: %d, want a field error", body, code)
		}
	}
}

func decodeJSON(resp *http.Response, out any) error {
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

// noGraph is a directory whose Graph permission is missing.
type noGraph struct{}

func (noGraph) Search(context.Context, string) ([]server.DirectoryUser, error) {
	return nil, server.ErrDirectoryUnavailable
}
func (noGraph) Get(context.Context, string) (server.DirectoryUser, error) {
	return server.DirectoryUser{}, server.ErrDirectoryUnavailable
}

// Without the Graph permission (local-auth decision 12) people search says
// the directory is unavailable, /me tells the SPA to take a typed object ID,
// and a grant by object ID still works; names come with the first sign-in.
func TestEntraWithoutGraph(t *testing.T) {
	e := apitest.New(t, apitest.Options{Directory: noGraph{}})
	admin := e.Login(e.Principal("admin", "Member", "admin"))
	var search struct {
		Items       []server.DirectoryUser `json:"items"`
		Unavailable bool                   `json:"directory_unavailable"`
	}
	if code := admin.Do("GET", "/api/v1/principals/search?q=ada", nil, &search); code != http.StatusOK || !search.Unavailable || len(search.Items) != 0 {
		t.Fatalf("search without Graph: %d %+v", code, search)
	}
	var me struct {
		Unavailable bool `json:"directory_unavailable"`
	}
	if admin.Do("GET", "/api/v1/me", nil, &me); !me.Unavailable {
		t.Fatal("/me must say the directory is unavailable")
	}
	oid := "4d1c2a9e-0000-4000-8000-00000000abcd"
	if code := admin.Do("POST", "/api/v1/grants", map[string]any{"object_id": strings.ToUpper(oid), "roles": []string{"vault-maker"}, "scope": "all"}, nil); code != http.StatusCreated {
		t.Fatalf("grant by typed object ID: %d", code)
	}
	var issuer, subject, name string
	if err := e.DB.QueryRow(context.Background(), `SELECT issuer, subject, display_name_snapshot FROM principals WHERE object_id = $1`, oid).Scan(&issuer, &subject, &name); err != nil {
		t.Fatal(err)
	}
	if issuer != authz.EntraIssuer(apitest.TenantID) || subject != oid || name != "" {
		t.Fatalf("typed principal: %s %s %q", issuer, subject, name)
	}
}

// Review v0.5 #8: without Graph a grant by typed object ID carries no user
// type. If the person signs in as a guest, the admin grant gives them no
// admin, and it does not count as the admin that remains.
func TestGuestAdminWithoutGraph(t *testing.T) {
	e := apitest.New(t, apitest.Options{Directory: noGraph{}})
	ap := e.Principal("admin", "Member", "admin")
	admin := e.Login(ap)
	oid := "4d1c2a9e-0000-4000-8000-00000000beef"
	if code := admin.Do("POST", "/api/v1/grants", map[string]any{"object_id": oid, "roles": []string{"admin"}, "scope": "all"}, nil); code != http.StatusCreated {
		t.Fatalf("grant by typed object ID: %d", code)
	}
	// What the callback does at the guest's first sign-in.
	guest, err := authz.UpsertPrincipal(context.Background(), e.DB, authz.Principal{TenantID: apitest.TenantID, ObjectID: oid,
		UPN: "eve_fabrikam.com#EXT#@contoso.onmicrosoft.com", DisplayName: "Eve", UserType: "Guest", AccountEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	g := e.Login(guest)
	if code := g.Do("POST", "/api/v1/grants", map[string]any{"object_id": "4d1c2a9e-0000-4000-8000-00000000cafe", "roles": []string{"admin"}, "scope": "all"}, nil); code != http.StatusForbidden {
		t.Fatalf("the guest grants admin: %d, want 403", code)
	}
	if code := g.Do("GET", "/api/v1/me", nil, nil); code != http.StatusOK {
		t.Fatalf("the guest keeps read: %d", code)
	}
	var id string
	if err := e.DB.QueryRow(context.Background(), `SELECT id FROM grants WHERE principal_id = $1 AND role = 'admin'`, ap.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if code := admin.Do("DELETE", "/api/v1/grants/"+id, nil, nil); code != http.StatusConflict {
		t.Fatalf("revoking the last member admin while a guest holds admin: %d, want 409", code)
	}
}
