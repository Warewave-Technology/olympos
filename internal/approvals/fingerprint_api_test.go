//go:build dev

package approvals_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/approvals"
)

// docs/security-review-v0.8.md, finding 1: the fingerprint of a change item
// is bound to the vault, mount, path and key; rows stored before v0.8
// (fingerprint_version 1) still count in the reuse checks.

func passwordItem(value string) []map[string]any {
	return []map[string]any{{"mount": "secret/", "path": "app/db", "key": "PASSWORD", "op": "replace", "base_version": 3, "value": value}}
}

// assertNowhere fails when s is in a response, the logs or a table that
// keeps request data.
func (e *env) assertNowhere(s, what string) {
	e.T.Helper()
	for _, b := range e.bodies {
		if strings.Contains(b, s) {
			e.T.Fatalf("%s in an API response: %s", what, b)
		}
	}
	if strings.Contains(e.LogBuf.String(), s) {
		e.T.Fatalf("%s in the logs", what)
	}
	for _, tbl := range []string{"change_requests", "change_items", "change_events", "activity_log", "outbox"} {
		var n int
		if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM `+tbl+` t WHERE t::text LIKE '%' || $1 || '%'`, s).Scan(&n); err != nil {
			e.T.Fatal(err)
		}
		if n > 0 {
			e.T.Fatalf("%s stored in %s", what, tbl)
		}
	}
}

func TestFingerprintBoundToVaultPathAndKey(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	same := []map[string]any{
		{"mount": "secret/", "path": "app/db", "key": "PASSWORD", "op": "replace", "base_version": 3, "value": canaryA},
		{"mount": "secret/", "path": "app/db", "key": "API_KEY", "op": "create", "base_version": 3, "value": canaryA},
	}
	_, prod := e.preflight(maker, draft(e.prod, same, nil))
	_, dev := e.preflight(maker, draft(e.dev, same, nil))
	if len(prod.Items) != 2 || len(dev.Items) != 2 {
		t.Fatalf("items: %+v %+v", prod.Items, dev.Items)
	}
	want := e.HMAC.ChangeItemFingerprint(e.prod.String(), "secret/", "app/db", "PASSWORD", []byte(canaryA))
	if prod.Items[0].Fingerprint != want {
		t.Fatalf("PASSWORD on prod: %s, want %s", prod.Items[0].Fingerprint, want)
	}
	if prod.Items[0].Fingerprint == prod.Items[1].Fingerprint {
		t.Fatal("the same value on two keys gives the same fingerprint")
	}
	if prod.Items[0].Fingerprint == dev.Items[0].Fingerprint {
		t.Fatal("the same value on two vaults gives the same fingerprint")
	}

	// Submit stores the bound form, version 2.
	cr := e.open(maker, e.prod)
	var fp string
	var version int
	if err := e.DB.QueryRow(context.Background(), `SELECT hmac_fingerprint, fingerprint_version FROM change_items WHERE cr_id = $1 AND key = 'PASSWORD'`, cr.ID).
		Scan(&fp, &version); err != nil {
		t.Fatal(err)
	}
	if fp != want || version != 2 {
		t.Fatalf("stored %s version %d", fp, version)
	}
	e.assertNowhere(e.HMAC.Fingerprint([]byte(canaryA)), "the unbound fingerprint")
	e.assertNoCanary()
}

// legacy turns the PASSWORD item of an applied request into a row written
// before v0.8: the unbound fingerprint, version 1.
func (e *env) legacy(cr uuid.UUID, value string) {
	e.T.Helper()
	if _, err := e.DB.Exec(context.Background(), `UPDATE change_items SET hmac_fingerprint = $2, fingerprint_version = 1
		WHERE cr_id = $1 AND key = 'PASSWORD'`, cr, e.HMAC.Fingerprint([]byte(value))); err != nil {
		e.T.Fatal(err)
	}
}

func TestLegacyFingerprintReuse(t *testing.T) {
	e := newEnv(t)
	a := e.Login(e.Principal("ada", "Member", "vault-maker"))
	b := e.Login(e.Principal("ben", "Member", "vault-maker"))
	approver := e.Login(e.Principal("cid", "Member", "vault-approver"))

	// A wrote canaryA on PASSWORD before v0.8: v5.
	var first approvals.ChangeRequest
	if code := e.post(a, e.prod, passwordItem(canaryA), &first); code != http.StatusCreated {
		t.Fatalf("a opens: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	e.applier.next = 4
	if code := e.do(approver, "POST", "/api/v1/change-requests/"+first.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	e.legacy(first.ID, canaryA)
	old := e.HMAC.Fingerprint([]byte(canaryA))
	e.inspector.set("secret/", "app/db", 5)
	again := []map[string]any{{"mount": "secret/", "path": "app/db", "key": "PASSWORD", "op": "replace", "base_version": 5, "value": canaryA}}
	other := []map[string]any{{"mount": "secret/", "path": "app/db", "key": "PASSWORD", "op": "replace", "base_version": 5, "value": canaryB}}

	// The maker side: A's own legacy value is found, B learns nothing, and
	// another value is not a reuse.
	_, pf := e.preflight(a, draft(e.prod, again, nil))
	if !pf.Items[0].Reused || checkByID(t, pf, "reuse").OK {
		t.Fatalf("a's legacy value not found: %+v", pf.Items)
	}
	if pf.Items[0].Fingerprint != e.HMAC.ChangeItemFingerprint(e.prod.String(), "secret/", "app/db", "PASSWORD", []byte(canaryA)) {
		t.Fatalf("preflight shows %s", pf.Items[0].Fingerprint)
	}
	if _, pf := e.preflight(a, draft(e.prod, other, nil)); pf.Items[0].Reused {
		t.Fatal("another value is a reuse")
	}
	if _, pf := e.preflight(b, draft(e.prod, again, nil)); pf.Items[0].Reused {
		t.Fatal("b learns about a's legacy value")
	}
	var body map[string]any
	if code := e.do(a, "POST", "/api/v1/change-requests", draft(e.prod, again, map[string]any{"production_confirmed": true}), &body); code != http.StatusUnprocessableEntity ||
		body["code"] != "reuse_not_acknowledged" {
		t.Fatalf("create without acknowledgement: %d %v", code, body)
	}

	// The approver side: B submits A's legacy value; the approver is told.
	var cr approvals.ChangeRequest
	if code := e.post(b, e.prod, again, &cr); code != http.StatusCreated {
		t.Fatalf("b opens: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	var view approvals.ChangeRequest
	if code := e.do(approver, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, &view); code != http.StatusOK {
		t.Fatalf("approver get: %d", code)
	}
	if len(view.ReuseWarnings) != 1 || view.ReuseWarnings[0] != (approvals.ReuseWarning{Key: "PASSWORD", Version: 5}) {
		t.Fatalf("approver reuse warnings: %+v", view.ReuseWarnings)
	}
	// The matched legacy row now holds the bound form: the same value on
	// the same key, so the same fingerprint as the new item.
	var fp string
	var version int
	if err := e.DB.QueryRow(context.Background(), `SELECT hmac_fingerprint, fingerprint_version FROM change_items WHERE cr_id = $1 AND key = 'PASSWORD'`, first.ID).
		Scan(&fp, &version); err != nil {
		t.Fatal(err)
	}
	if version != 2 || fp != e.HMAC.ChangeItemFingerprint(e.prod.String(), "secret/", "app/db", "PASSWORD", []byte(canaryA)) {
		t.Fatalf("legacy row: %s version %d", fp, version)
	}
	e.assertNowhere(old, "the unbound fingerprint")
	e.assertNoCanary()
}

// A legacy value that does not match keeps its row as it was.
func TestLegacyFingerprintKeptWhenNoMatch(t *testing.T) {
	e := newEnv(t)
	a := e.Login(e.Principal("ada", "Member", "vault-maker"))
	approver := e.Login(e.Principal("cid", "Member", "vault-approver"))
	var first approvals.ChangeRequest
	if code := e.post(a, e.prod, passwordItem(canaryA), &first); code != http.StatusCreated {
		t.Fatalf("a opens: %d", code)
	}
	e.applier.next = 4
	if code := e.do(approver, "POST", "/api/v1/change-requests/"+first.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	e.legacy(first.ID, canaryA)
	e.inspector.set("secret/", "app/db", 5)
	var cr approvals.ChangeRequest
	if code := e.post(a, e.prod, []map[string]any{{"mount": "secret/", "path": "app/db", "key": "PASSWORD", "op": "replace", "base_version": 5, "value": canaryB}}, &cr); code != http.StatusCreated {
		t.Fatalf("a opens again: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	var fp string
	var version int
	if err := e.DB.QueryRow(context.Background(), `SELECT hmac_fingerprint, fingerprint_version FROM change_items WHERE cr_id = $1 AND key = 'PASSWORD'`, first.ID).
		Scan(&fp, &version); err != nil {
		t.Fatal(err)
	}
	if version != 1 || fp != e.HMAC.Fingerprint([]byte(canaryA)) {
		t.Fatalf("legacy row changed: version %d", version)
	}
	var view approvals.ChangeRequest
	if code := e.do(approver, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, &view); code != http.StatusOK || len(view.ReuseWarnings) != 0 {
		t.Fatalf("approver get: %d %+v", code, view.ReuseWarnings)
	}
}

// Submit gives the bound form only to version-1 rows of the same vault,
// mount, path and key: the same value applied on another key, path or vault
// stays version 1.
func TestLegacyUpgradeOnlySameKey(t *testing.T) {
	e := newEnv(t)
	a := e.Login(e.Principal("ada", "Member", "vault-maker"))
	approver := e.Login(e.Principal("cid", "Member", "vault-approver"))
	apply := func(vault uuid.UUID, path, key string) uuid.UUID {
		t.Helper()
		var cr approvals.ChangeRequest
		items := []map[string]any{{"mount": "secret/", "path": path, "key": key, "op": "create", "base_version": 3, "value": canaryA}}
		if code := e.post(a, vault, items, &cr); code != http.StatusCreated {
			t.Fatalf("open %s %s: %d %s", path, key, code, e.bodies[len(e.bodies)-1])
		}
		var done approvals.ChangeRequest
		if code := e.do(approver, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, &done); code != http.StatusOK ||
			done.Status != approvals.StatusApplied {
			t.Fatalf("approve %s %s: %d %s", path, key, code, done.Status)
		}
		return cr.ID
	}
	same := apply(e.prod, "app/db", "PASSWORD")
	others := map[string]uuid.UUID{
		"another key":   apply(e.prod, "app/db", "API_KEY"),
		"another path":  apply(e.prod, "app/other", "PASSWORD"),
		"another vault": apply(e.dev, "app/db", "PASSWORD"),
	}
	// Every applied row holds canaryA: make them all rows written before v0.8.
	if _, err := e.DB.Exec(context.Background(), `UPDATE change_items SET hmac_fingerprint = $1, fingerprint_version = 1`,
		e.HMAC.Fingerprint([]byte(canaryA))); err != nil {
		t.Fatal(err)
	}
	var cr approvals.ChangeRequest
	if code := e.do(a, "POST", "/api/v1/change-requests", draft(e.prod, passwordItem(canaryA),
		map[string]any{"production_confirmed": true, "reuse_acknowledged": true}), &cr); code != http.StatusCreated {
		t.Fatalf("submit: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	version := func(id uuid.UUID) int {
		t.Helper()
		var v int
		if err := e.DB.QueryRow(context.Background(), `SELECT fingerprint_version FROM change_items WHERE cr_id = $1`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := version(same); v != 2 {
		t.Fatalf("the same key's row: version %d", v)
	}
	for name, id := range others {
		if v := version(id); v != 1 {
			t.Errorf("%s: version %d", name, v)
		}
	}
	e.assertNoCanary()
}
