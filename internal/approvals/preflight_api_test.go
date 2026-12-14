//go:build dev

package approvals_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/approvals"
)

const preflightPath = "/api/v1/change-requests/preflight"

// draft is a create/preflight body on secret/app/db at base 3.
func draft(vault uuid.UUID, items []map[string]any, extra map[string]any) map[string]any {
	body := map[string]any{"vault_id": vault, "justification": "Rotate the database password (INC-42)", "items": items}
	for k, v := range extra {
		body[k] = v
	}
	return body
}

func twoKeys() []map[string]any {
	return []map[string]any{
		{"mount": "secret/", "path": "app/db", "key": "PASSWORD", "op": "replace", "base_version": 3, "value": canaryA},
		{"mount": "secret/", "path": "app/db", "key": "API_KEY", "op": "create", "base_version": 3, "value": canaryB},
	}
}

func (e *env) preflight(c *apitest.Client, body map[string]any) (int, approvals.Preflight) {
	e.T.Helper()
	var pf approvals.Preflight
	code, raw := c.Raw("POST", preflightPath, body)
	e.bodies = append(e.bodies, raw)
	if code == http.StatusOK {
		if err := json.Unmarshal([]byte(raw), &pf); err != nil {
			e.T.Fatalf("decode preflight %s: %v", raw, err)
		}
	}
	return code, pf
}

func checkByID(t *testing.T, pf approvals.Preflight, id string) approvals.Check {
	t.Helper()
	for _, c := range pf.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q missing: %+v", id, pf.Checks)
	return approvals.Check{}
}

func (e *env) count(table string) int {
	e.T.Helper()
	var n int
	if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		e.T.Fatal(err)
	}
	return n
}

func TestPreflightAllGreen(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	code, pf := e.preflight(maker, draft(e.prod, twoKeys(), nil))
	if code != http.StatusOK {
		t.Fatalf("preflight: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	if !pf.OK || pf.Environment.Label != "Production" || pf.ExpiresAt.IsZero() {
		t.Fatalf("preflight: %+v", pf)
	}
	ids := []string{}
	for _, c := range pf.Checks {
		ids = append(ids, c.ID)
		if !c.OK || c.Message == "" {
			t.Fatalf("check not OK: %+v", c)
		}
	}
	if strings.Join(ids, ",") != "base_version,open_request,eligible_approvers,reuse,expiry" {
		t.Fatalf("checks: %v", ids)
	}
	if c := checkByID(t, pf, "base_version"); c.CurrentVersion != 3 {
		t.Fatalf("base check: %+v", c)
	}
	if len(pf.EligibleApprovers) != 1 || pf.EligibleApprovers[0].Name != "standby" {
		t.Fatalf("eligible approvers: %+v", pf.EligibleApprovers)
	}
	if len(pf.Items) != 2 {
		t.Fatalf("items: %+v", pf.Items)
	}
	for _, it := range pf.Items {
		if !strings.HasPrefix(it.Fingerprint, "hm:") || it.Reused {
			t.Fatalf("item: %+v", it)
		}
	}
	if pf.Items[0].Fingerprint != e.HMAC.ChangeItemFingerprint(e.prod.String(), "secret/", "app/db", "PASSWORD", []byte(canaryA)) {
		t.Fatal("fingerprint of PASSWORD")
	}
	if n, m := e.count("change_requests"), e.count("change_items"); n != 0 || m != 0 {
		t.Fatalf("preflight stored %d requests, %d items", n, m)
	}
	e.assertNoCanary()
}

func TestPreflightBaseMoved(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver"))

	// Moved outside Olympos.
	e.inspector.set("secret/", "app/db", 4)
	_, pf := e.preflight(maker, draft(e.prod, twoKeys(), nil))
	c := checkByID(t, pf, "base_version")
	if pf.OK || c.OK || !c.Blocking || c.CurrentVersion != 4 || c.ChangedBy != "outside Olympos" ||
		c.Message != "Changed to v4 by outside Olympos, review your draft again" {
		t.Fatalf("base check: ok=%v %+v", pf.OK, c)
	}
	var body map[string]any
	if code := e.do(maker, "POST", "/api/v1/change-requests", draft(e.prod, twoKeys(), map[string]any{"production_confirmed": true}), &body); code != http.StatusConflict ||
		body["code"] != "base_version_moved" || body["current_version"] != float64(4) {
		t.Fatalf("create: %d %v", code, body)
	}
	if n := e.count("change_requests"); n != 0 {
		t.Fatalf("stored %d requests", n)
	}

	// The path is gone: still base_version_moved, at v0.
	e.inspector.set("secret/", "app/db", 0)
	_, pf = e.preflight(maker, draft(e.prod, twoKeys(), nil))
	if c := checkByID(t, pf, "base_version"); c.OK || c.CurrentVersion != 0 || c.ChangedBy != "" ||
		c.Message != "The secret no longer exists; review your draft again" {
		t.Fatalf("base check on a deleted path: %+v", c)
	}
	body = nil
	if code := e.do(maker, "POST", "/api/v1/change-requests", draft(e.prod, twoKeys(), map[string]any{"production_confirmed": true}), &body); code != http.StatusConflict ||
		body["code"] != "base_version_moved" || body["current_version"] != float64(0) {
		t.Fatalf("create on a deleted path: %d %v", code, body)
	}

	// Moved by a request Olympos applied: maker → approver.
	e.inspector.set("secret/", "app/db", 3)
	e.applier.next = 4 // the fake applier reports v5
	cr := e.open(maker, e.prod)
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	e.inspector.set("secret/", "app/db", 5)
	_, pf = e.preflight(maker, draft(e.prod, twoKeys(), nil))
	if c := checkByID(t, pf, "base_version"); c.OK || c.ChangedBy != "ada → bob" || c.Message != "Changed to v5 by ada → bob, review your draft again" {
		t.Fatalf("base check after an Olympos write: %+v", c)
	}
	e.assertNoCanary()
}

func TestPreflightOpenRequest(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	other := e.Login(e.Principal("oli", "Member", "vault-maker"))
	first := e.open(maker, e.prod)
	_, pf := e.preflight(other, draft(e.prod, twoKeys(), nil))
	c := checkByID(t, pf, "open_request")
	if pf.OK || c.OK || !c.Blocking || c.OpenRequestID == nil || *c.OpenRequestID != first.ID ||
		c.Message != "CR-"+first.ID.String()[:8]+" is open on this secret" {
		t.Fatalf("open request check: ok=%v %+v", pf.OK, c)
	}
	e.assertNoCanary()
}

func TestPreflightNoApprovers(t *testing.T) {
	e := newEnv(t)
	e.dropStandby()
	maker := e.Login(e.Principal("ada", "Member", "vault-maker", "vault-approver"))
	_, pf := e.preflight(maker, draft(e.prod, twoKeys(), nil))
	c := checkByID(t, pf, "eligible_approvers")
	if pf.OK || c.OK || !c.Blocking || len(pf.EligibleApprovers) != 0 || pf.EligibleApprovers == nil ||
		c.Message != "Nobody else can approve this request. An admin can grant vault-approver on this vault's cluster." {
		t.Fatalf("approvers check: ok=%v %+v %#v", pf.OK, c, pf.EligibleApprovers)
	}
	var body map[string]any
	if code := e.do(maker, "POST", "/api/v1/change-requests", draft(e.prod, twoKeys(), map[string]any{"production_confirmed": true}), &body); code != http.StatusUnprocessableEntity ||
		body["code"] != "no_eligible_approvers" {
		t.Fatalf("create: %d %v", code, body)
	}
	if n := e.count("change_requests"); n != 0 {
		t.Fatalf("stored %d requests", n)
	}
	e.assertNoCanary()
}

func TestReuseOnlyOwnValues(t *testing.T) {
	e := newEnv(t)
	a := e.Login(e.Principal("ada", "Member", "vault-maker"))
	b := e.Login(e.Principal("ben", "Member", "vault-maker"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver"))
	cr := e.open(a, e.prod) // PASSWORD = canaryA
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	one := []map[string]any{{"mount": "secret/", "path": "app/db", "key": "PASSWORD", "op": "replace", "base_version": 3, "value": canaryA}}

	_, pf := e.preflight(b, draft(e.prod, one, nil))
	if pf.Items[0].Reused || !checkByID(t, pf, "reuse").OK {
		t.Fatalf("another maker learns about a value they did not write: %+v", pf)
	}
	_, pf = e.preflight(a, draft(e.prod, one, nil))
	c := checkByID(t, pf, "reuse")
	if !pf.Items[0].Reused || c.OK || c.Blocking || !pf.OK ||
		c.Message != "The new value of PASSWORD is a value you wrote here before" {
		t.Fatalf("own value: ok=%v %+v %+v", pf.OK, pf.Items, c)
	}

	var body map[string]any
	if code := e.do(a, "POST", "/api/v1/change-requests", draft(e.prod, one, map[string]any{"production_confirmed": true}), &body); code != http.StatusUnprocessableEntity ||
		body["code"] != "reuse_not_acknowledged" {
		t.Fatalf("create without acknowledgement: %d %v", code, body)
	}
	if code := e.do(a, "POST", "/api/v1/change-requests", draft(e.prod, one,
		map[string]any{"production_confirmed": true, "reuse_acknowledged": true}), nil); code != http.StatusCreated {
		t.Fatalf("create with acknowledgement: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	e.assertNoCanary()
}

func TestProductionConfirmation(t *testing.T) {
	e := newEnv(t)
	noEnv := seedVault(t, e.DB, "no-env-1", map[string]string{"team": "payments"})
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	for _, vault := range []uuid.UUID{e.prod, noEnv} {
		var body map[string]any
		if code := e.do(maker, "POST", "/api/v1/change-requests", draft(vault, twoKeys(), nil), &body); code != http.StatusUnprocessableEntity ||
			body["code"] != "production_confirmation_required" {
			t.Fatalf("vault %s without confirmation: %d %v", vault, code, body)
		}
	}
	if n := e.count("change_requests"); n != 0 {
		t.Fatalf("stored %d requests", n)
	}
	var cr approvals.ChangeRequest
	if code := e.do(maker, "POST", "/api/v1/change-requests", draft(e.dev, twoKeys(), nil), &cr); code != http.StatusCreated || cr.ProductionConfirmed {
		t.Fatalf("dev vault: %d %+v", code, cr.ProductionConfirmed)
	}
	// A confirmation sent for a dev vault is not stored: it confirms nothing.
	devOther := []map[string]any{{"mount": "secret/", "path": "app/other", "key": "K", "op": "create", "base_version": 3, "value": canaryB}}
	if code := e.do(maker, "POST", "/api/v1/change-requests", draft(e.dev, devOther, map[string]any{"production_confirmed": true}), &cr); code != http.StatusCreated ||
		cr.ProductionConfirmed {
		t.Fatalf("dev vault, confirmation sent: %d %+v", code, cr.ProductionConfirmed)
	}
	if code := e.do(maker, "POST", "/api/v1/change-requests", draft(noEnv, twoKeys(), map[string]any{"production_confirmed": true}), &cr); code != http.StatusCreated ||
		!cr.ProductionConfirmed {
		t.Fatalf("confirmed: %d %+v", code, cr.ProductionConfirmed)
	}
	e.assertNoCanary()
}

// docs/security-review-v0.8.md, finding 8.
func TestOpenedRecordsProductionConfirmation(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	prod := e.open(maker, e.prod)
	var dev approvals.ChangeRequest
	if code := e.post(maker, e.dev, dataItem("app/db"), &dev); code != http.StatusCreated {
		t.Fatalf("dev: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	for _, c := range []struct {
		id        uuid.UUID
		confirmed bool
		env       string
	}{{prod.ID, true, "Production"}, {dev.ID, false, "Dev"}} {
		var activity, event map[string]any
		if err := e.DB.QueryRow(context.Background(), `SELECT details FROM activity_log WHERE action = 'cr.opened' AND object_id = $1`, c.id.String()).Scan(&activity); err != nil {
			t.Fatal(err)
		}
		if err := e.DB.QueryRow(context.Background(), `SELECT details FROM change_events WHERE cr_id = $1 AND kind = 'opened'`, c.id).Scan(&event); err != nil {
			t.Fatal(err)
		}
		for name, d := range map[string]map[string]any{"cr.opened": activity, "opened event": event} {
			if d["production_confirmed"] != c.confirmed || d["environment"] != c.env {
				t.Fatalf("%s of %s: %v", name, c.env, d)
			}
		}
	}
}

func TestPreflightRateLimit(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	other := e.Login(e.Principal("oli", "Member", "vault-maker"))
	for i := 0; i < 30; i++ {
		if code, _ := e.preflight(maker, draft(e.prod, twoKeys(), nil)); code != http.StatusOK {
			t.Fatalf("call %d: %d", i+1, code)
		}
	}
	code, raw := maker.Raw("POST", preflightPath, draft(e.prod, twoKeys(), nil))
	e.bodies = append(e.bodies, raw)
	var body map[string]any
	_ = json.Unmarshal([]byte(raw), &body)
	if code != http.StatusTooManyRequests || body["code"] != "rate_limited" {
		t.Fatalf("31st call: %d %s", code, raw)
	}
	if code, _ := e.preflight(other, draft(e.prod, twoKeys(), nil)); code != http.StatusOK {
		t.Fatalf("another principal: %d", code)
	}
	var limited int
	if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE action = 'cr.preflight' AND details->>'outcome' = 'rate_limited'`).Scan(&limited); err != nil {
		t.Fatal(err)
	}
	if limited != 1 {
		t.Fatalf("rate_limited rows: %d", limited)
	}
	e.assertNoCanary()
}

func TestPreflightAudit(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	if code, pf := e.preflight(maker, draft(e.prod, twoKeys(), nil)); code != http.StatusOK || !pf.OK {
		t.Fatalf("ok preflight: %d %+v", code, pf)
	}
	e.inspector.set("secret/", "app/db", 4)
	if code, pf := e.preflight(maker, draft(e.prod, twoKeys(), nil)); code != http.StatusOK || pf.OK {
		t.Fatalf("blocked preflight: %d %+v", code, pf)
	}
	rows, err := e.DB.Query(context.Background(), `SELECT object_type, object_id, actor_principal_id, details FROM activity_log
		WHERE action = 'cr.preflight' ORDER BY at, id`)
	if err != nil {
		t.Fatal(err)
	}
	type detail struct {
		Mount   string   `json:"mount"`
		Path    string   `json:"path"`
		Outcome string   `json:"outcome"`
		Failed  []string `json:"failed"`
		Keys    []struct {
			Key string `json:"key"`
			Op  string `json:"op"`
		} `json:"keys"`
	}
	var got []detail
	for rows.Next() {
		var typ, obj string
		var actor uuid.UUID
		var raw []byte
		if err := rows.Scan(&typ, &obj, &actor, &raw); err != nil {
			t.Fatal(err)
		}
		if typ != "vault" || obj != e.prod.String() || actor != maker.P.ID {
			t.Fatalf("row: %s %s %s", typ, obj, actor)
		}
		var d detail
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "hm:") || strings.Contains(string(raw), "fingerprint") || strings.Contains(string(raw), "value") {
			t.Fatalf("details carry a value or fingerprint: %s", raw)
		}
		got = append(got, d)
	}
	rows.Close()
	if len(got) != 2 {
		t.Fatalf("rows: %+v", got)
	}
	if d := got[0]; d.Outcome != "ok" || len(d.Failed) != 0 || d.Mount != "secret/" || d.Path != "app/db" ||
		len(d.Keys) != 2 || d.Keys[0].Key != "PASSWORD" || d.Keys[0].Op != "replace" {
		t.Fatalf("ok row: %+v", d)
	}
	if d := got[1]; d.Outcome != "blocked" || strings.Join(d.Failed, ",") != "base_version" {
		t.Fatalf("blocked row: %+v", d)
	}
	e.assertNoCanary()
	for _, fp := range []string{e.HMAC.Fingerprint([]byte(canaryA)), e.HMAC.Fingerprint([]byte(canaryB)),
		e.HMAC.ChangeItemFingerprint(e.prod.String(), "secret/", "app/db", "PASSWORD", []byte(canaryA)),
		e.HMAC.ChangeItemFingerprint(e.prod.String(), "secret/", "app/db", "API_KEY", []byte(canaryB))} {
		if strings.Contains(e.LogBuf.String(), fp) {
			t.Fatal("a fingerprint reached the logs")
		}
		var n int
		if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM activity_log t WHERE t::text LIKE '%' || $1 || '%'`, fp).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatal("a fingerprint reached activity_log")
		}
	}
}

func TestVaultUnreachable(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	e.inspector.setUnreachable(true)
	var body map[string]any
	code, raw := maker.Raw("POST", preflightPath, draft(e.prod, twoKeys(), nil))
	e.bodies = append(e.bodies, raw)
	_ = json.Unmarshal([]byte(raw), &body)
	if code != http.StatusServiceUnavailable || body["code"] != "vault_unreachable" {
		t.Fatalf("preflight: %d %s", code, raw)
	}
	body = nil
	if code := e.do(maker, "POST", "/api/v1/change-requests", draft(e.prod, twoKeys(), map[string]any{"production_confirmed": true}), &body); code != http.StatusServiceUnavailable ||
		body["code"] != "vault_unreachable" {
		t.Fatalf("create: %d %v", code, body)
	}
	if n, m := e.count("change_requests"), e.count("change_items"); n != 0 || m != 0 {
		t.Fatalf("stored %d requests, %d items", n, m)
	}
	e.assertNoCanary()
}

// The review screen runs preflight before the maker has written *Why*, so
// preflight does not need a justification; create still does.
func TestPreflightWithoutJustification(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	for _, j := range []any{nil, "", "x"} {
		body := draft(e.prod, twoKeys(), nil)
		if j == nil {
			delete(body, "justification")
		} else {
			body["justification"] = j
		}
		if code, pf := e.preflight(maker, body); code != http.StatusOK || !pf.OK {
			t.Fatalf("preflight, justification %v: %d %s", j, code, e.bodies[len(e.bodies)-1])
		}
	}
	body := draft(e.prod, twoKeys(), map[string]any{"production_confirmed": true})
	delete(body, "justification")
	var got map[string]any
	if code := e.do(maker, "POST", "/api/v1/change-requests", body, &got); code != http.StatusUnprocessableEntity {
		t.Fatalf("create without justification: %d %v", code, got)
	}
	if fields, _ := got["fields"].(map[string]any); fields["justification"] == nil {
		t.Fatalf("create without justification: %v", got)
	}
	if n := e.count("change_requests"); n != 0 {
		t.Fatalf("stored %d requests", n)
	}
	e.assertNoCanary()
}
