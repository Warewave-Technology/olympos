//go:build dev

package approvals_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/approvals"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

// Canary values: they must never appear in any response, log line, event,
// activity row or change event.
const (
	canaryA = "CANARY-a1b2c3-value-never-shown"
	canaryB = "CANARY-z9y8x7-value-never-shown"
)

type fakeApplier struct {
	mu     sync.Mutex
	calls  int32
	plans  [][]approvals.Write
	values []string
	fail   error
	delay  time.Duration
	next   int
}

func (f *fakeApplier) Apply(_ context.Context, _ uuid.UUID, writes []approvals.Write) ([]approvals.Applied, error) {
	atomic.AddInt32(&f.calls, 1)
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plans = append(f.plans, writes)
	for _, w := range writes {
		for _, v := range w.Set {
			f.values = append(f.values, string(v))
		}
	}
	if f.fail != nil {
		return nil, f.fail
	}
	var out []approvals.Applied
	for _, w := range writes {
		f.next++
		v := f.next
		if w.Kind == approvals.WriteDestroy {
			v = 0
		}
		out = append(out, approvals.Applied{Mount: w.Mount, Path: w.Path, Kind: w.Kind, Version: v})
	}
	return out, nil
}

// fakeInspector serves KV metadata: every path is at v3 (the base the
// helpers use) unless set, and unreachable fails every read.
type fakeInspector struct {
	mu          sync.Mutex
	current     map[string]int // mount+path → current version; 0 = the path does not exist
	unreachable bool
	calls       int32
}

func (f *fakeInspector) KVMetadata(_ context.Context, _ uuid.UUID, mount, path string) (*approvals.KVMeta, error) {
	atomic.AddInt32(&f.calls, 1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unreachable {
		return nil, errors.New("dial tcp 10.0.0.1:8200: connect: connection refused")
	}
	v, ok := f.current[mount+path]
	if !ok {
		v = 3
	}
	if v == 0 {
		return nil, nil
	}
	return &approvals.KVMeta{Current: v, Versions: map[int]approvals.KVVersion{}}, nil
}

func (f *fakeInspector) set(mount, path string, v int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.current[mount+path] = v
}

func (f *fakeInspector) setUnreachable(u bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unreachable = u
}

type env struct {
	*apitest.Env
	api       *approvals.API
	applier   *fakeApplier
	inspector *fakeInspector
	prod      uuid.UUID // vault in cluster env=prod
	dev       uuid.UUID // vault in cluster env=dev
	standby   uuid.UUID // a vault-approver on every cluster, so requests can be sent
	now       time.Time
	bodies    []string
}

func seedVault(t *testing.T, db *store.DB, name string, labels map[string]string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	var cid uuid.UUID
	lb, _ := json.Marshal(labels)
	if err := db.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ($1, $2, 'online') RETURNING id`, name, lb).Scan(&cid); err != nil {
		t.Fatal(err)
	}
	tid := targetid.Compute(cid.String(), "vault", "vault", 8200)
	if _, err := db.Exec(ctx, `INSERT INTO targets (id, cluster_id, namespace, service, port, engine, vault_provider, status)
		VALUES ($1, $2, 'vault', 'vault', 8200, 'vault', 'hashicorp', 'configured')`, tid, cid); err != nil {
		t.Fatal(err)
	}
	var vid uuid.UUID
	mounts := `[{"path":"secret/","version":2,"managed":true},{"path":"legacy/","version":1,"managed":false}]`
	if err := db.QueryRow(ctx, `INSERT INTO vaults (target_id, provider, status, kv_mounts, role_id, secret_id_ref, configured_at)
		VALUES ($1, 'hashicorp', 'configured', $2, 'role', 'kv://local/x', now()) RETURNING id`, tid, mounts).Scan(&vid); err != nil {
		t.Fatal(err)
	}
	return vid
}

func newEnv(t *testing.T) *env {
	e := &env{applier: &fakeApplier{}, inspector: &fakeInspector{current: map[string]int{}}, now: time.Now()}
	e.Env = apitest.New(t, apitest.Options{Modules: func(ae *apitest.Env) []server.Module {
		e.api = &approvals.API{DB: ae.DB, Log: ae.Log, Envelope: ae.Envelope, HMAC: ae.HMAC, Applier: e.applier,
			Inspector: e.inspector, Now: func() time.Time { return e.now }}
		return []server.Module{e.api}
	}})
	e.prod = seedVault(t, e.DB, "prod-1", map[string]string{"env": "prod"})
	e.dev = seedVault(t, e.DB, "dev-1", map[string]string{"env": "dev"})
	e.standby = e.Principal("standby", "Member", "vault-approver").ID
	return e
}

// dropStandby revokes the standby approver's grants, for tests that count
// eligible approvers themselves.
func (e *env) dropStandby() {
	e.T.Helper()
	if _, err := e.DB.Exec(context.Background(), `UPDATE grants SET revoked_at = now() WHERE principal_id = $1`, e.standby); err != nil {
		e.T.Fatal(err)
	}
}

func (e *env) do(c *apitest.Client, method, path string, body any, out any) int {
	e.T.Helper()
	code, raw := c.Raw(method, path, body)
	e.bodies = append(e.bodies, raw)
	if out != nil && raw != "" {
		if err := json.Unmarshal([]byte(raw), out); err != nil {
			e.T.Fatalf("decode %s: %v", raw, err)
		}
	}
	return code
}

func (e *env) open(c *apitest.Client, vault uuid.UUID) approvals.ChangeRequest {
	e.T.Helper()
	var cr approvals.ChangeRequest
	// Confirmed and acknowledged: the helper opens a request on any vault,
	// and tests reopen the same values on the same path.
	code := e.do(c, "POST", "/api/v1/change-requests", map[string]any{
		"vault_id": vault, "justification": "Rotate the database password (INC-42)",
		"production_confirmed": true, "reuse_acknowledged": true,
		"items": []map[string]any{
			{"mount": "secret/", "path": "app/db", "key": "PASSWORD", "op": "replace", "base_version": 3, "value": canaryA},
			{"mount": "secret/", "path": "app/db", "key": "API_KEY", "op": "create", "base_version": 3, "value": canaryB},
			{"mount": "secret/", "path": "app/db", "key": "OLD", "op": "delete", "base_version": 3},
		}}, &cr)
	if code != http.StatusCreated {
		e.T.Fatalf("open change request: %d %v", code, e.bodies[len(e.bodies)-1])
	}
	return cr
}

func (e *env) sealedCount(id uuid.UUID) (int, int) {
	e.T.Helper()
	var sealed, dek int
	if err := e.DB.QueryRow(context.Background(), `SELECT count(sealed_value), count(wrapped_dek) FROM change_items WHERE cr_id = $1`, id).
		Scan(&sealed, &dek); err != nil {
		e.T.Fatal(err)
	}
	return sealed, dek
}

func (e *env) assertScrubbed(id uuid.UUID) {
	e.T.Helper()
	if s, d := e.sealedCount(id); s != 0 || d != 0 {
		e.T.Fatalf("cr %s terminal but %d sealed values / %d wrapped DEKs remain", id, s, d)
	}
}

// assertNoCanary greps responses, logs and every audit-ish table.
func (e *env) assertNoCanary() {
	e.T.Helper()
	for _, b := range e.bodies {
		if strings.Contains(b, canaryA) || strings.Contains(b, canaryB) {
			e.T.Fatalf("secret value in API response: %s", b)
		}
	}
	if l := e.LogBuf.String(); strings.Contains(l, canaryA) || strings.Contains(l, canaryB) {
		e.T.Fatal("secret value in logs")
	}
	for _, tbl := range []string{"change_requests", "change_items", "change_events", "activity_log", "outbox", "findings"} {
		var n int
		if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM `+tbl+` t WHERE t::text LIKE '%' || $1 || '%' OR t::text LIKE '%' || $2 || '%'`,
			canaryA, canaryB).Scan(&n); err != nil {
			e.T.Fatal(err)
		}
		if n > 0 {
			e.T.Fatalf("secret value stored in plaintext in %s", tbl)
		}
	}
}

func TestMakerCannotApproveOwnRequestAdminIncluded(t *testing.T) {
	e := newEnv(t)
	admin := e.Login(e.Principal("ada", "Member", "admin"))
	cr := e.open(admin, e.prod)
	if cr.CanApprove || cr.ApproveDisabledReason != approvals.ReasonOwnRequest || !cr.CanCancel {
		t.Fatalf("maker view: can_approve=%v reason=%q can_cancel=%v", cr.CanApprove, cr.ApproveDisabledReason, cr.CanCancel)
	}
	var body map[string]any
	if code := e.do(admin, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, &body); code != http.StatusForbidden {
		t.Fatalf("admin approving own request: %d", code)
	}
	if body["error"] != approvals.ReasonOwnRequest {
		t.Fatalf("reason: %v", body)
	}
	if code := e.do(admin, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/reject", map[string]any{"comment": "no"}, nil); code != http.StatusForbidden {
		t.Fatalf("admin rejecting own request: %d", code)
	}
	// Same Entra identity, second principal row cannot exist (unique), and
	// the DB CHECK refuses checker = maker even if the code were bypassed.
	_, err := e.DB.Exec(context.Background(), `UPDATE change_requests SET checker_principal_id = maker_principal_id WHERE id = $1`, cr.ID)
	if err == nil {
		t.Fatal("DB must refuse checker = maker")
	}
	if atomic.LoadInt32(&e.applier.calls) != 0 {
		t.Fatal("nothing must be applied")
	}
	e.assertNoCanary()
}

func TestApproveAppliesAndScrubs(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker@env=prod"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver@env=prod"))
	cr := e.open(maker, e.prod)
	if s, d := e.sealedCount(cr.ID); s != 2 || d != 2 {
		t.Fatalf("pending request must hold 2 sealed values, got %d/%d", s, d)
	}
	for _, it := range cr.Items {
		if it.Op != approvals.OpDelete && !strings.HasPrefix(it.Fingerprint, "hm:") {
			t.Fatalf("fingerprint missing: %+v", it)
		}
	}
	// Checker's view: can approve, sees fingerprints, never values.
	var view approvals.ChangeRequest
	if code := e.do(checker, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, &view); code != 200 || !view.CanApprove {
		t.Fatalf("checker view: %d %+v", code, view)
	}
	var waiting struct{ Items []approvals.ChangeRequest }
	e.do(checker, "GET", "/api/v1/change-requests?waiting_for_me=true", nil, &waiting)
	if len(waiting.Items) != 1 {
		t.Fatalf("waiting_for_me: %d", len(waiting.Items))
	}
	e.do(maker, "GET", "/api/v1/change-requests?waiting_for_me=true", nil, &waiting)
	if len(waiting.Items) != 0 {
		t.Fatal("own request is not waiting for the maker")
	}
	e.do(maker, "GET", "/api/v1/change-requests?mine=true", nil, &waiting)
	if len(waiting.Items) != 1 {
		t.Fatal("mine")
	}

	var done approvals.ChangeRequest
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{"comment": "ok"}, &done); code != 200 {
		t.Fatalf("approve: %d", code)
	}
	if done.Status != approvals.StatusApplied || done.Checker == nil || done.Checker.ID != checker.P.ID {
		t.Fatalf("after approve: %+v", done)
	}
	// One path → one merged write with the plaintext values.
	if len(e.applier.plans) != 1 || len(e.applier.plans[0]) != 1 {
		t.Fatalf("plan: %+v", e.applier.plans)
	}
	w := e.applier.plans[0][0]
	if w.Kind != approvals.WritePatch || w.BaseVersion != 3 || len(w.Set) != 2 || len(w.Delete) != 1 {
		t.Fatalf("write: %+v", w)
	}
	if got := strings.Join(e.applier.values, ","); !strings.Contains(got, canaryA) || !strings.Contains(got, canaryB) {
		t.Fatal("applier must receive the unsealed values")
	}
	e.assertScrubbed(cr.ID)
	var managed int
	_ = e.DB.QueryRow(context.Background(), `SELECT count(*) FROM vault_managed_versions WHERE cr_id = $1`, cr.ID).Scan(&managed)
	if managed != 1 {
		t.Fatalf("managed versions recorded: %d", managed)
	}
	// Trail: opened, approved, applying, applied.
	var full approvals.ChangeRequest
	e.do(checker, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, &full)
	var kinds []string
	for _, ev := range full.Events {
		kinds = append(kinds, ev.Kind)
	}
	if strings.Join(kinds, ",") != "opened,approved,applying,applied" {
		t.Fatalf("events: %v", kinds)
	}
	// Second decision is impossible.
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusConflict {
		t.Fatalf("second approve: %d", code)
	}
	// Activity + outbox.
	var acts, opened int
	var openedPayload string
	_ = e.DB.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE object_id = $1 AND action IN ('cr.opened','cr.approved','cr.applied')`, cr.ID.String()).Scan(&acts)
	if acts != 3 {
		t.Fatalf("activity rows: %d", acts)
	}
	_ = e.DB.QueryRow(context.Background(), `SELECT count(*), max(payload::text) FROM outbox WHERE event_type = 'cr.opened'`).Scan(&opened, &openedPayload)
	if opened != 1 {
		t.Fatalf("cr.opened events: %d", opened)
	}
	var p map[string]any
	_ = json.Unmarshal([]byte(openedPayload), &p)
	if p["link"] != approvals.Link(cr.ID) || p["fields"] == nil {
		t.Fatalf("cr.opened must carry a link and the key changes (values are asserted absent below): %v", p)
	}
	e.assertNoCanary()
}

func TestDoubleApproveRace(t *testing.T) {
	e := newEnv(t)
	e.applier.delay = 300 * time.Millisecond
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	c1 := e.Login(e.Principal("bob", "Member", "vault-approver"))
	c2 := e.Login(e.Principal("cid", "Member", "admin"))
	cr := e.open(maker, e.prod)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, c := range []*apitest.Client{c1, c2} {
		wg.Add(1)
		go func(i int, c *apitest.Client) {
			defer wg.Done()
			codes[i], _ = c.Raw("POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{})
		}(i, c)
	}
	wg.Wait()
	ok, conflict := 0, 0
	for _, c := range codes {
		switch c {
		case 200:
			ok++
		case 409:
			conflict++
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("codes: %v", codes)
	}
	if n := atomic.LoadInt32(&e.applier.calls); n != 1 {
		t.Fatalf("applied %d times", n)
	}
	var approvedEvents int
	_ = e.DB.QueryRow(context.Background(), `SELECT count(*) FROM change_events WHERE cr_id = $1 AND kind = 'approved'`, cr.ID).Scan(&approvedEvents)
	if approvedEvents != 1 {
		t.Fatalf("approved events: %d", approvedEvents)
	}
}

func TestGuestNeverApproves(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	guest := e.Login(e.Principal("eve", "Guest", "admin", "vault-approver"))
	ext := e.Login(e.Principal("mallory_fabrikam.com#EXT#", "Member", "vault-approver"))
	cr := e.open(maker, e.prod)
	for _, c := range []*apitest.Client{guest, ext} {
		var view approvals.ChangeRequest
		e.do(c, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, &view)
		if view.CanApprove {
			t.Fatal("guest can_approve")
		}
		if code := e.do(c, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusForbidden {
			t.Fatalf("guest approve: %d", code)
		}
	}
	if s, _ := e.sealedCount(cr.ID); s != 2 {
		t.Fatal("still pending")
	}
}

func TestScopeAndRoles(t *testing.T) {
	e := newEnv(t)
	devMaker := e.Login(e.Principal("dave", "Member", "vault-maker@env=dev"))
	viewer := e.Login(e.Principal("vic", "Member", "viewer"))
	prodMaker := e.Login(e.Principal("pat", "Member", "vault-maker@env=prod"))
	devApprover := e.Login(e.Principal("dan", "Member", "vault-approver@env=dev"))
	body := map[string]any{"vault_id": e.prod, "justification": "Rotate the database password",
		"items": []map[string]any{{"mount": "secret/", "path": "a", "key": "K", "op": "replace", "base_version": 1, "value": canaryA}}}
	// Outside scope: 404, never 403.
	if code := e.do(devMaker, "POST", "/api/v1/change-requests", body, nil); code != http.StatusNotFound {
		t.Fatalf("maker outside scope: %d", code)
	}
	// Viewer in scope: 403.
	if code := e.do(viewer, "POST", "/api/v1/change-requests", body, nil); code != http.StatusForbidden {
		t.Fatalf("viewer: %d", code)
	}
	// Validation.
	short := map[string]any{"vault_id": e.prod, "justification": "short", "items": body["items"]}
	var fe struct{ Fields map[string]string }
	if code := e.do(prodMaker, "POST", "/api/v1/change-requests", short, &fe); code != 422 || fe.Fields["justification"] == "" {
		t.Fatalf("short justification: %d %v", code, fe)
	}
	withValue := map[string]any{"vault_id": e.prod, "justification": "Remove the legacy key",
		"items": []map[string]any{{"mount": "secret/", "path": "a", "key": "K", "op": "delete", "base_version": 1, "value": canaryB}}}
	if code := e.do(prodMaker, "POST", "/api/v1/change-requests", withValue, nil); code != 422 {
		t.Fatalf("value on delete: %d", code)
	}
	kv1 := map[string]any{"vault_id": e.prod, "justification": "Write to the KV v1 mount",
		"items": []map[string]any{{"mount": "legacy/", "path": "a", "key": "K", "op": "create", "value": canaryB}}}
	if code := e.do(prodMaker, "POST", "/api/v1/change-requests", kv1, nil); code != 422 {
		t.Fatalf("kv v1 mount: %d", code)
	}
	cr := e.open(prodMaker, e.prod)
	for _, c := range []*apitest.Client{devMaker, devApprover} {
		if code := e.do(c, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, nil); code != http.StatusNotFound {
			t.Fatalf("get outside scope: %d", code)
		}
		if code := e.do(c, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusNotFound {
			t.Fatalf("approve outside scope: %d", code)
		}
		var list struct{ Items []approvals.ChangeRequest }
		e.do(c, "GET", "/api/v1/change-requests", nil, &list)
		if len(list.Items) != 0 {
			t.Fatal("list leaks requests outside scope")
		}
	}
	// Viewer in scope sees it but cannot act.
	var view approvals.ChangeRequest
	if code := e.do(viewer, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, &view); code != 200 || view.CanApprove || view.CanCancel {
		t.Fatalf("viewer: %d %+v", code, view)
	}
	if code := e.do(viewer, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusForbidden {
		t.Fatalf("viewer approve: %d", code)
	}
	e.assertNoCanary()
}

func TestRejectCancelExpireFailScrub(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver"))

	// Reject needs a comment.
	cr := e.open(maker, e.prod)
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/reject", map[string]any{}, nil); code != 422 {
		t.Fatalf("reject without comment: %d", code)
	}
	var out approvals.ChangeRequest
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/reject", map[string]any{"comment": "wrong ticket"}, &out); code != 200 || out.Status != approvals.StatusRejected {
		t.Fatalf("reject: %d %s", code, out.Status)
	}
	e.assertScrubbed(cr.ID)

	// Cancel: maker only.
	cr = e.open(maker, e.prod)
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/cancel", nil, nil); code != http.StatusForbidden {
		t.Fatalf("cancel by checker: %d", code)
	}
	if code := e.do(maker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/cancel", nil, &out); code != 200 || out.Status != approvals.StatusCancelled {
		t.Fatalf("cancel: %d %s", code, out.Status)
	}
	e.assertScrubbed(cr.ID)

	// Expiry job.
	cr = e.open(maker, e.prod)
	e.now = e.now.Add(approvals.DefaultTTL + time.Minute)
	n, err := e.api.ExpireDue(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("expire: %d %v", n, err)
	}
	e.do(maker, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, &out)
	if out.Status != approvals.StatusExpired || out.CanApprove {
		t.Fatalf("expired: %+v", out.Status)
	}
	e.assertScrubbed(cr.ID)
	var expiredEvents int
	_ = e.DB.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE event_type = 'cr.expired'`).Scan(&expiredEvents)
	if expiredEvents != 1 {
		t.Fatal("cr.expired event")
	}

	// Approving after the TTL (before the job ran) expires it: 409.
	cr = e.open(maker, e.prod)
	e.now = e.now.Add(approvals.DefaultTTL + time.Minute)
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusConflict {
		t.Fatalf("approve expired: %d", code)
	}
	e.assertScrubbed(cr.ID)

	// Apply failure (cas conflict) → failed, scrubbed, cr.failed.
	e.applier.fail = &approvals.SafeError{Msg: "check-and-set conflict on secret/app/db"}
	cr = e.open(maker, e.prod)
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, &out); code != 200 {
		t.Fatalf("approve (fails): %d", code)
	}
	if out.Status != approvals.StatusFailed || !strings.Contains(out.Failure, "check-and-set") {
		t.Fatalf("failed: %s %q", out.Status, out.Failure)
	}
	e.assertScrubbed(cr.ID)
	var failed int
	_ = e.DB.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE event_type = 'cr.failed'`).Scan(&failed)
	if failed != 1 {
		t.Fatal("cr.failed event")
	}

	// Every terminal state, checked at the DB level: no sealed value left.
	var leftovers int
	_ = e.DB.QueryRow(context.Background(), `SELECT count(*) FROM change_items i JOIN change_requests c ON c.id = i.cr_id
		WHERE c.status IN ('applied','rejected','expired','failed','cancelled') AND (i.sealed_value IS NOT NULL OR i.wrapped_dek IS NOT NULL)`).Scan(&leftovers)
	if leftovers != 0 {
		t.Fatalf("%d sealed values in terminal requests", leftovers)
	}
	// change_events is append-only.
	if _, err := e.DB.Exec(context.Background(), `DELETE FROM change_events`); err == nil {
		t.Fatal("change_events must be append-only")
	}
	e.assertNoCanary()
}

func TestTerminalTriggerScrubs(t *testing.T) {
	// Defense in depth: even a bare status update drops the sealed values.
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	for _, st := range []string{"applied", "rejected", "expired", "failed", "cancelled"} {
		cr := e.open(maker, e.prod)
		if _, err := e.DB.Exec(context.Background(), `UPDATE change_requests SET status = $2 WHERE id = $1`, cr.ID, st); err != nil {
			t.Fatal(err)
		}
		e.assertScrubbed(cr.ID)
	}
}

// holdVaultLock takes the vault's session lock on its own connection, as a
// concurrent apply would.
func holdVaultLock(t *testing.T, db *store.DB, vault uuid.UUID) func() {
	t.Helper()
	conn, err := db.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(context.Background(), `SELECT pg_advisory_lock(hashtextextended('olympos-vault:' || $1::text, 0))`, vault); err != nil {
		t.Fatal(err)
	}
	return func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock_all()`)
		conn.Release()
	}
}

// Security review #3: callers who may not decide never wait for the vault
// lock, and a waiting approval gives its connection back and ends with 409:
// parallel approvals cannot drain the pool.
func TestApproveCannotDrainPool(t *testing.T) {
	defer approvals.SetTimingsForTest(time.Second, 24*time.Hour)()
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	viewer := e.Login(e.Principal("vic", "Member", "viewer"))
	approver := e.Login(e.Principal("bob", "Member", "vault-approver"))
	cr := e.open(maker, e.prod)
	release := holdVaultLock(t, e.DB, e.prod)
	defer release()

	start := time.Now()
	var wg sync.WaitGroup
	codes := make([]int, 40)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _ = viewer.Raw("POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{})
		}(i)
	}
	wg.Wait()
	for _, c := range codes {
		if c != http.StatusForbidden {
			t.Fatalf("viewer approve: %v", codes)
		}
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("viewer approvals waited for the lock: %s", time.Since(start))
	}
	// Several approvers wait at once; the pool still serves other requests.
	errs := make(chan int, 6)
	for i := 0; i < 6; i++ {
		go func() {
			code, _ := approver.Raw("POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{})
			errs <- code
		}()
	}
	time.Sleep(200 * time.Millisecond)
	if code := e.do(viewer, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, nil); code != http.StatusOK {
		t.Fatalf("read while approvals wait: %d", code)
	}
	for i := 0; i < 6; i++ {
		if code := <-errs; code != http.StatusConflict {
			t.Fatalf("approve while the vault is busy: %d", code)
		}
	}
	if n := atomic.LoadInt32(&e.applier.calls); n != 0 {
		t.Fatalf("applied while the vault was locked: %d", n)
	}
}

type failingInspector struct{}

func (failingInspector) KVMetadata(context.Context, uuid.UUID, string, string) (*approvals.KVMeta, error) {
	return nil, context.DeadlineExceeded
}

// Security review #5, #6, #8: an unknown outcome stays 'applying' with its
// values sealed; the reconciler skips a vault another apply holds; after
// the give-up age the request fails as 'unverified' and is scrubbed.
func TestUnknownOutcomeIsReconciled(t *testing.T) {
	defer approvals.SetTimingsForTest(500*time.Millisecond, time.Hour)()
	e := newEnv(t)
	ctx := context.Background()
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	approver := e.Login(e.Principal("bob", "Member", "vault-approver"))
	cr := e.open(maker, e.prod)
	e.applier.fail = &approvals.SafeError{Msg: "timed out writing secret/app/db", Unknown: true}
	if code := e.do(approver, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	status := func() (string, string) {
		var st, code string
		_ = e.DB.QueryRow(ctx, `SELECT status, failure_code FROM change_requests WHERE id = $1`, cr.ID).Scan(&st, &code)
		return st, code
	}
	if st, _ := status(); st != "applying" {
		t.Fatalf("unknown outcome must stay applying: %s", st)
	}
	if s, _ := e.sealedCount(cr.ID); s == 0 {
		t.Fatal("values scrubbed before the outcome is known")
	}
	e.api.Inspector = failingInspector{}
	if _, err := e.DB.Exec(ctx, `UPDATE change_requests SET applying_at = now() - interval '2 hours' WHERE id = $1`, cr.ID); err != nil {
		t.Fatal(err)
	}

	release := holdVaultLock(t, e.DB, e.prod)
	if n, err := e.api.ReconcileApplying(ctx); err != nil || n != 0 {
		t.Fatalf("reconciled under another apply's lock: %d %v", n, err)
	}
	release()
	if st, _ := status(); st != "applying" {
		t.Fatalf("settled without the lock: %s", st)
	}

	if n, err := e.api.ReconcileApplying(ctx); err != nil || n != 1 {
		t.Fatalf("give up: %d %v", n, err)
	}
	if st, code := status(); st != "failed" || code != approvals.FailUnverified {
		t.Fatalf("after give-up: %s %s", st, code)
	}
	e.assertScrubbed(cr.ID)
	e.assertNoCanary()
}

// ---------------------------------------------------------------- one path

func (e *env) post(c *apitest.Client, vault uuid.UUID, items []map[string]any, out any) int {
	e.T.Helper()
	return e.do(c, "POST", "/api/v1/change-requests", map[string]any{
		"vault_id": vault, "justification": "Rotate the database password (INC-42)", "production_confirmed": true, "items": items}, out)
}

func dataItem(path string) []map[string]any {
	return []map[string]any{{"mount": "secret/", "path": path, "key": "PASSWORD", "op": "replace", "base_version": 3, "value": canaryA}}
}

func destroyItem(path string) []map[string]any {
	return []map[string]any{{"mount": "secret/", "path": path, "op": "destroy_history", "versions": []int{1}}}
}

func TestTwoPathsRejected(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	var body struct {
		Fields map[string]string `json:"fields"`
	}
	items := append(dataItem("app/db"), dataItem("app/other")...)
	if code := e.post(maker, e.prod, items, &body); code != 422 || body.Fields["items"] == "" {
		t.Fatalf("two paths: %d %v", code, body)
	}
	e.assertNoCanary()
}

func TestSecondRequestOnPathLocked(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	other := e.Login(e.Principal("oli", "Member", "vault-maker"))
	first := e.open(maker, e.prod)
	var body map[string]any
	if code := e.post(other, e.prod, dataItem("app/db"), &body); code != http.StatusConflict ||
		body["code"] != "path_locked" || body["open_request_id"] != first.ID.String() {
		t.Fatalf("second request: %d %v", code, body)
	}
	// Another path on the same vault is free.
	if code := e.post(other, e.prod, dataItem("app/other"), nil); code != http.StatusCreated {
		t.Fatalf("other path: %d", code)
	}
	if code := e.do(maker, "POST", "/api/v1/change-requests/"+first.ID.String()+"/cancel", nil, nil); code != 200 {
		t.Fatalf("cancel: %d", code)
	}
	if code := e.post(other, e.prod, dataItem("app/db"), nil); code != http.StatusCreated {
		t.Fatalf("after cancel: %d", code)
	}
	e.assertNoCanary()
}

func TestDestroyAndDataLockEachOther(t *testing.T) {
	for _, destroyFirst := range []bool{false, true} {
		e := newEnv(t)
		maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
		first, second := dataItem("app/db"), destroyItem("app/db")
		if destroyFirst {
			first, second = second, first
		}
		var cr approvals.ChangeRequest
		if code := e.post(maker, e.prod, first, &cr); code != http.StatusCreated {
			t.Fatalf("destroyFirst=%v first: %d", destroyFirst, code)
		}
		var body map[string]any
		if code := e.post(maker, e.prod, second, &body); code != http.StatusConflict || body["code"] != "path_locked" ||
			body["open_request_id"] != cr.ID.String() {
			t.Fatalf("destroyFirst=%v second: %d %v", destroyFirst, code, body)
		}
	}
}

func TestConcurrentCreateOnePathOneWins(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	const n = 8
	codes := make([]int, n)
	bodies := make([]map[string]any, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code, raw := maker.Raw("POST", "/api/v1/change-requests", map[string]any{
				"vault_id": e.prod, "justification": "Rotate the database password (INC-42)", "production_confirmed": true, "items": dataItem("app/db")})
			codes[i] = code
			_ = json.Unmarshal([]byte(raw), &bodies[i])
		}(i)
	}
	wg.Wait()
	created := 0
	for i, c := range codes {
		switch c {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			if bodies[i]["code"] != "path_locked" || bodies[i]["open_request_id"] == nil {
				t.Fatalf("409 body: %v", bodies[i])
			}
		default:
			t.Fatalf("unexpected %d: %v", c, bodies[i])
		}
	}
	if created != 1 {
		t.Fatalf("created %d, want 1: %v", created, codes)
	}
}

func TestLegacyMultiPathRequestStillWorks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	approver := e.Login(e.Principal("bob", "Member", "vault-approver"))
	crID := uuid.New()
	if _, err := e.DB.Exec(ctx, `INSERT INTO change_requests (id, vault_id, maker_principal_id, justification, status, expires_at)
		VALUES ($1, $2, $3, 'legacy request on two paths', 'pending', now() + interval '1 day')`, crID, e.prod, maker.P.ID); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"app/db", "app/other"} {
		if _, err := e.DB.Exec(ctx, `INSERT INTO change_items (cr_id, mount, path, key, op, base_version)
			VALUES ($1, 'secret/', $2, 'OLD', 'delete', 3)`, crID, p); err != nil {
			t.Fatal(err)
		}
	}
	var out approvals.ChangeRequest
	if code := e.do(approver, "POST", "/api/v1/change-requests/"+crID.String()+"/approve", map[string]any{}, &out); code != 200 || out.Status != approvals.StatusApplied {
		t.Fatalf("approve legacy: %d %s", code, out.Status)
	}
	if len(e.applier.plans) != 1 || len(e.applier.plans[0]) != 2 {
		t.Fatalf("want two writes, got %+v", e.applier.plans)
	}
}

func TestRequestCarriesPathAndEnvironment(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	cr := e.open(maker, e.prod)
	if cr.Mount != "secret/" || cr.Path != "app/db" || cr.Environment.Label != "Production" || !cr.Environment.TreatedAsProduction || !cr.ProductionConfirmed {
		t.Fatalf("view: %q %q %+v %v", cr.Mount, cr.Path, cr.Environment, cr.ProductionConfirmed)
	}
	var base int
	if err := e.DB.QueryRow(context.Background(), `SELECT base_version FROM change_requests WHERE id = $1`, cr.ID).Scan(&base); err != nil || base != 3 {
		t.Fatalf("base_version: %d %v", base, err)
	}
	dev := e.open(maker, e.dev)
	if dev.Environment.Label != "Dev" || dev.Environment.TreatedAsProduction {
		t.Fatalf("dev env: %+v", dev.Environment)
	}
}

func TestPathLockIndexName(t *testing.T) {
	e := newEnv(t)
	var n int
	if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM pg_indexes WHERE tablename = 'change_requests' AND indexname = $1`,
		approvals.PathLockIndex).Scan(&n); err != nil || n != 1 {
		t.Fatalf("index %q: %d %v", approvals.PathLockIndex, n, err)
	}
}

// ---------------------------------------------------------------- approve-time checks

func (e *env) outboxCount(eventType string) int {
	e.T.Helper()
	var n int
	if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE event_type = $1`, eventType).Scan(&n); err != nil {
		e.T.Fatal(err)
	}
	return n
}

func TestApproveBaseMovedConflict(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver"))
	cr := e.open(maker, e.prod) // base 3
	e.inspector.set("secret/", "app/db", 4)
	var out approvals.ChangeRequest
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{"comment": "ok"}, &out); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	if out.Status != approvals.StatusFailed || out.FailureCode != approvals.FailConflict {
		t.Fatalf("status %s code %q", out.Status, out.FailureCode)
	}
	if out.Failure != "The secret changed to v4 since this request was opened; nothing was written" {
		t.Fatalf("failure: %q", out.Failure)
	}
	if n := atomic.LoadInt32(&e.applier.calls); n != 0 {
		t.Fatalf("applier called %d times", n)
	}
	if out.Checker == nil || out.Checker.ID != checker.P.ID {
		t.Fatalf("checker not recorded: %+v", out.Checker)
	}
	e.assertScrubbed(cr.ID)
	var kinds []string
	for _, ev := range out.Events {
		kinds = append(kinds, ev.Kind)
	}
	if strings.Join(kinds, ",") != "opened,approved,applying,failed" {
		t.Fatalf("events: %v", kinds)
	}
	if e.outboxCount("cr.failed") != 1 {
		t.Fatal("cr.failed event")
	}
	var acts int
	if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE object_id = $1 AND action = 'cr.failed'`,
		cr.ID.String()).Scan(&acts); err != nil {
		t.Fatal(err)
	}
	if acts != 1 {
		t.Fatalf("cr.failed activity rows: %d", acts)
	}
	var applyingAt *time.Time
	if err := e.DB.QueryRow(context.Background(), `SELECT applying_at FROM change_requests WHERE id = $1`, cr.ID).Scan(&applyingAt); err != nil {
		t.Fatal(err)
	}
	if applyingAt == nil {
		t.Fatal("applying_at not recorded")
	}
	e.assertNoCanary()
}

func TestApproveVaultUnreachable(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver"))
	cr := e.open(maker, e.prod)
	e.inspector.setUnreachable(true)
	var body map[string]any
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, &body); code != http.StatusServiceUnavailable ||
		body["code"] != "vault_unreachable" {
		t.Fatalf("approve while unreachable: %d %v", code, body)
	}
	var out approvals.ChangeRequest
	e.do(checker, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, &out)
	if out.Status != approvals.StatusPending || out.Checker != nil {
		t.Fatalf("after 503: %s %+v", out.Status, out.Checker)
	}
	if s, d := e.sealedCount(cr.ID); s != 2 || d != 2 {
		t.Fatalf("values must stay sealed: %d/%d", s, d)
	}
	if n := atomic.LoadInt32(&e.applier.calls); n != 0 {
		t.Fatalf("applier called %d times", n)
	}
	e.assertNoCanary()
}

func TestCasErrorIsConflict(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver"))
	cr := e.open(maker, e.prod)
	e.applier.fail = &approvals.SafeError{Msg: "check-and-set conflict", Conflict: true}
	var out approvals.ChangeRequest
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, &out); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	if out.Status != approvals.StatusFailed || out.FailureCode != approvals.FailConflict {
		t.Fatalf("status %s code %q", out.Status, out.FailureCode)
	}
	e.assertScrubbed(cr.ID)
	e.assertNoCanary()
}

func TestApproverSeesReuseMakerDoesNot(t *testing.T) {
	e := newEnv(t)
	a := e.Login(e.Principal("ada", "Member", "vault-maker"))
	b := e.Login(e.Principal("ben", "Member", "vault-maker"))
	approver := e.Login(e.Principal("cid", "Member", "vault-approver"))

	// B writes canaryA on PASSWORD through Olympos: v5.
	var first approvals.ChangeRequest
	if code := e.post(b, e.prod, dataItem("app/db"), &first); code != http.StatusCreated {
		t.Fatalf("b opens: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	e.applier.next = 4
	var done approvals.ChangeRequest
	if code := e.do(approver, "POST", "/api/v1/change-requests/"+first.ID.String()+"/approve", map[string]any{}, &done); code != 200 ||
		done.Status != approvals.StatusApplied {
		t.Fatalf("b's request: %d %s %s", code, done.Status, done.Failure)
	}
	e.inspector.set("secret/", "app/db", 5)

	// A submits the same value: not A's own, so no maker-side reuse.
	var cr approvals.ChangeRequest
	items := []map[string]any{{"mount": "secret/", "path": "app/db", "key": "PASSWORD", "op": "replace", "base_version": 5, "value": canaryA}}
	if code := e.post(a, e.prod, items, &cr); code != http.StatusCreated {
		t.Fatalf("a opens: %d %s", code, e.bodies[len(e.bodies)-1])
	}

	var view approvals.ChangeRequest
	if code := e.do(approver, "GET", "/api/v1/change-requests/"+cr.ID.String(), nil, &view); code != 200 {
		t.Fatalf("approver get: %d", code)
	}
	if len(view.ReuseWarnings) != 1 || view.ReuseWarnings[0] != (approvals.ReuseWarning{Key: "PASSWORD", Version: 5}) {
		t.Fatalf("approver reuse warnings: %+v", view.ReuseWarnings)
	}
	// Key and version only: never a fingerprint.
	var shape struct {
		ReuseWarnings []map[string]any `json:"reuse_warnings"`
	}
	_ = json.Unmarshal([]byte(e.bodies[len(e.bodies)-1]), &shape)
	for _, w := range shape.ReuseWarnings {
		if len(w) != 2 || w["key"] == nil || w["version"] == nil {
			t.Fatalf("warning carries more than key and version: %v", w)
		}
	}

	for _, c := range []struct {
		who  *apitest.Client
		path string
	}{
		{a, "/api/v1/change-requests/" + cr.ID.String()},
		{a, "/api/v1/change-requests"},
		{approver, "/api/v1/change-requests"},
		{approver, "/api/v1/change-requests?waiting_for_me=true"},
	} {
		code, raw := c.who.Raw("GET", c.path, nil)
		e.bodies = append(e.bodies, raw)
		if code != 200 || strings.Contains(raw, "reuse_warnings") {
			t.Fatalf("%s as %s: %d carries reuse_warnings: %s", c.path, c.who.P.DisplayName, code, raw)
		}
	}
	e.assertNoCanary()
}

func TestDestroyRequestSkipsBaseCheck(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver"))
	var cr approvals.ChangeRequest
	if code := e.post(maker, e.prod, destroyItem("app/db"), &cr); code != http.StatusCreated {
		t.Fatalf("open destroy: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	// A version that would conflict with any base: destroying old versions
	// does not depend on it.
	e.inspector.set("secret/", "app/db", 9)
	before := atomic.LoadInt32(&e.inspector.calls)
	var out approvals.ChangeRequest
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, &out); code != 200 ||
		out.Status != approvals.StatusApplied {
		t.Fatalf("approve destroy: %d %s %s", code, out.Status, out.Failure)
	}
	if n := atomic.LoadInt32(&e.inspector.calls); n != before {
		t.Fatalf("KVMetadata called %d times on approve", n-before)
	}
}

func TestApproveBaseGoneConflict(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver"))
	cr := e.open(maker, e.prod)             // base 3
	e.inspector.set("secret/", "app/db", 0) // deleted with its metadata
	var out approvals.ChangeRequest
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, &out); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	if out.Status != approvals.StatusFailed || out.FailureCode != approvals.FailConflict ||
		out.Failure != "The secret no longer exists since this request was opened; nothing was written" {
		t.Fatalf("status %s code %q failure %q", out.Status, out.FailureCode, out.Failure)
	}
	if n := atomic.LoadInt32(&e.applier.calls); n != 0 {
		t.Fatalf("applier called %d times", n)
	}
	e.assertScrubbed(cr.ID)
}

// Requests without a path (opened before the upgrade on several paths, or
// that lost a path collision) keep relying on Vault's cas.
func TestLegacyRequestSkipsBaseCheck(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	approver := e.Login(e.Principal("bob", "Member", "vault-approver"))
	crID := uuid.New()
	if _, err := e.DB.Exec(ctx, `INSERT INTO change_requests (id, vault_id, maker_principal_id, justification, status, expires_at)
		VALUES ($1, $2, $3, 'legacy request without a path', 'pending', now() + interval '1 day')`, crID, e.prod, maker.P.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.DB.Exec(ctx, `INSERT INTO change_items (cr_id, mount, path, key, op, base_version)
		VALUES ($1, 'secret/', 'app/db', 'OLD', 'delete', 3)`, crID); err != nil {
		t.Fatal(err)
	}
	e.inspector.set("secret/", "app/db", 7)
	var out approvals.ChangeRequest
	if code := e.do(approver, "POST", "/api/v1/change-requests/"+crID.String()+"/approve", map[string]any{}, &out); code != 200 ||
		out.Status != approvals.StatusApplied {
		t.Fatalf("approve legacy: %d %s %s", code, out.Status, out.Failure)
	}
	if n := atomic.LoadInt32(&e.inspector.calls); n != 0 {
		t.Fatalf("KVMetadata called %d times for a legacy request", n)
	}
}

func TestFingerprintsOnlyToPartiesWhileOpen(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker@env=prod"))
	other := e.Login(e.Principal("ben", "Member", "vault-maker@env=prod"))
	approver := e.Login(e.Principal("cid", "Member", "vault-approver@env=prod"))
	viewer := e.Login(e.Principal("vic", "Member", "viewer"))
	cr := e.open(maker, e.prod)

	has := func(items []approvals.ItemView) bool {
		for _, it := range items {
			if strings.HasPrefix(it.Fingerprint, "hm:") {
				return true
			}
		}
		return false
	}
	seen := func(c *apitest.Client, id uuid.UUID) (get, list bool) {
		var v approvals.ChangeRequest
		if code := e.do(c, "GET", "/api/v1/change-requests/"+id.String(), nil, &v); code != 200 {
			t.Fatalf("get: %d", code)
		}
		var l struct{ Items []approvals.ChangeRequest }
		if code := e.do(c, "GET", "/api/v1/change-requests", nil, &l); code != 200 {
			t.Fatalf("list: %d", code)
		}
		for _, x := range l.Items {
			if x.ID == id {
				list = has(x.Items)
			}
		}
		return has(v.Items), list
	}
	for _, c := range []struct {
		who  *apitest.Client
		name string
		want bool
	}{{maker, "maker", true}, {approver, "approver", true}, {viewer, "viewer", false}, {other, "second maker", false}} {
		if g, l := seen(c.who, cr.ID); g != c.want || l != c.want {
			t.Fatalf("pending, %s: get=%v list=%v, want %v", c.name, g, l, c.want)
		}
	}

	var done approvals.ChangeRequest
	if code := e.do(approver, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, &done); code != 200 ||
		done.Status != approvals.StatusApplied {
		t.Fatalf("approve: %d %s", code, done.Status)
	}
	if has(done.Items) {
		t.Fatal("approve response carries fingerprints of an applied request")
	}
	for name, c := range map[string]*apitest.Client{"maker": maker, "approver": approver, "viewer": viewer, "second maker": other} {
		if g, l := seen(c, cr.ID); g || l {
			t.Fatalf("applied, %s: get=%v list=%v", name, g, l)
		}
	}

	var details string
	if err := e.DB.QueryRow(context.Background(), `SELECT details::text FROM activity_log WHERE object_id = $1 AND action = 'cr.opened'`, cr.ID.String()).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(details, "hm:") || strings.Contains(details, "fingerprint") {
		t.Fatalf("cr.opened carries a fingerprint: %s", details)
	}
}

// ---------------------------------------------------------------- notifications

func (e *env) outboxFields(eventType string) map[string]string {
	e.T.Helper()
	var payload []byte
	if err := e.DB.QueryRow(context.Background(), `SELECT payload FROM outbox WHERE event_type = $1`, eventType).Scan(&payload); err != nil {
		e.T.Fatal(err)
	}
	var body struct {
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		e.T.Fatal(err)
	}
	return body.Fields
}

func TestOpenedEventFields(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	cr := e.open(maker, e.prod)
	f := e.outboxFields("cr.opened")
	if f["Changes"] != "~ PASSWORD\n+ API_KEY\n− OLD" || f["Environment"] != "Production" || f["Secret"] != "secret/app/db" ||
		f["Vault"] != "vault/vault" || f["Cluster"] != "prod-1" {
		t.Fatalf("fields: %q", f)
	}
	var raw string
	if err := e.DB.QueryRow(context.Background(), `SELECT payload::text FROM outbox WHERE event_type = 'cr.opened'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var fp string
	if err := e.DB.QueryRow(context.Background(), `SELECT hmac_fingerprint FROM change_items WHERE cr_id = $1 AND key = 'PASSWORD'`, cr.ID).Scan(&fp); err != nil || fp == "" {
		t.Fatalf("fingerprint: %q %v", fp, err)
	}
	if strings.Contains(raw, canaryA) || strings.Contains(raw, canaryB) || strings.Contains(raw, fp) || strings.Contains(raw, "hm:") {
		t.Fatalf("value or fingerprint in the event: %s", raw)
	}
}

func TestDestroyEventLine(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	if code := e.post(maker, e.prod, []map[string]any{{"mount": "secret/", "path": "app/db", "op": "destroy_history", "versions": []int{1, 2}}}, nil); code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	if got := e.outboxFields("cr.opened")["Changes"]; got != "destroy versions 1, 2" {
		t.Fatalf("changes: %q", got)
	}
}

func TestExpiringOnce(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	cr := e.open(maker, e.prod)
	var expires time.Time
	if err := e.DB.QueryRow(context.Background(), `SELECT expires_at FROM change_requests WHERE id = $1`, cr.ID).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	e.now = expires.Add(-13 * time.Hour)
	if n, err := e.api.NotifyExpiring(ctx); err != nil || n != 0 {
		t.Fatalf("13 h before: %d %v", n, err)
	}
	e.now = expires.Add(-11 * time.Hour)
	if n, err := e.api.NotifyExpiring(ctx); err != nil || n != 1 {
		t.Fatalf("11 h before: %d %v", n, err)
	}
	if n, err := e.api.NotifyExpiring(ctx); err != nil || n != 0 {
		t.Fatalf("second call: %d %v", n, err)
	}
	if e.outboxCount("cr.expiring") != 1 {
		t.Fatal("cr.expiring event count")
	}
	var title string
	if err := e.DB.QueryRow(ctx, `SELECT payload->>'title' FROM outbox WHERE event_type = 'cr.expiring'`).Scan(&title); err != nil ||
		title != "Change request expires in 11 hours" {
		t.Fatalf("title: %q %v", title, err)
	}
	f := e.outboxFields("cr.expiring")
	if f["Vault"] != "vault/vault" || f["Environment"] != "Production" || f["Secret"] != "secret/app/db" || f["Cluster"] != "prod-1" {
		t.Fatalf("fields: %q", f)
	}
	if _, ok := f["Changes"]; ok {
		t.Fatal("cr.expiring carries no Changes")
	}
	e.assertNoCanary()
}

// A request whose vault's cluster was revoked gets no cr.expiring (there is
// no vault to name), and is marked so the job does not pick it up again.
func TestExpiringSkipsRevokedCluster(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	cr := e.open(maker, e.prod)
	ctx := context.Background()
	var expires time.Time
	if err := e.DB.QueryRow(ctx, `SELECT expires_at FROM change_requests WHERE id = $1`, cr.ID).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	if _, err := e.DB.Exec(ctx, `UPDATE clusters SET status = 'revoked' WHERE id = (SELECT t.cluster_id FROM vaults v JOIN targets t ON t.id = v.target_id WHERE v.id = $1)`, e.prod); err != nil {
		t.Fatal(err)
	}
	e.now = expires.Add(-11 * time.Hour)
	if n, err := e.api.NotifyExpiring(ctx); err != nil || n != 0 {
		t.Fatalf("revoked cluster: %d %v", n, err)
	}
	if e.outboxCount("cr.expiring") != 0 {
		t.Fatal("cr.expiring emitted for a revoked cluster")
	}
	var notified *time.Time
	if err := e.DB.QueryRow(ctx, `SELECT expiring_notified_at FROM change_requests WHERE id = $1`, cr.ID).Scan(&notified); err != nil || notified == nil {
		t.Fatalf("not marked: %v %v", notified, err)
	}
}

// A pending request already past its expiry (ExpireDue failed this tick) is
// never announced as expiring.
func TestExpiringSkipsExpired(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	cr := e.open(maker, e.prod)
	ctx := context.Background()
	var expires time.Time
	if err := e.DB.QueryRow(ctx, `SELECT expires_at FROM change_requests WHERE id = $1`, cr.ID).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	e.now = expires.Add(time.Minute)
	if n, err := e.api.NotifyExpiring(ctx); err != nil || n != 0 {
		t.Fatalf("past expiry: %d %v", n, err)
	}
	if e.outboxCount("cr.expiring") != 0 {
		t.Fatal("cr.expiring emitted for an expired request")
	}
}
