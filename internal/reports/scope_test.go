//go:build dev

package reports_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// reportsEnv is the API with the Reports module, two clusters (pay-1 of
// team payments in production, data-1 of team data) with a rolled-up
// November, and an NFS archive destination.
type reportsEnv struct {
	*apitest.Env
	r    raw
	api  *reports.API
	arch *reports.Archiver
	sch  *reports.Scheduler
	now  *time.Time
	dest string
}

func newReportsEnv(t *testing.T) *reportsEnv {
	t.Helper()
	arch := &reports.Archiver{}
	clock := ts("2026-11-30T12:00:00Z")
	api := &reports.API{}
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		*api = reports.API{DB: e.DB, Archive: arch, Log: e.Log, Now: func() time.Time { return clock }}
		return []server.Module{api}
	}})
	ctx := context.Background()
	r := raw{t, e.DB, ctx}
	r.exec(`INSERT INTO clusters (name, labels, api_version) VALUES ('pay-1', '{"team":"payments","env":"prod"}', 'v1.35.1'),
		('data-1', '{"team":"data","env":"prod"}', 'v1.35.1')`)
	now := ts("2026-12-01T03:00:00Z")
	if err := service(e.DB, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	dest, _, res := nfsArchive(t, r)
	*arch = *archiver(e.DB, e.KV, res, &now)
	arch.Log = e.Log
	sch := &reports.Scheduler{DB: e.DB, Log: quiet(), Now: func() time.Time { return now }, Archive: arch, Issuer: authz.EntraIssuer(apitest.TenantID)}
	return &reportsEnv{Env: e, r: r, api: api, arch: arch, sch: sch, now: &now, dest: dest}
}

func (x *reportsEnv) input(name, scope string) map[string]any {
	return map[string]any{"name": name, "type": "executive", "scope_selector": scope, "cadence": "monthly", "send_day": 1,
		"send_time": "08:00", "timezone": "UTC", "archive_destination_id": x.dest}
}

// tick runs the scheduler at now.
func (x *reportsEnv) tick(t *testing.T, now string) {
	t.Helper()
	*x.now = ts(now)
	if err := x.sch.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, c *apitest.Client, srv, path string) (int, http.Header, string) {
	t.Helper()
	resp, err := c.HTTP.Get(srv + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

type defList struct {
	Items []reports.DefinitionView `json:"items"`
}

type runList struct {
	Items []reports.RunView `json:"items"`
}

// Spec §10: a report-admin scoped to team=payments cannot create an
// all-cluster report (nor one reaching outside team=payments), and the
// report it makes holds no data of other clusters. It sees, edits and views
// only what lies inside its scope. When the owner's scope shrinks, the next
// run fails with report.scope_refused; a report-admin with the scope who
// saves the definition becomes its owner, and runs are made again.
func TestReportAdminScope(t *testing.T) {
	x := newReportsEnv(t)
	ctx := context.Background()
	payments := x.Principal("pay-admin", "Member", "report-admin@team=payments")
	pay := x.Login(payments)
	admin := x.Login(x.Principal("admin", "Member", "admin"))
	viewer := x.Login(x.Principal("viewer", "Member", "viewer"))

	for _, sc := range []string{"all", "", "team=data", "env=prod", "team in (payments,data)", "team", "team!=data"} {
		var body map[string]any
		if code := pay.Do("POST", "/api/v1/reports/definitions", x.input("Too wide", sc), &body); code != 403 {
			t.Errorf("scope %q: %d %v, want 403", sc, code, body)
		}
	}
	var mine reports.DefinitionView
	if code := pay.Do("POST", "/api/v1/reports/definitions", x.input("Payments monthly", "team=payments"), &mine); code != 201 {
		t.Fatalf("create in scope: %d", code)
	}
	if mine.Clusters != 1 || mine.Owner != "pay-admin@contoso.com" || !mine.Enabled || mine.Covers != "Previous calendar month" ||
		mine.NextSendAt == nil || !mine.NextSendAt.Equal(ts("2026-12-01T08:00:00Z")) || mine.NextPeriod != "November 2026" {
		t.Fatalf("created %+v", mine)
	}
	var narrower reports.DefinitionView
	if code := pay.Do("POST", "/api/v1/reports/definitions", x.input("Payments prod", "team=payments,env=prod"), &narrower); code != 201 {
		t.Fatalf("a narrower scope: %d", code)
	}
	var fleet reports.DefinitionView
	if code := admin.Do("POST", "/api/v1/reports/definitions", x.input("Fleet", "all"), &fleet); code != 201 || fleet.Clusters != 2 {
		t.Fatalf("global admin, all clusters: %d %+v", code, fleet)
	}

	var list defList
	if code := pay.Do("GET", "/api/v1/reports/definitions", nil, &list); code != 200 || len(list.Items) != 2 {
		t.Fatalf("payments list: %d %+v", code, list.Items)
	}
	for _, d := range list.Items {
		if d.ID == fleet.ID {
			t.Fatal("the all-cluster definition is listed for team=payments")
		}
	}
	if code := admin.Do("GET", "/api/v1/reports/definitions", nil, &list); code != 200 || len(list.Items) != 3 {
		t.Fatalf("admin list: %d %d", code, len(list.Items))
	}
	if code, _ := pay.Raw("GET", "/api/v1/reports/definitions/"+fleet.ID.String(), nil); code != 404 {
		t.Fatalf("payments reads the fleet definition: %d", code)
	}
	if code, _ := pay.Raw("PUT", "/api/v1/reports/definitions/"+fleet.ID.String(), x.input("Mine now", "team=payments")); code != 404 {
		t.Fatalf("payments edits the fleet definition: %d", code)
	}
	if code, _ := pay.Raw("PUT", "/api/v1/reports/definitions/"+mine.ID.String(), x.input("Payments monthly", "all")); code != 403 {
		t.Fatalf("payments widens its definition: %d", code)
	}
	for _, path := range []string{"/api/v1/reports/definitions", "/api/v1/reports/runs"} {
		if code, _ := viewer.Raw("GET", path, nil); code != 403 {
			t.Fatalf("viewer %s: %d", path, code)
		}
	}
	if code, _ := viewer.Raw("POST", "/api/v1/reports/definitions", x.input("Viewer", "team=payments")); code != 403 {
		t.Fatalf("viewer creates: %d", code)
	}

	// December 1st: the November reports. The payments report holds pay-1
	// only, in its JSON and its HTML.
	x.r.exec(`UPDATE report_definitions SET schedule_from = $1`, ts("2026-11-02T00:00:00Z"))
	x.tick(t, "2026-12-01T08:00:00Z")
	got := runs(t, x.DB, mine.ID.String())
	if len(got) != 1 || got[0].status != "generated" {
		t.Fatalf("payments runs %v", got)
	}
	snap, err := reports.DecodeSnapshot(got[0].snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Scope.Clusters) != 1 || snap.Scope.Clusters[0].Name != "pay-1" || snap.Scope.Selector != "team=payments" ||
		strings.Contains(string(got[0].snapshot), "data-1") {
		t.Fatalf("payments snapshot scope %+v", snap.Scope)
	}
	fleetRun := runs(t, x.DB, fleet.ID.String())
	if len(fleetRun) != 1 || !strings.Contains(string(fleetRun[0].snapshot), "data-1") {
		t.Fatalf("fleet runs %v", fleetRun)
	}

	// The archive: payments views its own report (pay-1 only) and not the
	// fleet's; the admin views both.
	if code, h, body := get(t, pay, x.Srv.URL, "/api/v1/reports/runs/"+got[0].id+"/view"); code != 200 || strings.Contains(body, "data-1") ||
		!strings.Contains(body, "Payments monthly") || h.Get("X-Frame-Options") != "SAMEORIGIN" || h.Get("X-Olympos-Report-Signed-By") == "" {
		t.Fatalf("payments views its report: %d %v", code, h)
	}
	for _, p := range []string{"/view", "/pdf", ""} {
		if code, _, _ := get(t, pay, x.Srv.URL, "/api/v1/reports/runs/"+fleetRun[0].id+p); code != 404 {
			t.Errorf("payments GET fleet run%s: %d", p, code)
		}
		if code, _, _ := get(t, admin, x.Srv.URL, "/api/v1/reports/runs/"+got[0].id+p); code != 200 && !(p == "/pdf" && code == 404) {
			t.Errorf("admin GET payments run%s: %d", p, code)
		}
	}
	var rl runList
	if code := pay.Do("GET", "/api/v1/reports/runs", nil, &rl); code != 200 || len(rl.Items) != 2 {
		t.Fatalf("payments runs: %d %+v", code, rl.Items)
	}
	for _, run := range rl.Items {
		if run.DefinitionID == fleet.ID {
			t.Fatal("the fleet run is listed for team=payments")
		}
		if run.ArchiveStatus != "archived" || !strings.HasPrefix(run.SignatureKeyID, signingKey+"/") || run.ArchiveDestinationName != "reports-nfs" {
			t.Fatalf("run %+v", run)
		}
	}
	// A definition narrowed later keeps its old runs out of a narrower
	// scope: the run made over all clusters stays the admin's only.
	x.r.exec(`UPDATE report_definitions SET scope_selector = 'team=payments' WHERE id = $1`, fleet.ID)
	if code, _, _ := get(t, pay, x.Srv.URL, "/api/v1/reports/runs/"+fleetRun[0].id+"/view"); code != 404 {
		t.Fatalf("payments views a run made over all clusters: %d", code)
	}
	x.r.exec(`UPDATE report_definitions SET scope_selector = 'all' WHERE id = $1`, fleet.ID)

	// The owner's scope shrinks: January 1st, the December run of the
	// payments reports fails with report.scope_refused; the fleet's is made.
	x.r.exec(`UPDATE grants SET scope_selector = 'team=data' WHERE principal_id = $1`, payments.ID)
	x.tick(t, "2027-01-01T08:00:00Z")
	got = runs(t, x.DB, mine.ID.String())
	if len(got) != 2 || got[1].status != "failed" || got[1].snapshot != nil {
		t.Fatalf("payments runs after the scope shrank: %v", got)
	}
	var reason string
	if err := x.DB.QueryRow(ctx, `SELECT error FROM report_runs WHERE id = $1`, got[1].id).Scan(&reason); err != nil ||
		!strings.Contains(reason, "pay-admin@contoso.com, who saved the definition last, no longer holds report-admin over its scope") {
		t.Fatalf("error %q, %v", reason, err)
	}
	var events int
	if err := x.DB.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE event_type = $1 AND payload->>'definition_id' IN ($2, $3)`,
		notify.ReportScopeRefused, mine.ID.String(), narrower.ID.String()).Scan(&events); err != nil || events != 2 {
		t.Fatalf("report.scope_refused: %d, %v", events, err)
	}
	if f := runs(t, x.DB, fleet.ID.String()); len(f) != 2 || f[1].status != "generated" {
		t.Fatalf("fleet runs %v", f)
	}
	// The same once the owner is disabled, or of the other sign-in mode.
	if msg, err := reports.OwnerRefusal(ctx, x.DB, &payments.ID, "local", "team=data"); err != nil || msg == "" {
		t.Fatalf("an owner of the other sign-in mode: %q, %v", msg, err)
	}
	if msg, err := reports.OwnerRefusal(ctx, x.DB, nil, authz.EntraIssuer(apitest.TenantID), "all"); err != nil || !strings.Contains(msg, "no owner") {
		t.Fatalf("no owner: %q, %v", msg, err)
	}

	// Another report-admin of team=payments saves it and becomes its owner:
	// February's run is made.
	other := x.Login(x.Principal("pay-admin-2", "Member", "report-admin@team=payments"))
	var saved reports.DefinitionView
	if code := other.Do("PUT", "/api/v1/reports/definitions/"+mine.ID.String(), x.input("Payments monthly", "team=payments"), &saved); code != 200 ||
		saved.Owner != "pay-admin-2@contoso.com" {
		t.Fatalf("re-save: %d %+v", code, saved)
	}
	x.tick(t, "2027-02-01T08:00:00Z")
	if got = runs(t, x.DB, mine.ID.String()); len(got) != 3 || got[2].status != "generated" || got[2].start != "2027-01-01" {
		t.Fatalf("payments runs after the re-save: %v", got)
	}

	// Every create and edit is in the activity log.
	var created, edited int
	if err := x.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action = 'report.created'), count(*) FILTER (WHERE action = 'report.edited')
		FROM activity_log WHERE object_type = 'report_definition'`).Scan(&created, &edited); err != nil || created != 3 || edited != 1 {
		t.Fatalf("activity: %d created, %d edited, %v", created, edited, err)
	}
}

// The definitions are limited, in the install and per owner; disabled
// ones count, since definitions are never deleted.
func TestDefinitionLimits(t *testing.T) {
	x := newReportsEnv(t)
	x.api.MaxDefinitions, x.api.MaxDefinitionsPerOwner = 3, 2
	pay := x.Login(x.Principal("pay-admin", "Member", "report-admin@team=payments"))
	admin := x.Login(x.Principal("admin", "Member", "admin"))
	off := x.input("Off", "team=payments")
	off["enabled"] = false
	for i, in := range []map[string]any{x.input("One", "team=payments"), off} {
		if code := pay.Do("POST", "/api/v1/reports/definitions", in, nil); code != 201 {
			t.Fatalf("definition %d: %d", i, code)
		}
	}
	if code, body := pay.Raw("POST", "/api/v1/reports/definitions", x.input("Three", "team=payments")); code != 409 ||
		!strings.Contains(body, "you own 2 report definitions") {
		t.Fatalf("a third of one owner: %d %s", code, body)
	}
	if code := admin.Do("POST", "/api/v1/reports/definitions", x.input("Fleet", "all"), nil); code != 201 {
		t.Fatalf("another owner's: %d", code)
	}
	if code, body := admin.Raw("POST", "/api/v1/reports/definitions", x.input("Fleet 2", "all")); code != 409 ||
		!strings.Contains(body, "this install has 3 report definitions") {
		t.Fatalf("a fourth in the install: %d %s", code, body)
	}
	var n int
	if err := x.DB.QueryRow(context.Background(), `SELECT count(*) FROM report_definitions`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("%d definitions, %v", n, err)
	}
}

// report-admin is never granted to a guest, nor does a guest's grant
// authorize it.
func TestReportAdminGuest(t *testing.T) {
	x := newReportsEnv(t)
	ctx := context.Background()
	guest, err := authz.UpsertPrincipal(ctx, x.DB, authz.Principal{TenantID: apitest.TenantID, ObjectID: "4b9d7f0e-1c55-4f0a-9a3e-5b1f0c2d3e4f",
		UPN: "bob_fabrikam.com#EXT#@contoso.onmicrosoft.com", UserType: "Guest", AccountEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	all, _ := authz.ParseScope("all")
	if _, err := authz.CreateGrant(ctx, x.DB, guest, authz.RoleReportAdmin, all, nil); err != authz.ErrGuestReportAdmin {
		t.Fatalf("grant to a guest: %v", err)
	}
	x.r.exec(`INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'report-admin', 'all'), ($1, 'viewer', 'all')`, guest.ID)
	c := x.Login(guest)
	if code, _ := c.Raw("GET", "/api/v1/reports/definitions", nil); code != 403 {
		t.Fatalf("a guest lists reports: %d", code)
	}
	if msg, err := reports.OwnerRefusal(ctx, x.DB, &guest.ID, authz.EntraIssuer(apitest.TenantID), "all"); err != nil || msg == "" {
		t.Fatalf("a guest owner: %q, %v", msg, err)
	}
}

// The checks of a definition: every field, thresholds stored as what
// differs from the defaults, the archive destination required.
func TestDefinitionValidation(t *testing.T) {
	x := newReportsEnv(t)
	admin := x.Login(x.Principal("admin", "Member", "admin"))
	with := func(k string, v any) map[string]any {
		in := x.input("Report", "all")
		if v == nil {
			delete(in, k)
		} else {
			in[k] = v
		}
		return in
	}
	for _, c := range []struct {
		in    map[string]any
		field string
	}{
		{with("name", " "), "name"},
		{with("name", "Monthly\r\nBcc: x@evil.test"), "name"},
		{with("name", strings.Repeat("é", 121)), "name"},
		{with("type", "availability"), "type"},
		{with("type", "nope"), "type"},
		{with("scope_selector", "team==="), "scope_selector"},
		{with("cadence", "daily"), "cadence"},
		{with("send_day", 29), "send_day"},
		{with("send_time", "8:00"), "send_time"},
		{with("timezone", "Mars/Olympus"), "timezone"},
		{with("thresholds", map[string]any{"backup_success_watc": 98}), "thresholds"},
		{with("thresholds", map[string]any{"backup_success_watch": 101}), "thresholds.backup_success_watch"},
		{with("thresholds", map[string]any{"backup_success_act": 99.5}), "thresholds.backup_success_act"},
		{with("thresholds", map[string]any{"cve_mttr_act_days": 3}), "thresholds.cve_mttr_act_days"},
		{with("thresholds", map[string]any{"untested_watch": -1}), "thresholds.untested_watch"},
		{with("process_owner", strings.Repeat("x", 81)), "process_owner"},
		{with("archive_destination_id", nil), "archive_destination_id"},
		{with("archive_destination_id", "8c3a7f0e-1c55-4f0a-9a3e-5b1f0c2d3e4f"), "archive_destination_id"},
	} {
		var body struct {
			Fields map[string]string `json:"fields"`
		}
		if code := admin.Do("POST", "/api/v1/reports/definitions", c.in, &body); code != 422 || body.Fields[c.field] == "" {
			t.Errorf("%v: %d %v, want a %s error", c.in[c.field], code, body.Fields, c.field)
		}
	}
	// Recipients need Settings › Email (delivery_test.go has the rest).
	var body struct {
		Fields map[string]string `json:"fields"`
	}
	if code := admin.Do("POST", "/api/v1/reports/definitions", with("recipients", []string{"a@contoso.com"}), &body); code != 422 ||
		!strings.Contains(body.Fields["recipients"], "Settings › Email") {
		t.Errorf("recipients without email settings: %d %v", code, body.Fields)
	}

	in := x.input("  Weekly backups  ", "env = prod")
	in["type"], in["cadence"], in["send_day"], in["timezone"] = "backups", "weekly", 1, "Europe/Istanbul"
	in["thresholds"] = map[string]any{"backup_success_watch": 99, "backup_success_act": 95, "cve_mttr_watch_days": 5}
	var d reports.DefinitionView
	if code := admin.Do("POST", "/api/v1/reports/definitions", in, &d); code != 201 {
		t.Fatalf("create: %d", code)
	}
	var stored, scope, name, owner string
	if err := x.DB.QueryRow(context.Background(), `SELECT thresholds::text, scope_selector, name, process_owner FROM report_definitions WHERE id = $1`, d.ID).
		Scan(&stored, &scope, &name, &owner); err != nil {
		t.Fatal(err)
	}
	if stored != `{"backup_success_act": 95}` || scope != "env=prod" || name != "Weekly backups" || owner != "Platform team" {
		t.Fatalf("stored thresholds %s, scope %q, name %q, owner %q", stored, scope, name, owner)
	}
	if d.Thresholds.BackupSuccessAct != 95 || d.Thresholds.BackupSuccessWatch != 99 || d.Covers != "Previous week, Monday to Sunday" ||
		d.NextPeriod != "Week of 30 Nov 2026" {
		t.Fatalf("view %+v", d)
	}
}

// Disabling stops the runs; enabling again starts from now, without the
// periods sent while it was off. Each is its own activity entry.
func TestDefinitionEnable(t *testing.T) {
	x := newReportsEnv(t)
	ctx := context.Background()
	admin := x.Login(x.Principal("admin", "Member", "admin"))
	var d reports.DefinitionView
	if code := admin.Do("POST", "/api/v1/reports/definitions", x.input("Fleet", "all"), &d); code != 201 {
		t.Fatalf("create: %d", code)
	}
	off := x.input("Fleet", "all")
	off["enabled"] = false
	if code := admin.Do("PUT", "/api/v1/reports/definitions/"+d.ID.String(), off, &d); code != 200 || d.Enabled || d.NextSendAt != nil {
		t.Fatalf("disable: %d %+v", code, d)
	}
	x.r.exec(`UPDATE report_definitions SET schedule_from = $1`, ts("2026-10-02T00:00:00Z"))
	x.tick(t, "2026-12-01T08:00:00Z")
	if got := runs(t, x.DB, d.ID.String()); len(got) != 0 {
		t.Fatalf("a disabled definition ran: %v", got)
	}
	on := x.input("Fleet", "all")
	on["enabled"] = true
	before := time.Now().Add(-time.Minute)
	if code := admin.Do("PUT", "/api/v1/reports/definitions/"+d.ID.String(), on, &d); code != 200 || !d.Enabled {
		t.Fatalf("enable: %d %+v", code, d)
	}
	var from time.Time
	if err := x.DB.QueryRow(ctx, `SELECT schedule_from FROM report_definitions WHERE id = $1`, d.ID).Scan(&from); err != nil || from.Before(before) {
		t.Fatalf("schedule_from %v after enabling, %v", from, err)
	}
	var actions string
	if err := x.DB.QueryRow(ctx, `SELECT string_agg(action, ',' ORDER BY at) FROM activity_log WHERE object_id = $1`, d.ID.String()).Scan(&actions); err != nil ||
		actions != "report.created,report.disabled,report.enabled" {
		t.Fatalf("activity %q, %v", actions, err)
	}
}

// A failed archive goes back to pending, once, with an activity entry; a
// run whose archive did not fail cannot be retried.
func TestRetryArchive(t *testing.T) {
	x := newReportsEnv(t)
	ctx := context.Background()
	payments := x.Login(x.Principal("pay-admin", "Member", "report-admin@team=payments"))
	data := x.Login(x.Principal("data-admin", "Member", "report-admin@team=data"))
	var d reports.DefinitionView
	if code := payments.Do("POST", "/api/v1/reports/definitions", x.input("Payments", "team=payments"), &d); code != 201 {
		t.Fatalf("create: %d", code)
	}
	x.r.exec(`UPDATE report_definitions SET schedule_from = $1`, ts("2026-11-02T00:00:00Z"))
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, d.ID.String())[0]
	if code, body := payments.Raw("POST", "/api/v1/reports/runs/"+run.id+"/retry-archive", nil); code != 409 || !strings.Contains(body, "archived") {
		t.Fatalf("retry of an archived run: %d %s", code, body)
	}
	// A run whose archive failed (as Archiver.failed leaves it).
	x.r.exec(`INSERT INTO report_runs (definition_id, period_start, period_end, send_at) VALUES ($1, '2026-10-01', '2026-10-31', '2026-11-01T08:00:00Z')`, d.ID)
	var failed string
	if err := x.DB.QueryRow(ctx, `UPDATE report_runs SET status = 'generated', snapshot = '{}', generated_at = now(), archive_status = 'failed',
		archive_attempts = 10, archive_error = 'destination unreachable', archive_retry_at = now() + interval '4 hours'
		WHERE definition_id = $1 AND period_start = '2026-10-01' RETURNING id::text`, d.ID).Scan(&failed); err != nil {
		t.Fatal(err)
	}
	if code, _ := data.Raw("POST", "/api/v1/reports/runs/"+failed+"/retry-archive", nil); code != 404 {
		t.Fatalf("retry outside the scope: %d", code)
	}
	var v reports.RunView
	if code := payments.Do("POST", "/api/v1/reports/runs/"+failed+"/retry-archive", nil, &v); code != 200 || v.ArchiveStatus != "pending" ||
		v.ArchiveAttempts != 0 || v.ArchiveError != "" {
		t.Fatalf("retry: %d %+v", code, v)
	}
	var retryAt *time.Time
	var logged int
	if err := x.DB.QueryRow(ctx, `SELECT archive_retry_at, (SELECT count(*) FROM activity_log WHERE action = 'report.archive_retried' AND object_id = $1::text)
		FROM report_runs WHERE id = $1::uuid`, failed).Scan(&retryAt, &logged); err != nil || retryAt != nil || logged != 1 {
		t.Fatalf("retry_at %v, %d entries, %v", retryAt, logged, err)
	}
	if code, _ := payments.Raw("POST", "/api/v1/reports/runs/"+failed+"/retry-archive", nil); code != 409 {
		t.Fatalf("a second retry while pending: %d", code)
	}
}

// The preview renders live data for the last full period, sandboxed, and
// needs the scope like a save.
func TestPreview(t *testing.T) {
	x := newReportsEnv(t)
	payments := x.Login(x.Principal("pay-admin", "Member", "report-admin@team=payments"))
	preview := func(name, scope string) (int, http.Header, string) {
		in := x.input(name, scope)
		delete(in, "archive_destination_id")
		b, _ := json.Marshal(in)
		return get(t, payments, x.Srv.URL, "/api/v1/reports/preview?definition="+url.QueryEscape(string(b)))
	}
	code, h, body := preview("Payments draft", "team=payments")
	if code != 200 || !strings.HasPrefix(h.Get("Content-Security-Policy"), "sandbox;") || h.Get("X-Frame-Options") != "SAMEORIGIN" ||
		!strings.Contains(body, "Payments draft") || strings.Contains(body, "data-1") {
		t.Fatalf("preview: %d %v", code, h)
	}
	if code, _, _ := preview("Wide", "all"); code != 403 {
		t.Fatalf("preview over all clusters: %d", code)
	}
	if code, _, _ := get(t, payments, x.Srv.URL, "/api/v1/reports/preview?definition=nope"); code != 400 {
		t.Fatalf("preview of garbage: %d", code)
	}
	// Previews are bounded: MaxPreviews at once, each for PreviewTimeout.
	release := reports.HoldPreviewsForTest()
	code, h, body = preview("Payments draft", "team=payments")
	release()
	if code != 429 || h.Get("Retry-After") == "" || !strings.Contains(body, "try again") {
		t.Fatalf("a preview while the others run: %d %v %s", code, h, body)
	}
	restore := reports.PreviewTimeoutForTest(time.Nanosecond)
	code, _, body = preview("Payments draft", "team=payments")
	restore()
	if code != 503 || !strings.Contains(body, "took longer than") {
		t.Fatalf("a preview past its timeout: %d %s", code, body)
	}
	if code, _, _ := preview("Payments draft", "team=payments"); code != 200 {
		t.Fatalf("a preview after them: %d", code)
	}
	var n int
	if err := x.DB.QueryRow(context.Background(), `SELECT count(*) FROM report_definitions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a preview saved something: %d %v", n, err)
	}
}
