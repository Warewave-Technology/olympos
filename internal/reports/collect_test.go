package reports_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Canary values: secrets, credentials and command lines in every table the
// collector reads or joins. None of them may reach a snapshot or a report.
var canaries = []string{
	"CANARY-label-token",       // a cluster label other than team and env
	"CANARY-engine-option",     // a backup job's engine options
	"CANARY-run-error",         // a backup run's error
	"CANARY-cred-user",         // a stored credential
	"CANARY-cred-cipher",       // gitleaks:allow
	"CANARY-secret-id-ref",     // a vault's AppRole reference
	"CANARY-justification",     // a change request
	"CANARY-secret-path",       // the secret of a change made outside Olympos
	"CANARY_CONFIGMAP_KEY",     // a ConfigMap key with a credential
	"CANARY-finding-title",     // a finding's title
	"CANARY-finding-detail",    // a finding's details
	"CANARY-cmdline-password",  // gitleaks:allow — a runtime event's command line
	"CANARY-incident-note",     // a runtime incident note
	"CANARY-vuln-title",        // a CVE title
	"CANARY-upn@example.com",   // a person
	"CANARY-sensor-reason",     // a runtime sensor's reason
	"CANARY-restore-why",       // a restore request's justification
	"CANARY-scenario-selector", // a scenario's selector
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func scheduler(db *store.DB, now *time.Time) *reports.Scheduler {
	return &reports.Scheduler{DB: db, Log: quiet(), Now: func() time.Time { return *now }, Issuer: authz.IssuerLocal}
}

// definition inserts a report definition, owned by a local admin with
// scope all (the scheduler makes a run only while its owner holds the
// scope; scope_test.go).
func definition(r raw, typ, cadence string, sendDay int, tz, selector string, from time.Time) string {
	owner := r.id(`INSERT INTO principals (issuer, subject, upn_snapshot, display_name_snapshot, user_type, account_enabled)
		VALUES ('local', gen_random_uuid()::text, 'owner@contoso.com', 'owner', 'Member', true) RETURNING id::text`)
	r.exec(`INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'admin', 'all')`, owner)
	return r.id(`INSERT INTO report_definitions (name, type, cadence, send_day, send_time, timezone, scope_selector, schedule_from, owner_principal_id)
		VALUES ('Report', $1, $2, $3, '08:00', $4, $5, $6, $7) RETURNING id::text`, typ, cadence, sendDay, tz, selector, from, owner)
}

type runRow struct {
	id, start, end, status string
	late                   bool
	snapshot               []byte
	sum                    string
}

func (r runRow) String() string {
	return fmt.Sprintf("{%s..%s %s late=%v %d bytes}", r.start, r.end, r.status, r.late, len(r.snapshot))
}

func runs(t *testing.T, db *store.DB, def string) []runRow {
	t.Helper()
	rows, err := db.Query(context.Background(), `SELECT id::text, period_start::text, period_end::text, status, late,
		snapshot, data_sha256 FROM report_runs WHERE definition_id = $1 ORDER BY period_start`, def)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []runRow
	for rows.Next() {
		var x runRow
		if err := rows.Scan(&x.id, &x.start, &x.end, &x.status, &x.late, &x.snapshot, &x.sum); err != nil {
			t.Fatal(err)
		}
		out = append(out, x)
	}
	return out
}

// From raw tables through the rollup and the scheduler to the snapshot and
// the HTML: the numbers and names the rules need are there, and no canary.
func TestSnapshotFromRawTables(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}

	prod := r.id(`INSERT INTO clusters (name, labels, api_version, runtime_enabled)
		VALUES ('prod-1', '{"team":"payments","env":"prod","token":"CANARY-label-token"}', 'v1.29.4', true) RETURNING id::text`)
	edge := r.id(`INSERT INTO clusters (name, labels, api_version) VALUES ('edge-1', '{}', 'v1.35.1') RETURNING id::text`)
	for _, tg := range []struct{ id, cluster, engine, status string }{
		{"pg-a", prod, "postgresql", "configured"}, {"pg-b", prod, "postgresql", "configured"},
		{"pg-nojob", edge, "postgresql", "candidate"}, {"vault-x", prod, "openbao", "configured"},
	} {
		r.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine, status) VALUES ($1, $2, 'data', $1, 5432, $3, $4)`,
			tg.id, tg.cluster, tg.engine, tg.status)
	}
	cred := r.id(`INSERT INTO credentials (kind, ciphertext, wrapped_dek, username) VALUES ('stored', 'CANARY-cred-cipher', 'x', 'CANARY-cred-user')
		RETURNING id::text`)
	dest := r.id(`INSERT INTO destinations (name, account, container, auth) VALUES ('d1', 'a', 'c', 'managed_identity') RETURNING id::text`)
	jobA := r.id(`INSERT INTO backup_jobs (target_id, destination_id, credential_id, cron, enabled, engine_options)
		VALUES ('pg-a', $1, $2, '0 2 * * *', true, '{"password":"CANARY-engine-option"}') RETURNING id::text`, dest, cred)
	jobB := r.id(`INSERT INTO backup_jobs (target_id, destination_id, cron, enabled) VALUES ('pg-b', $1, '0 2 * * *', true) RETURNING id::text`, dest)
	run := func(job, status string, sched time.Time) string {
		return r.id(`INSERT INTO backup_runs (job_id, trigger, status, scheduled_for, started_at, finished_at, error)
			VALUES ($1, 'schedule', $2, $3, $3, $3::timestamptz + interval '5 minutes', $4) RETURNING id::text`,
			job, status, sched, map[bool]string{true: "CANARY-run-error"}[status == "failed"])
	}
	var source string
	for dd := 1; dd <= 30; dd++ {
		s := nov(dd, "02:00")
		status := "succeeded"
		if dd >= 20 && dd%2 == 0 {
			status = "failed" // pg-a: six failures, the last on the 30th
		}
		id := run(jobA, status, s)
		if dd == 2 {
			source = id
		}
		run(jobB, "succeeded", s)
	}
	maker := r.id(`INSERT INTO principals (tenant_id, object_id, upn_snapshot) VALUES ('t', 'maker', 'CANARY-upn@example.com') RETURNING id::text`)
	checker := r.id(`INSERT INTO principals (tenant_id, object_id) VALUES ('t', 'checker') RETURNING id::text`)
	r.exec(`INSERT INTO restore_requests (source_run_id, source_destination_id, source_copy_run_id, engine, target_id,
		maker_principal_id, checker_principal_id, justification, status, expires_at, finished_at)
		VALUES ($1, $2, $1, 'postgresql', 'pg-a', $3, $4, 'CANARY-restore-why', 'succeeded', $5::timestamptz + interval '1 day', $5)`,
		source, dest, maker, checker, nov(10, "10:00"))

	// A customer-facing scenario at 95 %: below its SLO.
	scen := r.id(`INSERT INTO scenarios (name, type, run_on_selector) VALUES ('checkout', 'http', 'CANARY-scenario-selector') RETURNING id::text`)
	for dd := 1; dd <= 30; dd++ {
		r.exec(`INSERT INTO synthetic_hourly (scenario_id, cluster_id, hour, runs, passed, failed) VALUES ($1, $2, $3, 20, 19, 1)`,
			scen, prod, nov(dd, "12:00"))
	}

	// A fixable critical CVE in a running image of prod-1.
	r.exec(`INSERT INTO images (digest, repo, tags) VALUES ('sha256:aaa', 'payments-api', '{2.14.1}')`)
	r.exec(`INSERT INTO image_usage (digest, cluster_id, namespace, workload_kind, workload_name, container, image)
		VALUES ('sha256:aaa', $1, 'payments', 'Deployment', 'api', 'api', 'payments-api:2.14.1')`, prod)
	r.exec(`INSERT INTO image_vulns (digest, cve_id, severity, package, installed, fixed_in, title, first_seen_at)
		VALUES ('sha256:aaa', 'CVE-2026-1', 'critical', 'openssl', '3.0.1', '3.0.15', 'CANARY-vuln-title', '2026-11-05')`)

	// A credential in a ConfigMap; a production namespace without default-deny.
	r.exec(`INSERT INTO findings (source, cluster_id, control_id, severity, resource_ref, title, details, first_seen_at)
		VALUES ('sensitive-data', $1, 'generic-api-key', 'high', 'orders/app-config:CANARY_CONFIGMAP_KEY',
		'CANARY-finding-title', '{"rule_description":"CANARY-finding-detail"}', '2026-11-10')`, prod)
	r.exec(`INSERT INTO network_policy_status (cluster_id, namespace, default_deny) VALUES ($1, 'payments', false), ($1, 'ops', true)`, prod)

	// Secret changes: one applied without a checker, one outside Olympos.
	vault := r.id(`INSERT INTO vaults (target_id, provider, status, secret_id_ref) VALUES ('vault-x', 'openbao', 'configured',
		'kv://kv/CANARY-secret-id-ref') RETURNING id::text`)
	r.exec(`UPDATE vaults SET created_at = '2026-10-01' WHERE id = $1`, vault)
	r.exec(`INSERT INTO change_requests (vault_id, maker_principal_id, justification, status, expires_at, applied_at)
		VALUES ($1, $2, 'CANARY-justification', 'applied', $3, $3)`, vault, maker, nov(5, "10:00"))
	r.exec(`INSERT INTO activity_log (at, actor_kind, action, object_type, object_id, cluster_id, details)
		VALUES ($1, 'system', 'vault.unmanaged_write', 'vault', $2, $3, '{"secret":"CANARY-secret-path"}')`, nov(6, "10:00"), vault, prod)

	// Runtime: a critical incident open and not acknowledged at period end,
	// with an event whose (redacted) command line and a note hold canaries;
	// a sensor down since the 25th.
	inc := r.id(`INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity,
		first_seen_at, last_seen_at, created_at) VALUES ($1, 'Terminal shell in container', 'payments', 'Deployment', 'api', 'critical', $2, $2, $2)
		RETURNING id::text`, prod, nov(20, "10:00"))
	r.exec(`INSERT INTO runtime_events (cluster_id, event_id, incident_id, rule, priority, severity, event_time, process)
		VALUES ($1, 'e1', $2, 'Terminal shell in container', 'Critical', 'critical', $3,
		'{"redacted_cmdline":"mysql -pCANARY-cmdline-password"}')`, prod, inc, nov(20, "10:00"))
	r.exec(`INSERT INTO runtime_incident_notes (incident_id, author_id, body) VALUES ($1, $2, 'CANARY-incident-note')`, inc, maker)
	r.exec(`INSERT INTO runtime_sensors (cluster_id, node, state, reason, state_since) VALUES
		($1, 'node-1', 'driver_failed', 'CANARY-sensor-reason', '2026-11-25'), ($1, 'node-2', 'running', '', '2026-11-01')`, prod)

	r.exec(`INSERT INTO grants (principal_id, role, granted_at, stale) VALUES ($1, 'viewer', '2026-10-01', true)`, checker)

	// The rollup on the night of the 1st (the back-fill and the state of
	// the 30th), then the scheduler at the send time: 1 December 08:00 in
	// Istanbul, 05:00 UTC.
	now := ts("2026-12-01T03:00:00Z")
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	def := definition(r, "executive", "monthly", 1, "Europe/Istanbul", "all", ts("2026-11-02T00:00:00Z"))
	now = ts("2026-12-01T05:00:00Z")
	sch := scheduler(db, &now)
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got := runs(t, db, def)
	if len(got) != 1 || got[0].start != "2026-11-01" || got[0].end != "2026-11-30" || got[0].status != "generated" || got[0].late {
		t.Fatalf("runs %+v", got)
	}
	sum := sha256.Sum256(got[0].snapshot)
	if got[0].sum != hex.EncodeToString(sum[:]) {
		t.Fatal("data_sha256 is not the snapshot's")
	}
	snap, err := reports.DecodeSnapshot(got[0].snapshot)
	if err != nil {
		t.Fatal(err)
	}
	html, err := reports.RenderRun(ctx, db, uuid.MustParse(got[0].id))
	if err != nil {
		t.Fatal(err)
	}
	var pdfText string
	if p := reports.PDFForTest(t); p != nil {
		pdf, err := p.RenderRunPDF(ctx, db, uuid.MustParse(got[0].id))
		if err != nil {
			t.Fatal(err)
		}
		if pdfText = reports.PDFTextForTest(t, pdf); !strings.Contains(pdfText, "November 2026") {
			t.Error("the PDF lacks its period")
		}
	}
	// The email and the Slack post of the run (milestone G): its HTML, text
	// and headers, and the Slack blocks.
	msg, err := reports.ReportEmail(snap, reports.EmailOptions{To: []string{"cto@contoso.com"}, Link: "https://olympos.contoso.test/reports",
		MaxAttachmentBytes: 10 << 20, DataSHA256: got[0].sum})
	if err != nil {
		t.Fatal(err)
	}
	mime, err := email.Build(&email.Settings{FromName: "Olympos", FromAddress: "olympos@contoso.com"}, msg)
	if err != nil {
		t.Fatal(err)
	}
	slackJSON, err := json.Marshal(reports.SlackBlocks(snap, "https://olympos.contoso.test/reports"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg.Text, "November 2026") || !strings.Contains(string(slackJSON), "November 2026") {
		t.Error("the email or the Slack post lacks its period")
	}
	// The canaries are in the database, and not in the report.
	for _, c := range canaries {
		if n := count(t, db, `SELECT count(*) FROM (
			SELECT labels::text AS v FROM clusters UNION ALL SELECT engine_options::text FROM backup_jobs
			UNION ALL SELECT error FROM backup_runs UNION ALL SELECT username FROM credentials
			UNION ALL SELECT encode(ciphertext, 'escape') FROM credentials UNION ALL SELECT secret_id_ref FROM vaults
			UNION ALL SELECT justification FROM change_requests UNION ALL SELECT details::text FROM activity_log
			UNION ALL SELECT resource_ref || title || details::text FROM findings UNION ALL SELECT process::text FROM runtime_events
			UNION ALL SELECT body FROM runtime_incident_notes UNION ALL SELECT title FROM image_vulns
			UNION ALL SELECT upn_snapshot FROM principals UNION ALL SELECT reason FROM runtime_sensors
			UNION ALL SELECT justification FROM restore_requests UNION ALL SELECT run_on_selector FROM scenarios) x
			WHERE v LIKE '%' || $1 || '%'`, c); n == 0 {
			t.Errorf("canary %s is not in the fixtures", c)
		}
		if strings.Contains(string(got[0].snapshot), c) {
			t.Errorf("canary %s in the snapshot JSON", c)
		}
		if strings.Contains(string(html), c) {
			t.Errorf("canary %s in the HTML", c)
		}
		if strings.Contains(pdfText, c) {
			t.Errorf("canary %s in the PDF", c)
		}
		for what, v := range map[string]string{"email HTML": msg.HTML, "email text": msg.Text, "email": string(mime),
			"email subject": msg.Subject, "Slack payload": string(slackJSON)} {
			if strings.Contains(v, c) {
				t.Errorf("canary %s in the %s", c, what)
			}
		}
	}

	c := snap.Current
	check := func(name string, got, want any) {
		t.Helper()
		if g, w := strings.TrimSpace(strings.ReplaceAll(sprint(got), " ", " ")), sprint(want); g != w {
			t.Errorf("%s: %s, want %s", name, g, w)
		}
	}
	check("period", []string{snap.Period.Label, snap.Period.UTCStart, snap.Period.UTCEnd, snap.Period.NextSendAt},
		[]string{"November 2026", "2026-11-01", "2026-12-01", "2027-01-01T08:00:00+03:00"})
	check("generated", snap.Report.GeneratedAt, "2026-12-01T08:00:00+03:00")
	check("scope", len(snap.Scope.Clusters), 2)
	check("runs", []int64{c.Backups.Runs.Num, c.Backups.Runs.Den}, []int64{54, 60})
	check("coverage", []int64{c.Backups.Coverage.Num, c.Backups.Coverage.Den}, []int64{2, 4})
	check("availability", []int64{c.Availability.Availability.Num, c.Availability.Availability.Den, c.Availability.SLOMet.Num}, []int64{570, 600, 0})
	check("critical open", []int64{c.Security.CriticalOpen.N, c.Security.FixableCriticals.N}, []int64{1, 1})
	check("configmap credentials", c.Security.ConfigMapCredentials.N, 1)
	check("no default-deny", []int64{c.Security.NoDefaultDeny.N, c.Security.NoDefaultDenyProd}, []int64{1, 1})
	check("runtime", []int64{c.Runtime.Opened.Critical, c.Runtime.Unacknowledged.N, c.Runtime.Sensors, c.Runtime.SensorsNotRunning},
		[]int64{1, 1, 2, 1})
	check("change", []int64{c.Change.Unapproved, c.Change.Outside, c.Change.Restores}, []int64{1, 1, 1})
	check("platform", []int64{c.Platform.Clusters, c.Platform.PastEOL}, []int64{2, 1})

	o := snap.Objects
	names := func(l []reports.Object) []string {
		out := []string{}
		for _, x := range l {
			out = append(out, x.Name+"@"+strings.Join(x.Teams, "+"))
		}
		return out
	}
	check("no job", names(o.NoJob), []string{"pg-nojob@Unassigned", "vault-x@payments"})
	check("untested", names(o.Untested), []string{"pg-b@payments"})
	check("failing", names(o.FailingJobs), []string{"pg-a (postgresql)@payments"})
	check("rpo missed", names(o.RPOMissed), []string{"pg-a@payments"}) // a gap of 48 h against 36 h
	check("fixable", names(o.FixableCVEs), []string{"payments-api:2.14.1@payments"})
	check("fixable detail", o.FixableCVEs[0].Detail, "openssl 3.0.15")
	check("configmaps", names(o.ConfigMapCredentials), []string{"orders@payments"})
	check("default-deny", names(o.NoDefaultDenyProd), []string{"payments@payments"})
	check("past EOL", names(o.PastEOL), []string{"prod-1@payments"})
	check("slo", names(o.SLOMissed), []string{"checkout@payments"})
	check("unapproved", names(o.Unapproved), []string{"vault-x@payments"})
	check("outside", names(o.Outside), []string{"vault-x@payments"})
	check("unacknowledged", names(o.Unacknowledged), []string{"payments/api@payments"})
	check("sensors", names(o.SensorsDown), []string{"node-1@payments"})

	status := map[string]string{}
	for _, a := range snap.Summary.Areas {
		status[a.Area] = string(a.Status)
	}
	check("status", status, map[string]string{"Availability": "act", "Backups": "act", "Change control": "act", "Platform": "act",
		"Recoverability": "act", "Runtime": "act", "Security": "act"}) // no CVE fixed; the open one is 26 days old
	var acts []string
	for _, a := range snap.Summary.Actions {
		acts = append(acts, a.Rule+" "+a.Owner+" "+a.Due)
	}
	check("actions", acts, []string{"C1 Platform team 2026-12-14", "C3 payments 2026-12-14", "R1 payments 2026-12-14",
		"B1 Unassigned +1 team 2026-12-14", "B2 payments 2026-12-14"})
	for _, want := range []string{"Top actions for December 2026", "Bring 1 database back within their RPO: pg-a (worst gap 48\u00a0h vs 36\u00a0h)",
		"<td class=\"mono\">pg-a (postgresql)</td>",
		"Investigate 1 secret change applied without approval: vault-x"} {
		if !strings.Contains(string(html), want) {
			t.Errorf("HTML lacks %q", want)
		}
	}

	// A second pass changes nothing; the run is append-only.
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if again := runs(t, db, def); len(again) != 1 || string(again[0].snapshot) != string(got[0].snapshot) {
		t.Fatal("a second pass changed the runs")
	}
	if _, err := db.Exec(ctx, `UPDATE report_runs SET snapshot = 'x' WHERE id = $1`, got[0].id); err == nil {
		t.Error("a snapshot was changed")
	}
	if _, err := db.Exec(ctx, `UPDATE report_runs SET period_start = '2026-10-01' WHERE id = $1`, got[0].id); err == nil {
		t.Error("a run's period was changed")
	}
	if _, err := db.Exec(ctx, `DELETE FROM report_runs WHERE id = $1`, got[0].id); err == nil {
		t.Error("a run was deleted")
	}
	if _, err := db.Exec(ctx, `UPDATE report_runs SET status = 'sent' WHERE id = $1`, got[0].id); err != nil {
		t.Errorf("status of a generated run: %v", err)
	}
	if _, err := db.Exec(ctx, `DELETE FROM report_definitions WHERE id = $1`, def); err == nil {
		t.Error("a definition was deleted")
	}
}

// A team-scoped report holds its clusters only.
func TestSnapshotScope(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	r.exec(`INSERT INTO clusters (name, labels, api_version) VALUES ('pay-1', '{"team":"payments"}', 'v1.29.1'),
		('data-1', '{"team":"data"}', 'v1.29.1')`)
	now := ts("2026-12-01T03:00:00Z")
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	def := definition(r, "executive", "monthly", 1, "UTC", "team=payments", ts("2026-11-02T00:00:00Z"))
	now = ts("2026-12-01T08:00:00Z")
	if err := scheduler(db, &now).Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got := runs(t, db, def)
	if len(got) != 1 {
		t.Fatalf("runs %+v", got)
	}
	snap, err := reports.DecodeSnapshot(got[0].snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Scope.Clusters) != 1 || snap.Scope.Clusters[0].Name != "pay-1" || snap.Current.Platform.Clusters != 1 {
		t.Fatalf("scope %+v, platform %+v", snap.Scope, snap.Current.Platform)
	}
	if strings.Contains(string(got[0].snapshot), "data-1") {
		t.Fatal("a cluster outside the scope is in the snapshot")
	}
	// Access review is install-wide: no data in a team scope.
	if snap.Current.Access.PrincipalsActive.Coverage != reports.CoverageNone {
		t.Fatalf("access %+v", snap.Current.Access)
	}
}

// Late runs: a weekly report sent on Mondays at 08:00 in Istanbul. The
// server makes the run of 2–8 November on time, is down from the 10th to
// Wednesday the 25th, and on start makes the two runs it missed, marked
// late, each for its own week; the week of the 23rd is not due yet.
func TestLateRuns(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	def := definition(r, "backups", "weekly", 1, "Europe/Istanbul", "all", ts("2026-11-03T00:00:00Z"))
	now := ts("2026-11-09T05:00:00Z") // Monday 08:00 in Istanbul
	sch := scheduler(db, &now)
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	now = ts("2026-11-25T12:00:00Z")
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got := runs(t, db, def)
	type want struct {
		start, end string
		late       bool
	}
	wants := []want{{"2026-11-02", "2026-11-08", false}, {"2026-11-09", "2026-11-15", true}, {"2026-11-16", "2026-11-22", true}}
	if len(got) != len(wants) {
		t.Fatalf("runs %+v", got)
	}
	var prev *reports.Snapshot
	for i, w := range wants {
		g := got[i]
		if g.start != w.start || g.end != w.end || g.late != w.late || g.status != "generated" {
			t.Errorf("run %d: %+v, want %+v", i, g, w)
			continue
		}
		snap, err := reports.DecodeSnapshot(g.snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if snap.Report.Late != w.late || snap.Period.Start != w.start || snap.Period.UTCStart != w.start {
			t.Errorf("run %d snapshot: late %v, period %+v", i, snap.Report.Late, snap.Period)
		}
		html, err := reports.RenderHTML(snap)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(html), "made late") != w.late {
			t.Errorf("run %d: late note %v", i, !w.late)
		}
		// No data before the rollup ever ran: "no data", never zeros.
		if snap.Current.Backups.Runs.Coverage != reports.CoverageNone || !strings.Contains(string(html), "no data") {
			t.Errorf("run %d: %+v", i, snap.Current.Backups.Runs)
		}
		// "vs previous" is the previous run's snapshot.
		if prev != nil {
			a, _ := (&reports.Snapshot{Current: *snap.Previous}).Encode()
			b, _ := (&reports.Snapshot{Current: prev.Current}).Encode()
			if string(a) != string(b) {
				t.Errorf("run %d: previous facts are not the previous run's", i)
			}
		}
		prev = snap
	}
	// A disabled definition makes no run; enabled again, it starts from
	// schedule_from, not from where it stopped.
	r.exec(`UPDATE report_definitions SET enabled = false WHERE id = $1`, def)
	now = ts("2026-12-08T06:00:00Z")
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(runs(t, db, def)); n != 3 {
		t.Fatalf("disabled: %d runs", n)
	}
	r.exec(`UPDATE report_definitions SET enabled = true, schedule_from = $2 WHERE id = $1`, def, now)
	now = ts("2026-12-14T05:00:00Z")
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got = runs(t, db, def)
	if len(got) != 4 || got[3].start != "2026-12-07" || got[3].late {
		t.Fatalf("re-enabled: %+v", got[len(got)-1])
	}
}

// A run waits for its data: a monthly report in UTC+14 is due before the
// last UTC day of its period is over; it is queued at its send time and
// collected once the day is rolled up.
func TestRunWaitsForData(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	def := definition(r, "executive", "monthly", 1, "Pacific/Kiritimati", "all", ts("2026-11-02T00:00:00Z"))
	now := ts("2026-11-30T18:05:00Z") // 1 December 08:05 in Kiritimati
	sch := scheduler(db, &now)
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got := runs(t, db, def); len(got) != 1 || got[0].status != "queued" || got[0].late {
		t.Fatalf("runs %+v", got)
	}
	now = ts("2026-12-01T01:31:00Z") // the 30th's UTC day rolled up
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got := runs(t, db, def); got[0].status != "generated" || got[0].late {
		t.Fatalf("runs %+v", got)
	}
}

func sprint(v any) string { return fmt.Sprint(v) }
