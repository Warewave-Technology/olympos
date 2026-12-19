package reports_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"runtime"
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
	"CANARY-label-token",        // a cluster label other than team and env
	"CANARY-engine-option",      // a backup job's engine options
	"CANARY-run-error",          // a backup run's error
	"CANARY-cred-user",          // a stored credential
	"CANARY-cred-cipher",        // gitleaks:allow
	"CANARY-secret-id-ref",      // a vault's AppRole reference
	"CANARY-justification",      // a change request
	"CANARY-secret-path",        // the secret of a change made outside Olympos
	"CANARY_CONFIGMAP_KEY",      // a ConfigMap key with a credential
	"CANARY-finding-title",      // a finding's title
	"CANARY-finding-detail",     // a finding's details
	"CANARY-cmdline-password",   // gitleaks:allow — a runtime event's command line
	"CANARY-incident-note",      // a runtime incident note
	"CANARY-vuln-title",         // a CVE title
	"CANARY-upn@example.com",    // a person
	"CANARY-sensor-reason",      // a runtime sensor's reason
	"CANARY-restore-why",        // a restore request's justification
	"CANARY-scenario-selector",  // a scenario's selector
	"CANARY-decision-comment",   // a change request's decision
	"CANARY-cr-failure",         // a change request's failure
	"CANARY-scenario-url",       // a scenario step's URL
	"CANARY-scenario-header",    // a scenario step's header
	"CANARY-synthetic-response", // a synthetic step's response excerpt
	"CANARY-synthetic-error",    // a synthetic step's error
	"CANARY-scan-error",         // an image's scan error
	"CANARY-kyverno-ref",        // a Kyverno finding's resource
	"CANARY-drift-ref",          // a drift finding's resource (a secret path)
	"CANARY-dest-account",       // an archive destination's account
	"CANARY-dest-path",          // an archive destination's path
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
	dest := r.id(`INSERT INTO destinations (name, account, container, auth) VALUES ('d1', 'CANARY-dest-account', 'c', 'managed_identity')
		RETURNING id::text`)
	r.exec(`INSERT INTO destinations (name, kind, account, container, auth, path) VALUES ('d2', 'nfs', '', '', 'none', '/srv/CANARY-dest-path')`)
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
	r.exec(`INSERT INTO scenario_steps (scenario_id, position, kind, spec) VALUES ($1, 0, 'http',
		'{"url":"https://CANARY-scenario-url.contoso.test/pay","headers":{"X-Api-Key":"CANARY-scenario-header"}}')`, scen)
	srun := r.id(`INSERT INTO synthetic_runs (scenario_id, cluster_id, scheduled_for, status) VALUES ($1, $2, $3, 'failed') RETURNING id::text`,
		scen, prod, nov(12, "12:00"))
	r.exec(`INSERT INTO synthetic_step_results (run_id, position, status, excerpt, error)
		VALUES ($1, 0, 'failed', 'CANARY-synthetic-response', 'CANARY-synthetic-error')`, srun)

	// A fixable critical CVE in a running image of prod-1.
	r.exec(`INSERT INTO images (digest, repo, tags, scan_error) VALUES ('sha256:aaa', 'payments-api', '{2.14.1}', 'CANARY-scan-error')`)
	r.exec(`INSERT INTO image_usage (digest, cluster_id, namespace, workload_kind, workload_name, container, image)
		VALUES ('sha256:aaa', $1, 'payments', 'Deployment', 'api', 'api', 'payments-api:2.14.1')`, prod)
	r.exec(`INSERT INTO image_vulns (digest, cve_id, severity, package, installed, fixed_in, title, first_seen_at)
		VALUES ('sha256:aaa', 'CVE-2026-1', 'critical', 'openssl', '3.0.1', '3.0.15', 'CANARY-vuln-title', '2026-11-05')`)

	// A credential in a ConfigMap; a production namespace without default-deny.
	r.exec(`INSERT INTO findings (source, cluster_id, control_id, severity, resource_ref, title, details, first_seen_at)
		VALUES ('sensitive-data', $1, 'generic-api-key', 'high', 'orders/app-config:CANARY_CONFIGMAP_KEY',
		'CANARY-finding-title', '{"rule_description":"CANARY-finding-detail"}', '2026-11-10')`, prod)
	r.exec(`INSERT INTO network_policy_status (cluster_id, namespace, default_deny) VALUES ($1, 'payments', false), ($1, 'ops', true)`, prod)
	// A Kyverno failure and a drift finding, whose resources are not read.
	r.exec(`INSERT INTO findings (source, cluster_id, control_id, severity, resource_ref, title, first_seen_at) VALUES
		('kyverno', $1, 'require-limits', 'medium', 'payments/Deployment/CANARY-kyverno-ref', 'limits', '2026-11-10'),
		('vault-drift', $1, 'drift', 'high', 'kv/data/CANARY-drift-ref', 'drift', '2026-11-10')`, prod)

	// Secret changes: one applied without a checker, one outside Olympos.
	vault := r.id(`INSERT INTO vaults (target_id, provider, status, secret_id_ref) VALUES ('vault-x', 'openbao', 'configured',
		'kv://kv/CANARY-secret-id-ref') RETURNING id::text`)
	r.exec(`UPDATE vaults SET created_at = '2026-10-01' WHERE id = $1`, vault)
	r.exec(`INSERT INTO change_requests (vault_id, maker_principal_id, justification, status, expires_at, applied_at, decision_comment)
		VALUES ($1, $2, 'CANARY-justification', 'applied', $3, $3, 'CANARY-decision-comment')`, vault, maker, nov(5, "10:00"))
	r.exec(`INSERT INTO change_requests (vault_id, maker_principal_id, justification, status, expires_at, failure)
		VALUES ($1, $2, 'x', 'failed', $3, 'CANARY-cr-failure')`, vault, maker, nov(7, "10:00"))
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
		($1, 'node-1', 'driver_failed', 'CANARY-sensor-reason', '2026-11-25'), ($1, 'node-2', 'running', '', '2026-11-01'),
		($1, 'node-3', 'driver_failed', '', '2026-11-30T23:30:00Z')`, prod)
	// Decided 2026-12-01: a high incident opened 3 hours before period end is
	// not yet unacknowledged (UnackedGrace), node-3 down for 30 minutes is not
	// yet down (SensorGrace); a high incident that went quiet without being
	// acknowledged counts, one acknowledged before it went quiet does not.
	r.exec(`INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity,
		first_seen_at, last_seen_at, created_at) VALUES ($1, 'Late shell', 'payments', 'Deployment', 'late', 'high', $2, $2, $2)`,
		prod, nov(30, "21:00"))
	r.exec(`INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity,
		first_seen_at, last_seen_at, created_at, state, resolved_at, resolution) VALUES
		($1, 'Quiet shell', 'payments', 'Deployment', 'worker', 'high', $2, $2, $2, 'resolved', $3, 'quiet')`, prod, nov(10, "10:00"), nov(11, "10:00"))
	r.exec(`INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity,
		first_seen_at, last_seen_at, created_at, state, acknowledged_at, resolved_at, resolution) VALUES
		($1, 'Seen shell', 'payments', 'Deployment', 'seen', 'high', $2, $2, $2, 'resolved', $2, $3, 'quiet')`, prod, nov(12, "10:00"), nov(13, "10:00"))
	// The edges: a critical opened in October that went quiet in the period
	// counts; one resolved by hand, a medium one, one gone quiet just before
	// the period and one exactly at its end do not (the last was open until
	// the end, so it is unacknowledged at period end instead); one opened
	// exactly 4 hours before period end is not yet unacknowledged.
	incident := func(rule, workload, sev string, created time.Time, resolved *time.Time, resolution string) {
		if resolved == nil {
			r.exec(`INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity,
				first_seen_at, last_seen_at, created_at) VALUES ($1, $2, 'payments', 'Deployment', $3, $4, $5, $5, $5)`,
				prod, rule, workload, sev, created)
			return
		}
		r.exec(`INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity,
			first_seen_at, last_seen_at, created_at, state, resolved_at, resolution) VALUES
			($1, $2, 'payments', 'Deployment', $3, $4, $5, $5, $5, 'resolved', $6, $7)`, prod, rule, workload, sev, created, *resolved, resolution)
	}
	at := func(s string) *time.Time { v := ts(s); return &v }
	incident("Quiet miner", "miner", "critical", ts("2026-10-31T20:00:00Z"), at("2026-11-01T10:00:00Z"), "quiet")
	incident("Manual shell", "manual", "high", nov(14, "10:00"), at("2026-11-15T10:00:00Z"), "manual")
	incident("Quiet medium", "medium", "medium", nov(14, "10:00"), at("2026-11-15T10:00:00Z"), "quiet")
	incident("Quiet before", "before", "high", ts("2026-10-29T10:00:00Z"), at("2026-10-31T23:59:59Z"), "quiet")
	incident("Quiet at end", "atend", "high", nov(28, "10:00"), at("2026-12-01T00:00:00Z"), "quiet")
	incident("Edge shell", "edge", "high", ts("2026-11-30T20:00:00Z"), nil, "")

	r.exec(`INSERT INTO grants (principal_id, role, granted_at, stale) VALUES ($1, 'viewer', '2026-10-01', true)`, checker)

	// Clouds (template 5): a subscription with a row in every cloud table
	// the collector reads, canaries in what it must not read
	// (collect_cloud_test.go).
	cloudFixture(r, cloudConnection(r))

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
	out := outputs(t, db, got[0].id, snap)
	if !strings.Contains(out["PDF"], "November 2026") && reports.PDFForTest(t) != nil {
		t.Error("the PDF lacks its period")
	}
	if !strings.Contains(out["email text"], "November 2026") || !strings.Contains(out["Slack payload"], "November 2026") {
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
			UNION ALL SELECT justification FROM restore_requests UNION ALL SELECT run_on_selector FROM scenarios
			UNION ALL SELECT decision_comment || failure FROM change_requests UNION ALL SELECT spec::text FROM scenario_steps
			UNION ALL SELECT encode(excerpt, 'escape') || error FROM synthetic_step_results UNION ALL SELECT scan_error FROM images
			UNION ALL SELECT account || path FROM destinations) x
			WHERE v LIKE '%' || $1 || '%'`, c); n == 0 {
			t.Errorf("canary %s is not in the fixtures", c)
		}
		for what, v := range out {
			if strings.Contains(v, c) {
				t.Errorf("canary %s in the %s", c, what)
			}
		}
	}

	checkCloudCanaries(t, r, out)
	checkShop(t, snap)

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
		[]int64{1, 2, 3, 1})
	check("runtime unattended", []int64{c.Runtime.UnattendedCritical, c.Runtime.UnattendedHigh}, []int64{1, 1})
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
	check("unacknowledged", names(o.Unacknowledged), []string{"payments/api@payments", "payments/atend@payments"})
	check("sensors", names(o.SensorsDown), []string{"node-1@payments"})
	check("unattended", names(o.Unattended), []string{"payments/miner@payments", "payments/worker@payments"})

	status := map[string]string{}
	for _, a := range snap.Summary.Areas {
		status[a.Area] = string(a.Status)
	}
	check("status", status, map[string]string{"Availability": "act", "Backups": "act", "Change control": "act", "Platform": "act",
		"Recoverability": "act", "Runtime": "act", "Security": "act", "Cloud": "act"}) // no CVE fixed; the open one is 26 days old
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

// outputs are everything made of a run's snapshot: the JSON, the HTML, the
// PDF's text (when Typst is there), the email and the Slack post.
func outputs(t *testing.T, db *store.DB, runID string, snap *reports.Snapshot) map[string]string {
	t.Helper()
	ctx := context.Background()
	var raw []byte
	if err := db.QueryRow(ctx, `SELECT snapshot FROM report_runs WHERE id = $1`, runID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	html, err := reports.RenderRun(ctx, db, uuid.MustParse(runID))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{"snapshot JSON": string(raw), "HTML": string(html)}
	if p := reports.PDFForTest(t); p != nil {
		pdf, err := p.RenderRunPDF(ctx, db, uuid.MustParse(runID))
		if err != nil {
			t.Fatal(err)
		}
		out["PDF"] = reports.PDFTextForTest(t, pdf)
	}
	msg, err := reports.ReportEmail(snap, reports.EmailOptions{To: []string{"cto@contoso.com"}, Link: "https://olympos.contoso.test/reports",
		MaxAttachmentBytes: 10 << 20, DataSHA256: "00"})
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
	out["email HTML"], out["email text"], out["email"], out["email subject"] = msg.HTML, msg.Text, string(mime), msg.Subject
	out["Slack payload"] = string(slackJSON)
	return out
}

// fillCluster gives a production cluster a row in every table the
// collector reads, in October and November 2026, each name starting with
// prefix: a database without a job, one whose runs fail, restored once a
// month; a vault with a change applied without approval and one made
// outside Olympos; a customer-facing scenario below its SLO; the running
// image ref of digest with a fixable critical CVE; a credential in a
// ConfigMap and a namespace without default-deny; a Kyverno failure; a
// kube-bench score; an open critical incident; and a sensor down.
func fillCluster(r raw, cluster, prefix, dest, digest, ref string) {
	maker := r.id(`INSERT INTO principals (tenant_id, object_id, upn_snapshot) VALUES ('t', $1, $1) RETURNING id::text`, prefix+"-maker")
	checker := r.id(`INSERT INTO principals (tenant_id, object_id) VALUES ('t', $1) RETURNING id::text`, prefix+"-checker")
	for _, tg := range []struct{ id, engine, status string }{
		{prefix + "-db", "postgresql", "configured"}, {prefix + "-nojob", "postgresql", "candidate"}, {prefix + "-vault", "openbao", "configured"},
	} {
		r.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine, status) VALUES ($1, $2, $3, $1, 5432, $4, $5)`,
			tg.id, cluster, prefix+"-ns", tg.engine, tg.status)
	}
	job := r.id(`INSERT INTO backup_jobs (target_id, destination_id, cron, enabled) VALUES ($1, $2, '0 2 * * *', true) RETURNING id::text`,
		prefix+"-db", dest)
	vault := r.id(`INSERT INTO vaults (target_id, provider, status) VALUES ($1, 'openbao', 'configured') RETURNING id::text`, prefix+"-vault")
	r.exec(`UPDATE vaults SET created_at = '2026-09-01' WHERE id = $1`, vault)
	scen := r.id(`INSERT INTO scenarios (name, type) VALUES ($1, 'http') RETURNING id::text`, prefix+"-checkout")
	for _, month := range []string{"2026-10", "2026-11"} {
		at := func(dd int, hhmm string) time.Time { return ts(fmt.Sprintf("%s-%02dT%s:00Z", month, dd, hhmm)) }
		var source string
		for dd := 1; dd <= 30; dd++ {
			status := "succeeded"
			if dd >= 25 {
				status = "failed"
			}
			id := r.id(`INSERT INTO backup_runs (job_id, trigger, status, scheduled_for, started_at, finished_at)
				VALUES ($1, 'schedule', $2, $3, $3, $3::timestamptz + interval '5 minutes') RETURNING id::text`, job, status, at(dd, "02:00"))
			if dd == 2 {
				source = id
			}
			r.exec(`INSERT INTO synthetic_hourly (scenario_id, cluster_id, hour, runs, passed, failed) VALUES ($1, $2, $3, 20, 18, 2)`,
				scen, cluster, at(dd, "12:00"))
		}
		r.exec(`INSERT INTO restore_requests (source_run_id, source_destination_id, source_copy_run_id, engine, target_id,
			maker_principal_id, checker_principal_id, justification, status, expires_at, finished_at)
			VALUES ($1, $2, $1, 'postgresql', $3, $4, $5, 'x', 'succeeded', $6::timestamptz + interval '1 day', $6)`,
			source, dest, prefix+"-db", maker, checker, at(10, "10:00"))
		r.exec(`INSERT INTO change_requests (vault_id, maker_principal_id, justification, status, expires_at, applied_at)
			VALUES ($1, $2, 'x', 'applied', $3, $3)`, vault, maker, at(5, "10:00"))
		r.exec(`INSERT INTO activity_log (at, actor_kind, action, object_type, object_id, cluster_id)
			VALUES ($1, 'system', 'vault.unmanaged_write', 'vault', $2, $3)`, at(6, "10:00"), vault, cluster)
		r.exec(`INSERT INTO audit_runs (tool, cluster_id, status, finished_at, score) VALUES ('kube-bench', $1, 'succeeded', $2, 42.5)`,
			cluster, at(15, "10:00"))
		r.exec(`INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity,
			first_seen_at, last_seen_at, created_at) VALUES ($1, $2, $3, 'Deployment', $4, 'critical', $5, $5, $5)`,
			cluster, "Terminal shell in container "+month, prefix+"-ns", prefix+"-workload", at(20, "10:00"))
		// One that went quiet without being acknowledged (template 3).
		r.exec(`INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity,
			first_seen_at, last_seen_at, created_at, state, resolved_at, resolution) VALUES
			($1, $2, $3, 'Deployment', $4, 'high', $5, $5, $5, 'resolved', $6, 'quiet')`,
			cluster, "Quiet shell "+month, prefix+"-ns", prefix+"-quiet", at(21, "10:00"), at(22, "10:00"))
	}
	r.exec(`INSERT INTO image_usage (digest, cluster_id, namespace, workload_kind, workload_name, container, image)
		VALUES ($1, $2, $3, 'Deployment', $4, 'api', $5)`, digest, cluster, prefix+"-ns", prefix+"-workload", ref)
	r.exec(`INSERT INTO findings (source, cluster_id, control_id, severity, resource_ref, title, first_seen_at) VALUES
		('sensitive-data', $1, 'generic-api-key', 'high', $2, 'x', '2026-10-10'),
		('kyverno', $1, 'require-limits', 'medium', $3, 'x', '2026-10-10')`,
		cluster, prefix+"-ns/app-config:KEY", prefix+"-ns/Deployment/"+prefix+"-workload")
	r.exec(`INSERT INTO network_policy_status (cluster_id, namespace, default_deny) VALUES ($1, $2, false)`, cluster, prefix+"-ns")
	r.exec(`INSERT INTO runtime_sensors (cluster_id, node, state, reason, state_since) VALUES ($1, $2, 'driver_failed', '', '2026-10-25')`,
		cluster, prefix+"-node")
}

// A cluster outside the scope holds a canary in every table the collector
// reads; a definition made over all clusters, then narrowed to its team's,
// makes its next report without any of it: not in its numbers, its names,
// its image names (another team's repository and tag of the same digest)
// nor its "vs previous" figures (the previous run was over all clusters).
// A fleet report of the same month names each canary, so the fixture
// would show a leak.
func TestSnapshotOutOfScope(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	pay := r.id(`INSERT INTO clusters (name, labels, api_version, runtime_enabled)
		VALUES ('pay-1', '{"team":"payments","env":"prod"}', 'v1.35.1', true) RETURNING id::text`)
	oos := r.id(`INSERT INTO clusters (name, labels, api_version, runtime_enabled)
		VALUES ('CANARY-oos-cluster', '{"team":"data","env":"prod"}', 'v1.29.1', true) RETURNING id::text`)
	dest := r.id(`INSERT INTO destinations (name, account, container, auth) VALUES ('d1', 'a', 'c', 'managed_identity') RETURNING id::text`)
	// One digest, reported first by the out-of-scope cluster under its own
	// registry, project and tag.
	r.exec(`INSERT INTO images (digest, repo, tags) VALUES ('sha256:shared', 'registry.data.internal/CANARY-oos-project/api',
		'{2.14.1,CANARY-oos-tag}')`)
	r.exec(`INSERT INTO image_vulns (digest, cve_id, severity, package, installed, fixed_in, first_seen_at)
		VALUES ('sha256:shared', 'CVE-2026-7', 'critical', 'openssl', '3.0.1', '3.0.15', '2026-09-05')`)
	fillCluster(r, oos, "CANARY-oos", dest, "sha256:shared", "registry.data.internal/CANARY-oos-project/api:CANARY-oos-tag")
	fillCluster(r, pay, "pay", dest, "sha256:shared", "payments-api:2.14.1")
	// A production cloud subscription, which a team scope does not cover:
	// its cost, findings and changes reach no team report.
	sub := r.id(`INSERT INTO cloud_subscriptions (connection_id, subscription_id, name, tags, cost_currency, cost_up_to, posture_at)
		VALUES ($1, $2, 'CANARY-oos-sub', '{"env":"prod","team":"payments"}', 'EUR', '2026-11-30', now()) RETURNING id::text`,
		cloudConnection(r), shopSub)
	cloudCost(r, shopSub, "CANARY-oos-service", 10, "2026-09-01", "2026-11-30")
	cloudFinding(r, sub, "CANARY-oos-vm", "azure.network.vm_public_ip", "high", true, "2026-08-01T00:00:00Z", nil)
	cloudChange(r, sub, "oos-1", "2026-11-04T10:00:00Z")

	// 1 November: the October report over all clusters.
	now := ts("2026-11-01T03:00:00Z")
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	def := definition(r, "executive", "monthly", 1, "UTC", "all", ts("2026-10-02T00:00:00Z"))
	fleet := definition(r, "executive", "monthly", 1, "UTC", "all", ts("2026-11-02T00:00:00Z"))
	now = ts("2026-11-01T08:00:00Z")
	sch := scheduler(db, &now)
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	oct := runs(t, db, def)
	if len(oct) != 1 || oct[0].status != "generated" || !strings.Contains(string(oct[0].snapshot), `"cluster": "CANARY-oos-cluster"`) {
		t.Fatalf("October runs %v", oct)
	}

	// Narrowed to team=payments; 1 December: the November reports.
	r.exec(`UPDATE report_definitions SET scope_selector = 'team=payments' WHERE id = $1`, def)
	now = ts("2026-12-01T03:00:00Z")
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	now = ts("2026-12-01T08:00:00Z")
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got := runs(t, db, def)
	if len(got) != 2 || got[1].status != "generated" {
		t.Fatalf("November runs %v", got)
	}
	snap, err := reports.DecodeSnapshot(got[1].snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for what, v := range outputs(t, db, got[1].id, snap) {
		if i := strings.Index(v, "CANARY"); i >= 0 {
			t.Errorf("the %s holds %q", what, v[i:min(len(v), i+40)])
		}
	}
	if snap.Scope.Selector != "team=payments" || len(snap.Scope.Clusters) != 1 || snap.Previous == nil ||
		len(snap.Previous.Security.CISClusters) != 1 || snap.Previous.Security.CISClusters[0].Cluster != "pay-1" {
		t.Fatalf("scope %+v, previous CIS %+v", snap.Scope, snap.Previous.Security.CISClusters)
	}
	if l := snap.Objects.RiskyImages; len(l) != 1 || l[0].Name != "payments-api:2.14.1" {
		t.Fatalf("risky images %+v", l)
	}
	// The payments report has its own data: what the canaries would be.
	for _, want := range []string{"pay-nojob", "pay-db (postgresql)", "pay-checkout", "pay-ns", "pay-ns/pay-workload", "pay-ns/pay-quiet", "pay-node", "pay-vault"} {
		if !strings.Contains(string(got[1].snapshot), `"`+want+`"`) {
			t.Errorf("the payments snapshot lacks %s", want)
		}
	}

	// The fleet report names every canary.
	f := runs(t, db, fleet)
	if len(f) != 1 || f[0].status != "generated" {
		t.Fatalf("fleet runs %v", f)
	}
	for _, want := range []string{"CANARY-oos-sub", "CANARY-oos-cluster", "CANARY-oos-nojob", "CANARY-oos-db (postgresql)", "CANARY-oos-checkout",
		"CANARY-oos-ns", "CANARY-oos-ns/CANARY-oos-workload", "CANARY-oos-ns/CANARY-oos-quiet", "CANARY-oos-node", "CANARY-oos-vault",
		"registry.data.internal/CANARY-oos-project/api:CANARY-oos-tag"} {
		if !strings.Contains(string(f[0].snapshot), `"`+want+`"`) {
			t.Errorf("the fleet snapshot lacks %s", want)
		}
	}
}

// A scoped collection reads the rows of its clusters only, so its memory
// does not grow with the rest of the install; nor does a fleet report's
// with the CVE snapshots of the days between its periods' ends.
func TestCollectMemory(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	r.exec(`INSERT INTO clusters (name, labels) VALUES ('pay-1', '{"team":"payments"}')`)
	oos := r.id(`INSERT INTO clusters (name, labels) VALUES ('data-1', '{"team":"data"}') RETURNING id::text`)
	// The CVE source rolled every day from June to November.
	r.exec(`INSERT INTO metrics_rollups (source, day) SELECT 'cves', d FROM generate_series('2026-06-01'::date, '2026-11-30', '1 day') d`)
	// n open critical CVEs on the out-of-scope cluster every day.
	add := func(from, to int) {
		r.exec(`INSERT INTO metrics_daily (day, cluster_id, metric, value, dims)
			SELECT d, $1, 'cve.critical_open', 1767225600, jsonb_build_object('cve_id', 'CVE-2026-' || i, 'fixable', 'false')
			FROM generate_series('2026-06-01'::date, '2026-11-30', '1 day') d, generate_series($2::int, $3::int) i`, oos, from, to)
	}
	sched, err := reports.NewSchedule(reports.Monthly, 1, "08:00", "UTC")
	if err != nil {
		t.Fatal(err)
	}
	p := sched.LastFull(ts("2026-12-01T08:00:00Z"))
	alloc := func(selector string) uint64 {
		t.Helper()
		def := &reports.Definition{ID: uuid.New(), Name: "r", Type: reports.Executive, ScopeSelector: selector, Schedule: sched}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if _, err := reports.Collect(ctx, db, def, reports.Run{ID: uuid.New(), Period: p, SendAt: sched.SendAt(p)}, ts("2026-12-01T08:00:00Z")); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	add(1, 10)
	scoped, fleet := alloc("team=payments"), alloc("all")
	add(11, 210) // 20 times the rows: about 36,000 more
	scoped2, fleet2 := alloc("team=payments"), alloc("all")
	t.Logf("allocated: scoped %d → %d bytes, fleet %d → %d bytes", scoped, scoped2, fleet, fleet2)
	// TotalAlloc counts every goroutine of the test binary, so a scoped
	// collection of about 100 kB varies by tens of kB from run to run. Were
	// the out-of-scope rows read, it would grow as the fleet's does (about
	// 1.7 MB), so a fixed 1 MiB margin keeps the noise out and the regression
	// in.
	if scoped2 > scoped+(1<<20) {
		t.Errorf("a scoped collection grew with out-of-scope rows: %d → %d bytes", scoped, scoped2)
	}
	// The fleet reads the CVEs of its six period ends: 200 more CVEs on 6
	// days (about 2 MB), not on 183 (about 35 MB).
	if fleet2 > fleet+(4<<20) {
		t.Errorf("a fleet collection grew with the CVE snapshots between period ends: %d → %d bytes", fleet, fleet2)
	}
}

// An attempt is counted before its collection: a run whose collection
// stops the server (here: the scheduler's context ends while the collector
// waits on a lock) is counted each time, and fails after MaxAttempts
// instead of stopping every leader that starts it again.
func TestRunStoppedWhileCollecting(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	def := definition(r, "executive", "monthly", 1, "UTC", "all", ts("2026-11-02T00:00:00Z"))
	now := ts("2026-12-01T08:00:00Z")
	sch := scheduler(db, &now)
	attempts := func() int {
		return count(t, db, `SELECT COALESCE(max(attempts), 0) FROM report_runs WHERE definition_id = $1`, def)
	}
	for i := 1; i <= reports.MaxAttempts; i++ {
		lock, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lock.Exec(ctx, `LOCK TABLE metrics_rollups IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		tickCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- sch.Tick(tickCtx) }()
		counted := false
		for deadline := time.Now().Add(10 * time.Second); !counted && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			counted = attempts() == i
		}
		stop() // the server stops while collecting
		<-done
		_ = lock.Rollback(ctx)
		if !counted {
			t.Fatalf("attempt %d was not counted before the collection within 10 s (attempts %d)", i, attempts())
		}
		if got := runs(t, db, def); len(got) != 1 || got[0].status != "queued" {
			t.Fatalf("after attempt %d: %v", i, got)
		}
	}
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got := runs(t, db, def)
	var msg string
	if err := db.QueryRow(ctx, `SELECT error FROM report_runs WHERE id = $1`, got[0].id).Scan(&msg); err != nil {
		t.Fatal(err)
	}
	if got[0].status != "failed" || attempts() != reports.MaxAttempts || !strings.Contains(msg, "the server stopped during each of 5 attempts") {
		t.Fatalf("run %v, %d attempts, error %q", got, attempts(), msg)
	}
}

// The backups report's restore tests: one fact per job with the option
// on, from its latest finished test as of period end, ordered failed,
// partly tested, never tested, passed; and a passed or partly tested test
// in the 90 days makes its database restore-tested, as a restore does.
func TestCollectRestoreTests(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	cl := r.id(`INSERT INTO clusters (name, labels) VALUES ('prod-1', '{"team":"payments"}') RETURNING id::text`)
	dest := r.id(`INSERT INTO destinations (name, account, container, auth) VALUES ('d1', 'a', 'c', 'managed_identity') RETURNING id::text`)
	const option = `{"cron":"0 4 * * 0","timezone":"UTC","max_duration_seconds":21600,"databases":[],"image":null}`
	jobs := map[string]string{}
	backups := map[string]string{}
	for _, tg := range []struct {
		id     string
		option bool
	}{{"pg-pass", true}, {"pg-partly", true}, {"pg-fail", true}, {"pg-never", true}, {"pg-missed", true}, {"pg-off", false}, {"pg-quiet", false}} {
		r.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine, status) VALUES ($1, $2, 'data', $1, 5432, 'postgresql', 'configured')`,
			tg.id, cl)
		var opt *string
		if tg.option {
			o := option
			opt = &o
		}
		jobs[tg.id] = r.id(`INSERT INTO backup_jobs (target_id, destination_id, cron, enabled, restore_test) VALUES ($1, $2, '0 2 * * *', true, $3::jsonb)
			RETURNING id::text`, tg.id, dest, opt)
		// A backup every day of November: the RPO is met.
		for dd := 1; dd <= 30; dd++ {
			id := r.id(`INSERT INTO backup_runs (job_id, trigger, status, scheduled_for, started_at, finished_at)
				VALUES ($1, 'schedule', 'succeeded', $2, $2, $2::timestamptz + interval '5 minutes') RETURNING id::text`, jobs[tg.id], nov(dd, "02:00"))
			if dd == 19 {
				backups[tg.id] = id
			}
		}
	}
	test := func(job, status string, partly bool, errText, cleanup string, started time.Time, finished *time.Time) {
		r.exec(`INSERT INTO restore_test_runs (job_id, backup_run_id, scheduled_for, trigger, status, partly_tested, error, cleanup_state,
			started_at, finished_at, created_at) VALUES ($1, $2, $3, 'schedule', $4, $5, $6, $7, $3, $8, $3)`,
			jobs[job], backups[job], started, status, partly, errText, cleanup, finished)
	}
	at := func(v time.Time) *time.Time { return &v }
	// pg-pass failed once, then passed on a backup 26 hours old.
	test("pg-pass", "failed", false, "the test ended elsewhere", "done", nov(13, "04:00"), at(nov(13, "05:00")))
	test("pg-pass", "succeeded", false, "", "done", nov(20, "04:00"), at(nov(20, "05:00")))
	// pg-partly was partly tested; its next test still runs at collection.
	test("pg-partly", "succeeded", true, "partly tested: shop: 2 tables not read (their names are ambiguous in the dump's table of contents)",
		"done", nov(20, "04:00"), at(nov(20, "05:00")))
	test("pg-partly", "running", false, "", "none", nov(30, "23:00"), nil)
	// pg-fail failed, its test server not removed yet; the reason's first line only.
	test("pg-fail", "failed", false, "the restore left out every table\nsecond line", "pending", nov(20, "04:00"), at(nov(20, "05:00")))
	// pg-missed never started: no backup age (the run's created_at is not
	// when a test restored it).
	r.exec(`INSERT INTO restore_test_runs (job_id, backup_run_id, scheduled_for, trigger, status, error, created_at, finished_at)
		VALUES ($1, $2, $3, 'schedule', 'missed', 'missed: superseded by a later activation', $3, $4)`, jobs["pg-missed"], backups["pg-missed"], nov(27, "04:00"), nov(27, "10:00"))
	// pg-off has the option off: a test in October makes its database
	// restore-tested, but the job is not listed (no test in the period).
	test("pg-off", "succeeded", false, "", "done", ts("2026-10-15T04:00:00Z"), at(ts("2026-10-15T05:00:00Z")))
	// pg-quiet has the option off and a test before the 90 days: neither.
	test("pg-quiet", "succeeded", false, "", "done", ts("2026-08-15T04:00:00Z"), at(ts("2026-08-15T05:00:00Z")))

	now := ts("2026-12-01T03:00:00Z")
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	sched, err := reports.NewSchedule(reports.Monthly, 1, "08:00", "UTC")
	if err != nil {
		t.Fatal(err)
	}
	p := sched.LastFull(ts("2026-12-01T08:00:00Z"))
	defID := uuid.MustParse(definition(r, "backups", "monthly", 1, "UTC", "all", ts("2026-10-01T00:00:00Z")))
	def := &reports.Definition{ID: defID, Name: "r", Type: reports.Backups, ScopeSelector: "all", Schedule: sched}
	snap, err := reports.Collect(ctx, db, def, reports.Run{ID: uuid.New(), Period: p, SendAt: sched.SendAt(p)}, ts("2026-12-01T08:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	b := snap.Current.Backups
	var got []string
	for _, f := range b.RestoreTests {
		tested := "-"
		if f.TestedAt != nil {
			tested = f.TestedAt.Format(time.RFC3339)
		}
		got = append(got, fmt.Sprintf("%s|%s|%s|%s|%s|%q|%s|%v", f.Job, f.Cluster, f.Engine, f.Status, tested, f.Reason, f.BackupAge,
			f.CleanupPending))
	}
	want := []string{
		`pg-fail · data|prod-1|postgresql|failed|2026-11-20T04:00:00Z|"the restore left out every table"|26h0m0s|true`,
		`pg-missed · data|prod-1|postgresql|missed|2026-11-27T04:00:00Z|"missed: superseded by a later activation"|0s|false`,
		`pg-partly · data|prod-1|postgresql|partly|2026-11-20T04:00:00Z|"shop: 2 tables not read (their names are ambiguous in the dump's table…"|26h0m0s|false`,
		`pg-never · data|prod-1|postgresql|none|-|""|0s|false`,
		`pg-pass · data|prod-1|postgresql|passed|2026-11-20T04:00:00Z|""|26h0m0s|false`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("restore tests:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// pg-pass, pg-partly and pg-off are restore-tested; pg-fail, pg-never
	// and pg-quiet are not, and are the untested ones.
	if rt := b.RestoreTested; rt.Num != 3 || rt.Den != 7 || rt.Coverage == reports.CoverageNone {
		t.Errorf("restore-tested %+v, want 3 of 7", rt)
	}
	if len(b.Engines) != 1 || b.Engines[0].RestoreTested.Num != 3 || b.Engines[0].RestoreTested.Den != 7 {
		t.Errorf("engines %+v", b.Engines)
	}
	var untested []string
	for _, o := range snap.Objects.Untested {
		untested = append(untested, o.Name)
	}
	if strings.Join(untested, ",") != "pg-fail,pg-missed,pg-never,pg-quiet" {
		t.Errorf("untested %v", untested)
	}
	// The snapshot renders with the section, the failed test in Needs attention.
	html, err := reports.RenderHTML(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Restore tests", "Restore test failed; cleanup pending", "shop: 2 tables not read"} {
		if !strings.Contains(string(html), want) {
			t.Errorf("HTML lacks %q", want)
		}
	}

	// The first v4 report after a v3 one (R16): a stored v3 snapshot counted
	// restores only in Restore-tested, so the trend compares with October's
	// facts recomputed (as the current ones are, restore tests counted), not
	// with the stored ones.
	fresh := snap.Previous.Backups.RestoreTested
	v3 := &reports.Snapshot{Schema: 3, TemplateVersion: "3", Report: snap.Report, Scope: snap.Scope, Current: *snap.Previous}
	v3b := *snap.Previous.Backups
	v3b.RestoreTested = reports.RatioFact{Num: fresh.Num + 1, Den: fresh.Den + 2, Coverage: reports.CoverageFull}
	v3b.RestoreTests, v3b.RestoreTestsTotal = nil, 0
	v3.Current.Backups = &v3b
	stored, err := v3.Encode()
	if err != nil {
		t.Fatal(err)
	}
	r.exec(`INSERT INTO report_runs (definition_id, period_start, period_end, send_at, status, snapshot, template_version, generated_at)
		VALUES ($1, '2026-10-01', '2026-10-31', '2026-11-01T08:00:00Z', 'generated', $2, '3', now())`, defID, stored)
	again, err := reports.Collect(ctx, db, def, reports.Run{ID: uuid.New(), Period: p, SendAt: sched.SendAt(p)}, ts("2026-12-01T08:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Previous.Backups.RestoreTested; got != fresh {
		t.Errorf("previous restore-tested %+v after a stored v3 snapshot, want the recomputed %+v", got, fresh)
	}
}
