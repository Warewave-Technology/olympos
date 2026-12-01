package reports_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/synthetic"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// raw writes the raw rows of the tests.
type raw struct {
	t   *testing.T
	db  *store.DB
	ctx context.Context
}

func (r raw) id(q string, args ...any) string {
	r.t.Helper()
	var id string
	if err := r.db.QueryRow(r.ctx, q, args...).Scan(&id); err != nil {
		r.t.Fatalf("%s: %v", q, err)
	}
	return id
}

func (r raw) exec(q string, args ...any) {
	r.t.Helper()
	if _, err := r.db.Exec(r.ctx, q, args...); err != nil {
		r.t.Fatalf("%s: %v", q, err)
	}
}

func ts(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func nov(dd int, hhmm string) time.Time { return ts(fmt.Sprintf("2026-11-%02dT%s:00Z", dd, hhmm)) }

func service(db *store.DB, now *time.Time) *reports.Service {
	return &reports.Service{DB: db, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return *now }}
}

func compute(t *testing.T, db *store.DB, p reports.Period, s reports.Scope) reports.Metrics {
	t.Helper()
	d, err := reports.Load(context.Background(), db, p, reports.Filter{Scope: s})
	if err != nil {
		t.Fatal(err)
	}
	return reports.Compute(d, p, s)
}

func count(t *testing.T, db *store.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// From raw rows to the metrics of spec §5, through the back-fill on first
// start, a nightly pass and a second pass, with the edge cases of spec §10:
// missed runs, partial runs, retried copies, a restore from another target,
// probe offline.
func TestRollupFromRawTables(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}

	c := r.id(`INSERT INTO clusters (name, labels, api_version) VALUES ('prod-1', '{"team":"payments","env":"prod"}', 'v1.30.4') RETURNING id::text`)
	c2 := r.id(`INSERT INTO clusters (name, labels, api_version) VALUES ('edge-1', '{}', 'v1.35.1') RETURNING id::text`)
	for _, tg := range []struct{ id, cluster, engine, status string }{
		{"pg-a", c, "postgresql", "configured"}, {"pg-b", c, "postgresql", "configured"},
		{"pg-new", c2, "postgresql", "candidate"}, {"pg-gone", c2, "postgresql", "gone"}, {"vault-x", c, "vault", "configured"},
	} {
		r.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine, status) VALUES ($1, $2, 'ns', $1, 5432, $3, $4)`,
			tg.id, tg.cluster, tg.engine, tg.status)
	}
	d1 := r.id(`INSERT INTO destinations (name, account, container, auth) VALUES ('d1', 'a', 'c', 'managed_identity') RETURNING id::text`)
	d2 := r.id(`INSERT INTO destinations (name, account, container, auth) VALUES ('d2', 'a', 'c', 'managed_identity') RETURNING id::text`)
	g := r.id(`INSERT INTO destination_groups (name) VALUES ('g') RETURNING id::text`)
	r.exec(`INSERT INTO destination_group_members (group_id, destination_id, position) VALUES ($1, $2, 0), ($1, $3, 1)`, g, d1, d2)
	// Job A: daily at 02:00 to one destination, the default RPO (36 h).
	jobA := r.id(`INSERT INTO backup_jobs (target_id, destination_id, cron, enabled) VALUES ('pg-a', $1, '0 2 * * *', true) RETURNING id::text`, d1)
	// Job B: daily to a group, an RPO of 48 h.
	jobB := r.id(`INSERT INTO backup_jobs (target_id, destination_group_id, cron, enabled, target_rpo) VALUES ('pg-b', $1, '0 2 * * *', true, interval '48 hours') RETURNING id::text`, g)

	run := func(job, trigger, status string, sched *time.Time, started *time.Time, attempt int, repairOf *string) string {
		var finished *time.Time
		if status != "running" && status != "queued" {
			f := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
			switch {
			case started != nil:
				f = started.Add(5 * time.Minute)
			case sched != nil:
				f = sched.Add(time.Hour)
			}
			finished = &f
		}
		return r.id(`INSERT INTO backup_runs (job_id, trigger, status, scheduled_for, started_at, finished_at, attempt, repair_of)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id::text`, job, trigger, status, sched, started, finished, attempt, repairOf)
	}
	at := func(t time.Time) *time.Time { return &t }
	var restoreSource string
	for dd := 1; dd <= 30; dd++ {
		s := nov(dd, "02:00")
		switch dd {
		case 10: // missed (the agent was gone); a manual run at 14:00 is a recovery point
			run(jobA, "schedule", "missed", &s, nil, 1, nil)
			run(jobA, "manual", "succeeded", nil, at(nov(10, "14:00")), 1, nil)
		case 11: // failed on a disconnect, retried: one activation, succeeded
			run(jobA, "schedule", "failed", &s, &s, 1, nil)
			run(jobA, "schedule", "succeeded", &s, at(nov(11, "05:00")), 2, nil)
		case 12:
			run(jobA, "schedule", "failed", &s, &s, 1, nil)
		default:
			id := run(jobA, "schedule", "succeeded", &s, &s, 1, nil)
			if dd == 2 {
				restoreSource = id
			}
		}
		switch dd {
		case 5: // partial; the repair completes the missing copy later
			orig := run(jobB, "schedule", "partial", &s, &s, 1, nil)
			run(jobB, "schedule", "succeeded", &s, at(nov(5, "02:40")), 2, &orig)
		case 30: // still running: not counted yet
			run(jobB, "schedule", "running", &s, &s, 1, nil)
		default:
			run(jobB, "schedule", "succeeded", &s, &s, 1, nil)
		}
	}
	// A dry run is neither an activation nor a recovery point.
	run(jobA, "test", "succeeded", nil, at(nov(12, "12:00")), 1, nil)
	failedB := run(jobB, "schedule", "succeeded", at(ts("2026-10-31T02:00:00Z")), at(ts("2026-10-31T02:00:00Z")), 1, nil)

	maker := r.id(`INSERT INTO principals (tenant_id, object_id, upn_snapshot) VALUES ('t', 'maker', 'maker@example.com') RETURNING id::text`)
	checker := r.id(`INSERT INTO principals (tenant_id, object_id, upn_snapshot) VALUES ('t', 'checker', 'checker@example.com') RETURNING id::text`)
	guest := r.id(`INSERT INTO principals (tenant_id, object_id, user_type, upn_snapshot) VALUES ('t', 'guest', 'Guest', 'g_x.com#EXT#@t.example') RETURNING id::text`)
	gone := r.id(`INSERT INTO principals (tenant_id, object_id) VALUES ('t', 'gone') RETURNING id::text`)

	// A restore of pg-a's backup into another target tests pg-a, not pg-new;
	// a failed (break-glass) restore of pg-b tests nothing.
	restore := func(source, into, status string, breakGlass bool, finished time.Time) {
		r.exec(`INSERT INTO restore_requests (source_run_id, source_destination_id, source_copy_run_id, engine, target_id,
			maker_principal_id, checker_principal_id, justification, break_glass, status, expires_at, finished_at)
			VALUES ($1, $2, $1, 'postgresql', $3, $4, $5, 'test', $6, $7, $8::timestamptz + interval '1 day', $8)`,
			source, d1, into, maker, checker, breakGlass, status, finished)
	}
	restore(restoreSource, "pg-new", "succeeded", false, nov(20, "10:00"))
	restore(failedB, "pg-b", "failed", true, nov(21, "10:00"))

	// Synthetic runs through synthetic_hourly, as synthetic maintenance
	// rolls them up: a probe offline skips runs, which never count.
	s1 := r.id(`INSERT INTO scenarios (name, type) VALUES ('checkout', 'http') RETURNING id::text`)
	s2 := r.id(`INSERT INTO scenarios (name, type, tier, slo_target) VALUES ('health', 'http', 'internal', 99) RETURNING id::text`)
	n := 0
	srun := func(scenario, status string, test bool) {
		n++
		f := nov(15, "00:00").Add(time.Duration(n) * time.Minute)
		r.exec(`INSERT INTO synthetic_runs (scenario_id, cluster_id, scheduled_for, started_at, finished_at, status, total_ms, test)
			VALUES ($1, $2, $3, $3, $3, $4, 100, $5)`, scenario, c, f, status, test)
	}
	for i := 0; i < 98; i++ {
		srun(s1, "passed", false)
	}
	srun(s1, "failed", false)
	srun(s1, "error", false)
	for i := 0; i < 10; i++ {
		srun(s1, "skipped", false) // probe offline
	}
	srun(s1, "failed", true) // the editor's Test button
	for i := 0; i < 10; i++ {
		srun(s2, "failed", false)
	}
	now := ts("2026-11-29T03:00:00Z")
	syn := &synthetic.Service{DB: db, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	if err := syn.Maintain(ctx); err != nil {
		t.Fatal(err)
	}

	// kube-bench scores, Kyverno failures.
	r.exec(`INSERT INTO audit_runs (tool, cluster_id, status, finished_at, score) VALUES
		('kube-bench', $1, 'succeeded', $3, 80), ('kube-bench', $1, 'succeeded', $4, 90), ('kube-bench', $1, 'failed', $5, NULL),
		('kube-bench', $2, 'succeeded', $6, 70), ('kubescape', $2, 'succeeded', $6, 10)`,
		c, c2, nov(5, "04:00"), nov(20, "04:00"), nov(25, "04:00"), nov(10, "04:00"))
	finding := func(ref string, first time.Time, resolved *time.Time) {
		status := "open"
		if resolved != nil {
			status = "resolved"
		}
		r.exec(`INSERT INTO findings (source, cluster_id, control_id, severity, resource_ref, title, first_seen_at, status, resolved_at)
			VALUES ('kyverno', $1, 'require-labels', 'medium', $2, 'x', $3, $4, $5)`, c, ref, first, status, resolved)
	}
	finding("Deployment/a", ts("2026-10-20T00:00:00Z"), nil)
	finding("Deployment/b", ts("2026-10-21T00:00:00Z"), nil)
	finding("Deployment/c", ts("2026-10-22T00:00:00Z"), at(nov(15, "00:00")))

	// Secret changes: two approved, one applied without a checker, one
	// version written outside Olympos.
	vault := r.id(`INSERT INTO vaults (target_id, provider, status) VALUES ('vault-x', 'openbao', 'configured') RETURNING id::text`)
	r.exec(`UPDATE vaults SET created_at = '2026-10-01' WHERE id = $1`, vault)
	cr := func(checkerID *string, applied time.Time) {
		r.exec(`INSERT INTO change_requests (vault_id, maker_principal_id, justification, status, expires_at, checker_principal_id, applied_at)
			VALUES ($1, $2, 'x', 'applied', $3, $4, $3)`, vault, maker, applied, checkerID)
	}
	cr(&checker, nov(3, "10:00"))
	cr(&checker, nov(4, "10:00"))
	cr(nil, nov(5, "10:00"))
	r.exec(`INSERT INTO activity_log (at, actor_kind, action, object_type, object_id, cluster_id) VALUES ($1, 'system', 'vault.unmanaged_write', 'vault', $2, $3)`,
		nov(6, "10:00"), vault, c)

	// Grants: one added and one removed in November, a stale one, a guest
	// approver.
	r.exec(`INSERT INTO grants (principal_id, role, granted_at, stale) VALUES ($1, 'viewer', '2026-10-01', true)`, checker)
	r.exec(`INSERT INTO grants (principal_id, role, granted_at) VALUES ($1, 'vault-approver', $2)`, guest, nov(3, "09:00"))
	r.exec(`INSERT INTO grants (principal_id, role, granted_at, revoked_at) VALUES ($1, 'operator', '2026-10-01', $2)`, gone, nov(10, "09:00"))

	// Runtime: acknowledged after 10 minutes, resolved by a person after 30
	// minutes without an acknowledgement, resolved because it went quiet.
	incident := func(rule, sev string, created time.Time, acked *time.Time, resolution string, resolved *time.Time) {
		state := "open"
		if acked != nil {
			state = "acknowledged"
		}
		var res *string
		if resolved != nil {
			state, res = "resolved", &resolution
		}
		r.exec(`INSERT INTO runtime_incidents (cluster_id, rule, workload_kind, workload_name, severity, state, resolution,
			first_seen_at, last_seen_at, acknowledged_at, resolved_at, created_at)
			VALUES ($1, $2, 'Deployment', 'api', $3, $4, $5, $6, $6, $7, $8, $6)`, c, rule, sev, state, res, created, acked, resolved)
	}
	incident("shell", "critical", nov(2, "10:00"), at(nov(2, "10:10")), "", nil)
	incident("write-etc", "high", nov(3, "10:00"), nil, "manual", at(nov(3, "10:30")))
	incident("crypto", "medium", nov(4, "10:00"), nil, "quiet", at(nov(5, "10:00")))

	// Critical CVEs in running images: CVE-1 (fixable) goes away after the
	// first snapshot.
	r.exec(`INSERT INTO images (digest, repo) VALUES ('sha256:1', 'app'), ('sha256:2', 'db')`)
	r.exec(`INSERT INTO image_usage (digest, cluster_id, namespace, workload_kind, workload_name, container) VALUES
		('sha256:1', $1, 'ns', 'Deployment', 'app', 'app'), ('sha256:2', $1, 'ns', 'StatefulSet', 'db', 'db')`, c)
	r.exec(`INSERT INTO image_vulns (digest, cve_id, severity, package, fixed_in, first_seen_at) VALUES
		('sha256:1', 'CVE-1', 'critical', 'openssl', '3.0.9', '2026-11-01'), ('sha256:2', 'CVE-2', 'critical', 'zlib', '', '2026-11-02'),
		('sha256:2', 'CVE-3', 'high', 'zlib', '1.3', '2026-11-02')`)

	// First start, on the 29th: the back-fill, and the first snapshots (of
	// the 28th).
	svc := service(db, &now)
	if err := svc.Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	firstDay := func(src string) string {
		var d *time.Time
		if err := db.QueryRow(ctx, `SELECT min(day) FROM metrics_rollups WHERE source = $1`, src).Scan(&d); err != nil {
			t.Fatal(err)
		}
		if d == nil {
			return ""
		}
		return d.Format(time.DateOnly)
	}
	for src, want := range map[string]string{
		reports.SourceBackupRuns: "2026-10-31", reports.SourceRestores: "2026-10-31", reports.SourceSynthetic: "2026-11-15",
		reports.SourceKubeBench: "2026-11-05", reports.SourceKyverno: "2026-10-20", reports.SourceSecretChanges: "2026-10-01",
		reports.SourceGrants: "2026-10-01", reports.SourceRuntime: "2026-11-02", reports.SourceBackupTargets: "2026-11-28",
		reports.SourceCVEs: "2026-11-28", reports.SourceScenarios: "2026-11-28", reports.SourceAccess: "2026-11-28",
		reports.SourcePlatform: "2026-11-28",
	} {
		if got := firstDay(src); got != want {
			t.Errorf("%s back-filled from %q, want %s", src, got, want)
		}
	}
	// October has no backup data before the 31st: no data, not zeros.
	oct := reports.Days(ts("2026-10-01T00:00:00Z"), 30)
	if m := compute(t, db, oct, reports.AllClusters); m.BackupRunSuccess.Coverage != reports.CoverageNone || m.Availability.Coverage != reports.CoverageNone {
		t.Errorf("October: %+v %+v", m.BackupRunSuccess, m.Availability)
	}

	// CVE-1 is fixed (its image is gone); then the night of the 1st.
	r.exec(`DELETE FROM image_usage WHERE digest = 'sha256:1'`)
	now = ts("2026-12-01T03:00:00Z")
	if err := svc.Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	rows := count(t, db, `SELECT count(*) FROM metrics_daily`)
	// A second pass the same night changes nothing.
	if err := svc.Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	if again := count(t, db, `SELECT count(*) FROM metrics_daily`); again != rows {
		t.Errorf("second pass: %d rows, was %d", again, rows)
	}

	m := compute(t, db, reports.Days(ts("2026-11-01T00:00:00Z"), 30), reports.AllClusters)
	check := func(name string, got, want any) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	rs := m.BackupRunSuccess
	// A: 28 succeeded (the 11th once, after its retry), the 10th missed, the
	// 12th failed. B: 28 succeeded, the 5th partial though repaired, the 30th
	// still running.
	check("run success", []int64{rs.Succeeded, rs.Partial, rs.Failed, rs.Missed, rs.Num, rs.Den}, []int64{56, 1, 1, 1, 56, 59})
	// pg-a and pg-b of pg-a, pg-b, pg-new (a candidate) and vault-x (no job);
	// pg-gone is not counted.
	check("coverage", []any{m.Coverage.Num, m.Coverage.Den, m.Coverage.Coverage}, []any{2, 4, reports.CoverageFull})
	rpo := map[string]string{}
	for _, x := range m.RPOMet.Targets {
		rpo[x.TargetID] = fmt.Sprintf("%v/%v %v", x.WorstGap, x.RPO, x.Met)
	}
	// A: the 11th 05:00 to the 13th 02:00 (no point on the 12th, the dry run
	// is none). B: the 29th 02:00 to period end; the repair is no new point.
	check("rpo", rpo, map[string]string{"pg-a": "45h0m0s/36h0m0s false", "pg-b": "46h0m0s/48h0m0s true"})
	check("rpo met", []int64{m.RPOMet.Num, m.RPOMet.Den}, []int64{1, 2})
	// pg-a, restored into pg-new; pg-b's restore failed.
	check("restore-tested", []int64{m.RestoreTested.Num, m.RestoreTested.Den}, []int64{1, 2})
	check("availability", []any{m.Availability.Num, m.Availability.Den, m.Availability.Coverage}, []any{98, 100, reports.CoveragePartial})
	met := map[string]bool{}
	for _, x := range m.SLOMet.Scenarios {
		met[x.ScenarioID] = x.Met
	}
	check("slo met", met, map[string]bool{s1: false, s2: false})
	check("slo ratio", []int64{m.SLOMet.Num, m.SLOMet.Den}, []int64{0, 1})
	check("mttr", []any{m.CriticalCVEMTTR.N, time.Duration(m.CriticalCVEMTTR.Value) * time.Second, m.CriticalCVEMTTR.Coverage},
		[]any{1, 30*24*time.Hour + 3*time.Hour, reports.CoveragePartial})
	check("fixable criticals", m.FixableCriticals.N, 0) // CVE-2 has no fix, CVE-3 is high
	check("policy violations", m.PolicyViolations.N, 2)
	check("cis", []any{m.CISScore.Value, m.CISScore.N}, []any{80, 2})
	sc := m.SecretChangesApproved
	check("secret changes", []int64{sc.Approved, sc.Unapproved, sc.Outside, sc.Num, sc.Den}, []int64{2, 1, 1, 2, 4})
	a := m.AccessReview
	check("access", []int64{a.PrincipalsActive.N, a.GrantsAdded.N, a.GrantsRemoved.N, a.StaleGrants.N, a.GuestApprovers.N}, []int64{2, 1, 1, 1, 1})
	rt := m.RuntimeIncidents
	check("runtime", []any{rt.Opened, rt.MedianTTA, rt.Acknowledged}, []any{map[string]int64{"critical": 1, "high": 1, "medium": 1}, 20 * time.Minute, 2})
	check("eol", []any{len(m.EOL.PastEOL), len(m.EOL.EOLSoon), m.EOL.Clusters}, []any{1, 1, 2})

	// The payments team is prod-1: no pg-new, no edge-1.
	cid := uuid.MustParse(c)
	teams := reports.Teams(map[uuid.UUID]map[string]string{cid: {"team": "payments"}, uuid.MustParse(c2): {}})
	pm := compute(t, db, reports.Days(ts("2026-11-01T00:00:00Z"), 30), teams["payments"])
	check("payments coverage", []int64{pm.Coverage.Num, pm.Coverage.Den}, []int64{2, 3})
	check("payments eol", []int{len(pm.EOL.PastEOL), len(pm.EOL.EOLSoon)}, []int{1, 0})
	check("payments access", pm.AccessReview.GrantsAdded.Coverage, reports.CoverageNone)
}

// The back-fill reaches as far as the raw tables are whole, and no further
// than the 25 months metrics_daily keeps.
func TestBackfillLimits(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	now := ts("2026-12-01T03:00:00Z")
	c := r.id(`INSERT INTO clusters (name) VALUES ('c') RETURNING id::text`)
	r.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine) VALUES ('pg', $1, 'ns', 'pg', 5432, 'postgresql')`, c)
	dest := r.id(`INSERT INTO destinations (name, account, container, auth) VALUES ('d', 'a', 'c', 'managed_identity') RETURNING id::text`)
	job := r.id(`INSERT INTO backup_jobs (target_id, destination_id, cron, enabled) VALUES ('pg', $1, '0 2 * * *', true) RETURNING id::text`, dest)
	r.exec(`INSERT INTO backup_runs (job_id, trigger, status, scheduled_for, started_at, finished_at) VALUES ($1, 'schedule', 'succeeded', $2, $2, $2)`,
		job, ts("2024-01-10T02:00:00Z"))
	sc := r.id(`INSERT INTO scenarios (name, type) VALUES ('s', 'http') RETURNING id::text`)
	// An hourly row older than the aggregate retention (maintenance has not
	// pruned it yet): its day may have lost hours.
	r.exec(`INSERT INTO synthetic_hourly (scenario_id, cluster_id, hour, runs, passed, failed) VALUES ($1, $2, $3, 1, 1, 0)`,
		sc, c, now.Add(-420*24*time.Hour).Truncate(time.Hour))
	r.exec(`INSERT INTO runtime_incidents (cluster_id, rule, workload_kind, workload_name, severity, first_seen_at, last_seen_at, created_at)
		VALUES ($1, 'r', 'Deployment', 'w', 'low', $2, $2, $2)`, c, now.Add(-500*24*time.Hour))

	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	span := func(src string) string {
		var from, to time.Time
		if err := db.QueryRow(ctx, `SELECT min(day), max(day) FROM metrics_rollups WHERE source = $1`, src).Scan(&from, &to); err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		return from.Format(time.DateOnly) + ".." + to.Format(time.DateOnly)
	}
	for src, want := range map[string]string{
		reports.SourceBackupRuns: "2024-11-01..2026-11-30", // 25 months
		reports.SourceSynthetic:  "2025-10-28..2026-11-30", // the day after the 400-day cut
		reports.SourceRuntime:    "2025-10-28..2026-11-30",
		reports.SourceKubeBench:  "2026-11-30..2026-11-30", // no raw rows: from the day just ended
		reports.SourceCVEs:       "2026-11-30..2026-11-30",
	} {
		if got := span(src); got != want {
			t.Errorf("%s: %s, want %s", src, got, want)
		}
	}
	// Retention: a day older than 25 months goes.
	r.exec(`INSERT INTO metrics_daily (day, cluster_id, metric, value) VALUES ('2024-10-01', $1, 'backup.runs', 1)`, c)
	r.exec(`INSERT INTO metrics_rollups (source, day) VALUES ('backup_runs', '2024-10-01')`)
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM metrics_daily WHERE day < '2024-11-01'`) + count(t, db, `SELECT count(*) FROM metrics_rollups WHERE day < '2024-11-01'`); n != 0 {
		t.Errorf("%d rows older than 25 months", n)
	}
}
