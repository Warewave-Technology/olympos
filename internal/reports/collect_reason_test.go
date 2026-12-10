package reports_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// A restore test's reason in the backups report is its safe reason
// (finding 5 of the v0.7 security review): the report reaches recipients
// with no Olympos login, and a test server's error can quote a row of the
// backup. pg_restore's own words stay; the server's message, the value it
// quotes and the quoted table name do not, in the snapshot or the HTML.
func TestReportRowCarriesSafeReason(t *testing.T) {
	const value = "4111-1111-1111-1111"
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	cl := r.id(`INSERT INTO clusters (name) VALUES ('prod-1') RETURNING id::text`)
	dest := r.id(`INSERT INTO destinations (name, account, container, auth) VALUES ('d1', 'a', 'c', 'managed_identity') RETURNING id::text`)
	const option = `{"cron":"0 4 * * 0","timezone":"UTC","max_duration_seconds":21600,"databases":[],"image":null}`
	tested := func(target, status string, partly bool, errText string) {
		t.Helper()
		r.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine, status) VALUES ($1, $2, 'data', $1, 5432, 'postgresql', 'configured')`,
			target, cl)
		job := r.id(`INSERT INTO backup_jobs (target_id, destination_id, cron, enabled, restore_test) VALUES ($1, $2, '0 2 * * *', true, $3::jsonb)
			RETURNING id::text`, target, dest, option)
		run := r.id(`INSERT INTO backup_runs (job_id, trigger, status, scheduled_for, started_at, finished_at)
			VALUES ($1, 'schedule', 'succeeded', $2, $2, $2::timestamptz + interval '5 minutes') RETURNING id::text`, job, nov(19, "02:00"))
		r.exec(`INSERT INTO restore_test_runs (job_id, backup_run_id, scheduled_for, trigger, status, partly_tested, error, cleanup_state,
			started_at, finished_at, created_at) VALUES ($1, $2, $3, 'schedule', $4, $5, $6, 'done', $3, $3::timestamptz + interval '1 hour', $3)`,
			job, run, nov(20, "04:00"), status, partly, errText)
	}
	tested("pg-fail", "failed", false, "the restore failed for shop: pg_restore failed: exit status 1: pg_restore: error: COPY failed for table "+
		"\"cards\": ERROR:  invalid input syntax for type integer: \""+value+"\"\npg_restore: warning: errors ignored on restore: 1")
	tested("pg-partly", "succeeded", true, "partly tested: shop: pg_restore failed: exit status 1: pg_restore: error: could not execute query: "+
		"ERROR:  customer "+value+" is over its limit")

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
	got := map[string]string{}
	for _, f := range snap.Current.Backups.RestoreTests {
		got[f.Job] = f.Reason
	}
	want := map[string]string{
		"pg-fail · data":   "the restore failed for shop: pg_restore: error: COPY failed for table",
		"pg-partly · data": "shop: pg_restore: error: could not execute query",
	}
	for job, w := range want {
		if got[job] != w {
			t.Errorf("%s: reason %q, want %q", job, got[job], w)
		}
	}
	js, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	html, err := reports.RenderHTML(snap)
	if err != nil {
		t.Fatal(err)
	}
	for what, s := range map[string]string{"snapshot": string(js), "HTML": string(html)} {
		for _, leak := range []string{value, "cards"} {
			if strings.Contains(s, leak) {
				t.Errorf("the %s holds %q", what, leak)
			}
		}
	}
}
