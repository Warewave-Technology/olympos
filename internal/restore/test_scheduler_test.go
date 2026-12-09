package restore

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
)

func quietTestLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// schedFixture is testFixture with a backup in place and the job's last
// activation set to last.
func schedFixture(t *testing.T, last time.Time) *testFixture {
	f := newTestFixture(t)
	f.run(24*time.Hour, "succeeded", "schedule", nil, testCopy{f.a, "succeeded", 100})
	f.exec(`UPDATE backup_jobs SET enabled = true WHERE id = $1`, f.job)
	f.setLast(last)
	return f
}

func (f *testFixture) setLast(last time.Time) {
	f.exec(`UPDATE backup_jobs SET restore_test = jsonb_set(restore_test, '{last_scheduled_for}', to_jsonb($2::timestamptz)) WHERE id = $1`, f.job, last)
}

type schedRow struct {
	status, errMsg string
	at             *time.Time
}

func (f *testFixture) schedRows() []schedRow {
	f.t.Helper()
	rows, err := f.db.Query(context.Background(), `SELECT status, error, scheduled_for FROM restore_test_runs WHERE job_id = $1 ORDER BY scheduled_for`, f.job)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []schedRow
	for rows.Next() {
		var r schedRow
		if err := rows.Scan(&r.status, &r.errMsg, &r.at); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (f *testFixture) lastScheduled() time.Time {
	f.t.Helper()
	var l *time.Time
	f.scan(&l, `SELECT (restore_test->>'last_scheduled_for')::timestamptz FROM backup_jobs WHERE id = $1`, f.job)
	if l == nil {
		f.t.Fatal("no last_scheduled_for")
	}
	return *l
}

// Sunday 2026-12-06 04:00 UTC is an activation of the default cron.
var sun = time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)

func TestSchedulerQueuesOncePerActivation(t *testing.T) {
	f := schedFixture(t, sun.Add(-time.Hour))
	now := sun.Add(time.Minute)
	s := &TestScheduler{DB: f.db, Log: quietTestLog(), Now: func() time.Time { return now }}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := s.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	rows := f.schedRows()
	if len(rows) != 1 || rows[0].status != "queued" || rows[0].at == nil || !rows[0].at.Equal(sun) {
		t.Fatalf("two ticks: %+v", rows)
	}
	var est int64
	var copyRun *uuid.UUID
	f.scan(&est, `SELECT estimate_bytes FROM restore_test_runs WHERE job_id = $1`, f.job)
	f.scan(&copyRun, `SELECT copy_run_id FROM restore_test_runs WHERE job_id = $1`, f.job)
	if est != 400 || copyRun == nil {
		t.Fatalf("estimate %d, copy %v", est, copyRun)
	}
	if got := f.lastScheduled(); !got.Equal(sun) {
		t.Fatalf("last_scheduled_for %v", got)
	}
	// The same activation again (last moved back, as after a lost update):
	// the unique slot makes it "already queued", not an error or a second row.
	f.setLast(sun.Add(-time.Hour))
	if err := s.Tick(ctx); err != nil {
		t.Fatalf("already queued: %v", err)
	}
	if rows := f.schedRows(); len(rows) != 1 {
		t.Fatalf("duplicate: %+v", rows)
	}
}

func TestSchedulerMissedWhenLate(t *testing.T) {
	// Two activations (a week apart) passed while Olympos was down, the
	// latest one 2 hours ago: both are missed, nothing is queued, and
	// nothing is sent.
	f := schedFixture(t, sun.AddDate(0, 0, -8))
	now := sun.Add(2 * time.Hour)
	s := &TestScheduler{DB: f.db, Log: quietTestLog(), Now: func() time.Time { return now }}
	if err := s.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows := f.schedRows()
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	for _, r := range rows {
		if r.status != "missed" || r.errMsg == "" {
			t.Fatalf("row: %+v", r)
		}
	}
	var events int
	f.scan(&events, `SELECT count(*) FROM outbox`)
	if events != 0 {
		t.Fatalf("a missed test sends nothing: %d events", events)
	}
	if got := f.lastScheduled(); !got.Equal(sun) {
		t.Fatalf("last_scheduled_for %v", got)
	}
}

func TestSchedulerSkipsPausedDisabledDeleted(t *testing.T) {
	now := sun.Add(time.Minute)
	for name, mod := range map[string]string{
		"paused":          `UPDATE backup_jobs SET paused_reason = 'destination unreachable'`,
		"disabled":        `UPDATE backup_jobs SET enabled = false`,
		"deleted":         `UPDATE backup_jobs SET deleted_at = now()`,
		"revoked cluster": `UPDATE clusters SET status = 'revoked'`,
		"option off":      `UPDATE backup_jobs SET restore_test = NULL`,
	} {
		t.Run(name, func(t *testing.T) {
			f := schedFixture(t, sun.Add(-time.Hour))
			f.exec(mod)
			s := &TestScheduler{DB: f.db, Log: quietTestLog(), Now: func() time.Time { return now }}
			if err := s.Tick(context.Background()); err != nil {
				t.Fatal(err)
			}
			if rows := f.schedRows(); len(rows) != 0 {
				t.Fatalf("rows: %+v", rows)
			}
		})
	}
}

// An activation that comes due while a test is running is missed with the
// reason, once, however many ticks follow.
func TestSchedulerMissedWhileActive(t *testing.T) {
	f := schedFixture(t, sun.Add(-time.Hour))
	f.exec(`INSERT INTO restore_test_runs (job_id, trigger, status) VALUES ($1, 'manual', 'running')`, f.job)
	now := sun.Add(time.Minute)
	s := &TestScheduler{DB: f.db, Log: quietTestLog(), Now: func() time.Time { return now }}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := s.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	rows := f.schedRows()
	// The manual run has no scheduled_for (NULL sorts last).
	var missed []schedRow
	for _, r := range rows {
		if r.status == "missed" {
			missed = append(missed, r)
		}
	}
	var total int
	f.scan(&total, `SELECT count(*) FROM restore_test_runs WHERE job_id = $1`, f.job)
	if total != 2 {
		t.Fatalf("total %d", total)
	}
	if len(missed) != 1 || missed[0].errMsg != "a test of this job is still running" || missed[0].at == nil || !missed[0].at.Equal(sun) {
		t.Fatalf("missed: %+v", rows)
	}
}
