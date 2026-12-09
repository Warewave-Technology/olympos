package restore

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/Warewave-Technology/olympos/internal/metrics"
)

func runsCount(result string) float64 {
	return testutil.ToFloat64(metrics.RestoreTestRuns.WithLabelValues(result))
}

// A finished test moves olympos_restore_test_runs_total by its result:
// succeeded, partly (succeeded with a missing extension or locale), failed,
// and the runs that never ran, missed and cancelled.
func TestRestoreTestMetrics(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	before := map[string]float64{}
	for _, r := range []string{"succeeded", "partly", "failed", "missed", "cancelled"} {
		before[r] = runsCount(r)
	}
	delta := func(r string) float64 { return runsCount(r) - before[r] }

	e.claimAndRun(e.queue())
	if delta("succeeded") != 1 || delta("failed") != 0 {
		t.Fatalf("succeeded: %v %v", delta("succeeded"), delta("failed"))
	}
	e.engine.itemError = `pg_restore: error: could not open extension control file "x.control" (SQLSTATE 58P01)`
	e.claimAndRun(e.queue())
	if delta("partly") != 1 || delta("succeeded") != 1 {
		t.Fatalf("partly: %v %v", delta("partly"), delta("succeeded"))
	}
	e.engine.itemError = "pg_restore: error: syntax error"
	failed := e.queue()
	e.claimAndRun(failed)
	if delta("failed") != 1 {
		t.Fatalf("failed: %v", delta("failed"))
	}
	// A queued test that never started fails, and counts as failed.
	run := e.queue()
	e.exec(`UPDATE restore_test_runs SET created_at = now() - interval '3 hours' WHERE id = $1`, run)
	if err := e.w.ExpireNotStarted(ctx); err != nil {
		t.Fatal(err)
	}
	if delta("failed") != 2 {
		t.Fatalf("expired: %v", delta("failed"))
	}
	// An activation that comes due while a test runs is missed, once.
	f := schedFixture(t, sun.Add(-time.Hour))
	f.exec(`INSERT INTO restore_test_runs (job_id, trigger, status) VALUES ($1, 'manual', 'running')`, f.job)
	s := &TestScheduler{DB: f.db, Log: quietTestLog(), Now: func() time.Time { return sun.Add(time.Minute) }}
	for i := 0; i < 2; i++ {
		if err := s.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if delta("missed") != 1 {
		t.Fatalf("missed: %v", delta("missed"))
	}
}

// The gauges follow the database: the last success of each job, whether each
// runner is up, and the cleanups that are pending. A deleted job's series
// and a revoked or removed runner's disappear.
func TestRestoreTestGauges(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	other := e.testRunner("runner-b", 100*gib)
	e.exec(`UPDATE restore_runners SET status = 'offline' WHERE id = $1`, other)
	e.exec(`INSERT INTO restore_test_runs (job_id, trigger, status, finished_at) VALUES ($1, 'manual', 'succeeded', now() - interval '2 hours')`, e.job)
	e.exec(`INSERT INTO restore_test_runs (job_id, trigger, status, finished_at) VALUES ($1, 'manual', 'succeeded', now() - interval '1 hour')`, e.job)
	e.exec(`INSERT INTO restore_test_runs (job_id, trigger, status, finished_at) VALUES ($1, 'manual', 'failed', now())`, e.job)
	e.exec(`INSERT INTO restore_test_runs (job_id, trigger, status, finished_at, cleanup_state) VALUES ($1, 'manual', 'failed', now(), 'pending')`, e.job)
	var want time.Time
	e.scan(&want, `SELECT max(finished_at) FROM restore_test_runs WHERE job_id = $1 AND status = 'succeeded'`, e.job)

	if err := RefreshTestMetrics(ctx, e.db); err != nil {
		t.Fatal(err)
	}
	job := e.job.String()
	if got := testutil.ToFloat64(metrics.RestoreTestLastSuccess.WithLabelValues(job)); int64(got) != want.Unix() {
		t.Fatalf("last success %v, want %v", got, want.Unix())
	}
	if up, down := testutil.ToFloat64(metrics.RestoreRunnerUp.WithLabelValues("runner-a")), testutil.ToFloat64(metrics.RestoreRunnerUp.WithLabelValues("runner-b")); up != 1 || down != 0 {
		t.Fatalf("runner up %v %v", up, down)
	}
	if got := testutil.ToFloat64(metrics.RestoreTestCleanupPending); got != 1 {
		t.Fatalf("cleanup pending %v", got)
	}

	// The cleanup is done, the runner is removed, the job is deleted.
	e.exec(`UPDATE restore_test_runs SET cleanup_state = 'done' WHERE cleanup_state = 'pending'`)
	e.exec(`UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, other)
	e.exec(`UPDATE backup_jobs SET deleted_at = now() WHERE id = $1`, e.job)
	if err := RefreshTestMetrics(ctx, e.db); err != nil {
		t.Fatal(err)
	}
	if n := testutil.CollectAndCount(metrics.RestoreTestLastSuccess); n != 0 {
		t.Fatalf("job series left: %d", n)
	}
	if n := testutil.CollectAndCount(metrics.RestoreRunnerUp); n != 1 {
		t.Fatalf("runner series: %d (a revoked runner has none)", n)
	}
	if got := testutil.ToFloat64(metrics.RestoreTestCleanupPending); got != 0 {
		t.Fatalf("cleanup pending %v", got)
	}
}
