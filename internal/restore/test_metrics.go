package restore

import (
	"context"
	"sync"
	"time"

	"github.com/Warewave-Technology/olympos/internal/metrics"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// CountTestRun counts a finished restore test in
// olympos_restore_test_runs_total{result}: succeeded, partly (succeeded with
// a missing extension or locale), failed, missed or cancelled. Callers count
// after their transaction has committed.
func CountTestRun(result string) { metrics.RestoreTestRuns.WithLabelValues(result).Inc() }

// testResult is the counter's result for a terminal status.
func testResult(status string, partly bool) string {
	if status == "succeeded" && partly {
		return "partly"
	}
	return status
}

var (
	gaugeMu    sync.Mutex
	seenJobs   = map[string]bool{}
	seenRunner = map[string]bool{}
)

// RefreshTestMetrics sets the gauges that follow the database: the time of
// each job's last successful test, whether each runner is online (job IDs and
// runner names label them), and the cleanups still pending. The series of a
// deleted job or a revoked runner are removed.
func RefreshTestMetrics(ctx context.Context, q store.Querier) error {
	rows, err := q.Query(ctx, `SELECT x.job_id::text, max(x.finished_at) FROM restore_test_runs x JOIN backup_jobs j ON j.id = x.job_id
		WHERE x.status = 'succeeded' AND x.finished_at IS NOT NULL AND j.deleted_at IS NULL GROUP BY x.job_id`)
	if err != nil {
		return err
	}
	jobs := map[string]float64{}
	for rows.Next() {
		var id string
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			rows.Close()
			return err
		}
		jobs[id] = float64(at.Unix())
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rows, err = q.Query(ctx, `SELECT name, status = 'online' FROM restore_runners WHERE status <> 'revoked'`)
	if err != nil {
		return err
	}
	runners := map[string]float64{}
	for rows.Next() {
		var name string
		var up bool
		if err := rows.Scan(&name, &up); err != nil {
			rows.Close()
			return err
		}
		runners[name] = 0
		if up {
			runners[name] = 1
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var pending int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM restore_test_runs WHERE cleanup_state = 'pending'`).Scan(&pending); err != nil {
		return err
	}

	gaugeMu.Lock()
	defer gaugeMu.Unlock()
	for id, v := range jobs {
		metrics.RestoreTestLastSuccess.WithLabelValues(id).Set(v)
	}
	for id := range seenJobs {
		if _, ok := jobs[id]; !ok {
			metrics.RestoreTestLastSuccess.DeleteLabelValues(id)
		}
	}
	seenJobs = map[string]bool{}
	for id := range jobs {
		seenJobs[id] = true
	}
	for name, v := range runners {
		metrics.RestoreRunnerUp.WithLabelValues(name).Set(v)
	}
	for name := range seenRunner {
		if _, ok := runners[name]; !ok {
			metrics.RestoreRunnerUp.DeleteLabelValues(name)
		}
	}
	seenRunner = map[string]bool{}
	for name := range runners {
		seenRunner[name] = true
	}
	metrics.RestoreTestCleanupPending.Set(float64(pending))
	return nil
}
