package restore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// TestScheduler queues the scheduled restore tests of backup jobs
// (docs/design/restore-tests.md). It follows the backup scheduler's rules:
// only the replica holding the advisory lock runs it; an activation that
// was superseded or is older than Grace becomes a missed row, which sends
// nothing; a job's last activation lives in restore_test.last_scheduled_for.
type TestScheduler struct {
	DB  *store.DB
	Log *slog.Logger
	// Interval between loops (default 30 s).
	Interval time.Duration
	// Grace: an activation older than this when first seen is recorded as
	// missed instead of queued (default 15 min).
	Grace time.Duration
	Now   func() time.Time
}

// errTestStillRunning is the reason of an activation that came due while a
// test of the job was still active.
const errTestStillRunning = "a test of this job is still running"

func (s *TestScheduler) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Run blocks until ctx is done; the first loop runs as soon as leadership
// is acquired.
func (s *TestScheduler) Run(ctx context.Context) {
	iv := s.Interval
	if iv <= 0 {
		iv = 30 * time.Second
	}
	schedule.RunLeader(ctx, s.DB, schedule.LockRestoreTests, iv, s.Log, s.Tick)
}

// Tick handles every job with a restore test option once.
func (s *TestScheduler) Tick(ctx context.Context) error {
	now := s.now().UTC()
	rows, err := s.DB.Query(ctx, `SELECT j.id FROM backup_jobs j JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
		WHERE j.enabled AND j.paused_reason = '' AND j.deleted_at IS NULL AND c.status <> 'revoked' AND jsonb_typeof(j.restore_test) = 'object'`)
	if err != nil {
		return err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var firstErr error
	for _, id := range ids {
		if err := s.scheduleJob(ctx, id, now); err != nil {
			s.Log.Error("schedule restore test", "job_id", id, "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

const maxActivationsPerTick = 1000

// scheduleJob records the activations of the job in (last, now]: the latest
// one is queued when it is within Grace, the others are missed.
func (s *TestScheduler) scheduleJob(ctx context.Context, id uuid.UUID, now time.Time) error {
	grace := s.Grace
	if grace <= 0 {
		grace = 15 * time.Minute
	}
	var results []string
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		results = results[:0]
		// The job is read again under its lock: it may have been paused,
		// deleted or edited since the list.
		var cron, tz string
		var last *time.Time
		err := tx.QueryRow(ctx, `SELECT j.restore_test->>'cron', COALESCE(j.restore_test->>'timezone', ''), (j.restore_test->>'last_scheduled_for')::timestamptz
			FROM backup_jobs j JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
			WHERE j.id = $1 AND j.enabled AND j.paused_reason = '' AND j.deleted_at IS NULL AND c.status <> 'revoked'
			AND jsonb_typeof(j.restore_test) = 'object' FOR UPDATE OF j`, id).Scan(&cron, &tz, &last)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		spec, err := schedule.Parse(cron, tz)
		if err != nil {
			return fmt.Errorf("invalid schedule: %w", err)
		}
		setLast := func(t time.Time) error {
			_, err := tx.Exec(ctx, `UPDATE backup_jobs SET restore_test = jsonb_set(restore_test, '{last_scheduled_for}', to_jsonb($2::timestamptz)) WHERE id = $1`, id, t)
			return err
		}
		if last == nil {
			// Never scheduled: start from now (no backfill).
			return setLast(now)
		}
		acts := spec.Between(*last, now, maxActivationsPerTick)
		if len(acts) == 0 {
			return nil
		}
		for i, at := range acts {
			superseded := i < len(acts)-1
			late := now.Sub(at) > grace
			switch {
			case superseded || late:
				reason := "missed: Olympos was not scheduling at this time"
				if superseded && !late {
					reason = "missed: superseded by a later activation"
				}
				if ok, err := insertMissed(ctx, tx, id, at, now, reason); err != nil {
					return err
				} else if ok {
					results = append(results, "missed")
				}
			default:
				r, err := s.queue(ctx, tx, id, at, now)
				if err != nil {
					return err
				}
				if r != "" {
					results = append(results, r)
				}
			}
		}
		return setLast(acts[len(acts)-1])
	})
	if err == nil {
		for _, r := range results {
			CountTestRun(r)
		}
	}
	return err
}

// queue queues the test of an activation in a savepoint, so that a refusal
// (an active test, a slot that is already taken) leaves the loop's
// transaction usable. It returns the result to count when the activation
// ended at once: "failed" (no backup to test) or "missed" (a test is still
// active).
func (s *TestScheduler) queue(ctx context.Context, tx pgx.Tx, id uuid.UUID, at, now time.Time) (string, error) {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return "", err
	}
	run, err := QueueTestRun(ctx, sp, id, TestTriggerSchedule, &at, nil)
	if err == nil {
		var status string
		if err := sp.QueryRow(ctx, `SELECT status FROM restore_test_runs WHERE id = $1`, run).Scan(&status); err != nil {
			_ = sp.Rollback(ctx)
			return "", err
		}
		if err := sp.Commit(ctx); err != nil {
			return "", err
		}
		if status == "failed" {
			return "failed", nil
		}
		return "", nil
	}
	_ = sp.Rollback(ctx)
	if errors.Is(err, ErrTestActive) {
		ok, err := insertMissed(ctx, tx, id, at, now, errTestStillRunning)
		if ok {
			return "missed", err
		}
		return "", err
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == "restore_test_runs_sched" {
		// This activation is already recorded: nothing to do.
		return "", nil
	}
	return "", err
}

// insertMissed records an activation that did not run. A row of the slot
// that exists already stays as it is; ok says a row was written.
func insertMissed(ctx context.Context, tx pgx.Tx, id uuid.UUID, at, now time.Time, reason string) (ok bool, err error) {
	tag, err := tx.Exec(ctx, `INSERT INTO restore_test_runs (job_id, scheduled_for, trigger, status, finished_at, error)
		VALUES ($1, $2, 'schedule', 'missed', $3, $4) ON CONFLICT (job_id, scheduled_for) WHERE scheduled_for IS NOT NULL DO NOTHING`, id, at, now, reason)
	return tag.RowsAffected() > 0, err
}
