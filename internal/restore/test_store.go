package restore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Restore tests (docs/design/restore-tests.md › A test run): queueing a
// test, the copy it tests, and its disk estimate.

// Triggers of a restore test run.
const (
	TestTriggerSchedule = "schedule"
	TestTriggerManual   = "manual"
)

// ErrNoBackupToTest: the job has no copy a test can restore.
var ErrNoBackupToTest = errors.New("no backup to test")

// ErrTestActive: the job already has a queued, starting or running test
// (restore_test_runs_active).
var ErrTestActive = errors.New("a restore test of this job is already queued or running")

// latestCandidates bounds how many of a job's latest runs are looked at for
// a restorable copy: a succeeded or partial run almost always has one.
const latestCandidates = 50

// latestRestorableCopy picks the copy a test of the job restores (Review
// Focus 5): the latest original run, succeeded or partial, that has a
// succeeded copy, a repair's copy included, chosen as the run's restore
// guide offers it by default (backup.FindRestoreSource). A dry run or a
// failed run never counts. It also returns the size a restore of the copy
// reads, the base of the disk estimate: the copy's, or for a native copy
// the sum of its chain's copies on that destination (an incremental
// restores its full and every incremental before it). ErrNoBackupToTest
// when there is none.
func latestRestorableCopy(ctx context.Context, q store.Querier, jobID uuid.UUID) (*backup.RestoreSource, int64, error) {
	rows, err := q.Query(ctx, `SELECT id FROM backup_runs WHERE job_id = $1 AND repair_of IS NULL AND trigger <> 'test'
		AND status IN ('succeeded', 'partial') ORDER BY COALESCE(started_at, created_at) DESC, created_at DESC LIMIT $2`, jobID, latestCandidates)
	if err != nil {
		return nil, 0, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	for _, id := range ids {
		src, err := backup.FindRestoreSource(ctx, q, id, nil)
		if errors.Is(err, backup.ErrNotRestorable) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		native, err := copyIsNative(ctx, q, src.RunID)
		if err != nil {
			return nil, 0, err
		}
		if native {
			n, err := backup.NativeChainBytes(ctx, q, src)
			if err == nil {
				return src, n, nil
			}
			// A chain that does not resolve fails the test when it
			// restores, with that reason; until then the copy's own size
			// stands for it.
			if !errors.Is(err, backup.ErrNativeChain) {
				return nil, 0, err
			}
		}
		// A run from before destination groups has no copy row: its own
		// size is the copy's.
		var n int64
		if err := q.QueryRow(ctx, `SELECT COALESCE((SELECT bytes FROM backup_run_copies WHERE run_id = $1 AND destination_id = $2),
			(SELECT bytes FROM backup_runs WHERE id = $1), 0)`, src.CopyRunID, src.DestinationID).Scan(&n); err != nil {
			return nil, 0, err
		}
		return src, n, nil
	}
	return nil, 0, ErrNoBackupToTest
}

// testNeed is the disk a test needs on its runner, before the margin
// (diskNeed; docs/design/restore-test-source-size.md › Using it).
type testNeed struct {
	// expected is what the test is thought to need: it is placed on a
	// runner with room for it when there is one.
	expected int64
	// least is what the test certainly needs, never more than expected: no
	// runner with less takes it.
	least int64
	// source is what the databases the test restores held on disk when they
	// were backed up; nil when the backup did not record it. databases is
	// how many they are.
	source    *int64
	databases int
}

// needOf is what a test needs that restores a copy of copyBytes, of
// databases that held source bytes on disk. PostgreSQL writes WAL and sort
// files next to the data, and its size counts bloat, which a dump leaves
// out: so a runner that has the old estimate still takes the test. A
// logical ClickHouse restore merges the parts it inserts and keeps the old
// ones for a while, so it can hold the data twice; a native one restores
// the parts as they are. Without the size, both are the old estimate.
func needOf(engine string, native bool, copyBytes int64, source *int64) testNeed {
	guess := estimateBytes(engine, native, copyBytes)
	switch {
	case source == nil:
		return testNeed{expected: guess, least: guess}
	case engine == "clickhouse" && native:
		return testNeed{expected: *source, least: *source, source: source}
	case engine == "clickhouse":
		return testNeed{expected: *source * 2, least: *source, source: source}
	default:
		expected := *source + postgresWorkBytes
		return testNeed{expected: expected, least: min(expected, guess), source: source}
	}
}

// postgresWorkBytes is what a PostgreSQL restore writes on top of the data:
// WAL and sort files (0.7 to 1.6 GB when it was measured).
const postgresWorkBytes = 2 << 30

// latestTestNeed picks the copy a test of the job restores
// (latestRestorableCopy) and says what the test needs. The size is that of
// the databases the job's option tests (all of them by default), from the
// run that wrote the copy: an incremental's own, not its chain's.
func latestTestNeed(ctx context.Context, q store.Querier, jobID uuid.UUID, engine string) (*backup.RestoreSource, testNeed, error) {
	src, copyBytes, err := latestRestorableCopy(ctx, q, jobID)
	if err != nil {
		return nil, testNeed{}, err
	}
	native, err := copyIsNative(ctx, q, src.RunID)
	if err != nil {
		return nil, testNeed{}, err
	}
	var sizes map[string]int64
	var tested []string
	if err := q.QueryRow(ctx, `SELECT r.source_sizes, ARRAY(SELECT jsonb_array_elements_text(
			CASE WHEN jsonb_typeof(j.restore_test->'databases') = 'array' THEN j.restore_test->'databases' ELSE '[]' END))
		FROM backup_runs r, backup_jobs j WHERE r.id = $1 AND j.id = $2`, src.CopyRunID, jobID).Scan(&sizes, &tested); err != nil {
		return nil, testNeed{}, fmt.Errorf("read the size of the databases: %w", err)
	}
	source, n := sourceOf(sizes, tested)
	need := needOf(engine, native, copyBytes, source)
	need.databases = n
	return src, need, nil
}

// sourceOf is what the tested databases (none: all) held on disk, and how
// many they are; nil when the backup did not record it for each of them.
func sourceOf(sizes map[string]int64, tested []string) (*int64, int) {
	if len(sizes) == 0 {
		return nil, 0
	}
	if len(tested) == 0 {
		tested = slices.Collect(maps.Keys(sizes))
	}
	var sum int64
	for _, db := range tested {
		n, ok := sizes[db]
		if !ok {
			return nil, 0
		}
		sum += n
	}
	return &sum, len(tested)
}

// estimateBytes is the disk a restore of a copy of copyBytes is thought to
// need when the backup did not record what its databases held: the copy's size × 4 for PostgreSQL (a compressed dump restores
// into tables and indexes), × 3 for a logical ClickHouse backup, × 1.5 for
// a native one (its parts restore as they are).
func estimateBytes(engine string, native bool, copyBytes int64) int64 {
	switch {
	case engine == "clickhouse" && native:
		return copyBytes * 3 / 2
	case engine == "clickhouse":
		return copyBytes * 3
	default:
		return copyBytes * 4
	}
}

// copyIsNative reports whether runID is a native ClickHouse run (it
// recorded objects).
func copyIsNative(ctx context.Context, q store.Querier, runID uuid.UUID) (bool, error) {
	var native bool
	err := q.QueryRow(ctx, `SELECT objects IS NOT NULL FROM backup_runs WHERE id = $1`, runID).Scan(&native)
	return native, err
}

// QueueTestRun queues a restore test of the job, in the caller's
// transaction (the scheduler's or Run test now's). It records the copy the
// test restores and the disk estimate. With no copy to test, a scheduled
// test is recorded as failed ("no backup to test") and restore_test.failed
// is sent; a manual one records nothing and returns ErrNoBackupToTest (Run
// test now answers at once, and repeated clicks page no channel). A job
// with an active test is ErrTestActive. by is who asked (nil for the
// scheduler); scheduledFor is the activation of a scheduled test.
func QueueTestRun(ctx context.Context, q store.Querier, jobID uuid.UUID, trigger string, scheduledFor *time.Time, by *uuid.UUID) (uuid.UUID, error) {
	var engine, cluster, ns, svc string
	var channel *uuid.UUID
	if err := q.QueryRow(ctx, `SELECT t.engine, c.name, t.namespace, t.service, j.notify_channel_id
		FROM backup_jobs j JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id WHERE j.id = $1`, jobID).
		Scan(&engine, &cluster, &ns, &svc, &channel); err != nil {
		return uuid.Nil, store.NotFound(err)
	}
	src, need, err := latestTestNeed(ctx, q, jobID, engine)
	if errors.Is(err, ErrNoBackupToTest) && trigger == TestTriggerManual {
		return uuid.Nil, ErrNoBackupToTest
	}
	if errors.Is(err, ErrNoBackupToTest) {
		var id uuid.UUID
		if err := q.QueryRow(ctx, `INSERT INTO restore_test_runs (job_id, scheduled_for, trigger, triggered_by, status, error, finished_at)
			VALUES ($1, $2, $3, $4, 'failed', $5, now()) RETURNING id`, jobID, scheduledFor, trigger, by, ErrNoBackupToTest.Error()).Scan(&id); err != nil {
			return uuid.Nil, activeErr(err)
		}
		subject := ns + "/" + svc
		ev := notify.Event{Type: notify.RestoreTestFailed, Key: notify.RestoreTestFailed + ":" + id.String(), ChannelID: channel,
			Title: "Restore test failed: " + subject, Link: restorerunner.TestHistoryLink(jobID, id),
			Fields:  map[string]string{"cluster": cluster, "target": subject, "trigger": trigger, "reason": ErrNoBackupToTest.Error()},
			Payload: map[string]any{"job_id": jobID.String(), "restore_test_run_id": id.String(), "reason": ErrNoBackupToTest.Error()}}
		if err := notify.Emit(ctx, q, ev); err != nil {
			return uuid.Nil, err
		}
		return id, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("pick the copy to test: %w", err)
	}
	var least *int64
	if need.least != need.expected {
		least = &need.least
	}
	var id uuid.UUID
	if err := q.QueryRow(ctx, `INSERT INTO restore_test_runs (job_id, backup_run_id, copy_run_id, destination_id, scheduled_for, trigger,
		triggered_by, estimate_bytes, least_bytes, source_bytes) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
		jobID, src.RunID, src.CopyRunID, src.DestinationID, scheduledFor, trigger, by, need.expected, least, need.source).Scan(&id); err != nil {
		return uuid.Nil, activeErr(err)
	}
	return id, nil
}

// activeErr maps a violation of the one-active-test index to ErrTestActive.
func activeErr(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == "restore_test_runs_active" {
		return ErrTestActive
	}
	return err
}
