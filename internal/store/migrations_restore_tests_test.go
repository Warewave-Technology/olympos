package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00044: the job's restore_test option, the restore_test_runs table
// with its checks and indexes, and the routes of the three failure events,
// copied from backup.failed; down drops it all and up again works.
func TestRestoreTestRunsMigration(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	exec := func(q string, args ...any) error {
		_, err := db.Exec(ctx, q, args...)
		return err
	}
	mustExec := func(q string, args ...any) {
		t.Helper()
		if err := exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	scan := func(q string, args ...any) string {
		t.Helper()
		var s string
		if err := db.QueryRow(ctx, q, args...).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}

	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDBFromPool(db)
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 43); err != nil {
		t.Fatal(err)
	}
	ch := scan(`INSERT INTO notification_channels (slack_channel_id, name) VALUES ('C1', 'ops') RETURNING id::text`)
	mustExec(`INSERT INTO notification_routes (event_type, channel_id) VALUES ('backup.failed', $1)`, ch)
	cluster := scan(`INSERT INTO clusters (name) VALUES ('c') RETURNING id::text`)
	mustExec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine) VALUES ('pg', $1, 'ns', 'pg', 5432, 'postgresql')`, cluster)
	dest := scan(`INSERT INTO destinations (name, account, container, auth) VALUES ('d', 'a', 'c', 'managed_identity') RETURNING id::text`)
	job := scan(`INSERT INTO backup_jobs (target_id, destination_id, cron) VALUES ('pg', $1, '0 2 * * *') RETURNING id::text`, dest)
	runner := scan(`INSERT INTO restore_runners (name) VALUES ('runner-1') RETURNING id::text`)

	if err := goose.UpToContext(ctx, sqlDB, "migrations", 44); err != nil {
		t.Fatal(err)
	}
	if got := scan(`SELECT count(*)::text FROM notification_routes WHERE channel_id = $1 AND event_type IN
		('restore_test.failed','restore_test.cleanup_failed','restore_test.cleanup_abandoned')`, ch); got != "3" {
		t.Fatalf("restore test routes %s", got)
	}
	if got := scan(`SELECT count(*)::text FROM notification_routes WHERE event_type IN ('restore_test.succeeded','restore_test.cleaned_up')`); got != "0" {
		t.Fatalf("opt-in events routed %s", got)
	}
	if got := scan(`SELECT COALESCE(restore_test::text, 'null') FROM backup_jobs WHERE id = $1`, job); got != "null" {
		t.Fatalf("restore_test %s", got)
	}
	mustExec(`UPDATE backup_jobs SET restore_test = '{"cron":"0 4 * * 0"}' WHERE id = $1`, job)

	const ins = `INSERT INTO restore_test_runs (job_id, trigger, status, scheduled_for, runner_id, runner_name) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text`
	// Defaults.
	first := scan(`INSERT INTO restore_test_runs (job_id, trigger) VALUES ($1, 'manual') RETURNING id::text`, job)
	if got := scan(`SELECT status || '|' || partly_tested || '|' || cleanup_state || '|' || runner_name || '|' || image || '|' || server_version || '|' || estimate_bytes || '|' || error FROM restore_test_runs WHERE id = $1`, first); got != "queued|false|none||||0|" {
		t.Fatalf("defaults %s", got)
	}
	// A second active run for the same job violates the unique index.
	requireSQLState(t, exec(`INSERT INTO restore_test_runs (job_id, trigger) VALUES ($1, 'manual')`, job), "23505")
	requireSQLState(t, exec(`INSERT INTO restore_test_runs (job_id, trigger, status) VALUES ($1, 'schedule', 'running')`, job), "23505")
	// A finished run plus a new queued one is fine.
	mustExec(`UPDATE restore_test_runs SET status = 'succeeded' WHERE id = $1`, first)
	if got := scan(`SELECT (updated_at > created_at)::text FROM restore_test_runs WHERE id = $1`, first); got != "true" {
		t.Fatalf("touch trigger: %s", got)
	}
	mustExec(`INSERT INTO restore_test_runs (job_id, trigger) VALUES ($1, 'manual')`, job)
	mustExec(`UPDATE restore_test_runs SET status = 'failed' WHERE job_id = $1 AND status = 'queued'`, job)
	// (job_id, scheduled_for) is unique for scheduled runs, free when NULL.
	mustExec(`INSERT INTO restore_test_runs (job_id, trigger, status, scheduled_for) VALUES ($1, 'schedule', 'missed', '2026-01-04 04:00+00')`, job)
	requireSQLState(t, exec(`INSERT INTO restore_test_runs (job_id, trigger, status, scheduled_for) VALUES ($1, 'schedule', 'missed', '2026-01-04 04:00+00')`, job), "23505")
	// Bad status, trigger, cleanup state.
	requireSQLState(t, exec(`INSERT INTO restore_test_runs (job_id, trigger, status) VALUES ($1, 'manual', 'gone')`, job), "23514")
	requireSQLState(t, exec(`INSERT INTO restore_test_runs (job_id, trigger, status) VALUES ($1, 'test', 'failed')`, job), "23514")
	requireSQLState(t, exec(`INSERT INTO restore_test_runs (job_id, trigger, status, cleanup_state) VALUES ($1, 'manual', 'failed', 'x')`, job), "23514")
	for _, s := range []string{"queued", "starting", "running", "succeeded", "failed", "missed", "cancelled"} {
		mustExec(`DELETE FROM restore_test_runs WHERE job_id = $1`, job)
		mustExec(`INSERT INTO restore_test_runs (job_id, trigger, status) VALUES ($1, 'manual', $2)`, job, s)
	}

	// Deleting a runner sets runner_id NULL and keeps runner_name.
	mustExec(`DELETE FROM restore_test_runs WHERE job_id = $1`, job)
	withRunner := scan(ins, job, "manual", "failed", nil, runner, "runner-1")
	mustExec(`DELETE FROM restore_runners WHERE id = $1`, runner)
	if got := scan(`SELECT COALESCE(runner_id::text, 'null') || '|' || runner_name FROM restore_test_runs WHERE id = $1`, withRunner); got != "null|runner-1" {
		t.Fatalf("runner delete: %s", got)
	}

	// Deleting the job cascades.
	mustExec(`DELETE FROM backup_jobs WHERE id = $1`, job)
	if got := scan(`SELECT count(*)::text FROM restore_test_runs`); got != "0" {
		t.Fatalf("runs kept %s", got)
	}

	// Down removes everything; up again works.
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 43); err != nil {
		t.Fatal(err)
	}
	if got := scan(`SELECT (to_regclass('restore_test_runs') IS NULL)::text`); got != "true" {
		t.Fatalf("restore_test_runs kept")
	}
	if got := scan(`SELECT count(*)::text FROM information_schema.columns WHERE table_name = 'backup_jobs' AND column_name = 'restore_test'`); got != "0" {
		t.Fatalf("restore_test kept")
	}
	if got := scan(`SELECT count(*)::text FROM notification_routes WHERE event_type LIKE 'restore_test.%'`); got != "0" {
		t.Fatalf("routes kept %s", got)
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 44); err != nil {
		t.Fatal(err)
	}
}
