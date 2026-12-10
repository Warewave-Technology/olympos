package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migrations 00043 and 00044 (finding 12 of the v0.7 security review): a
// restore_test_runs row whose test server may still hold production data
// on a runner (a cleanup pending or abandoned, a test starting or running)
// is the only record of that data, and a runner that is not revoked may
// hold such data and still connects: each down is refused while one
// exists, and says what to do first. Without them each down works.
func TestRunnerDownMigrationsKeepTheRecord(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	scan := func(q string, args ...any) string {
		t.Helper()
		var s string
		if err := db.QueryRow(ctx, q, args...).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	sqlDB := reportsDown(t, db)
	version := func() int64 {
		t.Helper()
		v, err := goose.GetDBVersionContext(ctx, sqlDB)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	refused := func(to, at int64, says ...string) {
		t.Helper()
		// The server's own message, not the statement goose quotes.
		var pg *pgconn.PgError
		if err := goose.DownToContext(ctx, sqlDB, "migrations", to); !errors.As(err, &pg) {
			t.Fatalf("down to %d: %v, want refused", to, err)
		}
		for _, s := range says {
			if !strings.Contains(pg.Message, s) {
				t.Fatalf("down to %d: %q, want refused (%s)", to, pg.Message, s)
			}
		}
		if v := version(); v != at {
			t.Fatalf("down to %d stopped at version %d, want %d", to, v, at)
		}
	}
	down := func(to int64) {
		t.Helper()
		if err := goose.DownToContext(ctx, sqlDB, "migrations", to); err != nil {
			t.Fatalf("down to %d: %v", to, err)
		}
	}
	latest := version()
	down(44)

	cluster := scan(`INSERT INTO clusters (name) VALUES ('c') RETURNING id::text`)
	mustExec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine) VALUES ('pg', $1, 'ns', 'pg', 5432, 'postgresql')`, cluster)
	dest := scan(`INSERT INTO destinations (name, account, container, auth) VALUES ('d', 'a', 'c', 'managed_identity') RETURNING id::text`)
	job := scan(`INSERT INTO backup_jobs (target_id, destination_id, cron) VALUES ('pg', $1, '0 2 * * *') RETURNING id::text`, dest)
	runner := scan(`INSERT INTO restore_runners (name, status) VALUES ('runner-1', 'online') RETURNING id::text`)
	run := scan(`INSERT INTO restore_test_runs (job_id, trigger, status, runner_id, runner_name) VALUES ($1, 'manual', 'failed', $2, 'runner-1')
		RETURNING id::text`, job, runner)

	// 00044: each state that leaves data on a runner refuses, and the run
	// stays; a cleanup that is done, or none, does not.
	for _, c := range []struct{ status, cleanup string }{{"failed", "pending"}, {"failed", "abandoned"}, {"starting", "none"}, {"running", "none"}} {
		mustExec(`UPDATE restore_test_runs SET status = $2, cleanup_state = $3 WHERE id = $1`, run, c.status, c.cleanup)
		refused(43, 44, "cannot migrate down", "restore test servers may still hold production data on a runner", "install-runner.md")
		if got := scan(`SELECT status || '|' || cleanup_state FROM restore_test_runs WHERE id = $1`, run); got != c.status+"|"+c.cleanup {
			t.Fatalf("a refused down changed the run: %s", got)
		}
	}
	mustExec(`UPDATE restore_test_runs SET status = 'succeeded', cleanup_state = 'done' WHERE id = $1`, run)
	down(43)

	// 00043: a runner that is not revoked refuses; revoked, the down works.
	for _, st := range []string{"pending", "online", "offline"} {
		mustExec(`UPDATE restore_runners SET status = $2 WHERE id = $1`, runner, st)
		refused(42, 43, "cannot migrate down", "a restore runner is not revoked", "Revoke")
	}
	mustExec(`UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, runner)
	down(42)
	if got := scan(`SELECT (to_regclass('restore_runners') IS NULL AND to_regclass('restore_test_runs') IS NULL)::text`); got != "true" {
		t.Fatal("tables kept after down")
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", latest); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
