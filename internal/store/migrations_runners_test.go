package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00043: the restore runner tables and their checks, the runner
// column of revoked_certs, and the routes of the two runner events, copied
// from backup.failed; down drops it all and up again works.
func TestRestoreRunnersMigration(t *testing.T) {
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

	// Seed a backup.failed route before the migration runs.
	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDBFromPool(db)
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 42); err != nil {
		t.Fatal(err)
	}
	ch := scan(`INSERT INTO notification_channels (slack_channel_id, name) VALUES ('C1', 'ops') RETURNING id::text`)
	mustExec(`INSERT INTO notification_routes (event_type, channel_id) VALUES ('backup.failed', $1)`, ch)
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 43); err != nil {
		t.Fatal(err)
	}
	if got := scan(`SELECT count(*)::text FROM notification_routes WHERE channel_id = $1 AND event_type IN ('restore_runner.offline','restore_runner.duplicate_connection')`, ch); got != "2" {
		t.Fatalf("runner routes %s", got)
	}

	id := scan(`INSERT INTO restore_runners (name) VALUES ('runner-1') RETURNING id::text`)
	if got := scan(`SELECT status || '|' || cert_serial || '|' || quota_ok || '|' || offline_alerted || '|' || stream_peer || '|' ||
		(stream_replica IS NULL AND stream_seen_at IS NULL) FROM restore_runners WHERE id = $1`, id); got != "pending||false|false||true" {
		t.Fatalf("defaults %s", got)
	}
	mustExec(`UPDATE restore_runners SET status = 'online' WHERE id = $1`, id)
	if got := scan(`SELECT (updated_at > created_at)::text FROM restore_runners WHERE id = $1`, id); got != "true" {
		t.Fatalf("touch trigger: %s", got)
	}
	requireSQLState(t, exec(`INSERT INTO restore_runners (name) VALUES ('runner-1')`), "23505")
	for _, name := range []string{"Bad", "-x", "a_b", "", strings.Repeat("a", 64)} {
		requireSQLState(t, exec(`INSERT INTO restore_runners (name) VALUES ($1)`, name), "23514")
	}
	requireSQLState(t, exec(`UPDATE restore_runners SET status = 'gone' WHERE id = $1`, id), "23514")
	mustExec(`INSERT INTO revoked_certs (serial, runner_id) VALUES ('s1', $1)`, id)

	digest := strings.Repeat("a", 64)
	img := "registry.example/pg:16@sha256:" + digest
	mustExec(`INSERT INTO restore_runner_images (engine, line, image) VALUES ('postgresql', '16', $1)`, img)
	requireSQLState(t, exec(`INSERT INTO restore_runner_images (engine, line, image) VALUES ('postgresql', '16', $1)`, img), "23505")
	requireSQLState(t, exec(`INSERT INTO restore_runner_images (engine, line, image) VALUES ('postgresql', '16', 'registry.example/pg:16')`), "23514")
	requireSQLState(t, exec(`INSERT INTO restore_runner_images (engine, line, image) VALUES ('mysql', '8', $1)`, img), "23514")

	// Down drops it all once every runner is revoked (a runner that is not
	// is refused: TestRunnerDownMigrationsKeepTheRecord); up again works.
	mustExec(`UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, id)
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 42); err != nil {
		t.Fatal(err)
	}
	if got := scan(`SELECT (to_regclass('restore_runners') IS NULL)::text`); got != "true" {
		t.Fatalf("restore_runners kept")
	}
	if got := scan(`SELECT count(*)::text FROM notification_routes WHERE event_type LIKE 'restore_runner.%'`); got != "0" {
		t.Fatalf("routes kept %s", got)
	}
	if got := scan(`SELECT count(*)::text FROM information_schema.columns WHERE table_name = 'revoked_certs' AND column_name = 'runner_id'`); got != "0" {
		t.Fatalf("runner_id kept")
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 43); err != nil {
		t.Fatal(err)
	}
}
