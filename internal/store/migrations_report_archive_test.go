package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00039: a definition's archive destination (kept while in use),
// a run's signed manifest and archive (write-once; an archived run stays
// archived), the routes of the new report events; down is refused while
// runs exist, and down and up again works without them.
func TestReportArchiveMigration(t *testing.T) {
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

	dest := scan(`INSERT INTO destinations (name, account, container, auth) VALUES ('archive', 'a', 'c', 'managed_identity') RETURNING id::text`)
	def := scan(`INSERT INTO report_definitions (name, type, cadence, archive_destination_id) VALUES ('m', 'executive', 'monthly', $1) RETURNING id::text`, dest)
	requireSQLState(t, exec(`DELETE FROM destinations WHERE id = $1`, dest), "23503")
	id := scan(`INSERT INTO report_runs (definition_id, period_start, period_end, send_at, status, snapshot, data_sha256, template_version, generated_at)
		VALUES ($1, '2026-11-01', '2026-11-30', now(), 'generated', '{}', 'h', '1', now()) RETURNING id::text`, def)
	if got := scan(`SELECT archive_status || ' ' || archive_attempts || ' ' || archive_locked FROM report_runs WHERE id = $1`, id); got != "pending 0 false" {
		t.Fatalf("defaults %s", got)
	}
	for _, bad := range []string{
		`UPDATE report_runs SET manifest = 'm' WHERE id = $1`,                                            // unsigned
		`UPDATE report_runs SET manifest = 'm', signature = 's', signature_key_id = 'k/1' WHERE id = $1`, // nowhere
		`UPDATE report_runs SET archive_status = 'archived', archived_at = now() WHERE id = $1`,          // no manifest
		`UPDATE report_runs SET archive_status = 'done' WHERE id = $1`,                                   // unknown
		`UPDATE report_runs SET archived_at = now() WHERE id = $1`,                                       // not archived
	} {
		requireSQLState(t, exec(bad, id), "23514")
	}
	mustExec(`UPDATE report_runs SET archive_attempts = 1, archive_error = 'x', archive_retry_at = now() WHERE id = $1`, id)
	mustExec(`UPDATE report_runs SET manifest = 'm', signature = 's', signature_key_id = 'k/1', archive_destination_id = $2,
		archive_path = 'reports/x/', archive_lock_until = now() + interval '7 years' WHERE id = $1`, id, dest)
	for _, frozen := range []string{
		`UPDATE report_runs SET manifest = 'n' WHERE id = $1`,
		`UPDATE report_runs SET signature = 't' WHERE id = $1`,
		`UPDATE report_runs SET signature_key_id = 'k/2' WHERE id = $1`,
		`UPDATE report_runs SET archive_path = 'reports/y/' WHERE id = $1`,
		`UPDATE report_runs SET archive_lock_until = now() WHERE id = $1`,
	} {
		requireSQLState(t, exec(frozen, id), "42501")
	}
	mustExec(`UPDATE report_runs SET archive_status = 'archived', archived_at = now(), archive_locked = true WHERE id = $1`, id)
	requireSQLState(t, exec(`UPDATE report_runs SET archive_status = 'failed', archived_at = NULL WHERE id = $1`, id), "42501")
	requireSQLState(t, exec(`UPDATE report_runs SET archive_locked = false WHERE id = $1`, id), "42501")
	mustExec(`UPDATE report_runs SET status = 'sent' WHERE id = $1`, id) // delivery (G) still moves
	mustExec(`UPDATE report_definitions SET archive_destination_id = NULL WHERE id = $1`, def)
	requireSQLState(t, exec(`DELETE FROM destinations WHERE id = $1`, dest), "23503") // the run still names it

	// The new events go where backup.failed goes.
	ch := scan(`INSERT INTO notification_channels (name, kind, slack_channel_id) VALUES ('#ops', 'slack', 'C0123ABCD') RETURNING id::text`)
	mustExec(`INSERT INTO notification_routes (event_type, channel_id) VALUES ('backup.failed', $1)`, ch)

	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	sqlDB := stdlib.OpenDBFromPool(db)
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 38); err == nil {
		t.Fatal("down with an archived run")
	}
	clearReportRuns(t, db)
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 38); err != nil {
		t.Fatalf("down: %v", err)
	}
	if got := scan(`SELECT count(*)::text FROM information_schema.columns WHERE table_name IN ('report_runs', 'report_definitions')
		AND column_name LIKE 'archive%'`); got != "0" {
		t.Fatalf("columns left after down: %s", got)
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 39); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if got := scan(`SELECT string_agg(event_type, ',' ORDER BY event_type) FROM notification_routes WHERE channel_id = $1`, ch); got != "backup.failed,report.archive_failed,report.verification_failed" {
		t.Fatalf("routes %s", got)
	}
}
