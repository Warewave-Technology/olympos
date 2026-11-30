package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00038: report definitions (checked, never deleted) and report
// runs (one per period, append-only: never deleted, the period and the
// snapshot written once); down is refused while runs exist, and down and up
// again works without them.
func TestReportsMigration(t *testing.T) {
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

	def := scan(`INSERT INTO report_definitions (name, type, cadence) VALUES ('m', 'executive', 'monthly') RETURNING id::text`)
	if got := scan(`SELECT scope_selector || ' ' || send_day || ' ' || send_time || ' ' || timezone || ' ' || process_owner || ' ' || enabled
		FROM report_definitions WHERE id = $1`, def); got != "all 1 08:00 UTC Platform team true" {
		t.Fatalf("defaults %s", got)
	}
	for _, bad := range []string{
		`INSERT INTO report_definitions (name, type, cadence) VALUES ('m', 'availability', 'monthly')`,
		`INSERT INTO report_definitions (name, type, cadence) VALUES ('m', 'executive', 'daily')`,
		`INSERT INTO report_definitions (name, type, cadence, send_day) VALUES ('m', 'executive', 'weekly', 8)`,
		`INSERT INTO report_definitions (name, type, cadence, send_day) VALUES ('m', 'executive', 'monthly', 29)`,
		`INSERT INTO report_definitions (name, type, cadence, send_time) VALUES ('m', 'executive', 'monthly', '8:00')`,
		`INSERT INTO report_definitions (name, type, cadence, thresholds) VALUES ('m', 'executive', 'monthly', '[]')`,
		`INSERT INTO report_definitions (name, type, cadence, process_owner) VALUES ('m', 'executive', 'monthly', '')`,
	} {
		requireSQLState(t, exec(bad), "23514")
	}
	requireSQLState(t, exec(`DELETE FROM report_definitions WHERE id = $1`, def), "42501")

	const run = `INSERT INTO report_runs (definition_id, period_start, period_end, send_at) VALUES ($1, '2026-11-01', '2026-11-30', '2026-12-01T05:00:00Z')`
	mustExec(run, def)
	requireSQLState(t, exec(run, def), "23505")
	id := scan(`SELECT id::text FROM report_runs WHERE definition_id = $1`, def)
	requireSQLState(t, exec(`UPDATE report_runs SET status = 'generated' WHERE id = $1`, id), "23514") // no snapshot
	requireSQLState(t, exec(`UPDATE report_runs SET late = true WHERE id = $1`, id), "42501")
	requireSQLState(t, exec(`UPDATE report_runs SET period_end = '2026-11-29' WHERE id = $1`, id), "42501")
	mustExec(`UPDATE report_runs SET attempts = 1, error = 'x' WHERE id = $1`, id)
	mustExec(`UPDATE report_runs SET status = 'generated', snapshot = '{}', data_sha256 = 'h', template_version = '1', generated_at = now()
		WHERE id = $1`, id)
	requireSQLState(t, exec(`UPDATE report_runs SET snapshot = '{"x":1}' WHERE id = $1`, id), "42501")
	requireSQLState(t, exec(`UPDATE report_runs SET data_sha256 = 'other' WHERE id = $1`, id), "42501")
	mustExec(`UPDATE report_runs SET status = 'sent' WHERE id = $1`, id)
	requireSQLState(t, exec(`DELETE FROM report_runs WHERE id = $1`, id), "42501")
	// A run that failed before it had a snapshot stays failed.
	mustExec(`INSERT INTO report_runs (definition_id, period_start, period_end, send_at, status) VALUES ($1, '2026-10-01', '2026-10-31', now(), 'failed')`, def)
	requireSQLState(t, exec(`UPDATE report_runs SET status = 'queued' WHERE definition_id = $1 AND period_start = '2026-10-01'`, def), "42501")

	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	sqlDB := stdlib.OpenDBFromPool(db)
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 37); err == nil {
		t.Fatal("down with report runs")
	}
	clearReportRuns(t, db)
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 37); err != nil {
		t.Fatalf("down: %v", err)
	}
	if got := scan(`SELECT count(*)::text FROM information_schema.tables WHERE table_name IN ('report_definitions', 'report_runs')`); got != "0" {
		t.Fatalf("tables left after down: %s", got)
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 38); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
