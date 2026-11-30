package store_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// reportsDown migrates db with goose from the package's migrations.
func reportsDown(t *testing.T, db *store.DB) *sql.DB {
	t.Helper()
	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDBFromPool(db)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return sqlDB
}

// clearReportRuns empties report_runs (and report_deliveries). The trigger
// refuses to delete a run; TRUNCATE, which only the tables' owner may run,
// does not fire it. Tests use it to stand for an install without runs.
func clearReportRuns(t *testing.T, db *store.DB) {
	t.Helper()
	if _, err := db.Exec(context.Background(), `TRUNCATE report_runs CASCADE`); err != nil {
		t.Fatal(err)
	}
}

// Migrations 00038, 00039 and 00041 (security review v0.6, finding 11): each
// down is refused while a report run exists, so the runs, their signed
// manifests and their deliveries are never dropped; 00041's is refused too
// while an outbox event ended failed, which it must not rewrite as
// delivered. On an install without them each down works, and 00041's
// deletes the sealed SMTP password with the settings that name it.
func TestReportDownMigrationsRefuseData(t *testing.T) {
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
	// down to `to` is refused by migration `at`, which stays applied.
	refused := func(to, at int64, says string) {
		t.Helper()
		err := goose.DownToContext(ctx, sqlDB, "migrations", to)
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Fatalf("down to %d: %v, want refused (%s)", to, err, says)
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
	def := scan(`INSERT INTO report_definitions (name, type, cadence) VALUES ('m', 'executive', 'monthly') RETURNING id::text`)
	run := func() {
		t.Helper()
		mustExec(`INSERT INTO report_runs (definition_id, period_start, period_end, send_at) VALUES ($1, '2026-11-01', '2026-11-30', now())`, def)
	}

	// 00041: a run with a delivery, and an outbox event that ended failed.
	run()
	runID := scan(`SELECT id::text FROM report_runs`)
	mustExec(`INSERT INTO report_deliveries (run_id, channel, recipient) VALUES ($1, 'email', 'ops@contoso.com')`, runID)
	mustExec(`INSERT INTO outbox (event_type, payload, idempotency_key, delivered_at, outcome) VALUES ('report.deliver', '{}', 'k1', now(), 'failed')`)
	cred := scan(`INSERT INTO credentials (kind, ciphertext, wrapped_dek, kek_version) VALUES ('stored', 'c', 'd', 'v1') RETURNING id::text`)
	other := scan(`INSERT INTO credentials (kind, ciphertext, wrapped_dek, kek_version) VALUES ('stored', 'c', 'd', 'v1') RETURNING id::text`)
	mustExec(`INSERT INTO email_settings (host, port, encryption, auth, username, password_credential_id, from_address)
		VALUES ('smtp.contoso.com', 587, 'starttls', 'password', 'olympos', $1, 'olympos@contoso.com')`, cred)
	mustExec(`INSERT INTO settings (key, value) VALUES ('smtp_last_test', '{"ok":true}')`)
	latest := version()
	refused(40, 41, "report runs or failed deliveries exist")
	clearReportRuns(t, db)
	refused(40, 41, "report runs or failed deliveries exist") // the failed event alone
	if got := scan(`SELECT outcome FROM outbox WHERE idempotency_key = 'k1'`); got != "failed" {
		t.Fatalf("a refused down rewrote the failed event as %q", got)
	}
	mustExec(`DELETE FROM outbox WHERE idempotency_key = 'k1'`)
	down(40)
	if got := scan(`SELECT count(*)::text FROM credentials WHERE id = $1`, cred); got != "0" {
		t.Fatal("the sealed SMTP password outlived email_settings")
	}
	if got := scan(`SELECT count(*)::text FROM credentials WHERE id = $1`, other); got != "1" {
		t.Fatal("down deleted a credential email_settings did not name")
	}
	if got := scan(`SELECT count(*)::text FROM settings WHERE key = 'smtp_last_test'`); got != "0" {
		t.Fatal("the last SMTP test outlived email_settings")
	}

	// 00039: a run (with no archive yet) refuses, an empty table does not.
	down(39)
	run()
	refused(38, 39, "down would drop their signed manifests")
	clearReportRuns(t, db)
	down(38)

	// 00038: the same for the runs themselves.
	run()
	refused(37, 38, "report runs exist")
	clearReportRuns(t, db)
	down(37)
	if got := scan(`SELECT count(*)::text FROM information_schema.tables WHERE table_name IN ('report_definitions', 'report_runs', 'email_settings')`); got != "0" {
		t.Fatalf("tables left after down: %s", got)
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", latest); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

// Each of the three downs works on an install that never made a report.
func TestReportDownMigrationsEmptyInstall(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	sqlDB := reportsDown(t, db)
	latest, err := goose.GetDBVersionContext(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 37); err != nil {
		t.Fatalf("down: %v", err)
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", latest); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
