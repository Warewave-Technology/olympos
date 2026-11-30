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

// Migration 00040: the report-admin role, the route of report.scope_refused,
// and a failed archive that may go back to pending; down is refused while a
// report-admin grant exists, and works without one.
func TestReportAdminMigration(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	exec := func(q string, args ...any) error {
		_, err := db.Exec(ctx, q, args...)
		return err
	}
	scan := func(q string, args ...any) string {
		t.Helper()
		var s string
		if err := db.QueryRow(ctx, q, args...).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}
	p := scan(`INSERT INTO principals (issuer, subject, upn_snapshot, display_name_snapshot, user_type, account_enabled)
		VALUES ('local', 'u1', 'ra@contoso.com', 'ra', 'Member', true) RETURNING id::text`)
	g := scan(`INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'report-admin', 'team=payments') RETURNING id::text`, p)
	requireSQLState(t, exec(`INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'report-viewer', 'all')`, p), "23514")

	// A failed archive is not frozen: a retry puts it back to pending.
	dest := scan(`INSERT INTO destinations (name, account, container, auth) VALUES ('archive', 'a', 'c', 'managed_identity') RETURNING id::text`)
	def := scan(`INSERT INTO report_definitions (name, type, cadence, archive_destination_id, owner_principal_id) VALUES ('m', 'executive', 'monthly', $1, $2)
		RETURNING id::text`, dest, p)
	run := scan(`INSERT INTO report_runs (definition_id, period_start, period_end, send_at, status, snapshot, data_sha256, template_version, generated_at,
		archive_status, archive_attempts) VALUES ($1, '2026-11-01', '2026-11-30', now(), 'generated', '{}', 'h', '1', now(), 'failed', 10) RETURNING id::text`, def)
	if err := exec(`UPDATE report_runs SET archive_status = 'pending', archive_attempts = 0, archive_error = '', archive_retry_at = NULL WHERE id = $1`, run); err != nil {
		t.Fatalf("retry: %v", err)
	}

	ch := scan(`INSERT INTO notification_channels (name, kind, slack_channel_id) VALUES ('#ops', 'slack', 'C0123ABCD') RETURNING id::text`)
	if err := exec(`INSERT INTO notification_routes (event_type, channel_id) VALUES ('backup.failed', $1)`, ch); err != nil {
		t.Fatal(err)
	}

	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	sqlDB := stdlib.OpenDBFromPool(db)
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	clearReportRuns(t, db) // 00041's down refuses while runs exist
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 39); err == nil || !strings.Contains(err.Error(), "report-admin grants exist") {
		t.Fatalf("down with a report-admin grant: %v", err)
	}
	if err := exec(`DELETE FROM grants WHERE id = $1`, g); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 39); err != nil {
		t.Fatalf("down: %v", err)
	}
	requireSQLState(t, exec(`INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'report-admin', 'all')`, p), "23514")
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 40); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if got := scan(`SELECT string_agg(event_type, ',' ORDER BY event_type) FROM notification_routes WHERE channel_id = $1`, ch); got != "backup.failed,report.scope_refused" {
		t.Fatalf("routes %s", got)
	}
}
