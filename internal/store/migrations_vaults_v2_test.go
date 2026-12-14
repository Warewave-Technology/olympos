package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00045: a channel routed for cr.opened before it is routed for
// cr.expiring afterwards. The test steps down to 00044, seeds the route and
// migrates up again, so it runs the real migration over real data.
func TestExpiringRouteMigration(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	sqlDB := stdlib.OpenDBFromPool(db)
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 44); err != nil {
		t.Fatalf("down: %v", err)
	}
	var ch string
	if err := db.QueryRow(ctx, `INSERT INTO notification_channels (name, kind, slack_channel_id) VALUES ('#approvals', 'slack', 'C0123ABCD') RETURNING id::text`).Scan(&ch); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO notification_routes (event_type, channel_id) VALUES ('cr.opened', $1)`, ch); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 45); err != nil {
		t.Fatalf("up: %v", err)
	}
	var got string
	if err := db.QueryRow(ctx, `SELECT string_agg(event_type, ',' ORDER BY event_type) FROM notification_routes WHERE channel_id = $1`, ch).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "cr.expiring,cr.opened" {
		t.Fatalf("routes %q", got)
	}
}
