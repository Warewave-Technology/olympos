package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00057 adds the report type cloud. Its down is refused while a
// cloud definition exists (a definition is never deleted: its runs are the
// archive's index); without one it narrows the type again.
func TestReportsCloudMigration(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	sqlDB := reportsDown(t, db)
	insert := func(typ string) error {
		_, err := db.Exec(ctx, `INSERT INTO report_definitions (name, type, cadence) VALUES ('r', $1, 'monthly')`, typ)
		return err
	}
	if err := insert("cloud"); err != nil {
		t.Fatalf("a cloud definition: %v", err)
	}
	if err := insert("availability"); err == nil {
		t.Fatal("an unknown type was stored")
	}
	err := goose.DownToContext(ctx, sqlDB, "migrations", 56)
	if err == nil || !strings.Contains(err.Error(), "report definitions of type cloud exist") {
		t.Fatalf("down with a cloud definition: %v", err)
	}
	if _, err := db.Exec(ctx, `UPDATE report_definitions SET type = 'executive' WHERE type = 'cloud'`); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 56); err != nil {
		t.Fatalf("down without one: %v", err)
	}
	if err := insert("cloud"); err == nil {
		t.Fatal("a cloud definition was stored after down")
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 57); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if err := insert("cloud"); err != nil {
		t.Fatalf("a cloud definition after up again: %v", err)
	}
}
