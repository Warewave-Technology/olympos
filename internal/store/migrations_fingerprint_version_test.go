package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00047: change items stored before it keep their fingerprint in
// the unbound form and get fingerprint_version 1 (docs/security-review-v0.8.md,
// finding 1); only 1 and 2 are allowed. Down drops the column; Up again
// restores the default.
func TestFingerprintVersionMigration(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	sqlDB := migrator(t, db)
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 46); err != nil {
		t.Fatalf("down: %v", err)
	}
	var cid, vid, maker, cr string
	if err := db.QueryRow(ctx, `INSERT INTO clusters (name, status) VALUES ('prod-1', 'online') RETURNING id::text`).Scan(&cid); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO targets (id, cluster_id, namespace, service, port, engine, vault_provider, status)
		VALUES ('t-vault', $1, 'vault', 'vault', 8200, 'vault', 'hashicorp', 'configured')`, cid); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO vaults (target_id, provider, status) VALUES ('t-vault', 'hashicorp', 'configured') RETURNING id::text`).Scan(&vid); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO principals (tenant_id, object_id) VALUES ('t1', gen_random_uuid()::text) RETURNING id::text`).Scan(&maker); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO change_requests (vault_id, maker_principal_id, justification, status, expires_at)
		VALUES ($1, $2, 'Rotate the database password', 'applied', $3) RETURNING id::text`, vid, maker, time.Now().Add(time.Hour)).Scan(&cr); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO change_items (cr_id, mount, path, key, op, base_version, hmac_fingerprint)
		VALUES ($1, 'secret/', 'app/db', 'PASSWORD', 'replace', 3, 'hm:aaaa·bbbb·cccc')`, cr); err != nil {
		t.Fatal(err)
	}
	version := func(round string) {
		t.Helper()
		var v int
		var fp string
		if err := db.QueryRow(ctx, `SELECT fingerprint_version, hmac_fingerprint FROM change_items WHERE cr_id = $1`, cr).Scan(&v, &fp); err != nil {
			t.Fatalf("%s: %v", round, err)
		}
		if v != 1 || fp != "hm:aaaa·bbbb·cccc" {
			t.Fatalf("%s: version %d fingerprint %q", round, v, fp)
		}
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 47); err != nil {
		t.Fatalf("up: %v", err)
	}
	version("up")
	if _, err := db.Exec(ctx, `UPDATE change_items SET fingerprint_version = 3 WHERE cr_id = $1`, cr); err == nil {
		t.Fatal("fingerprint_version 3 accepted")
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 46); err != nil {
		t.Fatalf("down: %v", err)
	}
	var cols int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name = 'change_items' AND column_name = 'fingerprint_version'`).Scan(&cols); err != nil || cols != 0 {
		t.Fatalf("after down: %d columns, %v", cols, err)
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 47); err != nil {
		t.Fatalf("up again: %v", err)
	}
	version("up again")
}
