package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00029: principals by (issuer, subject). An Entra install that
// upgrades keeps every principal, grant, session and change request; the
// maker is still never the checker; the old columns stay readable.
func TestPrincipalIssuerMigration(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDBFromPool(db)
	defer sqlDB.Close()
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 28); err != nil {
		t.Fatal(err)
	}

	scan := func(q string, args ...any) string {
		t.Helper()
		var v string
		if err := db.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	// Before: an Entra install with two people, an admin grant and a pending
	// change request.
	maker := scan(`INSERT INTO principals (tenant_id, object_id, display_name_snapshot) VALUES ('tenant-a', 'oid-maker', 'Mia') RETURNING id::text`)
	checker := scan(`INSERT INTO principals (tenant_id, object_id, display_name_snapshot) VALUES ('tenant-a', 'oid-checker', 'Ali') RETURNING id::text`)
	grant := scan(`INSERT INTO grants (principal_id, role) VALUES ($1, 'admin') RETURNING id::text`, checker)
	if _, err := db.Exec(ctx, `INSERT INTO sessions (id, principal_id, expires_at, csrf_token) VALUES ('s1', $1, now() + interval '1 hour', 'c')`, maker); err != nil {
		t.Fatal(err)
	}
	cluster := scan(`INSERT INTO clusters (name) VALUES ('c') RETURNING id::text`)
	if _, err := db.Exec(ctx, `INSERT INTO targets (id, cluster_id, namespace, service, port, engine, status) VALUES ('v', $1, 'ns', 'vault', 8200, 'vault', 'configured')`, cluster); err != nil {
		t.Fatal(err)
	}
	vault := scan(`INSERT INTO vaults (target_id, provider) VALUES ('v', 'openbao') RETURNING id::text`)
	cr := scan(`INSERT INTO change_requests (vault_id, maker_principal_id, justification, expires_at) VALUES ($1, $2, 'why', now() + interval '1 day') RETURNING id::text`, vault, maker)

	if err := goose.UpToContext(ctx, sqlDB, "migrations", 29); err != nil {
		t.Fatal(err)
	}

	// Every principal has its issuer and subject; the old columns are kept.
	var issuer, subject, tenant, object string
	if err := db.QueryRow(ctx, `SELECT issuer, subject, tenant_id, object_id FROM principals WHERE id = $1`, maker).Scan(&issuer, &subject, &tenant, &object); err != nil {
		t.Fatal(err)
	}
	if issuer != "entra:tenant-a" || subject != "oid-maker" || tenant != "tenant-a" || object != "oid-maker" {
		t.Fatalf("maker after migration: %s %s %s %s", issuer, subject, tenant, object)
	}
	// Grants, sessions and change requests still resolve to the same people.
	if got := scan(`SELECT p.subject FROM grants g JOIN principals p ON p.id = g.principal_id WHERE g.id = $1`, grant); got != "oid-checker" {
		t.Fatalf("grant principal %s", got)
	}
	if got := scan(`SELECT p.subject FROM sessions s JOIN principals p ON p.id = s.principal_id WHERE s.id = 's1'`); got != "oid-maker" {
		t.Fatalf("session principal %s", got)
	}
	if got := scan(`SELECT p.subject FROM change_requests c JOIN principals p ON p.id = c.maker_principal_id WHERE c.id = $1`, cr); got != "oid-maker" {
		t.Fatalf("change request maker %s", got)
	}
	// Maker ≠ checker still holds in the database.
	_, err := db.Exec(ctx, `UPDATE change_requests SET checker_principal_id = maker_principal_id WHERE id = $1`, cr)
	requireSQLState(t, err, "23514")
	if _, err := db.Exec(ctx, `UPDATE change_requests SET checker_principal_id = $2 WHERE id = $1`, cr, checker); err != nil {
		t.Fatalf("another person checks: %v", err)
	}

	// An old-style insert still works (the trigger fills issuer and subject),
	// and (issuer, subject) is unique.
	if got := scan(`INSERT INTO principals (tenant_id, object_id) VALUES ('TENANT-B', 'OID-1') RETURNING issuer || ' ' || subject`); got != "entra:tenant-b oid-1" {
		t.Fatalf("old-style insert: %s", got)
	}
	_, err = db.Exec(ctx, `INSERT INTO principals (issuer, subject, tenant_id, object_id) VALUES ('entra:tenant-a', 'oid-maker', 'tenant-a', 'oid-maker')`)
	requireSQLState(t, err, "23505")

	// A local principal has no Entra IDs; mixed shapes are refused.
	local := scan(`INSERT INTO principals (issuer, subject) VALUES ('local', gen_random_uuid()::text) RETURNING id::text`)
	for _, q := range []string{
		`INSERT INTO principals (issuer, subject, tenant_id, object_id) VALUES ('local', 'x', 't', 'o')`,
		`INSERT INTO principals (issuer, subject) VALUES ('entra:t', 'o')`,
		`INSERT INTO principals (issuer, subject, tenant_id, object_id) VALUES ('entra:t', 'o', 'other', 'o')`,
		`INSERT INTO principals (issuer, subject) VALUES ('oidc:x', 'o')`,
	} {
		_, err := db.Exec(ctx, q)
		requireSQLState(t, err, "23514")
	}

	// Down is refused while local principals exist, and works without them.
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 28); err == nil {
		t.Fatal("down with local principals must fail")
	}
	if _, err := db.Exec(ctx, `DELETE FROM principals WHERE id = $1`, local); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 28); err != nil {
		t.Fatalf("down: %v", err)
	}
	if err := goose.UpContext(ctx, sqlDB, "migrations"); err != nil {
		t.Fatal(err)
	}
}
