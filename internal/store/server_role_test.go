package store_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

const serverRoleSQL = "../../deploy/postgres/server-role.sql"

// The hardening of docs/install.md, "A server role that owns no table"
// (security review v0.6, finding 8): with migrations run by an owner role and
// deploy/postgres/server-role.sql applied, the server's role reads and writes
// rows, but cannot disable, drop or get around the write-once triggers; its
// start-up migration is a no-op on a current schema and stops on a pending
// one; tables a later migration creates are granted to it; olympos-self's
// pg_dump works with it. The SQL in the docs is the file's, byte for byte.
func TestServerRoleOwnsNoTable(t *testing.T) {
	ctx := context.Background()
	sqlFile, err := os.ReadFile(serverRoleSQL)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../docs/install.md")
	if err != nil {
		t.Fatal(err)
	}
	const indent = "   " // the SQL is in a numbered step
	if !strings.Contains(string(doc), indent+strings.ReplaceAll(strings.TrimSuffix(string(sqlFile), "\n"), "\n", "\n"+indent)+"\n") {
		t.Fatalf("docs/install.md does not show %s as it is", serverRoleSQL)
	}

	dsn := os.Getenv("OLYMPOS_TEST_PG_DSN")
	if dsn == "" {
		dsn = testutil.DefaultDSN
	}
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		if os.Getenv("OLYMPOS_REQUIRE_DB") == "1" {
			t.Fatalf("postgres not reachable: %v", err)
		}
		t.Skipf("postgres not reachable (%v); run `make dev-db`", err)
	}
	defer admin.Close(ctx)
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	sfx := hex.EncodeToString(b)
	owner, server, name, password := "olympos_owner_"+sfx, "olympos_server_"+sfx, "olympos_roles_"+sfx, "pw-"+sfx
	for _, q := range []string{
		fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s'`, owner, password),
		fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s'`, server, password),
		fmt.Sprintf(`CREATE DATABASE %s OWNER %s`, name, owner),
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, name))
		_, _ = admin.Exec(ctx, fmt.Sprintf(`DROP ROLE IF EXISTS %s`, server))
		_, _ = admin.Exec(ctx, fmt.Sprintf(`DROP ROLE IF EXISTS %s`, owner))
	})
	as := func(role string) string {
		u, _ := url.Parse(dsn)
		u.User, u.Path = url.UserPassword(role, password), "/"+name
		return u.String()
	}
	ownerDB, err := store.Open(ctx, as(owner))
	if err != nil {
		t.Fatal(err)
	}
	defer ownerDB.Close()
	if err := store.Migrate(ctx, ownerDB); err != nil {
		t.Fatalf("migrate as the owner: %v", err)
	}
	grants := strings.ReplaceAll(strings.ReplaceAll(string(sqlFile), "olympos_server", server), "ROLE olympos ", "ROLE "+owner+" ")
	if _, err := ownerDB.Exec(ctx, grants); err != nil {
		t.Fatalf("%s as the owner: %v", serverRoleSQL, err)
	}

	srv, err := store.Open(ctx, as(server))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if err := store.Migrate(ctx, srv); err != nil {
		t.Fatalf("start-up migration on a current schema: %v", err)
	}
	scan := func(q string, args ...any) string {
		t.Helper()
		var s string
		if err := srv.QueryRow(ctx, q, args...).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := srv.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// What the server does: rows in, rows changed, rows out, table locks.
	def := scan(`INSERT INTO report_definitions (name, type, cadence) VALUES ('m', 'executive', 'monthly') RETURNING id::text`)
	run := scan(`INSERT INTO report_runs (definition_id, period_start, period_end, send_at) VALUES ($1, '2026-11-01', '2026-11-30', now()) RETURNING id::text`, def)
	mustExec(`UPDATE report_runs SET attempts = 1 WHERE id = $1`, run)
	mustExec(`INSERT INTO settings (key, value) VALUES ('k', '1')`)
	mustExec(`DELETE FROM settings WHERE key = 'k'`)
	tx, err := srv.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`LOCK TABLE grants IN EXCLUSIVE MODE`, `LOCK TABLE metrics_rollups IN SHARE ROW EXCLUSIVE MODE`} {
		if _, err := tx.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = tx.Rollback(ctx)

	// What it cannot: the triggers hold, and nothing gets around them.
	refused := func(q string) {
		t.Helper()
		_, err := srv.Exec(ctx, q)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Errorf("%s: %v, want SQLSTATE 42501", q, err)
		}
	}
	for _, q := range []string{
		`DELETE FROM report_runs`, // the trigger
		`UPDATE report_runs SET period_end = '2026-11-29'`,
		`ALTER TABLE report_runs DISABLE TRIGGER report_runs_freeze`, // ownership
		`ALTER TABLE activity_log DISABLE TRIGGER ALL`,
		`DROP TRIGGER report_runs_freeze ON report_runs`,
		`DROP TABLE backup_runs`,
		`TRUNCATE report_runs CASCADE`, // no TRUNCATE privilege
		`TRUNCATE activity_log`,
		`SET session_replication_role = replica`, // superuser only
		`CREATE TABLE elsewhere (id int)`,
		`CREATE OR REPLACE FUNCTION olympos_report_runs_freeze() RETURNS trigger AS 'BEGIN RETURN NEW; END' LANGUAGE plpgsql`,
	} {
		refused(q)
	}

	// A table a later migration (the owner) creates is granted to the server.
	if _, err := ownerDB.Exec(ctx, `CREATE TABLE later_table (id bigint GENERATED ALWAYS AS IDENTITY, v text)`); err != nil {
		t.Fatal(err)
	}
	mustExec(`INSERT INTO later_table (v) VALUES ('x')`)

	// A pending migration that changes a table stops the server's start-up:
	// it runs as the owner. 00069 is one. The latest is not always: 00070
	// only changes rows, which the server's role may do.
	const altersTable = 69
	rows, err := ownerDB.Query(ctx, `DELETE FROM goose_db_version WHERE version_id >= $1 RETURNING version_id`, altersTable)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, srv); err == nil || !strings.Contains(err.Error(), "SQLSTATE 42501") {
		t.Fatalf("start-up migration with %v pending: %v, want SQLSTATE 42501", pending, err)
	}
	if _, err := ownerDB.Exec(ctx, `INSERT INTO goose_db_version (version_id, is_applied) SELECT v, true FROM unnest($1::bigint[]) AS v ORDER BY v`, pending); err != nil {
		t.Fatal(err)
	}

	// olympos-self dumps the database with the server's login.
	pgDump, err := exec.LookPath("pg_dump")
	if err != nil {
		t.Log("pg_dump not found: the dump as the server role is not checked")
		return
	}
	out, err := exec.CommandContext(ctx, pgDump, "-Fc", "-f", filepath.Join(t.TempDir(), "olympos.dump"), as(server)).CombinedOutput()
	if err != nil {
		t.Fatalf("pg_dump as the server role: %v\n%s", err, out)
	}
}
