package store_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// migrator runs goose over db's migrations.
func migrator(t *testing.T, db *store.DB) *sql.DB {
	t.Helper()
	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDBFromPool(db)
	t.Cleanup(func() { sqlDB.Close() })
	return sqlDB
}

// Migration 00045: a channel routed for cr.opened before it is routed for
// cr.expiring afterwards. The test steps down to 00044, seeds the route and
// migrates up again, so it runs the real migration over real data.
func TestExpiringRouteMigration(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	sqlDB := migrator(t, db)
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

// Migration 00045 over requests opened before it: a request whose items
// share one (mount, path) gets that path and base version; a request on
// several paths, one without items, and every open request but the oldest
// on a shared path keep NULL and stay outside the lock. Down and Up again
// give the same result.
func TestVaultsV2RequestBackfill(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	sqlDB := migrator(t, db)
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 44); err != nil {
		t.Fatalf("down: %v", err)
	}
	var cid, vid, maker, checker string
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
	for _, p := range []*string{&maker, &checker} {
		if err := db.QueryRow(ctx, `INSERT INTO principals (tenant_id, object_id) VALUES ('t1', gen_random_uuid()::text) RETURNING id::text`).Scan(p); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	request := func(status string, age time.Duration, items ...[3]any) string {
		t.Helper()
		var checkerID any
		if status != "pending" {
			checkerID = checker
		}
		var id string
		if err := db.QueryRow(ctx, `INSERT INTO change_requests (vault_id, maker_principal_id, checker_principal_id, justification, status, expires_at, created_at)
			VALUES ($1, $2, $3, 'Rotate the database password', $4, $5, $6) RETURNING id::text`,
			vid, maker, checkerID, status, t0.Add(72*time.Hour), t0.Add(age)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			op, versions := "replace", []int{}
			if it[2].(int) < 0 {
				op, versions = "destroy_history", []int{1, 2}
			}
			base := max(it[2].(int), 0)
			if _, err := db.Exec(ctx, `INSERT INTO change_items (cr_id, mount, path, key, op, base_version, versions)
				VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7)`, id, it[0], it[1], map[bool]string{true: "", false: "K"}[op == "destroy_history"], op, base, versions); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	const destroy = -1
	single := request("pending", 0, [3]any{"secret/", "app/a", 3}, [3]any{"secret/", "app/a", 3})
	older := request("pending", time.Minute, [3]any{"secret/", "app/b", 5})
	newer := request("approved", 2*time.Minute, [3]any{"secret/", "app/b", 5})
	twoPaths := request("pending", 3*time.Minute, [3]any{"secret/", "app/c1", 1}, [3]any{"secret/", "app/c2", 2})
	applied := request("applied", 4*time.Minute, [3]any{"secret/", "app/a", 2})
	mixed := request("pending", 5*time.Minute, [3]any{"secret/", "app/e", 7}, [3]any{"secret/", "app/e", destroy})
	empty := request("pending", 6*time.Minute)

	type got struct {
		mount, path *string
		base        *int
	}
	str := func(s string) *string { return &s }
	num := func(n int) *int { return &n }
	want := map[string]got{
		single:   {str("secret/"), str("app/a"), num(3)},
		older:    {str("secret/"), str("app/b"), num(5)},
		newer:    {},
		twoPaths: {},
		applied:  {str("secret/"), str("app/a"), num(2)},
		mixed:    {str("secret/"), str("app/e"), num(7)},
		empty:    {},
	}
	names := map[string]string{single: "single path", older: "older on a shared path", newer: "newer on a shared path",
		twoPaths: "two paths", applied: "applied", mixed: "data and destroy", empty: "no items"}
	check := func(round string) {
		t.Helper()
		for id, w := range want {
			var g got
			if err := db.QueryRow(ctx, `SELECT mount, path, base_version FROM change_requests WHERE id = $1`, id).Scan(&g.mount, &g.path, &g.base); err != nil {
				t.Fatal(err)
			}
			eqs := func(a, b *string) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
			if !eqs(g.mount, w.mount) || !eqs(g.path, w.path) || (g.base == nil) != (w.base == nil) || (g.base != nil && *g.base != *w.base) {
				t.Errorf("%s: %s: mount %v path %v base %v", round, names[id], deref(g.mount), deref(g.path), derefInt(g.base))
			}
		}
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE indexname IN ('change_requests_path_open', 'change_items_path_key')`).Scan(&n); err != nil || n != 2 {
			t.Fatalf("%s: indexes %d %v", round, n, err)
		}
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 45); err != nil {
		t.Fatalf("up: %v", err)
	}
	check("up")
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 44); err != nil {
		t.Fatalf("down: %v", err)
	}
	var cols, idx int
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM information_schema.columns WHERE table_name = 'change_requests'
			AND column_name IN ('mount', 'path', 'base_version', 'production_confirmed', 'expiring_notified_at')),
		(SELECT count(*) FROM pg_indexes WHERE indexname IN ('change_requests_path_open', 'change_items_path_key'))`).Scan(&cols, &idx); err != nil || cols != 0 || idx != 0 {
		t.Fatalf("after down: %d columns, %d indexes, %v", cols, idx, err)
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 45); err != nil {
		t.Fatalf("up again: %v", err)
	}
	check("up again")
}

func deref(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func derefInt(n *int) any {
	if n == nil {
		return nil
	}
	return *n
}
