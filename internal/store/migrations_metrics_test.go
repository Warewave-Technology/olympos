package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00037: metrics_daily and metrics_rollups (one row per key, the
// install-wide rows included), a job's target RPO, a scenario's tier and SLO
// target; down and up again.
func TestMetricsRollupMigration(t *testing.T) {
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

	cluster := scan(`INSERT INTO clusters (name) VALUES ('c') RETURNING id::text`)
	const row = `INSERT INTO metrics_daily (day, cluster_id, metric, value, dims) VALUES ('2026-11-30', $1, 'backup.runs', 1, $2)`
	mustExec(row, cluster, `{"outcome":"succeeded"}`)
	mustExec(row, cluster, `{"outcome":"failed"}`)
	requireSQLState(t, exec(row, cluster, `{"outcome":"succeeded"}`), "23505")
	// An install-wide row (no cluster) is one per key too.
	mustExec(row, nil, `{}`)
	requireSQLState(t, exec(row, nil, `{}`), "23505")
	requireSQLState(t, exec(row, cluster, `[]`), "23514")
	if got := scan(`SELECT dims::text FROM metrics_daily WHERE cluster_id IS NULL`); got != "{}" {
		t.Fatalf("dims %s", got)
	}
	mustExec(`INSERT INTO metrics_rollups (source, day) VALUES ('backup_runs', '2026-11-30')`)
	requireSQLState(t, exec(`INSERT INTO metrics_rollups (source, day) VALUES ('backup_runs', '2026-11-30')`), "23505")

	// A job's target RPO is NULL (the default) unless set, and positive.
	mustExec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine) VALUES ('pg', $1, 'ns', 'pg', 5432, 'postgresql')`, cluster)
	dest := scan(`INSERT INTO destinations (name, account, container, auth) VALUES ('d', 'a', 'c', 'managed_identity') RETURNING id::text`)
	job := scan(`INSERT INTO backup_jobs (target_id, destination_id, cron) VALUES ('pg', $1, '0 2 * * *') RETURNING id::text`, dest)
	if got := scan(`SELECT COALESCE(target_rpo::text, 'null') FROM backup_jobs WHERE id = $1`, job); got != "null" {
		t.Fatalf("target_rpo %s", got)
	}
	mustExec(`UPDATE backup_jobs SET target_rpo = interval '36 hours' WHERE id = $1`, job)
	requireSQLState(t, exec(`UPDATE backup_jobs SET target_rpo = interval '0' WHERE id = $1`, job), "23514")

	// A scenario is customer-facing at 99.9 % unless told otherwise.
	sc := scan(`INSERT INTO scenarios (name, type) VALUES ('s', 'http') RETURNING id::text`)
	if got := scan(`SELECT tier || ' ' || slo_target::text FROM scenarios WHERE id = $1`, sc); got != "customer_facing 99.900" {
		t.Fatalf("scenario defaults %s", got)
	}
	requireSQLState(t, exec(`UPDATE scenarios SET tier = 'external' WHERE id = $1`, sc), "23514")
	requireSQLState(t, exec(`UPDATE scenarios SET slo_target = 0 WHERE id = $1`, sc), "23514")
	requireSQLState(t, exec(`UPDATE scenarios SET slo_target = 100.001 WHERE id = $1`, sc), "23514")
	mustExec(`UPDATE scenarios SET tier = 'internal', slo_target = 100 WHERE id = $1`, sc)

	goose.SetBaseFS(store.MigrationsFS)
	goose.SetLogger(goose.NopLogger())
	sqlDB := stdlib.OpenDBFromPool(db)
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 36); err != nil {
		t.Fatalf("down: %v", err)
	}
	if got := scan(`SELECT count(*)::text FROM information_schema.columns
		WHERE (table_name = 'backup_jobs' AND column_name = 'target_rpo') OR (table_name = 'scenarios' AND column_name IN ('tier', 'slo_target'))`); got != "0" {
		t.Fatalf("columns left after down: %s", got)
	}
	if err := goose.UpToContext(ctx, sqlDB, "migrations", 37); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if got := scan(`SELECT tier FROM scenarios WHERE id = $1`, sc); got != "customer_facing" {
		t.Fatalf("tier after up: %s", got)
	}
}
