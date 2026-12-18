package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00052 (docs/security-review-v0.9.md finding 32): going down
// past 00051 empties queue_snapshots first, so that 00051's Down, which
// rebuilds each snapshot as jsonb in one statement, has nothing to rebuild.
// For snapshots near the 32 MiB bound that took one backend about 1 GiB,
// and the bundled PostgreSQL (1 GiB) was OOM-killed. Before, the snapshot
// was converted and kept.
func TestQueueSnapshotsEmptiedGoingDown(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	sqlDB := reportsDown(t, db)
	var qc string
	if err := db.QueryRow(ctx, `WITH c AS (INSERT INTO clusters (name) VALUES ('c') RETURNING id)
		INSERT INTO queue_clusters (cluster_id, queue_id, namespace, kind, name, display_name, monitor_port)
		SELECT id, repeat('a', 32), 'msg', 'StatefulSet', 'nats', 'bus', 8222 FROM c RETURNING id::text`).Scan(&qc); err != nil {
		t.Fatal(err)
	}
	// A snapshot of 8 MiB of consumers.
	readers := `[` + strings.Repeat(`{"name":"r","destination":"S","details":{"filter_subjects":["a","b"]}},`, 120000) + `{"name":"last"}]`
	if _, err := db.Exec(ctx, `INSERT INTO queue_snapshots (queue_cluster_id, collected_at, health, servers_up, servers_expected,
			duration_ms, cluster, nodes, destinations, readers, slow_clients, clients, clients_total)
		VALUES ($1, now(), 'healthy', 1, 1, 5, '{"version":"2.11"}', '[]', '[]', $2::text::json, '[]', '[]', 0)`, qc, readers); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 50); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM queue_snapshots`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d snapshots left after going down to 00050, want none", n)
	}
	var data string
	if err := db.QueryRow(ctx, `SELECT data_type FROM information_schema.columns
		WHERE table_name = 'queue_snapshots' AND column_name = 'data'`).Scan(&data); err != nil || data != "jsonb" {
		t.Fatalf("down: data is %q (%v), want jsonb", data, err)
	}
	// The cluster stays; the collector writes its snapshot again.
	if err := db.QueryRow(ctx, `SELECT count(*) FROM queue_clusters`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d queue clusters (%v), want 1", n, err)
	}
	if err := goose.UpContext(ctx, sqlDB, "migrations"); err != nil {
		t.Fatal(err)
	}
	var comment string
	if err := db.QueryRow(ctx, `SELECT coalesce(obj_description('queue_snapshots'::regclass, 'pg_class'), '')`).Scan(&comment); err != nil ||
		!strings.Contains(comment, "00052") {
		t.Fatalf("up: comment %q (%v)", comment, err)
	}
}
