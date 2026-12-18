package store_test

import (
	"context"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Migration 00051 (the v0.9.0-rc.6 lab test, defect P1): the latest
// snapshot of a NATS cluster moves from one jsonb column into a json
// column per part, and its connections from jsonb to json, keeping what it
// held; down puts it back.
func TestQueueSnapshotPartsMigration(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	sqlDB := reportsDown(t, db)
	if err := goose.DownToContext(ctx, sqlDB, "migrations", 50); err != nil {
		t.Fatal(err)
	}
	var qc string
	if err := db.QueryRow(ctx, `WITH c AS (INSERT INTO clusters (name) VALUES ('c') RETURNING id)
		INSERT INTO queue_clusters (cluster_id, queue_id, namespace, kind, name, display_name, monitor_port)
		SELECT id, repeat('a', 32), 'msg', 'StatefulSet', 'nats', 'bus', 8222 FROM c RETURNING id::text`).Scan(&qc); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO queue_snapshots (queue_cluster_id, collected_at, health, servers_up, servers_expected,
			duration_ms, data, clients, clients_total)
		VALUES ($1, now(), 'healthy', 1, 1, 5, '{"cluster":{"version":"2.11"},"nodes":[{"pod":"n1"}],"destinations":[{"name":"S"}],
			"readers":[{"name":"r"}]}', '[{"cid":1}]', 1)`, qc); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpByOneContext(ctx, sqlDB, "migrations"); err != nil {
		t.Fatal(err)
	}
	var got [6]string
	if err := db.QueryRow(ctx, `SELECT cluster::text, nodes::text, destinations::text, readers::text, slow_clients::text, clients::text
		FROM queue_snapshots`).Scan(&got[0], &got[1], &got[2], &got[3], &got[4], &got[5]); err != nil {
		t.Fatal(err)
	}
	want := [6]string{`{"version": "2.11"}`, `[{"pod": "n1"}]`, `[{"name": "S"}]`, `[{"name": "r"}]`, `[]`, `[{"cid": 1}]`}
	if got != want {
		t.Fatalf("up: %q, want %q", got, want)
	}
	var types string
	if err := db.QueryRow(ctx, `SELECT string_agg(column_name || ' ' || data_type, ', ' ORDER BY column_name) FROM information_schema.columns
		WHERE table_name = 'queue_snapshots' AND data_type LIKE 'json%'`).Scan(&types); err != nil {
		t.Fatal(err)
	}
	if want := "clients json, cluster json, destinations json, nodes json, readers json, slow_clients json"; types != want {
		t.Fatalf("columns %q, want %q", types, want)
	}
	// The server writes a snapshot of its own: each part as it wrote it.
	if _, err := db.Exec(ctx, `UPDATE queue_snapshots SET readers = $1::json, clients = $2::json`, `[{"name":"r2"}]`, `[]`); err != nil {
		t.Fatal(err)
	}

	if err := goose.DownToContext(ctx, sqlDB, "migrations", 50); err != nil {
		t.Fatal(err)
	}
	var data, clients string
	if err := db.QueryRow(ctx, `SELECT data::text, clients::text FROM queue_snapshots`).Scan(&data, &clients); err != nil {
		t.Fatal(err)
	}
	if want := `{"nodes": [{"pod": "n1"}], "cluster": {"version": "2.11"}, "readers": [{"name": "r2"}], "destinations": [{"name": "S"}], ` +
		`"slow_clients": []}`; data != want || clients != "[]" {
		t.Fatalf("down: %s and %s, want %s", data, clients, want)
	}
	if err := goose.UpContext(ctx, sqlDB, "migrations"); err != nil {
		t.Fatal(err)
	}
}
