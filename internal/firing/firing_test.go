//go:build dev

package firing_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/firing"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// Olympos's own firing alerts, each source filtered by the clusters given.
func TestOlymposSources(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	cluster := func(name string) uuid.UUID {
		var id uuid.UUID
		if err := db.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ($1, '{}', 'online') RETURNING id`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	prod, other := cluster("prod-1"), cluster("other")
	for _, c := range []uuid.UUID{prod, other} {
		var q uuid.UUID
		if err := db.QueryRow(ctx, `INSERT INTO queue_clusters (cluster_id, queue_id, namespace, kind, name, display_name, monitor_port)
			VALUES ($1::uuid, md5($2), 'messaging', 'StatefulSet', 'nats', 'bus', 8222) RETURNING id`, c, c.String()).Scan(&q); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `INSERT INTO queue_alerts (queue_cluster_id, alert, state, severity, title, object, opened_at)
			VALUES ($1, 'consumer_stuck', 'firing', 'crit', 'Consumer stuck on acks', 'ORDERS › worker', now() - interval '42 minutes'),
			       ($1, 'stream_limit', 'resolved', 'warn', 'Stream near a limit', 'ORDERS', now() - interval '2 hours')`, q); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity, state, first_seen_at, last_seen_at)
			VALUES ($1, 'Terminal shell in container', 'payments', 'Deployment', 'api', 'critical', 'open', now() - interval '5 minutes', now()),
			       ($1, 'Read sensitive file', 'payments', 'Deployment', 'api', 'low', 'open', now(), now())`, c); err != nil {
			t.Fatal(err)
		}
	}
	items, failed := firing.Olympos(ctx, db, []uuid.UUID{prod})
	if len(failed) != 0 {
		t.Fatalf("sources failed: %v", failed)
	}
	firing.Sort(items)
	if len(items) != 2 {
		t.Fatalf("%d items: %+v", len(items), items)
	}
	for _, it := range items {
		if *it.ClusterID != prod || !it.Olympos || it.Severity != "critical" || it.Link == nil {
			t.Fatalf("item: %+v", it)
		}
	}
	if items[0].Source != "queues" || items[0].Object != "bus › ORDERS › worker" || time.Since(items[0].Since) < 40*time.Minute {
		t.Fatalf("oldest first: %+v", items[0])
	}
	if items, _ := firing.Olympos(ctx, db, nil); len(items) != 0 {
		t.Fatal("no clusters, no items")
	}
}
