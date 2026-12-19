package queues_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/queues"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/targetid"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// lockedLog is a log the collections may write to at once.
type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// When the collections outlast the interval, the collector must not
// starve the clusters it visits last (docs/security-review-v0.9.md
// finding 31).

// gatedProvider records the clusters it is asked to collect, and holds
// each collection until its gate opens; every collection then fails.
type gatedProvider struct {
	mu        sync.Mutex
	gate      chan struct{}
	collected map[uuid.UUID]int
}

func (p *gatedProvider) Broker() string { return "nats" }

func (p *gatedProvider) Collect(ctx context.Context, t queues.Target, _ queues.Monitor) (*queues.Snapshot, error) {
	p.mu.Lock()
	p.collected[t.QueueClusterID]++
	gate := p.gate
	p.mu.Unlock()
	select {
	case <-gate:
	case <-ctx.Done():
	}
	return nil, errors.New("held")
}

// workloads enrols n more NATS workloads on the cluster, and returns
// every queue cluster.
func workloads(t *testing.T, db *store.DB, cluster uuid.UUID, n int) []uuid.UUID {
	t.Helper()
	ctx := context.Background()
	var ws []*pb.QueueWorkload
	for i := range n {
		name := "nats-" + string(rune('a'+i))
		ws = append(ws, &pb.QueueWorkload{QueueId: targetid.QueueID(cluster.String(), "msg", "StatefulSet", name), Namespace: "msg",
			Kind: "StatefulSet", Name: name, Replicas: 1, Image: "nats:2.11.17", MonitorPort: 8222, DisplayName: name, Annotated: true,
			Pods: []*pb.QueuePod{{Name: name + "-0", Ready: true}}})
	}
	if err := (&queues.Service{DB: db, Log: quiet()}).Workloads(ctx, cluster, &pb.QueueWorkloads{Workloads: ws}); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(ctx, `SELECT id FROM queue_clusters WHERE status = 'present' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

// TestTickStartsTheLongestDueFirst: twice as many clusters as collection
// slots, all due. The first round takes as many as there are slots; in the
// next, those are due again, but the ones that waited go first. In the
// order of their ids, the first clusters took every slot again, and the
// others were never collected.
func TestTickStartsTheLongestDueFirst(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	var cluster uuid.UUID
	if err := db.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ('lab', '{}', 'online') RETURNING id`).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	ids := workloads(t, db, cluster, 2*queues.MaxCollections)
	if len(ids) != 2*queues.MaxCollections {
		t.Fatalf("%d workloads", len(ids))
	}
	const iv = 30 * time.Second
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := t0
	p := &gatedProvider{collected: map[uuid.UUID]int{}}
	var logs lockedLog
	c := &queues.Collector{DB: db, Gateway: &fakeGateway{}, Log: slog.New(slog.NewTextHandler(&logs, nil)), Interval: iv,
		Providers: map[string]queues.QueueProvider{"nats": p}, Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }}
	// round ticks at at, waits until want collections have started (or
	// 10 s), lets them go and returns how many started.
	round := func(at time.Time, want int) int {
		t.Helper()
		mu.Lock()
		now = at
		mu.Unlock()
		gate := make(chan struct{})
		p.mu.Lock()
		p.gate = gate
		before := 0
		for _, n := range p.collected {
			before += n
		}
		p.mu.Unlock()
		if err := c.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		// Every slot stays taken until the round's collections are let go.
		deadline := time.Now().Add(10 * time.Second)
		for {
			p.mu.Lock()
			n := 0
			for _, k := range p.collected {
				n += k
			}
			p.mu.Unlock()
			if n-before >= want || time.Now().After(deadline) {
				close(gate)
				c.WaitCollections()
				return n - before
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	// Each cluster takes its place in the interval; none is due yet.
	if n := round(t0, 0); n != 0 {
		t.Fatalf("%d collections before any cluster is due", n)
	}
	if n := round(t0.Add(2*iv), queues.MaxCollections); n != queues.MaxCollections {
		t.Fatalf("first round: %d collections, want %d", n, queues.MaxCollections)
	}
	if n := round(t0.Add(3*iv), queues.MaxCollections); n != queues.MaxCollections {
		t.Fatalf("second round: %d collections, want %d", n, queues.MaxCollections)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range ids {
		if p.collected[id] != 1 {
			t.Errorf("cluster %s collected %d times in two rounds, want once", id, p.collected[id])
		}
	}
	// The clusters left waiting in the first round were a whole interval
	// late in the second: logged in one line, not one per cluster
	// (docs/security-review-v0.9.md finding 38).
	if n := strings.Count(logs.String(), "queue collection: behind"); n != 1 ||
		!strings.Contains(logs.String(), fmt.Sprintf("clusters_waiting=%d ", queues.MaxCollections)) {
		t.Errorf("%d lines logged, want one for %d clusters:\n%s", n, queues.MaxCollections, logs.String())
	}
}

// TestSnapshotWriteSlotFreedBeforeSamples: the write slot is given back
// once a snapshot row is written, not after the samples. While one
// collection's consumer samples wait (here on a lock), another cluster's
// snapshot is written. Before, the slot was held for the samples too,
// which took several times as long as the snapshot with many consumers.
func TestSnapshotWriteSlotFreedBeforeSamples(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	var cluster uuid.UUID
	if err := db.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ('lab', '{}', 'online') RETURNING id`).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	ids := workloads(t, db, cluster, 2)
	at := time.Now().UTC()
	if err := queues.EnsurePartitions(ctx, db, at, at.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	snap := func(consumers bool) *queues.Snapshot {
		s := &queues.Snapshot{Broker: "nats", Health: queues.HealthHealthy, Cluster: queues.Cluster{ServersUp: 1, ServersExpected: 1},
			Destinations: []queues.Destination{{Account: "APP", Name: "ORDERS", Kind: "stream", FromLeader: true}}}
		if consumers {
			s.Readers = []queues.Reader{{Account: "APP", Destination: "ORDERS", Name: "billing", FromLeader: true}}
		}
		return s
	}
	// The consumer samples wait until the lock is let go.
	lock, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(ctx) }()
	if _, err := lock.Exec(ctx, `LOCK TABLE queue_consumer_samples IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, err := queues.WriteOutcome(ctx, db, queues.Outcome{QueueClusterID: ids[0], At: at, Snapshot: snap(true)})
		first <- err
	}()
	// The first collection waits on the lock, its snapshot written.
	deadline := time.Now().Add(10 * time.Second)
	for count(t, db, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
		WHERE NOT l.granted AND c.relname = 'queue_consumer_samples'`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first collection never reached its consumer samples")
		}
		time.Sleep(10 * time.Millisecond)
	}
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := queues.WriteOutcome(wctx, db, queues.Outcome{QueueClusterID: ids[1], At: at, Snapshot: snap(false)}); err != nil {
		t.Fatalf("a snapshot waited for another collection's samples: %v", err)
	}
	if err := lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_snapshots`); n != 2 {
		t.Fatalf("%d snapshots stored, want 2", n)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_consumer_samples`); n != 1 {
		t.Fatalf("%d consumer samples, want 1", n)
	}
}
