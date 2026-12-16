package queues

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/gateway"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// mkQueueCluster adds a cluster with one monitored workload of the given
// pods.
func mkQueueCluster(t *testing.T, db *store.DB, name string, pods ...string) uuid.UUID {
	t.Helper()
	cluster := mkCluster(t, db, name, nil)
	ps := []podJSON{}
	for _, p := range pods {
		ps = append(ps, podJSON{Name: p, Ready: true})
	}
	pj, _ := json.Marshal(ps)
	var id uuid.UUID
	if err := db.QueryRow(context.Background(), `INSERT INTO queue_clusters (cluster_id, queue_id, namespace, kind, name, display_name,
			replicas, monitor_port, pods)
		VALUES ($1, md5($2), 'msg', 'StatefulSet', $2, $2, $3, 8222, $4) RETURNING id`, cluster, name, len(pods), pj).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// snap is a snapshot of one server, one stream and one consumer.
func snap(in, slow, lastSeq, delivered, pending int64, started time.Time) *Snapshot {
	return &Snapshot{Broker: "nats", Health: HealthHealthy,
		Cluster: Cluster{Name: "c", ServersExpected: 1, ServersUp: 1},
		Nodes: []Node{{Pod: "n1", Name: "n1", Up: true, Healthy: true, StartedAt: &started, CPU: float64(in % 7), MemoryBytes: 100 + in,
			Connections: 3, InMsgs: in, OutMsgs: in, InBytes: in * 10, OutBytes: in, SlowConsumers: slow, StorageUsed: in, StorageMax: 1000,
			Details: json.RawMessage(`{"js_api_errors":1}`)}},
		Destinations: []Destination{{Account: "APP", Name: "ORDERS", Kind: "stream", Messages: lastSeq, Bytes: lastSeq * 10, FirstSeq: 1,
			LastSeq: lastSeq, Leader: "n1"}},
		Readers: []Reader{{Account: "APP", Destination: "ORDERS", Name: "billing", Backlog: pending, InFlight: 2, Waiting: 1,
			Delivered: delivered}},
	}
}

func write(t *testing.T, db *store.DB, qc uuid.UUID, at time.Time, s *Snapshot) {
	t.Helper()
	if err := EnsurePartitions(context.Background(), db, at, at); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteOutcome(context.Background(), db, Outcome{QueueClusterID: qc, At: at, Snapshot: s}); err != nil {
		t.Fatal(err)
	}
}

func one[T any](t *testing.T, db *store.DB, q string, args ...any) T {
	t.Helper()
	var v T
	if err := db.QueryRow(context.Background(), q, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return v
}

// TestRollup: counters count their increase in the hour, from the sample
// before the hour and across a restart; gauges their average and maximum.
func TestRollup(t *testing.T) {
	db := testutil.DB(t)
	qc := mkQueueCluster(t, db, "bus", "n1")
	h10 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	boot := h10.Add(-24 * time.Hour)
	restart := h10.Add(67 * time.Minute)
	// 09:58: the sample the 10:00 hour counts from.
	write(t, db, qc, h10.Add(-2*time.Minute), snap(90, 1, 90, 40, 10, boot))
	write(t, db, qc, h10.Add(1*time.Minute), snap(100, 1, 100, 50, 20, boot))
	write(t, db, qc, h10.Add(9*time.Minute), snap(200, 3, 200, 60, 30, boot))
	// 11:02, after a gap of 53 minutes: the increase across the gap is
	// not counted. 11:07 the server restarted: its counters start over.
	write(t, db, qc, h10.Add(62*time.Minute), snap(260, 3, 260, 70, 40, boot))
	write(t, db, qc, h10.Add(68*time.Minute), snap(50, 0, 300, 80, 0, restart))
	write(t, db, qc, h10.Add(75*time.Minute), snap(150, 2, 350, 90, 10, restart))
	// 12:05: the hour is not finished, so not rolled up.
	write(t, db, qc, h10.Add(125*time.Minute), snap(160, 2, 360, 95, 10, restart))

	m := &Maintenance{DB: db, Log: discard(), Now: func() time.Time { return h10.Add(140 * time.Minute) }}
	ctx := context.Background()
	for range 2 { // idempotent
		if err := m.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	type srv struct {
		samples, restarts     int
		inMsgs, slow, inBytes int64
		memMax                int64
	}
	get := func(h time.Time) srv {
		var s srv
		if err := db.QueryRow(ctx, `SELECT samples, restarts, in_msgs, slow_consumers, in_bytes, mem_max FROM queue_server_hourly
			WHERE queue_cluster_id = $1 AND server = 'n1' AND hour = $2`, qc, h).Scan(&s.samples, &s.restarts, &s.inMsgs, &s.slow,
			&s.inBytes, &s.memMax); err != nil {
			t.Fatalf("hour %s: %v", h, err)
		}
		return s
	}
	// 10:00: 90→100→200.
	if s := get(h10); s.samples != 2 || s.inMsgs != 110 || s.slow != 2 || s.inBytes != 1100 || s.memMax != 300 || s.restarts != 0 {
		t.Fatalf("10:00 %+v", s)
	}
	// 11:00: 260 (after the gap), restart to 50, →150: 50 + 100.
	if s := get(h10.Add(time.Hour)); s.samples != 3 || s.inMsgs != 150 || s.slow != 2 || s.restarts != 1 {
		t.Fatalf("11:00 %+v", s)
	}
	if n := one[int](t, db, `SELECT count(*) FROM queue_server_hourly`); n != 3 {
		t.Fatalf("%d server hours (09, 10, 11)", n)
	}
	var stored, last int64
	if err := db.QueryRow(ctx, `SELECT stored, last_seq FROM queue_stream_hourly WHERE hour = $1`, h10.Add(time.Hour)).Scan(&stored, &last); err != nil ||
		stored != 90 || last != 350 {
		t.Fatalf("stream 11:00 stored %d last %d %v", stored, last, err)
	}
	var delivered, pmax, pavg int64
	if err := db.QueryRow(ctx, `SELECT delivered, pending_max, pending_avg FROM queue_consumer_hourly WHERE hour = $1`, h10).Scan(&delivered,
		&pmax, &pavg); err != nil || delivered != 20 || pmax != 30 || pavg != 25 {
		t.Fatalf("consumer 10:00 delivered %d pending max %d avg %d %v", delivered, pmax, pavg, err)
	}
	// A later pass recomputes the newest rolled hour from all its samples.
	write(t, db, qc, h10.Add(80*time.Minute), snap(170, 2, 355, 95, 10, restart))
	if err := m.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if s := get(h10.Add(time.Hour)); s.samples != 4 || s.inMsgs != 170 {
		t.Fatalf("11:00 again %+v", s)
	}
}

// TestRetention: partitions past the sample retention are rolled up and
// dropped; hourly rows, streams and consumers past the hourly retention go;
// the partitions of the next days exist.
func TestRetention(t *testing.T) {
	db := testutil.DB(t)
	qc := mkQueueCluster(t, db, "bus", "n1")
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	old := now.Add(-16 * 24 * time.Hour).Truncate(24 * time.Hour).Add(13 * time.Hour)
	write(t, db, qc, old, snap(10, 0, 10, 1, 1, old))
	write(t, db, qc, old.Add(30*time.Second), snap(20, 0, 20, 2, 1, old))
	write(t, db, qc, now.Add(-time.Hour), snap(30, 0, 30, 3, 1, old))
	// A consumer seen 91 days ago, and an hourly row of then.
	if _, err := db.Exec(ctx, `INSERT INTO queue_destinations (queue_cluster_id, account, name, kind, first_seen_at, last_seen_at)
		VALUES ($1, 'APP', 'GONE', 'stream', $2, $2)`, qc, now.Add(-91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO queue_readers (destination_id, name, first_seen_at, last_seen_at)
		SELECT id, 'old', last_seen_at, last_seen_at FROM queue_destinations WHERE name = 'GONE'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO queue_consumer_hourly (reader_id, hour, samples, pending_avg, pending_max, ack_pending_max,
			waiting_max, redelivered_max, delivered)
		SELECT id, $1, 1, 0, 0, 0, 0, 0, 0 FROM queue_readers WHERE name = 'old'`, now.Add(-91*24*time.Hour).Truncate(time.Hour)); err != nil {
		t.Fatal(err)
	}

	m := &Maintenance{DB: db, Log: discard(), Now: func() time.Time { return now }}
	if err := m.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	parts, err := Partitions(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	days := map[string]int{}
	for _, p := range parts {
		days[p.Day.Format("2006-01-02")]++
		if p.Day.Before(now.Add(-14 * 24 * time.Hour).Truncate(24 * time.Hour)) {
			t.Fatalf("partition %s kept", p.Name)
		}
	}
	for _, d := range []string{"2026-12-16", "2026-12-17", "2026-12-18"} {
		if days[d] != 3 {
			t.Fatalf("partitions of %s: %d (have %v)", d, days[d], days)
		}
	}
	// The old day's samples were rolled up before the drop.
	if n := one[int](t, db, `SELECT samples FROM queue_server_hourly WHERE hour = $1`, old.Truncate(time.Hour)); n != 2 {
		t.Fatalf("old hour: %d samples", n)
	}
	if n := one[int](t, db, `SELECT count(*) FROM queue_server_samples`); n != 1 {
		t.Fatalf("%d server samples left", n)
	}
	if n := one[int](t, db, `SELECT count(*) FROM queue_readers WHERE name = 'old'`); n != 0 {
		t.Fatal("the old consumer was kept")
	}
	if n := one[int](t, db, `SELECT count(*) FROM queue_destinations WHERE name = 'GONE'`); n != 0 {
		t.Fatal("the old stream was kept")
	}
	if n := one[int](t, db, `SELECT count(*) FROM queue_destinations WHERE name = 'ORDERS'`); n != 1 {
		t.Fatal("ORDERS went")
	}
	if n := one[int](t, db, `SELECT count(*) FROM queue_consumer_hourly WHERE hour < $1`, now.Add(-90*24*time.Hour)); n != 0 {
		t.Fatal("old hourly rows kept")
	}
}

// TestInternSeen: streams and consumers keep their number; last_seen_at
// moves at most once an hour.
func TestInternSeen(t *testing.T) {
	db := testutil.DB(t)
	qc := mkQueueCluster(t, db, "bus", "n1")
	at := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	write(t, db, qc, at, snap(1, 0, 1, 1, 1, at))
	id := one[int64](t, db, `SELECT id FROM queue_readers`)
	write(t, db, qc, at.Add(30*time.Second), snap(2, 0, 2, 2, 1, at))
	if got := one[time.Time](t, db, `SELECT last_seen_at FROM queue_readers`); !got.Equal(at) {
		t.Fatalf("last seen %s", got)
	}
	write(t, db, qc, at.Add(61*time.Minute), snap(3, 0, 3, 3, 1, at))
	if got := one[time.Time](t, db, `SELECT last_seen_at FROM queue_readers WHERE id = $1`, id); !got.Equal(at.Add(61 * time.Minute)) {
		t.Fatalf("last seen %s", got)
	}
	if got := one[time.Time](t, db, `SELECT last_seen_at FROM queue_destinations`); !got.Equal(at.Add(61 * time.Minute)) {
		t.Fatalf("stream last seen %s", got)
	}
	if n := one[int](t, db, `SELECT count(*) FROM queue_consumer_samples WHERE reader_id = $1`, id); n != 3 {
		t.Fatalf("%d samples", n)
	}
	// A consumer whose stream is not in the snapshot gets its stream's row.
	s := snap(4, 0, 4, 4, 1, at)
	s.Destinations = nil
	s.Readers[0].Destination = "LOST"
	write(t, db, qc, at.Add(62*time.Minute), s)
	if n := one[int](t, db, `SELECT count(*) FROM queue_readers r JOIN queue_destinations d ON d.id = r.destination_id WHERE d.name = 'LOST'`); n != 1 {
		t.Fatal("LOST")
	}
}

// TestPartitionsIdempotent: creating partitions twice, and at once, works.
func TestPartitionsIdempotent(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	day := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = EnsurePartitions(ctx, db, day, day.Add(48*time.Hour)) }()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	parts, err := Partitions(ctx, db)
	if err != nil || len(parts) != 9 {
		t.Fatalf("%d partitions %v", len(parts), err)
	}
	// No default partition: a sample of a day without one fails.
	_, err = WriteOutcome(ctx, db, Outcome{QueueClusterID: mkQueueCluster(t, db, "bus", "n1"), At: day.Add(-time.Hour),
		Snapshot: snap(1, 0, 1, 1, 1, day)})
	if err == nil {
		t.Fatal("a sample without a partition was stored")
	}
}

// countingProvider records which clusters it read and when.
type countingProvider struct {
	mu    sync.Mutex
	calls map[uuid.UUID][]time.Time
	now   func() time.Time
	block chan struct{}
}

func (p *countingProvider) Broker() string { return "nats" }
func (p *countingProvider) Collect(ctx context.Context, tg Target, _ Monitor) (*Snapshot, error) {
	if p.block != nil {
		<-p.block
	}
	p.mu.Lock()
	p.calls[tg.QueueClusterID] = append(p.calls[tg.QueueClusterID], p.now())
	p.mu.Unlock()
	return &Snapshot{Health: HealthHealthy, Nodes: []Node{{Pod: "n1", Up: true, Healthy: true}}}, nil
}

type connected struct{}

func (connected) Connected(uuid.UUID) bool { return true }
func (connected) DialQueueMonitor(context.Context, uuid.UUID, string, string) (gateway.Conn, error) {
	return nil, gateway.ErrAgentOffline
}

// TestTickSchedule: each cluster is read once per interval at its own
// offset; one still being read is not started again.
func TestTickSchedule(t *testing.T) {
	db := testutil.DB(t)
	a := mkQueueCluster(t, db, "a", "n1")
	b := mkQueueCluster(t, db, "b", "n1")
	// A workload with a refused port is never read.
	bad := mkQueueCluster(t, db, "bad", "n1")
	if _, err := db.Exec(context.Background(), `UPDATE queue_clusters SET monitor_port = 4222 WHERE id = $1`, bad); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	p := &countingProvider{calls: map[uuid.UUID][]time.Time{}, now: clock}
	c := &Collector{DB: db, Gateway: connected{}, Log: discard(), Interval: 30 * time.Second, Now: clock,
		Providers: map[string]QueueProvider{"nats": p}}
	ctx := context.Background()
	for range 24 { // 2 minutes in 5 s ticks
		if err := c.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		c.wg.Wait()
		mu.Lock()
		now = now.Add(5 * time.Second)
		mu.Unlock()
	}
	for _, id := range []uuid.UUID{a, b} {
		calls := p.calls[id]
		if len(calls) < 3 || len(calls) > 4 {
			t.Fatalf("%s read %d times in 2 minutes: %v", id, len(calls), calls)
		}
		for i := 1; i < len(calls); i++ {
			if calls[i].Sub(calls[i-1]) != 30*time.Second {
				t.Fatalf("intervals %v", calls)
			}
		}
		// The first read is at the cluster's offset within the interval.
		off := offset(id, 30*time.Second)
		if d := calls[0].Sub(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)); d < off || d >= off+5*time.Second {
			t.Fatalf("first read after %s, offset %s", d, off)
		}
	}
	if len(p.calls[bad]) != 0 {
		t.Fatal("a workload on port 4222 was read")
	}

	// A collection that takes longer than the interval is not started
	// twice.
	p.block = make(chan struct{})
	p.calls = map[uuid.UUID][]time.Time{}
	for range 12 {
		if err := c.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		now = now.Add(5 * time.Second)
		mu.Unlock()
	}
	close(p.block)
	c.wg.Wait()
	if len(p.calls[a]) != 1 || len(p.calls[b]) != 1 {
		t.Fatalf("calls %v", p.calls)
	}
}
