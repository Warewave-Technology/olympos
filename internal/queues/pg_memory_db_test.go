//go:build dev

package queues_test

// What PostgreSQL's backends hold while the collector writes a snapshot and
// while the pages read it (v0.9.0-rc.6 lab test, defect P1: the bundled
// PostgreSQL, 1 GiB, was OOM-killed while Queues collected a cluster of
// 9,000 connections). A backend's memory is its private resident memory
// (RssAnon in /proc/<pid>/status), which only a superuser may read
// (pg_read_file): without it the test is skipped.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// backends samples the private memory of the database's backends (all but
// the one asking) every 5 ms while f runs: the most any one held, and what
// each held after.
type backends struct {
	t     *testing.T
	admin *pgxpool.Pool
}

func newBackends(t *testing.T, r *readEnv) *backends {
	t.Helper()
	ctx := context.Background()
	cfg := r.e.DB.Config().ConnConfig.ConnString()
	sep := "?"
	if strings.Contains(cfg, "?") {
		sep = "&"
	}
	admin, err := pgxpool.New(ctx, cfg+sep+"pool_max_conns=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	if _, err := admin.Exec(ctx, `SELECT pg_read_file('/proc/self/status')`); err != nil {
		if os.Getenv("OLYMPOS_REQUIRE_CHART_PG") != "" {
			t.Fatalf("OLYMPOS_REQUIRE_CHART_PG is set, but this cannot read a backend's memory: %v", err)
		}
		t.Skipf("cannot read a backend's memory: %v", err)
	}
	chartPostgres(t, admin)
	return &backends{t: t, admin: admin}
}

// chartPostgres checks, when OLYMPOS_REQUIRE_CHART_PG is set (ci.yml ›
// go-memory), that the database is a PostgreSQL 16 built on glibc, as the
// chart's image is (postgresql.image): the bounds below are measured on it,
// and the alpine image's musl gives memory back differently, so a test
// against it cannot tell a regression (docs/security-review-v0.9.md
// finding 33).
func chartPostgres(t *testing.T, admin *pgxpool.Pool) {
	t.Helper()
	var v string
	if err := admin.QueryRow(context.Background(), `SELECT version()`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	t.Logf("database: %s", v)
	if os.Getenv("OLYMPOS_REQUIRE_CHART_PG") == "" {
		return
	}
	if !strings.HasPrefix(v, "PostgreSQL 16.") || !strings.Contains(v, "-linux-gnu") {
		t.Fatalf("OLYMPOS_REQUIRE_CHART_PG is set, but the database is not the chart's PostgreSQL 16 on glibc: %s", v)
	}
}

// anon is each backend's RssAnon in bytes, by pid. A backend that ends
// meanwhile is left out; so is every one when the query fails.
func (b *backends) anon(ctx context.Context) map[int]int64 {
	out := map[int]int64{}
	rows, err := b.admin.Query(ctx, `SELECT pid, pg_read_file('/proc/' || pid || '/status', true)
		FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var pid int
		var status *string
		if err := rows.Scan(&pid, &status); err != nil || status == nil {
			continue // it ended
		}
		for _, l := range strings.Split(*status, "\n") {
			if v, ok := strings.CutPrefix(l, "RssAnon:"); ok {
				kb, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)
				out[pid] = kb << 10
			}
		}
	}
	return out
}

// during runs f and says the most private memory one backend held while
// it ran, and the most one held after.
func (b *backends) during(f func()) (peak, after int64) {
	ctx := context.Background()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			for _, v := range b.anon(ctx) {
				peak = max(peak, v)
			}
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	f()
	close(done)
	wg.Wait()
	// A connection closed by the server ends its backend at once, but not
	// before this asks.
	time.Sleep(250 * time.Millisecond)
	for _, v := range b.anon(ctx) {
		after = max(after, v)
		peak = max(peak, v)
	}
	return peak, after
}

// labSnapshot is the snapshot of the rc.6 lab test's cluster (defect P1):
// 9,000 connections of 7 subscriptions, 1,206 streams (1,200 of them with
// 16 subjects of about 245 characters) and 2,405 consumers: about 6 MB of
// data and 7 MB of connections.
func labSnapshot(t *testing.T) *queues.Snapshot {
	t.Helper()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	s := &queues.Snapshot{Broker: "nats", CollectedAt: now, Health: queues.HealthHealthy,
		Cluster: queues.Cluster{ServersUp: 3, ServersExpected: 3, Version: "2.11.17"}}
	for i := range 3 {
		s.Nodes = append(s.Nodes, queues.Node{Pod: fmt.Sprintf("n%d", i+1), Up: true, Healthy: true})
	}
	subj := make([]string, 16)
	for i := range 1206 {
		name := fmt.Sprintf("BULK%04d", i)
		details := map[string]any{"storage": "file", "retention": "limits", "discard": "old"}
		if i < 1200 {
			for j := range subj {
				subj[j] = fmt.Sprintf("billing.%s.%s.%02d", name, strings.Repeat("x", 220), j)
			}
			details["subjects"] = subj
		}
		d, _ := json.Marshal(details)
		s.Destinations = append(s.Destinations, queues.Destination{Account: "BILLING", Name: name, Kind: "stream", Messages: 15,
			Bytes: 1500, FirstSeq: 1, LastSeq: 15, Leader: "n1", Replicas: 1, Readers: 2, FromLeader: true, Details: d})
	}
	rd, _ := json.Marshal(map[string]any{"type": "pull", "durable": true, "ack_policy": "explicit", "ack_wait": "30s",
		"deliver_policy": "all", "max_deliver": -1, "replicas": 1, "filter_subjects": []string{}})
	for i := range 2405 {
		s.Readers = append(s.Readers, queues.Reader{Account: "BILLING", Destination: fmt.Sprintf("BULK%04d", i/2), Name: fmt.Sprintf("worker-%d", i),
			Backlog: 3, InFlight: 1, MaxInFlight: 1000, Delivered: 12, Leader: "n1", FromLeader: true, Details: rd})
	}
	for i := range 9000 {
		acc := "LOADA"
		if i%2 == 1 {
			acc = "LOADB"
		}
		c := queues.Client{Node: fmt.Sprintf("n%d", i%3+1), Account: acc, CID: uint64(i), Kind: "Client", Name: fmt.Sprintf("loader-%05d", i),
			IP: fmt.Sprintf("10.244.%d.%d", i/250%250, i%250), Port: 40000 + i%20000, Lang: "go", Version: "1.43.0", Start: &now,
			LastActivity: &now, RTT: "1.234ms", InMsgs: 100, OutMsgs: 100, InBytes: 10000, OutBytes: 10000, Subs: 7}
		for j := range 5 {
			c.Subjects = append(c.Subjects, queues.Subscription{Subject: fmt.Sprintf("load.%s.c%05d.s%d", acc, i, j)})
		}
		c.Subjects = append(c.Subjects, queues.Subscription{Subject: fmt.Sprintf("load.%s.shared.g%d", acc, i%10), Queue: fmt.Sprintf("qg%d", i%10)},
			queues.Subscription{Subject: fmt.Sprintf("_INBOX.loaderx%05d.*", i)})
		s.Clients = append(s.Clients, c)
	}
	s.ClientsTotal = len(s.Clients)
	return s
}

// boundSnapshot is a snapshot at the 32 MiB bound, of connections (36,000
// of 32 subscriptions of 7 bytes) or of consumers (95,000).
func boundSnapshot(t *testing.T, of string) *queues.Snapshot {
	t.Helper()
	s := &queues.Snapshot{Broker: "nats", CollectedAt: time.Now().UTC(), Health: queues.HealthHealthy,
		Cluster: queues.Cluster{ServersUp: 3, ServersExpected: 3}}
	for i := range 3 {
		s.Nodes = append(s.Nodes, queues.Node{Pod: fmt.Sprintf("n%d", i+1), Up: true, Healthy: true})
	}
	switch of {
	case "connections":
		if err := json.Unmarshal(craftClients(36000, 32, 7), &s.Clients); err != nil {
			t.Fatal(err)
		}
		s.ClientsTotal = len(s.Clients)
	case "consumers":
		if err := json.Unmarshal(craftReaders(95000, 0, 2000), &s.Readers); err != nil {
			t.Fatal(err)
		}
	}
	data, clients, err := queues.MarshalSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(data) + len(clients); n > queues.MaxSnapshotBytes {
		t.Fatalf("%d MiB, over the bound", n>>20)
	}
	return s
}

// What one backend may hold writing a snapshot and reading it for a page,
// and keep after (MiB), with the snapshot at the 32 MiB bound. Measured on
// PostgreSQL 16.11 (glibc, the chart's image): at most 131 MiB writing,
// 67 MiB reading, 4 MiB kept.
const (
	dbWrite = 160
	dbRead  = 96
	dbKept  = 16
)

// TestDatabaseMemoryOfASnapshot: a backend that stores a snapshot, or reads
// one for a page, holds a bounded amount of private memory while it does,
// and keeps little of it after (the connection is closed when the
// snapshot is big). Before the fix (v0.9.0-rc.6: data and clients as
// jsonb), on the same PostgreSQL:
//   - the lab's snapshot: a backend wrote it in 143 MiB and kept 117 MiB;
//   - 36,000 connections at the bound: 991 MiB, keeping 804 MiB;
//   - 95,000 consumers at the bound: 500 MiB writing, 634 MiB reading the
//     consumers page, keeping 333 MiB.
//
// With 16 pooled connections each keeping that much, and up to 8
// collections writing at once, the bundled PostgreSQL's 1 GiB was gone.
func TestDatabaseMemoryOfASnapshot(t *testing.T) {
	if raceOn {
		t.Skip("a measurement of the database, not of the server's code")
	}
	for _, c := range []struct {
		name string
		snap func(t *testing.T) *queues.Snapshot
	}{
		{"the lab's cluster", labSnapshot},
		{"36,000 connections at the bound", func(t *testing.T) *queues.Snapshot { return boundSnapshot(t, "connections") }},
		{"95,000 consumers at the bound", func(t *testing.T) *queues.Snapshot { return boundSnapshot(t, "consumers") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newReadEnv(t)
			b := newBackends(t, r)
			s := c.snap(t)
			data, clients, _ := queues.MarshalSnapshot(s)
			t.Logf("snapshot: data %.1f MiB, clients %.1f MiB", float64(len(data))/(1<<20), float64(len(clients))/(1<<20))
			ctx := context.Background()
			var writePeak, writeAfter int64
			for i := range 3 {
				r.e.DB.Reset()
				at := r.now.Add(time.Duration(i+1) * 30 * time.Second)
				s.CollectedAt = at
				start := time.Now()
				p, a := b.during(func() {
					if _, err := queues.WriteOutcome(ctx, r.e.DB, queues.Outcome{QueueClusterID: r.qc, At: at, Duration: time.Second, Snapshot: s}); err != nil {
						t.Fatal(err)
					}
				})
				t.Logf("write %d: %s, a backend held at most %d MiB, %d MiB after", i+1, time.Since(start).Round(time.Millisecond), p>>20, a>>20)
				writePeak, writeAfter = max(writePeak, p), max(writeAfter, a)
			}
			viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
			get := func(path string) {
				req, _ := http.NewRequest("GET", r.e.Srv.URL+r.path(path), nil)
				resp, err := viewer.HTTP.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Errorf("%s: %d", path, resp.StatusCode)
				}
			}
			// Each page 3 times at once, twice, on the pool's connections as
			// they come: what they keep is what any later page would.
			var readPeak, readAfter int64
			paths := []string{"", "/streams", "/consumers", "/connections", "/subjects"}
			if len(s.Destinations) > 0 {
				paths = append(paths, "/stream?account="+s.Destinations[1].Account+"&name="+s.Destinations[1].Name)
			}
			for _, path := range paths {
				p, a := b.during(func() {
					for range 2 {
						var wg sync.WaitGroup
						for range queues.MaxSnapshotReads {
							wg.Add(1)
							go func() { defer wg.Done(); get(path) }()
						}
						wg.Wait()
					}
				})
				t.Logf("3 reads of %q at once, twice: a backend held at most %d MiB, %d MiB after", path, p>>20, a>>20)
				readPeak, readAfter = max(readPeak, p), max(readAfter, a)
			}
			t.Logf("worst: write %d MiB, %d MiB after; read %d MiB, %d MiB after", writePeak>>20, writeAfter>>20, readPeak>>20, readAfter>>20)
			if writePeak > dbWrite<<20 || readPeak > dbRead<<20 || max(writeAfter, readAfter) > dbKept<<20 {
				t.Errorf("a backend held up to %d MiB writing and %d MiB reading, and kept %d MiB; the bounds are %d, %d and %d MiB",
					writePeak>>20, readPeak>>20, max(writeAfter, readAfter)>>20, dbWrite, dbRead, dbKept)
			}
		})
	}
}
