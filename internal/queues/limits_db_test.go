package queues_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
	"github.com/Warewave-Technology/olympos/internal/queues/nats"
)

// hostileJSZ is one /jsz answer under 8 MiB of streams that each name their
// leader and have one consumer (docs/security-review-v0.9.md finding 1, its
// case b: before the fix, 81,550 streams and consumers and 163,100 sample
// rows, 2.5–3.7 s, per collection).
func hostileJSZ() (string, int) {
	var b strings.Builder
	b.WriteString(`{"server_id":"S","now":"2026-12-16T00:00:00Z","account_details":[{"name":"APP","stream_detail":[`)
	n := 0
	for {
		it := fmt.Sprintf(`{"name":"s%d","cluster":{"leader":"n1"},"consumer_detail":[{"name":"c","cluster":{"leader":"n1"}}]}`, n)
		if n > 0 {
			it = "," + it
		}
		if b.Len()+len(it)+4 > queues.MaxResponse {
			break
		}
		b.WriteString(it)
		n++
	}
	b.WriteString(`]}]}`)
	return b.String(), n
}

// TestCollectorHostileAnswerBounded: through the tunnels and into the
// database, a hostile answer writes no more than the limits, and the
// cluster shows in Needs attention that it was partly collected.
func TestCollectorHostileAnswerBounded(t *testing.T) {
	db, _, qc := setup(t)
	jsz, n := hostileJSZ()
	g := &fakeGateway{pods: map[string]http.Handler{"n1": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/varz":
			_, _ = w.Write([]byte(`{"server_name":"n1","version":"2.11.4","now":"2026-12-16T00:00:00Z"}`))
		case "/healthz":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/jsz":
			_, _ = w.Write([]byte(jsz))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	})}}
	now := time.Now().UTC()
	c := alertCollector(db, g, &now)
	c.Log = quiet()
	start := time.Now()
	if err := c.CollectNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d streams answered; collected and stored in %s", n, time.Since(start))
	for q, max := range map[string]int{
		`SELECT count(*) FROM queue_stream_samples`:                                                            queues.DefaultMaxStreams,
		`SELECT count(*) FROM queue_consumer_samples`:                                                          queues.DefaultMaxStreams,
		`SELECT count(*) FROM queue_destinations`:                                                              queues.DefaultMaxStreams,
		`SELECT count(*) FROM queue_readers`:                                                                   queues.DefaultMaxStreams,
		`SELECT json_array_length(destinations) FROM queue_snapshots`:                                          queues.DefaultMaxStreams,
		`SELECT json_array_length(readers) FROM queue_snapshots`:                                               queues.DefaultMaxStreams,
		`SELECT count(*) FROM queue_server_samples`:                                                            3,
		`SELECT (pg_column_size(destinations) + pg_column_size(readers) <= 8388608)::int FROM queue_snapshots`: 1,
	} {
		if got := count(t, db, q); got > max || got == 0 {
			t.Errorf("%s = %d, want 1 to %d", q, got, max)
		}
	}
	var title string
	if err := db.QueryRow(context.Background(), `SELECT title FROM queue_findings WHERE queue_cluster_id = $1 AND rule = $2 AND active`,
		qc, queues.RuleCollectionTruncated).Scan(&title); err != nil {
		t.Fatalf("no collection_truncated finding: %v", err)
	}
	if !strings.Contains(title, "streams: more than 5,000; 5,000 kept") {
		t.Fatalf("finding %q", title)
	}
	// A second collection adds samples, not names.
	now = now.Add(30 * time.Second)
	if err := c.CollectNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := count(t, db, `SELECT count(*) FROM queue_destinations`); got != queues.DefaultMaxStreams {
		t.Fatalf("%d destinations after two collections", got)
	}
}

// panicky is a provider that panics, as a bug on a hostile answer might.
type panicky struct{}

func (panicky) Broker() string { return nats.Broker }
func (panicky) Collect(context.Context, queues.Target, queues.Monitor) (*queues.Snapshot, error) {
	panic("a hostile answer")
}

// TestCollectorSurvivesPanic: a collection that panics is recorded as
// failed, and the collector goes on (docs/security-review-v0.9.md
// finding 1): before, the panic took the leader down, and the next replica
// to take the lock read the same answer.
func TestCollectorSurvivesPanic(t *testing.T) {
	db, _, qc := setup(t)
	g := &fakeGateway{pods: goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")}
	c := newCollector(db, g, quiet(), time.Now)
	c.Providers = map[string]queues.QueueProvider{nats.Broker: panicky{}}
	for range 2 {
		if err := c.CollectNow(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if s := readState(t, db, qc); s.kind != queues.FailError || s.failures != 2 || !strings.Contains(s.lastErr, "internal error") {
		t.Fatalf("state %+v", s)
	}
	c.Providers = map[string]queues.QueueProvider{nats.Broker: &nats.Provider{}}
	if err := c.CollectNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := readState(t, db, qc); s.failures != 0 || s.health != "healthy" {
		t.Fatalf("after: %+v", s)
	}
}

// heldThenCancelled is a provider whose collection holds bytes of the
// server's budget and whose parent context ends while it runs, as at a
// shutdown or a cancelled manual refresh.
type heldThenCancelled struct{ cancel context.CancelFunc }

func (heldThenCancelled) Broker() string { return nats.Broker }
func (p heldThenCancelled) Collect(context.Context, queues.Target, queues.Monitor) (*queues.Snapshot, error) {
	s := &queues.Snapshot{Health: queues.HealthHealthy, Held: &queues.Held{}}
	if !s.Held.Take(1 << 20) {
		return nil, fmt.Errorf("the server's budget is spent")
	}
	p.cancel()
	return s, nil
}

// TestCollectorReleasesWhenCancelled: a snapshot that is not stored because
// the collection's context ended gives back what it held
// (docs/security-review-v0.9.md, finding 15). Before, the early return came
// before the release, and its bytes stayed counted for the life of the
// process.
func TestCollectorReleasesWhenCancelled(t *testing.T) {
	db, _, _ := setup(t)
	g := &fakeGateway{pods: goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")}
	c := newCollector(db, g, quiet(), time.Now)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.Providers = map[string]queues.QueueProvider{nats.Broker: heldThenCancelled{cancel}}
	if err := c.CollectNow(ctx); err == nil {
		t.Fatal("the collection did not see its context end")
	}
	if n := queues.ServerHeld(); n != 0 {
		t.Fatalf("%d bytes still held", n)
	}
}
