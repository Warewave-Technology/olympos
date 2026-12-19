//go:build dev

package queues_test

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// TestLateCollection: a cluster whose collection has not started for two
// intervals and one collection's timeout says so, on the overview and on
// its page, until a collection starts again. Before, nothing said that its
// snapshot, samples, diagnoses and alerts had stopped.
func TestLateCollection(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	rowOf := func() queues.ClusterRow {
		t.Helper()
		var list struct{ Items []queues.ClusterRow }
		if code := viewer.Do("GET", "/api/v1/queues/clusters", nil, &list); code != 200 || len(list.Items) != 1 {
			t.Fatalf("list: %d %+v", code, list)
		}
		var one queues.ClusterDetail
		if code := viewer.Do("GET", r.path(""), nil, &one); code != 200 {
			t.Fatalf("cluster: %d", code)
		}
		if one.CollectionError != list.Items[0].CollectionError || one.Health != list.Items[0].Health {
			t.Fatalf("the overview and the page disagree: %+v, %+v", list.Items[0], one.ClusterRow)
		}
		return list.Items[0]
	}
	start := r.now
	r.now = start.Add(queues.LateAfter(queues.DefaultInterval))
	if row := rowOf(); row.CollectionError != "" || row.Health != "healthy" {
		t.Fatalf("on time: %s %s %q", row.Health, row.CollectionError, row.CollectionDetail)
	}
	r.now = start.Add(queues.LateAfter(queues.DefaultInterval) + time.Minute)
	row := rowOf()
	if row.CollectionError != queues.CollectionLate || row.Health != "unknown" ||
		row.CollectionDetail != "No collection has started for 3 minutes; they run every 30 s. The collector is behind, or not running." ||
		row.CollectedAt == nil || row.Streams != 5 {
		t.Fatalf("late: %+v", row)
	}
	if err := r.col.CollectNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if row := rowOf(); row.CollectionError != "" || row.Health != "healthy" {
		t.Fatalf("collected again: %s %s %q", row.Health, row.CollectionError, row.CollectionDetail)
	}
}

// TestNotLateWhileACollectionRuns: a cluster whose collections each take
// close to CollectTimeout, the next starting a few seconds after the last
// ended, is never late on the overview or its page. Before, lateness was
// counted from the start of the last stored attempt, written when it
// ended: about 2 × 88 s later, past LateAfter (150 s at 30 s), the
// cluster was late for part of every cycle while a collection ran
// (docs/security-review-v0.9.md finding 36).
func TestNotLateWhileACollectionRuns(t *testing.T) {
	gate := &podGate{}
	pods := goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")
	for n, h := range pods {
		pods[n] = gate.wrap(h)
	}
	r := newReadEnvWith(t, pods)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	ctx := context.Background()
	const took = queues.CollectTimeout - 2*time.Second
	last := r.now
	for cycle := range 4 {
		gate.hold()
		begin := last.Add(took + queues.TickInterval)
		r.now = begin
		done := make(chan error, 1)
		go func() { done <- r.col.CollectNow(ctx) }()
		gate.waitEntered(t)
		for at := begin; !at.After(begin.Add(took)); at = at.Add(5 * time.Second) {
			r.now = at
			var list struct{ Items []queues.ClusterRow }
			if code := viewer.Do("GET", "/api/v1/queues/clusters", nil, &list); code != 200 || len(list.Items) != 1 {
				t.Fatalf("list: %d %+v", code, list)
			}
			var one queues.ClusterDetail
			if code := viewer.Do("GET", r.path(""), nil, &one); code != 200 {
				t.Fatalf("cluster: %d", code)
			}
			for _, row := range []queues.ClusterRow{list.Items[0], one.ClusterRow} {
				if row.CollectionError == queues.CollectionLate || row.Health != "healthy" {
					t.Fatalf("cycle %d, %s after the last stored attempt started and %s into a collection: %s %s %q", cycle+1,
						at.Sub(last), at.Sub(begin), row.Health, row.CollectionError, row.CollectionDetail)
				}
			}
		}
		gate.release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		last = begin
	}
}

// podGate holds the pods' answers while it is held, and tells when one
// waits.
type podGate struct {
	mu      sync.Mutex
	gate    chan struct{}
	entered chan struct{}
}

func (g *podGate) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		g.mu.Lock()
		gate, entered := g.gate, g.entered
		g.mu.Unlock()
		if gate != nil {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-gate
		}
		h.ServeHTTP(w, req)
	})
}

func (g *podGate) hold() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gate, g.entered = make(chan struct{}), make(chan struct{}, 1)
}

func (g *podGate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.gate)
	g.gate = nil
}

func (g *podGate) waitEntered(t *testing.T) {
	t.Helper()
	g.mu.Lock()
	entered := g.entered
	g.mu.Unlock()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no pod was asked")
	}
}
