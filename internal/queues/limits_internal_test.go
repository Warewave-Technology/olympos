package queues

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
)

// Every route of the module needs read on some scope, before its handler
// runs, like /notifications/* (docs/security-review-v0.9.md finding 8).
// The API has no database here: a handler that ran would panic.
func TestRoutesNeedRead(t *testing.T) {
	r := chi.NewRouter()
	(&API{}).Routes(r)
	id := uuid.NewString()
	for _, p := range []string{"GET /queues/collection", "GET /queues/alert-settings", "PUT /queues/collection", "GET /queues/workloads",
		"GET /queues/clusters", "GET /queues/clusters/" + id, "POST /queues/clusters/" + id + "/subject-lookup",
		"PUT /queues/alert-settings/consumer_lag", "GET /queues/clusters/" + id + "/history"} {
		method, path, _ := strings.Cut(p, " ")
		req := httptest.NewRequest(method, path, nil)
		req = req.WithContext(httpx.WithSubject(context.Background(), &authz.Subject{Principal: authz.Principal{AccountEnabled: true}}))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s without a grant: %d", p, w.Code)
		}
	}
}

// The leader's tick survives a panic (here: no database at all), and an
// interval of zero cannot divide by zero (docs/security-review-v0.9.md
// findings 1 and 7).
func TestTickSurvivesPanic(t *testing.T) {
	if offset(uuid.New(), 0) != 0 || offset(uuid.New(), -time.Second) != 0 {
		t.Fatal("offset of a zero interval")
	}
	c := &Collector{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := c.tickSafe(context.Background()); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("tick: %v", err)
	}
}

// Subject lookups hold at most one of a cluster's two monitor tunnels, so
// a collection always has one (docs/security-review-v0.9.md finding 4).
func TestLookupsLeaveTheCollectorATunnel(t *testing.T) {
	c := &Collector{}
	c.init()
	cl := uuid.New()
	short := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 50*time.Millisecond)
	}
	lookup, err := c.Monitor(cl, "q").Pod(context.Background(), "n1")
	if err != nil {
		t.Fatal(err)
	}
	// A second lookup waits for the first.
	ctx, cancel := short()
	if _, err := c.Monitor(cl, "q").Pod(ctx, "n2"); err == nil {
		t.Fatal("two lookups hold tunnels of one cluster at once")
	}
	cancel()
	// The collection gets the other tunnel at once.
	collect := newTunnelMonitor(nil, cl, "q", c.clusterTunnels(cl))
	ctx, cancel = short()
	p, err := collect.Pod(ctx, "n2")
	cancel()
	if err != nil {
		t.Fatalf("the collection got no tunnel while a lookup held one: %v", err)
	}
	// Another cluster's lookups are not held up.
	ctx, cancel = short()
	other, err := c.Monitor(uuid.New(), "q").Pod(ctx, "n1")
	cancel()
	if err != nil {
		t.Fatalf("another cluster: %v", err)
	}
	other.Close()
	// When the lookup closes, the next one gets its tunnel.
	p.Close()
	lookup.Close()
	ctx, cancel = short()
	defer cancel()
	next, err := c.Monitor(cl, "q").Pod(ctx, "n2")
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
}
