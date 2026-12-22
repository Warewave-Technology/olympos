//go:build dev

package explore_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/explore"
	"github.com/Warewave-Technology/olympos/internal/promread"
)

// lastDetails is the newest Explore row's details.
func (e *env) lastDetails(t *testing.T) map[string]any {
	t.Helper()
	var raw string
	if err := e.e.DB.QueryRow(context.Background(), `SELECT details::text FROM activity_log WHERE action = $1 ORDER BY at DESC, id DESC LIMIT 1`,
		explore.Action).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// goneReader answers when the caller has gone, as the reader does: the
// query itself goes on in Prometheus.
type goneReader struct{ started chan struct{} }

func (g goneReader) Do(ctx context.Context, _ promread.Query) (*promread.Answer, error) {
	close(g.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

// A query whose caller closes the connection is in the activity log as
// any other: it runs to its end on the cluster's Prometheus (security
// review of the v0.11 fixes, finding 16).
func TestExploreLogsACallerWhoLeft(t *testing.T) {
	e := newEnv(t, authz.PermOperate, 30)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator"))
	g := goneReader{started: make(chan struct{})}
	e.api.Reader = g
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-g.started
		cancel()
	}()
	req, err := http.NewRequestWithContext(ctx, "POST", e.e.Srv.URL+"/api/v1/metrics/explore/query",
		strings.NewReader(`{"cluster":"`+e.prod.String()+`","query":"count_over_time(up[365d])","instant":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", op.CSRF)
	if resp, err := op.HTTP.Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("answered: %d", resp.StatusCode)
	}
	for deadline := time.Now().Add(5 * time.Second); e.count(t) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no activity row")
		}
	}
	if d := e.lastDetails(t); d["query"] != "count_over_time(up[365d])" || d["result"] != "caller_left" {
		t.Fatalf("details: %v", d)
	}
}

// The log keeps at most 16 KiB of a query, with its length; it is never
// purged. A query with a NUL byte cannot be kept, and is refused before
// it is sent (finding 17).
func TestExploreLogIsBounded(t *testing.T) {
	e := newEnv(t, authz.PermOperate, 30)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator"))
	run := func(q string) int {
		return op.Do("POST", "/api/v1/metrics/explore/query", map[string]any{"cluster": e.prod.String(), "query": q}, nil)
	}
	long := strings.Repeat("ü", 450_000)
	if code := run(long); code != 422 {
		t.Fatalf("900 KB: %d", code)
	}
	d := e.lastDetails(t)
	if q, _ := d["query"].(string); len(q) != promread.MaxQueryBytes || !strings.HasPrefix(long, q) || d["query_bytes"] != float64(len(long)) || d["result"] != "refused" {
		t.Fatalf("logged %d bytes, query_bytes %v, result %v", len(q), d["query_bytes"], d["result"])
	}
	// An odd boundary does not split a character.
	if code := run("a" + long); code != 422 {
		t.Fatalf("900 KB: %d", code)
	}
	if q, _ := e.lastDetails(t)["query"].(string); len(q) != promread.MaxQueryBytes-1 || strings.ContainsRune(q, '\uFFFD') {
		t.Fatalf("logged %d bytes", len(q))
	}
	if code := run("up\x00"); code != 422 {
		t.Fatalf("a NUL byte: %d", code)
	}
	if n := e.count(t); n != 2 {
		t.Fatalf("%d activity rows, want 2", n)
	}
	// A query the log cut is not one to run again.
	h, err := explore.History(context.Background(), e.e.DB, op.P.ID, []uuid.UUID{e.prod})
	if err != nil || len(h) != 0 {
		t.Fatalf("history: %d items, %v", len(h), err)
	}
}
