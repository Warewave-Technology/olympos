package promread

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/agent"
	"github.com/Warewave-Technology/olympos/internal/gateway"
)

// fakeProm is a cluster's Prometheus: it counts what reaches it and
// answers through handle.
type fakeProm struct {
	srv    *httptest.Server
	hits   atomic.Int32
	handle func(w http.ResponseWriter, r *http.Request)
}

func newFakeProm(t testing.TB, handle func(w http.ResponseWriter, r *http.Request)) *fakeProm {
	p := &fakeProm{handle: handle}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if p.handle != nil {
			p.handle(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"job":"a"},"value":[1734600000,"1"]}]}}`))
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// pipeConn is a tunnel end, as gateway.Conn.
type pipeConn struct{ net.Conn }

func (pipeConn) WireBytes() int64 { return 0 }

// fakeDialer serves each tunnel with the agent's own Prometheus handler and
// HTTP/2 server, in front of the cluster's fake Prometheus.
type fakeDialer struct {
	mu      sync.Mutex
	proms   map[uuid.UUID]*fakeProm
	dials   atomic.Int32
	maxBody int64
}

func (d *fakeDialer) DialPrometheus(ctx context.Context, cluster uuid.UUID, instance string, maxBytes int64) (gateway.Conn, error) {
	d.mu.Lock()
	p := d.proms[cluster]
	d.mu.Unlock()
	if p == nil {
		return nil, gateway.ErrAgentOffline
	}
	d.dials.Add(1)
	a, b := net.Pipe()
	addr := strings.TrimPrefix(p.srv.URL, "http://")
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	if d.maxBody > 0 {
		maxBytes = d.maxBody
	}
	h := agent.PrometheusHandler(func() (agent.PromTarget, error) { return agent.PromTarget{Addr: addr}, nil }, client,
		agent.PrometheusMaxBody(maxBytes))
	go func() {
		defer a.Close()
		agent.ServePrometheusTunnel(context.Background(), a, h)
	}()
	return pipeConn{b}, nil
}

func newTestReader(t testing.TB, proms map[uuid.UUID]*fakeProm) (*Reader, *fakeDialer) {
	d := &fakeDialer{proms: proms}
	r := &Reader{Dialer: d, Limits: DefaultLimits(), SlotWait: 300 * time.Millisecond,
		Using: func(_ context.Context, c uuid.UUID) (Instance, string, error) {
			if _, ok := proms[c]; !ok {
				return Instance{}, ProblemNoInstance, ErrNoPrometheus
			}
			return Instance{InstanceID: strings.Repeat("a", 32)}, "", nil
		}}
	t.Cleanup(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, g := range r.gates {
			g.close()
		}
	})
	return r, d
}

func instant(c uuid.UUID, expr, who string) Query {
	return Query{Cluster: c, Endpoint: EPQuery, Expr: expr, Principal: who}
}

// N identical requests within the cache's TTL make one upstream query
// (SPEC §23.4): at once (singleflight) and one after another (the cache).
func TestIdenticalQueriesShareOneUpstreamQuery(t *testing.T) {
	c := uuid.New()
	release := make(chan struct{})
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		<-release
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	})
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	// One instant for all: an instant query's time is aligned to 15 s, and
	// a wall clock that crosses a multiple of 15 s between the queries made
	// them different queries.
	at := time.Now().Truncate(15 * time.Second)
	sumUp := func(who string) Query { q := instant(c, "sum(up)", who); q.Time = at; return q }
	var wg sync.WaitGroup
	var cached atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ans, err := r.Do(context.Background(), sumUp(fmt.Sprintf("user:%d", i)))
			if err != nil {
				t.Error(err)
				return
			}
			if ans.Cached {
				cached.Add(1)
			}
		}(i)
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
	for i := 0; i < 10; i++ {
		ans, err := r.Do(context.Background(), sumUp("user:late"))
		if err != nil || !ans.Cached {
			t.Fatalf("a later identical query: cached=%v %v", ans != nil && ans.Cached, err)
		}
	}
	if n := prom.hits.Load(); n != 1 {
		t.Fatalf("%d upstream queries for 30 identical ones", n)
	}
	if cached.Load() != 19 {
		t.Fatalf("%d of 20 concurrent queries shared the answer", cached.Load())
	}
	// Another query is another upstream query.
	if _, err := r.Do(context.Background(), instant(c, "sum(up) by (job)", "user:1")); err != nil {
		t.Fatal(err)
	}
	if prom.hits.Load() != 2 {
		t.Fatal("a different query was answered from the cache")
	}
}

// A cluster whose Prometheus does not answer does not delay another's
// queries (SPEC §23.4, the lesson of #285).
func TestSlowClusterDoesNotDelayAnother(t *testing.T) {
	slow, fast := uuid.New(), uuid.New()
	stall := make(chan struct{})
	defer close(stall)
	slowProm := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) { <-stall })
	fastProm := newFakeProm(t, nil)
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{slow: slowProm, fast: fastProm})
	for i := 0; i < 12; i++ { // more than the slow cluster's slots
		go func(i int) {
			_, _ = r.Do(context.Background(), instant(slow, fmt.Sprintf("q%d", i), fmt.Sprintf("user:%d", i%3)))
		}(i)
	}
	time.Sleep(300 * time.Millisecond)
	for i := 0; i < 20; i++ {
		start := time.Now()
		if _, err := r.Do(context.Background(), instant(fast, fmt.Sprintf("fast%d", i), "user:0")); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("a query on the fast cluster took %v while the slow one stalls", d)
		}
	}
	if slowProm.hits.Load() > PerCluster {
		t.Fatalf("%d queries in flight on one cluster, more than %d", slowProm.hits.Load(), PerCluster)
	}
	// The slow cluster's next query waits at most SlotWait, then 503.
	start := time.Now()
	_, err := r.Do(context.Background(), instant(slow, "one more", "user:9"))
	u, ok := AsUnavailable(err)
	if !ok || u.Reason != ReasonBusy || u.RetryAfter <= 0 || time.Since(start) > 2*time.Second {
		t.Fatalf("a full cluster: %v after %v", err, time.Since(start))
	}
}

// One person holds at most PerPrincipal of a cluster's slots; others still
// get theirs.
func TestPerPrincipalShare(t *testing.T) {
	c := uuid.New()
	stall := make(chan struct{})
	defer close(stall)
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.FormValue("query"), "stall") {
			<-stall
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	})
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	for i := 0; i < PerPrincipal; i++ {
		go func(i int) { _, _ = r.Do(context.Background(), instant(c, fmt.Sprintf("stall%d", i), "user:greedy")) }(i)
	}
	time.Sleep(300 * time.Millisecond)
	_, err := r.Do(context.Background(), instant(c, "stall-more", "user:greedy"))
	if u, ok := AsUnavailable(err); !ok || u.Reason != ReasonBusy {
		t.Fatalf("a fifth query of one person: %v", err)
	}
	if _, err := r.Do(context.Background(), instant(c, "other", "user:other")); err != nil {
		t.Fatalf("another person's query: %v", err)
	}
}

// Three timeouts in a minute stop a cluster's queries for 30 s, without
// asking its Prometheus.
func TestTimeoutsFailFast(t *testing.T) {
	c := uuid.New()
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"error","errorType":"timeout","error":"query timed out in expression evaluation"}`))
	})
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	for i := 0; i < Timeouts; i++ {
		if _, err := r.Do(context.Background(), instant(c, fmt.Sprintf("heavy%d", i), "user:1")); !errors.Is(err, ErrTimeout) {
			t.Fatalf("timeout %d: %v", i, err)
		}
	}
	hits := prom.hits.Load()
	_, err := r.Do(context.Background(), instant(c, "light", "user:1"))
	if u, ok := AsUnavailable(err); !ok || u.Reason != ReasonNotAnswering || u.RetryAfter <= 0 || u.RetryAfter > FailFast {
		t.Fatalf("after three timeouts: %v", err)
	}
	if prom.hits.Load() != hits {
		t.Fatal("a failing-fast cluster was asked")
	}
	now := time.Now().Add(FailFast + time.Second)
	r.Now = func() time.Time { return now }
	if _, err := r.Do(context.Background(), instant(c, "later", "user:1")); !errors.Is(err, ErrTimeout) {
		t.Fatalf("after 30 s the cluster is asked again: %v", err)
	}
}

// A timeout while Prometheus reads the series is a timeout too, and counts
// towards a person's three (v0.11.0-rc.3 lab test).
func TestTimeoutWhileExpandingSeries(t *testing.T) {
	c := uuid.New()
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"status":"error","errorType":"execution","error":"expanding series: context deadline exceeded"}`))
	})
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	ask := func(expr string) error {
		q := instant(c, expr, "user:1")
		q.Explore = true
		_, err := r.Do(context.Background(), q)
		return err
	}
	for i := range Timeouts {
		if err := ask(fmt.Sprintf("heavy%d", i)); !errors.Is(err, ErrTimeout) {
			t.Fatalf("timeout %d: %v", i, err)
		}
	}
	if u, ok := AsUnavailable(ask("light")); !ok || u.Reason != ReasonExploreStopped {
		t.Fatalf("after three: %v", u)
	}
}

// Over a cap is refused with the reason, never cut: series while decoding,
// size at the agent (the stream is reset) and at the server.
func TestCapsRefuseNeverCut(t *testing.T) {
	c := uuid.New()
	series := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"status":"success","data":{"resultType":"vector","result":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"metric":{"pod":"p%d"},"value":[1734600000,"%d"]}`, i, i)
		}
		b.WriteString(`]}}`)
		return b.String()
	}
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.FormValue("query") {
		case "many":
			_, _ = w.Write([]byte(series(501)))
		case "ok":
			_, _ = w.Write([]byte(series(500)))
		case "big":
			_, _ = w.Write([]byte(series(30000)))
		}
	})
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	// The clock stands still: an instant query's time is aligned to 15 s,
	// and the cached refusal below is of the same instant only.
	now := time.Now()
	r.Now = func() time.Time { return now }
	_, err := r.Do(context.Background(), instant(c, "many", "user:1"))
	if ref, ok := AsRefusal(err); !ok || ref.Limit != LimitSeries || ref.Max != 500 {
		t.Fatalf("501 series on a dashboard: %v", err)
	}
	ans, err := r.Do(context.Background(), instant(c, "ok", "user:1"))
	if err != nil || len(ans.Series) != 500 {
		t.Fatalf("500 series: %v", err)
	}
	q := instant(c, "many", "user:1")
	q.Explore = true
	if ans, err := r.Do(context.Background(), q); err != nil || len(ans.Series) != 501 {
		t.Fatalf("501 series in Explore (cap 2,000): %v", err)
	}
	// A refusal is cached too: the next identical query asks nothing.
	hits := prom.hits.Load()
	if _, err := r.Do(context.Background(), instant(c, "many", "user:2")); !isRefusal(err) || prom.hits.Load() != hits {
		t.Fatalf("a cached refusal: %v", err)
	}

	r.Limits.MaxResponseBytes = 1 << 20
	q = instant(c, "big", "user:1")
	q.Explore = true
	r.Limits.ExploreMaxSeries = 100000
	_, err = r.Do(context.Background(), q)
	if ref, ok := AsRefusal(err); !ok || ref.Limit != LimitBytes {
		t.Fatalf("an answer over 1 MiB: %v", err)
	}
}

// The agent's own answers are never mistaken for Prometheus's: a refusal,
// an unreachable instance, an agent without the tunnel.
func TestAgentAnswersAndUnavailable(t *testing.T) {
	c, gone := uuid.New(), uuid.New()
	prom := newFakeProm(t, nil)
	r, d := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	if _, err := r.Do(context.Background(), instant(gone, "up", "user:1")); err == nil {
		t.Fatal("a cluster without Prometheus answered")
	} else if u, ok := AsUnavailable(err); !ok || u.Reason != ProblemNoInstance {
		t.Fatalf("no instance: %v", err)
	}
	ans, err := r.Do(context.Background(), instant(c, "up", "user:1"))
	if err != nil || len(ans.Series) != 1 || ans.Series[0].Labels["job"] != "a" || ans.Series[0].Values[0].V != 1 {
		t.Fatalf("answer: %+v %v", ans, err)
	}
	if d.dials.Load() != 1 {
		t.Fatalf("%d tunnels for one query", d.dials.Load())
	}
	for i := 0; i < 5; i++ {
		if _, err := r.Do(context.Background(), instant(c, fmt.Sprintf("up%d", i), "user:1")); err != nil {
			t.Fatal(err)
		}
	}
	if d.dials.Load() != 1 {
		t.Fatalf("the tunnel is not reused: %d dials", d.dials.Load())
	}
	// Prometheus's own error is passed on as such.
	prom.handle = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"status":"error","errorType":"bad_data","error":"parse error at char 3"}`))
	}
	var pe *PromError
	if _, err := r.Do(context.Background(), instant(c, "up{", "user:1")); !errors.As(err, &pe) || pe.Type != "bad_data" {
		t.Fatalf("bad_data: %v", err)
	}
	// Forget drops the tunnel; the next query opens a new one.
	r.Forget(c)
	prom.handle = nil
	if _, err := r.Do(context.Background(), instant(c, "after-forget", "user:1")); err != nil || d.dials.Load() != 2 {
		t.Fatalf("after Forget: %v, %d dials", err, d.dials.Load())
	}
}

// Prometheus stops when Olympos stops (v0.11.0-rc.1 lab test): every query
// reaches Prometheus, through the agent's tunnel, with Prometheus's own
// timeout, and that timeout ends before the agent and the server give up,
// so that Prometheus aborts the evaluation instead of running on after the
// caller had its 504.
func TestEveryQueryCarriesPrometheusTimeout(t *testing.T) {
	if !(QueryTimeout < agent.PrometheusRequestTimeout && agent.PrometheusRequestTimeout < RequestTimeout) {
		t.Fatalf("timeouts: Prometheus %v, agent %v, server %v", QueryTimeout, agent.PrometheusRequestTimeout, RequestTimeout)
	}
	if QueryTimeout > agent.MaxPrometheusTimeout {
		t.Fatalf("the agent refuses a timeout of %v", QueryTimeout)
	}
	c := uuid.New()
	var mu sync.Mutex
	seen := map[string]string{}
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		seen[r.URL.Path] = r.Form.Get("timeout")
		mu.Unlock()
		if r.URL.Path == "/api/v1/query_range" {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	})
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	now := time.Now()
	for _, q := range []Query{
		{Cluster: c, Endpoint: EPQuery, Expr: "up", Principal: "user:a"},
		{Cluster: c, Endpoint: EPQuery, Expr: "up", Principal: "user:a", Explore: true},
		{Cluster: c, Endpoint: EPQueryRange, Expr: "up", Principal: "user:a", Start: now.Add(-time.Hour), End: now},
		{Cluster: c, Endpoint: EPQueryRange, Expr: "rate(up[5m])", Principal: "user:a", Start: now.Add(-time.Hour), End: now, Explore: true},
	} {
		if _, err := r.Do(context.Background(), q); err != nil {
			t.Fatalf("%s: %v", q.Endpoint, err)
		}
	}
	want := fmt.Sprintf("%ds", int(QueryTimeout/time.Second))
	for _, p := range []string{"/api/v1/query", "/api/v1/query_range"} {
		if seen[p] != want {
			t.Errorf("%s reached Prometheus with timeout %q, want %q", p, seen[p], want)
		}
	}
}

// A caller's deadline holds even while the query it shares goes on: the
// war room's Firing now gives each cluster 10 s, and waited 35 s for a
// Prometheus that hung (v0.11.0-rc.1 lab test). The query itself still
// ends within RequestTimeout for whoever else waits on it.
func TestCallersDeadlineHolds(t *testing.T) {
	c := uuid.New()
	release := make(chan struct{})
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"alerts":[]}}`))
	})
	t.Cleanup(func() { close(release) })
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := r.Do(ctx, Query{Cluster: c, Endpoint: EPAlerts, Principal: "user:a"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the caller waited %v past its deadline", d)
	}
}
