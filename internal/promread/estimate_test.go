package promread

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestReadExprCost(t *testing.T) {
	up := `{__name__="up"}`
	cases := []struct {
		q         string
		selectors []string
		rng, step time.Duration
		steps     int64
	}{
		{`up`, []string{up}, 5 * time.Minute, time.Second, 301},
		{`up`, []string{up}, 0, 0, 1},
		{`{__name__=~"[a-oq-z].+"}`, []string{`{__name__=~"[a-oq-z].+"}`}, 5 * time.Minute, time.Second, 301},
		{`up {job="a"} / up{job="a"} / up`, []string{`up {job="a"}`, `up{job="a"}`, up}, 0, 0, 1},
		{`up + up`, []string{up}, 0, 0, 1},
		{`{"http.requests"} or Up`, []string{`{"http.requests"}`, `{__name__="Up"}`}, 0, 0, 1},
		{`sum by (job, "a.b") (rate(up[5m])) / on (job) group_left (team) count without(pod) (up offset 5m)`, []string{up}, 0, 0, 1},
		{`sum(up) by (job) > bool 0 and on() vector(1)`, []string{up}, 0, 0, 1},
		{`topk(5, count) unless count(up) @ start()`, []string{`{__name__="count"}`, up}, 0, 0, 1},
		{`time() * 1e3`, nil, 0, 0, 1},
		// A subquery is evaluated at its resolution over the whole range.
		{`max_over_time(rate(up[5m])[1h:1m])`, []string{up}, 0, 0, 61},
		{`max_over_time(up[1h:1s])`, []string{up}, 7 * 24 * time.Hour, 550 * time.Second, 7*86400 + 3600 + 1},
		{`max_over_time(max_over_time(up[1h:1m])[1h:10s])`, []string{up}, 0, 0, 721},
		{`max_over_time(up[1h:])`, []string{up}, 0, 0, 241},
		// A range selector that is the answer returns every scraped sample.
		{`up[1h]`, []string{up}, 0, 0, 241},
		{`((up[1h]))`, []string{up}, 0, 0, 241},
		{`rate(up[1h])`, []string{up}, 0, 0, 1},
		{`sum by (job) (rate(up[1h]))`, []string{up}, 0, 0, 1},
	}
	for _, c := range cases {
		cost, err := readExpr(c.q, 11000)
		if err != nil {
			t.Errorf("%s: %v", c.q, err)
			continue
		}
		if !slices.Equal(cost.selectors, c.selectors) {
			t.Errorf("%s: selectors %q, want %q", c.q, cost.selectors, c.selectors)
		}
		if got := cost.steps(c.rng, c.step); got != c.steps {
			t.Errorf("%s: %d steps, want %d", c.q, got, c.steps)
		}
	}
}

// What hides a subquery from the lexer is refused, not left to Prometheus,
// and no duration overflows into a small one.
func TestReadExprRefusesRangesItCannotRead(t *testing.T) {
	for _, q := range []string{
		`max_over_time(up[1h:1m*0.001])`,
		`max_over_time(up[1h+1h:1s])`,
		"max_over_time(up[1h # ]\n:1ms])",
		`up[1h*24]`,
	} {
		var inv *ErrInvalid
		if err := CheckExplore(q, 11000); !errors.As(err, &inv) {
			t.Errorf("%q: %v, want ErrInvalid", q, err)
		}
	}
	for _, q := range []string{`max_over_time(up[1e11:1])`, `max_over_time(up[900000000y:1s])`, `max_over_time(up[1e300:1s])`} {
		if err := CheckExplore(q, 11000); !isRefusal(err) {
			t.Errorf("%q: %v, want a refusal", q, err)
		}
	}
}

// countingProm answers a count with series, and everything else with an
// empty matrix; it keeps the queries that are not counts.
type countingProm struct {
	mu      sync.Mutex
	counts  []string
	queries []map[string]string
}

func (p *countingProm) prom(t *testing.T, series func(at float64) int) *fakeProm {
	return newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.Form.Get("query")
		p.mu.Lock()
		defer p.mu.Unlock()
		if strings.HasPrefix(q, "(count(") {
			p.counts = append(p.counts, q)
			var from, to, step float64
			_, _ = fmt.Sscan(r.Form.Get("start"), &from)
			_, _ = fmt.Sscan(r.Form.Get("end"), &to)
			_, _ = fmt.Sscan(r.Form.Get("step"), &step)
			var vals []string
			for at := from; at <= to; at += step {
				vals = append(vals, fmt.Sprintf(`[%d,"%d"]`, int64(at), series(at)))
			}
			_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[%s]}]}}`, strings.Join(vals, ","))
			return
		}
		p.queries = append(p.queries, map[string]string{"query": q, "step": r.Form.Get("step")})
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[]}}`))
	})
}

func exploreRange(c uuid.UUID, expr string, rng, step time.Duration) Query {
	now := time.Now()
	return Query{Cluster: c, Endpoint: EPQueryRange, Expr: expr, Principal: "user:a", Explore: true, Start: now.Add(-rng), End: now, Step: step}
}

// The v0.11.0-rc.2 lab test: {__name__=~"..+"} passed the selector rule and
// selected the cluster's 63,412 series at 300 steps, which OOM-killed its
// Prometheus. The rule knows that spelling now; the count stops the ones it
// does not know.
func TestExploreRefusesWhatPrometheusCannotHold(t *testing.T) {
	c := uuid.New()
	var p countingProm
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: p.prom(t, func(float64) int { return 63412 })})
	for _, expr := range []string{`{__name__=~"[a-oq-z].+"}`, `{__name__=~".*[a-z]_.+[^1l]"}`, `count({__name__=~"[a-oq-z].+"})`} {
		_, err := r.Do(context.Background(), exploreRange(c, expr, 5*time.Minute, 0))
		ref, ok := AsRefusal(err)
		if !ok || ref.Limit != LimitSamples || ref.Max != 2_000_000 || ref.Got < 63412*300 {
			t.Errorf("%s: %v", expr, err)
		}
	}
	if len(p.queries) != 0 {
		t.Fatalf("Prometheus was asked %v", p.queries)
	}
	if len(p.counts) != 2 || // the third is the first's, from the cache
		p.counts[0] != `(count({__name__=~"[a-oq-z].+"}) or vector(0))` {
		t.Fatalf("counts %q", p.counts)
	}
	err := &Refusal{Limit: LimitSamples, Max: 2_000_000, Got: 19_023_600}
	if want := "Refused: about 19023600 samples (series × steps), more than 2000000; narrow the selectors, or use a larger step or a shorter range"; err.Error() != want {
		t.Errorf("text %q", err.Error())
	}
}

// The automatic step is raised to fit; a step of the person's is refused.
func TestExploreStepFitsTheSamples(t *testing.T) {
	c := uuid.New()
	var p countingProm
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: p.prom(t, func(float64) int { return 5000 })})
	const expr = `sum by (le) (rate(apiserver_request_duration_seconds_bucket[5m]))`
	ans, err := r.Do(context.Background(), exploreRange(c, expr, time.Hour, 0))
	if err != nil {
		t.Fatal(err)
	}
	points := int64(ans.Query.End.Sub(ans.Query.Start)/ans.Query.Step) + 1
	if ans.Query.Step <= 4*time.Second || points*5000 > 2_000_000 || points < 350 {
		t.Fatalf("step %v, %d points", ans.Query.Step, points)
	}
	if len(p.queries) != 1 || p.queries[0]["step"] != fmt.Sprint(int(ans.Query.Step/time.Second)) {
		t.Fatalf("asked %v, step %v", p.queries, ans.Query.Step)
	}
	if _, err := r.Do(context.Background(), exploreRange(c, expr, time.Hour, 4*time.Second)); !isRefusal(err) {
		t.Fatalf("a step of 4 s: %v", err)
	}
	if _, err := r.Do(context.Background(), exploreRange(c, expr, time.Hour, 15*time.Second)); err != nil {
		t.Fatalf("a step of 15 s: %v", err)
	}
	// A subquery's steps do not shrink with the query's.
	if _, err := r.Do(context.Background(), exploreRange(c, `max_over_time(up[1h:1s])`, time.Hour, 0)); !isRefusal(err) {
		t.Fatalf("a subquery: %v", err)
	}
}

// The count looks at the whole range, its end included: series that came or
// went within it count.
func TestExploreCountsOverTheRange(t *testing.T) {
	now := float64(time.Now().Unix())
	for name, series := range map[string]func(at float64) int{
		"new":  func(at float64) int { return map[bool]int{true: 100000, false: 0}[at > now-900] },
		"gone": func(at float64) int { return map[bool]int{true: 100000, false: 0}[at < now-6*86400] },
	} {
		c := uuid.New()
		var p countingProm
		r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: p.prom(t, series)})
		if _, err := r.Do(context.Background(), exploreRange(c, `up`, 7*24*time.Hour, 0)); !isRefusal(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestExploreInstantQueries(t *testing.T) {
	c := uuid.New()
	var p countingProm
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: p.prom(t, func(float64) int { return 63412 })})
	ask := func(expr string) error {
		q := instant(c, expr, "user:a")
		q.Explore = true
		_, err := r.Do(context.Background(), q)
		return err
	}
	// One sample a series: sent without a count.
	if err := ask(`count({__name__=~"[a-oq-z].+"})`); err != nil || len(p.counts) != 0 {
		t.Fatalf("instant: %v, %d counts", err, len(p.counts))
	}
	if err := ask(`{__name__=~"[a-oq-z].+"}[1h]`); !isRefusal(err) {
		t.Fatalf("an hour of samples: %v", err)
	}
	if err := ask(`max_over_time({__name__=~"[a-oq-z].+"}[1h:1m])`); !isRefusal(err) {
		t.Fatalf("a subquery: %v", err)
	}
}

// Dashboards' fixed queries are not counted.
func TestDashboardsAreNotCounted(t *testing.T) {
	c := uuid.New()
	var p countingProm
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: p.prom(t, func(float64) int { return 1 << 30 })})
	q := exploreRange(c, `up`, time.Hour, 0)
	q.Explore = false
	if _, err := r.Do(context.Background(), q); err != nil || len(p.counts) != 0 {
		t.Fatalf("%v, %d counts", err, len(p.counts))
	}
}

// A selector Prometheus refuses in the count is the query's error, without
// the count's position; the query itself is not sent.
func TestExploreSelectorErrorIsShown(t *testing.T) {
	c := uuid.New()
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"status":"error","errorType":"bad_data","error":"invalid parameter \"query\": 1:8: parse error: error parsing regexp: missing closing ]"}`))
	})
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	_, err := r.Do(context.Background(), exploreRange(c, `up{job=~"["}`, time.Hour, 0))
	var pe *PromError
	if !errors.As(err, &pe) || pe.Message != `invalid parameter "query": parse error: error parsing regexp: missing closing ]` {
		t.Fatalf("%v", err)
	}
	if prom.hits.Load() != 1 {
		t.Fatalf("%d queries sent", prom.hits.Load())
	}
}

// A cluster's Explore queries share the samples: two that each take most of
// them do not run at once, and a dashboard's query is not held up.
func TestExploreQueriesShareTheSamples(t *testing.T) {
	c := uuid.New()
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.FormValue("query"), "(count(") {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[[1734600000,"4000"]]}]}}`))
			return
		}
		if strings.Contains(r.FormValue("query"), "heavy") {
			started <- struct{}{}
			<-release
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[]}}`))
	})
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	first := make(chan error, 1)
	go func() {
		_, err := r.Do(context.Background(), exploreRange(c, `heavy`, time.Hour, 10*time.Second))
		first <- err
	}()
	<-started
	second := exploreRange(c, `other`, time.Hour, 10*time.Second)
	second.Principal = "user:b"
	_, err := r.Do(context.Background(), second)
	if u, ok := AsUnavailable(err); !ok || u.Reason != ReasonBusy {
		t.Errorf("a second heavy query: %v", err)
	}
	if _, err := r.Do(context.Background(), instant(c, "up", "user:b")); err != nil {
		t.Errorf("a dashboard's query: %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if _, err := r.Do(context.Background(), second); err != nil {
		t.Errorf("after the first ended: %v", err)
	}
}

func TestStepsNeverOverflow(t *testing.T) {
	c := exprCost{resolution: 1, subRange: math.MaxFloat64, window: math.MaxInt64}
	if n := c.steps(math.MaxInt64, time.Second); n != 1<<53 {
		t.Fatalf("%d", n)
	}
}
