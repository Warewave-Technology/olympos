package promread

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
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
		{`up + up`, []string{up, up}, 0, 0, 1}, // each is held on its own
		{`{"http.requests"} or Up`, []string{`{"http.requests"}`, `{__name__="Up"}`}, 0, 0, 1},
		{`sum by (job, "a.b") (rate(up[5m])) / on (job) group_left (team) count without(pod) (up offset 5m)`, []string{up, up + " offset 5m"}, 0, 0, 1},
		{`sum(up) by (job) > bool 0 and on() vector(1)`, []string{up}, 0, 0, 1},
		{`topk(5, count) unless count(up @ start())`, []string{`{__name__="count"}`, up + " @ 1734600000"}, 0, 0, 1},
		{`rate(up[5m] offset 1w) - up @ 1734600000 OFFSET -1h30m`, []string{up + " offset 1w", up + " @ 1734600000 offset -1h30m"}, 0, 0, 1},
		{`up @ end() + up{a="b"} offset 5m @ start()`, []string{up + " @ 1734603600", `up{a="b"} @ 1734600000 offset 5m`}, 0, 0, 1},
		{`max_over_time(up offset 1d [1h:1m])`, []string{up + " offset 1d"}, 0, 0, 61},
		{`time() * 1e3`, nil, 0, 0, 1},
		// A subquery is evaluated at its resolution over the whole range.
		{`max_over_time(rate(up[5m])[1h:1m])`, []string{up}, 0, 0, 61},
		{`max_over_time(up[1h:1s])`, []string{up}, 7 * 24 * time.Hour, 550 * time.Second, 7*86400 + 3600 + 1},
		{`max_over_time(max_over_time(up[1h:1m])[1h:10s])`, []string{up}, 0, 0, 721},
		{`max_over_time(up[1h:])`, []string{up}, 0, 0, 241},
		// A range selector that is the answer returns every scraped sample.
		{`up[1h]`, []string{up}, 0, 0, 241},
		{`((up[1h]))`, []string{up}, 0, 0, 241},
		// One that a function reads stays compressed: 16 samples as one.
		{`rate(up[1h])`, []string{up}, 0, 0, 15},
		{`sum by (job) (rate(up[1h]))`, []string{up}, 0, 0, 15},
		{`increase(up[7d])`, []string{up}, 0, 0, 2520},
		{`increase(up[7d])`, []string{up}, time.Hour, time.Minute, 61}, // known: not counted in a range query
	}
	for _, c := range cases {
		cost, err := readExpr(c.q, 11000)
		if err != nil {
			t.Errorf("%s: %v", c.q, err)
			continue
		}
		var got []string
		for _, u := range cost.uses {
			got = append(got, u.promQL(time.Unix(1734600000, 0), time.Unix(1734603600, 0)))
		}
		if !slices.Equal(got, c.selectors) {
			t.Errorf("%s: selectors %q, want %q", c.q, got, c.selectors)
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
		`max_over_time(up[1h:1m] offset 1w)`, // moves what is inside it
		`max_over_time(up[1h:1m] @ 1734600000)`,
		`up offset (1h)`,
		`up offset step()`,
		`up @ 1e+9`,
		`up @ now()`,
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
			at, _ := strconv.ParseFloat(r.Form.Get("time"), 64)
			_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"%d"]}]}}`, int64(at), series(at))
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
	// One range for all: it is aligned to the step, 1 s here, and a wall
	// clock that reached the next second between the queries made the
	// third's count another query than the first's.
	q := exploreRange(c, "", 5*time.Minute, 0)
	for _, expr := range []string{`{__name__=~"[a-oq-z].+"}`, `{__name__=~".*[a-z]_.+[^1l]"}`, `count({__name__=~"[a-oq-z].+"})`} {
		q.Expr = expr
		_, err := r.Do(context.Background(), q)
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
	// A function over a long range reads all of it (v0.11.0-rc.4 lab test);
	// one over a few minutes costs as little as the count would.
	n := len(p.counts)
	if err := ask(`sum(rate({__name__=~"[a-oq-z].+"}[5m]))`); err != nil || len(p.counts) != n {
		t.Fatalf("a rate: %v, %d counts", err, len(p.counts)-n)
	}
	if err := ask(`increase({__name__=~"[a-oq-z].+"}[7d])`); !isRefusal(err) {
		t.Fatalf("seven days of samples: %v", err)
	}
}

// What an instant query's long range reads is taken from the samples that
// the cluster's Explore queries share.
func TestInstantRangesShareTheSamples(t *testing.T) {
	c := uuid.New()
	var p countingProm
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: p.prom(t, func(float64) int { return 100 })})
	q := instant(c, "increase(up[7d])", "user:a")
	q.Explore = true
	q.Time = time.Now()
	planned, err := r.Limits.Plan(q, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.init()
	fitted, err := r.fit(context.Background(), Instance{InstanceID: strings.Repeat("a", 32)}, q, planned)
	if err != nil || fitted.samples != 100*2520 {
		t.Fatalf("%d samples, %v", fitted.samples, err)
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
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1734600000,"4000"]}]}}`))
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

// The v0.11.0-rc.3 lab test: a selector written 24 times was counted once,
// and an offset from a range without data counted nothing; each OOM-killed
// or stalled the lab's Prometheus.
func TestExploreCountsRepeatsAndOffsets(t *testing.T) {
	c := uuid.New()
	var p countingProm
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: p.prom(t, func(float64) int { return 1000 })})
	if _, err := r.Do(context.Background(), exploreRange(c, `count(up or (up or (up offset 60h)))`, 5*time.Minute, 10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if want := `(count({__name__="up"}) or vector(0)) * 2 + (count({__name__="up"} offset 60h) or vector(0))`; len(p.counts) != 5 || p.counts[0] != want {
		t.Fatalf("counts %q, want 5 of %s", p.counts, want)
	}
	// An instant query of one selector is not counted; of more, once.
	p.counts = nil
	q := instant(c, `up / up`, "user:a")
	q.Explore = true
	if _, err := r.Do(context.Background(), q); err != nil || len(p.counts) != 1 {
		t.Fatalf("%v, counts %q", err, p.counts)
	}
}

// The count stops at the first instant that refuses the query.
func TestExploreCountStopsWhenItRefuses(t *testing.T) {
	c := uuid.New()
	var p countingProm
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: p.prom(t, func(float64) int { return 63412 })})
	if _, err := r.Do(context.Background(), exploreRange(c, `{__name__=~"[a-oq-z].+"}`, 24*time.Hour, 0)); !isRefusal(err) {
		t.Fatal(err)
	}
	if len(p.counts) != 1 {
		t.Fatalf("%d counts", len(p.counts))
	}
}

func TestCountTimes(t *testing.T) {
	end := time.Unix(1734600000, 0)
	ago := func(ds ...time.Duration) (out []time.Time) {
		for _, d := range ds {
			out = append(out, end.Add(-d))
		}
		return out
	}
	day := 24 * time.Hour
	for _, c := range []struct {
		span time.Duration
		want []time.Time
	}{
		{0, ago(0)},
		{time.Second, ago(0, 4*time.Second, 2*time.Second, time.Second, 3*time.Second)},
		{day, ago(0, day, 12*time.Hour, 6*time.Hour, 18*time.Hour)},
		{maxDuration, ago(0, 7*day, 84*time.Hour, 42*time.Hour, 126*time.Hour)},
	} {
		if got := countTimes(end, c.span, 7*day); !slices.EqualFunc(got, c.want, time.Time.Equal) {
			t.Errorf("%v: %v, want %v", c.span, got, c.want)
		}
	}
}

// A cluster runs one count at a time: four at once held the lab's
// Prometheus at its memory limit for a minute (rc.3). One that waits too
// long is busy, and a dashboard's query does not wait.
func TestExploreCountsRunOneAtATime(t *testing.T) {
	c := uuid.New()
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.FormValue("query"), "(count(") {
			started <- struct{}{}
			<-release
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	})
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	first := make(chan error, 1)
	go func() {
		_, err := r.Do(context.Background(), exploreRange(c, `a`, time.Hour, 0))
		first <- err
	}()
	<-started
	second := exploreRange(c, `b`, time.Hour, 0)
	second.Principal = "user:b"
	_, err := r.Do(context.Background(), second)
	if u, ok := AsUnavailable(err); !ok || u.Reason != ReasonBusy {
		t.Errorf("a second count: %v", err)
	}
	if len(started) != 0 {
		t.Error("two counts ran at once")
	}
	if _, err := r.Do(context.Background(), instant(c, "up", "user:b")); err != nil {
		t.Errorf("a dashboard's query: %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}
