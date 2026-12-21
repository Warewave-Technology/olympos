package promread

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPlanRangeAndStep(t *testing.T) {
	l := DefaultLimits()
	now := time.Date(2026, 12, 19, 12, 0, 7, 0, time.UTC)
	c := uuid.New()
	rq := func(rng, step time.Duration, explore bool) Query {
		return Query{Cluster: c, Endpoint: EPQueryRange, Expr: "up", Start: now.Add(-rng), End: now, Step: step, Explore: explore}
	}
	// A dashboard's step is raised: 7 days at most 1,100 points.
	q, err := l.Plan(rq(7*24*time.Hour, 15*time.Second, false), now)
	if err != nil {
		t.Fatal(err)
	}
	if pts := int(q.End.Sub(q.Start) / q.Step); pts > 1100 || q.Step != 550*time.Second {
		t.Fatalf("7 d: step %v, %d points", q.Step, pts)
	}
	if q.Start.Unix()%int64(q.Step/time.Second) != 0 || q.End.Unix()%int64(q.Step/time.Second) != 0 {
		t.Fatalf("range not aligned to the step: %v %v", q.Start, q.End)
	}
	// Two viewers a few seconds apart ask the same planned query.
	q2, _ := l.Plan(rq(7*24*time.Hour, 15*time.Second, false), now.Add(5*time.Second))
	if q2.key("i", 500) != q.key("i", 500) {
		t.Fatal("viewers within one step do not share a key")
	}
	// Explore refuses a step that gives more than 11,000 points.
	_, err = l.Plan(rq(7*24*time.Hour, 15*time.Second, true), now)
	if ref, ok := AsRefusal(err); !ok || ref.Limit != LimitPoints || ref.Max != 11000 {
		t.Fatalf("Explore 7 d at 15 s: %v", err)
	}
	if q, err := l.Plan(rq(24*time.Hour, 15*time.Second, true), now); err != nil || q.Step != 15*time.Second {
		t.Fatalf("Explore 24 h at 15 s: %v %v", q.Step, err)
	}
	// Explore without a step aims at the dashboards' 1,100 points (the lab
	// test: 11,000 made Prometheus evaluate ten times the points); a person
	// may still ask for a smaller step within 11,000.
	if q, err := l.Plan(rq(6*time.Hour, 0, true), now); err != nil || q.Step != 20*time.Second {
		t.Fatalf("Explore 6 h without a step: %v %v", q.Step, err)
	}
	if q, err := l.Plan(rq(7*24*time.Hour, 0, true), now); err != nil || q.Step != 550*time.Second {
		t.Fatalf("Explore 7 d without a step: %v %v", q.Step, err)
	}
	if q, err := l.Plan(rq(6*time.Hour, 2*time.Second, true), now); err != nil || q.Step != 2*time.Second {
		t.Fatalf("Explore 6 h at 2 s: %v %v", q.Step, err)
	}
	// Range over 7 days, inverted, empty.
	_, err = l.Plan(rq(8*24*time.Hour, time.Hour, false), now)
	if ref, ok := AsRefusal(err); !ok || ref.Limit != LimitRange || !strings.Contains(ref.Error(), "7 days") {
		t.Fatalf("8 days: %v", err)
	}
	var inv *ErrInvalid
	if _, err := l.Plan(Query{Endpoint: EPQueryRange, Expr: "up", Start: now, End: now.Add(-time.Hour)}, now); !errors.As(err, &inv) {
		t.Fatalf("inverted range: %v", err)
	}
	if _, err := l.Plan(Query{Endpoint: EPQueryRange, Expr: "up", Start: now.Add(-time.Hour), End: now, Step: 100 * time.Millisecond, Explore: true}, now); !errors.As(err, &inv) {
		t.Fatalf("step under 1 s: %v", err)
	}
}

func TestPlanQueryAndSelectors(t *testing.T) {
	l := DefaultLimits()
	now := time.Now()
	_, err := l.Plan(Query{Endpoint: EPQuery, Expr: strings.Repeat("a", MaxQueryBytes+1)}, now)
	if ref, ok := AsRefusal(err); !ok || ref.Limit != LimitQuery {
		t.Fatalf("a query over 16 KiB: %v", err)
	}
	var inv *ErrInvalid
	for _, q := range []Query{
		{Endpoint: EPQuery},
		{Endpoint: EPQuery, Expr: "up\x00"},
		{Endpoint: EPQuery, Expr: "\xff"},
		{Endpoint: EPSeries},
		{Endpoint: EPSeries, Match: []string{""}},
		{Endpoint: EPSeries, Match: make([]string, 21)},
		{Endpoint: EPLabelValues, Label: "a-b"},
		{Endpoint: EPLabelValues, Label: "1a"},
		{Endpoint: EPRules, RuleType: "all"},
		{Endpoint: "targets"},
		{Endpoint: "status/config"},
	} {
		if _, err := l.Plan(q, now); !errors.As(err, &inv) {
			t.Errorf("%+v: %v", q, err)
		}
	}
	q, err := l.Plan(Query{Endpoint: EPLabelValues, Label: "__name__", Match: []string{`{__name__=~"up|kube_pod_info"}`}}, now)
	if err != nil {
		t.Fatal(err)
	}
	path, form, post := q.request(500)
	if path != "/api/v1/label/__name__/values" || post || form.Get("limit") != "10001" || len(form["match[]"]) != 1 {
		t.Fatalf("label values: %s %v %v", path, form, post)
	}
	q, _ = l.Plan(Query{Endpoint: EPQueryRange, Expr: "up", Start: now.Add(-time.Hour), End: now}, now)
	path, form, post = q.request(500)
	if path != "/api/v1/query_range" || !post || form.Get("timeout") != "30s" || form.Get("step") == "" {
		t.Fatalf("range: %s %v", path, form)
	}
	if q, _ := l.Plan(Query{Endpoint: EPSeries, Match: []string{"up"}}, now); func() string { _, f, _ := q.request(500); return f.Get("limit") }() != "501" {
		t.Fatal("series asks one past the cap")
	}
}

func TestDecode(t *testing.T) {
	dec := func(ep Endpoint, body string, maxSeries int, maxBytes int64) (*Result, error) {
		return decode(ep, strings.NewReader(body), maxSeries, maxBytes, nil)
	}
	res, err := dec(EPQueryRange, `{"status":"success","warnings":["w"],"data":{"resultType":"matrix","result":[
		{"metric":{"__name__":"up","job":"x"},"values":[[1,"1"],[2,"NaN"],[3,"+Inf"]]}]}}`, 10, 1<<20)
	if err != nil || res.ResultType != "matrix" || len(res.Series) != 1 || len(res.Series[0].Values) != 3 ||
		!math.IsNaN(res.Series[0].Values[1].V) || res.Warnings[0] != "w" {
		t.Fatalf("matrix: %+v %v", res, err)
	}
	b, _ := res.Series[0].Values[1].MarshalJSON()
	if string(b) != "[2,null]" {
		t.Fatalf("NaN as %s", b)
	}
	res, err = dec(EPQuery, `{"status":"success","data":{"resultType":"scalar","result":[1734600000.123,"42"]}}`, 10, 1<<20)
	if err != nil || res.Scalar == nil || res.Scalar.V != 42 {
		t.Fatalf("scalar: %+v %v", res, err)
	}
	if _, err := dec(EPSeries, `{"status":"success","data":[{"a":"1"},{"a":"2"},{"a":"3"}]}`, 2, 1<<20); !isRefusal(err) {
		t.Fatalf("3 label sets, cap 2: %v", err)
	}
	if res, err := dec(EPLabelValues, `{"status":"success","data":["a","b"]}`, 2, 1<<20); err != nil || len(res.Values) != 2 {
		t.Fatalf("values: %v", err)
	}
	if res, err := dec(EPAlerts, `{"status":"success","data":{"alerts":[{"labels":{"alertname":"X"}}]}}`, 2, 1<<20); err != nil || !strings.Contains(string(res.Raw), "alertname") {
		t.Fatalf("alerts: %v", err)
	}
	if _, err := dec(EPQuery, `{"status":"success","data":{"resultType":"vector","result":[`+strings.Repeat(`{"metric":{},"value":[1,"1"]},`, 100)+`{"metric":{},"value":[1,"1"]}]}}`, 1000, 512); err == nil {
		t.Fatal("an answer past the byte cap was decoded")
	} else if ref, ok := AsRefusal(err); !ok || ref.Limit != LimitBytes || ref.Got > 512+4096 {
		t.Fatalf("bytes: %v", err)
	}
	var pe *PromError
	if _, err := dec(EPQuery, `{"status":"error","errorType":"execution","error":"query processing would load too many samples into memory"}`, 1, 1<<20); !errors.As(err, &pe) || pe.Type != "execution" {
		t.Fatalf("execution: %v", err)
	}
	if _, err := dec(EPQuery, `{"status":"error","errorType":"timeout","error":"x"}`, 1, 1<<20); !errors.Is(err, ErrTimeout) {
		t.Fatalf("timeout: %v", err)
	}
	if _, err := dec(EPQuery, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"1"]}`, 10, 1<<20); err == nil {
		t.Fatal("a cut answer was decoded")
	}
	if _, err := dec(EPQuery, `not json`, 10, 1<<20); err == nil {
		t.Fatal("not JSON")
	}
	// The budget stops a read that would take more than is left.
	left := int64(100)
	_, err = decode(EPQuery, strings.NewReader(`{"status":"success","data":{"resultType":"vector","result":[`+strings.Repeat(`{"metric":{},"value":[1,"1"]},`, 50)+`{"metric":{},"value":[1,"1"]}]}}`), 1000, 1<<20,
		func(n int64) bool { left -= n; return left >= 0 })
	if !errors.Is(err, errBudget) {
		t.Fatalf("budget: %v", err)
	}
}

func TestCacheLRUAndTTL(t *testing.T) {
	c := newCache(15*time.Second, 1000)
	now := time.Now()
	c.put("a", &Result{}, nil, 200, now)
	c.put("b", &Result{}, nil, 200, now)
	if _, _, ok := c.get("a", now.Add(14*time.Second)); !ok {
		t.Fatal("a within its TTL")
	}
	if _, _, ok := c.get("a", now.Add(15*time.Second)); ok {
		t.Fatal("a after its TTL")
	}
	c.put("big", &Result{}, nil, 251, now) // over a quarter: not kept
	if _, _, ok := c.get("big", now); ok {
		t.Fatal("an answer over a quarter of the cache was kept")
	}
	for i := 0; i < 10; i++ {
		c.put(string(rune('c'+i)), &Result{}, nil, 200, now)
	}
	if n, b := c.size(); b > 1000 || n != 5 {
		t.Fatalf("cache holds %d entries, %d bytes", n, b)
	}
}
