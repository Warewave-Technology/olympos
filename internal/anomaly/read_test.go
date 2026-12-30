package anomaly

import (
	"context"
	"flag"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/dashboards"
	"github.com/Warewave-Technology/olympos/internal/promread"
)

// recorder answers every query with series and keeps what it was asked.
type recorder struct {
	asked  []promread.Query
	series []promread.Series
}

func (r *recorder) Do(_ context.Context, q promread.Query) (*promread.Answer, error) {
	r.asked = append(r.asked, q)
	return &promread.Answer{Result: &promread.Result{Series: r.series}, Query: q}, nil
}

func signal(t *testing.T, id string) Signal {
	t.Helper()
	for _, s := range Signals {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no signal %s", id)
	return Signal{}
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestReadDayAsksForTheSameHour(t *testing.T) {
	sample := func(s string, v float64) promread.Sample {
		return promread.Sample{T: float64(at(s).Unix()), V: v}
	}
	r := &recorder{series: []promread.Series{{Labels: map[string]string{"namespace": "search"}, Values: []promread.Sample{
		sample("2026-03-08T12:45:00Z", 7), sample("2026-03-08T14:30:00Z", 8), sample("2026-03-08T13:00:00Z", math.Inf(1)),
		sample("2026-03-08T15:00:00Z", 9), // outside what was asked for
	}}}}
	cluster := uuid.New()
	got, err := readDay(context.Background(), r, cluster, signal(t, "cpu"), at("2026-03-10T13:00:00Z"), 2)
	if err != nil {
		t.Fatal(err)
	}
	q := r.asked[0]
	if q.Endpoint != promread.EPQueryRange || !q.Start.Equal(at("2026-03-08T12:30:00Z")) || !q.End.Equal(at("2026-03-08T14:30:00Z")) ||
		q.Step != 15*time.Minute || q.Principal != "system:anomalies" || q.Explore || q.Cluster != cluster || q.Expr != signal(t, "cpu").Past {
		t.Errorf("asked %+v", q)
	}
	day := got["search"]
	for i, v := range day {
		switch i {
		case 1:
			if v != 7 {
				t.Errorf("12:45 is %v", v)
			}
		case 8:
			if v != 8 {
				t.Errorf("14:30 is %v", v)
			}
		default:
			if !math.IsNaN(v) {
				t.Errorf("point %d is %v, want no value", i, v)
			}
		}
	}
	// The plan keeps the points where they are.
	if p, err := promread.DefaultLimits().Plan(q, at("2026-03-10T13:20:00Z")); err != nil || !p.Start.Equal(q.Start) || p.Step != q.Step || !p.End.Equal(q.End) {
		t.Errorf("planned %+v, %v", p, err)
	}
}

// Label values and samples come from a cluster's Prometheus: what cannot
// be kept is skipped, and the rest of the answer counts.
func TestReadNowSkipsWhatItCannotKeep(t *testing.T) {
	one := func(object string, v float64) promread.Series {
		return promread.Series{Labels: map[string]string{"namespace": object}, Values: []promread.Sample{{T: 1, V: v}}}
	}
	r := &recorder{series: []promread.Series{
		one("nan", math.NaN()), one("inf", math.Inf(1)), one(strings.Repeat("x", 513), 1), one("a\x00b", 1), one("", 1),
		{Labels: map[string]string{"namespace": "empty"}}, {Labels: map[string]string{"pod": "p"}, Values: []promread.Sample{{V: 1}}},
		one("good", 3.1), one(strings.Repeat("y", 512), 2),
	}}
	now := at("2026-03-10T13:20:00Z")
	got, err := readNow(context.Background(), r, uuid.New(), signal(t, "cpu"), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["good"] != 3.1 || got[strings.Repeat("y", 512)] != 2 {
		t.Errorf("%v", got)
	}
	if q := r.asked[0]; q.Endpoint != promread.EPQuery || !q.Time.Equal(now) || q.Expr != signal(t, "cpu").Now || q.Principal != "system:anomalies" {
		t.Errorf("asked %+v", q)
	}
}

func TestObjects(t *testing.T) {
	r := &recorder{series: []promread.Series{{Labels: map[string]string{"namespace": "shop", "persistentvolumeclaim": "data-0"}, Values: []promread.Sample{{V: 1}}}}}
	if got, _ := readNow(context.Background(), r, uuid.New(), signal(t, "volumes"), time.Now()); got["shop/data-0"] != 1 {
		t.Errorf("volume %v", got)
	}
	r.series = []promread.Series{{Labels: map[string]string{}, Values: []promread.Sample{{V: 0.1}}}}
	if got, _ := readNow(context.Background(), r, uuid.New(), signal(t, "unserved"), time.Now()); got[""] != 0.1 {
		t.Errorf("a cluster's value has no object: %v", got)
	}
}

func TestSignals(t *testing.T) {
	set, err := dashboards.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(Signals) != 7 {
		t.Errorf("%d signals", len(Signals))
	}
	seen := map[string]bool{}
	for _, s := range Signals {
		if seen[s.ID] {
			t.Errorf("%s is there twice", s.ID)
		}
		seen[s.ID] = true
		for _, expr := range []string{s.Now, s.Past} {
			if _, err := promread.DefaultLimits().Plan(promread.Query{Endpoint: promread.EPQuery, Expr: expr}, time.Now()); err != nil {
				t.Errorf("%s: %v", s.ID, err)
			}
			if strings.Count(expr, "(") != strings.Count(expr, ")") || strings.ContainsAny(expr, "%$") {
				t.Errorf("%s: %s", s.ID, expr)
			}
		}
		d, ok := set.Get(s.Dashboard)
		if !ok {
			t.Errorf("%s: no dashboard %s", s.ID, s.Dashboard)
			continue
		}
		if _, ok := d.Variable(s.Variable); s.Variable != "" && !ok {
			t.Errorf("%s: %s has no variable %s", s.ID, s.Dashboard, s.Variable)
		}
	}
}

func TestTraefikScraped(t *testing.T) {
	r := &recorder{}
	if ok, err := traefikScraped(context.Background(), r, uuid.New(), time.Now()); ok || err != nil {
		t.Errorf("no answer: %v %v", ok, err)
	}
	r.series = []promread.Series{{Values: []promread.Sample{{V: 2}}}}
	if ok, err := traefikScraped(context.Background(), r, uuid.New(), time.Now()); !ok || err != nil {
		t.Errorf("two pods: %v %v", ok, err)
	}
}

// The numbers of the design's table: a change here is a change there.
func TestFloors(t *testing.T) {
	const gib = 1 << 30
	for _, tc := range []struct {
		signal             string
		usual, under, over float64
	}{
		{"cpu", 0.1, 0.59, 0.6}, {"memory", 0.5 * gib, 1.49 * gib, 1.5 * gib}, {"restarts", 0, 4, 5}, {"requests", 1, 10.9, 11},
		{"errors", 0, 0.019, 0.02}, {"unserved", 0, 0.019, 0.02}, {"volumes", 0, 0, 0.01},
	} {
		s, u := signal(t, tc.signal), flat(tc.usual).Usual()
		if _, ok := s.Rule.Unusual(tc.under, u); ok {
			t.Errorf("%s: %v is under the floor", tc.signal, tc.under)
		}
		if _, ok := s.Rule.Unusual(tc.over, u); !ok {
			t.Errorf("%s: %v is over the floor", tc.signal, tc.over)
		}
	}
}

var update = flag.Bool("update", false, "write testdata/queries.txt")

// The queries, as they were tried on a real Prometheus. After a change, try
// them again with the replay tool, then: go test ./internal/anomaly -run
// TestQueries -update
func TestQueries(t *testing.T) {
	var b strings.Builder
	for _, s := range Signals {
		fmt.Fprintf(&b, "%s now\n%s\n\n%s past\n%s\n\n", s.ID, s.Now, s.ID, s.Past)
	}
	if *update {
		if err := os.WriteFile("testdata/queries.txt", []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/queries.txt")
	if err != nil {
		t.Fatal(err)
	}
	if b.String() != string(want) {
		t.Errorf("the queries changed:\n%s", b.String())
	}
}
