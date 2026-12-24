package anomaly

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/promread"
)

// prom is a Prometheus that knows the value of every object at any time.
type prom struct {
	objects map[string][]string // by signal
	value   func(signal, object string, t time.Time) (float64, bool)
	scraped func(t time.Time) bool    // a Traefik; nil: always
	fail    func(signal string) error // asked before each query
	asked   []string                  // "cpu now", "cpu past", "traefik"
	flight  atomic.Int32
	most    int32
}

func (p *prom) Do(_ context.Context, q promread.Query) (*promread.Answer, error) {
	p.most = max(p.most, p.flight.Add(1))
	defer p.flight.Add(-1)
	res := &promread.Result{}
	if strings.Contains(q.Expr, "traefik_config_reloads_total") {
		p.asked = append(p.asked, "traefik")
		if p.scraped == nil || p.scraped(q.Time) {
			res.Series = []promread.Series{{Values: []promread.Sample{{V: 1}}}}
		}
		return &promread.Answer{Result: res}, nil
	}
	for _, s := range Signals {
		past := q.Endpoint == promread.EPQueryRange
		if past && q.Expr != s.Past || !past && q.Expr != s.Now {
			continue
		}
		p.asked = append(p.asked, s.ID+map[bool]string{true: " past", false: " now"}[past])
		if p.fail != nil {
			if err := p.fail(s.ID); err != nil {
				return nil, err
			}
		}
		if !past {
			q.Start, q.End, q.Step = q.Time, q.Time, time.Second
		}
		for _, o := range p.objects[s.ID] {
			x := promread.Series{Labels: map[string]string{}}
			for i, v := range strings.SplitN(o, "/", max(len(s.Labels), 1)) {
				if len(s.Labels) > 0 {
					x.Labels[s.Labels[i]] = v
				}
			}
			for t := q.Start; !t.After(q.End); t = t.Add(q.Step) {
				if v, ok := p.value(s.ID, o, t); ok {
					x.Values = append(x.Values, promread.Sample{T: float64(t.Unix()), V: v})
				}
			}
			if len(x.Values) > 0 {
				res.Series = append(res.Series, x)
			}
		}
		return &promread.Answer{Result: res}, nil
	}
	return nil, fmt.Errorf("an unknown query: %s", q.Expr)
}

// memory is a Store in memory.
type memStore struct {
	next   int64
	all    []Finding
	states map[string]SignalState
}

func (m *memStore) Live(_ context.Context, cluster uuid.UUID) ([]Finding, error) {
	var out []Finding
	for _, f := range m.all {
		if f.Cluster == cluster && (f.EndedAt == nil || f.EndReason == EndLasted && f.ReleasedAt == nil) {
			out = append(out, f)
		}
	}
	return out, nil
}

func (m *memStore) Save(_ context.Context, _ uuid.UUID, changed []Finding, states []SignalState) error {
	for _, f := range changed {
		if f.ID == 0 {
			m.next++
			f.ID = m.next
			m.all = append(m.all, f)
			continue
		}
		m.all[slices.IndexFunc(m.all, func(x Finding) bool { return x.ID == f.ID })] = f
	}
	if m.states == nil {
		m.states = map[string]SignalState{}
	}
	for _, s := range states {
		m.states[s.Signal] = s
	}
	return nil
}

func (m *memStore) open() (out []Finding) {
	for _, f := range m.all {
		if f.EndedAt == nil {
			out = append(out, f)
		}
	}
	return out
}

var t0 = at("2026-03-10T13:00:00Z")

type lab struct {
	*testing.T
	prom    *prom
	store   *memStore
	checker *Checker
	cluster uuid.UUID
	now     time.Time
}

func newLab(t *testing.T, p *prom) *lab {
	s := &memStore{}
	return &lab{T: t, prom: p, store: s, checker: &Checker{Q: p, Store: s, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, cluster: uuid.New(), now: t0}
}

// check runs n checks, 10 minutes apart, the first at l.now.
func (l *lab) check(n int) {
	l.Helper()
	for range n {
		if _, err := l.checker.Check(context.Background(), l.cluster, l.now); err != nil {
			l.Fatal(err)
		}
		l.now = l.now.Add(10 * time.Minute)
	}
}

// want fails unless the findings are these: "signal object reason", with
// "open" for one without an end.
func (l *lab) want(want ...string) {
	l.Helper()
	got := []string{}
	for _, f := range l.store.all {
		reason := f.EndReason
		if f.EndedAt == nil {
			reason = "open"
		}
		got = append(got, f.Signal+" "+f.Object+" "+reason)
	}
	if !slices.Equal(got, want) {
		l.Fatalf("findings %q, want %q", got, want)
	}
}

// cpuOf is a Prometheus with one namespace, whose CPU is 1 before t0.
func cpuOf(since func(t time.Time) (float64, bool)) *prom {
	return &prom{objects: map[string][]string{"cpu": {"search"}}, value: func(_, _ string, t time.Time) (float64, bool) {
		if t.Before(t0) {
			return 1, true
		}
		return since(t)
	}}
}

func TestOpensAtTheSecondCheck(t *testing.T) {
	l := newLab(t, cpuOf(func(t time.Time) (float64, bool) { return 3 + t.Sub(t0).Hours(), true }))
	l.check(1)
	l.want()
	l.check(1)
	l.want("cpu search open")
	f := l.store.all[0]
	if !f.StartedAt.Equal(t0) || !f.LastSeenAt.Equal(t0.Add(10*time.Minute)) || f.Direction != Above || f.UsualLow != 1 || f.UsualHigh != 1 || f.UsualMedian != 1 ||
		f.Value <= 3 || f.Peak != f.Value || f.Cluster != l.cluster {
		t.Errorf("%+v", f)
	}
	if s := l.store.states["cpu"]; s.State != StateOK || !s.At.Equal(t0.Add(10*time.Minute)) {
		t.Errorf("state %+v", s)
	}
	if s := l.store.states["volumes"]; s.State != StateNoData {
		t.Errorf("volumes %+v", s)
	}
}

func TestAGapClearsAFirstSighting(t *testing.T) {
	p := cpuOf(func(time.Time) (float64, bool) { return 3, true })
	l := newLab(t, p)
	l.check(1)
	p.fail = func(string) error { return &promread.Unavailable{Reason: promread.ReasonBusy} }
	l.check(1)
	p.fail = nil
	l.check(1)
	l.want()
	l.check(1)
	l.want("cpu search open")
	if !l.store.all[0].StartedAt.Equal(t0.Add(20 * time.Minute)) {
		t.Errorf("started %v", l.store.all[0].StartedAt)
	}
}

// Around yesterday's highest point a value would open and close all day, if
// that point also decided when a finding ends.
func TestWaversWithoutFlapping(t *testing.T) {
	p := &prom{objects: map[string][]string{"cpu": {"search"}}, value: func(_, _ string, t time.Time) (float64, bool) {
		switch {
		case t.Before(t0.Add(-25 * time.Hour)):
			return 1, true
		case t.Before(t0):
			return 3, true
		case t.Before(t0.Add(15*time.Minute)) || int(t.Sub(t0)/(10*time.Minute))%2 == 0:
			return 3.1, true
		}
		return 2.9, true
	}}
	l := newLab(t, p)
	l.check(23 * 6)
	l.want("cpu search open")
}

func TestEnds(t *testing.T) {
	hours := func(h float64) time.Time { return t0.Add(time.Duration(h * float64(time.Hour))) }
	t.Run("normal", func(t *testing.T) {
		l := newLab(t, cpuOf(func(t time.Time) (float64, bool) {
			if t.Before(hours(1)) {
				return 3, true
			}
			return 1, true
		}))
		l.check(7)
		l.want("cpu search open")
		l.check(1)
		l.want("cpu search normal")
		if f := l.store.all[0]; f.Value != 3 || !f.EndedAt.Equal(t0.Add(70*time.Minute)) {
			t.Errorf("%+v", f)
		}
	})
	t.Run("one check back is not the end", func(t *testing.T) {
		l := newLab(t, cpuOf(func(t time.Time) (float64, bool) {
			if t.Equal(hours(1)) || t.Equal(hours(2)) {
				return 1, true
			}
			return 3, true
		}))
		l.check(18)
		l.want("cpu search open")
	})
	t.Run("gone", func(t *testing.T) {
		p := cpuOf(func(t time.Time) (float64, bool) { return 3, t.Before(hours(1)) })
		p.objects["cpu"] = []string{"search", "steady"}
		value := p.value
		p.value = func(s, o string, t time.Time) (float64, bool) {
			if o == "steady" {
				return 1, true
			}
			return value(s, o, t)
		}
		l := newLab(t, p)
		l.check(7)
		l.want("cpu search open")
		l.check(1)
		l.want("cpu search gone")
	})
	t.Run("a day", func(t *testing.T) {
		l := newLab(t, cpuOf(func(t time.Time) (float64, bool) {
			switch {
			case t.Before(hours(40)):
				return 3, true
			case t.Before(hours(41)):
				return 1, true
			}
			return 9, true
		}))
		l.check(24 * 6)
		l.want("cpu search open")
		l.check(1)
		l.want("cpu search lasted_a_day")
		l.check(15 * 6)
		l.want("cpu search lasted_a_day") // it goes on, and is known
		l.check(13)                       // an hour as usual, then further off than ever
		l.want("cpu search lasted_a_day", "cpu search open")
	})
}

func TestAServiceThatVanishes(t *testing.T) {
	l := newLab(t, &prom{objects: map[string][]string{"requests": {"shop@k", "steady@k"}}, value: func(_, o string, t time.Time) (float64, bool) {
		return 40, o == "steady@k" || t.Before(t0)
	}})
	l.check(2)
	l.want("requests shop@k open")
	if f := l.store.all[0]; f.Direction != Below || f.Value != 0 || f.Peak != 0 || f.UsualMedian != 40 {
		t.Errorf("%+v", f)
	}
	l.check(9 * 24 * 6)
	l.want("requests shop@k lasted_a_day")
	if live, _ := l.store.Live(context.Background(), l.cluster); len(live) != 0 {
		t.Errorf("still held back after 9 days: %+v", live)
	}
}

// Everything that stops at once is a Prometheus or a Traefik that is not
// scraped: nothing is known, and a finding is not called gone.
func TestNotScraped(t *testing.T) {
	stops := t0.Add(time.Hour)
	p := &prom{objects: map[string][]string{"requests": {"a@k", "b@k"}, "cpu": {"search"}}, scraped: func(t time.Time) bool { return t.Before(stops) },
		value: func(s, _ string, t time.Time) (float64, bool) {
			if s == "cpu" && !t.Before(t0) {
				return 3, t.Before(stops)
			}
			return 1 + 39*float64(len(s)/8), t.Before(stops)
		}}
	l := newLab(t, p)
	l.check(12)
	l.want("cpu search open")
	if f := l.store.all[0]; !f.LastSeenAt.Equal(stops.Add(-10 * time.Minute)) {
		t.Errorf("last seen %v", f.LastSeenAt)
	}
	if s := l.store.states["requests"]; s.State != StateNoData {
		t.Errorf("requests %+v", s)
	}
}

func TestANewNamespaceIsLearning(t *testing.T) {
	p := &prom{objects: map[string][]string{"restarts": {"new"}}, value: func(_, o string, t time.Time) (float64, bool) {
		if o == "old" {
			return 0, true
		}
		return map[bool]float64{true: 0, false: 60}[t.Before(t0)], !t.Before(t0.Add(-3 * 24 * time.Hour).Add(-2 * time.Hour))
	}}
	l := newLab(t, p)
	l.check(3)
	l.want()
	if s := l.store.states["restarts"]; s.State != StateLearning {
		t.Errorf("%+v", s)
	}
	p.objects["restarts"] = []string{"new", "old"}
	l.now = t0.Add(time.Hour)
	l.check(3)
	l.want()
	if s := l.store.states["restarts"]; s.State != StateOK {
		t.Errorf("another namespace is known: %+v", s)
	}
}

func TestATimeoutEndsTheCheck(t *testing.T) {
	p := cpuOf(func(time.Time) (float64, bool) { return 3, true })
	p.fail = func(s string) error {
		if s == "memory" {
			return promread.ErrTimeout
		}
		return nil
	}
	l := newLab(t, p)
	l.check(1)
	if last := p.asked[len(p.asked)-1]; last != "memory past" {
		t.Errorf("asked %q after the timeout", last)
	}
	if _, ok := l.store.states["restarts"]; ok {
		t.Error("a signal that was not reached has a state")
	}
	p.asked = nil
	l.check(1)
	if !slices.Contains(p.asked, "volumes now") || p.asked[len(p.asked)-1] != "memory past" {
		t.Errorf("the others come first: %q", p.asked)
	}
	l.check(1)
	if s := l.store.states["memory"]; s.State != StateNotChecked || s.Reason != ReasonTimeout {
		t.Errorf("after three timeouts %+v", s)
	}
	p.asked = nil
	l.check(5*6 + 5)
	if slices.Contains(p.asked, "memory past") {
		t.Error("asked again within 6 hours")
	}
	l.check(2)
	if !slices.Contains(p.asked, "memory past") {
		t.Error("not asked again after 6 hours")
	}
	if p.most != 1 {
		t.Errorf("%d queries at once", p.most)
	}
	l.want("cpu search open")
}

func TestRefusedAndFailedQueries(t *testing.T) {
	p := cpuOf(func(time.Time) (float64, bool) { return 3, true })
	p.fail = func(s string) error {
		switch s {
		case "memory":
			return &promread.Refusal{Limit: promread.LimitSeries, Max: 500, Got: 501}
		case "requests":
			return &promread.PromError{Type: "execution", Message: "x"}
		}
		return nil
	}
	l := newLab(t, p)
	l.check(6)
	l.want("cpu search open")
	if s := l.store.states["memory"]; s.State != StateNotChecked || s.Reason != ReasonSeries {
		t.Errorf("memory %+v", s)
	}
	if s := l.store.states["requests"]; s.State != StateNotChecked || s.Reason != ReasonQuery {
		t.Errorf("requests %+v", s)
	}
	n := 0
	for _, a := range p.asked {
		if a == "memory past" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("a refused query was asked %d times in an hour", n)
	}
	l.check(1)
	if p.asked[len(p.asked)-1] == "" || slices.Index(p.asked[len(p.asked)-60:], "memory past") < 0 {
		t.Error("not asked again in the next hour")
	}
}

func TestAtMost50(t *testing.T) {
	p := &prom{objects: map[string][]string{}, value: func(_, o string, t time.Time) (float64, bool) {
		if t.Before(t0) {
			return 1, true
		}
		var n float64
		_, _ = fmt.Sscanf(o, "ns%f", &n)
		if o == "worst" {
			return 1000, !t.Before(t0.Add(time.Hour))
		}
		return 3 + n, true
	}}
	for i := range 60 {
		p.objects["cpu"] = append(p.objects["cpu"], fmt.Sprintf("ns%d", i))
	}
	l := newLab(t, p)
	l.check(2)
	if n := len(l.store.open()); n != MaxOpen || l.store.states["cpu"].LeftOut != 10 {
		t.Fatalf("%d open, %+v", n, l.store.states["cpu"])
	}
	for _, f := range l.store.all {
		if f.Value < 13 {
			t.Errorf("%s with %v is there, and one further off is not", f.Object, f.Value)
		}
	}
	p.objects["cpu"] = append(p.objects["cpu"], "worst")
	l.check(8)
	if n := len(l.store.open()); n != MaxOpen || len(l.store.all) != MaxOpen || l.store.states["cpu"].LeftOut != 11 {
		t.Errorf("%d open of %d, %+v", n, len(l.store.all), l.store.states["cpu"])
	}
}

func TestQueriesPerHour(t *testing.T) {
	p := cpuOf(func(time.Time) (float64, bool) { return 1, true })
	l := newLab(t, p)
	l.check(6)
	past := 0
	for _, a := range p.asked {
		if strings.HasSuffix(a, " past") {
			past++
		}
	}
	if past != 49 || len(p.asked)-past != 48 {
		t.Errorf("%d for the past and %d for now", past, len(p.asked)-past)
	}
}

func TestANewCheckerContinues(t *testing.T) {
	l := newLab(t, cpuOf(func(time.Time) (float64, bool) { return 3, true }))
	l.check(2)
	l.checker = &Checker{Q: l.prom, Store: l.store, Log: l.checker.Log}
	l.check(3)
	l.want("cpu search open")
	if f := l.store.all[0]; !f.StartedAt.Equal(t0) || !f.LastSeenAt.Equal(t0.Add(40*time.Minute)) {
		t.Errorf("%+v", f)
	}
}

// What a check says about whether the cluster answered decides when it is
// due again.
func TestAnswered(t *testing.T) {
	p := cpuOf(func(time.Time) (float64, bool) { return 1, true })
	l := newLab(t, p)
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{{"answers", nil, true}, {"not there", &promread.Unavailable{Reason: promread.ProblemAgentOffline}, false}, {"times out", promread.ErrTimeout, true}} {
		p.fail = func(string) error { return tc.err }
		got, err := l.checker.Check(context.Background(), l.cluster, l.now)
		if got != tc.want || err != nil {
			t.Errorf("%s: %v %v", tc.name, got, err)
		}
	}
	p.fail = func(string) error { return context.DeadlineExceeded }
	if _, err := l.checker.Check(context.Background(), l.cluster, l.now); err != nil {
		t.Errorf("the check's own deadline is not an error: %v", err)
	}
	l.checker.Forget(map[uuid.UUID]bool{})
	if len(l.checker.clusters) != 0 {
		t.Error("a cluster that is gone is still held")
	}
}

// Only a finding that ends at this check makes room for another: one that
// lasted a day, and is released now, left its place long ago.
func TestAReleasedFindingMakesNoRoom(t *testing.T) {
	now, before := t0, t0.Add(-time.Hour)
	var live []Finding
	for i := range MaxOpen {
		live = append(live, Finding{ID: int64(i + 1), Signal: "cpu"})
	}
	released := Finding{ID: 99, Signal: "cpu", LastSeenAt: before, EndedAt: &before, EndReason: EndLasted, ReleasedAt: &now}
	ended := live[0]
	ended.LastSeenAt, ended.EndedAt, ended.EndReason = now, &now, EndNormal
	states := []SignalState{{Signal: "cpu"}}
	more := []candidate{{f: Finding{Signal: "cpu", Object: "a"}, rank: 1}, {f: Finding{Signal: "cpu", Object: "b"}, rank: 2}}
	if got := admit(more, append(live, released), []Finding{released}, states, now); len(got) != 0 || states[0].LeftOut != 2 {
		t.Errorf("a released one made room for %v", got)
	}
	states[0].LeftOut = 0
	if got := admit(more, live, []Finding{ended}, states, now); len(got) != 1 || got[0].Object != "b" || states[0].LeftOut != 1 {
		t.Errorf("one that ended made room for %v", got)
	}
}

// strictStore refuses an expired context, as a database does.
type strictStore struct{ *memStore }

func (s strictStore) Save(ctx context.Context, c uuid.UUID, f []Finding, st []SignalState) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return s.memStore.Save(ctx, c, f, st)
}

// The check's own deadline ends the reading, not the keeping of what was
// found before it.
func TestWhatWasFoundIsKeptAtTheDeadline(t *testing.T) {
	p := cpuOf(func(time.Time) (float64, bool) { return 3, true })
	l := newLab(t, p)
	l.checker.Store = strictStore{l.store}
	for range 2 {
		ctx, cancel := context.WithCancelCause(context.Background())
		p.fail = func(s string) error {
			if s == "volumes" {
				cancel(context.DeadlineExceeded)
				return context.DeadlineExceeded
			}
			return nil
		}
		if answered, err := l.checker.Check(ctx, l.cluster, l.now); err != nil || !answered {
			t.Fatalf("%v %v", answered, err)
		}
		l.now = l.now.Add(CheckEvery)
	}
	l.want("cpu search open")
}

// One query that can never be read must not keep the others from their
// turn, whatever its error is.
func TestAFailingSignalGoesLast(t *testing.T) {
	for name, fail := range map[string]error{
		"unavailable": &promread.Unavailable{Reason: promread.ReasonUnreachable}, "deadline": context.DeadlineExceeded,
		"timeout": promread.ErrTimeout,
	} {
		t.Run(name, func(t *testing.T) {
			p := cpuOf(func(time.Time) (float64, bool) { return 1, true })
			p.fail = func(s string) error {
				if s == "cpu" {
					return fail
				}
				return nil
			}
			l := newLab(t, p)
			l.check(2)
			for _, s := range Signals[1:] {
				if _, ok := l.store.states[s.ID]; !ok {
					t.Errorf("%s was never reached", s.ID)
				}
			}
		})
	}
	// A signal that fails while the others answer is paused, and says why.
	p := cpuOf(func(time.Time) (float64, bool) { return 1, true })
	p.fail = func(s string) error {
		if s == "memory" {
			return &promread.Unavailable{Reason: promread.ReasonUnreachable}
		}
		return nil
	}
	l := newLab(t, p)
	l.check(3)
	if s := l.store.states["memory"]; s.State != StateNotChecked || s.Reason != ReasonUnavailable {
		t.Errorf("%+v", s)
	}
}

// A Prometheus that is down for hours is not the signals' fault: they are
// checked as soon as it is back.
func TestAnOutagePausesNothing(t *testing.T) {
	for _, down := range []error{promread.ErrTimeout, &promread.Unavailable{Reason: promread.ProblemAgentOffline}} {
		p := cpuOf(func(time.Time) (float64, bool) { return 3, true })
		p.fail = func(string) error { return down }
		l := newLab(t, p)
		l.check(6 * 6)
		p.fail = nil
		l.check(2)
		l.want("cpu search open")
	}
}

// Two checks in a row are 10 minutes apart: what was seen before a pause of
// the checks says nothing about now.
func TestAPauseStartsTheCountAgain(t *testing.T) {
	l := newLab(t, cpuOf(func(t time.Time) (float64, bool) {
		if t.Equal(t0) || !t.Before(t0.Add(6*time.Hour)) {
			return 3, true
		}
		return 1, true
	}))
	l.check(1)
	l.now = t0.Add(6 * time.Hour)
	l.check(1)
	l.want()
	l.check(1)
	l.want("cpu search open")
	if !l.store.all[0].StartedAt.Equal(t0.Add(6 * time.Hour)) {
		t.Errorf("started %v", l.store.all[0].StartedAt)
	}
}

func TestSpikesApartDoNotOpen(t *testing.T) {
	l := newLab(t, cpuOf(func(t time.Time) (float64, bool) {
		return map[bool]float64{true: 3, false: 1}[int(t.Sub(t0)/CheckEvery)%2 == 0], true
	}))
	l.check(12)
	l.want()
}

func TestAChangeOfSideStartsAgain(t *testing.T) {
	l := newLab(t, &prom{objects: map[string][]string{"requests": {"shop@k"}}, value: func(_, _ string, t time.Time) (float64, bool) {
		switch {
		case t.Before(t0):
			return 40, true
		case t.Equal(t0):
			return 100, true
		}
		return 0, true
	}})
	l.check(2)
	l.want()
	l.check(1)
	l.want("requests shop@k open")
	if f := l.store.all[0]; f.Direction != Below || !f.StartedAt.Equal(t0.Add(CheckEvery)) {
		t.Errorf("%+v", f)
	}
}

// A service that vanished two days ago had no requests since: that is not
// new, though its own series ends there.
func TestThePastOfAVanishedServiceIsZero(t *testing.T) {
	l := newLab(t, &prom{objects: map[string][]string{"requests": {"shop@k", "steady@k"}}, value: func(_, o string, t time.Time) (float64, bool) {
		return 40, o == "steady@k" || t.Before(t0.Add(-48*time.Hour))
	}})
	l.check(3)
	l.want()
}

// Which day is yesterday matters: before a service's first point its past
// is not known, after its last one it is 0.
func TestTheOrderOfTheDays(t *testing.T) {
	for _, tc := range []struct {
		name string
		has  func(time.Time) bool
		want Usual
	}{
		{"new", func(t time.Time) bool { return !t.Before(t0.Add(-5*24*time.Hour - 2*time.Hour)) }, Usual{Low: 40, High: 40, Median: 40, Min: 40, Max: 40, Days: 5}},
		{"gone", func(t time.Time) bool { return t.Before(t0.Add(-5*24*time.Hour + 3*time.Hour)) }, Usual{High: 40, Max: 40, Days: 7}},
	} {
		l := newLab(t, &prom{objects: map[string][]string{"requests": {"x@k", "steady@k"}}, value: func(_, o string, t time.Time) (float64, bool) {
			return 40, o == "steady@k" || tc.has(t)
		}})
		l.check(1)
		if u := l.checker.clusters[l.cluster].past["requests"].usual["x@k"]; u != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, u, tc.want)
		}
	}
}
