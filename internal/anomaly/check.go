package anomaly

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/promread"
)

const (
	// CheckEvery is the time between two checks of a cluster.
	CheckEvery = 10 * time.Minute
	// LastingChecks in a row open a finding, and end one.
	LastingChecks = 2
	// ListedFor: after it a finding leaves the list. By then the value is
	// the new usual, or known.
	ListedFor = 24 * time.Hour
	// MaxOpen findings of a cluster are open at once.
	MaxOpen = 50
	// A signal whose query ended PauseAfter checks in a row, in which others
	// were answered, is not asked again for PauseFor.
	PauseAfter = 3
	PauseFor   = 6 * time.Hour
	// inARow: a signal not answered for longer starts its counts again.
	inARow = 3 * CheckEvery
	// saveTimeout bounds the write at the end of a check, which the check's
	// own deadline must not stop.
	saveTimeout = 10 * time.Second
)

// Why a finding ended.
const (
	EndNormal   = "normal"       // no longer far off
	EndGone     = "gone"         // the object is not there any more
	EndLasted   = "lasted_a_day" // it may go on
	EndNotKnown = "not_known"    // its signal was not answered for an hour
)

// What the last check of a signal could say.
const (
	StateOK         = "ok"
	StateLearning   = "learning"
	StateNoData     = "no_data"
	StateNotChecked = "not_checked"
)

// Why a signal was not checked.
const (
	ReasonSeries  = "series"  // the guard refused the query: more objects than metrics.dashboardMaxSeries, mostly
	ReasonTimeout = "timeout" // PauseAfter timeouts in a row
	ReasonQuery   = "query"   // Prometheus refused the query
	// ReasonUnavailable: PauseAfter times in a row its query could not be
	// read, while others were.
	ReasonUnavailable = "unavailable"
)

// Finding is a value that was unusual, from the first check that saw it.
type Finding struct {
	ID         int64 // 0: not stored yet
	Cluster    uuid.UUID
	Signal     string
	Object     string
	Direction  Direction
	StartedAt  time.Time
	LastSeenAt time.Time  // the last check that knew its signal
	EndedAt    *time.Time // nil: open
	EndReason  string
	// ReleasedAt: one that lasted a day does not open again before it.
	ReleasedAt *time.Time
	Value      float64 // the last one that was unusual
	Peak       float64 // the furthest one
	// The usual when it started.
	UsualLow, UsualHigh, UsualMedian float64
}

// SignalState is what the last check of a signal could say.
type SignalState struct {
	Signal  string
	State   string
	Reason  string // of StateNotChecked
	At      time.Time
	LeftOut int // unusual objects over MaxOpen
}

// Store keeps the findings.
type Store interface {
	// Live returns the cluster's open findings, and those that lasted a day
	// and are not released.
	Live(ctx context.Context, cluster uuid.UUID) ([]Finding, error)
	// Save writes new and changed findings, and the states of the signals
	// that were reached, at once.
	Save(ctx context.Context, cluster uuid.UUID, changed []Finding, states []SignalState) error
}

// Checker checks clusters, each by one caller at a time. It holds what the
// checks of an hour share, in memory only: another Checker starts without
// it and goes on from the Store.
type Checker struct {
	Q     Querier
	Store Store
	Log   *slog.Logger

	mu       sync.Mutex
	clusters map[uuid.UUID]*clusterState
}

type clusterState struct {
	order  []Signal // the next to read first; one that timed out goes last
	hour   time.Time
	past   map[string]*hourPast // by signal, of hour
	tracks map[string]map[string]*track
	last   map[string]time.Time // when a signal was last answered
	// failures in a row, and until when and why a signal is not asked.
	failures map[string]int
	paused   map[string]pause
}

type pause struct {
	until  time.Time
	reason string
}

// hourPast is a signal's past at the hour, read a day at a time.
type hourPast struct {
	read    int             // days read
	days    map[string]Past // until all are read
	usual   map[string]Usual
	refused string // a Reason*: not asked again within the hour
}

// track counts what checks in a row saw of an object.
type track struct {
	first      *Finding // seen once, not stored
	back, gone int
}

func (c *Checker) state(cluster uuid.UUID) *clusterState {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clusters == nil {
		c.clusters = map[uuid.UUID]*clusterState{}
	}
	st := c.clusters[cluster]
	if st == nil {
		st = &clusterState{order: slices.Clone(Signals), tracks: map[string]map[string]*track{}, last: map[string]time.Time{},
			failures: map[string]int{}, paused: map[string]pause{}}
		for _, s := range Signals {
			st.tracks[s.ID] = map[string]*track{}
		}
		c.clusters[cluster] = st
	}
	return st
}

// Forget drops what is held of clusters that are not in keep.
func (c *Checker) Forget(keep map[uuid.UUID]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id := range c.clusters {
		if !keep[id] {
			delete(c.clusters, id)
		}
	}
}

// candidate is a finding that would open.
type candidate struct {
	f    Finding
	rank float64
}

// Check checks a cluster as of t: each signal now against its past, one
// query at a time. The first query that is not answered ends it: three
// timeouts in a minute would stop the cluster's queries for everyone. Its
// signal goes last, so that the next check reaches the others. It returns
// false when the cluster could not be read at all.
func (c *Checker) Check(ctx context.Context, cluster uuid.UUID, t time.Time) (bool, error) {
	st := c.state(cluster)
	if hour := t.UTC().Truncate(time.Hour); !hour.Equal(st.hour) {
		st.hour, st.past = hour, map[string]*hourPast{}
	}
	live, err := c.Store.Live(ctx, cluster)
	if err != nil {
		return false, err
	}
	var (
		changed    []Finding
		candidates []candidate
		states     []SignalState
		answered   bool
		read       int
		stop       error
	)
	reached := map[string]bool{}
	for _, s := range slices.Clone(st.order) {
		state := SignalState{Signal: s.ID, State: StateOK, At: t}
		if p := st.paused[s.ID]; t.Before(p.until) {
			state.State, state.Reason = StateNotChecked, p.reason
			states = append(states, state)
			continue
		}
		seen, known, err := c.read(ctx, st, cluster, s, t)
		if err != nil {
			if reason := st.refusedBy(s, err); reason != "" {
				state.State, state.Reason = StateNotChecked, reason
				states, answered = append(states, state), true
				continue
			}
			stop = err
			answered = answered || errors.Is(err, promread.ErrTimeout) || errors.Is(err, context.DeadlineExceeded)
			if reason := st.failed(s, err, read > 0, t); reason != "" {
				state.State, state.Reason = StateNotChecked, reason
				states = append(states, state)
			}
			break
		}
		answered, st.failures[s.ID] = true, 0
		read++
		usual := st.past[s.ID].usual
		state.State = stateOf(seen, usual, known)
		states = append(states, state)
		if !known {
			continue
		}
		reached[s.ID] = true
		ch, ca := st.step(s, cluster, t, seen, usual, live)
		changed, candidates = append(changed, ch...), append(candidates, ca...)
	}
	// When in doubt, silent: what was seen once and not looked at now starts
	// again.
	for id, tracks := range st.tracks {
		if !reached[id] {
			for _, tr := range tracks {
				tr.first = nil
			}
		}
	}
	opened := admit(candidates, live, changed, states, t)
	if len(changed)+len(opened)+len(states) > 0 {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
		defer cancel()
		if err := c.Store.Save(sctx, cluster, append(changed, opened...), states); err != nil {
			return answered, err
		}
	}
	if _, unavailable := promread.AsUnavailable(stop); stop == nil || unavailable || errors.Is(stop, promread.ErrTimeout) ||
		errors.Is(stop, context.DeadlineExceeded) {
		if stop != nil && c.Log != nil {
			c.Log.Debug("anomaly check ended early", "cluster_id", cluster, "err", stop)
		}
		return answered, nil
	}
	return answered, stop
}

// read reads the signal's past, as far as it is not read yet for the hour,
// and its values at t. known is false when nothing answers for the signal:
// its metric is not there, or not scraped now.
func (c *Checker) read(ctx context.Context, st *clusterState, cluster uuid.UUID, s Signal, t time.Time) (seen map[string]float64, known bool, err error) {
	p := st.past[s.ID]
	if p == nil {
		p = &hourPast{days: map[string]Past{}}
		st.past[s.ID] = p
	}
	if p.refused != "" {
		return nil, false, errRefused{p.refused}
	}
	for p.read < Days {
		day, err := readDay(ctx, c.Q, cluster, s, st.hour, p.read+1)
		if err != nil {
			return nil, false, err
		}
		for o, points := range day {
			past, ok := p.days[o]
			if !ok {
				past = NoPast()
			}
			past[p.read] = points
			p.days[o] = past
		}
		p.read++
	}
	if p.usual == nil {
		if s.Vanishes {
			FillZeros(p.days)
		}
		p.usual = make(map[string]Usual, len(p.days))
		for o, past := range p.days {
			p.usual[o] = past.Usual()
		}
		p.days = nil
	}
	if seen, err = readNow(ctx, c.Q, cluster, s, t); err != nil {
		return nil, false, err
	}
	if !s.Vanishes {
		return seen, len(seen) > 0, nil
	}
	scraped, err := traefikScraped(ctx, c.Q, cluster, t)
	if err != nil {
		return nil, false, err
	}
	if scraped {
		for o := range p.usual {
			if _, ok := seen[o]; !ok {
				seen[o] = 0
			}
		}
	}
	return seen, scraped && len(seen) > 0, nil
}

// errRefused repeats, within the hour, why a signal cannot be asked.
type errRefused struct{ reason string }

func (e errRefused) Error() string { return "not asked again this hour: " + e.reason }

// refusedBy returns the Reason* of a query that asking again would not
// change, and remembers it for the hour.
func (st *clusterState) refusedBy(s Signal, err error) string {
	var again errRefused
	var prom *promread.PromError
	switch _, refused := promread.AsRefusal(err); {
	case errors.As(err, &again):
		return again.reason
	case refused:
		st.past[s.ID].refused = ReasonSeries
	case errors.As(err, &prom):
		st.past[s.ID].refused = ReasonQuery
	}
	return st.past[s.ID].refused
}

// failed puts a signal whose query was not answered last, and returns why
// it is paused from now on, if it is. Only a check in which others were
// answered counts: a Prometheus that is down is not the signal's fault. Nor
// is the check's own deadline.
func (st *clusterState) failed(s Signal, err error, othersAnswered bool, t time.Time) string {
	st.order = append(slices.DeleteFunc(st.order, func(x Signal) bool { return x.ID == s.ID }), s)
	if !othersAnswered || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ""
	}
	if st.failures[s.ID]++; st.failures[s.ID] < PauseAfter {
		return ""
	}
	p := pause{until: t.Add(PauseFor), reason: ReasonUnavailable}
	if errors.Is(err, promread.ErrTimeout) {
		p.reason = ReasonTimeout
	}
	st.failures[s.ID], st.paused[s.ID] = 0, p
	return p.reason
}

func stateOf(seen map[string]float64, usual map[string]Usual, known bool) string {
	if !known {
		return StateNoData
	}
	for o := range seen {
		if usual[o].Days >= MinDays {
			return StateOK
		}
	}
	return StateLearning
}

// step moves every object of a signal that was answered: the findings it
// changes, and those that would open.
func (st *clusterState) step(s Signal, cluster uuid.UUID, t time.Time, seen map[string]float64, usual map[string]Usual, live []Finding) (changed []Finding, open []candidate) {
	if t.Sub(st.last[s.ID]) > inARow {
		clear(st.tracks[s.ID])
	}
	st.last[s.ID] = t
	tracks := st.tracks[s.ID]
	held := map[string]bool{}
	for _, f := range live {
		if f.Signal != s.ID {
			continue
		}
		held[f.Object] = true
		tr := tracks[f.Object]
		if tr == nil {
			tr = &track{}
			tracks[f.Object] = tr
		}
		tr.first = nil
		v, present := seen[f.Object]
		if tr.move(s.Rule, &f, present, v, usual[f.Object], t) {
			changed = append(changed, f)
		}
	}
	for o, tr := range tracks {
		if _, present := seen[o]; !present && !held[o] {
			delete(tracks, o)
		} else if !held[o] {
			tr.back, tr.gone = 0, 0
		}
	}
	for o, v := range seen {
		if held[o] {
			continue
		}
		u := usual[o]
		dir, unusual := s.Rule.Unusual(v, u)
		if !unusual {
			delete(tracks, o)
			continue
		}
		tr := tracks[o]
		if tr == nil || tr.first == nil || tr.first.Direction != dir {
			tracks[o] = &track{first: &Finding{Cluster: cluster, Signal: s.ID, Object: o, Direction: dir, StartedAt: t, LastSeenAt: t,
				Value: v, Peak: v, UsualLow: u.Low, UsualHigh: u.High, UsualMedian: u.Median}}
			continue
		}
		tr.first.see(v, t)
		open = append(open, candidate{f: *tr.first, rank: s.Rule.Rank(v, u)})
	}
	return changed, open
}

func (f *Finding) see(v float64, t time.Time) {
	f.Value, f.LastSeenAt = v, t
	if f.Direction == Below {
		f.Peak = min(f.Peak, v)
	} else {
		f.Peak = max(f.Peak, v)
	}
}

// move takes one check of a stored finding's object, and says whether the
// finding changed.
func (tr *track) move(r Rule, f *Finding, present bool, v float64, u Usual, t time.Time) bool {
	judged := present && u.Days >= MinDays
	far := judged && r.Far(v, u, f.Direction)
	switch {
	case !present:
		tr.gone++
	case judged && !far:
		tr.back, tr.gone = tr.back+1, 0
	case far:
		tr.back, tr.gone = 0, 0
	default:
		tr.gone = 0
	}
	over := tr.back >= LastingChecks || tr.gone >= LastingChecks
	if f.EndedAt != nil { // it lasted a day
		if over {
			f.ReleasedAt = &t
		}
		return over
	}
	f.LastSeenAt = t
	if far {
		f.see(v, t)
	}
	switch {
	case tr.back >= LastingChecks:
		f.EndedAt, f.EndReason = &t, EndNormal
	case tr.gone >= LastingChecks:
		f.EndedAt, f.EndReason = &t, EndGone
	case t.Sub(f.StartedAt) >= ListedFor:
		f.EndedAt, f.EndReason = &t, EndLasted
		tr.back, tr.gone = 0, 0
	}
	return true
}

// admit returns the candidates that open: the furthest over their floor
// first, up to MaxOpen with those that are open already. It counts the rest
// in their signal's state.
func admit(candidates []candidate, live, changed []Finding, states []SignalState, t time.Time) []Finding {
	room := MaxOpen
	for _, f := range live {
		if f.EndedAt == nil {
			room--
		}
	}
	for _, f := range changed {
		if f.EndedAt != nil && f.EndedAt.Equal(t) { // ended by this check
			room++
		}
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		switch {
		case a.rank > b.rank:
			return -1
		case a.rank < b.rank:
			return 1
		}
		return strings.Compare(a.f.Signal+"\x00"+a.f.Object, b.f.Signal+"\x00"+b.f.Object)
	})
	var out []Finding
	for _, c := range candidates {
		if room > 0 {
			out = append(out, c.f)
			room--
			continue
		}
		for i := range states {
			if states[i].Signal == c.f.Signal {
				states[i].LeftOut++
			}
		}
	}
	return out
}
