package promread

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/sync/semaphore"
)

// Isolation per cluster (SPEC §23.4): nothing of one cluster waits behind
// another's. Each cluster has its own tunnel, its own slots and its own
// share of the decoding budget.
const (
	// PerCluster is how many queries run at once on one cluster: the
	// tunnel's HTTP/2 streams.
	PerCluster = 8
	// PerPrincipal is how many of them one person or display may hold.
	PerPrincipal = 4
	// SlotWait is how long a query waits for a slot before 503.
	SlotWait = 2 * time.Second
	// Timeouts within TimeoutWindow stop a cluster's queries for FailFast.
	// Explore's timeouts are counted per person and stop only that
	// person's Explore queries on the cluster: a free query that times out
	// says that it is heavy, not that Prometheus is down.
	Timeouts      = 3
	TimeoutWindow = time.Minute
	FailFast      = 30 * time.Second
	// DecodeBudget is what answers being decoded may hold server-wide; one
	// cluster at most a quarter of it.
	DecodeBudget = 128 << 20
	// AgentSlack is how much more than metrics.maxResponseBytes the agent
	// lets through, so that the server's decoder refuses an answer over the
	// cap with its reason before the agent resets the stream.
	AgentSlack = 64 << 10
)

// Unavailable: a cluster cannot be read now (503; with Retry-After when it
// is a moment, busy or not answering, rather than a state).
type Unavailable struct {
	// Reason: a Problem* of the cluster's instance, or one of
	// ReasonBusy, ReasonNotAnswering, ReasonTunnel, ReasonRefused.
	Reason     string
	RetryAfter time.Duration
}

func (u *Unavailable) Error() string { return "Prometheus unavailable: " + u.Reason }

// Reasons of Unavailable besides the instance problems.
const (
	ReasonBusy         = "busy"
	ReasonNotAnswering = "not_answering"
	ReasonTunnel       = "tunnel_failed"
	ReasonRefused      = "refused_by_agent"
	ReasonUnreachable  = "prometheus_unreachable"
	// ReasonExploreStopped: the caller's own Explore timed out three times
	// in a minute on this cluster; others still read it.
	ReasonExploreStopped = "explore_stopped"
)

// AsUnavailable returns the Unavailable in err, if any.
func AsUnavailable(err error) (*Unavailable, bool) {
	var u *Unavailable
	return u, errors.As(err, &u)
}

// budget is a byte budget taken without waiting.
type budget struct {
	mu   sync.Mutex
	used int64
	max  int64
}

func (b *budget) take(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.max {
		return false
	}
	b.used += n
	return true
}

func (b *budget) give(n int64) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
}

// gate is one cluster's slots, fail-fast state, budget share and tunnel.
type gate struct {
	slots chan struct{}

	mu        sync.Mutex
	principal map[string]chan struct{}
	timeouts  []time.Time
	openUntil time.Time
	// explore is each Explore user's own count, apart from the cluster's.
	explore map[string]*failCount

	budget budget

	// samples is what the cluster's running Explore queries make its
	// Prometheus hold, by their estimates.
	samples *semaphore.Weighted
	// counts is held by the count that runs before an Explore query.
	counts *semaphore.Weighted

	connMu sync.Mutex
	conn   *tunnelConn
}

func newGate() *gate {
	return &gate{slots: make(chan struct{}, PerCluster), principal: map[string]chan struct{}{},
		explore: map[string]*failCount{}, budget: budget{max: DecodeBudget / 4}, counts: semaphore.NewWeighted(1)}
}

func (g *gate) principalSlots(p string) chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	c, ok := g.principal[p]
	if !ok {
		c = make(chan struct{}, PerPrincipal)
		g.principal[p] = c
	}
	return c
}

// acquire takes one of the principal's slots and one of the cluster's,
// waiting at most wait.
func (g *gate) acquire(ctx context.Context, principal string, wait time.Duration) (func(), error) {
	t := time.NewTimer(wait)
	defer t.Stop()
	busy := &Unavailable{Reason: ReasonBusy, RetryAfter: 2 * time.Second}
	ps := g.principalSlots(principal)
	select {
	case ps <- struct{}{}:
	case <-t.C:
		return nil, busy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case g.slots <- struct{}{}:
	case <-t.C:
		<-ps
		return nil, busy
	case <-ctx.Done():
		<-ps
		return nil, ctx.Err()
	}
	return func() { <-g.slots; <-ps }, nil
}

// takeSamples waits at most wait until n more samples fit in the cluster's
// max: one query may take all of it, and then others wait for its end.
func (g *gate) takeSamples(ctx context.Context, n, limit int64, wait time.Duration) (func(), error) {
	if n <= 0 {
		return func() {}, nil
	}
	g.mu.Lock()
	if g.samples == nil {
		g.samples = semaphore.NewWeighted(limit)
	}
	s := g.samples
	g.mu.Unlock()
	return waitFor(ctx, s, n, wait)
}

// waitFor takes n of s, waiting at most wait.
func waitFor(ctx context.Context, s *semaphore.Weighted, n int64, wait time.Duration) (func(), error) {
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if err := s.Acquire(wctx, n); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &Unavailable{Reason: ReasonBusy, RetryAfter: 2 * time.Second}
	}
	return func() { s.Release(n) }, nil
}

// failCount is a count of timeouts and the fail-fast it opens.
type failCount struct {
	timeouts  []time.Time
	openUntil time.Time
}

// add records a timeout; the third within TimeoutWindow opens FailFast.
func (f *failCount) add(now time.Time) {
	keep := f.timeouts[:0]
	for _, t := range f.timeouts {
		if now.Sub(t) < TimeoutWindow {
			keep = append(keep, t)
		}
	}
	f.timeouts = append(keep, now)
	if len(f.timeouts) >= Timeouts {
		f.openUntil = now.Add(FailFast)
		f.timeouts = nil
	}
}

// failing reports whether q fails fast now, and for how much longer: the
// cluster's queries after its timeouts, or, for Explore, the person's own.
func (g *gate) failing(now time.Time, q Query) (time.Duration, string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Before(g.openUntil) {
		return g.openUntil.Sub(now), ReasonNotAnswering, true
	}
	if f := g.explore[q.Principal]; q.Explore && f != nil && now.Before(f.openUntil) {
		return f.openUntil.Sub(now), ReasonExploreStopped, true
	}
	return 0, "", false
}

// timedOut records q's timeout: Explore's in the person's own count, every
// other query's in the cluster's.
func (g *gate) timedOut(now time.Time, q Query) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if q.Explore {
		for p, f := range g.explore { // forget people whose count and fail-fast are over
			if !now.Before(f.openUntil) && (len(f.timeouts) == 0 || now.Sub(f.timeouts[len(f.timeouts)-1]) >= TimeoutWindow) {
				delete(g.explore, p)
			}
		}
		f := g.explore[q.Principal]
		if f == nil {
			f = &failCount{}
			g.explore[q.Principal] = f
		}
		f.add(now)
		return
	}
	c := failCount{timeouts: g.timeouts, openUntil: g.openUntil}
	c.add(now)
	g.timeouts, g.openUntil = c.timeouts, c.openUntil
}

// tunnelConn is a cluster's HTTP/2 connection over its Prometheus tunnel.
type tunnelConn struct {
	cc       *http2.ClientConn
	raw      net.Conn
	instance string
}

// DialFunc opens a Prometheus tunnel to an instance of a cluster.
type DialFunc func(ctx context.Context, instance string) (net.Conn, error)

// h2 is the client side of every Prometheus tunnel: HTTP/2 with prior
// knowledge, pings to notice a dead tunnel.
var h2 = &http2.Transport{
	AllowHTTP:         true,
	ReadIdleTimeout:   30 * time.Second,
	PingTimeout:       15 * time.Second,
	MaxHeaderListSize: 64 << 10,
	DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		return nil, errors.New("promread: connections come from the tunnel only")
	},
}

// client returns the cluster's connection to instance with a stream
// reserved on it, which the caller's next RoundTrip takes: every call must
// be followed by one. It dials a new tunnel when there is none, it is to
// another instance, or it is broken. A sound connection whose streams are
// all taken (one that was reset holds its place until the agent
// acknowledges it) is waited for, at most wait: replacing it would end the
// queries on it.
func (g *gate) client(ctx context.Context, instance string, dial DialFunc, wait time.Duration) (*http2.ClientConn, error) {
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		cc, err := g.tryClient(ctx, instance, dial)
		if cc != nil || err != nil {
			return cc, err
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-t.C:
			return nil, &Unavailable{Reason: ReasonBusy, RetryAfter: 2 * time.Second}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// tryClient is client without the wait: nil without an error when the
// connection has no free stream now.
func (g *gate) tryClient(ctx context.Context, instance string, dial DialFunc) (*http2.ClientConn, error) {
	g.connMu.Lock()
	defer g.connMu.Unlock()
	if c := g.conn; c != nil {
		if c.instance == instance {
			if c.cc.ReserveNewRequest() {
				return c.cc, nil
			}
			if st := c.cc.State(); !st.Closed && !st.Closing && st.StreamsActive+st.StreamsReserved > 0 {
				return nil, nil
			}
		}
		_ = c.cc.Close()
		_ = c.raw.Close()
		g.conn = nil
	}
	raw, err := dial(ctx, instance)
	if err != nil {
		return nil, err
	}
	cc, err := h2.NewClientConn(raw)
	if err == nil && !cc.ReserveNewRequest() {
		err = errors.New("promread: a new connection takes no request")
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	g.conn = &tunnelConn{cc: cc, raw: raw, instance: instance}
	return cc, nil
}

// dropIfBroken drops cc after a failure only when the connection itself
// failed: a single stream's failure (reset by the agent, an answer that
// does not decode, a refusal) leaves the other queries on it running. A
// connection without a free stream is not a broken one (security review of
// the v0.11 fixes, finding 18).
func (g *gate) dropIfBroken(cc *http2.ClientConn) {
	if st := cc.State(); st.Closed || st.Closing {
		g.drop(cc)
	}
}

// drop closes the connection cc after a failure, so that the next query
// dials a new tunnel.
func (g *gate) drop(cc *http2.ClientConn) {
	g.connMu.Lock()
	defer g.connMu.Unlock()
	if g.conn != nil && g.conn.cc == cc {
		_ = g.conn.cc.Close()
		_ = g.conn.raw.Close()
		g.conn = nil
	}
}

// close ends the cluster's tunnel.
func (g *gate) close() {
	g.connMu.Lock()
	defer g.connMu.Unlock()
	if g.conn != nil {
		_ = g.conn.cc.Close()
		_ = g.conn.raw.Close()
		g.conn = nil
	}
}
