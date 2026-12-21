package promread

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"golang.org/x/net/http2"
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

	budget budget

	connMu sync.Mutex
	conn   *tunnelConn
}

func newGate() *gate {
	return &gate{slots: make(chan struct{}, PerCluster), principal: map[string]chan struct{}{},
		budget: budget{max: DecodeBudget / 4}}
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

// failing reports whether the cluster's queries fail fast now, and for how
// much longer.
func (g *gate) failing(now time.Time) (time.Duration, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Before(g.openUntil) {
		return g.openUntil.Sub(now), true
	}
	return 0, false
}

// timedOut records a timeout; the third within TimeoutWindow stops the
// cluster's queries for FailFast.
func (g *gate) timedOut(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	keep := g.timeouts[:0]
	for _, t := range g.timeouts {
		if now.Sub(t) < TimeoutWindow {
			keep = append(keep, t)
		}
	}
	g.timeouts = append(keep, now)
	if len(g.timeouts) >= Timeouts {
		g.openUntil = now.Add(FailFast)
		g.timeouts = nil
	}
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

// client returns the cluster's connection to instance, dialling a new
// tunnel when there is none, it is to another instance, or it is broken.
func (g *gate) client(ctx context.Context, instance string, dial DialFunc) (*http2.ClientConn, error) {
	g.connMu.Lock()
	defer g.connMu.Unlock()
	if c := g.conn; c != nil {
		if c.instance == instance && c.cc.CanTakeNewRequest() {
			return c.cc, nil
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
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	g.conn = &tunnelConn{cc: cc, raw: raw, instance: instance}
	return cc, nil
}

// dropIfBroken drops cc after a failure only when the connection itself
// failed: a single stream's failure (reset by the agent, an answer that
// does not decode, a refusal) leaves the other queries on it running.
func (g *gate) dropIfBroken(cc *http2.ClientConn) {
	if !cc.CanTakeNewRequest() {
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
