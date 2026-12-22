package promread

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/singleflight"

	"github.com/Warewave-Technology/olympos/internal/gateway"
	"github.com/Warewave-Technology/olympos/internal/metrics"
)

// Dialer opens Prometheus tunnels (gateway.Gateway).
type Dialer interface {
	DialPrometheus(ctx context.Context, clusterID uuid.UUID, instanceID string, maxResponseBytes int64) (gateway.Conn, error)
}

// Reader reads clusters' Prometheus: the guard, the isolation per cluster
// and the shared cache in front of the tunnels. Callers check scope and
// role first; the reader never does, and never sees who may read what.
type Reader struct {
	Instances *Service
	Agents    Agents
	Dialer    Dialer
	Limits    Limits
	Log       *slog.Logger
	// Now is the clock (tests).
	Now func() time.Time
	// SlotWait overrides SlotWait (tests).
	SlotWait time.Duration
	// Using, when set, replaces Instances.Using (tests).
	Using func(ctx context.Context, cluster uuid.UUID) (Instance, string, error)

	once   sync.Once
	cache  *cache
	flight singleflight.Group
	all    budget

	mu    sync.Mutex
	gates map[uuid.UUID]*gate
	// using caches each cluster's instance for a few seconds, so that a
	// dashboard's panels do not each read the database.
	using map[uuid.UUID]usingEntry
}

type usingEntry struct {
	inst    Instance
	problem string
	at      time.Time
}

// usingTTL is how long a cluster's instance is cached.
const usingTTL = 10 * time.Second

func (r *Reader) init() {
	r.once.Do(func() {
		r.cache = newCache(CacheTTL, CacheBytes)
		r.all = budget{max: DecodeBudget}
		r.gates = map[uuid.UUID]*gate{}
		r.using = map[uuid.UUID]usingEntry{}
		if r.Now == nil {
			r.Now = time.Now
		}
		if r.SlotWait == 0 {
			r.SlotWait = SlotWait
		}
		if r.Limits == (Limits{}) {
			r.Limits = DefaultLimits()
		}
	})
}

func (r *Reader) gate(cluster uuid.UUID) *gate {
	r.mu.Lock()
	defer r.mu.Unlock()
	g, ok := r.gates[cluster]
	if !ok {
		g = newGate()
		r.gates[cluster] = g
	}
	return g
}

// instance is the cluster's instance in use, cached for usingTTL.
func (r *Reader) instance(ctx context.Context, cluster uuid.UUID) (Instance, error) {
	now := r.Now()
	r.mu.Lock()
	e, ok := r.using[cluster]
	r.mu.Unlock()
	if !ok || now.Sub(e.at) >= usingTTL {
		using := r.Using
		if using == nil {
			using = func(ctx context.Context, c uuid.UUID) (Instance, string, error) {
				return r.Instances.Using(ctx, r.Agents, c)
			}
		}
		inst, problem, err := using(ctx, cluster)
		if err != nil && !errors.Is(err, ErrNoPrometheus) {
			return Instance{}, err
		}
		e = usingEntry{inst: inst, problem: problem, at: now}
		r.mu.Lock()
		r.using[cluster] = e
		r.mu.Unlock()
	}
	if e.problem != "" {
		// A state of the cluster, not a moment: no Retry-After.
		return Instance{}, &Unavailable{Reason: e.problem}
	}
	return e.inst, nil
}

// Forget drops what the reader holds of a cluster (its choice changed).
func (r *Reader) Forget(cluster uuid.UUID) {
	r.init()
	r.mu.Lock()
	delete(r.using, cluster)
	g := r.gates[cluster]
	r.mu.Unlock()
	if g != nil {
		g.close()
	}
}

// Answer is a result and where it came from.
type Answer struct {
	*Result
	// Query is the query as planned (range aligned, step settled).
	Query Query
	// Cached: from the cache, or shared with an identical query in flight.
	Cached   bool
	Duration time.Duration
}

// Do runs a query: guard, cache, isolation, tunnel, decode. Errors are a
// *Refusal (422), *ErrInvalid (400), *PromError (400), ErrTimeout (504),
// *Unavailable (503) or an internal error.
func (r *Reader) Do(ctx context.Context, q Query) (*Answer, error) {
	r.init()
	start := r.Now()
	ans, err := r.do(ctx, q)
	result := "error"
	switch _, unavailable := AsUnavailable(err); {
	case err == nil && ans.Cached:
		result = "cached"
	case err == nil:
		result = "answered"
	case isRefusal(err):
		result = "refused"
	case unavailable:
		result = "unavailable"
	}
	metrics.PrometheusQueries.WithLabelValues(result).Inc()
	if ans != nil {
		ans.Duration = r.Now().Sub(start)
	}
	return ans, err
}

func isRefusal(err error) bool { _, ok := AsRefusal(err); return ok }

func (r *Reader) do(ctx context.Context, q Query) (*Answer, error) {
	inst, err := r.instance(ctx, q.Cluster)
	if err != nil {
		return nil, err
	}
	asked := q
	q, err = r.Limits.Plan(q, r.Now())
	if err != nil {
		return nil, err
	}
	if q.Explore && (q.Endpoint == EPQuery || q.Endpoint == EPQueryRange) {
		if q, err = r.fit(ctx, inst, asked, q); err != nil {
			return nil, err
		}
	}
	return r.run(ctx, inst, q)
}

// run reads a planned query: from the cache, with an identical query in
// flight, or from Prometheus.
func (r *Reader) run(ctx context.Context, inst Instance, q Query) (*Answer, error) {
	maxSeries := r.Limits.MaxSeries(q.Explore)
	key := q.key(inst.InstanceID, maxSeries)
	if res, cerr, ok := r.cache.get(key, r.Now()); ok {
		if cerr != nil {
			return nil, cerr
		}
		return &Answer{Result: res, Query: q, Cached: true}, nil
	}
	var led atomic.Bool
	ch := r.flight.DoChan(key, func() (_ any, err error) {
		// This runs in a goroutine of its own, where a panic would end the
		// server instead of one request (security review of the v0.11
		// fixes, finding 21): answers are untrusted input.
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("panic while reading Prometheus: %v", p)
				if r.Log != nil {
					r.Log.Error("panic while reading Prometheus", "cluster_id", q.Cluster, "panic", p, "stack", string(debug.Stack()))
				}
			}
		}()
		led.Store(true)
		// Detached from the caller, who may go away while others wait on
		// the same answer; bounded by the request timeout.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), RequestTimeout)
		defer cancel()
		res, err := r.fetch(fctx, q, inst, maxSeries)
		if err == nil {
			r.cache.put(key, res, nil, 2*res.Bytes+512, r.Now())
		} else if isRefusal(err) {
			r.cache.put(key, nil, err, 256, r.Now())
		}
		return res, err
	})
	// The caller waits no longer than its own deadline (the war room's
	// 10 s per cluster); the query goes on for whoever else waits on it.
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return &Answer{Result: res.Val.(*Result), Query: q, Cached: !led.Load()}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// fetch reads one planned query through the cluster's gate and tunnel.
func (r *Reader) fetch(ctx context.Context, q Query, inst Instance, maxSeries int) (*Result, error) {
	g := r.gate(q.Cluster)
	if left, reason, ok := g.failing(r.Now(), q); ok {
		return nil, &Unavailable{Reason: reason, RetryAfter: left}
	}
	free, err := g.takeSamples(ctx, q.samples, r.Limits.ExploreMaxSamples, r.SlotWait)
	if err != nil {
		return nil, err
	}
	defer free()
	if q.count {
		done, err := waitFor(ctx, g.counts, 1, r.SlotWait)
		if err != nil {
			return nil, err
		}
		defer done()
	}
	release, err := g.acquire(ctx, q.Principal, r.SlotWait)
	if err != nil {
		return nil, err
	}
	defer release()
	dial := func(ctx context.Context, instance string) (net.Conn, error) {
		// The agent's cap is a little above the decoder's, so that the
		// decoder refuses an answer over the cap (422) before the agent
		// resets the stream.
		return r.Dialer.DialPrometheus(ctx, q.Cluster, instance, r.Limits.MaxResponseBytes+AgentSlack)
	}
	path, form, post := q.request(maxSeries)
	var req *http.Request
	if post {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, "http://prometheus"+path, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	} else {
		u := "http://prometheus" + path
		if enc := form.Encode(); enc != "" {
			u += "?" + enc
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	}
	if err != nil {
		return nil, err
	}
	cc, err := g.client(ctx, inst.InstanceID, dial, r.SlotWait)
	if err != nil {
		return nil, dialError(err)
	}
	resp, err := cc.RoundTrip(req)
	if err != nil {
		g.dropIfBroken(cc)
		if ctx.Err() != nil {
			g.timedOut(r.Now(), q)
			return nil, ErrTimeout
		}
		return nil, &Unavailable{Reason: ReasonTunnel, RetryAfter: 5 * time.Second}
	}
	defer resp.Body.Close()
	switch resp.Header.Get("X-Olympos-Prometheus") {
	case "refused":
		if resp.StatusCode == http.StatusRequestEntityTooLarge {
			// Prometheus gave a length over the agent's cap.
			return nil, &Refusal{Limit: LimitBytes, Max: r.Limits.MaxResponseBytes, Got: r.Limits.MaxResponseBytes + 1}
		}
		return nil, &Unavailable{Reason: ReasonRefused}
	case "failed":
		if resp.StatusCode == http.StatusGatewayTimeout {
			g.timedOut(r.Now(), q)
			return nil, ErrTimeout
		}
		return nil, &Unavailable{Reason: ReasonUnreachable, RetryAfter: 5 * time.Second}
	}
	var took int64
	takeFn := func(n int64) bool {
		if !r.all.take(n) {
			return false
		}
		if !g.budget.take(n) {
			r.all.give(n)
			return false
		}
		took += n
		return true
	}
	res, err := func() (*Result, error) {
		defer func() { r.all.give(took); g.budget.give(took) }()
		return decode(q.Endpoint, resp.Body, maxSeries, r.Limits.MaxResponseBytes, takeFn)
	}()
	switch {
	case errors.Is(err, errBudget):
		return nil, &Unavailable{Reason: ReasonBusy, RetryAfter: 2 * time.Second}
	case errors.Is(err, ErrTimeout):
		g.timedOut(r.Now(), q)
		return nil, err
	case err != nil && ctx.Err() != nil:
		g.dropIfBroken(cc)
		g.timedOut(r.Now(), q)
		return nil, ErrTimeout
	case err != nil && !isRefusal(err):
		var pe *PromError
		if !errors.As(err, &pe) {
			// A reset stream or a broken tunnel: nothing of it is used.
			// Closing the body resets this stream only; the connection
			// is dropped only when it is broken itself.
			g.dropIfBroken(cc)
			return nil, &Unavailable{Reason: ReasonTunnel, RetryAfter: 5 * time.Second}
		}
	}
	return res, err
}

func dialError(err error) error {
	if u, ok := AsUnavailable(err); ok {
		return u // the connection had no free stream
	}
	switch {
	case errors.Is(err, gateway.ErrAgentOffline):
		return &Unavailable{Reason: ProblemAgentOffline}
	case errors.Is(err, gateway.ErrNoPrometheusSupport):
		return &Unavailable{Reason: ProblemAgentTooOld}
	case errors.Is(err, gateway.ErrTunnelRejected):
		return &Unavailable{Reason: ReasonRefused}
	}
	return &Unavailable{Reason: ReasonTunnel, RetryAfter: 5 * time.Second}
}
