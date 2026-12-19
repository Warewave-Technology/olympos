package queues

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Collector timing (SPEC §21.4).
const (
	// TickInterval is how often the leader looks for clusters that are
	// due.
	TickInterval = 5 * time.Second
	// CollectTimeout bounds one collection of one cluster.
	CollectTimeout = 90 * time.Second
	// MaxCollections is how many clusters are collected at once.
	MaxCollections = 8
	// DefaultInterval is queues.interval's default.
	DefaultInterval = 30 * time.Second
)

// LateAfter is how long a cluster may go without a collection starting
// before it counts as late: two intervals and one collection's timeout.
// The API then says so (collection_error "late"), since its snapshot,
// samples, diagnoses and alerts are no longer kept up to date
// (docs/security-review-v0.9.md finding 31).
func LateAfter(iv time.Duration) time.Duration {
	if iv <= 0 {
		iv = DefaultInterval
	}
	return 2*iv + CollectTimeout
}

// Collector reads every monitored NATS cluster every Interval, on the
// leader of schedule.LockQueuesCollector. Each cluster has a fixed offset
// within the interval (from its id), so clusters do not all start at once.
// A cluster still being read when it is due again is skipped that time.
type Collector struct {
	DB        *store.DB
	Gateway   Dialer
	Providers map[string]QueueProvider
	Log       *slog.Logger
	// Interval is the fixed interval of tests; Settings, when set, gives
	// the one an admin chose (SPEC §21.4).
	Interval time.Duration
	Settings *Settings
	// Alerts evaluates the diagnoses and alerts after each collection
	// (nil: none).
	Alerts *Alerts
	// Limits bound what one collection keeps (zero: the defaults); they
	// are applied to every snapshot before it is stored, whatever its
	// provider read.
	Limits Limits
	Now    func() time.Time

	mu sync.Mutex
	// iv is the interval the clusters' places were computed for.
	iv      time.Duration
	next    map[uuid.UUID]time.Time
	running map[uuid.UUID]bool
	slots   chan struct{}
	// tunnels: the monitor tunnels of each Kubernetes cluster; lookups:
	// how many of them subject lookups may hold.
	tunnels map[uuid.UUID]chan struct{}
	lookups map[uuid.UUID]chan struct{}
	// stalls: the stall lane of each Kubernetes cluster (stallLane).
	stalls map[uuid.UUID]*stallLane
	// behindLogged: when the collector last logged that clusters wait for
	// a slot.
	behindLogged time.Time
	wg           sync.WaitGroup
	// partsUntil: the partitions exist up to this day (UTC).
	partsUntil time.Time
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Collector) interval(ctx context.Context) time.Duration {
	if c.Interval > 0 {
		return c.Interval
	}
	if c.Settings != nil {
		return c.Settings.Get(ctx).Interval
	}
	return DefaultInterval
}

func (c *Collector) init() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.next == nil {
		c.next = map[uuid.UUID]time.Time{}
		c.running = map[uuid.UUID]bool{}
		c.slots = make(chan struct{}, MaxCollections)
		c.tunnels = map[uuid.UUID]chan struct{}{}
		c.lookups = map[uuid.UUID]chan struct{}{}
		c.stalls = map[uuid.UUID]*stallLane{}
	}
}

// Run collects on the leader until ctx ends, then waits for the
// collections under way.
func (c *Collector) Run(ctx context.Context) {
	c.init()
	schedule.RunLeader(ctx, c.DB, schedule.LockQueuesCollector, TickInterval, c.Log.With("loop", "queues-collector"), c.tickSafe)
	c.wg.Wait()
}

// tickSafe is Tick that turns a panic into an error, so the leader loop
// goes on (each cluster's collection recovers on its own: collectSafe).
func (c *Collector) tickSafe(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("queue collector tick panicked: %v\n%s", p, debug.Stack())
		}
	}()
	return c.Tick(ctx)
}

// offset is the cluster's fixed place within the interval.
func offset(id uuid.UUID, iv time.Duration) time.Duration {
	if iv <= 0 {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write(id[:])
	return time.Duration(h.Sum64() % uint64(iv))
}

// target is one monitored workload as queue_clusters holds it.
type target struct {
	Target
	broker string
}

// targets lists the workloads to read: present, on a cluster that is not
// revoked, with a monitor port that may be read.
func targets(ctx context.Context, db *store.DB) ([]target, error) {
	rows, err := db.Query(ctx, `SELECT q.id, q.cluster_id, q.queue_id, q.broker, q.display_name, q.replicas, q.monitor_port, q.pods
		FROM queue_clusters q JOIN clusters c ON c.id = q.cluster_id
		WHERE q.status = 'present' AND c.status <> 'revoked'
		ORDER BY q.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []target
	for rows.Next() {
		var t target
		var port int
		var pods []byte
		if err := rows.Scan(&t.QueueClusterID, &t.ClusterID, &t.QueueID, &t.broker, &t.Name, &t.Expected, &port, &pods); err != nil {
			return nil, err
		}
		if Problem(port) != "" {
			continue
		}
		var ps []podJSON
		_ = json.Unmarshal(pods, &ps)
		for _, p := range ps {
			t.Pods = append(t.Pods, p.Name)
		}
		sort.Strings(t.Pods)
		out = append(out, t)
	}
	return out, rows.Err()
}

// Tick starts the collections that are due and returns without waiting for
// them.
func (c *Collector) Tick(ctx context.Context) error {
	c.init()
	now := c.now()
	if err := c.ensureParts(ctx, now); err != nil {
		return err
	}
	ts, err := targets(ctx, c.DB)
	if err != nil {
		return err
	}
	iv := c.interval(ctx)
	if iv <= 0 {
		iv = DefaultInterval
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if iv != c.iv {
		// The interval changed: every cluster takes its place in the new
		// one.
		c.iv = iv
		clear(c.next)
	}
	present := map[uuid.UUID]bool{}
	type dueTarget struct {
		target
		next time.Time
	}
	var due []dueTarget
	for _, t := range ts {
		present[t.QueueClusterID] = true
		next, ok := c.next[t.QueueClusterID]
		if !ok {
			// First sight: the cluster's place in the current interval.
			next = now.Truncate(iv).Add(offset(t.QueueClusterID, iv))
			if next.Before(now) {
				next = next.Add(iv)
			}
			c.next[t.QueueClusterID] = next
		}
		if now.Before(next) || c.running[t.QueueClusterID] {
			continue
		}
		due = append(due, dueTarget{t, next})
	}
	// The longest due first: a cluster that missed its turn because every
	// slot was busy goes before those whose turn came since. In the order
	// of their ids, the first clusters, due again every interval, took
	// every freed slot, and the last were never collected while the
	// collections outlasted the interval (docs/security-review-v0.9.md
	// finding 31).
	sort.SliceStable(due, func(i, j int) bool { return due[i].next.Before(due[j].next) })
	// waiting: the clusters that have waited a whole interval or more for a
	// slot, longest how long the first of them has.
	waiting, longest := 0, time.Duration(0)
	for _, d := range due {
		t, next := d.target, d.next
		select {
		case c.slots <- struct{}{}:
		default:
			// Every slot is busy: tried again next tick.
			if w := now.Sub(next); w >= iv {
				waiting++
				longest = max(longest, w)
			}
			continue
		}
		// The next time keeps the cluster's place; a missed one is skipped.
		for !next.After(now) {
			next = next.Add(iv)
		}
		c.next[t.QueueClusterID] = next
		c.running[t.QueueClusterID] = true
		c.wg.Add(1)
		go func(t target) {
			defer c.wg.Done()
			defer func() {
				<-c.slots
				c.mu.Lock()
				delete(c.running, t.QueueClusterID)
				c.mu.Unlock()
			}()
			if err := c.collectSafe(ctx, t); err != nil && ctx.Err() == nil {
				c.Log.Error("queue collection", "queue_cluster_id", t.QueueClusterID, "err", err)
			}
		}(t)
	}
	// One line for every cluster that waits, at most once a minute while
	// the collector stays behind. Once per cluster and cycle, a lasting
	// overload logged 178 lines in 4 minutes for 64 clusters
	// (docs/security-review-v0.9.md finding 38). The API says late only
	// later, after LateAfter.
	if waiting > 0 && now.Sub(c.behindLogged) >= behindLogEvery {
		c.behindLogged = now
		c.Log.Warn("queue collection: behind, every collection slot is busy", "clusters_waiting", waiting,
			"longest_wait", longest.Round(time.Second).String(), "slots", MaxCollections, "late_after", LateAfter(iv).String())
	}
	for id := range c.next {
		if !present[id] {
			delete(c.next, id)
		}
	}
	return nil
}

// behindLogEvery: while clusters wait for a collection slot, the collector
// says so at most this often.
const behindLogEvery = time.Minute

// ensureParts creates today's and tomorrow's partitions once a day.
func (c *Collector) ensureParts(ctx context.Context, now time.Time) error {
	c.mu.Lock()
	until := c.partsUntil
	c.mu.Unlock()
	tomorrow := dayOf(now).Add(24 * time.Hour)
	if !until.Before(tomorrow) {
		return nil
	}
	if err := EnsurePartitions(ctx, c.DB, now, tomorrow); err != nil {
		return err
	}
	c.mu.Lock()
	c.partsUntil = tomorrow
	c.mu.Unlock()
	return nil
}

// monitor is a reader of one workload's pods through the tunnels of its
// Kubernetes cluster: their semaphore and stall lane.
func (c *Collector) monitor(cluster uuid.UUID, queueID string) *tunnelMonitor {
	c.mu.Lock()
	defer c.mu.Unlock()
	sem := c.tunnels[cluster]
	if sem == nil {
		sem = make(chan struct{}, TunnelsPerCluster)
		c.tunnels[cluster] = sem
	}
	stalls := c.stalls[cluster]
	if stalls == nil {
		stalls = newStallLane()
		c.stalls[cluster] = stalls
	}
	return newTunnelMonitor(c.Gateway, cluster, queueID, sem, stalls)
}

// collectSafe is collect that survives a panic: the panic is logged with
// its stack and the cluster's collection counts as failed, so one cluster
// cannot take the leader down, nor, after it, every replica that takes the
// lock (docs/security-review-v0.9.md finding 1).
func (c *Collector) collectSafe(ctx context.Context, t target) (err error) {
	defer func() {
		p := recover()
		if p == nil {
			return
		}
		c.Log.Error("queue collection panicked", "queue_cluster_id", t.QueueClusterID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		o := Outcome{QueueClusterID: t.QueueClusterID, At: c.now().UTC(), FailKind: FailError, Err: "the collection failed: an internal error"}
		if _, werr := WriteOutcome(context.WithoutCancel(ctx), c.DB, o); werr != nil {
			err = werr
		}
	}()
	return c.collect(ctx, t)
}

// collect reads one cluster and stores what it read.
func (c *Collector) collect(ctx context.Context, t target) error {
	start := c.now().UTC()
	o := Outcome{QueueClusterID: t.QueueClusterID, At: start}
	// The start is written now, the attempt only when it ends: the API
	// counts lateness from the later of the two (loaded.health). A failure
	// here leaves only that count behind; the collection goes on.
	if _, err := c.DB.Exec(ctx, `UPDATE queue_clusters SET collection_started_at = $2 WHERE id = $1`, t.QueueClusterID, start); err != nil &&
		ctx.Err() == nil {
		c.Log.Warn("queue collection: start not stored", "queue_cluster_id", t.QueueClusterID, "err", err)
	}
	p := c.Providers[t.broker]
	switch {
	case p == nil:
		o.FailKind, o.Err = FailError, "no provider for broker "+t.broker
	case !c.Gateway.Connected(t.ClusterID):
		o.FailKind, o.Err = FailAgentOffline, "the cluster's agent is not connected"
	default:
		cctx, cancel := context.WithTimeout(ctx, CollectTimeout)
		s, err := p.Collect(cctx, t.Target, c.monitor(t.ClusterID, t.QueueID))
		cancel()
		if s != nil {
			// What the snapshot holds is given back once it is stored and
			// the diagnoses have read it, or at once when it is not
			// stored (findings 1, 10 and 15).
			defer s.Held.Release()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch {
		case errors.Is(err, ErrNoPods):
			o.FailKind, o.Err = FailNoServer, err.Error()
		case err != nil:
			o.FailKind, o.Err = FailError, err.Error()
		default:
			s.CollectedAt = start
			c.Limits.Apply(s)
			o.Snapshot = s
			if s.Health == HealthDown {
				o.FailKind, o.Err = FailNoServer, downText(s)
			}
		}
	}
	o.Duration = c.now().Sub(start)
	streak, err := WriteOutcome(ctx, c.DB, o)
	if err != nil {
		return err
	}
	failures := streak.Failures
	// The diagnoses and alerts, from what was just stored. While the agent
	// is offline nothing new is known: agent.offline alerts for it, and
	// what was found stays as it was.
	if c.Alerts != nil && o.FailKind != FailAgentOffline {
		if err := c.Alerts.Evaluate(ctx, Evaluation{Target: t.Target, Outcome: o, Unanswered: streak.Unanswered, Interval: c.interval(ctx)}); err != nil &&
			ctx.Err() == nil {
			c.Log.Error("queue diagnoses", "queue_cluster_id", t.QueueClusterID, "err", err)
		}
	}
	// A failure is logged when it starts and then once an hour or so, not
	// at every attempt (a workload scaled to zero fails every time).
	switch {
	case o.FailKind == "" || failures != 1 && failures%failLogEvery != 0:
	case o.FailKind == FailAgentOffline:
		c.Log.Info("queue collection: agent not connected", "queue_cluster_id", t.QueueClusterID, "attempts", failures)
	default:
		c.Log.Warn("queue collection: no server answered", "queue_cluster_id", t.QueueClusterID, "kind", o.FailKind,
			"attempts", failures, "err", o.Err)
	}
	return nil
}

// failLogEvery: a failure that goes on is logged again every this many
// attempts.
const failLogEvery = 120

// downText says why no server answered: the first node's error.
func downText(s *Snapshot) string {
	for _, n := range s.Nodes {
		if n.Error != "" {
			return n.Error
		}
	}
	return "no server answered"
}

// CollectNow reads every monitored cluster at once and waits for them all
// (tests, and a manual refresh).
func (c *Collector) CollectNow(ctx context.Context) error {
	c.init()
	if err := c.ensureParts(ctx, c.now()); err != nil {
		return err
	}
	ts, err := targets(ctx, c.DB)
	if err != nil {
		return err
	}
	errs := make([]error, len(ts))
	var wg sync.WaitGroup
	for i, t := range ts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = c.collectSafe(ctx, t)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// Connected reports whether the cluster's agent is connected to this server.
func (c *Collector) Connected(clusterID uuid.UUID) bool { return c.Gateway.Connected(clusterID) }

// Monitor opens readers of the pods of one workload for a subject lookup.
// It shares the Kubernetes cluster's monitor tunnels with the collections,
// but lookups hold at most LookupTunnelsPerCluster of them at once, so a
// collection always has a tunnel left and lookups cannot make it report
// servers down (docs/security-review-v0.9.md finding 4).
func (c *Collector) Monitor(clusterID uuid.UUID, queueID string) Monitor {
	c.init()
	m := c.monitor(clusterID, queueID)
	c.mu.Lock()
	sem := c.lookups[clusterID]
	if sem == nil {
		sem = make(chan struct{}, LookupTunnelsPerCluster)
		c.lookups[clusterID] = sem
	}
	c.mu.Unlock()
	m.first = sem
	return m
}
