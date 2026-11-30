package runtimesec

import (
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"
)

// What one cluster's agent can make the server store or send (security
// review v0.5 #17, #18). The agent caps itself at 600 events a minute; these
// limits hold if it does not.
const (
	// The events budget: twice the agent's cap, with a burst that takes an
	// agent's whole disconnected buffer (8 MiB) at once. Baseline pairs
	// count on it too.
	eventsEvery = time.Minute / 1200
	eventsBurst = 20_000
	// The alerts budget: runtime.incident_opened and _escalated messages.
	// Past it, incidents still open and show in Olympos, without a message.
	alertsEvery = time.Minute
	alertsBurst = 60
	// maxEventCount caps the identical events one event stands for.
	maxEventCount = 1_000_000
	// maxCounter caps each counter of one batch.
	maxCounter = 1 << 32
	maxTag     = 64
	maxTags    = 32
)

// budget is a token bucket per cluster.
type budget struct {
	every time.Duration
	burst int
	mu    sync.Mutex
	m     map[uuid.UUID]*rate.Limiter
}

func newBudget(every time.Duration, burst int) *budget {
	return &budget{every: every, burst: burst, m: map[uuid.UUID]*rate.Limiter{}}
}

// take spends one token of the cluster's bucket, if it has one.
func (b *budget) take(cluster uuid.UUID, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	l := b.m[cluster]
	if l == nil {
		l = rate.NewLimiter(rate.Every(b.every), b.burst)
		b.m[cluster] = l
	}
	return l.AllowN(now, 1)
}

type limits struct {
	events, alerts *budget
}

func (s *Service) budgets() *limits {
	s.limitsOnce.Do(func() {
		if s.limits == nil {
			s.limits = &limits{events: newBudget(eventsEvery, eventsBurst), alerts: newBudget(alertsEvery, alertsBurst)}
		}
	})
	return s.limits
}

// kubernetesNames reports whether an event's names are Kubernetes names: the
// Investigate commands put them into a shell snippet. A namespace is a
// DNS-1123 label; a workload, pod or node name a DNS-1123 subdomain. A host
// event has no namespace and no pod.
func kubernetesNames(ns, workload, pod, node string) bool {
	return (ns == "" || nsRE.MatchString(ns)) && nameRE.MatchString(workload) &&
		(pod == "" || nameRE.MatchString(pod)) && (node == "" || nameRE.MatchString(node))
}

func eventCount(c uint32) int64 { return int64(min(max(c, 1), maxEventCount)) }

func clipCounter(v uint64) int64 { return int64(min(v, maxCounter)) }

// Saturating additions in SQL: a bigint counter stops at its maximum
// instead of failing the batch.
const (
	addHits   = `CASE WHEN hits > 9223372036854775807 - $2 THEN 9223372036854775807 ELSE hits + $2 END`
	addEvents = `CASE WHEN event_count > 9223372036854775807 - $3 THEN 9223372036854775807 ELSE event_count + $3 END`
)
