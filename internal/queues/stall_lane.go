package queues

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// stallLane keeps one NATS pod that does not answer from delaying the
// other NATS workloads of its Kubernetes cluster (#285). Every workload of
// a Kubernetes cluster shares its TunnelsPerCluster monitor tunnels, and a
// pod whose monitoring port accepts but never answers held one for the
// whole RequestTimeout at every collection: with a few such pods, the
// healthy workloads of the same Kubernetes cluster waited behind them and
// became late.
//
// A pod whose first read failed after StallTimeout or more is stalled
// until a first read of it is answered again. A stalled pod:
//   - is read on the lane, one at a time per Kubernetes cluster, so the
//     stalled pods together hold at most one tunnel and the others always
//     have one left;
//   - has StallTimeout, not RequestTimeout, for its first answer;
//   - waits at most StallWait for the lane, then is left unread this time
//     (its node stays down), so its collection does not hold a collection
//     slot for long. The stalled pod tried longest ago goes first, so each
//     is tried again in turn.
//
// The lane only orders the server's own reads: the agent's limits and its
// allowlist of monitoring paths are unchanged.
type stallLane struct {
	mu   sync.Mutex
	busy bool
	// waiting: the pods waiting for the lane; pods: the stalled pods, by
	// queue id and pod name, with when each was last tried.
	waiting []*laneWaiter
	pods    map[string]time.Time
}

type laneWaiter struct {
	tried time.Time
	ready chan struct{}
}

// stallForget: a stalled pod not tried for this long is forgotten (it is
// gone, or its workload is no longer read).
const stallForget = time.Hour

func newStallLane() *stallLane { return &stallLane{pods: map[string]time.Time{}} }

func (l *stallLane) stalled(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.pods[key]
	return ok
}

// mark records whether the pod's first read stalled.
func (l *stallLane) mark(key string, stalled bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !stalled {
		delete(l.pods, key)
		return
	}
	now := time.Now()
	l.pods[key] = now
	for k, t := range l.pods {
		if now.Sub(t) > stallForget {
			delete(l.pods, k)
		}
	}
}

// acquire takes the lane for the stalled pod key, waiting at most
// StallWait: false when it did not come in time.
func (l *stallLane) acquire(ctx context.Context, key string) (bool, error) {
	l.mu.Lock()
	tried := l.pods[key]
	// Tried now, whether it is read or left unread: it goes after the
	// others next time.
	if _, ok := l.pods[key]; ok {
		l.pods[key] = time.Now()
	}
	if !l.busy {
		l.busy = true
		l.mu.Unlock()
		return true, nil
	}
	w := &laneWaiter{tried: tried, ready: make(chan struct{})}
	l.waiting = append(l.waiting, w)
	l.mu.Unlock()
	timer := time.NewTimer(stallWait())
	defer timer.Stop()
	select {
	case <-w.ready:
		return true, nil
	case <-timer.C:
	case <-ctx.Done():
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case <-w.ready:
		// Given the lane as the wait ended: given back.
		l.releaseLocked()
	default:
		for i, o := range l.waiting {
			if o == w {
				l.waiting = append(l.waiting[:i], l.waiting[i+1:]...)
				break
			}
		}
	}
	return false, ctx.Err()
}

func (l *stallLane) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.releaseLocked()
}

// releaseLocked hands the lane to the waiter tried longest ago (the first
// of them to come on a tie), or frees it.
func (l *stallLane) releaseLocked() {
	if len(l.waiting) == 0 {
		l.busy = false
		return
	}
	next := 0
	for i, w := range l.waiting {
		if w.tried.Before(l.waiting[next].tried) {
			next = i
		}
	}
	w := l.waiting[next]
	l.waiting = append(l.waiting[:next], l.waiting[next+1:]...)
	close(w.ready)
}

// The monitor's times, variables for the tests (SetMonitorTimes).
var (
	requestTimeoutV = atomic.Int64{}
	stallTimeoutV   = atomic.Int64{}
	stallWaitV      = atomic.Int64{}
)

func init() {
	requestTimeoutV.Store(int64(RequestTimeout))
	stallTimeoutV.Store(int64(StallTimeout))
	stallWaitV.Store(int64(StallWait))
}

func requestTimeout() time.Duration { return time.Duration(requestTimeoutV.Load()) }
func stallTimeout() time.Duration   { return time.Duration(stallTimeoutV.Load()) }
func stallWait() time.Duration      { return time.Duration(stallWaitV.Load()) }
