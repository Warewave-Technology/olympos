package localauth

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

// DefaultMaxAddresses is how many client addresses the limiter keeps.
const DefaultMaxAddresses = 10_000

// IPLimiter counts sign-in attempts per client address across all
// usernames (spec §3.4: 20 a minute, 200 an hour). In memory, per server
// process (decision 21). An IPv6 client is its /64, and at most Max
// addresses are kept: when full, the least recently seen one goes first
// (review v0.5 #7). Forgetting an address only lets it start again.
type IPLimiter struct {
	PerMinute, PerHour int
	// Max is the number of addresses kept; 0 is DefaultMaxAddresses.
	Max int
	Now func() time.Time

	mu    sync.Mutex
	byKey map[string]*list.Element
	// lru holds *ipHits, the most recently seen at the front.
	lru *list.List
}

type ipHits struct {
	key  string
	seen time.Time
	hits []time.Time
}

// NewIPLimiter returns the spec's limits.
func NewIPLimiter() *IPLimiter { return &IPLimiter{PerMinute: 20, PerHour: 200} }

// limiterKey is the address an attempt counts against: an IPv6 address's
// /64, since one client usually holds the whole prefix.
func limiterKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.WithZone("").Prefix(64)
		return p.String()
	}
	return a.String()
}

// Allow records an attempt from ip and reports whether it is within both
// limits. A refused attempt is not recorded, so a client that waits gets in.
func (l *IPLimiter) Allow(ip string) bool {
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	key := limiterKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byKey == nil {
		l.byKey, l.lru = map[string]*list.Element{}, list.New()
	}
	l.prune(now)
	var e *ipHits
	if el, ok := l.byKey[key]; ok {
		e = el.Value.(*ipHits)
		l.lru.MoveToFront(el)
	} else {
		max := l.Max
		if max <= 0 {
			max = DefaultMaxAddresses
		}
		for l.lru.Len() >= max {
			l.remove(l.lru.Back())
		}
		e = &ipHits{key: key}
		l.byKey[key] = l.lru.PushFront(e)
	}
	e.seen = now
	hs := e.hits
	i := 0
	for i < len(hs) && now.Sub(hs[i]) >= time.Hour {
		i++
	}
	hs = hs[i:]
	minute := 0
	for _, t := range hs {
		if now.Sub(t) < time.Minute {
			minute++
		}
	}
	if len(hs) >= l.PerHour || minute >= l.PerMinute {
		e.hits = hs
		return false
	}
	e.hits = append(hs, now)
	return true
}

// prune drops the addresses not seen for an hour, from the back of the
// list, so it stops at the first one still in use.
func (l *IPLimiter) prune(now time.Time) {
	for el := l.lru.Back(); el != nil && now.Sub(el.Value.(*ipHits).seen) >= time.Hour; el = l.lru.Back() {
		l.remove(el)
	}
}

func (l *IPLimiter) remove(el *list.Element) {
	delete(l.byKey, el.Value.(*ipHits).key)
	l.lru.Remove(el)
}

func (l *IPLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lru == nil {
		return 0
	}
	return l.lru.Len()
}
