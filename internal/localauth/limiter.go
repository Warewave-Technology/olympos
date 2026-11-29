package localauth

import (
	"sync"
	"time"
)

// IPLimiter counts sign-in attempts per client address across all
// usernames (spec §3.4: 20 a minute, 200 an hour). In memory, per server
// process (decision 21).
type IPLimiter struct {
	PerMinute, PerHour int
	Now                func() time.Time

	mu   sync.Mutex
	hits map[string][]time.Time
	n    int
}

// NewIPLimiter returns the spec's limits.
func NewIPLimiter() *IPLimiter { return &IPLimiter{PerMinute: 20, PerHour: 200} }

// Allow records an attempt from ip and reports whether it is within both
// limits. A refused attempt is not recorded, so a client that waits gets in.
func (l *IPLimiter) Allow(ip string) bool {
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	if l.n++; l.n%1024 == 0 {
		l.prune(now)
	}
	hs := l.hits[ip]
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
		l.hits[ip] = hs
		return false
	}
	l.hits[ip] = append(hs, now)
	return true
}

func (l *IPLimiter) prune(now time.Time) {
	for ip, hs := range l.hits {
		if len(hs) == 0 || now.Sub(hs[len(hs)-1]) >= time.Hour {
			delete(l.hits, ip)
		}
	}
}
