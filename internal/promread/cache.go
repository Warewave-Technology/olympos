package promread

import (
	"container/list"
	"sync"
	"time"
)

// Cache defaults (SPEC §23.4): an answer is kept 15 s, the cache holds at
// most 64 MiB.
const (
	CacheTTL   = 15 * time.Second
	CacheBytes = 64 << 20
)

// cache keeps answers and refusals by key for a TTL, least recently used
// first out once it holds more than max bytes. Scope and role are checked
// before a lookup, never by the cache.
type cache struct {
	mu    sync.Mutex
	ttl   time.Duration
	max   int64
	bytes int64
	items map[string]*list.Element
	lru   *list.List
}

type cacheEntry struct {
	key     string
	res     *Result
	err     error // a Refusal only
	size    int64
	expires time.Time
}

func newCache(ttl time.Duration, max int64) *cache {
	return &cache{ttl: ttl, max: max, items: map[string]*list.Element{}, lru: list.New()}
}

// get returns a fresh entry.
func (c *cache) get(key string, now time.Time) (*Result, error, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, nil, false
	}
	e := el.Value.(*cacheEntry)
	if !now.Before(e.expires) {
		c.remove(el)
		return nil, nil, false
	}
	c.lru.MoveToFront(el)
	return e.res, e.err, true
}

// put keeps an answer, or a refusal, of size bytes.
func (c *cache) put(key string, res *Result, err error, size int64, now time.Time) {
	if size > c.max/4 {
		return // one answer never takes over the cache
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.remove(el)
	}
	el := c.lru.PushFront(&cacheEntry{key: key, res: res, err: err, size: size, expires: now.Add(c.ttl)})
	c.items[key] = el
	c.bytes += size
	for c.bytes > c.max {
		c.remove(c.lru.Back())
	}
}

func (c *cache) remove(el *list.Element) {
	e := el.Value.(*cacheEntry)
	c.lru.Remove(el)
	delete(c.items, e.key)
	c.bytes -= e.size
}

// size is what the cache holds, for tests and /metrics.
func (c *cache) size() (int, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items), c.bytes
}
