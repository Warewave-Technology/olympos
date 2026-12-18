//go:build dev

package queues_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// Finding 13 (docs/security-review-v0.9.md, Verification of the rc.3
// fixes): a cluster's pages each decoded the whole stored snapshot, and
// nothing bounded how many did so at once. At the 32 MiB bound, 16 parallel
// GET /streams grew the heap by 1,102 MiB. Page reads now take one of
// queues.MaxSnapshotReads slots of the server, wait for one at most
// queues.SnapshotReadWait and answer 503 with Retry-After after that; each
// page reads only what it shows.

// pageCase is a page and how many read it at once.
type pageCase struct {
	path     string
	parallel int
}

func TestParallelPageReadsAtTheBound(t *testing.T) {
	r := newReadEnvWith(t, hostilePods("a", 128, 128))
	ctx := context.Background()
	var text, dests int
	if err := r.e.DB.QueryRow(ctx, `SELECT octet_length(data::text), jsonb_array_length(data->'destinations')
		FROM queue_snapshots WHERE queue_cluster_id = $1`, r.qc).Scan(&text, &dests); err != nil {
		t.Fatal(err)
	}
	t.Logf("row: %d streams, data %d MiB as text", dests, text>>20)
	if text < queues.MaxSnapshotBytes*3/4 {
		t.Fatalf("the row is only %d MiB", text>>20)
	}
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	get := func(path string) (int, string) {
		req, _ := http.NewRequest("GET", r.e.Srv.URL+path, nil)
		resp, err := viewer.HTTP.Do(req)
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, resp.Header.Get("Retry-After")
	}
	// At most MaxSnapshotReads read at once, whatever the number of
	// requests: 64 cost about what 16 do. What the three hold is at most
	// about 220 MiB (TestPagesOfStreamsAtTheBound); while many requests
	// cycle through the slots, the heap also holds what the collector has
	// not freed yet at GOGC=10: 64 subjects pages on this row measured 258
	// to 321 MiB (the page copies each subject into its arena).
	const oneBound, manyBound = 128 << 20, 352 << 20
	for _, p := range []pageCase{
		{path: "/api/v1/queues/clusters", parallel: 16},
		{path: r.path(""), parallel: 16},
		{path: r.path("/streams"), parallel: 16},
		{path: r.path("/stream?account=ACC00&name=nothing"), parallel: 16},
		{path: r.path("/consumers"), parallel: 16},
		{path: r.path("/accounts"), parallel: 16},
		{path: r.path("/connections"), parallel: 16},
		{path: r.path("/subjects"), parallel: 16},
		{path: r.path("/subjects"), parallel: 64},
		{path: r.path("/history?kind=server&server=n1&from=" + r.now.Add(-time.Hour).Format(time.RFC3339)), parallel: 16},
		{path: r.path("/alerts"), parallel: 16},
	} {
		name := strings.ReplaceAll(strings.TrimPrefix(p.path, "/api/v1/queues"), r.qc.String(), "{id}")
		if i := strings.Index(name, "&from="); i > 0 {
			name = name[:i]
		}
		var code int
		start := time.Now()
		one := heapPeak(func() { code, _ = get(p.path) })
		t.Logf("GET %s: %d in %s, heap +%d MiB", name, code, time.Since(start).Round(time.Millisecond), one>>20)
		if code != 200 && code != 404 {
			t.Errorf("GET %s alone: %d", name, code)
		}
		codes := map[int]int{}
		var mu sync.Mutex
		retry := ""
		start = time.Now()
		many := heapPeak(func() {
			var wg sync.WaitGroup
			for range p.parallel {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c, ra := get(p.path)
					mu.Lock()
					codes[c]++
					if c == http.StatusServiceUnavailable {
						retry = ra
					}
					mu.Unlock()
				}()
			}
			wg.Wait()
		})
		t.Logf("  %d at once: %v in %s, heap +%d MiB", p.parallel, codes, time.Since(start).Round(time.Millisecond), many>>20)
		if codes[http.StatusServiceUnavailable] > 0 && retry == "" {
			t.Errorf("GET %s: 503 without Retry-After", name)
		}
		if codes[200]+codes[404] == 0 {
			t.Errorf("GET %s: no request was served: %v", name, codes)
		}
		if one > oneBound || many > manyBound {
			t.Errorf("GET %s: heap +%d MiB alone, +%d MiB with %d at once", name, one>>20, many>>20, p.parallel)
		}
	}
}

// stallingListener's connections stand for clients that never read their
// answers, whatever the kernel's socket buffers would take: after the first
// 64 KiB, a write blocks until the connection's write deadline passes
// (os.ErrDeadlineExceeded, as a socket's would) or the connection closes.
type stallingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []*stallingConn
}

func (l *stallingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	sc := &stallingConn{Conn: c, closed: make(chan struct{}), changed: make(chan struct{}, 1)}
	l.mu.Lock()
	l.conns = append(l.conns, sc)
	l.mu.Unlock()
	return sc, nil
}

// closeAll closes the connections, which unblocks their writes (the
// client hangs up).
func (l *stallingListener) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
}

type stallingConn struct {
	net.Conn
	mu       sync.Mutex
	written  int
	deadline time.Time
	closed   chan struct{}
	once     sync.Once
	changed  chan struct{}
}

func (c *stallingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	select {
	case c.changed <- struct{}{}:
	default:
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *stallingConn) SetDeadline(t time.Time) error {
	_ = c.SetWriteDeadline(t)
	return c.Conn.SetDeadline(t)
}

func (c *stallingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *stallingConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.written += len(b)
	stall := c.written > 64<<10
	c.mu.Unlock()
	if !stall {
		return c.Conn.Write(b)
	}
	for {
		c.mu.Lock()
		d := c.deadline
		c.mu.Unlock()
		var expired <-chan time.Time
		if !d.IsZero() {
			if time.Until(d) <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			tm := time.NewTimer(time.Until(d))
			defer tm.Stop()
			expired = tm.C
		}
		select {
		case <-expired:
			return 0, os.ErrDeadlineExceeded
		case <-c.closed:
			return 0, net.ErrClosed
		case <-c.changed:
		}
	}
}

// TestStalledLookupsFreeTheirSlots (docs/security-review-v0.9.md finding
// 18): the subject lookup writes its answer in a snapshot read slot. A
// client that sent queues.MaxSnapshotReads lookups and never read the
// answers kept every slot for as long as it kept its connections open, and
// every page that reads a snapshot answered 503 for everyone meanwhile.
// The answer must now be written within queues.SnapshotWriteTimeout (10 s
// here, so that with the race detector a lookup still has time to write
// before it), as the pages' must, and the slots are freed then.
func TestStalledLookupsFreeTheirSlots(t *testing.T) {
	// A request waits 2 s for a slot: a lookup that finds one taken by
	// this test's own probe still gets it.
	defer queues.SetSlotTimes(2*time.Second, 10*time.Second)()
	r := newReadEnv(t)
	// Each pod answers /subsz with 1,024 subscriptions of 512-byte
	// subjects: the lookup's answer is about 2 MiB, far more than the
	// socket buffers hold.
	var b strings.Builder
	b.WriteString(`{"total":1024,"subscriptions_list":[`)
	for i := range 1024 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"account":"APP","subject":"%s%012d","qgroup":"","msgs":1,"cid":%d}`, strings.Repeat("o", 500), i, i)
	}
	b.WriteString(`]}`)
	subsz := []byte(b.String())
	for name, h := range r.g.pods {
		r.g.pods[name] = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/subsz" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(subsz)
				return
			}
			h.ServeHTTP(w, req)
		})
	}
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	other := r.e.Login(r.e.Principal("viewer2", "Member", "viewer@env=prod"))
	// The lookups go to the same API on a server whose connections stall
	// once 64 KiB are written (stallingListener); the probe to the usual
	// one. The answers are about 2 MiB.
	srv := httptest.NewUnstartedServer(r.e.Srv.Config.Handler)
	ln := &stallingListener{Listener: srv.Listener}
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	defer ln.closeAll() // first: a write still blocked would keep Close waiting
	get := func() int {
		resp, err := other.HTTP.Get(r.e.Srv.URL + r.path("/streams"))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	stalled := &http.Client{Jar: viewer.HTTP.Jar, Transport: &http.Transport{DisableKeepAlives: true}}
	start := time.Now()
	// What the lookups got: 200 once their headers are written (their
	// bodies then stall), anything else says why nothing stalls.
	var mu sync.Mutex
	var got []string
	for range queues.MaxSnapshotReads {
		go func() {
			req, _ := http.NewRequest("POST", srv.URL+r.path("/subject-lookup"),
				strings.NewReader(`{"subject":"orders.created","account":"APP"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CSRF-Token", viewer.CSRF)
			resp, err := stalled.Do(req)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				got = append(got, fmt.Sprintf("%s: %v", time.Since(start).Round(100*time.Millisecond), err))
				return
			}
			got = append(got, fmt.Sprintf("%s: %d", time.Since(start).Round(100*time.Millisecond), resp.StatusCode))
			_ = resp.Body.Close()
		}()
	}
	// The lookups ask the pods first, without a slot (longer with the race
	// detector), then take one each to write their answers, which stall.
	var stalledAt time.Time
	for stalledAt.IsZero() {
		if get() == http.StatusServiceUnavailable {
			stalledAt = time.Now()
		} else if time.Since(start) > time.Minute {
			mu.Lock()
			defer mu.Unlock()
			t.Fatalf("the lookups never took every slot: are their answers stalled? they got %q", got)
		} else {
			time.Sleep(100 * time.Millisecond)
		}
	}
	t.Logf("every slot taken %s after the lookups started", stalledAt.Sub(start).Round(100*time.Millisecond))
	// The connections stay open; the deadline frees the slots.
	for {
		code := get()
		if code == http.StatusOK {
			t.Logf("served %s after that", time.Since(stalledAt).Round(100*time.Millisecond))
			break
		}
		if time.Since(stalledAt) > 25*time.Second {
			t.Fatalf("still %d %s later: the stalled lookups keep the slots", code, time.Since(stalledAt).Round(time.Second))
		}
		time.Sleep(200 * time.Millisecond)
	}
}
