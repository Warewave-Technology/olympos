//go:build dev

package queues_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/apitest"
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

// stalledConn writes its requests and never reads the answers.
type stalledConn struct {
	net.Conn
	stop chan struct{}
}

func (c *stalledConn) Read([]byte) (int, error) {
	<-c.stop
	return 0, net.ErrClosed
}

// stalledClient is an HTTP client, signed in as v, whose connections never
// read their answers (a receive buffer of 1 KiB), until stop is closed.
func stalledClient(v *apitest.Client, stop chan struct{}) (*http.Client, func()) {
	var conns []net.Conn
	var mu sync.Mutex
	c := &http.Client{Jar: v.HTTP.Jar, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Control: func(_, _ string, rc syscall.RawConn) error {
				return rc.Control(func(fd uintptr) { _ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1024) })
			}}
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			return &stalledConn{Conn: c, stop: stop}, nil
		}}}
	return c, func() {
		close(stop)
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	}
}

// TestStalledLookupsFreeTheirSlots (docs/security-review-v0.9.md finding
// 18): the subject lookup writes its answer in a snapshot read slot. A
// client that sent queues.MaxSnapshotReads lookups and never read the
// answers kept every slot for as long as it kept its connections open, and
// every page that reads a snapshot answered 503 for everyone meanwhile.
// The answer must now be written within queues.SnapshotWriteTimeout (3 s
// here), as the pages' must, and the slots are freed then.
func TestStalledLookupsFreeTheirSlots(t *testing.T) {
	// A request waits 2 s for a slot: a lookup that finds one taken by
	// this test's own probe still gets it.
	defer queues.SetSlotTimes(2*time.Second, 3*time.Second)()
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
	// The same API on a server whose connections have a 4 KiB send buffer:
	// the kernel's buffers, which Linux grows to megabytes, must not take
	// the whole answer, or nothing would stall.
	srv := httptest.NewUnstartedServer(r.e.Srv.Config.Handler)
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetWriteBuffer(4096)
		}
		return ctx
	}
	srv.Start()
	defer srv.Close()
	get := func() int {
		resp, err := other.HTTP.Get(srv.URL + r.path("/streams"))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	stalled, closeAll := stalledClient(viewer, make(chan struct{}))
	defer closeAll()
	start := time.Now()
	for range queues.MaxSnapshotReads {
		go func() {
			req, _ := http.NewRequest("POST", srv.URL+r.path("/subject-lookup"),
				strings.NewReader(`{"subject":"orders.created","account":"APP"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CSRF-Token", viewer.CSRF)
			if resp, err := stalled.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}()
	}
	// The lookups ask the pods first, without a slot (longer with the race
	// detector), then take one each to write their answers, which stall.
	var stalledAt time.Time
	for stalledAt.IsZero() {
		if get() == http.StatusServiceUnavailable {
			stalledAt = time.Now()
		} else if time.Since(start) > time.Minute {
			t.Fatal("the lookups never took every slot: are their answers stalled?")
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
		if time.Since(stalledAt) > 15*time.Second {
			t.Fatalf("still %d %s later: the stalled lookups keep the slots", code, time.Since(stalledAt).Round(time.Second))
		}
		time.Sleep(200 * time.Millisecond)
	}
}
