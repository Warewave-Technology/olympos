//go:build dev

package queues_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
	if err := r.e.DB.QueryRow(ctx, `SELECT (octet_length(cluster::text) + octet_length(nodes::text) + octet_length(destinations::text) + octet_length(readers::text) + octet_length(slow_clients::text)), json_array_length(destinations)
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

// TestStalledLookupsFreeTheirSlots (docs/security-review-v0.9.md finding
// 18): the subject lookup writes its answer in a snapshot read slot. A
// client that sent queues.MaxSnapshotReads lookups and never read the
// answers kept every slot for as long as it kept its connections open, and
// every page that reads a snapshot answered 503 for everyone meanwhile. The
// answer must now be written within queues.SnapshotWriteTimeout (15 s
// here), as the pages' must, and the slot is freed then. The lookup goes to
// a server whose connections stall once 64 KiB are written
// (stallingListener), and the test watches the server's slots
// (queues.SnapshotReadsTaken), so neither the kernel's socket buffers nor
// the machine's speed decide what it sees.
func TestStalledLookupsFreeTheirSlots(t *testing.T) {
	const deadline = 15 * time.Second
	defer queues.SetSlotTimes(queues.SnapshotReadWait, deadline)()
	r := newReadEnv(t)
	// Each pod answers /subsz with 1,024 subscriptions of 512-byte
	// subjects: the lookup's answer is about 2 MiB.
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
	srv := httptest.NewUnstartedServer(r.e.Srv.Config.Handler)
	ln := &stallingListener{Listener: srv.Listener}
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	defer ln.closeAll() // first: a write still blocked would keep Close waiting
	if n := queues.SnapshotReadsTaken(); n != 0 {
		t.Fatalf("%d slots taken before the lookup", n)
	}
	// The client gets the answer's status and then reads nothing: closing
	// the body would hang up, and the server's write would fail instead of
	// stalling.
	start := time.Now()
	type reply struct {
		status int
		err    error
	}
	done, hangUp := make(chan reply, 1), make(chan struct{})
	defer close(hangUp)
	go func() {
		req, _ := http.NewRequest("POST", srv.URL+r.path("/subject-lookup"), strings.NewReader(`{"subject":"orders.created","account":"APP"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", viewer.CSRF)
		c := &http.Client{Jar: viewer.HTTP.Jar, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := c.Do(req)
		if err != nil {
			done <- reply{err: err}
			return
		}
		done <- reply{status: resp.StatusCode}
		<-hangUp
		_ = resp.Body.Close()
	}()
	// The lookup reads the cluster in a slot it frees at once, asks the
	// pods without one, then takes one to write its answer, which stalls.
	// How long each part takes does not matter: the status reaches the
	// client with the answer's first bytes, so it may come before the stall,
	// which must then follow.
	stallBy := start.Add(2 * time.Minute)
	var takenAt time.Time
	for takenAt.IsZero() {
		select {
		case got := <-done:
			if got.err != nil || got.status != http.StatusOK {
				t.Fatalf("the lookup answered %d (%v), want 200 and a stalled answer", got.status, got.err)
			}
			stallBy = time.Now().Add(30 * time.Second)
		default:
		}
		if ln.blocked.Load() == 1 {
			if n := queues.SnapshotReadsTaken(); n != 1 {
				t.Fatalf("the stalled lookup holds %d slots, want 1", n)
			}
			takenAt = time.Now()
		} else if time.Now().After(stallBy) {
			t.Fatal("the lookup's answer never stalled")
		} else {
			time.Sleep(5 * time.Millisecond)
		}
	}
	// The connection stays open and reads nothing; the deadline frees the
	// slot.
	for queues.SnapshotReadsTaken() != 0 {
		if time.Since(takenAt) > deadline+10*time.Second {
			t.Fatalf("the slot is still taken %s after the answer stalled: the stalled lookup keeps it", time.Since(takenAt).Round(time.Second))
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("the slot was freed %s after the answer stalled", time.Since(takenAt).Round(100*time.Millisecond))
}
