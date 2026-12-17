//go:build dev

package queues_test

import (
	"context"
	"io"
	"net/http"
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
	// requests: 64 cost what 16 do.
	const oneBound, manyBound = 128 << 20, 320 << 20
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
