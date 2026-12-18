//go:build dev

package queues_test

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// The fix verification's case (b) of finding 10 (docs/security-review-v0.9.md,
// Verification of the fixes), end to end: three pods answer, through the
// tunnels, 40 accounts of 8 MiB /jsz of streams whose subjects, sources
// and names are made of characters encoding/json escapes. Before the fix
// one collection grew the heap by 1,951 MiB and stored a 63 MiB row, and
// each read of the row cost 197 MiB. The collection, the row and the
// pages that read it stay within their bounds.

func heapPeak(f func()) uint64 {
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	base := ms.HeapAlloc
	var peak uint64
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc)
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	f()
	close(done)
	wg.Wait()
	if peak < base {
		return 0
	}
	return peak - base
}

// hostilePods answer as three NATS servers whose /jsz per account is 8 MiB
// of streams with 64 subjects of subLen ch, 64 sources of srcLen ch and
// names with 200 ch (the full /jsz is over 8 MiB, so the agent could not
// read it).
func hostilePods(ch string, subLen, srcLen int) map[string]http.Handler {
	subject := strings.Repeat(ch, subLen)
	subs := `"subjects":[` + strings.Repeat(`"`+subject+`",`, 63) + `"` + subject + `"]`
	srcs := `"sources":[` + strings.Repeat(`{"name":"`+strings.Repeat(ch, srcLen)+`"},`, 63) + `{"name":"x"}]`
	var accounts []string
	answers := map[string][]byte{}
	for i := range 40 {
		acc := fmt.Sprintf("ACC%02d", i)
		accounts = append(accounts, `"`+acc+`"`)
		var b strings.Builder
		b.WriteString(`{"server_id":"S","account_details":[{"name":"` + acc + `","stream_detail":[`)
		for j := 0; ; j++ {
			it := fmt.Sprintf(`{"name":"%s-%d-%s","config":{%s,%s}}`, acc, j, strings.Repeat(ch, 200), subs, srcs)
			if j > 0 {
				it = "," + it
			}
			if b.Len()+len(it)+4 > queues.MaxResponse {
				break
			}
			b.WriteString(it)
		}
		b.WriteString(`]}]}`)
		answers[acc] = []byte(b.String())
	}
	h := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/varz":
				_, _ = w.Write([]byte(`{"server_name":"` + name + `","version":"2.11.4"}`))
			case "/healthz":
				_, _ = w.Write([]byte(`{"status":"ok"}`))
			case "/accountz":
				_, _ = w.Write([]byte(`{"accounts":[` + strings.Join(accounts, ",") + `]}`))
			case "/jsz":
				acc := r.URL.Query().Get("acc")
				if acc == "" {
					w.Header().Set("X-Olympos-Queue-Monitor", "failed")
					w.WriteHeader(http.StatusBadGateway)
					_, _ = w.Write([]byte("the answer is over 8 MiB"))
					return
				}
				_, _ = w.Write(answers[acc])
			default:
				_, _ = w.Write([]byte(`{}`))
			}
		})
	}
	return map[string]http.Handler{"n1": h("n1"), "n2": h("n2"), "n3": h("n3")}
}

func TestHostileSnapshotIntoPostgres(t *testing.T) {
	for _, c := range []struct {
		name           string
		ch             string
		subLen, srcLen int
		note           string
	}{
		{"escaped", "<", 512, 255, "memory: more than 112 MiB decoded"},
		{"plain", "a", 512, 255, "memory: more than 112 MiB decoded"},
		// Lists of 8 KiB, the most details kept: the snapshot is cut at
		// 32 MiB.
		{"full", "a", 128, 128, "snapshot: more than 32 MiB as JSON"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newReadEnvWith(t, hostilePods(c.ch, c.subLen, c.srcLen))
			// newReadEnvWith collected once; this is the next collection.
			r.now = r.now.Add(30 * time.Second)
			r.col.Alerts = &queues.Alerts{DB: r.e.DB, Log: quiet()}
			ctx := context.Background()
			start := time.Now()
			grew := heapPeak(func() {
				if err := r.col.CollectNow(ctx); err != nil {
					t.Fatal(err)
				}
			})
			took := time.Since(start)
			var text, clients, dests int
			var truncated string
			if err := r.e.DB.QueryRow(ctx, `SELECT (octet_length(cluster::text) + octet_length(nodes::text) + octet_length(destinations::text) + octet_length(readers::text) + octet_length(slow_clients::text)), octet_length(clients::text),
					json_array_length(destinations) FROM queue_snapshots WHERE queue_cluster_id = $1`, r.qc).
				Scan(&text, &clients, &dests); err != nil {
				t.Fatal(err)
			}
			_ = r.e.DB.QueryRow(ctx, `SELECT title FROM queue_findings WHERE queue_cluster_id = $1 AND rule = $2`, r.qc,
				queues.RuleCollectionTruncated).Scan(&truncated)
			t.Logf("collected and stored in %s, heap +%d MiB; row: %d streams, data %d MiB and clients %d KiB as text; %q",
				took, grew>>20, dests, text>>20, clients>>10, truncated)
			if n := queues.ServerHeld(); n != 0 {
				t.Fatalf("%d bytes still held after the collection", n)
			}
			// The parts are stored as written, what fit measured.
			if text+clients > queues.MaxSnapshotBytes {
				t.Fatalf("the row is %d MiB as text", (text+clients)>>20)
			}
			if !strings.HasPrefix(truncated, "Partly collected: ") || !strings.Contains(truncated, c.note) {
				t.Fatalf("finding %q", truncated)
			}
			if grew > 320<<20 {
				t.Fatalf("the collection grew the heap by %d MiB", grew>>20)
			}

			// What the pages that read the row cost: the overview reads a
			// summary of it, a cluster's page all of it.
			viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
			for _, p := range []struct {
				path  string
				bound uint64
			}{
				{"/api/v1/queues/clusters", 96 << 20},
				{"/api/v1/queues/clusters?q=nothing-like-it", 96 << 20},
				{r.path("/streams"), 192 << 20},
				{r.path(""), 192 << 20},
			} {
				start := time.Now()
				var code int
				grew := heapPeak(func() { code = viewer.Do("GET", p.path, nil, nil) })
				t.Logf("GET %s: %d in %s, heap +%d MiB", strings.TrimPrefix(p.path, "/api/v1/queues"), code, time.Since(start), grew>>20)
				if code != 200 || grew > p.bound {
					t.Fatalf("GET %s: %d, heap +%d MiB", p.path, code, grew>>20)
				}
			}
		})
	}
}
