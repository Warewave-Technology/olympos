package promread

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/config"
)

// bigMatrix writes a query_range answer of about n bytes in 64 KiB pieces,
// with or without a Content-Length (security review v0.11, finding 2).
func bigMatrix(w http.ResponseWriter, n int, withLength bool) {
	var b strings.Builder
	b.WriteString(`{"status":"success","data":{"resultType":"matrix","result":[`)
	for i := 0; b.Len() < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"metric":{"__name__":"m","i":"%d"},"values":[`, i)
		for j := 0; j < 2000; j++ {
			if j > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `[%d,"%d.123456"]`, 1734600000+j, j)
		}
		b.WriteString(`]}`)
	}
	b.WriteString(`]}}`)
	s := b.String()
	if withLength {
		w.Header().Set("Content-Length", fmt.Sprint(len(s)))
	}
	f, _ := w.(http.Flusher)
	for off := 0; off < len(s); off += 64 << 10 {
		_, _ = w.Write([]byte(s[off:min(off+64<<10, len(s))]))
		if f != nil {
			f.Flush()
		}
	}
}

// An answer over metrics.maxResponseBytes is refused with its reason (422
// bytes), with or without a Content-Length, and another person's query in
// flight on the same cluster is not touched: the server's decoder stops
// first, because the agent's cap is the server's plus AgentSlack.
func TestOversizeAnswerIsRefusedAndOthersSurvive(t *testing.T) {
	for _, withLength := range []bool{false, true} {
		c := uuid.New()
		release := make(chan struct{})
		prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			switch r.Form.Get("query") {
			case "big":
				bigMatrix(w, 3<<20, withLength)
			case "slow":
				<-release
				bigMatrix(w, 200<<10, false)
			default:
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
			}
		})
		rd, dialer := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
		rd.Limits.MaxResponseBytes = 1 << 20
		rd.Limits.ExploreMaxSeries = 100000
		var wg sync.WaitGroup
		var slowErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := instant(c, "slow", "user:alice")
			q.Explore = true
			_, slowErr = rd.Do(context.Background(), q)
		}()
		time.Sleep(200 * time.Millisecond)
		_, bigErr := rd.Do(context.Background(), Query{Cluster: c, Principal: "user:mallory", Explore: true, Endpoint: EPQuery, Expr: "big"})
		close(release)
		wg.Wait()
		if ref, ok := AsRefusal(bigErr); !ok || ref.Limit != LimitBytes {
			t.Fatalf("length %v: an answer over the cap: %v", withLength, bigErr)
		}
		if slowErr != nil {
			t.Fatalf("length %v: a query in flight at the same time: %v", withLength, slowErr)
		}
		if n := dialer.dials.Load(); n != 1 {
			t.Fatalf("length %v: %d tunnels dialled, want 1 (the connection is kept)", withLength, n)
		}
	}
}

// A stream that fails (Prometheus breaks off its answer) resets that stream
// only: the cluster's connection and the other queries on it go on.
func TestOneStreamsFailureKeepsTheConnection(t *testing.T) {
	c := uuid.New()
	release := make(chan struct{})
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.Form.Get("query") {
		case "broken":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[`))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		case "slow":
			<-release
			bigMatrix(w, 200<<10, false)
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}
	})
	rd, dialer := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	var wg sync.WaitGroup
	var slowErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, slowErr = rd.Do(context.Background(), instant(c, "slow", "user:alice"))
	}()
	time.Sleep(200 * time.Millisecond)
	_, err := rd.Do(context.Background(), instant(c, "broken", "user:bob"))
	if u, ok := AsUnavailable(err); !ok || u.Reason != ReasonTunnel {
		t.Fatalf("a broken answer: %v", err)
	}
	close(release)
	wg.Wait()
	if slowErr != nil {
		t.Fatalf("a query in flight at the same time: %v", slowErr)
	}
	if _, err := rd.Do(context.Background(), instant(c, "up", "user:bob")); err != nil || dialer.dials.Load() != 1 {
		t.Fatalf("the next query: %v, %d tunnels", err, dialer.dials.Load())
	}
}

// An answer as large as metrics.maxResponseBytes may be is read on an idle
// cluster, never "busy": the ceiling is one cluster's share of the decoding
// budget (security review v0.11, finding 5).
func TestTheLargestAllowedAnswerFitsTheBudget(t *testing.T) {
	if config.MetricsCeilingMaxResponseBytes > DecodeBudget/4 {
		t.Fatalf("metrics.maxResponseBytes may be %d, one cluster decodes at most %d", config.MetricsCeilingMaxResponseBytes, DecodeBudget/4)
	}
	c := uuid.New()
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		bigMatrix(w, config.MetricsCeilingMaxResponseBytes-(1<<20), false)
	})
	rd, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	rd.Limits.MaxResponseBytes = config.MetricsCeilingMaxResponseBytes
	rd.Limits.ExploreMaxSeries = 10000
	if _, err := rd.Do(context.Background(), Query{Cluster: c, Principal: "user:a", Explore: true, Endpoint: EPQuery, Expr: "large"}); err != nil {
		t.Fatalf("an answer under the ceiling: %v", err)
	}
}
