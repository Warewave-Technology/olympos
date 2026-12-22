package promread

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/gateway"
)

// What the check of an Explore query allocates is bounded by the query's
// length, whatever it says. A regex of counted repetitions, 16 KiB long,
// took 361 MiB of the server's memory before any slot or budget (security
// review of the v0.11 fixes, finding 15).
func TestReadExprMemoryIsBounded(t *testing.T) {
	fill := func(before, unit, after string) string {
		return before + strings.Repeat(unit, (MaxQueryBytes-len(before)-len(after))/len(unit)) + after
	}
	for name, q := range map[string]string{
		"counted repetitions": fill(`{__name__=~"`, "x{1000}", `"}`),
		"nested repetitions":  fill(`{__name__=~"`, "((x{10}){10}){9}", `"}`),
		"classes":             fill(`{__name__=~"`, `\\pL`, `"}`),
		"folded classes":      fill(`{__name__=~"(?i)`, `\\pL`, `"}`),
		"short, many classes": fill("", `{__name__=~"(?i)\\pL\\pL\\pL\\pL"}+`, "up"),
		"short, many":         fill("", `{__name__=~"(?i)`+strings.Repeat("(a|[^b])*", 26)+`"}+`, "up"),
		"alternation":         fill(`{__name__=~"`, "a|", `b"}`),
		"groups":              fill(`{__name__=~"`, "(a)*", `"}`),
		"strings":             fill("label_replace(up,", `"a",`, `"b")`),
		"parentheses":         fill("", "(", ""),
		"selectors":           fill("", "a+", "a"),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, _ = readExpr(q, 11000)
		runtime.ReadMemStats(&after)
		if got := after.TotalAlloc - before.TotalAlloc; got > 24<<20 {
			t.Errorf("%s: %d bytes of query allocated %d MiB", name, len(q), got>>20)
		}
	}
}

// Only a short, plain regex is tried: any other counts as naming some
// metrics, and the count of its series decides.
func TestNamesSome(t *testing.T) {
	for _, c := range []struct {
		op, v string
		want  bool
	}{
		{"=", "up", true}, {"!=", "up", false}, {"!~", "up", false},
		{"=~", ".+", false}, {"=~", ".*", false}, {"=~", "..+", false}, {"=~", "^.+$", false},
		{"=~", "node_.*", true}, {"=~", "up|kube_pod_info", true},
		{"=~", ".{1,}", true}, {"=~", `\w+`, true}, {"=~", strings.Repeat("a|", 200) + ".*", true}, {"=~", "(", true},
	} {
		if got := namesSome(c.op, c.v); got != c.want {
			t.Errorf("%s %.20q: %v", c.op, c.v, got)
		}
	}
}

// On a cluster whose 8 streams are all taken, one answer that cannot be
// read ends its own query only (finding 18).
func TestOneBadAnswerDoesNotEndTheOthers(t *testing.T) {
	c := uuid.New()
	hold := make(chan struct{})
	var held atomic.Int32
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if strings.HasPrefix(r.Form.Get("query"), "bad") {
			for held.Load() < PerCluster-1 {
				time.Sleep(time.Millisecond)
			}
			_, _ = w.Write([]byte(strings.Repeat("not json ", 40000)))
			return
		}
		held.Add(1)
		<-hold
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	})
	r, d := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	var wg sync.WaitGroup
	errs := make([]error, PerCluster-1)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = r.Do(context.Background(), instant(c, fmt.Sprintf("good%d", i), fmt.Sprintf("user:%d", i%4)))
		}()
	}
	_, err := r.Do(context.Background(), instant(c, "bad", "user:bad"))
	if u, ok := AsUnavailable(err); !ok || u.Reason != ReasonTunnel {
		t.Errorf("the bad answer: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	close(hold)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("query %d ended with the bad one: %v", i, err)
		}
	}
	if n := d.dials.Load(); n != 1 {
		t.Errorf("%d tunnels", n)
	}
}

// A connection whose streams are all taken is waited for, not replaced:
// replacing it would end the queries on it.
func TestAFullConnectionIsNotReplaced(t *testing.T) {
	c := uuid.New()
	hold := make(chan struct{})
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		<-hold
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	})
	r, d := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	first := make(chan error, 1)
	go func() {
		_, err := r.Do(context.Background(), instant(c, "first", "user:a"))
		first <- err
	}()
	for prom.hits.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	// Take what is left of the connection's streams, as streams that were
	// reset and not acknowledged yet do.
	g := r.gate(c)
	for g.conn.cc.ReserveNewRequest() {
	}
	_, err := r.Do(context.Background(), instant(c, "second", "user:b"))
	if u, ok := AsUnavailable(err); !ok || u.Reason != ReasonBusy {
		t.Errorf("on a full connection: %v", err)
	}
	close(hold)
	if err := <-first; err != nil {
		t.Errorf("the query on it: %v", err)
	}
	if n := d.dials.Load(); n != 1 {
		t.Errorf("%d tunnels", n)
	}
}

type panicDialer struct{}

func (panicDialer) DialPrometheus(context.Context, uuid.UUID, string, int64) (gateway.Conn, error) {
	panic("a bug")
}

// A panic while reading an answer fails that query, not the server: it is
// raised in a goroutine no request handler recovers (finding 21).
func TestAPanicFailsOneQuery(t *testing.T) {
	c := uuid.New()
	r, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: newFakeProm(t, nil)})
	r.Dialer = panicDialer{}
	for range PerCluster + 1 { // a slot kept by a panic would make the last busy
		_, err := r.Do(context.Background(), instant(c, "up", "user:a"))
		if _, unavailable := AsUnavailable(err); err == nil || unavailable || errors.Is(err, ErrTimeout) {
			t.Fatalf("a panic: %v", err)
		}
	}
}
