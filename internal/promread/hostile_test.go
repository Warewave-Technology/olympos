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
		// Go folds the case of each character of a class: 45 ms for one
		// from A to U+1E942, and 60 fit in a query (finding 25).
		"short, wide classes": fill("", `{__name__=~"(?i)[A-`+"\U0001E942"+`]`+strings.Repeat("[A-\U0001E942]", 30)+`"}+`, "up"),
		"short, ASCII":        fill("", `{__name__=~"(?i)`+strings.Repeat("[!-~]", 45)+`"}+`, "up"),
		"alternation":         fill(`{__name__=~"`, "a|", `b"}`),
		"groups":              fill(`{__name__=~"`, "(a)*", `"}`),
		"strings":             fill("label_replace(up,", `"a",`, `"b")`),
		"strings, nested":     strings.Repeat("(", 4096) + strings.Repeat(`""`, 4095) + strings.Repeat(")", 4096),
		"a string a level":    strings.Repeat(`(""`, 4095) + strings.Repeat(")", 4095),
		"parentheses":         fill("", "(", ""),
		"selectors":           fill("", "a+", "a"),
	} {
		start := time.Now()
		if got := allocated(q); got > 24<<20 {
			t.Errorf("%s: %d bytes of query allocated %d MiB", name, len(q), got>>20)
		}
		if took := time.Since(start); took > maxCheckTime {
			t.Errorf("%s: took %v", name, took)
		}
	}
}

// maxCheckTime is far above what the check of a query takes (a few
// milliseconds), as the tests also run under the race detector.
const maxCheckTime = time.Second

// The same for every pair of the lexer's pieces, one after the other,
// alternating, and closed again: strings inside nested parentheses took
// 517 MiB, which no test of either alone showed (finding 23).
func TestReadExprMemoryIsBoundedForEveryPair(t *testing.T) {
	pieces := []string{"(", `(""`, `""`, `"a",`, "sum(", "label_replace(", `label_join(up,"a","",`, "sum by (a) (", "a+", "up{",
		`{a="b"}+`, `{__name__=~"a|b"}+`, "[", "[5m]", "[1h:1m]", "offset 5m ", "@ 1 ", "{", ",", ")", "#", "# \n"}
	var most uint64
	for _, a := range pieces {
		for _, b := range pieces {
			n := MaxQueryBytes / (len(a) + len(b) + 2)
			for _, q := range []string{
				strings.Repeat(a, n) + strings.Repeat(b, n),
				strings.Repeat(a, n) + strings.Repeat(b, n) + strings.Repeat(")", n),
				strings.Repeat(a+b, n) + strings.Repeat(")", n),
				strings.Repeat(a+b+")", n),
			} {
				start := time.Now()
				got := allocated(q)
				if took := time.Since(start); took > maxCheckTime {
					t.Errorf("%q and %q, %d times each: took %v", a, b, n, took)
				}
				most = max(most, got)
				if got > 24<<20 {
					t.Errorf("%q and %q, %d times each: allocated %d MiB", a, b, n, got>>20)
				}
			}
		}
	}
	t.Logf("at most %d KiB", most>>10)
}

// allocated is how many bytes the check of a query allocates.
func allocated(q string) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, _ = readExpr(q, 11000)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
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
		{"=~", ".{1,}", true}, {"=~", `\w+`, true}, {"=~", "[a-é].*|.*", true}, {"=~", strings.Repeat("a|", 200) + ".*", true}, {"=~", "(", true},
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
