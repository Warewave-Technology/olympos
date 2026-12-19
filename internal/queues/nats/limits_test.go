package nats

import (
	"context"
	"fmt"
	"net/url"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// The review's hostile monitors (docs/security-review-v0.9.md finding 1):
// small JSON that names very many objects, in answers of at most 8 MiB.
// What one collection holds in memory and keeps stays within its limits.

const answerCap = queues.MaxResponse

// hostile answers each path with what answer returns (by path without the
// query, then the full path and query).
type hostile struct {
	mu       sync.Mutex
	answer   func(pathQuery string) (queues.Response, error)
	requests int
	sem      chan struct{}
}

func newHostile(answer func(string) (queues.Response, error)) *hostile {
	return &hostile{answer: answer, sem: make(chan struct{}, 2)}
}

func (h *hostile) Pod(ctx context.Context, _ string) (queues.PodMonitor, error) {
	select {
	case h.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &hostilePod{h}, nil
}

type hostilePod struct{ h *hostile }

func (p *hostilePod) Get(_ context.Context, pathQuery string) (queues.Response, error) {
	p.h.mu.Lock()
	p.h.requests++
	p.h.mu.Unlock()
	return p.h.answer(pathQuery)
}

func (p *hostilePod) Close() { <-p.h.sem }

var bodies sync.Map // string → []byte, so that a fake answer is not copied at each read

func ok(body string) (queues.Response, error) {
	b, found := bodies.Load(body)
	if !found {
		b, _ = bodies.LoadOrStore(body, []byte(body))
	}
	return queues.Response{Status: 200, JSON: true, Body: b.([]byte)}, nil
}

// fill repeats item(i) inside prefix…suffix while the answer stays under
// 8 MiB, and returns it with the number of items.
func fill(prefix, suffix string, item func(i int) string) (string, int) {
	var b strings.Builder
	b.WriteString(prefix)
	n := 0
	for {
		it := item(n)
		if n > 0 {
			it = "," + it
		}
		if b.Len()+len(it)+len(suffix) > answerCap {
			break
		}
		b.WriteString(it)
		n++
	}
	b.WriteString(suffix)
	return b.String(), n
}

// a server that answers /varz and /healthz like one NATS server, and
// nothing else unless more says so.
func server(name string, more func(path, query string) (queues.Response, error)) func(string) (queues.Response, error) {
	return func(pq string) (queues.Response, error) {
		u, _ := url.Parse(pq)
		switch u.Path {
		case "/varz":
			return ok(`{"server_id":"S","server_name":"` + name + `","version":"2.11.4","now":"2026-12-16T00:00:00Z"}`)
		case "/healthz":
			return ok(`{"status":"ok"}`)
		}
		if more != nil {
			return more(u.Path, u.RawQuery)
		}
		return queues.Response{Status: 404, Body: []byte("not found")}, nil
	}
}

// peakHeap runs f and returns by how much the heap grew at most while it
// ran (sampled every few milliseconds). The GC runs at GOGC=10 meanwhile,
// so that the heap is close to what is live rather than what the pacer
// lets accumulate.
func peakHeap(f func()) uint64 {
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

const mib = 1 << 20

func collectHostile(t *testing.T, p *Provider, m queues.Monitor, pods ...string) (*queues.Snapshot, uint64, time.Duration) {
	t.Helper()
	var s *queues.Snapshot
	start := time.Now()
	grew := peakHeap(func() {
		var err error
		s, err = p.Collect(context.Background(), queues.Target{Name: "x", Pods: pods, Expected: len(pods)}, m)
		if err != nil {
			t.Fatal(err)
		}
		s.Held.Release() // as the collector does once it is stored
	})
	return s, grew, time.Since(start)
}

func truncated(s *queues.Snapshot, prefix string) bool {
	for _, l := range s.Truncated {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

// One 8 MiB /jsz of {"name":"sN","consumer_detail":[{"name":"c"}]}: before
// the fix, 163,454 streams and as many consumers and +372 MiB of heap.
func TestLimitsOneLargeJSZ(t *testing.T) {
	jsz, n := fill(`{"server_id":"S","now":"2026-12-16T00:00:00Z","account_details":[{"name":"APP","stream_detail":[`, `]}]}`,
		func(i int) string { return fmt.Sprintf(`{"name":"s%d","consumer_detail":[{"name":"c"}]}`, i) })
	if n < 150000 {
		t.Fatalf("only %d streams in the answer", n)
	}
	m := newHostile(server("n1", func(path, _ string) (queues.Response, error) {
		if path == "/jsz" {
			return ok(jsz)
		}
		return ok(`{}`)
	}))
	s, grew, took := collectHostile(t, &Provider{}, m, "n1")
	t.Logf("%d streams answered: kept %d streams and %d consumers; heap +%d MiB; %s", n, len(s.Destinations), len(s.Readers), grew/mib, took)
	if len(s.Destinations) != queues.DefaultMaxStreams || len(s.Readers) != queues.DefaultMaxStreams {
		t.Fatalf("%d streams, %d consumers", len(s.Destinations), len(s.Readers))
	}
	if !truncated(s, "streams: more than 5,000; 5,000 kept") {
		t.Fatalf("truncated %q", s.Truncated)
	}
	if grew > 64*mib {
		t.Fatalf("the heap grew by %d MiB", grew/mib)
	}
}

// The full /jsz fails, /accountz lists 40 accounts and each /jsz?acc=
// answers 8 MiB: before the fix, 6.3 million streams and +16.5 GiB.
func TestLimitsJSZPerAccount(t *testing.T) {
	var names []string
	for i := range 40 {
		names = append(names, fmt.Sprintf(`"ACC%02d"`, i))
	}
	// The answers are made before the collection, so that the heap it
	// measures is the collection's.
	answers := map[string][]byte{}
	for i := range 40 {
		acc := fmt.Sprintf("ACC%02d", i)
		a, _ := fill(`{"server_id":"S","account_details":[{"name":"`+acc+`","stream_detail":[`, `]}]}`,
			func(i int) string { return fmt.Sprintf(`{"name":"%s-%d","consumer_detail":[{"name":"c"}]}`, acc, i) })
		answers[acc] = []byte(a)
	}
	jszReads := 0
	var mu sync.Mutex
	m := newHostile(server("n1", func(path, query string) (queues.Response, error) {
		switch path {
		case "/accountz":
			return ok(`{"accounts":[` + strings.Join(names, ",") + `]}`)
		case "/jsz":
			q, _ := url.ParseQuery(query)
			acc := q.Get("acc")
			if acc == "" {
				return queues.Response{}, fmt.Errorf("agent: %w", queues.ErrMonitorFailed)
			}
			mu.Lock()
			defer mu.Unlock()
			jszReads++
			return queues.Response{Status: 200, JSON: true, Body: answers[acc]}, nil
		}
		return ok(`{}`)
	}))
	s, grew, took := collectHostile(t, &Provider{}, m, "n1")
	t.Logf("%d /jsz?acc= read; kept %d streams and %d consumers; heap +%d MiB; %s; %q", jszReads, len(s.Destinations), len(s.Readers),
		grew/mib, took, s.Truncated)
	// 64 MiB per pod: 8 answers of 8 MiB, then nothing more is read.
	if jszReads > queues.MaxPodAnswerBytes/answerCap+1 {
		t.Fatalf("%d answers of 8 MiB read from one pod", jszReads)
	}
	if len(s.Destinations) != queues.DefaultMaxStreams || len(s.Readers) > queues.DefaultMaxConsumers {
		t.Fatalf("%d streams, %d consumers", len(s.Destinations), len(s.Readers))
	}
	if !truncated(s, "streams:") || !truncated(s, "answers: more than 64 MiB") {
		t.Fatalf("truncated %q", s.Truncated)
	}
	if grew > 96*mib {
		t.Fatalf("the heap grew by %d MiB", grew/mib)
	}
}

// Every other list of every answer is decoded up to its bound, however
// many tiny elements the answer has; three pods answer alike.
func TestLimitsTinyElements(t *testing.T) {
	empties := func(prefix, suffix string) string {
		s, _ := fill(prefix, suffix, func(int) string { return "{}" })
		return s
	}
	routez := empties(`{"num_routes":1,"routes":[`, `]}`)
	leafz := `{"leafnodes":3,"leafs":[` + strings.Repeat(`{},`, 100000) + `{}]}`
	accstatz := empties(`{"account_statz":[{"acc":"A0","conns":5000000},`, `]}`)
	connz := empties(`{"total":5000000,"connections":[`, `]}`)
	closed := empties(`{"connections":[`, `]}`)
	accountz, _ := fill(`{"accounts":[`, `]}`, func(i int) string { return fmt.Sprintf(`"A%d"`, i) })
	gatewayz, _ := fill(`{"outbound_gateways":{`, `}}`, func(i int) string { return fmt.Sprintf(`"g%d":{}`, i) })
	jsz := `{"server_id":"S","meta_cluster":{"leader":"n1","replicas":[` + strings.Repeat(`{},`, 200000) + `{}]},` +
		`"account_details":[{"name":"APP","stream_detail":[{"name":"ORDERS","cluster":{"leader":"n1","replicas":[` +
		strings.Repeat(`{},`, 100000) + `{}]},"config":{"subjects":[` + strings.Repeat(`"x",`, 100000) + `"x"],"sources":[` +
		strings.Repeat(`{},`, 100000) + `{}]},"consumer_detail":[{"name":"c","config":{"filter_subjects":[` +
		strings.Repeat(`"y",`, 100000) + `"y"]}}]}]}]}`
	more := func(path, query string) (queues.Response, error) {
		switch path {
		case "/routez":
			return ok(routez)
		case "/leafz":
			return ok(leafz)
		case "/accstatz":
			return ok(accstatz)
		case "/accountz":
			return ok(accountz)
		case "/gatewayz":
			return ok(gatewayz)
		case "/jsz":
			return ok(jsz)
		case "/connz":
			if strings.Contains(query, "state=closed") {
				return ok(closed)
			}
			return ok(connz)
		}
		return ok(`{}`)
	}
	m := newHostile(func(pq string) (queues.Response, error) {
		if strings.HasPrefix(pq, "/varz") {
			return ok(`{"server_name":"n1","slow_consumers":5}`)
		}
		return server("n1", more)(pq)
	})
	p := &Provider{Limits: queues.Limits{Accounts: 20, Connections: 500}}
	s, grew, took := collectHostile(t, p, m, "n1", "n2", "n3")
	t.Logf("heap +%d MiB; %s; %d requests; %q", grew/mib, took, m.requests, s.Truncated)
	cd := details[ClusterDetails](t, s.Cluster.Details)
	nd := details[NodeDetails](t, s.Nodes[0].Details)
	d := details[DestinationDetails](t, s.Destinations[0].Details)
	r := details[ReaderDetails](t, s.Readers[0].Details)
	switch {
	case len(cd.Accounts) != 20:
		t.Errorf("%d accounts kept", len(cd.Accounts))
	case len(s.Clients) != 500:
		t.Errorf("%d connections kept", len(s.Clients))
	case len(nd.GatewaysOutbound) != 256:
		t.Errorf("%d gateways", len(nd.GatewaysOutbound))
	case len(cd.MetaPeers) > 256 || len(d.Peers) > 8 || len(d.Subjects) > 64 || d.SubjectsTotal != 100001 || len(d.Sources) > 64:
		t.Errorf("stream: %d meta peers, %d peers, %d subjects of %d, %d sources", len(cd.MetaPeers), len(d.Peers), len(d.Subjects),
			d.SubjectsTotal, len(d.Sources))
	case len(r.FilterSubjects) > 16 || r.FilterSubjectsTotal != 100001:
		t.Errorf("%d filter subjects of %d", len(r.FilterSubjects), r.FilterSubjectsTotal)
	case len(s.SlowClients) != 0:
		t.Errorf("%d slow clients from empty closed connections", len(s.SlowClients))
	case !truncated(s, "accounts: ") || !truncated(s, "connections: more than 500"):
		t.Errorf("truncated %q", s.Truncated)
	}
	if grew > 128*mib {
		t.Fatalf("the heap grew by %d MiB", grew/mib)
	}
	// The node lists at most 32 failed reads.
	if len(nd.Errors) > maxErrs+1 {
		t.Fatalf("%d errors", len(nd.Errors))
	}
}

// The limits are settable; what a provider returns over them is cut by
// Apply before anything is stored.
func TestLimitsSettable(t *testing.T) {
	jsz, _ := fill(`{"server_id":"S","account_details":[{"name":"APP","stream_detail":[`, `]}]}`,
		func(i int) string {
			return fmt.Sprintf(`{"name":"s%d","consumer_detail":[{"name":"a"},{"name":"b"},{"name":"c"}]}`, i)
		})
	m := newHostile(server("n1", func(path, _ string) (queues.Response, error) {
		if path == "/jsz" {
			return ok(jsz)
		}
		return ok(`{}`)
	}))
	lim := queues.Limits{Streams: 100, Consumers: 250}
	s, _, _ := collectHostile(t, &Provider{Limits: lim}, m, "n1")
	if len(s.Destinations) != 100 || len(s.Readers) != 250 || !truncated(s, "consumers: more than 250") {
		t.Fatalf("%d streams, %d consumers, %q", len(s.Destinations), len(s.Readers), s.Truncated)
	}
	// Apply holds any snapshot within the limits.
	s, _, _ = collectHostile(t, &Provider{}, m, "n1")
	lim.Apply(s)
	if len(s.Destinations) != 100 || len(s.Readers) != 250 || !truncated(s, "streams: 5,000 found, 100 kept") {
		t.Fatalf("apply: %d streams, %d consumers, %q", len(s.Destinations), len(s.Readers), s.Truncated)
	}
	for _, r := range s.Readers {
		if !strings.HasPrefix(r.Destination, "s") {
			t.Fatal(r.Destination)
		}
	}
}

// Eight hostile clusters collected at once (queues.MaxCollections) hold no
// more than the server's budget together, and give it all back.
func TestLimitsManyClustersAtOnce(t *testing.T) {
	var names []string
	answers := map[string][]byte{}
	for i := range 40 {
		acc := fmt.Sprintf("ACC%02d", i)
		names = append(names, `"`+acc+`"`)
		a, _ := fill(`{"server_id":"S","account_details":[{"name":"`+acc+`","stream_detail":[`, `]}]}`,
			func(i int) string {
				return fmt.Sprintf(`{"name":"%s-%d","config":{"subjects":["a.%d","b.%d"]},"consumer_detail":[{"name":"c%d"}]}`, acc, i, i, i, i)
			})
		answers[acc] = []byte(a)
	}
	monitor := func() queues.Monitor {
		return newHostile(server("n1", func(path, query string) (queues.Response, error) {
			switch path {
			case "/accountz":
				return ok(`{"accounts":[` + strings.Join(names, ",") + `]}`)
			case "/jsz":
				q, _ := url.ParseQuery(query)
				if q.Get("acc") == "" {
					return queues.Response{}, fmt.Errorf("agent: %w", queues.ErrMonitorFailed)
				}
				return queues.Response{Status: 200, JSON: true, Body: answers[q.Get("acc")]}, nil
			}
			return ok(`{}`)
		}))
	}
	var peakHeld int64
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			peakHeld = max(peakHeld, queues.ServerHeld())
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	snaps := make([]*queues.Snapshot, queues.MaxCollections)
	grew := peakHeap(func() {
		var wg sync.WaitGroup
		for i := range snaps {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, err := (&Provider{}).Collect(context.Background(), queues.Target{Pods: []string{"n1", "n2", "n3"}, Expected: 3}, monitor())
				if err != nil {
					t.Error(err)
				}
				snaps[i] = s
			}()
		}
		wg.Wait()
	})
	close(stop)
	<-stopped
	notes := map[string]int{}
	for _, s := range snaps {
		for _, l := range s.Truncated {
			notes[l]++
		}
		if len(s.Destinations) > queues.DefaultMaxStreams {
			t.Fatalf("%d streams", len(s.Destinations))
		}
	}
	t.Logf("held at most %d MiB together; heap +%d MiB; %v", peakHeld/mib, grew/mib, notes)
	if peakHeld > queues.MaxServerHeldBytes {
		t.Fatalf("held %d MiB", peakHeld/mib)
	}
	// The snapshots hold their part until the collector has stored them.
	var snapHeld int64
	for _, s := range snaps {
		snapHeld += s.Held.Bytes()
	}
	if n := queues.ServerHeld(); n != snapHeld || n > queues.MaxCollections*queues.MaxSnapshotBytes {
		t.Fatalf("%d bytes counted after the collections, %d of them by the snapshots", n, snapHeld)
	}
	for _, s := range snaps {
		s.Held.Release()
	}
	if n := queues.ServerHeld(); n != 0 {
		t.Fatalf("%d bytes still counted after the snapshots were stored", n)
	}
	if grew > 384*mib {
		t.Fatalf("the heap grew by %d MiB", grew/mib)
	}
}

// What the collections under way hold together is bounded and shared
// fairly (docs/security-review-v0.9.md finding 14): a collection that would
// go over is refused and says so, each collection may always hold its
// share whatever the others hold, and a collection gives back what it held.
func TestServerHeldBudget(t *testing.T) {
	a, b, c := newBudget(queues.Limits{}), newBudget(queues.Limits{}), newBudget(queues.Limits{})
	if !a.keep(queues.MaxCollectionHeldBytes) || a.keep(1) {
		t.Fatal("one collection holds up to its own budget, not more")
	}
	// a borrowed 112 MiB of the pool; b borrows the other 16 MiB.
	rest := int64(queues.PoolHeldBytes - (queues.MaxCollectionHeldBytes - queues.ShareHeldBytes))
	if !b.keep(queues.ShareHeldBytes+rest) || b.keep(1) || !b.spent(&podResult{}) {
		t.Fatalf("server: %d MiB", queues.ServerHeld()/mib)
	}
	// The pool is spent, yet c still holds its share.
	if !c.keep(queues.ShareHeldBytes) || c.keep(1) || !c.spent(&podResult{}) {
		t.Fatalf("server: %d MiB; c holds %d MiB", queues.ServerHeld()/mib, c.held/mib)
	}
	s := &queues.Snapshot{}
	c.notes(s)
	if !truncated(s, "memory: this collection held its 16 MiB and the collections under way on this server the other 128 MiB") {
		t.Fatalf("%q", s.Truncated)
	}
	a.release()
	if !c.keep(1) || c.spent(&podResult{}) {
		t.Fatal("released memory is not given back")
	}
	b.release()
	c.release()
	if n := queues.ServerHeld(); n != 0 {
		t.Fatalf("%d bytes still counted", n)
	}
}

// A panic while one pod is read reaches the caller's goroutine, where the
// collector recovers it, instead of ending the process.
func TestPanicReachesTheCaller(t *testing.T) {
	m := newHostile(server("n1", func(string, string) (queues.Response, error) { panic("a bug on a hostile answer") }))
	defer func() {
		if p := recover(); p == nil || !strings.Contains(fmt.Sprint(p), "a bug on a hostile answer") {
			t.Fatalf("recovered %v", p)
		}
		if n := queues.ServerHeld(); n != 0 {
			t.Fatalf("%d bytes still counted", n)
		}
	}()
	_, _ = (&Provider{}).Collect(context.Background(), queues.Target{Pods: []string{"n1", "n2"}}, m)
	t.Fatal("no panic")
}

// benignJSZ is an honest cluster's /jsz: n streams, each with a consumer,
// the details an ordinary stream has.
func benignJSZ(n, consumers int) []byte {
	var b strings.Builder
	b.WriteString(`{"server_id":"S","now":"2026-12-16T00:00:00Z","streams":` + fmt.Sprint(n) + `,"consumers":` + fmt.Sprint(n*consumers) +
		`,"account_details":[{"name":"APP","stream_detail":[`)
	for i := range n {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name":"orders-%d","created":"2026-12-01T00:00:00Z","cluster":{"name":"c","leader":"b1","replicas":[{"name":"b2","current":true,"active":1000000},{"name":"b3","current":true,"active":1000000}]},`+
			`"config":{"name":"orders-%d","subjects":["orders.%d.>","audit.%d.>"],"retention":"limits","max_consumers":-1,"max_msgs":-1,"max_bytes":1073741824,"max_age":604800000000000,"max_msgs_per_subject":-1,"max_msg_size":-1,"discard":"old","storage":"file","num_replicas":3,"duplicate_window":120000000000},`+
			`"state":{"messages":%d,"bytes":%d,"first_seq":1,"first_ts":"2026-12-10T00:00:00Z","last_seq":%d,"last_ts":"2026-12-16T00:00:00Z","num_subjects":12,"consumer_count":1},`+
			`"consumer_detail":[`, i, i, i, i, 1000+i, 100000+i, 1000+i)
		for j := range consumers {
			if j > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"stream_name":"orders-%d","name":"worker-%d","created":"2026-12-01T00:00:00Z","config":{"durable_name":"worker-%d","deliver_policy":"all","ack_policy":"explicit","ack_wait":30000000000,"max_deliver":-1,"filter_subject":"orders.%d.>","max_ack_pending":1000},`+
				`"delivered":{"consumer_seq":100,"stream_seq":100},"ack_floor":{"consumer_seq":99,"stream_seq":99},"num_ack_pending":1,"num_redelivered":0,"num_waiting":1,"num_pending":0,"cluster":{"name":"c","leader":"b1"}}`,
				i, j, j, i)
		}
		b.WriteString(`]}`)
	}
	b.WriteString(`]}]}`)
	return []byte(b.String())
}

// TestServerBudgetIsFair: the reviewer's case of finding 14
// (docs/security-review-v0.9.md, Verification of the rc.3 fixes). Three
// hostile collections stall in /jsz while holding all they may; meanwhile
// an honest cluster of 3,000 streams is collected. Before, the three held
// 255 MiB of the server's 256 and the honest cluster kept 0 streams and 0
// consumers. Each collection now has a share the others cannot take.
func TestServerBudgetIsFair(t *testing.T) {
	// Streams with long subjects and sources: what they decode to fills
	// the memory budgets long before the stream limit.
	answers, names := escapedAnswers("a", "b", "c", 512, 255)
	stall := make(chan struct{})
	hostileMonitor := func() queues.Monitor {
		h := newHostile(nil)
		h.sem = make(chan struct{}, 3)
		h.answer = func(pq string) (queues.Response, error) {
			return server("h", func(path, query string) (queues.Response, error) {
				switch path {
				case "/accountz":
					return ok(`{"accounts":[` + strings.Join(names, ",") + `]}`)
				case "/jsz":
					q, _ := url.ParseQuery(query)
					if q.Get("acc") == "" {
						return queues.Response{}, fmt.Errorf("agent: %w", queues.ErrMonitorFailed)
					}
					return queues.Response{Status: 200, JSON: true, Body: answers[q.Get("acc")]}, nil
				}
				return ok(`{}`)
			})(pq)
		}
		return h
	}
	// The third pod of each hostile collection stalls in its first /jsz,
	// so that the collection holds what the other two decoded.
	stalling := func(m queues.Monitor) queues.Monitor { return stallPod{m, "h3", stall} }
	var wg sync.WaitGroup
	hostile := make([]*queues.Snapshot, 3)
	for i := range hostile {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := (&Provider{}).Collect(context.Background(), queues.Target{Pods: []string{"h1", "h2", "h3"}, Expected: 3},
				stalling(hostileMonitor()))
			if err != nil {
				t.Error(err)
				return
			}
			hostile[i] = s
		}()
	}
	defer func() {
		close(stall)
		wg.Wait()
		for _, s := range hostile {
			s.Held.Release()
		}
		if n := queues.ServerHeld(); n != 0 {
			t.Errorf("%d bytes still counted", n)
		}
	}()
	// Until the hostile collections hold all they can.
	held, still := int64(0), time.Now()
	for deadline := time.Now().Add(30 * time.Second); time.Since(still) < 500*time.Millisecond; {
		if time.Now().After(deadline) {
			t.Fatalf("the hostile collections still take memory after 30 s: %d MiB", queues.ServerHeld()/mib)
		}
		if n := queues.ServerHeld(); n != held {
			held, still = n, time.Now()
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("three stalled hostile collections hold %d MiB", held/mib)
	if held > queues.MaxServerHeldBytes-(queues.MaxCollections-3)*queues.ShareHeldBytes {
		t.Fatalf("they hold %d MiB, part of the other collections' shares", held/mib)
	}

	body := benignJSZ(3000, 1)
	honest := newHostile(server("b", func(path, query string) (queues.Response, error) {
		if path == "/jsz" {
			return queues.Response{Status: 200, JSON: true, Body: body}, nil
		}
		return ok(`{}`)
	}))
	s, err := (&Provider{}).Collect(context.Background(), queues.Target{Pods: []string{"b1"}, Expected: 1}, honest)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the honest cluster held %d MiB: %d streams, %d consumers; %q", s.Held.Bytes()/mib, len(s.Destinations),
		len(s.Readers), s.Truncated)
	s.Held.Release()
	if len(s.Destinations) != 3000 || len(s.Readers) != 3000 || len(s.Truncated) > 0 {
		t.Fatalf("the honest cluster kept %d streams and %d consumers: %q", len(s.Destinations), len(s.Readers), s.Truncated)
	}
}

// stallPod is m, whose pod pod stalls in /jsz until stall is closed.
type stallPod struct {
	m     queues.Monitor
	pod   string
	stall chan struct{}
}

func (s stallPod) Pod(ctx context.Context, pod string) (queues.PodMonitor, error) {
	pm, err := s.m.Pod(ctx, pod)
	if err != nil || pod != s.pod {
		return pm, err
	}
	return stalled{pm, s.stall}, nil
}

type stalled struct {
	queues.PodMonitor
	stall chan struct{}
}

func (s stalled) Get(ctx context.Context, pq string) (queues.Response, error) {
	if strings.HasPrefix(pq, "/jsz") {
		<-s.stall
	}
	return s.PodMonitor.Get(ctx, pq)
}
