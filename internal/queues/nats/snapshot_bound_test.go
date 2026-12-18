package nats

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// The fix verification's hostile answers (docs/security-review-v0.9.md,
// Verification of the fixes, findings 10 and 11): a snapshot built from
// bounded answers can still be large once encoded, and matching the
// connections against the push consumers can be quadratic. What one
// collection builds, stores and costs stays within its bounds.

// stored is the JSON a snapshot is stored as (its parts and connections,
// as queues.MarshalSnapshot measures them), and what encoding it cost.
func stored(t *testing.T, s *queues.Snapshot) (int, uint64) {
	t.Helper()
	var n int
	grew := peakHeap(func() {
		data, clients, err := queues.MarshalSnapshot(s)
		if err != nil {
			t.Fatal(err)
		}
		n = len(data) + len(clients)
	})
	return n, grew
}

// One 8 MiB /jsz of push consumers on deliver subject d, and 32 connections
// named with 255 '<' and subscribed to d. Before the fix: 640,000 client
// names, 970 MiB of consumer JSON and +2,940 MiB of heap to encode it.
func TestSnapshotReaderClientFanOut(t *testing.T) {
	jsz, n := fill(`{"server_id":"S","now":"2026-12-16T00:00:00Z","account_details":[{"name":"APP","stream_detail":[{"name":"S","consumer_detail":[`, `]}]}]}`,
		func(i int) string { return fmt.Sprintf(`{"name":"c%d","config":{"deliver_subject":"d"}}`, i) })
	name := strings.Repeat("<", maxName)
	var cs []string
	for i := range 32 {
		cs = append(cs, fmt.Sprintf(`{"cid":%d,"ip":"10.0.0.%d","name":"%s","subscriptions_list_detail":[{"subject":"d"}]}`, i, i, name))
	}
	connz := `{"total":32,"connections":[` + strings.Join(cs, ",") + `]}`
	m := newHostile(server("n1", func(path, _ string) (queues.Response, error) {
		switch path {
		case "/jsz":
			return ok(jsz)
		case "/accountz":
			return ok(`{"accounts":["APP"]}`)
		case "/connz":
			return ok(connz)
		case "/accstatz":
			return ok(`{"account_statz":[{"acc":"APP","conns":32}]}`)
		}
		return ok(`{}`)
	}))
	s, grew, took := collectHostile(t, &Provider{}, m, "n1")
	queues.Limits{}.Apply(s)
	refs := 0
	for _, r := range s.Readers {
		refs += len(r.Clients)
		if len(r.Clients) > maxReaderClients {
			t.Fatalf("a consumer names %d clients", len(r.Clients))
		}
	}
	size, grewM := stored(t, s)
	t.Logf("%d consumers answered; kept %d with %d client names; collect heap +%d MiB, %s; stored %d MiB (encode heap +%d MiB); %q",
		n, len(s.Readers), refs, grew/mib, took, size/mib, grewM/mib, s.Truncated)
	if refs > maxClientRefs || !truncated(s, "consumer clients: 10,000 named") {
		t.Fatalf("%d client names, %q", refs, s.Truncated)
	}
	if size > queues.MaxSnapshotBytes {
		t.Fatalf("the snapshot is %d MiB as JSON", size/mib)
	}
	if grew > 96*mib || grewM > uint64(size)+24*mib {
		t.Fatalf("the heap grew by %d MiB to collect, %d MiB to encode", grew/mib, grewM/mib)
	}
}

// Six pods answer, for each of 40 accounts, 8 MiB of streams with 64
// subjects of 512 '>' and 64 sources of 255 '<', named with 200 '&'.
// Before the fix the snapshot grew six times as JSON (escaping), and the
// collection grew the heap by about 2 GiB.
func TestSnapshotEscapedText(t *testing.T) {
	answers, accounts := escapedAnswers(">", "<", "&", maxSubject, maxName)
	m := newHostile(server("n", func(path, query string) (queues.Response, error) {
		switch path {
		case "/accountz":
			return ok(`{"accounts":[` + strings.Join(accounts, ",") + `]}`)
		case "/jsz":
			q, _ := url.ParseQuery(query)
			if q.Get("acc") == "" {
				return queues.Response{}, fmt.Errorf("agent: %w", queues.ErrMonitorFailed)
			}
			return queues.Response{Status: 200, JSON: true, Body: answers[q.Get("acc")]}, nil
		}
		return ok(`{}`)
	}))
	s, grew, took := collectHostile(t, &Provider{}, m, "n1", "n2", "n3", "n4", "n5", "n6")
	queues.Limits{}.Apply(s)
	size, grewM := stored(t, s)
	var details int
	for _, d := range s.Destinations {
		details += len(d.Details)
		dd := details1(t, d.Details)
		used := 0
		for _, x := range append(dd.Subjects, dd.Sources...) {
			used += len(x)
		}
		if used > 2*maxListBytes {
			t.Fatalf("stream %s keeps %d bytes of subjects and sources", d.Name, used)
		}
	}
	t.Logf("kept %d streams; collect heap +%d MiB, %s; details %d MiB; stored %d MiB (encode heap +%d MiB); %q",
		len(s.Destinations), grew/mib, took, details/mib, size/mib, grewM/mib, s.Truncated)
	if size > queues.MaxSnapshotBytes {
		t.Fatalf("the snapshot is %d MiB as JSON", size/mib)
	}
	if strings.Contains(string(s.Destinations[0].Details), "\\u003e") {
		t.Fatal("the details are HTML-escaped")
	}
	if grew > 192*mib || grewM > uint64(size)+24*mib {
		t.Fatalf("the heap grew by %d MiB to collect, %d MiB to encode", grew/mib, grewM/mib)
	}
}

func details1(t *testing.T, b json.RawMessage) DestinationDetails {
	t.Helper()
	return details[DestinationDetails](t, b)
}

// escapedAnswers are 8 MiB /jsz answers for 40 accounts, of streams with
// 64 subjects of subLen sub, 64 sources of srcLen src, and names with 200
// nm.
func escapedAnswers(sub, src, nm string, subLen, srcLen int) (map[string][]byte, []string) {
	subject := strings.Repeat(sub, subLen)
	subs := `"subjects":[` + strings.Repeat(`"`+subject+`",`, 63) + `"` + subject + `"]`
	srcs := `"sources":[` + strings.Repeat(`{"name":"`+strings.Repeat(src, srcLen)+`"},`, 63) + `{"name":"x"}]`
	answers := map[string][]byte{}
	var accounts []string
	for i := range 40 {
		acc := fmt.Sprintf("ACC%02d", i)
		accounts = append(accounts, `"`+acc+`"`)
		a, _ := fill(`{"server_id":"S","account_details":[{"name":"`+acc+`","stream_detail":[`, `]}]}`,
			func(j int) string {
				return fmt.Sprintf(`{"name":"%s-%d-%s","config":{%s,%s}}`, acc, j, strings.Repeat(nm, 200), subs, srcs)
			})
		answers[acc] = []byte(a)
	}
	return answers, accounts
}

// Every stream and consumer carries the most struct per JSON byte the
// capped lists allow, at the default limits and at the ceilings.
func TestSnapshotAmplifiedAtCeilings(t *testing.T) {
	peers := `"cluster":{"leader":"x","replicas":[` + strings.Repeat(`{},`, 7) + `{}]}`
	cons := `{"name":"c%d",` + peers + `,"config":{"filter_subjects":[` + strings.Repeat(`"",`, 15) + `""]}}`
	jsz := func(prefix string) string {
		s, _ := fill(`{"server_id":"S","now":"2026-12-16T00:00:00Z","account_details":[{"name":"APP","stream_detail":[`, `]}]}`,
			func(i int) string {
				var cs []string
				for j := range 4 {
					cs = append(cs, fmt.Sprintf(cons, j))
				}
				return fmt.Sprintf(`{"name":"%s%d",`+peers+`,"config":{"subjects":[`+strings.Repeat(`"",`, 63)+`""],"sources":[`+
					strings.Repeat(`{},`, 63)+`{}]},"consumer_detail":[`+strings.Join(cs, ",")+`]}`, prefix, i)
			})
		return s
	}
	j1, j2 := jsz("a"), jsz("b")
	for _, lim := range []queues.Limits{{}, {Streams: queues.CeilingStreams, Consumers: queues.CeilingConsumers}} {
		var reads atomic.Int64 // the two pods are read at once
		m := newHostile(server("n", func(path, _ string) (queues.Response, error) {
			if path == "/jsz" {
				if reads.Add(1)%2 == 0 {
					return ok(j1)
				}
				return ok(j2)
			}
			return ok(`{}`)
		}))
		s, grew, took := collectHostile(t, &Provider{Limits: lim}, m, "n1", "n2")
		lim.Apply(s)
		size, grewM := stored(t, s)
		t.Logf("limits %+v: kept %d streams, %d consumers; collect heap +%d MiB, %s; stored %d MiB (encode heap +%d MiB); %q",
			lim.WithDefaults(), len(s.Destinations), len(s.Readers), grew/mib, took, size/mib, grewM/mib, s.Truncated)
		if size > queues.MaxSnapshotBytes {
			t.Fatalf("the snapshot is %d MiB as JSON", size/mib)
		}
		// Decoded answers (at most 128 MiB) and the snapshot built from
		// them (at most 32 MiB as JSON) are held at once.
		if grew > 256*mib || grewM > uint64(size)+24*mib {
			t.Fatalf("the heap grew by %d MiB to collect, %d MiB to encode", grew/mib, grewM/mib)
		}
	}
}

// pushReaders is a snapshot of n push consumers on deliver subject d, as
// merge leaves it for mergeClients.
func pushReaders(n int, group string) (*queues.Snapshot, map[deliverKey][]int) {
	s := &queues.Snapshot{}
	push := map[deliverKey][]int{}
	k := deliverKey{"APP", "d", group}
	for i := range n {
		s.Readers = append(s.Readers, queues.Reader{Account: "APP", Destination: "S", Name: fmt.Sprint("c", i)})
		push[k] = append(push[k], i)
	}
	return s, push
}

// conns are n connections of one pod, each subscribed subs times to d.
func conns(n, subs int, queue string) *podResult {
	r := &podResult{pod: "n1"}
	var sd subDetailList
	for range subs {
		sd.Items = append(sd.Items, subDetail{Subject: "d", Queue: queue})
	}
	for i := range n {
		r.conns = append(r.conns, acctConn{account: "APP", connInfo: connInfo{CID: uint64(i), Name: "x", SubsDetail: sd}})
	}
	return r
}

// 20,000 push consumers on one deliver subject, and 10,000 connections
// each subscribed 64 times to it. Before the fix: 31.5 s for 5,120 of
// them, about a minute for 10,000.
func TestMergeClientsLinear(t *testing.T) {
	s, push := pushReaders(queues.DefaultMaxConsumers, "")
	r := conns(queues.DefaultMaxConnections, maxConnSubs, "")
	start := time.Now()
	truncated := mergeClients(context.Background(), s, []*podResult{r}, push, queues.DefaultMaxConnections, newSnapBudget(&queues.Held{}))
	took := time.Since(start)
	refs := 0
	for _, rd := range s.Readers {
		refs += len(rd.Clients)
	}
	t.Logf("20,000 consumers x 10,000 connections x 64 subscriptions: %s; %d client names; %d connections kept; %q", took, refs,
		len(s.Clients), s.Truncated)
	if took > 3*slow*time.Second {
		t.Fatalf("took %s", took)
	}
	if truncated || len(s.Clients) != queues.DefaultMaxConnections || refs != maxClientRefs ||
		!truncatedLine(s, "consumer clients: 10,000 named, the rest left out") {
		t.Fatalf("truncated %v, %d connections, %d client names, %q", truncated, len(s.Clients), refs, s.Truncated)
	}
}

func truncatedLine(s *queues.Snapshot, line string) bool {
	for _, l := range s.Truncated {
		if l == line {
			return true
		}
	}
	return false
}

// A consumer names each connection once, however many times it subscribes,
// and at most 32 of them: the first ones.
func TestMergeClientsNamesEachConnectionOnce(t *testing.T) {
	s, push := pushReaders(10, "")
	mergeClients(context.Background(), s, []*podResult{conns(100, maxConnSubs, "")}, push, 1000, newSnapBudget(&queues.Held{}))
	for _, r := range s.Readers {
		if len(r.Clients) != maxReaderClients || r.Clients[0].CID != 0 || r.Clients[31].CID != 31 {
			t.Fatalf("%s: %+v", r.Name, r.Clients)
		}
	}
	if len(s.Truncated) != 0 {
		t.Fatalf("%q", s.Truncated)
	}
}

// The case of finding 11 end to end through the provider: one pod, 20,000
// push consumers on one deliver subject (a 1 MiB /jsz), and 20 /connz pages
// of 256 connections each subscribed 64 times to it.
func TestMergeClientsLinearEndToEnd(t *testing.T) {
	jsz, _ := fill(`{"server_id":"S","now":"2026-12-16T00:00:00Z","account_details":[{"name":"APP","stream_detail":[{"name":"S","consumer_detail":[`, `]}]}]}`,
		func(i int) string {
			if i >= queues.DefaultMaxConsumers {
				return strings.Repeat(" ", answerCap) // ends the answer
			}
			return fmt.Sprintf(`{"name":"c%d","config":{"deliver_subject":"d"}}`, i)
		})
	subs := `[` + strings.Repeat(`{"subject":"d"},`, 63) + `{"subject":"d"}]`
	var cs []string
	for i := range ConnzPage {
		cs = append(cs, fmt.Sprintf(`{"cid":%d,"name":"x","subscriptions_list_detail":%s}`, i, subs))
	}
	connz := `{"total":100000,"connections":[` + strings.Join(cs, ",") + `]}`
	m := newHostile(server("n1", func(path, _ string) (queues.Response, error) {
		switch path {
		case "/jsz":
			return ok(jsz)
		case "/accountz":
			return ok(`{"accounts":["APP"]}`)
		case "/accstatz":
			return ok(`{"account_statz":[{"acc":"APP","conns":100000}]}`)
		case "/connz":
			return ok(connz)
		}
		return ok(`{}`)
	}))
	s, grew, took := collectHostile(t, &Provider{}, m, "n1")
	t.Logf("one pod: %d consumers, %d connections; Collect %s, heap +%d MiB; %q", len(s.Readers), len(s.Clients), took, grew/mib, s.Truncated)
	if len(s.Readers) != queues.DefaultMaxConsumers || len(s.Clients) != MaxConnzPages*ConnzPage {
		t.Fatalf("%d consumers, %d connections", len(s.Readers), len(s.Clients))
	}
	if took > 5*slow*time.Second {
		t.Fatalf("took %s", took)
	}
}

// The collection's context stops the matching.
func TestMergeClientsStopsWithTheContext(t *testing.T) {
	s, push := pushReaders(100, "")
	r := conns(5000, 4, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !mergeClients(ctx, s, []*podResult{r}, push, 10000, newSnapBudget(&queues.Held{})) {
		t.Fatal("not truncated")
	}
	if len(s.Clients) >= 256 || !truncated(s, "connections: the collection's time ran out; 255 of 5,000 matched") {
		t.Fatalf("%d connections, %q", len(s.Clients), s.Truncated)
	}
}

// A consumer with a deliver group names only the members of that queue
// group; one without names every subscriber.
func TestMergeClientsDeliverGroups(t *testing.T) {
	s := &queues.Snapshot{Readers: []queues.Reader{{Name: "any"}, {Name: "workers"}}}
	push := map[deliverKey][]int{{"APP", "d", ""}: {0}, {"APP", "d", "workers"}: {1}}
	plain, member := conns(1, 3, ""), conns(1, 1, "workers")
	member.pod = "n2"
	mergeClients(context.Background(), s, []*podResult{plain, member}, push, 10, newSnapBudget(&queues.Held{}))
	if a, w := s.Readers[0].Clients, s.Readers[1].Clients; len(a) != 2 || len(w) != 1 || w[0].Node != "n2" {
		t.Fatalf("any %+v, workers %+v", a, w)
	}
}

// What does not fit in the snapshot is left out and noted, never built
// past the budget.
func TestSnapshotBudgetCutsAndNotes(t *testing.T) {
	sb := newSnapBudget(&queues.Held{})
	sb.b = queues.NewSnapshotBudget(1000)
	s, push := pushReaders(10, "")
	mergeClients(context.Background(), s, []*podResult{conns(100, 1, "")}, push, 1000, sb)
	sb.notes(s)
	if len(s.Clients) == 0 || len(s.Clients) == 100 || !truncated(s, "snapshot: more than 32 MiB as JSON; kept ") {
		t.Fatalf("%d connections, %q", len(s.Clients), s.Truncated)
	}
	if sb.b.Left() < 0 {
		t.Fatal("over budget")
	}
	sb.held.Release()
}

// Streams whose details fill their lists (64 subjects and 64 sources of
// 128 bytes): 5,000 of them would be about 80 MiB of JSON. The snapshot
// keeps what fits in 32 MiB, says so, and is never built past it.
func TestSnapshotOverBudgetIsCut(t *testing.T) {
	answers, accounts := escapedAnswers("a", "b", "c", 128, 128)
	m := newHostile(server("n", func(path, query string) (queues.Response, error) {
		switch path {
		case "/accountz":
			return ok(`{"accounts":[` + strings.Join(accounts, ",") + `]}`)
		case "/jsz":
			q, _ := url.ParseQuery(query)
			if q.Get("acc") == "" {
				return queues.Response{}, fmt.Errorf("agent: %w", queues.ErrMonitorFailed)
			}
			return queues.Response{Status: 200, JSON: true, Body: answers[q.Get("acc")]}, nil
		}
		return ok(`{}`)
	}))
	s, grew, took := collectHostile(t, &Provider{}, m, "n1", "n2", "n3")
	queues.Limits{}.Apply(s)
	size, grewM := stored(t, s)
	t.Logf("kept %d streams; collect heap +%d MiB, %s; stored %d MiB (encode heap +%d MiB); %q",
		len(s.Destinations), grew/mib, took, size/mib, grewM/mib, s.Truncated)
	if size > queues.MaxSnapshotBytes || size < queues.MaxSnapshotBytes-2*clusterReserve {
		t.Fatalf("the snapshot is %d bytes as JSON", size)
	}
	if !truncated(s, "snapshot: more than 32 MiB as JSON; kept ") || len(s.Destinations) >= queues.DefaultMaxStreams {
		t.Fatalf("%d streams, %q", len(s.Destinations), s.Truncated)
	}
	if grew > 192*mib || grewM > uint64(size)+24*mib {
		t.Fatalf("the heap grew by %d MiB to collect, %d MiB to encode", grew/mib, grewM/mib)
	}
}
