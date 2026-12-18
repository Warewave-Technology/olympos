//go:build dev

package queues_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// Finding 17 (docs/security-review-v0.9.md, the third fix verification):
// TestParallelPageReadsAtTheBound fills the 32 MiB row with streams only,
// so its consumers, connections and subjects pages read almost nothing.
// These fill the row, within what the collector keeps (32 MiB of JSON for
// the snapshot's parts and connections together), with consumers, or with
// connections and their subscriptions, at the default limits and at their
// ceilings, and bound what one request, and three at once (the server's
// queues.MaxSnapshotReads), grow the heap by. Before the fix, measured the
// same way (heap growth at GOGC=10):
//   - /consumers: +282 MiB for 3 at once;
//   - /subjects, 10,000 connections of 32 subscriptions: +205 MiB alone,
//     +491 MiB for 3;
//   - /subjects, 30,000 connections (queues.maxConnections raised): +470 MiB
//     alone, +1,211 MiB for 3, which with the 256 MiB the collections may
//     hold is over the chart's 1 GiB memory limit;
//   - the subject lookup: +76 MiB alone, +98 MiB with 30,000 connections.

// craftReaders is n pull consumers of account APP, each with filter
// subjects of about pad bytes in all, spread over that many streams (from
// S0000), or all on stream S0001 when streams is 1.
func craftReaders(n, pad, streams int) []byte {
	var b bytes.Buffer
	b.WriteByte('[')
	fs := make([]string, 0, 16)
	for i := 0; i < pad/100; i++ {
		fs = append(fs, strings.Repeat("f", 90)+fmt.Sprintf(".%08d", i))
	}
	fsj, _ := json.Marshal(fs)
	stream := func(i int) int {
		if streams == 1 {
			return 1
		}
		return i % streams
	}
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"account":"APP","destination":"S%04d","name":"consumer-%06d","backlog":%d,"in_flight":3,"max_in_flight":1000,`+
			`"redelivered":0,"delivered":100,"waiting":1,"leader":"n1","from_leader":true,"details":{"type":"pull","durable":true,`+
			`"ack_policy":"explicit","ack_wait":"30s","deliver_policy":"all","max_deliver":-1,"filter_subjects":%s,"replicas":3}}`,
			stream(i), i, i, fsj)
	}
	b.WriteByte(']')
	return b.Bytes()
}

// craftMinReaders is n consumers of stream S0001 with only the fields the
// collector always writes, each with subs filter subjects of the text sub
// (the collector keeps up to 17 per consumer: filter_subject and 16 of
// filter_subjects).
func craftMinReaders(n, subs int, sub string) []byte {
	var fs bytes.Buffer
	fs.WriteByte('[')
	for j := range subs {
		if j > 0 {
			fs.WriteByte(',')
		}
		fmt.Fprintf(&fs, "%q", sub)
	}
	fs.WriteByte(']')
	var b bytes.Buffer
	b.WriteByte('[')
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"account":"APP","destination":"S0001","name":"c%05x","backlog":0,"in_flight":0,"max_in_flight":0,`+
			`"redelivered":0,"delivered":0,"waiting":0,"from_leader":true,"details":{"type":"pull","durable":true,`, i)
		if subs > 0 {
			fmt.Fprintf(&b, `"filter_subjects":%s,`, fs.Bytes())
		}
		b.WriteString(`"replicas":1,"delivered_stream_seq":0,"ack_floor_consumer_seq":0,"ack_floor_stream_seq":0}}`)
	}
	b.WriteByte(']')
	return b.Bytes()
}

// fillRow is the most consumers, at most 100,000 (the ceiling of
// queues.maxConsumers), whose row f(n) stays within the bound.
func fillRow(f func(n int) []byte) []byte {
	n := min(100000, (queues.MaxSnapshotBytes-4096)/(len(f(1000))/1000))
	for {
		if b := f(n); len(b) <= queues.MaxSnapshotBytes-4096 {
			return b
		}
		n -= 1000
	}
}

// craftClients is n connections of account APP, each with subs distinct
// subscriptions of subjects of subLen bytes.
func craftClients(n, subs, subLen int) []byte {
	var b bytes.Buffer
	b.WriteByte('[')
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"node":"n%d","account":"APP","cid":%d,"name":"c%d","ip":"10.1.%d.%d","port":4222,"pending_bytes":%d,`+
			`"in_msgs":1,"out_msgs":1,"in_bytes":1,"out_bytes":1,"subs":%d,"subjects":[`, i%3+1, i, i, i/250%250, i%250, i, subs)
		for j := range subs {
			if j > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"subject":"%0*d"}`, subLen, i*subs+j)
		}
		b.WriteString(`]}`)
	}
	b.WriteByte(']')
	return b.Bytes()
}

// setRow replaces the stored snapshot's streams, consumers and
// connections, and checks that they are what the collector may keep. The
// only stream is S0001 of account APP.
func setRow(t *testing.T, r *readEnv, qc uuid.UUID, readers, clients []byte, total int) {
	t.Helper()
	dests := `[{"account":"APP","name":"S0001","kind":"stream","leader":"n1","from_leader":true,` +
		`"details":{"subjects":["s.>"],"discard":"old"}}]`
	if n := len(dests) + len(readers) + len(clients); n > queues.MaxSnapshotBytes {
		t.Fatalf("the row is %d MiB, over the bound", n>>20)
	}
	if _, err := r.e.DB.Exec(context.Background(), `UPDATE queue_snapshots SET
			readers = $2::text::json, destinations = $5::text::json, clients = $3::text::json, clients_total = $4
			WHERE queue_cluster_id = $1`,
		qc, string(readers), string(clients), total, dests); err != nil {
		t.Fatal(err)
	}
	t.Logf("row: %.1f MiB of compact JSON", float64(len(dests)+len(readers)+len(clients))/(1<<20))
}

// What one request to a page that reads a snapshot may grow the heap by at
// the bound, and queues.MaxSnapshotReads (3) at once, each on a database
// connection of its own (the worst case: none reuses the buffer another
// kept). With the 256 MiB the collections under way may hold, 3 at once
// stay well under the chart's 1 GiB memory limit and its GOMEMLIMIT of
// 819 MiB. Measured at most +81 MiB alone and +219 MiB for 3 (/subjects of
// 1,152,000 rows; /consumers of 95,000 consumers +72 and +219 MiB; a
// stream's page of 88,290 consumers with 17 one-character filter subjects
// each +75 and +221 MiB, +110 and +337 MiB while it kept them as strings,
// docs/security-review-v0.9.md finding 30); the driver's buffer for the
// row, about 32 MiB, is in each.
const (
	pageAlone = 112
	pageThree = 288
)

// pageCost is a request to a page.
type pageCost struct {
	method, path string
	body         any
}

// measure checks each page against its cost. The answer's write deadline
// is long here: with the race detector, decoding a row at the bound takes
// longer than queues.SnapshotWriteTimeout.
func measure(t *testing.T, r *readEnv, pages []pageCost) {
	t.Helper()
	defer queues.SetSlotTimes(queues.SnapshotReadWait, 5*time.Minute)()
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	do := func(p pageCost) int {
		var rd io.Reader
		if p.body != nil {
			b, _ := json.Marshal(p.body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(p.method, r.e.Srv.URL+p.path, rd)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", viewer.CSRF)
		resp, err := viewer.HTTP.Do(req)
		if err != nil {
			t.Error(err)
			return 0
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	for _, p := range pages {
		name := strings.ReplaceAll(strings.TrimPrefix(p.path, "/api/v1/queues"), r.qc.String(), "{id}")
		if i := strings.Index(name, "&from="); i > 0 {
			name = name[:i]
		}
		// Each request on a new database connection, so that none reuses
		// the buffer a connection kept from the page before: each pays for
		// its own (the worst case).
		r.e.DB.Reset()
		runtime.GC()
		var code int
		start := time.Now()
		one := heapPeak(func() { code = do(p) })
		r.e.DB.Reset()
		runtime.GC()
		codes := map[int]int{}
		var mu sync.Mutex
		three := heapPeak(func() {
			var wg sync.WaitGroup
			for range queues.MaxSnapshotReads {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c := do(p)
					mu.Lock()
					codes[c]++
					mu.Unlock()
				}()
			}
			wg.Wait()
		})
		t.Logf("%s %s: %d in %s, heap +%d MiB alone, +%d MiB for %d at once %v", p.method, name, code,
			time.Since(start).Round(time.Millisecond), one>>20, three>>20, queues.MaxSnapshotReads, codes)
		if code != 200 && code != 404 {
			t.Errorf("%s %s: %d", p.method, name, code)
		}
		if one > pageAlone<<20 || three > pageThree<<20 {
			t.Errorf("%s %s: heap +%d MiB alone, +%d MiB for 3 at once; the bound is %d and %d MiB", p.method, name, one>>20, three>>20,
				pageAlone, pageThree)
		}
	}
}

// pages are the pages that read a snapshot, for a row whose account is acc.
func pages(r *readEnv, acc string) []pageCost {
	from := r.now.Add(-time.Hour).Format(time.RFC3339)
	return []pageCost{
		{method: "GET", path: "/api/v1/queues/clusters"},
		{method: "GET", path: r.path("")},
		{method: "GET", path: r.path("/streams")},
		{method: "GET", path: r.path("/stream?account=" + acc + "&name=S0001")},
		{method: "GET", path: r.path("/consumers")},
		{method: "GET", path: r.path("/accounts")},
		{method: "GET", path: r.path("/connections")},
		{method: "GET", path: r.path("/subjects")},
		{method: "GET", path: r.path("/subjects?q=c12&sort=connections&order=desc")},
		{method: "GET", path: r.path("/subjects?sort=account&order=desc&page=400&per_page=100")},
		{method: "GET", path: r.path("/history?kind=consumer&account=" + acc + "&stream=S0001&consumer=x&from=" + from)},
	}
}

// TestPagesOfStreamsAtTheBound: the row of TestParallelPageReadsAtTheBound,
// full of streams (1,896 with 64 subjects and 64 sources of 128 bytes).
func TestPagesOfStreamsAtTheBound(t *testing.T) {
	if raceOn {
		t.Skip("with the race detector, TestParallelPageReadsAtTheBound measures this row")
	}
	r := newReadEnvWith(t, hostilePods("a", 128, 128))
	measure(t, r, pages(r, "ACC00"))
}

// TestPagesOfConsumersAtTheBound: the row full of consumers, as the review
// measured it (18,800 pull consumers with 1.4 KB of filter subjects each),
// and full of small ones (95,000, near queues.maxConsumers' ceiling of
// 100,000).
func TestPagesOfConsumersAtTheBound(t *testing.T) {
	for _, c := range []struct {
		name            string
		n, pad, streams int
		// row, when set, is the row instead of craftReaders'.
		row func() []byte
	}{
		{name: "18,800 consumers with filter subjects", n: 18800, pad: 1400, streams: 2000},
		{name: "95,000 small consumers", n: 95000, streams: 2000},
		// A stream that holds all of them: its page lists every one
		// (docs/security-review-v0.9.md finding 24).
		{name: "18,300 consumers with filter subjects on one stream", n: 18300, pad: 1400, streams: 1},
		{name: "92,000 small consumers on one stream", n: 92000, streams: 1},
		// As many minimal consumers as the bound keeps, each with 17
		// one-character filter subjects (finding 30: as strings, +115 MiB
		// alone and +342 MiB for 3 at once).
		{name: "minimal consumers with 17 short filter subjects on one stream", streams: 1,
			row: func() []byte { return fillRow(func(n int) []byte { return craftMinReaders(n, 17, "a") }) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			if raceOn && (c.pad > 0 || c.streams == 1) {
				t.Skip("with the race detector, only the worst case")
			}
			r := newReadEnv(t)
			row := craftReaders(c.n, c.pad, c.streams)
			if c.row != nil {
				row = c.row()
				t.Logf("%d consumers", bytes.Count(row, []byte(`"destination":`)))
			}
			setRow(t, r, r.qc, row, []byte(`[]`), 0)
			ps := pages(r, "APP")
			if raceOn {
				ps = []pageCost{{method: "GET", path: r.path("/consumers")}}
			}
			measure(t, r, ps)
		})
	}
}

// TestPagesOfConnectionsAtTheBound: the row full of connections and their
// subscriptions, at queues.maxConnections' default (10,000 connections of
// 32 subscriptions, MaxClientSubjects, with subjects of 78 bytes), raised
// (30,000, as the review measured), and with as many subscriptions as the
// 32 MiB bound keeps (36,000 connections of 32 subjects of 7 bytes, all
// distinct: 1,152,000 rows; queues.maxConnections' ceiling is 50,000, but
// the bound keeps fewer of them).
func TestPagesOfConnectionsAtTheBound(t *testing.T) {
	for _, c := range []struct {
		name                string
		conns, subs, sublen int
	}{
		{"10,000 connections", 10000, 32, 78},
		{"30,000 connections", 30000, 32, 10},
		{"36,000 connections of short subjects", 36000, 32, 7},
	} {
		t.Run(c.name, func(t *testing.T) {
			if raceOn && c.conns != 36000 {
				t.Skip("with the race detector, only the worst case")
			}
			r := newReadEnv(t)
			setRow(t, r, r.qc, []byte(`[]`), craftClients(c.conns, c.subs, c.sublen), c.conns)
			lookup := map[string]string{"subject": "orders.created", "account": "APP"}
			ps := append(pages(r, "APP"), pageCost{method: "POST", path: r.path("/subject-lookup"), body: lookup})
			if raceOn {
				ps = []pageCost{{method: "GET", path: r.path("/subjects")}, {method: "GET", path: r.path("/connections")}}
			}
			measure(t, r, ps)
		})
	}
}
