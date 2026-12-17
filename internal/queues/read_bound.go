package queues

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Warewave-Technology/olympos/internal/httpx"
)

// What reading stored snapshots may cost the server
// (docs/security-review-v0.9.md finding 13). A snapshot is at most
// MaxSnapshotBytes as JSON, but each page that showed a part of it decoded
// all of it, which grew the heap by two to five times its size, and nothing
// bounded how many did so at once: at the bound, 16 parallel page loads by
// one viewer grew the heap by more than 1 GiB. So:
//   - every request that reads a stored snapshot takes one of
//     MaxSnapshotReads slots of this server first, and holds it until its
//     answer is written, for at most SnapshotWriteTimeout, so that a client
//     that reads its answer slowly cannot keep a slot. It waits for one at
//     most SnapshotReadWait, then answers 503 with Retry-After, and the web
//     UI retries;
//   - each page decodes only what it shows (read): the overview and a
//     cluster's page a summary of the streams and consumers, the streams
//     page the streams without their sources, the consumers page the
//     consumers, the accounts page the account of each, the subjects page
//     the subjects, a stream's page that stream and its consumers. The
//     alerts pages read no snapshot at all.
const (
	MaxSnapshotReads     = 3
	SnapshotReadWait     = 5 * time.Second
	SnapshotWriteTimeout = 30 * time.Second
	// snapshotRetryAfter is the Retry-After of a 503, in seconds.
	snapshotRetryAfter = 2
)

// snapshotReads are the slots of MaxSnapshotReads; readWait and
// writeTimeout are SnapshotReadWait and SnapshotWriteTimeout (shorter in
// tests).
var (
	snapshotReads = make(chan struct{}, MaxSnapshotReads)
	readWait      = SnapshotReadWait
	writeTimeout  = SnapshotWriteTimeout
)

// readSlot takes one of this server's snapshot reads for the request. When
// none frees up in time it answers 503 with Retry-After itself, and ok is
// false.
func readSlot(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	select {
	case snapshotReads <- struct{}{}:
		return func() { <-snapshotReads }, true
	default:
	}
	t := time.NewTimer(readWait)
	defer t.Stop()
	select {
	case snapshotReads <- struct{}{}:
		return func() { <-snapshotReads }, true
	case <-t.C:
	case <-r.Context().Done():
	}
	w.Header().Set("Retry-After", strconv.Itoa(snapshotRetryAfter))
	httpx.Error(w, http.StatusServiceUnavailable, "Olympos is reading other large NATS snapshots; try again in a few seconds.")
	return nil, false
}

// snapshotRead is readSlot as middleware, for the routes that read a
// stored snapshot. The answer must be written within SnapshotWriteTimeout;
// the deadline is lifted afterwards, so that the next request on the same
// connection does not inherit it.
func snapshotRead(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		release, ok := readSlot(w, r)
		if !ok {
			return
		}
		defer release()
		rc := http.NewResponseController(w)
		if rc.SetWriteDeadline(time.Now().Add(writeTimeout)) == nil {
			defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
		}
		next.ServeHTTP(w, r)
	})
}

// read says what of a stored snapshot a page reads. keys are the parts of
// queue_snapshots.data that PostgreSQL sends (all of it when there are
// none), and decode fills l from them (nil: the snapshot is not read at
// all). clients also reads the connections (queue_snapshots.clients, into
// l.ClientsJSON).
type read struct {
	keys    []string
	decode  func(l *loaded, data []byte) error
	clients bool
}

// The parts of queue_snapshots.data (storedSnapshot).
const (
	partCluster      = "cluster"
	partNodes        = "nodes"
	partDestinations = "destinations"
	partReaders      = "readers"
	partSlowClients  = "slow_clients"
)

// column is what the load selects of queue_snapshots.data for rd.
func (rd read) column() string {
	if rd.decode == nil {
		return "NULL::jsonb"
	}
	if len(rd.keys) == 0 {
		return "s.data"
	}
	var b strings.Builder
	b.WriteString("CASE WHEN s.data IS NULL THEN NULL ELSE jsonb_build_object(")
	for i, k := range rd.keys {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("'" + k + "', s.data->'" + k + "'")
	}
	b.WriteString(") END")
	return b.String()
}

// readNone reads no snapshot: the alerts pages.
var readNone = read{}

// skip is a part of the snapshot a page does not read: encoding/json
// checks it but neither decodes nor copies it.
type skip struct{}

func (*skip) UnmarshalJSON([]byte) error { return nil }

// parts decodes the parts of a stored snapshot into the targets given (nil:
// skipped). A target is a pointer, which encoding/json fills in place.
func parts(data []byte, cluster, nodes, destinations, readers, slowClients any) error {
	or := func(v any) any {
		if v == nil {
			return &skip{}
		}
		return v
	}
	v := struct {
		Cluster      any `json:"cluster"`
		Nodes        any `json:"nodes"`
		Destinations any `json:"destinations"`
		Readers      any `json:"readers"`
		SlowClients  any `json:"slow_clients"`
	}{or(cluster), or(nodes), or(destinations), or(readers), or(slowClients)}
	return json.Unmarshal(data, &v)
}

// readSummary reads what the overview and a cluster's page show: the
// cluster, its servers, and a summary of the streams and consumers (with
// the overview's text filter q, if any).
func readSummary(q string, now time.Time) read {
	return read{keys: []string{partCluster, partNodes, partDestinations, partReaders}, decode: func(l *loaded, data []byte) error {
		var o overviewSnapshot
		if err := json.Unmarshal(data, &o); err != nil {
			return err
		}
		l.Snap = storedSnapshot{Cluster: o.Cluster, Nodes: o.Nodes}
		l.summarized = true
		has := func(s string) bool { return q != "" && strings.Contains(strings.ToLower(s), q) }
		for _, d := range o.Destinations {
			l.Sum.add(d.Destination, d.Details.FirstTS, now)
			l.Sum.Names = l.Sum.Names || has(d.Name)
		}
		for _, r := range o.Readers {
			l.Sum.Consumers++
			l.Sum.ConsumersPending += r.Backlog
			l.Sum.Names = l.Sum.Names || has(r.Name)
		}
		return nil
	}}
}

// listedStream is a stream as the streams page shows it: its details
// without the sources, which only a stream's own page shows.
type listedStream struct {
	Destination
	Details struct {
		natsStream
		Sources skip `json:"sources"`
	} `json:"details"`
}

// keep is a JSON array decoded one element at a time, keeping only the
// elements that ok accepts: what is left out is never held.
type keep[T any] struct {
	ok    func(*T) bool
	items []T
}

func (k *keep[T]) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if string(b) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if _, err := dec.Token(); err != nil {
		return err
	}
	for dec.More() {
		var v T
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if k.ok(&v) {
			k.items = append(k.items, v)
		}
	}
	_, err := dec.Token()
	return err
}
