package queues

import (
	"bytes"
	"encoding/json"
	"iter"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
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
//     MaxSnapshotReads slots of this server first (holdSlot), and holds it
//     until its answer is written, which must be within
//     SnapshotWriteTimeout, so that a client that reads its answer slowly
//     cannot keep a slot. It waits for one at
//     most SnapshotReadWait, then answers 503 with Retry-After, and the web
//     UI retries;
//   - each page decodes only what it shows (read), its lists one element
//     at a time (each, keep): the overview and a cluster's page a summary
//     of the streams and consumers, the streams page the streams without
//     their sources, the consumers page the consumers without their filter
//     subjects, the accounts page the account of each, a stream's page that
//     stream and its consumers, a series its one consumer. The subjects
//     page keeps each subscription as 12 bytes and its key and builds only
//     the rows of its page (subjects.go; finding 17). The alerts pages read
//     no snapshot at all.
const (
	MaxSnapshotReads     = 3
	SnapshotReadWait     = 5 * time.Second
	SnapshotWriteTimeout = 30 * time.Second
	// snapshotRetryAfter is the Retry-After of a 503, in seconds.
	snapshotRetryAfter = 2
)

// snapshotReads are the slots of MaxSnapshotReads; readWait and
// writeTimeout are SnapshotReadWait and SnapshotWriteTimeout, in
// nanoseconds (shorter in tests, which set them while handlers of other
// tests may still read them: atomic).
var (
	snapshotReads = make(chan struct{}, MaxSnapshotReads)
	readWait      atomic.Int64
	writeTimeout  atomic.Int64
)

func init() {
	readWait.Store(int64(SnapshotReadWait))
	writeTimeout.Store(int64(SnapshotWriteTimeout))
}

// readSlot takes one of this server's snapshot reads for the request. When
// none frees up in time it answers 503 with Retry-After itself, and ok is
// false.
func readSlot(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	select {
	case snapshotReads <- struct{}{}:
		return func() { <-snapshotReads }, true
	default:
	}
	t := time.NewTimer(time.Duration(readWait.Load()))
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

// holdSlot takes one of this server's snapshot reads like readSlot, and
// sets the deadline of the request's answer: whatever is written while the
// slot is held must be written within SnapshotWriteTimeout, so that a
// client that does not read its answer cannot keep the slot
// (docs/security-review-v0.9.md finding 18). release frees the slot and
// lifts the deadline, so that what is written later, and the next request
// on the same connection, do not inherit it. The deadline bounds the
// writing, not the reading of the snapshot before it.
func holdSlot(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	free, ok := readSlot(w, r)
	if !ok {
		return nil, false
	}
	rc := http.NewResponseController(w)
	set := rc.SetWriteDeadline(time.Now().Add(time.Duration(writeTimeout.Load()))) == nil
	return func() {
		if set {
			_ = rc.SetWriteDeadline(time.Time{})
		}
		free()
	}, true
}

// snapshotRead is holdSlot as middleware, for the routes that read a
// stored snapshot: the slot is held, and the answer must be written,
// within SnapshotWriteTimeout.
func snapshotRead(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		release, ok := holdSlot(w, r)
		if !ok {
			return
		}
		defer release()
		next.ServeHTTP(w, r)
	})
}

// read says what of a stored snapshot a page reads. keys are the parts
// (columns of queue_snapshots) that PostgreSQL sends (all of them when
// there are none), and decode fills l from them (nil: the snapshot is not
// read at all). clients, when set, reads the connections
// (queue_snapshots.clients). Both read from the driver's buffer as the row
// is scanned: what they keep, they copy (encoding/json does), and they
// keep only what the page needs (each, keep). PostgreSQL sends each column
// as it is stored, without parsing it (the v0.9.0-rc.6 lab test, defect
// P1).
type read struct {
	keys    []string
	decode  func(l *loaded, p snapParts) error
	clients func(l *loaded, clients []byte) error
}

// The parts of a stored snapshot (storedSnapshot), each a column of
// queue_snapshots.
const (
	partCluster      = "cluster"
	partNodes        = "nodes"
	partDestinations = "destinations"
	partReaders      = "readers"
	partSlowClients  = "slow_clients"
)

var allParts = []string{partCluster, partNodes, partDestinations, partReaders, partSlowClients}

// columns is what the load selects of queue_snapshots for rd: the parts it
// reads, NULL for the others, in the order of allParts.
func (rd read) columns() string {
	cols := make([]string, 0, len(allParts))
	for _, k := range allParts {
		if rd.decode != nil && (len(rd.keys) == 0 || slices.Contains(rd.keys, k)) {
			cols = append(cols, "s."+k)
		} else {
			cols = append(cols, "NULL::json")
		}
	}
	return strings.Join(cols, ", ")
}

// readNone reads no snapshot: the alerts pages.
var readNone = read{}

// skip is a part of the snapshot a page does not read: encoding/json
// checks it but neither decodes nor copies it.
type skip struct{}

func (*skip) UnmarshalJSON([]byte) error { return nil }

// parts decodes the parts of a stored snapshot into the targets given (nil:
// skipped). A target is a pointer, which encoding/json fills in place.
func parts(p snapParts, cluster, nodes, destinations, readers, slowClients any) error {
	for _, x := range []struct {
		b []byte
		v any
	}{{p.cluster, cluster}, {p.nodes, nodes}, {p.destinations, destinations}, {p.readers, readers}, {p.slowClients, slowClients}} {
		if x.v == nil || x.b == nil {
			continue
		}
		if err := json.Unmarshal(x.b, x.v); err != nil {
			return err
		}
	}
	return nil
}

// readSummary reads what the overview and a cluster's page show: the
// cluster, its servers, and a summary of the streams and consumers (with
// the overview's text filter q, if any).
func readSummary(q string, now time.Time) read {
	return read{keys: []string{partCluster, partNodes, partDestinations, partReaders}, decode: func(l *loaded, data snapParts) error {
		var o overviewSnapshot
		if err := parts(data, &o.Cluster, &o.Nodes, &o.Destinations, &o.Readers, nil); err != nil {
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
	return eachOf(b, func(v *T) error {
		if k.ok(v) {
			k.items = append(k.items, *v)
		}
		return nil
	})
}

// chunked is a list kept in chunks of chunkLen elements, so that it never
// copies what it holds to grow (append to one slice holds the old and the
// new array, up to three times the list, while it copies).
type chunked[T any] struct {
	cs [][]T
}

const chunkLen = 1024

func (c *chunked[T]) add(v T) {
	last := len(c.cs) - 1
	if last < 0 || len(c.cs[last]) == chunkLen {
		c.cs = append(c.cs, make([]T, 0, chunkLen))
		last++
	}
	c.cs[last] = append(c.cs[last], v)
}

// all yields the elements in the order they were added.
func (c *chunked[T]) all() iter.Seq[*T] {
	return func(yield func(*T) bool) {
		for _, ch := range c.cs {
			for i := range ch {
				if !yield(&ch[i]) {
					return
				}
			}
		}
	}
}

// each is a JSON array decoded one element at a time, each handed to f and
// then dropped: nothing is held but what f keeps.
type each[T any] func(*T) error

func (f each[T]) UnmarshalJSON(b []byte) error { return eachOf(b, f) }

// eachOf decodes the JSON array b one element at a time, handing each to f
// (null: none).
func eachOf[T any](b []byte, f func(*T) error) error {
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
		if err := f(&v); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}
