package queues

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
)

// What one collection's snapshot may weigh, and what the collections under
// way may hold together (docs/security-review-v0.9.md findings 1 and 10).
//
// The byte bounds of Limits count what is decoded. A snapshot built from
// it can still be many times larger once encoded: a push consumer names up
// to 32 clients, each repeating a connection's name, and encoding/json by
// default writes <, > and & as six bytes each. So:
//   - a snapshot is measured as the JSON it is stored as (its parts and its
//     connections, each a json column of queue_snapshots, together) and
//     kept within MaxSnapshotBytes; what is over is left out, and
//     Snapshot.Truncated says so;
//   - it is encoded without HTML escaping (Marshal), so that a character
//     costs at most two bytes: \" and \\ (control characters are removed
//     before; U+2028 and U+2029 are written as six bytes for three);
//   - what it holds is counted, with the decoded answers it was built
//     from, against MaxServerHeldBytes until the collector has stored it.

// MaxSnapshotBytes bounds one stored snapshot as JSON: the cluster, its
// servers, streams, consumers and slow clients and its connections (the
// json columns cluster, nodes, destinations, readers, slow_clients and
// clients of queue_snapshots) together.
const MaxSnapshotBytes = 32 << 20

// Marshal encodes v as JSON without escaping <, > and & (and without the
// trailing newline of an Encoder). Snapshots are stored with it: the
// escaping would multiply the size of text read from a monitoring answer
// by six, and it protects nothing there: every API answer is written as
// application/json with nosniff and read by fetch, never inlined in HTML.
// PostgreSQL stores the snapshot's json columns as written.
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// counter counts what is written to it.
type counter int64

func (c *counter) Write(p []byte) (int, error) {
	*c += counter(len(p))
	return len(p), nil
}

// JSONSize is the length of v encoded by Marshal, without keeping the
// encoding (-1 when it cannot be encoded).
func JSONSize(v any) int64 {
	var c counter
	enc := json.NewEncoder(&c)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return -1
	}
	return int64(c) - 1
}

// SnapshotBudget counts the JSON bytes a snapshot keeps, against
// MaxSnapshotBytes. Not safe for concurrent use.
type SnapshotBudget struct {
	left int64
	// Over: something did not fit.
	Over bool
}

// NewSnapshotBudget is a budget of n bytes.
func NewSnapshotBudget(n int64) *SnapshotBudget { return &SnapshotBudget{left: n} }

// Take counts v's JSON and a separating comma; false, and nothing counted,
// when it does not fit.
func (b *SnapshotBudget) Take(v any) bool {
	n := JSONSize(v)
	if n < 0 {
		b.Over = true
		return false
	}
	return b.TakeN(n + 1)
}

// TakeN counts n bytes; false, and nothing counted, when they do not fit.
func (b *SnapshotBudget) TakeN(n int64) bool {
	if n > b.left {
		b.Over = true
		return false
	}
	b.left -= n
	return true
}

// Left is what is still free.
func (b *SnapshotBudget) Left() int64 { return b.left }

// What the collections under way on this server hold together is bounded
// by MaxServerHeldBytes, and shared fairly (docs/security-review-v0.9.md
// finding 14): each collection may always hold ShareHeldBytes, whatever the
// others hold, and takes what it needs beyond that from a pool shared by
// all, first come, first served. Before, the whole budget was first come,
// first served, and three stalled hostile collections could hold all of
// it: every other cluster's collection on the server then kept nothing.
//
// The collector runs at most MaxCollections at once, so the shares and the
// pool add up to MaxServerHeldBytes. A collection may hold at most
// ShareHeldBytes plus the pool; the total is also checked, so that more
// collections at once (CollectNow) still stay within it.
const (
	ShareHeldBytes = MaxServerHeldBytes / (2 * MaxCollections)
	PoolHeldBytes  = MaxServerHeldBytes - MaxCollections*ShareHeldBytes
)

// held is what every collection under way in this process holds: the
// decoded answers, then the snapshot built from them until it is stored.
// borrowed is the part of it above the collections' shares.
var held struct {
	mu              sync.Mutex
	total, borrowed int64
}

// ServerHeld is what the collections under way hold together.
func ServerHeld() int64 {
	held.mu.Lock()
	defer held.mu.Unlock()
	return held.total
}

// Held is what one collection holds against MaxServerHeldBytes. Its methods
// are safe for concurrent use, and a nil Held holds nothing.
type Held struct {
	n int64
}

// above is the part of n beyond a collection's share.
func above(n int64) int64 { return max(n-ShareHeldBytes, 0) }

// Take counts n more bytes; false, and nothing counted, when the
// collection would hold more than its share and the pool has not enough
// left, or the collections under way would hold more than
// MaxServerHeldBytes.
func (h *Held) Take(n int64) bool {
	if h == nil {
		return true
	}
	held.mu.Lock()
	defer held.mu.Unlock()
	b := above(h.n+n) - above(h.n)
	if held.borrowed+b > PoolHeldBytes || held.total+n > MaxServerHeldBytes {
		return false
	}
	held.borrowed += b
	held.total += n
	h.n += n
	return true
}

// Full says whether h can take nothing more: it holds its share and the
// pool is spent, or the server holds all it may.
func (h *Held) Full() bool {
	if h == nil {
		return false
	}
	held.mu.Lock()
	defer held.mu.Unlock()
	return h.n >= ShareHeldBytes && held.borrowed >= PoolHeldBytes || held.total >= MaxServerHeldBytes
}

// Bytes is what h holds.
func (h *Held) Bytes() int64 {
	if h == nil {
		return 0
	}
	held.mu.Lock()
	defer held.mu.Unlock()
	return h.n
}

// Give gives back n of the bytes h holds (at most all of them).
func (h *Held) Give(n int64) {
	if h == nil {
		return
	}
	held.mu.Lock()
	defer held.mu.Unlock()
	h.give(n)
}

// Release gives back everything h holds.
func (h *Held) Release() {
	if h == nil {
		return
	}
	held.mu.Lock()
	defer held.mu.Unlock()
	h.give(h.n)
}

func (h *Held) give(n int64) {
	n = min(max(n, 0), h.n)
	held.borrowed -= above(h.n) - above(h.n-n)
	held.total -= n
	h.n -= n
}

// fit holds s within MaxSnapshotBytes as JSON, whatever its provider did:
// the cluster and its servers always, then the slow clients, streams,
// consumers and connections, each in order while they fit. It notes what
// it left out.
func fit(s *Snapshot) {
	// The keys and brackets around the lists.
	b := NewSnapshotBudget(MaxSnapshotBytes - 256)
	b.Take(s.Cluster)
	for _, n := range s.Nodes {
		b.Take(n)
	}
	b.Over = false // the servers are kept whatever they weigh
	var cut []string
	s.SlowClients, cut = keepFitting(b, s.SlowClients, "slow clients", cut)
	s.Destinations, cut = keepFitting(b, s.Destinations, "streams", cut)
	s.Readers, cut = keepFitting(b, s.Readers, "consumers", cut)
	s.Clients, cut = keepFitting(b, s.Clients, "connections", cut)
	if len(cut) > 0 {
		s.NoteCut(cutOf(cut), SnapshotNote(cut))
	}
}

// keepFitting keeps the first elements of xs that fit in b, and adds "N
// of M <what>" to cut when some did not.
func keepFitting[T any](b *SnapshotBudget, xs []T, what string, cut []string) ([]T, []string) {
	for i, x := range xs {
		if !b.Take(x) {
			cut = append(cut, fmt.Sprintf("%s of %s %s", thousands(int64(i)), thousands(int64(len(xs))), what))
			return xs[:i:i], cut
		}
	}
	return xs, cut
}

// SnapshotNote is the Truncated line of a snapshot that went over
// MaxSnapshotBytes; kept lists what was kept ("4,100 of 5,000 streams").
func SnapshotNote(kept []string) string {
	return fmt.Sprintf("snapshot: more than %d MiB as JSON; kept %s", MaxSnapshotBytes>>20, strings.Join(kept, ", "))
}

// MarshalSnapshot encodes s as Marshal does: data (storedSnapshot) and
// clients, what fit measures. It is stored in parts (MarshalParts).
func MarshalSnapshot(s *Snapshot) (data, clients []byte, err error) {
	data, err = encodeExact(func(enc *json.Encoder, w io.Writer) error {
		if _, err := io.WriteString(w, `{"cluster":`); err != nil {
			return err
		}
		if err := enc.Encode(s.Cluster); err != nil {
			return err
		}
		if err := encodeList(enc, w, `,"nodes":`, s.Nodes); err != nil {
			return err
		}
		if err := encodeList(enc, w, `,"destinations":`, s.Destinations); err != nil {
			return err
		}
		if err := encodeList(enc, w, `,"readers":`, s.Readers); err != nil {
			return err
		}
		if len(s.SlowClients) > 0 {
			if err := encodeList(enc, w, `,"slow_clients":`, s.SlowClients); err != nil {
				return err
			}
		}
		_, err := io.WriteString(w, "}")
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	clients, err = encodeExact(func(enc *json.Encoder, w io.Writer) error { return encodeList(enc, w, "", s.Clients) })
	if err != nil {
		return nil, nil, err
	}
	return data, clients, nil
}

// snapParts are the parts of a snapshot as they are stored, one column of
// queue_snapshots each: what MarshalSnapshot writes as one, split. A part
// a page does not read is nil.
type snapParts struct {
	cluster, nodes, destinations, readers, slowClients, clients []byte
}

// marshalParts encodes s in its parts, as MarshalSnapshot does.
func marshalParts(s *Snapshot) (snapParts, error) {
	var p snapParts
	var err error
	if p.cluster, err = encodeExact(func(enc *json.Encoder, _ io.Writer) error { return enc.Encode(s.Cluster) }); err != nil {
		return p, err
	}
	for _, x := range []struct {
		to *[]byte
		f  func(enc *json.Encoder, w io.Writer) error
	}{
		{&p.nodes, func(enc *json.Encoder, w io.Writer) error { return encodeList(enc, w, "", s.Nodes) }},
		{&p.destinations, func(enc *json.Encoder, w io.Writer) error { return encodeList(enc, w, "", s.Destinations) }},
		{&p.readers, func(enc *json.Encoder, w io.Writer) error { return encodeList(enc, w, "", s.Readers) }},
		{&p.slowClients, func(enc *json.Encoder, w io.Writer) error { return encodeList(enc, w, "", s.SlowClients) }},
		{&p.clients, func(enc *json.Encoder, w io.Writer) error { return encodeList(enc, w, "", s.Clients) }},
	} {
		if *x.to, err = encodeExact(x.f); err != nil {
			return p, err
		}
	}
	return p, nil
}

// encodeExact writes what f writes, without HTML escaping and element by
// element: once to measure the result and once into a buffer of that
// size, so that encoding holds little more than the result (json.Marshal
// of a whole snapshot held about three times its size).
func encodeExact(f func(*json.Encoder, io.Writer) error) ([]byte, error) {
	var c counter
	enc := json.NewEncoder(noNewline{&c})
	enc.SetEscapeHTML(false)
	if err := f(enc, &c); err != nil {
		return nil, err
	}
	b := bytes.NewBuffer(make([]byte, 0, int(c)))
	enc = json.NewEncoder(noNewline{b})
	enc.SetEscapeHTML(false)
	if err := f(enc, b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// noNewline drops the newline an Encoder ends each value with (it writes
// each value in one Write), so that the result is what fit measured.
type noNewline struct{ w io.Writer }

func (n noNewline) Write(p []byte) (int, error) {
	if _, err := n.w.Write(bytes.TrimSuffix(p, []byte("\n"))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// encodeList writes key and then xs as a JSON array, one element at a time.
func encodeList[T any](enc *json.Encoder, w io.Writer, key string, xs []T) error {
	if _, err := io.WriteString(w, key+"["); err != nil {
		return err
	}
	for i, x := range xs {
		if i > 0 {
			if _, err := io.WriteString(w, ","); err != nil {
				return err
			}
		}
		if err := enc.Encode(x); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, "]")
	return err
}
