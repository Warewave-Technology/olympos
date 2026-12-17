package queues

import (
	"fmt"
	"slices"
)

// Limits bound what one collection of one cluster reads and keeps
// (docs/configuration.md › queues, docs/security-review-v0.9.md finding 1).
// The agent cuts every monitoring answer at 8 MiB, but a small answer can
// name very many objects: these bound the objects, and with them the
// server's memory and the rows each collection writes. What is over a
// limit is left out, the snapshot says so (Snapshot.Truncated), and the
// cluster shows it in Needs attention (RuleCollectionTruncated).
type Limits struct {
	// Streams: destinations kept per cluster (NATS streams, KV buckets and
	// object stores).
	Streams int
	// Consumers: readers kept per cluster.
	Consumers int
	// Accounts: accounts read and kept per cluster.
	Accounts int
	// Connections: connections read and kept per cluster.
	Connections int
}

// Defaults and ceilings of the limits (queues.maxStreams, maxConsumers,
// maxAccounts, maxConnections).
const (
	DefaultMaxStreams     = 5000
	DefaultMaxConsumers   = 20000
	DefaultMaxAccounts    = 500
	DefaultMaxConnections = 10000

	CeilingStreams     = 50000
	CeilingConsumers   = 100000
	CeilingAccounts    = 1000
	CeilingConnections = 50000
)

// Bytes, whatever the limits. Of monitoring answers read: per pod and per
// collection. Of what is kept once decoded (structs, lists and strings):
// per collection, and for all the collections under way on one server
// together, with the snapshots built from them until they are stored
// (Held; the snapshot itself is bounded by MaxSnapshotBytes). /varz and
// /healthz are always read (they say whether a server is up) and are not
// counted; every other read stops when a budget is spent, and the
// collection says so (Snapshot.Truncated).
const (
	MaxPodAnswerBytes        = 64 << 20
	MaxCollectionAnswerBytes = 256 << 20
	MaxServerHeldBytes       = 256 << 20
	// MaxCollectionHeldBytes is what is left of a collection's share and
	// the pool (ShareHeldBytes, PoolHeldBytes) once its snapshot is set
	// aside: a collection alone can decode all of it and still build a
	// snapshot of MaxSnapshotBytes.
	MaxCollectionHeldBytes = ShareHeldBytes + PoolHeldBytes - MaxSnapshotBytes
)

// WithDefaults fills the limits left at zero (or below) with the defaults
// and holds each at its ceiling.
func (l Limits) WithDefaults() Limits {
	fix := func(v, def, ceil int) int {
		if v <= 0 {
			return def
		}
		return min(v, ceil)
	}
	return Limits{
		Streams:     fix(l.Streams, DefaultMaxStreams, CeilingStreams),
		Consumers:   fix(l.Consumers, DefaultMaxConsumers, CeilingConsumers),
		Accounts:    fix(l.Accounts, DefaultMaxAccounts, CeilingAccounts),
		Connections: fix(l.Connections, DefaultMaxConnections, CeilingConnections),
	}
}

// Apply holds a snapshot within the limits, whatever its provider did: the
// first Streams destinations, the first Consumers readers (none of a
// destination that was left out), the first Connections clients, and then
// MaxSnapshotBytes as JSON (fit). It notes what it left out. The collector
// applies it before anything is stored, so no provider can make a
// collection write more rows or a larger snapshot than these bounds.
func (l Limits) Apply(s *Snapshot) {
	if s == nil {
		return
	}
	l = l.WithDefaults()
	cut := false
	if n := len(s.Destinations); n > l.Streams {
		s.Destinations = s.Destinations[:l.Streams:l.Streams]
		s.Note(fmt.Sprintf("streams: %s found, %s kept", thousands(int64(n)), thousands(int64(l.Streams))))
		cut = true
	}
	kept := make(map[DestID]bool, len(s.Destinations))
	for _, d := range s.Destinations {
		kept[DestID{d.Account, d.Name}] = true
	}
	readers := make([]Reader, 0, min(len(s.Readers), l.Consumers))
	for _, r := range s.Readers {
		if len(readers) < l.Consumers && (!cut || kept[DestID{r.Account, r.Destination}]) {
			readers = append(readers, r)
		}
	}
	if len(readers) < len(s.Readers) {
		s.Note(fmt.Sprintf("consumers: %s found, %s kept", thousands(int64(len(s.Readers))), thousands(int64(len(readers)))))
	}
	s.Readers = readers
	if n := len(s.Clients); n > l.Connections {
		s.Clients = s.Clients[:l.Connections:l.Connections]
		s.Note(fmt.Sprintf("connections: %s read, %s kept", thousands(int64(n)), thousands(int64(l.Connections))))
	}
	fit(s)
}

// Note adds a line to Truncated, once.
func (s *Snapshot) Note(line string) {
	if !slices.Contains(s.Truncated, line) {
		s.Truncated = append(s.Truncated, line)
	}
}

// Thousands writes n with thousands separators ("163,454").
func Thousands(n int64) string { return thousands(n) }
