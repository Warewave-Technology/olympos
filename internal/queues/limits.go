package queues

import (
	"fmt"
	"slices"
	"strings"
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
		s.NoteCut(CutStreams, fmt.Sprintf("streams: %s found, %s kept", thousands(int64(n)), thousands(int64(l.Streams))))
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
		s.NoteCut(CutConsumers, fmt.Sprintf("consumers: %s found, %s kept", thousands(int64(len(s.Readers))), thousands(int64(len(readers)))))
	}
	s.Readers = readers
	if n := len(s.Clients); n > l.Connections {
		s.Clients = s.Clients[:l.Connections:l.Connections]
		s.NoteCut(CutConnections, fmt.Sprintf("connections: %s read, %s kept", thousands(int64(n)), thousands(int64(l.Connections))))
	}
	fit(s)
}

// Cut is what a line of Snapshot.Truncated may have left out
// (docs/security-review-v0.9.md finding 16). A stream or consumer missing
// from a snapshot keeps its findings only when a cut could have left it
// out; a cut of connections alone keeps none, so the alerts of a deleted
// stream or consumer resolve on a cluster cut every time.
type Cut struct {
	// Streams: streams, and with them their consumers. Consumers:
	// consumers. A cut with neither left out only what no stream or
	// consumer finding rests on: connections, the clients a push consumer
	// names.
	Streams, Consumers bool
	// Accounts limits the cut to these accounts; none: every account.
	Accounts []string
}

// The usual cuts: anything (a byte or memory bound stopped the reads),
// streams (and their consumers), consumers, connections.
var (
	CutAll         = Cut{Streams: true, Consumers: true}
	CutStreams     = Cut{Streams: true}
	CutConsumers   = Cut{Consumers: true}
	CutConnections = Cut{}
)

// covers reports whether c may have left out a stream (stream) or a
// consumer (!stream) of account.
func (c Cut) covers(account string, stream bool) bool {
	if !c.Streams && (stream || !c.Consumers) {
		return false
	}
	return len(c.Accounts) == 0 || slices.Contains(c.Accounts, account)
}

// Note adds a line to Truncated, once, that may have left anything out
// (CutAll).
func (s *Snapshot) Note(line string) { s.NoteCut(CutAll, line) }

// NoteCut adds a line to Truncated, once, that may have left out what c
// says.
func (s *Snapshot) NoteCut(c Cut, line string) {
	if !slices.Contains(s.Truncated, line) {
		s.Truncated = append(s.Truncated, line)
	}
	s.Cuts = append(s.Cuts, c)
}

// mayMiss reports whether a cut of s may have left out a stream (stream)
// or a consumer (!stream) of account.
func (s *Snapshot) mayMiss(account string, stream bool) bool {
	for _, c := range s.Cuts {
		if c.covers(account, stream) {
			return true
		}
	}
	return false
}

// cutOf is the cut of a snapshot bound that kept only part of the lists
// named in kept ("4,100 of 5,000 streams"): streams, consumers or
// connections.
func cutOf(kept []string) Cut {
	var c Cut
	for _, k := range kept {
		c.Streams = c.Streams || strings.HasSuffix(k, " streams")
		c.Consumers = c.Consumers || strings.HasSuffix(k, " consumers")
	}
	return c
}

// CutOf is cutOf for the providers.
func CutOf(kept []string) Cut { return cutOf(kept) }

// Thousands writes n with thousands separators ("163,454").
func Thousands(n int64) string { return thousands(n) }
