package queues

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"math"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Warewave-Technology/olympos/internal/httpx"
)

// The subjects page: the subjects of the streams and of the connections'
// subscriptions in the latest collection (at most MaxClientSubjects per
// connection are kept), one row per account, subject and queue group (or
// stream), with the connections that subscribe to it.
//
// It is paged, filtered and sorted on the server, and what it holds while
// it aggregates is bounded by the row (docs/security-review-v0.9.md
// finding 17). It used to decode every connection with its subscriptions
// and build every row as a struct: at the 32 MiB bound that grew the heap
// by about 200 MiB for 10,000 connections of 32 subscriptions, and by
// about 470 MiB for 30,000, for each request. Now each connection is
// decoded on its own from the driver's buffer, and each subscription that
// passes the filters is kept as 12 bytes and its key (account, subject,
// queue group) in an arena of 1 MiB chunks (nothing is copied as it
// grows); sorting them puts the subscriptions of a row together, and only
// the rows of the page are built.

// SubjectRow is a subject the cluster knows of: a stream's subject, or a
// subject connections subscribe to.
type SubjectRow struct {
	Account string `json:"account"`
	Subject string `json:"subject"`
	// Kind is stream or subscription.
	Kind       string `json:"kind"`
	Stream     string `json:"stream,omitempty"`
	QueueGroup string `json:"queue_group,omitempty"`
	// Connections subscribing (subscriptions); Clients names up to
	// maxSubjectClients of them ("" for one without a name).
	Connections int      `json:"connections"`
	Clients     []string `json:"clients"`
}

const maxSubjectClients = 5

// inboxPrefix starts the reply inboxes (one per client, for requests),
// which the page lists only when asked: they are many and say little.
const inboxPrefix = "_INBOX."

var subjectSorts = map[string]bool{"subject": true, "account": true, "kind": true, "connections": true}

// The kinds of a row, in the order they sort.
const (
	kindStream byte = iota
	kindSubscription
)

// noClient is the connection of a stream's subject.
const noClient = math.MaxUint32

// subjectOcc is one subscription (or one subject of a stream): its key,
// n bytes at ref in the arena, and its connection.
type subjectOcc struct {
	ref, n, client uint32
}

// chunkBits: an arena chunk is 1 MiB; a ref is the chunk's index, then the
// key's place in it.
const chunkBits = 20

// arena holds the keys in chunks of 1 MiB (a larger key in a chunk of its
// own), so that it never copies what it holds to grow.
type arena struct {
	chunks [][]byte
}

// alloc returns n bytes of the arena and their ref.
func (a *arena) alloc(n int) (uint32, []byte) {
	last := len(a.chunks) - 1
	if last < 0 || n > cap(a.chunks[last])-len(a.chunks[last]) {
		a.chunks = append(a.chunks, make([]byte, 0, max(n, 1<<chunkBits)))
		last++
	}
	c := a.chunks[last]
	at := len(c)
	a.chunks[last] = c[:at+n]
	return uint32(last<<chunkBits | at), a.chunks[last][at : at+n]
}

func (a *arena) at(ref, n uint32) []byte {
	c, at := a.chunks[ref>>chunkBits], ref&(1<<chunkBits-1)
	return c[at : at+n]
}

// occChunk is how many subscriptions a chunk of them holds before they are
// put in one slice to be sorted.
const occChunk = 1 << 16

// subjectRow is a row: occ[start:start+count], all of one key.
type subjectRow struct {
	start, count uint32
}

// subjects aggregates the subscriptions that pass the page's filters.
type subjects struct {
	// The filters: q (lowercased), account and kind ("" for any).
	q, account string
	kind       int // -1: any
	accIndex   map[string]uint32
	accNames   []string
	// names are the connections' names, by index.
	names []string
	keys  arena
	// chunks hold the subscriptions as they are added, occ all of them
	// once they are all added (sorted).
	chunks [][]subjectOcc
	occ    []subjectOcc
	buf    []byte
}

func newSubjects(q, account, kind string) *subjects {
	k := -1
	switch kind {
	case "stream":
		k = int(kindStream)
	case "subscription":
		k = int(kindSubscription)
	}
	return &subjects{q: q, account: account, kind: k, accIndex: map[string]uint32{}}
}

// acc is the index of an account's name. Every account is named, filtered
// out or not: the page lists them for its account filter.
func (x *subjects) acc(name string) uint32 {
	i, ok := x.accIndex[name]
	if !ok {
		i = uint32(len(x.accNames))
		x.accIndex[name] = i
		x.accNames = append(x.accNames, name)
	}
	return i
}

// matches reports whether s contains the filter text, ignoring case.
func (x *subjects) matches(s string) bool {
	if len(s) < len(x.q) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return strings.Contains(strings.ToLower(s), x.q)
		}
	}
	x.buf = append(x.buf[:0], s...)
	for i, c := range x.buf {
		if 'A' <= c && c <= 'Z' {
			x.buf[i] = c + 'a' - 'A'
		}
	}
	return bytes.Contains(x.buf, []byte(x.q))
}

// add keeps one subscription of a connection (client; noClient for a
// stream's subject) when it passes the filters. named: the connection's
// name matches the filter text, which then lists the subscriptions of the
// connections it names.
func (x *subjects) add(kind byte, account, subject, group string, client uint32, named bool) bool {
	a := x.acc(account)
	if x.account != "" && account != x.account || x.kind >= 0 && int(kind) != x.kind {
		return false
	}
	if x.q != "" && !named && !x.matches(subject) && !x.matches(group) {
		return false
	}
	var head [1 + 2*binary.MaxVarintLen64]byte
	h := append(head[:0], kind)
	h = binary.AppendUvarint(h, uint64(a))
	h = binary.AppendUvarint(h, uint64(len(subject)))
	n := len(h) + len(subject) + len(group)
	ref, b := x.keys.alloc(n)
	copy(b[copy(b[copy(b, h):], subject)+len(h):], group)
	last := len(x.chunks) - 1
	if last < 0 || len(x.chunks[last]) == occChunk {
		x.chunks = append(x.chunks, make([]subjectOcc, 0, occChunk))
		last++
	}
	x.chunks[last] = append(x.chunks[last], subjectOcc{ref: ref, n: uint32(n), client: client})
	return true
}

// key is the key of o: its kind, account, subject and queue group (or
// stream).
func (x *subjects) key(o subjectOcc) (kind byte, acc uint32, subject, group []byte) {
	b := x.keys.at(o.ref, o.n)
	kind, b = b[0], b[1:]
	a, k := binary.Uvarint(b)
	b = b[k:]
	n, k := binary.Uvarint(b)
	b = b[k:]
	return kind, uint32(a), b[:n], b[n:]
}

// stream adds the subjects of a stream.
func (x *subjects) stream(d *subjectStream) error {
	for _, s := range d.Details.Subjects {
		x.add(kindStream, d.Account, s, d.Name, noClient, false)
	}
	return nil
}

// client adds the subscriptions of a connection.
func (x *subjects) client(c *subjectClient) error {
	i := uint32(len(x.names))
	named := x.q != "" && x.matches(c.Name)
	added := false
	for _, s := range c.Subjects {
		added = x.add(kindSubscription, c.Account, s.Subject, s.Queue, i, named) || added
	}
	if added {
		x.names = append(x.names, c.Name)
	}
	return nil
}

type subjectStream struct {
	Account string `json:"account"`
	Name    string `json:"name"`
	Details struct {
		Subjects []string `json:"subjects"`
	} `json:"details"`
}

type subjectClient struct {
	Account  string         `json:"account"`
	Name     string         `json:"name"`
	Subjects []Subscription `json:"subjects"`
}

// rows groups the subscriptions by key (one row each); with inboxes false
// it leaves out the reply inboxes. inboxRows is how many rows are reply
// inboxes, listed or not.
func (x *subjects) rows(inboxes bool) (rows []subjectRow, inboxRows int) {
	// All the subscriptions in one slice of their number, each chunk let
	// go once copied.
	n := 0
	for _, c := range x.chunks {
		n += len(c)
	}
	x.occ = make([]subjectOcc, 0, n)
	for i, c := range x.chunks {
		x.occ = append(x.occ, c...)
		x.chunks[i] = nil
	}
	x.chunks = nil
	key := func(o subjectOcc) []byte { return x.keys.at(o.ref, o.n) }
	slices.SortFunc(x.occ, func(a, b subjectOcc) int {
		if c := bytes.Compare(key(a), key(b)); c != 0 {
			return c
		}
		return cmp.Compare(a.client, b.client)
	})
	// Twice: to count the rows, then to list them in a slice of that size.
	for pass := range 2 {
		inboxRows = 0
		listed := 0
		for i := 0; i < len(x.occ); {
			j := i + 1
			for j < len(x.occ) && bytes.Equal(key(x.occ[j]), key(x.occ[i])) {
				j++
			}
			_, _, subject, _ := x.key(x.occ[i])
			inbox := bytes.HasPrefix(subject, []byte(inboxPrefix))
			if inbox {
				inboxRows++
			}
			if !inbox || inboxes {
				if pass == 1 {
					rows = append(rows, subjectRow{start: uint32(i), count: uint32(j - i)})
				}
				listed++
			}
			i = j
		}
		if pass == 0 {
			rows = make([]subjectRow, 0, listed)
		}
	}
	return rows, inboxRows
}

// sort orders the rows by a column of the page (subjectSorts); ties go by
// subject, account, kind and queue group or stream. Sorted by connections,
// the streams' subjects come last either way.
func (x *subjects) sort(rows []subjectRow, by string, desc bool) {
	type fields struct {
		kind           byte
		acc            string
		subject, group []byte
	}
	get := func(r subjectRow) fields {
		k, a, s, g := x.key(x.occ[r.start])
		return fields{k, x.accNames[a], s, g}
	}
	ties := func(a, b fields) int {
		if c := bytes.Compare(a.subject, b.subject); c != 0 {
			return c
		}
		if c := strings.Compare(a.acc, b.acc); c != 0 {
			return c
		}
		if c := cmp.Compare(a.kind, b.kind); c != 0 {
			return c
		}
		return bytes.Compare(a.group, b.group)
	}
	sign := 1
	if desc {
		sign = -1
	}
	slices.SortStableFunc(rows, func(r, s subjectRow) int {
		a, b := get(r), get(s)
		c := 0
		switch by {
		case "subject":
			c = sign * bytes.Compare(a.subject, b.subject)
		case "account":
			c = sign * strings.Compare(a.acc, b.acc)
		case "kind":
			if c = cmp.Compare(a.kind, b.kind); c == 0 {
				c = bytes.Compare(a.group, b.group)
			}
			c *= sign
		case "connections":
			if a.kind != b.kind {
				// The streams' subjects last, sorted up or down.
				return cmp.Compare(b.kind, a.kind)
			}
			c = sign * cmp.Compare(r.count, s.count)
		}
		if c != 0 {
			return c
		}
		return ties(a, b)
	})
}

// row builds the page's row r.
func (x *subjects) row(r subjectRow) SubjectRow {
	k, a, subject, group := x.key(x.occ[r.start])
	out := SubjectRow{Account: x.accNames[a], Subject: string(subject), Clients: []string{}}
	if k == kindStream {
		out.Kind, out.Stream = "stream", string(group)
		return out
	}
	out.Kind, out.QueueGroup, out.Connections = "subscription", string(group), int(r.count)
	for _, o := range x.occ[r.start : r.start+min(r.count, maxSubjectClients)] {
		out.Clients = append(out.Clients, x.names[o.client])
	}
	return out
}

// listSubjects: GET …/subjects?q=&account=&kind=&inboxes=&sort=&order=&page=&per_page=.
// q matches a subject, a stream, a queue group or a connection's name; when
// it matches only the names, a row counts only the connections it names.
func (a *API) listSubjects(w http.ResponseWriter, r *http.Request) {
	qv := r.URL.Query()
	q := strings.ToLower(strings.TrimSpace(qv.Get("q")))
	account, kind, inboxes := qv.Get("account"), qv.Get("kind"), qv.Get("inboxes")
	sortBy, order := qv.Get("sort"), qv.Get("order")
	if sortBy == "" {
		sortBy = "subject"
	}
	if order == "" {
		order = "asc"
	}
	page, perPage := httpx.IntQuery(r, "page", 1), httpx.IntQuery(r, "per_page", 25)
	fields := map[string]string{}
	if len(q) > 200 {
		fields["q"] = "At most 200 characters."
	}
	if kind != "" && kind != "stream" && kind != "subscription" {
		fields["kind"] = "One of stream, subscription."
	}
	if inboxes != "" && inboxes != "true" && inboxes != "false" {
		fields["inboxes"] = "true or false."
	}
	if !subjectSorts[sortBy] {
		fields["sort"] = "Not a sort column."
	}
	if order != "asc" && order != "desc" {
		fields["order"] = "asc or desc."
	}
	if page < 1 {
		fields["page"] = "From 1."
	}
	if perPage != 10 && perPage != 25 && perPage != 50 && perPage != 100 {
		fields["per_page"] = "10, 25, 50 or 100."
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "Invalid filter.", fields)
		return
	}
	x := newSubjects(q, account, kind)
	streams := each[subjectStream](x.stream)
	l, ok := a.one(w, r, read{keys: []string{partDestinations}, decode: func(_ *loaded, data []byte) error {
		return parts(data, nil, nil, &streams, nil, nil)
	}, clients: func(_ *loaded, b []byte) error { return eachOf(b, x.client) }})
	if !ok {
		return
	}
	rows, inboxRows := x.rows(inboxes == "true")
	x.sort(rows, sortBy, order == "desc")
	accounts := slices.Clone(x.accNames)
	slices.Sort(accounts)
	from := min((page-1)*perPage, len(rows))
	to := min(from+perPage, len(rows))
	items := make([]SubjectRow, 0, to-from)
	for _, row := range rows[from:to] {
		items = append(items, x.row(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(rows), "accounts": accounts, "inboxes": inboxRows,
		"collected_at": l.CollectedAt, "per_connection": MaxClientSubjects})
}
