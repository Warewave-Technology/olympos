package nats

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// What one collection may decode and hold (docs/security-review-v0.9.md
// finding 1). The agent cuts every answer at 8 MiB, but JSON such as
// [{},{},…] decodes into structs many times its size, and a pod may answer
// many reads. So:
//   - every list in the wire types is a capped list (or map): at most a
//     fixed number of elements is decoded, the others are skipped without
//     being decoded, and Total counts them all;
//   - streams and consumers, the large lists, are decoded one by one by
//     decodeJSZ within the collection's budget (queues.Limits);
//   - connections are read until the collection holds Limits.Connections;
//   - the answers' bytes are counted per pod and per collection
//     (queues.MaxPodAnswerBytes, queues.MaxCollectionAnswerBytes);
//   - what is kept once decoded (structs, lists and strings, measured by
//     heldSize) is counted per collection and for every collection under
//     way on this server (queues.MaxCollectionHeldBytes,
//     queues.MaxServerHeldBytes), so that collections of several hostile
//     clusters at once cannot add up;
//   - the strings of /varz and /healthz, which are always read, are cut as
//     soon as they are decoded.

// The capped lists and maps of the wire types: at most a fixed number of
// elements is decoded into Items, Total counts every element, and the
// others are skipped. They are concrete types over two generic functions
// (a generic type with methods crashes govulncheck v1.4.0's call graph).
type (
	routeList struct {
		Items []route
		Total int
	}
	gatewayRefList struct {
		Items []gatewayRemoteRef
		Total int
	}
	accountNameList struct {
		Items []string
		Total int
	}
	accStatList struct {
		Items []accStat
		Total int
	}
	connList struct {
		Items []connInfo
		Total int
	}
	subDetailList struct {
		Items []subDetail
		Total int
	}
	closedList struct {
		Items []closedInfo
		Total int
	}
	metaPeerList struct {
		Items []peer
		Total int
	}
	peerList struct {
		Items []peer
		Total int
	}
	subjectList struct {
		Items []string
		Total int
	}
	sourceList struct {
		Items []source
		Total int
	}
	filterList struct {
		Items []string
		Total int
	}
	subszList struct {
		Items []subszEntry
		Total int
	}
	gatewayRemoteMap struct {
		Items map[string]gatewayRemote
		Total int
	}
	gatewayInboundMap struct {
		Items map[string]gatewayRefList
		Total int
	}
)

func (c *routeList) UnmarshalJSON(b []byte) error      { return decodeList(b, 4096, &c.Items, &c.Total) }
func (c *gatewayRefList) UnmarshalJSON(b []byte) error { return decodeList(b, 256, &c.Items, &c.Total) }
func (c *accountNameList) UnmarshalJSON(b []byte) error {
	return decodeList(b, queues.CeilingAccounts, &c.Items, &c.Total)
}
func (c *accStatList) UnmarshalJSON(b []byte) error {
	return decodeList(b, queues.CeilingAccounts, &c.Items, &c.Total)
}
func (c *connList) UnmarshalJSON(b []byte) error { return decodeList(b, ConnzPage, &c.Items, &c.Total) }
func (c *subDetailList) UnmarshalJSON(b []byte) error {
	return decodeList(b, maxConnSubs, &c.Items, &c.Total)
}
func (c *closedList) UnmarshalJSON(b []byte) error   { return decodeList(b, 64, &c.Items, &c.Total) }
func (c *metaPeerList) UnmarshalJSON(b []byte) error { return decodeList(b, 256, &c.Items, &c.Total) }
func (c *peerList) UnmarshalJSON(b []byte) error     { return decodeList(b, 8, &c.Items, &c.Total) }
func (c *subjectList) UnmarshalJSON(b []byte) error  { return decodeList(b, 64, &c.Items, &c.Total) }
func (c *sourceList) UnmarshalJSON(b []byte) error   { return decodeList(b, 64, &c.Items, &c.Total) }
func (c *filterList) UnmarshalJSON(b []byte) error   { return decodeList(b, 16, &c.Items, &c.Total) }
func (c *subszList) UnmarshalJSON(b []byte) error    { return decodeList(b, 1024, &c.Items, &c.Total) }
func (c *gatewayRemoteMap) UnmarshalJSON(b []byte) error {
	return decodeMap(b, 256, &c.Items, &c.Total)
}
func (c *gatewayInboundMap) UnmarshalJSON(b []byte) error {
	return decodeMap(b, 256, &c.Items, &c.Total)
}

// decodeList decodes the JSON array b: at most max elements into items,
// the others skipped without being decoded; total counts them all.
func decodeList[T any](b []byte, max int, items *[]T, total *int) error {
	*items, *total = nil, 0
	var skip json.RawMessage
	return eachElement(b, func(dec *json.Decoder) error {
		*total++
		if len(*items) >= max {
			return dec.Decode(&skip)
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return err
		}
		*items = append(*items, v)
		return nil
	})
}

// decodeMap decodes the JSON object b: at most max members into items,
// each key cut to maxName; total counts them all.
func decodeMap[V any](b []byte, max int, items *map[string]V, total *int) error {
	*items, *total = nil, 0
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil {
		return err
	} else if t != json.Delim('{') {
		return errNotObject
	}
	var skip json.RawMessage
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		k, _ := t.(string)
		*total++
		if len(*items) >= max {
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		var v V
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if *items == nil {
			*items = map[string]V{}
		}
		(*items)[strings.Clone(clean(k, maxName))] = v
	}
	_, err := dec.Token()
	return err
}

var (
	errNotArray  = errors.New("not a JSON array")
	errNotObject = errors.New("not a JSON object")
)

// eachElement calls f for each element of the JSON array b (null and
// nothing are an empty array); f must consume exactly one value.
func eachElement(b []byte, f func(dec *json.Decoder) error) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil {
		return err
	} else if t != json.Delim('[') {
		return errNotArray
	}
	for dec.More() {
		if err := f(dec); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// budget is what one collection may still read and hold; it is shared by
// the pods of the collection.
type budget struct {
	lim queues.Limits

	mu sync.Mutex
	// bytes: the answers' bytes read; held: the decoded size kept (also
	// counted in server, against queues.MaxServerHeldBytes, until
	// release). server is the collection's part of the server's budget,
	// which the snapshot built from the answers then shares (snapBudget).
	bytes  int64
	held   int64
	server *queues.Held
	// streams and consumers decoded, distinct and in all (a stream is
	// listed by each server that holds a replica of it, up to 5).
	streams         map[streamKey]bool
	consumers       map[consumerKey]bool
	streamEntries   int
	consumerEntries int
	conns           int
	// What was left out.
	streamsOver, consumersOver, connsOver, bytesOver, heldOver, serverOver bool
	// accountsListed: the most accounts one pod listed. jszUnread: the
	// accounts past Limits.Accounts whose streams a pod could not read
	// (its whole /jsz was over the agent's cap, and it read the others
	// one account at a time); jszUnreadAll: more of them than maxPast, or
	// some /accountz did not name.
	accountsListed int
	jszUnread      map[string]bool
	jszUnreadAll   bool
}

// maxReplicas: NATS keeps at most 5 replicas of a stream or consumer, so an
// honest cluster lists each on at most 5 servers.
const maxReplicas = 5

func newBudget(l queues.Limits) *budget {
	return &budget{lim: l.WithDefaults(), server: &queues.Held{}, streams: map[streamKey]bool{}, consumers: map[consumerKey]bool{}}
}

// spent says whether r's pod or the collection has read all the bytes it
// may, or the collection or the server holds all it may; the reads that
// count (every one but /varz and /healthz) stop then.
func (b *budget) spent(r *podResult) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case r.bytes >= queues.MaxPodAnswerBytes || b.bytes >= queues.MaxCollectionAnswerBytes:
		b.bytesOver = true
	case b.held >= queues.MaxCollectionHeldBytes:
		b.heldOver = true
	case b.server.Full():
		b.serverOver = true
	default:
		return false
	}
	return true
}

// keep counts n bytes of decoded data the collection keeps; false, and
// nothing counted, when the collection or the server would hold more than
// it may: the decoded answer is then dropped.
func (b *budget) keep(n int64) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.held+n > queues.MaxCollectionHeldBytes {
		b.heldOver = true
		return false
	}
	if !b.server.Take(n) {
		b.serverOver = true
		return false
	}
	b.held += n
	return true
}

// release gives the server back the decoded answers the collection held,
// once its snapshot is made (the snapshot holds its own part: snapBudget).
func (b *budget) release() {
	b.mu.Lock()
	b.server.Give(b.held)
	b.held = 0
	b.mu.Unlock()
}

// heldSize is the memory a decoded value holds: its own size and what its
// pointers, slices (by capacity), maps and strings refer to.
func heldSize(v any) int64 {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return 0
	}
	return int64(rv.Type().Size()) + outOfLine(rv)
}

// outOfLine is the memory v refers to, not counting v itself.
func outOfLine(v reflect.Value) int64 {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return 0
		}
		return int64(v.Type().Elem().Size()) + outOfLine(v.Elem())
	case reflect.Struct:
		var n int64
		for i := range v.NumField() {
			n += outOfLine(v.Field(i))
		}
		return n
	case reflect.Slice:
		n := int64(v.Cap()) * int64(v.Type().Elem().Size())
		for i := range v.Len() {
			n += outOfLine(v.Index(i))
		}
		return n
	case reflect.Map:
		const entry = 16 // the map's own overhead per entry, roughly
		n := int64(v.Len()) * (int64(v.Type().Key().Size()+v.Type().Elem().Size()) + entry)
		it := v.MapRange()
		for it.Next() {
			n += outOfLine(it.Key()) + outOfLine(it.Value())
		}
		return n
	case reflect.String:
		return int64(v.Len())
	case reflect.Interface:
		if v.IsNil() {
			return 0
		}
		return int64(v.Elem().Type().Size()) + outOfLine(v.Elem())
	}
	return 0
}

// charge counts an answer of n bytes read from r's pod; false when it goes
// over a budget, and the answer is then not used.
func (b *budget) charge(r *podResult, n int) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	r.bytes += int64(n)
	b.bytes += int64(n)
	if r.bytes > queues.MaxPodAnswerBytes || b.bytes > queues.MaxCollectionAnswerBytes {
		b.bytesOver = true
		return false
	}
	return true
}

// takeStream says whether a stream entry may be kept.
func (b *budget) takeStream(k streamKey) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.streamEntries >= maxReplicas*b.lim.Streams {
		b.streamsOver = true
		return false
	}
	if !b.streams[k] {
		if len(b.streams) >= b.lim.Streams {
			b.streamsOver = true
			return false
		}
		b.streams[k] = true
	}
	b.streamEntries++
	return true
}

// takeConsumer says whether a consumer entry may be kept.
func (b *budget) takeConsumer(k consumerKey) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.consumerEntries >= maxReplicas*b.lim.Consumers {
		b.consumersOver = true
		return false
	}
	if !b.consumers[k] {
		if len(b.consumers) >= b.lim.Consumers {
			b.consumersOver = true
			return false
		}
		b.consumers[k] = true
	}
	b.consumerEntries++
	return true
}

// takeConns returns how many of n connections may be kept.
func (b *budget) takeConns(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := min(n, b.lim.Connections-b.conns)
	if k < n {
		b.connsOver = true
	}
	b.conns += k
	return k
}

func (b *budget) connsLeft() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conns >= b.lim.Connections {
		b.connsOver = true
		return false
	}
	return true
}

func (b *budget) listed(n int) {
	b.mu.Lock()
	b.accountsListed = max(b.accountsListed, n)
	b.mu.Unlock()
}

// unreadJSZ records the accounts past Limits.Accounts whose streams a pod
// did not read (accountNames), or, with all, more than it could name.
func (b *budget) unreadJSZ(accs []string, all bool) {
	if b == nil || len(accs) == 0 && !all {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.jszUnread == nil {
		b.jszUnread = map[string]bool{}
	}
	for _, a := range accs {
		if len(b.jszUnread) >= maxPast {
			all = true
			break
		}
		b.jszUnread[a] = true
	}
	b.jszUnreadAll = b.jszUnreadAll || all
}

// notes says what the collection left out, for Snapshot.Truncated.
func (b *budget) notes(s *queues.Snapshot) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.streamsOver {
		s.NoteCut(queues.CutStreams, fmt.Sprintf("streams: more than %s; %s kept", thousands(b.lim.Streams), thousands(min(len(b.streams), b.lim.Streams))))
	}
	if b.consumersOver {
		s.NoteCut(queues.CutConsumers, fmt.Sprintf("consumers: more than %s; %s kept", thousands(b.lim.Consumers), thousands(min(len(b.consumers), b.lim.Consumers))))
	}
	if b.accountsListed > b.lim.Accounts {
		// What the accounts past the limit leave out: their connections,
		// and their streams only where a pod read /jsz one account at a
		// time (docs/security-review-v0.9.md finding 25).
		c := queues.CutConnections
		switch {
		case b.jszUnreadAll:
			c = queues.CutStreams
		case len(b.jszUnread) > 0:
			c = queues.Cut{Streams: true, Accounts: slices.Sorted(maps.Keys(b.jszUnread))}
		}
		s.NoteCut(c, fmt.Sprintf("accounts: %s listed, %s read", thousands(b.accountsListed), thousands(b.lim.Accounts)))
	}
	if b.connsOver {
		s.NoteCut(queues.CutConnections, fmt.Sprintf("connections: more than %s; %s kept", thousands(b.lim.Connections), thousands(b.conns)))
	}
	if b.bytesOver {
		s.Note(fmt.Sprintf("answers: more than %d MiB from one server or %d MiB in all; the rest was not read",
			queues.MaxPodAnswerBytes>>20, queues.MaxCollectionAnswerBytes>>20))
	}
	if b.heldOver {
		s.Note(fmt.Sprintf("memory: more than %d MiB decoded; the rest was not read", queues.MaxCollectionHeldBytes>>20))
	}
	if b.serverOver {
		s.Note(serverNote("the rest was not read"))
	}
}

func thousands(n int) string { return queues.Thousands(int64(n)) }

// serverNote says that the collection held its share of the server's
// budget and the pool shared by the collections under way was spent.
func serverNote(then string) string {
	return fmt.Sprintf("memory: this collection held its %d MiB and the collections under way on this server the other %d MiB they share; %s",
		queues.ShareHeldBytes>>20, queues.PoolHeldBytes>>20, then)
}

// decodeJSZ decodes a /jsz answer: everything but the streams with
// encoding/json, then the streams in one pass over the answer, token by
// token: each stream and each of its consumers is decoded on its own and
// kept only if the budget allows, and nothing larger than one of them is
// copied. A nil budget keeps every one (tests).
func decodeJSZ(body []byte, b *budget) (*jsz, error) {
	var j jsz
	if err := json.Unmarshal(body, &j); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	err := walkObject(dec, func(key string) error {
		if key != "account_details" {
			return skipValue(dec)
		}
		return walkArray(dec, func() error {
			if len(j.Accounts) >= queues.CeilingAccounts {
				return skipValue(dec)
			}
			var acc jszAccount
			err := walkObject(dec, func(key string) error {
				switch key {
				case "name":
					var n string
					if err := dec.Decode(&n); err != nil {
						return err
					}
					acc.Name = strings.Clone(clean(n, maxName))
					return nil
				case "stream_detail":
					return walkArray(dec, func() error { return decodeStream(dec, &acc, b) })
				}
				return skipValue(dec)
			})
			if err != nil {
				return err
			}
			if len(acc.Streams) > 0 {
				j.Accounts = append(j.Accounts, acc)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// decodeStream decodes one stream_detail element into acc, if the budget
// allows the stream: its fields one by one, its consumers one at a time.
// NATS names a stream first; should a name come after its consumers, they
// are counted under the name known then.
func decodeStream(dec *json.Decoder, acc *jszAccount, b *budget) error {
	var st streamInf
	decided, keep := false, true
	decide := func() {
		if decided {
			return
		}
		decided = true
		k := streamKey{acc.Name, clean(st.Name, maxName)}
		keep = k.stream != "" && (b == nil || b.takeStream(k))
	}
	err := walkObject(dec, func(key string) error {
		if decided && !keep {
			return skipValue(dec)
		}
		switch key {
		case "name":
			if err := dec.Decode(&st.Name); err != nil {
				return err
			}
			decide()
			return nil
		case "created":
			return dec.Decode(&st.Created)
		case "cluster":
			return dec.Decode(&st.Cluster)
		case "config":
			return dec.Decode(&st.Config)
		case "state":
			return dec.Decode(&st.State)
		case "consumer_detail":
			return walkArray(dec, func() error {
				var c consumerInf
				if err := dec.Decode(&c); err != nil {
					return err
				}
				ck := consumerKey{acc.Name, clean(st.Name, maxName), clean(c.Name, maxName)}
				if ck.consumer != "" && (b == nil || b.takeConsumer(ck)) {
					st.Consumers = append(st.Consumers, c)
				}
				return nil
			})
		}
		return skipValue(dec)
	})
	if err != nil {
		return err
	}
	decide()
	if keep {
		acc.Streams = append(acc.Streams, st)
	}
	return nil
}

// walkObject reads a JSON object (null is an empty one) and calls f with
// each key; f must consume the key's value.
func walkObject(dec *json.Decoder, f func(key string) error) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	if t != json.Delim('{') {
		return errNotObject
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		k, _ := t.(string)
		if err := f(k); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// walkArray reads a JSON array (null is an empty one) and calls f for each
// element; f must consume it.
func walkArray(dec *json.Decoder, f func() error) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	if t != json.Delim('[') {
		return errNotArray
	}
	for dec.More() {
		if err := f(); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// skipValue reads one JSON value and drops it, token by token, without
// copying it whole.
func skipValue(dec *json.Decoder) error {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}
