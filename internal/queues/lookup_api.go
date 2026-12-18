package queues

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/httpx"
)

// "Who receives a subject?" (SPEC §21.7): POST …/subject-lookup asks every
// pod of the NATS cluster, through the agent, which of its subscriptions in
// the account receive a literal subject, and adds the streams whose subjects
// match. Nothing is published or received.

// LookupsPerMinute is how many subject lookups a user may make in a minute,
// per server process.
const LookupsPerMinute = 10

// lookupTimeout bounds one lookup (every pod, at most 2 at once).
const lookupTimeout = 30 * time.Second

// MaxSubject is the longest subject looked up (the agent's limit).
const MaxSubject = 255

// LookupInput is the body of a subject lookup.
type LookupInput struct {
	Subject string `json:"subject"`
	Account string `json:"account"`
}

// LookupStream is a stream whose subjects match.
type LookupStream struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	MatchedBy string `json:"matched_by"`
	Consumers int    `json:"consumers"`
}

// LookupSubscription is a subscription that receives the subject.
type LookupSubscription struct {
	MatchedBy  string  `json:"matched_by"`
	QueueGroup string  `json:"queue_group"`
	Server     string  `json:"server"`
	CID        uint64  `json:"cid"`
	ClientName string  `json:"client_name"`
	IP         string  `json:"ip"`
	Pod        *PodRef `json:"pod"`
	Msgs       int64   `json:"msgs"`
	// Known is false when the connection is not in the latest collection
	// (it connected since, or it is NATS's own, such as a stream's).
	Known bool `json:"known"`
}

// LookupResult is the answer of a subject lookup.
type LookupResult struct {
	Subject         string               `json:"subject"`
	Account         string               `json:"account"`
	Streams         []LookupStream       `json:"streams"`
	Subscriptions   []LookupSubscription `json:"subscriptions"`
	ServersAsked    int                  `json:"servers_asked"`
	ServersAnswered int                  `json:"servers_answered"`
}

// checkSubject says why s is not a literal subject the agent accepts, or "".
func checkSubject(s string) string {
	switch {
	case strings.TrimSpace(s) == "":
		return "Enter a subject."
	case len(s) > MaxSubject:
		return fmt.Sprintf("At most %d characters.", MaxSubject)
	case strings.ContainsAny(s, "*>"):
		return "A literal subject only: no * or > wildcards."
	}
	for _, tok := range strings.Split(s, ".") {
		if tok == "" {
			return "No empty token: no leading, trailing or double dot."
		}
		for _, c := range tok {
			if c <= ' ' || c > '~' {
				return "Printable ASCII characters, without spaces."
			}
		}
	}
	return ""
}

// subjectMatches reports whether a NATS subject pattern (with * and >)
// matches a literal subject.
func subjectMatches(pattern, subject string) bool {
	p, s := strings.Split(pattern, "."), strings.Split(subject, ".")
	for i, t := range p {
		if t == ">" {
			return len(s) > i
		}
		if i >= len(s) || t != "*" && t != s[i] {
			return false
		}
	}
	return len(p) == len(s)
}

func (a *API) subjectLookup(w http.ResponseWriter, r *http.Request) {
	// The cluster's accounts and servers first; its streams and
	// connections once the servers have answered, each read in a slot of
	// its own, so that none is held while NATS is asked
	// (docs/security-review-v0.9.md finding 13).
	release, ok := holdSlot(w, r)
	if !ok {
		return
	}
	l, ok := a.one(w, r, read{keys: []string{partCluster, partNodes}, decode: func(l *loaded, data snapParts) error {
		return parts(data, &l.Snap.Cluster, &l.Snap.Nodes, nil, nil, nil)
	}})
	release()
	if !ok {
		return
	}
	var in LookupInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, "The body is not a lookup: "+err.Error())
		return
	}
	fields := map[string]string{}
	if m := checkSubject(in.Subject); m != "" {
		fields["subject"] = m
	}
	cd := decode[natsCluster](l.Snap.Cluster.Details)
	known := false
	for _, acc := range cd.Accounts {
		known = known || acc.Name == in.Account
	}
	switch {
	case in.Account == "":
		fields["account"] = "Choose an account."
	case !l.HasSnapshot:
		httpx.Error(w, http.StatusConflict, "Olympos has not read this NATS cluster yet, so its accounts are not known; try again after the next collection.")
		return
	case !known:
		fields["account"] = "Not an account of this NATS cluster."
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "Check the subject and the account.", fields)
		return
	}
	looker, _ := a.Providers[l.Broker].(SubjectLooker)
	if looker == nil || a.Monitors == nil {
		httpx.Error(w, http.StatusConflict, "This broker has no subject lookup.")
		return
	}
	if p := Problem(l.MonitorPort); p != "" {
		httpx.Error(w, http.StatusConflict, p)
		return
	}
	if !a.Monitors.Connected(l.ClusterID) {
		httpx.Error(w, http.StatusConflict, "The cluster's agent is offline (or connected to another Olympos replica); try again when it is online.")
		return
	}
	sub := httpx.Subject(r)
	slot, wait, ok := a.lookups.allow(sub.Principal.ID, a.now(), LookupsPerMinute)
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
		httpx.Error(w, http.StatusTooManyRequests, fmt.Sprintf("At most %d subject lookups a minute; try again in %d s.", LookupsPerMinute,
			max(1, int(math.Ceil(wait.Seconds())))))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), lookupTimeout)
	defer cancel()
	ans, err := looker.LookupSubject(ctx, l.target(), a.Monitors.Monitor(l.ClusterID, l.QueueID), in.Account, in.Subject)
	if err != nil || ans.Answered == 0 {
		// Nothing was read: the lookup does not count.
		a.lookups.undo(sub.Principal.ID, slot)
	}
	switch {
	case errors.Is(err, ErrNoPods):
		httpx.Error(w, http.StatusConflict, "The workload has no pods to ask.")
		return
	case err != nil:
		httpx.Internal(w, r, a.Log, err)
		return
	case ans.Answered == 0:
		httpx.Error(w, http.StatusBadGateway, "No NATS server answered the lookup; check the cluster's health and try again.")
		return
	}
	// The answer is written in this slot, within SnapshotWriteTimeout
	// (holdSlot): a client that does not read it frees the slot then.
	release, ok = holdSlot(w, r)
	if !ok {
		return
	}
	defer release()
	// The account's streams, and of the connections those the servers
	// named (decoded one at a time, without their subscriptions).
	streams := &keep[Destination]{ok: func(d *Destination) bool { return d.Account == in.Account }}
	named := map[connKey]bool{}
	for _, s := range ans.Subscriptions {
		named[connKey{s.Node, s.CID}] = true
	}
	conns := &keep[lookupClient]{ok: func(c *lookupClient) bool { return named[connKey{c.Node, c.CID}] }}
	ls, err := a.load(r.Context(), sub, &l.ID, read{keys: []string{partDestinations},
		decode:  func(_ *loaded, data snapParts) error { return parts(data, nil, nil, streams, nil, nil) },
		clients: func(_ *loaded, b []byte) error { return conns.UnmarshalJSON(b) }})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if len(ls) > 0 {
		l.Snap.Destinations = streams.items
	}
	res, err := a.lookupResult(r.Context(), l, in, ans, conns.items)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// connKey is a connection of a server.
type connKey struct {
	node string
	cid  uint64
}

// lookupClient is a connection as the lookup reads it: without its
// subscriptions.
type lookupClient struct {
	Client
	Subjects skip `json:"subjects"`
}

// lookupResult joins the subscriptions to the connections of the latest
// collection that the servers named (cs) and to their pods, and adds the
// streams that match.
func (a *API) lookupResult(ctx context.Context, l *loaded, in LookupInput, ans *SubjectAnswer, cs []lookupClient) (*LookupResult, error) {
	res := &LookupResult{Subject: in.Subject, Account: in.Account, Streams: []LookupStream{}, Subscriptions: []LookupSubscription{},
		ServersAsked: ans.Asked, ServersAnswered: ans.Answered}
	streamSubjects := map[string]bool{}
	for _, d := range l.Snap.Destinations {
		if d.Account != in.Account {
			continue
		}
		for _, s := range decode[natsStream](d.Details).Subjects {
			if subjectMatches(s, in.Subject) {
				res.Streams = append(res.Streams, LookupStream{Name: d.Name, Kind: apiKind(d.Kind), MatchedBy: s, Consumers: d.Readers})
				streamSubjects[s] = true
				break
			}
		}
	}
	conns := make(map[connKey]Client, len(cs))
	for _, c := range cs {
		conns[connKey{c.Node, c.CID}] = c.Client
	}
	pods, err := a.podIndex(ctx, l.ClusterID)
	if err != nil {
		return nil, err
	}
	for _, s := range ans.Subscriptions {
		c, ok := conns[connKey{s.Node, s.CID}]
		if !ok && streamSubjects[s.Subject] {
			// The stream's own subscription, on its leader: the stream is
			// listed already.
			continue
		}
		x := LookupSubscription{MatchedBy: s.Subject, QueueGroup: s.Queue, Server: l.serverOf(s.Node), CID: s.CID, Msgs: s.Msgs, Known: ok}
		if ok {
			x.ClientName, x.IP, x.Pod = c.Name, c.IP, pods(c.IP)
		}
		res.Subscriptions = append(res.Subscriptions, x)
	}
	sort.SliceStable(res.Streams, func(i, j int) bool { return res.Streams[i].Name < res.Streams[j].Name })
	return res, nil
}

// rateWindow counts events per user over the last minute (copied from
// internal/synthetic).
type rateWindow struct {
	mu   sync.Mutex
	hits map[uuid.UUID][]time.Time
}

// allow records an event of key at now when fewer than n happened in the
// minute before. When it does not, wait is how long until one is allowed.
func (w *rateWindow) allow(key uuid.UUID, now time.Time, n int) (slot time.Time, wait time.Duration, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.hits == nil {
		w.hits = map[uuid.UUID][]time.Time{}
	}
	keep := w.hits[key][:0]
	for _, t := range w.hits[key] {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= n {
		w.hits[key] = keep
		return time.Time{}, keep[len(keep)-n].Add(time.Minute).Sub(now), false
	}
	w.hits[key] = append(keep, now)
	// Forget keys with nothing in the window, so the map stays small.
	for k, ts := range w.hits {
		if k != key && (len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Minute) {
			delete(w.hits, k)
		}
	}
	return now, 0, true
}

// undo removes one event of key recorded at t.
func (w *rateWindow) undo(key uuid.UUID, t time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	ts := w.hits[key]
	for i := len(ts) - 1; i >= 0; i-- {
		if ts[i].Equal(t) {
			w.hits[key] = append(ts[:i], ts[i+1:]...)
			return
		}
	}
}

// Monitors opens monitor tunnels for the subject lookup (the Collector,
// which shares the clusters' tunnels with its collections).
type Monitors interface {
	Connected(clusterID uuid.UUID) bool
	Monitor(clusterID uuid.UUID, queueID string) Monitor
}

var _ Monitors = (*Collector)(nil)
