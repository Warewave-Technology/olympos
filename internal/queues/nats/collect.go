package nats

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// Broker is queue_clusters.broker for NATS.
const Broker = "nats"

// Provider is the NATS QueueProvider.
type Provider struct {
	Now func() time.Time
	// Limits bound what one collection reads and keeps (zero: the
	// defaults).
	Limits queues.Limits
}

// Broker implements queues.QueueProvider.
func (p *Provider) Broker() string { return Broker }

// Collect reads every pod of t (Monitor bounds how many at once) and
// merges the answers (SPEC §21.4):
//   - each node from its own pod;
//   - each stream from the server that leads it, each consumer from the
//     server that leads it (a server lists only what it hosts, and a
//     follower's numbers are behind), and the meta cluster from the meta
//     leader;
//   - connections from every pod, per account.
//
// A pod that does not answer is a node that is down; the others are still
// merged.
func (p *Provider) Collect(ctx context.Context, t queues.Target, m queues.Monitor) (*queues.Snapshot, error) {
	if len(t.Pods) == 0 {
		return nil, queues.ErrNoPods
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	start := now().UTC()
	b := newBudget(p.Limits)
	defer b.release()
	results := make([]*podResult, len(t.Pods))
	var g group
	for i, pod := range t.Pods {
		g.Go(func() { results[i] = readPod(ctx, m, pod, b) })
	}
	g.Wait()
	// The snapshot holds its part of the server's budget until the
	// collector has stored it (Snapshot.Held); here only if merge panics.
	sb := newSnapBudget(b.server)
	kept := false
	defer func() {
		if !kept {
			sb.held.Release()
		}
	}()
	s := merge(ctx, t, results, start, b.lim, sb)
	b.notes(s)
	for _, r := range results {
		if r.down == nil {
			for _, c := range r.cut {
				s.NoteCut(c.cut, c.line)
			}
		}
	}
	sb.notes(s)
	s.Held, kept = sb.held, true
	return s, nil
}

// group runs functions in goroutines and waits for them. A panic in one is
// raised again by Wait, in the caller's goroutine, where the collector
// recovers it (a panic in a goroutine of its own would end the process).
type group struct {
	wg    sync.WaitGroup
	once  sync.Once
	panic any
	stack []byte
}

func (g *group) Go(f func()) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		defer func() {
			if p := recover(); p != nil {
				g.once.Do(func() { g.panic, g.stack = p, debug.Stack() })
			}
		}()
		f()
	}()
}

func (g *group) Wait() {
	g.wg.Wait()
	if g.panic != nil {
		panic(fmt.Sprintf("%v\n%s", g.panic, g.stack))
	}
}

// clean keeps text from a monitoring answer safe to store and show: valid
// UTF-8 without control characters, at most n bytes (cut at a rune).
func clean(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Text bounds.
const (
	maxName    = 255
	maxSubject = 512
	// maxStreamSubjects bounds the subjects kept per stream.
	maxStreamSubjects = 64
	// maxReaderClients bounds the clients named per push consumer, and
	// maxClientRefs the clients named by all of them together (each names
	// a connection again: findings 10 and 11).
	maxReaderClients = 32
	maxClientRefs    = 10000
	// maxListBytes bounds the text of each list in a stream's, consumer's
	// or server's details (subjects, sources, filter subjects, route
	// peers, gateways), whatever its number of entries (finding 10).
	maxListBytes = 8 << 10
	// maxConnSubs bounds the subscriptions decoded, and so matched against
	// the push consumers, per connection (finding 11).
	maxConnSubs = 64
)

// appendText appends s to list while it holds fewer than n entries and at
// most maxListBytes of text (used counts it); false when s did not fit.
func appendText(list []string, s string, n int, used *int) ([]string, bool) {
	if len(list) >= n || *used+len(s) > maxListBytes {
		return list, false
	}
	*used += len(s)
	return append(list, s), true
}

// raw encodes a Details part without HTML escaping (queues.Marshal).
func raw(v any) json.RawMessage {
	b, err := queues.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// snapBudget is what the snapshot under construction may still take, as
// JSON: queues.MaxSnapshotBytes less what is set aside for the cluster's
// details, which are made last and always kept. Each byte is also held
// against queues.MaxServerHeldBytes until the collector has stored the
// snapshot. It keeps what merge needs to say what it left out.
type snapBudget struct {
	b          *queues.SnapshotBudget
	held       *queues.Held
	serverOver bool
	// kept: "N of M <what>" for each list that was cut.
	kept []string
}

// clusterReserve is set aside for the cluster's details: at most 1,000
// accounts and 256 meta peers, each with names of at most 255 bytes.
const clusterReserve = 1 << 20

// newSnapBudget: the snapshot holds its bytes in the collection's part of
// the server's budget, h.
func newSnapBudget(h *queues.Held) *snapBudget {
	return &snapBudget{b: queues.NewSnapshotBudget(queues.MaxSnapshotBytes - clusterReserve), held: h}
}

// take counts v; false, and nothing counted, when it does not fit in the
// snapshot or the server holds all it may.
func (sb *snapBudget) take(v any) bool {
	n := queues.JSONSize(v) + 1
	if n <= 0 || !sb.b.TakeN(n) {
		return false
	}
	if !sb.held.Take(n) {
		sb.b.TakeN(-n) // gives the bytes back
		sb.serverOver = true
		return false
	}
	return true
}

// cut records that only i of n entries of what were kept.
func (sb *snapBudget) cut(i, n int, what string) {
	sb.kept = append(sb.kept, fmt.Sprintf("%s of %s %s", thousands(i), thousands(n), what))
}

// notes says what the snapshot left out, for Snapshot.Truncated.
func (sb *snapBudget) notes(s *queues.Snapshot) {
	if len(sb.kept) == 0 {
		return
	}
	if sb.serverOver {
		s.NoteCut(queues.CutOf(sb.kept), serverNote("kept "+strings.Join(sb.kept, ", ")))
		return
	}
	s.NoteCut(queues.CutOf(sb.kept), queues.SnapshotNote(sb.kept))
}

func dur(ns int64) string {
	if ns <= 0 {
		return ""
	}
	return time.Duration(ns).String()
}

func utc(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// Peer is a replica as the leader sees it (meta cluster, stream, consumer).
type Peer struct {
	Name    string `json:"name"`
	Current bool   `json:"current"`
	Offline bool   `json:"offline,omitempty"`
	// ActiveMS is how long ago the leader last heard from it.
	ActiveMS int64 `json:"active_ms"`
	Lag      int64 `json:"lag,omitempty"`
}

func peers(ps []peer) []Peer {
	out := make([]Peer, 0, len(ps))
	for _, p := range ps {
		out = append(out, Peer{Name: clean(p.Name, maxName), Current: p.Current, Offline: p.Offline,
			ActiveMS: p.Active / int64(time.Millisecond), Lag: p.Lag})
	}
	return out
}

// ClusterDetails is the NATS part of queues.Cluster.
type ClusterDetails struct {
	JetStream bool   `json:"jetstream"`
	Domain    string `json:"domain,omitempty"`
	// MetaLeader is the meta leader's server name ("" on a server that is
	// not clustered, or while no server says it leads).
	MetaLeader string `json:"meta_leader,omitempty"`
	// MetaClusterSize and MetaPeers come from the meta leader only; Meta
	// FromLeader is false when the leader did not answer.
	MetaClusterSize int    `json:"meta_cluster_size,omitempty"`
	MetaPeers       []Peer `json:"meta_peers,omitempty"`
	MetaFromLeader  bool   `json:"meta_from_leader"`
	SystemAccount   string `json:"system_account,omitempty"`
	// Accounts sums /accstatz over the servers that answered.
	Accounts []Account `json:"accounts"`
	Streams  int       `json:"streams"`
	// Consumers counts the consumers found (Readers).
	Consumers int `json:"consumers"`
	// ClientsTruncated: more connections than Limits.Connections.
	ClientsTruncated bool `json:"clients_truncated,omitempty"`
}

// Account is one NATS account, summed over the servers.
type Account struct {
	Name          string `json:"name"`
	System        bool   `json:"system,omitempty"`
	Connections   int64  `json:"connections"`
	Leafnodes     int64  `json:"leafnodes"`
	Subscriptions int64  `json:"subscriptions"`
	SlowConsumers int64  `json:"slow_consumers"`
	SentMsgs      int64  `json:"sent_msgs"`
	SentBytes     int64  `json:"sent_bytes"`
	ReceivedMsgs  int64  `json:"received_msgs"`
	ReceivedBytes int64  `json:"received_bytes"`
	Streams       int    `json:"streams"`
}

// NodeDetails is the NATS part of queues.Node.
type NodeDetails struct {
	ServerID string `json:"server_id,omitempty"`
	Cluster  string `json:"cluster,omitempty"`
	// MetaLeader: this server leads the meta cluster.
	MetaLeader       bool   `json:"meta_leader,omitempty"`
	HealthStatus     string `json:"health_status,omitempty"`
	Cores            int    `json:"cores,omitempty"`
	TotalConnections int64  `json:"total_connections"`
	MaxConnections   int64  `json:"max_connections,omitempty"`
	Subscriptions    int64  `json:"subscriptions"`
	// Routes is NATS's count (pooled and per-account routes included);
	// RoutePeers the distinct servers they go to.
	Routes     int      `json:"routes"`
	RoutePeers []string `json:"route_peers"`
	// RoutesUnread: /routez was not read, so RoutePeers says nothing.
	RoutesUnread      bool     `json:"routes_unread,omitempty"`
	Gateway           string   `json:"gateway,omitempty"`
	GatewaysOutbound  []string `json:"gateways_outbound,omitempty"`
	GatewaysConnected int      `json:"gateways_connected"`
	GatewaysInbound   int      `json:"gateways_inbound"`
	Leafnodes         int      `json:"leafnodes"`
	SlowConsumers     *struct {
		Clients  int64 `json:"clients"`
		Routes   int64 `json:"routes"`
		Gateways int64 `json:"gateways"`
		Leafs    int64 `json:"leafs"`
	} `json:"slow_consumer_stats,omitempty"`
	JetStream    bool  `json:"jetstream"`
	JSMemoryUsed int64 `json:"js_memory_used"`
	JSMemoryMax  int64 `json:"js_memory_max"`
	JSAPITotal   int64 `json:"js_api_total"`
	JSAPIErrors  int64 `json:"js_api_errors"`
	JSHAAssets   int64 `json:"js_ha_assets"`
	JSStreams    int64 `json:"js_streams"`
	JSConsumers  int64 `json:"js_consumers"`
	// Errors lists the reads of this server that failed.
	Errors []string `json:"errors,omitempty"`
}

// DestinationDetails is the NATS part of queues.Destination (a stream).
type DestinationDetails struct {
	Subjects []string `json:"subjects"`
	// SubjectsTotal is the stream's number of subject filters (Subjects
	// keeps at most 64).
	SubjectsTotal int `json:"subjects_total"`
	// Bucket is the KV bucket or object store name.
	Bucket            string     `json:"bucket,omitempty"`
	Retention         string     `json:"retention,omitempty"`
	Discard           string     `json:"discard,omitempty"`
	Storage           string     `json:"storage,omitempty"`
	MaxMsgsPerSubject int64      `json:"max_msgs_per_subject,omitempty"`
	MaxMsgSize        int64      `json:"max_msg_size,omitempty"`
	MaxConsumers      int64      `json:"max_consumers,omitempty"`
	DuplicateWindow   string     `json:"duplicate_window,omitempty"`
	Sealed            bool       `json:"sealed,omitempty"`
	Mirror            string     `json:"mirror,omitempty"`
	Sources           []string   `json:"sources,omitempty"`
	Created           *time.Time `json:"created,omitempty"`
	FirstTS           *time.Time `json:"first_ts,omitempty"`
	LastTS            *time.Time `json:"last_ts,omitempty"`
	NumSubjects       int64      `json:"num_subjects"`
	NumDeleted        int64      `json:"num_deleted"`
	Cluster           string     `json:"cluster,omitempty"`
	LeaderSince       *time.Time `json:"leader_since,omitempty"`
	// Peers are the replicas other than the leader, as the leader sees
	// them.
	Peers []Peer `json:"peers,omitempty"`
}

// ReaderDetails is the NATS part of queues.Reader (a consumer).
type ReaderDetails struct {
	// Type is push or pull; Durable false for an ephemeral consumer.
	Type           string   `json:"type"`
	Durable        bool     `json:"durable"`
	AckPolicy      string   `json:"ack_policy,omitempty"`
	AckWait        string   `json:"ack_wait,omitempty"`
	DeliverPolicy  string   `json:"deliver_policy,omitempty"`
	ReplayPolicy   string   `json:"replay_policy,omitempty"`
	MaxDeliver     int64    `json:"max_deliver,omitempty"`
	MaxWaiting     int64    `json:"max_waiting,omitempty"`
	FilterSubjects []string `json:"filter_subjects,omitempty"`
	// FilterSubjectsTotal is the consumer's number of filter subjects
	// when FilterSubjects keeps fewer (16 at most, #284).
	FilterSubjectsTotal int        `json:"filter_subjects_total,omitempty"`
	DeliverSubject      string     `json:"deliver_subject,omitempty"`
	DeliverGroup        string     `json:"deliver_group,omitempty"`
	PushBound           bool       `json:"push_bound,omitempty"`
	InactiveThreshold   string     `json:"inactive_threshold,omitempty"`
	Replicas            int        `json:"replicas"`
	Created             *time.Time `json:"created,omitempty"`
	DeliveredStream     int64      `json:"delivered_stream_seq"`
	AckFloorConsumer    int64      `json:"ack_floor_consumer_seq"`
	AckFloorStream      int64      `json:"ack_floor_stream_seq"`
	LeaderSince         *time.Time `json:"leader_since,omitempty"`
	Peers               []Peer     `json:"peers,omitempty"`
}

// merge builds the snapshot of one collection within sb: the servers
// always, then the slow clients, streams, consumers, the clients each push
// consumer names, and the connections, each while it fits (sb notes what
// did not). It stops matching connections when ctx ends.
func merge(ctx context.Context, t queues.Target, rs []*podResult, at time.Time, lim queues.Limits, sb *snapBudget) *queues.Snapshot {
	lim = lim.WithDefaults()
	s := &queues.Snapshot{Broker: Broker, CollectedAt: at, Destinations: []queues.Destination{}, Readers: []queues.Reader{},
		Nodes: make([]queues.Node, 0, len(rs))}
	cd := ClusterDetails{Accounts: []Account{}}

	// The servers' names, and which pod each is.
	byServer := map[string]*podResult{}
	versions := map[string]bool{}
	for _, r := range rs {
		if r.varz != nil {
			name := clean(r.varz.ServerName, maxName)
			if name != "" {
				byServer[name] = r
			}
			if v := clean(r.varz.Version, 64); v != "" {
				versions[v] = true
			}
		}
	}

	meta, metaFrom := metaLeader(rs)
	cd.MetaLeader = meta
	if metaFrom != nil {
		cd.MetaFromLeader = true
		cd.MetaClusterSize = metaFrom.jsz.Meta.ClusterSize
		cd.MetaPeers = peers(metaFrom.jsz.Meta.Replicas.Items)
	}

	healthyAll := true
	for _, r := range rs {
		n, nd := node(r)
		if n.Name != "" && n.Name == meta {
			nd.MetaLeader = true
		}
		if n.Up {
			s.Cluster.ServersUp++
			if s.Cluster.Name == "" {
				s.Cluster.Name = clean(r.varz.Cluster.Name, maxName)
			}
			if nd.JetStream {
				cd.JetStream = true
			}
			if cd.Domain == "" && r.varz.JetStream.Config != nil {
				cd.Domain = clean(r.varz.JetStream.Config.Domain, maxName)
			}
			if cd.SystemAccount == "" && r.accounts != nil {
				cd.SystemAccount = clean(r.accounts.SystemAccount, maxName)
			}
		}
		if !n.Healthy {
			healthyAll = false
		}
		n.Details = raw(nd)
		sb.take(n) // counted, and kept whatever it weighs
		s.Nodes = append(s.Nodes, n)
	}
	if s.Cluster.Name == "" && len(byServer) == 1 {
		for name := range byServer {
			s.Cluster.Name = name
		}
	}
	vs := make([]string, 0, len(versions))
	for v := range versions {
		vs = append(vs, v)
	}
	sort.Strings(vs)
	s.Cluster.Version = strings.Join(vs, ", ")
	s.Cluster.ServersExpected = t.Expected
	if s.Cluster.ServersExpected <= 0 {
		s.Cluster.ServersExpected = len(rs)
	}
	switch {
	case s.Cluster.ServersUp == 0:
		s.Health = queues.HealthDown
	case s.Cluster.ServersUp < s.Cluster.ServersExpected || !healthyAll:
		s.Health = queues.HealthDegraded
	default:
		s.Health = queues.HealthHealthy
	}

	s.SlowClients = slowClients(rs, sb)
	push := mergeStreams(s, rs, sb)
	cd.Streams = len(s.Destinations)
	cd.Consumers = len(s.Readers)
	cd.Accounts = accounts(rs, cd.SystemAccount, s.Destinations, lim.Accounts)
	cd.ClientsTruncated = mergeClients(ctx, s, rs, push, lim.Connections, sb)
	s.Cluster.Details = raw(cd)
	return s
}

// slowClients are the connections each server closed as a slow consumer
// (reason "Slow Consumer (Pending Bytes)" or "(Write Deadline)"), at most
// queues.MaxSlowClients per server, while they fit in sb.
func slowClients(rs []*podResult, sb *snapBudget) []queues.ClosedClient {
	var out []queues.ClosedClient
	total := 0
	for _, r := range rs {
		for _, c := range r.closed {
			if strings.HasPrefix(clean(c.Reason, 64), "Slow Consumer") {
				total++
			}
		}
	}
	for _, r := range rs {
		n := 0
		for _, c := range r.closed {
			reason := clean(c.Reason, 64)
			if !strings.HasPrefix(reason, "Slow Consumer") || n == queues.MaxSlowClients {
				continue
			}
			n++
			cc := queues.ClosedClient{Node: r.pod, CID: c.CID, Kind: clean(c.Kind, 32), Name: clean(c.Name, maxName),
				IP: clean(c.IP, 64), Port: c.Port, Lang: clean(c.Lang, 32), Version: clean(c.Version, 64), Start: utc(c.Start),
				Stop: utc(c.Stop), Reason: reason, PendingBytes: c.PendingBytes, InMsgs: c.InMsgs, OutMsgs: c.OutMsgs, Subs: c.Subs}
			if !sb.take(cc) {
				sb.cut(len(out), total, "slow clients")
				return out
			}
			out = append(out, cc)
		}
	}
	return out
}

// node turns one pod's answers into a Node.
func node(r *podResult) (queues.Node, NodeDetails) {
	n := queues.Node{Pod: r.pod}
	nd := NodeDetails{RoutePeers: []string{}}
	if r.down != nil {
		n.Error = "not answering: " + errText(r.down)
		return n, nd
	}
	v := r.varz
	n.Up = true
	n.Name = clean(v.ServerName, maxName)
	n.Version = clean(v.Version, 64)
	n.StartedAt = utc(&v.Start)
	n.CPU = v.CPU
	n.MemoryBytes = v.Mem
	n.Connections = v.Connections
	n.InMsgs, n.OutMsgs, n.InBytes, n.OutBytes = v.InMsgs, v.OutMsgs, v.InBytes, v.OutBytes
	n.SlowConsumers = v.SlowConsumers
	nd.ServerID = clean(v.ServerID, 64)
	nd.Cluster = clean(v.Cluster.Name, maxName)
	nd.Cores = v.Cores
	nd.TotalConnections = v.TotalConnections
	nd.MaxConnections = v.MaxConnections
	nd.Subscriptions = v.Subscriptions
	nd.Routes = int(v.Routes)
	nd.Gateway = clean(v.Gateway.Name, maxName)
	nd.Leafnodes = int(v.Leafnodes)
	nd.SlowConsumers = v.SlowConsumerStats
	if c := v.JetStream.Config; c != nil {
		nd.JetStream = true
		n.StorageMax = c.MaxStorage
		nd.JSMemoryMax = c.MaxMemory
	}
	if st := v.JetStream.Stats; st != nil {
		n.StorageUsed = st.Storage
		nd.JSMemoryUsed = st.Memory
		nd.JSAPITotal, nd.JSAPIErrors = st.API.Total, st.API.Errors
		nd.JSHAAssets = st.HAAssets
	}
	if r.jsz != nil && !r.jsz.Disabled {
		nd.JSStreams, nd.JSConsumers = r.jsz.Streams, r.jsz.Consumers
	}
	if r.routez == nil {
		nd.RoutesUnread = true
		r.unread = append(r.unread, "/routez")
	} else {
		seen := map[string]bool{}
		used := 0
		for _, rt := range r.routez.Routes.Items {
			if p := clean(rt.RemoteName, maxName); p != "" && !seen[p] {
				seen[p] = true
				var ok bool
				if nd.RoutePeers, ok = appendText(nd.RoutePeers, p, len(r.routez.Routes.Items), &used); !ok {
					break
				}
			}
		}
		sort.Strings(nd.RoutePeers)
		nd.Routes = r.routez.NumRoutes
	}
	if r.gatewayz != nil {
		used := 0
		for _, name := range slices.Sorted(maps.Keys(r.gatewayz.Outbound.Items)) {
			nd.GatewaysOutbound, _ = appendText(nd.GatewaysOutbound, clean(name, maxName), len(r.gatewayz.Outbound.Items), &used)
			if r.gatewayz.Outbound.Items[name].Connection != nil {
				nd.GatewaysConnected++
			}
		}
		sort.Strings(nd.GatewaysOutbound)
		for _, in := range r.gatewayz.Inbound.Items {
			for _, g := range in.Items {
				if g.Connection != nil {
					nd.GatewaysInbound++
				}
			}
		}
	}
	if r.leafz != nil {
		nd.Leafnodes = r.leafz.Leafnodes
	}
	switch {
	case r.health == nil:
		n.Error = "health unknown: /healthz was not read"
	case r.health.Status == "ok":
		n.Healthy = true
	default:
		n.Error = clean("not healthy: "+r.health.Status+" "+r.health.Error, 200)
	}
	if len(r.unread) > 0 {
		// It answers, but not everything: the server's row says so.
		unread := "not all read: " + strings.Join(r.unread, ", ")
		if n.Error != "" {
			unread = n.Error + "; " + unread
		}
		n.Error = clean(unread, 200)
	}
	nd.HealthStatus = clean(statusOf(r.health), 32)
	nd.Errors = r.errs
	return n, nd
}

func statusOf(h *healthz) string {
	if h == nil {
		return ""
	}
	return h.Status
}

// metaLeader names the meta leader and the pod whose /jsz is its own: a
// server that says it leads. When several say so (an election under way),
// the one most servers name wins, then the newest answer. When none that
// answered says so, the leader is the name most servers give, and its
// details are unknown.
func metaLeader(rs []*podResult) (string, *podResult) {
	votes := map[string]int{}
	var claims []*podResult
	for _, r := range rs {
		if r.jsz == nil || r.jsz.Meta == nil || r.varz == nil {
			continue
		}
		l := clean(r.jsz.Meta.Leader, maxName)
		if l == "" {
			continue
		}
		votes[l]++
		if l == clean(r.varz.ServerName, maxName) {
			claims = append(claims, r)
		}
	}
	if len(claims) > 0 {
		sort.SliceStable(claims, func(i, j int) bool {
			vi, vj := votes[clean(claims[i].varz.ServerName, maxName)], votes[clean(claims[j].varz.ServerName, maxName)]
			if vi != vj {
				return vi > vj
			}
			return claims[i].jsz.Now.After(claims[j].jsz.Now)
		})
		return clean(claims[0].varz.ServerName, maxName), claims[0]
	}
	best, n := "", 0
	for l, c := range votes {
		if c > n || c == n && l < best {
			best, n = l, c
		}
	}
	return best, nil
}

// view is one server's entry of a stream or consumer.
type view[T any] struct {
	r      *podResult
	server string
	leader string
	v      T
}

// pick takes the entry of the server that leads it (it says so itself).
// Several such entries (a leader change during the collection): the leader
// most servers name, then the newest answer. None: the leader did not
// answer, so the newest entry stands in, marked not from the leader.
func pick[T any](views []view[T]) (view[T], bool) {
	votes := map[string]int{}
	for _, v := range views {
		votes[v.leader]++
	}
	var best *view[T]
	fromLeader := false
	for i := range views {
		v := &views[i]
		own := v.leader != "" && v.leader == v.server
		switch {
		case best == nil:
			best, fromLeader = v, own
		case own && !fromLeader:
			best, fromLeader = v, true
		case own == fromLeader:
			if votes[v.leader] > votes[best.leader] ||
				votes[v.leader] == votes[best.leader] && v.r.jsz.Now.After(best.r.jsz.Now) {
				best = v
			}
		}
	}
	return *best, fromLeader
}

type streamKey struct{ account, stream string }
type consumerKey struct{ account, stream, consumer string }

// deliverKey is where a push consumer delivers: its account, deliver
// subject and deliver group ("" for none).
type deliverKey struct{ account, subject, group string }

// mergeStreams takes each stream and each consumer from its leader, while
// they fit in sb, and returns the push consumers kept by where they
// deliver (indexes into s.Readers).
func mergeStreams(s *queues.Snapshot, rs []*podResult, sb *snapBudget) map[deliverKey][]int {
	streams := map[streamKey][]view[streamInf]{}
	consumers := map[consumerKey][]view[consumerInf]{}
	var skeys []streamKey
	var ckeys []consumerKey
	for _, r := range rs {
		if r.jsz == nil || r.varz == nil || r.jsz.Disabled {
			continue
		}
		server := clean(r.varz.ServerName, maxName)
		for _, a := range r.jsz.Accounts {
			acc := clean(a.Name, maxName)
			for _, st := range a.Streams {
				k := streamKey{acc, clean(st.Name, maxName)}
				if k.stream == "" {
					continue
				}
				leader := server // a server that is not clustered leads its streams
				if st.Cluster != nil && st.Cluster.Leader != "" {
					leader = clean(st.Cluster.Leader, maxName)
				}
				if _, ok := streams[k]; !ok {
					skeys = append(skeys, k)
				}
				streams[k] = append(streams[k], view[streamInf]{r: r, server: server, leader: leader, v: st})
				for _, c := range st.Consumers {
					ck := consumerKey{acc, k.stream, clean(c.Name, maxName)}
					if ck.consumer == "" {
						continue
					}
					cl := server
					if c.Cluster != nil && c.Cluster.Leader != "" {
						cl = clean(c.Cluster.Leader, maxName)
					}
					if _, ok := consumers[ck]; !ok {
						ckeys = append(ckeys, ck)
					}
					consumers[ck] = append(consumers[ck], view[consumerInf]{r: r, server: server, leader: cl, v: c})
				}
			}
		}
	}
	sort.Slice(skeys, func(i, j int) bool {
		return skeys[i].account < skeys[j].account || skeys[i].account == skeys[j].account && skeys[i].stream < skeys[j].stream
	})
	sort.Slice(ckeys, func(i, j int) bool {
		a, b := ckeys[i], ckeys[j]
		if a.account != b.account {
			return a.account < b.account
		}
		if a.stream != b.stream {
			return a.stream < b.stream
		}
		return a.consumer < b.consumer
	})
	perStream := map[streamKey]int{}
	for _, k := range ckeys {
		perStream[streamKey{k.account, k.stream}]++
	}
	// Each is built and measured on its own, so that what is left out is
	// never built whole.
	for i, k := range skeys {
		v, fromLeader := pick(streams[k])
		d := destination(k, v, fromLeader)
		if d.Readers < perStream[k] {
			d.Readers = perStream[k]
		}
		if !sb.take(d) {
			sb.cut(i, len(skeys), "streams")
			break
		}
		s.Destinations = append(s.Destinations, d)
	}
	push := map[deliverKey][]int{}
	for i, k := range ckeys {
		v, fromLeader := pick(consumers[k])
		r, rd := reader(k, v, fromLeader)
		if !sb.take(r) {
			sb.cut(i, len(ckeys), "consumers")
			break
		}
		if rd.DeliverSubject != "" {
			dk := deliverKey{k.account, rd.DeliverSubject, rd.DeliverGroup}
			push[dk] = append(push[dk], len(s.Readers))
		}
		s.Readers = append(s.Readers, r)
	}
	return push
}

func destination(k streamKey, v view[streamInf], fromLeader bool) queues.Destination {
	st := v.v
	d := queues.Destination{Account: k.account, Name: k.stream, Kind: "stream", Leader: v.leader, FromLeader: fromLeader,
		Messages: st.State.Messages, Bytes: st.State.Bytes, FirstSeq: st.State.FirstSeq, LastSeq: st.State.LastSeq,
		Readers: st.State.ConsumerCount, Replicas: 1}
	dd := DestinationDetails{Subjects: []string{}, Created: utc(st.Created), FirstTS: utc(st.State.FirstTS), LastTS: utc(st.State.LastTS),
		NumSubjects: st.State.NumSubjects, NumDeleted: st.State.NumDeleted}
	if c := st.Config; c != nil {
		if c.NumReplicas > 0 {
			d.Replicas = c.NumReplicas
		}
		if c.MaxMsgs > 0 {
			d.MaxMessages = c.MaxMsgs
		}
		if c.MaxBytes > 0 {
			d.MaxBytes = c.MaxBytes
		}
		if c.MaxAge > 0 {
			d.MaxAge = time.Duration(c.MaxAge)
		}
		dd.SubjectsTotal = c.Subjects.Total
		used := 0
		for _, sub := range c.Subjects.Items {
			if sub = clean(sub, maxSubject); sub != "" {
				var ok bool
				if dd.Subjects, ok = appendText(dd.Subjects, sub, maxStreamSubjects, &used); !ok {
					break
				}
			}
		}
		dd.Retention, dd.Discard, dd.Storage = clean(c.Retention, 32), clean(c.Discard, 32), clean(c.Storage, 32)
		dd.MaxMsgsPerSubject, dd.MaxConsumers = positive(c.MaxMsgsPerSubject), positive(c.MaxConsumers)
		dd.MaxMsgSize = positive(c.MaxMsgSize)
		dd.DuplicateWindow = dur(c.DuplicateWindow)
		dd.Sealed = c.Sealed
		if c.Mirror != nil {
			dd.Mirror = clean(c.Mirror.Name, maxName)
		}
		used = 0
		for _, src := range c.Sources.Items {
			var ok bool
			if dd.Sources, ok = appendText(dd.Sources, clean(src.Name, maxName), maxStreamSubjects, &used); !ok {
				break
			}
		}
		d.Kind, dd.Bucket = kind(k.stream, c.Subjects.Items)
	}
	if cl := st.Cluster; cl != nil {
		dd.Cluster = clean(cl.Name, maxName)
		dd.LeaderSince = utc(cl.LeaderSince)
		if fromLeader {
			dd.Peers = peers(cl.Replicas.Items)
		}
	}
	d.Details = raw(dd)
	return d
}

func positive(v int64) int64 {
	if v > 0 {
		return v
	}
	return 0
}

// kind tells a KV bucket (stream KV_<bucket> on $KV.<bucket>.>) and an
// object store (stream OBJ_<store> on $O.<store>.…) from a plain stream.
func kind(name string, subjects []string) (string, string) {
	has := func(prefix string) bool {
		for _, s := range subjects {
			if strings.HasPrefix(s, prefix) {
				return true
			}
		}
		return false
	}
	if b, ok := strings.CutPrefix(name, "KV_"); ok && b != "" && has("$KV."+b+".") {
		return "kv", b
	}
	if b, ok := strings.CutPrefix(name, "OBJ_"); ok && b != "" && has("$O."+b+".") {
		return "object_store", b
	}
	return "stream", ""
}

func reader(k consumerKey, v view[consumerInf], fromLeader bool) (queues.Reader, ReaderDetails) {
	c := v.v
	r := queues.Reader{Account: k.account, Destination: k.stream, Name: k.consumer, Leader: v.leader, FromLeader: fromLeader,
		Backlog: c.NumPending, InFlight: c.NumAckPending, Redelivered: c.NumRedelivered, Waiting: c.NumWaiting,
		Delivered: c.Delivered.ConsumerSeq, LastDelivery: utc(c.Delivered.LastActive), LastAck: utc(c.AckFloor.LastActive)}
	rd := ReaderDetails{Type: "pull", Created: utc(c.Created), DeliveredStream: c.Delivered.StreamSeq,
		AckFloorConsumer: c.AckFloor.ConsumerSeq, AckFloorStream: c.AckFloor.StreamSeq, PushBound: c.PushBound}
	if cfg := c.Config; cfg != nil {
		r.MaxInFlight = positive(cfg.MaxAckPending)
		rd.Durable = cfg.DurableName != ""
		if cfg.DeliverSubject != "" {
			rd.Type = "push"
		}
		rd.AckPolicy, rd.DeliverPolicy, rd.ReplayPolicy = clean(cfg.AckPolicy, 32), clean(cfg.DeliverPolicy, 32), clean(cfg.ReplayPolicy, 32)
		rd.AckWait = dur(cfg.AckWait)
		rd.MaxDeliver, rd.MaxWaiting = positive(cfg.MaxDeliver), positive(cfg.MaxWaiting)
		used := 0
		if cfg.FilterSubject != "" {
			rd.FilterSubjects, _ = appendText(rd.FilterSubjects, clean(cfg.FilterSubject, maxSubject), maxStreamSubjects, &used)
		}
		for _, f := range cfg.FilterSubjects.Items {
			var ok bool
			if rd.FilterSubjects, ok = appendText(rd.FilterSubjects, clean(f, maxSubject), maxStreamSubjects, &used); !ok {
				break
			}
		}
		total := cfg.FilterSubjects.Total
		if cfg.FilterSubject != "" {
			total++
		}
		if total > len(rd.FilterSubjects) {
			rd.FilterSubjectsTotal = total
		}
		rd.DeliverSubject, rd.DeliverGroup = clean(cfg.DeliverSubject, maxSubject), clean(cfg.DeliverGroup, maxName)
		rd.InactiveThreshold = dur(cfg.InactiveThreshold)
		rd.Replicas = cfg.NumReplicas
	}
	if cl := c.Cluster; cl != nil {
		rd.LeaderSince = utc(cl.LeaderSince)
		if fromLeader {
			rd.Peers = peers(cl.Replicas.Items)
		}
	}
	r.Details = raw(rd)
	return r, rd
}

// accounts sums /accstatz over the servers, for the accounts /accountz
// lists: at most limit of them, the first by name.
func accounts(rs []*podResult, system string, ds []queues.Destination, limit int) []Account {
	names := map[string]bool{}
	for _, r := range rs {
		if r.accounts != nil {
			for _, n := range r.accounts.Accounts.Items {
				names[clean(n, maxName)] = true
			}
		}
		if r.accstatz != nil {
			for _, st := range r.accstatz.Accounts.Items {
				names[clean(st.Account, maxName)] = true
			}
		}
	}
	for _, d := range ds {
		names[d.Account] = true
	}
	delete(names, "")
	keep := slices.Sorted(maps.Keys(names))
	if len(keep) > limit {
		keep = keep[:limit]
	}
	by := make(map[string]*Account, len(keep))
	for _, n := range keep {
		by[n] = &Account{Name: n, System: n == system}
	}
	get := func(name string) *Account { return by[clean(name, maxName)] }
	for _, r := range rs {
		if r.accstatz == nil {
			continue
		}
		for _, st := range r.accstatz.Accounts.Items {
			a := get(st.Account)
			if a == nil {
				continue
			}
			a.Connections += st.Conns
			a.Leafnodes += st.Leafnodes
			a.Subscriptions += st.Subscriptions
			a.SlowConsumers += st.SlowConsumers
			a.SentMsgs += st.Sent.Msgs
			a.SentBytes += st.Sent.Bytes
			a.ReceivedMsgs += st.Received.Msgs
			a.ReceivedBytes += st.Received.Bytes
		}
	}
	for _, d := range ds {
		if a := get(d.Account); a != nil {
			a.Streams++
		}
	}
	out := make([]Account, 0, len(by))
	for _, a := range by {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// mergeClients collects the connections of every server, at most limit
// and while they fit in sb, names the clients of each push consumer (the
// subscribers of its deliver subject, in its deliver group if it has one)
// and reports whether connections were left out.
//
// It is linear in the subscriptions (finding 11): push holds the readers
// of each deliver subject; a reader that names maxReaderClients clients
// leaves it, each connection is matched at most once per subject, and no
// more than maxClientRefs clients are named in all. It stops when ctx
// ends: the connections not matched yet are left out.
func mergeClients(ctx context.Context, s *queues.Snapshot, rs []*podResult, push map[deliverKey][]int, limit int, sb *snapBudget) bool {
	total := 0
	for _, r := range rs {
		s.ClientsTotal += r.connsTotal
		total += len(r.conns)
	}
	// matched: the connection that was last matched against each subject
	// (its number in the loop, from 1).
	matched := map[deliverKey]int{}
	refs, refsOver, keepOver := 0, false, false
	truncated, seq := false, 0
	name := func(k deliverKey, ref queues.ClientRef) {
		open := push[k]
		if len(open) == 0 || matched[k] == seq {
			return
		}
		matched[k] = seq
		j := 0
		for n, i := range open {
			if refs >= maxClientRefs || !sb.take(ref) {
				refsOver = true
				j += copy(open[j:], open[n:])
				break
			}
			refs++
			s.Readers[i].Clients = append(s.Readers[i].Clients, ref)
			if len(s.Readers[i].Clients) < maxReaderClients {
				open[j] = i
				j++
			}
		}
		push[k] = open[:j]
	}
	for _, r := range rs {
		for _, c := range r.conns {
			seq++
			if seq%256 == 0 && ctx.Err() != nil {
				s.NoteCut(queues.CutConnections, fmt.Sprintf("connections: the collection's time ran out; %s of %s matched", thousands(seq-1), thousands(total)))
				return true
			}
			cl := queues.Client{Node: r.pod, Account: c.account, CID: c.CID, Kind: clean(c.Kind, 32), Name: clean(c.Name, maxName),
				IP: clean(c.IP, 64), Port: c.Port, Lang: clean(c.Lang, 32), Version: clean(c.Version, 64), Start: utc(c.Start),
				LastActivity: utc(c.LastActivity), RTT: clean(c.RTT, 32), PendingBytes: c.PendingBytes, InMsgs: c.InMsgs,
				OutMsgs: c.OutMsgs, InBytes: c.InBytes, OutBytes: c.OutBytes, Subs: c.Subs}
			ref := queues.ClientRef{Node: r.pod, CID: c.CID, Name: cl.Name, IP: cl.IP}
			for _, sub := range c.SubsDetail.Items[:min(len(c.SubsDetail.Items), maxConnSubs)] {
				subj, q := clean(sub.Subject, maxSubject), clean(sub.Queue, maxName)
				if !refsOver {
					// Readers without a deliver group take any subscriber;
					// those with one, only its members.
					name(deliverKey{c.account, subj, ""}, ref)
					if q != "" {
						name(deliverKey{c.account, subj, q}, ref)
					}
				}
				if len(cl.Subjects) < queues.MaxClientSubjects {
					cl.Subjects = append(cl.Subjects, queues.Subscription{Subject: subj, Queue: q})
				}
			}
			if len(s.Clients) >= limit || keepOver {
				truncated = true
				continue
			}
			if !sb.take(cl) {
				keepOver = true
				truncated = true
				sb.cut(len(s.Clients), total, "connections")
				continue
			}
			s.Clients = append(s.Clients, cl)
		}
	}
	if refsOver {
		s.NoteCut(queues.CutConnections, fmt.Sprintf("consumer clients: %s named, the rest left out", thousands(refs)))
	}
	return truncated
}
