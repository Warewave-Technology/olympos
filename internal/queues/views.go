package queues

import (
	"encoding/json"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/environment"
)

// What the read API answers (docs/openapi.yaml › Queue*). Everything comes
// from what the collector stored; no read API call asks NATS, except the
// subject lookup.

// Attention is one active finding of the diagnoses (docs/design/queues-nats.md
// › Diagnoses, diagnose.go).
type Attention struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	// Alert is the alert the finding raises when it is on ("" for a
	// finding without one).
	Alert    string     `json:"alert,omitempty"`
	Title    string     `json:"title"`
	Detail   string     `json:"detail,omitempty"`
	Account  string     `json:"account,omitempty"`
	Stream   string     `json:"stream,omitempty"`
	Consumer string     `json:"consumer,omitempty"`
	Server   string     `json:"server,omitempty"`
	Since    *time.Time `json:"since,omitempty"`
}

// ClusterRow is one NATS cluster on the overview.
type ClusterRow struct {
	ID           uuid.UUID               `json:"id"`
	Broker       string                  `json:"broker"`
	Name         string                  `json:"name"`
	Versions     []string                `json:"versions"`
	ClusterID    uuid.UUID               `json:"cluster_id"`
	ClusterName  string                  `json:"cluster_name"`
	Namespace    string                  `json:"namespace"`
	WorkloadKind string                  `json:"workload_kind"`
	WorkloadName string                  `json:"workload_name"`
	Environment  environment.Environment `json:"environment"`
	// Health: healthy, degraded, down, or unknown (not collected yet, not
	// read, or the agent is offline).
	Health           string   `json:"health"`
	ServersUp        int      `json:"servers_up"`
	ServersExpected  int      `json:"servers_expected"`
	JetStream        bool     `json:"jetstream"`
	Streams          int      `json:"streams"`
	StreamsR3        int      `json:"streams_r3"`
	StreamsNearLimit int      `json:"streams_near_limit"`
	Consumers        int      `json:"consumers"`
	ConsumersPending int64    `json:"consumers_pending"`
	Connections      int      `json:"connections"`
	Accounts         int      `json:"accounts"`
	JSStorageMaxPct  *float64 `json:"js_storage_max_pct"`
	// JSStorageMaxServer is the server with the highest JetStream store use.
	JSStorageMaxServer string      `json:"js_storage_max_server,omitempty"`
	Attention          []Attention `json:"attention"`
	// OpenAlerts counts the cluster's firing alerts.
	OpenAlerts      int        `json:"open_alerts"`
	SlowConsumers1h int64      `json:"slow_consumers_1h"`
	MsgsInPerS      *float64   `json:"msgs_in_per_s"`
	MsgsOutPerS     *float64   `json:"msgs_out_per_s"`
	BytesInPerS     *float64   `json:"bytes_in_per_s"`
	BytesOutPerS    *float64   `json:"bytes_out_per_s"`
	CollectedAt     *time.Time `json:"collected_at"`
	// CollectionError is why the last collection failed (agent_offline,
	// no_server, error), why the workload is not read (not_read), or that
	// no collection has started for LateAfter (late); empty when the last
	// one worked. CollectionDetail says it in words.
	CollectionError    string     `json:"collection_error"`
	CollectionDetail   string     `json:"collection_detail,omitempty"`
	CollectionFailures int        `json:"collection_failures"`
	LastAttemptAt      *time.Time `json:"last_attempt_at"`
}

// Summary is the overview's KPIs over the listed clusters.
type Summary struct {
	Clusters         int      `json:"clusters"`
	ServersUp        int      `json:"servers_up"`
	ServersExpected  int      `json:"servers_expected"`
	Streams          int      `json:"streams"`
	StreamsNearLimit int      `json:"streams_near_limit"`
	Consumers        int      `json:"consumers"`
	ConsumersPending int64    `json:"consumers_pending"`
	SlowConsumers1h  int64    `json:"slow_consumers_1h"`
	MsgsInPerS       *float64 `json:"msgs_in_per_s"`
	MsgsOutPerS      *float64 `json:"msgs_out_per_s"`
	// ConsumersLagGrowing counts consumers whose lag grows (or that are
	// stuck on acks); OpenAlerts the firing alerts, OpenAlertFirst the
	// title of the newest.
	ConsumersLagGrowing int    `json:"consumers_lag_growing"`
	OpenAlerts          int    `json:"open_alerts"`
	OpenAlertFirst      string `json:"open_alert_first,omitempty"`
}

// Server is one NATS server (one pod).
type Server struct {
	Name               string     `json:"name"`
	Pod                string     `json:"pod"`
	Role               string     `json:"role"` // meta_leader, member, standalone
	Reachable          bool       `json:"reachable"`
	Healthy            bool       `json:"healthy"`
	Error              string     `json:"error,omitempty"`
	Version            string     `json:"version"`
	Started            *time.Time `json:"started"`
	CPUPct             float64    `json:"cpu_pct"`
	MemBytes           int64      `json:"mem_bytes"`
	Connections        int64      `json:"connections"`
	MsgsInPerS         *float64   `json:"msgs_in_per_s"`
	MsgsOutPerS        *float64   `json:"msgs_out_per_s"`
	SlowConsumers      int64      `json:"slow_consumers"`
	SlowConsumers1h    int64      `json:"slow_consumers_1h"`
	JSStoreUsedBytes   int64      `json:"js_store_used_bytes"`
	JSStoreMaxBytes    int64      `json:"js_store_max_bytes"`
	RoutePeers         int        `json:"route_peers"`
	RoutePeersExpected int        `json:"route_peers_expected"`
}

// JetStreamCard is the cluster's JetStream card.
type JetStreamCard struct {
	MetaLeader string `json:"meta_leader"`
	// MetaFromLeader is false when the meta leader did not answer: the
	// peers are then unknown.
	MetaFromLeader   bool   `json:"meta_from_leader"`
	MetaPeers        int    `json:"meta_peers"`
	MetaPeersCurrent int    `json:"meta_peers_current"`
	Streams          int    `json:"streams"`
	Consumers        int    `json:"consumers"`
	APIErrors1h      int64  `json:"api_errors_1h"`
	Domain           string `json:"domain"`
}

// ClusterDetail is one NATS cluster.
type ClusterDetail struct {
	ClusterRow
	Servers        []Server      `json:"servers"`
	JS             JetStreamCard `json:"js"`
	RoutesUp       int           `json:"routes_up"`
	RoutesExpected int           `json:"routes_expected"`
	Gateways       int           `json:"gateways"`
	// SystemAccount is NATS's system account.
	SystemAccount string `json:"system_account,omitempty"`
	// ClientsTruncated: more connections than Olympos keeps (MaxClients).
	ClientsTruncated bool `json:"clients_truncated"`
}

// Stream is a stream, KV bucket or object store.
type Stream struct {
	Account       string   `json:"account"`
	Name          string   `json:"name"`
	Kind          string   `json:"kind"` // stream, kv, object
	Bucket        string   `json:"bucket,omitempty"`
	Subjects      []string `json:"subjects"`
	SubjectsTotal int      `json:"subjects_total"`
	Replicas      int      `json:"replicas"`
	// ReplicasCurrent counts the leader and the peers the leader sees as
	// current; nil when the leader did not answer.
	ReplicasCurrent *int     `json:"replicas_current"`
	Leader          string   `json:"leader"`
	FromLeader      bool     `json:"from_leader"`
	Storage         string   `json:"storage"`
	Retention       string   `json:"retention"`
	Discard         string   `json:"discard"`
	Messages        int64    `json:"messages"`
	Bytes           int64    `json:"bytes"`
	MaxMsgs         int64    `json:"max_msgs"`
	MaxBytes        int64    `json:"max_bytes"`
	MaxAgeSeconds   int64    `json:"max_age_seconds"`
	LimitPct        *float64 `json:"limit_pct"`
	// LimitBy is the limit that LimitPct is about: messages, bytes or age.
	LimitBy  string `json:"limit_by,omitempty"`
	FirstSeq int64  `json:"first_seq"`
	LastSeq  int64  `json:"last_seq"`
	// Dropped1h: messages a stream that discards old ones lost in the last
	// hour (the first sequence's movement); nil for other streams.
	Dropped1h *int64      `json:"dropped_1h"`
	Consumers int         `json:"consumers"`
	Attention []Attention `json:"attention"`
}

// Peer is a replica as its leader sees it.
type Peer struct {
	Name     string `json:"name"`
	Current  bool   `json:"current"`
	Offline  bool   `json:"offline"`
	ActiveMS int64  `json:"active_ms"`
	Lag      int64  `json:"lag"`
}

// StreamDetail is a stream with its configuration and consumers.
type StreamDetail struct {
	Stream
	DedupWindowSeconds int64      `json:"dedup_window_seconds"`
	LeaderSince        *time.Time `json:"leader_since"`
	Created            *time.Time `json:"created"`
	FirstTS            *time.Time `json:"first_ts"`
	LastTS             *time.Time `json:"last_ts"`
	NumSubjects        int64      `json:"num_subjects"`
	NumDeleted         int64      `json:"num_deleted"`
	Sealed             bool       `json:"sealed"`
	Mirror             string     `json:"mirror,omitempty"`
	Sources            []string   `json:"sources"`
	MaxMsgsPerSubject  int64      `json:"max_msgs_per_subject"`
	MaxMsgSize         int64      `json:"max_msg_size"`
	MaxConsumers       int64      `json:"max_consumers"`
	Peers              []Peer     `json:"peers"`
	ConsumerList       []Consumer `json:"consumer_list"`
}

// ConsumerClient is a connection a push consumer delivers to.
type ConsumerClient struct {
	Server string  `json:"server"`
	CID    uint64  `json:"cid"`
	Name   string  `json:"name"`
	IP     string  `json:"ip"`
	Pod    *PodRef `json:"pod"`
}

// Consumer is a JetStream consumer.
type Consumer struct {
	Account        string   `json:"account"`
	Stream         string   `json:"stream"`
	Name           string   `json:"name"`
	Kind           string   `json:"kind"` // pull, push
	Durable        bool     `json:"durable"`
	AckPolicy      string   `json:"ack_policy"`
	AckWaitSeconds int64    `json:"ack_wait_seconds"`
	DeliverPolicy  string   `json:"deliver_policy"`
	MaxAckPending  int64    `json:"max_ack_pending"`
	MaxDeliver     int64    `json:"max_deliver"`
	FilterSubjects []string `json:"filter_subjects"`
	// FilterSubjectsTotal is the consumer's number of filter subjects:
	// more than FilterSubjects when the collector kept only the first 16.
	FilterSubjectsTotal int              `json:"filter_subjects_total"`
	AckPending          int64            `json:"ack_pending"`
	Pending             int64            `json:"pending"`
	Redelivered         int64            `json:"redelivered"`
	Delivered           int64            `json:"delivered"`
	Waiting             *int64           `json:"waiting"`
	BoundClients        *int             `json:"bound_clients"`
	Clients             []ConsumerClient `json:"clients"`
	LastDelivery        *time.Time       `json:"last_delivery"`
	LastAck             *time.Time       `json:"last_ack"`
	Leader              string           `json:"leader"`
	FromLeader          bool             `json:"from_leader"`
	Replicas            int              `json:"replicas"`
	Created             *time.Time       `json:"created"`
	InactiveSeconds     int64            `json:"inactive_threshold_seconds"`
	// State: ok, stuck (on acks), redelivery (storm), lag (growing) or
	// inactive, from the active findings; unknown when its numbers are not
	// from its leader.
	State     string      `json:"state"`
	Attention []Attention `json:"attention"`
}

// PodRef is the pod a client IP belongs to (the agent's pod address index).
type PodRef struct {
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
	WorkloadKind string `json:"workload_kind"`
	WorkloadName string `json:"workload_name"`
}

// Connection is one client connection. No username, JWT or certificate is
// ever read.
type Connection struct {
	Server        string     `json:"server"`
	ServerPod     string     `json:"server_pod"`
	CID           uint64     `json:"cid"`
	Name          string     `json:"name"`
	IP            string     `json:"ip"`
	Pod           *PodRef    `json:"pod"`
	Account       string     `json:"account"`
	Subscriptions int64      `json:"subscriptions"`
	PendingBytes  int64      `json:"pending_bytes"`
	InMsgs        int64      `json:"in_msgs"`
	OutMsgs       int64      `json:"out_msgs"`
	InBytes       int64      `json:"in_bytes"`
	OutBytes      int64      `json:"out_bytes"`
	Lang          string     `json:"lang"`
	Version       string     `json:"version"`
	Start         *time.Time `json:"start"`
	LastActivity  *time.Time `json:"last_activity"`
	RTT           string     `json:"rtt"`
	// State is open, or closed for a connection the server closed as a
	// slow consumer (the slow filter), with its reason and when.
	State    string     `json:"state"`
	Reason   string     `json:"reason,omitempty"`
	ClosedAt *time.Time `json:"closed_at,omitempty"`
}

// Account is one NATS account of a cluster.
type Account struct {
	Name          string `json:"name"`
	System        bool   `json:"system"`
	Connections   int64  `json:"connections"`
	Leafnodes     int64  `json:"leafnodes"`
	Subscriptions int64  `json:"subscriptions"`
	SlowConsumers int64  `json:"slow_consumers"`
	SentMsgs      int64  `json:"sent_msgs"`
	ReceivedMsgs  int64  `json:"received_msgs"`
	Streams       int    `json:"streams"`
	Consumers     int    `json:"consumers"`
	// FileBytes and MemoryBytes sum the account's streams by storage.
	FileBytes   int64 `json:"file_bytes"`
	MemoryBytes int64 `json:"memory_bytes"`
}

// The NATS parts of a snapshot (internal/queues/nats: ClusterDetails,
// NodeDetails, DestinationDetails, ReaderDetails), as far as the read API
// uses them. The package nats imports this one, so its types cannot be
// used here; TestReadAPIOnGoldenSnapshot (api_read_ext_test.go) runs the
// NATS provider on the golden responses to keep the two in step.
type natsCluster struct {
	JetStream        bool          `json:"jetstream"`
	Domain           string        `json:"domain"`
	MetaLeader       string        `json:"meta_leader"`
	MetaClusterSize  int           `json:"meta_cluster_size"`
	MetaPeers        []Peer        `json:"meta_peers"`
	MetaFromLeader   bool          `json:"meta_from_leader"`
	SystemAccount    string        `json:"system_account"`
	Accounts         []natsAccount `json:"accounts"`
	ClientsTruncated bool          `json:"clients_truncated"`
}

type natsAccount struct {
	Name          string `json:"name"`
	System        bool   `json:"system"`
	Connections   int64  `json:"connections"`
	Leafnodes     int64  `json:"leafnodes"`
	Subscriptions int64  `json:"subscriptions"`
	SlowConsumers int64  `json:"slow_consumers"`
	SentMsgs      int64  `json:"sent_msgs"`
	ReceivedMsgs  int64  `json:"received_msgs"`
}

type natsNode struct {
	Cluster           string   `json:"cluster"`
	MetaLeader        bool     `json:"meta_leader"`
	RoutePeers        []string `json:"route_peers"`
	RoutesUnread      bool     `json:"routes_unread"`
	GatewaysConnected int      `json:"gateways_connected"`
	JetStream         bool     `json:"jetstream"`
}

type natsStream struct {
	Subjects          []string   `json:"subjects"`
	SubjectsTotal     int        `json:"subjects_total"`
	Bucket            string     `json:"bucket"`
	Retention         string     `json:"retention"`
	Discard           string     `json:"discard"`
	Storage           string     `json:"storage"`
	MaxMsgsPerSubject int64      `json:"max_msgs_per_subject"`
	MaxMsgSize        int64      `json:"max_msg_size"`
	MaxConsumers      int64      `json:"max_consumers"`
	DuplicateWindow   string     `json:"duplicate_window"`
	Sealed            bool       `json:"sealed"`
	Mirror            string     `json:"mirror"`
	Sources           []string   `json:"sources"`
	Created           *time.Time `json:"created"`
	FirstTS           *time.Time `json:"first_ts"`
	LastTS            *time.Time `json:"last_ts"`
	NumSubjects       int64      `json:"num_subjects"`
	NumDeleted        int64      `json:"num_deleted"`
	LeaderSince       *time.Time `json:"leader_since"`
	Peers             []Peer     `json:"peers"`
}

type natsReader struct {
	Type                string     `json:"type"`
	Durable             bool       `json:"durable"`
	AckPolicy           string     `json:"ack_policy"`
	AckWait             string     `json:"ack_wait"`
	DeliverPolicy       string     `json:"deliver_policy"`
	MaxDeliver          int64      `json:"max_deliver"`
	FilterSubjects      []string   `json:"filter_subjects"`
	FilterSubjectsTotal int        `json:"filter_subjects_total"`
	InactiveThreshold   string     `json:"inactive_threshold"`
	Replicas            int        `json:"replicas"`
	Created             *time.Time `json:"created"`
}

func decode[T any](raw json.RawMessage) T {
	var v T
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &v)
	}
	return v
}

// seconds parses a Go duration ("30s", "2m0s"); 0 when empty or invalid.
func seconds(s string) int64 {
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0
	}
	return int64(d / time.Second)
}

// apiKind is the API's name of a destination kind.
func apiKind(k string) string {
	if k == "object_store" {
		return "object"
	}
	if k == "" {
		return "stream"
	}
	return k
}

// NearLimitPct is where a stream counts as near a limit (the stream_limit
// rule of docs/design/queues-nats.md › Diagnoses).
const NearLimitPct = 90

// limitPct is the highest of messages, bytes and age against the stream's
// limits, and which one it is.
func limitPct(d Destination, firstTS *time.Time, now time.Time) (*float64, string) {
	best, by := -1.0, ""
	try := func(v, max float64, name string) {
		if max > 0 && v >= 0 {
			if p := v / max * 100; p > best {
				best, by = p, name
			}
		}
	}
	try(float64(d.Messages), float64(d.MaxMessages), "messages")
	try(float64(d.Bytes), float64(d.MaxBytes), "bytes")
	if d.MaxAge > 0 && firstTS != nil && d.Messages > 0 {
		try(float64(now.Sub(*firstTS)), float64(d.MaxAge), "age")
	}
	if best < 0 {
		return nil, ""
	}
	best = math.Round(best*10) / 10
	return &best, by
}

func streamView(d Destination, sd natsStream, now time.Time) Stream {
	s := Stream{Account: d.Account, Name: d.Name, Kind: apiKind(d.Kind), Bucket: sd.Bucket, Subjects: sd.Subjects,
		SubjectsTotal: sd.SubjectsTotal, Replicas: d.Replicas, Leader: d.Leader, FromLeader: d.FromLeader, Storage: sd.Storage,
		Retention: sd.Retention, Discard: sd.Discard, Messages: d.Messages, Bytes: d.Bytes, MaxMsgs: d.MaxMessages,
		MaxBytes: d.MaxBytes, MaxAgeSeconds: int64(d.MaxAge / time.Second), FirstSeq: d.FirstSeq, LastSeq: d.LastSeq,
		Consumers: d.Readers, Attention: []Attention{}}
	if s.Subjects == nil {
		s.Subjects = []string{}
	}
	s.LimitPct, s.LimitBy = limitPct(d, sd.FirstTS, now)
	if d.FromLeader {
		n := 1
		for _, p := range sd.Peers {
			if p.Current && !p.Offline {
				n++
			}
		}
		if n > d.Replicas {
			n = d.Replicas
		}
		s.ReplicasCurrent = &n
	}
	return s
}

func consumerView(r Reader, pods func(ip string) *PodRef, serverOf func(pod string) string) Consumer {
	return consumerOfReader(r, decode[natsReader](r.Details), pods, serverOf)
}

// consumerOfReader is consumerView with the reader's details decoded (rd).
func consumerOfReader(r Reader, rd natsReader, pods func(ip string) *PodRef, serverOf func(pod string) string) Consumer {
	c := Consumer{Account: r.Account, Stream: r.Destination, Name: r.Name, Kind: rd.Type, Durable: rd.Durable,
		AckPolicy: rd.AckPolicy, AckWaitSeconds: seconds(rd.AckWait), DeliverPolicy: rd.DeliverPolicy, MaxAckPending: r.MaxInFlight,
		MaxDeliver: rd.MaxDeliver, FilterSubjects: rd.FilterSubjects, FilterSubjectsTotal: max(rd.FilterSubjectsTotal, len(rd.FilterSubjects)), AckPending: r.InFlight, Pending: r.Backlog,
		Redelivered: r.Redelivered, Delivered: r.Delivered, LastDelivery: r.LastDelivery, LastAck: r.LastAck, Leader: r.Leader,
		FromLeader: r.FromLeader, Replicas: rd.Replicas, Created: rd.Created, InactiveSeconds: seconds(rd.InactiveThreshold),
		Clients: []ConsumerClient{}, State: "ok", Attention: []Attention{}}
	if !r.FromLeader {
		c.State = "unknown"
	}
	if c.Kind == "" {
		c.Kind = "pull"
	}
	if c.FilterSubjects == nil {
		c.FilterSubjects = []string{}
	}
	if c.Kind == "push" {
		// The subscribers of the deliver subject (design Changes, item 2).
		n := len(r.Clients)
		c.BoundClients = &n
		for _, cl := range r.Clients {
			c.Clients = append(c.Clients, ConsumerClient{Server: serverOf(cl.Node), CID: cl.CID, Name: cl.Name, IP: cl.IP, Pod: pods(cl.IP)})
		}
	} else {
		// NATS does not say which connections a pull consumer serves: its
		// waiting pull requests instead.
		w := r.Waiting
		c.Waiting = &w
	}
	return c
}

// splitVersions is the snapshot's version text as a list.
func splitVersions(v string) []string {
	out := []string{}
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// attention turns active findings into the API's shape.
func attention(fs []Finding) []Attention {
	out := []Attention{}
	for _, f := range fs {
		if !f.Active {
			continue
		}
		since := f.FirstSeen
		out = append(out, Attention{Rule: f.Rule, Severity: f.Severity, Alert: AlertOfRule(f.Rule), Title: f.Title, Detail: f.Detail,
			Account: f.Account, Stream: f.Stream, Consumer: f.Consumer, Server: f.Server, Since: &since})
	}
	return out
}

// withConsumerFindings sets a consumer's state and attention from the
// cluster's findings.
func withConsumerFindings(c *Consumer, fs []Finding) {
	var mine []Finding
	for _, f := range fs {
		if f.Consumer != "" && f.Account == c.Account && f.Stream == c.Stream && f.Consumer == c.Name {
			mine = append(mine, f)
		}
	}
	c.Attention = attention(mine)
	if st := ConsumerState(mine); st != "ok" || c.State != "unknown" {
		c.State = st
	}
}

// streamFindings are the findings about a stream and its consumers.
func streamFindings(fs []Finding, account, name string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Stream == name && f.Account == account {
			out = append(out, f)
		}
	}
	return out
}
