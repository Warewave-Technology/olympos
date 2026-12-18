package queues

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// The broker-neutral model of Queues (SPEC §21.1, docs/design/queues-nats.md
// › Broker-neutral model). A QueueProvider reads one broker cluster and
// returns a Snapshot in these terms; NATS is the first provider
// (internal/queues/nats). Screens, storage and diagnoses use the neutral
// fields; what only one broker has goes in a Details part, which the
// provider fills with JSON of its own.
//
// The terms:
//   - Cluster: one broker cluster (a NATS cluster: one annotated workload).
//   - Node: one server of it (a NATS server: one pod).
//   - Destination: where messages are kept (a NATS stream, KV bucket or
//     object store; a Kafka topic; a RabbitMQ queue).
//   - Reader: what reads a destination (a NATS consumer; a Kafka consumer
//     group; a RabbitMQ consumer).
//   - Client: a connection to a node.

// Health of a cluster after one collection.
type Health string

const (
	// HealthHealthy: every expected server answered and says it is healthy.
	HealthHealthy Health = "healthy"
	// HealthDegraded: at least one server answered, but not all of the
	// expected ones, or one says it is not healthy.
	HealthDegraded Health = "degraded"
	// HealthDown: no server answered.
	HealthDown Health = "down"
)

// Target is what the collector asks a provider to read: one annotated
// workload and the pods the agent reported for it.
type Target struct {
	// QueueClusterID is queue_clusters.id, ClusterID the Kubernetes cluster.
	QueueClusterID uuid.UUID
	ClusterID      uuid.UUID
	// QueueID is the agent's id of the workload (OpenQueueMonitor).
	QueueID string
	// Name is the display name; Pods the pods to read, in order.
	Name string
	Pods []string
	// Expected is the number of servers the cluster should have (the
	// workload's spec.replicas).
	Expected int
}

// Response is one answer of a monitoring endpoint.
type Response struct {
	Status int
	// JSON is true when the body is JSON (else NATS's plain error text).
	JSON bool
	Body []byte
}

// PodMonitor reads one pod's monitoring port. It is not safe for
// concurrent use: the reads of one pod go one after another.
type PodMonitor interface {
	// Get reads one path with its query, for example
	// "/connz?acc=APP&limit=256". The agent refuses anything outside its
	// allowlist (docs/security-model.md › Queues).
	Get(ctx context.Context, pathQuery string) (Response, error)
	Close()
}

// Monitor opens readers of the pods of one target. Pod blocks while the
// cluster's tunnels are all in use (at most 2 per cluster).
type Monitor interface {
	Pod(ctx context.Context, pod string) (PodMonitor, error)
}

// QueueProvider reads one broker cluster.
type QueueProvider interface {
	// Broker is the broker's name, as queue_clusters.broker stores it.
	Broker() string
	// Collect reads the target through m. It returns a snapshot even when
	// some pods did not answer (Health says so, and Node.Error says why);
	// an error means nothing usable was read.
	Collect(ctx context.Context, t Target, m Monitor) (*Snapshot, error)
}

// ErrNoPods: the target has no pod to read (a workload scaled to zero).
var ErrNoPods = errors.New("the workload has no pods")

// ErrMonitorRefused is wrapped by a PodMonitor's error when the agent
// refused the request itself (X-Olympos-Queue-Monitor: refused).
var ErrMonitorRefused = errors.New("refused by the agent")

// ErrMonitorFailed is wrapped when the agent could not read the pod
// (X-Olympos-Queue-Monitor: failed: a timeout, an answer over 8 MiB, the
// connection), or the tunnel did not open.
var ErrMonitorFailed = errors.New("the agent could not read the pod")

// Snapshot is what one collection read.
type Snapshot struct {
	Broker      string    `json:"broker"`
	CollectedAt time.Time `json:"collected_at"`
	Health      Health    `json:"health"`
	Cluster     Cluster   `json:"cluster"`
	Nodes       []Node    `json:"nodes"`
	// Destinations and Readers are each taken from the node that leads
	// them, when it answered.
	Destinations []Destination `json:"destinations"`
	Readers      []Reader      `json:"readers"`
	// Clients are kept as the latest snapshot only, never as history.
	Clients []Client `json:"-"`
	// ClientsTotal is how many connections the nodes reported; Clients
	// holds at most Limits.Connections of them.
	ClientsTotal int `json:"clients_total"`
	// SlowClients are connections the nodes closed as slow consumers, the
	// newest of each node's recently closed connections (read only from a
	// node that counts slow consumers).
	SlowClients []ClosedClient `json:"slow_clients,omitempty"`
	// Truncated says what this collection left out to stay within its
	// Limits, one line each ("streams: more than 5,000; 5,000 kept").
	// Empty when nothing was left out.
	Truncated []string `json:"truncated,omitempty"`
	// Cuts says what the lines of Truncated may have left out, for the
	// diagnosis only (not stored): the findings of a missing stream or
	// consumer are kept only when a cut could have left it out.
	Cuts []Cut `json:"-"`
	// Held is what the snapshot holds against MaxServerHeldBytes until
	// the collector has stored it and releases it (nil: nothing).
	Held *Held `json:"-"`
}

// ClosedClient is a connection a node closed, with the node's reason.
type ClosedClient struct {
	Node         string     `json:"node"`
	CID          uint64     `json:"cid"`
	Kind         string     `json:"kind,omitempty"`
	Name         string     `json:"name,omitempty"`
	IP           string     `json:"ip"`
	Port         int        `json:"port"`
	Lang         string     `json:"lang,omitempty"`
	Version      string     `json:"version,omitempty"`
	Start        *time.Time `json:"start,omitempty"`
	Stop         *time.Time `json:"stop,omitempty"`
	Reason       string     `json:"reason"`
	PendingBytes int64      `json:"pending_bytes"`
	InMsgs       int64      `json:"in_msgs"`
	OutMsgs      int64      `json:"out_msgs"`
	Subs         int64      `json:"subs"`
}

// Cluster is the cluster as a whole.
type Cluster struct {
	Name string `json:"name"`
	// Version is the servers' version, or the versions joined by ", "
	// when they differ.
	Version         string          `json:"version"`
	ServersExpected int             `json:"servers_expected"`
	ServersUp       int             `json:"servers_up"`
	Details         json.RawMessage `json:"details,omitempty"`
}

// Node is one server. Its numbers are zero when Up is false.
type Node struct {
	// Pod is the Kubernetes pod; Name the broker's own name for the server.
	Pod  string `json:"pod"`
	Name string `json:"name,omitempty"`
	// Up: the server answered. Healthy: it says it is healthy (NATS
	// /healthz). Error says why it is not up or not healthy.
	Up      bool   `json:"up"`
	Healthy bool   `json:"healthy"`
	Error   string `json:"error,omitempty"`
	Version string `json:"version,omitempty"`
	// StartedAt is when the server process started.
	StartedAt *time.Time `json:"started_at,omitempty"`
	// CPU is percent of one core; MemoryBytes the resident memory.
	CPU         float64 `json:"cpu"`
	MemoryBytes int64   `json:"memory_bytes"`
	Connections int64   `json:"connections"`
	// Counters since the server started.
	InMsgs        int64 `json:"in_msgs"`
	OutMsgs       int64 `json:"out_msgs"`
	InBytes       int64 `json:"in_bytes"`
	OutBytes      int64 `json:"out_bytes"`
	SlowConsumers int64 `json:"slow_consumers"`
	// Storage the broker uses for persistence, and its limit (0: none).
	StorageUsed int64           `json:"storage_used"`
	StorageMax  int64           `json:"storage_max"`
	Details     json.RawMessage `json:"details,omitempty"`
}

// Destination is a stream, topic or queue.
type Destination struct {
	// Account is the NATS account (a RabbitMQ vhost; empty for Kafka).
	Account string `json:"account"`
	Name    string `json:"name"`
	// Kind is broker-defined: NATS uses stream, kv and object_store.
	Kind     string `json:"kind"`
	Messages int64  `json:"messages"`
	Bytes    int64  `json:"bytes"`
	FirstSeq int64  `json:"first_seq"`
	LastSeq  int64  `json:"last_seq"`
	// Leader is the node that leads it; Replicas how many copies it has.
	Leader   string `json:"leader,omitempty"`
	Replicas int    `json:"replicas"`
	// Limits; 0 means none.
	MaxMessages int64         `json:"max_messages"`
	MaxBytes    int64         `json:"max_bytes"`
	MaxAge      time.Duration `json:"max_age"`
	Readers     int           `json:"readers"`
	// FromLeader is false when the leader did not answer and the numbers
	// come from a follower (they may be behind).
	FromLeader bool            `json:"from_leader"`
	Details    json.RawMessage `json:"details,omitempty"`
}

// Reader is a consumer of a destination.
type Reader struct {
	Account     string `json:"account"`
	Destination string `json:"destination"`
	Name        string `json:"name"`
	// Backlog: messages not yet delivered. InFlight: delivered and not
	// acknowledged; MaxInFlight its limit (0: none).
	Backlog     int64 `json:"backlog"`
	InFlight    int64 `json:"in_flight"`
	MaxInFlight int64 `json:"max_in_flight"`
	Redelivered int64 `json:"redelivered"`
	// Delivered counts deliveries, redeliveries included.
	Delivered int64 `json:"delivered"`
	// Waiting is the number of waiting pull requests (pull readers).
	Waiting      int64      `json:"waiting"`
	LastDelivery *time.Time `json:"last_delivery,omitempty"`
	LastAck      *time.Time `json:"last_ack,omitempty"`
	Leader       string     `json:"leader,omitempty"`
	FromLeader   bool       `json:"from_leader"`
	// Clients names the connections a push reader delivers to, where the
	// broker says so.
	Clients []ClientRef     `json:"clients,omitempty"`
	Details json.RawMessage `json:"details,omitempty"`
}

// ClientRef names a connection on a node.
type ClientRef struct {
	Node string `json:"node"`
	CID  uint64 `json:"cid"`
	Name string `json:"name,omitempty"`
	IP   string `json:"ip,omitempty"`
}

// Client is one connection to a node.
type Client struct {
	// Node is the pod the connection is to.
	Node    string `json:"node"`
	Account string `json:"account"`
	CID     uint64 `json:"cid"`
	Kind    string `json:"kind,omitempty"`
	// Name is the client's own name ("" when it gave none).
	Name         string     `json:"name,omitempty"`
	IP           string     `json:"ip"`
	Port         int        `json:"port"`
	Lang         string     `json:"lang,omitempty"`
	Version      string     `json:"version,omitempty"`
	Start        *time.Time `json:"start,omitempty"`
	LastActivity *time.Time `json:"last_activity,omitempty"`
	RTT          string     `json:"rtt,omitempty"`
	PendingBytes int64      `json:"pending_bytes"`
	InMsgs       int64      `json:"in_msgs"`
	OutMsgs      int64      `json:"out_msgs"`
	InBytes      int64      `json:"in_bytes"`
	OutBytes     int64      `json:"out_bytes"`
	Subs         int64      `json:"subs"`
	// Subjects lists at most MaxClientSubjects of its subscriptions.
	Subjects []Subscription `json:"subjects,omitempty"`
	// Closed, Reason and Stop: only in the read API, for a connection the
	// server closed (ClosedClient); never stored here.
	Closed bool       `json:"-"`
	Reason string     `json:"-"`
	Stop   *time.Time `json:"-"`
}

// Subscription is a subscribed subject, with its queue group if any.
type Subscription struct {
	Subject string `json:"subject"`
	Queue   string `json:"queue,omitempty"`
}

// Bounds on what one collection stores.
const (
	// MaxClientSubjects is the most subscriptions kept per connection.
	MaxClientSubjects = 32
	// MaxSlowClients is the most slow-consumer connections kept per node.
	MaxSlowClients = 64
)

// SubjectSubscription is a subscription that receives a looked-up subject,
// as one node reports it.
type SubjectSubscription struct {
	// Node is the pod that answered; CID the connection on it.
	Node    string
	Subject string
	Queue   string
	CID     uint64
	Msgs    int64
}

// SubjectAnswer is what the nodes said about one subject.
type SubjectAnswer struct {
	// Asked is how many nodes were asked, Answered how many answered.
	Asked, Answered int
	Subscriptions   []SubjectSubscription
}

// SubjectLooker is a QueueProvider that can say which subscriptions
// receive a literal subject ("Who receives a subject?", SPEC §21.7). It
// asks every node, because each knows only its own subscriptions. Nothing
// is published.
type SubjectLooker interface {
	LookupSubject(ctx context.Context, t Target, m Monitor, account, subject string) (*SubjectAnswer, error)
}
