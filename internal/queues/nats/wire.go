// Package nats is the NATS QueueProvider (SPEC §21.4,
// docs/design/queues-nats.md): it reads each pod's monitoring port through
// the agent and turns the answers into the broker-neutral queues.Snapshot.
//
// The types in this file are the positive list of fields kept from each
// monitoring endpoint (docs/security-model.md › Queues › What is stored).
// encoding/json drops every field they do not name, so a field a NATS
// version adds is never stored. Left out on purpose, among others: from
// /varz the operator JWTs and claims (trusted_operators_jwt,
// trusted_operators_claim), the URLs of cluster, gateway and leaf,
// connect_urls, ws_connect_urls, tags, metadata, store_dir and
// config_digest; from /accountz an account's jwt, decoded_jwt, issuer_key
// and revoked_user; from /connz account, authorized_user, jwt, issuer_key,
// name_tag, tags and tls_peer_certs (only sent with auth=true, which is never
// requested); from /jsz the free-text description and metadata of streams
// and consumers.
//
// Every list is a capped list or map (bounded.go): at most a fixed number
// of its elements is decoded. The streams and consumers of /jsz are decoded
// by decodeJSZ, within the collection's limits.
package nats

import (
	"strings"
	"time"
)

type varz struct {
	ServerID         string    `json:"server_id"`
	ServerName       string    `json:"server_name"`
	Version          string    `json:"version"`
	Start            time.Time `json:"start"`
	Now              time.Time `json:"now"`
	Mem              int64     `json:"mem"`
	CPU              float64   `json:"cpu"`
	Cores            int       `json:"cores"`
	Connections      int64     `json:"connections"`
	TotalConnections int64     `json:"total_connections"`
	MaxConnections   int64     `json:"max_connections"`
	Routes           int64     `json:"routes"`
	Remotes          int64     `json:"remotes"`
	Leafnodes        int64     `json:"leafnodes"`
	InMsgs           int64     `json:"in_msgs"`
	OutMsgs          int64     `json:"out_msgs"`
	InBytes          int64     `json:"in_bytes"`
	OutBytes         int64     `json:"out_bytes"`
	SlowConsumers    int64     `json:"slow_consumers"`
	Subscriptions    int64     `json:"subscriptions"`
	// SlowConsumerStats splits SlowConsumers by connection kind.
	SlowConsumerStats *struct {
		Clients  int64 `json:"clients"`
		Routes   int64 `json:"routes"`
		Gateways int64 `json:"gateways"`
		Leafs    int64 `json:"leafs"`
	} `json:"slow_consumer_stats"`
	// Cluster and Gateway: the names only, never their URLs.
	Cluster struct {
		Name string `json:"name"`
	} `json:"cluster"`
	Gateway struct {
		Name string `json:"name"`
	} `json:"gateway"`
	JetStream struct {
		Config *jsConfig `json:"config"`
		Stats  *struct {
			Memory   int64 `json:"memory"`
			Storage  int64 `json:"storage"`
			Accounts int64 `json:"accounts"`
			HAAssets int64 `json:"ha_assets"`
			API      api   `json:"api"`
		} `json:"stats"`
		Meta *struct {
			Leader      string `json:"leader"`
			ClusterSize int    `json:"cluster_size"`
		} `json:"meta"`
	} `json:"jetstream"`
	SystemAccount string `json:"system_account"`
}

// jsConfig leaves out store_dir.
type jsConfig struct {
	MaxMemory  int64  `json:"max_memory"`
	MaxStorage int64  `json:"max_storage"`
	Domain     string `json:"domain"`
}

type api struct {
	Total  int64 `json:"total"`
	Errors int64 `json:"errors"`
}

type healthz struct {
	Status string `json:"status"`
	Error  string `json:"error"`
}

type routez struct {
	NumRoutes int                     `json:"num_routes"`
	Routes    capped[route, upTo4096] `json:"routes"`
}

type route struct {
	RemoteName  string `json:"remote_name"`
	RTT         string `json:"rtt"`
	PendingSize int64  `json:"pending_size"`
}

// gatewayz keeps the gateway names; a remote counts as connected when NATS
// shows a connection for it.
type gatewayz struct {
	Name     string                                                `json:"name"`
	Outbound cappedMap[gatewayRemote, upTo256]                     `json:"outbound_gateways"`
	Inbound  cappedMap[capped[gatewayRemoteRef, upTo256], upTo256] `json:"inbound_gateways"`
}

type gatewayRemote struct {
	Configured bool      `json:"configured"`
	Connection *struct{} `json:"connection"`
}

type gatewayRemoteRef struct {
	Connection *struct{} `json:"connection"`
}

// leafz keeps the count only.
type leafz struct {
	Leafnodes int `json:"leafnodes"`
}

// accountz keeps the account names only, never an account's JWT.
type accountz struct {
	SystemAccount string                       `json:"system_account"`
	Accounts      capped[string, upToAccounts] `json:"accounts"`
}

type accstatz struct {
	Accounts capped[accStat, upToAccounts] `json:"account_statz"`
}

type accStat struct {
	Account       string `json:"acc"`
	Conns         int64  `json:"conns"`
	Leafnodes     int64  `json:"leafnodes"`
	Subscriptions int64  `json:"num_subscriptions"`
	SlowConsumers int64  `json:"slow_consumers"`
	Sent          msgs   `json:"sent"`
	Received      msgs   `json:"received"`
}

type msgs struct {
	Msgs  int64 `json:"msgs"`
	Bytes int64 `json:"bytes"`
}

// connz: a page holds at most ConnzPage connections, the limit asked.
type connz struct {
	Total       int                       `json:"total"`
	Offset      int                       `json:"offset"`
	Limit       int                       `json:"limit"`
	Connections capped[connInfo, upTo256] `json:"connections"`
}

type connInfo struct {
	CID          uint64     `json:"cid"`
	Kind         string     `json:"kind"`
	IP           string     `json:"ip"`
	Port         int        `json:"port"`
	Start        *time.Time `json:"start"`
	LastActivity *time.Time `json:"last_activity"`
	RTT          string     `json:"rtt"`
	PendingBytes int64      `json:"pending_bytes"`
	InMsgs       int64      `json:"in_msgs"`
	OutMsgs      int64      `json:"out_msgs"`
	InBytes      int64      `json:"in_bytes"`
	OutBytes     int64      `json:"out_bytes"`
	Subs         int64      `json:"subscriptions"`
	Name         string     `json:"name"`
	Lang         string     `json:"lang"`
	Version      string     `json:"version"`
	// SubsDetail: the first 64 subscriptions of the connection.
	SubsDetail capped[subDetail, upTo64] `json:"subscriptions_list_detail"`
}

type subDetail struct {
	Subject string `json:"subject"`
	Queue   string `json:"qgroup"`
}

// closedConnz is /connz?state=closed: recently closed connections with the
// server's reason (read only for slow consumers, SPEC §21.5).
type closedConnz struct {
	Connections capped[closedInfo, upTo64] `json:"connections"`
}

type closedInfo struct {
	CID          uint64     `json:"cid"`
	Kind         string     `json:"kind"`
	IP           string     `json:"ip"`
	Port         int        `json:"port"`
	Start        *time.Time `json:"start"`
	Stop         *time.Time `json:"stop"`
	Reason       string     `json:"reason"`
	PendingBytes int64      `json:"pending_bytes"`
	InMsgs       int64      `json:"in_msgs"`
	OutMsgs      int64      `json:"out_msgs"`
	Subs         int64      `json:"subscriptions"`
	Name         string     `json:"name"`
	Lang         string     `json:"lang"`
	Version      string     `json:"version"`
}

type jsz struct {
	ServerID  string       `json:"server_id"`
	Now       time.Time    `json:"now"`
	Disabled  bool         `json:"disabled"`
	Config    *jsConfig    `json:"config"`
	Memory    int64        `json:"memory"`
	Storage   int64        `json:"storage"`
	API       api          `json:"api"`
	Streams   int64        `json:"streams"`
	Consumers int64        `json:"consumers"`
	Meta      *metaCluster `json:"meta_cluster"`
	// Accounts (account_details) is decoded by decodeJSZ.
	Accounts []jszAccount `json:"-"`
}

type metaCluster struct {
	Name        string                `json:"name"`
	Leader      string                `json:"leader"`
	ClusterSize int                   `json:"cluster_size"`
	Pending     int64                 `json:"pending"`
	Replicas    capped[peer, upTo256] `json:"replicas"`
}

type peer struct {
	Name    string `json:"name"`
	Current bool   `json:"current"`
	Offline bool   `json:"offline"`
	// Active is nanoseconds since the peer was last heard of.
	Active int64 `json:"active"`
	Lag    int64 `json:"lag"`
}

// clusterInfo is a stream's or consumer's (at most 5 replicas).
type clusterInfo struct {
	Name        string              `json:"name"`
	Leader      string              `json:"leader"`
	LeaderSince *time.Time          `json:"leader_since"`
	Replicas    capped[peer, upTo8] `json:"replicas"`
}

type jszAccount struct {
	Name    string
	Streams []streamInf
}

type streamInf struct {
	Name    string        `json:"name"`
	Created *time.Time    `json:"created"`
	Cluster *clusterInfo  `json:"cluster"`
	Config  *streamConfig `json:"config"`
	State   streamState   `json:"state"`
	// Consumers (consumer_detail) is decoded by decodeJSZ.
	Consumers []consumerInf `json:"-"`
}

type streamConfig struct {
	Subjects          capped[string, upTo64] `json:"subjects"`
	Retention         string                 `json:"retention"`
	MaxConsumers      int64                  `json:"max_consumers"`
	MaxMsgs           int64                  `json:"max_msgs"`
	MaxBytes          int64                  `json:"max_bytes"`
	MaxAge            int64                  `json:"max_age"`
	MaxMsgsPerSubject int64                  `json:"max_msgs_per_subject"`
	MaxMsgSize        int64                  `json:"max_msg_size"`
	Discard           string                 `json:"discard"`
	Storage           string                 `json:"storage"`
	NumReplicas       int                    `json:"num_replicas"`
	DuplicateWindow   int64                  `json:"duplicate_window"`
	Sealed            bool                   `json:"sealed"`
	Mirror            *struct {
		Name string `json:"name"`
	} `json:"mirror"`
	Sources capped[source, upTo64] `json:"sources"`
}

type source struct {
	Name string `json:"name"`
}

type streamState struct {
	Messages      int64      `json:"messages"`
	Bytes         int64      `json:"bytes"`
	FirstSeq      int64      `json:"first_seq"`
	FirstTS       *time.Time `json:"first_ts"`
	LastSeq       int64      `json:"last_seq"`
	LastTS        *time.Time `json:"last_ts"`
	NumSubjects   int64      `json:"num_subjects"`
	NumDeleted    int64      `json:"num_deleted"`
	ConsumerCount int        `json:"consumer_count"`
}

type consumerInf struct {
	Name           string          `json:"name"`
	Created        *time.Time      `json:"created"`
	Config         *consumerConfig `json:"config"`
	Delivered      seqInfo         `json:"delivered"`
	AckFloor       seqInfo         `json:"ack_floor"`
	NumAckPending  int64           `json:"num_ack_pending"`
	NumRedelivered int64           `json:"num_redelivered"`
	NumWaiting     int64           `json:"num_waiting"`
	NumPending     int64           `json:"num_pending"`
	Cluster        *clusterInfo    `json:"cluster"`
	PushBound      bool            `json:"push_bound"`
}

type consumerConfig struct {
	DurableName       string                 `json:"durable_name"`
	DeliverPolicy     string                 `json:"deliver_policy"`
	AckPolicy         string                 `json:"ack_policy"`
	AckWait           int64                  `json:"ack_wait"`
	MaxDeliver        int64                  `json:"max_deliver"`
	FilterSubject     string                 `json:"filter_subject"`
	FilterSubjects    capped[string, upTo16] `json:"filter_subjects"`
	ReplayPolicy      string                 `json:"replay_policy"`
	MaxWaiting        int64                  `json:"max_waiting"`
	MaxAckPending     int64                  `json:"max_ack_pending"`
	DeliverSubject    string                 `json:"deliver_subject"`
	DeliverGroup      string                 `json:"deliver_group"`
	InactiveThreshold int64                  `json:"inactive_threshold"`
	NumReplicas       int                    `json:"num_replicas"`
}

type seqInfo struct {
	ConsumerSeq int64      `json:"consumer_seq"`
	StreamSeq   int64      `json:"stream_seq"`
	LastActive  *time.Time `json:"last_active"`
}

// cut cuts the strings of /varz, which every pod answers and which is held
// until the collection ends, to what is stored of them.
func (v *varz) cut() {
	c := func(s *string, n int) { *s = strings.Clone(clean(*s, n)) }
	c(&v.ServerID, 64)
	c(&v.ServerName, maxName)
	c(&v.Version, 64)
	c(&v.Cluster.Name, maxName)
	c(&v.Gateway.Name, maxName)
	c(&v.SystemAccount, maxName)
	if v.JetStream.Config != nil {
		c(&v.JetStream.Config.Domain, maxName)
	}
	if v.JetStream.Meta != nil {
		c(&v.JetStream.Meta.Leader, maxName)
	}
}
