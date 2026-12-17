package queues

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/environment"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The read API of Queues (SPEC §21.6, milestone Q3): the overview, a
// cluster, its streams, consumers, connections and accounts, and the time
// series. Read (viewer and up); every row is checked against the caller's
// scope by its cluster's labels, and a NATS cluster outside it answers 404
// like one that does not exist.

// loaded is one monitored workload with what the collector stored for it.
type loaded struct {
	ID           uuid.UUID
	Broker       string
	ClusterID    uuid.UUID
	ClusterName  string
	Labels       map[string]string
	Namespace    string
	Kind         string
	Name         string
	DisplayName  string
	QueueID      string
	Replicas     int
	MonitorPort  int
	Pods         []string
	HasSnapshot  bool
	CollectedAt  *time.Time
	Snap         storedSnapshot
	ClientsJSON  []byte
	ClientsTotal int
	HasState     bool
	StateHealth  string
	Failures     int
	ErrorKind    string
	LastError    string
	LastAttempt  *time.Time
	// Findings are the diagnoses' findings (active or not); OpenAlerts
	// the firing alerts, OpenAlertFirst the newest one's title.
	Findings       []Finding
	OpenAlerts     int
	OpenAlertFirst string
	OpenAlertAt    time.Time
	// Sum is what the overview shows of the streams and consumers
	// (summarize).
	Sum        summary
	summarized bool
}

// summary is what the overview shows of a cluster's streams and
// consumers.
type summary struct {
	Streams, StreamsR3, StreamsNearLimit, Consumers int
	ConsumersPending                                int64
	// Names: a stream's or consumer's name contains the overview's text
	// filter.
	Names bool
}

// add counts one stream.
func (m *summary) add(d Destination, firstTS *time.Time, now time.Time) {
	m.Streams++
	if d.Replicas >= 3 {
		m.StreamsR3++
	}
	if p, _ := limitPct(d, firstTS, now); p != nil && *p >= NearLimitPct {
		m.StreamsNearLimit++
	}
}

// summarize computes l.Sum from the snapshot, if load did not.
func (l *loaded) summarize(now time.Time) {
	if l.summarized {
		return
	}
	l.summarized = true
	for _, d := range l.Snap.Destinations {
		l.Sum.add(d, decode[natsStream](d.Details).FirstTS, now)
	}
	for _, r := range l.Snap.Readers {
		l.Sum.Consumers++
		l.Sum.ConsumersPending += r.Backlog
	}
}

// overviewSnapshot is the part of queue_snapshots.data the overview reads:
// of each stream its numbers and first time, of each consumer its name and
// backlog. The rest of the row is skipped, not copied.
type overviewSnapshot struct {
	Cluster      Cluster `json:"cluster"`
	Nodes        []Node  `json:"nodes"`
	Destinations []struct {
		Destination
		Details struct {
			FirstTS *time.Time `json:"first_ts"`
		} `json:"details"`
	} `json:"destinations"`
	Readers []struct {
		Name    string `json:"name"`
		Backlog int64  `json:"backlog"`
	} `json:"readers"`
}

const loadSelect = `SELECT q.id, q.broker, q.cluster_id, c.name, c.labels, q.namespace, q.kind, q.name, q.display_name, q.queue_id,
	q.replicas, q.monitor_port, q.pods, s.collected_at, s.data, s.clients_total,
	st.health, st.failures, st.error_kind, st.last_error, st.last_attempt_at
	FROM queue_clusters q JOIN clusters c ON c.id = q.cluster_id
	LEFT JOIN queue_snapshots s ON s.queue_cluster_id = q.id
	LEFT JOIN queue_collection_state st ON st.queue_cluster_id = q.id
	WHERE q.status = 'present' AND c.status <> 'revoked'`

// load reads the monitored workloads (one when id is set) that the subject
// may read, and of each snapshot what rd says. Each row's snapshot is
// decoded as it is read, so that a load of many clusters (the overview)
// holds one undecoded row at a time.
func (a *API) load(ctx context.Context, sub *authz.Subject, id *uuid.UUID, rd read) ([]*loaded, error) {
	q := loadSelect
	args := []any{}
	if id != nil {
		q += ` AND q.id = $1`
		args = append(args, *id)
	}
	q = strings.Replace(q, "s.data,", rd.column()+",", 1)
	withClients := rd.clients
	if withClients {
		q = strings.Replace(q, "s.clients_total,", "s.clients_total, s.clients,", 1)
	}
	rows, err := a.DB.Query(ctx, q+` ORDER BY q.display_name, c.name, q.namespace, q.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*loaded
	for rows.Next() {
		var l loaded
		var pods []byte
		// The snapshot is decoded from the driver's buffer, not copied
		// out of it first.
		var data pgtype.DriverBytes
		var clientsTotal, failures *int
		var health, errKind, lastErr *string
		dest := []any{&l.ID, &l.Broker, &l.ClusterID, &l.ClusterName, &l.Labels, &l.Namespace, &l.Kind, &l.Name, &l.DisplayName, &l.QueueID,
			&l.Replicas, &l.MonitorPort, &pods, &l.CollectedAt, &data, &clientsTotal}
		if withClients {
			dest = append(dest, &l.ClientsJSON)
		}
		dest = append(dest, &health, &failures, &errKind, &lastErr, &l.LastAttempt)
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		if !sub.Can(authz.PermRead, l.Labels) {
			continue
		}
		var ps []podJSON
		_ = json.Unmarshal(pods, &ps)
		for _, p := range ps {
			l.Pods = append(l.Pods, p.Name)
		}
		sort.Strings(l.Pods)
		l.HasSnapshot = l.CollectedAt != nil
		if data != nil {
			if err := rd.decode(&l, data); err != nil {
				return nil, err
			}
		}
		if clientsTotal != nil {
			l.ClientsTotal = *clientsTotal
		}
		if health != nil {
			l.HasState = true
			l.StateHealth, l.Failures, l.ErrorKind, l.LastError = *health, *failures, *errKind, *lastErr
		}
		out = append(out, &l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := a.loadDiagnoses(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// loadDiagnoses reads the findings and the firing alerts of the clusters.
func (a *API) loadDiagnoses(ctx context.Context, ls []*loaded) error {
	if len(ls) == 0 {
		return nil
	}
	by := map[uuid.UUID]*loaded{}
	for _, l := range ls {
		by[l.ID] = l
	}
	rows, err := a.DB.Query(ctx, `SELECT queue_cluster_id, `+findingCols+` FROM queue_findings WHERE queue_cluster_id = ANY($1)`, ids(ls))
	if err != nil {
		return err
	}
	for rows.Next() {
		var id uuid.UUID
		var f Finding
		if err := rows.Scan(&id, &f.Rule, &f.Key, &f.Severity, &f.Active, &f.Title, &f.Detail, &f.Slack, &f.Object, &f.Account, &f.Stream,
			&f.Consumer, &f.Server, &f.FirstSeen); err != nil {
			rows.Close()
			return err
		}
		if l := by[id]; l != nil {
			l.Findings = append(l.Findings, f)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, l := range ls {
		SortFindings(l.Findings)
	}
	rows, err = a.DB.Query(ctx, `SELECT queue_cluster_id, title, opened_at FROM queue_alerts
		WHERE queue_cluster_id = ANY($1) AND state = 'firing'`, ids(ls))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var title string
		var at time.Time
		if err := rows.Scan(&id, &title, &at); err != nil {
			return err
		}
		if l := by[id]; l != nil {
			l.OpenAlerts++
			if at.After(l.OpenAlertAt) {
				l.OpenAlertAt, l.OpenAlertFirst = at, title
			}
		}
	}
	return rows.Err()
}

// one loads the cluster named by {id} with what rd reads of its snapshot,
// answering 404 when it does not exist, is gone, or is outside the
// caller's scope.
func (a *API) one(w http.ResponseWriter, r *http.Request, rd read) (*loaded, bool) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return nil, false
	}
	ls, err := a.load(r.Context(), httpx.Subject(r), &id, rd)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return nil, false
	}
	if len(ls) == 0 {
		httpx.NotFound(w)
		return nil, false
	}
	return ls[0], true
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// health says how the cluster is, and why it is not collected when it is
// not.
func (l *loaded) health() (health, kind, detail string) {
	if p := Problem(l.MonitorPort); p != "" {
		return "unknown", "not_read", p
	}
	if !l.HasState {
		return "unknown", "", "Not collected yet."
	}
	if l.Failures > 0 {
		kind, detail = l.ErrorKind, l.LastError
	}
	if l.Failures > 0 && l.ErrorKind == FailAgentOffline {
		return "unknown", kind, "The cluster's agent is not connected: " + l.LastError
	}
	return l.StateHealth, kind, detail
}

// target is the workload as the collector reads it.
func (l *loaded) target() Target {
	return Target{QueueClusterID: l.ID, ClusterID: l.ClusterID, QueueID: l.QueueID, Name: l.DisplayName, Pods: l.Pods, Expected: l.Replicas}
}

// serverNames maps each pod to its NATS server name.
func (l *loaded) serverNames() map[string]string {
	m := map[string]string{}
	for _, n := range l.Snap.Nodes {
		if n.Name != "" {
			m[n.Pod] = n.Name
		}
	}
	return m
}

func (l *loaded) serverOf(pod string) string {
	if s := l.serverNames()[pod]; s != "" {
		return s
	}
	return pod
}

func f64(v float64) *float64 { return &v }

// row builds the overview row of a cluster.
func (a *API) row(l *loaded, st map[string]*serverStat, now time.Time) ClusterRow {
	cd := decode[natsCluster](l.Snap.Cluster.Details)
	row := ClusterRow{ID: l.ID, Broker: l.Broker, Name: l.DisplayName, Versions: splitVersions(l.Snap.Cluster.Version),
		ClusterID: l.ClusterID, ClusterName: l.ClusterName, Namespace: l.Namespace, WorkloadKind: l.Kind, WorkloadName: l.Name,
		Environment: environment.Classify(l.Labels), ServersExpected: l.Replicas, Attention: attention(l.Findings),
		OpenAlerts: l.OpenAlerts, LastAttemptAt: l.LastAttempt, CollectionFailures: l.Failures}
	row.Health, row.CollectionError, row.CollectionDetail = l.health()
	if !l.HasSnapshot {
		return row
	}
	row.CollectedAt = l.CollectedAt
	row.ServersUp = l.Snap.Cluster.ServersUp
	if l.Snap.Cluster.ServersExpected > 0 {
		row.ServersExpected = l.Snap.Cluster.ServersExpected
	}
	row.JetStream = cd.JetStream
	l.summarize(now)
	row.Streams, row.StreamsR3, row.StreamsNearLimit = l.Sum.Streams, l.Sum.StreamsR3, l.Sum.StreamsNearLimit
	row.Consumers, row.ConsumersPending = l.Sum.Consumers, l.Sum.ConsumersPending
	row.Connections = l.ClientsTotal
	row.Accounts = len(cd.Accounts)
	for _, n := range l.Snap.Nodes {
		if n.Up && n.StorageMax > 0 {
			p := float64(n.StorageUsed) / float64(n.StorageMax) * 100
			if row.JSStorageMaxPct == nil || p > *row.JSStorageMaxPct {
				row.JSStorageMaxPct, row.JSStorageMaxServer = f64(p), nodeName(n)
			}
		}
	}
	if row.JSStorageMaxPct != nil {
		row.JSStorageMaxPct = f64(float64(int(*row.JSStorageMaxPct*10+0.5)) / 10)
	}
	// A server that does not answer now has no rate now: its last one is
	// not added to the cluster's.
	notUp := map[string]bool{}
	for _, n := range l.Snap.Nodes {
		notUp[n.Pod] = !n.Up
	}
	var in, out, inB, outB float64
	rated := false
	for pod, s := range st {
		row.SlowConsumers1h += s.slow1h
		if s.rated && !s.down && !notUp[pod] {
			rated = true
			in, out, inB, outB = in+s.in, out+s.out, inB+s.inB, outB+s.outB
		}
	}
	if rated {
		row.MsgsInPerS, row.MsgsOutPerS, row.BytesInPerS, row.BytesOutPerS = f64(in), f64(out), f64(inB), f64(outB)
	}
	return row
}

func nodeName(n Node) string {
	if n.Name != "" {
		return n.Name
	}
	return n.Pod
}

var healthValues = map[string]bool{"healthy": true, "degraded": true, "down": true, "unknown": true}

// matchesText: the overview's text filter matches the cluster, the
// workload, and the names of its streams and consumers (Sum.Names, which
// the overview's load computes with q).
func matchesText(l *loaded, q string) bool {
	if q == "" {
		return true
	}
	has := func(s string) bool { return strings.Contains(strings.ToLower(s), q) }
	return has(l.DisplayName) || has(l.Name) || has(l.ClusterName) || has(l.Namespace) || l.Sum.Names
}

func (a *API) listClusters(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	env := strings.TrimSpace(r.URL.Query().Get("env"))
	health := r.URL.Query().Get("health")
	fields := map[string]string{}
	if len(q) > 200 {
		fields["q"] = "At most 200 characters."
	}
	if health != "" && !healthValues[health] {
		fields["health"] = "One of healthy, degraded, down, unknown."
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "Invalid filter.", fields)
		return
	}
	now := a.now()
	ls, err := a.load(ctx, httpx.Subject(r), nil, readSummary(q, now))
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	stats, err := a.serverStats(ctx, ids(ls), now)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	items := []ClusterRow{}
	sum := Summary{}
	var firstAt time.Time
	lagging := map[string]bool{}
	var in, out float64
	rated := false
	for _, l := range ls {
		row := a.row(l, stats[l.ID], now)
		if !matchesText(l, q) || env != "" && !strings.EqualFold(row.Environment.Label, env) || health != "" && row.Health != health {
			continue
		}
		items = append(items, row)
		sum.Clusters++
		sum.ServersUp += row.ServersUp
		sum.ServersExpected += row.ServersExpected
		sum.Streams += row.Streams
		sum.StreamsNearLimit += row.StreamsNearLimit
		sum.Consumers += row.Consumers
		sum.ConsumersPending += row.ConsumersPending
		sum.SlowConsumers1h += row.SlowConsumers1h
		sum.OpenAlerts += row.OpenAlerts
		if l.OpenAlerts > 0 && (sum.OpenAlertFirst == "" || l.OpenAlertAt.After(firstAt)) {
			sum.OpenAlertFirst, firstAt = l.OpenAlertFirst, l.OpenAlertAt
		}
		for _, x := range row.Attention {
			if x.Rule == RuleConsumerLag || x.Rule == RuleConsumerStuck {
				lagging[consumerOf(l.ID, x)] = true
			}
		}
		if row.MsgsInPerS != nil {
			rated = true
			in, out = in+*row.MsgsInPerS, out+*row.MsgsOutPerS
		}
	}
	if rated {
		sum.MsgsInPerS, sum.MsgsOutPerS = f64(in), f64(out)
	}
	sum.ConsumersLagGrowing = len(lagging)
	writeJSON(w, http.StatusOK, map[string]any{"summary": sum, "items": items})
}

func consumerOf(qc uuid.UUID, x Attention) string {
	return qc.String() + "\x00" + x.Account + "\x00" + x.Stream + "\x00" + x.Consumer
}

func ids(ls []*loaded) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(ls))
	for _, l := range ls {
		out = append(out, l.ID)
	}
	return out
}

func (a *API) getCluster(w http.ResponseWriter, r *http.Request) {
	now := a.now()
	l, ok := a.one(w, r, readSummary("", now))
	if !ok {
		return
	}
	stats, err := a.serverStats(r.Context(), []uuid.UUID{l.ID}, now)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	st := stats[l.ID]
	d := ClusterDetail{ClusterRow: a.row(l, st, now), Servers: []Server{}}
	cd := decode[natsCluster](l.Snap.Cluster.Details)
	d.SystemAccount, d.ClientsTruncated = cd.SystemAccount, cd.ClientsTruncated
	clustered := cd.MetaLeader != "" || l.Replicas > 1
	for _, n := range l.Snap.Nodes {
		nd := decode[natsNode](n.Details)
		s := Server{Name: nodeName(n), Pod: n.Pod, Role: "member", Reachable: n.Up, Healthy: n.Healthy, Error: n.Error,
			Version: n.Version, Started: n.StartedAt, CPUPct: n.CPU, MemBytes: n.MemoryBytes, Connections: n.Connections,
			SlowConsumers: n.SlowConsumers, JSStoreUsedBytes: n.StorageUsed, JSStoreMaxBytes: n.StorageMax,
			RoutePeers: len(nd.RoutePeers)}
		switch {
		case nd.MetaLeader:
			s.Role = "meta_leader"
		case !clustered && nd.Cluster == "":
			s.Role = "standalone"
		}
		if clustered {
			s.RoutePeersExpected = max(d.ServersExpected-1, 0)
		}
		if x := st[n.Pod]; x != nil {
			s.SlowConsumers1h = x.slow1h
			if x.rated && !x.down && n.Up {
				s.MsgsInPerS, s.MsgsOutPerS = f64(x.in), f64(x.out)
			}
			d.JS.APIErrors1h += x.apiErr1h
		}
		if n.Up {
			d.RoutesUp += s.RoutePeers
			d.RoutesExpected += s.RoutePeersExpected
			d.Gateways += nd.GatewaysConnected
		}
		d.Servers = append(d.Servers, s)
	}
	d.JS.MetaLeader, d.JS.MetaFromLeader, d.JS.Domain = cd.MetaLeader, cd.MetaFromLeader, cd.Domain
	d.JS.Streams, d.JS.Consumers = d.Streams, d.Consumers
	if cd.MetaFromLeader {
		// The leader's view: itself and its peers.
		d.JS.MetaPeers = max(cd.MetaClusterSize, len(cd.MetaPeers)+1)
		d.JS.MetaPeersCurrent = 1
		for _, p := range cd.MetaPeers {
			if p.Current && !p.Offline {
				d.JS.MetaPeersCurrent++
			}
		}
	}
	writeJSON(w, http.StatusOK, d)
}

var streamKinds = map[string]bool{"stream": true, "kv": true, "object": true}

func (a *API) listStreams(w http.ResponseWriter, r *http.Request) {
	var streams []listedStream
	l, ok := a.one(w, r, read{keys: []string{partDestinations}, decode: func(_ *loaded, data []byte) error {
		return parts(data, nil, nil, &streams, nil, nil)
	}})
	if !ok {
		return
	}
	qv := r.URL.Query()
	q := strings.ToLower(strings.TrimSpace(qv.Get("q")))
	kind, storage, account := qv.Get("kind"), qv.Get("storage"), qv.Get("account")
	fields := map[string]string{}
	if kind != "" && !streamKinds[kind] {
		fields["kind"] = "One of stream, kv, object."
	}
	if storage != "" && storage != "file" && storage != "memory" {
		fields["storage"] = "One of file, memory."
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "Invalid filter.", fields)
		return
	}
	dropped, err := a.dropped1h(r.Context(), l)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	now := a.now()
	items := []Stream{}
	for _, x := range streams {
		d := x.Destination
		s := streamView(d, x.Details.natsStream, now)
		if account != "" && s.Account != account || kind != "" && s.Kind != kind || storage != "" && s.Storage != storage {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(s.Name), q) && !anyContains(s.Subjects, q) {
			continue
		}
		if s.Discard == "old" {
			if v, ok := dropped[destKey{d.Account, d.Name}]; ok {
				s.Dropped1h = &v
			}
		}
		s.Attention = attention(streamFindings(l.Findings, d.Account, d.Name))
		items = append(items, s)
	}
	writeItems(w, items, map[string]any{"collected_at": l.CollectedAt})
}

func anyContains(xs []string, q string) bool {
	for _, x := range xs {
		if strings.Contains(strings.ToLower(x), q) {
			return true
		}
	}
	return false
}

// dropped1h is how far the first sequence of each stream moved in the last
// hour (messages a "discard old" stream dropped, or that expired). A stream
// that never held a message has first sequence 0, and 1 once it holds its
// first: the samples with 0 do not count, or that first message would
// count as one dropped (and every later count one too many).
func (a *API) dropped1h(ctx context.Context, l *loaded) (map[destKey]int64, error) {
	return dropped1h(ctx, a.DB, l.ID, a.now())
}

func dropped1h(ctx context.Context, q store.Querier, qc uuid.UUID, now time.Time) (map[destKey]int64, error) {
	rows, err := q.Query(ctx, `SELECT d.account, d.name, max(s.first_seq) - min(s.first_seq)
		FROM queue_stream_samples s JOIN queue_destinations d ON d.id = s.destination_id
		WHERE d.queue_cluster_id = $1 AND s.ts > $2 AND s.ts <= $3 AND s.first_seq > 0
		GROUP BY d.account, d.name`, qc, now.Add(-time.Hour), now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[destKey]int64{}
	for rows.Next() {
		var k destKey
		var v int64
		if err := rows.Scan(&k.account, &k.name, &v); err != nil {
			return nil, err
		}
		out[k] = max(v, 0)
	}
	return out, rows.Err()
}

func (a *API) getStream(w http.ResponseWriter, r *http.Request) {
	account, name := r.URL.Query().Get("account"), r.URL.Query().Get("name")
	// The stream and its consumers only, and the servers.
	streams := &keep[Destination]{ok: func(d *Destination) bool { return d.Account == account && d.Name == name }}
	readers := &keep[Reader]{ok: func(x *Reader) bool { return x.Account == account && x.Destination == name }}
	l, ok := a.one(w, r, read{keys: []string{partNodes, partDestinations, partReaders}, decode: func(l *loaded, data []byte) error {
		if err := parts(data, nil, &l.Snap.Nodes, streams, readers, nil); err != nil {
			return err
		}
		l.Snap.Destinations, l.Snap.Readers = streams.items, readers.items
		return nil
	}})
	if !ok {
		return
	}
	var dest *Destination
	for i := range l.Snap.Destinations {
		if d := &l.Snap.Destinations[i]; d.Account == account && d.Name == name {
			dest = d
		}
	}
	if dest == nil {
		httpx.NotFound(w)
		return
	}
	sd := decode[natsStream](dest.Details)
	out := StreamDetail{Stream: streamView(*dest, sd, a.now()), DedupWindowSeconds: seconds(sd.DuplicateWindow),
		LeaderSince: sd.LeaderSince, Created: sd.Created, FirstTS: sd.FirstTS, LastTS: sd.LastTS, NumSubjects: sd.NumSubjects,
		NumDeleted: sd.NumDeleted, Sealed: sd.Sealed, Mirror: sd.Mirror, Sources: sd.Sources, MaxMsgsPerSubject: sd.MaxMsgsPerSubject,
		MaxMsgSize: sd.MaxMsgSize, MaxConsumers: sd.MaxConsumers, Peers: sd.Peers, ConsumerList: []Consumer{}}
	if out.Sources == nil {
		out.Sources = []string{}
	}
	if out.Peers == nil {
		out.Peers = []Peer{}
	}
	out.Attention = attention(streamFindings(l.Findings, account, name))
	if out.Discard == "old" {
		dropped, err := a.dropped1h(r.Context(), l)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		if v, ok := dropped[destKey{account, name}]; ok {
			out.Dropped1h = &v
		}
	}
	pods, err := a.podIndex(r.Context(), l.ClusterID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	for _, rd := range l.Snap.Readers {
		if rd.Account == account && rd.Destination == name {
			c := consumerView(rd, pods, l.serverOf)
			withConsumerFindings(&c, l.Findings)
			out.ConsumerList = append(out.ConsumerList, c)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) listConsumers(w http.ResponseWriter, r *http.Request) {
	l, ok := a.one(w, r, read{keys: []string{partNodes, partReaders}, decode: func(l *loaded, data []byte) error {
		return parts(data, nil, &l.Snap.Nodes, nil, &l.Snap.Readers, nil)
	}})
	if !ok {
		return
	}
	qv := r.URL.Query()
	q := strings.ToLower(strings.TrimSpace(qv.Get("q")))
	account, stream, kind, state := qv.Get("account"), qv.Get("stream"), qv.Get("kind"), qv.Get("state")
	if kind != "" && kind != "pull" && kind != "push" {
		httpx.FieldErrors(w, "Invalid filter.", map[string]string{"kind": "One of pull, push."})
		return
	}
	if state != "" && !consumerStates[state] {
		httpx.FieldErrors(w, "Invalid filter.", map[string]string{"state": "One of ok, stuck, redelivery, lag, inactive, unknown."})
		return
	}
	pods, err := a.podIndex(r.Context(), l.ClusterID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	items := []Consumer{}
	for _, rd := range l.Snap.Readers {
		c := consumerView(rd, pods, l.serverOf)
		withConsumerFindings(&c, l.Findings)
		if account != "" && c.Account != account || stream != "" && c.Stream != stream || kind != "" && c.Kind != kind ||
			state != "" && c.State != state {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(c.Name), q) && !strings.Contains(strings.ToLower(c.Stream), q) {
			continue
		}
		items = append(items, c)
	}
	writeItems(w, items, map[string]any{"collected_at": l.CollectedAt})
}

func (a *API) listAccounts(w http.ResponseWriter, r *http.Request) {
	// Of each stream its account, bytes and storage; of each consumer its
	// account.
	var streams []struct {
		Account string `json:"account"`
		Bytes   int64  `json:"bytes"`
		Details struct {
			Storage string `json:"storage"`
		} `json:"details"`
	}
	var readers []struct {
		Account string `json:"account"`
	}
	l, ok := a.one(w, r, read{keys: []string{partCluster, partDestinations, partReaders}, decode: func(l *loaded, data []byte) error {
		return parts(data, &l.Snap.Cluster, nil, &streams, &readers, nil)
	}})
	if !ok {
		return
	}
	cd := decode[natsCluster](l.Snap.Cluster.Details)
	by := map[string]*Account{}
	items := []Account{}
	for _, x := range cd.Accounts {
		items = append(items, Account{Name: x.Name, System: x.System, Connections: x.Connections, Leafnodes: x.Leafnodes,
			Subscriptions: x.Subscriptions, SlowConsumers: x.SlowConsumers, SentMsgs: x.SentMsgs, ReceivedMsgs: x.ReceivedMsgs})
	}
	for i := range items {
		by[items[i].Name] = &items[i]
	}
	for _, d := range streams {
		if acc := by[d.Account]; acc != nil {
			acc.Streams++
			if d.Details.Storage == "memory" {
				acc.MemoryBytes += d.Bytes
			} else {
				acc.FileBytes += d.Bytes
			}
		}
	}
	for _, rd := range readers {
		if acc := by[rd.Account]; acc != nil {
			acc.Consumers++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "collected_at": l.CollectedAt})
}

// podIndex maps a client IP to its pod in the cluster (the agent's pod
// address index); nil when the IP is not a pod there.
func (a *API) podIndex(ctx context.Context, clusterID uuid.UUID) (func(ip string) *PodRef, error) {
	return podIndex(ctx, a.DB, clusterID)
}

func podIndex(ctx context.Context, q store.Querier, clusterID uuid.UUID) (func(ip string) *PodRef, error) {
	rows, err := q.Query(ctx, `SELECT host(ip), namespace, pod, owner_kind, owner_name FROM queue_pod_addresses WHERE cluster_id = $1`, clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]*PodRef{}
	for rows.Next() {
		var ip string
		var p PodRef
		if err := rows.Scan(&ip, &p.Namespace, &p.Name, &p.WorkloadKind, &p.WorkloadName); err != nil {
			return nil, err
		}
		m[ip] = &p
	}
	return func(ip string) *PodRef { return m[ip] }, rows.Err()
}

var connSorts = map[string]bool{"name": true, "ip": true, "pod": true, "account": true, "server": true, "subscriptions": true,
	"pending_bytes": true, "in_msgs": true, "out_msgs": true}

var connStates = map[string]bool{"": true, "any": true, "pending": true, "unnamed": true, "slow": true}

var consumerStates = map[string]bool{"ok": true, "stuck": true, "redelivery": true, "lag": true, "inactive": true, "unknown": true}

func (a *API) listConnections(w http.ResponseWriter, r *http.Request) {
	l, ok := a.one(w, r, read{keys: []string{partNodes, partSlowClients}, clients: true, decode: func(l *loaded, data []byte) error {
		return parts(data, nil, &l.Snap.Nodes, nil, nil, &l.Snap.SlowClients)
	}})
	if !ok {
		return
	}
	qv := r.URL.Query()
	q := strings.ToLower(strings.TrimSpace(qv.Get("q")))
	account, server, state := qv.Get("account"), qv.Get("server"), qv.Get("state")
	sortBy, order := qv.Get("sort"), qv.Get("order")
	if sortBy == "" {
		sortBy = "pending_bytes"
	}
	if order == "" {
		order = "desc"
	}
	page, perPage := httpx.IntQuery(r, "page", 1), httpx.IntQuery(r, "per_page", 25)
	fields := map[string]string{}
	if len(q) > 200 {
		fields["q"] = "At most 200 characters."
	}
	if !connSorts[sortBy] {
		fields["sort"] = "Not a sort column."
	}
	if order != "asc" && order != "desc" {
		fields["order"] = "asc or desc."
	}
	if !connStates[state] {
		fields["state"] = "One of any, pending, unnamed, slow."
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
	// The connections without their subscriptions, which this page does
	// not show.
	var listed []struct {
		Client
		Subjects skip `json:"subjects"`
	}
	if len(l.ClientsJSON) > 0 {
		if err := json.Unmarshal(l.ClientsJSON, &listed); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
	}
	l.ClientsJSON = nil
	clients := make([]Client, 0, len(listed)+len(l.Snap.SlowClients))
	for _, c := range listed {
		clients = append(clients, c.Client)
	}
	listed = nil
	pods, err := a.podIndex(r.Context(), l.ClusterID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	names := l.serverNames()
	// The connections the servers closed as slow consumers are listed
	// only by the slow filter, without an account (closed connections are
	// read without one).
	for _, c := range l.Snap.SlowClients {
		clients = append(clients, Client{Node: c.Node, CID: c.CID, Kind: c.Kind, Name: c.Name, IP: c.IP, Port: c.Port, Lang: c.Lang,
			Version: c.Version, Start: c.Start, PendingBytes: c.PendingBytes, InMsgs: c.InMsgs, OutMsgs: c.OutMsgs, Subs: c.Subs,
			Closed: true, Reason: c.Reason, Stop: c.Stop})
	}
	all := []Connection{}
	for _, c := range clients {
		srv := names[c.Node]
		if srv == "" {
			srv = c.Node
		}
		x := Connection{Server: srv, ServerPod: c.Node, CID: c.CID, Name: c.Name, IP: c.IP, Pod: pods(c.IP), Account: c.Account,
			Subscriptions: c.Subs, PendingBytes: c.PendingBytes, InMsgs: c.InMsgs, OutMsgs: c.OutMsgs, InBytes: c.InBytes,
			OutBytes: c.OutBytes, Lang: c.Lang, Version: c.Version, Start: c.Start, LastActivity: c.LastActivity, RTT: c.RTT,
			State: "open"}
		if c.Closed {
			x.State, x.Reason, x.ClosedAt = "closed", c.Reason, c.Stop
		}
		if account != "" && x.Account != account || server != "" && x.Server != server && x.ServerPod != server {
			continue
		}
		if state == "pending" && x.PendingBytes == 0 || state == "unnamed" && x.Name != "" || state == "slow" && !c.Closed ||
			state != "slow" && c.Closed {
			continue
		}
		if q != "" {
			pod := ""
			if x.Pod != nil {
				pod = x.Pod.Namespace + "/" + x.Pod.Name + " " + x.Pod.WorkloadName
			}
			if !strings.Contains(strings.ToLower(x.Name+" "+x.IP+" "+pod), q) {
				continue
			}
		}
		all = append(all, x)
	}
	key := func(c Connection) any {
		switch sortBy {
		case "name":
			return strings.ToLower(c.Name)
		case "ip":
			return c.IP
		case "pod":
			if c.Pod == nil {
				return ""
			}
			return c.Pod.Namespace + "/" + c.Pod.Name
		case "account":
			return c.Account
		case "server":
			return c.Server
		case "subscriptions":
			return c.Subscriptions
		case "in_msgs":
			return c.InMsgs
		case "out_msgs":
			return c.OutMsgs
		}
		return c.PendingBytes
	}
	sort.SliceStable(all, func(i, j int) bool {
		less, eq := compareAny(key(all[i]), key(all[j]))
		if eq {
			if all[i].Server != all[j].Server {
				return all[i].Server < all[j].Server
			}
			return all[i].CID < all[j].CID
		}
		if order == "desc" {
			return !less
		}
		return less
	})
	total := len(all)
	from := min((page-1)*perPage, total)
	to := min(from+perPage, total)
	writeJSON(w, http.StatusOK, map[string]any{"items": all[from:to], "total": total, "clients_total": l.ClientsTotal,
		"collected_at": l.CollectedAt})
}

// compareAny compares two keys of the same type: less, and equal.
func compareAny(a, b any) (bool, bool) {
	switch x := a.(type) {
	case string:
		y := b.(string)
		return x < y, x == y
	case int64:
		y := b.(int64)
		return x < y, x == y
	}
	return false, true
}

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

// listSubjects: the subjects of the streams and of the connections'
// subscriptions in the latest collection (at most MaxClientSubjects per
// connection are kept).
func (a *API) listSubjects(w http.ResponseWriter, r *http.Request) {
	// Of each stream its account, name and subjects.
	var streams []struct {
		Account string `json:"account"`
		Name    string `json:"name"`
		Details struct {
			Subjects []string `json:"subjects"`
		} `json:"details"`
	}
	l, ok := a.one(w, r, read{keys: []string{partDestinations}, clients: true, decode: func(_ *loaded, data []byte) error {
		return parts(data, nil, nil, &streams, nil, nil)
	}})
	if !ok {
		return
	}
	qv := r.URL.Query()
	q := strings.ToLower(strings.TrimSpace(qv.Get("q")))
	account, kind := qv.Get("account"), qv.Get("kind")
	if kind != "" && kind != "stream" && kind != "subscription" {
		httpx.FieldErrors(w, "Invalid filter.", map[string]string{"kind": "One of stream, subscription."})
		return
	}
	items := []SubjectRow{}
	for _, d := range streams {
		for _, s := range d.Details.Subjects {
			items = append(items, SubjectRow{Account: d.Account, Subject: s, Kind: "stream", Stream: d.Name, Clients: []string{}})
		}
	}
	streams = nil
	// Of each connection its account, name and subscriptions.
	var clients []struct {
		Account  string         `json:"account"`
		Name     string         `json:"name"`
		Subjects []Subscription `json:"subjects"`
	}
	if len(l.ClientsJSON) > 0 {
		if err := json.Unmarshal(l.ClientsJSON, &clients); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
	}
	l.ClientsJSON = nil
	type subKey struct{ account, subject, queue string }
	idx := map[subKey]int{}
	for _, c := range clients {
		for _, s := range c.Subjects {
			k := subKey{c.Account, s.Subject, s.Queue}
			i, ok := idx[k]
			if !ok {
				i = len(items)
				idx[k] = i
				items = append(items, SubjectRow{Account: c.Account, Subject: s.Subject, Kind: "subscription", QueueGroup: s.Queue, Clients: []string{}})
			}
			items[i].Connections++
			if len(items[i].Clients) < maxSubjectClients {
				items[i].Clients = append(items[i].Clients, c.Name)
			}
		}
	}
	out := items[:0]
	for _, x := range items {
		if account != "" && x.Account != account || kind != "" && x.Kind != kind {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(x.Subject+" "+x.Stream+" "+x.QueueGroup+" "+strings.Join(x.Clients, " ")), q) {
			continue
		}
		out = append(out, x)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Account != out[j].Account {
			return out[i].Account < out[j].Account
		}
		return out[i].Subject < out[j].Subject
	})
	writeItems(w, out, map[string]any{"collected_at": l.CollectedAt, "per_connection": MaxClientSubjects})
}

// writeItems writes {"items": items, …more} like writeJSON, one item at a
// time, so that a long list's answer is never held whole
// (docs/security-review-v0.9.md finding 13).
func writeItems[T any](w http.ResponseWriter, items []T, more map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(w, 32<<10)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	_, _ = bw.WriteString(`{"items":[`)
	for i := range items {
		if i > 0 {
			_ = bw.WriteByte(',')
		}
		if enc.Encode(items[i]) != nil {
			return
		}
	}
	_ = bw.WriteByte(']')
	keys := make([]string, 0, len(more))
	for k := range more {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = bw.WriteString(`,"` + k + `":`)
		if enc.Encode(more[k]) != nil {
			return
		}
	}
	_, _ = bw.WriteString("}\n")
	_ = bw.Flush()
}

// writeJSON is httpx.JSON without HTML escaping, for the answers that
// carry text read from a monitoring answer: escaping would write each <, >
// and & of a name or subject as six bytes (docs/security-review-v0.9.md
// finding 10). It changes nothing a browser could run: every answer is
// application/json with nosniff, read by fetch and rendered by React as
// text, never inlined in HTML.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if v != nil {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
	}
}
