package queues

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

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
	ClientsTotal int
	HasState     bool
	StateHealth  string
	Failures     int
	ErrorKind    string
	LastError    string
	LastAttempt  *time.Time
	// FirstSeen is when the workload was found; Started when its latest
	// collection started (nil: none since v0.9.2).
	FirstSeen time.Time
	Started   *time.Time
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

// overviewSnapshot is what the overview reads of a stored snapshot's
// cluster, nodes, destinations and readers columns: of each stream its
// numbers and first time, of each consumer its name and backlog. The rest
// of each column is skipped, not copied.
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
	q.replicas, q.monitor_port, q.pods, q.first_seen_at, q.collection_started_at, s.collected_at, s.parts, s.clients_total,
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
	q = strings.Replace(q, "s.parts,", rd.columns()+",", 1)
	if rd.clients != nil {
		q = strings.Replace(q, "s.clients_total,", "s.clients_total, s.clients,", 1)
	}
	// On a connection of its own, closed after when it read a big
	// snapshot (doneWith).
	conn, err := a.DB.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	var moved int
	out, err := scanLoaded(ctx, conn, sub, rd, q+` ORDER BY q.display_name, c.name, q.namespace, q.name`, args, &moved)
	doneWith(ctx, conn, moved >= BigSnapshotBytes)
	if err != nil {
		return nil, err
	}
	if err := a.loadDiagnoses(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// scanLoaded runs the load's query q on conn and decodes each row as it is
// scanned (load), counting in moved the snapshot's bytes it read.
func scanLoaded(ctx context.Context, conn *pgxpool.Conn, sub *authz.Subject, rd read, q string, args []any, moved *int) ([]*loaded, error) {
	rows, err := conn.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	withClients := rd.clients != nil
	var out []*loaded
	for rows.Next() {
		var l loaded
		var pods []byte
		// The snapshot is decoded from the driver's buffer, not copied
		// out of it first.
		var cluster, nodes, dests, readers, slow, clients pgtype.DriverBytes
		var clientsTotal, failures *int
		var health, errKind, lastErr *string
		dest := []any{&l.ID, &l.Broker, &l.ClusterID, &l.ClusterName, &l.Labels, &l.Namespace, &l.Kind, &l.Name, &l.DisplayName, &l.QueueID,
			&l.Replicas, &l.MonitorPort, &pods, &l.FirstSeen, &l.Started, &l.CollectedAt, &cluster, &nodes, &dests, &readers, &slow, &clientsTotal}
		if withClients {
			dest = append(dest, &clients)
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
		*moved += len(cluster) + len(nodes) + len(dests) + len(readers) + len(slow) + len(clients)
		if l.HasSnapshot && rd.decode != nil {
			p := snapParts{cluster: cluster, nodes: nodes, destinations: dests, readers: readers, slowClients: slow}
			if err := rd.decode(&l, p); err != nil {
				return nil, err
			}
		}
		if clients != nil {
			if err := rd.clients(&l, clients); err != nil {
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
// not. A cluster whose collection has not started for LateAfter(iv) is
// late: what is stored of it is no longer kept up to date
// (docs/security-review-v0.9.md finding 31). It counts from the latest
// start the database knows: of the last stored attempt or of a collection
// still running (written as it starts); before either, from the workload's
// discovery. The
// last stored attempt alone is written only when a collection ends, so a
// cluster whose collections took close to their timeout was late for part
// of every cycle while one ran (finding 36).
func (l *loaded) health(now time.Time, iv time.Duration) (health, kind, detail string) {
	if p := Problem(l.MonitorPort); p != "" {
		return "unknown", "not_read", p
	}
	var since time.Time
	for _, t := range []*time.Time{l.LastAttempt, l.Started} {
		if t != nil && t.After(since) {
			since = *t
		}
	}
	if since.IsZero() {
		since = l.FirstSeen
	}
	if !since.IsZero() && now.Sub(since) > LateAfter(iv) {
		if iv <= 0 {
			iv = DefaultInterval
		}
		return "unknown", CollectionLate, fmt.Sprintf("No collection has started for %d minutes; they run every %d s. "+
			"The collector is behind, or not running.", int(now.Sub(since)/time.Minute), int(iv/time.Second))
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
func (a *API) row(l *loaded, st map[string]*serverStat, now time.Time, iv time.Duration) ClusterRow {
	cd := decode[natsCluster](l.Snap.Cluster.Details)
	row := ClusterRow{ID: l.ID, Broker: l.Broker, Name: l.DisplayName, Versions: splitVersions(l.Snap.Cluster.Version),
		ClusterID: l.ClusterID, ClusterName: l.ClusterName, Namespace: l.Namespace, WorkloadKind: l.Kind, WorkloadName: l.Name,
		Environment: environment.Classify(l.Labels), ServersExpected: l.Replicas, Attention: attention(l.Findings),
		OpenAlerts: l.OpenAlerts, LastAttemptAt: l.LastAttempt, CollectionFailures: l.Failures}
	row.Health, row.CollectionError, row.CollectionDetail = l.health(now, iv)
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
	iv := a.Settings.Get(ctx).Interval
	items := []ClusterRow{}
	sum := Summary{}
	var firstAt time.Time
	lagging := map[string]bool{}
	var in, out float64
	rated := false
	for _, l := range ls {
		row := a.row(l, stats[l.ID], now, iv)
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
	d := ClusterDetail{ClusterRow: a.row(l, st, now, a.Settings.Get(r.Context()).Interval), Servers: []Server{}}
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
	l, ok := a.one(w, r, read{keys: []string{partDestinations}, decode: func(_ *loaded, data snapParts) error {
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
// hour (messages a "discard old" stream dropped, or that expired): the sum
// of its rises from one sample to the next. A stream that never held a
// message has first sequence 0, and 1 once it holds its first: the samples
// with 0 do not count, or that first message would count as one dropped
// (and every later count one too many). A stream deleted and created again
// under its name starts again from 1: the fall does not count, nor does
// the old stream's sequence against the new one's
// (docs/security-review-v0.9.md finding 22).
func (a *API) dropped1h(ctx context.Context, l *loaded) (map[destKey]int64, error) {
	return dropped1h(ctx, a.DB, l.ID, a.now())
}

func dropped1h(ctx context.Context, q store.Querier, qc uuid.UUID, now time.Time) (map[destKey]int64, error) {
	rows, err := q.Query(ctx, `SELECT account, name, coalesce(sum(greatest(first_seq - prev, 0)), 0)
		FROM (SELECT d.account, d.name, s.first_seq, lag(s.first_seq) OVER (PARTITION BY s.destination_id ORDER BY s.ts) AS prev
			FROM queue_stream_samples s JOIN queue_destinations d ON d.id = s.destination_id
			WHERE d.queue_cluster_id = $1 AND s.ts > $2 AND s.ts <= $3 AND s.first_seq > 0) x
		GROUP BY account, name`, qc, now.Add(-time.Hour), now)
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
	// The stream and the servers; of the consumers only the stream's,
	// decoded one at a time, kept in chunks with their few distinct
	// strings shared, and written one at a time: a stream can hold most of
	// the cluster's consumers (docs/security-review-v0.9.md finding 24).
	streams := &keep[Destination]{ok: func(d *Destination) bool { return d.Account == account && d.Name == name }}
	var readers chunked[streamReader]
	share := sharer()
	add := func(x *streamReader) error {
		if x.Account != account || x.Destination != name {
			return nil
		}
		x.share(share)
		readers.add(*x)
		return nil
	}
	l, ok := a.one(w, r, read{keys: []string{partNodes, partDestinations, partReaders}, decode: func(l *loaded, data snapParts) error {
		if err := parts(data, nil, &l.Snap.Nodes, streams, (*each[streamReader])(&add), nil); err != nil {
			return err
		}
		l.Snap.Destinations = streams.items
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
		MaxMsgSize: sd.MaxMsgSize, MaxConsumers: sd.MaxConsumers, Peers: sd.Peers}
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
	writeWith(w, streamHead{StreamDetail: out}, "consumer_list", func(yield func(streamConsumer) bool) {
		for rd := range readers.all() {
			c := consumerOfReader(rd.Reader, rd.Details.natsReader, pods, l.serverOf)
			c.FilterSubjectsTotal = max(c.FilterSubjectsTotal, rd.Details.FilterSubjects.count())
			withConsumerFindings(&c, l.Findings)
			if !yield(streamConsumer{Consumer: c, FilterSubjects: rd.Details.FilterSubjects}) {
				return
			}
		}
	})
}

// streamReader is a consumer as a stream's page reads it: with its
// details decoded, and its filter subjects kept as the JSON they are
// stored as. As strings, the up to 17 filter subjects the collector keeps
// per consumer cost a string header of 16 bytes each and an allocation,
// several times their JSON when they are short: a row of 90,000 consumers
// with 17 one-character subjects each cost the page +115 MiB, three at
// once +342 (docs/security-review-v0.9.md finding 30).
type streamReader struct {
	Reader
	Details struct {
		natsReader
		FilterSubjects rawSubjects `json:"filter_subjects"`
	} `json:"details"`
}

// streamConsumer is a consumer as a stream's page lists it, its filter
// subjects written as they were stored.
type streamConsumer struct {
	Consumer
	FilterSubjects rawSubjects `json:"filter_subjects"`
}

// rawSubjects is a JSON array of strings kept as its JSON: one allocation
// per consumer whatever the number of subjects.
type rawSubjects []byte

// UnmarshalJSON keeps a copy of b, which must be null or an array of
// strings (encoding/json has already checked that b is valid JSON).
func (r *rawSubjects) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if string(b) == "null" {
		*r = nil
		return nil
	}
	if !stringArray(b) {
		return errors.New("filter_subjects: not an array of strings")
	}
	*r = append(rawSubjects(nil), b...)
	return nil
}

// MarshalJSON writes the array as it was stored; none is [].
func (r rawSubjects) MarshalJSON() ([]byte, error) {
	if len(r) == 0 {
		return []byte("[]"), nil
	}
	return r, nil
}

// count is the number of subjects in the array.
func (r rawSubjects) count() int {
	n, _ := stringsIn(r)
	return n
}

// stringArray reports whether the valid JSON value b is an array whose
// elements are all strings.
func stringArray(b []byte) bool {
	_, ok := stringsIn(b)
	return ok
}

// stringsIn says whether the valid JSON value b is an array whose elements
// are all strings, and how many it has.
func stringsIn(b []byte) (n int, ok bool) {
	if len(b) < 2 || b[0] != '[' || b[len(b)-1] != ']' {
		return 0, false
	}
	i := skipSpace(b, 1)
	if b[i] == ']' {
		return 0, i == len(b)-1
	}
	for {
		if b[i] != '"' {
			return n, false
		}
		n++
		// The end of the string: valid JSON escapes a quote in a
		// string as \".
		for i++; b[i] != '"'; i++ {
			if b[i] == '\\' {
				i++
			}
		}
		i = skipSpace(b, i+1)
		switch b[i] {
		case ']':
			return n, i == len(b)-1
		case ',':
			i = skipSpace(b, i+1)
		default:
			return n, false
		}
	}
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

func (x *streamReader) share(share func(*string)) {
	d := &x.Details.natsReader
	for _, s := range []*string{&x.Account, &x.Destination, &x.Leader, &d.Type, &d.AckPolicy, &d.AckWait, &d.DeliverPolicy,
		&d.InactiveThreshold} {
		share(s)
	}
}

// streamHead is a stream's page without its consumer list, which
// writeWith writes after it.
type streamHead struct {
	StreamDetail
	ConsumerList *struct{} `json:"consumer_list,omitempty"`
}

// sharer shares the strings it is given: a string equal to one it has seen
// becomes that one, so that many consumers of a few streams, accounts and
// servers hold each name once. It remembers at most 1024 strings.
func sharer() func(*string) {
	shared := map[string]string{}
	return func(s *string) {
		if v, ok := shared[*s]; ok {
			*s = v
		} else if len(shared) < 1024 {
			shared[*s] = *s
		}
	}
}

// listedReader is a consumer as the consumers page reads it: without its
// filter subjects, which can be most of its weight and which the page does
// not show (docs/security-review-v0.9.md finding 17).
type listedReader struct {
	Reader
	Details struct {
		natsReader
		FilterSubjects skip `json:"filter_subjects"`
	} `json:"details"`
}

// listedConsumer is a consumer as the consumers page lists it: without its
// filter subjects (filter_subjects is left out; a stream's page has them).
type listedConsumer struct {
	Consumer
	FilterSubjects      []string `json:"filter_subjects,omitempty"`
	FilterSubjectsTotal int      `json:"filter_subjects_total,omitempty"`
}

func (a *API) listConsumers(w http.ResponseWriter, r *http.Request) {
	// The consumers are decoded one at a time, without their filter
	// subjects, kept in chunks with their few distinct strings shared, and
	// written one at a time (writeEach).
	var readers chunked[listedReader]
	share := sharer()
	add := func(x *listedReader) error {
		d := &x.Details.natsReader
		for _, s := range []*string{&x.Account, &x.Destination, &x.Leader, &d.Type, &d.AckPolicy, &d.AckWait, &d.DeliverPolicy,
			&d.InactiveThreshold} {
			share(s)
		}
		readers.add(*x)
		return nil
	}
	l, ok := a.one(w, r, read{keys: []string{partNodes, partReaders}, decode: func(l *loaded, data snapParts) error {
		return parts(data, nil, &l.Snap.Nodes, nil, (*each[listedReader])(&add), nil)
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
	writeEach(w, func(yield func(listedConsumer) bool) {
		for rd := range readers.all() {
			c := consumerOfReader(rd.Reader, rd.Details.natsReader, pods, l.serverOf)
			withConsumerFindings(&c, l.Findings)
			if account != "" && c.Account != account || stream != "" && c.Stream != stream || kind != "" && c.Kind != kind ||
				state != "" && c.State != state {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(c.Name), q) && !strings.Contains(strings.ToLower(c.Stream), q) {
				continue
			}
			if !yield(listedConsumer{Consumer: c}) {
				return
			}
		}
	}, map[string]any{"collected_at": l.CollectedAt})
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
	l, ok := a.one(w, r, read{keys: []string{partCluster, partDestinations, partReaders}, decode: func(l *loaded, data snapParts) error {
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
	// The connections without their subscriptions, which this page does
	// not show, decoded one at a time.
	var clients []Client
	listed := func(c *struct {
		Client
		Subjects skip `json:"subjects"`
	}) error {
		clients = append(clients, c.Client)
		return nil
	}
	l, ok := a.one(w, r, read{keys: []string{partNodes, partSlowClients}, decode: func(l *loaded, data snapParts) error {
		return parts(data, nil, &l.Snap.Nodes, nil, nil, &l.Snap.SlowClients)
	}, clients: func(_ *loaded, b []byte) error { return eachOf(b, listed) }})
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
	fields := map[string]string{}
	page, perPage := pageQuery(r, fields)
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
	if len(fields) > 0 {
		httpx.FieldErrors(w, "Invalid filter.", fields)
		return
	}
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
	from, to := pageOf(page, perPage, total)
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

// maxPage is the last page number a paged list takes: (page-1)*per_page
// stays far from overflowing an int, and no snapshot holds that many rows
// (docs/security-review-v0.9.md finding 27).
const maxPage = 1_000_000

// pageQuery reads a paged list's page (from 1 to maxPage, 1 when absent)
// and per_page (10, 25, 50 or 100, 25 when absent), noting in fields what
// is not.
func pageQuery(r *http.Request, fields map[string]string) (page, perPage int) {
	page, perPage = 1, 25
	if v := r.URL.Query().Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxPage {
			fields["page"] = "From 1 to 1,000,000."
		}
		page = n
	}
	if v := r.URL.Query().Get("per_page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n != 10 && n != 25 && n != 50 && n != 100 {
			fields["per_page"] = "10, 25, 50 or 100."
		}
		perPage = n
	}
	return page, perPage
}

// pageOf is where page of perPage rows starts and ends in n rows.
func pageOf(page, perPage, n int) (from, to int) {
	from = min((page-1)*perPage, n)
	return from, min(from+perPage, n)
}

// writeItems writes {"items": items, …more} like writeJSON, one item at a
// time, so that a long list's answer is never held whole
// (docs/security-review-v0.9.md finding 13).
func writeItems[T any](w http.ResponseWriter, items []T, more map[string]any) {
	writeEach(w, slices.Values(items), more)
}

// writeEach is writeItems of the items that items yields, each built as it
// is written, so that none is held but the one being written.
func writeEach[T any](w http.ResponseWriter, items iter.Seq[T], more map[string]any) {
	bw, enc := startJSON(w)
	_, _ = bw.WriteString(`{"items":`)
	if !writeArray(bw, enc, items) {
		return
	}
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

// writeWith writes head, a JSON object, with one more field, key, whose
// value is the array of the items that items yields, written like
// writeEach's.
func writeWith[T any](w http.ResponseWriter, head any, key string, items iter.Seq[T]) {
	var b bytes.Buffer
	he := json.NewEncoder(&b)
	he.SetEscapeHTML(false)
	if err := he.Encode(head); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	obj := bytes.TrimRight(b.Bytes(), "\n")
	obj = obj[:len(obj)-1] // the closing }
	bw, enc := startJSON(w)
	_, _ = bw.Write(obj)
	if len(obj) > 1 {
		_ = bw.WriteByte(',')
	}
	_, _ = bw.WriteString(`"` + key + `":`)
	if !writeArray(bw, enc, items) {
		return
	}
	_, _ = bw.WriteString("}\n")
	_ = bw.Flush()
}

func startJSON(w http.ResponseWriter) (*bufio.Writer, *json.Encoder) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(w, 32<<10)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	return bw, enc
}

// writeArray writes the items as a JSON array, one at a time; false when
// one could not be encoded, and the answer is left cut.
func writeArray[T any](bw *bufio.Writer, enc *json.Encoder, items iter.Seq[T]) bool {
	_ = bw.WriteByte('[')
	first := true
	for x := range items {
		if !first {
			_ = bw.WriteByte(',')
		}
		first = false
		if enc.Encode(x) != nil {
			return false
		}
	}
	_ = bw.WriteByte(']')
	return true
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
