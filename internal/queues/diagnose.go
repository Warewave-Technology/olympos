package queues

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Diagnoses (SPEC §21.5, docs/design/queues-nats.md › Diagnoses): rules
// that read what the collector stored and say, in one line with names and
// numbers, what needs attention. They are deterministic: the same input
// gives the same findings. Diagnose is pure; Evaluate (alerts.go) reads its
// input after each collection, stores what it found and opens and resolves
// the alerts.

// Rule names (queue_findings.rule, Attention.Rule).
const (
	RuleConsumerStuck    = "consumer_stuck"
	RuleConsumerLag      = "consumer_lag"
	RuleConsumerInactive = "consumer_inactive"
	RuleRedeliveryStorm  = "redelivery_storm"
	RuleStreamLimit      = "stream_limit"
	RuleReplicaBehind    = "replica_behind"
	// RuleStreamR1: the streams with one replica on a cluster of several
	// servers, flagged once per cluster (part of the replica rule).
	RuleStreamR1     = "stream_r1"
	RuleSlowConsumer = "slow_consumer"
	RuleServerDown   = "server_down"
	RuleRouteDown    = "route_down"
	// RuleServerRestart: a server that restarted within a day (info, part
	// of the server or route down rule).
	RuleServerRestart    = "server_restart"
	RuleStorageHigh      = "storage_high"
	RuleVersionSkew      = "version_skew"
	RuleCollectionFailed = "collection_failed"
	// RuleCollectionTruncated: the last collection left something out to
	// stay within its limits (Limits). A finding only, no alert.
	RuleCollectionTruncated = "collection_truncated"
)

// Severities.
const (
	SevCrit = "crit"
	SevWarn = "warn"
	SevInfo = "info"
)

// Fixed parts of the rules (the thresholds that alerts set are in
// AlertDefs).
const (
	// lagRising: the share of sample intervals in which pending must rise.
	lagRising = 0.8
	// redeliveryWindow and redeliveryShare: redelivered grows by more than
	// this share of the deliveries, in lagRising of the intervals of the
	// window; redeliveryMin is the least growth that counts.
	redeliveryWindow = 5 * time.Minute
	redeliveryShare  = 0.10
	redeliveryMin    = 10
	// inactiveDefault: a consumer without inactive_threshold is inactive
	// after a day without a delivery while it has pending messages.
	inactiveDefault = 24 * time.Hour
	// restartWindow: a restart is shown for a day.
	restartWindow = 24 * time.Hour
	// storageCrit and limitCrit: from here the finding is critical.
	storageCrit = 95.0
	// MaxFindingsPerRule bounds what one rule reports per cluster.
	MaxFindingsPerRule = 100
)

// Finding is what one rule found about one object.
type Finding struct {
	Rule     string `json:"rule"`
	Key      string `json:"key"`
	Severity string `json:"severity"`
	// Active: the condition has held for its time. Only active findings
	// are shown and raise alerts.
	Active bool   `json:"active"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	// Slack is the line a message carries: names and numbers only.
	Slack string `json:"slack"`
	// Object names what it is about, for messages ("ORDERS › worker",
	// "nats-1"; "" for the cluster).
	Object    string    `json:"object"`
	Account   string    `json:"account"`
	Stream    string    `json:"stream"`
	Consumer  string    `json:"consumer"`
	Server    string    `json:"server"`
	FirstSeen time.Time `json:"first_seen"`
}

func (f Finding) id() string { return f.Rule + "\x00" + f.Key }

// ConsumerSample is one sample of a consumer (queue_consumer_samples).
type ConsumerSample struct {
	TS           time.Time
	Pending      int64
	Redelivered  int64
	Delivered    int64
	AckPending   int64
	Waiting      int64
	LastDelivery *time.Time
	LastAck      *time.Time
}

// ServerSample is one sample of a server (queue_server_samples).
type ServerSample struct {
	TS            time.Time
	Up            bool
	SlowConsumers *int64
}

// ReaderID names a consumer.
type ReaderID struct{ Account, Stream, Name string }

// DestID names a stream.
type DestID struct{ Account, Name string }

// DiagnoseInput is what the rules read.
type DiagnoseInput struct {
	Now time.Time
	// Interval is the collection interval (how far apart samples are).
	Interval time.Duration
	// Snapshot is what this collection read; nil when nothing was.
	Snapshot *Snapshot
	// Expected servers (the workload's replicas).
	Expected int
	// Failures: the collections in a row that reached the agent and in
	// which no server answered (Streak.Unanswered); FailKind and LastError
	// the last one's.
	Failures  int
	FailKind  string
	LastError string
	// Recent samples, oldest first: of each consumer, and of each server
	// by pod.
	Consumers map[ReaderID][]ConsumerSample
	Servers   map[string][]ServerSample
	// KnownSince: each pod's oldest sample of the last day and a bit.
	KnownSince map[string]time.Time
	// Dropped1h: how far each stream's first sequence moved in the hour.
	Dropped1h map[DestID]int64
	// Rules are the effective alert settings (thresholds).
	Rules map[string]Rule
	// Pods maps a client IP to its pod (nil: none known).
	Pods func(ip string) *PodRef
	// Prev are the findings of the previous evaluation.
	Prev []Finding
}

type diag struct {
	in   DiagnoseInput
	prev map[string]Finding
	out  map[string]Finding
	n    map[string]int
	tol  time.Duration
	// behind: servers named as a replica behind, by server name.
	behind map[string]bool
}

// Diagnose runs every rule on in. What a rule cannot judge this time is
// carried from in.Prev as it was:
//   - nothing read (no snapshot): every finding but collection_failed;
//   - no server answered: every finding but collection_failed and
//     server_down;
//   - a consumer or stream that is missing while the cluster is not
//     healthy or a cut of the snapshot may have left it out (Cuts), or
//     whose numbers are not from its leader: its findings;
//   - a consumer whose samples do not cover a rule's window (a gap): that
//     rule's finding (undecided);
//   - the routes of a server whose /routez was not read: route_down.
func Diagnose(in DiagnoseInput) []Finding {
	d := &diag{in: in, prev: map[string]Finding{}, out: map[string]Finding{}, n: map[string]int{}, behind: map[string]bool{}}
	for _, f := range in.Prev {
		d.prev[f.id()] = f
	}
	d.tol = max(in.Interval+in.Interval/2, 20*time.Second)
	s := in.Snapshot
	switch {
	case s == nil:
		d.collectionFailed()
		d.carry(func(f Finding) bool { return f.Rule != RuleCollectionFailed })
	case s.Health == HealthDown:
		d.collectionFailed()
		d.serverDown()
		d.carry(func(f Finding) bool { return f.Rule != RuleCollectionFailed && f.Rule != RuleServerDown })
	default:
		d.collectionFailed()
		d.truncated()
		d.serverDown()
		d.routeDown()
		d.replicas()
		d.restarts()
		d.storage()
		d.versions()
		d.slowConsumers()
		d.streams()
		d.consumers()
		d.carry(d.unjudged)
	}
	out := make([]Finding, 0, len(d.out))
	for _, f := range d.out {
		out = append(out, f)
	}
	SortFindings(out)
	return out
}

var sevRank = map[string]int{SevCrit: 0, SevWarn: 1, SevInfo: 2}

// SortFindings orders findings by severity, then rule and key.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if a, b := sevRank[fs[i].Severity], sevRank[fs[j].Severity]; a != b {
			return a < b
		}
		if fs[i].Rule != fs[j].Rule {
			return fs[i].Rule < fs[j].Rule
		}
		return fs[i].Key < fs[j].Key
	})
}

// first is when the condition of the finding id was first seen: since, or
// earlier when the previous evaluation already had it.
func (d *diag) first(rule, key string, since time.Time) time.Time {
	if p, ok := d.prev[rule+"\x00"+key]; ok && p.FirstSeen.Before(since) {
		return p.FirstSeen
	}
	return since
}

// add records f, active when its condition has held for hold.
func (d *diag) add(f Finding, hold time.Duration) {
	if d.n[f.Rule] >= MaxFindingsPerRule {
		return
	}
	if f.FirstSeen.IsZero() {
		f.FirstSeen = d.first(f.Rule, f.Key, d.in.Now)
	}
	f.Active = !d.in.Now.Before(f.FirstSeen.Add(hold))
	if f.Slack == "" {
		f.Slack = f.Title
	}
	d.n[f.Rule]++
	d.out[f.id()] = f
}

// carry keeps the previous findings that keep says this evaluation could
// not judge.
func (d *diag) carry(keep func(Finding) bool) {
	for id, f := range d.prev {
		if _, ok := d.out[id]; !ok && keep(f) {
			d.out[id] = f
		}
	}
}

// unjudged: a finding about a consumer or a stream that is missing from a
// cluster that is not healthy or from a snapshot whose cut may have left it
// out, or whose numbers are not from its leader. A snapshot cut by a limit,
// a memory bound or a read a server could not give may have left the
// object out, so its findings stay: they do not resolve and reopen with
// the next full collection (docs/security-review-v0.9.md finding 14). A
// cut that could not have left it out (connections only, or other
// accounts) does not keep them (finding 16): a stream or consumer that was
// deleted resolves.
func (d *diag) unjudged(f Finding) bool {
	s := d.in.Snapshot
	missing := func(stream bool) bool { return s.Health != HealthHealthy || s.mayMiss(f.Account, stream) }
	switch f.Rule {
	case RuleConsumerStuck, RuleConsumerLag, RuleConsumerInactive, RuleRedeliveryStorm:
		for _, r := range s.Readers {
			if r.Account == f.Account && r.Destination == f.Stream && r.Name == f.Consumer {
				return !r.FromLeader
			}
		}
		return missing(false)
	case RuleStreamLimit, RuleReplicaBehind:
		if f.Stream == "" {
			return false // the meta cluster
		}
		for _, x := range s.Destinations {
			if x.Account == f.Account && x.Name == f.Stream {
				return !x.FromLeader
			}
		}
		return missing(true)
	}
	return false
}

func (d *diag) minutes(alert string) time.Duration {
	return time.Duration(get(d.in.Rules, alert, ParamMinutes) * float64(time.Minute))
}

// ---- collection and servers

func (d *diag) collectionFailed() {
	in := d.in
	n := int(get(in.Rules, AlertCollectionFailed, ParamAttempts))
	if in.Failures < max(n, 1) || in.FailKind == "" || in.FailKind == FailAgentOffline {
		return
	}
	why := "no server answered"
	if in.FailKind == FailError {
		why = "the collection failed"
	}
	detail := upperFirst(why)
	if in.LastError != "" {
		detail += ": " + clip(in.LastError, 200)
	}
	detail += ". Olympos shows what it read last."
	title := fmt.Sprintf("Collection failed %d times in a row", in.Failures)
	d.add(Finding{Rule: RuleCollectionFailed, Severity: SevCrit, Title: title, Detail: detail,
		Slack: fmt.Sprintf("%d collections in a row: %s", in.Failures, why)}, 0)
}

// truncated: what the collection left out to stay within its limits, or
// because a server that answers could not give it.
func (d *diag) truncated() {
	s := d.in.Snapshot
	if len(s.Truncated) == 0 {
		return
	}
	d.add(Finding{Rule: RuleCollectionTruncated, Severity: SevWarn, Title: "Partly collected: " + strings.Join(s.Truncated, "; "),
		Detail: "Olympos keeps what fits within its limits for one NATS cluster and leaves the rest out, as it does what a server that " +
			"answers could not give (an answer over the agent's 8 MiB cap, a read that failed): what was left out is not shown, " +
			"sampled or diagnosed again, and the findings it had stay as they were. The limits are in the server's configuration " +
			"(queues.maxStreams, queues.maxConsumers, queues.maxAccounts, queues.maxConnections; docs/configuration.md)."}, 0)
}

func (d *diag) expected() int {
	if s := d.in.Snapshot; s != nil && s.Cluster.ServersExpected > 0 {
		return s.Cluster.ServersExpected
	}
	return d.in.Expected
}

func (d *diag) serverDown() {
	s := d.in.Snapshot
	exp := d.expected()
	if exp <= 0 || s.Cluster.ServersUp >= exp {
		return
	}
	// How long fewer servers than expected answered: the newest run of
	// collections with fewer servers up.
	up := map[time.Time]int{}
	for _, ss := range d.in.Servers {
		for _, x := range ss {
			if _, ok := up[x.TS]; !ok {
				up[x.TS] = 0
			}
			if x.Up {
				up[x.TS]++
			}
		}
	}
	ts := make([]time.Time, 0, len(up))
	for t := range up {
		ts = append(ts, t)
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].After(ts[j]) })
	since := d.in.Now
	for _, t := range ts {
		if up[t] >= exp {
			break
		}
		since = t
	}
	var down []string
	for _, n := range s.Nodes {
		if !n.Up {
			x := n.Pod
			if n.Error != "" {
				x += " (" + clip(n.Error, 80) + ")"
			}
			down = append(down, x)
		}
	}
	missing := exp - len(s.Nodes)
	first := d.first(RuleServerDown, "", since)
	detail := ""
	if len(down) > 0 {
		detail = "Not answering: " + strings.Join(down, ", ") + "."
	}
	if missing > 0 {
		detail = strings.TrimSpace(detail + " " + fmt.Sprintf("%s of the %d replicas.", plural(missing, "pod is missing", "pods are missing"), exp))
	}
	d.add(Finding{Rule: RuleServerDown, Severity: SevCrit, FirstSeen: first,
		Title:  fmt.Sprintf("%d of %d servers answer, for %s", s.Cluster.ServersUp, exp, span(d.in.Now.Sub(first))),
		Detail: detail,
		Slack:  fmt.Sprintf("%d of %d servers up", s.Cluster.ServersUp, exp)}, d.minutes(AlertServerDown))
}

func (d *diag) routeDown() {
	s := d.in.Snapshot
	if d.expected() <= 1 {
		return
	}
	upNames := map[string]bool{}
	for _, n := range s.Nodes {
		if n.Up && n.Name != "" {
			upNames[n.Name] = true
		}
	}
	var lines []string
	pairs := 0
	unread := false
	for _, n := range s.Nodes {
		if !n.Up || n.Name == "" {
			continue
		}
		nd := decode[natsNode](n.Details)
		if nd.RoutesUnread {
			// Its routes were not read: they are not missing.
			unread = true
			continue
		}
		has := map[string]bool{}
		for _, p := range nd.RoutePeers {
			has[p] = true
		}
		var missing []string
		for name := range upNames {
			if name != n.Name && !has[name] {
				missing = append(missing, name)
			}
		}
		if len(missing) == 0 {
			continue
		}
		sort.Strings(missing)
		pairs += len(missing)
		lines = append(lines, n.Name+" has no route to "+strings.Join(missing, ", "))
	}
	if len(lines) == 0 {
		if unread {
			// Cannot judge: the finding stays as it was.
			d.carry(func(f Finding) bool { return f.Rule == RuleRouteDown })
		}
		return
	}
	sort.Strings(lines)
	first := d.first(RuleRouteDown, "", d.in.Now)
	d.add(Finding{Rule: RuleRouteDown, Severity: SevWarn, FirstSeen: first,
		Title:  fmt.Sprintf("%s down between servers that answer, for %s", plural(pairs, "route", "routes"), span(d.in.Now.Sub(first))),
		Detail: upperFirst(strings.Join(lines, "; ")) + ". Messages between them take another path or none.",
		Slack:  strings.Join(lines, "; ")}, d.minutes(AlertRouteDown))
}

func (d *diag) restarts() {
	s := d.in.Snapshot
	for _, n := range s.Nodes {
		if !n.Up || n.StartedAt == nil || d.in.Now.Sub(*n.StartedAt) > restartWindow {
			continue
		}
		known, ok := d.in.KnownSince[n.Pod]
		if !ok || !known.Before(n.StartedAt.Add(-d.tol)) {
			continue // first seen with this start: a new server, not a restart
		}
		name := nodeName(n)
		detail := "All its stream replicas are current again."
		if d.behind[name] {
			detail = "Some stream replicas on it are not current yet."
		}
		d.add(Finding{Rule: RuleServerRestart, Key: n.Pod, Severity: SevInfo, Server: n.Pod, Object: name,
			Title:  fmt.Sprintf("%s restarted %s ago", name, span(d.in.Now.Sub(*n.StartedAt))),
			Detail: detail}, 0)
	}
}

func (d *diag) storage() {
	pctAt := get(d.in.Rules, AlertStorageHigh, ParamPercent)
	for _, n := range d.in.Snapshot.Nodes {
		if !n.Up || n.StorageMax <= 0 {
			continue
		}
		p := float64(n.StorageUsed) / float64(n.StorageMax) * 100
		if p < pctAt {
			continue
		}
		sev := SevWarn
		if p >= storageCrit {
			sev = SevCrit
		}
		name := nodeName(n)
		d.add(Finding{Rule: RuleStorageHigh, Key: n.Pod, Severity: sev, Server: n.Pod, Object: name,
			Title:  fmt.Sprintf("JetStream store of %s at %s %%", name, pct1(p)),
			Detail: fmt.Sprintf("%s used of %s. Streams on it stop taking messages at the limit.", ibytes(n.StorageUsed), ibytes(n.StorageMax)),
			Slack:  fmt.Sprintf("%s: JetStream store at %s %% (%s of %s)", name, pct1(p), ibytes(n.StorageUsed), ibytes(n.StorageMax))}, 0)
	}
}

func (d *diag) versions() {
	by := map[string][]string{}
	for _, n := range d.in.Snapshot.Nodes {
		if n.Up && n.Version != "" {
			by[n.Version] = append(by[n.Version], nodeName(n))
		}
	}
	if len(by) < 2 {
		return
	}
	vs := make([]string, 0, len(by))
	for v := range by {
		vs = append(vs, v)
	}
	sort.Strings(vs)
	parts := make([]string, 0, len(vs))
	for _, v := range vs {
		sort.Strings(by[v])
		parts = append(parts, v+" ("+strings.Join(by[v], ", ")+")")
	}
	d.add(Finding{Rule: RuleVersionSkew, Severity: SevInfo, Title: "Servers run different NATS versions",
		Detail: strings.Join(parts, ", ") + ". Fine during an upgrade; finish it."}, 0)
}

// slowConsumers: a server whose slow_consumers counter grew within the
// slow consumer alert's minutes. The connections it closed as slow
// consumers (Snapshot.SlowClients) name the clients.
func (d *diag) slowConsumers() {
	s := d.in.Snapshot
	w := d.minutes(AlertSlowConsumer)
	from := d.in.Now.Add(-w)
	pods := make([]string, 0, len(d.in.Servers))
	for p := range d.in.Servers {
		pods = append(pods, p)
	}
	sort.Strings(pods)
	names := map[string]string{}
	for _, n := range s.Nodes {
		names[n.Pod] = nodeName(n)
	}
	for _, pod := range pods {
		ss := d.in.Servers[pod]
		var events int64
		var firstEvent time.Time
		var last *int64
		for _, x := range ss {
			if !x.Up || x.SlowConsumers == nil {
				continue
			}
			if last != nil && x.TS.After(from) {
				inc := *x.SlowConsumers - *last
				if inc < 0 { // the server restarted
					inc = *x.SlowConsumers
				}
				if inc > 0 {
					events += inc
					if firstEvent.IsZero() {
						firstEvent = x.TS
					}
				}
			}
			last = x.SlowConsumers
		}
		if events == 0 {
			continue
		}
		name := names[pod]
		if name == "" {
			name = pod
		}
		// The title and the Slack line name the clients only: they go out
		// in messages (SPEC §14: names and numbers, never a client IP).
		// The detail, shown on the page only, adds the IPs.
		var names, withIP []string
		why := ""
		for _, c := range s.SlowClients {
			if c.Node != pod || c.Stop == nil || c.Stop.Before(from) {
				continue
			}
			who := c.Name
			if who == "" {
				who = "an unnamed client"
			}
			names = appendOnce(names, who)
			if c.IP != "" {
				who += " (" + c.IP + ")"
			}
			withIP = appendOnce(withIP, who)
			if why == "" {
				why = slowReason(c.Reason)
			}
		}
		title := fmt.Sprintf("%s on %s in the last %s", plural(int(events), "slow consumer event", "slow consumer events"), name, span(w))
		detail := "The server dropped messages for a client that did not read fast enough and closed its connection."
		slack := fmt.Sprintf("%s: %s in %s", name, plural(int(events), "slow consumer event", "slow consumer events"), span(w))
		if len(names) > 0 {
			title = fmt.Sprintf("%s for %s", plural(int(events), "slow consumer event", "slow consumer events"), listOf(names, 3))
			detail = fmt.Sprintf("On %s: %s; the server closed the connection and its messages were dropped. Clients: %s.", name, why,
				listOf(withIP, 3))
			slack += " (" + listOf(names, 3) + ")"
		}
		d.add(Finding{Rule: RuleSlowConsumer, Key: pod, Severity: SevWarn, Server: pod, Object: name,
			FirstSeen: d.first(RuleSlowConsumer, pod, firstEvent), Title: title, Detail: detail, Slack: slack}, 0)
	}
}

// slowReason says in words why NATS closed a slow consumer.
func slowReason(reason string) string {
	switch {
	case strings.Contains(reason, "Pending Bytes"):
		return "its pending bytes hit the server's limit"
	case strings.Contains(reason, "Write Deadline"):
		return "a write to it took longer than the server's write deadline"
	}
	return "it was a slow consumer"
}

// ---- streams

// replicas: the replicas the leader sees behind, the meta cluster's, and
// the streams with one replica on a cluster of several servers.
func (d *diag) replicas() {
	s := d.in.Snapshot
	hold := d.minutes(AlertReplicaBehind)
	cd := decode[natsCluster](s.Cluster.Details)
	if cd.JetStream && d.expected() > 1 {
		switch {
		case cd.MetaLeader == "" && s.Cluster.ServersUp > 0:
			d.add(Finding{Rule: RuleReplicaBehind, Key: "meta", Severity: SevCrit, Object: "meta cluster",
				Title:  "The JetStream meta cluster has no leader",
				Detail: "No server says it leads the meta cluster: streams and consumers cannot be created, changed or deleted until one does."}, hold)
		case cd.MetaFromLeader:
			var behind []string
			for _, p := range cd.MetaPeers {
				if !p.Current || p.Offline {
					behind = append(behind, peerText(p))
					d.behind[p.Name] = true
				}
			}
			if len(behind) > 0 {
				size := max(cd.MetaClusterSize, len(cd.MetaPeers)+1)
				current := size - len(behind)
				sev := SevWarn
				if current <= size/2 {
					sev = SevCrit
				}
				d.add(Finding{Rule: RuleReplicaBehind, Key: "meta", Severity: sev, Object: "meta cluster",
					Title:  fmt.Sprintf("JetStream meta cluster: %d of %d peers current", current, size),
					Detail: "Not current: " + strings.Join(behind, ", ") + "."}, hold)
			}
		}
	}
	r1 := 0
	for _, x := range s.Destinations {
		if x.Replicas == 1 {
			r1++
		}
		if x.Replicas <= 1 || !x.FromLeader {
			continue
		}
		sd := decode[natsStream](x.Details)
		var behind []string
		for _, p := range sd.Peers {
			if !p.Current || p.Offline {
				behind = append(behind, peerText(p))
				d.behind[p.Name] = true
			}
		}
		if len(behind) == 0 {
			continue
		}
		current := x.Replicas - len(behind)
		sev, title := SevWarn, fmt.Sprintf("Stream %s: %d of %d replicas current", x.Name, current, x.Replicas)
		detail := "Not current: " + strings.Join(behind, ", ") + ". Read from the leader, " + x.Leader + "."
		if current <= x.Replicas/2 {
			sev = SevCrit
			title = fmt.Sprintf("Stream %s has no quorum: %d of %d replicas current", x.Name, current, x.Replicas)
			detail += " Without a quorum the stream takes no new messages."
		}
		d.add(Finding{Rule: RuleReplicaBehind, Key: "stream:" + x.Account + "/" + x.Name, Severity: sev, Account: x.Account, Stream: x.Name,
			Object: x.Name, Title: title, Detail: detail,
			Slack: fmt.Sprintf("%s: %d of %d replicas current", x.Name, current, x.Replicas)}, hold)
	}
	if r1 > 0 && d.expected() > 1 {
		d.add(Finding{Rule: RuleStreamR1, Severity: SevInfo,
			Title:  fmt.Sprintf("%s with one replica on a %d-server cluster", plural(r1, "stream", "streams"), d.expected()),
			Detail: "An R1 stream is unavailable while its server is down or restarts. Fine for data you can lose; use R3 otherwise."}, 0)
	}
}

func peerText(p Peer) string {
	s := p.Name
	switch {
	case p.Offline:
		s += " (offline)"
	case p.Lag > 0:
		s += fmt.Sprintf(" (%s behind)", plural(int(min(p.Lag, 1<<31-1)), "operation", "operations"))
	}
	return s
}

func (d *diag) streams() {
	s := d.in.Snapshot
	at := get(d.in.Rules, AlertStreamLimit, ParamPercent)
	for _, x := range s.Destinations {
		if !x.FromLeader {
			continue
		}
		sd := decode[natsStream](x.Details)
		p, by := limitPct(x, sd.FirstTS, d.in.Now)
		if p == nil || *p < at {
			continue
		}
		of := map[string]string{
			"messages": fmt.Sprintf("%s of %s messages", thousands(x.Messages), thousands(x.MaxMessages)),
			"bytes":    fmt.Sprintf("%s of %s", ibytes(x.Bytes), ibytes(x.MaxBytes)),
			"age":      "oldest message near max age " + span(x.MaxAge),
		}[by]
		limitName := map[string]string{"messages": "max messages", "bytes": "max bytes", "age": "max age"}[by]
		sev, detail := SevWarn, upperFirst(of)+"."
		switch sd.Discard {
		case "old":
			if n, ok := d.in.Dropped1h[DestID{x.Account, x.Name}]; ok && n > 0 {
				detail += fmt.Sprintf(" Discard old: the oldest messages are being dropped (%s in the last hour).", thousands(n))
			} else {
				detail += " Discard old: the oldest messages go first at the limit."
			}
		case "new":
			detail += " Discard new: new messages are refused at the limit."
			if *p >= 100 {
				sev = SevCrit
			}
		}
		if by == "age" {
			detail = "The oldest message is near the max age (" + span(x.MaxAge) + "): it expires soon. This is how a stream with a max age works; check the other limits."
			sev = SevInfo
		}
		d.add(Finding{Rule: RuleStreamLimit, Key: x.Account + "/" + x.Name, Severity: sev, Account: x.Account, Stream: x.Name, Object: x.Name,
			Title:  fmt.Sprintf("Stream %s at %s %% of %s", x.Name, pct1(*p), limitName),
			Detail: detail,
			Slack:  fmt.Sprintf("%s at %s %% of %s (%s)", x.Name, pct1(*p), limitName, of)}, 0)
	}
}

// ---- consumers

func (d *diag) consumers() {
	s := d.in.Snapshot
	for _, r := range s.Readers {
		if !r.FromLeader {
			continue
		}
		id := ReaderID{r.Account, r.Destination, r.Name}
		ss := d.in.Consumers[id]
		// A consumer deleted and created again with the same name keeps
		// its samples (they are kept by name): only those since it was
		// created count.
		if c := decode[natsReader](r.Details).Created; c != nil {
			i := sort.Search(len(ss), func(i int) bool { return !ss[i].TS.Before(*c) })
			ss = ss[i:]
		}
		d.stuck(r, ss)
		d.lag(r, ss)
		d.redelivery(r, ss)
		d.inactive(r)
	}
}

func consumerKey(r Reader) string { return r.Account + "/" + r.Destination + "/" + r.Name }
func consumerObject(r Reader) string {
	return r.Destination + " › " + r.Name
}

// sinceCreated is t, or the consumer's creation when that is later: a
// finding of an earlier consumer of the same name does not carry over.
func sinceCreated(r Reader, t time.Time) time.Time {
	if c := decode[natsReader](r.Details).Created; c != nil && c.After(t) {
		return *c
	}
	return t
}

func (d *diag) consumerFinding(rule, sev string, r Reader) Finding {
	return Finding{Rule: rule, Key: consumerKey(r), Severity: sev, Account: r.Account, Stream: r.Destination, Consumer: r.Name,
		Object: consumerObject(r)}
}

// window is the samples of the last w, and whether they reach back far
// enough to judge it.
func (d *diag) window(ss []ConsumerSample, w time.Duration) ([]ConsumerSample, bool) {
	from := d.in.Now.Add(-w)
	i := sort.Search(len(ss), func(i int) bool { return !ss[i].TS.Before(from.Add(-d.tol)) })
	ss = ss[i:]
	return ss, len(ss) >= 3 && !ss[0].TS.After(from.Add(d.tol))
}

// undecided keeps the previous finding of rule about r when its window
// cannot be judged: the samples do not reach back far enough, after a gap
// in them (its server did not answer for a while, say). Like a cut
// snapshot, a gap is no reason to resolve it; it is judged again once the
// samples cover the window. A consumer created since is another one (its
// samples start then): the finding does not carry over.
func (d *diag) undecided(rule string, r Reader) {
	f, ok := d.prev[rule+"\x00"+consumerKey(r)]
	if !ok {
		return
	}
	if c := decode[natsReader](r.Details).Created; c != nil && c.After(f.FirstSeen) {
		return
	}
	d.out[f.id()] = f
}

// stuck: ack pending at max_ack_pending for the alert's minutes, and the
// last ack older than the last delivery by as long (a consumer that never
// acked has no last ack, which counts as older).
func (d *diag) stuck(r Reader, ss []ConsumerSample) {
	w := d.minutes(AlertConsumerStuck)
	if r.MaxInFlight <= 0 || r.InFlight < r.MaxInFlight || r.LastDelivery == nil || len(ss) == 0 {
		return
	}
	if r.LastAck != nil && r.LastDelivery.Sub(*r.LastAck) < w {
		return
	}
	// The newest run of samples at the maximum.
	since := time.Time{}
	for i := len(ss) - 1; i >= 0 && ss[i].AckPending >= r.MaxInFlight; i-- {
		since = ss[i].TS
	}
	if since.IsZero() {
		return
	}
	f := d.consumerFinding(RuleConsumerStuck, SevCrit, r)
	f.FirstSeen = sinceCreated(r, d.first(f.Rule, f.Key, since))
	at := span(d.in.Now.Sub(f.FirstSeen))
	lastAck := "never acked"
	slackAck := "no ack yet"
	if r.LastAck != nil {
		lastAck = "last ack " + span(d.in.Now.Sub(*r.LastAck)) + " ago"
		slackAck = lastAck
	}
	f.Title = fmt.Sprintf("%s is stuck on acks", consumerObject(r))
	f.Detail = fmt.Sprintf("Ack pending %s (max) for %s · %s pending · last delivery %s ago, %s · %s. Looks stuck on acks, not slow on delivery.",
		thousands(r.InFlight), at, thousands(r.Backlog), span(d.in.Now.Sub(*r.LastDelivery)), lastAck, d.clientsText(r))
	f.Slack = fmt.Sprintf("%s: ack pending %s/%s for %s, %s, %s pending", consumerObject(r), thousands(r.InFlight),
		thousands(r.MaxInFlight), at, slackAck, thousands(r.Backlog))
	d.add(f, w)
}

// clientsText names who reads a consumer: a push consumer's bound clients
// and their pods, a pull consumer's waiting pull requests (NATS does not
// say which connections a pull consumer serves).
func (d *diag) clientsText(r Reader) string {
	if decode[natsReader](r.Details).Type != "push" {
		return plural(int(min(r.Waiting, 1<<31-1)), "waiting pull request", "waiting pull requests")
	}
	if len(r.Clients) == 0 {
		return "no client bound"
	}
	var names []string
	for _, c := range r.Clients {
		n := c.Name
		if n == "" {
			n = "unnamed"
		}
		if d.in.Pods != nil {
			if p := d.in.Pods(c.IP); p != nil {
				n += " (pod " + p.Namespace + "/" + p.Name + ")"
			}
		}
		names = append(names, n)
	}
	return "delivers to " + listOf(names, 3)
}

// lag: pending above the alert's threshold and rising over its minutes
// (in at least 80 % of the sample intervals, and higher at the end).
func (d *diag) lag(r Reader, ss []ConsumerSample) {
	w := d.minutes(AlertConsumerLag)
	floor := int64(get(d.in.Rules, AlertConsumerLag, ParamPending))
	if r.Backlog <= floor {
		return
	}
	ws, ok := d.window(ss, w)
	if !ok {
		d.undecided(RuleConsumerLag, r)
		return
	}
	rising := 0
	for i := 1; i < len(ws); i++ {
		if ws[i].Pending > ws[i-1].Pending {
			rising++
		}
	}
	first, last := ws[0], ws[len(ws)-1]
	if last.Pending <= first.Pending || float64(rising) < lagRising*float64(len(ws)-1) {
		return
	}
	f := d.consumerFinding(RuleConsumerLag, SevWarn, r)
	f.FirstSeen = sinceCreated(r, d.first(f.Rule, f.Key, first.TS))
	grows := span(d.in.Now.Sub(f.FirstSeen))
	f.Title = fmt.Sprintf("%s: pending grows for %s", consumerObject(r), grows)
	delivery := "no delivery yet"
	if r.LastDelivery != nil {
		delivery = "last delivery " + span(d.in.Now.Sub(*r.LastDelivery)) + " ago"
	}
	f.Detail = fmt.Sprintf("%s pending, +%s in the last %s · ack pending %s · %s · %s.", thousands(r.Backlog),
		thousands(last.Pending-first.Pending), span(w), ackPendingText(r), delivery, d.clientsText(r))
	f.Slack = fmt.Sprintf("%s: %s pending, +%s in %s", consumerObject(r), thousands(r.Backlog), thousands(last.Pending-first.Pending), span(w))
	d.add(f, 0)
}

func ackPendingText(r Reader) string {
	if r.MaxInFlight > 0 {
		return thousands(r.InFlight) + " / " + thousands(r.MaxInFlight)
	}
	return thousands(r.InFlight)
}

// redelivery: redelivered grows by more than 10 % of the deliveries, in at
// least 80 % of the sample intervals of the last 5 minutes.
func (d *diag) redelivery(r Reader, ss []ConsumerSample) {
	ws, ok := d.window(ss, redeliveryWindow)
	if !ok {
		d.undecided(RuleRedeliveryStorm, r)
		return
	}
	storm := 0
	for i := 1; i < len(ws); i++ {
		dr, dd := ws[i].Redelivered-ws[i-1].Redelivered, ws[i].Delivered-ws[i-1].Delivered
		if dr > 0 && float64(dr) > redeliveryShare*float64(dd) {
			storm++
		}
	}
	first, last := ws[0], ws[len(ws)-1]
	dr, dd := last.Redelivered-first.Redelivered, last.Delivered-first.Delivered
	if dr < redeliveryMin || float64(storm) < lagRising*float64(len(ws)-1) {
		return
	}
	f := d.consumerFinding(RuleRedeliveryStorm, SevWarn, r)
	f.FirstSeen = sinceCreated(r, d.first(f.Rule, f.Key, first.TS))
	share := "every delivery"
	if dd > 0 {
		share = pct1(float64(dr)/float64(dd)*100) + " % of the deliveries"
	}
	f.Title = fmt.Sprintf("%s: redelivery storm", consumerObject(r))
	f.Detail = fmt.Sprintf("Redelivered +%s in the last %s, %s · ack wait %s, max deliver %s. Messages time out before they are acked.",
		thousands(dr), span(redeliveryWindow), share, orNone(decode[natsReader](r.Details).AckWait), maxDeliverText(decode[natsReader](r.Details).MaxDeliver))
	f.Slack = fmt.Sprintf("%s: redelivered +%s in %s", consumerObject(r), thousands(dr), span(redeliveryWindow))
	d.add(f, 0)
}

func maxDeliverText(n int64) string {
	if n <= 0 {
		return "unlimited"
	}
	return thousands(n)
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// inactive: pending messages and no delivery for longer than the
// consumer's inactive_threshold, or a day without one.
func (d *diag) inactive(r Reader) {
	if r.Backlog <= 0 {
		return
	}
	rd := decode[natsReader](r.Details)
	limit := inactiveDefault
	if s := seconds(rd.InactiveThreshold); s > 0 {
		limit = time.Duration(s) * time.Second
	}
	last := r.LastDelivery
	if last == nil {
		last = rd.Created
	}
	if last == nil || d.in.Now.Sub(*last) <= limit {
		return
	}
	f := d.consumerFinding(RuleConsumerInactive, SevInfo, r)
	f.FirstSeen = d.first(f.Rule, f.Key, last.Add(limit))
	what := "durable"
	if !rd.Durable {
		what = "ephemeral: a leftover of a client that went away?"
	}
	since := "no delivery for " + span(d.in.Now.Sub(*last))
	if r.LastDelivery == nil {
		since = "no delivery since it was created " + span(d.in.Now.Sub(*last)) + " ago"
	}
	f.Title = fmt.Sprintf("%s is inactive", consumerObject(r))
	f.Detail = fmt.Sprintf("%s with %s pending (%s).", upperFirst(since), thousands(r.Backlog), what)
	f.Slack = fmt.Sprintf("%s: %s, %s pending", consumerObject(r), since, thousands(r.Backlog))
	d.add(f, 0)
}

// ConsumerState is a consumer's state on the screens: ok, or the first of
// stuck, redelivery, lag and inactive that an active finding says.
func ConsumerState(fs []Finding) string {
	order := []struct{ rule, state string }{
		{RuleConsumerStuck, "stuck"}, {RuleRedeliveryStorm, "redelivery"}, {RuleConsumerLag, "lag"}, {RuleConsumerInactive, "inactive"},
	}
	for _, o := range order {
		for _, f := range fs {
			if f.Active && f.Rule == o.rule {
				return o.state
			}
		}
	}
	return "ok"
}

// ---- text

// thousands writes n with thousands separators: 48,210.
func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// span is a duration in words, rounded down: 3 s, 42 min, 5 h, 2 d.
func span(d time.Duration) string {
	switch {
	case d < 0:
		return "0 s"
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d/time.Hour))
	}
	return fmt.Sprintf("%d d", int(d/(24*time.Hour)))
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return thousands(int64(n)) + " " + many
}

func pct1(p float64) string {
	if p >= 10 || p == float64(int(p)) {
		return strconv.Itoa(int(p))
	}
	return strconv.FormatFloat(p, 'f', 1, 64)
}

// ibytes is a size in binary units: 21.4 GiB.
func ibytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// listOf joins up to n names, then "and N more".
func listOf(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" and %d more", len(xs)-n)
}

func appendOnce(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}
