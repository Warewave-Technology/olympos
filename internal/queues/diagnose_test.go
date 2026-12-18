package queues

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Fixtures of the diagnosis rules (docs/design/queues-nats.md › Diagnoses):
// each rule has a positive and a negative case; the stuck-on-acks case is
// the one queues-cluster.html draws.

var t0 = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

const step = 30 * time.Second

func js(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func tp(t time.Time) *time.Time { return &t }

func i64(v int64) *int64 { return &v }

// node is an up server n<i> with routes to the other up servers.
func node(name string, peers ...string) Node {
	return Node{Pod: name, Name: name, Up: true, Healthy: true, Version: "2.11.4", StartedAt: tp(t0.Add(-90 * 24 * time.Hour)),
		StorageUsed: 20 << 30, StorageMax: 40 << 30, Details: js(natsNode{Cluster: "c", RoutePeers: peers, JetStream: true})}
}

// cluster3 is a healthy 3-server cluster whose meta leader sees its peers
// current.
func cluster3() *Snapshot {
	return &Snapshot{Health: HealthHealthy,
		Cluster: Cluster{ServersUp: 3, ServersExpected: 3, Version: "2.11.4", Details: js(natsCluster{JetStream: true, MetaLeader: "n2",
			MetaFromLeader: true, MetaClusterSize: 3, MetaPeers: []Peer{{Name: "n1", Current: true}, {Name: "n3", Current: true}}})},
		Nodes: []Node{node("n1", "n2", "n3"), node("n2", "n1", "n3"), node("n3", "n1", "n2")}}
}

func input(s *Snapshot) DiagnoseInput {
	return DiagnoseInput{Now: t0, Interval: step, Snapshot: s, Expected: 3, Rules: DefaultRules(),
		Consumers: map[ReaderID][]ConsumerSample{}, Servers: map[string][]ServerSample{}}
}

// samples are one consumer's samples every 30 s from t0-d to t0, made by f
// at each time.
func samples(d time.Duration, f func(at time.Time, i int) ConsumerSample) []ConsumerSample {
	var out []ConsumerSample
	i := 0
	for at := t0.Add(-d); !at.After(t0); at = at.Add(step) {
		s := f(at, i)
		s.TS = at
		out = append(out, s)
		i++
	}
	return out
}

func find(fs []Finding, rule string) *Finding {
	for i := range fs {
		if fs[i].Rule == rule {
			return &fs[i]
		}
	}
	return nil
}

func active(fs []Finding, rule string) *Finding {
	if f := find(fs, rule); f != nil && f.Active {
		return f
	}
	return nil
}

// ordersWorker is the mockup's pull consumer: 48,210 pending, ack pending
// 1,000 of 1,000, last delivery 3 s ago, last ack 42 min ago, 12 waiting.
func ordersWorker() Reader {
	return Reader{Account: "APP", Destination: "ORDERS", Name: "orders-worker", Backlog: 48210, InFlight: 1000, MaxInFlight: 1000,
		Redelivered: 6104, Waiting: 12, LastDelivery: tp(t0.Add(-3 * time.Second)), LastAck: tp(t0.Add(-42 * time.Minute)), FromLeader: true,
		Details: js(natsReader{Type: "pull", Durable: true, AckPolicy: "explicit", AckWait: "30s"})}
}

func withReader(r Reader, ss []ConsumerSample) DiagnoseInput {
	s := cluster3()
	s.Readers = []Reader{r}
	in := input(s)
	in.Consumers[ReaderID{r.Account, r.Destination, r.Name}] = ss
	return in
}

func atMax(n time.Duration) []ConsumerSample {
	return samples(17*time.Minute, func(at time.Time, _ int) ConsumerSample {
		ack := int64(400)
		if !at.Before(t0.Add(-n)) {
			ack = 1000
		}
		return ConsumerSample{AckPending: ack, Pending: 48210}
	})
}

func TestRuleConsumerStuck(t *testing.T) {
	// The mockup's case, found 42 minutes ago by an earlier evaluation.
	in := withReader(ordersWorker(), atMax(17*time.Minute))
	in.Prev = []Finding{{Rule: RuleConsumerStuck, Key: "APP/ORDERS/orders-worker", FirstSeen: t0.Add(-42 * time.Minute), Active: true}}
	f := active(Diagnose(in), RuleConsumerStuck)
	if f == nil || f.Severity != SevCrit || f.Title != "ORDERS › orders-worker is stuck on acks" || f.Consumer != "orders-worker" {
		t.Fatalf("stuck: %+v", f)
	}
	for _, want := range []string{"Ack pending 1,000 (max) for 42 min", "48,210 pending", "last delivery 3 s ago, last ack 42 min ago",
		"12 waiting pull requests", "Looks stuck on acks"} {
		if !strings.Contains(f.Detail, want) {
			t.Fatalf("detail %q lacks %q", f.Detail, want)
		}
	}
	if strings.Contains(f.Detail, "pod") || strings.Contains(f.Slack, "10.") {
		t.Fatalf("a pull consumer names no pods: %q / %q", f.Detail, f.Slack)
	}

	// At the maximum for 6 minutes with no earlier finding: active.
	if f := active(Diagnose(withReader(ordersWorker(), atMax(6*time.Minute))), RuleConsumerStuck); f == nil {
		t.Fatal("6 min at max")
	}
	// A consumer that never acked counts as acking last.
	r := ordersWorker()
	r.LastAck = nil
	if f := active(Diagnose(withReader(r, atMax(6*time.Minute))), RuleConsumerStuck); f == nil || !strings.Contains(f.Detail, "never acked") {
		t.Fatalf("never acked: %+v", f)
	}
	// A push consumer names its bound clients and their pods.
	r = ordersWorker()
	r.Details = js(natsReader{Type: "push", Durable: true})
	r.Clients = []ClientRef{{Node: "n1", CID: 7, Name: "archiver", IP: "10.0.0.7"}}
	in = withReader(r, atMax(6*time.Minute))
	in.Pods = func(ip string) *PodRef {
		if ip == "10.0.0.7" {
			return &PodRef{Namespace: "shop", Name: "archiver-5d9"}
		}
		return nil
	}
	if f := active(Diagnose(in), RuleConsumerStuck); f == nil || !strings.Contains(f.Detail, "delivers to archiver (pod shop/archiver-5d9)") {
		t.Fatalf("push: %+v", f)
	}

	// Negative: deleted and created again with the same name 2 minutes
	// ago. The samples (kept by name) and the finding of the earlier one
	// do not count (found in the lab).
	r = ordersWorker()
	r.Details = js(natsReader{Type: "pull", Durable: true, Created: tp(t0.Add(-2 * time.Minute))})
	in = withReader(r, atMax(17*time.Minute))
	in.Prev = []Finding{{Rule: RuleConsumerStuck, Key: "APP/ORDERS/orders-worker", FirstSeen: t0.Add(-42 * time.Minute), Active: true}}
	if f := find(Diagnose(in), RuleConsumerStuck); f == nil || f.Active || !f.FirstSeen.Equal(t0.Add(-2*time.Minute)) {
		t.Fatalf("created again: %+v", f)
	}

	// Negative: at the maximum for 3 minutes only (found, not active yet).
	fs := Diagnose(withReader(ordersWorker(), atMax(3*time.Minute)))
	if f := find(fs, RuleConsumerStuck); f == nil || f.Active {
		t.Fatalf("3 min: %+v", f)
	}
	// Negative: acked a minute ago.
	r = ordersWorker()
	r.LastAck = tp(t0.Add(-time.Minute))
	if f := find(Diagnose(withReader(r, atMax(10*time.Minute))), RuleConsumerStuck); f != nil {
		t.Fatalf("recent ack: %+v", f)
	}
	// Negative: below the maximum now.
	r = ordersWorker()
	r.InFlight = 999
	if f := find(Diagnose(withReader(r, atMax(10*time.Minute))), RuleConsumerStuck); f != nil {
		t.Fatalf("below max: %+v", f)
	}
	// Negative: no max_ack_pending.
	r = ordersWorker()
	r.MaxInFlight = 0
	if f := find(Diagnose(withReader(r, atMax(10*time.Minute))), RuleConsumerStuck); f != nil {
		t.Fatalf("no max: %+v", f)
	}
}

func rising(from, by int64, every int) []ConsumerSample {
	return samples(16*time.Minute, func(_ time.Time, i int) ConsumerSample {
		p := from + by*int64(i)
		if every > 1 && i%every != 0 {
			p = from + by*int64(i-i%every)
		}
		return ConsumerSample{Pending: p}
	})
}

func TestRuleConsumerLag(t *testing.T) {
	r := ordersWorker()
	r.InFlight, r.LastAck = 10, tp(t0) // not stuck
	if f := active(Diagnose(withReader(r, rising(12000, 1100, 1))), RuleConsumerLag); f == nil || f.Severity != SevWarn ||
		!strings.Contains(f.Title, "pending grows for") || !strings.Contains(f.Detail, "48,210 pending, +") {
		t.Fatalf("lag: %+v", f)
	}
	// Negative: flat.
	if f := find(Diagnose(withReader(r, rising(48210, 0, 1))), RuleConsumerLag); f != nil {
		t.Fatalf("flat: %+v", f)
	}
	// Negative: rising in only half of the intervals.
	if f := find(Diagnose(withReader(r, rising(12000, 1100, 2))), RuleConsumerLag); f != nil {
		t.Fatalf("half: %+v", f)
	}
	// Negative: at most 1,000 pending.
	small := r
	small.Backlog = 900
	if f := find(Diagnose(withReader(small, rising(100, 50, 1))), RuleConsumerLag); f != nil {
		t.Fatalf("small: %+v", f)
	}
	// Negative: samples of the last 5 minutes only (not enough to judge
	// 15).
	short := rising(12000, 1100, 1)
	short = short[len(short)-10:]
	if f := find(Diagnose(withReader(r, short)), RuleConsumerLag); f != nil {
		t.Fatalf("short: %+v", f)
	}
	// The threshold is the alert's: 15 min at 100,000 pending finds none.
	in := withReader(r, rising(12000, 1100, 1))
	in.Rules[AlertConsumerLag] = Rule{Enabled: true, Params: Params{ParamMinutes: 15, ParamPending: 100000}}
	if f := find(Diagnose(in), RuleConsumerLag); f != nil {
		t.Fatalf("threshold: %+v", f)
	}
}

// TestLagKeptOverAGap: the consumer's stream is on a server that did not
// answer for 5 minutes, so the 15-minute window starts in a gap of samples
// and cannot be judged. The finding the last evaluation had stays as it
// was, as for a cut snapshot; before, it resolved although pending was
// still rising, and opened again minutes later (rc.4 lab test, defect 2).
func TestLagKeptOverAGap(t *testing.T) {
	r := ordersWorker()
	r.InFlight, r.LastAck = 10, tp(t0) // not stuck
	all := rising(12000, 1100, 1)
	// No sample from 15.5 to 10 minutes ago: the window, 15 minutes back,
	// starts in the gap.
	var gap []ConsumerSample
	for _, x := range all {
		if x.TS.Before(t0.Add(-15*time.Minute-30*time.Second)) || x.TS.After(t0.Add(-10*time.Minute)) {
			gap = append(gap, x)
		}
	}
	prev := Finding{Rule: RuleConsumerLag, Key: "APP/ORDERS/orders-worker", Severity: SevWarn, Account: "APP", Stream: "ORDERS",
		Consumer: "orders-worker", Title: "ORDERS › orders-worker: pending grows for 9 min", FirstSeen: t0.Add(-9 * time.Minute), Active: true}
	in := withReader(r, gap)
	in.Prev = []Finding{prev}
	if f := active(Diagnose(in), RuleConsumerLag); f == nil || f.Title != prev.Title || !f.FirstSeen.Equal(prev.FirstSeen) {
		t.Fatalf("the gap resolved the finding: %+v", f)
	}
	// Without a previous finding a gap opens none.
	in.Prev = nil
	if f := find(Diagnose(in), RuleConsumerLag); f != nil {
		t.Fatalf("opened over a gap: %+v", f)
	}
	// A consumer of the same name created since is another one.
	in.Prev = []Finding{prev}
	r.Details = js(natsReader{Type: "pull", Durable: true, Created: tp(t0.Add(-5 * time.Minute))})
	in.Snapshot.Readers = []Reader{r}
	if f := find(Diagnose(in), RuleConsumerLag); f != nil {
		t.Fatalf("carried to a new consumer: %+v", f)
	}
	// The window judged again: pending falls, the finding resolves.
	r = ordersWorker()
	r.InFlight, r.LastAck, r.Backlog = 10, tp(t0), 500
	in = withReader(r, all)
	in.Prev = []Finding{prev}
	if f := find(Diagnose(in), RuleConsumerLag); f != nil {
		t.Fatalf("kept once judged: %+v", f)
	}
}

// TestRedeliveryKeptOverAGap: as for lag, with the 5-minute window.
func TestRedeliveryKeptOverAGap(t *testing.T) {
	r := ordersWorker()
	r.InFlight, r.LastAck = 10, tp(t0)
	after := samples(time.Minute, func(_ time.Time, i int) ConsumerSample {
		return ConsumerSample{Redelivered: 100 + 20*int64(i), Delivered: 1000 + 50*int64(i)}
	})
	prev := Finding{Rule: RuleRedeliveryStorm, Key: "APP/ORDERS/orders-worker", Severity: SevWarn, Title: "ORDERS › orders-worker: redelivery storm",
		FirstSeen: t0.Add(-8 * time.Minute), Active: true}
	in := withReader(r, after)
	in.Prev = []Finding{prev}
	if f := active(Diagnose(in), RuleRedeliveryStorm); f == nil || f.Title != prev.Title {
		t.Fatalf("the gap resolved the finding: %+v", f)
	}
}

func TestRuleConsumerInactive(t *testing.T) {
	r := Reader{Account: "APP", Destination: "ORDERS", Name: "orders-debug-7f3a", Backlog: 8390000, FromLeader: true,
		LastDelivery: tp(t0.Add(-49 * time.Hour)), Details: js(natsReader{Type: "pull", Durable: false})}
	f := active(Diagnose(withReader(r, nil)), RuleConsumerInactive)
	if f == nil || f.Severity != SevInfo || !strings.Contains(f.Detail, "No delivery for 2 d with 8,390,000 pending (ephemeral") {
		t.Fatalf("inactive: %+v", f)
	}
	// Its own inactive_threshold.
	r.LastDelivery = tp(t0.Add(-10 * time.Minute))
	r.Details = js(natsReader{Type: "pull", Durable: true, InactiveThreshold: "5m0s"})
	if f := active(Diagnose(withReader(r, nil)), RuleConsumerInactive); f == nil {
		t.Fatal("threshold 5m")
	}
	// Negative: delivered an hour ago, no threshold.
	r.Details = js(natsReader{Type: "pull", Durable: true})
	r.LastDelivery = tp(t0.Add(-time.Hour))
	if f := find(Diagnose(withReader(r, nil)), RuleConsumerInactive); f != nil {
		t.Fatalf("hour: %+v", f)
	}
	// Negative: nothing pending.
	r.LastDelivery = tp(t0.Add(-72 * time.Hour))
	r.Backlog = 0
	if f := find(Diagnose(withReader(r, nil)), RuleConsumerInactive); f != nil {
		t.Fatalf("empty: %+v", f)
	}
}

func TestRuleRedeliveryStorm(t *testing.T) {
	r := ordersWorker()
	r.InFlight, r.LastAck = 10, tp(t0)
	storm := samples(6*time.Minute, func(_ time.Time, i int) ConsumerSample {
		return ConsumerSample{Redelivered: 100 + 20*int64(i), Delivered: 1000 + 50*int64(i)}
	})
	if f := active(Diagnose(withReader(r, storm)), RuleRedeliveryStorm); f == nil || !strings.Contains(f.Detail, "40 % of the deliveries") {
		t.Fatalf("storm: %+v", f)
	}
	// Negative: one redelivery in a thousand deliveries.
	calm := samples(6*time.Minute, func(_ time.Time, i int) ConsumerSample {
		return ConsumerSample{Redelivered: 100 + int64(i), Delivered: 1000 + 1000*int64(i)}
	})
	if f := find(Diagnose(withReader(r, calm)), RuleRedeliveryStorm); f != nil {
		t.Fatalf("calm: %+v", f)
	}
}

func auditLog(bytes int64, discard string) Destination {
	return Destination{Account: "APP", Name: "AUDIT_LOG", Kind: "stream", Messages: 41000000, Bytes: bytes, MaxBytes: 20 << 30,
		Replicas: 3, Leader: "n1", FromLeader: true,
		Details: js(natsStream{Discard: discard, Peers: []Peer{{Name: "n2", Current: true}, {Name: "n3", Current: true}}})}
}

func TestRuleStreamLimit(t *testing.T) {
	s := cluster3()
	s.Destinations = []Destination{auditLog((20<<30)/100*91, "old")}
	in := input(s)
	in.Dropped1h = map[DestID]int64{{"APP", "AUDIT_LOG"}: 2310}
	f := active(Diagnose(in), RuleStreamLimit)
	if f == nil || f.Title != "Stream AUDIT_LOG at 91 % of max bytes" ||
		!strings.Contains(f.Detail, "Discard old: the oldest messages are being dropped (2,310 in the last hour)") {
		t.Fatalf("limit: %+v", f)
	}
	// Discard new at the limit is critical.
	s.Destinations = []Destination{auditLog(20<<30, "new")}
	if f := active(Diagnose(input(s)), RuleStreamLimit); f == nil || f.Severity != SevCrit || !strings.Contains(f.Detail, "refused") {
		t.Fatalf("discard new: %+v", f)
	}
	// Negative: half full.
	s.Destinations = []Destination{auditLog(10<<30, "old")}
	if f := find(Diagnose(input(s)), RuleStreamLimit); f != nil {
		t.Fatalf("half: %+v", f)
	}
}

func TestRuleReplicaBehind(t *testing.T) {
	s := cluster3()
	d := auditLog(1<<30, "old")
	d.Details = js(natsStream{Peers: []Peer{{Name: "n2", Current: true}, {Name: "n3", Current: false, Lag: 120}}})
	s.Destinations = []Destination{d}
	// Seen now: found, active after 5 minutes.
	if f := find(Diagnose(input(s)), RuleReplicaBehind); f == nil || f.Active || f.Severity != SevWarn {
		t.Fatalf("first sight: %+v", f)
	}
	in := input(s)
	in.Prev = []Finding{{Rule: RuleReplicaBehind, Key: "stream:APP/AUDIT_LOG", FirstSeen: t0.Add(-6 * time.Minute)}}
	f := active(Diagnose(in), RuleReplicaBehind)
	if f == nil || f.Title != "Stream AUDIT_LOG: 2 of 3 replicas current" || !strings.Contains(f.Detail, "n3 (120 operations behind)") {
		t.Fatalf("behind: %+v", f)
	}
	// No quorum: critical.
	d.Details = js(natsStream{Peers: []Peer{{Name: "n2", Offline: true}, {Name: "n3", Current: false}}})
	s.Destinations = []Destination{d}
	if f := find(Diagnose(input(s)), RuleReplicaBehind); f == nil || f.Severity != SevCrit || !strings.Contains(f.Title, "no quorum") {
		t.Fatalf("quorum: %+v", f)
	}
	// Meta cluster.
	s = cluster3()
	s.Cluster.Details = js(natsCluster{JetStream: true, MetaLeader: "n2", MetaFromLeader: true, MetaClusterSize: 3,
		MetaPeers: []Peer{{Name: "n1", Current: true}, {Name: "n3", Offline: true}}})
	if f := find(Diagnose(input(s)), RuleReplicaBehind); f == nil || f.Key != "meta" || !strings.Contains(f.Title, "2 of 3 peers current") {
		t.Fatalf("meta: %+v", f)
	}
	// Negative: every replica current.
	s = cluster3()
	s.Destinations = []Destination{auditLog(1<<30, "old")}
	if f := find(Diagnose(input(s)), RuleReplicaBehind); f != nil {
		t.Fatalf("current: %+v", f)
	}
	// Negative: numbers not from the leader are not judged.
	d = auditLog(1<<30, "old")
	d.FromLeader = false
	d.Details = js(natsStream{Peers: []Peer{{Name: "n3", Current: false}}})
	s.Destinations = []Destination{d}
	if f := find(Diagnose(input(s)), RuleReplicaBehind); f != nil {
		t.Fatalf("follower: %+v", f)
	}
}

func TestRuleStreamR1(t *testing.T) {
	s := cluster3()
	a, b := auditLog(1, "old"), auditLog(1, "old")
	a.Name, a.Replicas = "SEARCH_INDEX", 1
	b.Name, b.Replicas = "CACHE", 1
	s.Destinations = []Destination{a, b, auditLog(1, "old")}
	fs := Diagnose(input(s))
	if f := active(fs, RuleStreamR1); f == nil || f.Severity != SevInfo || f.Title != "2 streams with one replica on a 3-server cluster" {
		t.Fatalf("r1: %+v", f)
	}
	n := 0
	for _, f := range fs {
		if f.Rule == RuleStreamR1 {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("flagged %d times", n)
	}
	// Negative: a single server.
	s.Cluster.ServersExpected, s.Cluster.ServersUp, s.Nodes = 1, 1, s.Nodes[:1]
	in := input(s)
	in.Expected = 1
	if f := find(Diagnose(in), RuleStreamR1); f != nil {
		t.Fatalf("single: %+v", f)
	}
}

func slowSamples(counts ...int64) []ServerSample {
	var out []ServerSample
	for i, c := range counts {
		out = append(out, ServerSample{TS: t0.Add(-time.Duration(len(counts)-1-i) * step * 10), Up: true, SlowConsumers: i64(c)})
	}
	return out
}

func TestRuleSlowConsumer(t *testing.T) {
	s := cluster3()
	s.SlowClients = []ClosedClient{{Node: "n2", Name: "reporting-api", IP: "10.20.4.33", Reason: "Slow Consumer (Pending Bytes)",
		Stop: tp(t0.Add(-2 * time.Minute))}}
	in := input(s)
	// Every 5 minutes: 1, 1, 1, 3 (two events in the last 5 minutes).
	in.Servers["n2"] = slowSamples(1, 1, 1, 3)
	f := active(Diagnose(in), RuleSlowConsumer)
	if f == nil || f.Title != "2 slow consumer events for reporting-api" || f.Server != "n2" ||
		!strings.Contains(f.Detail, "pending bytes hit the server's limit") || !strings.Contains(f.Detail, "reporting-api (10.20.4.33)") ||
		strings.Contains(f.Slack, "10.20.4.33") {
		t.Fatalf("slow: %+v", f)
	}
	// A restart (the counter went down) counts the new value.
	in.Servers["n2"] = slowSamples(1, 5, 2)
	if f := active(Diagnose(in), RuleSlowConsumer); f == nil || !strings.HasPrefix(f.Title, "6 slow consumer events") {
		t.Fatalf("restart: %+v", f)
	}
	// Negative: the last event is older than the alert's 15 minutes.
	in.Servers["n2"] = []ServerSample{{TS: t0.Add(-30 * time.Minute), Up: true, SlowConsumers: i64(1)},
		{TS: t0.Add(-20 * time.Minute), Up: true, SlowConsumers: i64(3)}, {TS: t0, Up: true, SlowConsumers: i64(3)}}
	if f := find(Diagnose(in), RuleSlowConsumer); f != nil {
		t.Fatalf("old: %+v", f)
	}
}

func downSnapshot() *Snapshot {
	s := cluster3()
	s.Health, s.Cluster.ServersUp = HealthDegraded, 2
	s.Nodes[2] = Node{Pod: "n3", Error: "not answering: connection refused"}
	s.Nodes[0].Details = js(natsNode{RoutePeers: []string{"n2"}})
	s.Nodes[1].Details = js(natsNode{RoutePeers: []string{"n1"}})
	return s
}

func upSamples(d time.Duration, up int) map[string][]ServerSample {
	out := map[string][]ServerSample{}
	for at := t0.Add(-d); !at.After(t0); at = at.Add(step) {
		for i, p := range []string{"n1", "n2", "n3"} {
			out[p] = append(out[p], ServerSample{TS: at, Up: i < up})
		}
	}
	return out
}

func TestRuleServerDown(t *testing.T) {
	in := input(downSnapshot())
	in.Servers = upSamples(3*time.Minute, 2)
	fs := Diagnose(in)
	f := active(fs, RuleServerDown)
	if f == nil || f.Severity != SevCrit || f.Title != "2 of 3 servers answer, for 3 min" || !strings.Contains(f.Detail, "n3 (not answering: connection refused)") {
		t.Fatalf("down: %+v", f)
	}
	// A server that is down has no routes: that is not a route down.
	if f := find(fs, RuleRouteDown); f != nil {
		t.Fatalf("route: %+v", f)
	}
	// Negative: down for one collection (found, not active).
	in.Servers = upSamples(0, 2)
	if f := find(Diagnose(in), RuleServerDown); f == nil || f.Active {
		t.Fatalf("one collection: %+v", f)
	}
	// Negative: every server answers.
	if f := find(Diagnose(input(cluster3())), RuleServerDown); f != nil {
		t.Fatalf("up: %+v", f)
	}
}

func TestRuleRouteDown(t *testing.T) {
	s := cluster3()
	s.Nodes[0].Details = js(natsNode{RoutePeers: []string{"n2"}})
	s.Nodes[2].Details = js(natsNode{RoutePeers: []string{"n2"}})
	in := input(s)
	in.Prev = []Finding{{Rule: RuleRouteDown, FirstSeen: t0.Add(-3 * time.Minute)}}
	f := active(Diagnose(in), RuleRouteDown)
	if f == nil || !strings.Contains(f.Detail, "N1 has no route to n3; n3 has no route to n1") {
		t.Fatalf("route: %+v", f)
	}
	// Negative: the full mesh.
	if f := find(Diagnose(input(cluster3())), RuleRouteDown); f != nil {
		t.Fatalf("mesh: %+v", f)
	}
	// A server whose /routez was not read has no route missing; the
	// finding it had stays as it was.
	s = cluster3()
	s.Nodes[0].Details = js(natsNode{RoutesUnread: true})
	in = input(s)
	if f := find(Diagnose(in), RuleRouteDown); f != nil {
		t.Fatalf("unread routes: %+v", f)
	}
	prev := Finding{Rule: RuleRouteDown, Title: "2 routes down between servers that answer, for 3 min", FirstSeen: t0.Add(-3 * time.Minute), Active: true}
	in.Prev = []Finding{prev}
	if f := find(Diagnose(in), RuleRouteDown); f == nil || f.Title != prev.Title {
		t.Fatalf("unread routes resolved the finding: %+v", f)
	}
}

func TestRuleServerRestart(t *testing.T) {
	s := cluster3()
	s.Nodes[2].StartedAt = tp(t0.Add(-21 * time.Hour))
	in := input(s)
	in.KnownSince = map[string]time.Time{"n3": t0.Add(-25 * time.Hour)}
	if f := active(Diagnose(in), RuleServerRestart); f == nil || f.Title != "n3 restarted 21 h ago" || f.Severity != SevInfo {
		t.Fatalf("restart: %+v", f)
	}
	// Negative: first seen with this start (a new server).
	in.KnownSince = map[string]time.Time{"n3": t0.Add(-21 * time.Hour)}
	if f := find(Diagnose(in), RuleServerRestart); f != nil {
		t.Fatalf("new: %+v", f)
	}
}

func TestRuleStorageHigh(t *testing.T) {
	s := cluster3()
	s.Nodes[1].StorageUsed = (40 << 30) / 100 * 87
	s.Nodes[2].StorageUsed = (40 << 30) / 100 * 96
	fs := Diagnose(input(s))
	got := map[string]string{}
	for _, f := range fs {
		if f.Rule == RuleStorageHigh && f.Active {
			got[f.Server] = f.Severity
		}
	}
	if len(got) != 2 || got["n2"] != SevWarn || got["n3"] != SevCrit {
		t.Fatalf("storage: %v", got)
	}
	// Negative: half full (cluster3).
	if f := find(Diagnose(input(cluster3())), RuleStorageHigh); f != nil {
		t.Fatalf("half: %+v", f)
	}
}

func TestRuleVersionSkew(t *testing.T) {
	s := cluster3()
	s.Nodes[0].Version = "2.10.22"
	if f := active(Diagnose(input(s)), RuleVersionSkew); f == nil || f.Severity != SevInfo || !strings.Contains(f.Detail, "2.10.22 (n1), 2.11.4 (n2, n3)") {
		t.Fatalf("skew: %+v", f)
	}
	if f := find(Diagnose(input(cluster3())), RuleVersionSkew); f != nil {
		t.Fatalf("same: %+v", f)
	}
}

func TestRuleCollectionFailed(t *testing.T) {
	in := input(nil)
	in.Failures, in.FailKind, in.LastError = 3, FailNoServer, "n1: connection refused"
	if f := active(Diagnose(in), RuleCollectionFailed); f == nil || f.Severity != SevCrit || f.Title != "Collection failed 3 times in a row" {
		t.Fatalf("failed: %+v", f)
	}
	// Negative: the agent is offline (agent.offline alerts for that).
	in.FailKind = FailAgentOffline
	if f := find(Diagnose(in), RuleCollectionFailed); f != nil {
		t.Fatalf("agent offline: %+v", f)
	}
	// Negative: two in a row.
	in.Failures, in.FailKind = 2, FailError
	if f := find(Diagnose(in), RuleCollectionFailed); f != nil {
		t.Fatalf("two: %+v", f)
	}
}

// TestDiagnoseCarries: what a collection cannot judge stays as it was.
func TestDiagnoseCarries(t *testing.T) {
	prev := []Finding{
		{Rule: RuleConsumerStuck, Key: "APP/ORDERS/orders-worker", Account: "APP", Stream: "ORDERS", Consumer: "orders-worker", Active: true, Severity: SevCrit},
		{Rule: RuleStorageHigh, Key: "n1", Server: "n1", Active: true, Severity: SevWarn},
	}
	// Nothing read: both stay.
	in := input(nil)
	in.Prev = prev
	if fs := Diagnose(in); len(fs) != 2 {
		t.Fatalf("nothing read: %+v", fs)
	}
	// No server answered: both stay (server_down is judged).
	s := cluster3()
	s.Health, s.Cluster.ServersUp = HealthDown, 0
	for i := range s.Nodes {
		s.Nodes[i] = Node{Pod: s.Nodes[i].Pod}
	}
	in = input(s)
	in.Prev = prev
	fs := Diagnose(in)
	if find(fs, RuleConsumerStuck) == nil || find(fs, RuleStorageHigh) == nil || find(fs, RuleServerDown) == nil {
		t.Fatalf("down: %+v", fs)
	}
	// Degraded, the consumer missing: its finding stays; the server's is
	// judged again.
	in = input(downSnapshot())
	in.Prev = prev
	fs = Diagnose(in)
	if find(fs, RuleConsumerStuck) == nil || find(fs, RuleStorageHigh) != nil {
		t.Fatalf("degraded: %+v", fs)
	}
	// The consumer read from a follower: its finding stays.
	r := ordersWorker()
	r.FromLeader = false
	in = withReader(r, nil)
	in.Prev = prev
	if find(Diagnose(in), RuleConsumerStuck) == nil {
		t.Fatal("follower")
	}
	// Healthy and the consumer is gone: its finding goes.
	in = input(cluster3())
	in.Prev = prev
	if fs := Diagnose(in); len(fs) != 0 {
		t.Fatalf("gone: %+v", fs)
	}
	// Healthy, but the snapshot was cut (a limit, or the memory the
	// collections under way share) and the consumer and the stream are
	// missing: their findings stay as they were, so their alerts do not
	// resolve (docs/security-review-v0.9.md finding 14).
	cut := append(prev, Finding{Rule: RuleStreamLimit, Key: "APP/ORDERS", Account: "APP", Stream: "ORDERS", Active: true,
		Severity: SevWarn})
	s = cluster3()
	s.Note("memory: this collection held its 16 MiB and the collections under way on this server the other 128 MiB they share; the rest was not read")
	in = input(s)
	in.Prev = cut
	fs = Diagnose(in)
	if f := find(fs, RuleConsumerStuck); f == nil || !f.Active {
		t.Fatalf("cut, consumer: %+v", fs)
	}
	if f := find(fs, RuleStreamLimit); f == nil || !f.Active {
		t.Fatalf("cut, stream: %+v", fs)
	}
	if find(fs, RuleStorageHigh) != nil || find(fs, RuleCollectionTruncated) == nil {
		t.Fatalf("cut, the rest is judged: %+v", fs)
	}
}

// TestCutKeepsOnlyWhatItCovers (docs/security-review-v0.9.md finding 16):
// a stream or consumer missing from a cut snapshot keeps its findings only
// when the cut could have left it out. Before, any cut kept them, so on a
// cluster cut every time (more connections than queues.maxConnections,
// say) the alerts of a deleted stream or consumer never resolved.
func TestCutKeepsOnlyWhatItCovers(t *testing.T) {
	gone := Finding{Rule: RuleConsumerLag, Key: "APP/ORDERS/deleted-worker", Severity: SevWarn, Account: "APP", Stream: "ORDERS",
		Consumer: "deleted-worker", Title: "ORDERS › deleted-worker: pending grows for 20 min", FirstSeen: t0.Add(-20 * time.Minute), Active: true}
	limit := Finding{Rule: RuleStreamLimit, Key: "APP/DELETED", Severity: SevWarn, Account: "APP", Stream: "DELETED",
		Title: "Stream DELETED at 95 % of max bytes", FirstSeen: t0.Add(-time.Hour), Active: true}
	for _, c := range []struct {
		name                     string
		cut                      Cut
		line                     string
		keepConsumer, keepStream bool
	}{
		{"connections over the limit", CutConnections, "connections: more than 10,000; 10,000 kept", false, false},
		{"one /connz failed", CutConnections, "connections: n1 did not give /connz for account APP (context deadline exceeded); what it would have listed is left out", false, false},
		{"one account over 20 /connz pages", CutConnections, "connections: n1 lists 6,000 in account APP; the first 5,120 were read", false, false},
		{"/jsz of another account", Cut{Streams: true, Accounts: []string{"OPS"}}, "streams and consumers: n1 did not give /jsz for account OPS (the answer is over the agent's 8 MiB cap); the ones no other server lists are left out", false, false},
		{"/jsz of the account", Cut{Streams: true, Accounts: []string{"APP"}}, "streams and consumers: n1 did not give /jsz for account APP (the answer is over the agent's 8 MiB cap); the ones no other server lists are left out", true, true},
		{"/jsz of a server", CutStreams, "streams and consumers: n1 did not give /jsz (HTTP 500); the ones no other server lists are left out", true, true},
		{"consumers over the limit", CutConsumers, "consumers: more than 20,000; 20,000 kept", true, false},
		{"streams over the limit", CutStreams, "streams: more than 5,000; 5,000 kept", true, true},
		{"the snapshot's connections over 32 MiB", CutOf([]string{"9,000 of 10,000 connections"}), "snapshot: more than 32 MiB as JSON; kept 9,000 of 10,000 connections", false, false},
		{"the snapshot's consumers over 32 MiB", CutOf([]string{"10 of 20 consumers", "0 of 10 connections"}), "snapshot: more than 32 MiB as JSON; kept 10 of 20 consumers, 0 of 10 connections", true, false},
		{"memory", CutAll, "memory: more than 112 MiB decoded; the rest was not read", true, true},
	} {
		s := cluster3()
		s.NoteCut(c.cut, c.line)
		in := input(s)
		in.Prev = []Finding{gone, limit}
		fs := Diagnose(in)
		if find(fs, RuleCollectionTruncated) == nil {
			t.Fatalf("%s: not said", c.name)
		}
		if lag, lim := find(fs, RuleConsumerLag) != nil, find(fs, RuleStreamLimit) != nil; lag != c.keepConsumer || lim != c.keepStream {
			t.Errorf("%s: consumer's finding kept %v, stream's %v; want %v, %v", c.name, lag, lim, c.keepConsumer, c.keepStream)
		}
	}
}

func TestConsumerState(t *testing.T) {
	for _, c := range []struct {
		rules []string
		want  string
	}{
		{nil, "ok"},
		{[]string{RuleConsumerLag}, "lag"},
		{[]string{RuleConsumerLag, RuleConsumerStuck}, "stuck"},
		{[]string{RuleConsumerInactive, RuleRedeliveryStorm}, "redelivery"},
	} {
		var fs []Finding
		for _, r := range c.rules {
			fs = append(fs, Finding{Rule: r, Active: true})
		}
		if got := ConsumerState(fs); got != c.want {
			t.Fatalf("%v: %s", c.rules, got)
		}
	}
	if got := ConsumerState([]Finding{{Rule: RuleConsumerStuck}}); got != "ok" {
		t.Fatalf("inactive finding: %s", got)
	}
}

func TestCheckParams(t *testing.T) {
	p, errs := CheckParams(AlertConsumerLag, Params{ParamMinutes: 20})
	if len(errs) != 0 || p[ParamMinutes] != 20 || p[ParamPending] != 1000 {
		t.Fatalf("defaults: %v %v", p, errs)
	}
	for _, c := range []struct {
		alert string
		p     Params
		field string
	}{
		{AlertConsumerLag, Params{ParamMinutes: 2}, "params.minutes"},
		{AlertConsumerLag, Params{ParamMinutes: 15.5}, "params.minutes"},
		{AlertStorageHigh, Params{ParamPercent: 101}, "params.percent"},
		{AlertStorageHigh, Params{"bogus": 1}, "params.bogus"},
		{"nope", nil, "alert"},
	} {
		if _, errs := CheckParams(c.alert, c.p); errs[c.field] == "" {
			t.Fatalf("%s %v: %v", c.alert, c.p, errs)
		}
	}
	if _, errs := CheckParams(AlertStorageHigh, Params{ParamPercent: 87.5}); len(errs) != 0 {
		t.Fatalf("percent may have a fraction: %v", errs)
	}
	d, _ := alertDef(AlertConsumerLag)
	if got := WhenText(d, Params{ParamMinutes: 15, ParamPending: 1000}); got != "Pending grows for 15 min and is above 1,000" {
		t.Fatal(got)
	}
}

func TestEveryAlertHasARule(t *testing.T) {
	for _, d := range AlertDefs {
		if AlertOfRule(d.Rule) != d.Name {
			t.Fatalf("%s: rule %s", d.Name, d.Rule)
		}
		if len(d.Params) == 0 {
			t.Fatalf("%s: no threshold", d.Name)
		}
	}
	if len(AlertDefs) != 9 {
		t.Fatalf("%d alerts", len(AlertDefs))
	}
}
