package queues

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// ipv4 is any dotted quad; the IPv6 addresses of the fixtures are checked
// literally.
var ipv4 = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

// TestMessagesCarryNoClientIP: whatever every rule finds, the messages its
// alert sends (the title and every field, opened and resolved) and the
// finding's title and Slack line carry no IP. SPEC §14: names and numbers
// only, never a client IP (docs/security-review-v0.9.md finding 3). The
// fixtures put client IPs, IPv4 and IPv6, wherever a snapshot holds them.
func TestMessagesCarryNoClientIP(t *testing.T) {
	v6 := []string{"fd00:10:20::33", "2001:db8::7"}
	ips := func(s *Snapshot) {
		s.SlowClients = []ClosedClient{
			{Node: "n2", Name: "reporting-api", IP: "10.20.4.33", Reason: "Slow Consumer (Pending Bytes)", Stop: tp(t0.Add(-2 * time.Minute))},
			{Node: "n2", IP: v6[0], Reason: "Slow Consumer (Write Deadline)", Stop: tp(t0.Add(-time.Minute))},
			{Node: "n2", Name: "billing", IP: v6[1], Reason: "Slow Consumer (Pending Bytes)", Stop: tp(t0.Add(-time.Minute))},
		}
		s.Clients = []Client{{Node: "n1", Account: "APP", CID: 7, Name: "archiver", IP: "10.0.0.7"}, {Node: "n1", CID: 8, IP: v6[1]}}
	}
	push := func(r Reader) Reader {
		r.Details = js(natsReader{Type: "push", Durable: true})
		r.Clients = []ClientRef{{Node: "n1", CID: 7, Name: "archiver", IP: "10.0.0.7"}, {Node: "n1", CID: 8, IP: v6[1]}}
		return r
	}
	var inputs []DiagnoseInput
	add := func(in DiagnoseInput) {
		if in.Snapshot != nil {
			ips(in.Snapshot)
		}
		in.Pods = func(ip string) *PodRef { return &PodRef{Namespace: "shop", Name: "pod-" + ip} }
		inputs = append(inputs, in)
	}
	// Consumers: stuck, lag, inactive, redelivery storm (push, with clients).
	add(withReader(push(ordersWorker()), atMax(17*time.Minute)))
	lag := push(ordersWorker())
	lag.InFlight, lag.LastAck = 10, tp(t0)
	add(withReader(lag, rising(5000, 100, 1)))
	inactive := push(ordersWorker())
	inactive.LastDelivery, inactive.InFlight = tp(t0.Add(-48*time.Hour)), 0
	add(withReader(inactive, rising(5000, 0, 1)))
	storm := push(ordersWorker())
	storm.InFlight, storm.LastAck = 10, tp(t0)
	add(withReader(storm, samples(6*time.Minute, func(_ time.Time, i int) ConsumerSample {
		return ConsumerSample{Redelivered: 100 + 20*int64(i), Delivered: 1000 + 50*int64(i)}
	})))
	// Streams: near a limit, a replica behind, R1.
	s := cluster3()
	s.Destinations = []Destination{auditLog(20<<30, "new")}
	add(input(s))
	s = cluster3()
	d := auditLog(1<<30, "old")
	d.Details = js(natsStream{Peers: []Peer{{Name: "n2", Current: false, Lag: 5000}, {Name: "n3", Current: true}}})
	r1 := auditLog(1<<30, "old")
	r1.Name, r1.Replicas = "SCRATCH", 1
	s.Destinations = []Destination{d, r1}
	in := input(s)
	in.Prev = []Finding{{Rule: RuleReplicaBehind, Key: "stream:APP/AUDIT_LOG", FirstSeen: t0.Add(-time.Hour)}}
	add(in)
	// Servers: slow consumers, down (with an address in the error), route
	// down, restarted, storage high, version skew.
	in = input(cluster3())
	in.Servers["n2"] = slowSamples(1, 1, 1, 3)
	add(in)
	down := downSnapshot()
	down.Nodes[2].Error = "not answering: dial tcp 10.0.2.1:8222: connection refused"
	in = input(down)
	in.Servers = upSamples(10*time.Minute, 2)
	add(in)
	s = cluster3()
	s.Nodes[0].Details = js(natsNode{RoutePeers: []string{"n2"}})
	s.Nodes[2].Details = js(natsNode{RoutePeers: []string{"n2"}})
	s.Nodes[1].StorageUsed = (40 << 30) / 100 * 96
	s.Nodes[0].Version = "2.10.22"
	s.Nodes[2].StartedAt = tp(t0.Add(-21 * time.Hour))
	in = input(s)
	in.Prev = []Finding{{Rule: RuleRouteDown, FirstSeen: t0.Add(-time.Hour)}}
	in.KnownSince = map[string]time.Time{"n3": t0.Add(-25 * time.Hour)}
	add(in)
	// Collection: failed (an address in the last error), and truncated.
	in = input(nil)
	in.Failures, in.FailKind, in.LastError = 5, FailNoServer, "n1: dial tcp 10.0.2.1:8222: connection refused; "+v6[0]
	inputs = append(inputs, in)
	s = cluster3()
	s.Truncated = []string{"streams: 163,454 found, 5,000 kept"}
	add(input(s))

	c := clusterInfo{id: uuid.New(), name: "orders", cluster: "prod-1", namespace: "msg", workload: "nats"}
	rules := map[string]bool{}
	alerts := map[string]bool{}
	for i, in := range inputs {
		for _, f := range Diagnose(in) {
			if !f.Active {
				continue
			}
			rules[f.Rule] = true
			check := func(what, text string) {
				t.Helper()
				if ip := ipv4.FindString(text); ip != "" {
					t.Errorf("input %d, %s %s carries %s: %q", i, f.Rule, what, ip, text)
				}
				for _, ip := range v6 {
					if strings.Contains(text, ip) {
						t.Errorf("input %d, %s %s carries %s: %q", i, f.Rule, what, ip, text)
					}
				}
			}
			check("title", f.Title)
			check("slack line", f.Slack)
			name := AlertOfRule(f.Rule)
			if name == "" {
				continue
			}
			alerts[name] = true
			def := AlertDefs[0]
			for _, x := range AlertDefs {
				if x.Name == name {
					def = x
				}
			}
			items := []alertItem{{id: uuid.New(), f: f, openedAt: t0.Add(-time.Hour)}}
			two := append(items, alertItem{id: uuid.New(), f: f, openedAt: t0})
			for _, e := range []struct {
				what string
				ev   func() (string, map[string]string)
			}{
				{"opened", func() (string, map[string]string) { e := openEvent(def, c, items, nil); return e.Title, e.Fields }},
				{"opened (two)", func() (string, map[string]string) { e := openEvent(def, c, two, nil); return e.Title, e.Fields }},
				{"resolved", func() (string, map[string]string) {
					e := resolvedEvent(def, c, items, ResolvedCleared, nil, t0)
					return e.Title, e.Fields
				}},
			} {
				title, fields := e.ev()
				check(e.what+" message title", title)
				for k, v := range fields {
					check(e.what+" message field "+k, v)
				}
			}
		}
	}
	// Every rule and every alert was exercised.
	for _, r := range []string{RuleConsumerStuck, RuleConsumerLag, RuleConsumerInactive, RuleRedeliveryStorm, RuleStreamLimit,
		RuleReplicaBehind, RuleStreamR1, RuleSlowConsumer, RuleServerDown, RuleRouteDown, RuleServerRestart, RuleStorageHigh,
		RuleVersionSkew, RuleCollectionFailed, RuleCollectionTruncated} {
		if !rules[r] {
			t.Errorf("no fixture made rule %s active", r)
		}
	}
	for _, d := range AlertDefs {
		if !alerts[d.Name] {
			t.Errorf("no fixture raised alert %s", d.Name)
		}
	}
}
