package nats

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

var at = time.Date(2026, 12, 16, 10, 42, 0, 0, time.UTC)

func collect(t *testing.T, pods []string, expected int, gs map[string]*golden) (*queues.Snapshot, *fakeMonitor) {
	t.Helper()
	m := newFake(gs)
	p := &Provider{Now: func() time.Time { return at }}
	s, err := p.Collect(context.Background(), queues.Target{Name: "bus", Pods: pods, Expected: expected}, m)
	if err != nil {
		t.Fatal(err)
	}
	s.Held.Release() // as the collector does once it is stored
	if m.maxOpen > 2 {
		t.Fatalf("%d pods open at once, want at most 2", m.maxOpen)
	}
	return s, m
}

func details[T any](t *testing.T, b json.RawMessage) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("details %s: %v", b, err)
	}
	return v
}

func dest(t *testing.T, s *queues.Snapshot, acc, name string) queues.Destination {
	t.Helper()
	for _, d := range s.Destinations {
		if d.Account == acc && d.Name == name {
			return d
		}
	}
	t.Fatalf("no stream %s/%s in %+v", acc, name, s.Destinations)
	return queues.Destination{}
}

func rdr(t *testing.T, s *queues.Snapshot, acc, stream, name string) queues.Reader {
	t.Helper()
	for _, r := range s.Readers {
		if r.Account == acc && r.Destination == stream && r.Name == name {
			return r
		}
	}
	t.Fatalf("no consumer %s/%s/%s", acc, stream, name)
	return queues.Reader{}
}

func ephemeral(t *testing.T, s *queues.Snapshot) queues.Reader {
	t.Helper()
	for _, r := range s.Readers {
		if d := details[ReaderDetails](t, r.Details); !d.Durable {
			return r
		}
	}
	t.Fatal("no ephemeral consumer")
	return queues.Reader{}
}

func clientNames(cs []queues.ClientRef) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name)
	}
	slices.Sort(out)
	return out
}

// TestCollectCluster211: NATS 2.11, three servers with JetStream, all up.
func TestCollectCluster211(t *testing.T) {
	s, m := collect(t, []string{"n1", "n2", "n3"}, 3, cluster211(t))
	if s.Health != queues.HealthHealthy || s.Cluster.ServersUp != 3 || s.Cluster.ServersExpected != 3 {
		t.Fatalf("health %s, up %d/%d", s.Health, s.Cluster.ServersUp, s.Cluster.ServersExpected)
	}
	if s.Cluster.Name != "olq0" || s.Cluster.Version != "2.11.17" || !s.CollectedAt.Equal(at) {
		t.Fatalf("cluster %+v", s.Cluster)
	}
	cd := details[ClusterDetails](t, s.Cluster.Details)
	if !cd.JetStream || cd.MetaLeader != "n1" || !cd.MetaFromLeader || cd.MetaClusterSize != 3 || len(cd.MetaPeers) != 2 ||
		cd.SystemAccount != "SYS" {
		t.Fatalf("cluster details %+v", cd)
	}
	var accs []string
	for _, a := range cd.Accounts {
		accs = append(accs, a.Name)
		if a.Name == "SYS" && !a.System {
			t.Fatal("SYS is the system account")
		}
	}
	if !slices.Equal(accs, []string{"$G", "APP", "OPS", "SYS"}) {
		t.Fatalf("accounts %v", accs)
	}

	for i, n := range s.Nodes {
		nd := details[NodeDetails](t, n.Details)
		want := []string{"n1", "n2", "n3"}[i]
		if n.Pod != want || n.Name != want || !n.Up || !n.Healthy || n.Version != "2.11.17" || n.StartedAt == nil || n.StorageMax != 1<<30 {
			t.Fatalf("node %d: %+v", i, n)
		}
		peers := slices.DeleteFunc(slices.Clone(want3), func(p string) bool { return p == want })
		if !slices.Equal(nd.RoutePeers, peers) || nd.MetaLeader != (want == "n1") || len(nd.Errors) != 0 {
			t.Fatalf("node %s details %+v", want, nd)
		}
	}
	if s.Nodes[0].SlowConsumers != 2 {
		t.Fatalf("n1 slow consumers %d", s.Nodes[0].SlowConsumers)
	}
	// The connections n1 closed as slow consumers (only n1 counts any):
	// the slow-reader, with NATS's reason; other closed ones are left out.
	if len(s.SlowClients) != 1 || s.SlowClients[0].Node != "n1" || s.SlowClients[0].Name != "slow-reader" ||
		s.SlowClients[0].Reason != "Slow Consumer (Pending Bytes)" || s.SlowClients[0].Stop == nil || s.SlowClients[0].PendingBytes == 0 {
		t.Fatalf("slow clients %+v", s.SlowClients)
	}

	// Every stream, each from its leader.
	var names []string
	for _, d := range s.Destinations {
		names = append(names, d.Account+"/"+d.Name+"@"+d.Leader)
		if !d.FromLeader {
			t.Fatalf("stream %s not from its leader", d.Name)
		}
	}
	want := []string{"APP/EVENTS@n1", "APP/KV_config@n3", "APP/OBJ_artifacts@n3", "APP/ORDERS@n2", "OPS/AUDITLOG@n1"}
	if !slices.Equal(names, want) {
		t.Fatalf("streams %v, want %v", names, want)
	}
	orders := dest(t, s, "APP", "ORDERS")
	od := details[DestinationDetails](t, orders.Details)
	if orders.Kind != "stream" || orders.Replicas != 3 || orders.MaxMessages != 1000 || orders.MaxAge != 24*time.Hour ||
		od.Discard != "old" || od.Storage != "file" || !slices.Equal(od.Subjects, []string{"orders.>"}) || od.DuplicateWindow != "2m0s" ||
		len(od.Peers) != 2 {
		t.Fatalf("ORDERS %+v %+v", orders, od)
	}
	if k := dest(t, s, "APP", "KV_config"); k.Kind != "kv" || details[DestinationDetails](t, k.Details).Bucket != "config" {
		t.Fatalf("KV_config %+v", k)
	}
	if o := dest(t, s, "APP", "OBJ_artifacts"); o.Kind != "object_store" {
		t.Fatalf("OBJ_artifacts %+v", o)
	}
	if e := dest(t, s, "APP", "EVENTS"); e.FirstSeq <= 1 || e.Messages != 100 {
		t.Fatalf("EVENTS has dropped its oldest messages: %+v", e)
	}

	// Consumers, each from its leader: a follower shows num_pending 0 and
	// num_waiting 0.
	billing := rdr(t, s, "APP", "ORDERS", "billing")
	if billing.Leader != "n3" || billing.Waiting != 1 || details[ReaderDetails](t, billing.Details).Type != "pull" {
		t.Fatalf("billing %+v", billing)
	}
	audit := rdr(t, s, "APP", "ORDERS", "audit")
	ad := details[ReaderDetails](t, audit.Details)
	if audit.Leader != "n3" || audit.Backlog != 699 || audit.InFlight != 20 || audit.MaxInFlight != 20 || audit.LastAck != nil ||
		audit.LastDelivery == nil || audit.Redelivered == 0 || ad.Type != "push" || ad.AckWait != "20s" {
		t.Fatalf("audit (stuck on acks) %+v %+v", audit, ad)
	}
	reports := rdr(t, s, "APP", "ORDERS", "reports")
	if reports.Leader != "n1" || reports.Backlog != 718 || details[ReaderDetails](t, reports.Details).PushBound || len(reports.Clients) != 0 {
		t.Fatalf("reports (nobody subscribes) %+v", reports)
	}
	shipping := rdr(t, s, "APP", "ORDERS", "shipping")
	if got := clientNames(shipping.Clients); !slices.Equal(got, []string{"shipping-worker-1", "shipping-worker-2"}) {
		t.Fatalf("shipping clients %v", got)
	}
	if got := clientNames(audit.Clients); !slices.Equal(got, []string{"audit-worker"}) {
		t.Fatalf("audit clients %v", got)
	}
	if e := ephemeral(t, s); e.Leader != "n2" || e.Backlog == 0 || details[ReaderDetails](t, e.Details).InactiveThreshold != "1h0m0s" {
		t.Fatalf("ephemeral %+v", e)
	}
	if a := rdr(t, s, "OPS", "AUDITLOG", "archiver"); a.Leader != "n3" || a.Backlog != 25 {
		t.Fatalf("archiver %+v", a)
	}

	// Connections per account, with the account from the request.
	var conns []string
	for _, c := range s.Clients {
		if c.Account == "" || c.IP == "" || c.Node == "" {
			t.Fatalf("client %+v", c)
		}
		conns = append(conns, c.Account+":"+c.Name)
	}
	for _, w := range []string{"APP:orders-producer", "APP:billing-worker", "APP:audit-worker", "APP:", "OPS:ops-tool"} {
		if !slices.Contains(conns, w) {
			t.Fatalf("connections %v lack %q", conns, w)
		}
	}
	if s.ClientsTotal != len(s.Clients) {
		t.Fatalf("clients total %d, kept %d", s.ClientsTotal, len(s.Clients))
	}

	// The reads asked for: never auth, the /jsz of every pod, /connz per
	// account with connections.
	for _, r := range m.requests {
		if strings.Contains(strings.ToLower(r), "auth") {
			t.Fatalf("asked %q", r)
		}
	}
	for _, pod := range want3 {
		if !slices.Contains(m.requests, pod+" "+jszFull) {
			t.Fatalf("%s: /jsz not read; requests %v", pod, m.requests)
		}
		// Closed connections only from the server that counts slow
		// consumers.
		if slices.Contains(m.requests, pod+" "+connzClosed) != (pod == "n1") {
			t.Fatalf("%s: closed connections; requests %v", pod, m.requests)
		}
	}
}

var want3 = []string{"n1", "n2", "n3"}

// TestCollectMetaLeaderDown: the meta leader n1 is stopped and n2 took
// over. The cluster is degraded and what n2 and n3 answer is still kept.
func TestCollectMetaLeaderDown(t *testing.T) {
	down := filepath.Join(td, "nats-2.11-cluster-n1-down")
	s, _ := collect(t, want3, 3, map[string]*golden{
		"n2": loadGolden(t, filepath.Join(down, "n2")),
		"n3": loadGolden(t, filepath.Join(down, "n3")),
	})
	if s.Health != queues.HealthDegraded || s.Cluster.ServersUp != 2 {
		t.Fatalf("health %s up %d", s.Health, s.Cluster.ServersUp)
	}
	if n := s.Nodes[0]; n.Up || n.Pod != "n1" || !strings.HasPrefix(n.Error, "not answering") {
		t.Fatalf("n1 %+v", n)
	}
	cd := details[ClusterDetails](t, s.Cluster.Details)
	if cd.MetaLeader != "n2" || !cd.MetaFromLeader {
		t.Fatalf("meta %+v", cd)
	}
	var n1 *Peer
	for i := range cd.MetaPeers {
		if cd.MetaPeers[i].Name == "n1" {
			n1 = &cd.MetaPeers[i]
		}
	}
	if n1 == nil || !n1.Offline || n1.Current {
		t.Fatalf("n1 in the meta peers: %+v", cd.MetaPeers)
	}
	if d := dest(t, s, "APP", "ORDERS"); d.Leader != "n2" || !d.FromLeader {
		t.Fatalf("ORDERS %+v", d)
	}
	if a := rdr(t, s, "APP", "ORDERS", "audit"); a.Leader != "n3" || a.Backlog != 725 {
		t.Fatalf("audit %+v", a)
	}
	for _, d := range s.Destinations {
		if d.Name == "EVENTS" {
			t.Fatal("EVENTS lives on n1 only and n1 is down")
		}
	}
}

// TestCollectMetaLeaderChange: the meta leader changes during the
// collection. n1 answered before it stepped down and still says it leads;
// n2 and n3 answered after and name n2. n2 wins, by the servers' votes.
func TestCollectMetaLeaderChange(t *testing.T) {
	down := filepath.Join(td, "nats-2.11-cluster-n1-down")
	s, _ := collect(t, want3, 3, map[string]*golden{
		"n1": loadGolden(t, filepath.Join(td, "nats-2.11-cluster", "n1")),
		"n2": loadGolden(t, filepath.Join(down, "n2")),
		"n3": loadGolden(t, filepath.Join(down, "n3")),
	})
	cd := details[ClusterDetails](t, s.Cluster.Details)
	if cd.MetaLeader != "n2" || !cd.MetaFromLeader {
		t.Fatalf("meta leader %q", cd.MetaLeader)
	}
	if !details[NodeDetails](t, s.Nodes[1].Details).MetaLeader || details[NodeDetails](t, s.Nodes[0].Details).MetaLeader {
		t.Fatal("n2 is the meta leader, n1 is not")
	}
	// AUDITLOG: n1 says it leads it, n2 (named by n2 and n3) too.
	if d := dest(t, s, "OPS", "AUDITLOG"); d.Leader != "n2" || !d.FromLeader {
		t.Fatalf("AUDITLOG %+v", d)
	}
	// EVENTS lives on n1 only: kept, from n1.
	if d := dest(t, s, "APP", "EVENTS"); d.Leader != "n1" {
		t.Fatalf("EVENTS %+v", d)
	}
	if s.Health != queues.HealthHealthy {
		t.Fatalf("health %s", s.Health)
	}
}

// TestCollectFollowerOnly: a consumer's leader does not answer, so a
// follower's numbers stand in, marked not from the leader.
func TestCollectFollowerOnly(t *testing.T) {
	gs := cluster211(t)
	delete(gs, "n3") // leads billing, audit, archiver, KV_config and OBJ_artifacts
	s, _ := collect(t, want3, 3, gs)
	b := rdr(t, s, "APP", "ORDERS", "billing")
	if b.FromLeader || b.Leader != "n3" || b.Waiting != 0 {
		t.Fatalf("billing %+v", b)
	}
	if d := dest(t, s, "APP", "KV_config"); d.FromLeader || d.Leader != "n3" {
		t.Fatalf("KV_config %+v", d)
	}
	if s.Health != queues.HealthDegraded {
		t.Fatalf("health %s", s.Health)
	}
	for _, d := range s.Destinations {
		if d.Name == "OBJ_artifacts" {
			t.Fatal("OBJ_artifacts is R1 on n3, which did not answer")
		}
	}
}

// TestCollectSingle210: one NATS 2.10 server with JetStream, no system
// account configured, not clustered.
func TestCollectSingle210(t *testing.T) {
	s, _ := collect(t, []string{"nats-0"}, 1, map[string]*golden{
		"nats-0": loadGolden(t, filepath.Join(td, "nats-2.10-single", "s1")),
	})
	if s.Health != queues.HealthHealthy || s.Cluster.Name != "s1" || s.Cluster.Version != "2.10.29" {
		t.Fatalf("snapshot %s %+v", s.Health, s.Cluster)
	}
	cd := details[ClusterDetails](t, s.Cluster.Details)
	if cd.MetaLeader != "" || cd.MetaFromLeader || !cd.JetStream || cd.SystemAccount != "$SYS" {
		t.Fatalf("details %+v", cd)
	}
	if s.Nodes[0].Pod != "nats-0" || s.Nodes[0].Name != "s1" {
		t.Fatalf("node %+v", s.Nodes[0])
	}
	for _, d := range s.Destinations {
		if d.Leader != "s1" || !d.FromLeader {
			t.Fatalf("stream %+v", d)
		}
	}
	for _, r := range s.Readers {
		if r.Leader != "s1" || !r.FromLeader {
			t.Fatalf("consumer %+v", r)
		}
	}
	if a := rdr(t, s, "APP", "ORDERS", "audit"); a.Backlog != 696 || a.InFlight != 20 {
		t.Fatalf("audit %+v", a)
	}
	if b := rdr(t, s, "APP", "ORDERS", "billing"); b.Waiting != 1 {
		t.Fatalf("billing %+v", b)
	}
	if len(s.Destinations) != 5 || len(s.Readers) != 7 {
		t.Fatalf("%d streams, %d consumers", len(s.Destinations), len(s.Readers))
	}
}

// TestCollectNoJetStream: NATS 2.10 without JetStream or accounts.
func TestCollectNoJetStream(t *testing.T) {
	g := loadGolden(t, filepath.Join(td, "nats-2.10-nojs", "p1"))
	// Every connection of p1 is in the global account.
	g.over[normalize("/connz?acc=$G&subs=detail&limit=256")] = "connz_subs_detail.json"
	s, _ := collect(t, []string{"p1"}, 1, map[string]*golden{"p1": g})
	cd := details[ClusterDetails](t, s.Cluster.Details)
	if s.Health != queues.HealthHealthy || cd.JetStream || len(s.Destinations) != 0 || len(s.Readers) != 0 {
		t.Fatalf("snapshot %s %+v", s.Health, cd)
	}
	if s.Cluster.Name != "olq0-plain" || len(s.Clients) != 1 || s.Clients[0].Account != "$G" {
		t.Fatalf("cluster %+v clients %+v", s.Cluster, s.Clients)
	}
	if nd := details[NodeDetails](t, s.Nodes[0].Details); nd.JetStream || len(nd.Errors) != 0 {
		t.Fatalf("node %+v", nd)
	}
}

// TestCollectUnhealthy: /healthz answers 503.
func TestCollectUnhealthy(t *testing.T) {
	gs := cluster211(t)
	gs["n2"].over["/healthz"] = queues.Response{Status: 503, JSON: true,
		Body: []byte(`{"status":"unavailable","error":"JetStream stream 'APP > ORDERS' is not current"}`)}
	s, _ := collect(t, want3, 3, gs)
	n := s.Nodes[1]
	if s.Health != queues.HealthDegraded || !n.Up || n.Healthy || !strings.Contains(n.Error, "not current") {
		t.Fatalf("%s %+v", s.Health, n)
	}
}

// TestCollectFewerThanExpected: two pods of three replicas, both fine.
func TestCollectFewerThanExpected(t *testing.T) {
	gs := cluster211(t)
	s, _ := collect(t, []string{"n1", "n2"}, 3, gs)
	if s.Health != queues.HealthDegraded || s.Cluster.ServersUp != 2 {
		t.Fatalf("%s %d", s.Health, s.Cluster.ServersUp)
	}
}

// TestCollectNoPodAnswers: the cluster is down, not an error.
func TestCollectNoPodAnswers(t *testing.T) {
	s, _ := collect(t, want3, 3, map[string]*golden{})
	if s.Health != queues.HealthDown || s.Cluster.ServersUp != 0 || len(s.Nodes) != 3 {
		t.Fatalf("%+v", s)
	}
	if _, err := (&Provider{}).Collect(context.Background(), queues.Target{}, newFake(nil)); err != queues.ErrNoPods {
		t.Fatalf("no pods: %v", err)
	}
}

// TestCollectJszTooLarge: the agent cannot read the full /jsz (over
// 8 MiB); it is read again per account.
func TestCollectJszTooLarge(t *testing.T) {
	gs := cluster211(t)
	for _, g := range gs {
		g.over[normalize(jszFull)] = errFailed
	}
	gs["n2"].over[normalize("/jsz?acc=APP&streams=true&consumers=true&config=true")] = "jsz_acc_APP.json"
	s, m := collect(t, want3, 3, gs)
	if d := dest(t, s, "APP", "ORDERS"); d.Leader != "n2" || !d.FromLeader {
		t.Fatalf("ORDERS %+v", d)
	}
	if !slices.Contains(m.requests, "n1 /jsz?acc=APP&config=true&consumers=true&streams=true") {
		t.Fatalf("requests %v", m.requests)
	}
	nd := details[NodeDetails](t, s.Nodes[0].Details)
	if len(nd.Errors) == 0 {
		t.Fatal("the failed reads are not recorded")
	}
}

// errOverCap is what the server's monitor client returns when the agent
// refused an answer over its 8 MiB cap.
var errOverCap = fmt.Errorf("%w (HTTP 502): olympos queue monitor: the answer is over 8 MiB", queues.ErrMonitorFailed)

// TestCollectAccountOverCapCuts: n2's /jsz is over the agent's 8 MiB cap,
// and so is its /jsz for account APP. The streams and consumers only n2
// would list are left out: the snapshot is cut and says what, where and
// why, and n2's row says it was not all read. Before, nothing said so and
// the alerts about what was left out resolved (rc.4 lab test, defect 1).
func TestCollectAccountOverCapCuts(t *testing.T) {
	gs := cluster211(t)
	n2 := gs["n2"]
	n2.over[normalize(jszFull)] = errOverCap
	n2.over[normalize("/jsz?acc=APP&streams=true&consumers=true&config=true")] = errOverCap
	empty := queues.Response{Status: 200, JSON: true, Body: []byte(`{"account_details":[]}`)}
	for _, acc := range []string{"OPS", "$G", "SYS"} {
		n2.over[normalize("/jsz?acc="+url.QueryEscape(acc)+"&streams=true&consumers=true&config=true")] = empty
	}
	s, _ := collect(t, want3, 3, gs)
	want := "streams and consumers: n2 did not give /jsz for account APP (the answer is over the agent's 8 MiB cap); " +
		"the ones no other server lists are left out"
	if !slices.Contains(s.Truncated, want) || len(s.Truncated) != 1 {
		t.Fatalf("truncated %q", s.Truncated)
	}
	if s.Health != queues.HealthHealthy {
		t.Fatalf("health %s", s.Health)
	}
	var n queues.Node
	for _, x := range s.Nodes {
		if x.Pod == "n2" {
			n = x
		}
	}
	if !n.Up || !n.Healthy || n.Error != "not all read: /jsz for account APP" {
		t.Fatalf("n2 %+v", n)
	}
	// ORDERS, which n2 leads, is still listed by its followers.
	if d := dest(t, s, "APP", "ORDERS"); d.FromLeader {
		t.Fatalf("ORDERS %+v", d)
	}
}

// TestCollectFailedReadsCut: the other reads that can leave objects out.
func TestCollectFailedReadsCut(t *testing.T) {
	for _, c := range []struct {
		path string
		err  any
		want string
	}{
		{jszFull, queues.Response{Status: 500, Body: []byte("oops")},
			"streams and consumers: n1 did not give /jsz (HTTP 500: oops); the ones no other server lists are left out"},
		{"/accountz", errOverCap,
			"connections: n1 did not give /accountz (the answer is over the agent's 8 MiB cap); what it would have listed is left out"},
		{"/connz?acc=APP&subs=detail&limit=256", context.DeadlineExceeded,
			"connections: n1 did not give /connz for account APP (context deadline exceeded); what it would have listed is left out"},
	} {
		gs := cluster211(t)
		gs["n1"].over[normalize(c.path)] = c.err
		s, _ := collect(t, want3, 3, gs)
		if !slices.Contains(s.Truncated, c.want) {
			t.Errorf("%s: truncated %q", c.path, s.Truncated)
		}
	}
	// A read that leaves nothing out does not cut.
	gs := cluster211(t)
	gs["n1"].over["/gatewayz"] = errOverCap
	if s, _ := collect(t, want3, 3, gs); len(s.Truncated) != 0 {
		t.Fatalf("gatewayz: truncated %q", s.Truncated)
	}
}

// TestCollectRefusedRead: one read refused by the agent is recorded; the
// node stays up.
func TestCollectRefusedRead(t *testing.T) {
	gs := cluster211(t)
	gs["n1"].over["/routez"] = queues.ErrMonitorRefused
	s, _ := collect(t, want3, 3, gs)
	nd := details[NodeDetails](t, s.Nodes[0].Details)
	if !s.Nodes[0].Up || len(nd.Errors) != 1 || !strings.HasPrefix(nd.Errors[0], "/routez: refused") {
		t.Fatalf("%+v", nd)
	}
}

// TestConnzPaging: /connz is read page by page.
func TestConnzPaging(t *testing.T) {
	g := loadGolden(t, filepath.Join(td, "nats-2.10-nojs", "p1"))
	page := func(offset, n, total int) queues.Response {
		var cs []string
		for i := range n {
			cs = append(cs, `{"cid":`+itoa(offset+i+1)+`,"ip":"10.0.0.1","port":1,"name":"c`+itoa(offset+i)+`"}`)
		}
		return queues.Response{Status: 200, JSON: true,
			Body: []byte(`{"total":` + itoa(total) + `,"offset":` + itoa(offset) + `,"connections":[` + strings.Join(cs, ",") + `]}`)}
	}
	g.over[normalize("/connz?acc=$G&subs=detail&limit=256")] = page(0, 256, 600)
	g.over[normalize("/connz?acc=$G&subs=detail&limit=256&offset=256")] = page(256, 256, 600)
	g.over[normalize("/connz?acc=$G&subs=detail&limit=256&offset=512")] = page(512, 88, 600)
	s, _ := collect(t, []string{"p1"}, 1, map[string]*golden{"p1": g})
	if len(s.Clients) != 600 || s.ClientsTotal != 600 {
		t.Fatalf("%d clients of %d", len(s.Clients), s.ClientsTotal)
	}
}

func itoa(i int) string { return strconvItoa(i) }

// TestGoldenFilesParse: every golden answer of an endpoint the collector
// reads parses into its type.
func TestGoldenFilesParse(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(td, "nats-*", "*", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("%v %d", err, len(files))
	}
	n := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		base := filepath.Base(f)
		var v any
		switch {
		case strings.HasPrefix(base, "varz"):
			v = &varz{}
		case strings.HasPrefix(base, "connz"):
			v = &connz{}
		case strings.HasPrefix(base, "routez"):
			v = &routez{}
		case strings.HasPrefix(base, "gatewayz"):
			v = &gatewayz{}
		case strings.HasPrefix(base, "leafz"):
			v = &leafz{}
		case strings.HasPrefix(base, "accountz") && !strings.Contains(base, "_acc_"):
			v = &accountz{}
		case strings.HasPrefix(base, "accstatz"):
			v = &accstatz{}
		case strings.HasPrefix(base, "jsz"):
			// The streams and consumers are decoded by decodeJSZ.
			j, err := decodeJSZ(b, nil)
			if err != nil {
				t.Errorf("%s: %v", f, err)
			}
			if bytes.Contains(b, []byte(`"stream_detail"`)) && (j == nil || len(j.Accounts) == 0) {
				t.Errorf("%s: no stream decoded", f)
			}
			n++
			continue
		case strings.HasPrefix(base, "healthz"):
			v = &healthz{}
		default:
			continue // /subsz is read in Q3, /accountz?acc= never
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Errorf("%s: %v", f, err)
		}
		n++
	}
	if n < 80 {
		t.Fatalf("only %d golden files parsed", n)
	}
}

// TestCollectRefusedAccountNamesCut (docs/security-review-v0.9.md finding
// 19): n2's full /jsz is over the agent's cap and /accountz lists names the
// agent does not ask about in acc= (a space, a non-ASCII letter). Their
// streams, consumers and connections cannot be read one account at a time:
// the snapshot is cut for those accounts and says so. Before, nothing was
// failed, so nothing was cut.
func TestCollectRefusedAccountNamesCut(t *testing.T) {
	gs := cluster211(t)
	n2 := gs["n2"]
	n2.over[normalize(jszFull)] = errOverCap
	n2.over["/accountz"] = queues.Response{Status: 200, JSON: true,
		Body: []byte(`{"system_account":"SYS","accounts":["Sales Team","M\u00fc\u015fteri"]}`)}
	s, _ := collect(t, want3, 3, gs)
	t.Logf("truncated: %q", s.Truncated)
	want := []string{
		"streams and consumers: n2 cannot be asked for /jsz for 2 accounts (Sales Team, Müşteri) (the agent asks only about account names " +
			"of printable ASCII without spaces, * or >); the ones no other server lists are left out",
		"connections: n2 cannot be asked for /connz for 2 accounts (Sales Team, Müşteri) (the agent asks only about account names " +
			"of printable ASCII without spaces, * or >); what it would have listed is left out",
	}
	if !slices.Equal(s.Truncated, want) {
		t.Fatalf("truncated %q", s.Truncated)
	}
	if len(s.Cuts) != 2 || !s.Cuts[0].Streams || !slices.Equal(s.Cuts[0].Accounts, []string{"Sales Team", "Müşteri"}) ||
		s.Cuts[1].Streams || s.Cuts[1].Consumers {
		t.Fatalf("cuts %+v", s.Cuts)
	}
	for _, n := range s.Nodes {
		if n.Pod == "n2" && !strings.Contains(n.Error, "not all read: /jsz for 2 accounts (Sales Team, Müşteri), /connz for 2 accounts") {
			t.Fatalf("n2: %q", n.Error)
		}
	}
}
