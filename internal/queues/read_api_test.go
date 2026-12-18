//go:build dev

package queues_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/queues"
	"github.com/Warewave-Technology/olympos/internal/queues/nats"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

type readEnv struct {
	e   *apitest.Env
	g   *fakeGateway
	col *queues.Collector
	qc  uuid.UUID
	now time.Time
}

// newReadEnv: a cluster labelled env=prod with the 2.11 golden cluster
// collected once, and the read API.
func newReadEnv(t *testing.T) *readEnv {
	t.Helper()
	return newReadEnvWith(t, goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3"))
}

// newReadEnvWith is newReadEnv with pods n1, n2 and n3 answering as pods
// says.
func newReadEnvWith(t *testing.T, pods map[string]http.Handler) *readEnv {
	t.Helper()
	// At the golden cluster's time, so that its streams' ages read the
	// same on any day.
	r := &readEnv{g: &fakeGateway{pods: pods}, now: goldenNow}
	r.e = apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		r.col = newCollector(e.DB, r.g, quiet(), func() time.Time { return r.now })
		providers := map[string]queues.QueueProvider{nats.Broker: &nats.Provider{}}
		return []server.Module{&queues.API{DB: e.DB, Log: quiet(), Providers: providers, Monitors: r.col,
			Now: func() time.Time { return r.now }}}
	}})
	ctx := context.Background()
	db := r.e.DB
	var cluster uuid.UUID
	if err := db.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ('lab', '{"env":"prod"}', 'online') RETURNING id`).
		Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	svc := &queues.Service{DB: db, Log: quiet()}
	w := &pb.QueueWorkload{QueueId: targetid.QueueID(cluster.String(), "msg", "StatefulSet", "nats"), Namespace: "msg",
		Kind: "StatefulSet", Name: "nats", Replicas: 3, Image: "nats:2.11.17", MonitorPort: 8222, DisplayName: "bus", Annotated: true,
		Pods: []*pb.QueuePod{{Name: "n1", Ready: true}, {Name: "n2", Ready: true}, {Name: "n3", Ready: true}}}
	if err := svc.Workloads(ctx, cluster, &pb.QueueWorkloads{Workloads: []*pb.QueueWorkload{w}}); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT id FROM queue_clusters`).Scan(&r.qc); err != nil {
		t.Fatal(err)
	}
	if err := r.col.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *readEnv) path(p string) string { return "/api/v1/queues/clusters/" + r.qc.String() + p }

// TestReadAPI: the overview, a cluster, its streams, consumers,
// connections and accounts from one collection of the golden 2.11 cluster,
// scoped by the cluster's labels.
func TestReadAPI(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))

	var list struct {
		Summary queues.Summary
		Items   []queues.ClusterRow
	}
	if code := viewer.Do("GET", "/api/v1/queues/clusters", nil, &list); code != 200 || len(list.Items) != 1 {
		t.Fatalf("list: %d %+v", code, list)
	}
	row := list.Items[0]
	if row.Name != "bus" || row.Health != "healthy" || row.ServersUp != 3 || row.ServersExpected != 3 || !row.JetStream ||
		row.Environment.Label != "Production" || row.Streams != 5 || row.Accounts < 2 || row.Connections == 0 ||
		row.Consumers == 0 || row.CollectedAt == nil || row.CollectionError != "" || len(row.Versions) != 1 || row.Attention == nil {
		t.Fatalf("row %+v", row)
	}
	if list.Summary.Clusters != 1 || list.Summary.Streams != 5 || list.Summary.ServersUp != 3 {
		t.Fatalf("summary %+v", list.Summary)
	}
	// Filters: a stream name matches, a missing one does not; health.
	for q, n := range map[string]int{"?q=orders": 1, "?q=billing": 1, "?q=nothing-like-it": 0, "?health=down": 0, "?env=production": 1, "?env=dev": 0} {
		if code := viewer.Do("GET", "/api/v1/queues/clusters"+q, nil, &list); code != 200 || len(list.Items) != n {
			t.Fatalf("%s: %d, %d items", q, code, len(list.Items))
		}
	}
	if code := viewer.Do("GET", "/api/v1/queues/clusters?health=sick", nil, nil); code != 422 {
		t.Fatalf("bad health: %d", code)
	}

	var d queues.ClusterDetail
	if code := viewer.Do("GET", r.path(""), nil, &d); code != 200 || len(d.Servers) != 3 {
		t.Fatalf("cluster: %d %+v", code, d)
	}
	leaders := 0
	for _, s := range d.Servers {
		if s.Role == "meta_leader" {
			leaders++
		}
		if !s.Reachable || s.Name == "" || s.RoutePeers != 2 || s.RoutePeersExpected != 2 || s.Started == nil {
			t.Fatalf("server %+v", s)
		}
	}
	if leaders != 1 || d.JS.MetaLeader == "" || !d.JS.MetaFromLeader || d.JS.MetaPeers != 3 || d.JS.MetaPeersCurrent < 1 ||
		d.RoutesUp != 6 || d.RoutesExpected != 6 || d.SystemAccount == "" {
		t.Fatalf("cluster %+v", d)
	}

	var streams struct{ Items []queues.Stream }
	if code := viewer.Do("GET", r.path("/streams"), nil, &streams); code != 200 || len(streams.Items) != 5 {
		t.Fatalf("streams: %d %+v", code, streams)
	}
	kinds := map[string]queues.Stream{}
	for _, s := range streams.Items {
		kinds[s.Name] = s
	}
	orders := kinds["ORDERS"]
	if orders.Kind != "stream" || orders.Replicas != 3 || orders.Discard != "old" || orders.MaxMsgs != 1000 ||
		orders.LimitPct == nil || orders.ReplicasCurrent == nil || orders.Dropped1h == nil || len(orders.Subjects) != 1 ||
		orders.Subjects[0] != "orders.>" || orders.Consumers < 4 {
		t.Fatalf("ORDERS %+v", orders)
	}
	if kinds["KV_config"].Kind != "kv" || kinds["KV_config"].Bucket != "config" || kinds["OBJ_artifacts"].Kind != "object" {
		t.Fatalf("kinds %+v", kinds)
	}
	for q, n := range map[string]int{"?kind=kv": 1, "?account=OPS": 1, "?q=orders.": 1, "?storage=memory": 1} {
		if code := viewer.Do("GET", r.path("/streams"+q), nil, &streams); code != 200 || len(streams.Items) != n {
			t.Fatalf("streams%s: %d %d", q, code, len(streams.Items))
		}
	}

	var st queues.StreamDetail
	if code := viewer.Do("GET", r.path("/stream?account=APP&name=ORDERS"), nil, &st); code != 200 {
		t.Fatalf("stream: %d", code)
	}
	cons := map[string]queues.Consumer{}
	for _, c := range st.ConsumerList {
		cons[c.Name] = c
	}
	// The filter subjects are written as they were stored, [] when a
	// consumer has none (docs/security-review-v0.9.md finding 30).
	filtered := 0
	for _, c := range st.ConsumerList {
		if c.FilterSubjects == nil {
			t.Fatalf("%s: filter_subjects is not a list", c.Name)
		}
		if slices.Contains(c.FilterSubjects, "orders.created") {
			filtered++
		}
	}
	if filtered == 0 {
		t.Fatalf("no consumer filters orders.created: %+v", st.ConsumerList)
	}
	billing, audit, shipping := cons["billing"], cons["audit"], cons["shipping"]
	if billing.Kind != "pull" || billing.Waiting == nil || billing.BoundClients != nil || !billing.Durable {
		t.Fatalf("billing %+v", billing)
	}
	if audit.Kind != "push" || audit.MaxAckPending != 20 || audit.AckPending != 20 || audit.LastAck != nil || audit.Waiting != nil ||
		audit.BoundClients == nil || *audit.BoundClients != 1 || audit.AckWaitSeconds != 20 {
		t.Fatalf("audit %+v", audit)
	}
	if shipping.BoundClients == nil || *shipping.BoundClients != 2 || len(shipping.Clients) != 2 || shipping.Clients[0].Name == "" {
		t.Fatalf("shipping %+v", shipping)
	}
	if st.DedupWindowSeconds != 120 || st.Storage != "file" {
		t.Fatalf("stream detail %+v", st.Stream)
	}
	if code := viewer.Do("GET", r.path("/stream?account=APP&name=NOPE"), nil, nil); code != 404 {
		t.Fatalf("missing stream: %d", code)
	}

	var consumers struct{ Items []queues.Consumer }
	if code := viewer.Do("GET", r.path("/consumers?stream=ORDERS&kind=push"), nil, &consumers); code != 200 || len(consumers.Items) != 3 {
		t.Fatalf("consumers: %d %d", code, len(consumers.Items))
	}
	// The consumers page lists them without their filter subjects; a
	// stream's page has them (docs/security-review-v0.9.md finding 17).
	if code, body := viewer.Raw("GET", r.path("/consumers"), nil); code != 200 || strings.Contains(body, "filter_subjects") ||
		!strings.Contains(body, `"ack_policy"`) {
		t.Fatalf("consumers: %d %s", code, body)
	}
	if code, body := viewer.Raw("GET", r.path("/stream?account=APP&name=ORDERS"), nil); code != 200 || !strings.Contains(body, `"filter_subjects"`) {
		t.Fatalf("stream: %d %s", code, body)
	}

	var subjects struct{ Items []queues.SubjectRow }
	if code := viewer.Do("GET", r.path("/subjects?account=OPS"), nil, &subjects); code != 200 {
		t.Fatalf("subjects: %d", code)
	}
	seen := map[string]queues.SubjectRow{}
	auditlog := false
	for _, s := range subjects.Items {
		seen[s.Kind+" "+s.Subject] = s
		auditlog = auditlog || s.Kind == "stream" && s.Stream == "AUDITLOG"
	}
	if sub := seen["subscription ops.>"]; sub.QueueGroup != "ops-handlers" || sub.Connections < 1 || len(sub.Clients) == 0 || !auditlog {
		t.Fatalf("subjects %+v", subjects.Items)
	}
	if code := viewer.Do("GET", r.path("/subjects?kind=nope"), nil, nil); code != 422 {
		t.Fatalf("bad kind: %d", code)
	}

	var accounts struct{ Items []queues.Account }
	if code := viewer.Do("GET", r.path("/accounts"), nil, &accounts); code != 200 {
		t.Fatalf("accounts: %d", code)
	}
	accs := map[string]queues.Account{}
	for _, a := range accounts.Items {
		accs[a.Name] = a
	}
	if accs["APP"].Streams != 4 || accs["APP"].Consumers < 5 || accs["APP"].FileBytes == 0 || accs["OPS"].Streams != 1 || !accs[d.SystemAccount].System {
		t.Fatalf("accounts %+v", accs)
	}
}

// TestDropped1h: a stream's drops in the hour are how far its first
// sequence moved among the samples in which it held messages. A new, empty
// stream has first sequence 0 and 1 once it holds its first message:
// before, that counted as one message dropped (and every later count one
// too many: rc.4 lab test, defect 3).
func TestDropped1h(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	ctx := context.Background()
	var id int64
	if err := r.e.DB.QueryRow(ctx, `SELECT id FROM queue_destinations WHERE account = 'APP' AND name = 'ORDERS'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	dropped := func(firsts ...int64) int64 {
		t.Helper()
		if _, err := r.e.DB.Exec(ctx, `DELETE FROM queue_stream_samples WHERE destination_id = $1`, id); err != nil {
			t.Fatal(err)
		}
		for i, f := range firsts {
			at := r.now.Add(-time.Duration(len(firsts)-1-i) * 10 * time.Minute)
			if _, err := r.e.DB.Exec(ctx, `INSERT INTO queue_stream_samples (destination_id, ts, messages, bytes, first_seq, last_seq)
				VALUES ($1, $2, 10, 100, $3::bigint, $3::bigint + 9)`, id, at, f); err != nil {
				t.Fatal(err)
			}
		}
		var streams struct{ Items []queues.Stream }
		if code := viewer.Do("GET", r.path("/streams?account=APP&q=orders"), nil, &streams); code != 200 || len(streams.Items) != 1 ||
			streams.Items[0].Dropped1h == nil {
			t.Fatalf("streams: %d %+v", code, streams)
		}
		return *streams.Items[0].Dropped1h
	}
	// Created empty, then its first message: nothing dropped.
	if n := dropped(0, 0, 1, 1); n != 0 {
		t.Fatalf("new stream: %d dropped", n)
	}
	// Messages 1 to 3,459 dropped: the first sequence is 3,460.
	if n := dropped(0, 1, 2000, 3460); n != 3459 {
		t.Fatalf("%d dropped, want 3,459", n)
	}
	// Deleted and created again under its name within the hour: 500 of
	// the old stream, then 2 of the new one. Before, 1,000,499
	// (docs/security-review-v0.9.md finding 22).
	if n := dropped(1000000, 1000500, 1, 3); n != 502 {
		t.Fatalf("recreated: %d dropped, want 502", n)
	}
	// Created again and still empty.
	if n := dropped(1000000, 1000500, 0); n != 500 {
		t.Fatalf("recreated, empty: %d dropped, want 500", n)
	}
}

// TestSubjectsPage: the subjects page is filtered, sorted and paged on the
// server (docs/security-review-v0.9.md finding 17): one row per account,
// subject and queue group (or stream), the reply inboxes only when asked,
// and a filter that names only connections counts only them.
func TestSubjectsPage(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	clients := `[
		{"node":"n1","account":"APP","cid":1,"name":"alpha","subjects":[{"subject":"orders.created","queue":"workers"},{"subject":"_INBOX.abc"},{"subject":"shared.x"}]},
		{"node":"n2","account":"APP","cid":2,"name":"Beta","subjects":[{"subject":"orders.created","queue":"workers"},{"subject":"shared.x"}]},
		{"node":"n3","account":"OPS","cid":3,"name":"","subjects":[{"subject":"shared.x"}]}]`
	dests := `[{"account":"APP","name":"ORDERS","kind":"stream","details":{"subjects":["orders.>"]}}]`
	if _, err := r.e.DB.Exec(context.Background(), `UPDATE queue_snapshots SET destinations = $2::text::json,
		clients = $3::text::json WHERE queue_cluster_id = $1`, r.qc, dests, clients); err != nil {
		t.Fatal(err)
	}
	type page struct {
		Items    []queues.SubjectRow
		Total    int
		Accounts []string
		Inboxes  int
	}
	get := func(query string) page {
		t.Helper()
		var p page
		if code := viewer.Do("GET", r.path("/subjects"+query), nil, &p); code != 200 {
			t.Fatalf("%s: %d", query, code)
		}
		return p
	}
	rows := func(p page) string {
		var b strings.Builder
		for _, x := range p.Items {
			f := []string{x.Account, x.Subject}
			if g := x.Stream + x.QueueGroup; g != "" {
				f = append(f, g)
			}
			fmt.Fprintf(&b, "%s %d %v; ", strings.Join(f, " "), x.Connections, x.Clients)
		}
		return b.String()
	}
	for _, c := range []struct {
		query, want string
		total       int
	}{
		{"", "APP orders.> ORDERS 0 []; APP orders.created workers 2 [alpha Beta]; APP shared.x 2 [alpha Beta]; OPS shared.x 1 []; ", 4},
		{"?inboxes=true", "APP _INBOX.abc 1 [alpha]; APP orders.> ORDERS 0 []; APP orders.created workers 2 [alpha Beta]; APP shared.x 2 [alpha Beta]; OPS shared.x 1 []; ", 5},
		// Beta's subscriptions, counting only Beta (the name ignores case).
		{"?q=beta", "APP orders.created workers 1 [Beta]; APP shared.x 1 [Beta]; ", 2},
		{"?q=SHARED", "APP shared.x 2 [alpha Beta]; OPS shared.x 1 []; ", 2},
		{"?q=orders", "APP orders.> ORDERS 0 []; APP orders.created workers 2 [alpha Beta]; ", 2},
		{"?account=OPS", "OPS shared.x 1 []; ", 1},
		{"?kind=stream", "APP orders.> ORDERS 0 []; ", 1},
		// By connections, the streams' subjects last either way; ties by
		// subject, then account.
		{"?sort=connections&order=desc", "APP orders.created workers 2 [alpha Beta]; APP shared.x 2 [alpha Beta]; OPS shared.x 1 []; APP orders.> ORDERS 0 []; ", 4},
		{"?sort=connections&order=asc", "OPS shared.x 1 []; APP orders.created workers 2 [alpha Beta]; APP shared.x 2 [alpha Beta]; APP orders.> ORDERS 0 []; ", 4},
		{"?sort=account&order=desc", "OPS shared.x 1 []; APP orders.> ORDERS 0 []; APP orders.created workers 2 [alpha Beta]; APP shared.x 2 [alpha Beta]; ", 4},
		{"?sort=kind", "APP orders.> ORDERS 0 []; APP shared.x 2 [alpha Beta]; OPS shared.x 1 []; APP orders.created workers 2 [alpha Beta]; ", 4},
		// Down by subject; ties up by account.
		{"?per_page=10&page=1&sort=subject&order=desc", "APP shared.x 2 [alpha Beta]; OPS shared.x 1 []; APP orders.created workers 2 [alpha Beta]; APP orders.> ORDERS 0 []; ", 4},
		{"?per_page=10&page=2", "", 4},
	} {
		p := get(c.query)
		if got := rows(p); got != c.want || p.Total != c.total {
			t.Errorf("%s:\n got %s (%d)\nwant %s (%d)", c.query, got, p.Total, c.want, c.total)
		}
		// Every account, and the reply inboxes that pass the other
		// filters (alpha's, in APP).
		inboxes := 1
		if strings.Contains(c.query, "q=") || strings.Contains(c.query, "account=OPS") || strings.Contains(c.query, "kind=stream") {
			inboxes = 0
		}
		if !slices.Equal(p.Accounts, []string{"APP", "OPS"}) || p.Inboxes != inboxes {
			t.Errorf("%s: accounts %v, inboxes %d", c.query, p.Accounts, p.Inboxes)
		}
	}
	for _, q := range append([]string{"?sort=nope", "?order=up", "?per_page=7", "?inboxes=yes", "?q=" + strings.Repeat("x", 201)},
		pageOverflow...) {
		if code := viewer.Do("GET", r.path("/subjects"+q), nil, nil); code != 422 {
			t.Errorf("%s: %d", q, code)
		}
	}
	// The last page number taken is past the end, and empty.
	var last struct {
		Items []any `json:"items"`
	}
	if code := viewer.Do("GET", r.path("/subjects?page=1000000&per_page=100"), nil, &last); code != 200 || len(last.Items) != 0 {
		t.Errorf("page 1,000,000: %d, %d items", code, len(last.Items))
	}
}

// pageOverflow are page numbers a paged list refuses: below 1, not a
// number, and so large that (page-1)*per_page overflowed an int and
// panicked (docs/security-review-v0.9.md finding 27).
var pageOverflow = []string{"?page=0", "?page=-1", "?page=abc", "?page=99999999999999999999&per_page=10",
	"?page=922337203685477582&per_page=10", "?page=9223372036854775807&per_page=100", "?page=1000001", "?per_page=abc"}

// TestRateOfADownServer: a server that does not answer now has no message
// rate, and the cluster's leaves it out. Before, it showed the rate of its
// last two samples, which the cluster's added in (rc.4 lab test, defect 4).
func TestRateOfADownServer(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	ctx := context.Background()
	// n2 took 3,000 messages in the 30 s before the collection: 100/s.
	if _, err := r.e.DB.Exec(ctx, `INSERT INTO queue_server_samples (queue_cluster_id, ts, in_msgs, out_msgs, in_bytes, out_bytes, up, healthy, server)
		SELECT queue_cluster_id, ts - interval '30 seconds', in_msgs - 3000, out_msgs - 3000, in_bytes - 3000, out_bytes - 3000, true, true, server
		FROM queue_server_samples WHERE server = 'n2'`); err != nil {
		t.Fatal(err)
	}
	rateOf := func() (*float64, *float64) {
		t.Helper()
		var d queues.ClusterDetail
		if code := viewer.Do("GET", r.path(""), nil, &d); code != 200 {
			t.Fatalf("cluster: %d", code)
		}
		for _, s := range d.Servers {
			if s.Pod == "n2" {
				return s.MsgsInPerS, d.MsgsInPerS
			}
		}
		t.Fatal("no n2")
		return nil, nil
	}
	if n2, all := rateOf(); n2 == nil || *n2 != 100 || all == nil || *all < 100 {
		t.Fatalf("up: n2 %v, cluster %v", n2, all)
	}
	// n2 stops answering.
	r.g.mu.Lock()
	delete(r.g.pods, "n2")
	r.g.mu.Unlock()
	r.now = r.now.Add(30 * time.Second)
	if err := r.col.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	n2, all := rateOf()
	if n2 != nil || all == nil || *all >= 100 {
		t.Fatalf("down: n2 %v, cluster %v", n2, all)
	}
	var list struct{ Summary queues.Summary }
	if code := viewer.Do("GET", "/api/v1/queues/clusters", nil, &list); code != 200 || list.Summary.MsgsInPerS == nil ||
		*list.Summary.MsgsInPerS >= 100 {
		t.Fatalf("overview: %d %+v", code, list.Summary)
	}
}

// TestConnectionsAPI: paged, sorted and filtered on the server, with the
// client IP mapped to its pod.
func TestConnectionsAPI(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	type page struct {
		Items        []queues.Connection
		Total        int
		ClientsTotal int `json:"clients_total"`
	}
	var all page
	if code := viewer.Do("GET", r.path("/connections?per_page=100"), nil, &all); code != 200 || all.Total == 0 || len(all.Items) != all.Total {
		t.Fatalf("connections: %d %+v", code, all)
	}
	// The first client's IP is a pod of the cluster; the others are not.
	ip := all.Items[0].IP
	ctx := context.Background()
	var cluster uuid.UUID
	if err := r.e.DB.QueryRow(ctx, `SELECT cluster_id FROM queue_clusters WHERE id = $1`, r.qc).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.DB.Exec(ctx, `INSERT INTO queue_pod_addresses (cluster_id, ip, namespace, pod, owner_kind, owner_name)
		VALUES ($1, $2, 'shop', 'orders-api-7d9f-x2', 'Deployment', 'orders-api')`, cluster, ip); err != nil {
		t.Fatal(err)
	}
	var p page
	if code := viewer.Do("GET", r.path("/connections?q=orders-api"), nil, &p); code != 200 || p.Total < 1 {
		t.Fatalf("by pod: %d %+v", code, p)
	}
	for _, c := range p.Items {
		if c.Pod == nil || c.Pod.Name != "orders-api-7d9f-x2" || c.Pod.WorkloadName != "orders-api" || c.Server == "" || c.ServerPod == "" {
			t.Fatalf("mapped %+v", c)
		}
	}
	if code := viewer.Do("GET", r.path("/connections?state=unnamed&per_page=100"), nil, &p); code != 200 || p.Total < 1 {
		t.Fatalf("unnamed: %d %+v", code, p)
	}
	for _, c := range p.Items {
		if c.Name != "" {
			t.Fatalf("unnamed: %+v", c)
		}
	}
	// Paging and sort.
	if code := viewer.Do("GET", r.path("/connections?per_page=10&sort=subscriptions&order=asc"), nil, &p); code != 200 || p.Total != all.Total {
		t.Fatalf("page: %d %+v", code, p)
	}
	for i := 1; i < len(p.Items); i++ {
		if p.Items[i].Subscriptions < p.Items[i-1].Subscriptions {
			t.Fatalf("not sorted: %+v", p.Items)
		}
	}
	if all.Total > 10 && len(p.Items) != 10 {
		t.Fatalf("page size %d", len(p.Items))
	}
	for _, bad := range append([]string{"?sort=password", "?per_page=7", "?state=closed", "?order=up"}, pageOverflow...) {
		if code := viewer.Do("GET", r.path("/connections"+bad), nil, nil); code != 422 {
			t.Fatalf("%s: %d", bad, code)
		}
	}
}

// TestHistoryAPI: samples for a recent range, hourly values beyond the
// sample retention, and the ack-pending marker of the stuck consumer.
func TestHistoryAPI(t *testing.T) {
	r := newReadEnv(t)
	// A second collection a minute later, so the series has two samples.
	r.now = r.now.Add(time.Minute)
	if err := r.col.CollectNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Second)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	from := url.QueryEscape(r.now.Add(-time.Hour).Format(time.RFC3339))
	var h queues.History
	if code := viewer.Do("GET", r.path("/history?kind=consumer&account=APP&stream=ORDERS&consumer=audit&from="+from), nil, &h); code != 200 ||
		h.Resolution != "sample" || len(h.Points) != 2 {
		t.Fatalf("consumer: %d %+v", code, h)
	}
	if h.Points[0].Values["ack_pending"] != 20 || len(h.Markers) != 1 || h.Markers[0].Kind != "ack_pending_max" {
		t.Fatalf("consumer series %+v", h)
	}
	if code := viewer.Do("GET", r.path("/history?kind=stream&account=APP&stream=ORDERS&from="+from), nil, &h); code != 200 || len(h.Points) != 2 {
		t.Fatalf("stream: %d %+v", code, h)
	}
	if code := viewer.Do("GET", r.path("/history?kind=server&server=n1&from="+from), nil, &h); code != 200 || len(h.Points) != 2 {
		t.Fatalf("server: %d %+v", code, h)
	}
	old := url.QueryEscape(r.now.Add(-30 * 24 * time.Hour).Format(time.RFC3339))
	if code := viewer.Do("GET", r.path("/history?kind=stream&account=APP&stream=ORDERS&from="+old), nil, &h); code != 200 ||
		h.Resolution != "hourly" || h.StepSeconds%3600 != 0 {
		t.Fatalf("hourly: %d %+v", code, h)
	}
	tooOld := url.QueryEscape(r.now.Add(-100 * 24 * time.Hour).Format(time.RFC3339))
	for _, q := range []string{"?kind=stream&account=APP&stream=ORDERS&from=" + tooOld, "?kind=disk&from=" + from, "?kind=stream&account=APP&stream=ORDERS"} {
		if code := viewer.Do("GET", r.path("/history"+q), nil, nil); code != 422 {
			t.Fatalf("%s: %d", q, code)
		}
	}
	if code := viewer.Do("GET", r.path("/history?kind=consumer&account=APP&stream=ORDERS&consumer=nope&from="+from), nil, nil); code != 404 {
		t.Fatalf("unknown consumer: %d", code)
	}
}

// TestSubjectLookupAPI: every pod is asked; streams and subscriptions that
// receive the subject; wildcards and unknown accounts refused before NATS;
// 10 lookups a minute per user.
func TestSubjectLookupAPI(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	r.g.requested = nil
	var res queues.LookupResult
	body := map[string]string{"subject": "orders.created", "account": "APP"}
	if code := viewer.Do("POST", r.path("/subject-lookup"), body, &res); code != 200 {
		t.Fatalf("lookup: %d", code)
	}
	if res.ServersAsked != 3 || res.ServersAnswered != 3 || len(res.Streams) != 1 || res.Streams[0].Name != "ORDERS" ||
		res.Streams[0].MatchedBy != "orders.>" {
		t.Fatalf("result %+v", res)
	}
	subjects := map[string]bool{}
	for _, s := range res.Subscriptions {
		subjects[s.MatchedBy] = true
		if s.Server == "" {
			t.Fatalf("subscription %+v", s)
		}
	}
	if !subjects["orders.created"] || !subjects["orders.*"] {
		t.Fatalf("subscriptions %+v", res.Subscriptions)
	}
	asked := 0
	for _, q := range r.g.requested {
		if strings.Contains(q, "GET /subsz?") {
			asked++
			if !strings.Contains(q, "acc=APP") || !strings.Contains(q, "test=orders.created") || strings.Contains(q, "auth") {
				t.Fatalf("request %q", q)
			}
		}
	}
	if asked != 3 {
		t.Fatalf("%d pods asked: %v", asked, r.g.requested)
	}

	// Refused before NATS, and not counted.
	r.g.requested = nil
	for _, in := range []map[string]string{
		{"subject": "orders.*", "account": "APP"},
		{"subject": "orders.>", "account": "APP"},
		{"subject": "orders..created", "account": "APP"},
		{"subject": "orders created", "account": "APP"},
		{"subject": "", "account": "APP"},
		{"subject": "orders.created", "account": "NOPE"},
		{"subject": "orders.created", "account": ""},
		{"subject": strings.Repeat("a", 256), "account": "APP"},
	} {
		if code := viewer.Do("POST", r.path("/subject-lookup"), in, nil); code != 422 {
			t.Fatalf("%v: %d", in, code)
		}
	}
	if len(r.g.requested) != 0 {
		t.Fatalf("refused lookups reached NATS: %v", r.g.requested)
	}
	// Nine more are allowed (one was made), the next is 429.
	for i := 0; i < queues.LookupsPerMinute-1; i++ {
		if code := viewer.Do("POST", r.path("/subject-lookup"), body, nil); code != 200 {
			t.Fatalf("lookup %d: %d", i+2, code)
		}
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", r.e.Srv.URL+r.path("/subject-lookup"), bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", viewer.CSRF)
	resp, err := viewer.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("11th: %d %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	// Another user has their own window; a minute later the first may again.
	other := r.e.Login(r.e.Principal("other", "Member", "viewer@env=prod"))
	if code := other.Do("POST", r.path("/subject-lookup"), body, nil); code != 200 {
		t.Fatalf("other user: %d", code)
	}
	r.now = r.now.Add(61 * time.Second)
	if code := viewer.Do("POST", r.path("/subject-lookup"), body, nil); code != 200 {
		t.Fatalf("after a minute: %d", code)
	}
	// The agent offline: 409, not counted.
	r.g.mu.Lock()
	r.g.offline = true
	r.g.mu.Unlock()
	if code := other.Do("POST", r.path("/subject-lookup"), body, nil); code != 409 {
		t.Fatalf("offline: %d", code)
	}
}

// TestReadScope: a NATS cluster outside the caller's scope answers 404 on
// every read, and is not listed.
func TestReadScope(t *testing.T) {
	r := newReadEnv(t)
	staging := r.e.Login(r.e.Principal("stg", "Member", "viewer@env=staging"))
	var list struct{ Items []queues.ClusterRow }
	if code := staging.Do("GET", "/api/v1/queues/clusters", nil, &list); code != 200 || len(list.Items) != 0 {
		t.Fatalf("list: %d %+v", code, list)
	}
	from := url.QueryEscape(r.now.Add(-time.Hour).Format(time.RFC3339))
	for _, p := range []string{"", "/streams", "/stream?account=APP&name=ORDERS", "/consumers", "/connections", "/accounts", "/subjects",
		"/history?kind=stream&account=APP&stream=ORDERS&from=" + from} {
		if code := staging.Do("GET", r.path(p), nil, nil); code != 404 {
			t.Fatalf("GET %s: %d", p, code)
		}
	}
	r.g.requested = nil
	if code := staging.Do("POST", r.path("/subject-lookup"), map[string]string{"subject": "orders.created", "account": "APP"}, nil); code != 404 {
		t.Fatalf("lookup: %d", code)
	}
	if len(r.g.requested) != 0 {
		t.Fatalf("out of scope lookup reached NATS: %v", r.g.requested)
	}
	if code := staging.Do("GET", "/api/v1/queues/clusters/"+uuid.NewString(), nil, nil); code != 404 {
		t.Fatalf("unknown: %d", code)
	}
	// A cluster not collected yet is listed as unknown, without numbers.
	if _, err := r.e.DB.Exec(context.Background(), `DELETE FROM queue_snapshots; DELETE FROM queue_collection_state`); err != nil {
		t.Fatal(err)
	}
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	if code := viewer.Do("GET", "/api/v1/queues/clusters", nil, &list); code != 200 || len(list.Items) != 1 ||
		list.Items[0].Health != "unknown" || list.Items[0].CollectedAt != nil {
		t.Fatalf("uncollected: %d %+v", code, list)
	}
}
