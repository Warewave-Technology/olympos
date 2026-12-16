package queues_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/queues"
	"github.com/Warewave-Technology/olympos/internal/queues/nats"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/targetid"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// podServer answers like the agent's monitor tunnel: from a directory of
// golden answers (its requests.tsv), with overrides by path.
type podServer struct {
	dir   string
	files map[string][2]string // normalized path → status, file
	over  map[string]func(w http.ResponseWriter)
}

func norm(pathQuery string) string {
	u, err := url.Parse(pathQuery)
	if err != nil {
		return pathQuery
	}
	if q := u.Query().Encode(); q != "" {
		return u.Path + "?" + q
	}
	return u.Path
}

func newPodServer(t *testing.T, dir string) *podServer {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "requests.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	p := &podServer{dir: dir, files: map[string][2]string{}, over: map[string]func(http.ResponseWriter){}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) == 4 {
			p.files[norm(parts[1])] = [2]string{parts[2], parts[3]}
			// The capture asked for closed connections without sort and
			// limit; the provider asks for the newest by stop time.
			if parts[1] == "/connz?state=closed" {
				p.files[norm("/connz?state=closed&sort=stop&limit=64")] = [2]string{parts[2], parts[3]}
			}
		}
	}
	return p
}

func (p *podServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k := norm(r.URL.RequestURI())
	if o := p.over[k]; o != nil {
		o(w)
		return
	}
	e, ok := p.files[k]
	if !ok {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	b, err := os.ReadFile(filepath.Join(p.dir, e[1]))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if strings.HasSuffix(e[1], ".json") {
		w.Header().Set("Content-Type", "application/json")
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	st, _ := strconv.Atoi(e[0])
	w.WriteHeader(st)
	_, _ = w.Write(b)
}

// fakeGateway opens "tunnels" as in-memory connections to podServers.
type fakeGateway struct {
	mu        sync.Mutex
	offline   bool
	pods      map[string]http.Handler
	open      int
	maxOpen   int
	dials     int
	opened    int
	requested []string
}

type pipeConn struct {
	net.Conn
	g    *fakeGateway
	once sync.Once
}

func (c *pipeConn) WireBytes() int64 { return 0 }

// Close releases the tunnel a moment later, as the gateway does: it counts
// a tunnel until the agent's end of it has gone.
func (c *pipeConn) Close() error {
	c.once.Do(func() {
		time.AfterFunc(30*time.Millisecond, func() {
			c.g.mu.Lock()
			c.g.open--
			c.g.mu.Unlock()
		})
	})
	return c.Conn.Close()
}

type oneConn struct {
	c    net.Conn
	done chan struct{}
	once sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	if c := l.c; c != nil {
		l.c = nil
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConn) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *oneConn) Addr() net.Addr { return &net.TCPAddr{} }

func (g *fakeGateway) Connected(uuid.UUID) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.offline
}

func (g *fakeGateway) DialQueueMonitor(ctx context.Context, _ uuid.UUID, _ string, pod string) (gateway.Conn, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dials++
	h := g.pods[pod]
	if h == nil {
		return nil, errors.New("tunnel rejected: pod not reachable")
	}
	if g.open >= gateway.MaxQueueMonitors {
		return nil, gateway.ErrTooManyQueueMonitors
	}
	g.open++
	g.opened++
	g.maxOpen = max(g.maxOpen, g.open)
	a, b := net.Pipe()
	l := &oneConn{c: b, done: make(chan struct{})}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.requested = append(g.requested, pod+" "+r.Method+" "+r.URL.RequestURI())
		g.mu.Unlock()
		h.ServeHTTP(w, r)
	}), ReadHeaderTimeout: 5 * time.Second}
	srv.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			_ = l.Close()
		}
	}
	go func() { _ = srv.Serve(l) }()
	return &pipeConn{Conn: a, g: g}, nil
}

func goldenPods(t *testing.T, set string, names ...string) map[string]http.Handler {
	out := map[string]http.Handler{}
	for _, n := range names {
		out[n] = newPodServer(t, filepath.Join("nats", "testdata", set, n))
	}
	return out
}

// setup enrols a cluster with an annotated NATS StatefulSet of three pods.
func setup(t *testing.T) (*store.DB, uuid.UUID, uuid.UUID) {
	t.Helper()
	db := testutil.DB(t)
	ctx := context.Background()
	var cluster uuid.UUID
	if err := db.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ('lab', '{}', 'online') RETURNING id`).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	svc := &queues.Service{DB: db, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	w := &pb.QueueWorkload{QueueId: targetid.QueueID(cluster.String(), "msg", "StatefulSet", "nats"), Namespace: "msg",
		Kind: "StatefulSet", Name: "nats", Replicas: 3, Image: "nats:2.11.17", MonitorPort: 8222, DisplayName: "bus", Annotated: true,
		Pods: []*pb.QueuePod{{Name: "n1", Ready: true}, {Name: "n2", Ready: true}, {Name: "n3", Ready: true}}}
	if err := svc.Workloads(ctx, cluster, &pb.QueueWorkloads{Workloads: []*pb.QueueWorkload{w}}); err != nil {
		t.Fatal(err)
	}
	var qc uuid.UUID
	if err := db.QueryRow(ctx, `SELECT id FROM queue_clusters`).Scan(&qc); err != nil {
		t.Fatal(err)
	}
	return db, cluster, qc
}

func newCollector(db *store.DB, g *fakeGateway, log *slog.Logger, now func() time.Time) *queues.Collector {
	return &queues.Collector{DB: db, Gateway: g, Log: log, Now: now,
		Providers: map[string]queues.QueueProvider{nats.Broker: &nats.Provider{Now: now}}}
}

func count(t *testing.T, db *store.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

type state struct {
	health, kind, lastErr string
	failures              int
	success               *time.Time
}

func readState(t *testing.T, db *store.DB, qc uuid.UUID) state {
	t.Helper()
	var s state
	if err := db.QueryRow(context.Background(), `SELECT health, error_kind, last_error, failures, last_success_at
		FROM queue_collection_state WHERE queue_cluster_id = $1`, qc).Scan(&s.health, &s.kind, &s.lastErr, &s.failures, &s.success); err != nil {
		t.Fatal(err)
	}
	return s
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// TestCollectorThroughTunnels: a collection of the 2.11 cluster through
// the monitor tunnels, stored.
func TestCollectorThroughTunnels(t *testing.T) {
	db, _, qc := setup(t)
	g := &fakeGateway{pods: goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")}
	now := time.Now().UTC()
	c := newCollector(db, g, quiet(), func() time.Time { return now })
	if err := c.CollectNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g.maxOpen > 2 || g.maxOpen == 0 {
		t.Fatalf("%d tunnels open at once", g.maxOpen)
	}
	// One tunnel per pod, every read of the pod in it. A dial refused as
	// one too many (the first pod's tunnel not yet released) is retried.
	if g.opened != 3 {
		t.Fatalf("%d tunnels for 3 pods", g.opened)
	}
	for _, r := range g.requested {
		if !strings.Contains(r, " GET /") || strings.Contains(strings.ToLower(r), "auth") {
			t.Fatalf("request %q", r)
		}
	}
	s := readState(t, db, qc)
	if s.health != "healthy" || s.failures != 0 || s.success == nil {
		t.Fatalf("state %+v", s)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_snapshots WHERE health = 'healthy' AND servers_up = 3 AND servers_expected = 3
		AND jsonb_array_length(data->'destinations') = 5 AND jsonb_array_length(clients) > 0`); n != 1 {
		t.Fatalf("%d snapshots", n)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_server_samples WHERE up AND healthy`); n != 3 {
		t.Fatalf("%d server samples", n)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_stream_samples`); n != 5 {
		t.Fatalf("%d stream samples", n)
	}
	readers := count(t, db, `SELECT jsonb_array_length(data->'readers') FROM queue_snapshots`)
	if n := count(t, db, `SELECT count(*) FROM queue_consumer_samples`); n != readers || n < 6 {
		t.Fatalf("%d consumer samples for %d readers", n, readers)
	}
	// The stuck consumer's numbers come from its leader, n3.
	if n := count(t, db, `SELECT count(*) FROM queue_consumer_samples s JOIN queue_readers r ON r.id = s.reader_id
		WHERE r.name = 'audit' AND s.pending = 699 AND s.ack_pending = 20 AND s.last_ack IS NULL`); n != 1 {
		t.Fatal("audit sample")
	}
}

// TestCollectorOnePodDown: one pod does not answer. The cluster is
// degraded, its server sample says so, and the rest is stored.
func TestCollectorOnePodDown(t *testing.T) {
	db, _, qc := setup(t)
	pods := goldenPods(t, "nats-2.11-cluster-n1-down", "n2", "n3")
	g := &fakeGateway{pods: pods}
	now := time.Now().UTC()
	c := newCollector(db, g, quiet(), func() time.Time { return now })
	if err := c.CollectNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := readState(t, db, qc); s.health != "degraded" || s.failures != 0 {
		t.Fatalf("state %+v", s)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_server_samples WHERE server = 'n1' AND NOT up AND cpu IS NULL`); n != 1 {
		t.Fatal("n1 sample")
	}
	if n := count(t, db, `SELECT count(*) FROM queue_snapshots WHERE health = 'degraded' AND servers_up = 2
		AND data->'cluster'->'details'->>'meta_leader' = 'n2'`); n != 1 {
		t.Fatal("snapshot")
	}
	if n := count(t, db, `SELECT count(*) FROM queue_stream_samples`); n != 4 {
		t.Fatalf("%d stream samples", n)
	}
}

// TestCollectorFailures: three collections in a row with no pod answering
// are counted (queue.collection_failed, Q4); the snapshot keeps the last
// data; a collection that works again resets the count.
func TestCollectorFailures(t *testing.T) {
	db, _, qc := setup(t)
	g := &fakeGateway{pods: goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")}
	now := time.Now().UTC()
	var logs bytes.Buffer
	c := newCollector(db, g, slog.New(slog.NewTextHandler(&logs, nil)), func() time.Time { return now })
	ctx := context.Background()
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	pods := g.pods
	g.pods = map[string]http.Handler{}
	g.mu.Unlock()
	for i := 1; i <= 3; i++ {
		now = now.Add(30 * time.Second)
		if err := c.CollectNow(ctx); err != nil {
			t.Fatal(err)
		}
		s := readState(t, db, qc)
		if s.failures != i || s.health != "down" || s.kind != queues.FailNoServer || !strings.Contains(s.lastErr, "not answering") {
			t.Fatalf("attempt %d: %+v", i, s)
		}
	}
	if n := count(t, db, `SELECT count(*) FROM queue_snapshots WHERE health = 'healthy'`); n != 1 {
		t.Fatal("the snapshot keeps the last data")
	}
	// Logged when it starts, not at every attempt.
	if n := strings.Count(logs.String(), "no server answered"); n != 1 {
		t.Fatalf("logged %d times: %s", n, logs.String())
	}
	if n := count(t, db, `SELECT count(*) FROM queue_server_samples WHERE NOT up`); n != 9 {
		t.Fatalf("%d down samples", n)
	}
	// The agent goes offline: counted too, with its kind; nothing sampled.
	g.mu.Lock()
	g.offline = true
	g.mu.Unlock()
	now = now.Add(30 * time.Second)
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if s := readState(t, db, qc); s.failures != 4 || s.kind != queues.FailAgentOffline {
		t.Fatalf("offline: %+v", s)
	}
	g.mu.Lock()
	g.offline, g.pods = false, pods
	g.mu.Unlock()
	now = now.Add(30 * time.Second)
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if s := readState(t, db, qc); s.failures != 0 || s.kind != "" || s.health != "healthy" {
		t.Fatalf("recovered: %+v", s)
	}
	var failing *time.Time
	if err := db.QueryRow(ctx, `SELECT failing_since FROM queue_collection_state`).Scan(&failing); err != nil || failing != nil {
		t.Fatalf("failing_since %v %v", failing, err)
	}
}

// The canaries of TestCredentialCanary: what a credential in a monitoring
// answer would look like. Fake values; none may reach the database or a
// log.
const (
	canaryJWT     = "CANARY-operator-jwt-7d1e" // gitleaks:allow
	canaryClaim   = "CANARY-operator-claim-41af"
	canaryRoute   = "CANARY-route-pass-90c2"   // gitleaks:allow
	canaryGateway = "CANARY-gateway-pass-5b3e" // gitleaks:allow
	canaryLeaf    = "CANARY-leaf-pass-e6d4"    // gitleaks:allow
	canaryConnect = "CANARY-connect-url-0a77"
	canaryTag     = "CANARY-tag-11fe"
	canaryMeta    = "CANARY-metadata-2c90"
	canaryAccJWT  = "CANARY-account-jwt-3f18" // gitleaks:allow
	canaryUser    = "CANARY-authorized-user-8e21"
	canaryConnJWT = "CANARY-conn-jwt-c4a9" // gitleaks:allow
	canaryDesc    = "CANARY-stream-description-77b0"
)

var canaries = []string{canaryJWT, canaryClaim, canaryRoute, canaryGateway, canaryLeaf, canaryConnect, canaryTag, canaryMeta,
	canaryAccJWT, canaryUser, canaryConnJWT, canaryDesc}

func jsonAnswer(body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

// TestCredentialCanary: credential-looking values in /varz (operator JWTs
// and claims, user info in the cluster, gateway and leafnode URLs,
// connect_urls, tags, metadata), in /accountz (an account's JWT) and in
// /connz (what auth=true would add) never reach storage or a log
// (docs/security-model.md › Queues › What is stored).
func TestCredentialCanary(t *testing.T) {
	db, _, _ := setup(t)
	pods := goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")
	n1 := pods["n1"].(*podServer)
	n1.over["/varz"] = jsonAnswer(`{"server_id":"NTESTSERVER","server_name":"n1","version":"2.11.17","start":"2026-12-16T10:35:27Z",
		"now":"2026-12-16T10:41:41Z","mem":1,"cpu":1,"connections":1,
		"trusted_operators_jwt":["` + canaryJWT + `"],"trusted_operators_claim":[{"name":"` + canaryClaim + `"}],
		"connect_urls":["nats://u:` + canaryConnect + `@10.0.0.1:4222"],"ws_connect_urls":["ws://u:` + canaryConnect + `@10.0.0.1:443"],
		"tags":["` + canaryTag + `"],"metadata":{"k":"` + canaryMeta + `"},
		"cluster":{"name":"olq0","urls":["nats://route:` + canaryRoute + `@n2:6222"]},
		"gateway":{"name":"olq0","gateways":[{"name":"remote","urls":["nats://gw:` + canaryGateway + `@gw:7222"]}]},
		"leaf":{"remotes":[{"local_account":"OPS","urls":["nats://leaf:` + canaryLeaf + `@hub:7422"]}]},
		"jetstream":{"config":{"max_memory":1,"max_storage":1,"store_dir":"/` + canaryMeta + `"},"stats":{"memory":0,"storage":0,"api":{"total":1,"errors":0}},
		  "meta":{"leader":"n1","cluster_size":3}}}`)
	n1.over["/accountz"] = jsonAnswer(`{"system_account":"SYS","accounts":["APP","OPS","SYS"],
		"account_detail":{"jwt":"` + canaryAccJWT + `","decoded_jwt":{"sub":"` + canaryAccJWT + `"},"issuer_key":"` + canaryAccJWT + `"}}`)
	n1.over[norm("/connz?acc=APP&subs=detail&limit=256")] = jsonAnswer(`{"total":1,"offset":0,"limit":256,"connections":[
		{"cid":7,"ip":"10.1.2.3","port":5555,"name":"worker","authorized_user":"` + canaryUser + `","jwt":"` + canaryConnJWT + `",
		 "issuer_key":"` + canaryConnJWT + `","name_tag":"` + canaryTag + `","tags":["` + canaryTag + `"],"account":"APP",
		 "tls_peer_certs":[{"subject":"` + canaryUser + `"}],"subscriptions_list_detail":[{"subject":"orders.created","sid":"1","msgs":1,"cid":7}]}]}`)
	n1.over[norm("/jsz?accounts=true&streams=true&consumers=true&config=true")] = jsonAnswer(`{"server_id":"NTESTSERVER","now":"2026-12-16T10:41:41Z",
		"meta_cluster":{"name":"olq0","leader":"n1","cluster_size":3,"replicas":[]},
		"account_details":[{"name":"APP","stream_detail":[{"name":"PROBE","cluster":{"leader":"n1"},
		  "config":{"name":"PROBE","description":"` + canaryDesc + `","subjects":["c.>"],"metadata":{"k":"` + canaryMeta + `"}},
		  "state":{"messages":1,"bytes":1,"first_seq":1,"last_seq":1},
		  "consumer_detail":[{"name":"c1","config":{"durable_name":"c1","description":"` + canaryDesc + `","metadata":{"k":"` + canaryMeta + `"}},
		    "cluster":{"leader":"n1"},"num_pending":1}]}]}]}`)

	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	g := &fakeGateway{pods: pods}
	c := newCollector(db, g, log, time.Now)
	ctx := context.Background()
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_stream_samples s JOIN queue_destinations d ON d.id = s.destination_id
		WHERE d.name = 'PROBE'`); n != 1 {
		t.Fatal("the canary stream was not collected: the test proves nothing")
	}
	if n := count(t, db, `SELECT count(*) FROM queue_snapshots WHERE clients @> '[{"ip":"10.1.2.3","name":"worker"}]'`); n != 1 {
		t.Fatal("the canary connection was not stored: the test proves nothing")
	}
	checkCanaries(t, db, logs.String())

	// Once more with n1's /varz failing in NATS's way, which logs.
	n1.over["/varz"] = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad request"))
	}
	g.mu.Lock()
	g.pods = map[string]http.Handler{"n1": n1}
	g.mu.Unlock()
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "bad request") {
		t.Fatalf("no failure logged: %s", logs.String())
	}
	checkCanaries(t, db, logs.String())
}

// checkCanaries dumps every Queues table, partitions included, as text and
// looks for the canaries there and in logs.
func checkCanaries(t *testing.T, db *store.DB, logs string) {
	t.Helper()
	ctx := context.Background()
	rows, err := db.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND c.relname LIKE 'queue\_%'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()
	if len(tables) < 12 {
		t.Fatalf("tables %v", tables)
	}
	var dump strings.Builder
	for _, tbl := range tables {
		var s *string
		if err := db.QueryRow(ctx, `SELECT string_agg(t::text, E'\n') FROM `+tbl+` t`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		if s != nil {
			dump.WriteString(*s)
		}
	}
	all := dump.String() + logs
	if !strings.Contains(all, "olq0") || !strings.Contains(all, "orders-producer") {
		t.Fatal("the dump holds no Queues data: the test proves nothing")
	}
	for _, c := range canaries {
		if strings.Contains(all, c) {
			t.Errorf("canary %s reached storage or a log", c)
		}
	}
	if strings.Contains(all, "CANARY") {
		t.Error("a canary reached storage or a log")
	}
}

// TestCollectorTwoWorkloadsOneCluster: two NATS workloads on one
// Kubernetes cluster share its 2 monitor tunnels; neither is refused one.
func TestCollectorTwoWorkloadsOneCluster(t *testing.T) {
	db, cluster, _ := setup(t)
	ctx := context.Background()
	svc := &queues.Service{DB: db, Log: quiet()}
	var ws []*pb.QueueWorkload
	for _, name := range []string{"nats", "nats-b"} {
		ws = append(ws, &pb.QueueWorkload{QueueId: targetid.QueueID(cluster.String(), "msg", "StatefulSet", name), Namespace: "msg",
			Kind: "StatefulSet", Name: name, Replicas: 3, Image: "nats:2.11.17", MonitorPort: 8222, DisplayName: name, Annotated: true,
			Pods: []*pb.QueuePod{{Name: "n1"}, {Name: "n2"}, {Name: "n3"}}})
	}
	if err := svc.Workloads(ctx, cluster, &pb.QueueWorkloads{Workloads: ws}); err != nil {
		t.Fatal(err)
	}
	g := &fakeGateway{pods: goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")}
	c := newCollector(db, g, quiet(), time.Now)
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if g.maxOpen > 2 {
		t.Fatalf("%d tunnels open at once on one cluster", g.maxOpen)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_collection_state WHERE health = 'healthy'`); n != 2 {
		t.Fatalf("%d healthy of 2", n)
	}
}
