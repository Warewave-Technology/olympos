package agent

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

// recordingNATS is a fake monitoring port that records what reached it.
type recordingNATS struct {
	mu   sync.Mutex
	seen []*http.Request
	srv  *httptest.Server
}

func newRecordingNATS(t testing.TB, h http.HandlerFunc) *recordingNATS {
	n := &recordingNATS{}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.seen = append(n.seen, r.Clone(context.Background()))
		n.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server_id":"x"}`))
	}))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *recordingNATS) addr() string { return strings.TrimPrefix(n.srv.URL, "http://") }

func (n *recordingNATS) reset() []*http.Request {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.seen
	n.seen = nil
	return s
}

// testClient is the production client without the address check, which
// would refuse the test server's loopback address.
func testClient() *http.Client {
	return &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func get(t *testing.T, h http.Handler, method, target string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://tunnel"+target, nil)
	req.Host = "tunnel"
	req.URL.Host, req.URL.Scheme = "", ""
	req.RequestURI = target
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// Every path and parameter of the table in docs/security-model.md passes
// with a value of its shape.
func TestMonitorAllowlistAccepts(t *testing.T) {
	ok := []string{
		"/varz", "/connz", "/routez", "/gatewayz", "/leafz", "/subsz", "/accountz", "/accstatz", "/jsz", "/healthz",
		"/connz?acc=ORDERS&subs=detail&limit=256&offset=0",
		"/connz?sort=pending&state=closed&cid=42&subs=true",
		"/connz?sort=rtt&state=all&subs=0",
		"/routez?subs=detail", "/routez?subs=1",
		"/gatewayz?subs=true&accs=1&gw_name=east&acc_name=$G",
		"/leafz?subs=true&acc=APP",
		"/subsz?subs=true&test=orders.eu.created&acc=ORDERS",
		"/subsz?offset=10&limit=1024",
		"/accountz?acc=%24SYS",
		"/accstatz?unused=true",
		"/jsz?accounts=true&streams=true&consumers=true&config=true",
		"/jsz?acc=ORDERS&offset=0&limit=100&leader-only=true&stream-leader-only=true",
		"/healthz?js-enabled-only=true&js-server-only=false",
	}
	for _, target := range ok {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		p, q, err := CheckMonitorRequest(req)
		if err != nil {
			t.Errorf("%s refused: %v", target, err)
			continue
		}
		u, _ := url.Parse(target)
		want := u.Query()
		got, _ := url.ParseQuery(q)
		if p != u.Path || len(got) != len(want) {
			t.Errorf("%s rebuilt as %s?%s", target, p, q)
		}
		for k := range want {
			if got.Get(k) != want.Get(k) {
				t.Errorf("%s: %s = %q, want %q", target, k, got.Get(k), want.Get(k))
			}
		}
	}
	if len(MonitorAllowlist) != 10 {
		t.Fatalf("the allowlist has %d paths, the contract 10", len(MonitorAllowlist))
	}
}

func TestMonitorAllowlistRefuses(t *testing.T) {
	refused := []string{
		// Paths not on the list, NATS's own included.
		"/", "/stacksz", "/ipqueuesz", "/raftz", "/expvarz", "/debug/vars", "/debug/pprof/", "/debug/pprof/heap",
		"/subscriptionsz", "/varz/", "//varz", "/./varz", "/x/../varz", "/VARZ", "/varz;x", "/varz%2f", "/%76arz",
		"/varz%00", "/jsz.json", "/connz/", "/healthz/", "varz",
		// Never on any path.
		"/connz?auth=true", "/connz?auth=1", "/connz?Auth=true", "/connz?AUTH=true", "/connz?%61uth=true",
		"/varz?callback=x", "/jsz?callback=cb", "/connz?user=alice", "/connz?mqtt_client=c1", "/healthz?auth=",
		// Unknown, repeated or misshaped parameters.
		"/varz?x=1", "/varz?subs=true", "/connz?limit=1025", "/connz?limit=-1", "/connz?limit=12345678",
		"/connz?offset=1e3", "/connz?sort=bogus", "/connz?state=open,closed", "/connz?subs=yes",
		"/connz?acc=a&acc=b", "/connz?acc=", "/connz?acc=a%20b", "/connz?acc=*", "/connz?acc=a>",
		"/connz?acc=" + strings.Repeat("a", 256), "/connz?subs", "/connz?&acc=a", "/connz?acc=a&", "/connz?acc=a;subs=1",
		"/subsz?test=orders.*", "/subsz?test=orders.>", "/subsz?test=orders..x", "/subsz?test=.orders", "/subsz?test=a%20b",
		"/subsz?test=" + strings.Repeat("a.", 128) + "a", "/jsz?leader_only=true", "/jsz?leader-only=yes",
		"/gatewayz?accs=detail", "/leafz?subs=detail", "/accountz?acc=%ZZ", "/healthz?js-enabled-only",
		"/routez?subs=true#frag",
	}
	for _, target := range refused {
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader("GET " + target + " HTTP/1.1\r\nHost: tunnel\r\n\r\n")))
		if err != nil {
			t.Logf("SKIP %s: %v", target, err)
			continue // not even HTTP: the server refuses it before the filter
		}
		if p, q, err := CheckMonitorRequest(req); err == nil {
			t.Errorf("%s allowed as %s?%s", target, p, q)
		}
	}
	// Methods, bodies, upgrades and absolute-form targets.
	for _, raw := range []string{
		"POST /varz HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n",
		"HEAD /varz HTTP/1.1\r\nHost: t\r\n\r\n",
		"PUT /varz HTTP/1.1\r\nHost: t\r\n\r\n",
		"DELETE /varz HTTP/1.1\r\nHost: t\r\n\r\n",
		"OPTIONS /varz HTTP/1.1\r\nHost: t\r\n\r\n",
		"get /varz HTTP/1.1\r\nHost: t\r\n\r\n",
		"CONNECT 10.0.0.10:4222 HTTP/1.1\r\nHost: 10.0.0.10:4222\r\n\r\n",
		"GET /varz HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\n\r\nabcd",
		"GET /varz HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"GET /varz HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
		"GET http://10.0.0.10:4222/varz HTTP/1.1\r\nHost: t\r\n\r\n",
		"GET http://evil/varz HTTP/1.1\r\nHost: t\r\n\r\n",
		"GET * HTTP/1.1\r\nHost: t\r\n\r\n",
	} {
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			continue
		}
		if _, _, err := CheckMonitorRequest(req); err == nil {
			t.Errorf("allowed: %q", strings.SplitN(raw, "\r\n", 2)[0])
		}
	}
}

func TestQueueMonitorHandler(t *testing.T) {
	nats := newRecordingNATS(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Set-Cookie", "x=y")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"unavailable","error":"JetStream not current"}`))
		case "/jsz":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("filtered response: not leader"))
		case "/routez":
			http.Redirect(w, r, "http://10.0.0.10:4222/", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	})
	h := QueueMonitorHandler(func() (string, error) { return nats.addr(), nil }, testClient())

	w := get(t, h, http.MethodGet, "/connz?acc=ORDERS&subs=detail&limit=256&offset=0", map[string]string{
		"Authorization": "Bearer canary", "Cookie": "c=1", "X-Forwarded-For": "1.2.3.4", "Accept-Encoding": "identity"})
	if w.Code != 200 || w.Body.String() != `{"ok":true}` || w.Header().Get("Content-Type") != "application/json" || w.Header().Get(MonitorHeader) != "" {
		t.Fatalf("connz: %d %q %v", w.Code, w.Body, w.Header())
	}
	seen := nats.reset()
	if len(seen) != 1 {
		t.Fatalf("seen %d", len(seen))
	}
	r := seen[0]
	if r.Method != http.MethodGet || r.URL.Path != "/connz" || r.URL.RawQuery != "acc=ORDERS&limit=256&offset=0&subs=detail" {
		t.Fatalf("forwarded %s %s", r.Method, r.URL)
	}
	for _, k := range []string{"Authorization", "Cookie", "X-Forwarded-For"} {
		if r.Header.Get(k) != "" {
			t.Fatalf("caller header %s passed on", k)
		}
	}

	// /healthz 503 and NATS's 400 text pass through, with no header of the pod's.
	w = get(t, h, http.MethodGet, "/healthz", nil)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "JetStream not current") ||
		w.Header().Get("Set-Cookie") != "" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("healthz: %d %q %v", w.Code, w.Body, w.Header())
	}
	w = get(t, h, http.MethodGet, "/jsz?leader-only=true", nil)
	if w.Code != http.StatusBadRequest || w.Body.String() != "filtered response: not leader" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("jsz 400: %d %q %v", w.Code, w.Body, w.Header())
	}
	// A redirect is not followed.
	nats.reset()
	w = get(t, h, http.MethodGet, "/routez", nil)
	if w.Code != http.StatusFound || len(nats.reset()) != 1 || w.Header().Get("Location") != "" {
		t.Fatalf("redirect: %d %v", w.Code, w.Header())
	}

	// Refused requests never reach the pod, and say so in the header.
	for _, target := range []string{"/connz?auth=true", "/stacksz", "/varz?callback=x"} {
		w = get(t, h, http.MethodGet, target, nil)
		if w.Code != http.StatusForbidden || w.Header().Get(MonitorHeader) != "refused" {
			t.Fatalf("%s: %d", target, w.Code)
		}
	}
	w = get(t, h, http.MethodPost, "/varz", nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("POST: %d", w.Code)
	}
	if n := len(nats.reset()); n != 0 {
		t.Fatalf("%d refused requests reached the pod", n)
	}

	// The pod is gone (or changed owner) mid-tunnel: refused.
	gone := QueueMonitorHandler(func() (string, error) { return "", errQueuePod }, testClient())
	if w := get(t, gone, http.MethodGet, "/varz", nil); w.Code != http.StatusForbidden || len(nats.reset()) != 0 {
		t.Fatalf("gone pod: %d", w.Code)
	}
}

func TestQueueMonitorLimits(t *testing.T) {
	big := strings.Repeat("x", MaxMonitorBody)
	nats := newRecordingNATS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/connz": // exactly 8 MiB: passes
			_, _ = io.WriteString(w, big)
		case "/jsz": // one byte more: fails whole
			_, _ = io.WriteString(w, big+"y")
		case "/varz": // too slow
			time.Sleep(500 * time.Millisecond)
			_, _ = io.WriteString(w, "{}")
		}
	})
	h := QueueMonitorHandler(func() (string, error) { return nats.addr(), nil }, testClient())
	if w := get(t, h, http.MethodGet, "/connz", nil); w.Code != 200 || w.Body.Len() != MaxMonitorBody {
		t.Fatalf("8 MiB: %d %d", w.Code, w.Body.Len())
	}
	if w := get(t, h, http.MethodGet, "/jsz", nil); w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "xxxx") ||
		w.Header().Get(MonitorHeader) != "failed" {
		t.Fatalf("over 8 MiB: %d %d", w.Code, w.Body.Len())
	}
	old := MonitorRequestTimeout
	MonitorRequestTimeout = 100 * time.Millisecond
	defer func() { MonitorRequestTimeout = old }()
	if w := get(t, h, http.MethodGet, "/varz", nil); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "did not answer") {
		t.Fatalf("timeout: %d %q", w.Code, w.Body)
	}
}

// The production client refuses, at connect time, addresses and ports the
// tunnel must never reach.
func TestMonitorDialControl(t *testing.T) {
	for addr, ok := range map[string]bool{
		"10.0.0.10:8222": true, "[fd00::1]:8222": true, "10.0.0.10:9222": true,
		"10.0.0.10:4222": false, "10.0.0.10:6222": false, "10.0.0.10:7422": false, "10.0.0.10:7222": false,
		"10.0.0.10:1883": false, "10.0.0.10:8883": false, "10.0.0.10:0": false,
		"127.0.0.1:8222": false, "[::1]:8222": false, "169.254.169.254:8222": false, "[fe80::1]:8222": false,
		"0.0.0.0:8222": false, "224.0.0.1:8222": false, "nats.local:8222": false, "10.0.0.10": false,
	} {
		if err := monitorDialControl("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// End to end: the client never connects to a loopback listener.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()
	h := QueueMonitorHandler(func() (string, error) { return l.Addr().String(), nil }, monitorClient())
	if w := get(t, h, http.MethodGet, "/varz", nil); w.Code != http.StatusBadGateway {
		t.Fatalf("loopback: %d", w.Code)
	}
	select {
	case <-accepted:
		t.Fatal("the client connected to loopback")
	case <-time.After(100 * time.Millisecond):
	}
	if monitorClient().Transport.(*http.Transport).Proxy != nil {
		t.Fatal("the monitor client must not use a proxy")
	}
}

// A monitor tunnel counts against MaxTunnels, and at most 2 are open.
func TestQueueMonitorTunnelLimit(t *testing.T) {
	a := &Agent{cfg: Config{MaxTunnels: 16}}
	if !a.acquireMonitor() || !a.acquireMonitor() || a.acquireMonitor() {
		t.Fatal("want exactly 2 monitor tunnels")
	}
	a.monitors.Add(-1)
	if !a.acquireMonitor() {
		t.Fatal("a released slot is free again")
	}

	q, _ := startQueues(t, queueFixture()...)
	var rejected []string
	var mu sync.Mutex
	a = &Agent{cfg: Config{MaxTunnels: 0}, queues: q, log: quietLog}
	a.sendMu.Lock()
	a.control = &fakeControl{sent: func(m *pb.AgentMessage) {
		if r := m.GetTunnelRejected(); r != nil {
			mu.Lock()
			rejected = append(rejected, r.Reason)
			mu.Unlock()
		}
	}}
	a.sendMu.Unlock()
	a.openQueueMonitor(context.Background(), &pb.OpenQueueMonitor{TunnelId: "t1", QueueId: "nope", Pod: "nats-0"})
	a.openQueueMonitor(context.Background(), &pb.OpenQueueMonitor{TunnelId: "t2",
		QueueId: targetid.QueueID(testCluster, "msg", "StatefulSet", "nats"), Pod: "nats-0"})
	mu.Lock()
	defer mu.Unlock()
	if len(rejected) != 2 || rejected[0] != errQueueUnknown.Error() || rejected[1] != "too many tunnels" {
		t.Fatalf("rejected: %v", rejected)
	}
	if a.tunnels.Load() != 0 || a.monitors.Load() != 0 {
		t.Fatalf("slots leaked: %d %d", a.tunnels.Load(), a.monitors.Load())
	}
}

// The proto and the doc list the same paths as the allowlist.
func TestMonitorAllowlistMatchesSecurityModel(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "security-model.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for p, params := range MonitorAllowlist {
		row := "| `" + p + "` |"
		i := strings.Index(doc, row)
		if i < 0 {
			t.Fatalf("%s has no row in docs/security-model.md", p)
		}
		line := doc[i : i+strings.Index(doc[i:], "\n")]
		for k := range params {
			if !strings.Contains(line, "`"+k+"`") {
				t.Errorf("%s: parameter %s is not in the doc's row", p, k)
			}
		}
	}
}

// fakeControl stands in for the control stream.
type fakeControl struct {
	pb.AgentGateway_ControlClient
	sent func(*pb.AgentMessage)
}

func (f *fakeControl) Send(m *pb.AgentMessage) error {
	if f.sent != nil {
		f.sent(m)
	}
	return nil
}
