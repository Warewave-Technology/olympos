package agent

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// recordingProm is a fake Prometheus that records what reached it.
type recordingProm struct {
	mu   sync.Mutex
	seen []seenReq
	srv  *httptest.Server
}

type seenReq struct {
	method, path, query, body, ctype string
	header                           http.Header
}

func newRecordingProm(t testing.TB, h http.HandlerFunc) *recordingProm {
	p := &recordingProm{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.seen = append(p.seen, seenReq{r.Method, r.URL.Path, r.URL.RawQuery, string(b), r.Header.Get("Content-Type"), r.Header.Clone()})
		p.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "prom=1")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *recordingProm) addr() string { return strings.TrimPrefix(p.srv.URL, "http://") }

func (p *recordingProm) take() []seenReq {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.seen
	p.seen = nil
	return s
}

// promTunnel serves PrometheusHandler on one end of a pipe, as the agent
// does on a tunnel, and returns an HTTP/2 client of the other end, as the
// server uses it.
func promTunnel(t testing.TB, h http.Handler) *http.Client {
	t.Helper()
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); a.Close(); b.Close() })
	go ServePrometheusTunnel(ctx, a, h)
	tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		return nil, fmt.Errorf("one connection only")
	}}
	cc, err := tr.NewClientConn(b)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: cc}
}

func checkReq(method, target string, body string, hdr map[string]string) (PromRequest, error) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://tunnel"+target, rd)
	req.URL.Host, req.URL.Scheme = "", ""
	req.RequestURI = target
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
			continue
		}
		req.Header.Set(k, v)
	}
	return CheckPrometheusRequest(req)
}

// Every path and parameter of the table in docs/security-model.md passes,
// by GET and by POST, and is rebuilt as sent.
func TestPrometheusAllowlistAccepts(t *testing.T) {
	ok := []string{
		"/api/v1/query?query=up",
		"/api/v1/query?query=sum+by+(namespace)+(rate(container_cpu_usage_seconds_total%5B5m%5D))&time=1734600000.5&timeout=30s",
		"/api/v1/query?query=up&time=2026-12-19T12:00:00Z&timeout=15",
		"/api/v1/query_range?query=up&start=1734600000&end=1734603600&step=15s&timeout=29s",
		"/api/v1/query_range?query=up&start=2026-12-19T00:00:00.000Z&end=2026-12-19T06:00:00Z&step=60",
		"/api/v1/series?match%5B%5D=up&start=1&end=2&limit=100",
		"/api/v1/series?match[]=up&match[]=kube_pod_info%7Bnamespace%3D%22a%22%7D",
		"/api/v1/labels", "/api/v1/labels?match[]=up&limit=10",
		"/api/v1/label/__name__/values", "/api/v1/label/namespace/values?match[]=kube_pod_info&start=1&end=2&limit=5",
		"/api/v1/rules", "/api/v1/rules?type=alert", "/api/v1/rules?type=record",
		"/api/v1/alerts", "/api/v1/status/buildinfo", "/api/v1/status/runtimeinfo",
	}
	for _, target := range ok {
		u, _ := url.Parse(target)
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			tg, body := target, ""
			if method == http.MethodPost {
				tg, body = u.Path, u.RawQuery
			}
			got, err := checkReq(method, tg, body, nil)
			if err != nil {
				t.Errorf("%s %s refused: %v", method, target, err)
				continue
			}
			want, _ := url.ParseQuery(u.RawQuery)
			gotQ, _ := url.ParseQuery(got.Form)
			if got.Path != u.Path || got.Method != method || len(gotQ) != len(want) {
				t.Errorf("%s %s rebuilt as %s %s?%s", method, target, got.Method, got.Path, got.Form)
			}
			for k := range want {
				if strings.Join(gotQ[k], "\x00") != strings.Join(want[k], "\x00") {
					t.Errorf("%s: %s = %q, want %q", target, k, gotQ[k], want[k])
				}
			}
		}
	}
	if len(PrometheusAllowlist) != 9 {
		t.Fatalf("the allowlist has %d paths, the contract 9", len(PrometheusAllowlist))
	}
}

// refusedPaths are the paths the contract names, and a few more.
var refusedPaths = []string{
	"/api/v1/admin/tsdb/delete_series", "/api/v1/admin/tsdb/snapshot", "/api/v1/admin/tsdb/clean_tombstones",
	"/federate", "/api/v1/read", "/api/v1/write", "/api/v1/otlp/v1/metrics", "/-/reload", "/-/quit", "/-/healthy",
	"/api/v1/targets", "/api/v1/targets/metadata", "/api/v1/metadata", "/api/v1/status/config", "/api/v1/status/flags",
	"/api/v1/status/tsdb", "/api/v1/status/walreplay", "/api/v1/query_exemplars", "/api/v1/format_query", "/api/v1/parse_query",
	"/graph", "/metrics", "/", "/api/v1", "/api/v1/", "/api/v1/label", "/api/v1/label/values", "/api/v1/label//values",
	"/api/v1/label/a-b/values", "/api/v1/label/1a/values", "/api/v1/label/a/b/values", "/api/v1/label/../values",
	"/api/v1/label/__name__/values/", "/api/v1/notifications", "/api/v1/scrape_pools", "/api/v1/alertmanagers",
}

// Every refused path is refused as it is, encoded, with doubled or dotted
// segments, in another case and with a trailing slash, by GET and POST;
// and so is anything that hides an allowed path.
func TestPrometheusAllowlistRefusesPaths(t *testing.T) {
	variants := func(p string) []string {
		up := strings.ToUpper(p[:min(len(p), 8)]) + p[min(len(p), 8):]
		return []string{p, p + "/", "/" + p, strings.Replace(p, "/", "//", 2), strings.Replace(p, "/api/v1/", "/api/v1/./", 1),
			strings.Replace(p, "/api/v1/", "/api/v2/../v1/", 1), up, strings.Replace(p, "a", "%61", 1),
			strings.Replace(p, "/", "%2F", 2), p + ";x", p + "%00", p + "%20", p + "#frag"}
	}
	var all []string
	for _, p := range refusedPaths {
		all = append(all, variants(p)...)
	}
	for p := range PrometheusAllowlist {
		if p == labelValuesPath {
			p = "/api/v1/label/job/values"
		}
		for _, v := range variants(p)[1:] { // every disguise of an allowed path
			all = append(all, v)
		}
	}
	for _, target := range all {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			q := "?query=up&match[]=up"
			if method == http.MethodPost {
				q = ""
			}
			req := httptest.NewRequest(method, "http://tunnel/", strings.NewReader("query=up"))
			req.URL.Host, req.URL.Scheme = "", ""
			u, err := url.ParseRequestURI(target + q)
			if err != nil {
				continue // not even a request target
			}
			req.URL, req.RequestURI = u, target+q
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if r, err := CheckPrometheusRequest(req); err == nil {
				t.Errorf("%s %s passed as %s %s", method, target, r.Method, r.Path)
			}
		}
	}
}

func TestPrometheusAllowlistRefusesRequests(t *testing.T) {
	big := strings.Repeat("a", MaxPrometheusForm)
	cases := []struct {
		name, method, target, body string
		hdr                        map[string]string
	}{
		{"HEAD", http.MethodHead, "/api/v1/query?query=up", "", nil},
		{"PUT", http.MethodPut, "/api/v1/query?query=up", "", nil},
		{"DELETE", http.MethodDelete, "/api/v1/admin/tsdb/delete_series", "", nil},
		{"PATCH", http.MethodPatch, "/api/v1/query", "query=up", nil},
		{"OPTIONS", http.MethodOptions, "/api/v1/query?query=up", "", nil},
		{"CONNECT", http.MethodConnect, "/api/v1/query?query=up", "", nil},
		{"lower-case get", "get", "/api/v1/query?query=up", "", nil},
		{"override on GET", http.MethodGet, "/api/v1/query?query=up", "", map[string]string{"X-HTTP-Method-Override": "DELETE"}},
		{"override on POST", http.MethodPost, "/api/v1/query", "query=up", map[string]string{"X-HTTP-Method": "PUT"}},
		{"override even GET", http.MethodPost, "/api/v1/query", "query=up", map[string]string{"X-Method-Override": "GET"}},
		{"override empty", http.MethodGet, "/api/v1/query?query=up", "", map[string]string{"X-Http-Method-Override": " "}},
		{"_method", http.MethodPost, "/api/v1/query", "query=up&_method=DELETE", nil},
		{"_method query", http.MethodGet, "/api/v1/query?query=up&_method=DELETE", "", nil},
		{"upgrade", http.MethodGet, "/api/v1/query?query=up", "", map[string]string{"Upgrade": "h2c", "Connection": "Upgrade"}},
		{"unknown parameter", http.MethodGet, "/api/v1/query?query=up&dedup=true", "", nil},
		{"stats parameter", http.MethodGet, "/api/v1/query?query=up&stats=all", "", nil},
		{"repeated query", http.MethodGet, "/api/v1/query?query=up&query=down", "", nil},
		{"repeated timeout", http.MethodGet, "/api/v1/query?query=up&timeout=1s&timeout=2s", "", nil},
		{"no query", http.MethodGet, "/api/v1/query", "", nil},
		{"range without step", http.MethodGet, "/api/v1/query_range?query=up&start=1&end=2", "", nil},
		{"series without match", http.MethodGet, "/api/v1/series?start=1", "", nil},
		{"21 match", http.MethodGet, "/api/v1/series?" + strings.Repeat("match[]=up&", 20) + "match[]=up", "", nil},
		{"empty match", http.MethodGet, "/api/v1/series?match[]=", "", nil},
		{"timeout over 30 s", http.MethodGet, "/api/v1/query?query=up&timeout=31s", "", nil},
		{"timeout 1m", http.MethodGet, "/api/v1/query?query=up&timeout=1m", "", nil},
		{"timeout 0", http.MethodGet, "/api/v1/query?query=up&timeout=0s", "", nil},
		{"timeout negative", http.MethodGet, "/api/v1/query?query=up&timeout=-1", "", nil},
		{"step below 1 s", http.MethodGet, "/api/v1/query_range?query=up&start=1&end=2&step=500ms", "", nil},
		{"step 0", http.MethodGet, "/api/v1/query_range?query=up&start=1&end=2&step=0", "", nil},
		{"time not a time", http.MethodGet, "/api/v1/query?query=up&time=yesterday", "", nil},
		{"limit 8 digits", http.MethodGet, "/api/v1/series?match[]=up&limit=12345678", "", nil},
		{"limit negative", http.MethodGet, "/api/v1/labels?limit=-1", "", nil},
		{"rule type", http.MethodGet, "/api/v1/rules?type=all", "", nil},
		{"rule filter", http.MethodGet, "/api/v1/rules?rule_name[]=x", "", nil},
		{"alerts parameter", http.MethodGet, "/api/v1/alerts?x=1", "", nil},
		{"NUL in query", http.MethodGet, "/api/v1/query?query=up%00", "", nil},
		{"control in query", http.MethodGet, "/api/v1/query?query=up%1b", "", nil},
		{"invalid UTF-8", http.MethodGet, "/api/v1/query?query=%ff", "", nil},
		{"query over 16 KiB", http.MethodPost, "/api/v1/query", "query=" + strings.Repeat("a", 16<<10+1), nil},
		{"bad escape", http.MethodGet, "/api/v1/query?query=%zz", "", nil},
		{"semicolon", http.MethodGet, "/api/v1/query?query=up;x=1", "", nil},
		{"empty pair", http.MethodGet, "/api/v1/query?query=up&&time=1", "", nil},
		{"GET with a body", http.MethodGet, "/api/v1/query?query=up", "query=down", map[string]string{"Content-Type": ""}},
		{"POST with a query string", http.MethodPost, "/api/v1/query?query=up", "query=up", nil},
		{"POST JSON", http.MethodPost, "/api/v1/query", "query=up", map[string]string{"Content-Type": "application/json"}},
		{"POST multipart", http.MethodPost, "/api/v1/query", "query=up", map[string]string{"Content-Type": "multipart/form-data; boundary=x"}},
		{"POST charset", http.MethodPost, "/api/v1/query", "query=up", map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=latin1"}},
		{"POST no type", http.MethodPost, "/api/v1/query", "query=up", map[string]string{"Content-Type": ""}},
		{"POST over 64 KiB", http.MethodPost, "/api/v1/query", "query=" + big, nil},
		{"absolute target", http.MethodGet, "http://prometheus:9090/api/v1/query?query=up", "", nil},
	}
	for _, c := range cases {
		var rd io.Reader
		if c.body != "" {
			rd = strings.NewReader(c.body)
		}
		req := httptest.NewRequest(http.MethodGet, "http://tunnel/", rd)
		req.Method = c.method
		u, err := url.Parse(c.target)
		if err != nil {
			t.Fatal(err)
		}
		req.URL, req.RequestURI = u, c.target
		if c.method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for k, v := range c.hdr {
			if v == "" {
				req.Header.Del(k)
			} else {
				req.Header.Set(k, v)
			}
		}
		if r, err := CheckPrometheusRequest(req); err == nil {
			t.Errorf("%s: passed as %s %s?%s", c.name, r.Method, r.Path, r.Form)
		}
	}
	// A UTF-8 charset is fine.
	if _, err := checkReq(http.MethodPost, "/api/v1/query", "query=up", map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}); err != nil {
		t.Fatalf("charset utf-8 refused: %v", err)
	}
}

// The table in docs/security-model.md names every path and parameter of
// the code's list, and the refused paths the contract names are there too.
func TestPrometheusAllowlistMatchesTheDocs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "security-model.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	i := strings.Index(doc, "## Metrics: the Prometheus tunnel")
	if i < 0 {
		t.Fatal("no Metrics section in docs/security-model.md")
	}
	doc = doc[i:]
	for p, entry := range PrometheusAllowlist {
		row := "`" + p + "`"
		j := strings.Index(doc, "| "+row)
		if j < 0 {
			j = strings.Index(doc, ", "+row+" |")
		}
		if j < 0 {
			t.Fatalf("%s has no row in docs/security-model.md", p)
		}
		line := doc[j : j+strings.Index(doc[j:], "\n")]
		for k := range entry.Params {
			if !strings.Contains(line, "`"+k+"`") {
				t.Errorf("%s: parameter %s is not in the doc's row", p, k)
			}
		}
	}
	for _, p := range []string{"/api/v1/admin/*", "/federate", "/api/v1/read", "/api/v1/write", "/api/v1/otlp/*", "/-/reload",
		"/-/quit", "/api/v1/targets", "/api/v1/status/config", "/api/v1/status/flags"} {
		if !strings.Contains(doc, "`"+p+"`") {
			t.Errorf("refused path %s is not named in the doc", p)
		}
	}
}

// Through a real HTTP/2 tunnel: what reaches Prometheus is the checked
// request, rebuilt, under the instance's route prefix, without a header
// or cookie of the caller's; what comes back has no header of Prometheus's.
func TestPrometheusTunnelForwards(t *testing.T) {
	prom := newRecordingProm(t, nil)
	c := promTunnel(t, PrometheusHandler(func() (PromTarget, error) { return PromTarget{Addr: prom.addr(), Prefix: "/prom"}, nil },
		testClient(), 1<<20))

	req, _ := http.NewRequest(http.MethodGet, "http://tunnel/api/v1/query?query=up&timeout=5s", nil)
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "olympos_session=x")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"success"`) || resp.Header.Get("Content-Type") != "application/json" ||
		resp.Header.Get("Set-Cookie") != "" || resp.Header.Get(PrometheusHeader) != "" {
		t.Fatalf("answer: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	seen := prom.take()
	if len(seen) != 1 {
		t.Fatalf("%d requests reached Prometheus", len(seen))
	}
	s := seen[0]
	if s.method != http.MethodGet || s.path != "/prom/api/v1/query" || s.query != "query=up&timeout=5s" {
		t.Fatalf("reached Prometheus: %s %s?%s", s.method, s.path, s.query)
	}
	for _, h := range []string{"Authorization", "Cookie", "X-Forwarded-For"} {
		if s.header.Get(h) != "" {
			t.Fatalf("%s reached Prometheus", h)
		}
	}

	// A POST is rebuilt as a form, its parameters re-encoded.
	resp, err = c.Post("http://tunnel/api/v1/query_range", "application/x-www-form-urlencoded",
		strings.NewReader("step=15s&query=rate(x%5B5m%5D)&start=1&end=2"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	s = prom.take()[0]
	if s.method != http.MethodPost || s.path != "/prom/api/v1/query_range" || s.ctype != "application/x-www-form-urlencoded" ||
		s.body != "end=2&query=rate%28x%5B5m%5D%29&start=1&step=15s" || s.query != "" {
		t.Fatalf("reached Prometheus: %+v", s)
	}

	// A refusal is the agent's own, and reaches nothing.
	resp, err = c.Get("http://tunnel/api/v1/status/config")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(PrometheusHeader) != "refused" || len(prom.take()) != 0 {
		t.Fatalf("status/config: %d %v", resp.StatusCode, resp.Header)
	}
}

// An answer past the cap is never passed on as a whole: with a length it is
// the agent's 502, without one the stream is reset.
func TestPrometheusTunnelAnswerOverTheCap(t *testing.T) {
	const max = 64 << 10
	chunked := newRecordingProm(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		for i := 0; i < 8; i++ {
			_, _ = w.Write([]byte(strings.Repeat("x", 16<<10)))
			w.(http.Flusher).Flush()
		}
	})
	sized := newRecordingProm(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(max+1))
		_, _ = w.Write([]byte(strings.Repeat("x", max+1)))
	})
	exact := newRecordingProm(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(strings.Repeat("x", max)))
	})
	for _, c := range []struct {
		p    *recordingProm
		want string
	}{{chunked, "reset"}, {sized, "413"}, {exact, "ok"}} {
		cl := promTunnel(t, PrometheusHandler(func() (PromTarget, error) { return PromTarget{Addr: c.p.addr()}, nil }, testClient(), max))
		resp, err := cl.Get("http://tunnel/api/v1/query?query=up")
		if err != nil {
			t.Fatal(err)
		}
		b, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		switch c.want {
		case "reset":
			if rerr == nil {
				t.Fatalf("an answer over the cap was read whole (%d bytes)", len(b))
			}
		case "413":
			// A refusal of the agent's own, which the server maps to its bytes refusal (422).
			if resp.StatusCode != http.StatusRequestEntityTooLarge || resp.Header.Get(PrometheusHeader) != "refused" {
				t.Fatalf("sized answer over the cap: %d", resp.StatusCode)
			}
		case "ok":
			if rerr != nil || len(b) != max {
				t.Fatalf("an answer at the cap: %d bytes, %v", len(b), rerr)
			}
		}
	}
	if PrometheusMaxBody(0) != DefaultPrometheusBody || PrometheusMaxBody(1<<40) != MaxPrometheusBody || PrometheusMaxBody(5) != 5 {
		t.Fatal("PrometheusMaxBody")
	}
}

// A stalled query holds its stream, not the tunnel: another query on the
// same tunnel is answered at once. The tunnel serves at most 8 at once, and
// a slow Prometheus ends in the agent's 504.
func TestPrometheusTunnelStreams(t *testing.T) {
	release := make(chan struct{})
	var inFlight, most atomic.Int32
	prom := newRecordingProm(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "slow") {
			n := inFlight.Add(1)
			for {
				m := most.Load()
				if n <= m || most.CompareAndSwap(m, n) {
					break
				}
			}
			<-release
			inFlight.Add(-1)
		}
		_, _ = w.Write([]byte(`{}`))
	})
	defer close(release)
	c := promTunnel(t, PrometheusHandler(func() (PromTarget, error) { return PromTarget{Addr: prom.addr()}, nil }, testClient(), 1<<20))
	for i := 0; i < 10; i++ {
		go func() {
			if resp, err := c.Get("http://tunnel/api/v1/query?query=slow"); err == nil {
				resp.Body.Close()
			}
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for most.Load() < MaxPrometheusStreams-1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if got := most.Load(); got > MaxPrometheusStreams {
		t.Fatalf("%d requests at once on one tunnel", got)
	}

	// A second tunnel to the same instance is not held by the first.
	c2 := promTunnel(t, PrometheusHandler(func() (PromTarget, error) { return PromTarget{Addr: prom.addr()}, nil }, testClient(), 1<<20))
	start := time.Now()
	resp, err := c2.Get("http://tunnel/api/v1/query?query=fast")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a query on another tunnel took %v", d)
	}

	old := PrometheusRequestTimeout
	PrometheusRequestTimeout = 300 * time.Millisecond
	defer func() { PrometheusRequestTimeout = old }()
	c3 := promTunnel(t, PrometheusHandler(func() (PromTarget, error) { return PromTarget{Addr: prom.addr()}, nil }, testClient(), 1<<20))
	resp, err = c3.Get("http://tunnel/api/v1/query?query=slow")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout || resp.Header.Get(PrometheusHeader) != "failed" {
		t.Fatalf("a slow Prometheus: %d", resp.StatusCode)
	}
}

// The dial check refuses what the tunnel must never reach.
func TestPrometheusDialControl(t *testing.T) {
	for _, a := range []string{"127.0.0.1:9090", "[::1]:9090", "169.254.169.254:80", "0.0.0.0:9090", "224.0.0.1:9090", "[fe80::1]:9090"} {
		if promDialControl("tcp", a, nil) == nil {
			t.Errorf("%s allowed", a)
		}
	}
	if err := promDialControl("tcp", "10.1.2.3:9090", nil); err != nil {
		t.Fatal(err)
	}
}

// A Prometheus that does not answer within the request's time is a timeout
// (504), never "did not answer" (502), which the server shows as
// unreachable and does not count toward a person's stop (v0.11.0-rc.1 lab
// test: one of five Explore timeouts came back as unreachable, when the
// transport's own header timeout fired with the request's).
func TestPrometheusTunnelSlowAnswerIsATimeout(t *testing.T) {
	old := PrometheusRequestTimeout
	PrometheusRequestTimeout = 150 * time.Millisecond
	t.Cleanup(func() { PrometheusRequestTimeout = old })
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); slow.Close() })
	addr := strings.TrimPrefix(slow.URL, "http://")
	client := &http.Client{Transport: newPromTransport((&net.Dialer{Timeout: promConnectTimeout}).DialContext)}
	h := PrometheusHandler(func() (PromTarget, error) { return PromTarget{Addr: addr}, nil }, client, DefaultPrometheusBody)
	for i := 0; i < 20; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/query?query=up", nil))
		if rec.Code != http.StatusGatewayTimeout || rec.Header().Get(PrometheusHeader) != "failed" {
			t.Fatalf("try %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
}
