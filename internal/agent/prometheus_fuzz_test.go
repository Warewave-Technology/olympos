package agent

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fuzzPromPolicy is the allowlist as docs/security-model.md › Metrics › The
// allowlist states it, written out here rather than read from
// PrometheusAllowlist: a change that widens the code's list fails the fuzz.
var fuzzPromPolicy = map[string][]string{
	"/api/v1/query":              {"query", "time", "timeout"},
	"/api/v1/query_range":        {"query", "start", "end", "step", "timeout"},
	"/api/v1/series":             {"match[]", "start", "end", "limit"},
	"/api/v1/labels":             {"match[]", "start", "end", "limit"},
	"label-values":               {"match[]", "start", "end", "limit"},
	"/api/v1/rules":              {"type"},
	"/api/v1/alerts":             {},
	"/api/v1/status/buildinfo":   {},
	"/api/v1/status/runtimeinfo": {},
}

var fuzzLabelValues = regexp.MustCompile(`^/api/v1/label/[a-zA-Z_][a-zA-Z0-9_]*/values$`)

// FuzzPrometheusTunnel (SPEC §23.3, docs/security-model.md › Metrics):
// whatever the method, request target, header and body, the Prometheus
// tunnel
//
//   - forwards only GET, or POST with a form body and no query string;
//
//   - to one of the nine allowlisted paths, exactly, under the instance's
//     route prefix;
//
//   - with only that path's parameters, each once (match[] at most 20
//     times), timeout at most 30 s, and none of the caller's headers.
//
//     go test ./internal/agent -run '^$' -fuzz FuzzPrometheusTunnel -fuzztime 60s
func FuzzPrometheusTunnel(f *testing.F) {
	for _, s := range []string{
		"/api/v1/query?query=up", "/api/v1/query_range?query=up&start=1&end=2&step=15s", "/api/v1/series?match[]=up",
		"/api/v1/labels", "/api/v1/label/job/values", "/api/v1/rules?type=alert", "/api/v1/alerts", "/api/v1/status/buildinfo",
		"/api/v1/status/runtimeinfo", "/api/v1/status/config", "/api/v1/status/flags", "/api/v1/admin/tsdb/snapshot",
		"/api/v1/admin/tsdb/delete_series?match[]=up", "/federate?match[]=up", "/api/v1/write", "/api/v1/read", "/-/reload",
		"/-/quit", "/api/v1/otlp/v1/metrics", "/api/v1/targets", "//api/v1/query?query=up", "/api/v1/./query?query=up",
		"/api/v1/x/../query?query=up", "/api/v1/qu%65ry?query=up", "/API/V1/QUERY?query=up", "/api/v1/query/?query=up",
		"/api/v1/label/../values", "/api/v1/label/a%2Fb/values", "/api/v1/query?query=up&_method=DELETE",
		"/api/v1/query?query=up&timeout=1h", "/api/v1/query?query=up&query=x", "/api/v1/query;x?query=up",
		"http://10.0.0.1:9090/api/v1/query?query=up", "*", "/api/v1/series?" + strings.Repeat("match[]=a&", 21),
	} {
		f.Add("GET", s, "", "", "")
		f.Add("POST", s, "Content-Type", "application/x-www-form-urlencoded", "query=up&match[]=up")
	}
	f.Add("POST", "/api/v1/query", "Content-Type", "application/x-www-form-urlencoded", "query=up&_method=DELETE")
	f.Add("POST", "/api/v1/query", "X-HTTP-Method-Override", "DELETE", "query=up")
	f.Add("DELETE", "/api/v1/admin/tsdb/delete_series?match[]=up", "", "", "")
	f.Add("PUT", "/api/v1/query?query=up", "", "", "")
	f.Add("GET", "/api/v1/query?query=up", "Upgrade", "h2c", "")
	f.Add("GET", "/api/v1/query?query=up", "Authorization", "Bearer canary", "")

	prom := newRecordingProm(f, nil)
	h := PrometheusHandler(func() (PromTarget, error) { return PromTarget{Addr: prom.addr(), Prefix: "/pfx"}, nil }, testClient(), 1<<20)

	f.Fuzz(func(t *testing.T, method, target, hk, hv, body string) {
		if len(target) > 1<<16 || len(body) > 1<<17 {
			return
		}
		req, err := http.NewRequest("GET", "http://tunnel/", strings.NewReader(body))
		if err != nil {
			return
		}
		u, err := url.ParseRequestURI(target)
		if err != nil {
			return
		}
		req.Method, req.URL, req.RequestURI = method, u, target
		req.ContentLength = int64(len(body))
		if hk != "" && validHeaderName(hk) && !strings.ContainsAny(hv, "\r\n\x00") {
			req.Header.Set(hk, hv)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		for _, s := range prom.take() {
			checkReached(t, s)
		}
	})
}

func validHeaderName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// checkReached checks one request that reached Prometheus against the
// policy.
func checkReached(t *testing.T, s seenReq) {
	t.Helper()
	p, ok := strings.CutPrefix(s.path, "/pfx")
	if !ok {
		t.Fatalf("reached Prometheus outside the route prefix: %q", s.path)
	}
	key := p
	if fuzzLabelValues.MatchString(p) {
		key = "label-values"
	}
	allowed, ok := fuzzPromPolicy[key]
	if !ok {
		t.Fatalf("path %q reached Prometheus", p)
	}
	var raw string
	switch s.method {
	case http.MethodGet:
		if s.body != "" {
			t.Fatalf("a GET reached Prometheus with a body")
		}
		raw = s.query
	case http.MethodPost:
		if s.query != "" || s.ctype != "application/x-www-form-urlencoded" {
			t.Fatalf("a POST reached Prometheus with a query string or as %q", s.ctype)
		}
		raw = s.body
	default:
		t.Fatalf("method %q reached Prometheus", s.method)
	}
	vals, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatalf("parameters %q reached Prometheus", raw)
	}
	for k, vs := range vals {
		found := false
		for _, a := range allowed {
			found = found || a == k
		}
		if !found {
			t.Fatalf("parameter %q reached %s", k, p)
		}
		if k != "match[]" && len(vs) > 1 || len(vs) > 20 {
			t.Fatalf("parameter %q %d times", k, len(vs))
		}
		if k == "timeout" {
			if d, ok := durationOf(vs[0]); !ok || d > 30*time.Second {
				t.Fatalf("timeout %q reached Prometheus", vs[0])
			}
		}
	}
	for k := range s.header {
		switch http.CanonicalHeaderKey(k) {
		case "Accept", "User-Agent", "Accept-Encoding", "Content-Type", "Content-Length":
		default:
			t.Fatalf("header %q reached Prometheus", k)
		}
	}
}
