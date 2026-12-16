package agent

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// FuzzQueueMonitor (SPEC §21.3, docs/security-model.md › Queues): whatever
// the request line, method, header and annotated port, the monitor tunnel
//
//   - forwards only GET, with no body and none of the caller's headers;
//
//   - to one of the 10 allowlisted paths, exactly as listed;
//
//   - with only that path's listed parameters, each once and of its shape,
//     and never auth, callback, user or mqtt_client;
//
//   - and never to port 4222, 6222 or 7422, nor to a port 0 or out of range.
//
//     go test ./internal/agent -run '^$' -fuzz FuzzQueueMonitor -fuzztime 60s
func FuzzQueueMonitor(f *testing.F) {
	for _, s := range []string{
		"/varz", "/connz?acc=ORDERS&subs=detail&limit=256&offset=0", "/jsz?accounts=true&streams=true&consumers=true&config=true",
		"/subsz?subs=true&test=orders.created&acc=APP", "/healthz?js-enabled-only=true", "/gatewayz?subs=true&gw_name=x",
		"/connz?auth=true", "/connz?%61uth=1", "/connz?Auth=true", "/varz?callback=x", "/connz?user=a", "/connz?mqtt_client=c",
		"/stacksz", "/raftz", "/subscriptionsz", "/debug/pprof/", "/", "//varz", "/varz/", "/%76arz", "/x/../varz", "/./jsz",
		"/varz;auth=true", "/connz?acc=a;auth=true", "/connz?acc=a&acc=b", "/connz?limit=99999", "/subsz?test=a.*",
		"/varz#x", "/varz?", "/varz?&", "http://10.0.0.1:4222/varz", "*", "/jsz?leader_only=true", "/connz?acc=%2a",
		"/connz?subs=detail&sort=rtt&state=closed&cid=1", "/accountz?acc=%24SYS",
	} {
		f.Add("GET", s, "", "", "")
	}
	f.Add("POST", "/varz", "", "", "")
	f.Add("HEAD", "/varz", "", "", "")
	f.Add("CONNECT", "10.0.0.10:4222", "", "", "")
	f.Add("GET", "/varz", "Upgrade", "websocket", "")
	f.Add("GET", "/varz", "Connection", "upgrade", "")
	f.Add("GET", "/varz", "X-HTTP-Method-Override", "DELETE", "")
	f.Add("GET", "/varz", "Transfer-Encoding", "chunked", "")
	f.Add("GET", "/varz", "Content-Length", "5", "")
	f.Add("GET", "/varz", "Authorization", "Bearer canary", "")
	for _, p := range []string{"4222", "6222", "7422", "8222", "0", "65536", "-1", " 4222", "4222 ", "04222", "+4222", "8222x", "0x10ae"} {
		f.Add("GET", "/varz", "", "", p)
	}

	nats := newRecordingNATS(f, nil)
	_, natsPortStr, _ := strings.Cut(nats.addr(), ":")
	natsPort, _ := strconv.Atoi(natsPortStr)

	f.Fuzz(func(t *testing.T, method, target, hk, hv, portAnn string) {
		// Ports: the annotation, whatever it says, never yields a NATS
		// client, route or leafnode port, nor an invalid one.
		w := queueWorkload{kind: "StatefulSet", namespace: "n", name: "x", annotations: map[string]string{AnnQueue: "nats"}}
		if portAnn != "" {
			w.annotations[AnnQueueMonitorPort] = portAnn
		}
		if p := w.monitorPort(); MonitorPortAllowed(p) && (p == 4222 || p == 6222 || p == 7422 || p <= 0 || p > 65535) {
			t.Fatalf("port annotation %q allowed %d", portAnn, p)
		}
		if !MonitorPortAllowed(w.monitorPort()) {
			return // refused before anything is dialled (TestResolveMonitorRefusesNATSPorts)
		}
		// The fake pod answers on its own port, which stands in for the
		// allowed one.
		addr := nats.addr()

		// The request: as the tunnel's HTTP server would parse it.
		if strings.ContainsAny(method+target+hk+hv, "\r\n") {
			return
		}
		raw := method + " " + target + " HTTP/1.1\r\nHost: tunnel\r\n"
		if hk != "" && validHeader(hk) && validHeaderValue(hv) {
			raw += hk + ": " + hv + "\r\n"
		}
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw + "\r\n")))
		if err != nil {
			return
		}
		h := QueueMonitorHandler(func() (string, error) { return addr, nil }, testClient())
		nats.reset()
		h.ServeHTTP(httptest.NewRecorder(), req)
		for _, r := range nats.reset() {
			if r.Method != http.MethodGet {
				t.Fatalf("forwarded %s %q", r.Method, target)
			}
			if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
				t.Fatalf("forwarded a body: %q", target)
			}
			for k := range r.Header {
				switch http.CanonicalHeaderKey(k) {
				case "Accept", "User-Agent", "Accept-Encoding":
				default:
					t.Fatalf("forwarded header %s for %q", k, target)
				}
			}
			if r.Host != addr || r.URL.Port() != "" && r.URL.Port() != strconv.Itoa(natsPort) {
				t.Fatalf("forwarded to %s", r.Host)
			}
			params, ok := MonitorAllowlist[r.URL.Path]
			if !ok || r.URL.RawPath != "" {
				t.Fatalf("forwarded path %q (raw %q) for %q", r.URL.Path, r.URL.RawPath, target)
			}
			if strings.ContainsAny(r.URL.RawQuery, ";#") {
				t.Fatalf("forwarded query %q", r.URL.RawQuery)
			}
			q, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil {
				t.Fatalf("forwarded query %q: %v", r.URL.RawQuery, err)
			}
			for k, vs := range q {
				if neverParams[strings.ToLower(k)] {
					t.Fatalf("forwarded %s for %q", k, target)
				}
				shape, ok := params[k]
				if !ok || len(vs) != 1 || !validShape(shape, vs[0]) {
					t.Fatalf("forwarded %s=%q on %s for %q", k, vs, r.URL.Path, target)
				}
			}
		}
	})
}
