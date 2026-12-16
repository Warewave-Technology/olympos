package agent

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/Warewave-Technology/olympos/internal/targetid"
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
//   - and never to port 4222, 6222, 7422, 7222, 1883 or 8883, nor to a
//     port 0 or out of range.
//
// The oracle is the policy as docs/security-model.md › The allowlist states
// it, written out below (fuzzPolicy, fuzzNever, fuzzRefusedPorts), not the
// code's own MonitorAllowlist: a change that widens the code's list fails
// here (docs/security-review-v0.9.md finding 6).
//
//	go test ./internal/agent -run '^$' -fuzz FuzzQueueMonitor -fuzztime 60s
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
	for _, p := range []string{"4222", "6222", "7422", "7222", "1883", "8883", "8222", "0", "65536", "-1", " 4222", "4222 ", "04222",
		"+4222", "8222x", "0x10ae"} {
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
		if p := w.monitorPort(); MonitorPortAllowed(p) && !fuzzPortAllowed(int(p)) {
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
			params, ok := fuzzPolicy[r.URL.Path]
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
				if fuzzNever[strings.ToLower(k)] {
					t.Fatalf("forwarded %s for %q", k, target)
				}
				ok := params[k]
				if ok == nil || len(vs) != 1 || strings.ContainsAny(vs[0], "*> \t") || !ok(vs[0]) {
					t.Fatalf("forwarded %s=%q on %s for %q", k, vs, r.URL.Path, target)
				}
			}
		}
	})
}

// The policy of docs/security-model.md › The allowlist, written out for the
// fuzzers' oracle. Keep it in step with that table, not with the code.
var (
	fuzzNever        = map[string]bool{"auth": true, "callback": true, "user": true, "mqtt_client": true}
	fuzzRefusedPorts = map[int]bool{4222: true, 6222: true, 7422: true, 7222: true, 1883: true, 8883: true}
	fuzzSorts        = []string{"cid", "start", "subs", "pending", "msgs_to", "msgs_from", "bytes_to", "bytes_from", "last", "idle", "uptime",
		"stop", "reason", "rtt"}
	fuzzPolicy = map[string]map[string]func(string) bool{
		"/varz": {},
		"/connz": {"sort": fuzzOneOf(fuzzSorts...), "subs": fuzzBoolOr("detail"), "offset": fuzzNumber(-1), "limit": fuzzNumber(1024),
			"cid": fuzzNumber(-1), "state": fuzzOneOf("open", "closed", "all"), "acc": fuzzName},
		"/routez":   {"subs": fuzzBoolOr("detail")},
		"/gatewayz": {"subs": fuzzBoolOr("detail"), "accs": fuzzBoolOr(), "gw_name": fuzzName, "acc_name": fuzzName},
		"/leafz":    {"subs": fuzzBoolOr(), "acc": fuzzName},
		"/subsz":    {"subs": fuzzBoolOr(), "offset": fuzzNumber(-1), "limit": fuzzNumber(1024), "test": fuzzSubject, "acc": fuzzName},
		"/accountz": {"acc": fuzzName},
		"/accstatz": {"unused": fuzzBoolOr()},
		"/jsz": {"acc": fuzzName, "accounts": fuzzBoolOr(), "streams": fuzzBoolOr(), "consumers": fuzzBoolOr(), "config": fuzzBoolOr(),
			"offset": fuzzNumber(-1), "limit": fuzzNumber(1024), "leader-only": fuzzBoolOr(), "stream-leader-only": fuzzBoolOr()},
		"/healthz": {"js-enabled-only": fuzzBoolOr(), "js-server-only": fuzzBoolOr()},
	}
)

func fuzzOneOf(vs ...string) func(string) bool {
	return func(v string) bool {
		for _, x := range vs {
			if v == x {
				return true
			}
		}
		return false
	}
}

// fuzzBoolOr: true, false, 1, 0 or one of more.
func fuzzBoolOr(more ...string) func(string) bool {
	return fuzzOneOf(append([]string{"true", "false", "1", "0"}, more...)...)
}

// fuzzNumber: 1–7 decimal digits, at most max when max >= 0.
func fuzzNumber(max int) func(string) bool {
	return func(v string) bool {
		if len(v) < 1 || len(v) > 7 {
			return false
		}
		n := 0
		for _, c := range v {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		return max < 0 || n <= max
	}
}

// fuzzName: 1–255 printable ASCII characters without space, * or >.
func fuzzName(v string) bool {
	if len(v) < 1 || len(v) > 255 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '!' || v[i] > '~' || v[i] == '*' || v[i] == '>' {
			return false
		}
	}
	return true
}

// fuzzSubject: dot-separated names, no empty token, at most 255.
func fuzzSubject(v string) bool {
	if len(v) > 255 {
		return false
	}
	for _, tok := range strings.Split(v, ".") {
		if !fuzzName(tok) {
			return false
		}
	}
	return true
}

func fuzzPortAllowed(p int) bool { return p >= 1 && p <= 65535 && !fuzzRefusedPorts[p] }

// fuzzAddrAllowed: an IP literal that is not loopback, link-local,
// unspecified or multicast, with an allowed port.
func fuzzAddrAllowed(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	// The port is a number ("01" is port 1, "04222" is 4222): the dialer
	// hands the dial check a port it formatted itself.
	n, err := strconv.Atoi(port)
	return err == nil && fuzzPortAllowed(n)
}

// FuzzQueueMonitorResolve: whatever pod the server names and whatever the
// cache says of it (namespace, controller, UID, phase, host network, IP)
// and of the workload's port annotation, resolveMonitor gives an address
// only for a running pod of the annotated workload, off the host network,
// with a usable IP that no other live pod holds, on an allowed port; and the
// dial check accepts exactly the addresses the policy allows.
//
//	go test ./internal/agent -run '^$' -fuzz FuzzQueueMonitorResolve -fuzztime 60s
func FuzzQueueMonitorResolve(f *testing.F) {
	f.Add("msg", "StatefulSet", "nats", "sts-uid", "Running", false, "10.0.0.50", "", "10.0.0.50:8222")
	f.Add("msg", "StatefulSet", "nats", "sts-uid", "Failed", false, "10.0.2.1", "", "10.0.2.1:8222")
	f.Add("msg", "StatefulSet", "nats", "sts-uid", "Running", false, "10.0.2.1", "", "")
	f.Add("msg", "StatefulSet", "nats", "other-uid", "Running", false, "10.0.0.51", "", "")
	f.Add("msg", "StatefulSet", "nats", "sts-uid", "Running", true, "192.168.1.1", "", "")
	f.Add("msg", "StatefulSet", "nats", "sts-uid", "Pending", false, "10.0.0.52", "", "")
	f.Add("msg", "StatefulSet", "nats", "sts-uid", "Running", false, "169.254.169.254", "", "169.254.169.254:8222")
	f.Add("msg", "StatefulSet", "nats", "sts-uid", "Running", false, "::1", "", "[::1]:8222")
	f.Add("msg", "StatefulSet", "nats", "sts-uid", "Running", false, "fd00::5", "7222", "[fd00::5]:7222")
	f.Add("msg", "ReplicaSet", "web-5c6b8", "rs-uid", "Running", false, "10.0.0.53", "1883", "10.0.0.53:8883")
	f.Add("shop", "StatefulSet", "nats", "sts-uid", "Running", false, "10.0.0.54", "", "nats.local:8222")
	f.Add("0", "0", "0", "0", "0", false, "0", "", "0.0.0.1:01") // a port with a leading zero is its number
	f.Add("msg", "StatefulSet", "nats", "sts-uid", "Running", false, "1::", " ", "0")
	q, _ := startQueues(f, queueFixture()...)
	natsID := targetid.QueueID(testCluster, "msg", "StatefulSet", "nats")
	// The live pods of the fixture and their IPs: another pod's IP is never
	// the fuzzed pod's to take.
	held := map[string]bool{}
	for _, o := range q.inf.pods.GetStore().List() {
		if p := o.(*corev1.Pod); !p.Spec.HostNetwork && !podEnded(p) {
			if ip := net.ParseIP(p.Status.PodIP); ip != nil {
				held[ip.String()] = true
			}
		}
	}
	stsObj, _, _ := q.inf.sts.GetStore().GetByKey("msg/nats")
	sts := stsObj.(*appsv1.StatefulSet)

	f.Fuzz(func(t *testing.T, ns, kind, owner, uid, phase string, hostNet bool, ip, portAnn, dial string) {
		// The dial check is the policy, for any address.
		if (monitorDialControl("tcp", dial, nil) == nil) != fuzzAddrAllowed(dial) {
			t.Fatalf("dial check of %q", dial)
		}
		w := sts.DeepCopy()
		w.Annotations = map[string]string{AnnQueue: "nats"}
		if portAnn != "" {
			w.Annotations[AnnQueueMonitorPort] = portAnn
		}
		if err := q.inf.sts.GetStore().Update(w); err != nil {
			t.Fatal(err)
		}
		p := natsPod(ns, "fz", ip, ctrlUID(kind, owner, types.UID(uid)), true)
		p.Status.Phase = corev1.PodPhase(phase)
		p.Spec.HostNetwork = hostNet
		if err := q.inf.pods.GetStore().Add(p); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = q.inf.pods.GetStore().Delete(p) }()
		addr, err := q.resolveMonitor(natsID, "fz")
		if err != nil {
			return
		}
		pip := net.ParseIP(ip)
		// A blank annotation is the default port.
		port, perr := strconv.Atoi(strings.TrimSpace(portAnn))
		if strings.TrimSpace(portAnn) == "" {
			port, perr = 8222, nil
		}
		switch {
		case ns != "msg" || kind != "StatefulSet" || owner != "nats" || uid != "sts-uid":
			t.Fatalf("resolved a pod of %s/%s %s (%s)", ns, kind, owner, uid)
		case phase != "Running" || hostNet:
			t.Fatalf("resolved a pod in phase %q, host network %v", phase, hostNet)
		case pip == nil || held[pip.String()]:
			t.Fatalf("resolved IP %q (held by another pod: %v)", ip, pip != nil && held[pip.String()])
		case perr != nil || !fuzzPortAllowed(port):
			t.Fatalf("resolved port annotation %q", portAnn)
		case addr != net.JoinHostPort(pip.String(), strconv.Itoa(port)) || !fuzzAddrAllowed(addr):
			t.Fatalf("resolved %q for %q:%q", addr, ip, portAnn)
		case monitorDialControl("tcp", addr, nil) != nil:
			t.Fatalf("resolved %q, which the dial check refuses", addr)
		}
	})
}
