package agent

// The queue monitor tunnel (SPEC §21.3, docs/security-model.md › Queues):
// the agent terminates HTTP/1.1 on the tunnel and reads a NATS pod's
// monitoring port itself, for GET on ten paths with listed parameters only.
// Unlike the API proxy's deny-list, the filter below is a positive list: a
// request passes only if every part of it is named here.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
)

const (
	// MaxMonitorBody is the largest monitoring answer passed on; a larger
	// one fails, never passed on in part.
	MaxMonitorBody = 8 << 20
	// monitorConnectTimeout bounds the connect alone.
	monitorConnectTimeout = 3 * time.Second
	// MaxMonitorTunnels is how many monitor tunnels the agent keeps open at
	// once; each also counts against MaxTunnels.
	MaxMonitorTunnels = 2
	// MonitorHeader marks an answer the agent made itself (refused or
	// failed), never one of the pod's.
	MonitorHeader = "X-Olympos-Queue-Monitor"
)

// MonitorRequestTimeout bounds one request (connect, headers, body). A
// variable for tests only.
var MonitorRequestTimeout = 10 * time.Second

// paramShape is the shape a query parameter's value must have.
type paramShape int

const (
	shapeBool         paramShape = iota // true, false, 1, 0
	shapeBoolOrDetail                   // a boolean or "detail"
	shapeNumber                         // decimal, at most 7 digits
	shapeLimit                          // a number, at most 1024
	shapeName                           // 1–255 printable ASCII, no space, * or >
	shapeSubject                        // a literal subject
	shapeSort                           // a /connz sort key
	shapeState                          // open, closed, all
)

// MonitorAllowlist is the positive list: path → parameter → shape. It is
// the table in docs/security-model.md › The allowlist.
var MonitorAllowlist = map[string]map[string]paramShape{
	"/varz": {},
	"/connz": {"sort": shapeSort, "subs": shapeBoolOrDetail, "offset": shapeNumber, "limit": shapeLimit, "cid": shapeNumber,
		"state": shapeState, "acc": shapeName},
	"/routez":   {"subs": shapeBoolOrDetail},
	"/gatewayz": {"subs": shapeBoolOrDetail, "accs": shapeBool, "gw_name": shapeName, "acc_name": shapeName},
	"/leafz":    {"subs": shapeBool, "acc": shapeName},
	"/subsz":    {"subs": shapeBool, "offset": shapeNumber, "limit": shapeLimit, "test": shapeSubject, "acc": shapeName},
	"/accountz": {"acc": shapeName},
	"/accstatz": {"unused": shapeBool},
	"/jsz": {"acc": shapeName, "accounts": shapeBool, "streams": shapeBool, "consumers": shapeBool, "config": shapeBool,
		"offset": shapeNumber, "limit": shapeLimit, "leader-only": shapeBool, "stream-leader-only": shapeBool},
	"/healthz": {"js-enabled-only": shapeBool, "js-server-only": shapeBool},
}

// neverParams are refused on every path, by name, before the list is read:
// auth (usernames, JWTs, tags, peer certificates), callback (JSONP), user (a
// username oracle) and mqtt_client.
var neverParams = map[string]bool{"auth": true, "callback": true, "user": true, "mqtt_client": true}

var connzSorts = map[string]bool{"cid": true, "start": true, "subs": true, "pending": true, "msgs_to": true, "msgs_from": true,
	"bytes_to": true, "bytes_from": true, "last": true, "idle": true, "uptime": true, "stop": true, "reason": true, "rtt": true}

func validShape(s paramShape, v string) bool {
	isBool := v == "true" || v == "false" || v == "1" || v == "0"
	switch s {
	case shapeBool:
		return isBool
	case shapeBoolOrDetail:
		return isBool || v == "detail"
	case shapeNumber, shapeLimit:
		if len(v) == 0 || len(v) > 7 {
			return false
		}
		for _, c := range v {
			if c < '0' || c > '9' {
				return false
			}
		}
		if s == shapeLimit {
			n, _ := strconv.Atoi(v)
			return n <= 1024
		}
		return true
	case shapeName:
		return len(v) >= 1 && len(v) <= 255 && nameChars(v)
	case shapeSubject:
		if len(v) == 0 || len(v) > 255 {
			return false
		}
		for _, tok := range strings.Split(v, ".") {
			if tok == "" || !nameChars(tok) {
				return false
			}
		}
		return true
	case shapeSort:
		return connzSorts[v]
	case shapeState:
		return v == "open" || v == "closed" || v == "all"
	}
	return false
}

// nameChars: printable ASCII without space, * or >.
func nameChars(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c <= ' ' || c >= 0x7f || c == '*' || c == '>' {
			return false
		}
	}
	return true
}

// CheckMonitorRequest applies the allowlist to a request. It returns the
// path and the query the agent sends, rebuilt from the checked values, or
// the reason for refusing.
func CheckMonitorRequest(r *http.Request) (path, query string, err error) {
	if r.Method != http.MethodGet {
		return "", "", errors.New("GET only")
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return "", "", errors.New("no request body")
	}
	if r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return "", "", errors.New("upgrades are not allowed")
	}
	u := r.URL
	if u == nil || u.Opaque != "" || u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return "", "", errors.New("origin-form request target only")
	}
	if r.RequestURI != "" && !strings.HasPrefix(r.RequestURI, "/") {
		return "", "", errors.New("origin-form request target only")
	}
	// The path as sent: no encoding, no dot segments, no trailing slash.
	if u.RawPath != "" {
		return "", "", errors.New("encoded paths are not allowed")
	}
	params, ok := MonitorAllowlist[u.Path]
	if !ok {
		return "", "", errors.New("path not allowed")
	}
	if u.RawQuery == "" {
		return u.Path, "", nil
	}
	if strings.ContainsAny(u.RawQuery, ";#") {
		return "", "", errors.New("malformed query")
	}
	out := url.Values{}
	for _, part := range strings.Split(u.RawQuery, "&") {
		if part == "" {
			return "", "", errors.New("malformed query")
		}
		rk, rv, _ := strings.Cut(part, "=")
		k, err1 := url.QueryUnescape(rk)
		v, err2 := url.QueryUnescape(rv)
		if err1 != nil || err2 != nil {
			return "", "", errors.New("malformed query")
		}
		if neverParams[strings.ToLower(k)] {
			return "", "", fmt.Errorf("parameter %s is never allowed", strings.ToLower(k))
		}
		shape, ok := params[k]
		if !ok {
			return "", "", errors.New("parameter not allowed")
		}
		if _, dup := out[k]; dup {
			return "", "", errors.New("repeated parameter")
		}
		if !validShape(shape, v) {
			return "", "", errors.New("parameter value not allowed")
		}
		out.Set(k, v)
	}
	return u.Path, out.Encode(), nil
}

func monitorError(w http.ResponseWriter, status int, kind, msg string) {
	w.Header().Set(MonitorHeader, kind)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "olympos queue monitor: "+msg, status)
}

// QueueMonitorHandler serves one monitor tunnel. resolve names the pod's
// address for each request, from the agent's own cache (so a pod that is
// gone or changed owner is refused mid-tunnel); client makes the request.
// Exported for tests.
func QueueMonitorHandler(resolve func() (string, error), client *http.Client) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, q, err := CheckMonitorRequest(r)
		if err != nil {
			monitorError(w, http.StatusForbidden, "refused", err.Error())
			return
		}
		addr, err := resolve()
		if err != nil {
			monitorError(w, http.StatusForbidden, "refused", err.Error())
			return
		}
		target := "http://" + addr + p
		if q != "" {
			target += "?" + q
		}
		ctx, cancel := context.WithTimeout(r.Context(), MonitorRequestTimeout)
		defer cancel()
		out, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			monitorError(w, http.StatusBadGateway, "failed", "bad target")
			return
		}
		out.Header.Set("Accept", "application/json")
		out.Header.Set("User-Agent", "olympos-agent/"+Version)
		resp, err := client.Do(out)
		if err != nil {
			reason := "the pod did not answer"
			if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				reason = "the pod did not answer within 10 s"
			}
			monitorError(w, http.StatusBadGateway, "failed", reason)
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMonitorBody+1))
		if err != nil {
			reason := "reading the answer failed"
			if ctx.Err() != nil {
				reason = "the pod did not answer within 10 s"
			}
			monitorError(w, http.StatusBadGateway, "failed", reason)
			return
		}
		if len(body) > MaxMonitorBody {
			monitorError(w, http.StatusBadGateway, "failed", "the answer is over 8 MiB")
			return
		}
		ct := "text/plain; charset=utf-8" // NATS's error text
		if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil && mt == "application/json" {
			ct = "application/json"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
	})
}

// monitorDialControl refuses, at connect time, any address the monitor
// tunnel must never reach, whatever produced it.
func monitorDialControl(_, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if _, ok := usableIP(host); !ok {
		return errors.New("address refused")
	}
	n, err := strconv.Atoi(port)
	if err != nil || !MonitorPortAllowed(int32(n)) {
		return errors.New("port refused")
	}
	return nil
}

var (
	monitorClientOnce sync.Once
	monitorClientV    *http.Client
)

// monitorClient reads monitoring ports: no proxy, no redirect, no TLS, an
// IP literal and an allowed port only.
func monitorClient() *http.Client {
	monitorClientOnce.Do(func() {
		d := &net.Dialer{Timeout: monitorConnectTimeout, Control: monitorDialControl}
		monitorClientV = &http.Client{
			Transport: &http.Transport{
				Proxy:                  nil,
				DialContext:            d.DialContext,
				MaxResponseHeaderBytes: 64 << 10,
				ResponseHeaderTimeout:  MonitorRequestTimeout,
				MaxIdleConnsPerHost:    1,
				IdleConnTimeout:        30 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	})
	return monitorClientV
}

func (a *Agent) acquireMonitor() bool {
	if a.monitors.Add(1) > MaxMonitorTunnels {
		a.monitors.Add(-1)
		return false
	}
	return true
}

// openQueueMonitor serves OpenQueueMonitor: only pods of workloads this
// agent itself found annotated are read. The server never names an address.
func (a *Agent) openQueueMonitor(ctx context.Context, req *pb.OpenQueueMonitor) {
	if a.queues == nil {
		a.reject(req.TunnelId, "queues unavailable")
		return
	}
	if _, err := a.queues.resolveMonitor(req.QueueId, req.Pod); err != nil {
		a.reject(req.TunnelId, err.Error())
		return
	}
	if !a.acquireMonitor() {
		a.reject(req.TunnelId, "too many queue monitor tunnels")
		return
	}
	defer a.monitors.Add(-1)
	if !a.acquireTunnel() {
		a.reject(req.TunnelId, "too many tunnels")
		return
	}
	defer a.tunnels.Add(-1)
	queueID, pod := req.QueueId, req.Pod
	h := QueueMonitorHandler(func() (string, error) { return a.queues.resolveMonitor(queueID, pod) }, monitorClient())
	srvSide, tunSide := net.Pipe()
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	l := &oneConnListener{c: srvSide, done: make(chan struct{})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	a.attach(ctx, req.TunnelId, tunSide, false)
}
