package agent

// The Prometheus tunnel (SPEC §23.3, docs/security-model.md › Metrics): the
// agent serves cleartext HTTP/2 on the tunnel, at most 8 streams, and reads
// a Prometheus instance it discovered itself, for GET or form POST on nine
// read paths with listed parameters only. Like the queue monitor's, the
// filter is a positive list: a request passes only if every part of it is
// named here, and what reaches Prometheus is rebuilt from the checked values.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/net/http2"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
)

const (
	// MaxPrometheusBody is the most a Prometheus answer may be, whatever
	// the server asks for; DefaultPrometheusBody when it asks for nothing.
	MaxPrometheusBody     = 64 << 20
	DefaultPrometheusBody = 16 << 20
	// MaxPrometheusForm is the largest form body of a POST.
	MaxPrometheusForm = 64 << 10
	// MaxPrometheusStreams is how many requests one tunnel serves at once.
	MaxPrometheusStreams = 8
	// MaxPrometheusTunnels is how many Prometheus tunnels the agent keeps
	// open at once; each also counts against MaxTunnels.
	MaxPrometheusTunnels = 2
	// MaxPrometheusTimeout is the largest `timeout` a query may carry.
	MaxPrometheusTimeout = 30 * time.Second
	// MaxPrometheusMatch is how many match[] one request may carry.
	MaxPrometheusMatch = 20
	// PrometheusHeader marks an answer the agent made itself (refused or
	// failed), never one of Prometheus's.
	PrometheusHeader = "X-Olympos-Prometheus"

	promConnectTimeout = 3 * time.Second
	maxPromQuery       = 16 << 10
	maxPromMatch       = 4 << 10
)

// PrometheusRequestTimeout bounds one request (connect, headers, body): a
// little over the largest timeout. A variable for tests only.
var PrometheusRequestTimeout = 35 * time.Second

// promShape is the shape a parameter's value must have.
type promShape int

const (
	promQuery    promShape = iota // PromQL, at most 16 KiB
	promMatch                     // a series selector, at most 4 KiB
	promTime                      // RFC 3339 or a decimal Unix time
	promStep                      // a duration or decimal seconds, at least 1 s
	promTimeout                   // a duration or decimal seconds, at most 30 s
	promLimit                     // decimal, at most 7 digits
	promRuleType                  // alert or record
)

// promPath is one allowed path: its parameters and the ones it requires.
// match[] may come 0–20 times (MatchMin of them at least); every other
// parameter at most once.
type promPath struct {
	Params   map[string]promShape
	Required []string
	MatchMin int
}

// PrometheusAllowlist is the positive list: path → parameters. It is the
// table in docs/security-model.md › The allowlist (Metrics).
// /api/v1/label/<name>/values is matched apart (labelValuesPath).
var PrometheusAllowlist = map[string]promPath{
	"/api/v1/query": {Params: map[string]promShape{"query": promQuery, "time": promTime, "timeout": promTimeout},
		Required: []string{"query"}},
	"/api/v1/query_range": {Params: map[string]promShape{"query": promQuery, "start": promTime, "end": promTime, "step": promStep,
		"timeout": promTimeout}, Required: []string{"query", "start", "end", "step"}},
	"/api/v1/series": {Params: map[string]promShape{"match[]": promMatch, "start": promTime, "end": promTime, "limit": promLimit},
		MatchMin: 1},
	"/api/v1/labels":             {Params: map[string]promShape{"match[]": promMatch, "start": promTime, "end": promTime, "limit": promLimit}},
	labelValuesPath:              {Params: map[string]promShape{"match[]": promMatch, "start": promTime, "end": promTime, "limit": promLimit}},
	"/api/v1/rules":              {Params: map[string]promShape{"type": promRuleType}},
	"/api/v1/alerts":             {Params: map[string]promShape{}},
	"/api/v1/status/buildinfo":   {Params: map[string]promShape{}},
	"/api/v1/status/runtimeinfo": {Params: map[string]promShape{}},
}

// labelValuesPath stands for /api/v1/label/<name>/values in the list.
const labelValuesPath = "/api/v1/label/<name>/values"

// labelName is Prometheus's classic label-name grammar.
var labelName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)

// matchPath returns the list's entry for a request path.
func matchPath(p string) (string, promPath, bool) {
	if e, ok := PrometheusAllowlist[p]; ok && p != labelValuesPath {
		return p, e, true
	}
	if rest, ok := strings.CutPrefix(p, "/api/v1/label/"); ok {
		if name, ok := strings.CutSuffix(rest, "/values"); ok && labelName.MatchString(name) {
			return p, PrometheusAllowlist[labelValuesPath], true
		}
	}
	return "", promPath{}, false
}

var (
	promDuration = regexp.MustCompile(`^([0-9]{1,6})(ms|s|m|h|d|w|y)$`)
	promSeconds  = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,3})?$`)
	promUnix     = regexp.MustCompile(`^-?[0-9]{1,12}(\.[0-9]{1,6})?$`)
)

// durationOf reads a Prometheus duration or decimal seconds.
func durationOf(v string) (time.Duration, bool) {
	if m := promDuration.FindStringSubmatch(v); m != nil {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		unit := map[string]time.Duration{"ms": time.Millisecond, "s": time.Second, "m": time.Minute, "h": time.Hour,
			"d": 24 * time.Hour, "w": 7 * 24 * time.Hour, "y": 365 * 24 * time.Hour}[m[2]]
		return time.Duration(n) * unit, true
	}
	if promSeconds.MatchString(v) {
		f, err := strconv.ParseFloat(v, 64)
		return time.Duration(f * float64(time.Second)), err == nil
	}
	return 0, false
}

// text: valid UTF-8 without NUL or other C0 controls but tab and newline.
func text(v string, max int) bool {
	if len(v) == 0 || len(v) > max || !utf8.ValidString(v) {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < ' ' && c != '\t' && c != '\n' && c != '\r' || c == 0x7f {
			return false
		}
	}
	return true
}

func validPromShape(s promShape, v string) bool {
	switch s {
	case promQuery:
		return text(v, maxPromQuery)
	case promMatch:
		return text(v, maxPromMatch)
	case promTime:
		if promUnix.MatchString(v) {
			return true
		}
		_, err := time.Parse(time.RFC3339Nano, v)
		return err == nil && len(v) <= 35
	case promStep:
		d, ok := durationOf(v)
		return ok && d >= time.Second
	case promTimeout:
		d, ok := durationOf(v)
		return ok && d > 0 && d <= MaxPrometheusTimeout
	case promLimit:
		if len(v) == 0 || len(v) > 7 {
			return false
		}
		for _, c := range v {
			if c < '0' || c > '9' {
				return false
			}
		}
		return true
	case promRuleType:
		return v == "alert" || v == "record"
	}
	return false
}

// overrideHeaders are refused whatever their value: a proxy or framework in
// front of Prometheus could honour them.
var overrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// PromRequest is a checked request: what the agent sends, rebuilt.
type PromRequest struct {
	Method string // GET or POST
	Path   string
	// Form is the parameters, encoded: the query of a GET, the body of a
	// POST.
	Form string
}

// CheckPrometheusRequest applies the allowlist to a request (its body is
// read, at most MaxPrometheusForm). It returns the request the agent sends,
// rebuilt from the checked values, or the reason for refusing.
func CheckPrometheusRequest(r *http.Request) (PromRequest, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return PromRequest{}, errors.New("GET or POST only")
	}
	for _, h := range overrideHeaders {
		if _, ok := r.Header[http.CanonicalHeaderKey(h)]; ok {
			return PromRequest{}, errors.New("method overrides are not allowed")
		}
	}
	if r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return PromRequest{}, errors.New("upgrades are not allowed")
	}
	u := r.URL
	if u == nil || u.Opaque != "" || u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return PromRequest{}, errors.New("origin-form request target only")
	}
	if r.RequestURI != "" {
		rp, _, _ := strings.Cut(r.RequestURI, "?")
		if rp != u.Path {
			return PromRequest{}, errors.New("the path must be sent as it is checked")
		}
	}
	// The path as sent: no encoding, no dot segments, no doubled or
	// trailing slash, printable ASCII only.
	if u.RawPath != "" || strings.ContainsAny(u.Path, "%;\\") || strings.Contains(u.Path, "//") ||
		strings.Contains(u.Path, "/./") || strings.Contains(u.Path, "/../") || strings.HasSuffix(u.Path, "/") ||
		strings.HasSuffix(u.Path, "/.") || strings.HasSuffix(u.Path, "/..") {
		return PromRequest{}, errors.New("path not allowed")
	}
	for i := 0; i < len(u.Path); i++ {
		if c := u.Path[i]; c <= ' ' || c >= 0x7f {
			return PromRequest{}, errors.New("path not allowed")
		}
	}
	p, entry, ok := matchPath(u.Path)
	if !ok {
		return PromRequest{}, errors.New("path not allowed")
	}
	var raw string
	switch r.Method {
	case http.MethodGet:
		if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
			return PromRequest{}, errors.New("no request body on GET")
		}
		if r.Body != nil {
			var one [1]byte
			if n, _ := r.Body.Read(one[:]); n > 0 {
				return PromRequest{}, errors.New("no request body on GET")
			}
		}
		raw = u.RawQuery
	case http.MethodPost:
		if u.RawQuery != "" || u.ForceQuery {
			return PromRequest{}, errors.New("a POST carries its parameters in the body")
		}
		mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/x-www-form-urlencoded" {
			return PromRequest{}, errors.New("a POST must be application/x-www-form-urlencoded")
		}
		for k, v := range params {
			if k != "charset" || !strings.EqualFold(v, "utf-8") {
				return PromRequest{}, errors.New("a POST must be application/x-www-form-urlencoded")
			}
		}
		if r.ContentLength > MaxPrometheusForm {
			return PromRequest{}, errors.New("the form is over 64 KiB")
		}
		if r.Body == nil {
			break
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, MaxPrometheusForm+1))
		if err != nil {
			return PromRequest{}, errors.New("reading the form failed")
		}
		if len(b) > MaxPrometheusForm {
			return PromRequest{}, errors.New("the form is over 64 KiB")
		}
		raw = string(b)
	}
	form, err := checkPromParams(raw, entry)
	if err != nil {
		return PromRequest{}, err
	}
	return PromRequest{Method: r.Method, Path: p, Form: form}, nil
}

// checkPromParams checks an encoded parameter list against a path's entry
// and returns it rebuilt.
func checkPromParams(raw string, entry promPath) (string, error) {
	out := url.Values{}
	if raw != "" {
		if strings.ContainsAny(raw, ";#") {
			return "", errors.New("malformed parameters")
		}
		for _, part := range strings.Split(raw, "&") {
			if part == "" {
				return "", errors.New("malformed parameters")
			}
			rk, rv, _ := strings.Cut(part, "=")
			k, err1 := url.QueryUnescape(rk)
			v, err2 := url.QueryUnescape(rv)
			if err1 != nil || err2 != nil {
				return "", errors.New("malformed parameters")
			}
			shape, ok := entry.Params[k]
			if !ok {
				return "", fmt.Errorf("parameter %q not allowed", truncate(k, 32))
			}
			if _, dup := out[k]; dup && k != "match[]" {
				return "", errors.New("repeated parameter")
			}
			if k == "match[]" && len(out[k]) >= MaxPrometheusMatch {
				return "", fmt.Errorf("at most %d match[]", MaxPrometheusMatch)
			}
			if !validPromShape(shape, v) {
				return "", fmt.Errorf("parameter %s: value not allowed", k)
			}
			out[k] = append(out[k], v)
		}
	}
	for _, k := range entry.Required {
		if _, ok := out[k]; !ok {
			return "", fmt.Errorf("parameter %s is required", k)
		}
	}
	if len(out["match[]"]) < entry.MatchMin {
		return "", errors.New("match[] is required")
	}
	return out.Encode(), nil
}

func promError(w http.ResponseWriter, status int, kind, msg string) {
	w.Header().Set(PrometheusHeader, kind)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "olympos prometheus tunnel: "+msg, status)
}

// PromTarget is where an instance is read: an endpoint address and the
// instance's route prefix ("" or "/<path>", no trailing slash).
type PromTarget struct {
	Addr   string
	Prefix string
}

// PrometheusHandler serves one Prometheus tunnel. resolve names the
// instance's endpoint for each request, from the agent's own cache (so an
// instance that is gone is refused mid-tunnel); client makes the request;
// maxBody bounds the answer: a larger one resets the stream, never passed on
// in part. Exported for tests.
func PrometheusHandler(resolve func() (PromTarget, error), client *http.Client, maxBody int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := CheckPrometheusRequest(r)
		if err != nil {
			promError(w, http.StatusForbidden, "refused", err.Error())
			return
		}
		t, err := resolve()
		if err != nil {
			promError(w, http.StatusForbidden, "refused", err.Error())
			return
		}
		target := "http://" + t.Addr + t.Prefix + req.Path
		var body io.Reader
		if req.Method == http.MethodGet && req.Form != "" {
			target += "?" + req.Form
		} else if req.Method == http.MethodPost {
			body = strings.NewReader(req.Form)
		}
		ctx, cancel := context.WithTimeout(r.Context(), PrometheusRequestTimeout)
		defer cancel()
		out, err := http.NewRequestWithContext(ctx, req.Method, target, body)
		if err != nil {
			promError(w, http.StatusBadGateway, "failed", "bad target")
			return
		}
		if req.Method == http.MethodPost {
			out.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		out.Header.Set("Accept", "application/json")
		out.Header.Set("User-Agent", "olympos-agent/"+Version)
		resp, err := client.Do(out)
		if err != nil {
			if ctx.Err() != nil {
				promError(w, http.StatusGatewayTimeout, "failed", "Prometheus did not answer within 35 s")
				return
			}
			promError(w, http.StatusBadGateway, "failed", "Prometheus did not answer")
			return
		}
		defer resp.Body.Close()
		if resp.ContentLength > maxBody {
			// The server maps this refusal to its bytes refusal (422).
			promError(w, http.StatusRequestEntityTooLarge, "refused", fmt.Sprintf("the answer is over %d bytes", maxBody))
			return
		}
		// The first bytes decide the status: a failure before any byte is
		// still an answer of the agent's own.
		first := make([]byte, 32<<10)
		n, rerr := io.ReadFull(resp.Body, first)
		if rerr != nil && rerr != io.EOF && rerr != io.ErrUnexpectedEOF {
			if ctx.Err() != nil {
				promError(w, http.StatusGatewayTimeout, "failed", "Prometheus did not answer within 35 s")
				return
			}
			promError(w, http.StatusBadGateway, "failed", "reading the answer failed")
			return
		}
		if int64(n) > maxBody {
			promError(w, http.StatusBadGateway, "failed", fmt.Sprintf("the answer is over %d bytes", maxBody))
			return
		}
		ct := "text/plain; charset=utf-8"
		if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil && mt == "application/json" {
			ct = "application/json"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(first[:n])
		if rerr != nil { // the whole answer fit in the first read
			return
		}
		written := int64(n)
		buf := make([]byte, 32<<10)
		for {
			m, err := resp.Body.Read(buf)
			if m > 0 {
				if written+int64(m) > maxBody {
					// Reset the stream: the server sees a failure, never
					// a part passed on as a whole.
					panic(http.ErrAbortHandler)
				}
				written += int64(m)
				if _, werr := w.Write(buf[:m]); werr != nil {
					return
				}
			}
			if err == io.EOF {
				return
			}
			if err != nil {
				panic(http.ErrAbortHandler)
			}
		}
	})
}

// promDialControl refuses, at connect time, any address the Prometheus
// tunnel must never reach, whatever produced it.
func promDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if _, ok := usableIP(host); !ok {
		return errors.New("address refused")
	}
	return nil
}

var (
	promClientOnce sync.Once
	promClientV    *http.Client
)

// promClient reads Prometheus: no proxy, no redirect, no TLS, an IP
// literal only.
func promClient() *http.Client {
	promClientOnce.Do(func() {
		d := &net.Dialer{Timeout: promConnectTimeout, Control: promDialControl}
		promClientV = &http.Client{
			Transport:     newPromTransport(d.DialContext),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	})
	return promClientV
}

// newPromTransport is the Prometheus client's transport. It has no header
// timeout of its own: each request's context (PrometheusRequestTimeout)
// bounds the headers and the body, so that a Prometheus that does not
// answer in time is always a timeout (504), never a failure (502).
func newPromTransport(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Transport {
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConnsPerHost:    MaxPrometheusStreams,
		IdleConnTimeout:        30 * time.Second,
	}
}

// PrometheusMaxBody is the answer limit of a tunnel: what the server asks
// for, never more than MaxPrometheusBody.
func PrometheusMaxBody(asked int64) int64 {
	switch {
	case asked <= 0:
		return DefaultPrometheusBody
	case asked > MaxPrometheusBody:
		return MaxPrometheusBody
	}
	return asked
}

// ServePrometheusTunnel serves HTTP/2 with prior knowledge on one end of a
// tunnel until it closes. Exported for tests.
func ServePrometheusTunnel(ctx context.Context, c net.Conn, h http.Handler) {
	s := &http2.Server{
		MaxConcurrentStreams:         MaxPrometheusStreams,
		MaxReadFrameSize:             1 << 20,
		MaxUploadBufferPerStream:     MaxPrometheusForm * 2,
		MaxUploadBufferPerConnection: MaxPrometheusForm * 2 * MaxPrometheusStreams,
		IdleTimeout:                  10 * time.Minute,
	}
	s.ServeConn(c, &http2.ServeConnOpts{Context: ctx, Handler: h,
		BaseConfig: &http.Server{MaxHeaderBytes: 16 << 10, ReadHeaderTimeout: 30 * time.Second}})
}

func (a *Agent) acquirePrometheus() bool {
	if a.prometheusTunnels.Add(1) > MaxPrometheusTunnels {
		a.prometheusTunnels.Add(-1)
		return false
	}
	return true
}

// openPrometheus serves OpenPrometheus: only instances this agent itself
// discovered are read. The server never names an address.
func (a *Agent) openPrometheus(ctx context.Context, req *pb.OpenPrometheus) {
	if a.prom == nil {
		a.reject(req.TunnelId, "prometheus discovery unavailable")
		return
	}
	id := req.InstanceId
	if _, err := a.prom.resolve(id); err != nil {
		a.reject(req.TunnelId, err.Error())
		return
	}
	if !a.acquirePrometheus() {
		a.reject(req.TunnelId, "too many Prometheus tunnels")
		return
	}
	defer a.prometheusTunnels.Add(-1)
	if !a.acquireTunnel() {
		a.reject(req.TunnelId, "too many tunnels")
		return
	}
	defer a.tunnels.Add(-1)
	h := PrometheusHandler(func() (PromTarget, error) { return a.prom.resolve(id) }, promClient(), PrometheusMaxBody(req.MaxResponseBytes))
	srvSide, tunSide := net.Pipe()
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer srvSide.Close()
		ServePrometheusTunnel(sctx, srvSide, h)
	}()
	a.attach(ctx, req.TunnelId, tunSide, false)
}
