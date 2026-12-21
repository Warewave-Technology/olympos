//go:build dev

package displays_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/agent"
	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/dashboards"
	"github.com/Warewave-Technology/olympos/internal/displays"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/store"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type pipeConn struct{ net.Conn }

func (pipeConn) WireBytes() int64 { return 0 }

type tunnelDialer struct{ addr string }

func (d tunnelDialer) DialPrometheus(context.Context, uuid.UUID, string, int64) (gateway.Conn, error) {
	a, b := net.Pipe()
	h := agent.PrometheusHandler(func() (agent.PromTarget, error) { return agent.PromTarget{Addr: d.addr}, nil },
		&http.Client{Transport: &http.Transport{Proxy: nil}}, agent.DefaultPrometheusBody)
	go func() {
		defer a.Close()
		agent.ServePrometheusTunnel(context.Background(), a, h)
	}()
	return pipeConn{b}, nil
}

type noAgents struct{}

func (noAgents) Capabilities(uuid.UUID) (*pb.Capabilities, bool) { return nil, false }

type env struct {
	e         *apitest.Env
	api       *displays.API
	prod, dev uuid.UUID
}

func newEnv(t *testing.T) *env {
	t.Helper()
	prom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/query_range"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[[1766150000,"3"]]}]}}`))
		case strings.HasSuffix(r.URL.Path, "/alerts"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"alerts":[]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1766150000,"3"]}]}}`))
		}
	}))
	t.Cleanup(prom.Close)
	out := &env{}
	out.e = apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		reader := &promread.Reader{Dialer: tunnelDialer{addr: strings.TrimPrefix(prom.URL, "http://")}, Limits: promread.DefaultLimits(),
			Using: func(context.Context, uuid.UUID) (promread.Instance, string, error) {
				return promread.Instance{InstanceID: strings.Repeat("a", 32)}, "", nil
			}}
		set, err := dashboards.Builtin()
		if err != nil {
			t.Fatal(err)
		}
		svc := &promread.Service{DB: e.DB, Log: quiet()}
		dash := &dashboards.API{DB: e.DB, Log: quiet(), Set: set, Reader: reader, Instances: svc, Agents: noAgents{}}
		out.api = &displays.API{DB: e.DB, Log: quiet(), Set: set, Dash: dash, Issuer: authz.EntraIssuer(apitest.TenantID), ProxyHops: 1,
			InsecureCookies: true}
		return []server.Module{&promread.API{DB: e.DB, Log: quiet(), Instances: svc, Agents: noAgents{},
			More: []func(chi.Router){dash.Mount, out.api.Mount}}, out.api}
	}})
	for name, labels := range map[string]string{"prod-1": `{"env":"prod"}`, "dev-1": `{"env":"dev"}`} {
		var id uuid.UUID
		if err := out.e.DB.QueryRow(context.Background(), `INSERT INTO clusters (name, labels, status) VALUES ($1, $2, 'online') RETURNING id`,
			name, labels).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if name == "prod-1" {
			out.prod = id
		} else {
			out.dev = id
		}
	}
	return out
}

// screen is a browser on a wall: its own cookies, its own address.
type screen struct {
	t    *testing.T
	base string
	hc   *http.Client
	addr string
}

func (e *env) screen(t *testing.T, addr string) *screen {
	jar, _ := cookiejar.New(nil)
	return &screen{t: t, base: e.e.Srv.URL, hc: &http.Client{Jar: jar}, addr: addr}
}

func (s *screen) do(method, path string) (int, map[string]any) {
	s.t.Helper()
	req, _ := http.NewRequest(method, s.base+path, nil)
	req.Header.Set("X-Forwarded-For", s.addr)
	resp, err := s.hc.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	b, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func (s *screen) token() string {
	u, _ := url.Parse(s.base + "/display/")
	for _, c := range s.hc.Jar.Cookies(u) {
		if c.Name == server.DisplayCookie {
			return c.Value
		}
	}
	return ""
}

func (e *env) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.e.DB.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) events(t *testing.T, typ string) int {
	return e.count(t, `SELECT count(*) FROM outbox WHERE event_type = $1`, typ)
}

func (e *env) body(cluster uuid.UUID, scope string) map[string]any {
	return map[string]any{"name": "NOC wall", "rotation_seconds": 30, "scope": scope, "ip_allowlist": []string{},
		"playlist": []map[string]any{
			{"dashboard": "k8s-cluster", "cluster": cluster.String(), "range": "6h"},
			{"dashboard": "war-room", "range": "1h"},
		}}
}

// An operator creates a display within their grant; another operator does
// not see it; an admin sees all; a viewer may not.
func TestDisplaysAreTheOperatorsOwn(t *testing.T) {
	e := newEnv(t)
	olga := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
	otto := e.e.Login(e.e.Principal("otto", "Member", "operator@env=prod"))
	ada := e.e.Login(e.e.Principal("ada", "Member", "admin"))
	vera := e.e.Login(e.e.Principal("vera", "Member", "viewer"))

	if code := vera.Do("GET", "/api/v1/metrics/displays", nil, nil); code != 403 {
		t.Fatalf("viewer list: %d", code)
	}
	if code := vera.Do("POST", "/api/v1/metrics/displays", e.body(e.prod, "env=prod"), nil); code != 403 {
		t.Fatalf("viewer create: %d", code)
	}
	var errs struct {
		Fields map[string]string `json:"fields"`
	}
	if code := olga.Do("POST", "/api/v1/metrics/displays", e.body(e.prod, "all"), &errs); code != 422 || errs.Fields["scope"] == "" {
		t.Fatalf("scope beyond the grant: %d %v", code, errs)
	}
	errs.Fields = nil
	if code := olga.Do("POST", "/api/v1/metrics/displays", e.body(e.dev, "env=prod"), &errs); code != 422 || errs.Fields["playlist.0"] == "" {
		t.Fatalf("cluster outside the scope: %d %v", code, errs)
	}
	bad := e.body(e.prod, "env=prod")
	bad["playlist"] = []map[string]any{{"dashboard": "war-room", "cluster": e.prod.String(), "range": "1h"},
		{"dashboard": "nope", "range": "1h"}, {"dashboard": "k8s-cluster", "cluster": e.prod.String(), "range": "15m"}}
	errs.Fields = nil
	if code := olga.Do("POST", "/api/v1/metrics/displays", bad, &errs); code != 422 || len(errs.Fields) != 3 {
		t.Fatalf("bad playlist: %d %v", code, errs)
	}
	var d struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if code := olga.Do("POST", "/api/v1/metrics/displays", e.body(e.prod, "env=prod"), &d); code != 201 || d.Status != "not_paired" {
		t.Fatalf("create: %d %+v", code, d)
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if otto.Do("GET", "/api/v1/metrics/displays", nil, &list); len(list.Items) != 0 {
		t.Fatalf("another operator sees %v", list.Items)
	}
	if code := otto.Do("GET", "/api/v1/metrics/displays/"+d.ID, nil, nil); code != 404 {
		t.Fatalf("another operator get: %d", code)
	}
	if code := otto.Do("POST", "/api/v1/metrics/displays/"+d.ID+"/revoke", nil, nil); code != 404 {
		t.Fatalf("another operator revoke: %d", code)
	}
	if ada.Do("GET", "/api/v1/metrics/displays", nil, &list); len(list.Items) != 1 {
		t.Fatalf("admin sees %v", list.Items)
	}
	if n := e.count(t, `SELECT count(*) FROM activity_log WHERE action = 'display.created' AND object_id = $1`, d.ID); n != 1 {
		t.Fatalf("display.created rows: %d", n)
	}
	if code := olga.Do("DELETE", "/api/v1/metrics/displays/"+d.ID, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if n := e.count(t, `SELECT count(*) FROM activity_log WHERE action = 'display.deleted'`); n != 1 {
		t.Fatalf("display.deleted rows: %d", n)
	}
}

// paired creates and pairs a display for op, and returns it and its screen.
func (e *env) paired(t *testing.T, op *apitest.Client, scope string) (string, *screen) {
	t.Helper()
	var d struct {
		ID string `json:"id"`
	}
	if code := op.Do("POST", "/api/v1/metrics/displays", e.body(e.prod, scope), &d); code != 201 {
		t.Fatalf("create: %d", code)
	}
	s := e.screen(t, "10.1.2.3")
	code, got := s.do("POST", "/display/api/v1/pair")
	if code != 201 {
		t.Fatalf("pair: %d %v", code, got)
	}
	if code := op.Do("POST", "/api/v1/metrics/displays/"+d.ID+"/pair", map[string]any{"code": got["code"]}, nil); code != 200 {
		t.Fatalf("enter code: %d", code)
	}
	if code, got := s.do("GET", "/display/api/v1/pair"); code != 200 || got["state"] != "paired" {
		t.Fatalf("poll: %d %v", code, got)
	}
	return d.ID, s
}

// A code is shown, entered once, and the screen holding the claim cookie
// takes the token on its next poll, once. The token reads only its
// playlist's panels.
func TestPairingAndWhatADisplayReads(t *testing.T) {
	e := newEnv(t)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
	var d struct {
		ID string `json:"id"`
	}
	if code := op.Do("POST", "/api/v1/metrics/displays", e.body(e.prod, "env=prod"), &d); code != 201 {
		t.Fatalf("create: %d", code)
	}
	s := e.screen(t, "10.1.2.3")
	other := e.screen(t, "10.1.2.4")
	if code, _ := s.do("GET", "/display/api/v1/me"); code != 401 {
		t.Fatalf("me before pairing: %d", code)
	}
	code, got := s.do("POST", "/display/api/v1/pair")
	shown, _ := got["code"].(string)
	if code != 201 || len(shown) != 7 || shown[3] != '-' {
		t.Fatalf("pair: %d %v", code, got)
	}
	if code, got := s.do("GET", "/display/api/v1/pair"); code != 200 || got["state"] != "waiting" {
		t.Fatalf("poll waiting: %d %v", code, got)
	}
	if n := e.count(t, `SELECT count(*) FROM display_pairings WHERE code_hash = $1`, displays.Hash(strings.ReplaceAll(shown, "-", ""))); n != 1 {
		t.Fatal("the code is not kept hashed")
	}
	// A wrong code says only that no screen waits with it, and is logged.
	var errs struct {
		Fields map[string]string `json:"fields"`
	}
	if code := op.Do("POST", "/api/v1/metrics/displays/"+d.ID+"/pair", map[string]any{"code": "AAA-AAA"}, &errs); code != 422 || errs.Fields["code"] == "" {
		t.Fatalf("wrong code: %d %v", code, errs)
	}
	if n := e.count(t, `SELECT count(*) FROM activity_log WHERE action = 'display.pair_failed'`); n != 1 {
		t.Fatalf("pair_failed rows: %d", n)
	}
	// Typed in lower case without the dash.
	typed := strings.ToLower(strings.ReplaceAll(shown, "-", ""))
	if code := op.Do("POST", "/api/v1/metrics/displays/"+d.ID+"/pair", map[string]any{"code": typed}, nil); code != 200 {
		t.Fatalf("enter code: %d", code)
	}
	if code := op.Do("POST", "/api/v1/metrics/displays/"+d.ID+"/pair", map[string]any{"code": typed}, nil); code != 422 {
		t.Fatalf("the same code twice: %d", code)
	}
	if e.events(t, "display.paired") != 1 || e.count(t, `SELECT count(*) FROM activity_log WHERE action = 'display.paired'`) != 1 {
		t.Fatal("display.paired not sent or logged")
	}
	// Another screen without the claim cookie learns nothing.
	if code, _ := other.do("GET", "/display/api/v1/pair"); code != 404 {
		t.Fatalf("other screen poll: %d", code)
	}
	if code, got := s.do("GET", "/display/api/v1/pair"); code != 200 || got["state"] != "paired" || !strings.HasPrefix(s.token(), "olyd1_") {
		t.Fatalf("poll paired: %d %v %q", code, got, s.token())
	}
	if n := e.count(t, `SELECT count(*) FROM displays WHERE token_hash = $1`, displays.Hash(s.token())); n != 1 {
		t.Fatal("the token is not kept hashed")
	}
	// The claim is used: a second poll issues nothing.
	tok := s.token()
	if code, _ := s.do("GET", "/display/api/v1/pair"); code != 404 || s.token() != tok {
		t.Fatalf("second poll: %d", code)
	}

	code, me := s.do("GET", "/display/api/v1/me")
	if code != 200 || me["name"] != "NOC wall" || len(me["playlist"].([]any)) != 2 {
		t.Fatalf("me: %d %v", code, me)
	}
	if code, got := s.do("GET", "/display/api/v1/screens/0/panels/nodes"); code != 200 {
		t.Fatalf("panel: %d %v", code, got)
	}
	if code, got := s.do("GET", "/display/api/v1/screens/1/panels/"+firstPanel(t, "war-room")); code != 200 {
		t.Fatalf("war room panel: %d %v", code, got)
	}
	if code, _ := s.do("GET", "/display/api/v1/firing"); code != 200 {
		t.Fatalf("firing: %d", code)
	}
	// Nothing the playlist does not name: another item, another panel,
	// a cluster or a variable in the query.
	for _, p := range []string{"/display/api/v1/screens/2/panels/nodes", "/display/api/v1/screens/-1/panels/nodes",
		"/display/api/v1/screens/0/panels/nope", "/display/api/v1/screens/0/panels/nodes?cluster=" + e.dev.String(),
		"/display/api/v1/screens/0/panels/nodes?var-namespace=kube-system"} {
		if code, _ := s.do("GET", p); code != 403 {
			t.Errorf("%s: %d", p, code)
		}
	}
	// A cluster that leaves the scope is not read.
	if _, err := e.e.DB.Exec(context.Background(), `UPDATE clusters SET labels = '{"env":"staging"}' WHERE id = $1`, e.prod); err != nil {
		t.Fatal(err)
	}
	if code, _ := s.do("GET", "/display/api/v1/screens/0/panels/nodes"); code != 403 {
		t.Fatalf("panel after the cluster left the scope: %d", code)
	}
	var last struct {
		LastSeenIP *string `json:"last_seen_ip"`
		Status     string  `json:"status"`
	}
	if op.Do("GET", "/api/v1/metrics/displays/"+d.ID, nil, &last); last.LastSeenIP == nil || *last.LastSeenIP != "10.1.2.3" || last.Status != "online" {
		t.Fatalf("last seen: %+v", last)
	}
}

func firstPanel(t *testing.T, id string) string {
	set, _ := dashboards.Builtin()
	d, ok := set.Get(id)
	if !ok {
		t.Fatalf("no dashboard %s", id)
	}
	return d.Panels[0].ID
}

// A code lasts 10 minutes; codes per address and entries per operator are
// limited.
func TestPairingLimits(t *testing.T) {
	e := newEnv(t)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
	var d struct {
		ID string `json:"id"`
	}
	op.Do("POST", "/api/v1/metrics/displays", e.body(e.prod, "env=prod"), &d)
	s := e.screen(t, "10.9.9.9")
	_, got := s.do("POST", "/display/api/v1/pair")
	if _, err := e.e.DB.Exec(context.Background(), `UPDATE display_pairings SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if code := op.Do("POST", "/api/v1/metrics/displays/"+d.ID+"/pair", map[string]any{"code": got["code"]}, nil); code != 422 {
		t.Fatalf("expired code: %d", code)
	}
	if code, got := s.do("GET", "/display/api/v1/pair"); code != 410 || got["state"] != "expired" {
		t.Fatalf("poll expired: %d %v", code, got)
	}
	for i := 2; i <= displays.CodesPerAddressHour; i++ {
		if code, _ := s.do("POST", "/display/api/v1/pair"); code != 201 {
			t.Fatalf("code %d: %d", i, code)
		}
	}
	if code, _ := s.do("POST", "/display/api/v1/pair"); code != 429 {
		t.Fatalf("code over the limit: %d", code)
	}
	if code, _ := e.screen(t, "10.9.9.10").do("POST", "/display/api/v1/pair"); code != 201 {
		t.Fatalf("another address: %d", code)
	}
	// Entries: 5 a minute per operator (the 4 wrong ones above and below
	// count too).
	n := 1
	for ; n <= displays.EntriesPerMinute; n++ {
		if code := op.Do("POST", "/api/v1/metrics/displays/"+d.ID+"/pair", map[string]any{"code": "BBB-BBB"}, nil); code == 429 {
			break
		}
	}
	if code := op.Do("POST", "/api/v1/metrics/displays/"+d.ID+"/pair", map[string]any{"code": "BBB-BBB"}, nil); code != 429 {
		t.Fatalf("entries over the limit: %d after %d", code, n)
	}
}

// Revoke, expiry, the allowlist and an owner without operator refuse the
// next request; renewal is by hand.
func TestEveryRequestIsChecked(t *testing.T) {
	e := newEnv(t)
	olga := e.e.Principal("olga", "Member", "operator@env=prod")
	op := e.e.Login(olga)
	ada := e.e.Login(e.e.Principal("ada", "Member", "admin"))
	ctx := context.Background()

	id, s := e.paired(t, op, "env=prod")
	// The allowlist.
	body := e.body(e.prod, "env=prod")
	body["ip_allowlist"] = []string{"10.1.0.0/16", "192.0.2.7"}
	if code := op.Do("PUT", "/api/v1/metrics/displays/"+id, body, nil); code != 200 {
		t.Fatalf("update: %d", code)
	}
	if code, _ := s.do("GET", "/display/api/v1/me"); code != 200 {
		t.Fatalf("inside the allowlist: %d", code)
	}
	s.addr = "10.2.0.1"
	if code, _ := s.do("GET", "/display/api/v1/me"); code != 403 {
		t.Fatalf("outside the allowlist: %d", code)
	}
	s.addr = "192.0.2.7"
	if code, _ := s.do("GET", "/display/api/v1/me"); code != 200 {
		t.Fatalf("a single address: %d", code)
	}
	// Expiry, then renewal.
	if _, err := e.e.DB.Exec(ctx, `UPDATE displays SET token_expires_at = now() - interval '1 second' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if code, _ := s.do("GET", "/display/api/v1/me"); code != 401 {
		t.Fatalf("expired: %d", code)
	}
	if code := op.Do("POST", "/api/v1/metrics/displays/"+id+"/renew", nil, nil); code != 200 {
		t.Fatalf("renew: %d", code)
	}
	if code, _ := s.do("GET", "/display/api/v1/me"); code != 200 || e.events(t, "display.renewed") != 1 {
		t.Fatalf("renewed: %d", code)
	}
	// Revoke takes effect on the next request.
	if code := op.Do("POST", "/api/v1/metrics/displays/"+id+"/revoke", nil, nil); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := s.do("GET", "/display/api/v1/me"); code != 401 || e.events(t, "display.revoked") != 1 {
		t.Fatalf("after revoke: %d", code)
	}

	// An owner who lost operator suspends the display; only an admin
	// pairs it again, and becomes its owner.
	id2, s2 := e.paired(t, op, "env=prod")
	if _, err := e.e.DB.Exec(ctx, `DELETE FROM grants WHERE principal_id = $1`, olga.ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := s2.do("GET", "/display/api/v1/me"); code != 401 {
		t.Fatalf("owner without operator: %d", code)
	}
	if n := e.count(t, `SELECT count(*) FROM displays WHERE id = $1 AND revoked_reason = 'owner_access'`, id2); n != 1 {
		t.Fatal("not suspended")
	}
	if _, err := e.e.DB.Exec(ctx, `INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'operator', 'env=prod')`, olga.ID); err != nil {
		t.Fatal(err)
	}
	s3 := e.screen(t, "10.1.2.5")
	_, got := s3.do("POST", "/display/api/v1/pair")
	if code := op.Do("POST", "/api/v1/metrics/displays/"+id2+"/pair", map[string]any{"code": got["code"]}, nil); code != 403 {
		t.Fatalf("owner pairs a suspended display: %d", code)
	}
	if code := ada.Do("POST", "/api/v1/metrics/displays/"+id2+"/pair", map[string]any{"code": got["code"]}, nil); code != 200 {
		t.Fatalf("admin pairs: %d", code)
	}
	if code, got := s3.do("GET", "/display/api/v1/pair"); code != 200 || got["state"] != "paired" {
		t.Fatalf("poll: %d", code)
	}
	if code, _ := s3.do("GET", "/display/api/v1/me"); code != 200 {
		t.Fatalf("after the admin paired it: %d", code)
	}
	var v struct {
		OwnerName string `json:"owner_name"`
	}
	if ada.Do("GET", "/api/v1/metrics/displays/"+id2, nil, &v); v.OwnerName != "ada" {
		t.Fatalf("owner after an admin paired it: %+v", v)
	}
}

// display.offline once a display is not seen for 24 h, once per spell.
func TestOfflineOncePerSpell(t *testing.T) {
	e := newEnv(t)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
	id, s := e.paired(t, op, "env=prod")
	job := &displays.OfflineJob{DB: e.e.DB, Log: quiet()}
	ctx := context.Background()
	old := func() {
		if _, err := e.e.DB.Exec(ctx, `UPDATE displays SET last_seen_at = now() - interval '25 hours', paired_at = now() - interval '30 days'
			WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := job.Tick(ctx); err != nil || e.events(t, "display.offline") != 0 {
		t.Fatalf("a display just paired is not offline: %v", err)
	}
	old()
	for range 2 {
		if err := job.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.events(t, "display.offline"); n != 1 {
		t.Fatalf("offline events: %d", n)
	}
	if code, _ := s.do("GET", "/display/api/v1/me"); code != 200 {
		t.Fatalf("me: %d", code)
	}
	if n := e.count(t, `SELECT count(*) FROM displays WHERE id = $1 AND offline_since IS NULL`, id); n != 1 {
		t.Fatal("seen again: offline_since not cleared")
	}
	old()
	if err := job.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.events(t, "display.offline"); n != 2 {
		t.Fatalf("a second spell: %d events", n)
	}
}

// meCookie is the display cookie a /me answer sets, or nil.
func (s *screen) meCookie() *http.Cookie {
	s.t.Helper()
	req, _ := http.NewRequest("GET", s.base+"/display/api/v1/me", nil)
	req.Header.Set("X-Forwarded-For", s.addr)
	resp, err := s.hc.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		s.t.Fatalf("me: %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == server.DisplayCookie {
			return c
		}
	}
	return nil
}

// The cookie follows the token's expiry on the server: a renewed display
// keeps its screen past the 90 days its cookie was first set for.
func TestRenewalReachesTheScreensCookie(t *testing.T) {
	e := newEnv(t)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
	id, s := e.paired(t, op, "env=prod")
	tok := s.token()
	day := 24 * 60 * 60
	// 85 days after pairing: 5 days left.
	if _, err := e.e.DB.Exec(context.Background(), `UPDATE displays SET token_expires_at = now() + interval '5 days' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	c := s.meCookie()
	if c == nil || c.Value != tok || c.MaxAge > 5*day || c.MaxAge < 5*day-120 {
		t.Fatalf("cookie with 5 days left: %+v", c)
	}
	if code := op.Do("POST", "/api/v1/metrics/displays/"+id+"/renew", nil, nil); code != 200 {
		t.Fatalf("renew: %d", code)
	}
	c = s.meCookie()
	if c == nil || c.Value != tok || c.MaxAge > 90*day || c.MaxAge < 90*day-120 {
		t.Fatalf("cookie after renewal: %+v", c)
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != server.DisplayPath {
		t.Fatalf("cookie attributes: %+v", c)
	}
	if s.token() != tok {
		t.Fatal("the token changed")
	}
}

// A display is managed by its owner or an admin. Its creator, once an
// admin paired it again and owns it, neither sees nor manages it.
func TestTheCreatorWhoIsNoLongerTheOwner(t *testing.T) {
	e := newEnv(t)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
	ada := e.e.Login(e.e.Principal("ada", "Member", "admin"))
	id, _ := e.paired(t, op, "env=prod")
	s := e.screen(t, "10.1.2.6")
	_, got := s.do("POST", "/display/api/v1/pair")
	if code := ada.Do("POST", "/api/v1/metrics/displays/"+id+"/pair", map[string]any{"code": got["code"]}, nil); code != 200 {
		t.Fatalf("admin pairs: %d", code)
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if op.Do("GET", "/api/v1/metrics/displays", nil, &list); len(list.Items) != 0 {
		t.Fatalf("the creator still lists it: %v", list.Items)
	}
	for _, c := range []struct{ method, path string }{{"GET", ""}, {"PUT", ""}, {"POST", "/renew"}, {"POST", "/revoke"}, {"DELETE", ""}} {
		var body any
		if c.method == "PUT" {
			body = e.body(e.prod, "env=prod")
		}
		if code := op.Do(c.method, "/api/v1/metrics/displays/"+id+c.path, body, nil); code != 404 {
			t.Errorf("creator %s %s: %d", c.method, c.path, code)
		}
	}
	if code := ada.Do("GET", "/api/v1/metrics/displays/"+id, nil, nil); code != 200 {
		t.Fatalf("owner: %d", code)
	}
}

// One suspension is one display.revoked: a screen reads its panels in
// parallel, and each request found the owner without operator (v0.11.0-rc.1
// lab test: 4 events and 4 Slack posts).
func TestSuspensionIsSentOnce(t *testing.T) {
	e := newEnv(t)
	olga := e.e.Principal("olga", "Member", "operator@env=prod")
	op := e.e.Login(olga)
	id, s := e.paired(t, op, "env=prod")
	if _, err := e.e.DB.Exec(context.Background(), `DELETE FROM grants WHERE principal_id = $1`, olga.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, _ := s.do("GET", "/display/api/v1/me"); code != 401 {
				t.Errorf("owner without operator: %d", code)
			}
		}()
	}
	wg.Wait()
	if n := e.events(t, "display.revoked"); n != 1 {
		t.Fatalf("%d display.revoked events", n)
	}
	if n := e.count(t, `SELECT count(*) FROM activity_log WHERE action = 'display.revoked' AND object_id = $1`, id); n != 1 {
		t.Fatalf("%d display.revoked rows", n)
	}
	// Two requests that both read the display before either suspended it.
	id2, _ := e.paired(t, e.e.Login(e.e.Principal("otto", "Member", "operator@env=prod")), "env=prod")
	ctx := context.Background()
	d, err := displays.Get(ctx, e.e.DB, uuid.MustParse(id2))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := store.Tx(ctx, e.e.DB, func(tx pgx.Tx) error {
			return displays.Revoke(ctx, tx, d, nil, "Olympos", "owner_access")
		}); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.events(t, "display.revoked"); n != 2 {
		t.Fatalf("%d display.revoked events after two suspensions of one more display", n)
	}
}

// Every code a screen's address asked for counts for an hour, those of
// displays later revoked, paired again or deleted too (v0.11.0-rc.1 lab
// test: 8 codes from one address in 7 minutes).
func TestEveryCodeCountsForAnHour(t *testing.T) {
	e := newEnv(t)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
	asked := 0
	pairFrom := func(id string, s *screen) {
		t.Helper()
		code, got := s.do("POST", "/display/api/v1/pair")
		if code != 201 {
			t.Fatalf("code %d: %d", asked+1, code)
		}
		asked++
		if code := op.Do("POST", "/api/v1/metrics/displays/"+id+"/pair", map[string]any{"code": got["code"]}, nil); code != 200 {
			t.Fatalf("enter code: %d", code)
		}
		if code, got := s.do("GET", "/display/api/v1/pair"); code != 200 || got["state"] != "paired" {
			t.Fatalf("poll: %d %v", code, got)
		}
	}
	var d struct {
		ID string `json:"id"`
	}
	op.Do("POST", "/api/v1/metrics/displays", e.body(e.prod, "env=prod"), &d)
	const addr = "10.7.7.7"
	pairFrom(d.ID, e.screen(t, addr))
	pairFrom(d.ID, e.screen(t, addr)) // paired again
	if code := op.Do("POST", "/api/v1/metrics/displays/"+d.ID+"/revoke", nil, nil); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	pairFrom(d.ID, e.screen(t, addr))
	if code := op.Do("DELETE", "/api/v1/metrics/displays/"+d.ID, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	for asked < displays.CodesPerAddressHour {
		if code, _ := e.screen(t, addr).do("POST", "/display/api/v1/pair"); code != 201 {
			t.Fatalf("code %d: %d", asked+1, code)
		}
		asked++
	}
	if code, _ := e.screen(t, addr).do("POST", "/display/api/v1/pair"); code != 429 {
		t.Fatalf("code %d from one address: %d", asked+1, code)
	}
}

// The API refuses a dashboard item without the variables its dashboard
// needs, with the editor's sentence (v0.11.0-rc.1 lab test: 201, and its
// panels answered "variable namespace has no value").
func TestPlaylistItemNeedsItsVariables(t *testing.T) {
	e := newEnv(t)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
	body := e.body(e.prod, "env=prod")
	body["playlist"] = []map[string]any{{"dashboard": "k8s-pod", "cluster": e.prod.String(), "range": "6h"}}
	var got struct {
		Error  string
		Fields map[string]string
	}
	if code := op.Do("POST", "/api/v1/metrics/displays", body, &got); code != 422 || got.Fields["playlist.0"] != "Choose namespace and pod." {
		t.Fatalf("no variables: %d %+v", code, got)
	}
	body["playlist"] = []map[string]any{{"dashboard": "k8s-pod", "cluster": e.prod.String(), "range": "6h",
		"variables": map[string][]string{"namespace": {"orders"}}}}
	if code := op.Do("POST", "/api/v1/metrics/displays", body, &got); code != 422 || got.Fields["playlist.0"] != "Choose pod." {
		t.Fatalf("no pod: %d %+v", code, got)
	}
	body["playlist"] = []map[string]any{{"dashboard": "k8s-pod", "cluster": e.prod.String(), "range": "6h",
		"variables": map[string][]string{"namespace": {"orders"}, "pod": {"orders-pg-0"}}}}
	var d struct {
		ID string `json:"id"`
	}
	if code := op.Do("POST", "/api/v1/metrics/displays", body, &d); code != 201 {
		t.Fatalf("with its variables: %d", code)
	}
	// PUT too; a variable with All may stay unset.
	body["playlist"] = []map[string]any{{"dashboard": "k8s-pod", "cluster": e.prod.String(), "range": "6h"}}
	if code := op.Do("PUT", "/api/v1/metrics/displays/"+d.ID, body, &got); code != 422 || got.Fields["playlist.0"] != "Choose namespace and pod." {
		t.Fatalf("PUT without variables: %d %+v", code, got)
	}
	body["playlist"] = []map[string]any{{"dashboard": "k8s-cluster", "cluster": e.prod.String(), "range": "6h"}}
	if code := op.Do("PUT", "/api/v1/metrics/displays/"+d.ID, body, nil); code != 200 {
		t.Fatalf("a dashboard whose variables offer All: %d", code)
	}
}
