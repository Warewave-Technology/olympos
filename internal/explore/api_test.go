//go:build dev

package explore_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/agent"
	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/explore"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/server"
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

type env struct {
	e    *apitest.Env
	api  *explore.API
	prod uuid.UUID
	dev  uuid.UUID
}

func newEnv(t *testing.T, perm authz.Permission, perMinute int, limits ...promread.Limits) *env {
	t.Helper()
	prom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		q := r.Form.Get("query")
		switch {
		case strings.Count(q, "{") > strings.Count(q, "}"):
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"status":"error","errorType":"bad_data","error":"1:5: parse error: unexpected end of input"}`))
		case strings.HasSuffix(r.URL.Path, "/values"):
			_, _ = w.Write([]byte(`{"status":"success","data":["up","kube_pod_info"]}`))
		case strings.HasSuffix(r.URL.Path, "/labels"):
			_, _ = w.Write([]byte(`{"status":"success","data":["job","namespace"]}`))
		case strings.HasSuffix(r.URL.Path, "/series"):
			_, _ = w.Write([]byte(`{"status":"success","data":[{"__name__":"up","job":"a"}]}`))
		case strings.HasSuffix(r.URL.Path, "/query_range"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"job":"a"},"values":[[1766150000,"1"],[1766150060,"3"],[1766150120,"NaN"]]}]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"job":"a"},"value":[1766150000,"2"]}]}}`))
		}
	}))
	t.Cleanup(prom.Close)
	out := &env{}
	out.e = apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		lim := promread.DefaultLimits()
		if len(limits) > 0 {
			lim = limits[0]
		}
		reader := &promread.Reader{Dialer: tunnelDialer{addr: strings.TrimPrefix(prom.URL, "http://")}, Limits: lim,
			Using: func(context.Context, uuid.UUID) (promread.Instance, string, error) {
				return promread.Instance{InstanceID: strings.Repeat("a", 32)}, "", nil
			}}
		exp := &explore.API{DB: e.DB, Log: quiet(), Reader: reader, Perm: perm, PerMinute: perMinute, Limits: lim}
		out.api = exp
		svc := &promread.Service{DB: e.DB, Log: quiet()}
		return []server.Module{&promread.API{DB: e.DB, Log: quiet(), Instances: svc, Agents: noAgents{}, More: []func(chi.Router){exp.Mount}}}
	}})
	for name, labels := range map[string]string{"prod-1": `{"env":"prod"}`, "dev-1": `{"env":"dev"}`} {
		var id uuid.UUID
		if err := out.e.DB.QueryRow(context.Background(), `INSERT INTO clusters (name, labels, status) VALUES ($1, $2, 'online') RETURNING id`, name, labels).Scan(&id); err != nil {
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

type noAgents struct{}

func (noAgents) Capabilities(uuid.UUID) (*pb.Capabilities, bool) { return nil, false }

func (e *env) count(t *testing.T) int {
	var n int
	if err := e.e.DB.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE action = $1`, explore.Action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// operator and up by default, on the cluster; below it 403, outside the
// scope 404; every run is in the activity log, refused ones included.
func TestExploreRoleAndLog(t *testing.T) {
	e := newEnv(t, authz.PermOperate, 30)
	viewer := e.e.Login(e.e.Principal("vera", "Member", "viewer@env=prod"))
	op := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
	body := func(cluster uuid.UUID, q string) map[string]any {
		return map[string]any{"cluster": cluster.String(), "query": q, "from": "now-1h"}
	}
	if code := viewer.Do("POST", "/api/v1/metrics/explore/query", body(e.prod, "up"), nil); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
	if code := op.Do("POST", "/api/v1/metrics/explore/query", body(e.dev, "up"), nil); code != 404 {
		t.Fatalf("outside the scope: %d", code)
	}
	var res explore.Result
	if code := op.Do("POST", "/api/v1/metrics/explore/query", body(e.prod, "up"), &res); code != 200 || len(res.Series) != 1 ||
		res.Points != 3 || *res.Stats[0].Max != 3 || *res.Stats[0].Last != 3 || *res.Stats[0].Mean != 2 {
		t.Fatalf("query: %d %+v", code, res)
	}
	if code := op.Do("POST", "/api/v1/metrics/explore/query", map[string]any{"cluster": e.prod.String(), "query": "up", "instant": true}, &res); code != 200 ||
		res.ResultType != "vector" {
		t.Fatalf("instant: %d %+v", code, res)
	}
	// Refused (over 7 days, a step under the points cap) and Prometheus's error: answered, and logged.
	if code := op.Do("POST", "/api/v1/metrics/explore/query", map[string]any{"cluster": e.prod.String(), "query": "up", "from": "now-8d"}, nil); code != 422 {
		t.Fatalf("8 days: %d", code)
	}
	if code := op.Do("POST", "/api/v1/metrics/explore/query", map[string]any{"cluster": e.prod.String(), "query": "up", "from": "now-7d", "step_seconds": 15}, nil); code != 422 {
		t.Fatalf("too many points: %d", code)
	}
	if code := op.Do("POST", "/api/v1/metrics/explore/query", body(e.prod, "up{"), nil); code != 400 {
		t.Fatalf("parse error: %d", code)
	}
	if n := e.count(t); n != 5 {
		t.Fatalf("%d activity rows, want 5 (the denied ones write none)", n)
	}
	var details string
	_ = e.e.DB.QueryRow(context.Background(), `SELECT details::text FROM activity_log WHERE action = $1 AND details->>'result' = 'refused' LIMIT 1`, explore.Action).Scan(&details)
	if !strings.Contains(details, `"limit": "range"`) && !strings.Contains(details, `"limit": "points"`) {
		t.Fatalf("refusal details: %s", details)
	}
	// History: the caller's own distinct queries, newest first.
	var h struct{ Items []explore.HistoryItem }
	if code := op.Do("GET", "/api/v1/metrics/explore/history", nil, &h); code != 200 || len(h.Items) != 2 || h.Items[0].Query != "up{" {
		t.Fatalf("history: %d %+v", code, h)
	}
	if code := viewer.Do("GET", "/api/v1/metrics/explore/history", nil, nil); code != 403 {
		t.Fatalf("viewer history: %d", code)
	}
	// The metric browser.
	var vals struct{ Values []string }
	if code := op.Do("GET", "/api/v1/metrics/explore/label-values?name=__name__&cluster="+e.prod.String(), nil, &vals); code != 200 || len(vals.Values) != 2 {
		t.Fatalf("names: %d %+v", code, vals)
	}
	if code := op.Do("GET", "/api/v1/metrics/explore/labels?cluster="+e.prod.String(), nil, &vals); code != 200 || vals.Values[0] != "job" {
		t.Fatalf("labels: %d %+v", code, vals)
	}
	var series struct{ Items []map[string]string }
	if code := op.Do("GET", "/api/v1/metrics/explore/series?match=up&cluster="+e.prod.String(), nil, &series); code != 200 || len(series.Items) != 1 {
		t.Fatalf("series: %d %+v", code, series)
	}
	if code := viewer.Do("GET", "/api/v1/metrics/explore/labels?cluster="+e.prod.String(), nil, nil); code != 403 {
		t.Fatalf("viewer labels: %d", code)
	}
}

// At most N queries a minute per person: the next is 429 with Retry-After,
// counted and not logged; another person still runs theirs.
func TestExploreRate(t *testing.T) {
	e := newEnv(t, authz.PermOperate, 3)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator"))
	other := e.e.Login(e.e.Principal("otto", "Member", "operator"))
	q := map[string]any{"cluster": e.prod.String(), "query": "up", "instant": true}
	for i := 0; i < 3; i++ {
		if code := op.Do("POST", "/api/v1/metrics/explore/query", q, nil); code != 200 {
			t.Fatalf("query %d: %d", i, code)
		}
	}
	code, _ := op.Raw("POST", "/api/v1/metrics/explore/query", q)
	if code != 429 {
		t.Fatalf("the fourth: %d", code)
	}
	if n := e.count(t); n != 3 {
		t.Fatalf("%d activity rows, want 3", n)
	}
	if code := other.Do("POST", "/api/v1/metrics/explore/query", q, nil); code != 200 {
		t.Fatalf("another person: %d", code)
	}
}

// metrics.exploreRole viewer and admin.
func TestExploreRoleSetting(t *testing.T) {
	if explore.PermOf("viewer") != authz.PermRead || explore.PermOf("admin") != authz.PermAdmin || explore.PermOf("operator") != authz.PermOperate {
		t.Fatal("PermOf")
	}
	e := newEnv(t, authz.PermAdmin, 30)
	op := e.e.Login(e.e.Principal("olga", "Member", "operator"))
	if code := op.Do("POST", "/api/v1/metrics/explore/query", map[string]any{"cluster": e.prod.String(), "query": "up"}, nil); code != 403 {
		t.Fatalf("operator under exploreRole admin: %d", code)
	}
	e2 := newEnv(t, authz.PermRead, 30)
	viewer := e2.e.Login(e2.e.Principal("vera", "Member", "viewer"))
	if code := viewer.Do("POST", "/api/v1/metrics/explore/query", map[string]any{"cluster": e2.prod.String(), "query": "up"}, nil); code != 200 {
		t.Fatalf("viewer under exploreRole viewer: %d", code)
	}
}

// Explore's footnote shows the limits metrics.* configures, read with the
// history.
func TestExploreLimitsAreTheConfigured(t *testing.T) {
	lim := promread.DefaultLimits()
	lim.MaxRange, lim.ExploreMaxPoints, lim.ExploreMaxSeries, lim.MaxResponseBytes, lim.ExploreMaxSamples = 48*time.Hour, 5000, 300, 8<<20, 10_000_000
	// The answer size and the queries a minute too (v0.11.0-rc.1 lab test,
	// docs correction 6).
	for _, c := range []struct {
		lim       []promread.Limits
		perMinute int
		want      explore.Limits
	}{
		{nil, 30, explore.Limits{MaxRangeSeconds: 7 * 24 * 3600, MaxPoints: 11000, MaxSeries: 2000, MaxSamples: 2_000_000, TimeoutSeconds: 30,
			MaxResponseBytes: 16 << 20, QueriesPerMinute: 30}},
		{[]promread.Limits{lim}, 12, explore.Limits{MaxRangeSeconds: 48 * 3600, MaxPoints: 5000, MaxSeries: 300, MaxSamples: 10_000_000, TimeoutSeconds: 30,
			MaxResponseBytes: 8 << 20, QueriesPerMinute: 12}},
	} {
		e := newEnv(t, authz.PermOperate, c.perMinute, c.lim...)
		op := e.e.Login(e.e.Principal("olga", "Member", "operator@env=prod"))
		var h struct{ Limits explore.Limits }
		if code := op.Do("GET", "/api/v1/metrics/explore/history", nil, &h); code != 200 || h.Limits != c.want {
			t.Fatalf("limits: %d %+v, want %+v", code, h.Limits, c.want)
		}
	}
}
