//go:build dev

package dashboards_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/dashboards"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type onlineAgents struct{}

func (onlineAgents) Capabilities(uuid.UUID) (*pb.Capabilities, bool) {
	return &pb.Capabilities{Prometheus: true}, true
}

type apiEnv struct {
	e         *apitest.Env
	prod, dev uuid.UUID
	hits      atomic.Int32
	answer    func(w http.ResponseWriter, r *http.Request)
}

func newAPIEnv(t *testing.T) *apiEnv {
	t.Helper()
	env := &apiEnv{}
	prom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if env.answer != nil {
			env.answer(w, r)
			return
		}
		_ = r.ParseForm()
		switch {
		case strings.HasSuffix(r.URL.Path, "/alerts"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"alerts":[
				{"labels":{"alertname":"KubePodCrashLooping","severity":"warning","namespace":"payments","pod":"refund-worker-1","container":"worker","uid":"x"},"annotations":{"summary":"Pod is crash looping."},"state":"firing","activeAt":"2026-12-19T13:00:00Z"},
				{"labels":{"alertname":"Watchdog","severity":"none"},"state":"firing"},
				{"labels":{"alertname":"TargetDown","severity":"warning","job":"kube-proxy"},"state":"pending"}]}}`))
		case strings.HasSuffix(r.URL.Path, "/status/buildinfo"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"version":"3.17.0","revision":"x","branch":"HEAD"}}`))
		case strings.HasSuffix(r.URL.Path, "/status/runtimeinfo"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"storageRetention":"15d","goroutineCount":40}}`))
		case strings.HasSuffix(r.URL.Path, "/values"):
			_, _ = w.Write([]byte(`{"status":"success","data":["payments","search"]}`))
		case strings.HasSuffix(r.URL.Path, "/query_range"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"namespace":"payments"},"values":[[1766150000,"1.5"]]}]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1766150000,"3"]}]}}`))
		}
	}))
	t.Cleanup(prom.Close)
	set, err := dashboards.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	env.e = apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		svc := &promread.Service{DB: e.DB, Log: quiet()}
		reader := &promread.Reader{Dialer: tunnelDialer{addr: strings.TrimPrefix(prom.URL, "http://")}, Limits: promread.DefaultLimits(),
			Using: func(_ context.Context, c uuid.UUID) (promread.Instance, string, error) {
				if c == env.dev {
					return promread.Instance{}, promread.ProblemNoInstance, promread.ErrNoPrometheus
				}
				return promread.Instance{InstanceID: strings.Repeat("a", 32)}, "", nil
			}}
		dash := &dashboards.API{DB: e.DB, Log: quiet(), Set: set, Reader: reader, Instances: svc, Agents: onlineAgents{}}
		return []server.Module{&promread.API{DB: e.DB, Log: quiet(), Instances: svc, Agents: onlineAgents{}, Reader: reader,
			More: []func(chi.Router){dash.Mount}}}
	}})
	ctx := context.Background()
	for name, labels := range map[string]string{"prod-1": `{"env":"prod"}`, "dev-1": `{"env":"dev"}`} {
		var id uuid.UUID
		if err := env.e.DB.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ($1, $2, 'online') RETURNING id`, name, labels).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if name == "prod-1" {
			env.prod = id
		} else {
			env.dev = id
		}
	}
	svc := &promread.Service{DB: env.e.DB, Log: quiet()}
	if err := svc.Ingest(ctx, env.prod, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{{
		InstanceId: targetid.PrometheusID(env.prod.String(), "operator", "monitoring", "k8s"), Kind: "operator", Namespace: "monitoring", Name: "k8s", Service: "prometheus-operated", Port: 9090, ReadyEndpoints: 1,
	}}}); err != nil {
		t.Fatal(err)
	}
	return env
}

// Read is viewer and up in scope: a cluster outside it is 404, and its
// data never reaches the caller, from the cache either.
func TestPanelScope(t *testing.T) {
	env := newAPIEnv(t)
	viewer := env.e.Login(env.e.Principal("vera", "Member", "viewer@env=prod"))
	outside := env.e.Login(env.e.Principal("otto", "Member", "viewer@env=dev"))
	nobody := env.e.Login(env.e.Principal("nora", "Member"))
	path := "/api/v1/metrics/dashboards/k8s-cluster/panels/nodes?cluster=" + env.prod.String()
	var data dashboards.PanelData
	if code := viewer.Do("GET", path, nil, &data); code != 200 || data.Status != "ok" || len(data.Series) == 0 || data.Queries[0] != "count(kube_node_info)" {
		t.Fatalf("viewer: %d %+v", code, data)
	}
	hits := env.hits.Load()
	// The answer is cached now; someone outside the scope still gets 404.
	if code := outside.Do("GET", path, nil, nil); code != 404 {
		t.Fatalf("outside the scope: %d", code)
	}
	if code := nobody.Do("GET", path, nil, nil); code != 403 && code != 401 {
		t.Fatalf("no grant: %d", code)
	}
	if env.hits.Load() != hits {
		t.Fatal("a refused request reached Prometheus")
	}
	// Unknown dashboard, panel, cluster; a bad cluster ID.
	for _, p := range []string{
		"/api/v1/metrics/dashboards/nope/panels/nodes?cluster=" + env.prod.String(),
		"/api/v1/metrics/dashboards/k8s-cluster/panels/nope?cluster=" + env.prod.String(),
		"/api/v1/metrics/dashboards/k8s-cluster/panels/nodes?cluster=" + uuid.NewString(),
	} {
		if code := viewer.Do("GET", p, nil, nil); code != 404 {
			t.Fatalf("%s: %d", p, code)
		}
	}
	if code := viewer.Do("GET", "/api/v1/metrics/dashboards/k8s-cluster/panels/nodes?cluster=x", nil, nil); code != 422 {
		t.Fatalf("bad cluster: %d", code)
	}
}

// Variables: only declared names, checked values; viewers never send
// PromQL, and what they send is escaped into the query.
func TestPanelVariables(t *testing.T) {
	env := newAPIEnv(t)
	viewer := env.e.Login(env.e.Principal("vera", "Member", "viewer@env=prod"))
	base := "/api/v1/metrics/dashboards/k8s-pod/panels/cpu?cluster=" + env.prod.String()
	var data dashboards.PanelData
	if code := viewer.Do("GET", base+"&var-namespace="+url.QueryEscape(`pay"}or up{a="`)+"&var-pod=p1", nil, &data); code != 200 {
		t.Fatalf("an odd value: %d", code)
	}
	if !strings.Contains(data.Queries[0], `namespace="pay\"}or up{a=\""`) {
		t.Fatalf("not escaped: %s", data.Queries[0])
	}
	for _, q := range []string{"&var-namespace=a", "&var-other=x&var-namespace=a&var-pod=p", "&var-namespace=a&var-namespace=b&var-pod=p",
		"&var-namespace=$__all&var-pod=p", "&query=up&var-namespace=a"} {
		if code := viewer.Do("GET", base+q, nil, nil); code != 422 && code != 400 {
			t.Fatalf("%s: %d", q, code)
		}
	}
	var vals struct{ Values []string }
	if code := viewer.Do("GET", "/api/v1/metrics/dashboards/k8s-pod/variables/namespace?cluster="+env.prod.String(), nil, &vals); code != 200 ||
		len(vals.Values) != 2 {
		t.Fatalf("values: %d %+v", code, vals)
	}
	// The range: over 7 days is refused with its reason.
	var ref struct {
		Error   string
		Refused promread.Refusal
	}
	if code := viewer.Do("GET", base+"&var-namespace=a&var-pod=p&from=now-8d", nil, &ref); code != 422 || ref.Refused.Limit != "range" {
		t.Fatalf("8 days: %d %+v", code, ref)
	}
}

// A cluster without a usable Prometheus is 503 without Retry-After (a
// state, not a moment); a busy one has it.
func TestPanelUnavailable(t *testing.T) {
	env := newAPIEnv(t)
	op := env.e.Login(env.e.Principal("olga", "Member", "operator"))
	code, body := op.Raw("GET", "/api/v1/metrics/dashboards/k8s-cluster/panels/nodes?cluster="+env.dev.String(), nil)
	if code != 503 || !strings.Contains(body, "No Prometheus was found") {
		t.Fatalf("no Prometheus: %d %s", code, body)
	}
	env.answer = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"status":"error","errorType":"bad_data","error":"parse error"}`))
	}
	if code, _ := op.Raw("GET", "/api/v1/metrics/dashboards/k8s-cluster/panels/pods?cluster="+env.prod.String(), nil); code != 400 {
		t.Fatalf("Prometheus's error: %d", code)
	}
}

// Metrics home: the dashboards, the clusters in scope with their health,
// the firing alerts but Watchdog and pending ones.
func TestOverviewAndAlerts(t *testing.T) {
	env := newAPIEnv(t)
	viewer := env.e.Login(env.e.Principal("vera", "Member", "viewer@env=prod"))
	var ov struct {
		Dashboards []dashboards.HomeDashboard
		Clusters   []dashboards.HomeCluster
	}
	if code := viewer.Do("GET", "/api/v1/metrics/overview", nil, &ov); code != 200 || len(ov.Dashboards) < 8 || len(ov.Clusters) != 1 ||
		ov.Clusters[0].ClusterName != "prod-1" || ov.Clusters[0].Health != "ok" || *ov.Clusters[0].AlertsFiring != 1 {
		t.Fatalf("overview: %d %+v", code, ov)
	}
	// The version and retention come from Prometheus itself, for an
	// instance found by annotation too, never from an image tag
	// (v0.11.0-rc.1 lab test).
	if in := ov.Clusters[0].Instance; in == nil || in.Version != "v3.17.0" || in.Retention != "15d" {
		t.Fatalf("instance: %+v", in)
	}
	var one struct {
		Items []promread.ClusterInstances `json:"items"`
	}
	if code := viewer.Do("GET", "/api/v1/metrics/instances?cluster="+env.prod.String(), nil, &one); code != 200 || len(one.Items) != 1 ||
		one.Items[0].Instances[0].Version != "v3.17.0" || one.Items[0].Instances[0].Retention != "15d" {
		t.Fatalf("Settings' instance: %d %+v", code, one)
	}
	var al struct {
		Items       []dashboards.Alert
		Unavailable []dashboards.Unavailable
	}
	if code := viewer.Do("GET", "/api/v1/metrics/alerts", nil, &al); code != 200 || len(al.Items) != 1 || al.Items[0].Name != "KubePodCrashLooping" ||
		al.Items[0].Labels["pod"] != "refund-worker-1" || al.Items[0].Labels["uid"] != "" {
		t.Fatalf("alerts: %d %+v", code, al)
	}
	admin := env.e.Login(env.e.Principal("ada", "Member", "admin"))
	if code := admin.Do("GET", "/api/v1/metrics/overview", nil, &ov); code != 200 || len(ov.Clusters) != 2 {
		t.Fatalf("admin overview: %d %+v", code, ov.Clusters)
	}
	for _, c := range ov.Clusters {
		if c.ClusterName == "dev-1" && c.Health != "no_prometheus" {
			t.Fatalf("dev-1: %+v", c)
		}
	}
	_ = time.Second
}

// The war room's panels fan out to the caller's clusters only; Firing now
// merges Prometheus's alerts with Olympos's, in the caller's scope.
func TestWarRoomAPI(t *testing.T) {
	env := newAPIEnv(t)
	viewer := env.e.Login(env.e.Principal("vera", "Member", "viewer@env=prod"))
	admin := env.e.Login(env.e.Principal("ada", "Member", "admin"))
	var fan dashboards.FanPanelData
	if code := viewer.Do("GET", "/api/v1/metrics/dashboards/war-room/panels/cpu", nil, &fan); code != 200 || len(fan.Clusters) != 1 ||
		fan.Clusters[0].ClusterName != "prod-1" || fan.Clusters[0].Status != "ok" || fan.Series[0].Labels[dashboards.ClusterLabel] != "prod-1" {
		t.Fatalf("viewer: %d %+v", code, fan)
	}
	if code := admin.Do("GET", "/api/v1/metrics/dashboards/war-room/panels/cpu", nil, &fan); code != 200 || len(fan.Clusters) != 2 {
		t.Fatalf("admin: %d %+v", code, fan.Clusters)
	}
	for _, c := range fan.Clusters {
		if c.ClusterName == "dev-1" && c.Status != "no_prometheus" {
			t.Fatalf("dev-1: %+v", c)
		}
	}
	var f struct {
		Items []struct {
			Source, Name, Severity string
			Olympos                bool
			ClusterName            *string `json:"cluster_name"`
		}
	}
	if code := viewer.Do("GET", "/api/v1/metrics/firing", nil, &f); code != 200 || len(f.Items) != 1 || f.Items[0].Name != "KubePodCrashLooping" ||
		f.Items[0].Source != "prometheus" || f.Items[0].Olympos || *f.Items[0].ClusterName != "prod-1" {
		t.Fatalf("firing: %d %+v", code, f)
	}
}

// Firing now gives each cluster the panels' 10 s, and names a cluster that
// did not answer in time late (v0.11.0-rc.1 lab test: 35 s, "could not
// reach").
func TestFiringNowNamesAnOfflineAgent(t *testing.T) {
	a := &dashboards.API{}
	of := func(problem string) promread.ClusterInstances {
		return promread.ClusterInstances{ClusterName: problem, Problem: &problem}
	}
	id := "operator/monitoring/prometheus"
	used := func(problem string) promread.ClusterInstances {
		ci := of(problem)
		ci.InUse = &id
		return ci
	}
	gone := promread.ProblemChosenGone
	alerts, unread := a.FiringIn(context.Background(), []promread.ClusterInstances{
		used(promread.ProblemAgentOffline), of(promread.ProblemNoInstance), of(promread.ProblemNoneChosen),
		used(promread.ProblemNoReadyEndpoint), {ClusterName: gone, Problem: &gone, Gone: true}}, "user:x")
	if len(alerts) != 0 || len(unread) != 3 {
		t.Fatalf("%+v %+v", alerts, unread)
	}
	// A Prometheus that was read and cannot be now may hide alerts, too
	// (v0.11.0-rc.4 lab test).
	for i, want := range []string{promread.ProblemAgentOffline, promread.ProblemNoReadyEndpoint, promread.ProblemChosenGone} {
		if u := unread[i]; u.ClusterName != want || u.Late || u.Reason != promread.UnavailableText(want) {
			t.Fatalf("%s: %+v", want, u)
		}
	}
	// So may one whose instance is in use, whatever keeps it from being
	// read; without one in use, nothing says that there are alerts.
	_, unread = a.FiringIn(context.Background(), []promread.ClusterInstances{of(promread.ProblemAgentTooOld),
		used(promread.ProblemAgentTooOld)}, "user:x")
	if len(unread) != 1 || unread[0].Reason != promread.UnavailableText(promread.ProblemAgentTooOld) {
		t.Fatalf("an old agent: %+v", unread)
	}
}

func TestFiringNowIsLateNotUnreachable(t *testing.T) {
	old := dashboards.FanTimeout
	dashboards.FanTimeout = 300 * time.Millisecond
	t.Cleanup(func() { dashboards.FanTimeout = old })
	env := newAPIEnv(t)
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	env.answer = func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}
	viewer := env.e.Login(env.e.Principal("vera", "Member", "viewer@env=prod"))
	var f struct {
		Items       []map[string]any
		Unavailable []dashboards.Unavailable
	}
	start := time.Now()
	if code := viewer.Do("GET", "/api/v1/metrics/firing", nil, &f); code != 200 {
		t.Fatalf("firing: %d", code)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Firing now took %v", d)
	}
	if len(f.Unavailable) != 1 || !f.Unavailable[0].Late || f.Unavailable[0].Reason != "Prometheus did not answer within 10 s." {
		t.Fatalf("unavailable: %+v", f.Unavailable)
	}
}
