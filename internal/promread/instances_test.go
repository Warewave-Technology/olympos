//go:build dev

package promread_test

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeAgents says every agent is online; prometheus says whether it
// serves the tunnel.
type fakeAgents struct{ prometheus bool }

func (f fakeAgents) Capabilities(uuid.UUID) (*pb.Capabilities, bool) {
	return &pb.Capabilities{Prometheus: f.prometheus}, true
}

func inst(cluster uuid.UUID, kind, ns, name string, kps bool) *pb.PrometheusInstance {
	return &pb.PrometheusInstance{InstanceId: targetid.PrometheusID(cluster.String(), kind, ns, name), Kind: kind, Namespace: ns,
		Name: name, Service: "prometheus-operated", Port: 9090, Version: "v3.5.0", Retention: "15d", KubePrometheusStack: kps,
		ReadyEndpoints: 1}
}

func TestChoose(t *testing.T) {
	op := func(name string, kps bool) promread.Instance {
		return promread.Instance{InstanceID: name, Kind: promread.KindOperator, Name: name, KubePrometheusStack: kps}
	}
	ann := promread.Instance{InstanceID: "ann", Kind: promread.KindAnnotation, Name: "ann"}
	for _, c := range []struct {
		name    string
		insts   []promread.Instance
		set     promread.Setting
		want    string
		choice  promread.Choice
		problem string
	}{
		{"none found", nil, promread.Setting{}, "", promread.ChoiceAutomatic, promread.ProblemNoInstance},
		{"the only operator one", []promread.Instance{op("a", false), ann}, promread.Setting{}, "a", promread.ChoiceAutomatic, ""},
		{"kube-prometheus-stack's of several", []promread.Instance{op("a", false), op("b", true)}, promread.Setting{}, "b", promread.ChoiceAutomatic, ""},
		{"several, none the stack's", []promread.Instance{op("a", false), op("b", false)}, promread.Setting{}, "", promread.ChoiceAutomatic, promread.ProblemSeveral},
		{"two of the stack", []promread.Instance{op("a", true), op("b", true)}, promread.Setting{}, "", promread.ChoiceAutomatic, promread.ProblemSeveral},
		{"annotation only: never automatic", []promread.Instance{ann}, promread.Setting{}, "", promread.ChoiceAutomatic, promread.ProblemAnnotationOnly},
		{"admin chose the annotated one", []promread.Instance{op("a", true), ann}, promread.Setting{Set: true, InstanceID: "ann"}, "ann", promread.ChoiceAdmin, ""},
		{"admin chose none", []promread.Instance{op("a", true)}, promread.Setting{Set: true}, "", promread.ChoiceNone, ""},
		{"admin's choice is gone", []promread.Instance{op("a", true)}, promread.Setting{Set: true, InstanceID: "x"}, "", promread.ChoiceAdmin, promread.ProblemChosenGone},
	} {
		got, choice, problem := promread.Choose(c.insts, c.set)
		name := ""
		if got != nil {
			name = got.InstanceID
		}
		if name != c.want || choice != c.choice || problem != c.problem {
			t.Errorf("%s: %q %s %q", c.name, name, choice, problem)
		}
	}
}

func newEnv(t *testing.T, supports bool) (*apitest.Env, *promread.Service, uuid.UUID) {
	t.Helper()
	svc := &promread.Service{Log: quiet()}
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		svc.DB = e.DB
		return []server.Module{&promread.API{DB: e.DB, Log: quiet(), Instances: svc, Agents: fakeAgents{prometheus: supports}}}
	}})
	var cluster uuid.UUID
	if err := e.DB.QueryRow(context.Background(), `INSERT INTO clusters (name, labels, status) VALUES ('prod-1', '{"env":"prod"}', 'online') RETURNING id`).
		Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	return e, svc, cluster
}

// The server keeps only instances whose ID it computes itself, each
// report replacing the last.
func TestIngest(t *testing.T) {
	e, svc, cluster := newEnv(t, true)
	ctx := context.Background()
	good := inst(cluster, "operator", "monitoring", "k8s", true)
	other := inst(uuid.New(), "operator", "monitoring", "k8s", true) // another cluster's ID
	spoof := inst(cluster, "operator", "monitoring", "k8s", true)
	spoof.Kind = "annotation" // the ID of another kind
	bad := inst(cluster, "operator", "Bad_NS", "x", false)
	prefix := inst(cluster, "operator", "tenants", "p", false)
	prefix.RoutePrefix = "/../admin"
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{good, other, spoof, bad, prefix, nil}}); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = e.DB.QueryRow(ctx, `SELECT count(*) FROM prometheus_instances`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d instances kept", n)
	}
	all, err := svc.Load(ctx, fakeAgents{prometheus: true}, nil)
	if err != nil || len(all) != 1 || !all[0].Usable || all[0].InUse == nil || *all[0].InUse != good.InstanceId ||
		all[0].Choice != promread.ChoiceAutomatic {
		t.Fatalf("load: %+v %v", all, err)
	}
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{}); err != nil {
		t.Fatal(err)
	}
	all, _ = svc.Load(ctx, fakeAgents{prometheus: true}, nil)
	if all[0].Usable || all[0].Problem == nil || *all[0].Problem != promread.ProblemNoInstance {
		t.Fatalf("after an empty report: %+v", all[0])
	}
	// An agent without the tunnel, an instance with TLS or no ready pod.
	tls := inst(cluster, "operator", "monitoring", "k8s", true)
	tls.Tls = true
	_ = svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{tls}})
	all, _ = svc.Load(ctx, fakeAgents{prometheus: true}, nil)
	if all[0].Usable || *all[0].Problem != promread.ProblemTLS {
		t.Fatalf("TLS: %+v", all[0])
	}
	_ = svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{good}})
	all, _ = svc.Load(ctx, fakeAgents{prometheus: false}, nil)
	if all[0].Usable || *all[0].Problem != promread.ProblemAgentTooOld || all[0].AgentSupports {
		t.Fatalf("an old agent: %+v", all[0])
	}
	// An old agent never reports instances: with none stored, the problem is
	// still the agent, not "no Prometheus found".
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{}); err != nil {
		t.Fatal(err)
	}
	all, _ = svc.Load(ctx, fakeAgents{prometheus: false}, nil)
	if all[0].Usable || all[0].Problem == nil || *all[0].Problem != promread.ProblemAgentTooOld {
		t.Fatalf("an old agent without instances: %+v", all[0])
	}
	all, _ = svc.Load(ctx, offlineAgents{}, nil)
	if all[0].Problem == nil || *all[0].Problem != promread.ProblemNoInstance {
		t.Fatalf("an offline agent without instances: %+v", all[0])
	}
}

// offlineAgents says no agent is connected.
type offlineAgents struct{}

func (offlineAgents) Capabilities(uuid.UUID) (*pb.Capabilities, bool) { return nil, false }

// Settings › Clusters & agents: everyone in scope sees which Prometheus a
// cluster uses; only an admin with scope all chooses, and each choice is in
// the activity log.
func TestChooseInstanceAPI(t *testing.T) {
	e, svc, cluster := newEnv(t, true)
	ctx := context.Background()
	k8s := inst(cluster, "operator", "monitoring", "k8s", true)
	ann := inst(cluster, "annotation", "obs", "vm", false)
	tls := inst(cluster, "operator", "secure", "tls", false)
	tls.Tls = true
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{k8s, ann, tls}}); err != nil {
		t.Fatal(err)
	}
	viewer := e.Login(e.Principal("vera", "Member", "viewer@env=prod"))
	outside := e.Login(e.Principal("otto", "Member", "viewer@env=dev"))
	scopedAdmin := e.Login(e.Principal("sara", "Member", "admin@env=prod"))
	admin := e.Login(e.Principal("ada", "Member", "admin"))

	var list struct {
		Items []promread.ClusterInstances `json:"items"`
	}
	if code := viewer.Do("GET", "/api/v1/metrics/instances", nil, &list); code != 200 || len(list.Items) != 1 ||
		len(list.Items[0].Instances) != 3 || *list.Items[0].InUse != k8s.InstanceId {
		t.Fatalf("viewer: %d %+v", code, list)
	}
	if code := outside.Do("GET", "/api/v1/metrics/instances", nil, &list); code != 200 || len(list.Items) != 0 {
		t.Fatalf("out of scope: %d %+v", code, list)
	}
	if code := viewer.Do("GET", "/api/v1/metrics/instances?cluster=x", nil, nil); code != 422 {
		t.Fatalf("bad filter: %d", code)
	}
	path := "/api/v1/metrics/clusters/" + cluster.String() + "/instance"
	for _, c := range []*apitest.Client{viewer, outside, scopedAdmin} {
		if code := c.Do("PUT", path, map[string]any{"instance_id": ann.InstanceId}, nil); code != 403 {
			t.Fatalf("not an admin of all: %d", code)
		}
	}
	var got promread.ClusterInstances
	if code := admin.Do("PUT", path, map[string]any{"instance_id": ann.InstanceId}, &got); code != 200 ||
		*got.InUse != ann.InstanceId || got.Choice != promread.ChoiceAdmin || got.ChosenBy == nil {
		t.Fatalf("choose the annotated one: %d %+v", code, got)
	}
	if code := admin.Do("PUT", path, map[string]any{"instance_id": tls.InstanceId}, nil); code != 422 {
		t.Fatalf("a TLS instance: %d", code)
	}
	if code := admin.Do("PUT", path, map[string]any{"instance_id": targetid.PrometheusID(uuid.NewString(), "operator", "a", "b")}, nil); code != 422 {
		t.Fatalf("an unknown instance: %d", code)
	}
	if code := admin.Do("PUT", path, map[string]any{"instance_id": nil}, &got); code != 200 || got.InUse != nil || got.Choice != promread.ChoiceNone {
		t.Fatalf("none: %d %+v", code, got)
	}
	if code := admin.Do("PUT", path, map[string]any{"automatic": true}, &got); code != 200 || *got.InUse != k8s.InstanceId ||
		got.Choice != promread.ChoiceAutomatic || got.ChosenBy != nil {
		t.Fatalf("automatic: %d %+v", code, got)
	}
	if code := admin.Do("PUT", "/api/v1/metrics/clusters/"+uuid.NewString()+"/instance", map[string]any{"automatic": true}, nil); code != 404 {
		t.Fatalf("unknown cluster: %d", code)
	}
	if code := admin.Do("PUT", path, map[string]any{"automatic": true, "extra": 1}, nil); code != 400 {
		t.Fatalf("unknown field: %d", code)
	}
	var n int
	_ = e.DB.QueryRow(ctx, `SELECT count(*) FROM activity_log WHERE action = 'metrics.instance.chosen' AND cluster_id = $1`, cluster).Scan(&n)
	if n != 3 {
		t.Fatalf("%d activity rows", n)
	}
}
