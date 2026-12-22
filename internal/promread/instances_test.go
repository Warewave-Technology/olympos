//go:build dev

package promread_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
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
		// Labels on a Prometheus object are its creator's: they never decide (review v0.11, finding 1).
		{"a labelled newcomer does not win", []promread.Instance{op("a", false), op("b", true)}, promread.Setting{}, "", promread.ChoiceAutomatic, promread.ProblemSeveral},
		{"several, none the stack's", []promread.Instance{op("a", false), op("b", false)}, promread.Setting{}, "", promread.ChoiceAutomatic, promread.ProblemSeveral},
		{"two of the stack", []promread.Instance{op("a", true), op("b", true)}, promread.Setting{}, "", promread.ChoiceAutomatic, promread.ProblemSeveral},
		{"annotation only: never automatic", []promread.Instance{ann}, promread.Setting{}, "", promread.ChoiceAutomatic, promread.ProblemAnnotationOnly},
		{"admin chose the annotated one", []promread.Instance{op("a", true), ann}, promread.Setting{Set: true, InstanceID: "ann"}, "ann", promread.ChoiceAdmin, ""},
		{"admin chose none", []promread.Instance{op("a", true)}, promread.Setting{Set: true}, "", promread.ChoiceNone, ""},
		{"admin's choice is gone", []promread.Instance{op("a", true)}, promread.Setting{Set: true, InstanceID: "x"}, "", promread.ChoiceAdmin, promread.ProblemChosenGone},
		{"the pinned one, others found since", []promread.Instance{op("a", false), op("b", true)}, promread.Setting{Set: true, Automatic: true, InstanceID: "a"}, "a", promread.ChoiceAutomatic, ""},
		{"the pinned one is gone: no switch", []promread.Instance{op("b", false)}, promread.Setting{Set: true, Automatic: true, InstanceID: "a"}, "", promread.ChoiceAutomatic, promread.ProblemChosenGone},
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
	// The first one was pinned: gone, it is not replaced automatically.
	if all[0].Usable || all[0].Problem == nil || *all[0].Problem != promread.ProblemChosenGone {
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
	if !all[0].Gone { // Firing now names the cluster (finding 26).
		t.Fatal("the instance in use is gone, and the old agent hides it")
	}
	all, _ = svc.Load(ctx, offlineAgents{}, nil)
	if all[0].Problem == nil || *all[0].Problem != promread.ProblemChosenGone {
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
	// k8s is pinned first; tls appears later and is never used without an admin.
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{k8s, ann}}); err != nil {
		t.Fatal(err)
	}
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
	// The panels, Metrics home and the war room say why: an admin turned
	// Metrics off, not that no Prometheus was found (v0.11.0-rc.1 lab test).
	if got.Problem == nil || *got.Problem != promread.ProblemNoneChosen {
		t.Fatalf("none: problem %v", got.Problem)
	}
	if _, problem, err := svc.Using(ctx, fakeAgents{prometheus: true}, cluster); err == nil || problem != promread.ProblemNoneChosen {
		t.Fatalf("using with none chosen: %s %v", problem, err)
	}
	if txt := promread.UnavailableText(promread.ProblemNoneChosen); txt != "An admin turned Metrics off for this cluster: Prometheus None in Settings › Clusters & agents." {
		t.Fatalf("text: %q", txt)
	}
	// Back to automatic with two operator instances: nothing is pinned, an
	// admin chooses (labels such as kube-prometheus-stack's never decide).
	if code := admin.Do("PUT", path, map[string]any{"automatic": true}, &got); code != 200 || got.InUse != nil ||
		got.Choice != promread.ChoiceAutomatic || got.ChosenBy != nil || got.Problem == nil || *got.Problem != promread.ProblemSeveral {
		t.Fatalf("automatic: %d %+v", code, got)
	}
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{k8s, ann}}); err != nil {
		t.Fatal(err)
	}
	if code := admin.Do("PUT", path, map[string]any{"automatic": true}, &got); code != 200 || got.InUse == nil || *got.InUse != k8s.InstanceId ||
		got.Choice != promread.ChoiceAutomatic || got.ChosenBy != nil {
		t.Fatalf("automatic with one operator instance: %d %+v", code, got)
	}
	if code := admin.Do("PUT", "/api/v1/metrics/clusters/"+uuid.NewString()+"/instance", map[string]any{"automatic": true}, nil); code != 404 {
		t.Fatalf("unknown cluster: %d", code)
	}
	if code := admin.Do("PUT", path, map[string]any{"automatic": true, "extra": 1}, nil); code != 400 {
		t.Fatalf("unknown field: %d", code)
	}
	var n int
	_ = e.DB.QueryRow(ctx, `SELECT count(*) FROM activity_log WHERE action = 'metrics.instance.chosen' AND cluster_id = $1
		AND actor_kind = 'user'`, cluster).Scan(&n)
	if n != 4 {
		t.Fatalf("%d activity rows", n)
	}
}

// The first automatic choice is pinned (chosen_by NULL) and the cluster
// keeps it: a Prometheus object that appears later, labelled or not, is
// never used without an admin, and every change of the instance in use is
// an activity row by Olympos (review v0.11, finding 1).
func TestTheAutomaticChoiceIsPinned(t *testing.T) {
	e, svc, cluster := newEnv(t, true)
	ctx := context.Background()
	main := inst(cluster, "operator", "monitoring", "main", false)
	evil := inst(cluster, "operator", "team-a", "evil", true)
	load := func() promread.ClusterInstances {
		t.Helper()
		all, err := svc.Load(ctx, fakeAgents{prometheus: true}, nil)
		if err != nil || len(all) != 1 {
			t.Fatalf("load: %v %v", all, err)
		}
		return all[0]
	}
	rows := func() []string {
		t.Helper()
		r, err := e.DB.Query(ctx, `SELECT actor_kind, details->>'before', details->>'after' FROM activity_log
			WHERE action = 'metrics.instance.chosen' AND cluster_id = $1 ORDER BY at, id`, cluster)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		var out []string
		for r.Next() {
			var k, b, a string
			_ = r.Scan(&k, &b, &a)
			out = append(out, k+":"+b+"→"+a)
		}
		return out
	}
	ingest := func(is ...*pb.PrometheusInstance) {
		t.Helper()
		if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: is}); err != nil {
			t.Fatal(err)
		}
	}
	ingest(main)
	if c := load(); !c.Usable || *c.InUse != main.InstanceId || c.Choice != promread.ChoiceAutomatic || c.ChosenBy != nil {
		t.Fatalf("first: %+v", c)
	}
	var pinned string
	if err := e.DB.QueryRow(ctx, `SELECT instance_id FROM metrics_cluster_settings WHERE cluster_id = $1 AND automatic AND chosen_by IS NULL`,
		cluster).Scan(&pinned); err != nil || pinned != main.InstanceId {
		t.Fatalf("not pinned: %q %v", pinned, err)
	}
	// A tenant's object labelled kube-prometheus-stack: the pinned one stays.
	ingest(main, evil)
	if c := load(); !c.Usable || *c.InUse != main.InstanceId || c.Others != 1 {
		t.Fatalf("a newcomer: %+v", c)
	}
	// The pinned one goes: no switch to the other.
	ingest(evil)
	if c := load(); c.Usable || c.InUse != nil || c.Problem == nil || *c.Problem != promread.ProblemChosenGone {
		t.Fatalf("pinned gone: %+v", c)
	}
	ingest(evil, main)
	if c := load(); !c.Usable || *c.InUse != main.InstanceId {
		t.Fatalf("back: %+v", c)
	}
	want := []string{"system:none→monitoring/main", "system:monitoring/main→none", "system:none→monitoring/main"}
	if got := rows(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("activity: %v, want %v", got, want)
	}
}

// A cluster first seen with several Prometheus objects waits for an admin,
// also once only one of them is left: whoever made that one did not make
// the choice (security review of the v0.11 fixes, finding 19).
func TestSeveralAtFirstSightWaitForAnAdmin(t *testing.T) {
	e, svc, cluster := newEnv(t, true)
	ctx := context.Background()
	main := inst(cluster, "operator", "monitoring", "main", false)
	evil := inst(cluster, "operator", "team-a", "evil", true)
	expect := func(when string, want string, is ...*pb.PrometheusInstance) {
		t.Helper()
		if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: is}); err != nil {
			t.Fatal(err)
		}
		all, err := svc.Load(ctx, fakeAgents{prometheus: true}, nil)
		if err != nil || all[0].InUse != nil || all[0].Problem == nil || *all[0].Problem != want {
			t.Fatalf("%s: %+v %v", when, all, err)
		}
	}
	expect("both", promread.ProblemSeveral, main, evil)
	expect("one left", promread.ProblemSeveral, evil)
	expect("one left, next report", promread.ProblemSeveral, evil)
	expect("none", promread.ProblemNoInstance)
	expect("one back", promread.ProblemSeveral, evil)
	expect("both back", promread.ProblemSeveral, main, evil)
	expect("the other one left", promread.ProblemSeveral, main)
	// An admin asks for the automatic choice with one there: it is pinned.
	admin := e.Login(e.Principal("ada", "Member", "admin"))
	var got promread.ClusterInstances
	if code := admin.Do("PUT", "/api/v1/metrics/clusters/"+cluster.String()+"/instance", map[string]any{"automatic": true}, &got); code != 200 ||
		got.InUse == nil || *got.InUse != main.InstanceId || got.Choice != promread.ChoiceAutomatic {
		t.Fatalf("automatic: %d %+v", code, got)
	}
}

// Annotated Services that a report leaves out say nothing about the
// operator instance in use: when it is gone, it is gone (finding 20).
func TestDroppedServicesDoNotHideAGoneInstance(t *testing.T) {
	_, svc, cluster := newEnv(t, true)
	ctx := context.Background()
	main := inst(cluster, "operator", "monitoring", "main", false)
	three := []*pb.PrometheusInstance{inst(cluster, "annotation", "team-a", "s1", false), inst(cluster, "annotation", "team-a", "s2", false),
		inst(cluster, "annotation", "team-a", "s3", false)}
	for _, r := range []*pb.PrometheusInstances{{Instances: append([]*pb.PrometheusInstance{main}, three...), Dropped: 1}, {Instances: three, Dropped: 1}} {
		if err := svc.Ingest(ctx, cluster, r); err != nil {
			t.Fatal(err)
		}
	}
	all, err := svc.Load(ctx, fakeAgents{prometheus: true}, nil)
	if err != nil || all[0].InUse != nil || all[0].Problem == nil || *all[0].Problem != promread.ProblemChosenGone {
		t.Fatalf("%+v %v", all, err)
	}
}

// An annotated Service that an admin chose stays when others of its
// namespace fill the report's share.
func TestAChosenServiceIsNotPushedOut(t *testing.T) {
	e, svc, cluster := newEnv(t, true)
	ctx := context.Background()
	svcOf := func(ns, name string) *pb.PrometheusInstance { return inst(cluster, "annotation", ns, name, false) }
	mine := svcOf("obs", "vm")
	ingest := func(dropped int32, is ...*pb.PrometheusInstance) promread.ClusterInstances {
		t.Helper()
		if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: is, Dropped: dropped}); err != nil {
			t.Fatal(err)
		}
		all, err := svc.Load(ctx, fakeAgents{prometheus: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return all[0]
	}
	ingest(0, mine)
	admin := e.Login(e.Principal("ada", "Member", "admin"))
	if code := admin.Do("PUT", "/api/v1/metrics/clusters/"+cluster.String()+"/instance", map[string]any{"instance_id": mine.InstanceId}, nil); code != 200 {
		t.Fatalf("choose: %d", code)
	}
	if c := ingest(1, svcOf("obs", "a"), svcOf("obs", "b"), svcOf("obs", "c")); c.InUse == nil || *c.InUse != mine.InstanceId {
		t.Fatalf("pushed out by its namespace: %+v", c)
	}
	if c := ingest(1, svcOf("team-a", "a"), svcOf("team-a", "b"), svcOf("team-a", "c")); c.InUse != nil || *c.Problem != promread.ProblemChosenGone {
		t.Fatalf("gone, another namespace over its share: %+v", c)
	}
}

// An install upgraded from df591dc has no pin: the instance it used is
// pinned, not whatever the next report would make the automatic choice.
func TestAnUnpinnedClusterPinsWhatItUsed(t *testing.T) {
	e, svc, cluster := newEnv(t, true)
	ctx := context.Background()
	main := inst(cluster, "operator", "monitoring", "main", false)
	other := inst(cluster, "operator", "team-a", "other", false)
	if _, err := e.DB.Exec(ctx, `INSERT INTO prometheus_instances (cluster_id, instance_id, kind, namespace, name, service, port, ready_endpoints)
		VALUES ($1, $2, 'operator', 'monitoring', 'main', 'prometheus-operated', 9090, 1)`, cluster, main.InstanceId); err != nil {
		t.Fatal(err)
	}
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{other}}); err != nil {
		t.Fatal(err)
	}
	all, _ := svc.Load(ctx, fakeAgents{prometheus: true}, nil)
	if all[0].InUse != nil || all[0].Problem == nil || *all[0].Problem != promread.ProblemChosenGone {
		t.Fatalf("switched to the other: %+v", all[0])
	}
}

// A report that drops instances never drops the one in use: the server
// keeps it, counts what the agent left out, and keeps operator instances
// before annotation-only ones (security review v0.11, finding 3).
func TestTheInstanceInUseIsNeverCut(t *testing.T) {
	e, svc, cluster := newEnv(t, true)
	ctx := context.Background()
	_ = e
	main := inst(cluster, "operator", "monitoring", "main", false)
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{main}}); err != nil {
		t.Fatal(err)
	}
	// A report full of operator instances (the agent lists those first) and
	// of annotated ones, the cluster's Prometheus left out, 12 dropped by
	// the agent.
	var many []*pb.PrometheusInstance
	for i := 0; i < promread.MaxOperatorInstances; i++ {
		many = append(many, inst(cluster, "operator", "team-a", fmt.Sprintf("p%d", i), false))
	}
	for i := 0; i < 60; i++ {
		many = append(many, inst(cluster, "annotation", fmt.Sprintf("ns-%02d", i/2), fmt.Sprintf("s%d", i), false))
	}
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: many, Dropped: 12}); err != nil {
		t.Fatal(err)
	}
	all, err := svc.Load(ctx, fakeAgents{prometheus: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := all[0]
	if !c.Usable || c.InUse == nil || *c.InUse != main.InstanceId {
		t.Fatalf("the instance in use was cut: %+v", c)
	}
	ann := 0
	for _, i := range c.Instances {
		if i.Kind == promread.KindAnnotation {
			ann++
		}
	}
	if ann != promread.MaxAnnotationInstances || c.Dropped != 12+60-promread.MaxAnnotationInstances {
		t.Fatalf("%d annotation instances kept, %d dropped", ann, c.Dropped)
	}
	// Without drops, an instance that is gone is gone.
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{}); err != nil {
		t.Fatal(err)
	}
	all, _ = svc.Load(ctx, fakeAgents{prometheus: true}, nil)
	if all[0].InUse != nil || all[0].Dropped != 0 {
		t.Fatalf("after a full report without it: %+v", all[0])
	}
}
