//go:build dev

package runtimesec

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/server"
)

func TestAPI(t *testing.T) {
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		return []server.Module{&API{DB: e.DB, Log: e.Log}}
	}})
	ctx := context.Background()
	svc := &Service{DB: e.DB, Log: e.Log}
	prod := mkCluster(t, e.DB, "prod-weu", map[string]string{"env": "prod"})
	dev := mkCluster(t, e.DB, "dev-weu", map[string]string{"env": "dev"})
	now := time.Now()
	for _, c := range []struct {
		cluster any
		id      string
	}{{prod, "p1"}, {dev, "d1"}} {
		cl := prod
		if c.id == "d1" {
			cl = dev
		}
		if err := svc.Events(ctx, cl, &pb.RuntimeEventBatch{Events: []*pb.RuntimeEvent{ev(c.id, "Terminal shell in container", "Warning", "web-1", now)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Sensors(ctx, prod, &pb.SensorStatusReport{Sensors: []*pb.SensorStatus{{Node: "n1", State: "running"}, {Node: "n2", State: "kernel_too_old", Reason: "kernel 4.19.0"}}}); err != nil {
		t.Fatal(err)
	}

	viewer := e.Login(e.Principal("viewer", "Member", "viewer@env=prod"))
	operator := e.Login(e.Principal("operator", "Member", "operator@env=prod"))
	devOp := e.Login(e.Principal("devop", "Member", "operator@env=dev"))

	var list struct{ Incidents []Incident }
	if code := viewer.Do("GET", "/api/v1/security/runtime/incidents", nil, &list); code != 200 || len(list.Incidents) != 1 ||
		list.Incidents[0].ClusterName != "prod-weu" || list.Incidents[0].Severity != "high" || list.Incidents[0].LastCommand != "sh -c mysql -p•••" {
		t.Fatalf("viewer list %d %+v\n%s", code, list, e.LogBuf.String())
	}
	id := list.Incidents[0].ID.String()
	var detail struct {
		Incident   Incident
		Events     []Event
		Notes      []Note
		CanOperate bool `json:"can_operate"`
	}
	if code := viewer.Do("GET", "/api/v1/security/runtime/incidents/"+id, nil, &detail); code != 200 || len(detail.Events) != 1 ||
		!strings.Contains(string(detail.Events[0].Process), "mysql -p•••") || detail.CanOperate {
		t.Fatalf("detail %d %+v", code, detail)
	}
	if code := operator.Do("GET", "/api/v1/security/runtime/incidents/"+id, nil, &detail); code != 200 || !detail.CanOperate {
		t.Fatalf("operator can_operate %v", detail.CanOperate)
	}
	// Out of scope: invisible.
	if code := devOp.Do("GET", "/api/v1/security/runtime/incidents/"+id, nil, nil); code != 404 {
		t.Fatalf("dev operator reads a prod incident: %d", code)
	}
	if code := devOp.Do("POST", "/api/v1/security/runtime/incidents/"+id+"/acknowledge", nil, nil); code != 404 {
		t.Fatalf("dev operator acknowledges a prod incident: %d", code)
	}
	// A viewer reads but does not act.
	if code := viewer.Do("POST", "/api/v1/security/runtime/incidents/"+id+"/acknowledge", nil, nil); code != 403 {
		t.Fatalf("viewer acknowledges: %d", code)
	}
	var out struct{ Incident Incident }
	if code := operator.Do("POST", "/api/v1/security/runtime/incidents/"+id+"/acknowledge", map[string]string{"note": "looking"}, &out); code != 200 ||
		out.Incident.State != "acknowledged" || out.Incident.AcknowledgedBy != "operator@contoso.com" {
		t.Fatalf("acknowledge %d %+v", code, out)
	}
	if code := operator.Do("POST", "/api/v1/security/runtime/incidents/"+id+"/acknowledge", nil, nil); code != 409 {
		t.Fatalf("acknowledge twice: %d", code)
	}
	if code := operator.Do("POST", "/api/v1/security/runtime/incidents/"+id+"/resolve", map[string]string{"note": " "}, nil); code != 422 {
		t.Fatalf("resolve without a note: %d", code)
	}
	if code := operator.Do("POST", "/api/v1/security/runtime/incidents/"+id+"/notes", map[string]string{"note": strings.Repeat("x", MaxNote+1)}, nil); code != 422 {
		t.Fatalf("a note over 4 KiB: %d", code)
	}
	if code := operator.Do("POST", "/api/v1/security/runtime/incidents/"+id+"/resolve", map[string]string{"note": "kubectl exec by the on-call"}, &out); code != 200 ||
		out.Incident.State != "resolved" || out.Incident.Resolution != "manual" {
		t.Fatalf("resolve %d %+v", code, out)
	}
	if code := operator.Do("POST", "/api/v1/security/runtime/incidents/"+id+"/resolve", map[string]string{"note": "again"}, nil); code != 409 {
		t.Fatalf("resolve twice: %d", code)
	}
	if code := viewer.Do("GET", "/api/v1/security/runtime/incidents/"+id, nil, &detail); code != 200 || len(detail.Notes) != 2 ||
		detail.Notes[1].Body != "kubectl exec by the on-call" || detail.Notes[0].Author != "operator@contoso.com" {
		t.Fatalf("notes %+v", detail.Notes)
	}
	var status string
	if err := e.DB.QueryRow(ctx, `SELECT status FROM findings WHERE source = 'runtime' AND cluster_id = $1`, prod).Scan(&status); err != nil || status != "resolved" {
		t.Fatalf("finding after the resolve: %s %v", status, err)
	}
	var acts int
	_ = e.DB.QueryRow(ctx, `SELECT count(*) FROM activity_log WHERE action LIKE 'runtime.incident_%'`).Scan(&acts)
	if acts != 2 {
		t.Fatalf("%d activity entries, want acknowledge and resolve", acts)
	}
	// The default list is active incidents; resolved ones by filter.
	if code := viewer.Do("GET", "/api/v1/security/runtime/incidents", nil, &list); code != 200 || len(list.Incidents) != 0 {
		t.Fatalf("active after the resolve: %+v", list)
	}
	if code := viewer.Do("GET", "/api/v1/security/runtime/incidents?state=resolved&q=SHELL", nil, &list); code != 200 || len(list.Incidents) != 1 {
		t.Fatalf("resolved, searched: %d %+v", code, list)
	}
	if code := viewer.Do("GET", "/api/v1/security/runtime/incidents?state=bogus", nil, nil); code != 422 {
		t.Fatalf("bad state: %d", code)
	}

	var sensors struct{ Sensors []Sensor }
	if code := viewer.Do("GET", "/api/v1/security/runtime/sensors", nil, &sensors); code != 200 || len(sensors.Sensors) != 2 ||
		sensors.Sensors[0].State != "kernel_too_old" || sensors.Sensors[0].Reason != "kernel 4.19.0" {
		t.Fatalf("sensors %d %+v", code, sensors)
	}
	var clusters struct{ Clusters []ClusterSummary }
	if code := viewer.Do("GET", "/api/v1/security/runtime/clusters", nil, &clusters); code != 200 || len(clusters.Clusters) != 1 ||
		!clusters.Clusters[0].Enabled || clusters.Clusters[0].Sensors != 2 || clusters.Clusters[0].SensorsRunning != 1 {
		t.Fatalf("clusters %d %+v", code, clusters)
	}
	if code := devOp.Do("GET", "/api/v1/security/runtime/sensors", nil, &sensors); code != 200 || len(sensors.Sensors) != 0 {
		t.Fatalf("dev operator sees prod sensors: %+v", sensors)
	}
}

func TestExceptionsAPI(t *testing.T) {
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		return []server.Module{&API{DB: e.DB, Log: e.Log}}
	}})
	ctx := context.Background()
	svc := &Service{DB: e.DB, Log: e.Log}
	prod := mkCluster(t, e.DB, "prod-weu", map[string]string{"env": "prod"})
	mkCluster(t, e.DB, "dev-weu", map[string]string{"env": "dev"})
	now := time.Now()
	for _, id := range []string{"a1", "a2"} {
		ev := ev(id, "Terminal shell in container", "Warning", "web-1", now)
		if id == "a2" {
			ev.WorkloadName = "api"
		}
		if err := svc.Events(ctx, prod, &pb.RuntimeEventBatch{Events: []*pb.RuntimeEvent{ev}}); err != nil {
			t.Fatal(err)
		}
	}
	secProd := e.Login(e.Principal("secprod", "Member", "security-admin@env=prod"))
	secAll := e.Login(e.Principal("secall", "Member", "security-admin"))
	operator := e.Login(e.Principal("operator", "Member", "operator@env=prod"))
	devViewer := e.Login(e.Principal("devviewer", "Member", "viewer@env=dev"))

	in90 := now.Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339)
	body := map[string]any{"rule": "Terminal shell in container", "cluster_selector": "env=prod", "namespace": "shop", "workload_kind": "Deployment",
		"workload_name": "web", "reason": "Developers debug with kubectl exec.", "expires_at": in90}
	// An operator triages but does not make exceptions.
	if code := operator.Do("POST", "/api/v1/security/runtime/exceptions", body, nil); code != 403 {
		t.Fatalf("operator creates an exception: %d", code)
	}
	// All clusters needs scope all.
	all := map[string]any{"rule": "Terminal shell in container", "cluster_selector": "all", "reason": "x", "expires_at": in90}
	if code, msg := secProd.Raw("POST", "/api/v1/security/runtime/exceptions", all); code != 403 || !strings.Contains(msg, "needs the security-admin role with scope all") {
		t.Fatalf("scoped security-admin, all clusters: %d %s", code, msg)
	}
	if code, msg := secProd.Raw("POST", "/api/v1/security/runtime/exceptions", map[string]any{"rule": "x", "cluster_selector": "env in (prod,dev)", "reason": "x", "expires_at": in90}); code != 403 ||
		!strings.Contains(msg, "must lie inside your security-admin scope (env=prod)") {
		t.Fatalf("selector beyond the scope: %d %s", code, msg)
	}
	far := now.Add(400 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if code := secProd.Do("POST", "/api/v1/security/runtime/exceptions", map[string]any{"rule": "x", "cluster_selector": "env=prod", "reason": " ", "expires_at": far}, nil); code != 422 {
		t.Fatalf("invalid exception: %d", code)
	}
	// Every exception expires within 365 days.
	never := map[string]any{"rule": "x", "cluster_selector": "env=prod", "reason": "x"}
	if code, msg := secProd.Raw("POST", "/api/v1/security/runtime/exceptions", never); code != 422 || !strings.Contains(msg, "expires_at") {
		t.Fatalf("an exception without an expiry: %d %s", code, msg)
	}
	var created struct {
		Exception   Exception
		CoveredOpen int `json:"covered_open"`
	}
	if code := secProd.Do("POST", "/api/v1/security/runtime/exceptions", body, &created); code != 201 || created.CoveredOpen != 1 || created.Exception.CreatedBy != "secprod@contoso.com" {
		t.Fatalf("create %d %+v", code, created)
	}
	id := created.Exception.ID.String()
	if code := secAll.Do("POST", "/api/v1/security/runtime/exceptions", all, nil); code != 201 {
		t.Fatalf("security-admin with scope all: %d", code)
	}
	// Visibility: a dev viewer sees the all-clusters one, not the prod one.
	var list struct{ Exceptions []Exception }
	if code := devViewer.Do("GET", "/api/v1/security/runtime/exceptions", nil, &list); code != 200 || len(list.Exceptions) != 1 || list.Exceptions[0].ClusterSelector != "all" {
		t.Fatalf("dev viewer list %d %+v", code, list)
	}
	if code := devViewer.Do("GET", "/api/v1/security/runtime/exceptions/"+id, nil, nil); code != 404 {
		t.Fatalf("dev viewer reads a prod exception: %d", code)
	}
	// Creating does not resolve; resolve-covered does, with the reason as note.
	var res struct{ Resolved int }
	if code := secProd.Do("POST", "/api/v1/security/runtime/exceptions/"+id+"/resolve-covered", nil, &res); code != 200 || res.Resolved != 1 {
		t.Fatalf("resolve covered %d %+v", code, res)
	}
	var states []string
	rows, _ := e.DB.Query(ctx, `SELECT workload_name || ':' || state FROM runtime_incidents ORDER BY workload_name`)
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		states = append(states, s)
	}
	rows.Close()
	if strings.Join(states, ",") != "api:open,web:resolved" {
		t.Fatalf("incidents after resolve-covered: %v", states)
	}
	var note string
	_ = e.DB.QueryRow(ctx, `SELECT body FROM runtime_incident_notes`).Scan(&note)
	if note != "Covered by the runtime exception: Developers debug with kubectl exec." {
		t.Fatalf("note %q", note)
	}
	// Edit, then delete: kept as a record, gone from the list.
	body["reason"] = "Only during the migration."
	if code := secProd.Do("PUT", "/api/v1/security/runtime/exceptions/"+id, body, &created); code != 200 || created.Exception.Reason != "Only during the migration." {
		t.Fatalf("edit %d %+v", code, created)
	}
	if code := operator.Do("DELETE", "/api/v1/security/runtime/exceptions/"+id, nil, nil); code != 403 {
		t.Fatalf("operator deletes: %d", code)
	}
	if code := secProd.Do("DELETE", "/api/v1/security/runtime/exceptions/"+id, nil, nil); code != 204 {
		t.Fatalf("delete %d", code)
	}
	if code := secProd.Do("GET", "/api/v1/security/runtime/exceptions", nil, &list); code != 200 || len(list.Exceptions) != 1 {
		t.Fatalf("after delete %+v", list)
	}
	var acts, events int
	_ = e.DB.QueryRow(ctx, `SELECT count(*) FROM activity_log WHERE action LIKE 'runtime.exception_%'`).Scan(&acts)
	_ = e.DB.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE event_type = 'runtime.exception_changed'`).Scan(&events)
	if acts != 4 || events != 4 {
		t.Fatalf("activity %d, events %d; want 4 each (2 created, edited, deleted)", acts, events)
	}
	// security-admin may triage.
	var list2 struct{ Incidents []Incident }
	secProd.Do("GET", "/api/v1/security/runtime/incidents", nil, &list2)
	if code := secProd.Do("POST", "/api/v1/security/runtime/incidents/"+list2.Incidents[0].ID.String()+"/acknowledge", nil, nil); code != 200 {
		t.Fatalf("security-admin acknowledges: %d", code)
	}
}

func TestBaselinesAPI(t *testing.T) {
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		return []server.Module{&API{DB: e.DB, Log: e.Log}}
	}})
	ctx := context.Background()
	svc := &Service{DB: e.DB, Log: e.Log}
	prod := mkCluster(t, e.DB, "prod-weu", map[string]string{"env": "prod"})
	dev := mkCluster(t, e.DB, "dev-weu", map[string]string{"env": "dev"})
	for _, c := range []any{prod, dev} {
		if _, err := e.DB.Exec(ctx, `UPDATE clusters SET runtime_baseline = true, runtime_baseline_learn_days = 3 WHERE id = $1`, c); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []uuid.UUID{prod, dev} {
		if err := svc.Baseline(ctx, c, &pb.BaselineDelta{Pairs: []*pb.BaselinePair{pair("/bin/sh", "", "sha256:a"), pair("/usr/bin/java", "/bin/sh", "sha256:a")}}); err != nil {
			t.Fatal(err)
		}
	}
	viewer := e.Login(e.Principal("viewer", "Member", "viewer@env=prod"))
	var out struct{ Baselines []BaselineWorkload }
	if code := viewer.Do("GET", "/api/v1/security/runtime/baselines", nil, &out); code != 200 || len(out.Baselines) != 1 || out.Baselines[0].ClusterName != "prod-weu" ||
		out.Baselines[0].State != "learning" || out.Baselines[0].Pairs != 2 || out.Baselines[0].Detected != 0 {
		t.Fatalf("baselines %d %+v", code, out)
	}
	var clusters struct{ Clusters []ClusterSummary }
	if code := viewer.Do("GET", "/api/v1/security/runtime/clusters", nil, &clusters); code != 200 || len(clusters.Clusters) != 1 ||
		!clusters.Clusters[0].Baseline || clusters.Clusters[0].BaselineLearnDays != 3 || clusters.Clusters[0].BaselineLearning != 1 {
		t.Fatalf("clusters %d %+v", code, clusters)
	}
}
