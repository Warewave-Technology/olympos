//go:build dev

package runtimesec

import (
	"context"
	"strings"
	"testing"
	"time"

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
