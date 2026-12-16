//go:build dev

package queues

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/server"
)

func TestWorkloadsAPI(t *testing.T) {
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		return []server.Module{&API{DB: e.DB, Log: e.Log}}
	}})
	ctx := context.Background()
	s := &Service{DB: e.DB, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	prod := mkCluster(t, e.DB, "prod-weu", map[string]string{"env": "prod"})
	dev := mkCluster(t, e.DB, "dev-weu", map[string]string{"env": "dev"})
	if err := s.Workloads(ctx, prod, &pb.QueueWorkloads{Workloads: []*pb.QueueWorkload{
		annotated(prod, "msg", "StatefulSet", "nats", 8222, &pb.QueuePod{Name: "nats-0", Ready: true}, &pb.QueuePod{Name: "nats-1"}),
		annotated(prod, "msg", "Deployment", "legacy", 4222),
		{Namespace: "sandbox", Kind: "Deployment", Name: "nats-test", Image: "nats:2.11.0", MonitorPort: 8222, Replicas: 1},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Workloads(ctx, dev, &pb.QueueWorkloads{Workloads: []*pb.QueueWorkload{annotated(dev, "msg", "StatefulSet", "nats", 8222)}}); err != nil {
		t.Fatal(err)
	}

	viewer := e.Login(e.Principal("viewer", "Member", "viewer@env=prod"))
	var list struct{ Items []Workload }
	if code := viewer.Do("GET", "/api/v1/queues/workloads", nil, &list); code != 200 || len(list.Items) != 3 {
		t.Fatalf("viewer: %d %+v", code, list)
	}
	by := map[string]Workload{}
	for _, w := range list.Items {
		if w.ClusterName != "prod-weu" {
			t.Fatalf("out of scope: %+v", w)
		}
		by[w.Name] = w
	}
	if n := by["nats"]; n.Status != "monitored" || n.QueueClusterID == nil || n.Pods != 2 || n.PodsReady != 1 || n.Problem != "" || n.Annotation != "" {
		t.Fatalf("nats: %+v", n)
	}
	if l := by["legacy"]; l.Problem == "" {
		t.Fatalf("legacy: %+v", l)
	}
	if c := by["nats-test"]; c.Status != "not_monitored" || c.QueueClusterID != nil || c.Annotation == "" {
		t.Fatalf("candidate: %+v", c)
	}
	nobody := e.Login(e.Principal("nobody", "Member", "viewer@env=staging"))
	if code := nobody.Do("GET", "/api/v1/queues/workloads", nil, &list); code != 200 || len(list.Items) != 0 {
		t.Fatalf("no scope: %d %+v", code, list)
	}
}
