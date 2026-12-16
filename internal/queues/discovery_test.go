package queues

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/targetid"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

func mkCluster(t *testing.T, db *store.DB, name string, labels map[string]string) uuid.UUID {
	t.Helper()
	if labels == nil {
		labels = map[string]string{}
	}
	var id uuid.UUID
	if err := db.QueryRow(context.Background(), `INSERT INTO clusters (name, labels, status) VALUES ($1, $2, 'online') RETURNING id`,
		name, labels).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func annotated(cluster uuid.UUID, ns, kind, name string, port int32, pods ...*pb.QueuePod) *pb.QueueWorkload {
	return &pb.QueueWorkload{QueueId: targetid.QueueID(cluster.String(), ns, kind, name), Namespace: ns, Kind: kind, Name: name,
		Replicas: 3, Image: "nats:2.11.4", MonitorPort: port, DisplayName: name, Annotated: true, Pods: pods}
}

func count(t *testing.T, db *store.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIngestWorkloadsAndAddresses(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	s := &Service{DB: db, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	c := mkCluster(t, db, "prod", nil)
	other := mkCluster(t, db, "dev", nil)

	// Addresses before any annotated workload are dropped.
	if err := s.PodAddresses(ctx, c, &pb.PodAddresses{Addresses: []*pb.PodAddress{{Ip: "10.0.0.1", Namespace: "msg", Pod: "p", OwnerKind: "Pod", OwnerName: "p"}}}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_pod_addresses`); n != 0 {
		t.Fatalf("index kept without an annotated workload: %d", n)
	}

	nats := annotated(c, "msg", "StatefulSet", "nats", 8222, &pb.QueuePod{Name: "nats-0", Ready: true, StartedUnix: 1_700_000_000}, &pb.QueuePod{Name: "nats-1"})
	forged := annotated(other, "msg", "StatefulSet", "evil", 8222) // the id of another cluster
	forged.Namespace, forged.Name = "msg", "evil"
	bad := annotated(c, "Bad_NS", "StatefulSet", "x", 8222)
	ds := annotated(c, "msg", "DaemonSet", "d", 8222)
	ds.QueueId = targetid.QueueID(c.String(), "msg", "DaemonSet", "d")
	cand := &pb.QueueWorkload{Namespace: "sandbox", Kind: "Deployment", Name: "nats-test", Image: "nats:2.11.0", MonitorPort: 8222, Replicas: 1}
	if err := s.Workloads(ctx, c, &pb.QueueWorkloads{Workloads: []*pb.QueueWorkload{nats, forged, bad, ds, cand}}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_clusters WHERE status = 'present'`); n != 1 {
		t.Fatalf("present: %d (forged, malformed or DaemonSet stored)", n)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_candidates`); n != 1 {
		t.Fatalf("candidates: %d", n)
	}
	var qcID uuid.UUID
	var pods string
	if err := db.QueryRow(ctx, `SELECT id, pods::text FROM queue_clusters WHERE name = 'nats'`).Scan(&qcID, &pods); err != nil {
		t.Fatal(err)
	}
	if pods != `[{"name": "nats-0", "ready": true, "started_at": "2023-11-14T22:13:20Z"}, {"name": "nats-1", "ready": false, "started_at": null}]` {
		t.Fatalf("pods: %s", pods)
	}

	// The index: deduplicated, malformed entries dropped.
	if err := s.PodAddresses(ctx, c, &pb.PodAddresses{Addresses: []*pb.PodAddress{
		{Ip: "10.0.0.10", Namespace: "msg", Pod: "nats-0", OwnerKind: "StatefulSet", OwnerName: "nats"},
		{Ip: "10.0.0.10", Namespace: "msg", Pod: "dup", OwnerKind: "Pod", OwnerName: "dup"},
		{Ip: "fd00::1", Namespace: "shop", Pod: "api-1", OwnerKind: "Deployment", OwnerName: "api"},
		{Ip: "not-an-ip", Namespace: "shop", Pod: "x", OwnerKind: "Pod", OwnerName: "x"},
		{Ip: "10.0.0.11", Namespace: "Shop!", Pod: "x", OwnerKind: "Pod", OwnerName: "x"},
		{Ip: "10.0.0.12", Namespace: "shop", Pod: "x", OwnerKind: "", OwnerName: "x"},
	}}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_pod_addresses WHERE cluster_id = $1`, c); n != 2 {
		t.Fatalf("index rows: %d", n)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_pod_addresses WHERE ip = '10.0.0.10' AND pod = 'nats-0'`); n != 1 {
		t.Fatal("first entry of a duplicated IP not kept")
	}

	// The annotation goes: the workload is gone (same id when it comes
	// back), the candidate list is replaced, the index is deleted.
	if err := s.Workloads(ctx, c, &pb.QueueWorkloads{}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_clusters WHERE status = 'gone' AND gone_at IS NOT NULL`); n != 1 {
		t.Fatalf("gone: %d", n)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_candidates`) + count(t, db, `SELECT count(*) FROM queue_pod_addresses`); n != 0 {
		t.Fatalf("left over: %d", n)
	}
	if err := s.Workloads(ctx, c, &pb.QueueWorkloads{Workloads: []*pb.QueueWorkload{nats}}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_clusters WHERE id = $1 AND status = 'present' AND gone_at IS NULL`, qcID); n != 1 {
		t.Fatal("a returning workload must keep its id")
	}
}

func TestAnnotationAndProblem(t *testing.T) {
	if got := AnnotationFor(8222); got != "metadata:\n  annotations:\n    olympos.io/queue: nats\n" {
		t.Fatal(got)
	}
	if got := AnnotationFor(9222); got != "metadata:\n  annotations:\n    olympos.io/queue: nats\n    olympos.io/queue-monitor-port: \"9222\"\n" {
		t.Fatal(got)
	}
	if AnnotationFor(4222) != AnnotationFor(8222) {
		t.Fatal("a refused port is never suggested")
	}
	for port, bad := range map[int]bool{8222: false, 9222: false, 0: true, 4222: true, 6222: true, 7422: true, 7222: true, 1883: true, 8883: true} {
		if (Problem(port) != "") != bad {
			t.Errorf("Problem(%d) = %q", port, Problem(port))
		}
	}
}
