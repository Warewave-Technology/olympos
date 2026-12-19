package queues_test

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/queues"
	"github.com/Warewave-Technology/olympos/internal/targetid"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// TestStalledWorkloadDoesNotDelayTheOthers: three NATS workloads of a
// Kubernetes cluster whose monitoring ports accept and never answer do not
// make a healthy workload of the same Kubernetes cluster wait (#285). They
// share its two monitor tunnels. Before, each stalled pod held one for the
// whole request timeout at every collection, and the healthy workload's
// pods waited behind them; now the stalled pods hold at most one between
// them, with a short timeout, and the healthy workload reads on the other.
// A stalled workload that answers again is read again.
func TestStalledWorkloadDoesNotDelayTheOthers(t *testing.T) {
	const request, stall = 2 * time.Second, 200 * time.Millisecond
	defer queues.SetMonitorTimes(request, stall, 3*time.Second)()
	db := testutil.DB(t)
	ctx := context.Background()
	var cluster uuid.UUID
	if err := db.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ('lab', '{}', 'online') RETURNING id`).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	never := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	g := &fakeGateway{pods: goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")}
	stuck := []string{"stuck-a", "stuck-b", "stuck-c"}
	ws := []*pb.QueueWorkload{{QueueId: targetid.QueueID(cluster.String(), "msg", "StatefulSet", "nats"), Namespace: "msg",
		Kind: "StatefulSet", Name: "nats", Replicas: 3, Image: "nats:2.11.17", MonitorPort: 8222, DisplayName: "bus", Annotated: true,
		Pods: []*pb.QueuePod{{Name: "n1", Ready: true}, {Name: "n2", Ready: true}, {Name: "n3", Ready: true}}}}
	for _, name := range stuck {
		ws = append(ws, &pb.QueueWorkload{QueueId: targetid.QueueID(cluster.String(), "msg", "StatefulSet", name), Namespace: "msg",
			Kind: "StatefulSet", Name: name, Replicas: 2, Image: "nats:2.11.17", MonitorPort: 8222, DisplayName: name, Annotated: true,
			Pods: []*pb.QueuePod{{Name: name + "-0", Ready: true}, {Name: name + "-1", Ready: true}}})
		g.pods[name+"-0"], g.pods[name+"-1"] = never, never
	}
	if err := (&queues.Service{DB: db, Log: quiet()}).Workloads(ctx, cluster, &pb.QueueWorkloads{Workloads: ws}); err != nil {
		t.Fatal(err)
	}
	id := map[string]uuid.UUID{}
	rows, err := db.Query(ctx, `SELECT name, id FROM queue_clusters`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		var qc uuid.UUID
		if err := rows.Scan(&name, &qc); err != nil {
			t.Fatal(err)
		}
		id[name] = qc
	}
	rows.Close()
	c := newCollector(db, g, quiet(), time.Now)
	timed := func(name string) time.Duration {
		t.Helper()
		start := time.Now()
		if err := c.CollectOne(ctx, id[name]); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	// stuckRound collects the stalled workloads at once, and the healthy
	// one, when given, once they hold the tunnels.
	stuckRound := func(healthy bool) (took time.Duration) {
		t.Helper()
		var wg sync.WaitGroup
		for _, name := range stuck {
			wg.Add(1)
			go func() { defer wg.Done(); timed(name) }()
		}
		if healthy {
			time.Sleep(100 * time.Millisecond)
			took = timed("nats")
		}
		wg.Wait()
		return took
	}
	state := func(name string) (failures int, lastErr string) {
		t.Helper()
		if err := db.QueryRow(ctx, `SELECT failures, last_error FROM queue_collection_state WHERE queue_cluster_id = $1`, id[name]).
			Scan(&failures, &lastErr); err != nil {
			t.Fatal(err)
		}
		return failures, lastErr
	}
	alone := timed("nats")
	// The first time, a stalled pod has the whole request timeout.
	stuckRound(false)
	for _, name := range stuck {
		if f, e := state(name); f != 1 || !strings.Contains(e, "timed out") {
			t.Fatalf("%s, first round: %d failures, %q", name, f, e)
		}
	}
	// Then the healthy workload is not held up by them.
	took := stuckRound(true)
	t.Logf("the healthy workload alone: %s; with the stalled ones: %s", alone, took)
	if took > alone+request/2 {
		t.Errorf("the healthy workload took %s while 3 stalled workloads were read, %s alone", took, alone)
	}
	if f, e := state("nats"); f != 0 || e != "" {
		t.Errorf("the healthy workload: %d failures, %q", f, e)
	}
	for _, name := range stuck {
		if f, e := state(name); f != 2 || !strings.Contains(e, "did not answer within 200ms") {
			t.Errorf("%s, second round: %d failures, %q", name, f, e)
		}
	}
	// A stalled workload that answers again is read again.
	g.mu.Lock()
	g.pods["stuck-a-0"] = newPodServer(t, filepath.Join("nats", "testdata", "nats-2.11-cluster", "n1"))
	g.pods["stuck-a-1"] = newPodServer(t, filepath.Join("nats", "testdata", "nats-2.11-cluster", "n2"))
	g.mu.Unlock()
	stuckRound(false)
	if f, e := state("stuck-a"); f != 0 || e != "" {
		t.Errorf("stuck-a answers again: %d failures, %q", f, e)
	}
}
