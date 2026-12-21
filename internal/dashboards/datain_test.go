//go:build dev

package dashboards_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/dashboards"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/targetid"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// toggleAgents is an agent that connects when the test says so.
type toggleAgents struct{ online atomic.Bool }

func (a *toggleAgents) Capabilities(uuid.UUID) (*pb.Capabilities, bool) {
	return &pb.Capabilities{Prometheus: true}, a.online.Load()
}

// namesQuerier answers the data-in check: every name it is asked for.
type namesQuerier struct{ asked atomic.Int32 }

func (q *namesQuerier) Do(_ context.Context, pq promread.Query) (*promread.Answer, error) {
	q.asked.Add(1)
	m := strings.TrimSuffix(strings.TrimPrefix(pq.Match[0], `{__name__=~"`), `"}`)
	var vals []string
	for _, n := range strings.Split(m, "|") {
		vals = append(vals, strings.ReplaceAll(n, `\`, ""))
	}
	return &promread.Answer{Result: &promread.Result{Values: vals}}, nil
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The v0.11.0-rc.1 lab test: the check ran when the server started, before
// the agents had connected, skipped every cluster without a word, and was
// not tried again for an hour. A skipped cluster is now tried again within
// a minute, and each skip is logged with its reason, once per reason.
func TestDataInRetriesASkippedClusterSoon(t *testing.T) {
	if dashboards.DataRetry > time.Minute {
		t.Fatalf("a skipped cluster waits %v", dashboards.DataRetry)
	}
	db := testutil.DB(t)
	ctx := context.Background()
	var cluster uuid.UUID
	if err := db.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ('lab', '{}', 'online') RETURNING id`).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	svc := &promread.Service{DB: db, Log: quiet()}
	if err := svc.Ingest(ctx, cluster, &pb.PrometheusInstances{Instances: []*pb.PrometheusInstance{{
		InstanceId: targetid.PrometheusID(cluster.String(), "operator", "monitoring", "k8s"), Kind: "operator", Namespace: "monitoring",
		Name: "k8s", Service: "prometheus-operated", Port: 9090, ReadyEndpoints: 1,
	}}}); err != nil {
		t.Fatal(err)
	}
	set, err := dashboards.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	agents := &toggleAgents{}
	q := &namesQuerier{}
	job := &dashboards.DataInJob{DB: db, Log: slog.New(slog.NewTextHandler(logs, nil)), Set: set, Reader: q, Instances: svc, Agents: agents}
	rows := func() int {
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM metrics_dashboard_data WHERE cluster_id = $1`, cluster).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The server just started: the agent is not connected yet.
	for i := 0; i < 3; i++ {
		if err := job.Check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if rows() != 0 || q.asked.Load() != 0 {
		t.Fatalf("checked a cluster whose agent is offline: %d rows", rows())
	}
	if n := strings.Count(logs.String(), "metrics data-in check skipped"); n != 1 || !strings.Contains(logs.String(), "agent_offline") {
		t.Fatalf("skip logged %d times: %s", n, logs.String())
	}
	// It connects: the next check, a minute later at most, writes the rows.
	agents.online.Store(true)
	if err := job.Check(ctx); err != nil {
		t.Fatal(err)
	}
	grid := 0
	for _, d := range set.All() {
		if d.Layout == "grid" {
			grid++
		}
	}
	if rows() != grid {
		t.Fatalf("%d rows after the agent connected, want %d", rows(), grid)
	}
	// Done for the day: nothing more is asked.
	asked := q.asked.Load()
	if err := job.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if q.asked.Load() != asked {
		t.Fatal("checked again within the day")
	}
}
