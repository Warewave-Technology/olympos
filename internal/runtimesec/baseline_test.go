package runtimesec

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
)

func pair(exe, parent, digest string) *pb.BaselinePair {
	return &pb.BaselinePair{Namespace: "erp", WorkloadKind: "Deployment", WorkloadName: "invoice-worker", ImageDigest: digest, ExePath: exe,
		ParentExePath: parent, RedactedCmdline: exe + " --token=•••", Node: "worker", Pod: "invoice-worker-1", Container: "app"}
}

func baselineState(t *testing.T, s *Service, cl uuid.UUID) (state string, until time.Time) {
	t.Helper()
	if err := s.DB.QueryRow(context.Background(), `SELECT state, learn_until FROM runtime_baselines WHERE cluster_id = $1`, cl).Scan(&state, &until); err != nil {
		t.Fatal(err)
	}
	return state, until
}

func TestBaselineLearnsThenDetects(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	cl := mkCluster(t, s.DB, "oke-fra-erp", nil)
	if _, err := s.DB.Exec(ctx, `UPDATE clusters SET runtime_baseline = true, runtime_baseline_learn_days = 7 WHERE id = $1`, cl); err != nil {
		t.Fatal(err)
	}
	const d1 = "sha256:aaaa"
	send := func(ps ...*pb.BaselinePair) {
		t.Helper()
		if err := s.Baseline(ctx, cl, &pb.BaselineDelta{Pairs: ps}); err != nil {
			t.Fatal(err)
		}
	}
	send(pair("/usr/bin/java", "/bin/sh", d1), pair("/bin/sh", "/usr/bin/tini", d1))
	if st, until := baselineState(t, s, cl); st != "learning" || !until.Equal(c.t.Add(7*24*time.Hour)) {
		t.Fatalf("learning: %s until %v", st, until)
	}
	c.t = c.t.Add(3 * 24 * time.Hour)
	send(pair("/usr/bin/curl", "/bin/sh", d1))
	if n := len(incidents(t, s.DB)); n != 0 {
		t.Fatalf("%d incidents while learning", n)
	}
	// After 7 days a new program opens one Medium incident, quietly.
	c.t = c.t.Add(5 * 24 * time.Hour)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := baselineState(t, s, cl); st != "active" {
		t.Fatalf("after learning: %s", st)
	}
	send(pair("/usr/local/bin/pdftk", "/bin/sh", d1), pair("/usr/bin/java", "/bin/sh", d1))
	inc := incidents(t, s.DB)
	if len(inc) != 1 || inc[0].Severity != "medium" {
		t.Fatalf("incidents %+v", inc)
	}
	var rule, cmd, exe string
	_ = s.DB.QueryRow(ctx, `SELECT i.rule, e.process->>'redacted_cmdline', e.process->>'exe_path' FROM runtime_incidents i JOIN runtime_events e ON e.incident_id = i.id`).Scan(&rule, &cmd, &exe)
	if rule != BaselineRule || exe != "/usr/local/bin/pdftk" || cmd != "/usr/local/bin/pdftk --token=•••" {
		t.Fatalf("incident %s %s %s", rule, exe, cmd)
	}
	// It fires once.
	send(pair("/usr/local/bin/pdftk", "/bin/sh", d1))
	if inc := incidents(t, s.DB); len(inc) != 1 || inc[0].Events != 1 {
		t.Fatalf("the pair fired again: %+v", inc)
	}
	// Medium: no alert. One baseline_ready went for the cluster.
	o := outbox(t, s.DB)
	if len(o) != 1 || o[0].Type != "runtime.baseline_ready" || o[0].Title != "Process baseline ready for 1 workloads on oke-fra-erp" {
		t.Fatalf("outbox %+v", o)
	}

	// A new image relearns for 24 h; the old pairs stay.
	send(pair("/usr/bin/gs", "/bin/sh", "sha256:bbbb"))
	if st, until := baselineState(t, s, cl); st != "relearning" || !until.Equal(c.t.Add(RelearnFor)) {
		t.Fatalf("relearning: %s until %v", st, until)
	}
	if n := len(incidents(t, s.DB)); n != 1 {
		t.Fatalf("%d incidents while relearning", n)
	}
	c.t = c.t.Add(RelearnFor + time.Minute)
	send(pair("/bin/nc", "/bin/sh", "sha256:bbbb"))
	// It joins the open incident of the same rule and workload.
	if inc := incidents(t, s.DB); len(inc) != 1 || inc[0].Events != 2 {
		t.Fatalf("after relearning: %+v", inc)
	}
}

func TestBaselineExceptionAndRetention(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	cl := mkCluster(t, s.DB, "erp", nil)
	if _, err := s.DB.Exec(ctx, `UPDATE clusters SET runtime_baseline = true, runtime_baseline_learn_days = 1 WHERE id = $1`, cl); err != nil {
		t.Fatal(err)
	}
	x := mkException(t, s.DB, BaselineRule, "all", "erp", "Deployment", "invoice-worker", "/usr/bin/convert", nil)
	if err := s.Baseline(ctx, cl, &pb.BaselineDelta{Pairs: []*pb.BaselinePair{pair("/bin/sh", "", "sha256:a")}}); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(25 * time.Hour)
	if err := s.Baseline(ctx, cl, &pb.BaselineDelta{Pairs: []*pb.BaselinePair{pair("/usr/bin/convert", "/bin/sh", "sha256:a")}}); err != nil {
		t.Fatal(err)
	}
	if n := len(incidents(t, s.DB)); n != 0 || hits(t, s.DB, x) != 1 {
		t.Fatalf("excepted pair: %d incidents, %d hits", n, hits(t, s.DB, x))
	}
	// A workload that still runs keeps its baseline; one gone for 30 days
	// loses it.
	c.t = c.t.Add(BaselineRetain + time.Hour)
	if _, err := s.DB.Exec(ctx, `INSERT INTO images (digest, repo) VALUES ('sha256:a', 'r')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO image_usage (digest, cluster_id, namespace, workload_kind, workload_name, container) VALUES ('sha256:a', $1, 'erp', 'Deployment', 'invoice-worker', 'app')`, cl); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FROM runtime_baselines`).Scan(&n)
	if n != 1 {
		t.Fatal("a running workload lost its baseline")
	}
	if _, err := s.DB.Exec(ctx, `DELETE FROM image_usage`); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(BaselineRetain + time.Hour)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FROM runtime_baselines`).Scan(&n)
	var pairs int
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FROM runtime_baseline_pairs`).Scan(&pairs)
	if n != 0 || pairs != 0 {
		t.Fatalf("a workload gone for 30 days kept %d baselines, %d pairs", n, pairs)
	}
	if err := s.Baseline(ctx, cl, &pb.BaselineDelta{Pairs: make([]*pb.BaselinePair, maxBaselinePairs+1)}); err == nil || !strings.Contains(err.Error(), "5000") {
		t.Fatalf("oversized delta: %v", err)
	}
}
