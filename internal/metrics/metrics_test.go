package metrics_test

import (
	"testing"

	"github.com/Warewave-Technology/olympos/internal/metrics"
)

func TestBackupCopiesRegistered(t *testing.T) {
	metrics.BackupCopies.WithLabelValues("offsite", "failed").Inc()
	mfs, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "olympos_backup_copies_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["destination"] == "offsite" && labels["status"] == "failed" && m.GetCounter().GetValue() == 1 {
				return
			}
		}
		t.Fatalf("olympos_backup_copies_total: %v", mf)
	}
	t.Fatal("olympos_backup_copies_total is not registered")
}

func TestRestoreTestMetricsRegistered(t *testing.T) {
	metrics.RestoreTestRuns.WithLabelValues("succeeded").Add(0)
	metrics.RestoreTestLastSuccess.WithLabelValues("job-a").Set(1)
	metrics.RestoreRunnerUp.WithLabelValues("runner-a").Set(1)
	metrics.RestoreTestCleanupPending.Set(0)
	mfs, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, mf := range mfs {
		seen[mf.GetName()] = true
	}
	for _, n := range []string{"olympos_restore_test_runs_total", "olympos_restore_test_last_success_timestamp_seconds",
		"olympos_restore_runner_up", "olympos_restore_test_cleanup_pending"} {
		if !seen[n] {
			t.Errorf("%s is not registered", n)
		}
	}
	metrics.RestoreTestLastSuccess.DeleteLabelValues("job-a")
	metrics.RestoreRunnerUp.DeleteLabelValues("runner-a")
}

// Every result of olympos_restore_test_runs_total is there from the start,
// at 0: increase() sees the first failed test after a restart.
func TestRestoreTestRunsPreinitialised(t *testing.T) {
	mfs, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, mf := range mfs {
		if mf.GetName() != "olympos_restore_test_runs_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" {
					seen[l.GetValue()] = true
				}
			}
		}
	}
	for _, r := range []string{"succeeded", "partly", "failed", "missed", "cancelled"} {
		if !seen[r] {
			t.Errorf("result %q has no series", r)
		}
	}
}
