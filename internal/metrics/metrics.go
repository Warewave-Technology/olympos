// Package metrics defines Olympos's Prometheus metrics (SPEC §17).
package metrics

import "github.com/prometheus/client_golang/prometheus"

var (
	AgentsOnline = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "olympos_agents_online", Help: "Clusters whose agent is online.",
	})
	Tunnels = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "olympos_tunnels_open", Help: "Open tunnels on this replica.",
	})
	BackupRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "olympos_backup_runs_total", Help: "Finished backup runs by engine and status.",
	}, []string{"engine", "status"})
	BackupDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "olympos_backup_run_duration_seconds", Help: "Backup run duration.",
		Buckets: prometheus.ExponentialBuckets(1, 2, 16),
	}, []string{"engine", "status"})
	BackupCopies = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "olympos_backup_copies_total", Help: "Finished backup copies by destination (name) and status.",
	}, []string{"destination", "status"})
	SchedulerLag = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "olympos_scheduler_lag_seconds", Help: "Delay between a run's scheduled time and when it was queued.",
	})
	OutboxBacklog = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "olympos_outbox_backlog", Help: "Undelivered notification events.",
	})
	ChangeRequests = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "olympos_change_requests", Help: "Change requests by status.",
	}, []string{"status"})
	AuditRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "olympos_audit_runs_total", Help: "Finished audit runs by tool and status.",
	}, []string{"tool", "status"})
	ImageScans = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "olympos_image_scans_total", Help: "Image scans by result.",
	}, []string{"result"})
	RestoreTestRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "olympos_restore_test_runs_total",
		Help: "Finished restore tests by result: succeeded, partly (succeeded, but an extension or locale was missing), failed, missed, cancelled.",
	}, []string{"result"})
	RestoreTestLastSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "olympos_restore_test_last_success_timestamp_seconds",
		Help: "When the last successful restore test of a backup job finished (Unix time), by job ID.",
	}, []string{"job"})
	RestoreRunnerUp = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "olympos_restore_runner_up", Help: "1 when a restore runner is online, 0 when it is not, by runner name.",
	}, []string{"runner"})
	RestoreTestCleanupPending = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "olympos_restore_test_cleanup_pending", Help: "Restore tests whose server and data a runner has not yet confirmed removed.",
	})
	// Metrics (SPEC §23.4): reads of the clusters' Prometheus by result:
	// answered (asked upstream), cached (from the cache or shared with an
	// identical query), refused (a limit), unavailable (no Prometheus,
	// busy, not answering), error (Prometheus's own error or a timeout).
	// AgentConnects counts each agent's control streams by cluster ID (the
	// Olympos agent & probe dashboard's reconnects, SPEC §23.5).
	AgentConnects = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "olympos_agent_reconnects_total", Help: "Agent control streams that attached, by cluster ID (a reconnect counts again).",
	}, []string{"cluster"})
	// ProbeRuns counts the synthetic runs the probes reported, by result.
	ProbeRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "olympos_probe_runs_total", Help: "Synthetic runs reported by the probes, by result: passed, failed, error.",
	}, []string{"result"})
	// ExploreRateLimited counts Explore queries refused by the per-person
	// rate (SPEC §23.6): counted here, never written to the activity log.
	ExploreRateLimited = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "olympos_explore_rate_limited_total", Help: "Explore queries refused because a person ran more than metrics.exploreQueriesPerMinute.",
	})
	PrometheusQueries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "olympos_prometheus_queries_total", Help: "Reads of the clusters' Prometheus by result.",
	}, []string{"result"})
)

// Registry holds all Olympos metrics plus Go/process collectors.
var Registry = prometheus.NewRegistry()

func init() {
	Registry.MustRegister(prometheus.NewGoCollector(), prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}),
		AgentsOnline, Tunnels, BackupRuns, BackupDuration, BackupCopies, SchedulerLag, OutboxBacklog, ChangeRequests, AuditRuns, ImageScans,
		RestoreTestRuns, RestoreTestLastSuccess, RestoreRunnerUp, RestoreTestCleanupPending, PrometheusQueries, AgentConnects, ProbeRuns, ExploreRateLimited)
	// Every result has its series from the start, so that increase() sees
	// the first of each after a restart.
	for _, r := range []string{"succeeded", "partly", "failed", "missed", "cancelled"} {
		RestoreTestRuns.WithLabelValues(r)
	}
	for _, r := range []string{"answered", "cached", "refused", "unavailable", "error"} {
		PrometheusQueries.WithLabelValues(r)
	}
	for _, r := range []string{"passed", "failed", "error"} {
		ProbeRuns.WithLabelValues(r)
	}
}
