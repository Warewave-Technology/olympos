package app

import "github.com/Warewave-Technology/olympos/internal/reports"

// Scheduled reports (docs/design/scheduled-reports.md): the nightly metrics
// rollup into metrics_daily and the scheduler that makes the report runs and
// their snapshots, each on the leader of its lock.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "reports")
		svc := &reports.Service{DB: d.DB, Log: log, SyntheticAggregateRetention: d.Cfg.Synthetic.AggregateRetention}
		sched := &reports.Scheduler{DB: d.DB, Log: log}
		return Wiring{Workers: []Worker{svc.Run, sched.Run}}, nil
	})
}
