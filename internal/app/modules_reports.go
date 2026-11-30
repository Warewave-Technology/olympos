package app

import "github.com/Warewave-Technology/olympos/internal/reports"

// Scheduled reports (docs/design/scheduled-reports.md): the nightly metrics
// rollup into metrics_daily, on the leader of its lock.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		svc := &reports.Service{DB: d.DB, Log: d.Log.With("component", "reports"),
			SyntheticAggregateRetention: d.Cfg.Synthetic.AggregateRetention}
		return Wiring{Workers: []Worker{svc.Run}}, nil
	})
}
