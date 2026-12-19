package app

import (
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Metrics (SPEC §23): the agents' Prometheus discovery and an admin's
// choice per cluster (M1), and the reader every later milestone queries
// through: the guard, the isolation per cluster and the shared cache.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "metrics")
		svc := &promread.Service{DB: d.DB, Log: log}
		svc.Hooks(&d.Gateway.Hooks)
		m := d.Cfg.Metrics
		reader := &promread.Reader{Instances: svc, Agents: d.Gateway, Dialer: d.Gateway, Log: log, Limits: promread.Limits{
			MaxRange: m.MaxRange, DashboardMaxPoints: m.DashboardMaxPoints, ExploreMaxPoints: m.ExploreMaxPoints,
			DashboardMaxSeries: m.DashboardMaxSeries, ExploreMaxSeries: m.ExploreMaxSeries, MaxResponseBytes: m.MaxResponseBytes,
		}}
		return Wiring{
			Modules: []server.Module{&promread.API{DB: d.DB, Log: log, Instances: svc, Agents: d.Gateway, Reader: reader}},
		}, nil
	})
}
