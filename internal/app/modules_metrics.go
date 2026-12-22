package app

import (
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/Warewave-Technology/olympos/internal/dashboards"
	"github.com/Warewave-Technology/olympos/internal/displays"
	"github.com/Warewave-Technology/olympos/internal/explore"
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Metrics (SPEC §23): the agents' Prometheus discovery and an admin's
// choice per cluster (M1); the reader every later milestone queries
// through: the guard, the isolation per cluster and the shared cache; the
// built-in dashboards, Metrics home and the daily data-in check (M2);
// Explore, its rate and its activity rows (M4); displays, their screens'
// API outside /api/v1 and the offline job (M6).
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "metrics")
		svc := &promread.Service{DB: d.DB, Log: log}
		svc.Hooks(&d.Gateway.Hooks)
		m := d.Cfg.Metrics
		limits := promread.Limits{
			MaxRange: m.MaxRange, DashboardMaxPoints: m.DashboardMaxPoints, ExploreMaxPoints: m.ExploreMaxPoints,
			DashboardMaxSeries: m.DashboardMaxSeries, ExploreMaxSeries: m.ExploreMaxSeries, MaxResponseBytes: m.MaxResponseBytes,
			ExploreMaxSamples: m.ExploreMaxSamples,
		}
		reader := &promread.Reader{Instances: svc, Agents: d.Gateway, Dialer: d.Gateway, Log: log, Limits: limits}
		set, err := dashboards.Builtin()
		if err != nil {
			return Wiring{}, err
		}
		dash := &dashboards.API{DB: d.DB, Log: log, Set: set, Reader: reader, Instances: svc, Agents: d.Gateway, Limits: limits}
		job := &dashboards.DataInJob{DB: d.DB, Log: log, Set: set, Reader: reader, Instances: svc, Agents: d.Gateway}
		exp := &explore.API{DB: d.DB, Log: log, Reader: reader, Perm: explore.PermOf(m.ExploreRole), PerMinute: m.ExploreQueriesPerMinute,
			Limits: limits}
		disp := &displays.API{DB: d.DB, Log: log, Set: set, Dash: dash, Issuer: issuerOf(d.Cfg), ProxyHops: d.Cfg.ProxyHops(),
			InsecureCookies: d.Cfg.DevMode && strings.HasPrefix(d.Cfg.PublicURL, "http://")}
		offline := &displays.OfflineJob{DB: d.DB, Log: log}
		return Wiring{
			Modules: []server.Module{&promread.API{DB: d.DB, Log: log, Instances: svc, Agents: d.Gateway, Reader: reader,
				More: []func(chi.Router){dash.Mount, exp.Mount, disp.Mount}}, disp},
			Workers: []Worker{job.Run, offline.Run},
		}, nil
	})
}
