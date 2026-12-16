package app

import (
	"github.com/Warewave-Technology/olympos/internal/queues"
	"github.com/Warewave-Technology/olympos/internal/queues/nats"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Queues (SPEC §21): the agents' NATS discovery reports and the read API
// (Q1); the collector of the monitoring ports and the maintenance of its
// samples (Q2), each on the leader of its lock; the read API, the time
// series and the subject lookup (Q3).
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "queues")
		svc := &queues.Service{DB: d.DB, Log: log}
		svc.Hooks(&d.Gateway.Hooks)
		providers := map[string]queues.QueueProvider{nats.Broker: &nats.Provider{}}
		col := &queues.Collector{
			DB: d.DB, Gateway: d.Gateway, Log: log, Interval: d.Cfg.Queues.Interval, Providers: providers,
		}
		mnt := &queues.Maintenance{DB: d.DB, Log: log, SampleRetention: d.Cfg.Queues.SampleRetention,
			HourlyRetention: d.Cfg.Queues.HourlyRetention}
		return Wiring{
			Modules: []server.Module{&queues.API{DB: d.DB, Log: log, Providers: providers, Monitors: col,
				SampleRetention: d.Cfg.Queues.SampleRetention, HourlyRetention: d.Cfg.Queues.HourlyRetention}},
			Workers: []Worker{col.Run, mnt.Run},
		}, nil
	})
}
