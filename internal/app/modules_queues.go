package app

import (
	"github.com/Warewave-Technology/olympos/internal/queues"
	"github.com/Warewave-Technology/olympos/internal/queues/nats"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Queues (SPEC §21): the agents' NATS discovery reports and the read API
// (Q1); the collector of the monitoring ports and the maintenance of its
// samples (Q2), each on the leader of its lock; the read API, the time
// series and the subject lookup (Q3); the diagnoses and alerts after each
// collection, and the settings of alerts and collection (Q4).
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "queues")
		svc := &queues.Service{DB: d.DB, Log: log}
		svc.Hooks(&d.Gateway.Hooks)
		q := d.Cfg.Queues
		limits := queues.Limits{Streams: q.MaxStreams, Consumers: q.MaxConsumers, Accounts: q.MaxAccounts, Connections: q.MaxConnections}
		providers := map[string]queues.QueueProvider{nats.Broker: &nats.Provider{Limits: limits}}
		// The config file's values are the defaults; an admin's choice in
		// Settings › Queues is read from the database (Q4).
		settings := &queues.Settings{DB: d.DB, Log: log, Defaults: queues.Collection{Interval: d.Cfg.Queues.Interval,
			SampleRetention: d.Cfg.Queues.SampleRetention, HourlyRetention: d.Cfg.Queues.HourlyRetention}}
		alerts := &queues.Alerts{DB: d.DB, Log: log}
		col := &queues.Collector{
			DB: d.DB, Gateway: d.Gateway, Log: log, Settings: settings, Alerts: alerts, Providers: providers, Limits: limits,
		}
		mnt := &queues.Maintenance{DB: d.DB, Log: log, Settings: settings, Alerts: alerts}
		return Wiring{
			Modules: []server.Module{&queues.API{DB: d.DB, Log: log, Providers: providers, Monitors: col, Settings: settings}},
			Workers: []Worker{col.Run, mnt.Run},
		}, nil
	})
}
