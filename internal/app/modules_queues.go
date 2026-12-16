package app

import (
	"github.com/Warewave-Technology/olympos/internal/queues"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Queues (SPEC §21): the agents' NATS discovery reports and the read API.
// Q1: discovery and Settings › Queues; the collector follows in Q2.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "queues")
		svc := &queues.Service{DB: d.DB, Log: log}
		svc.Hooks(&d.Gateway.Hooks)
		return Wiring{Modules: []server.Module{&queues.API{DB: d.DB, Log: log}}}, nil
	})
}
