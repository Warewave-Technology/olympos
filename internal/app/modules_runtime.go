package app

import (
	"github.com/Warewave-Technology/olympos/internal/runtimesec"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Runtime detection (docs/design/runtime-security.md › Server): the agents'
// Falco events and sensors, incidents, the API and maintenance.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "runtime")
		svc := &runtimesec.Service{DB: d.DB, Log: log}
		svc.Hooks(&d.Gateway.Hooks)
		api := &runtimesec.API{DB: d.DB, Log: log}
		return Wiring{Modules: []server.Module{api}, Workers: []Worker{svc.RunMaintenance}}, nil
	})
}
