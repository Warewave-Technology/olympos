package app

import (
	"os"

	"github.com/Warewave-Technology/olympos/internal/clouds"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Clouds (SPEC §22): the Azure connection, its check and self-check, the
// inventory collector and its retention, each on the leader of its lock,
// and the API. Nothing calls Azure until an admin connects it.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "clouds")
		c := d.Cfg.Clouds
		svc := &clouds.Service{DB: d.DB, Log: log, Envelope: d.Envelope,
			Settings: &clouds.Settings{DB: d.DB, Defaults: clouds.Collection{InventoryInterval: c.InventoryInterval, MaxResources: c.MaxResources,
				PostureInterval: c.PostureInterval, ChangesInterval: c.ChangesInterval, CostInterval: c.CostInterval}},
			// Clouds never uses the server's own identities (SPEC §22.2).
			ServerClientIDs: []string{d.Cfg.KeyVault.ManagedIdentityClientID, os.Getenv("AZURE_CLIENT_ID"), d.Cfg.Entra.ClientID},
		}
		col := &clouds.Collector{Service: svc}
		pos := &clouds.Posture{Service: svc}
		chg := &clouds.Changes{Service: svc}
		cst := &clouds.Cost{Service: svc}
		mnt := &clouds.Maintenance{DB: d.DB, Log: log, Retention: c.InventoryRetention}
		return Wiring{
			Modules: []server.Module{&clouds.API{Service: svc}},
			Workers: []Worker{col.Run, col.RunCheck, pos.Run, chg.Run, cst.Run, mnt.Run},
		}, nil
	})
}
