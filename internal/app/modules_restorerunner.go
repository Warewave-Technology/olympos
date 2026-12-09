package app

import (
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/restore"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Restore runners (docs/design/restore-tests.md): the gateway's runner
// hooks (state, the one stream across replicas, duplicate connections; and
// the restore tests' hooks about their runs), the offline alerts, and the
// admin API under /api/v1/restore-runners.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		svc := &restorerunner.Service{DB: d.DB, Gateway: d.Gateway, Log: d.Log.With("component", "restore-runners"),
			OfflineAlertAfter: d.Cfg.RestoreRunners.OfflineAlertAfter, Started: time.Now()}
		if d.InstanceID != uuid.Nil {
			// The stream claim names this process as server_instances does.
			svc.Replica = d.InstanceID.String()
		}
		svc.InstallHooks(&d.Gateway.RunnerHooks)
		// Ready, Failed, Removed and RunningRuns: the runs belong to the
		// restore tests.
		restore.InstallTestHooks(&d.Gateway.RunnerHooks, d.DB, d.restoreTestEvents(), d.Log.With("component", "restore-tests"))
		api := &restorerunner.API{Svc: svc, CA: d.CA, GatewayURL: d.Cfg.AgentGatewayURL, Log: d.Log.With("component", "restore-runners-api")}
		return Wiring{
			Modules: []server.Module{api},
			// The offline check runs on the leader of LockRunnerAlerts.
			Workers: []Worker{svc.RunAlerts},
		}, nil
	})
}
