package app

import (
	"context"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/restore"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
)

// gatewayRunners is restore.Runners over the gateway's runner streams on
// this replica.
type gatewayRunners struct{ g *gateway.Gateway }

var _ restore.Runners = gatewayRunners{}

func (r gatewayRunners) Connected(runnerID uuid.UUID) bool { return r.g.RunnerConnected(runnerID) }

func (r gatewayRunners) Start(ctx context.Context, runnerID uuid.UUID, build func(pub []byte) (*pb.StartServer, error)) error {
	return r.g.StartRunnerServer(ctx, runnerID, func(info gateway.RunnerInfo) (*pb.StartServer, error) { return build(info.PublicKey) })
}

func (r gatewayRunners) Stop(ctx context.Context, runnerID uuid.UUID, runID string) error {
	return r.g.StopRunnerServer(ctx, runnerID, runID)
}

func (r gatewayRunners) EngineContext(runnerID uuid.UUID, runID string, cred func(context.Context) (backup.Credential, error)) backup.EngineContext {
	return restorerunner.EngineContextFor(r.g, runnerID, runID, cred)
}

// restoreRunners is how the restore test worker reaches the runners.
func (d *Deps) restoreRunners() restore.Runners { return gatewayRunners{g: d.Gateway} }

// restoreTestEvents hands what runners report (the gateway's runner hooks,
// installed by the restore runner module) to the restore test worker.
func (d *Deps) restoreTestEvents() *restore.RunEvents {
	if d.runEvents == nil {
		d.runEvents = &restore.RunEvents{}
	}
	return d.runEvents
}
