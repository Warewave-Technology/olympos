package restorerunner

import (
	"context"
	"encoding/json"
	"net"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/gateway"
)

// EngineContextFor is the EngineContext of the test server of runID on the
// runner runnerID: what a restore test hands an engine to restore into,
// and check, that server.
//
// Dial opens a compressed tunnel through the runner's stream
// (Gateway.DialRunner). The runner connects it only to that run's relay,
// inside the server's network namespace, never to an address of the
// server's choosing. The tunnel's conn reports 127.0.0.1 TCP addresses, as
// ch-go and pgx need.
//
// UseTLS is false: the test server has no network and no TLS, the
// gateway's mutual TLS protects the wire up to the runner, and no
// tls.missing finding is opened for it. cred returns the run's login, the
// admin user and the password sealed to the runner in its StartServer.
func EngineContextFor(g *gateway.Gateway, runnerID uuid.UUID, runID string, cred func(ctx context.Context) (backup.Credential, error)) backup.EngineContext {
	return backup.EngineContext{
		Target:     backup.TargetInfo{ID: runID},
		UseTLS:     false,
		Credential: cred,
		Options:    json.RawMessage(`{}`),
		Dial: func(ctx context.Context) (net.Conn, error) {
			c, err := g.DialRunner(ctx, runnerID, runID, gateway.DialOptions{Compressed: true})
			if err != nil {
				// Not a typed nil in the interface.
				return nil, err
			}
			return c, nil
		},
	}
}
