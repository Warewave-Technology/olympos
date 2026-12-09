package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/pki"
)

// The adapter goes to the gateway's runner streams of this replica: with
// none, the runner is not connected and every call says so; build is never
// called. The run events are one per server.
func TestRunnersAdapterWithoutStream(t *testing.T) {
	g := gateway.New(nil, pki.NewForTest(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	d := &Deps{Gateway: g}
	r := d.restoreRunners()
	ctx := context.Background()
	id := uuid.New()
	if r.Connected(id) {
		t.Fatal("connected without a stream")
	}
	built := false
	if err := r.Start(ctx, id, func([]byte) (*pb.StartServer, error) { built = true; return &pb.StartServer{}, nil }); !errors.Is(err, gateway.ErrRunnerOffline) || built {
		t.Fatalf("start: %v (built %v)", err, built)
	}
	if err := r.Stop(ctx, id, uuid.NewString()); !errors.Is(err, gateway.ErrRunnerOffline) {
		t.Fatalf("stop: %v", err)
	}
	ec := r.EngineContext(id, "run-1", func(context.Context) (backup.Credential, error) { return backup.Credential{}, nil })
	if ec.UseTLS || ec.Target.ID != "run-1" {
		t.Fatalf("engine context %+v", ec)
	}
	if c, err := ec.Dial(ctx); !errors.Is(err, gateway.ErrRunnerOffline) || c != nil {
		t.Fatalf("dial: %v %v", c, err)
	}
	if d.restoreTestEvents() == nil || d.restoreTestEvents() != d.restoreTestEvents() {
		t.Fatal("run events not shared")
	}
}
