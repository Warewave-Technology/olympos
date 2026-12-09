//go:build dev

package restorerunner_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/tunnel"
)

// EngineContextFor dials the run's server through the runner: a compressed
// tunnel for that run id, plaintext inside it (UseTLS false), the run's
// credential, and a conn whose addresses are host:port TCP addresses (ch-go
// sends LocalAddr as the query's initial address).
func TestEngineContextFor(t *testing.T) {
	x := newAPIEnv(t)
	rg := x.grpcRunner()
	created := x.add("r1")
	cert, err := enrollCert(rg, token(t, created.Command))
	if err != nil {
		t.Fatal(err)
	}
	runnerID := uuid.MustParse(created.Runner.ID)
	runID := uuid.NewString()
	cred := func(context.Context) (backup.Credential, error) {
		return backup.Credential{Username: "olympos_admin", Secret: []byte("pw")}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ec := restorerunner.EngineContextFor(x.Gateway, runnerID, runID, cred)
	if ec.UseTLS || ec.TrustSystemRoots || ec.Test || ec.Target.ID != runID || string(ec.Options) != "{}" {
		t.Fatalf("engine context %+v", ec)
	}
	if c, err := ec.Credential(ctx); err != nil || c.Username != "olympos_admin" || string(c.Secret) != "pw" {
		t.Fatalf("credential %+v %v", c, err)
	}
	// Offline: no tunnel, and a nil conn (not a typed nil).
	if c, err := ec.Dial(ctx); !errors.Is(err, gateway.ErrRunnerOffline) || c != nil {
		t.Fatalf("dial offline: %v %v", c, err)
	}

	c := x.dial(cert)
	st, m, err := connect(ctx, c)
	if err != nil || m.GetReconcile() == nil {
		t.Fatalf("connect: %v %v", m, err)
	}
	type dialed struct {
		c   net.Conn
		err error
	}
	pending := make(chan dialed, 1)
	go func() {
		c, err := ec.Dial(ctx)
		pending <- dialed{c, err}
	}()
	var ot *pb.RunnerOpenTunnel
	for ot == nil {
		m, err := st.Recv()
		if err != nil {
			t.Fatal(err)
		}
		ot = m.GetOpenTunnel()
	}
	if ot.RunId != runID || !ot.Compressed || ot.TunnelId == "" {
		t.Fatalf("open tunnel %v", ot)
	}
	ts, err := c.Tunnel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Send(&pb.TunnelFrame{TunnelId: ot.TunnelId}); err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(a, a) }()
	go func() { _ = tunnel.Bridge(b, ts, ot.Compressed, tunnel.Limits{}, nil, func() { _ = ts.CloseSend() }) }()
	d := <-pending
	if d.err != nil {
		t.Fatal(d.err)
	}
	defer d.c.Close()
	for _, addr := range []net.Addr{d.c.LocalAddr(), d.c.RemoteAddr()} {
		if _, ok := addr.(*net.TCPAddr); !ok {
			t.Fatalf("address %T %v, want *net.TCPAddr", addr, addr)
		}
		if _, port, err := net.SplitHostPort(addr.String()); err != nil || port == "" {
			t.Fatalf("address %q is not host:port", addr)
		}
	}
	msg := []byte(strings.Repeat("through the runner's tunnel ", 8))
	if _, err := d.c.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	_ = d.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(d.c, buf); err != nil || !bytes.Equal(buf, msg) {
		t.Fatalf("echo %q %v", buf, err)
	}
}
