package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/tunnel"
)

// runnerTunnelLimits bound the runner's end of a tunnel, as the gateway
// bounds its own.
var runnerTunnelLimits = tunnel.Limits{Idle: runnerwire.TunnelIdle, Lifetime: runnerwire.TunnelLifetime}

// DialRun connects to the database of a ready run through its relay's
// db.sock. An unknown run is an error.
func (r *Runs) DialRun(runID string) (net.Conn, error) {
	r.mu.Lock()
	rn := r.runs[runID]
	ok := rn != nil && rn.state == stateReady
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown run %q", runID)
	}
	return net.DialTimeout("unix", filepath.Join(rn.paths.SocketDir, "db.sock"), dockerTimeout)
}

// openTunnel bridges a tunnel of the server to a run's database. The
// server names a run, never an address.
func (r *Runs) openTunnel(ctx context.Context, ot *pb.RunnerOpenTunnel, send func(*pb.RunnerMessage) error) {
	reject := func(reason string) {
		r.log.Warn("tunnel rejected", "tunnel_id", ot.TunnelId, "run_id", ot.RunId, "reason", reason)
		r.emit(send, &pb.RunnerMessage{Msg: &pb.RunnerMessage_TunnelRejected{TunnelRejected: &pb.TunnelRejected{TunnelId: ot.TunnelId, Reason: reason}}})
	}
	if r.state(ot.RunId) != stateReady {
		reject("unknown run")
		return
	}
	open := tunnelOpenerFrom(ctx)
	if open == nil {
		reject("tunnel stream failed")
		return
	}
	r.wg.Go(func() {
		local, err := r.DialRun(ot.RunId)
		if err != nil {
			reject("connect failed")
			return
		}
		defer local.Close()
		tctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(r.ctx, cancel)()
		st, err := open(tctx)
		if err == nil {
			err = st.Send(&pb.TunnelFrame{TunnelId: ot.TunnelId})
		}
		if err != nil {
			reject("tunnel stream failed")
			return
		}
		r.emit(send, &pb.RunnerMessage{Msg: &pb.RunnerMessage_TunnelAccepted{TunnelAccepted: &pb.TunnelAccepted{TunnelId: ot.TunnelId}}})
		if err := tunnel.Bridge(local, st, ot.Compressed, runnerTunnelLimits, nil, func() { _ = st.CloseSend() }); err != nil && tctx.Err() == nil {
			r.log.Debug("tunnel closed", "tunnel_id", ot.TunnelId, "err", err)
		}
	})
}

// serveIngest listens on the run's ingest.sock, where the relay hands the
// database's connections to 127.0.0.1:<ingest port>, and pipes each to the
// ingest endpoint of runner.yaml: the only address a run may reach.
func (r *Runs) serveIngest(ctx context.Context, rn *run) error {
	sock := filepath.Join(rn.paths.SocketDir, "ingest.sock")
	if err := os.Remove(sock); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	// The run dir is the access boundary; the relay runs as the remapped
	// root and must be able to connect.
	if err := os.Chmod(sock, 0o666); err != nil {
		l.Close()
		return err
	}
	rn.ingest = l
	target := net.JoinHostPort(r.cfg.Ingest.Host, fmt.Sprint(r.cfg.Ingest.Port))
	r.wg.Go(func() {
		defer l.Close()
		stop := context.AfterFunc(ctx, func() { l.Close() })
		defer stop()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			r.wg.Go(func() {
				d := net.Dialer{Timeout: dockerTimeout}
				t, err := d.DialContext(ctx, "tcp", target)
				if err != nil {
					c.Close()
					r.log.Warn("cannot reach the ingest endpoint", "run_id", rn.id, "err", err)
					return
				}
				pipe(ctx, c, t)
			})
		}
	})
	return nil
}
