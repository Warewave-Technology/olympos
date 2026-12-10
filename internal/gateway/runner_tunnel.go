package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/tunnel"
)

// StartRunnerServer sends a StartServer on the runner's stream. build makes
// it for that stream: it seals the run's password to info.PublicKey, and
// info.Seq is the StartServer's seq, taken from the stream's counter. No
// other ReconcileList or StartServer goes out between the two, so the
// runner sees them in seq order. The StartServer carries info.Seq whatever
// build set. A build error is returned as is.
func (g *Gateway) StartRunnerServer(ctx context.Context, runnerID uuid.UUID, build func(RunnerInfo) (*pb.StartServer, error)) error {
	s := g.readyRunner(runnerID)
	if s == nil {
		return ErrRunnerOffline
	}
	if err := s.lockSeq(ctx); err != nil {
		return err
	}
	defer s.unlockSeq()
	info := RunnerInfo{RunnerID: runnerID, PublicKey: bytes.Clone(s.publicKey), Seq: s.nextSeq()}
	start, err := build(info)
	if err == nil && start == nil {
		err = errors.New("gateway: build made no StartServer")
	}
	if err != nil {
		return err
	}
	start.Seq = info.Seq
	if err := s.send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Start{Start: start}}); err != nil {
		return ErrRunnerOffline
	}
	return nil
}

// StopRunnerServer asks the runner to remove the server of runID.
func (g *Gateway) StopRunnerServer(ctx context.Context, runnerID uuid.UUID, runID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s := g.readyRunner(runnerID)
	if s == nil {
		return ErrRunnerOffline
	}
	if err := s.send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Stop{Stop: &pb.StopServer{RunId: runID}}}); err != nil {
		return ErrRunnerOffline
	}
	return nil
}

// DialRunner opens a tunnel to the server of runID on the runner. The
// runner connects only to that run's relay, never to an address of the
// server's choosing. It mirrors Dial: the runner attaches with Tunnel
// within dialTimeout, or rejects the tunnel.
func (g *Gateway) DialRunner(ctx context.Context, runnerID uuid.UUID, runID string, opt DialOptions) (Conn, error) {
	s := g.readyRunner(runnerID)
	if s == nil {
		return nil, ErrRunnerOffline
	}
	tunnelID := uuid.NewString()
	p, err := s.reserve(tunnelID, g.Limits.MaxTunnels, opt.Compressed)
	if err != nil {
		return nil, err
	}
	if err := s.send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_OpenTunnel{OpenTunnel: &pb.RunnerOpenTunnel{
		TunnelId: tunnelID, RunId: runID, Compressed: opt.Compressed,
	}}}); err != nil {
		s.release(tunnelID)
		return nil, ErrRunnerOffline
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	select {
	case c := <-p.ready:
		return c, nil
	case reason := <-p.rejected:
		s.release(tunnelID)
		return nil, fmt.Errorf("%w: %s", ErrTunnelRejected, reason)
	case <-s.ctx.Done():
		s.release(tunnelID)
		return nil, ErrRunnerOffline
	case <-ctx.Done():
		s.release(tunnelID)
		// The runner may have attached just as we gave up.
		select {
		case c := <-p.ready:
			_ = c.Close()
		default:
		}
		return nil, fmt.Errorf("open tunnel: %w", ctx.Err())
	}
}

func (s *runnerSession) reserve(id string, max int, compressed bool) (*pendingTunnel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open >= max {
		return nil, ErrTooManyTunnels
	}
	p := &pendingTunnel{compressed: compressed, ready: make(chan Conn, 1), rejected: make(chan string, 1)}
	s.pending[id] = p
	s.open++
	return p, nil
}

func (s *runnerSession) release(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pending[id]; ok {
		delete(s.pending, id)
		s.open--
	}
}

// attach claims the pending tunnel id for a Tunnel stream: once only.
func (s *runnerSession) attach(id string) *pendingTunnel {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[id]
	if p == nil || p.attached {
		return nil
	}
	p.attached = true
	return p
}

// rejectTunnel hands the runner's refusal to the pending DialRunner of id.
// It reports whether the tunnel was pending on this stream.
func (s *runnerSession) rejectTunnel(id, reason string) bool {
	s.mu.Lock()
	p := s.pending[id]
	s.mu.Unlock()
	if p == nil {
		return false
	}
	select {
	case p.rejected <- reason:
	default:
	}
	return true
}

// runnerTunnelLimits are RunnerTunnelLimits, or runnerwire's when unset:
// the limits the runner's end uses too.
func (g *Gateway) runnerTunnelLimits() tunnel.Limits {
	if g.RunnerTunnelLimits == (tunnel.Limits{}) {
		return tunnel.Limits{Idle: runnerwire.TunnelIdle, Lifetime: runnerwire.TunnelLifetime}
	}
	return g.RunnerTunnelLimits
}

// Tunnel attaches a runner-opened tunnel stream to a pending DialRunner.
// The tunnel id must be pending on this runner's own stream: an id of
// another runner, an unknown one or one already attached is NotFound. The
// tunnel ends with the runner's stream (a revoke drops both).
func (r *runnerServer) Tunnel(stream pb.RunnerGateway_TunnelServer) error {
	g := r.g
	runnerID, _, err := g.checkRunnerIdentity(stream.Context(), false)
	if err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	g.mu.Lock()
	s := g.runners[runnerID]
	g.mu.Unlock()
	var p *pendingTunnel
	if s != nil {
		p = s.attach(first.TunnelId)
	}
	if p == nil {
		return status.Error(codes.NotFound, "unknown tunnel")
	}
	defer s.release(first.TunnelId)

	app, ours := net.Pipe()
	c := &tunnelConn{Conn: app, counters: &tunnel.Counters{}}
	select {
	case p.ready <- c:
	default:
		return status.Error(codes.Aborted, "dial abandoned")
	}
	// The tunnel ends with the runner's stream: the dialer's side is
	// closed, and the bridge stops reading, whatever the runner does.
	stop := context.AfterFunc(s.ctx, func() { _ = ours.Close() })
	defer stop()
	handlerDone := make(chan struct{})
	defer close(handlerDone)
	// The first frame may already carry data.
	pre := &prefixStream{AgentGateway_TunnelServer: stream, first: first}
	in := &endingStream{Stream: pre, frames: make(chan recvResult), end: s.ctx.Done()}
	go in.pump(handlerDone)
	err = tunnel.Bridge(ours, in, p.compressed, g.runnerTunnelLimits(), c.counters, nil)
	if err != nil && !errors.Is(err, context.Canceled) {
		g.Log.Debug("runner tunnel closed with error", "runner_id", runnerID, "err", err)
	}
	return nil
}

type recvResult struct {
	f   *pb.TunnelFrame
	err error
}

// endingStream is a tunnel stream whose Recv also ends when end is closed,
// so that a Bridge on it returns although the peer keeps the stream open.
// pump reads the stream; it stops at the stream's end, or once the handler
// returned (a Recv then fails, as for the Connect streams).
type endingStream struct {
	tunnel.Stream
	frames chan recvResult
	end    <-chan struct{}
}

func (e *endingStream) pump(handlerDone <-chan struct{}) {
	for {
		f, err := e.Stream.Recv()
		select {
		case e.frames <- recvResult{f, err}:
		case <-handlerDone:
			return
		}
		if err != nil {
			return
		}
	}
}

func (e *endingStream) Recv() (*pb.TunnelFrame, error) {
	select {
	case r := <-e.frames:
		return r.f, r.err
	case <-e.end:
		return nil, status.Error(codes.Aborted, "runner stream closed")
	}
}
