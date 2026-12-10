package runner

import (
	"context"
	"crypto/hpke"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/synthetic/spec"
)

const (
	// SilenceAfter closes a stream on which nothing arrived for this long.
	// The server pings every 15 s and drops a silent runner after the same
	// time (gateway.OfflineAfter).
	SilenceAfter = 60 * time.Second
	minBackoff   = time.Second
	maxBackoff   = time.Minute
	// lastConnectedEvery is how often the last-connection time is stored.
	lastConnectedEvery = time.Minute
	// capacityEvery is how often the runner reports its free capacity.
	capacityEvery = time.Minute
	// streamCloseWait bounds how long the runner waits for the server to
	// end a stream it closed before a renewal.
	streamCloseWait = 10 * time.Second
)

var (
	errSilent          = errors.New("no traffic from the server")
	errIdentityChanged = errors.New("runner certificate renewed")
	errRenewing        = errors.New("stream closed for a certificate renewal")
	errStreamClosed    = errors.New("stream closed")
)

// RunHandler does the work the server asks for: it starts and removes the
// restore servers (Task 9). The client calls it from one goroutine per
// stream, in the order the messages arrived; Handle must return promptly
// (long work goes on its own goroutine, with results sent through send).
type RunHandler interface {
	// Hello is called once per stream, before the stream is opened. It
	// fills capacity, Docker information and the ids of the runs the runner
	// still has. The client sets the stream's HPKE key. Hello resets the
	// handler's per-stream state (it waits for the server's ReconcileList).
	Hello(ctx context.Context) (*pb.RunnerHello, error)
	// Handle is called for each message of the server except Ping, which
	// the client answers. priv is the stream's key, which opens the run's
	// sealed credentials. send puts a message on this stream, and fails
	// once the stream has ended: results are never sent on another stream.
	Handle(ctx context.Context, priv hpke.PrivateKey, m *pb.ServerRunnerMessage, send func(*pb.RunnerMessage) error)
	// Capacity reports the VM's free capacity.
	Capacity(ctx context.Context) (*pb.RunnerCapacity, error)
}

// tunnelStream is a Tunnel stream the runner opened.
type tunnelStream interface {
	Send(*pb.TunnelFrame) error
	Recv() (*pb.TunnelFrame, error)
	CloseSend() error
}

// tunnelOpener opens a Tunnel stream on the current Connect stream's
// connection. The client puts it in the ctx it gives RunHandler.Handle.
type tunnelOpener func(ctx context.Context) (tunnelStream, error)

type tunnelOpenerKey struct{}

func withTunnelOpener(ctx context.Context, f tunnelOpener) context.Context {
	return context.WithValue(ctx, tunnelOpenerKey{}, f)
}

// tunnelOpenerFrom returns the opener in ctx, or nil.
func tunnelOpenerFrom(ctx context.Context) tunnelOpener {
	f, _ := ctx.Value(tunnelOpenerKey{}).(tunnelOpener)
	return f
}

// Client is olympos-runner's connection to the Olympos gateway. It dials
// RunnerGateway.Connect with the runner identity and, for each stream,
// makes a new HPKE key pair whose public half goes in the RunnerHello.
type Client struct {
	cfg   Config
	ident *Identity
	runs  RunHandler
	log   *slog.Logger

	// Test seams.
	silence    time.Duration
	minBackoff time.Duration
	capacity   time.Duration

	connected atomic.Bool
}

// NewClient returns a client for cfg.
func NewClient(cfg Config, ident *Identity, runs RunHandler, log *slog.Logger) *Client {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Client{cfg: cfg, ident: ident, runs: runs, log: log, silence: SilenceAfter, minBackoff: minBackoff, capacity: capacityEvery}
}

// Connected reports whether a stream is open.
func (c *Client) Connected() bool { return c.connected.Load() }

// Run keeps a stream open until ctx ends (it then returns nil). It dials
// again after a failure, waiting 1 s to 1 min with jitter. It returns an
// error, and does not dial again, when the certificate has expired: a
// runner offline longer than its certificate must enroll again.
func (c *Client) Run(ctx context.Context) error {
	backoff := c.minBackoff
	for {
		if c.ident.Expired() {
			return fmt.Errorf("%w (expired %s)", ErrCertExpired, c.ident.NotAfter().UTC().Format(time.RFC3339))
		}
		pool, err := loadCAPool(c.cfg.CAFile)
		if err != nil {
			return err
		}
		// A renewal closes the stream first and holds the next one until
		// the new certificate is in use.
		stop, err := c.ident.enterStream(ctx)
		if err != nil {
			return nil
		}
		if c.ident.Expired() {
			c.ident.leaveStream()
			continue
		}
		changed := c.ident.Changed()
		start := time.Now()
		err = c.stream(ctx, pool, changed, stop)
		c.ident.leaveStream()
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errRenewing) {
			c.log.Info("stream closed for the certificate renewal")
			backoff = c.minBackoff
			continue
		}
		if errors.Is(err, errIdentityChanged) {
			// The server accepts only the newest certificate, and the
			// stream of the old one has closed: dial again at once.
			c.log.Info("reconnecting with the renewed certificate")
			backoff = c.minBackoff
			continue
		}
		if status.Code(err) == codes.AlreadyExists {
			// The server still counts a stream of ours (a half-open one):
			// it goes when the server notices.
			c.log.Warn("the server refused the stream: this runner is still connected", "err", err)
		} else {
			c.log.Warn("runner stream ended", "err", err)
		}
		if time.Since(start) > time.Minute {
			backoff = c.minBackoff
		}
		wait := backoff + time.Duration(mrand.Int64N(int64(backoff/2)+1))
		if !sleep(ctx, wait) {
			return nil
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// runnerStream is one Connect stream.
type runnerStream struct {
	ctx    context.Context
	mu     sync.Mutex
	stream pb.RunnerGateway_ConnectClient
	closed bool // guarded by mu: the runner half-closed the stream
}

// send sends m unless the stream has ended or is closing: a result goes
// out on the stream its run came on, or not at all.
func (s *runnerStream) send(m *pb.RunnerMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if s.closed {
		return errStreamClosed
	}
	return s.stream.Send(m)
}

// closeSend half-closes the stream: the server sees its end.
func (s *runnerStream) closeSend() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		_ = s.stream.CloseSend()
	}
}

// end closes the stream and waits until the server has ended it, at most
// streamCloseWait, then cancels it. The server releases its hold on the
// runner before it ends the stream, so a renewal after end is not refused
// for this stream. Messages that arrive meanwhile are dropped.
func (s *runnerStream) end(cancel context.CancelFunc, msgs <-chan *pb.ServerRunnerMessage, recvDone <-chan struct{}) {
	s.closeSend()
	t := time.NewTimer(streamCloseWait)
	defer t.Stop()
	for {
		select {
		case <-msgs:
		case <-recvDone:
			cancel()
			return
		case <-t.C:
			cancel()
			<-recvDone
			return
		}
	}
}

// stream runs one Connect stream until it fails, ctx ends, a renewal wants
// it closed (stop) or the certificate is renewed.
func (c *Client) stream(ctx context.Context, pool *x509.CertPool, changed, stop <-chan struct{}) error {
	// The stream's key: made for this stream only, kept in memory only and
	// dropped when the stream ends, so a password sealed to it cannot be
	// opened after a reconnect.
	priv, err := spec.GenerateKey()
	if err != nil {
		return err
	}
	// A new stream is a new stream for the handler, which resets its
	// per-stream state. It is asked before the dial: the gateway waits only
	// 30 s for the hello once the stream is open.
	hello, err := c.runs.Hello(ctx)
	if err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	if hello == nil {
		hello = &pb.RunnerHello{}
	}
	if hello.Version == "" {
		hello.Version = Version
	}
	hello.HpkePublicKey = priv.PublicKey().Bytes()
	select {
	case <-stop:
		return errRenewing
	default:
	}

	tlsCfg := &tls.Config{
		MinVersion:           tls.VersionTLS13,
		RootCAs:              pool,
		ServerName:           c.cfg.serverName(),
		GetClientCertificate: c.ident.GetClientCertificate,
	}
	conn, err := grpc.NewClient(c.cfg.Server,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithUserAgent("olympos-runner/"+Version),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}),
	)
	if err != nil {
		return err
	}
	defer conn.Close()

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	gw := pb.NewRunnerGatewayClient(conn)
	// The handler opens its tunnels on this stream's connection: a tunnel
	// never outlives the stream its RunnerOpenTunnel came on.
	sctx = withTunnelOpener(sctx, func(ctx context.Context) (tunnelStream, error) { return gw.Tunnel(ctx) })
	st, err := gw.Connect(sctx)
	if err != nil {
		return err
	}
	s := &runnerStream{ctx: sctx, stream: st}
	// The hello goes first, at once.
	if err := s.send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_Hello{Hello: hello}}); err != nil {
		if errors.Is(err, io.EOF) {
			// The gateway ended the stream first (a refused or revoked
			// identity): its status comes with Recv.
			_, err = st.Recv()
		}
		return err
	}
	defer c.connected.Store(false)
	attached := false
	go c.reportCapacity(sctx, s)

	msgs := make(chan *pb.ServerRunnerMessage)
	recvErr := make(chan error, 1)
	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		for {
			m, err := st.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			select {
			case msgs <- m:
			case <-sctx.Done():
				return
			}
		}
	}()
	idle := time.NewTimer(c.silence)
	defer idle.Stop()
	var lastStored time.Time
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stop:
			// A renewal: the server refuses it while this stream holds
			// the runner.
			s.end(cancel, msgs, recvDone)
			return errRenewing
		case <-changed:
			// Ending the stream and waiting for it to close: the gateway
			// refuses a second stream while it counts the first.
			s.end(cancel, msgs, recvDone)
			return errIdentityChanged
		case err := <-recvErr:
			return err
		case <-idle.C:
			return errSilent
		case m := <-msgs:
			idle.Reset(c.silence)
			if !attached {
				attached = true
				c.connected.Store(true)
				c.log.Info("connected to olympos", "server", c.cfg.Server, "runner_id", c.ident.RunnerID(), "serial", c.ident.Serial())
			}
			if time.Since(lastStored) >= lastConnectedEvery {
				lastStored = time.Now()
				if err := c.ident.touchLastConnected(lastStored); err != nil {
					c.log.Debug("cannot store the last connection time", "err", err)
				}
			}
			if p, ok := m.Msg.(*pb.ServerRunnerMessage_Ping); ok {
				if p.Ping == nil {
					continue
				}
				if err := s.send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_Pong{Pong: &pb.Pong{UnixNano: p.Ping.UnixNano}}}); err != nil {
					return err
				}
				continue
			}
			c.runs.Handle(sctx, priv, m, s.send)
		}
	}
}

// capacityNotifier is a RunHandler that says when a capacity report is
// due before the next tick (Runs: when the quota self-test has ended).
type capacityNotifier interface {
	CapacityChanged() <-chan struct{}
}

// reportCapacity sends the runner's free capacity every c.capacity while the
// stream is up, and at once when the handler says one is due. A failed
// reading is logged and skipped.
func (c *Client) reportCapacity(ctx context.Context, s *runnerStream) {
	t := time.NewTicker(c.capacity)
	defer t.Stop()
	var due <-chan struct{}
	if n, ok := c.runs.(capacityNotifier); ok {
		due = n.CapacityChanged()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-due:
		}
		cp, err := c.runs.Capacity(ctx)
		if err != nil || cp == nil {
			c.log.Warn("cannot read the runner's capacity", "err", err)
			continue
		}
		if err := s.send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_Capacity{Capacity: cp}}); err != nil {
			return
		}
	}
}
