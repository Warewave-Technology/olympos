package runner

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
)

func TestClientSendsHelloAndAnswersPing(t *testing.T) {
	type seen struct {
		hello *pb.RunnerHello
		pong  *pb.Pong
	}
	got := make(chan seen, 4)
	f := &fakeServer{}
	f.connect = func(_ int, st pb.RunnerGateway_ConnectServer) error {
		m, err := st.Recv()
		if err != nil {
			return err
		}
		if err := st.Send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Reconcile{Reconcile: &pb.ReconcileList{Seq: 1, RunIds: []string{"run-1"}}}}); err != nil {
			return err
		}
		if err := st.Send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Ping{Ping: &pb.Ping{UnixNano: 4242}}}); err != nil {
			return err
		}
		p, err := st.Recv()
		if err != nil {
			return err
		}
		got <- seen{hello: m.GetHello(), pong: p.GetPong()}
		<-st.Context().Done()
		return nil
	}
	addr, ca := startFake(t, f)
	cfg, ident := fakeSetup(t, addr, ca)
	h := newFakeHandler()
	c := NewClient(cfg, ident, h, discardLog())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	var s seen
	select {
	case s = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no hello and pong")
	}
	if s.hello == nil || s.hello.Version != Version || s.hello.DockerVersion != "29.1.3" || s.hello.Cpus != 4 ||
		!s.hello.DockerUserns || !s.hello.QuotaOk || len(s.hello.RunIds) != 1 {
		t.Fatalf("hello = %v", s.hello)
	}
	if len(s.hello.HpkePublicKey) != 32 {
		t.Fatalf("hpke_public_key is %d bytes, want a raw X25519 key", len(s.hello.HpkePublicKey))
	}
	if s.pong == nil || s.pong.UnixNano != 4242 {
		t.Fatalf("pong = %v", s.pong)
	}
	// The handler sees the ReconcileList, with the stream's key, and not the
	// Ping.
	select {
	case m := <-h.got:
		if m.GetReconcile().GetSeq() != 1 {
			t.Fatalf("handler got %v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler saw no message")
	}
	h.mu.Lock()
	if len(h.keys) != 1 || !bytes.Equal(h.keys[0].PublicKey().Bytes(), s.hello.HpkePublicKey) {
		t.Fatal("the handler's key is not the hello's")
	}
	h.mu.Unlock()
	select {
	case m := <-h.got:
		t.Fatalf("handler got an extra message: %v", m)
	case <-time.After(50 * time.Millisecond):
	}
	if !c.Connected() {
		t.Fatal("not connected")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if c.Connected() {
		t.Fatal("still connected")
	}
}

func TestClientReconnectsWithBackoff(t *testing.T) {
	keys := make(chan string, 8)
	f := &fakeServer{}
	f.connect = func(n int, st pb.RunnerGateway_ConnectServer) error {
		m, err := st.Recv()
		if err != nil {
			return err
		}
		keys <- string(m.GetHello().GetHpkePublicKey())
		switch n {
		case 1:
			return status.Error(codes.Unavailable, "restarting")
		case 2:
			// A half-open stream is still counted: retried like any
			// other failure.
			return status.Error(codes.AlreadyExists, "this runner is already connected")
		case 3:
			return status.Error(codes.PermissionDenied, "runner certificate superseded")
		}
		_ = st.Send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Reconcile{Reconcile: &pb.ReconcileList{Seq: 1}}})
		<-st.Context().Done()
		return nil
	}
	addr, ca := startFake(t, f)
	cfg, ident := fakeSetup(t, addr, ca)
	h := newFakeHandler()
	c := NewClient(cfg, ident, h, discardLog())
	c.minBackoff = 40 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	waitFor(t, "the fourth stream", 10*time.Second, func() bool { return c.Connected() })
	if f.count() != 4 || h.helloCount() != 4 {
		t.Fatalf("streams %d, handler hellos %d, want 4 each", f.count(), h.helloCount())
	}
	// Waits grow: 40 ms, 80 ms, 160 ms, each with up to 50% jitter, never
	// shorter than the base.
	f.mu.Lock()
	times := append([]time.Time(nil), f.times...)
	f.mu.Unlock()
	for i, min := range []time.Duration{40 * time.Millisecond, 80 * time.Millisecond, 160 * time.Millisecond} {
		if gap := times[i+1].Sub(times[i]); gap < min {
			t.Errorf("gap %d = %v, want at least %v", i, gap, min)
		}
	}
	// A new HPKE key per stream.
	seenKeys := map[string]bool{}
	for len(keys) > 0 {
		seenKeys[<-keys] = true
	}
	if len(seenKeys) != 4 {
		t.Fatalf("%d distinct keys for 4 streams", len(seenKeys))
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestClientEndsSilentStream(t *testing.T) {
	f := &fakeServer{}
	f.connect = func(_ int, st pb.RunnerGateway_ConnectServer) error {
		if _, err := st.Recv(); err != nil {
			return err
		}
		<-st.Context().Done() // never says anything
		return nil
	}
	addr, ca := startFake(t, f)
	cfg, ident := fakeSetup(t, addr, ca)
	c := NewClient(cfg, ident, newFakeHandler(), discardLog())
	c.silence = 100 * time.Millisecond
	c.minBackoff = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	waitFor(t, "a second stream after the silence", 5*time.Second, func() bool { return f.count() >= 2 })
	cancel()
	<-done
}

func TestExpiredIdentityAsksForReenroll(t *testing.T) {
	f := &fakeServer{connect: func(int, pb.RunnerGateway_ConnectServer) error {
		t.Error("an expired runner dialed")
		return nil
	}}
	addr, ca := startFake(t, f)
	cfg := testConfig(t, addr)
	if err := writeFileAtomic2(cfg.CAFile, caPEM(ca)); err != nil {
		t.Fatal(err)
	}
	selfSignedIdentity(t, cfg, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))

	ident, err := LoadIdentity(cfg.IdentityDir)
	if !errors.Is(err, ErrCertExpired) {
		t.Fatalf("LoadIdentity err = %v, want ErrCertExpired", err)
	}
	c := NewClient(cfg, ident, newFakeHandler(), discardLog())
	done := make(chan error, 1)
	go func() { done <- c.Run(context.Background()) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "re-enroll") {
			t.Fatalf("Run = %v, want an error that says re-enroll", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run kept looping on an expired certificate")
	}
	if f.count() != 0 {
		t.Fatalf("%d connections", f.count())
	}
}

func TestClientAgainstGateway(t *testing.T) {
	e := startGateway(t)
	id, token := e.newRunner(t)
	cfg := e.config(t)
	ident, err := Enroll(context.Background(), cfg, caPEM(e.ca), token, "v-test")
	if err != nil {
		t.Fatal(err)
	}
	h := newFakeHandler()
	c := NewClient(cfg, ident, h, discardLog())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	// The gateway accepts the hello and sends the first ReconcileList.
	select {
	case m := <-h.got:
		if m.GetReconcile() == nil || m.GetReconcile().Seq != 1 {
			t.Fatalf("first message %v, want ReconcileList seq 1", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no ReconcileList")
	}
	waitFor(t, "runner online", 5*time.Second, func() bool { return e.gw.RunnerConnected(id) && c.Connected() })
	if when, ok := LastConnected(cfg.IdentityDir); !ok || time.Since(when) > time.Minute {
		t.Fatalf("last connection %v %v", when, ok)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestClientSendsCapacity(t *testing.T) {
	got := make(chan *pb.RunnerCapacity, 8)
	f := &fakeServer{}
	f.connect = func(_ int, st pb.RunnerGateway_ConnectServer) error {
		for {
			m, err := st.Recv()
			if err != nil {
				return err
			}
			if c := m.GetCapacity(); c != nil {
				got <- c
			}
		}
	}
	addr, ca := startFake(t, f)
	cfg, ident := fakeSetup(t, addr, ca)
	h := &capHandler{fakeHandler: newFakeHandler()}
	c := NewClient(cfg, ident, h, discardLog())
	c.capacity = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	// The first reading fails and is skipped; later ones arrive.
	for i := 0; i < 2; i++ {
		select {
		case cp := <-got:
			if cp.FreeDiskBytes != 123 || cp.MemoryBytes != 456 {
				t.Fatalf("capacity = %v", cp)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no capacity report")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A handler that says a capacity report is due gets one sent at once, not
// at the next tick.
func TestClientSendsCapacityWhenDue(t *testing.T) {
	got := make(chan *pb.RunnerCapacity, 8)
	f := &fakeServer{}
	f.connect = func(_ int, st pb.RunnerGateway_ConnectServer) error {
		for {
			m, err := st.Recv()
			if err != nil {
				return err
			}
			if c := m.GetCapacity(); c != nil {
				got <- c
			}
		}
	}
	addr, ca := startFake(t, f)
	cfg, ident := fakeSetup(t, addr, ca)
	h := &dueHandler{fakeHandler: newFakeHandler(), due: make(chan struct{}, 1)}
	c := NewClient(cfg, ident, h, discardLog())
	c.capacity = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	waitFor(t, "the stream", 5*time.Second, func() bool { return f.count() == 1 })
	select {
	case cp := <-got:
		t.Fatalf("capacity before it was due: %v", cp)
	case <-time.After(100 * time.Millisecond):
	}
	h.due <- struct{}{}
	select {
	case cp := <-got:
		if !cp.QuotaOk {
			t.Fatalf("capacity = %v", cp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no capacity report")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// dueHandler says when a capacity report is due.
type dueHandler struct {
	*fakeHandler
	due chan struct{}
}

func (h *dueHandler) CapacityChanged() <-chan struct{} { return h.due }

func (h *dueHandler) Capacity(context.Context) (*pb.RunnerCapacity, error) {
	return &pb.RunnerCapacity{FreeDiskBytes: 1, QuotaOk: true}, nil
}

// capHandler fails its first Capacity call.
type capHandler struct {
	*fakeHandler
	n int
}

func (h *capHandler) Capacity(context.Context) (*pb.RunnerCapacity, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.n++
	if h.n == 1 {
		return nil, errors.New("docker unreachable")
	}
	return &pb.RunnerCapacity{FreeDiskBytes: 123, MemoryBytes: 456}, nil
}

// tunnelHandler opens a Tunnel stream from Handle's ctx, as Runs does for
// RunnerOpenTunnel.
type tunnelHandler struct {
	*fakeHandler
	err chan error
}

func (h *tunnelHandler) Handle(ctx context.Context, priv hpke.PrivateKey, m *pb.ServerRunnerMessage, send func(*pb.RunnerMessage) error) {
	open := tunnelOpenerFrom(ctx)
	if open == nil {
		h.err <- errors.New("no tunnel opener in the handler's ctx")
		return
	}
	go func() {
		st, err := open(ctx)
		if err == nil {
			err = st.Send(&pb.TunnelFrame{TunnelId: "t-1"})
		}
		h.err <- err
	}()
}

func TestClientGivesHandlerATunnelOpener(t *testing.T) {
	gotFrame := make(chan string, 1)
	f := &fakeServer{}
	f.connect = func(_ int, st pb.RunnerGateway_ConnectServer) error {
		if _, err := st.Recv(); err != nil {
			return err
		}
		if err := st.Send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Reconcile{Reconcile: &pb.ReconcileList{Seq: 1}}}); err != nil {
			return err
		}
		<-st.Context().Done()
		return nil
	}
	f.tunnel = func(st pb.RunnerGateway_TunnelServer) error {
		fr, err := st.Recv()
		if err != nil {
			return err
		}
		gotFrame <- fr.TunnelId
		return nil
	}
	addr, ca := startFake(t, f)
	cfg, ident := fakeSetup(t, addr, ca)
	h := &tunnelHandler{fakeHandler: newFakeHandler(), err: make(chan error, 1)}
	c := NewClient(cfg, ident, h, discardLog())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()
	select {
	case err := <-h.err:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the handler opened no tunnel")
	}
	select {
	case id := <-gotFrame:
		if id != "t-1" {
			t.Fatalf("tunnel frame %q", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server got no tunnel frame")
	}
}
