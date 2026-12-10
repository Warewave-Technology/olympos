package app

import (
	"context"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// steps records what stopServing did, in order.
type steps struct {
	mu  sync.Mutex
	got []string
}

func (s *steps) add(step string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, step)
}

func (s *steps) list() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}

type fakeRunnerStreams struct{ s *steps }

func (f fakeRunnerStreams) EndRunnerStreams(context.Context) error {
	f.s.add("runner streams ended")
	return nil
}

type fakeGRPC struct{ s *steps }

func (f fakeGRPC) GracefulStop() { f.s.add("graceful stop") }
func (f fakeGRPC) Stop()         { f.s.add("stop") }

// A server that stops lets its workers finish first (a restore test's
// worker removes its test server over the runner's stream), then ends the
// runner streams, whose ends release the runners' claims while the
// database is still open, then stops the gateway. The database closes
// after stopServing returns.
func TestStopServingOrder(t *testing.T) {
	s := &steps{}
	workers := make(chan struct{})
	go func() {
		time.Sleep(100 * time.Millisecond)
		s.add("workers done")
		close(workers)
	}()
	stopServing(slog.New(slog.NewTextHandler(io.Discard, nil)), workers, fakeRunnerStreams{s}, fakeGRPC{s},
		shutdownWaits{workers: 5 * time.Second, runners: 5 * time.Second, grpc: 5 * time.Second})
	want := []string{"workers done", "runner streams ended", "graceful stop"}
	if got := s.list(); !slices.Equal(got, want) {
		t.Fatalf("steps %v, want %v", got, want)
	}
}

// Every step is bounded: workers that do not finish, and a stream that
// never ends on its own (an agent's or a probe's), do not hold the stop
// until the process is killed. GracefulStop gives way to Stop.
func TestStopServingBounded(t *testing.T) {
	gs := grpc.NewServer()
	hs := health.NewServer()
	healthpb.RegisterHealthServer(gs, hs)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(l) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// Watch streams until the client or the server ends it.
	w, err := healthpb.NewHealthClient(conn).Watch(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Recv(); err != nil {
		t.Fatal(err)
	}

	s := &steps{}
	never := make(chan struct{})
	start := time.Now()
	stopServing(slog.New(slog.NewTextHandler(io.Discard, nil)), never, fakeRunnerStreams{s}, gs,
		shutdownWaits{workers: 200 * time.Millisecond, runners: time.Second, grpc: 300 * time.Millisecond})
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("stopServing took %s", took)
	}
	if got := s.list(); !slices.Equal(got, []string{"runner streams ended"}) {
		t.Fatalf("steps %v, want the runner streams ended though the workers did not finish", got)
	}
	if _, err := w.Recv(); err == nil {
		t.Fatal("the stream is still open after stopServing")
	}
}
