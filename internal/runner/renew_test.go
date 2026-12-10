package runner

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
)

// peerSerial is the serial of the client certificate of ctx's peer.
func peerSerial(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "?"
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.PeerCertificates) == 0 {
		return "?"
	}
	return ti.State.PeerCertificates[0].SerialNumber.Text(16)
}

// startFakeWithClientCerts is startFake whose server asks for the client's
// certificate, so the fake sees which one a call came with.
func startFakeWithClientCerts(t *testing.T, f *fakeServer) (string, *pki.CA) {
	t.Helper()
	ca := pki.NewForTest()
	addr := serve(t, ca, func(c *tls.Config) *grpc.Server {
		c.ClientAuth = tls.RequireAnyClientCert
		srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(c)))
		pb.RegisterRunnerGatewayServer(srv, f)
		return srv
	})
	return addr, ca
}

// dueOnce makes the certificate with serial old due now, and every other
// one in an hour, with no wait after the start (tests only).
func dueOnce(t *testing.T, old string) {
	t.Helper()
	oldDue, oldStart := renewDue, renewStartWait
	renewDue = func(leaf *x509.Certificate) time.Time {
		if leaf.SerialNumber.Text(16) == old {
			return time.Now()
		}
		return time.Now().Add(time.Hour)
	}
	renewStartWait = 0
	t.Cleanup(func() { renewDue, renewStartWait = oldDue, oldStart })
}

// The runner ends its stream (a half-close the server sees as the end of
// the stream) before it renews, renews over a connection of its own, and
// then connects with the new certificate.
func TestRenewClosesTheStreamFirst(t *testing.T) {
	var mu sync.Mutex
	var steps []string
	step := func(s string) {
		mu.Lock()
		steps = append(steps, s)
		mu.Unlock()
	}
	var ca *pki.CA
	f := &fakeServer{}
	f.connect = func(n int, st pb.RunnerGateway_ConnectServer) error {
		if _, err := st.Recv(); err != nil {
			return err
		}
		step(fmt.Sprintf("connect %d %s", n, peerSerial(st.Context())))
		_ = st.Send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Reconcile{Reconcile: &pb.ReconcileList{Seq: 1}}})
		for {
			if _, err := st.Recv(); err != nil {
				if errors.Is(err, io.EOF) {
					step(fmt.Sprintf("closed %d", n))
					return nil
				}
				step(fmt.Sprintf("ended %d: %v", n, status.Code(err)))
				return err
			}
		}
	}
	f.renew = func(ctx context.Context, req *pb.RenewCertRequest) (*pb.RenewCertResponse, error) {
		step("renew " + peerSerial(ctx))
		c, err := ca.SignRunnerCSR(req.CsrDer, uuid.NewString(), 24*time.Hour)
		if err != nil {
			return nil, err
		}
		return &pb.RenewCertResponse{CertDer: c.Raw}, nil
	}
	var addr string
	addr, ca = startFakeWithClientCerts(t, f)
	cfg, ident := fakeSetup(t, addr, ca)
	old := ident.Serial()

	c := NewClient(cfg, ident, newFakeHandler(), discardLog())
	c.minBackoff = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	waitFor(t, "the first stream", 5*time.Second, c.Connected)

	dueOnce(t, old)
	renewDone := make(chan error, 1)
	go func() { renewDone <- ident.RenewLoop(ctx, cfg, discardLog()) }()
	waitFor(t, "a stream with the new certificate", 5*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(steps) > 0 && strings.HasPrefix(steps[len(steps)-1], "connect 2 ")
	})
	mu.Lock()
	got := slices.Clone(steps)
	mu.Unlock()
	want := []string{"connect 1 " + old, "closed 1", "renew " + old, "connect 2 " + ident.Serial()}
	if !slices.Equal(got, want) {
		t.Fatalf("steps %q, want %q", got, want)
	}
	if loaded, err := LoadIdentity(cfg.IdentityDir); err != nil || loaded.Serial() != ident.Serial() {
		t.Fatalf("stored identity: %v", err)
	}
	cancel()
	if err := <-renewDone; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A renewal refused because the server still counts a stream of the runner
// (one that ended without closing: the runner crashed and restarted) is
// tried again once the claim has lapsed, and logged once with why. The
// runner connects meanwhile.
func TestRenewRefusedWhileAStreamCountsRetriesAfterTheLapse(t *testing.T) {
	var ca *pki.CA
	var renews atomic.Int32
	var times []time.Time
	var mu sync.Mutex
	f := &fakeServer{}
	f.connect = func(_ int, st pb.RunnerGateway_ConnectServer) error {
		if _, err := st.Recv(); err != nil {
			return err
		}
		_ = st.Send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Reconcile{Reconcile: &pb.ReconcileList{Seq: 1}}})
		for {
			if _, err := st.Recv(); err != nil {
				return nil
			}
		}
	}
	f.renew = func(_ context.Context, req *pb.RenewCertRequest) (*pb.RenewCertResponse, error) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		if renews.Add(1) <= 2 {
			return nil, status.Error(codes.PermissionDenied, runnerwire.RenewRefusedStreamOpen)
		}
		c, err := ca.SignRunnerCSR(req.CsrDer, uuid.NewString(), 24*time.Hour)
		if err != nil {
			return nil, err
		}
		return &pb.RenewCertResponse{CertDer: c.Raw}, nil
	}
	var addr string
	addr, ca = startFakeWithClientCerts(t, f)
	cfg, ident := fakeSetup(t, addr, ca)
	old := ident.Serial()
	dueOnce(t, old)
	oldLapse, oldMin := renewClaimWait, renewMinRetry
	renewClaimWait, renewMinRetry = 300*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { renewClaimWait, renewMinRetry = oldLapse, oldMin })

	var logs bytes.Buffer
	var logMu sync.Mutex
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &logMu}, nil))
	c := NewClient(cfg, ident, newFakeHandler(), discardLog())
	c.minBackoff = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	renewDone := make(chan error, 1)
	go func() { renewDone <- ident.RenewLoop(ctx, cfg, log) }()

	waitFor(t, "the renewal", 10*time.Second, func() bool { return ident.Serial() != old })
	waitFor(t, "a stream with the new certificate", 5*time.Second, c.Connected)
	mu.Lock()
	for i := 1; i < len(times); i++ {
		if d := times[i].Sub(times[i-1]); d < 300*time.Millisecond {
			t.Errorf("renewal %d came %v after the one before, want at least the claim's lapse", i+1, d)
		}
	}
	mu.Unlock()
	cancel()
	<-renewDone
	<-done
	logMu.Lock()
	out := logs.String()
	logMu.Unlock()
	if n := strings.Count(out, "the server still counts a stream of this runner"); n != 1 {
		t.Fatalf("the reason is logged %d times, want once:\n%s", n, out)
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// The full cycle on the real gateway with the restore runner service's
// hooks, as the server runs them: the runner is online, its certificate
// falls due (two thirds of its life), the runner closes its stream, renews,
// and is online again with the new serial. Nothing is alerted.
func TestRenewalCycleWithTheServer(t *testing.T) {
	e := startGateway(t)
	svc := &restorerunner.Service{DB: e.db, Gateway: e.gw, Log: discardLog(), Replica: "replica-a"}
	svc.InstallHooks(&e.gw.RunnerHooks)
	id, token := e.newRunner(t)
	cfg := e.config(t)
	ident, err := Enroll(context.Background(), cfg, caPEM(e.ca), token, "v-test")
	if err != nil {
		t.Fatal(err)
	}
	old := ident.Serial()
	h := newFakeHandler()
	c := NewClient(cfg, ident, h, discardLog())
	c.minBackoff = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	waitFor(t, "online", 5*time.Second, func() bool {
		var st string
		_ = e.db.QueryRow(ctx, `SELECT status FROM restore_runners WHERE id = $1`, id).Scan(&st)
		return st == "online" && e.gw.RunnerConnected(id)
	})

	// Due at two thirds of its life, as in production, moved to now.
	oldDue, oldStart := renewDue, renewStartWait
	renewDue = func(leaf *x509.Certificate) time.Time {
		at := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
		if leaf.SerialNumber.Text(16) == old {
			return at.Add(-time.Until(at))
		}
		return at
	}
	renewStartWait = 0
	t.Cleanup(func() { renewDue, renewStartWait = oldDue, oldStart })
	renewDone := make(chan error, 1)
	go func() { renewDone <- ident.RenewLoop(ctx, cfg, discardLog()) }()

	waitFor(t, "online with the new serial", 10*time.Second, func() bool {
		var cur, prev, st string
		if err := e.db.QueryRow(ctx, `SELECT cert_serial, prev_cert_serial, status FROM restore_runners WHERE id = $1`, id).Scan(&cur, &prev, &st); err != nil {
			return false
		}
		return ident.Serial() != old && cur == pki.SerialHex(ident.Leaf().SerialNumber) && prev == "" && st == "online" &&
			e.gw.RunnerConnected(id)
	})
	var rows int
	if err := e.db.QueryRow(ctx, `SELECT count(*) FROM activity_log WHERE object_id = $1 AND action IN
		('restore_runner.duplicate_connection', 'restore_runner.refused')`, id.String()).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("%d refusal rows (%v), want none", rows, err)
	}
	cancel()
	if err := <-renewDone; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
