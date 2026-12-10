package gateway_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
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

	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/tunnel"
)

func (e *env) dialRunner(t *testing.T, cert *tls.Certificate) pb.RunnerGatewayClient {
	t.Helper()
	return e.dialRunnerAt(t, e.addr, cert)
}

// dialRunnerAt dials the gateway at addr: e.addr, or otherHost's.
func (e *env) dialRunnerAt(t *testing.T, addr string, cert *tls.Certificate) pb.RunnerGatewayClient {
	t.Helper()
	cfg := &tls.Config{RootCAs: e.ca.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return pb.NewRunnerGatewayClient(conn)
}

// newRunner adds a pending runner with an install token that expires in ttl.
func (e *env) newRunner(t *testing.T, ttl time.Duration) (uuid.UUID, string) {
	t.Helper()
	token := "olyr_" + uuid.NewString()
	var id uuid.UUID
	if err := e.gw.DB.QueryRow(context.Background(), `INSERT INTO restore_runners (name, token_hash, token_expires_at)
		VALUES ($1, $2, $3) RETURNING id`, "r-"+uuid.NewString()[:8], gateway.HashToken(token), time.Now().Add(ttl)).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id, token
}

func enrollRunner(t *testing.T, c pb.RunnerGatewayClient, token string) (*tls.Certificate, *pb.RunnerEnrollResponse, error) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// The CSR asks for someone else's identity: the server ignores it.
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "runner/" + uuid.NewString()}}, key)
	resp, err := c.Enroll(context.Background(), &pb.RunnerEnrollRequest{BootstrapToken: token, CsrDer: csr, RunnerVersion: "v-test"})
	if err != nil {
		return nil, nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{resp.CertDer}, PrivateKey: key}, resp, nil
}

// enrolledRunner returns an enrolled runner and its certificate.
func (e *env) enrolledRunner(t *testing.T) (uuid.UUID, *tls.Certificate) {
	t.Helper()
	id, token := e.newRunner(t, time.Hour)
	cert, _, err := enrollRunner(t, e.dialRunner(t, nil), token)
	if err != nil {
		t.Fatal(err)
	}
	return id, cert
}

func (e *env) renewRunner(t *testing.T, cert *tls.Certificate) (*tls.Certificate, error) {
	t.Helper()
	return e.renewRunnerAt(t, e.addr, cert)
}

func (e *env) renewRunnerAt(t *testing.T, addr string, cert *tls.Certificate) (*tls.Certificate, error) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	resp, err := e.dialRunnerAt(t, addr, cert).RenewCert(context.Background(), &pb.RenewCertRequest{CsrDer: csr})
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{resp.CertDer}, PrivateKey: key}, nil
}

// fakeRunner is one runner stream with its own HPKE key.
type fakeRunner struct {
	st   pb.RunnerGateway_ConnectClient
	pub  []byte
	msgs chan *pb.ServerRunnerMessage
	done chan error
}

func runnerHello(t *testing.T) (*pb.RunnerMessage, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	return &pb.RunnerMessage{Msg: &pb.RunnerMessage_Hello{Hello: &pb.RunnerHello{Version: "v-test", DockerVersion: "29.1.3",
		Arch: "arm64", Cpus: 4, MemoryBytes: 8 << 30, FreeDiskBytes: 100 << 30, HpkePublicKey: pub, RunIds: []string{"left-over"},
		DockerUserns: true, QuotaOk: true}}}, pub
}

func connectRunner(t *testing.T, ctx context.Context, c pb.RunnerGatewayClient) (*fakeRunner, error) {
	t.Helper()
	st, err := c.Connect(ctx)
	if err != nil {
		return nil, err
	}
	hello, pub := runnerHello(t)
	if err := st.Send(hello); err != nil {
		if errors.Is(err, io.EOF) {
			_, err = st.Recv()
		}
		return nil, err
	}
	r := &fakeRunner{st: st, pub: pub, msgs: make(chan *pb.ServerRunnerMessage, 32), done: make(chan error, 1)}
	go func() {
		for {
			m, err := st.Recv()
			if err != nil {
				r.done <- err
				return
			}
			r.msgs <- m
		}
	}()
	return r, nil
}

// next returns the runner's next server message.
func (r *fakeRunner) next(t *testing.T) *pb.ServerRunnerMessage {
	t.Helper()
	select {
	case m := <-r.msgs:
		return m
	case err := <-r.done:
		t.Fatalf("runner stream ended: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no server message")
	}
	return nil
}

// ended waits for the server to end the runner's stream.
func (r *fakeRunner) ended(t *testing.T) error {
	t.Helper()
	for {
		select {
		case <-r.msgs:
		case err := <-r.done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("runner stream not ended by the server")
			return nil
		}
	}
}

// refusedRunner connects with c and returns the server's answer.
func refusedRunner(t *testing.T, c pb.RunnerGatewayClient) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := connectRunner(t, ctx, c)
	if err != nil {
		return err
	}
	select {
	case err := <-r.done:
		return err
	case <-time.After(2 * time.Second):
		return nil
	}
}

func waitRunner(t *testing.T, gw *gateway.Gateway, id uuid.UUID) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if gw.RunnerConnected(id) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("runner did not connect")
}

func (e *env) runnerActivity(t *testing.T, id uuid.UUID, action string) int {
	t.Helper()
	var n int
	if err := e.gw.DB.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE object_type = 'restore_runner'
		AND object_id = $1 AND action = $2`, id.String(), action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRunnerEnroll(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	c := e.dialRunner(t, nil)
	id, token := e.newRunner(t, time.Hour)

	cert, resp, err := enrollRunner(t, c, token)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	if resp.RunnerId != id.String() || leaf.Subject.CommonName != "runner/"+id.String() ||
		len(leaf.Subject.Organization) != 1 || leaf.Subject.Organization[0] != "olympos-runner" {
		t.Fatalf("identity must come from the server: id %q, subject %v", resp.RunnerId, leaf.Subject)
	}
	if !bytes.Equal(resp.CaDer, e.ca.Cert.Raw) {
		t.Fatal("enroll answer lacks the CA")
	}
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("validity %v", d)
	}
	var serial, version, st string
	var tokenGone bool
	var expires time.Time
	if err := e.gw.DB.QueryRow(ctx, `SELECT cert_serial, version, status, token_hash IS NULL, cert_expires_at FROM restore_runners WHERE id = $1`, id).
		Scan(&serial, &version, &st, &tokenGone, &expires); err != nil {
		t.Fatal(err)
	}
	if serial != pki.SerialHex(leaf.SerialNumber) || version != "v-test" || st != "pending" || !tokenGone || !expires.Equal(leaf.NotAfter) {
		t.Fatalf("runner row: serial %q version %q status %q token gone %v expires %v", serial, version, st, tokenGone, expires)
	}
	if n := e.runnerActivity(t, id, "restore_runner.enrolled"); n != 1 {
		t.Fatalf("restore_runner.enrolled rows: %d", n)
	}

	_, _, err = enrollRunner(t, c, token)
	wantCode(t, "same token again", err, codes.PermissionDenied)
	_, _, err = enrollRunner(t, c, "olyr_unknown")
	wantCode(t, "unknown token", err, codes.PermissionDenied)

	_, expired := e.newRunner(t, -time.Minute)
	_, _, err = enrollRunner(t, c, expired)
	wantCode(t, "expired token", err, codes.PermissionDenied)

	revokedID, revokedToken := e.newRunner(t, time.Hour)
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, revokedID); err != nil {
		t.Fatal(err)
	}
	_, _, err = enrollRunner(t, c, revokedToken)
	wantCode(t, "token of a revoked runner", err, codes.PermissionDenied)

	_, err = c.Enroll(ctx, &pb.RunnerEnrollRequest{BootstrapToken: token})
	wantCode(t, "no csr", err, codes.InvalidArgument)
}

// Only the current serial connects; the one it replaced may only renew,
// until the runner connects with the new one.
func TestRunnerOnlyCurrentSerialConnects(t *testing.T) {
	e := start(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, first := e.enrolledRunner(t)
	second, err := e.renewRunner(t, first)
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, "Connect with the renewed certificate", refusedRunner(t, e.dialRunner(t, first)), codes.PermissionDenied)

	// The answer of the first renewal was lost: the old certificate renews once more.
	third, err := e.renewRunner(t, first)
	if err != nil {
		t.Fatalf("retry of a lost renewal: %v", err)
	}
	wantCode(t, "Connect with the lost certificate", refusedRunner(t, e.dialRunner(t, second)), codes.PermissionDenied)
	_, err = e.renewRunner(t, second)
	wantCode(t, "RenewCert with the lost certificate", err, codes.PermissionDenied)

	r, err := connectRunner(t, ctx, e.dialRunner(t, third))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	// Connected with the current one: the old one may no longer renew.
	_, err = e.renewRunner(t, first)
	wantCode(t, "RenewCert with the old certificate after a connect", err, codes.PermissionDenied)
	var cur, prev string
	if err := e.gw.DB.QueryRow(ctx, `SELECT cert_serial, prev_cert_serial FROM restore_runners WHERE id = $1`, id).Scan(&cur, &prev); err != nil {
		t.Fatal(err)
	}
	if cur != serialOf(t, third) || prev != "" {
		t.Fatalf("serials: current %q previous %q", cur, prev)
	}
	_ = r
}

func TestRunnerSecondStreamRefused(t *testing.T) {
	e := start(t)
	gateway.SetRunnerIntervals(e.gw, 50*time.Millisecond, time.Hour)
	var mu sync.Mutex
	var dups [][2]string
	var firstPeer string
	e.gw.RunnerHooks.Connected = func(_ context.Context, _ uuid.UUID, _ *pb.RunnerHello, peer string) error {
		mu.Lock()
		firstPeer = peer
		mu.Unlock()
		return nil
	}
	e.gw.RunnerHooks.Duplicate = func(_ context.Context, _ uuid.UUID, why gateway.RunnerRefusal, refusedPeer, existingPeer string) {
		if why != gateway.RefusedSecondStream {
			t.Errorf("Duplicate hook why %q, want %q", why, gateway.RefusedSecondStream)
		}
		mu.Lock()
		dups = append(dups, [2]string{refusedPeer, existingPeer})
		mu.Unlock()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)

	wantCode(t, "second Connect", refusedRunner(t, e.dialRunner(t, cert)), codes.AlreadyExists)
	mu.Lock()
	got := slices.Clone(dups)
	first := firstPeer
	mu.Unlock()
	if len(got) != 1 || !strings.HasPrefix(got[0][0], "127.0.0.1:") || got[0][0] == first ||
		!strings.HasPrefix(first, "127.0.0.1:") || got[0][1] != first {
		t.Fatalf("Duplicate hook (refused, existing) %v, want the second stream's peer and %q", got, first)
	}
	// The first stream is kept.
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-r.msgs:
			if m.GetPing() != nil {
				if !e.gw.RunnerConnected(id) {
					t.Fatal("first stream dropped")
				}
				return
			}
		case err := <-r.done:
			t.Fatalf("first stream ended: %v", err)
		case <-deadline:
			t.Fatal("first stream got no ping")
		}
	}
}

// The runner is connected on another replica: the Connected hook says so,
// and the stream is refused as a duplicate.
func TestRunnerConnectedHookRefusesDuplicate(t *testing.T) {
	e := start(t)
	var mu sync.Mutex
	var dups [][2]string
	var connectPeer string
	e.gw.RunnerHooks.Connected = func(_ context.Context, id uuid.UUID, _ *pb.RunnerHello, peer string) error {
		mu.Lock()
		connectPeer = peer
		mu.Unlock()
		return fmt.Errorf("runner %s holds a stream on replica b: %w", id, gateway.ErrRunnerAlreadyConnected)
	}
	id, cert := e.enrolledRunner(t)
	e.gw.RunnerHooks.Duplicate = func(_ context.Context, rid uuid.UUID, why gateway.RunnerRefusal, refusedPeer, existingPeer string) {
		if why != gateway.RefusedSecondStream {
			t.Errorf("Duplicate hook why %q, want %q", why, gateway.RefusedSecondStream)
		}
		if e.gw.RunnerConnected(rid) {
			t.Error("Duplicate hook called while the refused stream is still registered")
		}
		mu.Lock()
		dups = append(dups, [2]string{refusedPeer, existingPeer})
		mu.Unlock()
	}
	err := refusedRunner(t, e.dialRunner(t, cert))
	wantCode(t, "Connect while connected on another replica", err, codes.AlreadyExists)
	if !strings.Contains(err.Error(), "this runner is already connected") {
		t.Fatalf("message: %v", err)
	}
	mu.Lock()
	got := slices.Clone(dups)
	peer := connectPeer
	mu.Unlock()
	if len(got) != 1 || got[0][0] != peer || !strings.HasPrefix(peer, "127.0.0.1:") || got[0][1] != "" {
		t.Fatalf("Duplicate hook (refused, existing) %v, want (%q, \"\")", got, peer)
	}
	if e.gw.RunnerConnected(id) {
		t.Fatal("refused runner is connected")
	}

	// Unregistered: once the hook lets it, the runner connects here.
	e.gw.RunnerHooks.Connected = nil
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := connectRunner(t, ctx, e.dialRunner(t, cert)); err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	mu.Lock()
	defer mu.Unlock()
	if len(dups) != 1 {
		t.Fatalf("Duplicate hook calls %d, want 1", len(dups))
	}
}

func TestRunnerReconcileListOnConnect(t *testing.T) {
	e := start(t)
	gateway.SetRunnerIntervals(e.gw, time.Hour, 100*time.Millisecond)
	var connectedPeer string
	var mu sync.Mutex
	e.gw.RunnerHooks.Connected = func(_ context.Context, _ uuid.UUID, h *pb.RunnerHello, peer string) error {
		mu.Lock()
		defer mu.Unlock()
		if h.GetVersion() != "v-test" || !h.GetQuotaOk() {
			t.Errorf("hello %v", h)
		}
		connectedPeer = peer
		return nil
	}
	e.gw.RunnerHooks.RunningRuns = func(context.Context, uuid.UUID) ([]string, error) {
		return []string{"run-a", "run-b"}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	rl := r.next(t).GetReconcile()
	if rl == nil || rl.Seq != 1 || !slices.Equal(rl.RunIds, []string{"run-a", "run-b"}) {
		t.Fatalf("first message %v, want ReconcileList seq 1", rl)
	}
	mu.Lock()
	if !strings.HasPrefix(connectedPeer, "127.0.0.1:") {
		t.Errorf("Connected hook peer %q", connectedPeer)
	}
	mu.Unlock()
	if rl := r.next(t).GetReconcile(); rl == nil || rl.Seq != 2 {
		t.Fatalf("periodic list %v, want ReconcileList seq 2", rl)
	}
	waitRunner(t, e.gw, id)

	// No RunningRuns hook: an empty list.
	e2 := start(t)
	_, cert2 := e2.enrolledRunner(t)
	r2, err := connectRunner(t, ctx, e2.dialRunner(t, cert2))
	if err != nil {
		t.Fatal(err)
	}
	if rl := r2.next(t).GetReconcile(); rl == nil || rl.Seq != 1 || len(rl.RunIds) != 0 {
		t.Fatalf("without the hook: %v, want an empty ReconcileList seq 1", rl)
	}
}

func TestRunnerHelloChecked(t *testing.T) {
	e := start(t)
	_, cert := e.enrolledRunner(t)
	c := e.dialRunner(t, cert)
	for name, m := range map[string]*pb.RunnerMessage{
		"bad hpke key":   {Msg: &pb.RunnerMessage_Hello{Hello: &pb.RunnerHello{HpkePublicKey: []byte("short")}}},
		"pong first":     {Msg: &pb.RunnerMessage_Pong{Pong: &pb.Pong{}}},
		"capacity first": {Msg: &pb.RunnerMessage_Capacity{Capacity: &pb.RunnerCapacity{}}},
	} {
		st, err := c.Connect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Send(m)
		_, err = st.Recv()
		want := codes.FailedPrecondition
		if name == "bad hpke key" {
			want = codes.InvalidArgument
		}
		wantCode(t, name, err, want)
	}

	// The Connected hook refuses the stream.
	e.gw.RunnerHooks.Connected = func(context.Context, uuid.UUID, *pb.RunnerHello, string) error { return errors.New("boom") }
	wantCode(t, "Connected hook error", refusedRunner(t, c), codes.Unavailable)
}

func TestRunnerStartCarriesSeq(t *testing.T) {
	e := start(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	if err := e.gw.StartRunnerServer(ctx, id, func(gateway.RunnerInfo) (*pb.StartServer, error) {
		t.Fatal("build called for an offline runner")
		return nil, nil
	}); !errors.Is(err, gateway.ErrRunnerOffline) {
		t.Fatalf("offline runner: %v", err)
	}
	if err := e.gw.StopRunnerServer(ctx, id, "r1"); !errors.Is(err, gateway.ErrRunnerOffline) {
		t.Fatalf("stop on an offline runner: %v", err)
	}

	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	rl := r.next(t).GetReconcile()
	if rl == nil {
		t.Fatal("no ReconcileList first")
	}
	waitRunner(t, e.gw, id)
	var info gateway.RunnerInfo
	if err := e.gw.StartRunnerServer(ctx, id, func(i gateway.RunnerInfo) (*pb.StartServer, error) {
		info = i
		return &pb.StartServer{RunId: "r1", Seq: i.Seq, Engine: "postgresql"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if info.RunnerID != id || !bytes.Equal(info.PublicKey, r.pub) || info.Seq <= rl.Seq {
		t.Fatalf("build got %+v, want this stream's key and a seq above %d", info, rl.Seq)
	}
	s := r.next(t).GetStart()
	if s == nil || s.RunId != "r1" || s.Seq != info.Seq {
		t.Fatalf("runner got %v, want StartServer r1 seq %d", s, info.Seq)
	}

	boom := errors.New("seal failed")
	if err := e.gw.StartRunnerServer(ctx, id, func(gateway.RunnerInfo) (*pb.StartServer, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("build error: %v", err)
	}
	if err := e.gw.StopRunnerServer(ctx, id, "r1"); err != nil {
		t.Fatal(err)
	}
	if st := r.next(t).GetStop(); st == nil || st.RunId != "r1" {
		t.Fatalf("runner got %v, want StopServer r1", st)
	}
	// The failed build used no message: the next start continues the counter.
	if err := e.gw.StartRunnerServer(ctx, id, func(i gateway.RunnerInfo) (*pb.StartServer, error) {
		return &pb.StartServer{RunId: "r2", Seq: i.Seq}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if s2 := r.next(t).GetStart(); s2 == nil || s2.Seq <= s.Seq {
		t.Fatalf("second start %v, want a seq above %d", s2, s.Seq)
	}
}

func TestRunnerMessagesReachHooks(t *testing.T) {
	e := start(t)
	type call struct{ hook, detail string }
	calls := make(chan call, 16)
	h := &e.gw.RunnerHooks
	h.Seen = func(_ context.Context, _ uuid.UUID, serial string) { calls <- call{"seen", serial} }
	h.Capacity = func(_ context.Context, _ uuid.UUID, c *pb.RunnerCapacity) { calls <- call{"capacity", ""} }
	h.Ready = func(_ context.Context, _ uuid.UUID, m *pb.ServerReady) bool {
		calls <- call{"ready", m.RunId}
		return true
	}
	h.Failed = func(_ context.Context, _ uuid.UUID, m *pb.ServerFailed) bool {
		calls <- call{"failed", m.RunId + ":" + m.Code}
		return true
	}
	h.Removed = func(_ context.Context, _ uuid.UUID, m *pb.ServerRemoved) bool {
		calls <- call{"removed", m.RunId}
		return true
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	for _, m := range []*pb.RunnerMessage{
		{Msg: &pb.RunnerMessage_Capacity{Capacity: &pb.RunnerCapacity{FreeDiskBytes: 1}}},
		{Msg: &pb.RunnerMessage_Ready{Ready: &pb.ServerReady{RunId: "r1"}}},
		{Msg: &pb.RunnerMessage_Failed{Failed: &pb.ServerFailed{RunId: "r2", Code: "no_space"}}},
		{Msg: &pb.RunnerMessage_Removed{Removed: &pb.ServerRemoved{RunId: "r3"}}},
	} {
		if err := r.st.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	want := []call{{"seen", serialOf(t, cert)}, {"capacity", ""}, {"ready", "r1"}, {"failed", "r2:no_space"}, {"removed", "r3"}}
	for _, w := range want {
		select {
		case c := <-calls:
			if c != w {
				t.Fatalf("hook %v, want %v", c, w)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("hook %v not called", w)
		}
	}
}

func TestRunnerTunnel(t *testing.T) {
	e := start(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	idA, certA := e.enrolledRunner(t)
	idB, certB := e.enrolledRunner(t)
	ca, cb := e.dialRunner(t, certA), e.dialRunner(t, certB)
	ra, err := connectRunner(t, ctx, ca)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connectRunner(t, ctx, cb); err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, idA)
	waitRunner(t, e.gw, idB)

	if _, err := e.gw.DialRunner(ctx, uuid.New(), "r1", gateway.DialOptions{}); !errors.Is(err, gateway.ErrRunnerOffline) {
		t.Fatalf("dial to an unknown runner: %v", err)
	}

	type dialed struct {
		c   gateway.Conn
		err error
	}
	dial := func(runID string) <-chan dialed {
		ch := make(chan dialed, 1)
		go func() {
			c, err := e.gw.DialRunner(ctx, idA, runID, gateway.DialOptions{Compressed: true})
			ch <- dialed{c, err}
		}()
		return ch
	}
	openOf := func(r *fakeRunner) *pb.RunnerOpenTunnel {
		t.Helper()
		for {
			m := r.next(t)
			if ot := m.GetOpenTunnel(); ot != nil {
				return ot
			}
		}
	}

	// A tunnel id of runner A, attached by runner B: not found.
	pending := dial("r0")
	ot := openOf(ra)
	if ot.RunId != "r0" || !ot.Compressed || ot.TunnelId == "" {
		t.Fatalf("open tunnel %v", ot)
	}
	stolen, err := cb.Tunnel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stolen.Send(&pb.TunnelFrame{TunnelId: ot.TunnelId})
	_, err = stolen.Recv()
	wantCode(t, "Tunnel with another runner's tunnel id", err, codes.NotFound)
	// Runner A rejects it instead.
	if err := ra.st.Send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_TunnelRejected{TunnelRejected: &pb.TunnelRejected{TunnelId: ot.TunnelId, Reason: "no such run"}}}); err != nil {
		t.Fatal(err)
	}
	if d := <-pending; !errors.Is(d.err, gateway.ErrTunnelRejected) {
		t.Fatalf("rejected tunnel: %v", d.err)
	}

	// Runner A attaches the tunnel of run r1 and echoes.
	pending = dial("r1")
	ot = openOf(ra)
	if ot.RunId != "r1" {
		t.Fatalf("open tunnel for %q, want r1", ot.RunId)
	}
	st, err := ca.Tunnel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send(&pb.TunnelFrame{TunnelId: ot.TunnelId}); err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(a, a) }()
	go func() { _ = tunnel.Bridge(b, st, ot.Compressed, tunnel.Limits{}, nil, func() { _ = st.CloseSend() }) }()
	d := <-pending
	if d.err != nil {
		t.Fatal(d.err)
	}
	defer d.c.Close()
	msg := []byte("bytes through the runner tunnel, both ways, both ways, both ways")
	if _, err := d.c.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	_ = d.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(d.c, buf); err != nil || !bytes.Equal(buf, msg) {
		t.Fatalf("echo %q %v", buf, err)
	}
	if d.c.WireBytes() == 0 {
		t.Fatal("wire bytes not counted")
	}
	// The same tunnel id cannot be attached twice.
	again, err := ca.Tunnel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Send(&pb.TunnelFrame{TunnelId: ot.TunnelId})
	_, err = again.Recv()
	wantCode(t, "second attach of a tunnel id", err, codes.NotFound)
}

func TestRunnerSourceCIDR(t *testing.T) {
	e := start(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET source_cidr = '10.99.0.0/16' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	err := refusedRunner(t, e.dialRunner(t, cert))
	wantCode(t, "Connect from outside the network", err, codes.PermissionDenied)
	if !strings.Contains(err.Error(), "runner connected from outside its allowed network") {
		t.Fatalf("message: %v", err)
	}
	if e.gw.RunnerConnected(id) {
		t.Fatal("refused runner attached")
	}
	_, err = e.renewRunner(t, cert)
	wantCode(t, "RenewCert from outside the network", err, codes.PermissionDenied)
	if n := e.runnerActivity(t, id, "restore_runner.refused"); n != 1 {
		t.Fatalf("restore_runner.refused rows: %d, want one per 30 minutes", n)
	}

	// An install token used from outside the network enrolls nothing, and
	// stays usable from inside it.
	other, token := e.newRunner(t, time.Hour)
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET source_cidr = '10.99.0.0/16' WHERE id = $1`, other); err != nil {
		t.Fatal(err)
	}
	_, _, err = enrollRunner(t, e.dialRunner(t, nil), token)
	wantCode(t, "Enroll from outside the network", err, codes.PermissionDenied)
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET source_cidr = '127.0.0.0/8' WHERE id = $1`, other); err != nil {
		t.Fatal(err)
	}
	if _, _, err := enrollRunner(t, e.dialRunner(t, nil), token); err != nil {
		t.Fatalf("enroll from inside the network: %v", err)
	}

	// Inside the network: accepted.
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET source_cidr = '127.0.0.0/8' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := connectRunner(t, ctx, e.dialRunner(t, cert)); err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
}

// Each identity reaches only its own service.
func TestAgentIdentityCannotUseRunnerGateway(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	clusterID, agent, probe := e.enrolled(t)
	runnerID, runner := e.enrolledRunner(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)

	for name, cert := range map[string]*tls.Certificate{"agent": agent, "probe": probe} {
		c := e.dialRunner(t, cert)
		wantCode(t, name+" on RunnerGateway.Connect", refusedRunner(t, c), codes.PermissionDenied)
		_, err := c.RenewCert(ctx, &pb.RenewCertRequest{CsrDer: csr})
		wantCode(t, name+" on RunnerGateway.RenewCert", err, codes.PermissionDenied)
		tun, err := c.Tunnel(ctx)
		if err == nil {
			_ = tun.Send(&pb.TunnelFrame{TunnelId: uuid.NewString()})
			_, err = tun.Recv()
		}
		wantCode(t, name+" on RunnerGateway.Tunnel", err, codes.PermissionDenied)
	}
	wantCode(t, "no certificate on RunnerGateway.Connect", refusedRunner(t, e.dialRunner(t, nil)), codes.Unauthenticated)

	ac := e.dial(t, runner)
	ctl, err := ac.Control(ctx)
	if err == nil {
		_ = ctl.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{ClusterId: runnerID.String()}}})
		_, err = ctl.Recv()
	}
	wantCode(t, "runner on AgentGateway.Control", err, codes.PermissionDenied)
	_, err = ac.RenewCert(ctx, &pb.RenewCertRequest{CsrDer: csr})
	wantCode(t, "runner on AgentGateway.RenewCert", err, codes.PermissionDenied)
	tun, err := ac.Tunnel(ctx)
	if err == nil {
		_ = tun.Send(&pb.TunnelFrame{TunnelId: uuid.NewString()})
		_, err = tun.Recv()
	}
	wantCode(t, "runner on AgentGateway.Tunnel", err, codes.PermissionDenied)

	pc := e.dialProbe(t, runner)
	wantCode(t, "runner on ProbeGateway.Connect", refusedProbe(t, pc, clusterID.String()), codes.PermissionDenied)
	_, err = pc.RenewCert(ctx, &pb.RenewCertRequest{CsrDer: csr})
	wantCode(t, "runner on ProbeGateway.RenewCert", err, codes.PermissionDenied)

	if e.gw.Connected(runnerID) || e.gw.RunnerConnected(clusterID) {
		t.Fatal("an identity attached on another service")
	}
}

func TestRevokeRunner(t *testing.T) {
	e := start(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, first := e.enrolledRunner(t)
	rc := e.dialRunner(t, first)
	r, err := connectRunner(t, ctx, rc)
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	// An open tunnel.
	dialed := make(chan gateway.Conn, 1)
	go func() {
		c, err := e.gw.DialRunner(ctx, id, "r1", gateway.DialOptions{})
		if err != nil {
			t.Error(err)
		}
		dialed <- c
	}()
	var ot *pb.RunnerOpenTunnel
	for ot == nil {
		ot = r.next(t).GetOpenTunnel()
	}
	tun, err := rc.Tunnel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = tun.Send(&pb.TunnelFrame{TunnelId: ot.TunnelId})
	tunnelEnded := make(chan struct{})
	go func() {
		defer close(tunnelEnded)
		for {
			if _, err := tun.Recv(); err != nil {
				return
			}
		}
	}()
	conn := <-dialed
	if conn == nil {
		t.FailNow()
	}
	defer conn.Close()
	// A renewal while connected: both serials exist when it is revoked.
	second, err := e.renewRunner(t, first)
	if err != nil {
		t.Fatal(err)
	}
	// Only the current certificate opens tunnels: the stream of the
	// renewed one keeps its open tunnel, and the runner reconnects for more.
	late, err := rc.Tunnel(ctx)
	if err == nil {
		_ = late.Send(&pb.TunnelFrame{TunnelId: uuid.NewString()})
		_, err = late.Recv()
	}
	wantCode(t, "Tunnel with the renewed certificate", err, codes.PermissionDenied)

	if err := e.gw.RevokeRunner(ctx, e.gw.DB, id); err != nil {
		t.Fatal(err)
	}
	r.ended(t)
	waitGone(t, "runner stream", func() bool { return e.gw.RunnerConnected(id) })
	select {
	case <-tunnelEnded:
	case <-time.After(5 * time.Second):
		t.Fatal("the runner's tunnel outlived the revoke")
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("tunnel conn after the revoke: %v, want closed", err)
	}

	var st string
	var serials []string
	if err := e.gw.DB.QueryRow(ctx, `SELECT status, ARRAY(SELECT serial FROM revoked_certs WHERE runner_id = $1 AND cluster_id IS NULL ORDER BY serial)
		FROM restore_runners WHERE id = $1`, id).Scan(&st, &serials); err != nil {
		t.Fatal(err)
	}
	want := []string{serialOf(t, first), serialOf(t, second)}
	slices.Sort(want)
	if st != "revoked" || !slices.Equal(serials, want) {
		t.Fatalf("status %q, revoked serials %v, want revoked and %v", st, serials, want)
	}
	for name, c := range map[string]*tls.Certificate{"current": second, "previous": first} {
		wantCode(t, name+" certificate reconnects", refusedRunner(t, e.dialRunner(t, c)), codes.PermissionDenied)
		_, err := e.renewRunner(t, c)
		wantCode(t, name+" certificate renews", err, codes.PermissionDenied)
	}
	if err := e.gw.RevokeRunner(ctx, e.gw.DB, uuid.New()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown runner: %v", err)
	}
}

// A runner authenticates, then is revoked while its hello is on the way:
// the hello must not attach it.
func TestRunnerRevokedWhileAwaitingHello(t *testing.T) {
	e := start(t)
	var connects atomic.Int32
	e.gw.RunnerHooks.Connected = func(context.Context, uuid.UUID, *pb.RunnerHello, string) error {
		connects.Add(1)
		return nil
	}
	reached, release := pauseBeforeHello(e.gw)
	defer release()
	id, cert := e.enrolledRunner(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := e.dialRunner(t, cert).Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hello, _ := runnerHello(t)
	if err := st.Send(hello); err != nil {
		t.Fatal(err)
	}
	waitReached(t, reached, pki.RoleRunner)
	if err := e.gw.RevokeRunner(ctx, e.gw.DB, id); err != nil {
		t.Fatal(err)
	}
	release()
	wantCode(t, "hello after revoke", recvErr(t, func() error { _, err := st.Recv(); return err }), codes.PermissionDenied)
	if e.gw.RunnerConnected(id) || connects.Load() != 0 {
		t.Fatalf("revoked runner attached (connected hooks: %d)", connects.Load())
	}
}

// Runner tunnels use runnerwire's limits unless RunnerTunnelLimits is set:
// the runner's end uses the same.
func TestRunnerTunnelLimitsDefault(t *testing.T) {
	g := gateway.New(nil, pki.NewForTest(), slog.New(slog.DiscardHandler))
	want := tunnel.Limits{Idle: runnerwire.TunnelIdle, Lifetime: runnerwire.TunnelLifetime}
	if got := gateway.RunnerTunnelLimits(g); got != want {
		t.Fatalf("default %+v, want %+v", got, want)
	}
	g.RunnerTunnelLimits = tunnel.Limits{Idle: time.Minute}
	if got := gateway.RunnerTunnelLimits(g); got != g.RunnerTunnelLimits {
		t.Fatalf("set %+v", got)
	}
}

// The gateway handles at most one Capacity per 30 s per stream, and clips
// what a runner sends before it logs it.
func TestRunnerCapacityThrottledAndStringsClipped(t *testing.T) {
	e := start(t)
	var logBuf syncBuffer
	e.gw.Log = slog.New(slog.NewTextHandler(&logBuf, nil))
	calls := make(chan int64, 8)
	e.gw.RunnerHooks.Capacity = func(_ context.Context, _ uuid.UUID, c *pb.RunnerCapacity) { calls <- c.FreeDiskBytes }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	long := strings.Repeat("x", 4096)
	for _, m := range []*pb.RunnerMessage{
		{Msg: &pb.RunnerMessage_Capacity{Capacity: &pb.RunnerCapacity{FreeDiskBytes: 1}}},
		{Msg: &pb.RunnerMessage_Capacity{Capacity: &pb.RunnerCapacity{FreeDiskBytes: 2}}},
		{Msg: &pb.RunnerMessage_Capacity{Capacity: &pb.RunnerCapacity{FreeDiskBytes: 3}}},
		{Msg: &pb.RunnerMessage_TunnelRejected{TunnelRejected: &pb.TunnelRejected{TunnelId: "t-" + long, Reason: "r-" + long}}},
	} {
		if err := r.st.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case n := <-calls:
		if n != 1 {
			t.Fatalf("first capacity %d", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no capacity")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logBuf.String(), "tunnel rejected by runner") {
		if time.Now().After(deadline) {
			t.Fatalf("no rejection logged:\n%s", logBuf.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case n := <-calls:
		t.Fatalf("capacity %d handled within 30 s of the first", n)
	default:
	}
	out := logBuf.String()
	if strings.Contains(out, strings.Repeat("x", runnerwire.MaxLogString)) || !strings.Contains(out, "r-"+strings.Repeat("x", runnerwire.MaxLogString-2)) {
		t.Fatalf("runner strings not clipped to %d bytes:\n%.600s", runnerwire.MaxLogString, out)
	}
}

// syncBuffer is a bytes.Buffer for a logger used by several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// ---------------------------------------------------------------- a copied identity (security review v0.7, finding 1)

// otherHost serves the gateway on the IPv6 loopback too and returns that
// address: a client that dials it connects from ::1, another host than a
// client of e.addr (127.0.0.1).
func (e *env) otherHost(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback to connect from another host: %v", err)
	}
	go func() { _ = e.srv.Serve(l) }()
	return l.Addr().String()
}

// runnerService installs the restore runner service's hooks on the
// gateway, as the server does.
func (e *env) runnerService(t *testing.T) {
	t.Helper()
	s := &restorerunner.Service{DB: e.gw.DB, Gateway: e.gw, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Replica: "replica-a"}
	s.InstallHooks(&e.gw.RunnerHooks)
}

func (e *env) runnerSerials(t *testing.T, id uuid.UUID) (cur, prev string) {
	t.Helper()
	if err := e.gw.DB.QueryRow(context.Background(), `SELECT cert_serial, prev_cert_serial FROM restore_runners WHERE id = $1`, id).
		Scan(&cur, &prev); err != nil {
		t.Fatal(err)
	}
	return cur, prev
}

func (e *env) duplicateEvents(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.gw.DB.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE event_type = $1`, notify.RestoreRunnerDuplicate).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// duplicateRows returns the details of the runner's
// restore_runner.duplicate_connection rows, oldest first.
func (e *env) duplicateRows(t *testing.T, id uuid.UUID) []string {
	t.Helper()
	rows, err := e.gw.DB.Query(context.Background(), `SELECT details::text FROM activity_log WHERE object_type = 'restore_runner'
		AND object_id = $1 AND action = 'restore_runner.duplicate_connection' ORDER BY at`, id.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// stillServed sends the runner's traffic and waits until the Seen hook
// recorded it: the hook drops a stream whose certificate is no longer the
// runner's current one, so a stream that is still connected afterwards was
// kept. The gateway calls Seen at a stream's first message, then at most
// every PingInterval/2: call it once per stream.
func (e *env) stillServed(t *testing.T, r *fakeRunner, id uuid.UUID) {
	t.Helper()
	if _, err := e.gw.DB.Exec(context.Background(), `UPDATE restore_runners SET last_seen_at = now() - interval '1 hour' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if err := r.st.Send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_Pong{Pong: &pb.Pong{UnixNano: time.Now().UnixNano()}}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var seen bool
		if err := e.gw.DB.QueryRow(context.Background(), `SELECT last_seen_at > now() - interval '1 minute' FROM restore_runners WHERE id = $1`, id).
			Scan(&seen); err != nil {
			t.Fatal(err)
		}
		if seen {
			break
		}
		select {
		case err := <-r.done:
			t.Fatalf("the runner's stream ended: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("the runner's traffic was not recorded")
		}
	}
	select {
	case err := <-r.done:
		t.Fatalf("the runner's stream ended: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if !e.gw.RunnerConnected(id) {
		t.Fatal("the runner's stream was dropped")
	}
}

// claim returns the runner's stream claim: replica|peer, or "" when none.
func (e *env) claim(t *testing.T, id uuid.UUID) string {
	t.Helper()
	var c string
	if err := e.gw.DB.QueryRow(context.Background(), `SELECT COALESCE(stream_replica || '|' || stream_peer, '') FROM restore_runners WHERE id = $1`, id).
		Scan(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

// closeRunner ends the runner's stream as the runner does before it
// renews: it half-closes and waits for the server to end the stream.
func closeRunner(t *testing.T, r *fakeRunner) {
	t.Helper()
	if err := r.st.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if err := r.ended(t); !errors.Is(err, io.EOF) {
		t.Fatalf("stream end %v, want the server's clean end (EOF)", err)
	}
}

// A copy of an online runner's identity file, on another host, cannot
// renew: a renewal would make the copy's certificate the current one, and
// the real runner's stream would be dropped. The refusal is recorded and
// alerted like a second stream from another host.
func TestRunnerRenewFromAnotherHostWhileOnline(t *testing.T) {
	e := start(t)
	e.runnerService(t)
	other := e.otherHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)

	_, err = e.renewRunnerAt(t, other, cert)
	wantCode(t, "RenewCert from another host while the runner is online", err, codes.PermissionDenied)
	if cur, prev := e.runnerSerials(t, id); cur != serialOf(t, cert) || prev != "" {
		t.Fatalf("serials changed: current %q previous %q", cur, prev)
	}
	if n := e.duplicateEvents(t); n != 1 {
		t.Fatalf("%d restore_runner.duplicate_connection events, want 1", n)
	}
	rows := e.duplicateRows(t, id)
	if len(rows) != 1 || !strings.Contains(rows[0], `"refused": "renewal"`) || !strings.Contains(rows[0], `"refused_peer": "[::1]:`) ||
		!strings.Contains(rows[0], `"existing_peer": "127.0.0.1:`) {
		t.Fatalf("activity rows %v, want one renewal refused from ::1 with the stream at 127.0.0.1", rows)
	}

	// Again: the row and the event are throttled.
	_, err = e.renewRunnerAt(t, other, cert)
	wantCode(t, "second RenewCert from another host", err, codes.PermissionDenied)
	if n, rows := e.duplicateEvents(t), e.duplicateRows(t, id); n != 1 || len(rows) != 1 {
		t.Fatalf("%d events and %d rows, want 1 and 1", n, len(rows))
	}
	e.stillServed(t, r, id)
}

// The rule does not depend on the peer's address, which a load balancer
// may replace with a node's: while the runner's stream holds its claim, a
// renewal is refused from the stream's own host too, and alerted. The
// stream stays.
func TestRunnerRenewWhileOnlineRefusedFromStreamHost(t *testing.T) {
	e := start(t)
	e.runnerService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)

	_, err = e.renewRunner(t, cert)
	wantCode(t, "RenewCert from the stream's host while the runner is online", err, codes.PermissionDenied)
	if !strings.Contains(err.Error(), runnerwire.RenewRefusedStreamOpen) {
		t.Fatalf("message %v, want the one the runner recognizes", err)
	}
	if cur, prev := e.runnerSerials(t, id); cur != serialOf(t, cert) || prev != "" {
		t.Fatalf("serials changed: current %q previous %q", cur, prev)
	}
	rows := e.duplicateRows(t, id)
	if n := e.duplicateEvents(t); n != 1 || len(rows) != 1 || !strings.Contains(rows[0], `"refused": "renewal"`) ||
		!strings.Contains(rows[0], `"refused_peer": "127.0.0.1:`) {
		t.Fatalf("%d events, activity rows %v, want one renewal refused", n, rows)
	}
	e.stillServed(t, r, id)
}

// A stream's end clears its own claim, so the runner renews at once once
// it closed its stream, and connects with the new certificate: no alert. It
// does not clear a claim that is no longer its own: another replica's, or
// a newer stream's.
func TestRunnerStreamEndClearsOwnClaim(t *testing.T) {
	e := start(t)
	e.runnerService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	if c := e.claim(t, id); !strings.HasPrefix(c, "replica-a|127.0.0.1:") {
		t.Fatalf("claim %q", c)
	}
	closeRunner(t, r)
	if c := e.claim(t, id); c != "" {
		t.Fatalf("claim %q after the stream ended, want none", c)
	}
	renewed, err := e.renewRunner(t, cert)
	if err != nil {
		t.Fatalf("renewal after the stream ended: %v", err)
	}
	r2, err := connectRunner(t, ctx, e.dialRunner(t, renewed))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	e.stillServed(t, r2, id)
	if n, rows := e.duplicateEvents(t), e.duplicateRows(t, id); n != 0 || len(rows) != 0 {
		t.Fatalf("%d events and %d rows, want none", n, len(rows))
	}

	// The claim moved on while the stream was open (a newer stream on this
	// replica, another peer): the stream's end leaves it.
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET stream_peer = '127.0.0.1:1' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	closeRunner(t, r2)
	if c := e.claim(t, id); c != "replica-a|127.0.0.1:1" {
		t.Fatalf("claim %q, want the newer stream's kept", c)
	}

	// Another replica took the claim (it went stale here): the stream's
	// end leaves it.
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET stream_replica = NULL, stream_seen_at = NULL WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	r3, err := connectRunner(t, ctx, e.dialRunner(t, renewed))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET stream_replica = 'replica-b', stream_peer = '10.0.0.9:4000' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	closeRunner(t, r3)
	if c := e.claim(t, id); c != "replica-b|10.0.0.9:4000" {
		t.Fatalf("claim %q, want replica-b's kept", c)
	}
}

// After a copy took the identity over (the runner was offline, so the
// copy could renew and connect), the real runner's certificate is neither
// the current one nor the renewable previous one. Its Connect and its
// RenewCert are refused and alerted, whatever host they come from. The
// previous certificate before the copy connected (a renewal whose answer
// was lost) is refused without an alert.
func TestRunnerSupersededCertAlerts(t *testing.T) {
	e := start(t)
	e.runnerService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, first := e.enrolledRunner(t)
	second, err := e.renewRunner(t, first)
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, "Connect with the renewable previous certificate", refusedRunner(t, e.dialRunner(t, first)), codes.PermissionDenied)
	if n, rows := e.duplicateEvents(t), e.duplicateRows(t, id); n != 0 || len(rows) != 0 {
		t.Fatalf("previous certificate: %d events and %d rows, want none", n, len(rows))
	}

	copied, err := connectRunner(t, ctx, e.dialRunner(t, second))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)

	wantCode(t, "Connect with a superseded certificate", refusedRunner(t, e.dialRunner(t, first)), codes.PermissionDenied)
	if n := e.duplicateEvents(t); n != 1 {
		t.Fatalf("%d restore_runner.duplicate_connection events, want 1", n)
	}
	rows := e.duplicateRows(t, id)
	if len(rows) != 1 || !strings.Contains(rows[0], `"refused": "superseded_certificate"`) || !strings.Contains(rows[0], `"refused_peer": "127.0.0.1:`) {
		t.Fatalf("activity rows %v, want one superseded certificate", rows)
	}
	_, err = e.renewRunner(t, first)
	wantCode(t, "RenewCert with a superseded certificate", err, codes.PermissionDenied)
	if n, rows := e.duplicateEvents(t), e.duplicateRows(t, id); n != 1 || len(rows) != 1 {
		t.Fatalf("%d events and %d rows, want 1 and 1 (the same refusal within 30 minutes)", n, len(rows))
	}
	// The refusals change nothing: the connected copy is what the alert
	// asks an admin to revoke.
	e.stillServed(t, copied, id)
}

// A superseded certificate on Tunnel is refused and alerted too.
func TestRunnerSupersededCertOnTunnelAlerts(t *testing.T) {
	e := start(t)
	e.runnerService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, first := e.enrolledRunner(t)
	second, err := e.renewRunner(t, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connectRunner(t, ctx, e.dialRunner(t, second)); err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)

	tctx, tcancel := context.WithTimeout(ctx, 5*time.Second)
	defer tcancel()
	st, err := e.dialRunner(t, first).Tunnel(tctx)
	if err == nil {
		_ = st.Send(&pb.TunnelFrame{TunnelId: "t-1"})
		_, err = st.Recv()
	}
	wantCode(t, "Tunnel with a superseded certificate", err, codes.PermissionDenied)
	rows := e.duplicateRows(t, id)
	if n := e.duplicateEvents(t); n != 1 || len(rows) != 1 || !strings.Contains(rows[0], `"refused": "superseded_certificate"`) {
		t.Fatalf("%d events, activity rows %v, want one superseded certificate", n, rows)
	}
}

// Without a fresh claim (the runner is offline, or the server instance
// that held its stream crashed and the claim lapsed) a renewal is limited
// only by the source network, as before: it works from another host.
func TestRunnerRenewWhenOffline(t *testing.T) {
	e := start(t)
	e.runnerService(t)
	other := e.otherHost(t)
	ctx := context.Background()
	id, cert := e.enrolledRunner(t)
	// A crashed instance's claim, not refreshed for longer than
	// ClaimStaleAfter, and the runner may connect only from ::1.
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET status = 'online', stream_replica = 'replica-crashed', stream_peer = '127.0.0.1:4000',
		stream_seen_at = now() - $2::interval, source_cidr = '::1/128' WHERE id = $1`,
		id, fmt.Sprintf("%d seconds", int(restorerunner.ClaimStaleAfter.Seconds())+5)); err != nil {
		t.Fatal(err)
	}
	renewed, err := e.renewRunnerAt(t, other, cert)
	if err != nil {
		t.Fatalf("renewal while offline: %v", err)
	}
	if cur, _ := e.runnerSerials(t, id); cur != serialOf(t, renewed) {
		t.Fatalf("current serial %q, want the renewed one", cur)
	}
	if n, rows := e.duplicateEvents(t), e.duplicateRows(t, id); n != 0 || len(rows) != 0 {
		t.Fatalf("%d events and %d rows, want none", n, len(rows))
	}
}

// A server that stops ends its runner streams before it closes its
// database (EndRunnerStreams): each stream's end releases the runner's
// claim, so the runner may connect to another replica, or renew, at once
// rather than after the claim lapses. A runner stream never ends on its
// own, so without this GracefulStop waits for it until the process is
// killed. Meanwhile a new stream is refused, as Unavailable.
func TestEndRunnerStreamsReleasesClaims(t *testing.T) {
	e := start(t)
	e.runnerService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	if c := e.claim(t, id); !strings.HasPrefix(c, "replica-a|127.0.0.1:") {
		t.Fatalf("claim %q", c)
	}

	ectx, ecancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ecancel()
	if err := e.gw.EndRunnerStreams(ectx); err != nil {
		t.Fatalf("EndRunnerStreams: %v", err)
	}
	// Released by the time it returns: the database may close next.
	if c := e.claim(t, id); c != "" {
		t.Fatalf("claim %q after the runner streams ended, want none", c)
	}
	if e.gw.RunnerConnected(id) {
		t.Fatal("the runner still counts as connected")
	}
	if err := r.ended(t); err == nil {
		t.Fatal("the stream did not end")
	}
	err = refusedRunner(t, e.dialRunner(t, cert))
	wantCode(t, "Connect while the server stops", err, codes.Unavailable)
	if c := e.claim(t, id); c != "" {
		t.Fatalf("claim %q after a refused stream, want none", c)
	}

	stopped := make(chan struct{})
	go func() { e.srv.GracefulStop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("GracefulStop still waits after the runner streams ended")
	}
}
