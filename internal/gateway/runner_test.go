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
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/tunnel"
)

func (e *env) dialRunner(t *testing.T, cert *tls.Certificate) pb.RunnerGatewayClient {
	t.Helper()
	cfg := &tls.Config{RootCAs: e.ca.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	conn, err := grpc.NewClient(e.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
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
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	resp, err := e.dialRunner(t, cert).RenewCert(context.Background(), &pb.RenewCertRequest{CsrDer: csr})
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
	e.gw.RunnerHooks.Duplicate = func(_ context.Context, _ uuid.UUID, refusedPeer, existingPeer string) {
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
	e.gw.RunnerHooks.Duplicate = func(_ context.Context, rid uuid.UUID, refusedPeer, existingPeer string) {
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
	h.Ready = func(_ context.Context, _ uuid.UUID, m *pb.ServerReady) { calls <- call{"ready", m.RunId} }
	h.Failed = func(_ context.Context, _ uuid.UUID, m *pb.ServerFailed) {
		calls <- call{"failed", m.RunId + ":" + m.Code}
	}
	h.Removed = func(_ context.Context, _ uuid.UUID, m *pb.ServerRemoved) { calls <- call{"removed", m.RunId} }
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
	if n := e.runnerActivity(t, id, "restore_runner.refused"); n < 2 {
		t.Fatalf("restore_runner.refused rows: %d, want one per refusal", n)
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
