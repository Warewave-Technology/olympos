package runner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func caPEM(ca *pki.CA) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
}

// serve starts srv-registering fn on a TLS listener whose certificate the
// CA issued for 127.0.0.1, and returns its address.
func serve(t *testing.T, ca *pki.CA, mk func(*tls.Config) *grpc.Server) string {
	t.Helper()
	der, key, err := ca.IssueServerCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := mk(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Stop)
	return l.Addr().String()
}

// gwEnv is a real gateway on a test database.
type gwEnv struct {
	gw   *gateway.Gateway
	db   *store.DB
	addr string
	ca   *pki.CA
}

func startGateway(t *testing.T) *gwEnv {
	t.Helper()
	db := testutil.DB(t)
	ca := pki.NewForTest()
	gw := gateway.New(db, ca, discardLog())
	addr := serve(t, ca, func(c *tls.Config) *grpc.Server {
		return gw.GRPCServer(gw.TLSConfig(c.Certificates[0]))
	})
	return &gwEnv{gw: gw, db: db, addr: addr, ca: ca}
}

// newRunner adds a pending runner with an install token.
func (e *gwEnv) newRunner(t *testing.T) (uuid.UUID, string) {
	t.Helper()
	token := "olyr_" + uuid.NewString()
	var id uuid.UUID
	if err := e.db.QueryRow(context.Background(), `INSERT INTO restore_runners (name, token_hash, token_expires_at)
		VALUES ($1, $2, $3) RETURNING id`, "r-"+uuid.NewString()[:8], gateway.HashToken(token), time.Now().Add(time.Hour)).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id, token
}

// config returns a Config for a runner whose files live in a temp dir.
func (e *gwEnv) config(t *testing.T) Config {
	return testConfig(t, e.addr)
}

func testConfig(t *testing.T, addr string) Config {
	t.Helper()
	dir := t.TempDir()
	c := DefaultConfig()
	c.Server = addr
	c.CAFile = filepath.Join(dir, "etc", "ca.crt")
	c.IdentityDir = filepath.Join(dir, "identity")
	c.DataDir = filepath.Join(dir, "runs")
	return c
}

// selfSignedIdentity writes an identity that is valid from notBefore to
// notAfter in cfg.IdentityDir (no CA signed it: for the tests that never
// reach a server).
func selfSignedIdentity(t *testing.T, cfg Config, notBefore, notAfter time.Time) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "runner/" + uuid.NewString(), Organization: []string{"olympos-runner"}},
		NotBefore:    notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeIdentity(cfg.IdentityDir, der, key); err != nil {
		t.Fatal(err)
	}
}

// fakeHandler records what the client gives its RunHandler.
type fakeHandler struct {
	mu     sync.Mutex
	hellos int
	got    chan *pb.ServerRunnerMessage
	keys   []hpke.PrivateKey
}

func newFakeHandler() *fakeHandler { return &fakeHandler{got: make(chan *pb.ServerRunnerMessage, 64)} }

func (h *fakeHandler) Hello(context.Context) (*pb.RunnerHello, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hellos++
	return &pb.RunnerHello{DockerVersion: "29.1.3", Arch: "arm64", Cpus: 4, MemoryBytes: 8 << 30,
		RunIds: []string{"run-1"}, DockerUserns: true, QuotaOk: true}, nil
}

func (h *fakeHandler) Handle(_ context.Context, priv hpke.PrivateKey, m *pb.ServerRunnerMessage, _ func(*pb.RunnerMessage) error) {
	h.mu.Lock()
	h.keys = append(h.keys, priv)
	h.mu.Unlock()
	h.got <- m
}

func (h *fakeHandler) Capacity(context.Context) (*pb.RunnerCapacity, error) {
	return &pb.RunnerCapacity{}, nil
}

func (h *fakeHandler) helloCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hellos
}

func waitFor(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fakeServer is a RunnerGateway whose Connect is a function.
type fakeServer struct {
	pb.UnimplementedRunnerGatewayServer
	connect func(n int, st pb.RunnerGateway_ConnectServer) error
	renew   func(ctx context.Context, req *pb.RenewCertRequest) (*pb.RenewCertResponse, error)
	tunnel  func(st pb.RunnerGateway_TunnelServer) error
	mu      sync.Mutex
	n       int
	times   []time.Time
}

func (f *fakeServer) Connect(st pb.RunnerGateway_ConnectServer) error {
	f.mu.Lock()
	f.n++
	n := f.n
	f.times = append(f.times, time.Now())
	f.mu.Unlock()
	return f.connect(n, st)
}

func (f *fakeServer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

func startFake(t *testing.T, f *fakeServer) (string, *pki.CA) {
	t.Helper()
	ca := pki.NewForTest()
	addr := serve(t, ca, func(c *tls.Config) *grpc.Server {
		srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(c)))
		pb.RegisterRunnerGatewayServer(srv, f)
		return srv
	})
	return addr, ca
}

// fakeSetup writes the CA file and a valid identity for a client of a fake
// server.
func fakeSetup(t *testing.T, addr string, ca *pki.CA) (Config, *Identity) {
	t.Helper()
	cfg := testConfig(t, addr)
	if err := writeFileAtomic2(cfg.CAFile, caPEM(ca)); err != nil {
		t.Fatal(err)
	}
	selfSignedIdentity(t, cfg, time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour))
	ident, err := LoadIdentity(cfg.IdentityDir)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, ident
}

func writeFileAtomic2(path string, b []byte) error {
	if err := mkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	return writeFileAtomic(path, b, 0o644)
}

func mkdirAll(d string) error { return os.MkdirAll(d, 0o755) }

func (f *fakeServer) RenewCert(ctx context.Context, req *pb.RenewCertRequest) (*pb.RenewCertResponse, error) {
	return f.renew(ctx, req)
}

func (f *fakeServer) Tunnel(st pb.RunnerGateway_TunnelServer) error { return f.tunnel(st) }
