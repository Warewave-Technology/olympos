//go:build dev

package restorerunner_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/backup/engines/postgres"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/runner"
	"github.com/Warewave-Technology/olympos/internal/runner/docker"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// TestRunnerEndToEnd runs the whole of RT1 on this machine: the server
// (API, gateway and the runners service) in process, a runner enrolled
// with the install command the API hands out, and the runner's real client
// and Runs on the local Docker daemon. A PostgreSQL 16 test server is
// started with a sealed password, the PostgreSQL engine's connection test
// reaches it through EngineContextFor, and it is removed; a revoke then
// drops the runner for good.
//
// Linux only, with a Docker daemon that remaps users and enforces volume
// quotas (docs/install-runner.md), and the dev Postgres
// (OLYMPOS_TEST_PG_DSN). Without Docker it skips unless
// OLYMPOS_REQUIRE_DOCKER=1; OLYMPOS_SKIP_DOCKER=1 skips it always.
//
//	OLYMPOS_REQUIRE_DOCKER=1 OLYMPOS_REQUIRE_DB=1 go test -tags dev ./internal/restorerunner/ -run TestRunnerEndToEnd -count=1 -v
func TestRunnerEndToEnd(t *testing.T) {
	if testutil.DockerSkipped() {
		t.Skip("OLYMPOS_SKIP_DOCKER=1")
	}
	dk := docker.New(runner.DefaultDockerSocket)
	ictx, icancel := context.WithTimeout(context.Background(), 10*time.Second)
	info, err := dk.Info(ictx)
	icancel()
	if err != nil {
		if os.Getenv("OLYMPOS_REQUIRE_DOCKER") == "1" {
			t.Fatalf("docker not available: %v", err)
		}
		t.Skipf("docker not available (%v); set OLYMPOS_REQUIRE_DOCKER=1 to fail instead", err)
	}
	if !info.UsernsRemap {
		t.Skip("the Docker daemon does not remap users (userns-remap); the runner refuses such a daemon")
	}
	var pgImage string
	for _, img := range restorerunner.OlymposImages() {
		if img.Engine == "postgresql" && img.Line == "16" {
			pgImage = img.Image
		}
	}
	if pgImage == "" {
		t.Fatal("no PostgreSQL 16 image in runner_images.env")
	}

	// The runner's binary: it enrolls (the install command), and it is the
	// relay inside the test server's network namespace.
	bin := filepath.Join(t.TempDir(), "olympos-runner")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/olympos-runner")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the runner: %v\n%s", err, out)
	}

	// The server. The gateway listens before the API exists, so the install
	// command names its address.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	events := &runnerEvents{ch: make(chan runnerEvent, 32)}
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		svc := &restorerunner.Service{DB: e.DB, Gateway: e.Gateway, Log: e.Log}
		svc.InstallHooks(&e.Gateway.RunnerHooks)
		events.observe(&e.Gateway.RunnerHooks)
		return []server.Module{&restorerunner.API{Svc: svc, CA: e.CA, GatewayURL: l.Addr().String(), Version: "v0.6.0", Log: e.Log}}
	}})
	der, key, err := e.CA.IssueServerCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := e.Gateway.GRPCServer(e.Gateway.TLSConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}))
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Stop)
	admin := e.Login(e.Principal("ada", "Member", "admin"))

	var created installView
	if code := admin.Do("POST", "/api/v1/restore-runners", map[string]any{"name": "e2e"}, &created); code != 201 {
		t.Fatalf("add the runner: %d", code)
	}
	runnerID := uuid.MustParse(created.Runner.ID)

	// The install command's enroll line, as the admin runs it on the VM,
	// with the token on standard input (a pipe), never in argv. It runs as
	// the runner's user (sudo -u olympos-runner); this test is that user.
	// The config starts as the package ships it (with its empty `server: ""`,
	// which enroll fills in), plus this test's paths.
	dir := shortDir(t)
	cfgPath := filepath.Join(dir, "runner.yaml")
	shipped, err := os.ReadFile("../../deploy/runner/runner.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(shipped, []byte("caFile: "+filepath.Join(dir, "ca.crt")+"\nidentityDir: "+filepath.Join(dir, "identity")+
		"\ndataDir: "+filepath.Join(dir, "runs")+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	enrollLine := created.Command[strings.LastIndex(created.Command, "\n")+1:]
	argv, _, ok := strings.Cut(enrollLine, " <<< ")
	fields := strings.Fields(argv)
	if !ok || len(fields) < 5 || strings.Join(fields[:3], " ") != "sudo -u olympos-runner" || fields[3] != "olympos-runner" || fields[4] != "enroll" {
		t.Fatalf("install command %q", created.Command)
	}
	fields = fields[3:]
	enroll := exec.Command(bin, append(fields[1:], "--config", cfgPath)...)
	enroll.Stdin = strings.NewReader(token(t, created.Command) + "\n")
	if out, err := enroll.CombinedOutput(); err != nil || !strings.Contains(string(out), "enrolled as runner "+runnerID.String()) {
		t.Fatalf("enroll: %v\n%s", err, out)
	}

	// The runner: its client and Runs, as `olympos-runner run` has them.
	cfg, err := runner.LoadConfig(cfgPath)
	if err != nil || cfg.Server != l.Addr().String() {
		t.Fatalf("runner.yaml after enroll: server %q, %v", cfg.Server, err)
	}
	ident, err := runner.LoadIdentity(cfg.IdentityDir)
	if err != nil || ident.RunnerID() != runnerID.String() {
		t.Fatalf("identity: %v", err)
	}
	defer cleanupRuns(runnerID.String())
	logw := &lockedLog{t: t}
	t.Cleanup(logw.stop)
	rlog := slog.New(slog.NewTextHandler(logw, &slog.HandlerOptions{Level: slog.LevelDebug}))
	runs := runner.NewRuns(cfg, docker.New(cfg.DockerSocket), ident.RunnerID(), rlog)
	runs.SetRelayBinary(bin)
	runs.StartQuotaTest()
	client := runner.NewClient(cfg, ident, runs, rlog)
	rctx, rcancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- client.Run(rctx) }()
	defer func() {
		rcancel()
		if err := <-runDone; err != nil {
			t.Errorf("client.Run: %v", err)
		}
		runs.Close()
	}()

	// Online, with what its hello reported, and quota_ok from the capacity
	// report that follows the quota self-test (the hello does not wait).
	r := waitRunnerView(t, admin, runnerID, 10*time.Minute, func(r restorerunner.Runner) bool { return r.Status == "online" && r.QuotaOK })
	if !r.DockerUserns || !r.QuotaOK || r.CPUs == nil || *r.CPUs != int32(info.NCPU) || r.MemoryBytes == nil || *r.MemoryBytes != info.MemTotal ||
		r.FreeDiskBytes == nil || *r.FreeDiskBytes <= 0 || r.Version != runner.Version || r.DockerVersion != info.ServerVersion {
		t.Fatalf("online runner %+v", r)
	}
	t.Logf("online: %d cpus, %d MiB memory, %d MiB free disk, docker %s", *r.CPUs, *r.MemoryBytes>>20, *r.FreeDiskBytes>>20, r.DockerVersion)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	runID := uuid.NewString()
	pw := "pw-" + uuid.NewString()
	err = e.Gateway.StartRunnerServer(ctx, runnerID, func(ri gateway.RunnerInfo) (*pb.StartServer, error) {
		enc, ct, err := runnerwire.SealPassword(ri.PublicKey, runID, ri.RunnerID.String(), []byte(pw))
		if err != nil {
			return nil, err
		}
		return &pb.StartServer{RunId: runID, Engine: "postgresql", Image: pgImage,
			Limits:      &pb.ServerLimits{MemoryBytes: 1 << 30, NanoCpus: 1e9, DiskBytes: 1 << 30},
			Credentials: &pb.SealedCredentials{Enc: enc, Ciphertext: ct}}, nil
	})
	if err != nil {
		t.Fatalf("StartRunnerServer: %v", err)
	}
	events.wait(t, "ready", runID, "", 10*time.Minute)

	// The engine's connection test, through the runner: plaintext inside
	// the compressed tunnel, the run's password.
	var credCalls int
	ec := restorerunner.EngineContextFor(e.Gateway, runnerID, runID, func(context.Context) (backup.Credential, error) {
		credCalls++
		return backup.Credential{Username: "olympos_admin", Secret: []byte(pw)}, nil
	})
	ct, err := (&postgres.Engine{}).TestConnection(ctx, ec)
	if err != nil || ct.Error != "" || !ct.Reached || ct.TLS || !strings.HasPrefix(ct.ServerVersion, "16") || credCalls == 0 {
		t.Fatalf("TestConnection: %v %+v", err, ct)
	}
	for _, p := range ct.Privileges {
		// The tls line only says the test server has no TLS (ct.TLS is
		// false, checked above). pg_dump is the server's tool, not the test
		// server's: this machine may lack it.
		if !p.OK && p.Name != "tls" && p.Name != "pg_dump" {
			t.Errorf("privilege %s: %s", p.Name, p.Detail)
		}
		t.Logf("privilege %s ok=%v: %s", p.Name, p.OK, p.Detail)
	}
	// A wrong password is refused: the test server's own login holds.
	bad := restorerunner.EngineContextFor(e.Gateway, runnerID, runID, func(context.Context) (backup.Credential, error) {
		return backup.Credential{Username: "olympos_admin", Secret: []byte("wrong-" + pw)}, nil
	})
	if ct, err := (&postgres.Engine{}).TestConnection(ctx, bad); err != nil || ct.ErrorKind != backup.ConnErrAuth {
		t.Errorf("TestConnection with a wrong password: %v %+v", err, ct)
	}
	var tlsFindings string
	if err := e.DB.QueryRow(ctx, `SELECT count(*)::text FROM findings WHERE control_id = 'tls.missing'`).Scan(&tlsFindings); err != nil || tlsFindings != "0" {
		t.Errorf("tls.missing findings: %s %v", tlsFindings, err)
	}

	if err := e.Gateway.StopRunnerServer(ctx, runnerID, runID); err != nil {
		t.Fatalf("StopRunnerServer: %v", err)
	}
	events.wait(t, "removed", runID, "", 2*time.Minute)
	if out := dockerOut(t, "ps", "-aq", "--filter", "label=olympos.run="+runID); out != "" {
		t.Errorf("containers left: %s", out)
	}
	if out := dockerOut(t, "volume", "ls", "-q", "--filter", "label=olympos.run="+runID); out != "" {
		t.Errorf("volumes left: %s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "runs", runID)); err == nil {
		t.Error("run dir left")
	}

	// Revoked: the stream ends, and the runner cannot connect again.
	if code := admin.Do("POST", "/api/v1/restore-runners/"+runnerID.String()+"/revoke", nil, nil); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	deadline := time.Now().Add(30 * time.Second)
	for client.Connected() || e.Gateway.RunnerConnected(runnerID) {
		if time.Now().After(deadline) {
			t.Fatal("the revoked runner's stream is still open after 30 s")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := reconnect(ctx, e, l.Addr().String(), ident); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("reconnect after revoke: %v, want PermissionDenied", err)
	} else {
		t.Logf("reconnect after revoke: %v", err)
	}
	// The client keeps retrying (1 s backoff, and more); none gets in.
	time.Sleep(3 * time.Second)
	if client.Connected() || e.Gateway.RunnerConnected(runnerID) {
		t.Fatal("the revoked runner reconnected")
	}
	if r := waitRunnerView(t, admin, runnerID, time.Second, func(restorerunner.Runner) bool { return true }); r.Status != "revoked" {
		t.Fatalf("status after revoke: %s", r.Status)
	}
}

// reconnect opens a stream with the runner's identity, as its client does,
// and returns why it was refused (nil: the gateway answered the hello).
func reconnect(ctx context.Context, e *apitest.Env, addr string, ident *runner.Identity) error {
	cfg := &tls.Config{RootCAs: e.CA.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13, GetClientCertificate: ident.GetClientCertificate}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	st, err := pb.NewRunnerGatewayClient(conn).Connect(ctx)
	if err != nil {
		return err
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := st.Send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_Hello{Hello: &pb.RunnerHello{Version: runner.Version, HpkePublicKey: key.PublicKey().Bytes(),
		DockerUserns: true, QuotaOk: true}}}); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if _, err := st.Recv(); err != nil {
		return fmt.Errorf("%s: %w", status.Code(err), err)
	}
	return nil
}

// runnerEvent is a ServerReady, ServerFailed or ServerRemoved the gateway's
// hooks received.
type runnerEvent struct{ kind, runID, code string }

// runnerEvents wraps the Ready, Failed and Removed hooks (the restore
// tests', not installed here: this run is no test run) so the test sees
// what the runner reported.
type runnerEvents struct{ ch chan runnerEvent }

func (ev *runnerEvents) observe(h *gateway.RunnerHooks) {
	ready, failed, removed := h.Ready, h.Failed, h.Removed
	put := func(x runnerEvent) {
		select {
		case ev.ch <- x:
		default:
		}
	}
	// Not installed here, the runs are held: the gateway counts none.
	h.Ready = func(ctx context.Context, id uuid.UUID, m *pb.ServerReady) bool {
		held := ready == nil || ready(ctx, id, m)
		put(runnerEvent{"ready", m.GetRunId(), ""})
		return held
	}
	h.Failed = func(ctx context.Context, id uuid.UUID, m *pb.ServerFailed) bool {
		held := failed == nil || failed(ctx, id, m)
		put(runnerEvent{"failed", m.GetRunId(), m.GetCode()})
		return held
	}
	h.Removed = func(ctx context.Context, id uuid.UUID, m *pb.ServerRemoved) bool {
		held := removed == nil || removed(ctx, id, m)
		put(runnerEvent{"removed", m.GetRunId(), m.GetErrorCode()})
		return held
	}
}

// wait returns once the run reports kind with code; any other report of
// the run fails the test.
func (ev *runnerEvents) wait(t *testing.T, kind, runID, code string, d time.Duration) {
	t.Helper()
	timeout := time.After(d)
	for {
		select {
		case x := <-ev.ch:
			if x.runID != runID {
				continue
			}
			if x.kind != kind || x.code != code {
				t.Fatalf("run %s reported %s %q, want %s %q", runID, x.kind, x.code, kind, code)
			}
			return
		case <-timeout:
			t.Fatalf("run %s: no %s within %s", runID, kind, d)
		}
	}
}

func waitRunnerView(t *testing.T, admin *apitest.Client, id uuid.UUID, d time.Duration, ok func(restorerunner.Runner) bool) restorerunner.Runner {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		var list struct {
			Items []restorerunner.Runner `json:"items"`
		}
		if code := admin.Do("GET", "/api/v1/restore-runners", nil, &list); code != 200 {
			t.Fatalf("list runners: %d", code)
		}
		for _, r := range list.Items {
			if r.ID == id && ok(r) {
				return r
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("runner %s: not as expected within %s: %+v", id, d, list.Items)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// shortDir is a temporary directory with a short path: the runs' sockets
// live under it (a Unix socket path has at most 107 bytes).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "olr-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// cleanupRuns removes whatever a failed test left of the runner's runs.
func cleanupRuns(runnerID string) {
	out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=olympos.runner="+runnerID).Output()
	for _, id := range strings.Fields(string(out)) {
		_ = exec.Command("docker", "rm", "-f", "-v", id).Run()
	}
	out, _ = exec.Command("docker", "volume", "ls", "-q", "--filter", "label=olympos.runner="+runnerID).Output()
	for _, v := range strings.Fields(string(out)) {
		_ = exec.Command("docker", "volume", "rm", "-f", v).Run()
	}
}

func dockerOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// lockedLog writes the runner's log into the test's output until the test
// ends (a late line is dropped: t.Log after the test panics).
type lockedLog struct {
	mu   sync.Mutex
	t    *testing.T
	done bool
}

func (w *lockedLog) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.done {
		w.t.Log(strings.TrimSpace(string(b)))
	}
	return len(b), nil
}

func (w *lockedLog) stop() {
	w.mu.Lock()
	w.done = true
	w.mu.Unlock()
}
