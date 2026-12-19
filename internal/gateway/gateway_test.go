package gateway_test

import (
	"context"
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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/testutil"
	"github.com/Warewave-Technology/olympos/internal/tunnel"
)

type env struct {
	gw   *gateway.Gateway
	addr string
	ca   *pki.CA
	srv  *grpc.Server
}

func start(t *testing.T) *env {
	t.Helper()
	db := testutil.DB(t)
	ca := pki.NewForTest()
	gw := gateway.New(db, ca, slog.New(slog.NewTextHandler(io.Discard, nil)))
	der, key, err := ca.IssueServerCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := gw.GRPCServer(gw.TLSConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Stop)
	return &env{gw: gw, addr: l.Addr().String(), ca: ca, srv: srv}
}

func (e *env) newCluster(t *testing.T) (uuid.UUID, string) {
	t.Helper()
	var id uuid.UUID
	if err := e.gw.DB.QueryRow(context.Background(), `INSERT INTO clusters (name) VALUES ($1) RETURNING id`, "c-"+uuid.NewString()[:8]).Scan(&id); err != nil {
		t.Fatal(err)
	}
	token := "olyb_" + uuid.NewString()
	if _, err := e.gw.DB.Exec(context.Background(), `INSERT INTO enroll_tokens (cluster_id, token_hash, expires_at) VALUES ($1,$2, now() + interval '1 hour')`,
		id, gateway.HashToken(token)); err != nil {
		t.Fatal(err)
	}
	return id, token
}

func (e *env) dial(t *testing.T, cert *tls.Certificate) pb.AgentGatewayClient {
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
	return pb.NewAgentGatewayClient(conn)
}

func enroll(t *testing.T, c pb.AgentGatewayClient, token string) (*tls.Certificate, *pb.EnrollResponse, error) {
	return enrollAs(t, c, token, pb.EnrollRole_ENROLL_ROLE_AGENT)
}

func enrollAs(t *testing.T, c pb.AgentGatewayClient, token string, role pb.EnrollRole) (*tls.Certificate, *pb.EnrollResponse, error) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// The CSR asks for a probe identity of nobody: the server ignores it.
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "spoofed-cluster/probe"}}, key)
	resp, err := c.Enroll(context.Background(), &pb.EnrollRequest{BootstrapToken: token, CsrDer: csr, Role: role})
	if err != nil {
		return nil, nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{resp.CertDer}, PrivateKey: key}, resp, nil
}

// newToken adds a bootstrap token for id that may enroll roles.
func (e *env) newToken(t *testing.T, id uuid.UUID, roles []string, ttl time.Duration) string {
	t.Helper()
	token := "olyb_" + uuid.NewString()
	if _, err := e.gw.DB.Exec(context.Background(), `INSERT INTO enroll_tokens (cluster_id, token_hash, expires_at, roles) VALUES ($1, $2, $3, $4)`,
		id, gateway.HashToken(token), time.Now().Add(ttl), roles); err != nil {
		t.Fatal(err)
	}
	return token
}

// enrolled returns a cluster with an enrolled agent and probe.
func (e *env) enrolled(t *testing.T) (id uuid.UUID, agent, probe *tls.Certificate) {
	t.Helper()
	id, token := e.newCluster(t)
	c := e.dial(t, nil)
	agent, _, err := enrollAs(t, c, token, pb.EnrollRole_ENROLL_ROLE_AGENT)
	if err != nil {
		t.Fatal(err)
	}
	probe, _, err = enrollAs(t, c, token, pb.EnrollRole_ENROLL_ROLE_PROBE)
	if err != nil {
		t.Fatal(err)
	}
	return id, agent, probe
}

func wantCode(t *testing.T, what string, err error, want codes.Code) {
	t.Helper()
	if got := status.Code(err); got != want {
		t.Fatalf("%s: got %v (%v), want %v", what, got, err, want)
	}
}

// fakeAgent answers OpenTunnel for one known target by echoing bytes.
func fakeAgent(t *testing.T, ctx context.Context, c pb.AgentGatewayClient, clusterID, knownTarget string) pb.AgentGateway_ControlClient {
	t.Helper()
	return fakeAgentWith(t, ctx, c, clusterID, knownTarget, &pb.Capabilities{MaxTunnels: 4, Prometheus: true})
}

// fakeAgentWith is fakeAgent with the capabilities it announces.
func fakeAgentWith(t *testing.T, ctx context.Context, c pb.AgentGatewayClient, clusterID, knownTarget string, caps *pb.Capabilities) pb.AgentGateway_ControlClient {
	t.Helper()
	ctl, err := c.Control(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ctl.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{ClusterId: clusterID, AgentVersion: "test",
		Capabilities: caps}}}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			m, err := ctl.Recv()
			if err != nil {
				return
			}
			ot := m.GetOpenTunnel()
			if qm := m.GetOpenQueueMonitor(); qm != nil {
				// A queue monitor: known queue and pod only, echoed like a target.
				ot = &pb.OpenTunnel{TunnelId: qm.TunnelId}
				if qm.QueueId+"/"+qm.Pod == "known-queue/nats-0" {
					ot.TargetId = knownTarget
				}
			}
			if op := m.GetOpenPrometheus(); op != nil {
				// A Prometheus tunnel: the known instance only, echoed.
				ot = &pb.OpenTunnel{TunnelId: op.TunnelId}
				if op.InstanceId == "known-prometheus" {
					ot.TargetId = knownTarget
				}
			}
			if ot == nil {
				continue
			}
			if ot.TargetId != knownTarget {
				_ = ctl.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_TunnelRejected{TunnelRejected: &pb.TunnelRejected{TunnelId: ot.TunnelId, Reason: "unknown target"}}})
				continue
			}
			go func() {
				st, err := c.Tunnel(ctx)
				if err != nil {
					return
				}
				_ = st.Send(&pb.TunnelFrame{TunnelId: ot.TunnelId})
				a, b := net.Pipe()
				go func() { _, _ = io.Copy(a, a) }() // echo server
				_ = tunnel.Bridge(b, st, ot.Compressed, tunnel.Limits{}, nil, func() { _ = st.CloseSend() })
			}()
		}
	}()
	return ctl
}

func waitConnected(t *testing.T, gw *gateway.Gateway, id uuid.UUID) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if gw.Connected(id) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("agent did not connect")
}

func TestEnrollIdentityAndSingleUseToken(t *testing.T) {
	e := start(t)
	id, token := e.newCluster(t)
	c := e.dial(t, nil)
	cert, resp, err := enroll(t, c, token)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	if resp.ClusterId != id.String() || leaf.Subject.CommonName != id.String() {
		t.Fatalf("identity must come from server, got CN %q", leaf.Subject.CommonName)
	}
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("validity %v", d)
	}
	if _, _, err := enroll(t, c, token); err == nil {
		t.Fatal("bootstrap token reused")
	}
	if _, _, err := enroll(t, c, "olyb_wrong"); err == nil {
		t.Fatal("unknown token accepted")
	}
}

// One token enrolls one agent and one probe, each once; a token enrolls
// only the roles it lists.
func TestEnrollAgentAndProbeOneTokenOnce(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	agentRole, probeRole := pb.EnrollRole_ENROLL_ROLE_AGENT, pb.EnrollRole_ENROLL_ROLE_PROBE
	id, token := e.newCluster(t)
	c := e.dial(t, nil)

	agentCert, _, err := enrollAs(t, c, token, agentRole)
	if err != nil {
		t.Fatal(err)
	}
	probeCert, resp, err := enrollAs(t, c, token, probeRole)
	if err != nil {
		t.Fatal(err)
	}
	agentLeaf, _ := x509.ParseCertificate(agentCert.Certificate[0])
	leaf, _ := x509.ParseCertificate(probeCert.Certificate[0])
	if resp.ClusterId != id.String() || leaf.Subject.CommonName != id.String()+"/probe" ||
		len(leaf.Subject.Organization) != 1 || leaf.Subject.Organization[0] != "olympos-probe" {
		t.Fatalf("probe identity must come from the server, got %v", leaf.Subject)
	}
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("probe validity %v", d)
	}
	var serial, agentSerial, probeStatus string
	var actions int
	if err := e.gw.DB.QueryRow(ctx, `SELECT probe_cert_serial, cert_serial, probe_status,
		(SELECT count(*) FROM activity_log WHERE cluster_id = $1 AND action = 'probe.enrolled') FROM clusters WHERE id = $1`, id).
		Scan(&serial, &agentSerial, &probeStatus, &actions); err != nil {
		t.Fatal(err)
	}
	if serial != pki.SerialHex(leaf.SerialNumber) || agentSerial != pki.SerialHex(agentLeaf.SerialNumber) || probeStatus != "pending" || actions != 1 {
		t.Fatalf("cluster row: probe serial %q agent serial %q status %q probe.enrolled %d", serial, agentSerial, probeStatus, actions)
	}

	if _, _, err := enrollAs(t, c, token, agentRole); err == nil {
		t.Fatal("token enrolled a second agent")
	}
	if _, _, err := enrollAs(t, c, token, probeRole); err == nil {
		t.Fatal("token enrolled a second probe")
	}

	// A probe-only token ("Install probe" on an existing cluster) and an
	// agent-only token (made before synthetic monitoring).
	probeOnly := e.newToken(t, id, []string{"probe"}, time.Hour)
	_, _, err = enrollAs(t, c, probeOnly, agentRole)
	wantCode(t, "agent with a probe-only token", err, codes.PermissionDenied)
	if _, _, err := enrollAs(t, c, probeOnly, probeRole); err != nil {
		t.Fatalf("probe-only token refused the probe: %v", err)
	}
	agentOnly := e.newToken(t, id, []string{"agent"}, time.Hour)
	_, _, err = enrollAs(t, c, agentOnly, probeRole)
	wantCode(t, "probe with an agent-only token", err, codes.PermissionDenied)
	if _, _, err := enrollAs(t, c, agentOnly, agentRole); err != nil {
		t.Fatalf("agent-only token refused the agent: %v", err)
	}

	expired := e.newToken(t, id, []string{"agent", "probe"}, -time.Minute)
	for _, r := range []pb.EnrollRole{agentRole, probeRole} {
		_, _, err := enrollAs(t, c, expired, r)
		wantCode(t, "expired token, "+r.String(), err, codes.PermissionDenied)
	}
	_, _, err = enrollAs(t, c, e.newToken(t, id, []string{"agent", "probe"}, time.Hour), pb.EnrollRole(7))
	wantCode(t, "unknown role", err, codes.InvalidArgument)
}

// A probe identity reaches nothing of AgentGateway.
func TestProbeIdentityRefusedByAgentRPCs(t *testing.T) {
	e := start(t)
	id, _, probe := e.enrolled(t)
	c := e.dial(t, probe)
	ctx := context.Background()

	ctl, err := c.Control(ctx)
	if err == nil {
		_ = ctl.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{ClusterId: id.String()}}})
		_, err = ctl.Recv()
	}
	wantCode(t, "Control", err, codes.PermissionDenied)
	if e.gw.Connected(id) {
		t.Fatal("probe identity attached as the agent")
	}

	tun, err := c.Tunnel(ctx)
	if err == nil {
		_ = tun.Send(&pb.TunnelFrame{TunnelId: uuid.NewString()})
		_, err = tun.Recv()
	}
	wantCode(t, "Tunnel", err, codes.PermissionDenied)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	_, err = c.RenewCert(ctx, &pb.RenewCertRequest{CsrDer: csr})
	wantCode(t, "AgentGateway.RenewCert", err, codes.PermissionDenied)
}

func TestControlRequiresClientCert(t *testing.T) {
	e := start(t)
	c := e.dial(t, nil)
	ctl, err := c.Control(context.Background())
	if err == nil {
		_ = ctl.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{}}})
		_, err = ctl.Recv()
	}
	if err == nil {
		t.Fatal("control stream without client cert accepted")
	}
}

func TestTunnelEchoCompressedAndUnknownTargetRejected(t *testing.T) {
	e := start(t)
	id, token := e.newCluster(t)
	cert, _, err := enroll(t, e.dial(t, nil), token)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fakeAgent(t, ctx, e.dial(t, cert), id.String(), "known-target")
	waitConnected(t, e.gw, id)

	for _, compressed := range []bool{false, true} {
		conn, err := e.gw.Dial(ctx, id, "known-target", gateway.DialOptions{Compressed: compressed})
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("hello through the tunnel, hello through the tunnel, hello through the tunnel")
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != string(msg) {
			t.Fatalf("echo: %q %v", buf, err)
		}
		if _, port, err := net.SplitHostPort(conn.LocalAddr().String()); err != nil || port == "" {
			t.Fatalf("tunnel LocalAddr must look like host:port, got %q", conn.LocalAddr())
		}
		if conn.WireBytes() == 0 {
			t.Fatal("wire bytes not counted")
		}
		conn.Close()
	}

	_, err = e.gw.Dial(ctx, id, "attacker-chosen-host:5432", gateway.DialOptions{})
	if !errors.Is(err, gateway.ErrTunnelRejected) {
		t.Fatalf("unknown target must be rejected, got %v", err)
	}
}

func TestRevokeDropsStreamAndDeniesReconnect(t *testing.T) {
	e := start(t)
	id, token := e.newCluster(t)
	cert, _, err := enroll(t, e.dial(t, nil), token)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctl := fakeAgent(t, ctx, e.dial(t, cert), id.String(), "x")
	waitConnected(t, e.gw, id)
	if err := e.gw.Revoke(ctx, e.gw.DB, id); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for e.gw.Connected(id) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if e.gw.Connected(id) {
		t.Fatal("stream not dropped after revoke")
	}
	_ = ctl
	// Reconnect with the same certificate must fail.
	c2, err := e.dial(t, cert).Control(ctx)
	if err == nil {
		_ = c2.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{ClusterId: id.String()}}})
		_, err = c2.Recv()
	}
	if err == nil {
		t.Fatal("revoked certificate accepted")
	}
}

func TestHelloClusterMismatchRejected(t *testing.T) {
	e := start(t)
	id, token := e.newCluster(t)
	cert, _, err := enroll(t, e.dial(t, nil), token)
	if err != nil {
		t.Fatal(err)
	}
	_ = id
	ctl, err := e.dial(t, cert).Control(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = ctl.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{ClusterId: uuid.NewString()}}})
	if _, err := ctl.Recv(); err == nil {
		t.Fatal("hello with foreign cluster id accepted")
	}
}

// F18: after a snapshot with generation G, only G+1, G+2, … are applied; a
// gap (or a diff before any snapshot) is dropped and a resync is requested.
func TestInventoryGenerations(t *testing.T) {
	e := start(t)
	var mu sync.Mutex
	var applied []string
	e.gw.Hooks.Inventory = func(_ context.Context, _ uuid.UUID, s *pb.InventorySnapshot) error {
		mu.Lock()
		applied = append(applied, fmt.Sprintf("snap:%d", s.Generation))
		mu.Unlock()
		return nil
	}
	e.gw.Hooks.InventoryDiff = func(_ context.Context, _ uuid.UUID, d *pb.InventoryDiff) error {
		mu.Lock()
		applied = append(applied, fmt.Sprintf("diff:%d", d.Generation))
		mu.Unlock()
		return nil
	}
	e.gw.Hooks.TargetDelete = func(_ context.Context, _ uuid.UUID, id string) error {
		mu.Lock()
		applied = append(applied, "del:"+id)
		mu.Unlock()
		return nil
	}
	id, token := e.newCluster(t)
	cert, _, err := enroll(t, e.dial(t, nil), token)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctl, err := e.dial(t, cert).Control(ctx)
	if err != nil {
		t.Fatal(err)
	}
	resyncs := make(chan struct{}, 4)
	go func() {
		for {
			m, err := ctl.Recv()
			if err != nil {
				return
			}
			if m.GetResync() != nil {
				resyncs <- struct{}{}
			}
		}
	}()
	send := func(m *pb.AgentMessage) {
		t.Helper()
		if err := ctl.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	diff := func(g uint64) *pb.AgentMessage {
		return &pb.AgentMessage{Msg: &pb.AgentMessage_InventoryDiff{InventoryDiff: &pb.InventoryDiff{Generation: g}}}
	}
	send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{ClusterId: id.String()}}})
	send(diff(4)) // before any snapshot
	send(&pb.AgentMessage{Msg: &pb.AgentMessage_Inventory{Inventory: &pb.InventorySnapshot{Generation: 10}}})
	send(diff(11))
	send(&pb.AgentMessage{Msg: &pb.AgentMessage_TargetDelete{TargetDelete: &pb.TargetDelete{TargetId: "t", Generation: 12}}})
	send(diff(14)) // gap
	send(diff(15)) // still out of order: dropped, no second resync
	send(&pb.AgentMessage{Msg: &pb.AgentMessage_Inventory{Inventory: &pb.InventorySnapshot{Generation: 20}}})
	send(diff(21))
	send(diff(0)) // agent without generations
	want := "snap:10,diff:11,del:t,snap:20,diff:21,diff:0"
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		got := strings.Join(applied, ",")
		mu.Unlock()
		if got == want {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("applied %s, want %s", got, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(resyncs); n != 2 {
		t.Fatalf("resync requests: %d, want 2 (before the first snapshot, then the gap)", n)
	}
}

// A stop ends every agent stream; that is not the agent's disconnect, so
// its Disconnected hook (a flapping count, an event) does not run. An agent
// that disconnects while the server is not stopping still gets the hook.
func TestStopDoesNotRunDisconnectedHook(t *testing.T) {
	e := start(t)
	disconnected := make(chan uuid.UUID, 4)
	e.gw.Hooks.Disconnected = func(id uuid.UUID) { disconnected <- id }
	connect := func() (uuid.UUID, context.CancelFunc) {
		id, token := e.newCluster(t)
		cert, _, err := enroll(t, e.dial(t, nil), token)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		fakeAgent(t, ctx, e.dial(t, cert), id.String(), "x")
		waitConnected(t, e.gw, id)
		return id, cancel
	}

	id1, cancel1 := connect()
	cancel1()
	select {
	case got := <-disconnected:
		if got != id1 {
			t.Fatalf("hook for %s, want %s", got, id1)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("an agent that disconnected did not get its Disconnected hook")
	}

	id2, cancel2 := connect()
	defer cancel2()
	if err := e.gw.EndRunnerStreams(context.Background()); err != nil { // the first step of a stop
		t.Fatal(err)
	}
	e.srv.Stop()
	deadline := time.Now().Add(3 * time.Second)
	for e.gw.Connected(id2) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if e.gw.Connected(id2) {
		t.Fatal("the agent's session did not end with the server")
	}
	select {
	case got := <-disconnected:
		t.Fatalf("Disconnected ran for %s during a stop", got)
	case <-time.After(300 * time.Millisecond):
	}
}

// DialQueueMonitor names a workload and a pod, never an address; the agent
// refuses what it does not know, and at most 2 monitor tunnels are open to
// a cluster at once, each also counted against the tunnel limit.
func TestDialQueueMonitor(t *testing.T) {
	e := start(t)
	id, token := e.newCluster(t)
	cert, _, err := enroll(t, e.dial(t, nil), token)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fakeAgent(t, ctx, e.dial(t, cert), id.String(), "known-target")
	waitConnected(t, e.gw, id)

	var conns []gateway.Conn
	for i := 0; i < 2; i++ {
		c, err := e.gw.DialQueueMonitor(ctx, id, "known-queue", "nats-0")
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	msg := []byte("GET /varz HTTP/1.1\r\n\r\n")
	if _, err := conns[0].Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	_ = conns[0].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conns[0], buf); err != nil || string(buf) != string(msg) {
		t.Fatalf("echo: %q %v", buf, err)
	}
	if _, err := e.gw.DialQueueMonitor(ctx, id, "known-queue", "nats-0"); !errors.Is(err, gateway.ErrTooManyQueueMonitors) {
		t.Fatalf("third monitor: %v", err)
	}
	// Other tunnels still open while monitors are at their limit (4 in all).
	other, err := e.gw.Dial(ctx, id, "known-target", gateway.DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	conns[1].Close()
	var again gateway.Conn
	for i := 0; i < 100 && again == nil; i++ {
		again, err = e.gw.DialQueueMonitor(ctx, id, "known-queue", "nats-0")
		if err != nil {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if again == nil {
		t.Fatalf("a closed monitor tunnel did not free its slot: %v", err)
	}
	again.Close()
	conns[0].Close()

	for _, x := range [][2]string{{"unknown-queue", "nats-0"}, {"known-queue", "other-pod"}, {"", ""}} {
		_, err := e.gw.DialQueueMonitor(ctx, id, x[0], x[1])
		for i := 0; i < 100 && errors.Is(err, gateway.ErrTooManyQueueMonitors); i++ { // closed tunnels end asynchronously
			time.Sleep(20 * time.Millisecond)
			_, err = e.gw.DialQueueMonitor(ctx, id, x[0], x[1])
		}
		if !errors.Is(err, gateway.ErrTunnelRejected) {
			t.Fatalf("%v: %v", x, err)
		}
	}
	if _, err := e.gw.DialQueueMonitor(ctx, uuid.New(), "known-queue", "nats-0"); !errors.Is(err, gateway.ErrAgentOffline) {
		t.Fatalf("offline: %v", err)
	}
}

// The queue reports reach their hooks.
func TestQueueReportHooks(t *testing.T) {
	e := start(t)
	got := make(chan string, 4)
	e.gw.Hooks.QueueWorkloads = func(_ context.Context, _ uuid.UUID, w *pb.QueueWorkloads) error {
		got <- "workloads:" + w.Workloads[0].Name
		return nil
	}
	e.gw.Hooks.PodAddresses = func(_ context.Context, _ uuid.UUID, a *pb.PodAddresses) error {
		got <- "addresses:" + a.Addresses[0].Ip
		return nil
	}
	id, token := e.newCluster(t)
	cert, _, err := enroll(t, e.dial(t, nil), token)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctl := fakeAgent(t, ctx, e.dial(t, cert), id.String(), "")
	waitConnected(t, e.gw, id)
	_ = ctl.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_QueueWorkloads{QueueWorkloads: &pb.QueueWorkloads{Workloads: []*pb.QueueWorkload{{Name: "nats"}}}}})
	_ = ctl.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_PodAddresses{PodAddresses: &pb.PodAddresses{Addresses: []*pb.PodAddress{{Ip: "10.0.0.1"}}}}})
	for _, want := range []string{"workloads:nats", "addresses:10.0.0.1"} {
		select {
		case g := <-got:
			if g != want {
				t.Fatalf("got %s, want %s", g, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s", want)
		}
	}
}

// DialPrometheus names an instance, never an address; the agent refuses
// one it does not know; at most 2 are open to a cluster at once, counted
// apart from the queue monitors (two of each fit, and neither kind takes
// the other's slots); an agent without the capability is never asked.
func TestDialPrometheus(t *testing.T) {
	e := start(t)
	id, token := e.newCluster(t)
	cert, _, err := enroll(t, e.dial(t, nil), token)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fakeAgent(t, ctx, e.dial(t, cert), id.String(), "known-target")
	waitConnected(t, e.gw, id)

	var conns []gateway.Conn
	for i := 0; i < 2; i++ {
		c, err := e.gw.DialQueueMonitor(ctx, id, "known-queue", "nats-0")
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	for i := 0; i < 2; i++ {
		c, err := e.gw.DialPrometheus(ctx, id, "known-prometheus", 16<<20)
		if err != nil {
			t.Fatalf("Prometheus tunnel %d while the monitors are at their limit: %v", i+1, err)
		}
		conns = append(conns, c)
	}
	if _, err := e.gw.DialPrometheus(ctx, id, "known-prometheus", 16<<20); !errors.Is(err, gateway.ErrTooManyPrometheusTunnels) &&
		!errors.Is(err, gateway.ErrTooManyTunnels) {
		t.Fatalf("third Prometheus tunnel: %v", err)
	}
	msg := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	if _, err := conns[2].Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	_ = conns[2].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conns[2], buf); err != nil || string(buf) != string(msg) {
		t.Fatalf("echo: %q %v", buf, err)
	}
	for _, c := range conns {
		c.Close()
	}
	// With the tunnels closed, a third Prometheus tunnel still is not a
	// third queue monitor: two Prometheus and one monitor fit.
	var p1, p2 gateway.Conn
	for i := 0; i < 100 && (p1 == nil || p2 == nil); i++ {
		if p1 == nil {
			p1, _ = e.gw.DialPrometheus(ctx, id, "known-prometheus", 16<<20)
		}
		if p2 == nil {
			p2, _ = e.gw.DialPrometheus(ctx, id, "known-prometheus", 16<<20)
		}
		if p1 == nil || p2 == nil {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if p1 == nil || p2 == nil {
		t.Fatal("closed Prometheus tunnels did not free their slots")
	}
	defer p1.Close()
	defer p2.Close()
	if _, err := e.gw.DialPrometheus(ctx, id, "other-instance", 16<<20); !errors.Is(err, gateway.ErrTooManyPrometheusTunnels) {
		t.Fatalf("a third Prometheus tunnel: %v", err)
	}
	p2.Close()
	var rerr error
	for i := 0; i < 100; i++ {
		_, rerr = e.gw.DialPrometheus(ctx, id, "other-instance", 16<<20)
		if !errors.Is(rerr, gateway.ErrTooManyPrometheusTunnels) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !errors.Is(rerr, gateway.ErrTunnelRejected) {
		t.Fatalf("an unknown instance: %v, want rejected", rerr)
	}
}

func TestDialPrometheusNeedsTheCapability(t *testing.T) {
	e := start(t)
	id, token := e.newCluster(t)
	cert, _, err := enroll(t, e.dial(t, nil), token)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fakeAgentWith(t, ctx, e.dial(t, cert), id.String(), "known-target", &pb.Capabilities{MaxTunnels: 4})
	waitConnected(t, e.gw, id)
	if _, err := e.gw.DialPrometheus(ctx, id, "known-prometheus", 16<<20); !errors.Is(err, gateway.ErrNoPrometheusSupport) {
		t.Fatalf("an agent without the capability: %v", err)
	}
}
