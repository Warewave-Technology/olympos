//go:build dev

package restorerunner_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/server"
)

type apiEnv struct {
	*apitest.Env
	t     *testing.T
	admin *apitest.Client
	addr  string
}

func newAPIEnv(t *testing.T) *apiEnv {
	t.Helper()
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		svc := &restorerunner.Service{DB: e.DB, Gateway: e.Gateway, Log: e.Log}
		svc.InstallHooks(&e.Gateway.RunnerHooks)
		return []server.Module{&restorerunner.API{Svc: svc, CA: e.CA, GatewayURL: "gw.test:8443", Version: "v0.6.0-rc.1", Log: e.Log}}
	}})
	return &apiEnv{Env: e, t: t, admin: e.Login(e.Principal("ada", "Member", "admin"))}
}

type runnerView struct {
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	Status          string           `json:"status"`
	SourceCIDR      *string          `json:"source_cidr"`
	CapDiskBytes    *int64           `json:"cap_disk_bytes"`
	CapMemoryBytes  *int64           `json:"cap_memory_bytes"`
	Running         int              `json:"running"`
	PendingCleanups []map[string]any `json:"pending_cleanups"`
}

type installView struct {
	Runner    runnerView `json:"runner"`
	Command   string     `json:"command"`
	ExpiresAt time.Time  `json:"expires_at"`
}

type errView struct {
	Error  string            `json:"error"`
	Fields map[string]string `json:"fields"`
}

var tokenRe = regexp.MustCompile(`<<< '(olyr_[A-Za-z0-9_-]+)'`)

func token(t *testing.T, command string) string {
	t.Helper()
	m := tokenRe.FindStringSubmatch(command)
	if m == nil {
		t.Fatalf("no token in %q", command)
	}
	return m[1]
}

func (x *apiEnv) add(name string) installView {
	x.t.Helper()
	var out installView
	if code := x.admin.Do("POST", "/api/v1/restore-runners", map[string]any{"name": name}, &out); code != 201 {
		x.t.Fatalf("add %s: %d", name, code)
	}
	return out
}

func (x *apiEnv) exec(sql string, args ...any) {
	x.t.Helper()
	if _, err := x.DB.Exec(context.Background(), sql, args...); err != nil {
		x.t.Fatalf("%s: %v", sql, err)
	}
}

func (x *apiEnv) str(sql string, args ...any) string {
	x.t.Helper()
	var s string
	if err := x.DB.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		x.t.Fatalf("%s: %v", sql, err)
	}
	return s
}

// grpcRunner serves the env's gateway and returns a RunnerGateway client
// without a client certificate (Enroll).
func (x *apiEnv) grpcRunner() pb.RunnerGatewayClient {
	x.t.Helper()
	der, key, err := x.CA.IssueServerCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		x.t.Fatal(err)
	}
	srv := x.Gateway.GRPCServer(x.Gateway.TLSConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		x.t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	x.t.Cleanup(srv.Stop)
	x.addr = l.Addr().String()
	return x.dial(nil)
}

func (x *apiEnv) dial(cert *tls.Certificate) pb.RunnerGatewayClient {
	x.t.Helper()
	cfg := &tls.Config{RootCAs: x.CA.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	conn, err := grpc.NewClient(x.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		x.t.Fatal(err)
	}
	x.t.Cleanup(func() { conn.Close() })
	return pb.NewRunnerGatewayClient(conn)
}

func enroll(c pb.RunnerGatewayClient, token string) error {
	_, err := enrollCert(c, token)
	return err
}

func enrollCert(c pb.RunnerGatewayClient, token string) (*tls.Certificate, error) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	resp, err := c.Enroll(context.Background(), &pb.RunnerEnrollRequest{BootstrapToken: token, CsrDer: csr, RunnerVersion: "v-test"})
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{resp.CertDer}, PrivateKey: key}, nil
}

// connect opens a runner stream and sends its hello; it returns the stream
// and the first message (or the refusal).
func connect(ctx context.Context, c pb.RunnerGatewayClient) (pb.RunnerGateway_ConnectClient, *pb.ServerRunnerMessage, error) {
	st, err := c.Connect(ctx)
	if err != nil {
		return nil, nil, err
	}
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if err := st.Send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_Hello{Hello: &pb.RunnerHello{Version: "v0.6.0", DockerVersion: "29.1.3",
		Arch: "amd64", Cpus: 8, MemoryBytes: 16 << 30, FreeDiskBytes: 200 << 30, HpkePublicKey: key.PublicKey().Bytes(),
		DockerUserns: true, QuotaOk: true}}}); err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, err
	}
	m, err := st.Recv()
	return st, m, err
}

// The hooks over the real gateway: an enrolled runner that connects is
// online with its hello; a second stream is refused, the first one kept.
func TestRunnerConnectsThroughTheGateway(t *testing.T) {
	x := newAPIEnv(t)
	rg := x.grpcRunner()
	created := x.add("r1")
	cert, err := enrollCert(rg, token(t, created.Command))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := x.dial(cert)
	first, m, err := connect(ctx, c)
	if err != nil || m.GetReconcile() == nil {
		t.Fatalf("connect: %v %v", m, err)
	}
	if got := x.str(`SELECT status || '|' || arch || '|' || cpus || '|' || (last_peer LIKE '127.0.0.1:%') FROM restore_runners WHERE id = $1`,
		created.Runner.ID); got != "online|amd64|8|true" {
		t.Fatalf("row %s", got)
	}
	if !x.Gateway.RunnerConnected(uuid.MustParse(created.Runner.ID)) {
		t.Fatal("not connected")
	}
	// A second stream, from the same host: refused quietly.
	if _, _, err := connect(ctx, x.dial(cert)); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("second stream: %v", err)
	}
	if got := x.str(`SELECT count(*)::text FROM activity_log WHERE action = 'restore_runner.duplicate_connection'`); got != "0" {
		t.Fatalf("a same-host refusal recorded: %s", got)
	}
	if !x.Gateway.RunnerConnected(uuid.MustParse(created.Runner.ID)) {
		t.Fatal("the first stream was dropped")
	}

	// Revoked: the stream goes.
	if code := x.admin.Do("POST", "/api/v1/restore-runners/"+created.Runner.ID+"/revoke", nil, nil); code != 204 {
		t.Fatalf("revoke %d", code)
	}
	for {
		if _, err := first.Recv(); err != nil {
			break
		}
	}
	if x.Gateway.RunnerConnected(uuid.MustParse(created.Runner.ID)) {
		t.Fatal("a revoked runner stays connected")
	}
}

// Only a global admin reaches the routes: an operator, and an admin of
// one environment, get 403 on every one. The admin's add answers 201 with
// the install command, and the token is in no activity row and no log.
func TestRunnersAPIAdminOnly(t *testing.T) {
	x := newAPIEnv(t)
	created := x.add("runner-1")
	img := map[string]any{"engine": "postgresql", "line": "16", "image": "registry.example/pg@sha256:" + strings.Repeat("a", 64), "label": "PostGIS"}
	var approved restorerunner.Image
	if code := x.admin.Do("POST", "/api/v1/restore-runners/images", img, &approved); code != 201 || approved.ID == "" {
		t.Fatalf("approve: %d %+v", code, approved)
	}

	id := created.Runner.ID
	routes := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/restore-runners", nil},
		{"POST", "/api/v1/restore-runners", map[string]any{"name": "runner-2"}},
		{"POST", "/api/v1/restore-runners/" + id + "/token", nil},
		{"PATCH", "/api/v1/restore-runners/" + id, map[string]any{"cap_disk_bytes": 1 << 30}},
		{"POST", "/api/v1/restore-runners/" + id + "/revoke", nil},
		{"DELETE", "/api/v1/restore-runners/" + id, nil},
		{"GET", "/api/v1/restore-runners/images", nil},
		{"POST", "/api/v1/restore-runners/images", map[string]any{"engine": "postgresql", "line": "17", "image": img["image"]}},
		{"DELETE", "/api/v1/restore-runners/images/" + approved.ID, nil},
	}
	for _, who := range []*apitest.Client{
		x.Login(x.Principal("otto", "Member", "operator")),
		x.Login(x.Principal("sam", "Member", "admin@env=dev")),
	} {
		for _, r := range routes {
			if code := who.Do(r.method, r.path, r.body, nil); code != 403 {
				t.Errorf("%s: %s %s → %d, want 403", who.P.DisplayName, r.method, r.path, code)
			}
		}
	}
	if got := x.str(`SELECT status || '|' || count(*) OVER () FROM restore_runners`); got != "pending|1" {
		t.Fatalf("runners after the refused calls: %s", got)
	}

	if created.Runner.Name != "runner-1" || created.Runner.Status != "pending" || created.Runner.PendingCleanups == nil {
		t.Fatalf("runner %+v", created.Runner)
	}
	if time.Until(created.ExpiresAt) < 55*time.Minute || time.Until(created.ExpiresAt) > 61*time.Minute {
		t.Errorf("expires_at %s", created.ExpiresAt)
	}
	cmd := created.Command
	for _, want := range []string{
		"sudo apt install ./olympos-runner_0.6.0.rc.1-1_$(dpkg --print-architecture).deb\n",
		"sudo -u olympos-runner olympos-runner enroll --server gw.test:8443 --ca ",
		" <<< 'olyr_",
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("command %q lacks %q", cmd, want)
		}
	}
	tok := token(t, cmd)
	if len(tok) != len("olyr_")+43 {
		t.Errorf("token length %d", len(tok))
	}
	if got := x.str(`SELECT string_agg(action || ' ' || details::text, E'\n') FROM activity_log WHERE action LIKE 'restore_runner%'`); strings.Contains(got, tok) ||
		!strings.Contains(got, "restore_runner.created") || !strings.Contains(got, "restore_runner_image.approved") {
		t.Fatalf("activity %s", got)
	}
	if strings.Contains(x.LogBuf.String(), tok) {
		t.Fatal("the token is in the log")
	}

	var list struct {
		Items []runnerView `json:"items"`
	}
	if code := x.admin.Do("GET", "/api/v1/restore-runners", nil, &list); code != 200 || len(list.Items) != 1 || list.Items[0].ID != id ||
		list.Items[0].PendingCleanups == nil || len(list.Items[0].PendingCleanups) != 0 {
		t.Fatalf("list %d %+v", code, list)
	}

	// The name is checked, and is unique.
	for _, bad := range []string{"", "Bad", "-x", strings.Repeat("a", 64)} {
		var e errView
		if code := x.admin.Do("POST", "/api/v1/restore-runners", map[string]any{"name": bad}, &e); code != 422 || e.Fields["name"] == "" {
			t.Errorf("name %q: %d %+v", bad, code, e)
		}
	}
	var e errView
	if code := x.admin.Do("POST", "/api/v1/restore-runners", map[string]any{"name": "runner-1"}, &e); code != 422 || e.Fields["name"] == "" {
		t.Errorf("duplicate name: %d %+v", code, e)
	}
}

// Adding with a source network and caps; PATCH changes and clears them; a
// revoked runner cannot be changed.
func TestRunnerCreateAndPatch(t *testing.T) {
	x := newAPIEnv(t)
	var out installView
	if code := x.admin.Do("POST", "/api/v1/restore-runners", map[string]any{"name": "r1", "source_cidr": "10.1.2.3/16",
		"cap_disk_bytes": 100 << 30, "cap_memory_bytes": 8 << 30}, &out); code != 201 {
		t.Fatalf("add: %d", code)
	}
	if out.Runner.SourceCIDR == nil || *out.Runner.SourceCIDR != "10.1.0.0/16" || out.Runner.CapDiskBytes == nil || *out.Runner.CapDiskBytes != 100<<30 {
		t.Fatalf("runner %+v", out.Runner)
	}
	for _, bad := range []map[string]any{{"source_cidr": "10.0.0.300/8"}, {"source_cidr": "x"}, {"cap_disk_bytes": 0}, {"cap_memory_bytes": -1}} {
		var e errView
		if code := x.admin.Do("PATCH", "/api/v1/restore-runners/"+out.Runner.ID, bad, &e); code != 422 || len(e.Fields) != 1 {
			t.Errorf("patch %v: %d %+v", bad, code, e)
		}
		e = errView{}
		if code := x.admin.Do("POST", "/api/v1/restore-runners", with(bad, "name", "r9"), &e); code != 422 || len(e.Fields) != 1 {
			t.Errorf("add %v: %d %+v", bad, code, e)
		}
	}

	var r runnerView
	if code := x.admin.Do("PATCH", "/api/v1/restore-runners/"+out.Runner.ID, map[string]any{"source_cidr": nil, "cap_memory_bytes": 4 << 30}, &r); code != 200 {
		t.Fatalf("patch: %d", code)
	}
	if r.SourceCIDR != nil || r.CapDiskBytes == nil || *r.CapDiskBytes != 100<<30 || r.CapMemoryBytes == nil || *r.CapMemoryBytes != 4<<30 {
		t.Fatalf("patched %+v", r)
	}
	if code := x.admin.Do("PATCH", "/api/v1/restore-runners/"+out.Runner.ID, map[string]any{"cap_disk_bytes": nil, "source_cidr": "192.168.1.0/24"}, &r); code != 200 ||
		r.CapDiskBytes != nil || r.SourceCIDR == nil || *r.SourceCIDR != "192.168.1.0/24" {
		t.Fatalf("patch: %d %+v", code, r)
	}
	if got := x.str(`SELECT count(*)::text FROM activity_log WHERE action = 'restore_runner.changed'`); got != "2" {
		t.Fatalf("changed activity %s", got)
	}
	if code := x.admin.Do("PATCH", "/api/v1/restore-runners/00000000-0000-0000-0000-000000000001", map[string]any{"cap_disk_bytes": 1}, nil); code != 404 {
		t.Errorf("unknown runner: %d", code)
	}
	x.exec(`UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, out.Runner.ID)
	if code := x.admin.Do("PATCH", "/api/v1/restore-runners/"+out.Runner.ID, map[string]any{"cap_disk_bytes": 1}, nil); code != 409 {
		t.Errorf("revoked: %d", code)
	}
}

func with(m map[string]any, k string, v any) map[string]any {
	out := map[string]any{k: v}
	for kk, vv := range m {
		out[kk] = vv
	}
	return out
}

// A pending runner gets a new token, and the old one no longer enrolls; an
// online runner gets 409.
func TestRunnerTokenReissue(t *testing.T) {
	x := newAPIEnv(t)
	rg := x.grpcRunner()
	created := x.add("r1")
	first := token(t, created.Command)

	var again installView
	if code := x.admin.Do("POST", "/api/v1/restore-runners/"+created.Runner.ID+"/token", nil, &again); code != 200 {
		t.Fatalf("reissue: %d", code)
	}
	second := token(t, again.Command)
	if second == first || again.Runner.ID != created.Runner.ID {
		t.Fatalf("reissue gave %+v", again)
	}
	if err := enroll(rg, first); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("the old token: %v", err)
	}
	if err := enroll(rg, second); err != nil {
		t.Fatalf("the new token: %v", err)
	}
	if got := x.str(`SELECT count(*)::text FROM activity_log WHERE action = 'restore_runner.token' AND object_id = $1 AND details::text NOT LIKE '%olyr_%'`,
		created.Runner.ID); got != "1" {
		t.Fatalf("token activity %s", got)
	}

	x.exec(`UPDATE restore_runners SET status = 'online' WHERE id = $1`, created.Runner.ID)
	if code := x.admin.Do("POST", "/api/v1/restore-runners/"+created.Runner.ID+"/token", nil, nil); code != 409 {
		t.Fatalf("online runner: %d", code)
	}
	if code := x.admin.Do("POST", "/api/v1/restore-runners/00000000-0000-0000-0000-000000000001/token", nil, nil); code != 404 {
		t.Fatalf("unknown runner: %d", code)
	}
}

// Deleting an online runner gives 409; revoking denies its certificates;
// deleting a revoked one gives 204.
func TestDeleteOnlyRevoked(t *testing.T) {
	x := newAPIEnv(t)
	created := x.add("r1")
	id := created.Runner.ID
	x.exec(`UPDATE restore_runners SET status = 'online', cert_serial = 'abc123', prev_cert_serial = 'abc122' WHERE id = $1`, id)

	if code := x.admin.Do("DELETE", "/api/v1/restore-runners/"+id, nil, nil); code != 409 {
		t.Fatalf("delete online: %d", code)
	}
	if code := x.admin.Do("POST", "/api/v1/restore-runners/"+id+"/revoke", nil, nil); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	if got := x.str(`SELECT status FROM restore_runners WHERE id = $1`, id); got != "revoked" {
		t.Fatalf("status %s", got)
	}
	if got := x.str(`SELECT string_agg(serial, ',' ORDER BY serial) FROM revoked_certs WHERE runner_id = $1`, id); got != "abc122,abc123" {
		t.Fatalf("revoked serials %s", got)
	}
	if code := x.admin.Do("POST", "/api/v1/restore-runners/"+id+"/revoke", nil, nil); code != 409 {
		t.Fatalf("revoke twice: %d", code)
	}
	if code := x.admin.Do("DELETE", "/api/v1/restore-runners/"+id, nil, nil); code != 204 {
		t.Fatalf("delete revoked: %d", code)
	}
	if got := x.str(`SELECT count(*)::text FROM restore_runners`); got != "0" {
		t.Fatalf("runners %s", got)
	}
	if got := x.str(`SELECT count(*)::text FROM revoked_certs WHERE runner_id = $1`, id); got != "2" {
		t.Fatalf("the deny list lost the serial: %s", got)
	}
	if got := x.str(`SELECT string_agg(action, ',' ORDER BY at, action) FROM activity_log WHERE object_id = $1`, id); got != "restore_runner.created,restore_runner.revoked,restore_runner.deleted" {
		t.Fatalf("activity %s", got)
	}
	for _, r := range []struct{ method, path string }{{"DELETE", "/api/v1/restore-runners/" + id}, {"POST", "/api/v1/restore-runners/" + id + "/revoke"}} {
		if code := x.admin.Do(r.method, r.path, nil, nil); code != 404 {
			t.Errorf("%s %s after delete: %d", r.method, r.path, code)
		}
	}
}

// A stream held on this replica ends at its next Seen once its row no
// longer names it: what a revoke, or a source network change, saved on
// another replica leaves (that replica cannot drop the stream itself).
func TestStreamEndsWhenItsRowLetsGo(t *testing.T) {
	for name, change := range map[string]string{
		"revoked elsewhere": `UPDATE restore_runners SET status = 'revoked' WHERE id = $1`,
		"claim cleared":     `UPDATE restore_runners SET stream_replica = NULL, stream_seen_at = NULL WHERE id = $1`,
		"claim taken":       `UPDATE restore_runners SET stream_replica = 'replica-b' WHERE id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			x := newAPIEnv(t)
			rg := x.grpcRunner()
			created := x.add("r1")
			id := uuid.MustParse(created.Runner.ID)
			cert, err := enrollCert(rg, token(t, created.Command))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			st, m, err := connect(ctx, x.dial(cert))
			if err != nil || m.GetReconcile() == nil {
				t.Fatalf("connect: %v %v", m, err)
			}
			x.exec(change, id)
			// The runner's next message makes the gateway call Seen.
			if err := st.Send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_Pong{Pong: &pb.Pong{UnixNano: 1}}}); err != nil {
				t.Fatal(err)
			}
			for {
				if _, err := st.Recv(); err != nil {
					if ctx.Err() != nil {
						t.Fatal("the stream stayed open")
					}
					break
				}
			}
			deadline := time.Now().Add(5 * time.Second)
			for x.Gateway.RunnerConnected(id) {
				if time.Now().After(deadline) {
					t.Fatal("the gateway still counts the stream")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// Changing the source network clears the stream claim, so the replica that
// holds the stream drops it at its next Seen and the runner reconnects
// through the new check. Setting the same network, or a cap, keeps it.
func TestPatchSourceCIDRClearsTheClaim(t *testing.T) {
	x := newAPIEnv(t)
	created := x.add("r1")
	id := created.Runner.ID
	claim := `UPDATE restore_runners SET status = 'online', cert_serial = 'abc123', stream_replica = 'replica-b', stream_seen_at = now() WHERE id = $1`
	held := `SELECT COALESCE(stream_replica, '-') FROM restore_runners WHERE id = $1`
	x.exec(claim, id)
	if code := x.admin.Do("PATCH", "/api/v1/restore-runners/"+id, map[string]any{"cap_disk_bytes": 1 << 30}, nil); code != 200 {
		t.Fatalf("patch cap: %d", code)
	}
	if got := x.str(held, id); got != "replica-b" {
		t.Fatalf("a cap change cleared the claim: %s", got)
	}
	if code := x.admin.Do("PATCH", "/api/v1/restore-runners/"+id, map[string]any{"source_cidr": "10.1.0.0/16"}, nil); code != 200 {
		t.Fatalf("patch cidr: %d", code)
	}
	if got := x.str(held, id); got != "-" {
		t.Fatalf("a new source network kept the claim: %s", got)
	}
	x.exec(claim, id)
	if code := x.admin.Do("PATCH", "/api/v1/restore-runners/"+id, map[string]any{"source_cidr": "10.1.2.3/16"}, nil); code != 200 {
		t.Fatalf("patch same cidr: %d", code)
	}
	if got := x.str(held, id); got != "replica-b" {
		t.Fatalf("the same source network cleared the claim: %s", got)
	}
	if code := x.admin.Do("PATCH", "/api/v1/restore-runners/"+id, map[string]any{"source_cidr": nil}, nil); code != 200 {
		t.Fatalf("patch no cidr: %d", code)
	}
	if got := x.str(held, id); got != "-" {
		t.Fatalf("removing the source network kept the claim: %s", got)
	}
}

// An image is approved only by digest, for a known engine and a line of
// its form; the list shows Olympos's images and the approvals.
func TestImageApprovalValidates(t *testing.T) {
	x := newAPIEnv(t)
	digest := "@sha256:" + strings.Repeat("b", 64)
	for _, c := range []struct {
		body  map[string]any
		field string
	}{
		{map[string]any{"engine": "postgresql", "line": "16", "image": "registry.example/pg:16"}, "image"},
		{map[string]any{"engine": "postgresql", "line": "16", "image": "registry.example/pg@sha256:abc"}, "image"},
		{map[string]any{"engine": "mysql", "line": "8", "image": "mysql" + digest}, "engine"},
		{map[string]any{"engine": "clickhouse", "line": "25", "image": "ch" + digest}, "line"},
		{map[string]any{"engine": "postgresql", "line": "16.4", "image": "pg" + digest}, "line"},
		{map[string]any{"engine": "postgresql", "line": "16", "image": "pg" + digest, "label": strings.Repeat("x", 101)}, "label"},
	} {
		var e errView
		if code := x.admin.Do("POST", "/api/v1/restore-runners/images", c.body, &e); code != 422 || e.Fields[c.field] == "" {
			t.Errorf("%v: %d %+v, want 422 on %s", c.body, code, e, c.field)
		}
	}

	body := map[string]any{"engine": "clickhouse", "line": "25.8", "image": "registry.example/ch" + digest, "label": "With our UDFs"}
	var img restorerunner.Image
	if code := x.admin.Do("POST", "/api/v1/restore-runners/images", body, &img); code != 201 || img.ID == "" || img.Source != restorerunner.SourceAdmin {
		t.Fatalf("approve: %d %+v", code, img)
	}
	if code := x.admin.Do("POST", "/api/v1/restore-runners/images", body, nil); code != 409 {
		t.Errorf("twice: %d", code)
	}
	own := restorerunner.OlymposImages()[0]
	if code := x.admin.Do("POST", "/api/v1/restore-runners/images", map[string]any{"engine": own.Engine, "line": own.Line, "image": own.Image}, nil); code != 409 {
		t.Errorf("Olympos's own image: %d", code)
	}

	var list struct {
		Items []restorerunner.Image `json:"items"`
	}
	if code := x.admin.Do("GET", "/api/v1/restore-runners/images", nil, &list); code != 200 || len(list.Items) != 5 {
		t.Fatalf("list %d %+v", code, list)
	}
	admins := 0
	for _, im := range list.Items {
		if im.Source == restorerunner.SourceAdmin {
			admins++
			if im.ID != img.ID || im.Label != "With our UDFs" {
				t.Errorf("approval %+v", im)
			}
		}
	}
	if admins != 1 {
		t.Fatalf("%d approvals listed", admins)
	}

	if code := x.admin.Do("DELETE", "/api/v1/restore-runners/images/"+img.ID, nil, nil); code != 204 {
		t.Fatalf("remove: %d", code)
	}
	if code := x.admin.Do("DELETE", "/api/v1/restore-runners/images/"+img.ID, nil, nil); code != 404 {
		t.Fatalf("remove twice: %d", code)
	}
	if got := x.str(`SELECT string_agg(action, ',' ORDER BY at, action) FROM activity_log WHERE action LIKE 'restore_runner_image.%'`); got != "restore_runner_image.approved,restore_runner_image.removed" {
		t.Fatalf("activity %s", got)
	}
}

// testJob inserts a backup job of a PostgreSQL target, with its own
// notification channel, and returns the job and the channel.
func (x *apiEnv) testJob(service string) (job, channel string) {
	x.t.Helper()
	cluster := x.str(`INSERT INTO clusters (name, labels, status) VALUES ($1, '{"env":"prod"}', 'online') RETURNING id::text`, "c-"+service)
	x.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine) VALUES ($1, $2, 'shop', $1, 5432, 'postgresql')`, service, cluster)
	dest := x.str(`INSERT INTO destinations (name, account, container, auth) VALUES ($1, 'a', 'c', 'managed_identity') RETURNING id::text`, "d-"+service)
	channel = x.str(`INSERT INTO notification_channels (slack_channel_id, name) VALUES ($1, $1) RETURNING id::text`, "C-"+service)
	job = x.str(`INSERT INTO backup_jobs (target_id, destination_id, cron, notify_channel_id) VALUES ($1, $2, '0 2 * * *', $3) RETURNING id::text`,
		service, dest, channel)
	return job, channel
}

// testRun inserts a restore test run of job on runner.
func (x *apiEnv) testRun(job, runner, status, cleanup string) string {
	x.t.Helper()
	return x.str(`INSERT INTO restore_test_runs (job_id, trigger, status, runner_id, runner_name, cleanup_state)
		VALUES ($1, 'manual', $2, $3, (SELECT name FROM restore_runners WHERE id = $3), $4) RETURNING id::text`, job, status, runner, cleanup)
}

func (x *apiEnv) runner(id string) runnerView {
	x.t.Helper()
	var list struct {
		Items []runnerView `json:"items"`
	}
	if code := x.admin.Do("GET", "/api/v1/restore-runners", nil, &list); code != 200 {
		x.t.Fatalf("list %d", code)
	}
	for _, r := range list.Items {
		if r.ID == id {
			return r
		}
	}
	x.t.Fatalf("runner %s not listed", id)
	return runnerView{}
}

// The list shows the tests a runner runs (starting or running) and the
// runs whose data it has not confirmed removed.
func TestRunnersAPIRunningAndPendingCleanups(t *testing.T) {
	x := newAPIEnv(t)
	a, b := x.add("runner-a").Runner.ID, x.add("runner-b").Runner.ID
	x.exec(`UPDATE restore_runners SET status = 'online' WHERE id IN ($1, $2)`, a, b)
	j1, _ := x.testJob("pg-1")
	j2, _ := x.testJob("pg-2")
	j3, _ := x.testJob("pg-3")
	j4, _ := x.testJob("pg-4")
	x.testRun(j1, a, "running", "none")
	x.testRun(j2, a, "starting", "none")
	pending := x.testRun(j3, a, "failed", "pending")
	x.testRun(j3, a, "succeeded", "done")
	x.testRun(j3, a, "failed", "abandoned")
	x.testRun(j4, b, "succeeded", "done")

	got := x.runner(a)
	if got.Running != 2 || len(got.PendingCleanups) != 1 || got.PendingCleanups[0]["run_id"] != pending {
		t.Fatalf("runner a: running %d, pending %v", got.Running, got.PendingCleanups)
	}
	// It names the test: its job, the service, and when it was scheduled
	// (null for a manual run, which has its created_at).
	if p := got.PendingCleanups[0]; p["job_id"] != j3 || p["target_service"] != "pg-3" || p["scheduled_for"] != nil || p["created_at"] == nil {
		t.Fatalf("pending cleanup of a manual run: %v", p)
	}
	x.exec(`UPDATE restore_test_runs SET scheduled_for = '2026-12-06T05:00:00Z' WHERE id = $1`, pending)
	if p := x.runner(a).PendingCleanups[0]; p["scheduled_for"] != "2026-12-06T05:00:00Z" {
		t.Fatalf("pending cleanup of a scheduled run: %v", p)
	}
	got = x.runner(b)
	if got.Running != 0 || got.PendingCleanups == nil || len(got.PendingCleanups) != 0 {
		t.Fatalf("runner b: running %d, pending %v", got.Running, got.PendingCleanups)
	}
}

// Revoking a runner with pending cleanups abandons them: the data stays on
// the VM, and restore_test.cleanup_abandoned goes to each job's channel
// once. Other runners' cleanups and finished ones are untouched.
func TestRevokeAbandonsCleanups(t *testing.T) {
	x := newAPIEnv(t)
	a, b := x.add("runner-a").Runner.ID, x.add("runner-b").Runner.ID
	x.exec(`UPDATE restore_runners SET status = 'online', cert_serial = 's-'||name WHERE id IN ($1, $2)`, a, b)
	j1, ch1 := x.testJob("pg-1")
	j2, ch2 := x.testJob("pg-2")
	p1 := x.testRun(j1, a, "failed", "pending")
	p2 := x.testRun(j2, a, "succeeded", "pending")
	done := x.testRun(j2, a, "succeeded", "done")
	other := x.testRun(j1, b, "failed", "pending")

	if code := x.admin.Do("POST", "/api/v1/restore-runners/"+a+"/revoke", nil, nil); code != 204 {
		t.Fatalf("revoke %d", code)
	}
	for id, want := range map[string]string{p1: "abandoned", p2: "abandoned", done: "done", other: "pending"} {
		if got := x.str(`SELECT cleanup_state FROM restore_test_runs WHERE id = $1`, id); got != want {
			t.Errorf("run %s: %s, want %s", id, got, want)
		}
	}
	got := x.str(`SELECT string_agg(idempotency_key || '>' || channel_id::text, ',' ORDER BY idempotency_key) FROM outbox WHERE event_type = $1`,
		notify.RestoreTestCleanupAbandoned)
	want := []string{notify.RestoreTestCleanupAbandoned + ":" + p1 + ">" + ch1, notify.RestoreTestCleanupAbandoned + ":" + p2 + ">" + ch2}
	slices.Sort(want)
	if got != strings.Join(want, ",") {
		t.Fatalf("events %s, want %s", got, strings.Join(want, ","))
	}
	if got := x.str(`SELECT min(payload->>'title') || '|' || min(payload->'fields'->>'runner') FROM outbox WHERE event_type = $1`,
		notify.RestoreTestCleanupAbandoned); got != "Restore test data left on a revoked runner: shop/pg-1|runner-a" {
		t.Fatalf("event %s", got)
	}
	if got := x.str(`SELECT jsonb_array_length(details->'abandoned_cleanups')::text FROM activity_log WHERE action = 'restore_runner.revoked' AND object_id = $1`, a); got != "2" {
		t.Fatalf("activity abandoned_cleanups %s", got)
	}
	// Every abandoned removal is audited (as the worker audits one that it
	// finds abandoned), by the admin who revoked.
	got = x.str(`SELECT COALESCE(string_agg(object_id || '>' || (actor_principal_id IS NOT NULL)::text, ',' ORDER BY object_id), '') FROM activity_log
		WHERE action = $1 AND object_type = 'restore_test_run'`, notify.RestoreTestCleanupAbandoned)
	want = []string{p1 + ">true", p2 + ">true"}
	slices.Sort(want)
	if got != strings.Join(want, ",") {
		t.Fatalf("activity %s: %s, want %s", notify.RestoreTestCleanupAbandoned, got, strings.Join(want, ","))
	}
	if got := x.runner(a); len(got.PendingCleanups) != 0 {
		t.Fatalf("pending after revoke %v", got.PendingCleanups)
	}
}
