package runner

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/ch-go"
	"github.com/ClickHouse/ch-go/proto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/runner/docker"
	"github.com/Warewave-Technology/olympos/internal/synthetic/spec"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// TestRunnerOnLinux starts a real PostgreSQL and a real native ClickHouse
// on the local Docker daemon, which must remap users and enforce volume
// quotas (docs/install-runner.md), and checks the isolation the runner
// promises. It runs on Linux only; without Docker it skips unless
// OLYMPOS_REQUIRE_DOCKER=1, and OLYMPOS_SKIP_DOCKER=1 skips it always.
//
//	OLYMPOS_REQUIRE_DOCKER=1 go test ./internal/runner/ -run TestRunnerOnLinux -count=1 -v
func TestRunnerOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the runner's containers need Linux")
	}
	if testutil.DockerSkipped() {
		t.Skip("OLYMPOS_SKIP_DOCKER=1")
	}
	d := docker.New(DefaultDockerSocket)
	ictx, icancel := context.WithTimeout(context.Background(), 10*time.Second)
	info, err := d.Info(ictx)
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
	images := readRunnerImages(t)

	// The relay is the runner's own binary, built for this machine.
	bin := filepath.Join(t.TempDir(), "olympos-runner")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/olympos-runner")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the runner: %v\n%s", err, out)
	}

	// The native ClickHouse reaches the ingest endpoint by its name; the
	// endpoint is an HTTPS server whose certificate the test CA issued.
	ingestHost, _ := os.Hostname()
	if _, err := net.LookupHost(ingestHost); err != nil || ingestHost == "" {
		ingestHost = "localhost"
	}
	ca := pki.NewForTest()
	der, key, err := ca.IssueServerCert([]string{ingestHost}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ingest := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ingest-ok")
	}))
	ingest.Listener, err = net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	ingest.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ingest.StartTLS()
	defer ingest.Close()

	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(shortTempDir(t), "runs")
	cfg.Ingest = &IngestTarget{Host: ingestHost, Port: ingest.Listener.Addr().(*net.TCPAddr).Port}
	runs := NewRuns(cfg, d, uuid.NewString(), testLog(t))
	runs.relayBinary = bin
	defer runs.Close()
	tr := &testRuns{Runs: runs, out: make(chan *pb.RunnerMessage, 16)}
	if tr.priv, err = spec.GenerateKey(); err != nil {
		t.Fatal(err)
	}

	// The hello does not wait for the quota self-test (it starts it); a
	// capacity report carries its result once it is done.
	hctx, hcancel := context.WithTimeout(context.Background(), time.Minute)
	started := time.Now()
	h, err := runs.Hello(hctx)
	hcancel()
	if err != nil {
		t.Fatal(err)
	}
	if !h.DockerUserns || time.Since(started) > 30*time.Second {
		t.Fatalf("hello: docker_userns %v, after %v", h.DockerUserns, time.Since(started))
	}
	t.Logf("hello after %v: quota_ok %v (the self-test runs in the background)", time.Since(started).Round(time.Millisecond), h.QuotaOk)
	if done := runs.StartQuotaTest(); done != nil {
		select {
		case <-done:
		case <-time.After(12 * time.Minute):
			t.Fatal("the quota self-test did not end")
		}
	}
	select {
	case <-runs.CapacityChanged():
	case <-time.After(5 * time.Second):
		t.Fatal("no capacity report due after the self-test")
	}
	if c, err := runs.Capacity(context.Background()); err != nil || !c.QuotaOk {
		t.Fatalf("capacity after the self-test: %v %v (the data root needs XFS with pquota)", c, err)
	}
	vmIP := vmAddress(t)

	for _, tc := range []struct {
		engine, image string
		native        bool
	}{
		{"postgresql", images["RUNNER_IMAGE_POSTGRESQL_16"], false},
		{"clickhouse", images["RUNNER_IMAGE_CLICKHOUSE_25_8"], true},
	} {
		t.Run(tc.engine, func(t *testing.T) {
			id := uuid.NewString()
			pw := "pw-" + uuid.NewString()
			m := tr.start(t, id, 1, tc.engine, pw)
			st := m.GetStart()
			st.Image = tc.image
			st.Limits = &pb.ServerLimits{MemoryBytes: 1 << 30, NanoCpus: 1e9, DiskBytes: 512 << 20}
			if tc.native {
				st.IngestCaPem = caPEM(ca)
			}
			tr.handle(m)
			select {
			case got := <-tr.out:
				wantReady(t, got, id)
			case <-time.After(10 * time.Minute):
				t.Fatal("no answer to StartServer")
			}
			db := "olympos-db-" + id
			defer func() {
				// Whatever failed, the run goes.
				tr.handle(stopMsg(id))
				select {
				case got := <-tr.out:
					wantRemoved(t, got, id, "")
				case <-time.After(2 * time.Minute):
					t.Fatal("no answer to StopServer")
				}
				if out := dockerCLI(t, "ps", "-aq", "--filter", "label=olympos.run="+id); out != "" {
					t.Errorf("containers left: %s", out)
				}
				if out := dockerCLI(t, "volume", "ls", "-q", "--filter", "label=olympos.run="+id); out != "" {
					t.Errorf("volumes left: %s", out)
				}
				if exists(filepath.Join(cfg.DataDir, id)) {
					t.Error("run dir left")
				}
			}()

			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if tc.engine == "postgresql" {
				pcfg, err := pgx.ParseConfig("host=runner user=olympos_admin dbname=postgres sslmode=disable")
				if err != nil {
					t.Fatal(err)
				}
				pcfg.Password = pw
				pcfg.LookupFunc = func(context.Context, string) ([]string, error) { return []string{"runner"}, nil }
				pcfg.DialFunc = func(context.Context, string, string) (net.Conn, error) { return runs.DialRun(id) }
				conn, err := pgx.ConnectConfig(ctx, pcfg)
				if err != nil {
					t.Fatalf("connect through DialRun: %v", err)
				}
				var one int
				if err := conn.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
					t.Fatalf("SELECT 1: %d %v", one, err)
				}
				conn.Close(ctx)
				// The password gates every login through db.sock: the relay
				// connects from 127.0.0.1, which must not be trusted.
				for _, bad := range []struct{ user, pw string }{{"olympos_admin", "wrong-" + pw}, {"olympos_admin", ""}, {"postgres", ""}} {
					c := pcfg.Copy()
					c.User, c.Password = bad.user, bad.pw
					conn, err := pgx.ConnectConfig(ctx, c)
					var pgErr *pgconn.PgError
					switch {
					case err == nil:
						conn.Close(ctx)
						t.Errorf("%s with password %q logged in", bad.user, bad.pw)
					case !errors.As(err, &pgErr) || pgErr.Code != "28P01":
						t.Errorf("%s with password %q refused otherwise: %v", bad.user, bad.pw, err)
					default:
						t.Logf("%s with password %q: %v", bad.user, bad.pw, err)
					}
				}
				hba, err := dockerExec(db, "bash", "-c", "grep -Ev '^[[:space:]]*(#|$)' /var/lib/postgresql/data/pg_hba.conf")
				if err != nil || strings.Contains(hba, "trust") || !strings.Contains(hba, "scram-sha-256") {
					t.Errorf("pg_hba.conf (%v):\n%s", err, hba)
				} else {
					t.Logf("pg_hba.conf:\n%s", hba)
				}
			} else {
				dial := func(user, password string) (*ch.Client, error) {
					return ch.Dial(ctx, ch.Options{Address: "runner:9000", User: user, Password: password,
						Dialer: dialFunc(func(context.Context, string, string) (net.Conn, error) {
							c, err := runs.DialRun(id)
							return tcpAddrConn{c}, err
						})})
				}
				c, err := dial("olympos_admin", pw)
				if err != nil {
					t.Fatalf("connect through DialRun: %v", err)
				}
				// The password gates every login: a wrong one, and the
				// image's default user without one, are refused.
				for _, bad := range []struct{ user, pw string }{{"olympos_admin", "wrong-" + pw}, {"olympos_admin", ""}, {"default", ""}} {
					bc, err := dial(bad.user, bad.pw)
					switch {
					case err == nil:
						bc.Close()
						t.Errorf("%s with password %q logged in", bad.user, bad.pw)
					case !ch.IsErr(err, proto.ErrAuthenticationFailed):
						t.Errorf("%s with password %q refused otherwise: %v", bad.user, bad.pw, err)
					default:
						t.Logf("%s with password %q: %v", bad.user, bad.pw, err)
					}
				}
				var users proto.ColUInt64
				if err := c.Do(ctx, ch.Query{Body: "SELECT count() AS n FROM system.users WHERE name = 'default'", Result: proto.Results{{Name: "n", Data: &users}}}); err != nil || users.Rows() != 1 || users.Row(0) != 0 {
					t.Errorf("the default user exists (%v)", err)
				}
				var one proto.ColUInt8
				if err := c.Do(ctx, ch.Query{Body: "SELECT 1 AS one", Result: proto.Results{{Name: "one", Data: &one}}}); err != nil || one.Rows() != 1 || one.Row(0) != 1 {
					t.Fatalf("SELECT 1: %v", err)
				}
				// The ingest endpoint, by its name, over TLS that trusts the
				// ingest CA only: the relay, ingest.sock and the runner carry it.
				var line proto.ColStr
				q := fmt.Sprintf("SELECT line FROM url('https://%s:%d/x', 'LineAsString', 'line String')", ingestHost, cfg.Ingest.Port)
				if err := c.Do(ctx, ch.Query{Body: q, Result: proto.Results{{Name: "line", Data: &line}}}); err != nil || line.Rows() != 1 || line.Row(0) != "ingest-ok" {
					t.Fatalf("url() to the ingest endpoint: %v", err)
				}
				if out, err := dockerExec(db, "getent", "hosts", ingestHost); err != nil || !strings.HasPrefix(out, "127.0.0.1") {
					t.Errorf("ingest host inside the container: %q %v", out, err)
				}
				c.Close()
			}

			// No name resolution and no route out of the container.
			if out, err := dockerExec(db, "getent", "hosts", "example.com"); err == nil {
				t.Errorf("getent hosts example.com worked: %s", out)
			} else {
				t.Logf("getent hosts example.com: %v %s", err, out)
			}
			// The ingest endpoint listens on all of the VM's addresses.
			if out, err := dockerExec(db, "bash", "-c", fmt.Sprintf("timeout 5 bash -c 'echo > /dev/tcp/%s/%d'", vmIP, cfg.Ingest.Port)); err == nil {
				t.Errorf("connect to the VM (%s) worked: %s", vmIP, out)
			} else if !strings.Contains(out, "unreachable") {
				t.Errorf("connect to the VM (%s) failed otherwise: %s", vmIP, out)
			} else {
				t.Logf("connect to %s:%d: %s", vmIP, cfg.Ingest.Port, out)
			}
			// The disk bound holds.
			data := "/var/lib/postgresql/data"
			if tc.engine == "clickhouse" {
				data = "/var/lib/clickhouse"
			}
			out, err := dockerExec(db, "bash", "-c", "dd if=/dev/zero of="+data+"/fill bs=1M count=768 2>&1; rc=$?; rm -f "+data+"/fill; exit $rc")
			if err == nil {
				t.Errorf("wrote 768 MiB into a 512 MiB volume: %s", out)
			} else if !strings.Contains(out, "No space left") {
				t.Errorf("write beyond the bound failed otherwise: %s", out)
			} else {
				t.Logf("write of 768 MiB: %s", out)
			}
			// So does the writable layer's (limits.rootfsBytes, 2 GiB by
			// default): a write outside the volume stops there.
			fill := cfg.RootfsBytes>>20 + 256
			out, err = dockerExec(db, "bash", "-c", fmt.Sprintf("dd if=/dev/zero of=/olympos-fill bs=1M count=%d 2>&1; rc=$?; rm -f /olympos-fill; exit $rc", fill))
			if err == nil {
				t.Errorf("wrote %d MiB into a writable layer of %d MiB: %s", fill, cfg.RootfsBytes>>20, out)
			} else if !strings.Contains(out, "No space left") {
				t.Errorf("write beyond the writable layer's bound failed otherwise: %s", out)
			} else {
				t.Logf("write of %d MiB outside the volume: %s", fill, out)
			}
			if out := dockerCLI(t, "inspect", "-f", "{{.HostConfig.StorageOpt}} {{.HostConfig.LogConfig.Type}} {{.HostConfig.LogConfig.Config}}", db); out != fmt.Sprintf("map[size:%d] local map[max-file:3 max-size:10m]", cfg.RootfsBytes) {
				t.Errorf("database host config: %s", out)
			}
			if out := dockerCLI(t, "inspect", "-f", "{{.HostConfig.LogConfig.Type}} {{.HostConfig.LogConfig.Config}}", "olympos-relay-"+id); out != "local map[max-file:3 max-size:10m]" {
				t.Errorf("relay log config: %s", out)
			}
			// No core dumps: both containers have a core limit of 0, and the
			// server keeps it (ClickHouse raises its own unless
			// core_dump.size_limit is 0).
			for _, c := range []string{db, "olympos-relay-" + id} {
				if out := dockerCLI(t, "inspect", "-f", "{{json .HostConfig.Ulimits}}", c); out != `[{"Name":"core","Hard":0,"Soft":0}]` {
					t.Errorf("%s ulimits: %s", c, out)
				}
			}
			if out, err := dockerExec(db, "bash", "-c", "grep '^Max core file size' /proc/1/limits"); err != nil || len(strings.Fields(out)) < 6 ||
				strings.Fields(out)[4] != "0" || strings.Fields(out)[5] != "0" {
				t.Errorf("the server's core limit (%v): %s", err, out)
			} else {
				t.Logf("the server's core limit: %s", out)
			}
			// The data is on the run's volume, the only volume the database
			// mounts: no anonymous volume of the image's.
			vol, err := os.ReadFile(filepath.Join(cfg.DataDir, id, "volume"))
			if err != nil || !docker.IsRunVolume(string(vol), id) {
				t.Errorf("the run dir records volume %q (%v)", vol, err)
			}
			want := fmt.Sprintf("volume %s %s", vol, data)
			if out := dockerCLI(t, "inspect", "-f", "{{range .Mounts}}{{if eq .Type \"volume\"}}{{.Type}} {{.Name}} {{.Destination}};{{end}}{{end}}", db); out != want+";" {
				t.Errorf("volume mounts: %s, want %s", out, want)
			}
			if tc.engine == "postgresql" {
				if out, err := dockerExec(db, "bash", "-c", "echo $PGDATA; test -f $PGDATA/PG_VERSION && echo ok"); err != nil || out != data+"\nok" {
					t.Errorf("PGDATA (%v): %q", err, out)
				}
			}
			if tc.engine == "clickhouse" {
				// The server logs to the console only: no log files in the
				// writable layer.
				if out, err := dockerExec(db, "bash", "-c", "find /var/log/clickhouse-server -type f 2>/dev/null"); err != nil || out != "" {
					t.Errorf("ClickHouse log files (%v): %s", err, out)
				}
			}
		})
	}
	t.Run("requeued", func(t *testing.T) { requeuedOnLinux(t, tr, images["RUNNER_IMAGE_POSTGRESQL_16"], cfg.DataDir) })
}

// requeuedOnLinux: a test that goes back to the queue after its server
// started starts again under the same run id, here on a new stream whose
// seqs started again, so with the same seq. Its volume has a new random
// name, so Docker gives it its quota (a name it had before gets none).
func requeuedOnLinux(t *testing.T, tr *testRuns, image, dataDir string) {
	id := uuid.NewString()
	answer := func(what string, d time.Duration) *pb.RunnerMessage {
		t.Helper()
		select {
		case got := <-tr.out:
			return got
		case <-time.After(d):
			t.Fatalf("no answer to %s", what)
			return nil
		}
	}
	start := func() *pb.RunnerMessage {
		t.Helper()
		if _, err := tr.Hello(context.Background()); err != nil { // a new stream
			t.Fatal(err)
		}
		m := tr.start(t, id, 1, "postgresql", "pw-"+uuid.NewString())
		st := m.GetStart()
		st.Image = image
		st.Limits = &pb.ServerLimits{MemoryBytes: 1 << 30, NanoCpus: 1e9, DiskBytes: 512 << 20}
		tr.handle(m)
		return answer("StartServer", 10*time.Minute)
	}
	stop := func() {
		t.Helper()
		tr.handle(stopMsg(id))
		wantRemoved(t, answer("StopServer", 2*time.Minute), id, "")
	}
	defer func() {
		if out := dockerCLI(t, "ps", "-aq", "--filter", "label=olympos.run="+id); out != "" {
			t.Errorf("containers left: %s", out)
		}
		if out := dockerCLI(t, "volume", "ls", "-q", "--filter", "label=olympos.run="+id); out != "" {
			t.Errorf("volumes left: %s", out)
		}
		if exists(filepath.Join(dataDir, id)) {
			t.Error("run dir left")
		}
	}()
	var vols []string
	for attempt := 1; attempt <= 2; attempt++ {
		wantReady(t, start(), id)
		out, err := dockerExec("olympos-db-"+id, "bash", "-c", "dd if=/dev/zero of=/var/lib/postgresql/data/fill bs=1M count=768 2>&1; rc=$?; rm -f /var/lib/postgresql/data/fill; exit $rc")
		vol := dockerCLI(t, "volume", "ls", "-q", "--filter", "label=olympos.run="+id)
		vols = append(vols, vol)
		stop()
		switch {
		case err == nil:
			t.Errorf("attempt %d wrote 768 MiB into a 512 MiB volume: %s", attempt, out)
		case !strings.Contains(out, "No space left"):
			t.Errorf("attempt %d: the write beyond the bound failed otherwise: %s", attempt, out)
		default:
			t.Logf("attempt %d, volume %s: write of 768 MiB: %s", attempt, vol, out)
		}
		if !docker.IsRunVolume(vol, id) {
			t.Errorf("attempt %d: volumes %q", attempt, vol)
		}
	}
	if vols[0] == vols[1] {
		t.Errorf("both attempts used %s", vols[0])
	}
}

// testLog writes the runner's log into the test's output.
func testLog(t *testing.T) *slog.Logger {
	return slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}

// tcpAddrConn gives a Unix connection a host:port local address: ch-go
// sends it as the query's initial address, which ClickHouse parses.
type tcpAddrConn struct{ net.Conn }

func (tcpAddrConn) LocalAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

func readRunnerImages(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open("../../deploy/runner-images.env")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			out[k] = v
		}
	}
	return out
}

func dockerCLI(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func dockerExec(container string, cmd ...string) (string, error) {
	out, err := exec.Command("docker", append([]string{"exec", container}, cmd...)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// vmAddress is a non-loopback IPv4 address of this machine.
func vmAddress(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	t.Fatal("no non-loopback IPv4 address")
	return ""
}
