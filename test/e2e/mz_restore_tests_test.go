//go:build e2e

// TestM14RestoreTests lives in mz_…: go test runs the tests in file-name
// order, and m14_… would sort before m2_test.go, whose jobs it tests.

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/inventory"
	"github.com/Warewave-Technology/olympos/internal/restore"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
)

const (
	// labRunner is the restore runner the test adds; the restore tests tour
	// (web/scripts/restore-tests-tour.mjs) reads it.
	labRunner = "lab-runner"
	// The fixture table that M14 writes into orders-pg's orders database
	// before it backs it up, and the rows a restore test must count.
	rtFixtureTable = "restore_test_fixture"
	rtFixtureRows  = 1500
	// legacy-pg (PostgreSQL 15, test/e2e/manifests/legacy-pg.yaml): the
	// lab's server has pg_dump 16 and 17 only (run.sh), like a package
	// install with the recommended clients, so pg_dump 16 dumps it, and its
	// test runs PostgreSQL 16, even with an image approved for 15.
	legacyPG       = "legacy-pg"
	legacyPassword = "CANARY-lab-legacy-pg-password"
	// legacyImage15 is postgres:15 (15.17) by the digest of its multi-arch
	// index, which an admin approves for PostgreSQL 15.
	legacyImage15   = "postgres@sha256:868b5ee219026c0f34c99d696d4494ccb3705cf1a18bed1e0b9de64d9c011ccd"
	legacyNewerNote = "Tested on PostgreSQL 16: pg_dump 16 wrote this backup of PostgreSQL 15."
	// The waits: the runner online, and one restore test to its end.
	runnerOnlineWait = 2 * time.Minute
	restoreTestWait  = 15 * time.Minute
)

// TestM14RestoreTests installs a restore runner from its .deb in an OrbStack
// machine (test/e2e/runner.sh, docs/install-runner.md §3–§4), reaching the
// lab's gateway through a port-forward, and runs restore tests on M2's
// PostgreSQL and ClickHouse jobs and on legacy-pg, a PostgreSQL 15 that
// pg_dump 16 dumps: its test runs PostgreSQL 16, not the image an admin
// approved for 15, and a second test, with the job pinned to that image,
// fails. It leaves the runner and the results for the restore tests tour;
// runner.sh down (run.sh down, a lab reset) removes the runner.
func TestM14RestoreTests(t *testing.T) {
	machine := os.Getenv("E2E_RUNNER_MACHINE")
	if machine == "" {
		t.Skip("set E2E_RUNNER_MACHINE=olympos-runner-lab (an OrbStack machine with Docker, userns-remap and XFS pquota, docs/install-runner.md §2)")
	}
	if labClusterID == "" {
		t.Skip("needs TestM1EnrollInventoryDiscovery")
	}
	port := os.Getenv("E2E_GATEWAY_PORT")
	if port == "" {
		port = "28443"
	}
	admin := login(t, devAdminOID, "Lab Admin")

	pgJob, chJob := m2Job(t, admin, "orders-pg"), m2Job(t, admin, "metrics-ch")
	if pgJob == nil || chJob == nil {
		t.Skip("needs TestM2BackupsPostgresAndClickHouse (its jobs on orders-pg and metrics-ch)")
	}

	fw := startGatewayForward(t, port)

	// --- The runner, as an admin adds it (§3) and installs it (§4). ---
	// A lab-runner from an earlier run is revoked and deleted first, and
	// its machine wiped (§9), so the name is free and the machine clean.
	var runners struct{ Items []restorerunner.Runner }
	admin.must("GET", "/restore-runners", nil, &runners, 200)
	for _, r := range runners.Items {
		if r.Name != labRunner {
			continue
		}
		if r.Status != "revoked" {
			admin.must("POST", "/restore-runners/"+r.ID.String()+"/revoke", nil, nil, 204)
		}
		admin.must("DELETE", "/restore-runners/"+r.ID.String(), nil, nil, 204)
		if out, err := runOK(t, runnerScript(), "down", machine); err != nil {
			t.Fatalf("runner.sh down %s: %v\n%s", machine, err, out)
		}
	}
	var install restorerunner.InstallResponse
	admin.must("POST", "/restore-runners", map[string]any{"name": labRunner}, &install, 201)
	ca, token := parseInstallCommand(t, install.Command)
	t.Setenv("RUNNER_CA", ca)
	if out, err := runStdin(t, token+"\n", runnerScript(), "up", machine, port); err != nil {
		fw.check(t) // an enrollment that could not reach the gateway
		t.Fatalf("runner.sh up %s %s: %v\n%s", machine, port, err, out)
	}
	runnerID := install.Runner.ID.String()
	var rn restorerunner.Runner
	eventually(t, runnerOnlineWait, fmt.Sprintf("runner %s online with a working disk quota (check the gateway port-forward on 127.0.0.1:%s "+
		"and `journalctl -u olympos-runner` in %s)", labRunner, port, machine), func() (bool, string) {
		fw.check(t)
		rn = findRunner(t, admin, runnerID)
		return rn.Status == "online" && rn.QuotaOK, fmt.Sprintf("status %s, quota_ok %v, docker_userns %v", rn.Status, rn.QuotaOK, rn.DockerUserns)
	})
	if !rn.DockerUserns || rn.Arch == "" || rn.Version != "v0.0.0-e2e" {
		t.Fatalf("runner %s: docker_userns %v, arch %q, version %q", labRunner, rn.DockerUserns, rn.Arch, rn.Version)
	}

	// --- The backups under test. ---
	// orders-pg: a fixture table with a known count, in a fresh backup.
	pgSQL := func(sql string) {
		run(t, "kubectl", "-n", "lab", "exec", "statefulset/orders-pg", "--", "psql", "-U", "backup", "-d", "orders", "-v", "ON_ERROR_STOP=1", "-c", sql)
	}
	pgSQL("CREATE TABLE IF NOT EXISTS " + rtFixtureTable + " (id int PRIMARY KEY, note text NOT NULL)")
	pgSQL("TRUNCATE " + rtFixtureTable)
	pgSQL(fmt.Sprintf("INSERT INTO %s SELECT g, 'restore test ' || g FROM generate_series(1, %d) g", rtFixtureTable, rtFixtureRows))
	runAndWait(t, admin, pgJob.ID.String(), "manual")

	// legacy-pg: applied here, not by run.sh, so the browsable lab does not
	// list it; it stays for the restore tests tour (a reset deletes it). A
	// job on the M2 destination, backed up once.
	run(t, "kubectl", "apply", "-f", "test/e2e/manifests/legacy-pg.yaml")
	if out, err := runOK(t, "kubectl", "-n", "lab", "rollout", "status", "deploy/"+legacyPG, "--timeout=3m"); err != nil {
		t.Fatalf("%s did not become ready in 3 minutes (check `kubectl -n lab describe pod -l app=%s` and the secret legacy-pg-tls, "+
			"which run.sh creates): %v\n%s", legacyPG, legacyPG, err, out)
	}
	var legacy inventory.Target
	eventually(t, 2*time.Minute, legacyPG+" discovered (test/e2e/manifests/legacy-pg.yaml)", func() (bool, string) {
		var ts struct{ Items []inventory.Target }
		admin.must("GET", "/targets", nil, &ts, 200)
		for _, tg := range ts.Items {
			if tg.Service == legacyPG && tg.ClusterID.String() == labClusterID && tg.Status != "gone" {
				legacy = tg
				return true, ""
			}
		}
		return false, fmt.Sprintf("%d targets", len(ts.Items))
	})
	legacyJob := ensureJob(t, admin, legacy.ID, pgJob.Destination.ID.String(),
		map[string]any{"source": "stored", "username": "backup", "password": legacyPassword}, map[string]any{"databases": []string{"legacy"}})
	admin.must("PATCH", "/backup/jobs/"+legacyJob, map[string]any{"enabled": true}, nil, 200)
	runAndWait(t, admin, legacyJob, "manual")
	// An admin approves an image for PostgreSQL 15, as for a server of that
	// version (found on a v0.7.0 installation: the test ran it, and the
	// restore refused the dump of pg_dump 16).
	if code, body := admin.do("POST", "/restore-runners/images", map[string]any{"engine": "postgresql", "line": "15",
		"image": legacyImage15, "label": "PostgreSQL 15"}, nil); code != 201 && code != 409 {
		t.Fatalf("approve %s for PostgreSQL 15: %d %s", legacyImage15, code, body)
	}

	// --- Restore tests on, with the weekly default, and Run test now. ---
	// A test of a disabled job would not run: M2 leaves metrics-ch's off.
	jobs := []struct{ name, id string }{{"orders-pg", pgJob.ID.String()}, {"metrics-ch", chJob.ID.String()}, {legacyPG, legacyJob}}
	tests := map[string]string{}
	for _, j := range jobs {
		var v backup.JobView
		admin.must("PATCH", "/backup/jobs/"+j.id, map[string]any{"enabled": true, "restore_test": map[string]any{}}, &v, 200)
		if v.RestoreTest == nil || v.RestoreTest.Cron != backup.DefaultRestoreTestCron {
			t.Fatalf("%s: restore_test %+v, want the weekly default %q", j.name, v.RestoreTest, backup.DefaultRestoreTestCron)
		}
		var queued restore.TestRun
		admin.must("POST", "/backup/jobs/"+j.id+"/restore-test/run", nil, &queued, 202)
		tests[j.name] = queued.ID.String()
	}

	// --- Each test to its end. ---
	// One test runs on a runner at a time (restoreTests.perRunner), so a
	// wait starts when the one before it ended.
	ended := map[string]restore.TestRun{}
	for _, j := range jobs {
		id := tests[j.name]
		var tr restore.TestRun
		eventually(t, restoreTestWait, fmt.Sprintf("the restore test of %s (%s) to end (check `journalctl -u olympos-runner` in %s and the server's log)",
			j.name, id, machine), func() (bool, string) {
			fw.check(t)
			admin.must("GET", "/restore-test-runs/"+id, nil, &tr, 200)
			return tr.Status != "queued" && tr.Status != "starting" && tr.Status != "running", fmt.Sprintf("%s %s", tr.Status, tr.Progress)
		})
		ended[j.name] = tr
	}

	pg := ended["orders-pg"]
	if pg.Status != "succeeded" {
		t.Fatalf("orders-pg restore test %s: %s", pg.Status, pg.Error)
	}
	if pg.RunnerName != labRunner || !strings.HasPrefix(pg.ServerVersion, "16") {
		t.Errorf("orders-pg restore test ran on %q with server version %q", pg.RunnerName, pg.ServerVersion)
	}
	if got := tableRows(t, pg.Result, "orders", "public."+rtFixtureTable); got != rtFixtureRows {
		t.Errorf("orders-pg restore test: %s has %d rows on the test server, want %d\n%s", rtFixtureTable, got, rtFixtureRows, pg.Result)
	}
	if ch := ended["metrics-ch"]; ch.Status != "succeeded" {
		t.Fatalf("metrics-ch restore test %s: %s", ch.Status, ch.Error)
	}
	lg := ended[legacyPG]
	if lg.Status != "succeeded" || lg.Line != "16" || !strings.HasPrefix(lg.ServerVersion, "15") || lg.Image != ownImage(t, "16") ||
		!strings.Contains(string(lg.Result), legacyNewerNote) {
		t.Fatalf("legacy-pg restore test %s (%s), line %q, server version %q, image %s; want succeeded on PostgreSQL 16 (%s) with %q\n%s",
			lg.Status, lg.Error, lg.Line, lg.ServerVersion, lg.Image, ownImage(t, "16"), legacyNewerNote, lg.Result)
	}
	if got := tableRows(t, lg.Result, "legacy", "public.invoices"); got <= 0 {
		t.Errorf("legacy-pg restore test: public.invoices has %d rows on the test server\n%s", got, lg.Result)
	}

	// The runner removed the test servers: their cleanup is done.
	for _, name := range []string{"orders-pg", "metrics-ch", legacyPG} {
		id := tests[name]
		eventually(t, 2*time.Minute, "the cleanup of "+name+"'s restore test "+id+" to be done (the runner removes its server)", func() (bool, string) {
			fw.check(t)
			var tr restore.TestRun
			admin.must("GET", "/restore-test-runs/"+id, nil, &tr, 200)
			return tr.CleanupState == "done", tr.CleanupState
		})
	}

	// legacy-pg's job pinned to the image approved for 15: its backup tests
	// on 16, which that image is not approved for, and no server starts.
	admin.must("PATCH", "/backup/jobs/"+legacyJob, map[string]any{"restore_test": map[string]any{"image": legacyImage15}}, nil, 200)
	var pinned restore.TestRun
	admin.must("POST", "/backup/jobs/"+legacyJob+"/restore-test/run", nil, &pinned, 202)
	tests[legacyPG+" pinned"] = pinned.ID.String()
	eventually(t, restoreTestWait, "legacy-pg's pinned restore test "+pinned.ID.String()+" to end", func() (bool, string) {
		fw.check(t)
		admin.must("GET", "/restore-test-runs/"+pinned.ID.String(), nil, &pinned, 200)
		return pinned.Status != "queued" && pinned.Status != "starting" && pinned.Status != "running", pinned.Status
	})
	if want := legacyImage15 + " is not approved for PostgreSQL 16"; pinned.Status != "failed" || pinned.Error != want || pinned.CleanupState != "none" {
		t.Fatalf("legacy-pg pinned restore test %s, cleanup %s, error %q; want failed with %q", pinned.Status, pinned.CleanupState, pinned.Error, want)
	}
	tests[legacyPG+" unpinned"] = tests[legacyPG]
	tests[legacyPG], ended[legacyPG] = pinned.ID.String(), pinned

	// The jobs table shows each job's latest test.
	var list struct{ Items []backup.JobView }
	admin.must("GET", "/backup/jobs", nil, &list, 200)
	for _, j := range jobs {
		var last *backup.RestoreTestRunSummary
		for _, v := range list.Items {
			if v.ID.String() == j.id {
				last = v.LastRestoreTest
			}
		}
		if last == nil || last.ID.String() != tests[j.name] || last.Status != ended[j.name].Status {
			t.Errorf("%s: last_restore_test %+v, want test %s (%s)", j.name, last, tests[j.name], ended[j.name].Status)
		}
	}

	// restore_test.failed for legacy-pg's pinned test only.
	for name, want := range map[string]string{legacyPG + " pinned": "1", legacyPG + " unpinned": "0", "orders-pg": "0", "metrics-ch": "0"} {
		if n := olymposSQL(t, fmt.Sprintf(`SELECT count(*) FROM outbox WHERE event_type = 'restore_test.failed' AND idempotency_key = 'restore_test.failed:%s'`,
			tests[name])); n != want {
			t.Errorf("%s: %s restore_test.failed events, want %s", name, n, want)
		}
	}
}

// runnerScript installs and removes the lab's restore runner.
func runnerScript() string { return filepath.Join(root(), "test", "e2e", "runner.sh") }

// m2Job is M2's job on a lab target: the one that writes to lab-azurite.
func m2Job(t *testing.T, c *client, service string) *backup.JobView {
	t.Helper()
	var jobs struct{ Items []backup.JobView }
	c.must("GET", "/backup/jobs", nil, &jobs, 200)
	for i, j := range jobs.Items {
		if j.Target.Service == service && j.Target.ClusterID.String() == labClusterID && j.Destination != nil && j.Destination.Name == "lab-azurite" {
			return &jobs.Items[i]
		}
	}
	return nil
}

func findRunner(t *testing.T, c *client, id string) restorerunner.Runner {
	t.Helper()
	var rs struct{ Items []restorerunner.Runner }
	c.must("GET", "/restore-runners", nil, &rs, 200)
	for _, r := range rs.Items {
		if r.ID.String() == id {
			return r
		}
	}
	t.Fatalf("runner %s is not listed", id)
	return restorerunner.Runner{}
}

var (
	installCARe    = regexp.MustCompile(`--ca (\S+)`)
	installTokenRe = regexp.MustCompile(`<<< '(olyr_[A-Za-z0-9_-]+)'`)
)

// parseInstallCommand returns the --ca value and the install token of the
// command POST /restore-runners shows (restorerunner.API.installCommand).
func parseInstallCommand(t *testing.T, cmd string) (ca, token string) {
	t.Helper()
	c, k := installCARe.FindStringSubmatch(cmd), installTokenRe.FindStringSubmatch(cmd)
	if c == nil || k == nil {
		t.Fatalf("the install command has no --ca or no token on standard input (%d bytes)", len(cmd))
	}
	return c[1], k[1]
}

// ownImage is Olympos's own PostgreSQL image for line
// (deploy/runner-images.env).
func ownImage(t *testing.T, line string) string {
	t.Helper()
	for _, im := range restorerunner.OlymposImages() {
		if im.Engine == restorerunner.EnginePostgreSQL && im.Line == line {
			return im.Image
		}
	}
	t.Fatalf("no Olympos image for PostgreSQL %s", line)
	return ""
}

// tableRows is the rows a restore test counted of a table of a database
// (its result's table_results), -1 when the table is not listed.
func tableRows(t *testing.T, result json.RawMessage, database, table string) int64 {
	t.Helper()
	var res backup.RestoreResult
	if err := json.Unmarshal(result, &res); err != nil {
		t.Fatalf("restore test result: %v: %s", err, result)
	}
	for _, it := range res.Items {
		if it.Name != database {
			continue
		}
		for _, tr := range it.TableResults {
			if tr.Name == table && tr.RowsRestored != nil {
				return *tr.RowsRestored
			}
		}
	}
	return -1
}

// gatewayForward is the port-forward through which the runner reaches the
// lab's gateway: kubectl port-forward on 127.0.0.1:<port>, which OrbStack
// machines reach as host.orb.internal:<port>.
type gatewayForward struct {
	name           string // the Service
	done           chan struct{}
	mu             sync.Mutex
	stdout, stderr bytes.Buffer
}

// lockedWriter writes to one of the forward's buffers.
type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// listening reports whether kubectl listens on the port: it says so once
// it has bound it (a dial could reach another program on that port).
func (f *gatewayForward) listening() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Contains(f.stdout.String(), "Forwarding from")
}

// check fails the test when the forward has stopped.
func (f *gatewayForward) check(t *testing.T) {
	t.Helper()
	select {
	case <-f.done:
		f.mu.Lock()
		defer f.mu.Unlock()
		t.Fatalf("the %s port-forward stopped: %s", f.name, strings.TrimSpace(f.stderr.String()))
	default:
	}
}

func startGatewayForward(t *testing.T, port string) *gatewayForward {
	t.Helper()
	return startServiceForward(t, "olympos-gateway", port, "8443")
}

// startServiceForward forwards 127.0.0.1:<port> on the Mac to a port of an
// olympos Service; the runner's machine reaches it as host.orb.internal.
func startServiceForward(t *testing.T, service, port, target string) *gatewayForward {
	t.Helper()
	f := &gatewayForward{done: make(chan struct{}), name: service}
	cmd := exec.Command("kubectl", "-n", "olympos", "port-forward", "svc/"+service, port+":"+target)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig(t))
	cmd.Stdout, cmd.Stderr = lockedWriter{&f.mu, &f.stdout}, lockedWriter{&f.mu, &f.stderr}
	if err := cmd.Start(); err != nil {
		t.Fatalf("the %s port-forward: %v", service, err)
	}
	go func() { _ = cmd.Wait(); close(f.done) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-f.done })
	eventually(t, 30*time.Second, "the "+service+" port-forward on 127.0.0.1:"+port, func() (bool, string) {
		f.check(t)
		if !f.listening() {
			return false, "kubectl does not listen yet"
		}
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second)
		if err != nil {
			return false, err.Error()
		}
		c.Close()
		return true, ""
	})
	return f
}
