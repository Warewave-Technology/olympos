package restore

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

const gib = int64(1) << 30

// fakeRunners is Runners with the streams of this replica in connected.
type fakeRunners struct {
	mu        sync.Mutex
	connected map[uuid.UUID]bool
}

func (f *fakeRunners) Connected(id uuid.UUID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connected[id]
}

func (f *fakeRunners) Start(context.Context, uuid.UUID, func([]byte) (*pb.StartServer, error)) error {
	return errors.New("not in this test")
}

func (f *fakeRunners) Stop(context.Context, uuid.UUID, string) error {
	return errors.New("not in this test")
}

func (f *fakeRunners) EngineContext(uuid.UUID, string, func(context.Context) (backup.Credential, error)) backup.EngineContext {
	return backup.EngineContext{}
}

// exactly is a want whose expected and least are the same.
func exactly(need int64) diskWant { return diskWant{expected: need, least: need} }

// testRunner inserts a runner that can run tests: online, with its quota
// and user namespaces working, and free disk.
func (f *testFixture) testRunner(name string, free int64) uuid.UUID {
	f.t.Helper()
	var id uuid.UUID
	f.scan(&id, `INSERT INTO restore_runners (name, status, cert_serial, quota_ok, docker_userns, cpus, memory_bytes, free_disk_bytes)
		VALUES ($1, 'online', 'serial-'||$1, true, true, 4, 8589934592, $2) RETURNING id`, name, free)
	return id
}

// otherJob adds a job of another target, so that a test can have more than
// one active run.
func (f *testFixture) otherJob(service string) uuid.UUID {
	f.t.Helper()
	var cluster uuid.UUID
	f.scan(&cluster, `SELECT t.cluster_id FROM backup_jobs j JOIN targets t ON t.id = j.target_id WHERE j.id = $1`, f.job)
	target := targetid.Compute(cluster.String(), "shop", service, 5432)
	f.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine) VALUES ($1, $2, 'shop', $3, 5432, 'postgresql')`, target, cluster, service)
	var job uuid.UUID
	f.scan(&job, `INSERT INTO backup_jobs (target_id, destination_id, cron, timezone, notify_channel_id, enabled) VALUES ($1, $2, '0 2 * * *', 'UTC', $3, true) RETURNING id`,
		target, f.a, f.channel)
	return job
}

// testRun inserts a test run of job with status, on runner (nil: none).
func (f *testFixture) testRun(job uuid.UUID, status string, runner *uuid.UUID, estimate int64) uuid.UUID {
	f.t.Helper()
	var id uuid.UUID
	f.scan(&id, `INSERT INTO restore_test_runs (job_id, trigger, status, runner_id, runner_name, estimate_bytes)
		VALUES ($1, 'manual', $2, $3, COALESCE((SELECT name FROM restore_runners WHERE id = $3), ''), $4) RETURNING id`, job, status, runner, estimate)
	return id
}

func (f *testFixture) str(sql string, args ...any) string {
	f.t.Helper()
	var s string
	f.scan(&s, sql, args...)
	return s
}

func (f *testFixture) hooks(log *slog.Logger) (*gateway.RunnerHooks, *RunEvents) {
	h := &gateway.RunnerHooks{}
	ev := &RunEvents{}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	InstallTestHooks(h, f.db, ev, log)
	return h, ev
}

// noEvent reports whether no runner event for runID arrives within a short
// wait.
func noEvent(t *testing.T, ev *RunEvents, runID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if got, err := ev.Wait(ctx, runID); err == nil {
		t.Fatalf("unexpected event %+v for %s", got, runID)
	}
}

func waitEvent(t *testing.T, ev *RunEvents, runID string, want ...string) RunnerEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := ev.Wait(ctx, runID, want...)
	if err != nil {
		t.Fatalf("wait %v for %s: %v", want, runID, err)
	}
	return got
}

// A runner's message about a run it does not hold, or with a run id that
// is not canonical, changes nothing and reaches no worker; what the runner
// sent is clipped in the warning.
func TestHooksCheckOwnership(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	var logs strings.Builder
	h, ev := f.hooks(slog.New(slog.NewTextHandler(&logs, nil)))
	a, b := f.testRunner("runner-a", 100*gib), f.testRunner("runner-b", 100*gib)
	run := f.testRun(f.job, "starting", &b, gib)
	id := run.String()

	// Another runner's run: the hooks tell the gateway it is not expected
	// (gateway.UnknownRunLimit), except a successful removal, which a
	// runner's sweep of leftovers sends (TestRepeatedReportsCount).
	if h.Ready(ctx, a, &pb.ServerReady{RunId: id}) || h.Failed(ctx, a, &pb.ServerFailed{RunId: id, Code: "image_pull"}) ||
		h.Removed(ctx, a, &pb.ServerRemoved{RunId: id, ErrorCode: "remove_failed"}) {
		t.Fatal("another runner's run reported as held")
	}
	h.Removed(ctx, a, &pb.ServerRemoved{RunId: id})
	noEvent(t, ev, id)
	if got := f.str(`SELECT status || '|' || cleanup_state FROM restore_test_runs WHERE id = $1`, run); got != "starting|none" {
		t.Fatalf("another runner changed the run: %s", got)
	}
	// Not canonical: the same id in upper case, or with braces.
	for _, odd := range []string{strings.ToUpper(id), "{" + id + "}", "urn:uuid:" + id} {
		if h.Ready(ctx, b, &pb.ServerReady{RunId: odd}) || h.Removed(ctx, b, &pb.ServerRemoved{RunId: odd}) {
			t.Fatalf("%s reported as held", odd)
		}
		noEvent(t, ev, odd)
		noEvent(t, ev, id)
	}
	if got := f.str(`SELECT cleanup_state FROM restore_test_runs WHERE id = $1`, run); got != "none" {
		t.Fatalf("a non-canonical id changed the run: %s", got)
	}
	// Runner strings are clipped in the warnings.
	long := strings.Repeat("z", 4096)
	h.Ready(ctx, b, &pb.ServerReady{RunId: long})
	h.Failed(ctx, b, &pb.ServerFailed{RunId: id + long, Code: long})
	h.Removed(ctx, b, &pb.ServerRemoved{RunId: long, ErrorCode: long})
	if out := logs.String(); strings.Contains(out, strings.Repeat("z", runnerwire.MaxLogString+1)) ||
		!strings.Contains(out, strings.Repeat("z", 64)) {
		t.Fatalf("runner strings not clipped to %d bytes:\n%.600s", runnerwire.MaxLogString, out)
	}

	// The runner that holds it.
	if !h.Ready(ctx, b, &pb.ServerReady{RunId: id}) {
		t.Fatal("the runner's own run reported as not held")
	}
	if got := waitEvent(t, ev, id, RunnerReady, RunnerFailed); got.Kind != RunnerReady {
		t.Fatalf("event %+v", got)
	}
	h.Failed(ctx, b, &pb.ServerFailed{RunId: id, Code: "container_exited"})
	if got := waitEvent(t, ev, id, RunnerReady, RunnerFailed); got.Kind != RunnerFailed || got.Code != "container_exited" {
		t.Fatalf("event %+v", got)
	}
	// Finished: Ready and Failed are about a run it no longer holds; its
	// removal is still its own.
	f.exec(`UPDATE restore_test_runs SET status = 'failed', finished_at = now() WHERE id = $1`, run)
	if h.Ready(ctx, b, &pb.ServerReady{RunId: id}) || h.Failed(ctx, b, &pb.ServerFailed{RunId: id, Code: "internal"}) {
		t.Fatal("a finished run reported as held")
	}
	if !h.Removed(ctx, b, &pb.ServerRemoved{RunId: id}) {
		t.Fatal("the removal of a finished run reported as not held")
	}
}

// Review Focus 1: a runner that reconnects mid-test keeps the run: the
// ReconcileList names the runner's starting and running runs, and nothing
// else.
func TestRunningRunsKeepsActiveRun(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	h := &gateway.RunnerHooks{}
	(&restorerunner.Service{DB: f.db, Log: slog.New(slog.DiscardHandler)}).InstallHooks(h)
	InstallTestHooks(h, f.db, &RunEvents{}, slog.New(slog.DiscardHandler))
	if h.RunningRuns == nil || h.Connected == nil {
		t.Fatal("hooks not installed together")
	}
	r, other := f.testRunner("runner-a", 100*gib), f.testRunner("runner-b", 100*gib)
	running := f.testRun(f.job, "running", &r, gib)
	starting := f.testRun(f.otherJob("pg-2"), "starting", &r, gib)
	f.testRun(f.otherJob("pg-3"), "succeeded", &r, gib)
	f.testRun(f.otherJob("pg-4"), "failed", &r, gib)
	f.testRun(f.otherJob("pg-5"), "running", &other, gib)
	f.testRun(f.otherJob("pg-6"), "queued", nil, gib)

	got, err := h.RunningRuns(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{running.String(), starting.String()}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("running runs %v, want %v", got, want)
	}
	if got, err := h.RunningRuns(ctx, uuid.New()); err != nil || len(got) != 0 {
		t.Fatalf("unknown runner: %v %v", got, err)
	}
}

// A removal the runner reports as failed keeps the cleanup pending; a
// later confirmed removal makes it done, without restore_test.cleaned_up
// when no cleanup_failed was sent.
func TestRemovedErrorKeepsPending(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	h, ev := f.hooks(nil)
	r := f.testRunner("runner-a", 100*gib)
	run := f.testRun(f.job, "running", &r, gib)
	id := run.String()

	h.Removed(ctx, r, &pb.ServerRemoved{RunId: id, ErrorCode: "remove_failed"})
	if got := waitEvent(t, ev, id, RunnerRemoved); got.Code != "remove_failed" {
		t.Fatalf("event %+v", got)
	}
	if got := f.str(`SELECT cleanup_state || '|' || COALESCE(cleanup->>'error_code', '') FROM restore_test_runs WHERE id = $1`, run); got != "pending|remove_failed" {
		t.Fatalf("after a failed removal: %s", got)
	}
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: id})
	if got := waitEvent(t, ev, id, RunnerRemoved); got.Code != "" {
		t.Fatalf("event %+v", got)
	}
	if got := f.str(`SELECT cleanup_state || '|' || (cleanup ? 'error_code') || '|' || (cleanup ? 'removed_at') FROM restore_test_runs WHERE id = $1`, run); got != "done|false|true" {
		t.Fatalf("after the removal: %s", got)
	}
	// A done cleanup does not go back to pending.
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: id, ErrorCode: "remove_failed"})
	waitEvent(t, ev, id, RunnerRemoved)
	if got := f.str(`SELECT cleanup_state FROM restore_test_runs WHERE id = $1`, run); got != "done" {
		t.Fatalf("done went back: %s", got)
	}
	if n := f.str(`SELECT count(*)::text FROM outbox WHERE event_type = $1`, notify.RestoreTestCleanedUp); n != "0" {
		t.Fatalf("cleaned_up without a cleanup_failed: %s", n)
	}
}

// After a restore_test.cleanup_failed, the confirmed removal sends one
// restore_test.cleaned_up, to the job's channel.
func TestCleanedUpAfterFailed(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	h, ev := f.hooks(nil)
	r := f.testRunner("runner-a", 100*gib)
	run := f.testRun(f.job, "failed", &r, gib)
	id := run.String()
	f.exec(`UPDATE restore_test_runs SET cleanup_state = 'pending' WHERE id = $1`, run)
	if err := notify.Emit(ctx, f.db, notify.Event{Type: eventCleanupFailed, Key: eventCleanupFailed + ":" + id, Title: "cleanup failed"}); err != nil {
		t.Fatal(err)
	}

	h.Removed(ctx, r, &pb.ServerRemoved{RunId: id})
	waitEvent(t, ev, id, RunnerRemoved)
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: id})
	waitEvent(t, ev, id, RunnerRemoved)
	if got := f.str(`SELECT cleanup_state FROM restore_test_runs WHERE id = $1`, run); got != "done" {
		t.Fatalf("cleanup %s", got)
	}
	got := f.str(`SELECT count(*)::text || '|' || min(idempotency_key) || '|' || min(channel_id::text) || '|' || min(payload->>'title')
		FROM outbox WHERE event_type = $1`, notify.RestoreTestCleanedUp)
	if want := "1|" + notify.RestoreTestCleanedUp + ":" + id + "|" + f.channel.String() + "|Restore test data removed: shop/orders-pg"; got != want {
		t.Fatalf("cleaned_up events %s, want %s", got, want)
	}
}

// Review Focus 4: a version line without an approved image has no image.
func TestNoImageForLine(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	for _, c := range []struct{ engine, version string }{
		{"postgresql", "15.4"}, // no image for 15
		{"postgresql", "9.6.24"},
		{"postgresql", "not a version"},
		{"clickhouse", "23.3.1.1"},
		{"mysql", "8.0"},
	} {
		img, err := ChooseImage(ctx, f.db, c.engine, c.version, 0, nil)
		if !errors.Is(err, ErrNoImage) || img != "" {
			t.Errorf("%s %s: %q %v, want ErrNoImage", c.engine, c.version, img, err)
		}
		if err != nil && !strings.HasPrefix(err.Error(), "no image for this version") {
			t.Errorf("%s %s: message %q", c.engine, c.version, err)
		}
	}
	// An admin's approval gives a line its image, the default without an
	// Olympos one.
	const admin = "registry.example/postgis@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	admin15 := admin
	f.exec(`INSERT INTO restore_runner_images (engine, line, image, label) VALUES ('postgresql', '15', $1, 'PostGIS')`, admin)
	if img, err := ChooseImage(ctx, f.db, "postgresql", "15.4", 0, nil); err != nil || img != admin {
		t.Fatalf("approved for 15: %q %v", img, err)
	}
	// A dump of PostgreSQL 15 that pg_dump 16 wrote restores only into 16
	// or newer: line 16's image, not the one approved for 15.
	var own16 string
	for _, im := range restorerunner.OlymposImages() {
		if im.Engine == "postgresql" && im.Line == "16" {
			own16 = im.Image
		}
	}
	if img, err := ChooseImage(ctx, f.db, "postgresql", "15.4", 16, nil); err != nil || img != own16 {
		t.Fatalf("pg_dump 16 of 15: %q %v, want %s", img, err, own16)
	}
	if _, err := ChooseImage(ctx, f.db, "postgresql", "15.4", 16, &admin15); !errors.Is(err, ErrImageNotApproved) ||
		withoutSentinel(err) != admin15+" is not approved for PostgreSQL 16" {
		t.Fatalf("pinned to 15, pg_dump 16: %v", err)
	}
}

// The version line a test runs: the backup server's, or for PostgreSQL the
// pg_dump's major when that is newer (a dump restores only into its
// pg_dump's major or newer). An unknown pg_dump (0) and an older one keep
// the server's line; ClickHouse has no pg_dump.
func TestTestLine(t *testing.T) {
	for _, c := range []struct {
		engine, version string
		dump            int
		want, err       string
	}{
		{"postgresql", "15.4", 16, "16", ""},
		{"postgresql", "15.4 (Debian 15.4-2.pgdg120+1)", 17, "17", ""},
		{"postgresql", "16.4", 16, "16", ""},
		{"postgresql", "16.4", 0, "16", ""},
		{"postgresql", "17.2", 16, "17", ""},
		{"clickhouse", "25.8.3.1", 16, "25.8", ""},
		{"postgresql", "9.6.24", 16, "", "PostgreSQL 9.6.24 is not supported"},
		{"postgresql", "not a version", 16, "", `not a PostgreSQL version: "not a version"`},
	} {
		got, err := TestLine(c.engine, c.version, c.dump)
		if got != c.want || (err == nil) != (c.err == "") || (err != nil && err.Error() != c.err) {
			t.Errorf("TestLine(%s, %q, %d) = %q, %v; want %q, %q", c.engine, c.version, c.dump, got, err, c.want, c.err)
		}
	}
}

// A job's chosen image must be approved for the backup's line; without a
// choice the line's default runs, Olympos's own.
func TestChosenImageMustBeApproved(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	var own16, own17 string
	for _, im := range restorerunner.OlymposImages() {
		switch {
		case im.Engine == "postgresql" && im.Line == "16":
			own16 = im.Image
		case im.Engine == "postgresql" && im.Line == "17":
			own17 = im.Image
		}
	}
	if own16 == "" || own17 == "" {
		t.Fatal("no Olympos images for PostgreSQL 16 and 17")
	}
	const postgis = "registry.example/postgis@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	f.exec(`INSERT INTO restore_runner_images (engine, line, image, label) VALUES ('postgresql', '16', $1, 'PostGIS')`, postgis)

	if img, err := ChooseImage(ctx, f.db, "postgresql", "16.4", 0, nil); err != nil || img != own16 {
		t.Fatalf("default: %q %v, want %s", img, err, own16)
	}
	empty := ""
	if img, err := ChooseImage(ctx, f.db, "postgresql", "16.4", 0, &empty); err != nil || img != own16 {
		t.Fatalf("empty choice: %q %v", img, err)
	}
	for _, ok := range []string{postgis, own16} {
		if img, err := ChooseImage(ctx, f.db, "postgresql", "16.4", 0, &ok); err != nil || img != ok {
			t.Fatalf("approved %s: %q %v", ok, img, err)
		}
	}
	for _, bad := range []string{
		"registry.example/postgis@sha256:3333333333333333333333333333333333333333333333333333333333333333", // never approved
		own17, // another line's
		"postgres:16",
	} {
		img, err := ChooseImage(ctx, f.db, "postgresql", "16.4", 0, &bad)
		if !errors.Is(err, ErrImageNotApproved) || img != "" || !strings.HasPrefix(err.Error(), "image not approved") {
			t.Errorf("%s: %q %v, want ErrImageNotApproved", bad, img, err)
		}
	}
	// The approval withdrawn: the job's choice no longer runs.
	f.exec(`DELETE FROM restore_runner_images WHERE image = $1`, postgis)
	p := postgis
	if _, err := ChooseImage(ctx, f.db, "postgresql", "16.4", 0, &p); !errors.Is(err, ErrImageNotApproved) {
		t.Fatalf("withdrawn: %v", err)
	}
}

// Placement books a runner by the server's estimates, not by what the
// runner reports: two 300 GiB tests do not both go to a runner with
// 412 GiB free, even when it may run two.
func TestPickRunnerBooksEstimates(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	r := f.testRunner("runner-a", 412*gib)
	runners := &fakeRunners{connected: map[uuid.UUID]bool{r: true}}
	first := f.testRun(f.job, "queued", nil, 300*gib)
	second := f.testRun(f.otherJob("pg-2"), "queued", nil, 300*gib)

	got, err := pickRunner(ctx, f.db, runners, exactly(diskNeed(300*gib)), 2, nil)
	if err != nil || got.ID != r || got.Name != "runner-a" || got.FreeDiskBytes != 412*gib || got.Booked != 0 {
		t.Fatalf("first: %+v %v", got, err)
	}
	f.exec(`UPDATE restore_test_runs SET status = 'starting', runner_id = $2 WHERE id = $1`, first, r)
	got, err = pickRunner(ctx, f.db, runners, exactly(diskNeed(300*gib)), 2, nil)
	if !errors.Is(err, ErrNoRunner) || got != nil {
		t.Fatalf("second: %+v %v, want ErrNoRunner", got, err)
	}
	if !strings.Contains(err.Error(), "needs 330") {
		t.Fatalf("reason %q", err)
	}
	// A smaller test still fits beside it.
	if got, err := pickRunner(ctx, f.db, runners, exactly(50*gib), 2, nil); err != nil || got.ID != r || got.Booked != diskNeed(300*gib) || got.Running != 1 {
		t.Fatalf("small: %+v %v", got, err)
	}
	// The first one finished: its booking is released.
	f.exec(`UPDATE restore_test_runs SET status = 'succeeded', cleanup_state = 'done' WHERE id = $1`, first)
	if got, err := pickRunner(ctx, f.db, runners, exactly(diskNeed(300*gib)), 2, nil); err != nil || got.ID != r {
		t.Fatalf("after the first: %+v %v", got, err)
	}
	// A small test books the server's own disk, as its quota is.
	small := f.testRun(f.otherJob("pg-3"), "queued", nil, 1000)
	f.exec(`UPDATE restore_test_runs SET status = 'starting', runner_id = $2 WHERE id = $1`, small, r)
	if got, err := pickRunner(ctx, f.db, runners, exactly(gib), 2, nil); err != nil || got.Booked != diskNeed(1000) || got.Booked != gib {
		t.Fatalf("a small test's booking: %+v %v", got, err)
	}
	_ = second
}

// A test gets the disk its runner can give, not the estimate: its free disk
// less a reserve, within the admin cap, less what the other tests got,
// shared by the tests that can still start there. Never less than it needs.
func TestRunnerQuota(t *testing.T) {
	limit := func(n int64) *int64 { return &n }
	need := diskNeed(gib / 4)
	for _, c := range []struct {
		name      string
		r         runnerRow
		need      int64
		perRunner int
		want      int64
	}{
		{"a tenth of a large disk is kept", runnerRow{FreeDiskBytes: 120 * gib}, need, 1, 108 * gib},
		{"5 GiB of a small one", runnerRow{FreeDiskBytes: 20 * gib}, need, 1, 15 * gib},
		{"the admin cap", runnerRow{FreeDiskBytes: 120 * gib, CapDiskBytes: limit(30 * gib)}, need, 1, 30 * gib},
		{"a cap above the free disk", runnerRow{FreeDiskBytes: 20 * gib, CapDiskBytes: limit(300 * gib)}, need, 1, 15 * gib},
		{"the first of two", runnerRow{FreeDiskBytes: 120 * gib}, need, 2, 54 * gib},
		{"the second of two", runnerRow{FreeDiskBytes: 120 * gib, Running: 1, Booked: 54 * gib}, need, 2, 54 * gib},
		{"it needs more than its share", runnerRow{FreeDiskBytes: 120 * gib}, 80 * gib, 2, 80 * gib},
		{"it needs the reserve too", runnerRow{FreeDiskBytes: 4 * gib}, 3 * gib, 1, 3 * gib},
		{"perRunner unset", runnerRow{FreeDiskBytes: 120 * gib}, need, 0, 108 * gib},
	} {
		if got := c.r.quota(c.need, c.perRunner); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, backup.HumanBytes(got), backup.HumanBytes(c.want))
		}
	}
}

// Placement books the disk a test got, which can be more than it needs; a
// test an older server placed recorded none, and books its estimate.
func TestPickRunnerBooksTheGrantedDisk(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	r := f.testRunner("runner-a", 120*gib)
	runners := &fakeRunners{connected: map[uuid.UUID]bool{r: true}}
	run := f.testRun(f.job, "running", &r, gib)
	if got, err := pickRunner(ctx, f.db, runners, exactly(gib), 2, nil); err != nil || got.Booked != diskNeed(gib) {
		t.Fatalf("no disk recorded: %+v %v", got, err)
	}
	f.exec(`UPDATE restore_test_runs SET disk_bytes = $2 WHERE id = $1`, run, 54*gib)
	if got, err := pickRunner(ctx, f.db, runners, exactly(gib), 2, nil); err != nil || got.Booked != 54*gib {
		t.Fatalf("booked: %+v %v", got, err)
	}
	if got, err := pickRunner(ctx, f.db, runners, exactly(70*gib), 2, nil); !errors.Is(err, ErrNoRunner) {
		t.Fatalf("a test the rest does not hold: %+v %v", got, err)
	}
}

// A test goes to a runner with room for what it is expected to need. When
// none could hold that, the roomiest with room for the least it needs takes
// it; when one could but is busy, the test waits for it, until it has waited
// half its start window.
func TestPickRunnerExpectedThenLeast(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	small, medium := f.testRunner("a-small", 100*gib), f.testRunner("b-medium", 150*gib)
	runners := &fakeRunners{connected: map[uuid.UUID]bool{small: true, medium: true}}
	want := diskWant{expected: 200 * gib, least: 60 * gib}
	pick := func(w diskWant) (*runnerRow, error) { return pickRunner(ctx, f.db, runners, w, 1, nil) }

	if got, err := pick(want); err != nil || got.ID != medium || got.Need != want.least {
		t.Fatalf("no runner could hold it: %+v %v, want the roomiest", got, err)
	}
	if got, err := pick(diskWant{expected: 90 * gib, least: 10 * gib}); err != nil || got.ID != small || got.Need != 90*gib {
		t.Fatalf("both hold it: %+v %v, want the first by name, not the roomiest", got, err)
	}
	if got, err := pick(diskWant{expected: 200 * gib, least: 160 * gib, settle: true}); !errors.Is(err, ErrNoRunner) ||
		!strings.Contains(err.Error(), "needs 160.0 GiB, largest free 149.0 GiB") {
		t.Fatalf("no room for the least: %+v %v", got, err)
	}

	large := f.testRunner("c-large", 300*gib)
	// Connected to another server, it is another replica's to place on: the
	// test waits here. Offline, it is not waited for.
	if got, err := pick(want); !errors.Is(err, ErrNoRunner) || !strings.Contains(err.Error(), "a runner that could hold it is busy") {
		t.Fatalf("a larger runner on another server: %+v %v", got, err)
	}
	f.exec(`UPDATE restore_runners SET status = 'offline' WHERE id = $1`, large)
	if got, err := pick(want); err != nil || got.ID != medium {
		t.Fatalf("the larger runner is offline: %+v %v", got, err)
	}
	f.exec(`UPDATE restore_runners SET status = 'online' WHERE id = $1`, large)
	runners.connected[large] = true
	if got, err := pick(want); err != nil || got.ID != large || got.Need != want.expected {
		t.Fatalf("one runner holds it: %+v %v", got, err)
	}

	// Busy, and half full with its test: its quota says what it had.
	busy := f.testRun(f.otherJob("pg-2"), "running", &large, gib)
	f.exec(`UPDATE restore_test_runs SET disk_bytes = $2 WHERE id = $1`, busy, 270*gib)
	f.exec(`UPDATE restore_runners SET free_disk_bytes = $2 WHERE id = $1`, large, 120*gib)
	if got, err := pick(want); !errors.Is(err, ErrNoRunner) || !strings.Contains(err.Error(), "a runner that could hold it is busy") {
		t.Fatalf("the larger runner is busy: %+v %v", got, err)
	}
	settled := want
	settled.settle = true
	if got, err := pick(settled); err != nil || got.ID != medium || got.Need != want.least {
		t.Fatalf("waited half the start window: %+v %v", got, err)
	}
	// An admin cap below it: the busy runner could never hold the test.
	f.exec(`UPDATE restore_runners SET cap_disk_bytes = $2 WHERE id = $1`, large, 180*gib)
	if got, err := pick(want); err != nil || got.ID != medium {
		t.Fatalf("the larger runner's cap: %+v %v", got, err)
	}
}

// The claim waits half the start window for a busy runner that could hold
// the test, then takes one with room for the least it needs, and books what
// that runner can give.
func TestClaimSettlesForLeast(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	small, large := f.testRunner("a-small", 100*gib), f.testRunner("b-large", 300*gib)
	w := f.placementWorker(1, small, large)
	busy := f.testRun(f.otherJob("pg-2"), "running", &large, 10*gib)
	f.exec(`UPDATE restore_test_runs SET disk_bytes = $2 WHERE id = $1`, busy, 270*gib)
	run := f.testRun(f.job, "queued", nil, 180*gib)
	f.exec(`UPDATE restore_test_runs SET least_bytes = $2 WHERE id = $1`, run, 20*gib)

	f.exec(`UPDATE restore_test_runs SET created_at = now() - interval '55 minutes' WHERE id = $1`, run)
	if got, err := w.ClaimTest(ctx); err != nil || got != uuid.Nil {
		t.Fatalf("before half the window: %v %v, want none", got, err)
	}
	f.exec(`UPDATE restore_test_runs SET created_at = now() - interval '65 minutes' WHERE id = $1`, run)
	if got, err := w.ClaimTest(ctx); err != nil || got != run {
		t.Fatalf("after half the window: %v %v", got, err)
	}
	var runner uuid.UUID
	var disk int64
	if err := f.db.QueryRow(ctx, `SELECT runner_id, disk_bytes FROM restore_test_runs WHERE id = $1`, run).Scan(&runner, &disk); err != nil {
		t.Fatal(err)
	}
	if runner != small || disk != 90*gib {
		t.Fatalf("placed on %v with %s, want the small runner with the 90 GiB it can give", runner, backup.HumanBytes(disk))
	}
	// It books what it got, not the 198 GiB it was expected to need, and its
	// server is asked for that disk.
	r, err := w.loadRun(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := w.limits(ctx, r); err != nil || l.GetDiskBytes() != 90*gib {
		t.Fatalf("limits: %v %v", l, err)
	}
	if got, err := pickRunner(ctx, f.db, w.Runners, exactly(5*gib), 2, nil); err != nil || got.ID != small || got.Booked != 90*gib {
		t.Fatalf("booked: %+v %v", got, err)
	}
}

// A runner without its disk quota or user namespaces working never takes a
// test, nor one revoked, connected elsewhere, with a cleanup pending, at
// its limit of tests, or whose admin cap leaves too little.
func TestPickRunnerSkipsUnisolated(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	noQuota, noUserns := f.testRunner("no-quota", 900*gib), f.testRunner("no-userns", 900*gib)
	f.exec(`UPDATE restore_runners SET quota_ok = false WHERE id = $1`, noQuota)
	f.exec(`UPDATE restore_runners SET docker_userns = false WHERE id = $1`, noUserns)
	runners := &fakeRunners{connected: map[uuid.UUID]bool{noQuota: true, noUserns: true}}
	if got, err := pickRunner(ctx, f.db, runners, exactly(gib), 1, nil); !errors.Is(err, ErrNoRunner) {
		t.Fatalf("unisolated runners: %+v %v", got, err)
	}

	revoked, elsewhere := f.testRunner("revoked", 900*gib), f.testRunner("elsewhere", 900*gib)
	f.exec(`UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, revoked)
	cleanup, busy, capped := f.testRunner("cleanup", 800*gib), f.testRunner("busy", 800*gib), f.testRunner("capped", 800*gib)
	f.exec(`UPDATE restore_runners SET cap_disk_bytes = $2 WHERE id = $1`, capped, 100*gib)
	f.exec(`UPDATE restore_test_runs SET cleanup_state = 'pending' WHERE id = $1`, f.testRun(f.otherJob("pg-2"), "failed", &cleanup, gib))
	f.testRun(f.otherJob("pg-3"), "running", &busy, gib)
	small, large := f.testRunner("small", 200*gib), f.testRunner("large", 300*gib)
	runners.connected[revoked], runners.connected[cleanup], runners.connected[busy], runners.connected[capped] = true, true, true, true
	runners.connected[small], runners.connected[large] = true, true

	// Equally busy and never placed: ties go by name, not by free disk.
	got, err := pickRunner(ctx, f.db, runners, exactly(150*gib), 1, nil)
	if err != nil || got.ID != large {
		t.Fatalf("picked %+v %v, want large", got, err)
	}
	runners.connected[large] = false
	if got, err := pickRunner(ctx, f.db, runners, exactly(150*gib), 1, nil); err != nil || got.ID != small {
		t.Fatalf("picked %+v %v, want small", got, err)
	}
	runners.connected[small] = false
	if got, err := pickRunner(ctx, f.db, runners, exactly(150*gib), 1, nil); !errors.Is(err, ErrNoRunner) {
		t.Fatalf("none left: %+v %v", got, err)
	}
	// Within the admin cap, the capped one takes a small test.
	if got, err := pickRunner(ctx, f.db, runners, exactly(50*gib), 1, nil); err != nil || got.ID != capped {
		t.Fatalf("within the cap: %+v %v", got, err)
	}
	_ = elsewhere
}

// RunEvents keeps an event that arrives before its worker waits, and hands
// each event to one Wait of the kinds it asks for.
func TestRunEventsBeforeWait(t *testing.T) {
	ev := &RunEvents{}
	id := uuid.NewString()
	ev.deliver(id, RunnerEvent{Kind: RunnerReady})
	ev.deliver(id, RunnerEvent{Kind: RunnerRemoved, Code: "remove_failed"})
	if got := waitEvent(t, ev, id, RunnerRemoved); got.Code != "remove_failed" {
		t.Fatalf("removed: %+v", got)
	}
	if got := waitEvent(t, ev, id, RunnerReady, RunnerFailed); got.Kind != RunnerReady {
		t.Fatalf("ready: %+v", got)
	}
	noEvent(t, ev, id)

	done := make(chan RunnerEvent, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		got, _ := ev.Wait(ctx, id, RunnerFailed)
		done <- got
	}()
	time.Sleep(20 * time.Millisecond)
	ev.deliver(id, RunnerEvent{Kind: RunnerFailed, Code: "image_pull"})
	if got := <-done; got.Code != "image_pull" {
		t.Fatalf("waiting: %+v", got)
	}
	ev.Forget(id)
	noEvent(t, ev, id)
}
