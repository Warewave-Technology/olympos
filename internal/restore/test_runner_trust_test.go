package restore

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
)

// The server does not trust what a runner says (findings 8 and 9 of the
// v0.7 security review): a code outside the fixed list is internal, and a
// runner's reported disk does not draw tests.

// A ServerFailed code outside runnerwire.ServerFailedCodes is recorded as
// internal. What the runner sent reaches neither the test's error nor its
// event, only the server log, clipped. Every listed code is kept as it is.
// A ServerRemoved error code other than remove_failed is remove_failed.
func TestUnknownServerFailedCodeIsInternal(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	var logs strings.Builder
	h, ev := f.hooks(slog.New(slog.NewTextHandler(&logs, nil)))
	r := f.testRunner("runner-a", 100*gib)
	run := f.testRun(f.job, "starting", &r, gib)
	id := run.String()
	for _, code := range runnerwire.ServerFailedCodes {
		h.Failed(ctx, r, &pb.ServerFailed{RunId: id, Code: code})
		if got := waitEvent(t, ev, id, RunnerFailed); got.Code != code {
			t.Fatalf("listed code %q became %q", code, got.Code)
		}
	}
	const marker = "<b>Call +1 555 0100</b>"
	raw := marker + strings.Repeat("x", 4096)
	h.Failed(ctx, r, &pb.ServerFailed{RunId: id, Code: raw})
	if got := waitEvent(t, ev, id, RunnerFailed); got.Code != "internal" {
		t.Fatalf("unknown code became %q, want internal", got.Code)
	}
	if out := logs.String(); !strings.Contains(out, marker) || strings.Contains(out, strings.Repeat("x", runnerwire.MaxLogString)) {
		t.Fatalf("the raw code is not logged, clipped to %d bytes:\n%.800s", runnerwire.MaxLogString, out)
	}
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: id, ErrorCode: marker})
	if got := waitEvent(t, ev, id, RunnerRemoved); got.Code != "remove_failed" {
		t.Fatalf("unknown removal code became %q, want remove_failed", got.Code)
	}
	if got := f.str(`SELECT cleanup->>'error_code' FROM restore_test_runs WHERE id = $1`, run); got != "remove_failed" {
		t.Fatalf("recorded removal code %q", got)
	}

	// Through the worker: the test's error and its event name internal.
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.runners.onStart = "failed:" + raw
	test := e.queue()
	e.claimAndRun(test)
	if st, _, msg, _ := e.status(test); st != "failed" || !strings.Contains(msg, "the runner could not start the test server: internal") ||
		strings.Contains(msg, "Call +1") {
		t.Fatalf("%s %q", st, msg)
	}
	var reason string
	e.scan(&reason, `SELECT payload::text FROM outbox WHERE idempotency_key = $1`, notify.RestoreTestFailed+":"+test.String())
	if strings.Contains(reason, "Call +1") || !strings.Contains(reason, "internal") {
		t.Fatalf("event %s", reason)
	}
	if !strings.Contains(e.logs.String(), "Call +1") {
		t.Fatal("the raw code is not in the server log")
	}
}

// placementWorker is a TestWorker that only claims, on the runners given.
func (f *testFixture) placementWorker(perRunner int, runners ...uuid.UUID) *TestWorker {
	connected := map[uuid.UUID]bool{}
	for _, r := range runners {
		connected[r] = true
	}
	return &TestWorker{DB: f.db, Log: slog.New(slog.DiscardHandler), Runners: &fakeRunners{connected: connected}, PerRunner: perRunner}
}

// claimOn queues a test of a new job, with the disk estimate given, claims
// it, and returns it and the runner it was placed on.
func (f *testFixture) claimOn(w *TestWorker, service string, estimate int64) (run, runner uuid.UUID) {
	f.t.Helper()
	run = f.testRun(f.otherJob(service), "queued", nil, estimate)
	got, err := w.ClaimTest(context.Background())
	if err != nil || got != run {
		f.t.Fatalf("claim %s: %v %v, want %v", service, got, err, run)
	}
	f.scan(&runner, `SELECT runner_id FROM restore_test_runs WHERE id = $1`, run)
	return run, runner
}

// A runner that reports a huge free disk does not draw every test: tests go
// to the runner with the fewest running, by the server's own bookings. The
// reported disk only rules a runner out: one without room for the test's
// disk is skipped even when it is idle.
func TestPlacementIgnoresAnInflatedDisk(t *testing.T) {
	f := newTestFixture(t)
	// Its name sorts first too: it would win a tie by name.
	inflated := f.testRunner("a-inflated", 1<<60)
	honest := f.testRunner("b-honest", 200*gib)
	full := f.testRunner("c-full", 5*gib)
	w := f.placementWorker(4, inflated, honest, full)
	got := map[uuid.UUID]int{}
	for i := range 4 {
		_, r := f.claimOn(w, fmt.Sprintf("pg-%d", i), 10*gib)
		got[r]++
	}
	if got[inflated] != 2 || got[honest] != 2 || got[full] != 0 {
		t.Fatalf("placed %d on the inflated runner, %d on the honest one, %d on the full one; want 2, 2 and 0",
			got[inflated], got[honest], got[full])
	}
	// A test the honest runner has no room for (200 GiB less two bookings
	// of 11 GiB) goes where there is room, busy as it is.
	if _, r := f.claimOn(w, "pg-big", 170*gib); r != inflated {
		t.Fatalf("a test without room on the honest runner went to %v", r)
	}
}

// Among runners equally busy, the one placed least recently gets the next
// test, whatever disk each reports.
func TestPlacementRoundRobin(t *testing.T) {
	f := newTestFixture(t)
	a, b, c := f.testRunner("runner-a", 100*gib), f.testRunner("runner-b", 500*gib), f.testRunner("runner-c", 300*gib)
	w := f.placementWorker(1, a, b, c)
	var order []uuid.UUID
	for i := range 6 {
		run, r := f.claimOn(w, fmt.Sprintf("pg-%d", i), gib)
		order = append(order, r)
		f.exec(`UPDATE restore_test_runs SET status = 'succeeded', cleanup_state = 'done', finished_at = now() WHERE id = $1`, run)
	}
	first := slices.Clone(order[:3])
	slices.SortFunc(first, func(x, y uuid.UUID) int { return strings.Compare(x.String(), y.String()) })
	if len(slices.Compact(first)) != 3 || !slices.Equal(order[3:], order[:3]) {
		t.Fatalf("placements %v, want each runner once, then the same turn again", order)
	}
}

// A runner's repeat of what it already reported is not expected, and so
// counts toward gateway.UnknownRunLimit: a Ready for a run past starting, a
// Failed for a finished run, a Removed for a run whose cleanup is done or
// abandoned. The first report of each is expected, and so is a removal
// that failed and is tried again. A successful removal of a run the server
// does not attribute to the runner (a reconnect's sweep of leftovers) is
// expected; a failed one, or one with an id that is not one, is not.
func TestRepeatedReportsCount(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	h, _ := f.hooks(nil)
	r := f.testRunner("runner-a", 100*gib)
	run := f.testRun(f.job, "starting", &r, gib)
	id := run.String()
	if !h.Ready(ctx, r, &pb.ServerReady{RunId: id}) {
		t.Fatal("the first Ready is not expected")
	}
	f.exec(`UPDATE restore_test_runs SET status = 'running' WHERE id = $1`, run)
	if h.Ready(ctx, r, &pb.ServerReady{RunId: id}) {
		t.Fatal("a Ready for a running run is expected")
	}
	if !h.Failed(ctx, r, &pb.ServerFailed{RunId: id, Code: "disk_full"}) {
		t.Fatal("a Failed for a running run is not expected")
	}
	f.exec(`UPDATE restore_test_runs SET status = 'failed', finished_at = now() WHERE id = $1`, run)
	if h.Failed(ctx, r, &pb.ServerFailed{RunId: id, Code: "disk_full"}) {
		t.Fatal("a Failed for a finished run is expected")
	}
	if !h.Removed(ctx, r, &pb.ServerRemoved{RunId: id}) {
		t.Fatal("the first removal is not expected")
	}
	if h.Removed(ctx, r, &pb.ServerRemoved{RunId: id}) {
		t.Fatal("a removal of a run whose cleanup is done is expected")
	}

	abandoned := f.testRun(f.otherJob("pg-2"), "failed", &r, gib)
	f.exec(`UPDATE restore_test_runs SET cleanup_state = 'abandoned' WHERE id = $1`, abandoned)
	if h.Removed(ctx, r, &pb.ServerRemoved{RunId: abandoned.String()}) {
		t.Fatal("a removal of a run whose cleanup is abandoned is expected")
	}

	retried := f.testRun(f.otherJob("pg-3"), "failed", &r, gib).String()
	for i, code := range []string{"remove_failed", "remove_failed", ""} {
		if !h.Removed(ctx, r, &pb.ServerRemoved{RunId: retried, ErrorCode: code}) {
			t.Fatalf("removal %d of a pending cleanup is not expected", i+1)
		}
	}

	unknown := uuid.NewString()
	if !h.Removed(ctx, r, &pb.ServerRemoved{RunId: unknown}) {
		t.Fatal("a successful removal of an unknown run is not expected")
	}
	if h.Removed(ctx, r, &pb.ServerRemoved{RunId: unknown, ErrorCode: "remove_failed"}) {
		t.Fatal("a failed removal of an unknown run is expected")
	}
	if h.Removed(ctx, r, &pb.ServerRemoved{RunId: strings.ToUpper(unknown)}) {
		t.Fatal("a removal with an id that is not one is expected")
	}
}

// The runner's row has the free disk a removal reports, with the cleanup,
// so that the next claim does not use the report made while the removed
// test's volume was full. Only the first removal of a run the runner holds
// counts: the capacity reports are throttled, and this must not be a way
// round that.
func TestRemovalUpdatesTheFreeDisk(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	h, _ := f.hooks(slog.New(slog.DiscardHandler))
	r := f.testRunner("lab-1", 20*gib)
	other := f.testRunner("lab-2", 20*gib)
	free := func(id uuid.UUID) (n int64) {
		f.scan(&n, `SELECT free_disk_bytes FROM restore_runners WHERE id = $1`, id)
		return n
	}
	run := f.testRun(f.job, "failed", &r, gib).String()
	h.Removed(ctx, other, &pb.ServerRemoved{RunId: run, FreeDiskBytes: 90 * gib})
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: uuid.NewString(), FreeDiskBytes: 90 * gib})
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: run, ErrorCode: "remove_failed", FreeDiskBytes: 90 * gib})
	if a, b := free(r), free(other); a != 20*gib || b != 20*gib {
		t.Fatalf("free %d and %d after messages that must not count", a, b)
	}
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: run, FreeDiskBytes: 90 * gib})
	if n := free(r); n != 90*gib {
		t.Fatalf("free %d after the removal, want 90 GiB", n)
	}
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: run, FreeDiskBytes: 70 * gib})
	if n := free(r); n != 90*gib {
		t.Fatalf("free %d after a repeated removal, want 90 GiB", n)
	}
	// An older runner does not say; a lying one is held to a sane number.
	second := f.testRun(f.otherJob("pg-2"), "failed", &r, gib).String()
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: second})
	if n := free(r); n != 90*gib {
		t.Fatalf("free %d after a removal without a free disk, want 90 GiB", n)
	}
	third := f.testRun(f.otherJob("pg-3"), "failed", &r, gib).String()
	h.Removed(ctx, r, &pb.ServerRemoved{RunId: third, FreeDiskBytes: math.MaxInt64})
	if n := free(r); n != runnerwire.MaxBytes {
		t.Fatalf("free %d after an absurd report, want %d", n, int64(runnerwire.MaxBytes))
	}
	// A revoked runner's row stays as it was.
	gone := f.testRunner("lab-3", 20*gib)
	last := f.testRun(f.otherJob("pg-4"), "failed", &gone, gib).String()
	f.exec(`UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, gone)
	h.Removed(ctx, gone, &pb.ServerRemoved{RunId: last, FreeDiskBytes: 90 * gib})
	if n := free(gone); n != 20*gib {
		t.Fatalf("free %d of a revoked runner, want 20 GiB", n)
	}
}

// A removal that arrives while the test's finish records its cleanup as
// pending, with a claim waiting for the runner's row, does not deadlock:
// PostgreSQL would end the finish, and the test's outcome would be lost
// (found by the review of v0.11.1-rc.2). The finish locks the run's row,
// then the runner's (the foreign key, checked at the run's second update),
// so the removal must not hold the runner's row while it waits for the run.
func TestRemovalDoesNotDeadlockWithTheFinish(t *testing.T) {
	f := newTestFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h, _ := f.hooks(slog.New(slog.DiscardHandler))
	r := f.testRunner("lab-1", 400*gib)
	w := f.placementWorker(2, r)
	run := f.testRun(f.job, "running", &r, gib)
	f.testRun(f.otherJob("next"), "queued", nil, gib)
	waiting := func(n string) {
		t.Helper()
		for range 400 {
			if f.str(`SELECT count(*)::text FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) == n {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("not %s transactions wait for a lock", n)
	}
	begin := func(sql string, id uuid.UUID) pgx.Tx {
		t.Helper()
		tx, err := f.db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, sql, id); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	// The finish's first step, and something that has the runner's row for a
	// moment, so that the others queue behind it.
	finish := begin(`UPDATE restore_test_runs SET status = 'succeeded', finished_at = now() WHERE id = $1`, run)
	defer finish.Rollback(ctx) //nolint:errcheck
	first := begin(`SELECT 1 FROM restore_runners WHERE id = $1 FOR UPDATE`, r)
	defer first.Rollback(ctx) //nolint:errcheck

	removed, claimed, finished := make(chan struct{}), make(chan error, 1), make(chan error, 1)
	go func() {
		h.Removed(ctx, r, &pb.ServerRemoved{RunId: run.String(), FreeDiskBytes: 90 * gib})
		close(removed)
	}()
	waiting("1")
	go func() { _, err := w.ClaimTest(ctx); claimed <- err }()
	waiting("2")
	go func() {
		err := markCleanupTx(ctx, finish, run)
		if err == nil {
			err = finish.Commit(ctx)
		} else {
			_ = finish.Rollback(ctx)
		}
		finished <- err
	}()
	waiting("3")
	if err := first.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err != nil {
		t.Errorf("the finish: %v", err)
	}
	if err := <-claimed; err != nil {
		t.Errorf("the claim: %v", err)
	}
	<-removed
	if got := f.str(`SELECT status || '|' || cleanup_state FROM restore_test_runs WHERE id = $1`, run); got != "succeeded|done" {
		t.Errorf("the run is %s, want succeeded|done", got)
	}
}

// restoreTests.perRunner above what the restore slots allow does not
// divide the runner: a test takes a slot only while two are free, so with
// the server's two slots one test runs at a time (found by the review and
// the lab test of v0.11.1-rc.1).
func TestPerRunnerWithinTheSlots(t *testing.T) {
	for _, tc := range []struct{ slots, perRunner, want int }{
		{2, 0, 1}, {2, 1, 1}, {2, 2, 1}, {2, 4, 1}, {4, 2, 2}, {4, 9, 3}, {1, 3, 1},
	} {
		w := &TestWorker{Slots: NewSlots(tc.slots), PerRunner: tc.perRunner}
		if got := w.perRunner(); got != tc.want {
			t.Errorf("%d slots, perRunner %d: %d tests, want %d", tc.slots, tc.perRunner, got, tc.want)
		}
	}
	if got := (&TestWorker{PerRunner: 3}).perRunner(); got != 3 {
		t.Errorf("no slots: %d, want 3", got)
	}
}
