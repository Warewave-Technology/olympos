package restore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Restore tests on restore runners (docs/design/restore-tests.md › A test
// run): how the test worker reaches a runner, the gateway's runner hooks
// that report on the runs, the image a test runs, and the runner a test
// is placed on.

// eventCleanupFailed is restore_test.cleanup_failed, which the test worker
// sends (once per run, with the key <event>:<run id>) when a removal is not
// confirmed. The Removed hook sends restore_test.cleaned_up only after it.
const eventCleanupFailed = notify.RestoreTestCleanupFailed

// Runners is how the test worker reaches the restore runners whose streams
// are on this replica. internal/app implements it over the gateway.
type Runners interface {
	// Connected reports whether the runner has a ready stream on this
	// replica.
	Connected(runnerID uuid.UUID) bool
	// Start sends a StartServer on the runner's stream; build makes it,
	// sealing the run's password to pub, the stream's HPKE key.
	Start(ctx context.Context, runnerID uuid.UUID, build func(pub []byte) (*pb.StartServer, error)) error
	// Stop asks the runner to remove the server of runID.
	Stop(ctx context.Context, runnerID uuid.UUID, runID string) error
	// EngineContext reaches the test server of runID through the runner's
	// tunnels, with the run's credential.
	EngineContext(runnerID uuid.UUID, runID string, cred func(context.Context) (backup.Credential, error)) backup.EngineContext
}

// ---------------------------------------------------------------- events

// The kinds of RunnerEvent.
const (
	RunnerReady   = "ready"   // ServerReady
	RunnerFailed  = "failed"  // ServerFailed
	RunnerRemoved = "removed" // ServerRemoved
)

// RunnerEvent is what a runner reported about a run it holds.
type RunnerEvent struct {
	Kind string
	// Code is ServerFailed's code or ServerRemoved's error_code (empty:
	// removed), one of a fixed list (InstallTestHooks).
	Code string
}

const (
	// maxRunEvents bounds the events kept per run: older ones are dropped.
	maxRunEvents = 8
	// runEventsKeep is how long the events of a run nobody waits for are
	// kept after the last one arrived.
	runEventsKeep = 30 * time.Minute
)

// RunEvents hands what runners report to the test worker of this replica
// that waits for it (a runner's stream, and so its messages, is on the
// replica that started its server). An event that arrives before its
// worker waits is kept: a fast ServerReady can beat the Wait that follows
// Start. The zero value is ready to use.
type RunEvents struct {
	mu   sync.Mutex
	runs map[string]*runEvents
}

type runEvents struct {
	events []RunnerEvent
	// changed is closed, and replaced, at each delivery.
	changed chan struct{}
	waiters int
	at      time.Time
}

// box returns runID's events, made if needed; the caller holds e.mu.
func (e *RunEvents) box(runID string) *runEvents {
	if e.runs == nil {
		e.runs = map[string]*runEvents{}
	}
	b := e.runs[runID]
	if b == nil {
		b = &runEvents{changed: make(chan struct{}), at: time.Now()}
		e.runs[runID] = b
	}
	return b
}

// deliver adds an event of runID and wakes its waiters. Runs nobody waits
// for and that had no event for runEventsKeep are dropped.
func (e *RunEvents) deliver(runID string, ev RunnerEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for id, b := range e.runs {
		if b.waiters == 0 && now.Sub(b.at) > runEventsKeep {
			delete(e.runs, id)
		}
	}
	b := e.box(runID)
	b.events = append(b.events, ev)
	if len(b.events) > maxRunEvents {
		b.events = slices.Delete(b.events, 0, len(b.events)-maxRunEvents)
	}
	b.at = now
	close(b.changed)
	b.changed = make(chan struct{})
}

// Wait returns the oldest event of runID of one of the kinds in want (any
// kind when want is empty), waiting for one until ctx ends. The event is
// taken: a second Wait does not see it.
func (e *RunEvents) Wait(ctx context.Context, runID string, want ...string) (RunnerEvent, error) {
	for {
		e.mu.Lock()
		b := e.box(runID)
		for i, ev := range b.events {
			if len(want) == 0 || slices.Contains(want, ev.Kind) {
				b.events = slices.Delete(b.events, i, i+1)
				e.mu.Unlock()
				return ev, nil
			}
		}
		changed := b.changed
		b.waiters++
		e.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		e.mu.Lock()
		b.waiters--
		e.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return RunnerEvent{}, err
		}
	}
}

// Forget drops what is kept for runID; the worker calls it when the run
// ends.
func (e *RunEvents) Forget(runID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if b := e.runs[runID]; b != nil {
		close(b.changed)
		delete(e.runs, runID)
	}
}

// ---------------------------------------------------------------- hooks

// testHooks are the gateway's runner hooks for the runs of restore tests.
type testHooks struct {
	db  *store.DB
	ev  *RunEvents
	log *slog.Logger
}

// InstallTestHooks connects the restore tests to the gateway's runner
// hooks: Ready, Failed, Removed and RunningRuns. The restore runner module
// installs the others (restorerunner.Service.InstallHooks); call this
// after it.
//
// The run id of Ready, Failed and Removed comes from the runner: a hook
// acts only on a run whose id is a canonical UUID and whose runner_id is
// the runner that reports it. Anything else is logged, clipped, ignored,
// and reported to the gateway, which drops a stream that sends too many
// (gateway.UnknownRunLimit). Ready and Failed reach the worker that waits
// for them (it owns the run's status); Removed also records the cleanup.
// A code is one of a fixed list: ServerFailed's runnerwire.ServerFailedCodes,
// else internal, and ServerRemoved's remove_failed. What else the runner
// sent goes to the server log only, clipped, never into a test's error, an
// event or a report.
func InstallTestHooks(h *gateway.RunnerHooks, db *store.DB, ev *RunEvents, log *slog.Logger) {
	t := &testHooks{db: db, ev: ev, log: log}
	h.Ready = t.ready
	h.Failed = t.failed
	h.Removed = t.removed
	h.RunningRuns = t.runningRuns
}

// canonicalRunID parses a run id from a runner: only the canonical form
// (lowercase, hyphenated, as the server sent it) passes.
func canonicalRunID(s string) (uuid.UUID, bool) {
	id, err := uuid.Parse(s)
	if err != nil || id.String() != s {
		return uuid.Nil, false
	}
	return id, true
}

// active reports whether the runner holds the run in one of the statuses
// in (starting and running when none is given): the server placed it there
// (restore_test_runs.runner_id). Otherwise it logs why it is ignored, with
// attrs (already clipped), and held says whether the message was expected
// after all: false for an id that is not one, another runner's run, an
// unknown one, a finished one, or one past the statuses (a repeat); true
// when the lookup failed.
func (t *testHooks) active(ctx context.Context, what string, runnerID uuid.UUID, raw string, in []string, attrs ...any) (id uuid.UUID, ok, held bool) {
	if len(in) == 0 {
		in = []string{"starting", "running"}
	}
	id, ok = canonicalRunID(raw)
	if !ok {
		t.log.Warn("restore runner reported a run id that is not one, ignored",
			append([]any{"message", what, "runner_id", runnerID, "run_id", runnerwire.Clip(raw)}, attrs...)...)
		return uuid.Nil, false, false
	}
	var st string
	err := t.db.QueryRow(ctx, `SELECT status FROM restore_test_runs WHERE id = $1 AND runner_id = $2`, id, runnerID).Scan(&st)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		t.log.Warn("restore runner reported a run it does not hold, ignored", append([]any{"message", what, "runner_id", runnerID, "run_id", id}, attrs...)...)
	case err != nil:
		if ctx.Err() == nil {
			t.log.Warn("check a restore runner's run", append([]any{"message", what, "runner_id", runnerID, "run_id", id, "err", err}, attrs...)...)
		}
		return uuid.Nil, false, true
	case !slices.Contains(in, st):
		t.log.Info("restore runner reported a run that is past that, ignored",
			append([]any{"message", what, "runner_id", runnerID, "run_id", id, "status", st}, attrs...)...)
	default:
		return id, true, true
	}
	return uuid.Nil, false, false
}

// ready is expected only while the run starts: the worker marks it running
// once it is ready, so a Ready after that is a repeat.
func (t *testHooks) ready(ctx context.Context, runnerID uuid.UUID, m *pb.ServerReady) bool {
	id, ok, held := t.active(ctx, "ready", runnerID, m.GetRunId(), []string{"starting"})
	if !ok {
		return held
	}
	t.log.Info("restore test server ready", "runner_id", runnerID, "run_id", id)
	t.ev.deliver(id.String(), RunnerEvent{Kind: RunnerReady})
	return true
}

// failedCode is ServerFailed's code: one of runnerwire.ServerFailedCodes,
// else internal; known is false for the latter.
func failedCode(raw string) (code string, known bool) {
	if slices.Contains(runnerwire.ServerFailedCodes, raw) {
		return raw, true
	}
	return "internal", false
}

// removedCode is ServerRemoved's error code: "" (removed) or
// remove_failed, which any other code becomes; known is false for the
// latter.
func removedCode(raw string) (code string, known bool) {
	if raw == "" || raw == "remove_failed" {
		return raw, true
	}
	return "remove_failed", false
}

func (t *testHooks) failed(ctx context.Context, runnerID uuid.UUID, m *pb.ServerFailed) bool {
	raw := runnerwire.Clip(m.GetCode())
	code, known := failedCode(raw)
	attrs := []any{"code", code}
	if !known {
		attrs = append(attrs, "raw_code", raw)
	}
	id, ok, held := t.active(ctx, "failed", runnerID, m.GetRunId(), nil, attrs...)
	if !ok {
		return held
	}
	if !known {
		t.log.Warn("restore runner sent a code that is not one, recorded as internal", "runner_id", runnerID, "run_id", id, "raw_code", raw)
	}
	t.log.Warn("restore test server failed", "runner_id", runnerID, "run_id", id, "code", code)
	t.ev.deliver(id.String(), RunnerEvent{Kind: RunnerFailed, Code: code})
	return true
}

// removed records the runner's answer to a StopServer or a reconcile: the
// cleanup is done, or pending when the runner could not remove everything
// (error_code). A done cleanup stays done, and an abandoned one (its
// runner was revoked) abandoned. A removal confirmed after a
// restore_test.cleanup_failed sends restore_test.cleaned_up, once.
//
// It is not expected (false) for an id that is not one, a failed removal
// of a run the server does not attribute to the runner, or a removal of a
// run whose cleanup is already done or abandoned (a repeat: the runner
// sends one or two per run, when a stop and a reconcile, or two stops,
// meet). A successful removal of a run the server does not attribute to
// the runner is expected: a runner's sweep of leftovers after it connects
// may report many, and only gateway.RunMessageCeiling bounds them.
func (t *testHooks) removed(ctx context.Context, runnerID uuid.UUID, m *pb.ServerRemoved) bool {
	rawCode := runnerwire.Clip(m.GetErrorCode())
	code, known := removedCode(rawCode)
	if !known {
		t.log.Warn("restore runner sent a removal code that is not one, recorded as remove_failed", "runner_id", runnerID,
			"run_id", runnerwire.Clip(m.GetRunId()), "raw_code", rawCode)
	}
	raw := m.GetRunId()
	id, ok := canonicalRunID(raw)
	if !ok {
		t.log.Warn("restore runner reported a run id that is not one, ignored", "message", "removed", "runner_id", runnerID,
			"run_id", runnerwire.Clip(raw), "error_code", code)
		return false
	}
	if free := runnerwire.ClampBytes(m.GetFreeDiskBytes()); code == "" && free > 0 {
		// The free disk after the removal, before the cleanup is recorded:
		// until then the run keeps the runner from the next test, whose quota
		// must not come from a report made while the removed volume was full
		// (v0.11.1-rc.1 lab test). Once per run, as the capacity reports are
		// throttled. A statement of its own, which holds the runner's row
		// alone: in the transaction below it could deadlock with the finish of
		// the test, which locks the run's row first.
		if _, err := t.db.Exec(ctx, `UPDATE restore_runners SET free_disk_bytes = $2 WHERE id = $1 AND status <> 'revoked'
			AND EXISTS (SELECT 1 FROM restore_test_runs WHERE id = $3 AND runner_id = $1 AND cleanup_state IN ('none', 'pending'))`,
			runnerID, free, id); err != nil {
			t.log.Error("record the free disk after a removal", "err", err, "runner_id", runnerID, "run_id", id)
		}
	}
	var owned bool
	var prev string
	err := store.Tx(ctx, t.db, func(tx pgx.Tx) error {
		var ns, svc, cluster, runner string
		var job uuid.UUID
		var channel *uuid.UUID
		err := tx.QueryRow(ctx, `SELECT x.cleanup_state, x.job_id, j.notify_channel_id, t.namespace, t.service, c.name,
				COALESCE(NULLIF(x.runner_name, ''), r.name, '')
			FROM restore_test_runs x JOIN backup_jobs j ON j.id = x.job_id JOIN targets t ON t.id = j.target_id
			JOIN clusters c ON c.id = t.cluster_id LEFT JOIN restore_runners r ON r.id = x.runner_id
			WHERE x.id = $1 AND x.runner_id = $2 FOR UPDATE OF x`, id, runnerID).Scan(&prev, &job, &channel, &ns, &svc, &cluster, &runner)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		owned = true
		if prev != "none" && prev != "pending" {
			return nil
		}
		if code != "" {
			_, err := tx.Exec(ctx, `UPDATE restore_test_runs SET cleanup_state = 'pending',
				cleanup = COALESCE(cleanup, '{}') || jsonb_build_object('error_code', $2::text, 'reported_at', now())
				WHERE id = $1`, id, code)
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE restore_test_runs SET cleanup_state = 'done',
				cleanup = (COALESCE(cleanup, '{}') - 'error_code') || jsonb_build_object('removed_at', now())
				WHERE id = $1`, id); err != nil {
			return err
		}
		var alerted bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox WHERE idempotency_key = $1)`,
			eventCleanupFailed+":"+id.String()).Scan(&alerted); err != nil || !alerted {
			return err
		}
		subject := ns + "/" + svc
		return notify.Emit(ctx, tx, notify.Event{Type: notify.RestoreTestCleanedUp, Key: notify.RestoreTestCleanedUp + ":" + id.String(),
			ChannelID: channel, Title: "Restore test data removed: " + subject, Link: restorerunner.TestHistoryLink(job, id),
			Fields:  map[string]string{"cluster": cluster, "target": subject, "runner": runner},
			Payload: map[string]any{"job_id": job.String(), "restore_test_run_id": id.String()}})
	})
	if err != nil {
		if ctx.Err() == nil {
			t.log.Warn("record a restore test removal", "runner_id", runnerID, "run_id", id, "err", err)
		}
		return true
	}
	if !owned {
		if code == "" {
			t.log.Info("restore runner removed a run it does not hold (a leftover)", "runner_id", runnerID, "run_id", id)
			return true
		}
		t.log.Warn("restore runner reported a run it does not hold, ignored", "message", "removed", "runner_id", runnerID, "run_id", id,
			"error_code", code)
		return false
	}
	if prev == "done" || prev == "abandoned" {
		// Still handed to the worker, as before: a removal it waits for
		// may be this one.
		t.log.Info("restore runner reported a removal again", "runner_id", runnerID, "run_id", id, "cleanup", prev, "error_code", code)
		t.ev.deliver(id.String(), RunnerEvent{Kind: RunnerRemoved, Code: code})
		return false
	}
	if code != "" {
		t.log.Warn("restore runner could not remove a test server", "runner_id", runnerID, "run_id", id, "error_code", code)
	} else {
		t.log.Info("restore test server removed", "runner_id", runnerID, "run_id", id)
	}
	t.ev.deliver(id.String(), RunnerEvent{Kind: RunnerRemoved, Code: code})
	return true
}

// runningRuns is each ReconcileList: the runner's runs that are starting
// or running. Every other run's server and data the runner removes (and
// reports with ServerRemoved), a finished run's pending cleanup included.
func (t *testHooks) runningRuns(ctx context.Context, runnerID uuid.UUID) ([]string, error) {
	rows, err := t.db.Query(ctx, `SELECT id::text FROM restore_test_runs WHERE runner_id = $1 AND status IN ('starting', 'running') ORDER BY id`,
		runnerID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ---------------------------------------------------------------- image

// ErrNoImage: the backup's version line has no approved image.
var ErrNoImage = errors.New("no image for this version")

// ErrImageNotApproved: the job's chosen image is not approved for the
// backup's version line (any more).
var ErrImageNotApproved = errors.New("image not approved")

// ChooseImage returns the image a test of a backup of engine, taken from a
// server of serverVersion by a pg_dump of dumpMajor (the manifest's; 0
// unknown, or not PostgreSQL), runs: chosen when it is approved for the
// test's version line (TestLine), else ErrImageNotApproved; with no choice
// (nil or empty), the line's default, Olympos's own image or else the
// oldest admin approval; ErrNoImage when the line has none.
func ChooseImage(ctx context.Context, q store.Querier, engine, serverVersion string, dumpMajor int, chosen *string) (string, error) {
	line, err := TestLine(engine, serverVersion, dumpMajor)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoImage, err)
	}
	images, err := restorerunner.ImagesFor(ctx, q, engine, line)
	if err != nil {
		return "", err
	}
	if chosen == nil || *chosen == "" {
		if len(images) == 0 {
			return "", fmt.Errorf("%w: %s %s has no approved image (Settings › Restore runners)", ErrNoImage, engineLabel(engine), line)
		}
		return images[0].Image, nil
	}
	for _, im := range images {
		if im.Image == *chosen {
			return im.Image, nil
		}
	}
	return "", fmt.Errorf("%w: %s is not approved for %s %s", ErrImageNotApproved, *chosen, engineLabel(engine), line)
}

// TestLine is the version line a test of a backup of engine runs a server
// of: the line of the server the backup was taken from (serverVersion, the
// manifest's), except for a PostgreSQL dump written by a newer pg_dump
// (dumpMajor, the manifest's details.pg_dump_major; 0 unknown): a dump
// restores only into a server of its pg_dump's major or newer (the restore
// refuses it otherwise), and Olympos dumps with the closest pg_dump it has
// at or above the server's, which is newer when the server's own is not
// installed. Its line is the pg_dump's major, the oldest it restores into.
func TestLine(engine, serverVersion string, dumpMajor int) (string, error) {
	line, err := restorerunner.LineOf(engine, serverVersion)
	if err != nil || engine != restorerunner.EnginePostgreSQL {
		return line, err
	}
	if server, _ := strconv.Atoi(line); dumpMajor > server {
		return strconv.Itoa(dumpMajor), nil
	}
	return line, nil
}

func engineLabel(engine string) string {
	if engine == restorerunner.EngineClickHouse {
		return "ClickHouse"
	}
	return "PostgreSQL"
}

// ---------------------------------------------------------------- placement

// placesBefore reports whether a test goes to a rather than b: fewer tests
// starting or running, then placed less recently, then by name and id.
func placesBefore(a, b *runnerRow) bool {
	switch {
	case a.Running != b.Running:
		return a.Running < b.Running
	case a.Placed != b.Placed:
		return a.Placed < b.Placed
	case a.Name != b.Name:
		return a.Name < b.Name
	}
	return a.ID.String() < b.ID.String()
}

// ErrNoRunner: no runner on this replica can take the test now; the error
// says why. The run stays queued.
var ErrNoRunner = errors.New("no runner has room")

// runnerRow is a runner a test can be placed on, with what the server has
// booked on it.
type runnerRow struct {
	ID   uuid.UUID
	Name string
	// What the runner last reported (hello and capacity): hints only. The
	// free disk is an upper bound on its room. It is a reason to prefer the
	// runner only when none has room for what the test is expected to need
	// (the roomiest gets it).
	CPUs          int32
	MemoryBytes   int64
	FreeDiskBytes int64
	// The admin's caps; nil: none.
	CapDiskBytes   *int64
	CapMemoryBytes *int64
	// Running counts its starting and running tests; Booked is their disk
	// (the quota each one got, disk_bytes).
	Running int
	Booked  int64
	// Placed orders the runners by when this server instance last placed a
	// test on them: 0 never, larger later.
	Placed uint64
	// Need is the disk pickRunner placed the test with: want.expected or
	// want.least.
	Need int64
}

// usableDisk is what a test server can get of a runner's free disk at most:
// all but what the runner keeps.
func usableDisk(free int64) int64 { return max(free-runnerwire.DiskReserve, 0) }

// room is the disk the server has not booked on the runner: the usable part
// of its free disk, within the admin cap, less the bookings.
func (r *runnerRow) room() int64 {
	avail := usableDisk(r.FreeDiskBytes)
	if r.CapDiskBytes != nil && *r.CapDiskBytes < avail {
		avail = *r.CapDiskBytes
	}
	return avail - r.Booked
}

// testDiskReserve is what a test's quota leaves of a runner's free disk: a
// tenth, at least 5 GiB. It holds what is written next to the volume (the
// container's writable layer, an image pulled for the test), the GiB the
// runner itself keeps, and what changed since the runner's last report.
func testDiskReserve(free int64) int64 { return max(free/10, 5<<30) }

// quota is the disk of a test placed on the runner: all it can give, not
// the estimate, which a backup that compresses well outgrows many times.
// That is its free disk less the reserve, within the admin cap, less the
// bookings, shared by the tests that can still start there; never less
// than need, which the caller checked against room.
func (r *runnerRow) quota(need int64, perRunner int) int64 {
	avail := r.FreeDiskBytes - testDiskReserve(r.FreeDiskBytes)
	if r.CapDiskBytes != nil && *r.CapDiskBytes < avail {
		avail = *r.CapDiskBytes
	}
	return max(need, (avail-r.Booked)/int64(max(perRunner-r.Running, 1)))
}

// capacity is about what the runner could give one test with nothing else on
// it: the usable part of the free disk it reports, or the quota of a test on it, which was
// taken from the free disk it had then.
func (r *runnerRow) capacity() int64 {
	most := max(usableDisk(r.FreeDiskBytes), r.Booked)
	if r.CapDiskBytes != nil && *r.CapDiskBytes < most {
		most = *r.CapDiskBytes
	}
	return most
}

// diskWant is the disk a test is placed by (diskNeed of a testNeed): a
// runner with room for expected comes first, and one with room for least
// takes the test when none could ever hold expected, or once settle is set
// (the test waited half its start window for one that is busy).
type diskWant struct {
	expected, least int64
	settle          bool
}

// pickRunner chooses the runner a test runs on, among those whose stream is
// on this replica (r.Connected): not revoked, with its disk quota and user
// namespaces working, no pending cleanup, fewer than perRunner tests
// starting or running, and room for the test: its last reported free disk
// (usableDisk), and the admin cap when set, less the disk of its starting and running
// tests (the server's own bookings, not what the runner says it has left).
//
// Among those with room for want.expected it places by the server's own
// bookings: the fewest tests starting or running, then the runner placed
// least recently (placed, by this server instance; nil: none), then the
// name. What a runner reports only rules it out: one that reports a huge
// disk does not draw tests that another could hold (finding 9 of the v0.7
// security review). With no such runner, and none busy, disconnected from
// this replica only, or waiting for a cleanup that could hold
// want.expected, the roomiest with room for want.least takes the test. The
// runner's Need is the one it was picked for. With none, ErrNoRunner says
// why.
//
// Call it in the transaction that books the run (writes runner_id and
// starting): it locks the runners it considers, so that two placements on
// this replica, or a placement and a stream moving away, see each other.
// Commit that transaction before Runners.Start (TestWorker.ClaimTest), and
// never hold it across Start or any wait: otherwise the runner's reconcile
// removes the live server (RunningRuns cannot see the uncommitted row), its
// ServerReady is dropped by the hooks' ownership check, and the runner
// rows stay locked.
func pickRunner(ctx context.Context, q store.Querier, r Runners, want diskWant, perRunner int, placed func(uuid.UUID) uint64) (*runnerRow, error) {
	if perRunner < 1 {
		perRunner = 1
	}
	rows, err := q.Query(ctx, `SELECT id, status = 'online', LEAST(GREATEST(COALESCE(free_disk_bytes, 0) - $1, 0), cap_disk_bytes)
		FROM restore_runners WHERE status <> 'revoked' AND quota_ok AND docker_userns ORDER BY id`, int64(runnerwire.DiskReserve))
	if err != nil {
		return nil, err
	}
	var here []uuid.UUID
	// couldHold: a runner could hold want.expected with nothing else on it.
	// One that is connected to another replica counts by its free disk.
	couldHold := false
	var id uuid.UUID
	var online bool
	var free int64
	if _, err := pgx.ForEachRow(rows, []any{&id, &online, &free}, func() error {
		if r.Connected(id) {
			here = append(here, id)
		} else if online && free >= want.expected {
			couldHold = true
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(here) == 0 {
		return nil, fmt.Errorf("%w (no runner that can run tests is connected to this server)", ErrNoRunner)
	}
	// Lock first; read the bookings in a later statement, which sees those
	// committed while it waited.
	rows, err = q.Query(ctx, `SELECT id, name, COALESCE(cpus, 0), COALESCE(memory_bytes, 0), COALESCE(free_disk_bytes, 0), cap_disk_bytes,
			cap_memory_bytes
		FROM restore_runners WHERE id = ANY($1) AND status <> 'revoked' AND quota_ok AND docker_userns ORDER BY id FOR UPDATE`, here)
	if err != nil {
		return nil, err
	}
	cands, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*runnerRow, error) {
		var x runnerRow
		err := row.Scan(&x.ID, &x.Name, &x.CPUs, &x.MemoryBytes, &x.FreeDiskBytes, &x.CapDiskBytes, &x.CapMemoryBytes)
		return &x, err
	})
	if err != nil {
		return nil, err
	}
	byID := map[uuid.UUID]*runnerRow{}
	ids := make([]uuid.UUID, 0, len(cands))
	for _, c := range cands {
		byID[c.ID] = c
		ids = append(ids, c.ID)
		if placed != nil {
			c.Placed = placed(c.ID)
		}
	}
	rows, err = q.Query(ctx, `SELECT runner_id, count(*) FILTER (WHERE status IN ('starting', 'running')),
			COALESCE(sum(CASE WHEN disk_bytes > 0 THEN disk_bytes ELSE GREATEST(estimate_bytes + estimate_bytes / 10, $2) END)
				FILTER (WHERE status IN ('starting', 'running')), 0)::bigint,
			bool_or(cleanup_state = 'pending')
		FROM restore_test_runs WHERE runner_id = ANY($1) AND (status IN ('starting', 'running') OR cleanup_state = 'pending')
		GROUP BY runner_id`, ids, int64(minTestDisk))
	if err != nil {
		return nil, err
	}
	pending := map[uuid.UUID]bool{}
	for rows.Next() {
		var id uuid.UUID
		var running int
		var booked int64
		var cleanup bool
		if err := rows.Scan(&id, &running, &booked, &cleanup); err != nil {
			rows.Close()
			return nil, err
		}
		if c := byID[id]; c != nil {
			c.Running, c.Booked = running, booked
			pending[id] = cleanup
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var best, roomiest *runnerRow
	var largest int64
	idle := 0
	for _, c := range cands {
		couldHold = couldHold || c.capacity() >= want.expected
		if pending[c.ID] || c.Running >= perRunner {
			continue
		}
		idle++
		room := c.room()
		largest = max(largest, room)
		switch {
		case room >= want.expected:
			if best == nil || placesBefore(c, best) {
				best = c
			}
		case room >= want.least:
			if roomiest == nil || room > roomiest.room() || room == roomiest.room() && placesBefore(c, roomiest) {
				roomiest = c
			}
		}
	}
	switch {
	case best != nil:
		best.Need = want.expected
		return best, nil
	case roomiest != nil && (want.settle || !couldHold):
		roomiest.Need = want.least
		return roomiest, nil
	case len(cands) == 0:
		return nil, fmt.Errorf("%w (no runner that can run tests is connected to this server)", ErrNoRunner)
	case idle == 0:
		return nil, fmt.Errorf("%w (every runner is busy with a test or has a cleanup pending)", ErrNoRunner)
	case roomiest != nil:
		return nil, fmt.Errorf("%w (needs %s; a runner that could hold it is busy, largest free %s)", ErrNoRunner, backup.HumanBytes(want.expected),
			backup.HumanBytes(largest))
	default:
		return nil, fmt.Errorf("%w (needs %s, largest free %s)", ErrNoRunner, backup.HumanBytes(want.least), backup.HumanBytes(largest))
	}
}
