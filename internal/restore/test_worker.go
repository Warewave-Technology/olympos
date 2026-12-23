package restore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/ingest"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The restore test worker (docs/design/restore-tests.md › A test run): it
// claims queued tests, books a runner, starts a throwaway server there,
// restores the test's copy into it, checks what was restored, removes the
// server, and records the outcome.

// The logins of a test server: the runner's admin (its password is sealed
// to the runner in StartServer) and the PostgreSQL test user the worker
// creates through it (decision 7).
const (
	testAdminUser = "olympos_admin"
	testUser      = "olympos_test"
)

// Error texts of interrupted tests.
const (
	// testReapedMessage: the run was starting or running without a
	// heartbeat for StaleAfter, on no server's list of tests in flight.
	testReapedMessage = "interrupted: the server running the test stopped or lost contact with Olympos' database"
	// testRunnerLostMessage: the runner's stream left this server (or a
	// tunnel to it could not be opened) while the test ran.
	testRunnerLostMessage = "interrupted: the runner went away"
	// testInterruptedMessage: this server shut down during the test.
	testInterruptedMessage = "interrupted: the server stopped during the test"
)

var (
	// errRunnerLost cancels a test whose runner is no longer connected.
	errRunnerLost = errors.New("the runner went away")
	// errTookTooLong cancels a test past its maximum duration.
	errTookTooLong = errors.New("the test took longer than its maximum duration")
)

// testClaimCandidates bounds the queued tests one claim looks at, oldest
// first: a smaller one may fit where the oldest does not.
const testClaimCandidates = 20

// TestWorker runs restore tests on the restore runners whose streams are
// on this replica.
type TestWorker struct {
	DB      *store.DB
	Log     *slog.Logger
	Blobs   blob.ReaderResolver
	Runners Runners
	// Events are what the runners report about their runs (the gateway's
	// runner hooks, InstallTestHooks).
	Events *RunEvents
	// Slots is the server's restore limit, shared with the restore
	// executor: a test takes a slot only while two are free.
	Slots *Slots
	// Native restores native ClickHouse copies through the ingest endpoint;
	// nil while the endpoint is off. IngestCA is the CA a test server
	// trusts for it (sent only for native tests).
	Native   *backup.NativeRestoreConfig
	IngestCA []byte
	// PerRunner is restoreTests.perRunner (default 1); perRunner is the
	// number to use.
	PerRunner int
	// Agents, when set, says which clusters' agents are connected here: an
	// approved restore request this replica can start comes before a
	// test. PerCluster is backup.perClusterConcurrency (default 2).
	Agents interface {
		Connected(clusterID uuid.UUID) bool
	}
	PerCluster int
	// StartWindow: a queued test not started by then fails (default 2 h).
	// Poll is the idle wait between claims (default 5 s). Heartbeat writes
	// the run's progress at least this often (default 30 s); a starting or
	// running test without one for StaleAfter (default 5 min) is failed by
	// any replica (ReapStale).
	StartWindow, Poll, Heartbeat, StaleAfter time.Duration
	// ProgressEvery throttles progress writes between heartbeats (default
	// 2 s); InspectTimeout bounds the check of the fresh server (default
	// 60 s).
	ProgressEvery, InspectTimeout time.Duration
	// CleanupRetry is how often a pending cleanup on a runner connected
	// here is asked for again (RetryCleanups; default 3 min).
	CleanupRetry time.Duration
	Now          func() time.Time

	// Tests replace these.
	readyTimeout, removeTimeout time.Duration
	settleTimeout               time.Duration
	restorerFor                 func(engine string) (backup.Restorer, bool)
	inspectorFor                func(engine string) (TargetInspector, bool)
	newPassword                 func() ([]byte, error)
	ingestFree                  func() int
	requestsWaiting             func(ctx context.Context) (bool, error)
	checkNativeFor              func(ctx context.Context, r *testRun, rd blob.Reader, src *backup.RestoreSource) (*testNative, bool, string, error)

	mu sync.Mutex
	// running are the tests this replica executes: ReapStale never fails
	// them. waiting is why each queued test the last claim looked at was
	// not started (ExpireNotStarted's reason).
	running map[uuid.UUID]struct{}
	waiting map[uuid.UUID]string
	// backoff holds the tests this replica put back in the queue: not
	// claimed again before until (Poll, doubling up to maxRequeueBackoff).
	// retried is when a pending cleanup was last asked for, by run.
	backoff map[uuid.UUID]*requeued
	retried map[uuid.UUID]time.Time
	// placed orders the runners by when this replica last placed a test on
	// them (pickRunner): placeSeq at the time, which only grows.
	placed   map[uuid.UUID]uint64
	placeSeq uint64
}

// placedOrder is pickRunner's placed: when this replica last placed a test
// on the runner, 0 never.
func (w *TestWorker) placedOrder(runnerID uuid.UUID) uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.placed[runnerID]
}

// notePlaced records that a test was placed on the runner, now.
func (w *TestWorker) notePlaced(runnerID uuid.UUID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.placed == nil {
		w.placed = map[uuid.UUID]uint64{}
	}
	w.placeSeq++
	w.placed[runnerID] = w.placeSeq
}

// requeued is a test put back in the queue, and why.
type requeued struct {
	until  time.Time
	n      int
	reason string
}

// maxRequeueBackoff bounds the wait before a requeued test is claimed again.
const maxRequeueBackoff = 5 * time.Minute

// withoutSentinel is the message of ChooseImage's err without the
// sentinel's prefix (*no image for this version: *, *image not approved: *):
// the rest names the version line and what to do, and the jobs table shows a
// failed test's reason cut to one line.
func withoutSentinel(err error) string {
	msg := err.Error()
	for _, s := range []error{ErrNoImage, ErrImageNotApproved} {
		if rest, ok := strings.CutPrefix(msg, s.Error()+": "); ok {
			return rest
		}
	}
	return msg
}

// newerDumpNote is in the result of a PostgreSQL test that ran its
// pg_dump's line, newer than the line of the server the backup was taken
// from (TestLine).
func newerDumpNote(dumpMajor int, serverVersion string) string {
	own, _ := TestLine("postgresql", serverVersion, 0)
	if f := strings.Fields(serverVersion); len(f) > 0 {
		serverVersion = f[0] // "15.4 (Debian 15.4-2.pgdg120+1)"
	}
	return fmt.Sprintf("Tested on PostgreSQL %d: pg_dump %d wrote this backup of PostgreSQL %s, and a dump restores only into "+
		"its pg_dump's major or newer. For backups that restore into PostgreSQL %s, install its pg_dump where Olympos runs "+
		"(backup.pgDumpDir).", dumpMajor, dumpMajor, serverVersion, own)
}

// nonSuperuserNote is in the result of a PostgreSQL test that restored as the
// test user (the web shows it as it is; keep web/src/mocks/restoreTests.ts equal).
const nonSuperuserNote = "Restored as a non-superuser test user: roles, owners and privileges not tested."

// noteRequeue records that id went back to the queue for reason: it waits
// Poll, then twice as long each time, up to maxRequeueBackoff.
func (w *TestWorker) noteRequeue(id uuid.UUID, reason string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.backoff == nil {
		w.backoff = map[uuid.UUID]*requeued{}
	}
	b := w.backoff[id]
	if b == nil {
		b = &requeued{}
		w.backoff[id] = b
	}
	wait := dflt(w.Poll, 5*time.Second) << min(b.n, 16)
	b.n++
	b.until, b.reason = w.now().Add(min(wait, maxRequeueBackoff)), reason
	if w.waiting == nil {
		w.waiting = map[uuid.UUID]string{}
	}
	w.waiting[id] = reason
}

// backingOff is why id may not be claimed yet ("" when it may).
func (w *TestWorker) backingOff(id uuid.UUID, now time.Time) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if b := w.backoff[id]; b != nil && now.Before(b.until) {
		return b.reason
	}
	return ""
}

func (w *TestWorker) forgetRequeue(id uuid.UUID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.backoff, id)
}

func (w *TestWorker) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func dflt(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (w *TestWorker) heartbeat() time.Duration  { return dflt(w.Heartbeat, 30*time.Second) }
func (w *TestWorker) staleAfter() time.Duration { return dflt(w.StaleAfter, 5*time.Minute) }

func (w *TestWorker) restorer(engine string) (backup.Restorer, bool) {
	if w.restorerFor != nil {
		return w.restorerFor(engine)
	}
	return backup.RestorerFor(engine)
}

func (w *TestWorker) inspector(engine string) (TargetInspector, bool) {
	if w.inspectorFor != nil {
		return w.inspectorFor(engine)
	}
	return InspectorFor(engine)
}

// freeSessions is the number of free ingest sessions.
func (w *TestWorker) freeSessions() int {
	if w.ingestFree != nil {
		return w.ingestFree()
	}
	if w.Native == nil || w.Native.Registry == nil {
		return 0
	}
	return w.Native.Registry.Free()
}

// password is a run's random password: 32 bytes, hex.
func (w *TestWorker) password() ([]byte, error) {
	if w.newPassword != nil {
		return w.newPassword()
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	out := []byte(hex.EncodeToString(b))
	clear(b)
	return out, nil
}

func (w *TestWorker) track(id uuid.UUID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running == nil {
		w.running = map[uuid.UUID]struct{}{}
	}
	w.running[id] = struct{}{}
}

func (w *TestWorker) untrack(id uuid.UUID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.running, id)
}

func (w *TestWorker) inFlight() []uuid.UUID {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]uuid.UUID, 0, len(w.running))
	for id := range w.running {
		out = append(out, id)
	}
	return out
}

// ---------------------------------------------------------------- claim

// Run claims and executes queued tests until ctx is done, then waits for
// the tests in flight (ctx interrupts them; they are recorded as failed
// and their servers are stopped).
func (w *TestWorker) Run(ctx context.Context) {
	if w.Slots == nil {
		w.Slots = NewSlots(2)
	}
	if w.Events == nil {
		w.Events = &RunEvents{}
	}
	poll := dflt(w.Poll, 5*time.Second)
	wake := make(chan struct{}, 1)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		id, release, err := w.claimNext(ctx)
		if err != nil && ctx.Err() == nil {
			w.Log.Error("claim restore test", "err", err.Error())
		}
		if id == uuid.Nil {
			select {
			case <-ctx.Done():
				return
			case <-wake:
			case <-time.After(poll):
			}
			continue
		}
		w.track(id)
		wg.Add(1)
		go func() {
			requeued := false
			defer func() {
				release()
				wg.Done()
				if requeued {
					return // its back-off, not a free slot, decides when it runs
				}
				select {
				case wake <- struct{}{}:
				default:
				}
			}()
			requeued = w.execute(ctx, id)
		}()
	}
}

// claimNext claims a test when nothing comes first: no approved restore
// request this replica can start, and a slot (Slots.TryAcquireTest). It
// returns the run and the slot's release, or uuid.Nil.
func (w *TestWorker) claimNext(ctx context.Context) (uuid.UUID, func(), error) {
	none := func() {}
	if err := ctx.Err(); err != nil {
		return uuid.Nil, none, err
	}
	waiting := w.approvedRequestWaiting
	if w.requestsWaiting != nil {
		waiting = w.requestsWaiting
	}
	if ok, err := waiting(ctx); err != nil || ok {
		return uuid.Nil, none, err
	}
	release, ok := w.Slots.TryAcquireTest()
	if !ok {
		return uuid.Nil, none, nil
	}
	id, err := w.ClaimTest(ctx)
	if err != nil || id == uuid.Nil {
		release()
		return uuid.Nil, none, err
	}
	return id, release, nil
}

// approvedRequestWaiting reports whether an approved restore request that
// this replica's executor can start now waits: its approval has not
// expired, its target's agent is connected here, and its cluster has a
// free per-cluster slot. Restore requests go before tests.
func (w *TestWorker) approvedRequestWaiting(ctx context.Context) (bool, error) {
	rows, err := w.DB.Query(ctx, `SELECT DISTINCT t.cluster_id FROM restore_requests rr JOIN targets t ON t.id = rr.target_id
		WHERE rr.status = 'approved' AND (rr.approved_expires_at IS NULL OR rr.approved_expires_at > $1) LIMIT 200`, w.now())
	if err != nil {
		return false, err
	}
	clusters, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return false, err
	}
	per := w.PerCluster
	if per <= 0 {
		per = 2
	}
	for _, c := range clusters {
		if w.Agents != nil && !w.Agents.Connected(c) {
			continue
		}
		n, err := backup.RunningInCluster(ctx, w.DB, c)
		if err != nil {
			return false, err
		}
		if n < per {
			return true, nil
		}
	}
	return false, nil
}

// ClaimTest books a runner for the oldest queued test that one fits, in
// one transaction committed before anything is sent to the runner: the
// run becomes starting, with its runner_id, runner_name and started_at. A
// native test is left queued while fewer than two ingest sessions are
// free. A queued test whose job was deleted, disabled or paused, or whose
// cluster was revoked, is cancelled. It returns uuid.Nil when no queued
// test can start now; why each one waits is kept for ExpireNotStarted.
func (w *TestWorker) ClaimTest(ctx context.Context) (uuid.UUID, error) {
	now := w.now()
	var claimed, placedOn uuid.UUID
	var reasons map[uuid.UUID]string
	var gone []uuid.UUID
	cancelled := 0
	err := store.Tx(ctx, w.DB, func(tx pgx.Tx) error {
		claimed, placedOn, reasons, cancelled, gone = uuid.Nil, uuid.Nil, map[uuid.UUID]string{}, 0, nil
		rows, err := tx.Query(ctx, `SELECT x.id, x.estimate_bytes, COALESCE(x.least_bytes, x.estimate_bytes),
				x.created_at < now() - make_interval(secs => $2::double precision), COALESCE(b.objects IS NOT NULL, false), `+testGoneReason+`
			FROM restore_test_runs x JOIN backup_jobs j ON j.id = x.job_id JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
			LEFT JOIN backup_runs b ON b.id = x.backup_run_id
			WHERE x.status = 'queued' ORDER BY x.created_at, x.id LIMIT $1 FOR UPDATE OF x SKIP LOCKED`, testClaimCandidates,
			w.startWindow().Seconds()/2)
		if err != nil {
			return err
		}
		type cand struct {
			id              uuid.UUID
			expected, least int64
			waited, native  bool
			gone            string
		}
		cands, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (cand, error) {
			var c cand
			err := row.Scan(&c.id, &c.expected, &c.least, &c.waited, &c.native, &c.gone)
			return c, err
		})
		if err != nil {
			return err
		}
		for _, c := range cands {
			// The job was deleted, disabled or paused, or its cluster revoked,
			// since the test was queued: it is cancelled, never started.
			if c.gone != "" {
				tag, err := tx.Exec(ctx, `UPDATE restore_test_runs SET status = 'cancelled', error = $2, finished_at = now()
					WHERE id = $1 AND status = 'queued'`, c.id, c.gone)
				if err != nil {
					return err
				}
				cancelled += int(tag.RowsAffected())
				gone = append(gone, c.id)
				continue
			}
			if msg := w.backingOff(c.id, now); msg != "" {
				reasons[c.id] = msg
				continue
			}
			if msg := w.nativeHeadroom(c.native); msg != "" {
				reasons[c.id] = msg
				continue
			}
			r, err := pickRunner(ctx, tx, w.Runners, diskWant{expected: diskNeed(c.expected), least: diskNeed(c.least), settle: c.waited},
				w.perRunner(), w.placedOrder)
			if errors.Is(err, ErrNoRunner) {
				reasons[c.id] = err.Error()
				continue
			}
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE restore_test_runs SET status = 'starting', runner_id = $2, runner_name = $3, started_at = $4,
				disk_bytes = $5, heartbeat_at = now() WHERE id = $1 AND status = 'queued'`, c.id, r.ID, r.Name, now,
				r.quota(r.Need, w.perRunner()))
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				claimed, placedOn = c.id, r.ID
				return nil
			}
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, err
	}
	if claimed != uuid.Nil {
		w.notePlaced(placedOn)
	}
	for range cancelled {
		CountTestRun("cancelled")
	}
	if cancelled > 0 {
		w.Log.Info("queued restore tests cancelled: their job was deleted, disabled or paused, or its cluster revoked", "count", cancelled)
	}
	w.mu.Lock()
	w.waiting = reasons
	// The back-off of a cancelled test goes, and so does one long past (its
	// test ended elsewhere: expired, turned off, reaped). A test that is
	// claimed keeps its own, so that each requeue waits twice as long.
	for _, id := range gone {
		delete(w.backoff, id)
	}
	for id, b := range w.backoff {
		if now.Sub(b.until) > 2*maxRequeueBackoff {
			delete(w.backoff, id)
		}
	}
	w.mu.Unlock()
	return claimed, nil
}

// testGoneReason is why a queued test may no longer start ("" when it
// may), over backup_jobs j and clusters c: the scheduler's own filter.
const testGoneReason = `CASE WHEN j.deleted_at IS NOT NULL THEN 'the job was deleted'
	WHEN c.status = 'revoked' THEN 'the job''s cluster was revoked'
	WHEN NOT j.enabled THEN 'the job is disabled'
	WHEN j.paused_reason <> '' THEN 'the job is paused (' || j.paused_reason || ')'
	ELSE '' END`

// nativeHeadroom is why a native test cannot start now ("" when it can):
// it opens an ingest session only while two are free. With the endpoint
// off it starts, and fails with that reason.
func (w *TestWorker) nativeHeadroom(native bool) string {
	if !native || w.Native == nil || w.freeSessions() >= 2 {
		return ""
	}
	return "the ingest endpoint has no session to spare for a native restore (ingest.maxRuns)"
}

// requeue puts a claimed test back in the queue, as if it had never
// started: the endpoint or the native check slot it needs was taken.
func (w *TestWorker) requeue(ctx context.Context, id uuid.UUID) error {
	_, err := w.DB.Exec(ctx, `UPDATE restore_test_runs SET status = 'queued', runner_id = NULL, runner_name = '', started_at = NULL,
		disk_bytes = 0, heartbeat_at = NULL, image = '', server_version = '', line = '', progress = NULL, cleanup_state = 'none', cleanup = NULL
		WHERE id = $1 AND status IN ('starting', 'running')`, id)
	return err
}

// ---------------------------------------------------------------- execute

// testRun is a claimed test as the worker reads it.
type testRun struct {
	id, jobID, runnerID uuid.UUID
	status              string
	backupRunID, destID uuid.UUID
	// expected and least are the disk the restore needs (testNeed); disk the
	// quota the claim booked for it (runnerRow.quota); source what its
	// databases held when they were backed up (nil: not known).
	expected, least, disk              int64
	source                             *int64
	startedAt                          time.Time
	engine, targetID, ns, svc, cluster string
	opt                                backup.RestoreTestOption
	optErr                             string
	native                             bool
	// diskBytes and memoryBytes are the disk quota and the memory limits()
	// asked the runner for: what a server that ran out of them had
	// (diskFullHint, serverStopped).
	diskBytes, memoryBytes int64
}

// maxDuration is the option's maximum duration (default 6 h).
func (r *testRun) maxDuration() time.Duration {
	if r.opt.MaxDurationSeconds <= 0 {
		return backup.DefaultRestoreTestMaxDuration * time.Second
	}
	return time.Duration(r.opt.MaxDurationSeconds) * time.Second
}

func (w *TestWorker) loadRun(ctx context.Context, id uuid.UUID) (*testRun, error) {
	r := &testRun{id: id}
	var runner, backupRun, dest *uuid.UUID
	var started *time.Time
	var opt []byte
	err := w.DB.QueryRow(ctx, `SELECT x.status, x.job_id, x.runner_id, x.backup_run_id, x.destination_id, x.estimate_bytes, COALESCE(x.least_bytes, x.estimate_bytes),
			x.disk_bytes, x.source_bytes, x.started_at,
			t.engine, t.id, t.namespace, t.service, c.name, j.restore_test, COALESCE(b.objects IS NOT NULL, false)
		FROM restore_test_runs x JOIN backup_jobs j ON j.id = x.job_id JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
		LEFT JOIN backup_runs b ON b.id = x.backup_run_id WHERE x.id = $1`, id).
		Scan(&r.status, &r.jobID, &runner, &backupRun, &dest, &r.expected, &r.least, &r.disk, &r.source, &started, &r.engine, &r.targetID, &r.ns, &r.svc, &r.cluster,
			&opt, &r.native)
	if err != nil {
		return nil, err
	}
	if runner != nil {
		r.runnerID = *runner
	}
	if backupRun != nil {
		r.backupRunID = *backupRun
	}
	if dest != nil {
		r.destID = *dest
	}
	if started != nil {
		r.startedAt = *started
	}
	// The option as the job holds it now; off (null) since the test was
	// queued: the test finishes with the defaults.
	if len(opt) > 0 {
		if err := json.Unmarshal(opt, &r.opt); err != nil {
			r.optErr = "the job's restore test option cannot be read (" + err.Error() + "); save it again in the job"
		}
	}
	return r, nil
}

// globalsItem is the result item of PostgreSQL's roles (globals.sql),
// which the restorer lists before the databases.
const globalsItem = "globals.sql"

// testOutcome is what perform did.
type testOutcome struct {
	res *backup.RestoreResult
	// msg is why the test failed ("" when it passed); partly why it is
	// only partly tested. Both scrubbed.
	msg, partly string
	// started: a StartServer was sent, so the server is removed; removed:
	// the runner confirmed that already; ready: the server was ready.
	started, removed, ready bool
	// requeue: a resource the test needs was taken (requeueReason); it
	// goes back to queued.
	requeue       bool
	requeueReason string
	// failedIn is the phase a failure belongs to when it is not the one
	// perform stopped in: a restore that failed before any database is
	// reported in the checks but is the restore's failure.
	failedIn string
}

// Execute runs one claimed (starting) test to its end; a test that is not
// starting is left alone. Events must be set. While it runs, the test is on this replica's
// list of tests in flight (ReapStale skips it), its progress is written
// at least every Heartbeat, and its runner is checked at each heartbeat:
// a runner that went away fails it (interrupted). Past its maximum
// duration the restore is cancelled (a native RESTORE is killed by its
// query id, the run id). Whatever the outcome, a server that was started
// is stopped and its removal awaited; then the outcome, scrubbed of the
// run's passwords, is recorded with its event.
func (w *TestWorker) Execute(ctx context.Context, id uuid.UUID) { w.execute(ctx, id) }

// execute is Execute; it reports whether the test went back to the queue.
func (w *TestWorker) execute(ctx context.Context, id uuid.UUID) (requeued bool) {
	w.track(id)
	defer w.untrack(id)
	defer w.Events.Forget(id.String())
	r, err := w.loadRun(ctx, id)
	if err != nil {
		w.Log.Error("load restore test", "restore_test_run_id", id, "err", err.Error())
		return false
	}
	if r.status != "starting" || r.runnerID == uuid.Nil {
		w.Log.Info("restore test not starting; not executed", "restore_test_run_id", id, "status", r.status)
		return false
	}
	work, stopWork := context.WithCancelCause(ctx)
	defer stopWork(nil)
	timed, cancelTimed := context.WithDeadlineCause(work, r.startedAt.Add(r.maxDuration()), errTookTooLong)
	defer cancelTimed()
	pw := newProgressWriter(w.progressConf(), id, stopWork)
	pw.phase("start")
	hbCtx, stopHB := context.WithCancel(ctx)
	var hb sync.WaitGroup
	hb.Go(func() { pw.run(hbCtx) })
	hb.Go(func() { pw.watchLease(hbCtx) })
	hb.Go(func() { w.watchRunner(hbCtx, r.runnerID, stopWork) })

	o := w.perform(timed, r, pw)
	if o.failedIn == "" {
		o.failedIn = pw.currentPhase()
	}
	if o.failedIn == "globals" {
		// PostgreSQL's roles are part of the restore step.
		o.failedIn = "restore"
	}
	lost := errors.Is(context.Cause(work), errLostOwnership)
	cause := context.Cause(timed)
	if o.msg != "" && o.ready && !o.removed && cause == nil && ctx.Err() == nil {
		w.serverStopped(ctx, r, &o)
	}
	o.msg = classifyOutcome(o.msg, o.started, cause, w.Runners.Connected(r.runnerID), ctx.Err() != nil, r.maxDuration())
	if o.msg != "" {
		o.partly = ""
	}

	// tried: the removal was asked for and awaited already.
	tried := false
	if o.requeue && !lost && o.msg == "" {
		// The server goes first (awaited, bounded), so that a later claim of
		// the run does not meet its removal. When its removal is not
		// confirmed, the test fails instead, with its cleanup pending.
		if o.started && !o.removed {
			pw.phase("remove")
			o.removed, tried = w.removeServer(ctx, r), true
		}
		if !o.started || o.removed {
			stopHB()
			hb.Wait()
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if err := w.requeue(rctx, id); err != nil {
				w.Log.Error("requeue restore test", "restore_test_run_id", id, "err", err.Error())
				return false
			}
			w.noteRequeue(id, o.requeueReason)
			w.Log.Info("restore test back in the queue", "restore_test_run_id", id, "reason", o.requeueReason)
			return true
		}
		o.msg = "interrupted: " + o.requeueReason + ", and the test server's removal was not confirmed"
	}
	w.forgetRequeue(id)

	// A failed test keeps the phase it failed in (progress.failed_phase):
	// the removal below replaces the phase, and the result's steps show
	// the failed one.
	if o.msg != "" {
		pw.failedPhase(o.failedIn)
	}

	// The server goes whatever happened; the heartbeat runs on while the
	// removal is awaited, so no reaper takes the run meanwhile.
	removed := o.removed
	if o.started && !removed && !tried {
		pw.phase("remove")
		removed = w.removeServer(ctx, r)
	}
	stopHB()
	hb.Wait()

	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if lost || pw.flush(fctx) == writeLost {
		w.Log.Warn("restore test ended elsewhere while it ran; its outcome is not recorded", "restore_test_run_id", id,
			"outcome", SafeReason(o.msg))
		return false
	}
	st := "succeeded"
	if o.msg != "" {
		st = "failed"
	}
	var finished bool
	err = store.Tx(fctx, w.DB, func(tx pgx.Tx) error {
		var err error
		finished, err = finishTestTx(fctx, tx, id, st, o.res, o.msg, o.partly, o.started && !removed, w.now())
		return err
	})
	if err != nil {
		w.Log.Error("finish restore test", "restore_test_run_id", id, "err", err.Error(), "status", st, "outcome", SafeReason(o.msg))
		return false
	}
	if !finished {
		w.Log.Warn("restore test ended elsewhere while it ran (reaped); its outcome is not recorded", "restore_test_run_id", id,
			"status", st, "outcome", SafeReason(o.msg))
		return false
	}
	CountTestRun(testResult(st, o.partly != ""))
	lvl := slog.LevelInfo
	if st == "failed" {
		lvl = slog.LevelWarn
	}
	// The log has the safe reason only (finding 5 of the v0.7 security
	// review): the full error is in the test's result.
	w.Log.Log(fctx, lvl, "restore test finished", "restore_test_run_id", id, "job_id", r.jobID, "status", st,
		"partly_tested", o.partly != "", "cleanup_confirmed", removed || !o.started, "error", SafeReason(o.msg))
	return false
}

// classifyOutcome is the failure Execute records for perform's msg ("":
// passed). The maximum duration fails a test that perform reported failed
// (what it cut short passes nothing); a test whose checks all finished
// passed, even when the deadline fired since (a table the checks did not
// read for lack of time already failed it in checkRestored). After the
// server started, a runner
// that went away (the heartbeat's check, or a tunnel that could not be
// opened to, or ended under the restore of, a runner no longer connected:
// lostConnection) is "interrupted: the runner went away"; a lease expiry
// and this server's shutdown have their own texts.
// Any other reason, and every reason before the server started, stays.
func classifyOutcome(msg string, started bool, cause error, connected, shuttingDown bool, maxDuration time.Duration) string {
	var lease *leaseExpired
	switch {
	case msg == "":
		return ""
	case errors.Is(cause, errTookTooLong):
		return "took longer than " + maxDuration.String()
	case !started:
		return msg
	case errors.Is(cause, errRunnerLost):
		return testRunnerLostMessage
	case !connected && lostConnection(msg):
		return testRunnerLostMessage
	case errors.As(cause, &lease):
		return leaseMessage(lease.since)
	case shuttingDown:
		return testInterruptedMessage
	}
	return msg
}

// serverStopped looks, for a test that failed after its server was ready,
// for what the runner said of the server meanwhile (ruling P25): a
// ServerFailed (disk_full: its volume is at its quota; oom_killed: the
// kernel killed it for memory; container_exited: it exited) or a
// ServerRemoved of the run, taken without waiting. When the test's error
// says that its connection to the server ended (lostConnection), the word
// may still be coming (the runner looks at its containers every 15 s and
// removes them first), so it waits up to settleTimeout (default 30 s) for
// it, or for the runner to go away (classifyOutcome then says so). With
// the word, the test failed because its server stopped: o.msg says so (a
// full disk or memory in a sentence of its own), and the test's own error
// goes to the notes.
func (w *TestWorker) serverStopped(ctx context.Context, r *testRun, o *testOutcome) {
	runID := r.id.String()
	take := func(d time.Duration) (RunnerEvent, bool) {
		wctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		ev, err := w.Events.Wait(wctx, runID, RunnerFailed, RunnerRemoved)
		return ev, err == nil
	}
	ev, ok := take(0)
	if !ok && lostConnection(o.msg) {
		until := time.Now().Add(dflt(w.settleTimeout, 30*time.Second))
		for !ok && ctx.Err() == nil && w.Runners.Connected(r.runnerID) && time.Now().Before(until) {
			ev, ok = take(min(250*time.Millisecond, time.Until(until)))
		}
	}
	if !ok {
		return
	}
	o.res.Notes = append(o.res.Notes, "The test's own error, after its server stopped: "+o.msg)
	why := "the runner reported " + ev.Code
	switch {
	case ev.Kind == RunnerRemoved && ev.Code == "":
		why, o.removed = "the runner removed it", true
	case ev.Kind == RunnerRemoved:
		why = "the runner removed it (" + ev.Code + ")"
	case stoppedSentence(ev.Code, r) != "":
		o.msg = stoppedSentence(ev.Code, r)
		return
	case ev.Code == "container_exited":
		why = "its container exited (container_exited)"
	}
	o.msg = "the test server stopped: " + why
}

// stoppedSentence is what a test fails with when its server stopped, ready
// or not, of a cause the runner names (ServerFailed{code}): disk_full, the
// run's volume at its quota, and oom_killed, with what the server had;
// image_unsupported, an image the runner refused because it declares a
// volume outside the test's disk, with where the data must be; "" for any
// other code.
func stoppedSentence(code string, r *testRun) string {
	switch code {
	case "image_unsupported":
		return "The image declares a volume outside the test's disk, where the restore would have no disk limit (the runner's log " +
			"names it): approve an image that keeps its data at " + runnerwire.DataPath(r.engine) + " (Settings › Restore runners)."
	case "disk_full":
		return diskFullSentence(r.diskBytes, r.source)
	case "oom_killed":
		return fmt.Sprintf("The test server ran out of memory: it had %s, half the runner's memory "+
			"(at most 8 GiB, within cap_memory_bytes).", backup.HumanBytes(r.memoryBytes))
	}
	return ""
}

// connectionLost are what a restore or a check says when its tunnel ended
// under it (found in the lab: a runner killed mid-restore failed pg_restore
// with "server closed the connection unexpectedly" before the heartbeat
// saw the runner go). With the runner gone, they mean the runner went away.
var connectionLost = []string{"server closed the connection unexpectedly", "connection reset by peer", "broken pipe",
	"unexpected eof", "use of closed network connection"}

// lostConnection reports whether msg says that a tunnel to the runner
// could not be opened (runner_offline) or ended under the restore.
func lostConnection(msg string) bool {
	if strings.Contains(msg, gateway.ErrRunnerOffline.Error()) {
		return true
	}
	l := strings.ToLower(msg)
	for _, s := range connectionLost {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// progressConf is a test's progressWriter configuration: the progress of
// restore_test_runs, with heartbeat_at, while the run is active.
func (w *TestWorker) progressConf() progressConf {
	stale := w.staleAfter()
	return progressConf{db: w.DB, log: w.Log, idKey: "restore_test_run_id",
		write: `UPDATE restore_test_runs SET ` + progressSet + `, heartbeat_at = now()
			WHERE id = $1 AND status IN ('starting', 'running')`,
		heartbeat: w.heartbeat(), every: dflt(w.ProgressEvery, 2*time.Second), lease: stale - stale/5}
}

// watchRunner cancels the test once its runner's stream is no longer on
// this replica, checked every heartbeat (ruling P2): its tunnels are gone.
func (w *TestWorker) watchRunner(ctx context.Context, runnerID uuid.UUID, stop context.CancelCauseFunc) {
	tick := time.NewTicker(w.heartbeat())
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !w.Runners.Connected(runnerID) {
				stop(errRunnerLost)
				return
			}
		}
	}
}

// stopServer asks the runner to remove the server, without waiting.
func (w *TestWorker) stopServer(ctx context.Context, r *testRun) error {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return w.Runners.Stop(sctx, r.runnerID, r.id.String())
}

// removeServer stops the server and waits for the runner to confirm the
// removal (ServerRemoved without an error code), for up to 10 minutes, or
// a few seconds when this server is shutting down. The Removed hook
// records the cleanup itself.
func (w *TestWorker) removeServer(ctx context.Context, r *testRun) bool {
	if !w.Runners.Connected(r.runnerID) {
		return false
	}
	if err := w.stopServer(ctx, r); err != nil {
		w.Log.Warn("stop a restore test server", "restore_test_run_id", r.id, "runner_id", r.runnerID, "err", err.Error())
		return false
	}
	wait := dflt(w.removeTimeout, 10*time.Minute)
	if ctx.Err() != nil {
		wait = min(wait, 5*time.Second)
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wait)
	defer cancel()
	ev, err := w.Events.Wait(wctx, r.id.String(), RunnerRemoved)
	if err != nil {
		w.Log.Warn("restore test server removal not confirmed", "restore_test_run_id", r.id, "runner_id", r.runnerID, "waited", wait.String())
		return false
	}
	return ev.Code == ""
}

// perform does the work of a test, up to the checks: everything that
// reaches the runner, the copy and the server. Messages are scrubbed of
// the run's passwords before they leave it, and the passwords are zeroed.
func (w *TestWorker) perform(ctx context.Context, r *testRun, pw *progressWriter) (o testOutcome) {
	o.res = &backup.RestoreResult{Items: []backup.RestoreItem{}, Notes: []string{}, Created: []string{}}
	tr := &backup.SecretScrubber{}
	defer tr.Zero()
	fail := func(msg string) testOutcome {
		o.msg = tr.Scrub(msg)
		return o
	}
	internal := func(what string, err error) testOutcome {
		w.Log.Error("restore test: "+what, "restore_test_run_id", r.id, "err", tr.Scrub(err.Error()))
		o.msg = "internal error: could not " + what
		return o
	}
	requeue := func(why string) testOutcome {
		o.requeue, o.requeueReason = true, why
		return o
	}
	if r.optErr != "" {
		return fail(r.optErr)
	}

	// 1. The engine.
	if r.engine != "postgresql" && r.engine != "clickhouse" {
		return fail("restore tests are for PostgreSQL and ClickHouse")
	}
	restorer, ok := w.restorer(r.engine)
	insp, ok2 := w.inspector(r.engine)
	if !ok || !ok2 {
		return fail(noInspectorMessage(r.engine))
	}

	// 2. The copy and the image: the sidecar manifest says which server
	// version wrote the backup.
	if r.backupRunID == uuid.Nil {
		return fail(ErrNoBackupToTest.Error())
	}
	src, err := backup.FindRestoreSource(ctx, w.DB, r.backupRunID, &r.destID)
	if err != nil {
		return fail("the backup under test can no longer be restored from its destination: " + err.Error())
	}
	rd, err := w.Blobs.ReaderFor(ctx, src.DestinationID)
	if err != nil {
		return fail("open the backup's destination: " + err.Error())
	}
	side, err := readTestSidecar(ctx, rd, src)
	if err != nil {
		return fail("read the backup's manifest: " + err.Error())
	}
	image, err := ChooseImage(ctx, w.DB, r.engine, side.ServerVersion, side.Details.PgDumpMajor, r.opt.Image)
	if errors.Is(err, ErrNoImage) || errors.Is(err, ErrImageNotApproved) {
		return fail(withoutSentinel(err))
	}
	if err != nil {
		return internal("choose the image", err)
	}
	// ChooseImage resolved the same line.
	line, _ := TestLine(r.engine, side.ServerVersion, side.Details.PgDumpMajor)
	if _, err := w.DB.Exec(ctx, `UPDATE restore_test_runs SET image = $2, server_version = $3, line = $4 WHERE id = $1`, r.id, image,
		runnerwire.Clip(side.ServerVersion), line); err != nil {
		return internal("record the image", err)
	}
	if own, _ := TestLine(r.engine, side.ServerVersion, 0); own != line {
		o.res.Notes = append(o.res.Notes, newerDumpNote(side.Details.PgDumpMajor, side.ServerVersion))
	}

	// The databases; a native copy's chain is checked now, before any
	// server starts, on the native check slot it may not wait for.
	var databases []string
	var nat *testNative
	if r.native {
		if w.Native == nil {
			return fail(errNativeIngestOff)
		}
		if msg := w.nativeHeadroom(true); msg != "" {
			return requeue(msg)
		}
		check := w.checkNative
		if w.checkNativeFor != nil {
			check = w.checkNativeFor
		}
		n, ran, msg, err := check(ctx, r, rd, src)
		switch {
		case !ran:
			return requeue("the native restore check slot is busy (a restore request's check holds it)")
		case err != nil:
			return internal("check the native backup", err)
		case msg != "":
			return fail(msg)
		}
		nat, databases = n, n.databases
	} else {
		inBackup := side.Databases
		if r.engine == "clickhouse" {
			if inBackup, _, err = backupDatabases(ctx, w.Blobs, r.engine, src); err != nil {
				return fail("read the backup's databases: " + err.Error())
			}
		}
		dbs, msg := CheckDatabases(r.engine, r.opt.Databases, inBackup)
		if msg != "" {
			return fail("the test cannot start: databases: " + msg)
		}
		databases = dbs
	}

	// 3. The admin password, and 4. the server.
	adminPW, err := w.password()
	if err != nil {
		return internal("generate a password", err)
	}
	tr.Track(backup.Credential{Secret: adminPW})
	var msg string
	o.started, o.removed, msg = w.startServer(ctx, r, image, adminPW, nat != nil)
	if msg != "" {
		return fail(msg)
	}
	o.ready = true

	// 5. Running.
	tag, err := w.DB.Exec(ctx, `UPDATE restore_test_runs SET status = 'running', heartbeat_at = now() WHERE id = $1 AND status = 'starting'`, r.id)
	if err != nil {
		return internal("mark the test running", err)
	}
	if tag.RowsAffected() == 0 {
		return fail("the test ended elsewhere")
	}

	// 6. Verify a logical copy: one pass, before anything is restored. The
	// same opened object is restored.
	var archive blob.Object
	if nat == nil {
		pw.phase("verify")
		if src.SHA256 == "" {
			return fail("the copy has no recorded SHA-256, so it cannot be verified")
		}
		obj, err := rd.Open(ctx, src.BlobPath)
		if err != nil {
			return fail("open the backup: " + err.Error())
		}
		defer obj.Close()
		pw.setTotal(obj.Size())
		counted := &countingObject{Object: obj, p: pw}
		sum, err := blob.SequentialSHA256(ctx, counted)
		if err != nil {
			return fail("read the backup: " + err.Error())
		}
		if !strings.EqualFold(sum, src.SHA256) {
			return fail(fmt.Sprintf("the backup copy is corrupted: its SHA-256 is %s, the backup recorded %s", sum, strings.ToLower(src.SHA256)))
		}
		if msg, note := checkManifest(ctx, rd, src, sum); msg != "" {
			return fail(msg)
		} else if note != "" {
			o.res.Notes = append(o.res.Notes, note)
		}
		archive = newWindowObject(counted, readWindow)
	}

	// 7. The connection: PostgreSQL restores as a test user created through
	// the admin login, unless the job tests as the superuser.
	pw.phase("check")
	runID := r.id.String()
	login := func(user string, secret []byte) func(context.Context) (backup.Credential, error) {
		return func(context.Context) (backup.Credential, error) {
			return tr.Track(backup.Credential{Username: user, Secret: bytes.Clone(secret)}), nil
		}
	}
	admin := w.Runners.EngineContext(r.runnerID, runID, login(testAdminUser, adminPW))
	ec, superuser := admin, false
	opts := Options{}
	if r.engine == "postgresql" {
		yes, no := true, false
		if r.opt.AsSuperuser {
			superuser, opts.Superuser, opts.Globals = true, &yes, &yes
		} else {
			prep, ok := restorer.(backup.TestServerPreparer)
			if !ok {
				return fail("this engine cannot create the test user")
			}
			testPW, err := w.password()
			if err != nil {
				return internal("generate a password", err)
			}
			tr.Track(backup.Credential{Secret: testPW})
			if err := prep.PrepareTestServer(ctx, admin, backup.TestServerPrep{User: testUser, Password: testPW}); err != nil {
				return fail("create the test user on the test server: " + err.Error())
			}
			ec = w.Runners.EngineContext(r.runnerID, runID, login(testUser, testPW))
			opts.Superuser, opts.Globals = &no, &no
			o.res.Notes = append(o.res.Notes, nonSuperuserNote)
		}
	}

	// 8. The fresh server, as a restore target: nothing may be in the way.
	_, fields, notes, err := inspectWith(ctx, insp, r.engine, ec, databases, w.InspectTimeout)
	if err != nil {
		return fail("the test server check failed: " + err.Error())
	}
	if len(fields) > 0 {
		return fail("the test server cannot take this restore: " + describeFields(fields))
	}
	if !superuser {
		// The check's note is about a restore request's credential: a test
		// as the test user says it with nonSuperuserNote, and the restore's
		// own note says what that left out.
		notes = slices.DeleteFunc(notes, func(n string) bool { return n == notSuperuserCheckNote })
	}
	o.res.Notes = append(o.res.Notes, notes...)
	raw, err := json.Marshal(opts)
	if err != nil {
		return internal("encode the options", err)
	}

	// 9. The restore. Its request id is the run's: it names what the
	// restore creates outside the databases, and the native RESTORE's
	// query id that a cancel kills.
	pw.phase("restore")
	rc := backup.RestoreContext{EngineContext: ec, RequestID: runID, Databases: databases, Options: raw, Superuser: superuser,
		TestServer: true, Progress: pw.report}
	var out *backup.RestoreResult
	var failed string
	if nat != nil {
		var again bool
		out, err, failed, again = w.restoreNative(ctx, r, rc, admin, restorer, nat, src, tr)
		if again {
			return requeue("the ingest endpoint has no session to spare for a native restore (ingest.maxRuns)")
		}
		o.res.Notes = append(o.res.Notes, nat.notes()...)
	} else {
		rc.Archive = archive
		out, err = restorer.Restore(ctx, rc)
	}
	mergeRestored(o.res, out, tr)
	if ctx.Err() != nil {
		// Cancelled: the maximum duration, the runner, or this server.
		return fail("the restore was stopped")
	}

	// 10. The checks.
	pw.phase("checks")
	var restoreErr string
	switch {
	case failed != "":
		restoreErr = failed
	case err != nil:
		restoreErr = "the restore failed: " + err.Error()
	}
	if restoreErr != "" && !slices.ContainsFunc(o.res.Items, func(it backup.RestoreItem) bool { return it.Name != globalsItem }) {
		// No database was restored (globals.sql at most): the failure is
		// the restore's, not the checks' (docs/restore.md, a test's
		// result).
		o.failedIn = "restore"
	}
	o.msg, o.partly = w.checkRestored(ctx, r, restorer, ec, o.res, tr.Scrub(restoreErr), tr)
	if ctx.Err() != nil && o.msg == "" {
		return fail("the checks were stopped")
	}
	o.msg, o.partly = tr.Scrub(o.msg), tr.Scrub(o.partly)
	return o
}

// startServer sends the StartServer, the password sealed to the runner's
// stream, and waits for ServerReady for up to 5 minutes. started: the
// message was built for the runner (it may hold the server); removed: the
// runner already removed it; msg why the server is not ready ("" when it
// is).
func (w *TestWorker) startServer(ctx context.Context, r *testRun, image string, password []byte, native bool) (started, removed bool, msg string) {
	limits, err := w.limits(ctx, r)
	if err != nil {
		return false, false, "read the runner's capacity: " + err.Error()
	}
	r.diskBytes, r.memoryBytes = limits.GetDiskBytes(), limits.GetMemoryBytes()
	runID, runnerID := r.id.String(), r.runnerID.String()
	err = w.Runners.Start(ctx, r.runnerID, func(pub []byte) (*pb.StartServer, error) {
		enc, ct, err := runnerwire.SealPassword(pub, runID, runnerID, password)
		if err != nil {
			return nil, err
		}
		m := &pb.StartServer{RunId: runID, Engine: r.engine, Image: image, Limits: limits,
			Credentials: &pb.SealedCredentials{Enc: enc, Ciphertext: ct}}
		if native {
			m.IngestCaPem = w.IngestCA
		}
		started = true
		return m, nil
	})
	if err != nil {
		return started, false, "start the test server: " + err.Error()
	}
	wait := dflt(w.readyTimeout, 5*time.Minute)
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	ev, err := w.Events.Wait(wctx, runID, RunnerReady, RunnerFailed, RunnerRemoved)
	switch {
	case err != nil && ctx.Err() == nil:
		return true, false, fmt.Sprintf("the test server was not ready within %s", wait)
	case err != nil:
		return true, false, "the test server did not start: " + ctx.Err().Error()
	case ev.Kind == RunnerFailed && stoppedSentence(ev.Code, r) != "":
		return true, false, stoppedSentence(ev.Code, r)
	case ev.Kind == RunnerFailed:
		return true, false, "the runner could not start the test server: " + ev.Code
	case ev.Kind == RunnerRemoved:
		return true, ev.Code == "", "the runner removed the test server before it was ready"
	}
	return true, false, ""
}

// perRunner is how many tests a runner may run at once: PerRunner, at
// least 1, and no more than the restore slots let this server run. A
// runner's disk, memory and CPUs are not divided for a test that cannot
// start.
func (w *TestWorker) perRunner() int {
	n := max(w.PerRunner, 1)
	if w.Slots != nil {
		n = min(n, w.Slots.MaxTests())
	}
	return n
}

// limits are a test server's limits (the global constraints): half the
// runner's memory, at most 8 GiB and within its admin cap; half its CPUs;
// the disk the claim booked (runnerRow.quota), less when the runner has
// less free by now, within its cap. The half
// of the memory and the CPUs is shared by the tests a runner may run at
// once (perRunner; ruling P26).
func (w *TestWorker) limits(ctx context.Context, r *testRun) (*pb.ServerLimits, error) {
	var cpus int32
	var memory, free int64
	var capMem, capDisk *int64
	if err := w.DB.QueryRow(ctx, `SELECT COALESCE(cpus, 0), COALESCE(memory_bytes, 0), COALESCE(free_disk_bytes, 0), cap_memory_bytes, cap_disk_bytes
		FROM restore_runners WHERE id = $1`, r.runnerID).Scan(&cpus, &memory, &free, &capMem, &capDisk); err != nil {
		return nil, err
	}
	per := int64(w.perRunner())
	mem := min(memory/2/per, 8<<30)
	if capMem != nil && *capMem < mem {
		mem = *capMem
	}
	// The need the test was placed for: a quota with room for expected was
	// booked for that (pickRunner), a smaller one for least.
	need := diskNeed(r.least)
	if e := diskNeed(r.expected); r.disk >= e {
		need = max(need, e)
	}
	disk := max(r.disk, need)
	if free > 0 {
		// The need may use the reserve, but for what the runner keeps:
		// placement let it. When not even the smallest server has room any
		// more, the runner says so (no_space).
		most, usable := free-testDiskReserve(free), max(usableDisk(free), minTestDisk)
		if capDisk != nil {
			most, usable = min(most, *capDisk), min(usable, *capDisk)
		}
		disk = min(disk, max(most, min(need, usable)))
	}
	return &pb.ServerLimits{MemoryBytes: mem, NanoCpus: int64(cpus) * 500_000_000 / per, DiskBytes: disk}, nil
}

// testSidecar is what a test reads of the copy's sidecar manifest.
// details.databases is PostgreSQL's list of names; other engines write
// something else under that key (ClickHouse: how many), which is not
// read.
type testSidecar struct {
	ServerVersion string `json:"server_version"`
	Details       struct {
		Databases   json.RawMessage `json:"databases"`
		PgDumpMajor int             `json:"pg_dump_major"`
	} `json:"details"`
	Databases []string `json:"-"`
}

// readTestSidecar reads the copy's sidecar manifest: the server version
// the backup was taken from (the image's version line) and, for
// PostgreSQL, its databases.
func readTestSidecar(ctx context.Context, rd blob.Reader, src *backup.RestoreSource) (*testSidecar, error) {
	o, err := rd.Open(ctx, backup.ManifestPath(src.BlobPath, src.CopyRunID))
	if err != nil {
		return nil, err
	}
	defer o.Close()
	limit := max(int64(maxSidecarManifest), int64(backup.MaxNativeSidecarBytes))
	if o.Size() > limit {
		return nil, errors.New("the manifest is too large")
	}
	b, err := io.ReadAll(io.NewSectionReader(o, 0, o.Size()))
	if err != nil {
		return nil, err
	}
	var s testSidecar
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, errors.New("the manifest is not valid JSON")
	}
	if s.ServerVersion == "" {
		return nil, errors.New("the manifest records no server version")
	}
	var dbs []string
	if raw := bytes.TrimSpace(s.Details.Databases); len(raw) > 0 && raw[0] == '[' {
		if err := json.Unmarshal(raw, &dbs); err != nil {
			return nil, errors.New("the manifest's databases are not a list of names")
		}
	}
	s.Databases = nonNil(dbs)
	return &s, nil
}

// ---------------------------------------------------------------- native

// testNative is a native copy checked for a test: what the restore needs
// of the check, which outlives its slot.
type testNative struct {
	databases []string
	source    *backup.NativeRestoreSource
	run       backup.NativeRestoreRun
	prefixes  []string
	excluded  []backup.NativeDecision
}

// notes lists what the native restore left out (the allowlist): it does
// not fail the test.
func (n *testNative) notes() []string {
	if len(n.excluded) == 0 {
		return nil
	}
	const most = 50
	parts := make([]string, 0, min(len(n.excluded), most))
	for i, d := range n.excluded {
		if i == most {
			break
		}
		parts = append(parts, fmt.Sprintf("%s.%s (%s): %s", d.Database, d.Name, d.Kind, d.Reason))
	}
	note := fmt.Sprintf("Left out by the native restore (%d): %s", len(n.excluded), strings.Join(parts, "; "))
	if len(n.excluded) > most {
		note += fmt.Sprintf("; and %d more", len(n.excluded)-most)
	}
	return []string{note}
}

// checkNative checks the native copy's chain for the test, on the native
// check slot without waiting for it (ran is false when another check holds
// it). msg is why the test cannot restore it.
func (w *TestWorker) checkNative(ctx context.Context, r *testRun, rd blob.Reader, src *backup.RestoreSource) (*testNative, bool, string, error) {
	eng, _ := backup.EngineFor(r.engine)
	checker, ok := eng.(backup.NativeRestoreEngine)
	if !ok {
		return nil, true, errNativeEngine, nil
	}
	out := &testNative{}
	refused := ""
	// A restore test rebuilds the system from its backup, as a disaster
	// recovery does: as in the backup, onto a test server with its own
	// Keeper (docs/design/clickhouse-replicated-databases.md).
	cfg := *w.Native
	cfg.Form = backup.NativeAsInBackup
	ran, err := backup.TryWithNativeRestore(ctx, w.DB, rd, checker, cfg, src, r.opt.Databases, w.Log, func(n *backup.NativeRestore) error {
		if n.Source() == nil {
			return nil
		}
		if msg := refusedDatabases(n.RefusedDatabases); msg != "" {
			refused = msg
			return nil
		}
		s, err := n.RestoreSource()
		if err != nil {
			return err
		}
		out.source = s
		out.databases = append([]string{}, r.opt.Databases...)
		if len(out.databases) == 0 {
			out.databases = append([]string{}, n.Databases...)
		}
		out.run.Decisions, out.run.DDL, out.run.Rows, out.run.Definitions, out.run.Layout = n.Objects, n.DDL, n.Rows, n.Definitions, n.Layout
		for _, d := range n.Objects {
			if !d.Allowed {
				out.excluded = append(out.excluded, d)
			}
		}
		for _, id := range n.Runs {
			out.prefixes = append(out.prefixes, id.String()+"/")
		}
		return nil
	})
	switch {
	case !ran:
		return nil, false, "", nil
	case ctx.Err() != nil:
		return nil, true, "the test was stopped while the backup was checked", nil
	case errors.Is(err, backup.ErrNativeChain), errors.Is(err, backup.ErrNativeCheckLimit):
		return nil, true, "the backup cannot be restored: " + err.Error(), nil
	case errors.Is(err, backup.ErrNativeNotVerified):
		w.Log.Warn("restore test: the native backup does not verify", "restore_test_run_id", r.id, "copy_run_id", src.CopyRunID,
			"err", err.Error())
		return nil, true, "the backup cannot be restored: " + backup.ErrNativeNotVerified.Error(), nil
	case err != nil:
		return nil, true, "", err
	case refused != "":
		return nil, true, "the backup cannot be restored on the test server: " + refused, nil
	case out.source == nil:
		return nil, true, "the backup cannot be restored: " + backup.ErrNativeNotVerified.Error(), nil
	}
	if len(out.databases) == 0 {
		return nil, true, "the backup lists no databases", nil
	}
	return out, true, "", nil
}

// restoreNative restores a checked native copy: a read-only ingest
// session over its chain (only while two sessions are free; again: the
// test goes back to the queue), merges stopped on the admin connection,
// then the engine's RESTORE. failed replaces the engine's error.
func (w *TestWorker) restoreNative(ctx context.Context, r *testRun, rc backup.RestoreContext, admin backup.EngineContext,
	restorer backup.Restorer, n *testNative, src *backup.RestoreSource, tr *backup.SecretScrubber) (
	out *backup.RestoreResult, err error, failed string, again bool) {
	runner, ok := restorer.(backup.NativeRestorer)
	prep, ok2 := restorer.(backup.TestServerPreparer)
	if !ok || !ok2 {
		return nil, nil, errNativeEngine, false
	}
	cfg := w.Native
	if cfg.Registry == nil {
		return nil, nil, errNativeIngestOff, false
	}
	if w.freeSessions() < 2 {
		return nil, nil, "", true
	}
	ttl := cfg.MaxRunDuration
	if ttl <= 0 {
		ttl = nativeRestoreTTL
	}
	sess, cred, err := cfg.Registry.Open(ctx, ingest.OpenOptions{RunID: r.id, Kind: ingest.KindRestore,
		Scope: ingest.Scope{Read: n.prefixes}, TTL: ttl, Source: n.source, FirstRequest: backup.FirstRequestOr(cfg.FirstRequest)})
	if errors.Is(err, ingest.ErrTooManyRuns) {
		return nil, nil, "", true
	}
	if err != nil {
		return nil, nil, "the ingest session could not be opened: " + err.Error(), false
	}
	defer sess.Revoke(nativeRestoreEnded)
	tr.Track(backup.Credential{Secret: []byte(cred.Secret)})
	run := n.run
	run.URL, run.RunID = backup.NativeRunURL(cfg.URL, src.CopyRunID.String()), src.CopyRunID.String()
	run.AccessKey, run.Secret, run.Stop, run.Sent = cred.AccessKey, cred.Secret, sess.Stopped(), sess.Sent
	// Two phases (ruling P16): the structure, then merges stopped on the
	// admin connection, then the data, so the rows are counted unmerged.
	run.BeforeData = func(ctx context.Context) error {
		if err := prep.PrepareTestServer(ctx, admin, backup.TestServerPrep{StopMerges: true}); err != nil {
			return errors.New("stop merges on the test server: " + tr.Scrub(err.Error()))
		}
		return nil
	}
	w.Log.Info("restore test: native restore starting", "restore_test_run_id", r.id, "copy_run_id", src.CopyRunID, "runs", len(n.prefixes),
		"access_key", cred.AccessKey)
	out, err = runner.RestoreNativeBackup(ctx, rc, run)
	stopped := sess.StopReason()
	sess.Revoke(nativeRestoreEnded)
	if key := n.source.Failed(); key != "" {
		failed = fmt.Sprintf("the restore failed: the backup's object %s does not match its signed manifest; its read was aborted", key)
	} else if err != nil && stopped == ingest.ReasonNoRequest {
		failed = "the restore failed: " + backup.NoRequestError(cfg.URL, backup.FirstRequestOr(cfg.FirstRequest)) + ": " + err.Error()
	}
	return out, err, failed, false
}

// ---------------------------------------------------------------- maintenance

// RunMaintenance fails the tests that did not start within StartWindow
// and the ones left starting or running by a stopped server, and asks the
// runners connected here again for their pending cleanups, every minute
// until ctx is done.
func (w *TestWorker) RunMaintenance(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if err := w.ExpireNotStarted(ctx); err != nil && ctx.Err() == nil {
			w.Log.Error("expire queued restore tests", "err", err.Error())
		}
		if err := w.ReapStale(ctx); err != nil && ctx.Err() == nil {
			w.Log.Error("reap stale restore tests", "err", err.Error())
		}
		if err := w.RetryCleanups(ctx); err != nil && ctx.Err() == nil {
			w.Log.Error("retry restore test cleanups", "err", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// RetryCleanups asks again for the removal of every finished test whose
// cleanup is pending on a runner connected to this replica: a StopServer,
// which the runner answers with ServerRemoved even for a run it does not
// know (the Removed hook then records the cleanup done). That clears a
// cleanup no server reached, too: a test reaped before its StartServer
// went out, or a StartServer that was lost. Each run is asked at most once
// per CleanupRetry (default 3 min).
func (w *TestWorker) RetryCleanups(ctx context.Context) error {
	rows, err := w.DB.Query(ctx, `SELECT id, runner_id FROM restore_test_runs WHERE cleanup_state = 'pending' AND runner_id IS NOT NULL
		AND status NOT IN ('queued', 'starting', 'running') ORDER BY finished_at NULLS FIRST LIMIT 200`)
	if err != nil {
		return err
	}
	type pending struct{ id, runner uuid.UUID }
	ps, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (pending, error) {
		var p pending
		err := row.Scan(&p.id, &p.runner)
		return p, err
	})
	if err != nil {
		return err
	}
	every := dflt(w.CleanupRetry, 3*time.Minute)
	now := w.now()
	seen := map[uuid.UUID]bool{}
	for _, p := range ps {
		seen[p.id] = true
		if !w.Runners.Connected(p.runner) {
			continue
		}
		w.mu.Lock()
		if w.retried == nil {
			w.retried = map[uuid.UUID]time.Time{}
		}
		last, ok := w.retried[p.id]
		due := !ok || now.Sub(last) >= every
		if due {
			w.retried[p.id] = now
		}
		w.mu.Unlock()
		if !due {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := w.Runners.Stop(sctx, p.runner, p.id.String())
		cancel()
		if err != nil {
			w.Log.Warn("retry a restore test cleanup", "restore_test_run_id", p.id, "runner_id", p.runner, "err", err.Error())
			continue
		}
		w.Log.Info("asked the runner again to remove a restore test server", "restore_test_run_id", p.id, "runner_id", p.runner)
	}
	// Forget the runs no longer pending.
	w.mu.Lock()
	for id := range w.retried {
		if !seen[id] {
			delete(w.retried, id)
		}
	}
	w.mu.Unlock()
	return nil
}

// startWindow is StartWindow, or its default.
func (w *TestWorker) startWindow() time.Duration { return dflt(w.StartWindow, 2*time.Hour) }

// ExpireNotStarted fails the tests queued for longer than StartWindow:
// "did not start: <reason>", the reason this replica's last claim found
// (kept in memory), or else worked out again now (the runners connected
// here, the ingest sessions, the restore slots). It sends
// restore_test.failed.
func (w *TestWorker) ExpireNotStarted(ctx context.Context) error {
	window := w.startWindow()
	n := 0
	err := store.Tx(ctx, w.DB, func(tx pgx.Tx) error {
		n = 0
		rows, err := tx.Query(ctx, `SELECT x.id, x.estimate_bytes, COALESCE(x.least_bytes, x.estimate_bytes), COALESCE(b.objects IS NOT NULL, false)
			FROM restore_test_runs x LEFT JOIN backup_runs b ON b.id = x.backup_run_id
			WHERE x.status = 'queued' AND x.created_at < now() - make_interval(secs => $1::double precision)
			ORDER BY x.created_at LIMIT 100 FOR UPDATE OF x SKIP LOCKED`, window.Seconds())
		if err != nil {
			return err
		}
		type expired struct {
			id              uuid.UUID
			expected, least int64
			native          bool
		}
		ex, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (expired, error) {
			var e expired
			err := row.Scan(&e.id, &e.expected, &e.least, &e.native)
			return e, err
		})
		if err != nil {
			return err
		}
		for _, e := range ex {
			reason, err := w.notStartedReason(ctx, tx, e.id, diskWant{expected: diskNeed(e.expected), least: diskNeed(e.least), settle: true}, e.native, window)
			if err != nil {
				return err
			}
			msg := "did not start: " + reason
			tag, err := tx.Exec(ctx, `UPDATE restore_test_runs SET status = 'failed', error = $2, finished_at = now() WHERE id = $1 AND status = 'queued'`,
				e.id, msg)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
			if err := emitTestResult(ctx, tx, e.id, "failed", msg, "", w.now()); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err == nil {
		for i := 0; i < n; i++ {
			CountTestRun("failed")
		}
	}
	if n > 0 {
		w.Log.Warn("queued restore tests did not start in time", "count", n, "start_window", window.String())
	}
	return err
}

// notStartedReason is why a queued test did not start.
func (w *TestWorker) notStartedReason(ctx context.Context, tx pgx.Tx, id uuid.UUID, want diskWant, native bool, window time.Duration) (string, error) {
	w.mu.Lock()
	reason := w.waiting[id]
	delete(w.waiting, id)
	delete(w.backoff, id)
	w.mu.Unlock()
	if reason != "" {
		return reason, nil
	}
	if msg := w.nativeHeadroom(native); msg != "" {
		return msg, nil
	}
	_, err := pickRunner(ctx, tx, w.Runners, want, w.perRunner(), w.placedOrder)
	switch {
	case errors.Is(err, ErrNoRunner):
		// This replica never tried the test: its runners may be connected to
		// another one, which kept the test queued for its own reason.
		if elsewhere, err2 := w.runnersElsewhere(ctx, tx); err2 != nil {
			return "", err2
		} else if elsewhere > 0 {
			return fmt.Sprintf("%v (no runner that can run tests is connected to the Olympos server that expired it; %d connected to "+
				"other Olympos servers did not start it: busy, a cleanup pending, or no room for it)", ErrNoRunner, elsewhere), nil
		}
		return err.Error(), nil
	case err != nil:
		return "", err
	case w.Slots != nil && w.Slots.Free() < 2:
		return "the restore slots were taken by restore requests and other tests", nil
	}
	return "no server started it within " + window.String(), nil
}

// runnersElsewhere counts the runners that can run tests, are online, and
// whose stream is not on this replica (0 when one is on this replica: its
// reason is this replica's own).
func (w *TestWorker) runnersElsewhere(ctx context.Context, q pgx.Tx) (int, error) {
	rows, err := q.Query(ctx, `SELECT id FROM restore_runners WHERE status = 'online' AND quota_ok AND docker_userns`)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		if w.Runners.Connected(id) {
			return 0, nil
		}
		n++
	}
	return n, nil
}

// ReapStale fails the tests left starting or running without a heartbeat
// for StaleAfter (the server running them stopped, or lost its database):
// interrupted, with the cleanup pending until the runner confirms the
// removal (its next reconcile removes the server). The tests this replica
// executes are never reaped here.
func (w *TestWorker) ReapStale(ctx context.Context) error {
	n := 0
	err := store.Tx(ctx, w.DB, func(tx pgx.Tx) error {
		n = 0
		rows, err := tx.Query(ctx, `SELECT id FROM restore_test_runs
			WHERE status IN ('starting', 'running') AND COALESCE(heartbeat_at, started_at, updated_at) < now() - make_interval(secs => $1::double precision)
			AND id <> ALL($2::uuid[]) FOR UPDATE SKIP LOCKED`, w.staleAfter().Seconds(), w.inFlight())
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		for _, id := range ids {
			res := &backup.RestoreResult{Items: []backup.RestoreItem{}, Notes: []string{}, Created: []string{}}
			ok, err := finishTestTx(ctx, tx, id, "failed", res, testReapedMessage, "", true, w.now())
			if err != nil {
				return err
			}
			if ok {
				n++
			}
		}
		return nil
	})
	if err == nil {
		for i := 0; i < n; i++ {
			CountTestRun("failed")
		}
	}
	if n > 0 {
		w.Log.Warn("stale restore tests failed", "count", n)
	}
	return err
}
