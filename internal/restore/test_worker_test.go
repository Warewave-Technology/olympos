package restore

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/ingest"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/synthetic/spec"
)

// ---------------------------------------------------------------- fakes

// memBlobs serves blobs from memory for every destination.
type memBlobs struct {
	mu    sync.Mutex
	blobs map[string][]byte
}

func (m *memBlobs) ReaderFor(context.Context, uuid.UUID) (blob.Reader, error) { return m, nil }

func (m *memBlobs) put(path string, b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blobs == nil {
		m.blobs = map[string][]byte{}
	}
	m.blobs[path] = b
}

func (m *memBlobs) Open(_ context.Context, path string) (blob.Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[path]
	if !ok {
		return nil, fmt.Errorf("blob %s not found", path)
	}
	return memObject{bytes.NewReader(b)}, nil
}

type memObject struct{ *bytes.Reader }

func (memObject) Close() error { return nil }

// startCall is a StartServer the fake runner got, with the password it
// opened.
type startCall struct {
	runner   uuid.UUID
	msg      *pb.StartServer
	password string
}

// scriptRunners is Runners whose runner answers as scripted, through the
// real test hooks (so ownership is checked as on a gateway).
type scriptRunners struct {
	t     *testing.T
	hooks *gateway.RunnerHooks

	mu        sync.Mutex
	connected map[uuid.UUID]bool
	// onStart: "ready" (default), "failed:<code>" or "silent"; onStop:
	// "removed" (default), "error:<code>" or "silent".
	onStart, onStop string
	starts          []startCall
	stops           []string
}

func newScriptRunners(t *testing.T, hooks *gateway.RunnerHooks, connected ...uuid.UUID) *scriptRunners {
	r := &scriptRunners{t: t, hooks: hooks, connected: map[uuid.UUID]bool{}}
	for _, id := range connected {
		r.connected[id] = true
	}
	return r
}

func (r *scriptRunners) setConnected(id uuid.UUID, on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.connected[id] = on
}

func (r *scriptRunners) Connected(id uuid.UUID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.connected[id]
}

func (r *scriptRunners) Start(ctx context.Context, runnerID uuid.UUID, build func([]byte) (*pb.StartServer, error)) error {
	if !r.Connected(runnerID) {
		return gateway.ErrRunnerOffline
	}
	priv, err := spec.GenerateKey()
	if err != nil {
		return err
	}
	m, err := build(priv.PublicKey().Bytes())
	if err != nil {
		return err
	}
	pw := r.open(priv, m, runnerID)
	r.mu.Lock()
	r.starts = append(r.starts, startCall{runner: runnerID, msg: m, password: pw})
	how := r.onStart
	r.mu.Unlock()
	go func() {
		switch {
		case how == "silent":
		case strings.HasPrefix(how, "failed:"):
			r.hooks.Failed(context.Background(), runnerID, &pb.ServerFailed{RunId: m.RunId, Code: strings.TrimPrefix(how, "failed:")})
		default:
			r.hooks.Ready(context.Background(), runnerID, &pb.ServerReady{RunId: m.RunId})
		}
	}()
	return nil
}

func (r *scriptRunners) open(priv hpke.PrivateKey, m *pb.StartServer, runnerID uuid.UUID) string {
	if m.GetCredentials() == nil {
		r.t.Errorf("StartServer without credentials")
		return ""
	}
	pw, err := runnerwire.OpenPassword(priv, m.GetRunId(), runnerID.String(), m.GetCredentials().GetEnc(), m.GetCredentials().GetCiphertext())
	if err != nil {
		r.t.Errorf("open the sealed password: %v", err)
	}
	return string(pw)
}

func (r *scriptRunners) Stop(ctx context.Context, runnerID uuid.UUID, runID string) error {
	if !r.Connected(runnerID) {
		return gateway.ErrRunnerOffline
	}
	r.mu.Lock()
	r.stops = append(r.stops, runID)
	how := r.onStop
	r.mu.Unlock()
	go func() {
		switch {
		case how == "silent":
		case strings.HasPrefix(how, "error:"):
			r.hooks.Removed(context.Background(), runnerID, &pb.ServerRemoved{RunId: runID, ErrorCode: strings.TrimPrefix(how, "error:")})
		default:
			r.hooks.Removed(context.Background(), runnerID, &pb.ServerRemoved{RunId: runID})
		}
	}()
	return nil
}

func (r *scriptRunners) EngineContext(runnerID uuid.UUID, runID string, cred func(context.Context) (backup.Credential, error)) backup.EngineContext {
	return backup.EngineContext{Target: backup.TargetInfo{ID: runID}, Credential: cred}
}

func (r *scriptRunners) startCalls() []startCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]startCall{}, r.starts...)
}

func (r *scriptRunners) stopCalls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.stops...)
}

// credSeen is a credential an engine call resolved.
type credSeen struct{ user, secret string }

func resolve(ctx context.Context, ec backup.EngineContext) credSeen {
	c, err := ec.Credential(ctx)
	if err != nil {
		return credSeen{}
	}
	return credSeen{user: c.Username, secret: string(c.Secret)}
}

// fakeTestEngine is the engine of a test: inspector, restorer, checker and
// preparer, recording what it got.
type fakeTestEngine struct {
	mu sync.Mutex
	// prepared are the preparations, with the credential they ran with.
	prepared []backup.TestServerPrep
	prepCred []credSeen
	// restores are the restore calls: their RestoreContext and credential.
	restores    []backup.RestoreContext
	restoreCred []credSeen
	checks      [][]string
	deadlines   []time.Time

	// itemError makes each database's item fail with it; restoreErr makes
	// Restore fail with it.
	itemError, restoreErr string
	// leak is put into every message the engine returns (a password a
	// buggy engine quotes).
	leak string
	// block holds Restore until it is closed or ctx ends; started is
	// closed when Restore is reached.
	block, started chan struct{}
	// during runs inside Restore.
	during func()
	// tocTooMany is the TOC entries past what the restore keeps; leftOut
	// makes every table of the check left out.
	tocTooMany       int
	leftOut          bool
	nativeBeforeData bool
	// check is what the check finds besides public.orders, read: ""
	// nothing more; "missing" orders is not there (nothing read);
	// "timeup" public.customers not read, the time ran out; "ambiguous"
	// public.customers not read, its name ambiguous.
	check string
	// stopFirst makes only the first database fail with itemError; the
	// others are skipped, as pg_restore's first failure ends a restore.
	stopFirst bool
	// prepErr makes PrepareTestServer fail with it; earlyErr makes Restore
	// fail with it before any database; globalsErr makes it fail with it
	// on globals.sql, before any database, as the PostgreSQL restorer
	// does. phase is reported when Restore starts ("globals").
	prepErr, earlyErr, globalsErr, phase string
}

func (e *fakeTestEngine) InspectRestoreTarget(ctx context.Context, ec backup.EngineContext, databases []string) (*TargetReport, error) {
	c := resolve(ctx, ec)
	return &TargetReport{Existing: map[string]bool{"postgres": false}, Superuser: c.user == testAdminUser, ServerVersion: "16.4"}, nil
}

func (e *fakeTestEngine) PrepareTestServer(ctx context.Context, ec backup.EngineContext, p backup.TestServerPrep) error {
	c := resolve(ctx, ec)
	e.mu.Lock()
	defer e.mu.Unlock()
	p.Password = bytes.Clone(p.Password)
	e.prepared = append(e.prepared, p)
	e.prepCred = append(e.prepCred, c)
	if e.prepErr != "" {
		return errors.New(e.prepErr)
	}
	return nil
}

func (e *fakeTestEngine) Restore(ctx context.Context, rc backup.RestoreContext) (*backup.RestoreResult, error) {
	c := resolve(ctx, rc.EngineContext)
	e.mu.Lock()
	e.restores = append(e.restores, rc)
	e.restoreCred = append(e.restoreCred, c)
	block, started, during := e.block, e.started, e.during
	itemErr, restoreErr, leak, earlyErr := e.itemError, e.restoreErr, e.leak, e.earlyErr
	globalsErr, phase := e.globalsErr, e.phase
	e.mu.Unlock()
	if phase != "" {
		rc.Progress(backup.Progress{Phase: phase})
	}
	if earlyErr != "" {
		return &backup.RestoreResult{Items: []backup.RestoreItem{}, Notes: []string{}, Created: []string{}}, errors.New(earlyErr)
	}
	if globalsErr != "" {
		return &backup.RestoreResult{Items: []backup.RestoreItem{{Name: "globals.sql", Status: "failed", Error: globalsErr}}, Notes: []string{},
			Created: []string{}}, errors.New("globals.sql: " + globalsErr)
	}
	if started != nil {
		close(started)
	}
	if during != nil {
		during()
	}
	if _, err := io.Copy(io.Discard, io.NewSectionReader(rc.Archive, 0, rc.Archive.Size())); err != nil {
		return nil, err
	}
	res := &backup.RestoreResult{Items: []backup.RestoreItem{}, Notes: []string{}, Created: []string{}, TOC: map[string]backup.RestoreTOC{}}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return res, ctx.Err()
		}
	}
	e.mu.Lock()
	stopFirst := e.stopFirst
	e.mu.Unlock()
	for i, db := range rc.Databases {
		res.TOC[db] = backup.RestoreTOC{Entries: []string{"TABLE public orders olympos_test"}, TooMany: e.tocTooMany}
		if stopFirst && i > 0 {
			res.Items = append(res.Items, backup.RestoreItem{Name: db, Status: "skipped", Error: "not restored: the restore stopped after " +
				rc.Databases[0] + " failed"})
			continue
		}
		res.Created = append(res.Created, db)
		rc.Progress(backup.Progress{Phase: "restore", Database: db, Created: append([]string{}, res.Created...)})
		it := backup.RestoreItem{Name: db, Status: "succeeded", Tables: 1}
		if itemErr != "" {
			it.Status, it.Error = "failed", itemErr+leak
		}
		if leak != "" {
			it.Skipped = append(it.Skipped, "skipped "+leak)
			res.Notes = append(res.Notes, "note "+leak)
		}
		res.Items = append(res.Items, it)
	}
	if restoreErr != "" {
		return res, errors.New(restoreErr + leak)
	}
	return res, nil
}

func (e *fakeTestEngine) CheckRestored(ctx context.Context, ec backup.EngineContext, databases []string, toc map[string]backup.RestoreTOC,
	deadline time.Time) ([]backup.RestoreItem, error) {
	e.mu.Lock()
	e.checks = append(e.checks, append([]string{}, databases...))
	e.deadlines = append(e.deadlines, deadline)
	leak, leftOut, check := e.leak, e.leftOut, e.check
	e.mu.Unlock()
	var items []backup.RestoreItem
	for _, db := range databases {
		rows := int64(3)
		it := backup.RestoreItem{Name: db, Status: "succeeded", Tables: 1, Rows: rows,
			TableResults: []backup.TableResult{{Name: "public.orders", Kind: backup.TableKindTable, RowsRestored: &rows,
				Status: backup.TableRead, Reason: strings.TrimSpace("counted " + leak)}},
			Checked: &backup.CheckCounts{ToRead: 1, Read: 1}}
		if leftOut {
			it.TableResults[0].Status = backup.TableLeftOut
		}
		switch check {
		case "missing":
			it.Status, it.Error, it.Rows = "failed", "1 of 1 tables unreadable", 0
			it.TableResults[0] = backup.TableResult{Name: "public.orders", Kind: backup.TableKindTable, Status: backup.TableUnreadable,
				Reason: "not on the test server"}
			it.Checked.Read = 0
		case "timeup", "ambiguous":
			reason := "not read: the test ran out of time"
			if check == "ambiguous" {
				reason = "ambiguous name in the table of contents: not read"
				it.Checked.Ambiguous = 1
			} else {
				it.Checked.TimeUp = 1
			}
			it.Tables, it.Checked.ToRead = 2, 2
			it.TableResults = append(it.TableResults, backup.TableResult{Name: "public.customers", Kind: backup.TableKindTable,
				Status: backup.TableNotRead, Reason: reason})
		}
		items = append(items, it)
	}
	return items, nil
}

func (e *fakeTestEngine) restoreCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.restores)
}

// ---------------------------------------------------------------- fixture

const (
	canaryAdmin = "CANARY-ADMIN-6f1d2c9a8b7e4f3021ab9c8d7e6f5a4b"
	canaryTest  = "CANARY-TEST-0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d"
)

// workerEnv is a fixture with a runner, a backup of the job, and a worker
// that runs the fake engine on a scripted runner.
type workerEnv struct {
	*testFixture
	blobs   *memBlobs
	hooks   *gateway.RunnerHooks
	events  *RunEvents
	runners *scriptRunners
	engine  *fakeTestEngine
	runner  uuid.UUID
	logs    *syncBuffer
	w       *TestWorker
	// sidecar, when set, changes the sidecar manifest backupWith writes.
	sidecar func(m map[string]any)
}

// syncBuffer is a log sink safe for concurrent writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newWorkerEnv(t *testing.T) *workerEnv {
	f := newTestFixture(t)
	e := &workerEnv{testFixture: f, blobs: &memBlobs{}, engine: &fakeTestEngine{}, logs: &syncBuffer{}}
	log := slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.hooks, e.events = f.hooks(log)
	e.runner = f.testRunner("runner-a", 100*gib)
	e.runners = newScriptRunners(t, e.hooks, e.runner)
	e.w = e.newWorker(log)
	return e
}

func (e *workerEnv) newWorker(log *slog.Logger) *TestWorker {
	var n atomic.Int32
	return &TestWorker{DB: e.db, Log: log, Blobs: e.blobs, Runners: e.runners, Events: e.events, Slots: NewSlots(2), PerRunner: 1,
		StartWindow: 2 * time.Hour, Poll: 10 * time.Millisecond, Heartbeat: 20 * time.Millisecond, StaleAfter: time.Minute,
		ProgressEvery: time.Millisecond, readyTimeout: 3 * time.Second, removeTimeout: 3 * time.Second, settleTimeout: 3 * time.Second,
		restorerFor:  func(string) (backup.Restorer, bool) { return e.engine, true },
		inspectorFor: func(string) (TargetInspector, bool) { return e.engine, true },
		newPassword: func() ([]byte, error) {
			if n.Add(1)%2 == 1 {
				return []byte(canaryAdmin), nil
			}
			return []byte(canaryTest), nil
		}}
}

// backupOf adds a succeeded run of the job whose copy on destination a is
// content, with a sidecar manifest of version 16.4 listing databases; sum
// overrides the recorded SHA-256.
func (e *workerEnv) backupOf(content []byte, sum string, databases ...string) uuid.UUID {
	e.t.Helper()
	return e.backupWith(content, sum, int64(len(content)), nil, databases...)
}

// backupWith is backupOf with the size the copy row records, and objects
// set for a native run.
func (e *workerEnv) backupWith(content []byte, sum string, size int64, objects *int, databases ...string) uuid.UUID {
	e.t.Helper()
	d := sha256.Sum256(content)
	real := hex.EncodeToString(d[:])
	if sum == "" {
		sum = real
	}
	id := uuid.New()
	path := "p/" + id.String() + ".zip"
	e.exec(`INSERT INTO backup_runs (id, job_id, trigger, status, started_at, finished_at, blob_path, sha256, bytes, destination_ids, objects)
		VALUES ($1, $2, 'schedule', 'succeeded', now() - interval '1 hour', now() - interval '50 minutes', $3, $4, $5, $6, $7)`,
		id, e.job, path, sum, size, []uuid.UUID{e.a}, objects)
	e.exec(`INSERT INTO backup_run_copies (run_id, destination_id, status, blob_path, bytes, sha256, tier) VALUES ($1, $2, 'succeeded', $3, $4, $5, 'daily')`,
		id, e.a, path, size, sum)
	e.blobs.put(path, content)
	m := map[string]any{"server_version": "16.4", "blob": map[string]any{"sha256": real},
		"details": map[string]any{"databases": databases, "pg_dump_major": 16}}
	if e.sidecar != nil {
		e.sidecar(m)
	}
	side, _ := json.Marshal(m)
	e.blobs.put(backup.ManifestPath(path, id), side)
	return id
}

// queue queues a manual test of the job.
func (e *workerEnv) queue() uuid.UUID {
	e.t.Helper()
	id, err := QueueTestRun(context.Background(), e.db, e.job, TestTriggerManual, nil, nil)
	if err != nil {
		e.t.Fatalf("queue: %v", err)
	}
	return id
}

// claimAndRun claims the queued test and executes it to its end.
func (e *workerEnv) claimAndRun(want uuid.UUID) {
	e.t.Helper()
	ctx := context.Background()
	id, err := e.w.ClaimTest(ctx)
	if err != nil || id != want {
		e.t.Fatalf("claim: %v %v, want %v", id, err, want)
	}
	e.w.Execute(ctx, id)
}

func (e *workerEnv) status(id uuid.UUID) (status, cleanup, msg string, partly bool) {
	e.t.Helper()
	if err := e.db.QueryRow(context.Background(), `SELECT status, cleanup_state, error, partly_tested FROM restore_test_runs WHERE id = $1`, id).
		Scan(&status, &cleanup, &msg, &partly); err != nil {
		e.t.Fatal(err)
	}
	return
}

func (e *workerEnv) outboxCount(eventType, key string) int {
	e.t.Helper()
	var n int
	e.scan(&n, `SELECT count(*) FROM outbox WHERE event_type = $1 AND ($2 = '' OR idempotency_key = $2)`, eventType, key)
	return n
}

func (e *workerEnv) setOption(o map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(o)
	e.exec(`UPDATE backup_jobs SET restore_test = $2 WHERE id = $1`, e.job, b)
}

func defaultOption() map[string]any {
	return map[string]any{"cron": "0 4 * * 0", "timezone": "UTC", "databases": []string{}, "max_duration_seconds": 21600}
}

// ---------------------------------------------------------------- tests

func TestTestWorkerHappyPath(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	e.backupOf([]byte("pg-dump-bytes"), "", "postgres", "shop")
	var own16 string
	for _, im := range restorerunner.OlymposImages() {
		if im.Engine == "postgresql" && im.Line == "16" {
			own16 = im.Image
		}
	}
	var seen []string
	e.engine.during = func() {
		seen = append(seen, e.str(`SELECT status FROM restore_test_runs ORDER BY created_at DESC LIMIT 1`))
	}

	for _, notifySuccess := range []bool{false, true} {
		e.exec(`UPDATE backup_jobs SET notify_on_success = $2 WHERE id = $1`, e.job, notifySuccess)
		run := e.queue()
		if st, _, _, _ := e.status(run); st != "queued" {
			t.Fatalf("queued: %s", st)
		}
		id, err := e.w.ClaimTest(ctx)
		if err != nil || id != run {
			t.Fatalf("claim: %v %v", id, err)
		}
		if st := e.str(`SELECT status || '|' || runner_name || '|' || (runner_id = $2)::text FROM restore_test_runs WHERE id = $1`, run, e.runner); st != "starting|runner-a|true" {
			t.Fatalf("claimed: %s", st)
		}
		e.w.Execute(ctx, id)
		st, cleanup, msg, partly := e.status(run)
		if st != "succeeded" || cleanup != "done" || msg != "" || partly {
			t.Fatalf("finished: %s %s %q partly=%v\nlogs:\n%s", st, cleanup, msg, partly, e.logs)
		}
		if seen[len(seen)-1] != "running" {
			t.Fatalf("status during the restore: %v", seen)
		}
		var res backup.RestoreResult
		var raw []byte
		e.scan(&raw, `SELECT result FROM restore_test_runs WHERE id = $1`, run)
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		if len(res.Items) != 2 || len(res.Items[0].TableResults) != 1 || res.Items[0].TableResults[0].Status != backup.TableRead || res.Items[0].Rows != 3 {
			t.Fatalf("result: %s", raw)
		}
		if got := e.str(`SELECT image || '|' || server_version FROM restore_test_runs WHERE id = $1`, run); got != own16+"|16.4" {
			t.Fatalf("image: %s", got)
		}
		want := 0
		if notifySuccess {
			want = 1
		}
		if n := e.outboxCount(notify.RestoreTestSucceeded, notify.RestoreTestSucceeded+":"+run.String()); n != want {
			t.Fatalf("notify_on_success %v: %d restore_test.succeeded", notifySuccess, n)
		}
	}
	// The StartServer: the image, the limits of the global constraints, a
	// sealed password, no ingest CA.
	starts := e.runners.startCalls()
	if len(starts) != 2 {
		t.Fatalf("starts: %d", len(starts))
	}
	m := starts[0].msg
	var booked int64
	e.scan(&booked, `SELECT disk_bytes FROM restore_test_runs ORDER BY created_at LIMIT 1`)
	if m.GetEngine() != "postgresql" || m.GetImage() != own16 || m.GetLimits().GetMemoryBytes() != 4*gib ||
		m.GetLimits().GetNanoCpus() != 2_000_000_000 || m.GetLimits().GetDiskBytes() != 90*gib || booked != 90*gib || len(m.GetIngestCaPem()) != 0 {
		t.Fatalf("StartServer: %+v", m)
	}
	if starts[0].password != canaryAdmin {
		t.Fatalf("sealed password %q", starts[0].password)
	}
	if n := e.outboxCount(notify.RestoreTestFailed, ""); n != 0 {
		t.Fatalf("%d restore_test.failed", n)
	}
	var restoreEvents, requestActivity int
	e.scan(&restoreEvents, `SELECT count(*) FROM outbox WHERE event_type LIKE 'restore.%'`)
	e.scan(&requestActivity, `SELECT count(*) FROM activity_log WHERE object_type = 'restore_request'`)
	if restoreEvents != 0 || requestActivity != 0 {
		t.Fatalf("restore events %d, restore_request activity %d", restoreEvents, requestActivity)
	}
}

func TestPostgresNonSuperuserByDefault(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	run := e.queue()
	e.claimAndRun(run)
	if st, _, msg, _ := e.status(run); st != "succeeded" {
		t.Fatalf("%s %q\n%s", st, msg, e.logs)
	}
	if len(e.engine.prepared) != 1 || e.engine.prepared[0].User != testUser || string(e.engine.prepared[0].Password) != canaryTest {
		t.Fatalf("prepared: %+v", e.engine.prepared)
	}
	if c := e.engine.prepCred[0]; c.user != testAdminUser || c.secret != canaryAdmin {
		t.Fatalf("the test user was created with %+v", c)
	}
	rc, c := e.engine.restores[0], e.engine.restoreCred[0]
	if rc.Superuser || c.user != testUser || c.secret != canaryTest {
		t.Fatalf("restore: superuser %v, credential %+v", rc.Superuser, c)
	}
	// Ruling P24: the engine knows it restores into a test server (it
	// leaves out what only a superuser may create there).
	if !rc.TestServer {
		t.Fatal("the restore does not say it is a restore test's")
	}
	var opts Options
	_ = json.Unmarshal(rc.Options, &opts)
	if opts.Superuser == nil || *opts.Superuser || opts.Globals == nil || *opts.Globals {
		t.Fatalf("options %s", rc.Options)
	}
	if rc.RequestID != run.String() || len(rc.Databases) != 1 || rc.Databases[0] != "shop" {
		t.Fatalf("restore context: %s %v", rc.RequestID, rc.Databases)
	}
	// The result says what the test user could not test (the web shows it as the run's note).
	if n := countNote(e.resultOf(run).Notes, nonSuperuserNote); n != 1 {
		t.Fatalf("the non-superuser note appears %d times: %v", n, e.resultOf(run).Notes)
	}
	// The open-time check's note about a restore request's credential is
	// not repeated: nonSuperuserNote and the restore's own note say it.
	if n := countNote(e.resultOf(run).Notes, notSuperuserCheckNote); n != 0 {
		t.Fatalf("the check's not-a-superuser note is in a test's result: %v", e.resultOf(run).Notes)
	}
}

func countNote(notes []string, want string) int {
	n := 0
	for _, s := range notes {
		if s == want {
			n++
		}
	}
	return n
}

func TestAsSuperuserOption(t *testing.T) {
	e := newWorkerEnv(t)
	o := defaultOption()
	o["as_superuser"] = true
	e.setOption(o)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	run := e.queue()
	e.claimAndRun(run)
	if st, _, msg, _ := e.status(run); st != "succeeded" {
		t.Fatalf("%s %q", st, msg)
	}
	for _, p := range e.engine.prepared {
		if p.User != "" {
			t.Fatalf("a test user was created: %+v", p)
		}
	}
	rc, c := e.engine.restores[0], e.engine.restoreCred[0]
	if !rc.Superuser || c.user != testAdminUser || c.secret != canaryAdmin {
		t.Fatalf("restore: superuser %v, credential %+v", rc.Superuser, c)
	}
	var opts Options
	_ = json.Unmarshal(rc.Options, &opts)
	if opts.Superuser == nil || !*opts.Superuser || opts.Globals == nil || !*opts.Globals {
		t.Fatalf("options %s", rc.Options)
	}
	if n := countNote(e.resultOf(run).Notes, nonSuperuserNote); n != 0 {
		t.Fatalf("the non-superuser note is there as a superuser: %v", e.resultOf(run).Notes)
	}
}

func TestServerFailedCode(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.runners.onStart = "failed:image_pull"
	run := e.queue()
	e.claimAndRun(run)
	st, _, msg, _ := e.status(run)
	if st != "failed" || !strings.Contains(msg, "image_pull") {
		t.Fatalf("%s %q", st, msg)
	}
	if e.engine.restoreCount() != 0 {
		t.Fatal("restored after the server failed")
	}
	var reason string
	e.scan(&reason, `SELECT payload->>'reason' FROM outbox WHERE idempotency_key = $1`, notify.RestoreTestFailed+":"+run.String())
	if !strings.Contains(reason, "image_pull") {
		t.Fatalf("event reason %q", reason)
	}
}

// diskFull90 is the error of a test whose server ran out of disk on the
// worker environment's runner: 100 GiB free, less the tenth it keeps.
const diskFull90 = "The test server ran out of disk: it had 90.0 GiB, what the runner could give this test (its free disk, " +
	"within cap_disk_bytes). Give the runner a larger Docker data disk."

// A server that stops while it starts, out of disk or memory, fails the
// test with the same sentences as one that stops after it was ready, not
// the runner's code. An image the runner refuses because it declares a
// volume outside the test's disk says what to approve instead.
func TestServerFailedWhileStarting(t *testing.T) {
	for _, code := range []string{"disk_full", "oom_killed", "image_unsupported"} {
		t.Run(code, func(t *testing.T) {
			e := newWorkerEnv(t)
			e.backupOf([]byte("pg-dump-bytes"), "", "shop")
			e.runners.onStart = "failed:" + code
			l, err := e.w.limits(context.Background(), &testRun{runnerID: e.runner, least: 13 * 4})
			if err != nil {
				t.Fatal(err)
			}
			want := diskFull90
			switch code {
			case "oom_killed":
				want = fmt.Sprintf("The test server ran out of memory: it had %s, half the runner's memory "+
					"(at most 8 GiB, within cap_memory_bytes).", backup.HumanBytes(l.GetMemoryBytes()))
			case "image_unsupported":
				want = "The image declares a volume outside the test's disk, where the restore would have no disk limit (the runner's log " +
					"names it): approve an image that keeps its data at /var/lib/postgresql/data (Settings › Restore runners)."
			}
			run := e.queue()
			e.claimAndRun(run)
			if st, _, msg, _ := e.status(run); st != "failed" || msg != want {
				t.Fatalf("%s %q, want %q", st, msg, want)
			}
			if e.engine.restoreCount() != 0 {
				t.Fatal("restored after the server failed")
			}
		})
	}
}

// image_unsupported names where the engine's data must be: the path the
// runner mounts the test's disk at.
func TestImageUnsupportedSentence(t *testing.T) {
	for engine, path := range map[string]string{"postgresql": "/var/lib/postgresql/data", "clickhouse": "/var/lib/clickhouse"} {
		want := "The image declares a volume outside the test's disk, where the restore would have no disk limit (the runner's log " +
			"names it): approve an image that keeps its data at " + path + " (Settings › Restore runners)."
		if got := stoppedSentence("image_unsupported", &testRun{engine: engine}); got != want {
			t.Errorf("%s: %q, want %q", engine, got, want)
		}
	}
	if got := stoppedSentence("image_pull", &testRun{engine: "postgresql"}); got != "" {
		t.Errorf("image_pull: %q", got)
	}
}

func TestDamagedCopyFails(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), strings.Repeat("ab", 32), "shop")
	run := e.queue()
	e.claimAndRun(run)
	st, cleanup, msg, _ := e.status(run)
	if st != "failed" || !strings.Contains(msg, "corrupted") || cleanup != "done" {
		t.Fatalf("%s %s %q", st, cleanup, msg)
	}
	if e.engine.restoreCount() != 0 {
		t.Fatal("a damaged copy was restored")
	}
}

func TestPartlyTested(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.itemError = `pg_restore: error: could not execute query: ERROR:  could not open extension control file ` +
		`"/usr/share/postgresql/16/extension/postgis.control": No such file or directory (SQLSTATE 58P01)`
	run := e.queue()
	e.claimAndRun(run)
	st, _, msg, partly := e.status(run)
	if st != "succeeded" || !partly || !strings.Contains(msg, "the image lacks") {
		t.Fatalf("%s partly=%v %q", st, partly, msg)
	}
	// The reason is Olympos's sentence; the control file is in the result.
	if res := e.resultOf(run); len(res.Items) != 1 || !strings.Contains(res.Items[0].Error, "postgis.control") {
		t.Fatalf("items %+v", res.Items)
	}
	if len(e.engine.checks) != 1 {
		t.Fatalf("the checks did not run on what was restored: %v", e.engine.checks)
	}
	if n := e.outboxCount(notify.RestoreTestFailed, ""); n != 0 {
		t.Fatalf("partly tested sent restore_test.failed")
	}
	// Any other failure is a failure.
	e.engine.itemError = "pg_restore: error: could not execute query: ERROR:  syntax error"
	run = e.queue()
	e.claimAndRun(run)
	if st, _, msg, partly := e.status(run); st != "failed" || partly {
		t.Fatalf("%s partly=%v %q", st, partly, msg)
	}
}

func TestMaxDurationStops(t *testing.T) {
	e := newWorkerEnv(t)
	o := defaultOption()
	o["max_duration_seconds"] = 1
	e.setOption(o)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.block, e.engine.started = make(chan struct{}), make(chan struct{})
	run := e.queue()
	start := time.Now()
	e.claimAndRun(run)
	st, cleanup, msg, _ := e.status(run)
	if st != "failed" || msg != "took longer than 1s" || cleanup != "done" {
		t.Fatalf("%s %s %q", st, cleanup, msg)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %s", d)
	}
	if stops := e.runners.stopCalls(); len(stops) != 1 || stops[0] != run.String() {
		t.Fatalf("stops %v", stops)
	}
}

// Review Focus 1: a runner that goes away fails its test at once
// (interrupted), and the cleanup stays pending until the runner confirms
// the removal when it is back.
func TestRunnerLostMidRunFailsAndCleansUp(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.block, e.engine.started = make(chan struct{}), make(chan struct{})
	run := e.queue()
	id, err := e.w.ClaimTest(ctx)
	if err != nil || id != run {
		t.Fatalf("claim %v %v", id, err)
	}
	done := make(chan struct{})
	go func() { e.w.Execute(ctx, id); close(done) }()
	select {
	case <-e.engine.started:
	case <-time.After(10 * time.Second):
		t.Fatalf("the restore did not start\n%s", e.logs)
	}
	e.runners.setConnected(e.runner, false)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the run did not end when its runner went away")
	}
	st, cleanup, msg, _ := e.status(run)
	if st != "failed" || msg != "interrupted: the runner went away" || cleanup != "pending" {
		t.Fatalf("%s %s %q", st, cleanup, msg)
	}
	if n := e.outboxCount(eventCleanupFailed, eventCleanupFailed+":"+run.String()); n != 1 {
		t.Fatalf("%d cleanup_failed", n)
	}
	// While the run is failed, the runner's reconcile no longer keeps it.
	if ids, _ := e.hooks.RunningRuns(ctx, e.runner); len(ids) != 0 {
		t.Fatalf("running runs %v", ids)
	}
	// Back: the reconcile removes it and the runner says so.
	e.runners.setConnected(e.runner, true)
	e.hooks.Removed(ctx, e.runner, &pb.ServerRemoved{RunId: run.String()})
	if _, cleanup, _, _ := e.status(run); cleanup != "done" {
		t.Fatalf("cleanup %s", cleanup)
	}
	if n := e.outboxCount(notify.RestoreTestCleanedUp, ""); n != 1 {
		t.Fatalf("%d cleaned_up", n)
	}
}

// A removal that is not confirmed leaves the cleanup pending, with one
// cleanup_failed; a runner revoked while the test ran ends it abandoned.
func TestCleanupNotConfirmed(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.runners.onStop = "silent"
	run := e.queue()
	e.claimAndRun(run)
	st, cleanup, _, _ := e.status(run)
	if st != "succeeded" || cleanup != "pending" {
		t.Fatalf("%s %s", st, cleanup)
	}
	if n := e.outboxCount(eventCleanupFailed, eventCleanupFailed+":"+run.String()); n != 1 {
		t.Fatalf("%d cleanup_failed", n)
	}
	// The runner now has a cleanup pending and takes no test.
	e.runners.onStop = ""
	e.hooks.Removed(context.Background(), e.runner, &pb.ServerRemoved{RunId: run.String()})

	// Revoked while running: abandoned, and the abandoned event.
	e.engine.during = func() { e.exec(`UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, e.runner) }
	e.runners.onStop = "silent"
	run = e.queue()
	e.claimAndRun(run)
	if _, cleanup, _, _ := e.status(run); cleanup != "abandoned" {
		t.Fatalf("revoked runner: cleanup %s", cleanup)
	}
	if n := e.outboxCount(notify.RestoreTestCleanupAbandoned, notify.RestoreTestCleanupAbandoned+":"+run.String()); n != 1 {
		t.Fatalf("%d cleanup_abandoned", n)
	}
}

func TestNotStartedExpires(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	e.exec(`UPDATE restore_runners SET free_disk_bytes = $2 WHERE id = $1`, e.runner, 2*gib)
	e.backupWith([]byte("x"), "", gib, nil, "shop") // the estimate: 4 GiB
	run := e.queue()
	if id, err := e.w.ClaimTest(ctx); err != nil || id != uuid.Nil {
		t.Fatalf("claimed %v %v", id, err)
	}
	if st, _, _, _ := e.status(run); st != "queued" {
		t.Fatalf("status %s", st)
	}
	// Within the window nothing happens.
	if err := e.w.ExpireNotStarted(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _, _, _ := e.status(run); st != "queued" {
		t.Fatalf("expired early: %s", st)
	}
	e.exec(`UPDATE restore_test_runs SET created_at = now() - interval '3 hours' WHERE id = $1`, run)
	if err := e.w.ExpireNotStarted(ctx); err != nil {
		t.Fatal(err)
	}
	st, cleanup, msg, _ := e.status(run)
	want := "did not start: no runner has room (needs 4.4 GiB, largest free 1.0 GiB)"
	if st != "failed" || cleanup != "none" || msg != want {
		t.Fatalf("%s %s %q, want %q", st, cleanup, msg, want)
	}
	var reason string
	e.scan(&reason, `SELECT payload->>'reason' FROM outbox WHERE idempotency_key = $1`, notify.RestoreTestFailed+":"+run.String())
	if reason != want {
		t.Fatalf("event reason %q", reason)
	}
	// A server that never tried it (another replica) works the reason out.
	run = e.queue()
	e.exec(`UPDATE restore_test_runs SET created_at = now() - interval '3 hours' WHERE id = $1`, run)
	other := e.newWorker(slog.New(slog.DiscardHandler))
	if err := other.ExpireNotStarted(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, msg, _ := e.status(run); msg != want {
		t.Fatalf("re-derived %q", msg)
	}
	// A replica the runner is not connected to does not blame its own
	// connections alone (found in the lab: "no runner that can run tests is
	// connected to this server", while the runner was connected to the
	// other replica and had no room).
	run = e.queue()
	e.exec(`UPDATE restore_test_runs SET created_at = now() - interval '3 hours' WHERE id = $1`, run)
	elsewhere := e.newWorker(slog.New(slog.DiscardHandler))
	elsewhere.Runners = newScriptRunners(t, e.hooks)
	if err := elsewhere.ExpireNotStarted(ctx); err != nil {
		t.Fatal(err)
	}
	want = "did not start: no runner has room (no runner that can run tests is connected to the Olympos server that expired it; " +
		"1 connected to other Olympos servers did not start it: busy, a cleanup pending, or no room for it)"
	if _, _, msg, _ := e.status(run); msg != want {
		t.Fatalf("expired by a replica without the runner: %q, want %q", msg, want)
	}
	// With no runner online anywhere, the reason stays the plain one.
	e.exec(`UPDATE restore_runners SET status = 'offline'`)
	run = e.queue()
	e.exec(`UPDATE restore_test_runs SET created_at = now() - interval '3 hours' WHERE id = $1`, run)
	if err := elsewhere.ExpireNotStarted(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, msg, _ := e.status(run); msg != "did not start: no runner has room (no runner that can run tests is connected to this server)" {
		t.Fatalf("no runner online: %q", msg)
	}
}

func TestNativeWaitsForHeadroom(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	objects := 3
	e.backupWith([]byte("native"), "", 6, &objects, "shop")
	free := atomic.Int32{}
	free.Store(1)
	e.w.Native = &backup.NativeRestoreConfig{}
	e.w.ingestFree = func() int { return int(free.Load()) }
	run := e.queue()
	if id, err := e.w.ClaimTest(ctx); err != nil || id != uuid.Nil {
		t.Fatalf("claimed with one ingest session free: %v %v", id, err)
	}
	if st, _, _, _ := e.status(run); st != "queued" {
		t.Fatalf("status %s", st)
	}
	free.Store(2)
	if id, err := e.w.ClaimTest(ctx); err != nil || id != run {
		t.Fatalf("not claimed with two free: %v %v", id, err)
	}
	if got := e.str(`SELECT disk_bytes::text FROM restore_test_runs WHERE id = $1`, run); got != strconv.FormatInt(90*gib, 10) {
		t.Fatalf("the claim booked %s", got)
	}
	// Back to queued, as when the ingest endpoint refuses the session.
	if err := e.w.requeue(ctx, run); err != nil {
		t.Fatal(err)
	}
	if got := e.str(`SELECT status || '|' || (runner_id IS NULL)::text || '|' || (started_at IS NULL)::text || '|' || disk_bytes || '|' || runner_name FROM restore_test_runs WHERE id = $1`,
		run); got != "queued|true|true|0|" {
		t.Fatalf("requeued: %s", got)
	}
}

func TestReapStale(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	stale := e.testRun(e.job, "running", &e.runner, gib)
	e.exec(`UPDATE restore_test_runs SET started_at = now() - interval '1 hour', heartbeat_at = now() - interval '10 minutes' WHERE id = $1`, stale)
	mine := e.testRun(e.otherJob("billing-pg"), "running", &e.runner, gib)
	e.exec(`UPDATE restore_test_runs SET started_at = now() - interval '1 hour', heartbeat_at = now() - interval '10 minutes' WHERE id = $1`, mine)
	fresh := e.testRun(e.otherJob("users-pg"), "starting", &e.runner, gib)
	e.exec(`UPDATE restore_test_runs SET started_at = now(), heartbeat_at = now() WHERE id = $1`, fresh)
	e.w.track(mine)
	defer e.w.untrack(mine)
	if err := e.w.ReapStale(ctx); err != nil {
		t.Fatal(err)
	}
	st, cleanup, msg, _ := e.status(stale)
	if st != "failed" || cleanup != "pending" || !strings.HasPrefix(msg, "interrupted") {
		t.Fatalf("stale: %s %s %q", st, cleanup, msg)
	}
	if n := e.outboxCount(eventCleanupFailed, eventCleanupFailed+":"+stale.String()); n != 1 {
		t.Fatalf("%d cleanup_failed", n)
	}
	if n := e.outboxCount(notify.RestoreTestFailed, notify.RestoreTestFailed+":"+stale.String()); n != 1 {
		t.Fatalf("%d failed", n)
	}
	for _, id := range []uuid.UUID{mine, fresh} {
		if st, _, _, _ := e.status(id); st == "failed" {
			t.Fatalf("%s reaped", id)
		}
	}
}

func TestPasswordsNeverLeak(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	// A buggy engine quotes both passwords everywhere it can.
	e.engine.leak = " password " + canaryAdmin + " and " + canaryTest
	e.engine.itemError = "pg_restore: error: connection failed:"
	e.engine.restoreErr = "the restore failed badly:"
	run := e.queue()
	e.claimAndRun(run)
	st, _, _, _ := e.status(run)
	if st != "failed" {
		t.Fatalf("status %s", st)
	}
	var dump string
	e.scan(&dump, `SELECT concat_ws(' ', error, result::text, progress::text, cleanup::text) FROM restore_test_runs WHERE id = $1`, run)
	var outbox, activity string
	e.scan(&outbox, `SELECT COALESCE(string_agg(payload::text, ' '), '') FROM outbox`)
	e.scan(&activity, `SELECT COALESCE(string_agg(details::text, ' '), '') FROM activity_log`)
	for what, s := range map[string]string{"row": dump, "outbox": outbox, "activity": activity, "logs": e.logs.String()} {
		for _, c := range []string{canaryAdmin, canaryTest} {
			if strings.Contains(s, c) {
				t.Errorf("%s holds a password: %s", what, s)
			}
		}
	}
	if !strings.Contains(dump, "REDACTED") && !strings.Contains(dump, "redacted") {
		t.Errorf("the leak was not scrubbed visibly: %s", dump)
	}
}

// Review Focus 3: a job deleted (soft) while its test runs: the run
// finishes, with its cleanup.
func TestJobDeletedWhileRunning(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.during = func() { e.exec(`UPDATE backup_jobs SET deleted_at = now(), restore_test = NULL WHERE id = $1`, e.job) }
	run := e.queue()
	e.claimAndRun(run)
	st, cleanup, msg, _ := e.status(run)
	if st != "succeeded" || cleanup != "done" {
		t.Fatalf("%s %s %q", st, cleanup, msg)
	}
	if e.engine.restoreCount() != 1 {
		t.Fatalf("restores %d", e.engine.restoreCount())
	}
}

// Two workers on one database race for one runner with perRunner 1: one
// run is booked.
func TestTwoWorkersOneRunner(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	jobs := []uuid.UUID{e.job}
	for _, svc := range []string{"billing-pg", "users-pg", "stock-pg"} {
		j := e.otherJob(svc)
		e.exec(`INSERT INTO backup_runs (id, job_id, trigger, status, started_at, finished_at, blob_path, sha256, bytes, destination_ids)
			SELECT gen_random_uuid(), $1, trigger, status, started_at, finished_at, blob_path, sha256, bytes, destination_ids FROM backup_runs WHERE job_id = $2`, j, e.job)
		e.exec(`INSERT INTO backup_run_copies (run_id, destination_id, status, blob_path, bytes, sha256, tier)
			SELECT r.id, $2, 'succeeded', r.blob_path, r.bytes, r.sha256, 'daily' FROM backup_runs r WHERE r.job_id = $1`, j, e.a)
		jobs = append(jobs, j)
	}
	for _, j := range jobs {
		if _, err := QueueTestRun(ctx, e.db, j, TestTriggerManual, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	workers := []*TestWorker{e.w, e.newWorker(slog.New(slog.DiscardHandler)), e.newWorker(slog.New(slog.DiscardHandler))}
	var wg sync.WaitGroup
	claimed := make(chan uuid.UUID, len(workers)*2)
	for _, w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 2 {
				id, err := w.ClaimTest(ctx)
				if err != nil {
					t.Error(err)
				}
				if id != uuid.Nil {
					claimed <- id
				}
			}
		}()
	}
	wg.Wait()
	close(claimed)
	var ids []uuid.UUID
	for id := range claimed {
		ids = append(ids, id)
	}
	var booked int
	e.scan(&booked, `SELECT count(*) FROM restore_test_runs WHERE runner_id = $1 AND status = 'starting'`, e.runner)
	if len(ids) != 1 || booked != 1 {
		t.Fatalf("claimed %v, booked %d", ids, booked)
	}
}

// Run claims queued tests and executes them, one slot each.
func TestWorkerRunLoop(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.w.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	run := e.queue()
	deadline := time.Now().Add(15 * time.Second)
	for {
		st, _, _, _ := e.status(run)
		if st == "succeeded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status %s after 15 s\n%s", st, e.logs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if free := e.w.Slots.Free(); free != 2 {
		// The slot is released once Execute returns, just after the write.
		for end := time.Now().Add(5 * time.Second); e.w.Slots.Free() != 2 && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		if e.w.Slots.Free() != 2 {
			t.Fatalf("slots free %d", e.w.Slots.Free())
		}
	}
}

// A test takes a slot only while two are free, and an approved restore
// request that can be claimed comes first.
func TestClaimNextLeavesRequestsFirst(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	run := e.queue()
	release, ok := e.w.Slots.TryAcquireTest()
	if !ok {
		t.Fatal("slot")
	}
	if id, _, err := e.w.claimNext(ctx); err != nil || id != uuid.Nil {
		t.Fatalf("claimed with one slot free: %v %v", id, err)
	}
	release()
	// An approved request whose agent is connected here.
	var cluster uuid.UUID
	e.scan(&cluster, `SELECT t.cluster_id FROM backup_jobs j JOIN targets t ON t.id = j.target_id WHERE j.id = $1`, e.job)
	e.w.Agents = agentsConnected{cluster: true}
	waiting := true
	e.w.requestsWaiting = func(context.Context) (bool, error) { return waiting, nil }
	if id, _, err := e.w.claimNext(ctx); err != nil || id != uuid.Nil {
		t.Fatalf("claimed while a request waits: %v %v", id, err)
	}
	waiting = false
	id, rel, err := e.w.claimNext(ctx)
	if err != nil || id != run {
		t.Fatalf("claim: %v %v", id, err)
	}
	if e.w.Slots.Free() != 1 {
		t.Fatalf("free slots %d", e.w.Slots.Free())
	}
	rel()
}

type agentsConnected map[uuid.UUID]bool

func (a agentsConnected) Connected(id uuid.UUID) bool { return a[id] }

// An approved restore request counts only while its target's agent is
// connected to this server and its approval has not expired.
func TestRequestsWaiting(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	if ok, err := e.w.approvedRequestWaiting(ctx); err != nil || ok {
		t.Fatalf("no request: %v %v", ok, err)
	}
	var cluster uuid.UUID
	e.scan(&cluster, `SELECT t.cluster_id FROM backup_jobs j JOIN targets t ON t.id = j.target_id WHERE j.id = $1`, e.job)
	var target string
	e.scan(&target, `SELECT target_id FROM backup_jobs WHERE id = $1`, e.job)
	src := e.backupOf([]byte("x"), "", "shop")
	maker := uuid.New()
	e.exec(`INSERT INTO principals (id, tenant_id, object_id, upn_snapshot, display_name_snapshot, user_type, account_enabled)
		VALUES ($1, $2, $3, 'ada@example.com', 'Ada', 'Member', true)`, maker, uuid.NewString(), uuid.NewString())
	e.exec(`INSERT INTO restore_requests (status, engine, source_run_id, source_destination_id, source_copy_run_id, target_id, databases, options,
		maker_principal_id, justification, expires_at, decided_at, approved_expires_at)
		VALUES ('approved', 'postgresql', $1, $2, $1, $3, '{}', '{}', $4, 'j', now() + interval '1 day', now(), now() + interval '1 hour')`,
		src, e.a, target, maker)
	e.w.Agents = agentsConnected{}
	if ok, err := e.w.approvedRequestWaiting(ctx); err != nil || ok {
		t.Fatalf("agent elsewhere: %v %v", ok, err)
	}
	e.w.Agents = agentsConnected{cluster: true}
	if ok, err := e.w.approvedRequestWaiting(ctx); err != nil || !ok {
		t.Fatalf("agent here: %v %v", ok, err)
	}
	e.exec(`UPDATE restore_requests SET approved_expires_at = now() - interval '1 minute'`)
	if ok, err := e.w.approvedRequestWaiting(ctx); err != nil || ok {
		t.Fatalf("expired: %v %v", ok, err)
	}
}

// Whatever the free disk, a runner that takes a test starts its server: the
// server's disk and what the runner keeps (runner.StartServer's condition)
// fit in it. One with room for the expected need gives that much.
func TestPlacedTestCanStart(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	const keeps = runnerwire.DiskReserve
	want := diskWant{expected: diskNeed(10 * gib), least: diskNeed(gib / 10)}
	for _, free := range []int64{2*gib - 1, 2 * gib, 3 * gib, 6 * gib, 7 * gib, 11 * gib, 11*gib + gib/2, 12*gib - 1, 12 * gib, 13 * gib, 30 * gib} {
		e.exec(`UPDATE restore_runners SET free_disk_bytes = $2 WHERE id = $1`, e.runner, free)
		r, err := pickRunner(ctx, e.w.DB, e.w.Runners, want, 1, nil)
		if free < want.least+keeps {
			if !errors.Is(err, ErrNoRunner) {
				t.Errorf("%d bytes free: %v %v", free, r, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%d bytes free: %v", free, err)
		}
		l, err := e.w.limits(ctx, &testRun{runnerID: e.runner, expected: 10 * gib, least: gib / 10, disk: r.quota(r.Need, 1)})
		if err != nil {
			t.Fatal(err)
		}
		got := l.GetDiskBytes()
		if got+keeps > free || got < want.least || free >= want.expected+keeps && got < want.expected {
			t.Errorf("%d bytes free: placed for %d, given %d", free, r.Need, got)
		}
	}
}

// The test server's limits follow the global constraints and the runner's
// admin caps.
func TestServerLimitsObeyCaps(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	r := &testRun{runnerID: e.runner, least: 10 * gib}
	// 8 GiB of memory, 4 CPUs, 100 GiB free: half the memory, half the CPUs,
	// the estimate + 10%.
	l, err := e.w.limits(ctx, r)
	if err != nil || l.GetMemoryBytes() != 4*gib || l.GetNanoCpus() != 2e9 || l.GetDiskBytes() != 11*gib {
		t.Fatalf("%+v %v", l, err)
	}
	// The disk the claim booked, when it is more than the estimate; what
	// the runner has free now, less its reserve, when that shrank since.
	r.disk = 90 * gib
	if l, err := e.w.limits(ctx, r); err != nil || l.GetDiskBytes() != 90*gib {
		t.Fatalf("booked: %+v %v", l, err)
	}
	e.exec(`UPDATE restore_runners SET free_disk_bytes = $2 WHERE id = $1`, e.runner, 40*gib)
	if l, err := e.w.limits(ctx, r); err != nil || l.GetDiskBytes() != 35*gib {
		t.Fatalf("less free disk than booked: %+v %v", l, err)
	}
	// Placed for the expected need, which only the reserve makes room for:
	// the test gets that much, not the least it may need. Placed for the
	// least: what the runner has less its reserve.
	e.exec(`UPDATE restore_runners SET free_disk_bytes = $2 WHERE id = $1`, e.runner, 13*gib)
	if l, err := e.w.limits(ctx, &testRun{runnerID: e.runner, expected: 10 * gib, least: gib / 10, disk: 11 * gib}); err != nil || l.GetDiskBytes() != 11*gib {
		t.Fatalf("placed for the expected need: %+v %v", l, err)
	}
	if l, err := e.w.limits(ctx, &testRun{runnerID: e.runner, expected: 20 * gib, least: gib / 10, disk: 8 * gib}); err != nil || l.GetDiskBytes() != 8*gib {
		t.Fatalf("placed for the least: %+v %v", l, err)
	}
	e.exec(`UPDATE restore_runners SET free_disk_bytes = $2 WHERE id = $1`, e.runner, 100*gib)
	r.disk = 0
	// Ruling P26: two tests per runner share that half.
	e.w.PerRunner, e.w.Slots = 2, NewSlots(3)
	if l, err := e.w.limits(ctx, r); err != nil || l.GetMemoryBytes() != 2*gib || l.GetNanoCpus() != 1e9 || l.GetDiskBytes() != 11*gib {
		t.Fatalf("two per runner: %+v %v", l, err)
	}
	e.w.Slots = NewSlots(2) // two slots: one test at a time, whatever PerRunner says
	if l, err := e.w.limits(ctx, r); err != nil || l.GetMemoryBytes() != 4*gib || l.GetNanoCpus() != 2e9 {
		t.Fatalf("two per runner with two slots: %+v %v", l, err)
	}
	e.w.PerRunner = 0 // unset: one
	if l, err := e.w.limits(ctx, r); err != nil || l.GetMemoryBytes() != 4*gib || l.GetNanoCpus() != 2e9 {
		t.Fatalf("per runner unset: %+v %v", l, err)
	}
	e.w.PerRunner = 1
	// A small backup still gets the server's own disk (found in the lab: a
	// 10 KB dump's 48 KB quota left PostgreSQL unable to run initdb).
	if l, err := e.w.limits(ctx, &testRun{runnerID: e.runner, least: 43584}); err != nil || l.GetDiskBytes() != gib {
		t.Fatalf("a small backup: %+v %v", l, err)
	}
	// 64 GiB: at most 8 GiB; the admin's memory cap wins; the disk is
	// capped at the free disk within the admin's disk cap.
	e.exec(`UPDATE restore_runners SET memory_bytes = $2 WHERE id = $1`, e.runner, 64*gib)
	if l, _ := e.w.limits(ctx, r); l.GetMemoryBytes() != 8*gib {
		t.Fatalf("64 GiB runner: %+v", l)
	}
	e.exec(`UPDATE restore_runners SET cap_memory_bytes = $2, cap_disk_bytes = $3 WHERE id = $1`, e.runner, 3*gib, 5*gib)
	if l, _ := e.w.limits(ctx, r); l.GetMemoryBytes() != 3*gib || l.GetDiskBytes() != 5*gib {
		t.Fatalf("capped: %+v", l)
	}
}

func TestNotTestable(t *testing.T) {
	for s, want := range map[string]bool{
		`ERROR:  could not open extension control file "/usr/share/postgresql/16/extension/postgis.control": No such file or directory`: true,
		"create the database: ERROR: invalid locale name: \"tr_TR.UTF-8\" (SQLSTATE 22023)":                                             true,
		"ERROR: collation \"tr-TR-x-icu\" for encoding \"UTF8\" does not exist (SQLSTATE 22023) locale":                                 true,
		"ERROR: something (SQLSTATE 58P01)": true,
		// PostgreSQL 16 in the lab: the control file is named only in the
		// DETAIL line, which pg_restore's message drops.
		`pg_restore: error: could not execute query: ERROR:  extension "postgis" is not available`: true,
		`ERROR:  function "postgis_version" is not available`:                                      false,
		"ERROR: invalid value for parameter \"work_mem\" (SQLSTATE 22023)":                         false,
		"pg_restore: error: could not execute query: ERROR:  syntax error":                         false,
	} {
		if got := notTestableKind(s) != testable; got != want {
			t.Errorf("%q: %v, want %v", s, got, want)
		}
	}
}

// ---------------------------------------------------------------- fix round 1

// RestoreNativeBackup makes the fake engine a NativeRestorer: it calls the
// test's step between the structure and the data (BeforeData) and restores
// every selected database.
func (e *fakeTestEngine) RestoreNativeBackup(ctx context.Context, rc backup.RestoreContext, run backup.NativeRestoreRun) (*backup.RestoreResult, error) {
	e.mu.Lock()
	e.restores = append(e.restores, rc)
	e.nativeBeforeData = run.BeforeData != nil
	e.mu.Unlock()
	if run.BeforeData != nil {
		if err := run.BeforeData(ctx); err != nil {
			return nil, err
		}
	}
	res := &backup.RestoreResult{Items: []backup.RestoreItem{}, Notes: []string{}, Created: []string{}}
	for _, db := range rc.Databases {
		res.Created = append(res.Created, db)
		rows := int64(2)
		res.Items = append(res.Items, backup.RestoreItem{Name: db, Status: "succeeded", Tables: 1, Rows: rows,
			TableResults: []backup.TableResult{{Name: "events", Kind: backup.TableKindTable, RowsBackup: &rows, RowsRestored: &rows, Status: backup.TableMatch}}})
	}
	return res, nil
}

// nativeEnv makes the job's latest backup a native one, checked by a stub
// (the real check needs a signed chain), with an ingest registry; free
// gives the free sessions each time they are counted.
func (e *workerEnv) nativeEnv(free func() int) {
	e.t.Helper()
	objects := 3
	e.backupWith([]byte("native"), "", 6, &objects, "shop")
	e.exec(`UPDATE targets SET engine = 'clickhouse'`)
	fp, err := secrets.NewFingerprinter([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		e.t.Fatal(err)
	}
	e.w.Native = &backup.NativeRestoreConfig{Registry: ingest.NewRegistry(e.db, fp, 4, nil), URL: "https://ingest.test:9444"}
	e.w.ingestFree = free
	e.w.checkNativeFor = func(_ context.Context, _ *testRun, rd blob.Reader, _ *backup.RestoreSource) (*testNative, bool, string, error) {
		rid := uuid.NewString()
		src, err := backup.NewNativeRestoreSource(rd, []backup.NativeChainManifest{{RunID: rid}}, []string{"p/" + rid}, nil, nil)
		if err != nil {
			return nil, true, "", err
		}
		return &testNative{databases: []string{"shop"}, prefixes: []string{rid + "/"}, source: src}, true, "", nil
	}
	sidecar, _ := json.Marshal(map[string]any{"server_version": "24.8.14.39"})
	e.blobs.mu.Lock()
	for p := range e.blobs.blobs {
		if strings.HasSuffix(p, ".manifest.json") {
			e.blobs.blobs[p] = sidecar
		}
	}
	e.blobs.mu.Unlock()
}

// Item 1: a pending cleanup is retried on a runner connected here: a Stop
// goes out, at most once per CleanupRetry, and the runner's answer clears
// it, so the runner takes tests again.
func TestCleanupRetried(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	run := e.testRun(e.job, "failed", &e.runner, gib)
	e.exec(`UPDATE restore_test_runs SET cleanup_state = 'pending', finished_at = now() WHERE id = $1`, run)
	if _, err := pickRunner(ctx, e.db, e.runners, exactly(gib), 1, nil); !errors.Is(err, ErrNoRunner) {
		t.Fatalf("a runner with a pending cleanup was picked: %v", err)
	}
	if err := e.w.RetryCleanups(ctx); err != nil {
		t.Fatal(err)
	}
	if stops := e.runners.stopCalls(); len(stops) != 1 || stops[0] != run.String() {
		t.Fatalf("stops %v", stops)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, cleanup, _, _ := e.status(run); cleanup == "done" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the cleanup did not become done")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r, err := pickRunner(ctx, e.db, e.runners, exactly(gib), 1, nil); err != nil || r.ID != e.runner {
		t.Fatalf("not picked again: %v %v", r, err)
	}
	// Throttled: another pending cleanup on the same run is not sent again
	// at once; nor is one on a runner that is not connected here.
	e.exec(`UPDATE restore_test_runs SET cleanup_state = 'pending' WHERE id = $1`, run)
	other := e.testRunner("runner-b", 100*gib)
	run2 := e.testRun(e.otherJob("billing-pg"), "failed", &other, gib)
	e.exec(`UPDATE restore_test_runs SET cleanup_state = 'pending', finished_at = now() WHERE id = $1`, run2)
	if err := e.w.RetryCleanups(ctx); err != nil {
		t.Fatal(err)
	}
	if stops := e.runners.stopCalls(); len(stops) != 1 {
		t.Fatalf("stops %v", stops)
	}
}

// Items 2 and 5: Execute's own requeue (the ingest endpoint has no
// session to spare when the restore starts): the server is removed first,
// the run is back in the queue without its runner, it is not claimed again
// at once, and the reason is the one a later expiry reports.
func TestRequeueBacksOff(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	var counted atomic.Int32
	e.nativeEnv(func() int {
		if counted.Add(1) <= 2 { // the claim and the check before the server starts
			return 2
		}
		return 1
	})
	run := e.queue()
	e.claimAndRun(run)
	if got := e.str(`SELECT status || '|' || (runner_id IS NULL)::text || '|' || (started_at IS NULL)::text || '|' || cleanup_state FROM restore_test_runs WHERE id = $1`,
		run); got != "queued|true|true|none" {
		t.Fatalf("requeued: %s", got)
	}
	// A requeued run did not fail: it has no failed_phase.
	if got := e.str(`SELECT coalesce(progress->>'failed_phase', '-') FROM restore_test_runs WHERE id = $1`, run); got != "-" {
		t.Fatalf("requeued run's failed_phase %q", got)
	}
	if stops := e.runners.stopCalls(); len(stops) != 1 || stops[0] != run.String() {
		t.Fatalf("the server was not removed first: %v", stops)
	}
	counted.Store(-100) // sessions free again
	if id, err := e.w.ClaimTest(ctx); err != nil || id != uuid.Nil {
		t.Fatalf("claimed again at once: %v %v", id, err)
	}
	e.exec(`UPDATE restore_test_runs SET created_at = now() - interval '3 hours' WHERE id = $1`, run)
	if err := e.w.ExpireNotStarted(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, msg, _ := e.status(run); !strings.HasPrefix(msg, "did not start: the ingest endpoint has no session to spare") {
		t.Fatalf("expiry reason %q", msg)
	}
}

// After the back-off, the run is claimed again; the slot of a requeued run
// is released by Run.
func TestRequeuedRunClaimedLater(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	var counted atomic.Int32
	e.nativeEnv(func() int {
		if counted.Add(1) <= 2 {
			return 2
		}
		return 1
	})
	run := e.queue()
	e.claimAndRun(run)
	counted.Store(-100)
	now := time.Now()
	e.w.Now = func() time.Time { return now.Add(10 * time.Minute) }
	if id, err := e.w.ClaimTest(ctx); err != nil || id != run {
		t.Fatalf("not claimed after the back-off: %v %v", id, err)
	}
}

// Item 9: a requeue whose server's removal is not confirmed fails the run,
// with the cleanup pending, instead of putting it back in the queue.
func TestRequeueWithoutRemovalFails(t *testing.T) {
	e := newWorkerEnv(t)
	var counted atomic.Int32
	e.nativeEnv(func() int {
		if counted.Add(1) <= 2 {
			return 2
		}
		return 1
	})
	e.runners.onStop = "silent"
	run := e.queue()
	e.claimAndRun(run)
	st, cleanup, msg, _ := e.status(run)
	if st != "failed" || cleanup != "pending" || msg == "" {
		t.Fatalf("%s %s %q", st, cleanup, msg)
	}
	// It failed in the restore (the ingest session), not in the removal.
	if got := e.str(`SELECT coalesce(progress->>'failed_phase', '') || '|' || coalesce(progress->>'phase', '') FROM restore_test_runs WHERE id = $1`,
		run); got != "restore|remove" {
		t.Fatalf("failed_phase|phase %q", got)
	}
	// Final review: the removal is asked for and awaited once, not again
	// when the test is recorded failed.
	if stops := e.runners.stopCalls(); len(stops) != 1 {
		t.Fatalf("%d stops", len(stops))
	}
}

// Ruling P16: a native test restores the structure, stops the merges on
// the admin connection, then the data.
func TestNativeTwoPhaseStopsMerges(t *testing.T) {
	e := newWorkerEnv(t)
	e.nativeEnv(func() int { return 4 })
	run := e.queue()
	e.claimAndRun(run)
	if st, _, msg, _ := e.status(run); st != "succeeded" {
		t.Fatalf("%s %q\n%s", st, msg, e.logs)
	}
	if !e.engine.nativeBeforeData {
		t.Fatal("no step between the structure and the data")
	}
	var stops int
	for i, p := range e.engine.prepared {
		if p.StopMerges {
			stops++
			if c := e.engine.prepCred[i]; c.user != testAdminUser {
				t.Fatalf("merges stopped as %s", c.user)
			}
		}
	}
	if stops != 1 {
		t.Fatalf("merges stopped %d times", stops)
	}
}

// Items 5 and 8: a table of contents with relations past what a restore
// keeps makes the test partly tested (from the counts, not the wording).
func TestTruncatedTOCPartlyTested(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.tocTooMany = 7
	run := e.queue()
	e.claimAndRun(run)
	st, _, msg, partly := e.status(run)
	if st != "succeeded" || !partly || !strings.Contains(msg, "7 relations") {
		t.Fatalf("%s partly=%v %q", st, partly, msg)
	}
}

// Item 5: a restore that left out every table fails.
func TestEveryTableLeftOutFails(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.leftOut = true
	run := e.queue()
	e.claimAndRun(run)
	if st, _, msg, _ := e.status(run); st != "failed" || !strings.Contains(msg, "left out every table") {
		t.Fatalf("%s %q", st, msg)
	}
}

// Items 6 and 7: what Execute makes of the outcome.
func TestOutcomeClassification(t *testing.T) {
	const max = time.Hour
	for _, c := range []struct {
		name, msg    string
		started      bool
		cause        error
		connected    bool
		shuttingDown bool
		want         string
	}{
		{"passed", "", true, nil, true, false, ""},
		{"a real reason stays while the runner is gone", "the restore failed for shop: syntax error", true, nil, false, false,
			"the restore failed for shop: syntax error"},
		{"a reason before the server started stays", "no image for this version: x", false, nil, false, false, "no image for this version: x"},
		{"the runner went away (heartbeat)", "the restore was stopped", true, errRunnerLost, false, false, testRunnerLostMessage},
		{"the runner went away (a failed dial)", "the restore failed: connect: runner_offline", true, nil, false, false, testRunnerLostMessage},
		// Found in the lab: the runner killed mid-restore; pg_restore failed
		// before the heartbeat's check.
		{"the runner went away (the tunnel ended under the restore)",
			"the restore failed for big: pg_restore failed: exit status 1: pg_restore: error: error returned by PQputCopyData: server closed the connection unexpectedly",
			true, nil, false, false, testRunnerLostMessage},
		{"a lost connection with the runner still there stays", "the restore failed for big: server closed the connection unexpectedly", true, nil, true, false,
			"the restore failed for big: server closed the connection unexpectedly"},
		// Final review: the checks all finished, then the deadline fired
		// before the outcome was classified. A table the checks did not read
		// for lack of time fails in checkRestored (ruling P23).
		{"checks that finished just before the deadline pass", "", true, errTookTooLong, true, false, ""},
		{"the maximum duration", "the restore was stopped", true, errTookTooLong, true, false, "took longer than 1h0m0s"},
		{"this server stops", "the restore was stopped", true, context.Canceled, true, true, testInterruptedMessage},
	} {
		if got := classifyOutcome(c.msg, c.started, c.cause, c.connected, c.shuttingDown, max); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Item 10: the cleanup's activity row is written once.
func TestCleanupActivityOnce(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.runners.onStop = "error:docker_rm"
	run := e.queue()
	e.claimAndRun(run)
	if _, cleanup, _, _ := e.status(run); cleanup != "pending" {
		t.Fatalf("cleanup %s", cleanup)
	}
	for range 2 {
		if err := store.Tx(ctx, e.db, func(tx pgx.Tx) error { return markCleanupTx(ctx, tx, run) }); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	e.scan(&n, `SELECT count(*) FROM activity_log WHERE object_id = $1 AND action = $2`, run.String(), notify.RestoreTestCleanupFailed)
	if n != 1 {
		t.Fatalf("%d activity rows", n)
	}
}

// Item 11: an option that cannot be read fails the test with that reason.
func TestUnreadableOptionFails(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	run := e.queue()
	e.exec(`UPDATE backup_jobs SET restore_test = '{"max_duration_seconds": "six hours"}' WHERE id = $1`, e.job)
	e.claimAndRun(run)
	st, _, msg, _ := e.status(run)
	if st != "failed" || !strings.Contains(msg, "restore test option") {
		t.Fatalf("%s %q", st, msg)
	}
	if e.engine.restoreCount() != 0 || len(e.runners.startCalls()) != 0 {
		t.Fatal("ran on defaults")
	}
}

// Item 12: the events use the worker's clock.
func TestEventsUseWorkerClock(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop") // started an hour ago
	e.runners.onStart = "failed:image_pull"
	now := time.Now().Add(48 * time.Hour)
	e.w.Now = func() time.Time { return now }
	run := e.queue()
	e.claimAndRun(run)
	var age string
	e.scan(&age, `SELECT payload->'fields'->>'backup age' FROM outbox WHERE idempotency_key = $1`, notify.RestoreTestFailed+":"+run.String())
	if age != "2 d 1 h" && age != "2 d 0 h" {
		t.Fatalf("backup age %q", age)
	}
}

// Ruling P15: a non-superuser refused an extension is partly tested, with
// as_superuser as the way to test it.
func TestNotTestableAsSuperuser(t *testing.T) {
	msg := `pg_restore: error: could not execute query: ERROR:  permission denied to create extension "postgis"`
	if kind := notTestableKind(msg); kind != notTestableSuperuser {
		t.Fatalf("kind %v", kind)
	}
	if kind := notTestableKind("pg_restore: error: could not execute query: ERROR:  permission denied for table orders"); kind != testable {
		t.Fatalf("a permission on a table is not about the image: %v", kind)
	}
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.itemError = msg
	run := e.queue()
	e.claimAndRun(run)
	st, _, reason, partly := e.status(run)
	if st != "succeeded" || !partly || !strings.Contains(reason, "as_superuser") {
		t.Fatalf("%s %v %q", st, partly, reason)
	}
	var res backup.RestoreResult
	var raw []byte
	e.scan(&raw, `SELECT result FROM restore_test_runs WHERE id = $1`, run)
	_ = json.Unmarshal(raw, &res)
	if !strings.Contains(strings.Join(res.Notes, " "), "as_superuser") {
		t.Fatalf("notes %v", res.Notes)
	}
	// The reason is Olympos's sentence; the extension is in the result.
	if len(res.Items) != 1 || !strings.Contains(res.Items[0].Error, "postgis") {
		t.Fatalf("items %+v", res.Items)
	}
}

// A PostgreSQL backup records two majors: the server's it was taken from
// (server_version) and the pg_dump's that wrote it (details.pg_dump_major).
// Olympos picks the closest pg_dump installed at or above the server's, so
// a server without pg_dump 15 dumps PostgreSQL 15 with pg_dump 16; and a
// dump restores only into its pg_dump's major or newer. Found on a v0.7.0
// installation: the test started the admin's PostgreSQL 15 image, and the
// restore refused it ("the backup was made by pg_dump 16; the target runs
// PostgreSQL 15"). The test runs the pg_dump's line, and says why.
func TestNewerPgDumpTestsItsLine(t *testing.T) {
	e := newWorkerEnv(t)
	e.sidecar = func(m map[string]any) {
		m["server_version"] = "15.4"
		m["tool_version"] = "pg_dump (PostgreSQL) 16.6"
	}
	const admin15 = "registry.example/postgres@sha256:1515151515151515151515151515151515151515151515151515151515151515"
	e.exec(`INSERT INTO restore_runner_images (engine, line, image, label) VALUES ('postgresql', '15', $1, 'PostgreSQL 15')`, admin15)
	var own16 string
	for _, im := range restorerunner.OlymposImages() {
		if im.Engine == "postgresql" && im.Line == "16" {
			own16 = im.Image
		}
	}
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	run := e.queue()
	e.claimAndRun(run)
	if st, _, msg, _ := e.status(run); st != "succeeded" {
		t.Fatalf("%s %q\nlogs:\n%s", st, msg, e.logs)
	}
	if got := e.str(`SELECT image || '|' || line || '|' || server_version FROM restore_test_runs WHERE id = $1`, run); got != own16+"|16|15.4" {
		t.Fatalf("image|line|server_version: %s, want %s|16|15.4", got, own16)
	}
	if starts := e.runners.startCalls(); len(starts) != 1 || starts[0].msg.GetImage() != own16 {
		t.Fatalf("StartServer: %d calls", len(starts))
	}
	var res backup.RestoreResult
	var raw []byte
	e.scan(&raw, `SELECT result FROM restore_test_runs WHERE id = $1`, run)
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Notes, newerDumpNote(16, "15.4")) {
		t.Fatalf("notes: %q", res.Notes)
	}

	// The same pg_dump as the server: its own line, and no note.
	e.sidecar = func(m map[string]any) {
		m["server_version"] = "15.4"
		m["details"].(map[string]any)["pg_dump_major"] = 15
	}
	e.backupOf([]byte("pg-dump-bytes-15"), "", "shop")
	run = e.queue()
	e.claimAndRun(run)
	if got := e.str(`SELECT status || '|' || image || '|' || line FROM restore_test_runs WHERE id = $1`, run); got != "succeeded|"+admin15+"|15" {
		t.Fatalf("pg_dump 15: %s", got)
	}
	e.scan(&raw, `SELECT result FROM restore_test_runs WHERE id = $1`, run)
	if strings.Contains(string(raw), "pg_dump") {
		t.Fatalf("a note for a dump of the server's own major: %s", raw)
	}
}

// The sidecar's details.databases is PostgreSQL's list of names; a
// ClickHouse logical backup writes how many databases it holds there
// (found in the lab: the test failed with "the manifest is not valid
// JSON"). Only a list is read; a list of something else is refused.
func TestReadTestSidecarDatabases(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		details string
		want    []string
		err     string
	}{
		{`{"databases":["postgres","shop"]}`, []string{"postgres", "shop"}, ""},
		{`{"databases":2,"tables":5}`, []string{}, ""},
		{`{}`, []string{}, ""},
		{`{"databases":[1,2]}`, nil, "the manifest's databases are not a list of names"},
	} {
		b := &memBlobs{}
		id := uuid.New()
		src := &backup.RestoreSource{BlobPath: "p/" + id.String() + ".tar", CopyRunID: id}
		b.put(backup.ManifestPath(src.BlobPath, id), []byte(`{"server_version":"25.8.33.6","details":`+c.details+`}`))
		s, err := readTestSidecar(ctx, b, src)
		switch {
		case c.err != "":
			if err == nil || err.Error() != c.err {
				t.Errorf("%s: %v, want %q", c.details, err, c.err)
			}
		case err != nil:
			t.Errorf("%s: %v", c.details, err)
		case s.ServerVersion != "25.8.33.6" || !slices.Equal(s.Databases, c.want):
			t.Errorf("%s: %+v, want databases %v", c.details, s, c.want)
		}
	}
}

// The sidecar's details.pg_dump_major is the major of the pg_dump that
// wrote a PostgreSQL backup; 0 when the manifest has none (ClickHouse).
func TestReadTestSidecarDumpMajor(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		details string
		want    int
	}{
		{`{"databases":["shop"],"pg_dump_major":16}`, 16},
		{`{"databases":2}`, 0},
	} {
		b := &memBlobs{}
		id := uuid.New()
		src := &backup.RestoreSource{BlobPath: "p/" + id.String() + ".zip", CopyRunID: id}
		b.put(backup.ManifestPath(src.BlobPath, id), []byte(`{"server_version":"15.4","details":`+c.details+`}`))
		s, err := readTestSidecar(ctx, b, src)
		if err != nil || s.Details.PgDumpMajor != c.want {
			t.Errorf("%s: %+v %v, want pg_dump_major %d", c.details, s, err, c.want)
		}
	}
}

// Final fix wave (found again in the lab): a queued test whose job was
// deleted, disabled or paused, or whose cluster was revoked, since it was
// queued is cancelled at the claim, never started; another job's test is
// claimed.
func TestClaimCancelsTestsOfGoneJobs(t *testing.T) {
	for _, c := range []struct{ change, want string }{
		{`UPDATE backup_jobs SET deleted_at = now() WHERE id = $1`, "the job was deleted"},
		{`UPDATE backup_jobs SET enabled = false WHERE id = $1`, "the job is disabled"},
		{`UPDATE backup_jobs SET paused_reason = 'target_gone' WHERE id = $1`, "the job is paused (target_gone)"},
		{`UPDATE clusters SET status = 'revoked' WHERE id = (SELECT t.cluster_id FROM backup_jobs j JOIN targets t ON t.id = j.target_id WHERE j.id = $1)`,
			"the job's cluster was revoked"},
	} {
		t.Run(c.want, func(t *testing.T) {
			e := newWorkerEnv(t)
			ctx := context.Background()
			e.backupOf([]byte("pg-dump-bytes"), "", "shop")
			run := e.queue()
			e.exec(c.change, e.job)
			id, err := e.w.ClaimTest(ctx)
			if err != nil || id != uuid.Nil {
				t.Fatalf("claim: %v %v, want none", id, err)
			}
			st, _, msg, _ := e.status(run)
			if st != "cancelled" || msg != c.want {
				t.Fatalf("%s %q, want cancelled %q", st, msg, c.want)
			}
			if n := len(e.runners.startCalls()); n != 0 {
				t.Fatalf("%d StartServers", n)
			}
		})
	}
}

// ---------------------------------------------------------------- fix wave

// resultOf is the stored result of a run.
func (e *workerEnv) resultOf(run uuid.UUID) backup.RestoreResult {
	e.t.Helper()
	var raw []byte
	e.scan(&raw, `SELECT result FROM restore_test_runs WHERE id = $1`, run)
	var res backup.RestoreResult
	if err := json.Unmarshal(raw, &res); err != nil {
		e.t.Fatalf("result %s: %v", raw, err)
	}
	return res
}

// Ruling P22: a PostgreSQL database with tables of which none was read
// was not tested: the test fails, with what stopped it and what to do,
// whatever this test server cannot test. A partly tested run still read a
// table of every database (TestPartlyTested).
func TestNothingTestedFails(t *testing.T) {
	for _, c := range []struct {
		name, itemError, hint string
	}{
		{"an extension the image lacks", `pg_restore: error: could not execute query: ERROR:  extension "postgis" is not available`,
			"approve an image that has it"},
		{"an extension the test user may not create",
			`pg_restore: error: could not execute query: ERROR:  permission denied to create extension "pg_stat_statements"`, "as_superuser"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newWorkerEnv(t)
			e.backupOf([]byte("pg-dump-bytes"), "", "shop")
			e.engine.itemError, e.engine.check = c.itemError, "missing"
			run := e.queue()
			e.claimAndRun(run)
			st, _, msg, partly := e.status(run)
			if st != "failed" || partly || !strings.Contains(msg, "nothing in shop could be tested") || !strings.Contains(msg, c.hint) {
				t.Fatalf("%s partly=%v %q", st, partly, msg)
			}
			// What stopped the restore, not the check's count of what it then
			// missed (found in the lab).
			if strings.Contains(msg, "check:") {
				t.Fatalf("the reason quotes the check: %q", msg)
			}
			if n := e.outboxCount(notify.RestoreTestFailed, notify.RestoreTestFailed+":"+run.String()); n != 1 {
				t.Fatalf("%d restore_test.failed", n)
			}
		})
	}
	// A database the restore never reached (pg_restore's first failure ends
	// the restore) was not tested either.
	t.Run("a database after the one that stopped", func(t *testing.T) {
		e := newWorkerEnv(t)
		e.backupOf([]byte("pg-dump-bytes"), "", "shop", "crm")
		e.engine.itemError, e.engine.stopFirst = `pg_restore: error: could not execute query: ERROR:  extension "postgis" is not available`, true
		run := e.queue()
		e.claimAndRun(run)
		st, _, msg, partly := e.status(run)
		if st != "failed" || partly || !strings.Contains(msg, "nothing in crm could be tested") || strings.Contains(msg, "nothing in shop") {
			t.Fatalf("%s partly=%v %q", st, partly, msg)
		}
	})
}

// Ruling P23: a table the check did not read because the time ran out
// fails the test as the maximum duration does, from the table results
// alone (the PostgreSQL check stops by the wall clock and the server's
// statement_timeout, which can come before the test's own deadline).
func TestTimeUpTableFails(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.check = "timeup"
	run := e.queue()
	e.claimAndRun(run)
	st, _, msg, partly := e.status(run)
	if st != "failed" || partly || msg != "took longer than 6h0m0s" {
		t.Fatalf("%s partly=%v %q", st, partly, msg)
	}
}

// Minor 6: a table not read because its name is ambiguous in the table of
// contents makes the test partly tested, not a plain pass.
func TestAmbiguousTablePartlyTested(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.check = "ambiguous"
	run := e.queue()
	e.claimAndRun(run)
	st, _, msg, partly := e.status(run)
	if st != "succeeded" || !partly || !strings.Contains(msg, "ambiguous") {
		t.Fatalf("%s partly=%v %q", st, partly, msg)
	}
}

// Ruling P24: a restore that fails on what only a superuser may do, as the
// default test user, says to test as the superuser; as the superuser, it
// does not.
func TestSuperuserHintOnPermissionError(t *testing.T) {
	for _, c := range []struct {
		name, itemError string
		asSuperuser     bool
		hint            bool
	}{
		{"an event trigger", `pg_restore: error: could not execute query: ERROR:  permission denied to create event trigger "audit"`, false, true},
		{"a must-be-superuser error", `pg_restore: error: could not execute query: ERROR:  must be superuser to create FOR ALL TABLES publication`, false, true},
		{"an insufficient privilege by its code", `pg_restore: error: could not execute query: ERROR:  nope (SQLSTATE 42501)`, false, true},
		{"as the superuser", `pg_restore: error: could not execute query: ERROR:  permission denied for table orders`, true, false},
		{"another error", `pg_restore: error: could not execute query: ERROR:  syntax error`, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newWorkerEnv(t)
			e.backupOf([]byte("pg-dump-bytes"), "", "shop")
			if c.asSuperuser {
				o := defaultOption()
				o["as_superuser"] = true
				e.setOption(o)
			}
			e.engine.itemError = c.itemError
			run := e.queue()
			e.claimAndRun(run)
			st, _, msg, partly := e.status(run)
			if st != "failed" || partly || strings.Contains(msg, "as_superuser") != c.hint {
				t.Fatalf("%s partly=%v %q, want the hint %v", st, partly, msg, c.hint)
			}
		})
	}
}

// Ruling P25: a test server that stops after it was ready (its container
// exited, as when it runs out of memory or disk) fails the test with what
// the runner said, not the restore's own error, which would blame the
// backup. The runner reports it after its next look at the containers, so
// a lost connection waits a moment for it; a runner that went away
// meanwhile is "the runner went away". A full disk (disk_full: the run's
// volume at its quota) and memory (oom_killed) are a sentence of their
// own, with what the server had; the restore's own error stays in the
// notes.
func TestServerStoppedMidRestore(t *testing.T) {
	const lost = "pg_restore: error: error returned by PQputCopyData: server closed the connection unexpectedly"
	for _, c := range []struct {
		name  string
		after time.Duration // when the runner reports, or goes away, after the restore's failure
		code  string        // ServerFailed{code}; "" the runner goes away
		want  string        // "memory": the oom_killed sentence, with limits()'s memory
		exact bool
	}{
		{"reported before the restore failed", 0, "container_exited", "the test server stopped: its container exited (container_exited)", true},
		{"reported after the restore failed", 300 * time.Millisecond, "container_exited",
			"the test server stopped: its container exited (container_exited)", true},
		{"the disk is full", 300 * time.Millisecond, "disk_full", diskFull90, true},
		{"out of memory", 0, "oom_killed", "memory", true},
		{"the runner went away after the restore failed", 300 * time.Millisecond, "", testRunnerLostMessage, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newWorkerEnv(t)
			e.w.Heartbeat = time.Hour // only the outcome's own look sees the runner go
			e.backupOf([]byte("pg-dump-bytes"), "", "shop")
			want := c.want
			if want == "memory" {
				l, err := e.w.limits(context.Background(), &testRun{runnerID: e.runner, least: 13 * 4})
				if err != nil {
					t.Fatal(err)
				}
				want = fmt.Sprintf("The test server ran out of memory: it had %s, half the runner's memory "+
					"(at most 8 GiB, within cap_memory_bytes).", backup.HumanBytes(l.GetMemoryBytes()))
			}
			run := e.queue()
			report := func() {
				if c.code != "" {
					e.hooks.Failed(context.Background(), e.runner, &pb.ServerFailed{RunId: run.String(), Code: c.code})
				} else {
					e.runners.setConnected(e.runner, false)
				}
			}
			e.engine.restoreErr = lost
			e.engine.during = func() {
				if c.after == 0 {
					report()
					return
				}
				time.AfterFunc(c.after, report)
			}
			e.claimAndRun(run)
			st, _, msg, _ := e.status(run)
			if st != "failed" || (c.exact && msg != want) || (!c.exact && !strings.HasPrefix(msg, want)) {
				t.Fatalf("%s %q, want %q", st, msg, want)
			}
			if c.code != "" {
				if res := e.resultOf(run); !strings.Contains(strings.Join(res.Notes, " "), "server closed the connection unexpectedly") {
					t.Fatalf("the restore's own error is not kept: %v", res.Notes)
				}
			}
		})
	}
	// A lost connection with no word from a runner that is still there is
	// the restore's own failure, after the wait.
	t.Run("no word from the runner", func(t *testing.T) {
		e := newWorkerEnv(t)
		e.w.settleTimeout = 200 * time.Millisecond
		e.backupOf([]byte("pg-dump-bytes"), "", "shop")
		e.engine.restoreErr = lost
		run := e.queue()
		e.claimAndRun(run)
		if st, _, msg, _ := e.status(run); st != "failed" || !strings.Contains(msg, "server closed the connection unexpectedly") {
			t.Fatalf("%s %q", st, msg)
		}
	})
}

// Minor 10: the back-off of a test the claim cancels is dropped, and so is
// one left behind by a test that ended elsewhere, once it is long past; a
// test that keeps going back to the queue keeps doubling its wait.
func TestBackoffPruned(t *testing.T) {
	e := newWorkerEnv(t)
	ctx := context.Background()
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	run := e.queue()
	e.w.noteRequeue(run, "busy")
	gone := uuid.New()
	e.w.noteRequeue(gone, "busy")
	e.w.mu.Lock()
	e.w.backoff[gone].until = time.Now().Add(-time.Hour)
	e.w.mu.Unlock()
	e.exec(`UPDATE backup_jobs SET enabled = false WHERE id = $1`, e.job)
	if id, err := e.w.ClaimTest(ctx); err != nil || id != uuid.Nil {
		t.Fatalf("claim: %v %v", id, err)
	}
	e.w.mu.Lock()
	n := len(e.w.backoff)
	e.w.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d back-offs left", n)
	}
	if st, _, _, _ := e.status(run); st != "cancelled" {
		t.Fatalf("status %s", st)
	}
}

// The events of a run link to its place in the restore test history.
func TestTestEventLinks(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	link := func(eventType string, run uuid.UUID) string {
		var l string
		e.scan(&l, `SELECT payload->>'link' FROM outbox WHERE event_type = $1 AND idempotency_key = $2`, eventType, eventType+":"+run.String())
		return l
	}
	want := func(run uuid.UUID) string {
		return "/backups/restore-tests?job=" + e.job.String() + "&run=" + run.String()
	}
	// failed, and cleanup_failed (the removal is not confirmed).
	e.runners.onStart = "failed:image_pull"
	e.runners.onStop = "silent"
	run := e.queue()
	e.claimAndRun(run)
	if got := link(notify.RestoreTestFailed, run); got != want(run) {
		t.Fatalf("failed: link %q, want %q", got, want(run))
	}
	if got := link(eventCleanupFailed, run); got != want(run) {
		t.Fatalf("cleanup_failed: link %q, want %q", got, want(run))
	}
	e.runners.onStart = ""
	e.hooks.Removed(context.Background(), e.runner, &pb.ServerRemoved{RunId: run.String()})
	// cleanup_abandoned (the runner is revoked while the test runs).
	e.engine.during = func() { e.exec(`UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, e.runner) }
	run = e.queue()
	e.claimAndRun(run)
	if got := link(notify.RestoreTestCleanupAbandoned, run); got != want(run) {
		t.Fatalf("cleanup_abandoned: link %q, want %q", got, want(run))
	}
}

// A test whose image cannot be chosen records the reason without the
// sentinel's prefix: the one line the jobs table shows is cut, and the rest
// names the line and what to do.
func TestImageFailureWithoutSentinel(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	run := e.queue()
	const pinned = "postgres@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	e.exec(`UPDATE backup_jobs SET restore_test = jsonb_set(restore_test, '{image}', to_jsonb($2::text)) WHERE id = $1`, e.job, pinned)
	e.claimAndRun(run)
	st, _, msg, _ := e.status(run)
	if want := pinned + " is not approved for PostgreSQL 16"; st != "failed" || msg != want {
		t.Fatalf("%s %q, want failed %q", st, msg, want)
	}
	if len(e.runners.startCalls()) != 0 {
		t.Fatal("a server was started without an image")
	}
}

func TestWithoutSentinel(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("%w: PostgreSQL 15 has no approved image (Settings › Restore runners)", ErrNoImage), "PostgreSQL 15 has no approved image (Settings › Restore runners)"},
		{fmt.Errorf("%w: x is not approved for ClickHouse 24.8", ErrImageNotApproved), "x is not approved for ClickHouse 24.8"},
		{ErrNoImage, "no image for this version"},
		{errors.New("something else: no image for this version"), "something else: no image for this version"},
	} {
		if got := withoutSentinel(c.err); got != c.want {
			t.Errorf("withoutSentinel(%q) = %q, want %q", c.err, got, c.want)
		}
	}
}

// The phase a test failed in is kept in its progress (failed_phase), for
// every phase the worker fails in, and survives the server's removal,
// which overwrites the phase itself with "remove" (found in the
// v0.7.0-rc.1 lab: a damaged copy showed Backup verified as passed). A
// restore that failed before any database (a failed globals.sql is not
// one) is the restore's failure, though the worker reports it in the
// checks, and so is one stopped in PostgreSQL's roles ("globals"); a
// passed test has none.
func TestFailedPhaseRecorded(t *testing.T) {
	cases := []struct {
		name, want, phase string
		setup             func(e *workerEnv)
	}{
		{"start, no image", "start", "start", func(e *workerEnv) {
			e.exec(`UPDATE backup_jobs SET restore_test = jsonb_set(restore_test, '{image}', to_jsonb($2::text)) WHERE id = $1`, e.job,
				"postgres@sha256:"+strings.Repeat("0", 64))
		}},
		{"start, server failed", "start", "", func(e *workerEnv) { e.runners.onStart = "failed:image_pull" }},
		{"verify", "verify", "remove", nil},
		{"check", "check", "remove", func(e *workerEnv) { e.engine.prepErr = "permission denied to create role" }},
		{"restore, an error before any database", "restore", "remove", func(e *workerEnv) { e.engine.earlyErr = "pg_restore: error: input file is too short" }},
		{"restore, took too long", "restore", "remove", func(e *workerEnv) {
			o := defaultOption()
			o["max_duration_seconds"] = 1
			e.setOption(o)
			e.engine.block, e.engine.started = make(chan struct{}), make(chan struct{})
		}},
		{"restore, globals.sql failed before any database", "restore", "remove", func(e *workerEnv) {
			o := defaultOption()
			o["as_superuser"] = true
			e.setOption(o)
			e.engine.globalsErr = `ERROR:  role "app" already exists`
		}},
		{"restore, stopped in globals", "restore", "remove", func(e *workerEnv) {
			o := defaultOption()
			o["max_duration_seconds"] = 1
			e.setOption(o)
			e.engine.phase = "globals"
			e.engine.block, e.engine.started = make(chan struct{}), make(chan struct{})
		}},
		{"checks", "checks", "remove", func(e *workerEnv) { e.engine.check = "missing" }},
		{"checks, the restore failed after a database", "checks", "remove", func(e *workerEnv) {
			e.engine.restoreErr = "pg_restore: error: could not write to file: No space left on device"
		}},
		{"passed", "", "remove", func(*workerEnv) {}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newWorkerEnv(t)
			if c.setup == nil { // the damaged copy
				e.backupOf([]byte("pg-dump-bytes"), strings.Repeat("ab", 32), "shop")
			} else {
				e.backupOf([]byte("pg-dump-bytes"), "", "shop")
				c.setup(e)
			}
			run := e.queue()
			e.claimAndRun(run)
			st, _, msg, _ := e.status(run)
			if want := map[bool]string{true: "succeeded", false: "failed"}[c.want == ""]; st != want {
				t.Fatalf("status %s %q, want %s\nlogs:\n%s", st, msg, want, e.logs)
			}
			got := e.str(`SELECT coalesce(progress->>'failed_phase', '') || '|' || coalesce(progress->>'phase', '') FROM restore_test_runs WHERE id = $1`, run)
			if c.phase == "" {
				got = got[:strings.Index(got, "|")+1]
			}
			if want := c.want + "|" + c.phase; got != want {
				t.Fatalf("failed_phase|phase %q, want %q (error %q)", got, want, msg)
			}
		})
	}
}
