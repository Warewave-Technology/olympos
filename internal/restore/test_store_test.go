package restore

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/targetid"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

func TestEstimateBytes(t *testing.T) {
	for _, c := range []struct {
		engine string
		native bool
		want   int64
	}{
		{"postgresql", false, 4000},
		{"clickhouse", false, 3000},
		{"clickhouse", true, 1500},
	} {
		if got := estimateBytes(c.engine, c.native, 1000); got != c.want {
			t.Errorf("%s native=%v: %d, want %d", c.engine, c.native, got, c.want)
		}
	}
}

// What a test needs comes from what its databases held on disk; without
// that, from the copy's size, as before.
func TestNeedOf(t *testing.T) {
	size := func(n int64) *int64 { return &n }
	for _, c := range []struct {
		name            string
		engine          string
		native          bool
		copy            int64
		source          *int64
		expected, least int64
	}{
		{"postgresql, unknown", "postgresql", false, gib, nil, 4 * gib, 4 * gib},
		{"postgresql", "postgresql", false, 10 * gib, size(30 * gib), 32 * gib, 32 * gib},
		{"postgresql, compresses well", "postgresql", false, gib, size(30 * gib), 32 * gib, 4 * gib},
		{"clickhouse, unknown", "clickhouse", false, gib, nil, 3 * gib, 3 * gib},
		{"clickhouse", "clickhouse", false, gib, size(10 * gib), 20 * gib, 10 * gib},
		{"clickhouse, native, unknown", "clickhouse", true, 2 * gib, nil, 3 * gib, 3 * gib},
		{"clickhouse, native", "clickhouse", true, 40 * gib, size(10 * gib), 10 * gib, 10 * gib},
		{"a database that holds nothing", "clickhouse", false, gib, size(0), 0, 0},
	} {
		got := needOf(c.engine, c.native, c.copy, c.source)
		if got.expected != c.expected || got.least != c.least || got.source != c.source {
			t.Errorf("%s: %+v, want %d and %d", c.name, got, c.expected, c.least)
		}
		if got.least > got.expected {
			t.Errorf("%s: least above expected", c.name)
		}
	}
}

// The size is that of the databases the job tests, and is known only when
// the backup recorded each of them.
func TestSourceOf(t *testing.T) {
	sizes := map[string]int64{"shop": 5, "crm": 7, "empty": 0}
	for _, c := range []struct {
		name   string
		sizes  map[string]int64
		tested []string
		want   int64 // -1: not known
		n      int
	}{
		{"all", sizes, nil, 12, 3},
		{"one", sizes, []string{"crm"}, 7, 1},
		{"one that holds nothing", sizes, []string{"empty"}, 0, 1},
		{"one the backup does not have", sizes, []string{"crm", "new"}, -1, 0},
		{"not recorded", nil, []string{"crm"}, -1, 0},
	} {
		got, n := sourceOf(c.sizes, c.tested)
		if (got == nil) != (c.want < 0) || got != nil && *got != c.want || n != c.n {
			t.Errorf("%s: %v %d, want %d %d", c.name, got, n, c.want, c.n)
		}
	}
}

// A queued test records what it needs from the size of the databases its
// job tests, read from the run that wrote the copy: a repair's own.
func TestQueueUsesTheDatabasesSize(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	queue := func() (estimate int64, least, source *int64) {
		t.Helper()
		f.exec(`UPDATE restore_test_runs SET status = 'cancelled', finished_at = now() WHERE status = 'queued'`)
		var id uuid.UUID
		if err := store.Tx(ctx, f.db, func(tx pgx.Tx) error {
			var err error
			id, err = QueueTestRun(ctx, tx, f.job, TestTriggerManual, nil, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.db.QueryRow(ctx, `SELECT estimate_bytes, least_bytes, source_bytes FROM restore_test_runs WHERE id = $1`, id).
			Scan(&estimate, &least, &source); err != nil {
			t.Fatal(err)
		}
		return estimate, least, source
	}
	f.sizes = map[string]int64{"shop": 30 * gib, "crm": 3 * gib}
	f.run(4*time.Hour, "succeeded", "manual", nil, testCopy{f.a, "succeeded", 2 * gib})
	if est, least, source := queue(); est != 35*gib || least == nil || *least != 8*gib || source == nil || *source != 33*gib {
		t.Fatalf("all databases: %d %v %v", est, least, source)
	}
	f.exec(`UPDATE backup_jobs SET restore_test = jsonb_set(restore_test, '{databases}', '["crm"]') WHERE id = $1`, f.job)
	if est, least, source := queue(); est != 5*gib || least != nil || source == nil || *source != 3*gib {
		t.Fatalf("one database: %d %v %v, want its own size, and no other least", est, least, source)
	}
	repaired := f.run(3*time.Hour, "partial", "manual", nil, testCopy{f.a, "failed", 0})
	f.sizes = map[string]int64{"shop": 30 * gib, "crm": 4 * gib}
	f.run(2*time.Hour, "succeeded", "manual", &repaired, testCopy{f.a, "succeeded", 2 * gib})
	if est, _, source := queue(); est != 6*gib || source == nil || *source != 4*gib {
		t.Fatalf("a repair's copy: %d %v", est, source)
	}
	f.exec(`UPDATE backup_jobs SET restore_test = jsonb_set(restore_test, '{databases}', '["new"]') WHERE id = $1`, f.job)
	if est, least, source := queue(); est != 8*gib || least != nil || source != nil {
		t.Fatalf("a database the backup did not record: %d %v %v, want the copy × 4", est, least, source)
	}
	// A backup from before the sizes were recorded, and an option that is off.
	f.sizes = nil
	f.run(time.Hour, "succeeded", "manual", nil, testCopy{f.a, "succeeded", gib})
	f.exec(`UPDATE backup_jobs SET restore_test = NULL WHERE id = $1`, f.job)
	if est, least, source := queue(); est != 4*gib || least != nil || source != nil {
		t.Fatalf("an old backup: %d %v %v", est, least, source)
	}
}

// testFixture is a PostgreSQL job on a prod cluster writing to two
// destinations.
type testFixture struct {
	t       *testing.T
	db      *store.DB
	job     uuid.UUID
	a, b    uuid.UUID // destinations
	channel uuid.UUID
	// objects, when set, makes the runs run inserts native ones.
	objects *int
	// sizes, when set, is the source_sizes of the runs run inserts.
	sizes map[string]int64
}

func newTestFixture(t *testing.T) *testFixture {
	f := &testFixture{t: t, db: testutil.DB(t)}
	var cluster uuid.UUID
	f.scan(&cluster, `INSERT INTO clusters (name, labels, status, last_seen_at) VALUES ('prod', '{"env":"prod"}', 'online', now()) RETURNING id`)
	target := targetid.Compute(cluster.String(), "shop", "orders-pg", 5432)
	f.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine) VALUES ($1, $2, 'shop', 'orders-pg', 5432, 'postgresql')`, target, cluster)
	f.scan(&f.a, `INSERT INTO destinations (name, account, container, prefix, auth) VALUES ('a', 'acct', 'a', 'p', 'managed_identity') RETURNING id`)
	f.scan(&f.b, `INSERT INTO destinations (name, account, container, prefix, auth) VALUES ('b', 'acct', 'b', 'p', 'managed_identity') RETURNING id`)
	f.scan(&f.channel, `INSERT INTO notification_channels (slack_channel_id, name) VALUES ('C1', 'backups') RETURNING id`)
	f.scan(&f.job, `INSERT INTO backup_jobs (target_id, destination_id, cron, timezone, notify_channel_id, enabled, restore_test)
		VALUES ($1, $2, '0 2 * * *', 'UTC', $3, true, '{"cron":"0 4 * * 0","timezone":"UTC","databases":[],"max_duration_seconds":21600}') RETURNING id`,
		target, f.a, f.channel)
	return f
}

func (f *testFixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *testFixture) scan(dst any, sql string, args ...any) {
	f.t.Helper()
	if err := f.db.QueryRow(context.Background(), sql, args...).Scan(dst); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

type testCopy struct {
	dest   uuid.UUID
	status string
	bytes  int64
}

// run inserts a finished run of the job that started ago before now.
func (f *testFixture) run(ago time.Duration, status, trigger string, repairOf *uuid.UUID, copies ...testCopy) uuid.UUID {
	f.t.Helper()
	id := uuid.New()
	var dests []uuid.UUID
	for _, c := range copies {
		dests = append(dests, c.dest)
	}
	started := time.Now().Add(-ago)
	f.exec(`INSERT INTO backup_runs (id, job_id, trigger, status, started_at, finished_at, blob_path, sha256, bytes, repair_of, destination_ids, objects, source_sizes)
		VALUES ($1, $2, $3, $4, $5, $5, '', '', 1, $6, $7, $8, $9)`, id, f.job, trigger, status, started, repairOf, dests, f.objects, f.sizes)
	for _, c := range copies {
		blob := ""
		if c.status == "succeeded" {
			blob = "p/" + id.String() + "-" + c.dest.String() + ".zip"
		}
		f.exec(`INSERT INTO backup_run_copies (run_id, destination_id, status, blob_path, bytes, sha256, tier) VALUES ($1, $2, $3, $4, $5, 'sum', 'daily')`,
			id, c.dest, c.status, blob, c.bytes)
	}
	return id
}

// Review Focus 5: the test runs on the latest copy that has a succeeded
// entry, a repair's copy included, and never on a dry run or a failed run.
func TestPicksLatestRestorableCopy(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	if _, _, err := latestRestorableCopy(ctx, f.db, f.job); !errors.Is(err, ErrNoBackupToTest) {
		t.Fatalf("no runs: %v", err)
	}
	f.run(72*time.Hour, "succeeded", "manual", nil, testCopy{f.a, "succeeded", 100})
	partial := f.run(48*time.Hour, "partial", "schedule", nil, testCopy{f.a, "failed", 0}, testCopy{f.b, "succeeded", 200})
	repaired := f.run(24*time.Hour, "partial", "schedule", nil, testCopy{f.a, "failed", 0})

	// The latest run has no succeeded copy yet: the older partial run's one
	// succeeded copy.
	src, n, err := latestRestorableCopy(ctx, f.db, f.job)
	if err != nil {
		t.Fatal(err)
	}
	if src.RunID != partial || src.CopyRunID != partial || src.DestinationID != f.b || n != 200 {
		t.Fatalf("a partial run with one succeeded copy: %+v %d", src, n)
	}

	// Its repair wrote the copy; a newer dry run and a newer failed run
	// do not count.
	repair := f.run(23*time.Hour, "succeeded", "schedule", &repaired, testCopy{f.a, "succeeded", 300})
	f.run(time.Hour, "succeeded", "test", nil, testCopy{f.a, "succeeded", 5})
	f.run(30*time.Minute, "failed", "schedule", nil, testCopy{f.a, "failed", 0})
	src, n, err = latestRestorableCopy(ctx, f.db, f.job)
	if err != nil {
		t.Fatal(err)
	}
	if src.RunID != repaired || src.CopyRunID != repair || src.DestinationID != f.a || n != 300 {
		t.Fatalf("a repair's copy of the latest partial run: %+v %d (want run %s copy %s)", src, n, repaired, repair)
	}
}

// With no restorable copy, a scheduled test is recorded as failed ("no
// backup to test") and sends restore_test.failed, once; a manual one
// (Run test now) records nothing and sends nothing (ruling P7).
func TestNoBackupToTest(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	f.run(2*time.Hour, "succeeded", "test", nil, testCopy{f.a, "succeeded", 5})
	f.run(time.Hour, "failed", "schedule", nil, testCopy{f.a, "failed", 0})

	err := store.Tx(ctx, f.db, func(tx pgx.Tx) error {
		_, err := QueueTestRun(ctx, tx, f.job, TestTriggerManual, nil, nil)
		return err
	})
	if !errors.Is(err, ErrNoBackupToTest) {
		t.Fatalf("manual: %v", err)
	}
	var rowsN, eventsN int
	f.scan(&rowsN, `SELECT count(*) FROM restore_test_runs`)
	f.scan(&eventsN, `SELECT count(*) FROM outbox`)
	if rowsN != 0 || eventsN != 0 {
		t.Fatalf("manual: %d rows, %d events", rowsN, eventsN)
	}

	at := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	var id uuid.UUID
	err = store.Tx(ctx, f.db, func(tx pgx.Tx) error {
		var err error
		id, err = QueueTestRun(ctx, tx, f.job, TestTriggerSchedule, &at, nil)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var status, msg, trigger string
	var finished *time.Time
	var backupRun *uuid.UUID
	f.scan(&status, `SELECT status FROM restore_test_runs WHERE id = $1`, id)
	f.scan(&msg, `SELECT error FROM restore_test_runs WHERE id = $1`, id)
	f.scan(&trigger, `SELECT trigger FROM restore_test_runs WHERE id = $1`, id)
	f.scan(&finished, `SELECT finished_at FROM restore_test_runs WHERE id = $1`, id)
	f.scan(&backupRun, `SELECT backup_run_id FROM restore_test_runs WHERE id = $1`, id)
	if status != "failed" || msg != "no backup to test" || trigger != "schedule" || finished == nil || backupRun != nil {
		t.Fatalf("run: %s %q %s %v %v", status, msg, trigger, finished, backupRun)
	}
	rows, err := f.db.Query(ctx, `SELECT channel_id, payload FROM outbox WHERE event_type = $1`, notify.RestoreTestFailed)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
		var ch *uuid.UUID
		var raw []byte
		if err := rows.Scan(&ch, &raw); err != nil {
			t.Fatal(err)
		}
		var p struct {
			Title  string
			Fields map[string]string
			RunID  string `json:"restore_test_run_id"`
		}
		_ = json.Unmarshal(raw, &p)
		if ch == nil || *ch != f.channel || p.Fields["reason"] != "no backup to test" || p.Fields["target"] != "shop/orders-pg" ||
			p.Fields["cluster"] != "prod" || p.RunID != id.String() {
			t.Errorf("event: %v %s", ch, raw)
		}
	}
	if n != 1 {
		t.Fatalf("%d restore_test.failed events", n)
	}
	var others int
	f.scan(&others, `SELECT count(*) FROM outbox WHERE event_type LIKE 'restore.%'`)
	if others != 0 {
		t.Fatalf("%d restore.* events for a test", others)
	}
}

// A queued test records the copy it tests and its disk estimate; a job has
// one active test.
func TestQueueTestRun(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	run := f.run(time.Hour, "succeeded", "schedule", nil, testCopy{f.a, "succeeded", 1000})
	by := uuid.New()
	f.exec(`INSERT INTO principals (id, tenant_id, object_id, upn_snapshot, display_name_snapshot, user_type, account_enabled)
		VALUES ($1, $2, $3, 'ada@contoso.com', 'ada', 'Member', true)`, by, uuid.NewString(), uuid.NewString())
	at := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	var id uuid.UUID
	if err := store.Tx(ctx, f.db, func(tx pgx.Tx) error {
		var err error
		id, err = QueueTestRun(ctx, tx, f.job, "schedule", &at, &by)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var status, trigger string
	var backupRun, copyRun, dest, triggeredBy *uuid.UUID
	var sched *time.Time
	var estimate int64
	if err := f.db.QueryRow(ctx, `SELECT status, trigger, backup_run_id, copy_run_id, destination_id, triggered_by, scheduled_for, estimate_bytes
		FROM restore_test_runs WHERE id = $1`, id).Scan(&status, &trigger, &backupRun, &copyRun, &dest, &triggeredBy, &sched, &estimate); err != nil {
		t.Fatal(err)
	}
	if status != "queued" || trigger != "schedule" || backupRun == nil || *backupRun != run || copyRun == nil || *copyRun != run ||
		dest == nil || *dest != f.a || triggeredBy == nil || *triggeredBy != by || sched == nil || !sched.Equal(at) || estimate != 4000 {
		t.Fatalf("queued: %s %s %v %v %v %v %v %d", status, trigger, backupRun, copyRun, dest, triggeredBy, sched, estimate)
	}
	err := store.Tx(ctx, f.db, func(tx pgx.Tx) error {
		_, err := QueueTestRun(ctx, tx, f.job, "manual", nil, nil)
		return err
	})
	if !errors.Is(err, ErrTestActive) {
		t.Fatalf("a second active test: %v", err)
	}
}

// A native incremental restores its whole chain: the estimate is the sum
// of the chain's copies on the destination, not the incremental's alone.
func TestNativeChainEstimate(t *testing.T) {
	f := newTestFixture(t)
	ctx := context.Background()
	f.exec(`UPDATE targets SET engine = 'clickhouse'`)
	objects := 3
	f.objects = &objects
	full := f.run(48*time.Hour, "succeeded", "schedule", nil, testCopy{f.a, "succeeded", 1000}, testCopy{f.b, "succeeded", 7})
	incr := f.run(24*time.Hour, "succeeded", "schedule", nil, testCopy{f.a, "succeeded", 200})
	cred := func(run uuid.UUID, read []string) {
		scope, _ := json.Marshal(map[string]any{"write": run.String() + "/", "read": read})
		f.exec(`INSERT INTO ingest_credentials (access_key, run_id, kind, scope, fingerprint, expires_at) VALUES ($1, $2, 'backup', $3, 'fp', now())`,
			"AK"+run.String(), run, scope)
	}
	cred(full, []string{})
	cred(incr, []string{full.String() + "/"})

	src, n, err := latestRestorableCopy(ctx, f.db, f.job)
	if err != nil {
		t.Fatal(err)
	}
	if src.CopyRunID != incr || src.DestinationID != f.a || n != 1200 {
		t.Fatalf("chain: %+v %d, want the incremental on a with 1000 + 200 bytes", src, n)
	}
	var id uuid.UUID
	if err := store.Tx(ctx, f.db, func(tx pgx.Tx) error {
		var err error
		id, err = QueueTestRun(ctx, tx, f.job, TestTriggerManual, nil, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var estimate int64
	f.scan(&estimate, `SELECT estimate_bytes FROM restore_test_runs WHERE id = $1`, id)
	if estimate != 1800 {
		t.Fatalf("estimate = %d, want 1200 × 1.5", estimate)
	}
	// An incremental that recorded its size: its own, whatever its chain is.
	f.sizes = map[string]int64{"events": 900}
	last := f.run(time.Hour, "succeeded", "schedule", nil, testCopy{f.a, "succeeded", 50})
	cred(last, []string{full.String() + "/", incr.String() + "/"})
	src, need, err := latestTestNeed(ctx, f.db, f.job, "clickhouse")
	if err != nil || src.CopyRunID != last || need.expected != 900 || need.least != 900 || need.databases != 1 {
		t.Fatalf("an incremental with its size: %+v %+v %v", src, need, err)
	}
}
