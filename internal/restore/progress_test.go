package restore

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// A progress write the client gave up on still runs in the database:
// pgx's default context handling only ends the client's wait (a deadline
// on the socket) and sends no cancel request, so the UPDATE already sent
// goes on. When it runs after a later write of the same writer, it must
// not put the older progress back. The worker stops the heartbeat
// (cancelling the write in flight) right before its last write; a test
// that failed fast, while the first write ("start") was still in flight,
// then showed failed_phase "" and phase "start" (TestFailedPhaseRecorded,
// twice in CI).
func TestStaleProgressWriteLoses(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	run := e.queue()
	e.exec(`UPDATE restore_test_runs SET status = 'running' WHERE id = $1`, run)
	checkStaleProgressWrite(t, e.db, "restore_test_runs", e.w.progressConf(), run, true)
	// The fields that order the writes stay out of the API.
	r, err := LoadTestRun(context.Background(), e.db, run)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(r.Progress); !strings.Contains(s, `"failed_phase"`) || strings.Contains(s, `"writer"`) || strings.Contains(s, `"seq"`) {
		t.Fatalf("progress in the API: %s", s)
	}
}

// checkStaleProgressWrite holds the first progress write of the row id of
// table in the database (a statement trigger waits on an advisory lock the
// test holds), cancels it as the worker's stopHB does, writes newer
// progress, then lets the held write run: the newer progress must stay.
// failed also records a failed phase (a restore test's).
func checkStaleProgressWrite(t *testing.T, db *store.DB, table string, c progressConf, id uuid.UUID, failed bool) {
	t.Helper()
	ctx := context.Background()
	const lock = 4242
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// The first UPDATE of table from now on waits for the lock before it
	// touches a row; later ones pass. It ignores the cancel request pgx
	// sends when it closes the connection whose wait it gave up on: that
	// request goes over a new connection, after the client stopped
	// waiting, and races the statement; here the statement wins it, as it
	// does when the cancel lands after the statement ran.
	exec(`CREATE SEQUENCE progress_hold_seq`)
	exec(`CREATE FUNCTION progress_hold() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF nextval('progress_hold_seq') = 1 THEN
				LOOP
					BEGIN
						PERFORM pg_advisory_xact_lock(4242);
						EXIT;
					EXCEPTION WHEN query_canceled THEN
						NULL;
					END;
				END LOOP;
			END IF;
			RETURN NULL;
		END $$`)
	exec(`CREATE TRIGGER progress_hold BEFORE UPDATE ON ` + table + ` FOR EACH STATEMENT EXECUTE FUNCTION progress_hold()`)
	holder, err := db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_lock($1)`, lock); err != nil {
		t.Fatal(err)
	}
	held := true
	defer func() {
		if held {
			_, _ = holder.Exec(ctx, `SELECT pg_advisory_unlock($1)`, lock)
		}
	}()
	// waitFor waits up to 10 s for the count of the query to be want.
	waitFor := func(what, sql string, want int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			var n int
			if err := db.QueryRow(ctx, sql).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: still %d after 10 s, want %d", what, n, want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waiting := `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND wait_event = 'advisory'`

	c.heartbeat, c.every = time.Hour, time.Millisecond // the first write only
	stopped := make(chan error, 1)
	p := newProgressWriter(c, id, func(err error) { stopped <- err })
	p.phase("start")
	hbCtx, stopHB := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { p.run(hbCtx); close(done) }()
	waitFor("the first write held", waiting, 1)

	// The worker's end: the heartbeat stops (the held write's client gives
	// up), then the last progress is written.
	stopHB()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the writer did not stop with its write held")
	}
	if failed {
		p.failedPhase("verify")
	}
	p.phase("remove")
	if r := p.flush(ctx); r != written {
		t.Fatalf("the last write: %v, want written", r)
	}

	// The held write runs now, after the last one.
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_unlock($1)`, lock); err != nil {
		t.Fatal(err)
	}
	held = false
	waitFor("the held write done", waiting, 0)
	waitFor("the held write done", `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
		AND pid <> pg_backend_pid() AND state = 'active' AND query LIKE 'UPDATE `+table+`%'`, 0)

	var got string
	if err := db.QueryRow(ctx, `SELECT coalesce(progress->>'failed_phase', '') || '|' || coalesce(progress->>'phase', '') FROM `+table+` WHERE id = $1`, id).
		Scan(&got); err != nil {
		t.Fatal(err)
	}
	want := "|remove"
	if failed {
		want = "verify|remove"
	}
	if got != want {
		t.Fatalf("failed_phase|phase %q after the held write ran, want %q: an older write overwrote a newer one", got, want)
	}
	select {
	case err := <-stopped:
		t.Fatalf("the writer stopped the work: %v", err)
	default:
	}
}
