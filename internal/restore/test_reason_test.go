package restore

import (
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/notify"
)

// A test's error leaves Olympos (restore_test.failed, the backups report,
// the server log) only as SafeReason (finding 5 of the v0.7 security
// review): pg_restore's own words up to the server's ERROR:, the SQLSTATE
// when there is one, and never quoted text. The review's two examples: a
// COPY that quotes the row value it could not parse, and the RAISE text of
// a function that a CHECK constraint or an index expression calls.
func TestSafeReasonDropsQuotedValues(t *testing.T) {
	const value = "4111-1111-1111-1111"
	const iban = "TR330006100519786457841326"
	for in, want := range map[string]string{
		// The review's first example, as a test's error holds it.
		"the restore failed for shop: pg_restore failed: exit status 1: pg_restore: error: COPY failed for table \"cards\": " +
			"ERROR:  invalid input syntax for type integer: \"" + value + "\"\npg_restore: warning: errors ignored on restore: 1": "the restore failed for shop: pg_restore: error: COPY failed for table",
		// The second: RAISE text from a function a CHECK constraint calls,
		// with a "; " of its own that must not start a segment.
		"the restore failed: pg_restore failed: exit status 1: pg_restore: error: could not execute query: ERROR:  customer " + iban +
			" is over its limit; owner 'Jane'": "the restore failed: pg_restore: error: could not execute query",
		// The same through pgx, which names the SQLSTATE.
		"the check could not run: ERROR: customer " + iban + " is over its limit (SQLSTATE P0001)": "the check could not run (SQLSTATE P0001)",
		// libpq's verbose form puts the SQLSTATE after the severity.
		"create the test user on the test server: ERROR:  42501: permission denied for value " + iban: "create the test user on the test server (SQLSTATE 42501)",
		// A SQLSTATE the server's text makes up is not a known class.
		"the check could not run: ERROR: " + iban + " (SQLSTATE " + iban[:5] + ")": "the check could not run",
		// A partly tested reason keeps its own words, not the server's.
		"partly tested: shop: pg_restore failed: exit status 1: pg_restore: error: could not execute query: ERROR:  extension \"" + value +
			"\" is not available": "partly tested: shop: pg_restore: error: could not execute query",
		// A connection error names the connection in backquotes.
		"the test server check failed: failed to connect to `user=" + value + " database=shop`: 127.0.0.1:5432: server error: FATAL: " +
			"password authentication failed for user \"" + value + "\" (SQLSTATE 28P01)": "the test server check failed (SQLSTATE 28P01)",
		// ClickHouse's server text comes after DB::Exception.
		"the restore failed: CANNOT_PARSE_INPUT_ASSERTION_FAILED: DB::Exception: Cannot parse input: expected ',' before: '" + value + "'": "the restore failed (CANNOT_PARSE_INPUT_ASSERTION_FAILED)",
		// The client's own code and name; its message is not shown.
		"the restore failed: restore shop.t: clickhouse-client failed: exit status 1: Code: 27 (CANNOT_PARSE_INPUT_ASSERTION_FAILED); " +
			"the client's message is not shown, as it may quote rows of the backup": "the restore failed: Code: 27 (CANNOT_PARSE_INPUT_ASSERTION_FAILED)",
		// What a database that could not be tested stopped on.
		"nothing in shop could be tested: pg_restore failed: exit status 1: pg_restore: error: could not execute query: ERROR:  extension \"" +
			value + "\" is not available; approve an image that has it (Settings › Restore runners)": "nothing in shop could be tested: pg_restore: error: could not execute query",
		// Olympos's words before another system's error are kept; the error is not.
		"open the backup's destination: GET https://blob.example/" + value + ": 403": "open the backup's destination",
		// Text Olympos does not know is never shown.
		value + " is not a valid card":       safeReasonFallback,
		"ERROR:  " + value + " is not valid": safeReasonFallback,
		"":                                   "",
	} {
		got := SafeReason(in)
		if got != want {
			t.Errorf("SafeReason(%q)\n got %q\nwant %q", in, got, want)
		}
		for _, leak := range []string{value, iban, "Jane", `"`, "`"} {
			if strings.Contains(got, leak) {
				t.Errorf("SafeReason(%q) = %q holds %q", in, got, leak)
			}
		}
	}
}

// Olympos's own sentences pass through unchanged: the reasons it writes
// itself are what an alert and a report must say.
func TestSafeReasonKeepsOwnSentences(t *testing.T) {
	r := &testRun{engine: "postgresql", diskBytes: 3 << 30, memoryBytes: 2 << 30, opt: backup.RestoreTestOption{MaxDurationSeconds: 3600}}
	own := []string{
		stoppedSentence("disk_full", r),
		stoppedSentence("oom_killed", r),
		stoppedSentence("image_unsupported", r),
		diskFullSentence(5<<30, nil),
		// Up to v0.11.0; stored results keep it.
		"The test server ran out of disk: it had 1.1 GiB, the backup's size × 4 plus 10% (at least 1 GiB). This backup restores larger than Olympos estimates.",
		classifyOutcome("x", true, errTookTooLong, true, false, time.Hour),
		testReapedMessage, testRunnerLostMessage, testInterruptedMessage, leaseMessage(3 * time.Minute),
		"interrupted: the runner went away, and the test server's removal was not confirmed",
		"the test server stopped: the runner reported container_exited",
		"the test server stopped: the runner removed it",
		"PostgreSQL 18 has no approved image (Settings › Restore runners)",
		"registry.example/pg:16 is not approved for PostgreSQL 16",
		"PostgreSQL 9.6 is not supported",
		"nothing in shop could be tested: none of its 4 tables was read",
		"nothing in shop could be tested: the restore stopped before it",
		"the check failed for shop: 2 tables could not be read or do not match the backup",
		"the restore left out every table",
		"the backup copy is corrupted: its SHA-256 is aa, the backup recorded bb",
		"the backup copy does not match its manifest: its SHA-256 is aa, the manifest records bb; nothing was written to the target",
		"the copy has no recorded SHA-256, so it cannot be verified",
		"the backup cannot be restored: the chain is broken",
		"the backup lists no databases",
		ErrNoBackupToTest.Error(),
		"restore tests are for PostgreSQL and ClickHouse",
		noInspectorMessage("mysql"),
		errNativeIngestOff,
		"the test ended elsewhere",
		"the restore was stopped",
		"the checks were stopped",
		"the test server was not ready within 5m0s",
		"the runner could not start the test server: image_pull",
		"the runner removed the test server before it was ready",
		"internal error: could not choose the image",
		"did not start: no server started it within 6h0m0s",
		"missed: superseded by a later activation",
		"a test of this job is still running",
		"partly tested: shop: 3 relations not checked (the dump's table of contents lists more, or longer entries, than a restore keeps)",
		"partly tested: shop: 2 tables not read (their names are ambiguous in the dump's table of contents)",
		"partly tested: shop: 2 tables are not on the test server (its restore stopped early)",
		"nothing in shop could be tested: none of its 4 tables was read; the check failed for crm: 1 tables could not be read or do not match the backup",
	}
	for _, s := range own {
		if got := SafeReason(s); got != s {
			t.Errorf("SafeReason changed Olympos's own sentence\n got %q\nwant %q", got, s)
		}
	}
	// A full disk's sentence is the first line; what failed follows on the
	// next, which a reason does not carry.
	disk := diskFullSentence(3<<30, nil)
	if got := SafeReason(disk + "\nthe restore failed for shop: pg_restore failed: exit status 1: x"); got != disk {
		t.Errorf("disk full: %q", got)
	}
	// The superuser hint stays after the server's text is gone.
	in := "the restore failed for shop: pg_restore failed: exit status 1: pg_restore: error: could not execute query: ERROR:  permission denied " +
		"for table \"secret\"" + " (the test user is not a superuser: " + notTestableHint(notTestableSuperuser) + ")"
	want := "the restore failed for shop: pg_restore: error: could not execute query (the test user is not a " +
		"superuser: " + notTestableHint(notTestableSuperuser) + ")"
	if got := SafeReason(in); got != want {
		t.Errorf("superuser hint\n got %q\nwant %q", got, want)
	}
}

// restore_test.failed carries the safe reason, in its fields and its
// payload; the server log has it too, and never the row value. The test's
// own error keeps the full text for readers of the job's cluster.
func TestFailedEventCarriesSafeReason(t *testing.T) {
	const value = "4111-1111-1111-1111"
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.itemError = "pg_restore failed: exit status 1: pg_restore: error: COPY failed for table \"cards\": ERROR:  invalid input syntax " +
		"for type integer: \"" + value + "\""
	run := e.queue()
	e.claimAndRun(run)
	st, _, msg, _ := e.status(run)
	if st != "failed" || !strings.Contains(msg, value) {
		t.Fatalf("the test's own error lost the full text: %s %q", st, msg)
	}
	const want = "the restore failed for shop: pg_restore: error: COPY failed for table"
	var reason, field, payload string
	e.scan(&reason, `SELECT payload->>'reason' FROM outbox WHERE idempotency_key = $1`, notify.RestoreTestFailed+":"+run.String())
	e.scan(&field, `SELECT payload->'fields'->>'reason' FROM outbox WHERE idempotency_key = $1`,
		notify.RestoreTestFailed+":"+run.String())
	e.scan(&payload, `SELECT payload::text FROM outbox WHERE idempotency_key = $1`, notify.RestoreTestFailed+":"+run.String())
	if reason != want || field != want {
		t.Errorf("event reason %q, field %q, want %q", reason, field, want)
	}
	if strings.Contains(payload, value) {
		t.Errorf("the event holds the row value: %s", payload)
	}
	if logs := e.logs.String(); strings.Contains(logs, value) || !strings.Contains(logs, "COPY failed for table") {
		t.Errorf("the server log holds the row value, or not the safe reason:\n%s", logs)
	}
}

// pg_restore's output, as Olympos keeps it (its "pg_restore: " lines), for
// a COPY that failed, an extension the image lacks and one the test user
// may not create. Captured on 2026-12-10 from pg_restore 16.16 of the
// pinned PostgreSQL 16 image, with -v: it prints its context ("while
// PROCESSING TOC:", "from TOC entry …") before the error. Olympos does not
// pass -v, and pg_restore 16 and 17 then print only the error line; an
// output cut by the 8 KiB tail can start at the TOC entry line.
const (
	capturedCopyFailed = "pg_restore failed: exit status 1: pg_restore: while PROCESSING TOC:\n" +
		"pg_restore: from TOC entry 3411; 0 16388 TABLE DATA cards postgres\n" +
		"pg_restore: error: COPY failed for table \"cards\": ERROR:  card 4111111111111111 rejected"
	capturedNoExtension = "pg_restore failed: exit status 1: pg_restore: while PROCESSING TOC:\n" +
		"pg_restore: from TOC entry 2; 3079 16394 EXTENSION postgis (no owner)\n" +
		"pg_restore: error: could not execute query: ERROR:  extension \"postgis\" is not available"
	capturedNoSuperuser = "pg_restore failed: exit status 1: pg_restore: while PROCESSING TOC:\n" +
		"pg_restore: from TOC entry 2; 3079 16399 EXTENSION postgres_fdw (no owner)\n" +
		"pg_restore: error: could not execute query: ERROR:  permission denied to create extension \"postgres_fdw\""
)

// The reason is pg_restore's error line, never its context: "while
// PROCESSING TOC:" says nothing, and a TOC entry names a table and its
// owner unquoted.
func TestSafeReasonSkipsPgRestoreContext(t *testing.T) {
	const copyReason = "the restore failed for shop: pg_restore: error: COPY failed for table"
	cut := strings.SplitN(capturedCopyFailed, "\n", 2)[1]
	for in, want := range map[string]string{
		"the restore failed for shop: " + capturedCopyFailed: copyReason,
		// The 8 KiB tail cut the head: the TOC entry line comes first.
		"the restore failed for shop: pg_restore failed: exit status 1: " + cut: copyReason,
		// Only the context: nothing of it is kept.
		"the restore failed for shop: pg_restore failed: exit status 1: pg_restore: from TOC entry 3411; 0 16388 TABLE DATA cards postgres": "the restore failed for shop",
		"the restore failed: pg_restore failed: exit status 1: pg_restore: while PROCESSING TOC:":                                           "the restore failed",
		// Olympos's own first line stays first.
		diskFullSentence(3<<30, nil) + "\nthe restore failed for shop: " + capturedCopyFailed: diskFullSentence(3<<30, nil),
	} {
		got := SafeReason(in)
		if got != want {
			t.Errorf("SafeReason(%q)\n got %q\nwant %q", in, got, want)
		}
		for _, leak := range []string{"PROCESSING", "TOC entry", "TABLE DATA", "cards", "4111111111111111", "postgres "} {
			if strings.Contains(got, leak) {
				t.Errorf("SafeReason(%q) = %q holds %q", in, got, leak)
			}
		}
	}
}

// What a restore stopped on is pg_restore's error line in the test's own
// error too, and in the reason of restore_test.failed.
func TestRestoreErrorIsPgRestoresErrorLine(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.itemError = capturedCopyFailed
	run := e.queue()
	e.claimAndRun(run)
	st, _, msg, _ := e.status(run)
	const own = "the restore failed for shop: pg_restore failed: exit status 1: pg_restore: error: COPY failed for table \"cards\": " +
		"ERROR:  card 4111111111111111 rejected"
	if st != "failed" || msg != own {
		t.Fatalf("%s %q, want failed with\n%q", st, msg, own)
	}
	var reason string
	e.scan(&reason, `SELECT payload->>'reason' FROM outbox WHERE idempotency_key = $1`, notify.RestoreTestFailed+":"+run.String())
	if want := "the restore failed for shop: pg_restore: error: COPY failed for table"; reason != want {
		t.Errorf("event reason %q, want %q", reason, want)
	}

	// A database of which nothing could be tested says what stopped it:
	// the error line, with the extension, in the test's own error.
	e = newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.itemError, e.engine.check = capturedNoExtension, "missing"
	run = e.queue()
	e.claimAndRun(run)
	st, _, msg, _ = e.status(run)
	if st != "failed" || !strings.HasPrefix(msg, "nothing in shop could be tested: pg_restore failed: exit status 1: pg_restore: error: "+
		"could not execute query: ERROR:  extension \"postgis\" is not available; approve an image") {
		t.Fatalf("%s %q", st, msg)
	}
}

// Minor 6 of the final review: a partly tested reason is Olympos's own
// sentence, which the safe reason keeps whole: what the image lacks, or
// that the test user may not create an extension, and what to do. The
// server's message, with the extension's name, stays in the result.
func TestPartlyTestedReasonIsOwnSentence(t *testing.T) {
	for _, c := range []struct{ name, itemError, want string }{
		{"an extension the image lacks", capturedNoExtension,
			"partly tested: shop: an extension or locale the image lacks; approve an image that has it (Settings › Restore runners)"},
		{"an extension the test user may not create", capturedNoSuperuser,
			"partly tested: shop: the test user may not create an extension; turn on as_superuser (Test as superuser) in the job's " +
				"restore test option to test it"},
		{"a locale the image lacks", `pg_restore failed: exit status 1: pg_restore: error: could not execute query: ERROR:  invalid locale name: "tr_TR.UTF-8"`,
			"partly tested: shop: an extension or locale the image lacks; approve an image that has it (Settings › Restore runners)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newWorkerEnv(t)
			e.backupOf([]byte("pg-dump-bytes"), "", "shop")
			e.engine.itemError = c.itemError
			run := e.queue()
			e.claimAndRun(run)
			st, _, reason, partly := e.status(run)
			if st != "succeeded" || !partly || reason != c.want {
				t.Fatalf("%s partly=%v\n got %q\nwant %q", st, partly, reason, c.want)
			}
			if got := SafeReason(reason); got != reason {
				t.Errorf("SafeReason(%q) = %q, want it whole", reason, got)
			}
			res := e.resultOf(run)
			if len(res.Items) != 1 || !strings.Contains(res.Items[0].Error, strings.SplitN(c.itemError, "ERROR:  ", 2)[1]) {
				t.Errorf("the result lost the server's message: %+v", res.Items)
			}
		})
	}
	// A restore error of its own (no database) has the sentence alone.
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop")
	e.engine.restoreErr = "pg_restore failed: exit status 1: pg_restore: error: could not execute query: ERROR:  extension \"postgis\" is not available"
	run := e.queue()
	e.claimAndRun(run)
	const want = "partly tested: an extension or locale the image lacks; approve an image that has it (Settings › Restore runners)"
	if st, _, reason, partly := e.status(run); st != "succeeded" || !partly || reason != want || SafeReason(reason) != reason {
		t.Fatalf("%s partly=%v %q", st, partly, reason)
	}
}

// A TOC entry names a table and its owner unquoted: a name that holds
// "pg_restore: error: " does not make its line the error line, and neither
// the name nor the owner is kept.
func TestSafeReasonIgnoresErrorWordsInTOCEntry(t *testing.T) {
	const head = "the restore failed for shop: pg_restore failed: exit status 1: "
	for name, in := range map[string]string{
		"only the entry": head + "pg_restore: while PROCESSING TOC:\n" +
			"pg_restore: from TOC entry 3411; 0 16388 TABLE DATA pg_restore: error: secrettable secretowner\n",
		"the entry first": head + "pg_restore: from TOC entry 3411; 0 16388 TABLE DATA pg_restore: error: secrettable secretowner",
	} {
		got := SafeReason(in)
		if got != "the restore failed for shop" {
			t.Errorf("%s: SafeReason = %q", name, got)
		}
		if line := errorLine(strings.TrimPrefix(in, head)); strings.Contains(line, "secret") {
			t.Errorf("%s: errorLine = %q", name, line)
		}
	}
	// The real error line after a context line is still chosen.
	got := SafeReason(head + "pg_restore: while PROCESSING TOC:\npg_restore: from TOC entry 1; 0 1 TABLE DATA pg_restore: error: secrettable secretowner\npg_restore: error: COPY failed for table")
	if got != "the restore failed for shop: pg_restore: error: COPY failed for table" {
		t.Errorf("SafeReason = %q", got)
	}
}
