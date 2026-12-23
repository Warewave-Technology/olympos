package restore

import (
	"strings"
	"testing"
)

// A restore test whose server ran out of disk says so first, with the quota
// it had and what set it; the original error follows.
func TestDiskFullHint(t *testing.T) {
	const tail = ", what the runner could give this test (its free disk, within cap_disk_bytes). " +
		"Give the runner a larger Docker data disk."
	for _, c := range []struct {
		name, msg string
		disk      int64
		want      string
	}{
		{"postgresql 53100", `pg_restore: error: could not execute query: ERROR:  53100: could not extend file "base/16384/16385": No space left on device`,
			gib,
			"The test server ran out of disk: it had 1.0 GiB" + tail},
		{"clickhouse logical", "Code: 243. DB::Exception: Cannot reserve 1.00 MiB, not enough space. (NOT_ENOUGH_SPACE)",
			3 * gib,
			"The test server ran out of disk: it had 3.0 GiB" + tail},
		{"clickhouse native", "RESTORE failed: Disk quota exceeded", 5 * gib / 2,
			"The test server ran out of disk: it had 2.5 GiB" + tail},
		{"no space, any case", "write: NO SPACE LEFT ON DEVICE", gib, "The test server ran out of disk: it had 1.0 GiB"},
		{"code 243 alone", "Code: 243. DB::Exception: something", gib, "The test server ran out of disk"},
		{"cannot reserve, not enough space", "Cannot reserve 10.00 MiB on disk default: not enough space", gib,
			"The test server ran out of disk"},
		{"a permission", "permission denied for schema public", gib, ""},
		{"cannot reserve alone", "Cannot reserve a slot", gib, ""},
		{"a longer code", "Code: 2430. DB::Exception: other", gib, ""},
		{"pgx 53100", "ERROR: could not extend file (SQLSTATE 53100)", gib, "The test server ran out of disk"},
		{"53100 in the data", `pg_restore: error: COPY failed for table "t": ERROR:  duplicate key value violates unique constraint "t_pkey"
DETAIL:  Key (id)=(53100) already exists.`, gib, ""},
		{"53100 in the data, pgx", `ERROR: duplicate key value violates unique constraint "t_pkey" (SQLSTATE 23505): Key (id)=(53100) already exists`,
			gib, ""},
		{"53100 in a check's value", "ERROR:  value 53100: out of range for column n", gib, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := diskFullHint(c.msg, c.disk, nil)
			if c.want == "" || strings.HasSuffix(c.want, tail) {
				if got != c.want {
					t.Fatalf("got  %q\nwant %q", got, c.want)
				}
				return
			}
			if !strings.HasPrefix(got, c.want) {
				t.Fatalf("got %q, want it to start with %q", got, c.want)
			}
		})
	}
}

// It also says what the databases held when they were backed up, when the
// backup recorded it; the whole sentence may leave the test's result.
func TestDiskFullSaysTheDatabasesSize(t *testing.T) {
	source := 200 * gib
	got := diskFullHint("No space left on device", 90*gib, &source)
	want := "The test server ran out of disk: it had 90.0 GiB, what the runner could give this test (its free disk, within cap_disk_bytes). " +
		"What it restores held 200.0 GiB when it was backed up. Give the runner a larger Docker data disk."
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if safe := SafeReason(got); safe != want {
		t.Fatalf("safe reason %q", safe)
	}
}

// The worker puts the disk-full sentence first in a failed test's error,
// with the quota it asked the runner for, and the restore's own error on
// the next line. A full disk explains a later permission error, not the
// reverse: the superuser hint is not added.
func TestDiskFullFailsWithTheQuota(t *testing.T) {
	e := newWorkerEnv(t)
	e.backupOf([]byte("pg-dump-bytes"), "", "shop", "crm")
	e.engine.itemError = `pg_restore: error: could not execute query: ERROR:  could not extend file "base/16384/16385": No space left on device`
	e.engine.restoreErr = "pg_restore: error: could not execute query: ERROR:  permission denied for schema public"
	run := e.queue()
	e.claimAndRun(run)
	st, _, msg, partly := e.status(run)
	want := diskFull90 + "\n"
	if st != "failed" || partly || !strings.HasPrefix(msg, want) {
		t.Fatalf("%s partly=%v %q", st, partly, msg)
	}
	if !strings.Contains(msg, "No space left on device") || strings.Contains(msg, "as_superuser") {
		t.Fatalf("the original error, without the superuser hint: %q", msg)
	}
}
