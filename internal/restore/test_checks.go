package restore

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
)

// The checks of a restore test and its outcome (docs/design/restore-tests.md
// › A test run, Check and Result): what the restore and the checks found
// decides whether the test passed, failed, or passed partly tested.

// notTestable says why a restore error does not fail the test but makes
// it partly tested (notTestableKind): the test server's image lacks what
// the backup needs, an extension (SQLSTATE 58P01, "could not open
// extension control file", or PostgreSQL 16's `extension "x" is not
// available`, whose detail pg_restore's message drops) or a locale (22023
// with a locale or collation, "invalid locale name"); or the non-superuser
// test user may not create an extension (42501, "permission denied to
// create extension"; ruling P15).
// testable: none of them.
type notTestable int

const (
	testable notTestable = iota
	notTestableImage
	notTestableSuperuser
)

func notTestableKind(s string) notTestable {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(s, "58P01"), strings.Contains(l, "could not open extension control file"), extensionNotAvailable.MatchString(l):
		return notTestableImage
	case strings.Contains(l, "invalid locale name"):
		return notTestableImage
	case strings.Contains(s, "22023") && (strings.Contains(l, "locale") || strings.Contains(l, "collation")):
		return notTestableImage
	case strings.Contains(l, "permission denied to create extension"), strings.Contains(l, "must be superuser to create this extension"):
		return notTestableSuperuser
	}
	return testable
}

// extensionNotAvailable is PostgreSQL's error for an extension whose
// control file the server does not have (PostgreSQL 16 and later).
var extensionNotAvailable = regexp.MustCompile(`extension "[^"]+" is not available`)

// firstLine is the first line of s.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// errorLine is the line of an error that says what failed: its first
// line, unless pg_restore's words there are its context, "pg_restore:
// while PROCESSING TOC:" or "pg_restore: from TOC entry <n>; <oids> <desc>
// <name> <owner>". pg_restore prints those before its error with -v, which
// Olympos does not pass; an output cut by its 8 KiB tail can still start
// at a TOC entry. Then it is what the first line says before pg_restore's
// words, followed by the first "pg_restore: error:" line (fatal: for
// pg_restore 13 and 14), or by nothing when there is none. A context line
// is never taken: a TOC entry names a table and its owner unquoted.
func errorLine(s string) string {
	first, rest, _ := strings.Cut(s, "\n")
	i := strings.Index(first, "pg_restore: ")
	if i < 0 || !pgRestoreContext.MatchString(first[i:]) {
		return first
	}
	head := first[:i]
	for _, l := range strings.Split(rest, "\n") {
		if j := pgRestoreError.FindStringIndex(l); j != nil {
			return head + l[j[0]:]
		}
	}
	return strings.TrimRight(head, ": ")
}

var (
	pgRestoreContext = regexp.MustCompile(`^pg_restore: (?:while [A-Z]+(?: TOC)?:|from TOC entry )`)
	pgRestoreError   = regexp.MustCompile(`^pg_restore: (?:error|fatal): `)
)

// notTestableSentence is Olympos's own sentence for what a test server
// could not test (k), and what to do. A partly tested reason uses it, not
// the server's message: SafeReason keeps it whole. The message, with the
// extension's or locale's name, stays in the result.
func notTestableSentence(k notTestable) string {
	if k == notTestableSuperuser {
		return "the test user may not create an extension; " + notTestableHint(k)
	}
	return "an extension or locale the image lacks; " + notTestableHint(k)
}

// checkRestored runs the checks of what the restore left in res (merged
// and scrubbed already; restoreErr is the restore's own error, scrubbed)
// and returns the test's verdict: msg why it failed ("" when it passed),
// partly why it is only partly tested.
//
//   - A database whose restore stopped on something this test cannot test
//     (notTestableKind) is partly tested; any other failed database fails
//     the test.
//   - PostgreSQL: every relation of each restored database's table of
//     contents is checked (RestoreChecker.CheckRestored), until the test's
//     deadline, also on a database whose restore stopped early: what is
//     missing there is reported, not failed. A table that cannot be read
//     fails the test; relations the table of contents did not keep
//     (RestoreTOC.TooMany, TooLong) or whose name is ambiguous there make
//     it partly tested. A database with tables of which none was read,
//     one the restore never reached included, was not tested: that fails
//     the test, with what stopped it (ruling P22). A table not read
//     because the time ran out fails it as "took longer than" the maximum
//     duration (ruling P23).
//   - ClickHouse: the restore compared the rows; a mismatch fails the test.
//   - A restore that left out every table fails the test.
//   - A server that ran out of disk (diskFullHint) says so on the error's
//     first line; what failed follows on the next.
func (w *TestWorker) checkRestored(ctx context.Context, r *testRun, restorer backup.Restorer, ec backup.EngineContext, res *backup.RestoreResult,
	restoreErr string, tr *backup.SecretScrubber) (msg, partly string) {
	var failures, partial, untested []string
	kinds := map[notTestable]bool{}
	stopped := map[string]notTestable{} // databases whose restore stopped on what this test cannot test
	stopMsg := map[string]string{}      // and what stopped it (the check adds to the item's error)
	failed := map[string]bool{}
	hard := false
	// A server that ran out of disk: its sentence comes first in the
	// error, and no superuser hint follows, since a full disk explains a
	// later permission error, not the reverse.
	disk := diskFullHint(restoreErr, r.diskBytes, r.source)
	for _, it := range res.Items {
		if disk == "" && it.Status == "failed" {
			disk = diskFullHint(it.Error, r.diskBytes, r.source)
		}
	}
	hint := func(msg string) string {
		if disk != "" {
			return msg
		}
		return superuserHint(msg, r)
	}
	// line takes what failed from an item's error: for PostgreSQL,
	// pg_restore's error line (errorLine).
	line := firstLine
	if r.engine == "postgresql" {
		line = errorLine
	}
	if restoreErr != "" {
		if k := notTestableKind(restoreErr); k != testable {
			kinds[k] = true
			partial = append(partial, notTestableSentence(k))
		} else {
			failures = append(failures, hint(restoreErr))
			hard = true
		}
	}
	for _, it := range res.Items {
		if it.Status != "failed" {
			continue
		}
		if k := notTestableKind(it.Error); k != testable {
			kinds[k] = true
			stopped[it.Name], stopMsg[it.Name] = k, line(it.Error)
			partial = append(partial, it.Name+": "+notTestableSentence(k))
		} else {
			failed[it.Name] = true
			failures = append(failures, hint("the restore failed for "+it.Name+": "+line(it.Error)))
		}
	}

	timeUp := false
	if r.engine == "postgresql" && !hard {
		checker, ok := restorer.(backup.RestoreChecker)
		var dbs, skipped []string
		for _, it := range res.Items {
			_, stop := stopped[it.Name]
			switch {
			case it.Status == "succeeded" || stop:
				dbs = append(dbs, it.Name)
			case it.Status == "skipped" && tocHoldsRows(res.TOC[it.Name]):
				skipped = append(skipped, it.Name)
			}
		}
		if len(skipped) > 0 {
			untested = append(untested, fmt.Sprintf("nothing in %s could be tested: the restore stopped before it", strings.Join(skipped, ", ")))
		}
		switch {
		case !ok:
			res.Notes = append(res.Notes, "The restored databases were not checked: this engine has no check.")
		case len(dbs) > 0:
			items, err := checker.CheckRestored(ctx, ec, dbs, res.TOC, r.startedAt.Add(r.maxDuration()))
			if err != nil {
				failures = append(failures, "the check could not run: "+tr.Scrub(err.Error()))
			} else {
				mergeChecks(res, items, tr)
			}
			for _, db := range dbs {
				if toc := res.TOC[db]; toc.TooMany+toc.TooLong > 0 {
					partial = append(partial, fmt.Sprintf("%s: %d relations not checked (the dump's table of contents lists more, or longer "+
						"entries, than a restore keeps)", db, toc.TooMany+toc.TooLong))
				}
			}
		}
		for _, it := range res.Items {
			c := it.Checked
			if c == nil {
				continue
			}
			if c.TimeUp > 0 {
				timeUp = true
			}
			if c.Ambiguous > 0 && c.Read > 0 {
				partial = append(partial, fmt.Sprintf("%s: %d tables not read (their names are ambiguous in the dump's table of contents)",
					it.Name, c.Ambiguous))
			}
			if c.ToRead == 0 || c.Read > 0 || c.TimeUp > 0 {
				continue
			}
			switch k, stop := stopped[it.Name]; {
			case stop:
				untested = append(untested, fmt.Sprintf("nothing in %s could be tested: %s; %s", it.Name, stopMsg[it.Name], notTestableHint(k)))
			case !failed[it.Name] && it.Status != "failed":
				untested = append(untested, fmt.Sprintf("nothing in %s could be tested: none of its %d tables was read", it.Name, c.ToRead))
			}
		}
	}
	if timeUp {
		return "took longer than " + r.maxDuration().String(), ""
	}

	total, leftOut := 0, 0
	for _, it := range res.Items {
		bad := 0
		for _, t := range it.TableResults {
			total++
			switch t.Status {
			case backup.TableLeftOut:
				leftOut++
			case backup.TableUnreadable, backup.TableMismatch:
				bad++
			}
		}
		_, stop := stopped[it.Name]
		switch {
		case bad > 0 && stop:
			partial = append(partial, fmt.Sprintf("%s: %d tables are not on the test server (its restore stopped early)", it.Name, bad))
		case bad > 0 && !failed[it.Name]:
			failures = append(failures, fmt.Sprintf("the check failed for %s: %d tables could not be read or do not match the backup", it.Name, bad))
		}
	}
	if total > 0 && total == leftOut {
		failures = append(failures, "the restore left out every table")
	}
	if kinds[notTestableImage] {
		res.Notes = append(res.Notes, "What this image lacks (an extension or a locale) was not tested; "+notTestableHint(notTestableImage)+".")
	}
	if kinds[notTestableSuperuser] {
		res.Notes = append(res.Notes, "The test user is not a superuser and may not create that extension; "+notTestableHint(notTestableSuperuser)+".")
	}
	if failures = append(untested, failures...); len(failures) > 0 {
		if disk != "" {
			return disk + "\n" + strings.Join(failures, "; "), ""
		}
		return strings.Join(failures, "; "), ""
	}
	if len(partial) > 0 {
		partly = "partly tested: " + strings.Join(partial, "; ")
		res.Notes = append(res.Notes, "Partly tested: "+strings.Join(partial, "; ")+".")
	}
	return "", partly
}

// superuserHint adds to a failure of a PostgreSQL test as the test user
// that only a superuser may do what failed (SQLSTATE 42501, "permission
// denied", "must be superuser") the way to test it: as the superuser
// (ruling P24).
func superuserHint(msg string, r *testRun) string {
	if r.engine != "postgresql" || r.opt.AsSuperuser {
		return msg
	}
	l := strings.ToLower(msg)
	if strings.Contains(msg, "42501") || strings.Contains(l, "permission denied") || strings.Contains(l, "must be superuser") {
		return msg + " (the test user is not a superuser: " + notTestableHint(notTestableSuperuser) + ")"
	}
	return msg
}

// diskFull matches the errors of a server that ran out of disk: PostgreSQL's
// SQLSTATE 53100 where an error names its SQLSTATE (pgx's "(SQLSTATE
// 53100)", libpq's verbose "ERROR:  53100: …"), never a 53100 in the data,
// the operating system's ENOSPC and EDQUOT (the volume's quota),
// ClickHouse's NOT_ENOUGH_SPACE (Code: 243) and its "Cannot reserve …, not
// enough space".
var diskFull = regexp.MustCompile(`(?is)sqlstate[^0-9a-z]{0,3}53100\b|\b(?:error|fatal|panic):\s*53100:|no space left on device|` +
	`disk quota exceeded|not_enough_space|\bcode: 243\b|cannot reserve.*not enough space`)

// diskFullHint is the sentence that replaces the first line of the error
// of a test whose server ran out of disk ("" when msg is not about a full
// disk): the quota the server had (diskBytes, what limits() asked the
// runner for), what set it (runnerRow.quota), and what the databases held
// (source; nil: not known).
func diskFullHint(msg string, diskBytes int64, source *int64) string {
	if !diskFull.MatchString(msg) {
		return ""
	}
	return diskFullSentence(diskBytes, source)
}

// diskFullSentence says that the test server ran out of disk, with the
// quota it had, what set it, and what the restored databases held when they
// were backed up, when the backup recorded it.
func diskFullSentence(diskBytes int64, source *int64) string {
	held := ""
	if source != nil {
		held = " What it restores held " + backup.HumanBytes(*source) + " when it was backed up."
	}
	return fmt.Sprintf("The test server ran out of disk: it had %s, what the runner could give this test (its free disk, "+
		"within cap_disk_bytes).%s Give the runner a larger Docker data disk.", backup.HumanBytes(diskBytes), held)
}

// notTestableHint is what to do to test what a test server could not.
func notTestableHint(k notTestable) string {
	if k == notTestableSuperuser {
		return "turn on as_superuser (Test as superuser) in the job's restore test option to test it"
	}
	return "approve an image that has it (Settings › Restore runners)"
}

// tocHoldsRows reports whether a database's table of contents lists a
// relation that holds rows (anything but a foreign table).
func tocHoldsRows(toc backup.RestoreTOC) bool {
	if toc.TooMany+toc.TooLong > 0 {
		return true
	}
	for _, e := range toc.Entries {
		if !strings.HasPrefix(e, "FOREIGN TABLE ") {
			return true
		}
	}
	return false
}

// mergeChecks puts the check's items into the restore's, by database: the
// check's tables, rows, table results and counts replace the restore's, its
// notes are added, and a database the check failed is failed.
func mergeChecks(res *backup.RestoreResult, items []backup.RestoreItem, tr *backup.SecretScrubber) {
	at := map[string]int{}
	for i, it := range res.Items {
		at[it.Name] = i
	}
	for _, c := range items {
		c.Error = tr.Scrub(c.Error)
		for k := range c.Skipped {
			c.Skipped[k] = tr.Scrub(c.Skipped[k])
		}
		c.ScrubTableResults(tr)
		i, ok := at[c.Name]
		if !ok {
			res.Items = append(res.Items, c)
			continue
		}
		it := &res.Items[i]
		it.Tables, it.Rows, it.TableResults, it.TableResultsTruncated, it.Checked = c.Tables, c.Rows, c.TableResults, c.TableResultsTruncated, c.Checked
		it.Skipped = append(it.Skipped, c.Skipped...)
		if c.Status == "failed" {
			if it.Status == "failed" && it.Error != "" {
				it.Error += "; check: " + c.Error
			} else {
				it.Status, it.Error = "failed", "check: "+c.Error
			}
		}
	}
}

// ---------------------------------------------------------------- finish

// finishTestTx ends a starting or running test: status, partly_tested,
// result, error (for a partly tested success, why) and finished_at. A test
// whose server was started and whose removal was not confirmed
// (unconfirmed) gets its cleanup pending (abandoned when its runner was
// revoked or deleted meanwhile), with restore_test.cleanup_failed (or
// cleanup_abandoned) once. Then restore_test.failed, or
// restore_test.succeeded when the job notifies on success. It returns
// false when the test was no longer active.
func finishTestTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, st string, res *backup.RestoreResult, msg, partly string, unconfirmed bool,
	now time.Time) (bool, error) {
	b, err := json.Marshal(res)
	if err != nil {
		return false, err
	}
	text := msg
	if st == "succeeded" {
		text = partly
	}
	tag, err := tx.Exec(ctx, `UPDATE restore_test_runs SET status = $2, partly_tested = $3, result = $4, error = $5, finished_at = now()
		WHERE id = $1 AND status IN ('starting', 'running')`, id, st, st == "succeeded" && partly != "", b, text)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if unconfirmed {
		if err := markCleanupTx(ctx, tx, id); err != nil {
			return false, err
		}
	}
	return true, emitTestResult(ctx, tx, id, st, msg, partly, now)
}

// testInfo is what a test's events say about it.
type testInfo struct {
	job, cluster           uuid.UUID
	channel                *uuid.UUID
	notifySuccess          bool
	trigger, image, runner string
	ns, svc, clusterName   string
	backupStarted          *time.Time
}

func loadTestInfo(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*testInfo, error) {
	var i testInfo
	err := tx.QueryRow(ctx, `SELECT x.job_id, c.id, j.notify_channel_id, j.notify_on_success, x.trigger, x.image,
			COALESCE(NULLIF(x.runner_name, ''), r.name, ''), t.namespace, t.service, c.name, COALESCE(cr.started_at, br.started_at)
		FROM restore_test_runs x JOIN backup_jobs j ON j.id = x.job_id JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
		LEFT JOIN restore_runners r ON r.id = x.runner_id LEFT JOIN backup_runs br ON br.id = x.backup_run_id
		LEFT JOIN backup_runs cr ON cr.id = x.copy_run_id WHERE x.id = $1`, id).
		Scan(&i.job, &i.cluster, &i.channel, &i.notifySuccess, &i.trigger, &i.image, &i.runner, &i.ns, &i.svc, &i.clusterName, &i.backupStarted)
	return &i, err
}

// fields are the fields every event of the test carries: the target and
// its cluster, the runner and the image, and the backup's time and age.
func (i *testInfo) fields(now time.Time) map[string]string {
	f := map[string]string{"cluster": i.clusterName, "target": i.ns + "/" + i.svc, "trigger": i.trigger}
	if i.runner != "" {
		f["runner"] = i.runner
	}
	if i.image != "" {
		f["image"] = i.image
	}
	if i.backupStarted != nil {
		f["backup"] = i.backupStarted.UTC().Format(time.RFC3339)
		f["backup age"] = humanAge(now.Sub(*i.backupStarted))
	}
	return f
}

func (i *testInfo) payload(id uuid.UUID) map[string]any {
	return map[string]any{"job_id": i.job.String(), "restore_test_run_id": id.String(), "cluster_id": i.cluster.String()}
}

// humanAge formats an age in days, hours and minutes.
func humanAge(d time.Duration) string {
	if d < time.Minute {
		return "under a minute"
	}
	days, hours, mins := int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour), int(d%time.Hour/time.Minute)
	switch {
	case days > 0:
		return fmt.Sprintf("%d d %d h", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d h %d min", hours, mins)
	}
	return fmt.Sprintf("%d min", mins)
}

// emitTestResult sends restore_test.failed (with reason, wide), or
// restore_test.succeeded when the job notifies on success (opt-in, as
// backup.succeeded), to the job's channel when it has one. now is the
// worker's clock (the backup's age). The reason is the error's SafeReason:
// the full error stays in the test's result.
func emitTestResult(ctx context.Context, tx pgx.Tx, id uuid.UUID, st, msg, partly string, now time.Time) error {
	i, err := loadTestInfo(ctx, tx, id)
	if err != nil {
		return err
	}
	ev := notify.Event{ChannelID: i.channel, Link: restorerunner.TestHistoryLink(i.job, id), Fields: i.fields(now), Payload: i.payload(id)}
	subject := i.ns + "/" + i.svc
	switch {
	case st == "failed":
		ev.Type, ev.Title = notify.RestoreTestFailed, "Restore test failed: "+subject
		reason := shortError(SafeReason(msg))
		ev.Fields["reason"], ev.Payload["reason"] = reason, reason
	case !i.notifySuccess:
		return nil
	case partly != "":
		ev.Type, ev.Title = notify.RestoreTestSucceeded, "Restore test passed, partly tested: "+subject
		reason := shortError(SafeReason(partly))
		ev.Fields["reason"], ev.Payload["reason"] = reason, reason
		ev.Payload["partly_tested"] = true
	default:
		ev.Type, ev.Title = notify.RestoreTestSucceeded, "Restore test succeeded: "+subject
	}
	ev.Key = ev.Type + ":" + id.String()
	return notify.Emit(ctx, tx, ev)
}

// markCleanupTx records that a finished test's removal was not confirmed:
// its cleanup becomes pending (the runner removes the server at its next
// reconcile, and restore_test.cleaned_up follows), with
// restore_test.cleanup_failed once; or abandoned, with
// restore_test.cleanup_abandoned, when its runner was revoked or deleted
// (the server can no longer remove the data). A done or abandoned cleanup
// is left as it is: a ServerRemoved or a revoke came first.
func markCleanupTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var state string
	var runnerStatus *string
	if err := tx.QueryRow(ctx, `SELECT x.cleanup_state, r.status FROM restore_test_runs x LEFT JOIN restore_runners r ON r.id = x.runner_id
		WHERE x.id = $1 FOR UPDATE OF x`, id).Scan(&state, &runnerStatus); err != nil {
		return err
	}
	if state == "done" || state == "abandoned" {
		return nil
	}
	i, err := loadTestInfo(ctx, tx, id)
	if err != nil {
		return err
	}
	subject := i.ns + "/" + i.svc
	fields := map[string]string{"cluster": i.clusterName, "target": subject, "runner": i.runner}
	if runnerStatus == nil || *runnerStatus == "revoked" {
		if _, err := tx.Exec(ctx, `UPDATE restore_test_runs SET cleanup_state = 'abandoned' WHERE id = $1`, id); err != nil {
			return err
		}
		if err := activity.Record(ctx, tx, activity.Entry{Action: notify.RestoreTestCleanupAbandoned, ObjectType: "restore_test_run",
			ObjectID: id.String(), ClusterID: &i.cluster, Details: map[string]any{"job_id": i.job.String(), "runner": i.runner}}); err != nil {
			return err
		}
		fields["what to do"] = "wipe or destroy the runner's VM: the restored data stays on it"
		return notify.Emit(ctx, tx, notify.Event{Type: notify.RestoreTestCleanupAbandoned, Key: notify.RestoreTestCleanupAbandoned + ":" + id.String(),
			ChannelID: i.channel, Title: "Restore test data left on a revoked runner: " + subject, Link: restorerunner.TestHistoryLink(i.job, id),
			Fields: fields, Payload: i.payload(id)})
	}
	if state == "none" {
		if _, err := tx.Exec(ctx, `UPDATE restore_test_runs SET cleanup_state = 'pending' WHERE id = $1`, id); err != nil {
			return err
		}
	}
	// One audit row per run, whoever records the failed removal first (a
	// ServerRemoved with an error code, the worker, the reaper).
	var audited bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM activity_log WHERE object_type = 'restore_test_run' AND object_id = $1 AND action = $2)`,
		id.String(), notify.RestoreTestCleanupFailed).Scan(&audited); err != nil {
		return err
	}
	if !audited {
		if err := activity.Record(ctx, tx, activity.Entry{Action: notify.RestoreTestCleanupFailed, ObjectType: "restore_test_run",
			ObjectID: id.String(), ClusterID: &i.cluster, Details: map[string]any{"job_id": i.job.String(), "runner": i.runner}}); err != nil {
			return err
		}
	}
	fields["what to do"] = "the runner removes the test server when it is connected again; it takes no test until then"
	return notify.Emit(ctx, tx, notify.Event{Type: notify.RestoreTestCleanupFailed, Key: eventCleanupFailed + ":" + id.String(),
		ChannelID: i.channel, Title: "Restore test data not removed: " + subject, Link: restorerunner.TestHistoryLink(i.job, id),
		Fields: fields, Payload: i.payload(id)})
}
