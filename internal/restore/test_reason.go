package restore

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// A test's error leaves Olympos only as its safe reason (finding 5 of the
// v0.7 security review): restore_test.failed and restore_test.succeeded
// (partly tested), the backups report's Restore tests, and the server log.
// The full error stays in the test's result, which readers of the job's
// cluster see. A test server's error text can quote the rows of the backup
// (a COPY that could not parse a value, the RAISE text of a function that a
// CHECK constraint or an index calls), so it never leaves.

// safeReasonFallback is the safe reason of an error with nothing Olympos
// knows in it.
const safeReasonFallback = "the restore failed; the full error is in the test's result"

// ownReasons are the fixed beginnings of the sentences Olympos writes
// itself (test_worker.go, test_checks.go, test_runners.go and the
// scheduler), matched against each "; "-separated part of an error's first
// line. A whole sentence (whole) passes unchanged: what follows its
// beginning is Olympos's too (sizes, durations, names, codes from a fixed
// list). Olympos's words before another system's error (whole false) are
// kept, and that error is not, except pg_restore's own words and a
// ClickHouse client's code. The more specific beginning comes first.
var ownReasons = []struct {
	re    *regexp.Regexp
	whole bool
}{
	// Interrupted, stopped, too long (classifyOutcome, serverStopped).
	{reason(`took longer than `), true},
	{reason(`interrupted: `), true},
	{reason(`stopped: this server lost contact with Olympos' database`), true},
	{reason(`part of the data may have been written to the target`), true},
	{reason(`the test server stopped: `), true},
	// stoppedSentence and diskFullHint.
	{reason(`The test server ran out of (?:disk|memory): `), true},
	{reason(`The image declares a volume outside the test's disk`), true},
	// The image (ChooseImage).
	{reason(`(?:PostgreSQL|ClickHouse) \S+ (?:has no approved image|is not supported)`), true},
	{reason(`not a (?:PostgreSQL|ClickHouse) version`), true},
	{reason(`\S+ is not approved for (?:PostgreSQL|ClickHouse) `), true},
	// The checks (checkRestored).
	{reason(`nothing in [^:;]+ could be tested: (?:none of its \d+ tables was read|the restore stopped before it)`), true},
	{reason(`nothing in [^:;]+ could be tested`), false},
	{reason(`the check failed for [^:;]+: \d+ tables could not be read`), true},
	{reason(`the check could not run`), false},
	{reason(`the restore left out every table`), true},
	{reason(`[^:;]+: \d+ (?:relations not checked|tables not read|tables are not on the test server)`), true},
	{reason(`turn on as_superuser \(Test as superuser\)`), true},
	{reason(`approve an image that has it`), true},
	// notTestableSentence, with the database's name in a partly tested
	// reason.
	{reason(`(?:[^:;]+: )?an extension or locale the image lacks`), true},
	{reason(`(?:[^:;]+: )?the test user may not create an extension`), true},
	// The restore.
	{reason(`the restore failed: the backup's object `), true},
	{reason(`the restore failed for [^:;]+`), false},
	{reason(`the restore failed`), false},
	{reason(`the ingest session could not be opened`), false},
	{reason(`the restore was stopped`), true},
	{reason(`the checks were stopped`), true},
	// The backup and its verification.
	{reason(`no backup to test`), true},
	{reason(`the backup copy is corrupted: `), true},
	{reason(`the backup copy does not match its manifest: `), true},
	{reason(`nothing was written to the target`), true},
	{reason(`the copy has no recorded SHA-256`), true},
	{reason(`the backup cannot be restored`), true},
	{reason(`the test was stopped while the backup was checked`), true},
	{reason(`the backup lists no databases`), true},
	{reason(`the backup under test can no longer be restored from its destination`), false},
	{reason(`(?:open|read) the backup(?:'s (?:destination|manifest|databases))?`), false},
	// The test and its server.
	{reason(`restore tests are for PostgreSQL and ClickHouse`), true},
	{reason(`restores of .+ are not available yet`), true},
	{reason(`a native backup is restored through the ingest endpoint`), true},
	{reason(`native backups of this engine are not restored`), true},
	{reason(`the job's restore test option cannot be read`), true},
	{reason(`the test cannot start: `), true},
	{reason(`the test ended elsewhere`), true},
	{reason(`this engine cannot create the test user`), true},
	{reason(`create the test user on the test server`), false},
	{reason(`the test server check failed`), false},
	{reason(`the test server cannot take this restore: `), true},
	{reason(`read the runner's capacity`), false},
	{reason(`start the test server`), false},
	{reason(`the test server was not ready within `), true},
	{reason(`the test server did not start`), false},
	{reason(`the runner could not start the test server: `), true},
	{reason(`the runner removed the test server before it was ready`), true},
	{reason(`internal error: could not `), true},
	// Not started, missed (the expiry and the scheduler).
	{reason(`did not start: `), true},
	{reason(`missed: `), true},
	{reason(`a test of this job is still running`), true},
}

// reason compiles a beginning of ownReasons: anchored, and ending where
// the sentence does or where ": " follows.
func reason(prefix string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:` + prefix + `)`)
}

var (
	// serverText is where a server's own text starts: PostgreSQL's
	// severity (libpq and pgx write it before the message) and ClickHouse's
	// DB::Exception.
	serverText = regexp.MustCompile(`\b(?:ERROR|FATAL|PANIC):|DB::\w*Exception:`)
	// verboseState is libpq's verbose "ERROR:  42501: …"; pgxState is pgx's
	// "… (SQLSTATE 42501)".
	verboseState = regexp.MustCompile(`^(?:ERROR|FATAL|PANIC):\s+([0-9A-Z]{5}):`)
	pgxState     = regexp.MustCompile(`\(SQLSTATE ([0-9A-Z]{5})\)`)
	// chName is the error name ch-go writes before DB::Exception.
	chName = regexp.MustCompile(`\b([A-Z][A-Z0-9_]{2,}):\s*$`)
	// chCode is the code (and name) clickhouse client's message keeps
	// (clientMessage).
	chCode = regexp.MustCompile(`Code: \d+(?: \([A-Z][A-Z0-9_]{2,}\))?`)
)

// sqlStateClasses are PostgreSQL's SQLSTATE classes (Appendix A): a code
// of another class is text the server's message made up.
var sqlStateClasses = []string{"00", "01", "02", "03", "08", "09", "0A", "0B", "0F", "0L", "0P", "0Z", "20", "21", "22", "23", "24", "25",
	"26", "27", "28", "2B", "2D", "2F", "34", "38", "39", "3B", "3D", "3F", "40", "42", "44", "53", "54", "55", "57", "58", "72", "F0", "HV",
	"P0", "XX"}

// superuserSuffix is superuserHint's addition, kept after the server's
// text it follows is gone.
var superuserSuffix = " (the test user is not a superuser: " + notTestableHint(notTestableSuperuser) + ")"

// SafeReason is the part of a restore test's error (or of its partly
// tested reason) that may leave the test's result: the first line (of
// pg_restore's output its error line, never its context: errorLine), cut
// where a server's own text starts (ERROR:, FATAL:, PANIC:,
// DB::Exception:), whose "; "-separated parts are kept only when they are
// Olympos's own sentences (ownReasons), with pg_restore's own words and a
// ClickHouse client's code after Olympos's; then the SQLSTATE (or the
// ClickHouse error name) of the server's error, when it names one. Quoted
// text ("…", '…', `…`) is never kept. With nothing kept, it is
// safeReasonFallback.
func SafeReason(msg string) string {
	line := strings.TrimSpace(errorLine(msg))
	if line == "" {
		return ""
	}
	hint := strings.Contains(line, superuserSuffix)
	line = strings.ReplaceAll(line, superuserSuffix, "")
	code := ""
	if loc := serverText.FindStringIndex(line); loc != nil {
		code = serverCode(line[:loc[0]], line[loc[0]:])
		line = line[:loc[0]]
	}
	partly := ""
	if rest, ok := strings.CutPrefix(line, "partly tested: "); ok {
		partly, line = "partly tested: ", rest
	}
	var keep []string
	for _, part := range strings.Split(line, "; ") {
		if s := ownPart(strings.TrimSpace(part), partly != ""); s != "" {
			keep = append(keep, s)
		}
	}
	if len(keep) == 0 {
		out := safeReasonFallback
		if code != "" {
			out += " (" + code + ")"
		}
		return out
	}
	out := partly + strings.Join(keep, "; ")
	if hint {
		out += superuserSuffix
	}
	if code != "" {
		out += " (" + code + ")"
	}
	return out
}

// ownPart is what SafeReason keeps of one part of an error ("" nothing):
// an own sentence, whole or up to another system's error; in a partly
// tested reason, a database's name before pg_restore's words too.
func ownPart(part string, partly bool) string {
	for _, o := range ownReasons {
		m := o.re.FindString(part)
		if m == "" {
			continue
		}
		rest := part[len(m):]
		if o.whole {
			if q := dropQuoted(part); q != part {
				return tidy(q)
			}
			return part
		}
		if rest != "" && !strings.HasPrefix(rest, ":") {
			continue
		}
		return withTool(m, rest)
	}
	if partly {
		if name, rest, ok := strings.Cut(part, ": "); ok {
			if s := toolWords(rest); s != "" {
				return withTool(name, rest)
			}
		}
	}
	return ""
}

// withTool is Olympos's words own followed by what may be kept of the
// error after them (toolWords).
func withTool(own, rest string) string {
	own = tidy(dropQuoted(own))
	if s := toolWords(rest); s != "" {
		return own + ": " + s
	}
	return own
}

// toolWords is what may be kept of another system's error: pg_restore's
// own words (its level and the phrase up to the next ": ", never the
// server's message that follows), or a ClickHouse client's code and name.
func toolWords(s string) string {
	if i := strings.Index(s, "pg_restore: "); i >= 0 {
		s = s[i+len("pg_restore: "):]
		level := ""
		for _, l := range []string{"error: ", "warning: ", "fatal: "} {
			if rest, ok := strings.CutPrefix(s, l); ok {
				level, s = l, rest
				break
			}
		}
		phrase, _, _ := strings.Cut(s, ": ")
		if phrase = tidy(dropQuoted(phrase)); phrase == "" {
			return ""
		}
		return "pg_restore: " + level + phrase
	}
	return chCode.FindString(s)
}

// serverCode is the code of a server's error: PostgreSQL's SQLSTATE
// (libpq's verbose form at the severity, else pgx's last "(SQLSTATE …)"),
// of a known class; or ClickHouse's error name before DB::Exception.
func serverCode(before, server string) string {
	if strings.HasPrefix(server, "DB::") {
		if m := chName.FindStringSubmatch(before); m != nil {
			return m[1]
		}
		return ""
	}
	state := ""
	if m := verboseState.FindStringSubmatch(server); m != nil {
		state = m[1]
	} else if ms := pgxState.FindAllStringSubmatch(server, -1); len(ms) > 0 {
		state = ms[len(ms)-1][1]
	}
	if state == "" || !slices.Contains(sqlStateClasses, state[:2]) {
		return ""
	}
	return "SQLSTATE " + state
}

// dropQuoted removes quoted text: "…", `…`, and '…' where the quote
// opens a word (an apostrophe, as in "the test's", is not a quote). An
// unclosed quote drops the rest.
func dropQuoted(s string) string {
	rs := []rune(s)
	word := func(i int) bool { return i >= 0 && i < len(rs) && (unicode.IsLetter(rs[i]) || unicode.IsDigit(rs[i])) }
	var b strings.Builder
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		if c != '"' && c != '`' && (c != '\'' || word(i-1)) {
			b.WriteRune(c)
			continue
		}
		end := -1
		for j := i + 1; j < len(rs); j++ {
			if rs[j] == c && (c != '\'' || !word(j+1)) {
				end = j
				break
			}
		}
		if end < 0 {
			break
		}
		i = end
	}
	return b.String()
}

// tidy collapses the spaces that removed text leaves, and the separators
// it leaves at the end.
func tidy(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, " :", ":")
	s = strings.ReplaceAll(s, " ,", ",")
	return strings.TrimRight(s, " :;,.")
}
