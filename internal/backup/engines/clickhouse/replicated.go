package clickhouse

// The Keeper path of a restored Replicated table. The logical restore
// (table.go) writes it into the CREATE TABLE it generates; the native
// restore (design docs/design/clickhouse-native.md, §6 Execute step 3, and
// the spike's §8) creates each allowed Replicated table itself before its
// RESTORE, from the backup's own CREATE TABLE text with only the engine's
// first two arguments replaced, so the restored table never joins the
// source's replica set when the two servers share a Keeper (RESTORE would
// otherwise create it with the source's path). Nothing else of the text
// is rebuilt: codecs, TTLs, indexes and projections stay as the backup has
// them. A statement whose path and replica cannot be found exactly, as one
// plain string each, is refused.

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// keeperPath is the Keeper path of a restored Replicated table: under
// /olympos-restore/<request id>/, then the database and table names
// escaped as ClickHouse escapes file names ([A-Za-z0-9_] kept, every other
// byte %XX), so a name can add no path component and no macro. It is on
// the target's default Keeper: a path's auxiliary Keeper prefix
// (zookeeper_name:path) is never kept.
func keeperPath(requestID, db, table string) string {
	return "/olympos-restore/" + requestID + "/" + escapeForFileName(db) + "/" + escapeForFileName(table)
}

// requestIDRe is what a request id may look like in a Keeper path.
var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// escapeForFileName is ClickHouse's: [A-Za-z0-9_] stay, every other byte
// is %XX. The logical restore names metadata files with it too.
func escapeForFileName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isWordByte(c) {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// replicaName is the replica of a restored Replicated table: the target's
// {replica} macro (without it, the target refuses the CREATE).
const replicaName = "{replica}"

// errReplicatedEngine: the Replicated table's Keeper path and replica
// could not be found exactly in its definition; the table is not created.
var errReplicatedEngine = errors.New("its Replicated engine's Keeper path and replica could not be found exactly")

func replicatedErr(format string, a ...any) error {
	return fmt.Errorf("%w (%s)", errReplicatedEngine, fmt.Sprintf(format, a...))
}

// rewriteReplicatedEngine returns create, the backup's CREATE TABLE of
// db.table, with its engine's Keeper path and replica replaced by
// keeperPath(requestID, db, table) and replicaName; every other byte is
// create's. create is read with the strict lexer, by position:
//
//	CREATE TABLE db.table [UUID '…'] (…) ENGINE = Replicated…('path', 'replica'[, …]) …
//
// The engine is one of the allowlist's Replicated engines, named as
// ClickHouse names it (unquoted, in its case), and the path and replica are
// one non-empty string literal each. What follows the engine call is not
// read, except that it holds no AS at the top level. Refused, with no
// output: anything the lexer does not read (comments, query parameters,
// …), more than one statement, another statement or table, ON CLUSTER, a
// path with {uuid} or a missing path or replica (the server's defaults,
// refused on an Atomic database outside ON CLUSTER, spike §8), a path or
// replica that is an expression, a second ENGINE clause or a second
// Replicated…( call, a query after the engine (… AS SELECT, which would
// fill the table from another; the allowlist refuses it too), and a request
// id requestIDRe does not take.
func rewriteReplicatedEngine(create string, requestID, db, table string) (string, error) {
	return rewriteReplicated(create, requestID, db, table, false, false)
}

// replicatedCreate is the CREATE TABLE a native restore runs for an allowed
// Replicated table before its RESTORE: rewriteReplicatedEngine's, without
// the backup's UUID '…', so the table gets a UUID of its own on the target.
// The backup's UUID seeds what the table shares through Keeper beyond its
// path (table_shared_id, the zero-copy lock namespace), so on a Keeper
// shared with the source the restored table would share it; RESTORE fills
// a table it finds whatever its UUID (allow_different_table_def, Task 17).
func replicatedCreate(create string, requestID, db, table string) (string, error) {
	return rewriteReplicated(create, requestID, db, table, true, false)
}

// replicatedEngine is a Replicated table's CREATE TABLE read by
// parseReplicatedEngine: where its UUID and engine are, and its Keeper path
// and replica when the engine names them.
type replicatedEngine struct {
	toks []token
	// uuidStart and uuidEnd span "UUID '…'" (-1 without one).
	uuidStart, uuidEnd int
	// name is the engine name's token, open its "(" (-1 without one) and
	// end its ")".
	name, open, end int
	// path and replica are the engine's first two arguments, one plain
	// string each; implicit is set instead when the engine names no path
	// (no arguments, or a first argument that is not a string literal: the
	// engine's own parameters), which a table of a Replicated database
	// takes from the database (default_replica_path, default_replica_name).
	path, replica token
	implicit      bool
}

// parseReplicatedEngine reads create, the backup's CREATE TABLE of
// db.table, with the strict lexer, by position:
//
//	CREATE TABLE db.table [UUID '…'] (…) ENGINE = Replicated…[('path', 'replica'[, …])] …
//
// The engine is one of the allowlist's Replicated engines. inReplicated is
// set for a table of a Replicated database: there an engine that names no
// path is read (implicit), and a path with {uuid} too; elsewhere both are
// refused, as ClickHouse refuses them on an Atomic database outside ON
// CLUSTER (spike §8). Refused, with no output, as rewriteReplicatedEngine
// says.
func parseReplicatedEngine(create, db, table string, inReplicated bool) (*replicatedEngine, error) {
	if db == "" || table == "" {
		return nil, replicatedErr("an empty database or table name")
	}
	if len(create) > maxSchemaEntry || !utf8.ValidString(create) {
		return nil, replicatedErr("its definition is too long or not UTF-8")
	}
	toks, err := lexSQL(create)
	if err != nil {
		return nil, replicatedErr("%v", err)
	}
	for _, t := range toks {
		if t.punct(";") {
			return nil, replicatedErr("more than one statement")
		}
	}
	at := func(i int) token { return tokenAt(toks, i) }
	re := &replicatedEngine{toks: toks, uuidStart: -1, uuidEnd: -1, open: -1}

	// CREATE TABLE db.table [UUID '…'] (…)
	if !at(0).is("CREATE") || !at(1).is("TABLE") || !at(2).ident() || !at(3).punct(".") || !at(4).ident() {
		return nil, replicatedErr("not a CREATE TABLE db.name")
	}
	if got, want := (objRef{at(2).val, at(4).val}), (objRef{db, table}); got != want {
		return nil, replicatedErr("its definition creates %s, not %s", got, want)
	}
	i := 5
	if at(i).is("UUID") {
		if at(i+1).kind != tokString || !isRunID(at(i+1).val) {
			return nil, replicatedErr("a UUID Olympos does not read")
		}
		re.uuidStart, re.uuidEnd = toks[i].start, toks[i+1].end
		i += 2
	}
	if at(i).is("ON") && at(i+1).is("CLUSTER") {
		return nil, replicatedErr("ON CLUSTER is not restored")
	}
	if !at(i).punct("(") {
		return nil, replicatedErr("no column list")
	}
	if c := matching(toks, i); c < 0 || !at(c).punct(")") {
		return nil, replicatedErr("no column list")
	} else {
		i = c + 1
	}

	// ENGINE = Replicated…[('path', 'replica'[, …])]
	if !at(i).is("ENGINE") || !at(i+1).punct("=") {
		return nil, replicatedErr("no ENGINE = after the columns")
	}
	engine := i + 2
	re.name = engine
	name := at(engine)
	if name.kind != tokWord || !strings.HasPrefix(name.val, "Replicated") || !allowedEngines[name.val] {
		return nil, replicatedErr("its engine is not a Replicated engine Olympos restores")
	}
	after := engine + 1 // the first token after the engine call
	var args [][]token
	if at(engine + 1).punct("(") {
		re.open = engine + 1
		re.end = matching(toks, re.open)
		if re.end < 0 || !at(re.end).punct(")") {
			return nil, replicatedErr("its engine arguments do not close")
		}
		args = splitArgs(toks, re.open, re.end)
		after = re.end + 1
	}
	// In a Replicated database an engine whose first argument is not a
	// string literal names no path: its arguments are the engine's own.
	if inReplicated && (len(args) == 0 || len(args[0]) == 0 || args[0][0].kind != tokString) {
		re.implicit = true
	} else {
		if re.open < 0 || len(args) < 2 {
			return nil, replicatedErr("no Keeper path or replica (the server's defaults)")
		}
		path, replica := args[0], args[1]
		if len(path) != 1 || path[0].kind != tokString || path[0].val == "" {
			return nil, replicatedErr("its Keeper path is not one plain string")
		}
		if len(replica) != 1 || replica[0].kind != tokString || replica[0].val == "" {
			return nil, replicatedErr("its replica is not one plain string")
		}
		if !inReplicated && strings.Contains(strings.ToLower(path[0].val), "{uuid}") {
			return nil, replicatedErr("its Keeper path holds {uuid}")
		}
		re.path, re.replica = path[0], replica[0]
	}

	// No query after the engine: CREATE TABLE … AS SELECT would fill the
	// table from another one when it is created.
	for _, t := range toks[after:] {
		if t.depth == 0 && t.is("AS") {
			return nil, replicatedErr("a query after its engine (AS)")
		}
	}

	// One engine: no other ENGINE clause, and no other Replicated…( call
	// anywhere (a column's default, a clause), so the arguments replaced
	// are the only ones a reader could take for the table's engine.
	for j, t := range toks {
		if j == i || j == engine {
			continue
		}
		if t.depth == 0 && t.is("ENGINE") {
			return nil, replicatedErr("a second ENGINE clause")
		}
		if t.ident() && len(t.val) >= len("Replicated") && strings.EqualFold(t.val[:len("Replicated")], "Replicated") &&
			at(j+1).punct("(") {
			return nil, replicatedErr("a second Replicated engine call")
		}
	}
	return re, nil
}

// replicatedCreateIn is replicatedCreate for a table of database db,
// which is Replicated in the backup when inReplicated: there an engine that
// names no path gets Olympos's in front of its own arguments, and a path
// with {uuid} is replaced like any other (the restore next to the source,
// docs/design/clickhouse-replicated-databases.md).
func replicatedCreateIn(create, requestID, db, table string, inReplicated bool) (string, error) {
	return rewriteReplicated(create, requestID, db, table, true, inReplicated)
}

// rewriteReplicatedEngineIn is rewriteReplicatedEngine with
// replicatedCreateIn's inReplicated: the check's.
func rewriteReplicatedEngineIn(create, requestID, db, table string, inReplicated bool) (string, error) {
	return rewriteReplicated(create, requestID, db, table, false, inReplicated)
}

// replicatedPathAsInBackup is the Keeper path a restore as in the backup
// gives the table, as the backup has it (macros unexpanded): its engine's,
// or "" when its engine names none and the Replicated database it is in
// gives it the target's default_replica_path. The table must be one
// parseReplicatedEngine reads.
func replicatedPathAsInBackup(create, db, table string, inReplicated bool) (string, error) {
	re, err := parseReplicatedEngine(create, db, table, inReplicated)
	if err != nil {
		return "", err
	}
	if re.implicit {
		return "", nil
	}
	return re.path.val, nil
}

func rewriteReplicated(create string, requestID, db, table string, stripUUID, inReplicated bool) (string, error) {
	if !requestIDRe.MatchString(requestID) {
		return "", replicatedErr("the request id %q cannot be in a Keeper path", requestID)
	}
	return writeEngineArgs(create, db, table, stripUUID, inReplicated, keeperPath(requestID, db, table), replicaName)
}

// fillImplicitArgs is create, a table of a Replicated database whose engine
// names no path, as ClickHouse shows it once created
// (system.tables.create_table_query): with the database's default path and
// replica (the target's default_replica_path and default_replica_name, as
// written, macros unexpanded) in front of the engine's own arguments. A
// create whose engine names its path is returned as it is.
func fillImplicitArgs(create, db, table, path, replica string) (string, error) {
	re, err := parseReplicatedEngine(create, db, table, true)
	if err != nil {
		return "", err
	}
	if !re.implicit {
		return create, nil
	}
	return writeEngineArgs(create, db, table, false, true, path, replica)
}

// writeEngineArgs is create with its Replicated engine's Keeper path and
// replica set to path and replica (written as string literals): replaced
// when the engine names them, put in front of its own arguments when it
// names none (inReplicated); without the backup's UUID when stripUUID.
func writeEngineArgs(create, db, table string, stripUUID, inReplicated bool, pathValue, replicaValue string) (string, error) {
	re, err := parseReplicatedEngine(create, db, table, inReplicated)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(len(create) + len(pathValue) + len(replicaValue) + 8)
	// The text before the engine, without the backup's UUID when stripUUID:
	// "CREATE TABLE db.t UUID '…' (" becomes "CREATE TABLE db.t (".
	upTo := func(at int) {
		if stripUUID && re.uuidStart >= 0 {
			b.WriteString(strings.TrimRight(create[:re.uuidStart], " \t\r\n"))
			b.WriteString(create[re.uuidEnd:at])
		} else {
			b.WriteString(create[:at])
		}
	}
	path, replica := quoteString(pathValue), quoteString(replicaValue)
	if re.implicit {
		// The path and replica go in front of the engine's own arguments,
		// as ClickHouse reads them: ReplicatedX('path', 'replica'[, …]).
		if re.open < 0 {
			end := re.toks[re.name].end
			upTo(end)
			b.WriteString("(" + path + ", " + replica + ")")
			b.WriteString(create[end:])
			return b.String(), nil
		}
		at := re.toks[re.open].end
		upTo(at)
		b.WriteString(path + ", " + replica)
		if re.end > re.open+1 {
			b.WriteString(", ")
		}
		b.WriteString(create[at:])
		return b.String(), nil
	}
	upTo(re.path.start)
	b.WriteString(path)
	b.WriteString(create[re.path.end:re.replica.start])
	b.WriteString(replica)
	b.WriteString(create[re.replica.end:])
	return b.String(), nil
}
