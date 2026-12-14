package clickhouse

// The restore check of a native backup (design docs/design/clickhouse-native.md
// §6, task 16): the copy's chain verifies (VerifyChain), every incremental of
// it was taken through the endpoint the restore uses, and the allowlist
// decides for the selected databases, from the definitions read through the
// chain's checked reader. What the restore then runs is task 17's.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ClickHouse/ch-go"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

var _ backup.NativeRestoreEngine = Engine{}

// CheckNativeRestore implements backup.NativeRestoreEngine.
//
// When the chain does not verify, nothing of it is read: the copy's own
// manifest is verified alone (VerifySigned), and when it verifies, the
// objects of the selected databases it lists are returned, every one left
// out because the backup's manifest does not verify, with the error. A
// manifest that verifies alone vouches for what the backup holds, not for
// the DDL it takes from other runs (VerifySigned), so nothing is allowed on
// it.
func (Engine) CheckNativeRestore(ctx context.Context, in backup.NativeRestoreInput) (*backup.NativeRestoreCheck, error) {
	if !in.Form.Valid() {
		return nil, fmt.Errorf("clickhouse: %q is not a form of a native restore", clip(string(in.Form)))
	}
	ms, err := VerifyChain(ctx, in.KV, in.KeyName, in.RunID, in.Signed)
	if err != nil {
		return unverifiedCheck(ctx, in), fmt.Errorf("%w: %v", backup.ErrNativeNotVerified, err)
	}
	last := ms[len(ms)-1]
	check := &backup.NativeRestoreCheck{Databases: []string{}, Objects: []backup.NativeDecision{}}
	for _, d := range last.Databases {
		check.Databases = append(check.Databases, d.Name)
	}
	// Each incremental's BACKUP named its base by URL (statementSettings),
	// and its .backup keeps that URL: the restore's ClickHouse reads the
	// base from there, so it must be the endpoint the restore is served on.
	for i := 1; i < len(ms); i++ {
		want := "S3(" + quoteString(backup.NativeRunURL(in.IngestURL, ms[i-1].RunID)) + ")"
		if got := ms[i].Settings["base_backup"]; got != want {
			return check, fmt.Errorf("%w: run %s was taken through another ingest endpoint (its base is %s), and ClickHouse would read its base "+
				"from there; restore a full backup, or a run whose chain was taken through ingest.url as it is now",
				backup.ErrNativeChain, ms[i].RunID, short(strings.TrimSuffix(strings.TrimPrefix(got, "S3('"), "')")))
		}
	}
	chain := make([]backup.NativeChainManifest, len(ms))
	for i, m := range ms {
		chain[i] = backup.NativeChainManifest{RunID: m.RunID, SHA256: m.SHA256(), Objects: slices.Clone(m.Objects)}
	}
	read, err := in.Bind(chain)
	if err != nil {
		return check, fmt.Errorf("%w: %v", backup.ErrNativeNotVerified, err)
	}
	selected := selectedDatabases(in.Databases)
	ddl, err := readDefinitions(ctx, read, last.Databases, selected)
	if err != nil {
		return check, err
	}
	var replicated, dbUUIDs map[string]string
	if check.RefusedDatabases, replicated, dbUUIDs, err = refusedDatabases(ctx, read, chain, last.Databases, selected); err != nil {
		return check, err
	}
	check.DDL, check.Rows, check.Definitions = map[string][]byte{}, map[string]uint64{}, map[string][]byte{}
	objects := map[string]NativeObject{}
	for _, d := range last.Databases {
		for _, o := range d.Objects {
			objects[restoreKey(d.Name, o.Name)] = o
		}
	}
	lay := restoreLayout{asInBackup: in.Form.AsInBackup(), replicated: replicated}
	check.Layout = backup.NativeLayout{Form: in.Form}
	for _, d := range last.Databases {
		if path, ok := replicated[d.Name]; ok {
			check.Layout.ReplicatedDatabases = append(check.Layout.ReplicatedDatabases, d.Name)
			if lay.asInBackup {
				check.Layout.KeeperPaths = append(check.Layout.KeeperPaths, backup.NativeKeeperPath{Database: d.Name, Path: path, UUID: dbUUIDs[d.Name]})
			}
		}
	}
	for _, dec := range classify(last.Databases, selected, ddl, lay) {
		check.Objects = append(check.Objects, backup.NativeDecision(dec))
		if !dec.Allowed {
			continue
		}
		// What the restore compares the target's object with.
		key := restoreKey(dec.Database, dec.Name)
		o := objects[key]
		check.Definitions[key] = ddl[o.DDLKey]
		if dec.Kind != KindTable {
			continue
		}
		// What the restore needs of an allowed table: its row count, and of a
		// Replicated one, next to the source its definition, which it creates
		// itself, and as in the backup the Keeper path RESTORE gives it.
		check.Rows[key] = o.Rows
		body := ddl[o.DDLKey]
		if !readDefinition(dec.Database, dec.Name, body).replicated {
			continue
		}
		if !lay.asInBackup {
			check.DDL[key] = body
			continue
		}
		_, inReplicated := replicated[dec.Database]
		path, err := replicatedPathAsInBackup(string(body), dec.Database, dec.Name, inReplicated)
		if err != nil { // classify read it
			return check, fmt.Errorf("clickhouse: %s.%s: %w", clip(dec.Database), clip(dec.Name), err)
		}
		check.Layout.KeeperPaths = append(check.Layout.KeeperPaths, backup.NativeKeeperPath{Database: dec.Database, Table: dec.Name, Path: path})
	}
	check.Manifests = chain
	return check, nil
}

// refusedDatabases reads the own definition (metadata/<db>.sql) of each
// selected database, from the latest run of the chain that holds it (an
// incremental keeps an unchanged one in its base), and returns those a
// native restore cannot create, with the reason (R52), and the Keeper path
// of each that is Replicated. Only CREATE DATABASE <db> [UUID '…'] ENGINE =
// Atomic, and ENGINE = Replicated('<path>', '<shard>', '<replica>'), each
// with nothing after it, are restored (databaseDefinition). A definition
// that cannot be read through the chain's checked reader is
// ErrNativeNotVerified.
func refusedDatabases(ctx context.Context, read backup.NativeObjectReader, chain []backup.NativeChainManifest, dbs []NativeDatabase,
	selected map[string]bool) (refused, replicated, uuids map[string]string, err error) {
	// The database definitions the chain holds, by key.
	listed := map[string]bool{}
	for _, m := range chain {
		for _, o := range m.Objects {
			if rest, ok := strings.CutPrefix(o.Key, m.RunID+"/metadata/"); ok && !strings.Contains(rest, "/") && strings.HasSuffix(rest, ".sql") {
				listed[o.Key] = true
			}
		}
	}
	out, replicated, uuids := map[string]string{}, map[string]string{}, map[string]string{}
	for _, d := range dbs {
		if selected != nil && !selected[d.Name] {
			continue
		}
		key := ""
		for i := len(chain) - 1; i >= 0 && key == ""; i-- {
			if k := chain[i].RunID + "/metadata/" + escapeForFileName(d.Name) + ".sql"; listed[k] {
				key = k
			}
		}
		if key == "" {
			out[d.Name] = "its definition is not in the backup"
			continue
		}
		body, err := read(ctx, key, maxSchemaEntry)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%w: the definition of database %s: %v", backup.ErrNativeNotVerified, clip(d.Name), err)
		}
		switch path, why := databaseDefinition(key, d.Name, body); {
		case why != "":
			out[d.Name] = why
		case path != "":
			replicated[d.Name], uuids[d.Name] = path, databaseUUID(body)
		}
	}
	return out, replicated, uuids, nil
}

// databaseUUID is the UUID of body, a CREATE DATABASE db UUID '…' ("":
// without one).
func databaseUUID(body []byte) string {
	toks, err := lexSQL(string(body))
	if err != nil || len(toks) < 5 || !toks[0].is("CREATE") || !toks[1].is("DATABASE") || !toks[3].is("UUID") || toks[4].kind != tokString {
		return ""
	}
	return toks[4].val
}

// databaseDefinition reads body, the backup's definition of database db:
// "" and "" for an Atomic database a native restore creates (atomicDatabase),
// the Keeper path for a Replicated one it restores (CREATE DATABASE db
// [UUID '…'] ENGINE = Replicated('<path>', '<shard>', '<replica>'), three
// plain non-empty strings and nothing after them), and why it is not
// restored otherwise.
func databaseDefinition(key, db string, body []byte) (path, why string) {
	_, engine, err := readCreate(key, db, "", body)
	switch {
	case err != nil:
		return "", "its definition cannot be read with certainty"
	case engine == "Atomic":
		return "", atomicDatabase(key, db, body)
	case engine != "Replicated":
		return "", "it has the " + shortName(engine) + " database engine; a native restore restores Atomic and Replicated databases " +
			"only (leave it out)"
	}
	toks, err := lexSQL(string(body))
	n := len(toks)
	if err != nil || n < 10 || !toks[n-10].is("ENGINE") || !toks[n-9].punct("=") || toks[n-8].val != "Replicated" ||
		!toks[n-7].punct("(") || !toks[n-1].punct(")") || toks[n-1].depth != toks[n-7].depth {
		return "", "its definition holds more than ENGINE = Replicated('<path>', '<shard>', '<replica>')"
	}
	args := []token{toks[n-6], toks[n-4], toks[n-2]}
	if !toks[n-5].punct(",") || !toks[n-3].punct(",") {
		return "", "its definition holds more than ENGINE = Replicated('<path>', '<shard>', '<replica>')"
	}
	for _, a := range args {
		if a.kind != tokString || a.val == "" {
			return "", "its Replicated engine's path, shard and replica are not three plain strings"
		}
	}
	if strings.Contains(args[0].val, ":") {
		return "", "its Keeper path is on an auxiliary Keeper (" + clip(args[0].val) + "), which Olympos does not restore"
	}
	return args[0].val, ""
}

// atomicDatabase says why body, the backup's definition of database db, is
// not one a native restore creates ("" when it is: CREATE DATABASE db
// [UUID '…'] ENGINE = Atomic and nothing after it).
func atomicDatabase(key, db string, body []byte) string {
	_, engine, err := readCreate(key, db, "", body)
	switch {
	case err != nil:
		return "its definition cannot be read with certainty"
	case engine != "Atomic":
		return "it has the " + shortName(engine) + " database engine, not Atomic"
	}
	toks, err := lexSQL(string(body))
	if n := len(toks); err != nil || n < 3 || !toks[n-3].is("ENGINE") || !toks[n-2].punct("=") || toks[n-1].val != "Atomic" {
		return "its definition holds more than ENGINE = Atomic, which RESTORE would compare with the database a native restore creates"
	}
	return ""
}

// restoreKey is the key of an object in NativeRestoreCheck.DDL and Rows:
// its metadata file's path in the backup, as ClickHouse names it.
func restoreKey(db, name string) string {
	return "metadata/" + escapeForFileName(db) + "/" + escapeForFileName(name) + ".sql"
}

// ddlReaders is how many definitions the check reads at once: each is one
// GET from the destination, and a schema of thousands of objects would
// otherwise hold the check's slot for as many round trips.
const ddlReaders = 8

// readDefinitions reads the definitions of the selected databases' objects
// through read, ddlReaders at a time, by DDLKey. Any failure is
// ErrNativeNotVerified, naming the object.
func readDefinitions(ctx context.Context, read backup.NativeObjectReader, dbs []NativeDatabase, selected map[string]bool) (map[string][]byte, error) {
	type job struct{ db, name, key string }
	var jobs []job
	seen := map[string]bool{}
	for _, d := range dbs {
		if selected != nil && !selected[d.Name] {
			continue
		}
		for _, o := range d.Objects {
			if !seen[o.DDLKey] {
				seen[o.DDLKey] = true
				jobs = append(jobs, job{d.Name, o.Name, o.DDLKey})
			}
		}
	}
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	bodies := make([][]byte, len(jobs))
	done := make([]bool, len(jobs))
	errs := make([]error, len(jobs))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(ddlReaders, len(jobs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				// The manifest was built only from definitions up to
				// maxSchemaEntry (ObjectsFromMetadata).
				b, err := read(ctx, jobs[i].key, maxSchemaEntry)
				if err != nil {
					// A read cut by another's failure is not one.
					if !(errors.Is(err, context.Canceled) && ctx.Err() != nil) {
						errs[i] = err
					}
					cancel() // a failure stops the others
					continue
				}
				bodies[i], done[i] = b, true
			}
		}()
	}
feed:
	for i := range jobs {
		select {
		case next <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
	if err := parent.Err(); err != nil {
		return nil, err
	}
	// The first failure in the manifest's order.
	for i, j := range jobs {
		if errs[i] != nil {
			return nil, fmt.Errorf("%w: the definition of %s.%s: %v", backup.ErrNativeNotVerified, clip(j.db), clip(j.name), errs[i])
		}
	}
	out := make(map[string][]byte, len(jobs))
	for i, j := range jobs {
		if !done[i] {
			return nil, fmt.Errorf("%w: the definition of %s.%s was not read", backup.ErrNativeNotVerified, clip(j.db), clip(j.name))
		}
		out[j.key] = bodies[i]
	}
	return out, nil
}

// unverifiedCheck lists the objects of the selected databases that the
// copy's own manifest holds, when it verifies alone and is the one its copy
// row records (in.SHA256), every one left out; none otherwise.
func unverifiedCheck(ctx context.Context, in backup.NativeRestoreInput) *backup.NativeRestoreCheck {
	check := &backup.NativeRestoreCheck{Databases: []string{}, Objects: []backup.NativeDecision{}}
	if len(in.Signed) == 0 {
		return check
	}
	// It must also be the manifest the copy row records: a sidecar copied
	// from another copy of the run, or one written again, lists nothing.
	m, err := VerifySigned(ctx, in.KV, in.KeyName, in.RunID, in.Signed[len(in.Signed)-1])
	if err != nil || m.SHA256() != in.SHA256 {
		return check
	}
	selected := selectedDatabases(in.Databases)
	for _, d := range m.Databases {
		check.Databases = append(check.Databases, d.Name)
		if selected != nil && !selected[d.Name] {
			continue
		}
		for _, o := range d.Objects {
			check.Objects = append(check.Objects, backup.NativeDecision{Database: d.Name, Name: o.Name, Kind: o.Kind,
				Reason: backup.ErrNativeNotVerified.Error()})
		}
	}
	return check
}

// selectedDatabases is the set of names (trimmed, as the restore takes
// them); nil selects every database.
func selectedDatabases(names []string) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	out := map[string]bool{}
	for _, n := range names {
		out[strings.TrimSpace(n)] = true
	}
	return out
}

// ---------------------------------------------------------------- the restore (task 17)

// The statuses of system.backups a restore goes through. KILL ends one as
// RESTORE_FAILED, or as RESTORE_CANCELLED on versions that have it.
const (
	statusRestoring        = "RESTORING"
	statusRestored         = "RESTORED"
	statusRestoreFailed    = "RESTORE_FAILED"
	statusRestoreCancelled = "RESTORE_CANCELLED"
)

// NativeRestore is one native restore: where the target reads the copy,
// with which ingest credential, and what the check decided.
type NativeRestore struct {
	// URL is the copy's run directory on the endpoint,
	// "<ingest.url>/olympos/<run-id>/", and RunID that run.
	URL, RunID string
	// AccessKey and Secret are the restore's read-only ingest credential.
	// The secret goes into the statement and nowhere else.
	AccessKey, Secret string
	// Decisions are the check's for the selected databases: what is not
	// allowed is left out (EXCEPT TABLES).
	Decisions []Decision
	// DDL holds the definitions of the allowed Replicated tables, by
	// restoreKey: the restore creates them itself, with their Keeper path
	// rewritten, before RESTORE fills them. Rows holds every allowed table's
	// row count in the backup, by restoreKey. Definitions holds every
	// allowed object's definition, by restoreKey: what the target's objects
	// are compared with after RESTORE (security review v0.4, finding 1).
	DDL         map[string][]byte
	Rows        map[string]uint64
	Definitions map[string][]byte
	// Layout is the check's: the restore's form, the selected databases that
	// are Replicated in the backup, and as in the backup every Keeper path
	// RESTORE uses (docs/design/clickhouse-replicated-databases.md).
	Layout backup.NativeLayout
	// Stop delivers why the restore's ingest session stopped: the restore
	// is then ended with KILL QUERY.
	Stop <-chan string
	// Sent, when set, is called just before the RESTORE is sent.
	Sent func()
	// BeforeData, when set (restore tests only), splits the RESTORE in two
	// phases (restorePhases): the structure, then BeforeData, then the data.
	BeforeData func(ctx context.Context) error
}

// String and LogValue keep the secret out of every print and log.
func (nr NativeRestore) String() string {
	return fmt.Sprintf("clickhouse.NativeRestore{run %s, key %s, secret redacted}", nr.RunID, nr.AccessKey)
}
func (nr NativeRestore) GoString() string { return nr.String() }

func (nr NativeRestore) LogValue() slog.Value {
	return slog.GroupValue(slog.String("run", nr.RunID), slog.String("access_key", nr.AccessKey))
}

var _ backup.NativeRestorer = Engine{}

// RestoreNativeBackup implements backup.NativeRestorer with RestoreNative.
func (e Engine) RestoreNativeBackup(ctx context.Context, rc backup.RestoreContext, run backup.NativeRestoreRun) (*backup.RestoreResult, error) {
	nr := NativeRestore{URL: run.URL, RunID: run.RunID, AccessKey: run.AccessKey, Secret: run.Secret, DDL: run.DDL, Rows: run.Rows,
		Definitions: run.Definitions, Layout: run.Layout, Stop: run.Stop, Sent: run.Sent, BeforeData: run.BeforeData}
	for _, d := range run.Decisions {
		nr.Decisions = append(nr.Decisions, Decision(d))
	}
	return e.RestoreNative(ctx, rc, nr)
}

// nativeRestorePlan is what a native restore does, decided before anything
// is sent to the target.
type nativeRestorePlan struct {
	databases []string
	// tables are the allowed tables by database, in the decisions' order;
	// creates the CREATE TABLE of each Replicated one, by restoreKey.
	tables  map[string][]Decision
	creates map[string]string
	// allowed are every allowed object, by database and name, and approved
	// the definition each was allowed with: the backup's, or for a
	// Replicated table the statement the restore creates it with.
	allowed  map[objRef]Decision
	approved map[objRef]string
	// except are the objects left out, by database.
	except map[string][]Decision
	// asInBackup: the restore as in the backup, which creates nothing
	// itself; replicated are the selected databases that are Replicated in
	// the backup, and keeperPaths the layout's paths, which must be free on
	// the target before the RESTORE and are what it used after it.
	asInBackup  bool
	replicated  map[string]bool
	keeperPaths []backup.NativeKeeperPath
	// keeper is the target's macros and default replica path, read before
	// a restore as in the backup.
	keeper *keeperTarget
}

// fillApproved, before a restore as in the backup, sets the approved
// definition of every allowed table of a Replicated database whose engine
// names no path to what the target will show of it: the backup's with the
// target's default path and replica filled in (fillImplicitArgs).
func (p *nativeRestorePlan) fillApproved(k *keeperTarget) error {
	for r, d := range p.allowed {
		if d.Kind != KindTable || !p.replicated[r.db] {
			continue
		}
		body := p.approved[r]
		if !readDefinition(r.db, r.name, []byte(body)).replicated {
			continue
		}
		filled, err := fillImplicitArgs(body, r.db, r.name, k.defaultPath, k.defaultName)
		if err != nil {
			return fmt.Errorf("clickhouse: %s: %w", r, err)
		}
		p.approved[r] = filled
	}
	return nil
}

// planNativeRestore checks nr against the selection and builds the
// statements of the Replicated tables with requestID's Keeper paths. Every
// decision is of a selected database, and every definition in nr.DDL is of
// an allowed table; a definition the rewrite refuses fails the restore
// (the check ran the same rewrite).
func planNativeRestore(requestID string, databases []string, nr NativeRestore) (*nativeRestorePlan, error) {
	p := &nativeRestorePlan{tables: map[string][]Decision{}, creates: map[string]string{}, except: map[string][]Decision{},
		allowed: map[objRef]Decision{}, approved: map[objRef]string{}, replicated: map[string]bool{}}
	if !nr.Layout.Form.Valid() {
		return nil, fmt.Errorf("clickhouse: %q is not a form of a native restore", clip(string(nr.Layout.Form)))
	}
	p.asInBackup, p.keeperPaths = nr.Layout.Form.AsInBackup(), nr.Layout.KeeperPaths
	if p.asInBackup && len(nr.DDL) > 0 {
		return nil, errors.New("clickhouse: a restore as in the backup creates no table itself")
	}
	selected := map[string]bool{}
	for _, db := range databases {
		if db == "" || strings.ContainsRune(db, 0) || isSystemDatabase(db) {
			return nil, fmt.Errorf("clickhouse: database %q cannot be restored", clip(db))
		}
		if !selected[db] {
			selected[db] = true
			p.databases = append(p.databases, db)
		}
	}
	if len(p.databases) == 0 {
		return nil, errors.New("clickhouse: no databases selected")
	}
	for _, db := range nr.Layout.ReplicatedDatabases {
		if !selected[db] {
			return nil, fmt.Errorf("clickhouse: the Replicated database %s is not selected", clip(db))
		}
		p.replicated[db] = true
	}
	for _, kp := range p.keeperPaths {
		if !selected[kp.Database] || kp.Table == "" && !p.replicated[kp.Database] {
			return nil, fmt.Errorf("clickhouse: the Keeper path of %s is not of the restore", clip(kp.Database))
		}
	}
	seen := map[string]bool{}
	for _, d := range nr.Decisions {
		if !selected[d.Database] {
			return nil, fmt.Errorf("clickhouse: the decision for %s.%s is not of a selected database", clip(d.Database), clip(d.Name))
		}
		key := restoreKey(d.Database, d.Name)
		if seen[key] {
			return nil, fmt.Errorf("clickhouse: %s.%s is decided twice", clip(d.Database), clip(d.Name))
		}
		seen[key] = true
		if d.Allowed {
			body, ok := nr.Definitions[key]
			if !ok {
				return nil, fmt.Errorf("clickhouse: the approved definition of %s.%s is missing", clip(d.Database), clip(d.Name))
			}
			p.allowed[objRef{d.Database, d.Name}] = d
			p.approved[objRef{d.Database, d.Name}] = string(body)
		}
		switch {
		case !d.Allowed:
			p.except[d.Database] = append(p.except[d.Database], d)
		case d.Kind == KindTable:
			p.tables[d.Database] = append(p.tables[d.Database], d)
			if body, ok := nr.DDL[key]; ok {
				stmt, err := replicatedCreateIn(string(body), requestID, d.Database, d.Name, p.replicated[d.Database])
				if err != nil {
					return nil, fmt.Errorf("clickhouse: %s.%s: %w", clip(d.Database), clip(d.Name), err)
				}
				p.creates[key] = stmt
				p.approved[objRef{d.Database, d.Name}] = stmt
			}
		}
	}
	for key := range nr.DDL {
		if _, ok := p.creates[key]; !ok {
			return nil, fmt.Errorf("clickhouse: a definition to create (%s) is not of an allowed table", clip(key))
		}
	}
	for key := range nr.Definitions {
		if !seen[key] {
			return nil, fmt.Errorf("clickhouse: an approved definition (%s) is not of a decided object", clip(key))
		}
	}
	for _, ts := range p.tables {
		for _, d := range ts {
			if _, ok := nr.Rows[restoreKey(d.Database, d.Name)]; !ok {
				return nil, fmt.Errorf("clickhouse: the backup's row count of %s.%s is missing", clip(d.Database), clip(d.Name))
			}
		}
	}
	return p, nil
}

// restorePhase is one RESTORE of a native restore: its id in
// system.backups (its query id is NativeRestoreQueryID of it) and the
// settings it adds.
type restorePhase struct{ id, settings string }

// restorePhases are the RESTOREs of a native restore: one for a restore
// request; for a restore test (two), the structure under its own id
// (<request id>-structure), then the data under the request id into the
// tables the first made (ruling P16), with the same exclusions.
func restorePhases(requestID string, two bool) []restorePhase {
	if !two {
		return []restorePhase{{id: requestID}}
	}
	return []restorePhase{{id: requestID + "-structure", settings: "structure_only = 1"},
		{id: requestID, settings: "allow_non_empty_tables = 1"}}
}

// restoreBatches are the databases of each RESTORE of a phase, in order.
// ClickHouse reads an EXCEPT TABLES list on a DATABASE element as far as it
// goes, so a DATABASE element after it is read as a table and refused, and
// it refuses a name of another database in it (24.8 and 25.8): only the
// last element of a statement may leave tables out. The first RESTORE takes
// every database that leaves nothing out and the first that does, last;
// each other database that leaves something out has a RESTORE of its own.
func (p *nativeRestorePlan) restoreBatches() [][]string {
	var whole, partial []string
	for _, db := range p.databases {
		if len(p.except[db]) > 0 {
			partial = append(partial, db)
		} else {
			whole = append(whole, db)
		}
	}
	first := whole
	if len(partial) > 0 {
		first, partial = append(first, partial[0]), partial[1:]
	}
	out := [][]string{first}
	for _, db := range partial {
		out = append(out, []string{db})
	}
	return out
}

// batchID is the id in system.backups of the RESTORE of batch i (from 0) of
// a phase whose own id is id: the id itself for the first.
func batchID(id string, i int) string {
	if i == 0 {
		return id
	}
	return id + "-" + strconv.Itoa(i+1)
}

// checkBatchFree, as in the backup, checks right before a later RESTORE
// that none of its databases dbs exists on the target and that their
// Keeper paths are free (checkKeeperPathsFree): what the RESTOREs before it
// restored stays.
func (s *session) checkBatchFree(ctx context.Context, p *nativeRestorePlan, dbs []string) error {
	const tail = "the databases restored before it stay on the target"
	quoted := make([]string, len(dbs))
	in := map[string]bool{}
	for i, db := range dbs {
		quoted[i], in[db] = quoteString(db), true
	}
	found, err := s.queryStrings(ctx, "SELECT name FROM system.databases WHERE name IN ("+strings.Join(quoted, ", ")+") ORDER BY name")
	if err != nil {
		return fmt.Errorf("clickhouse: read the target's databases: %w", err)
	}
	if len(found) > 0 {
		names := make([]string, len(found))
		for i, r := range found {
			names[i] = clip(r[0])
		}
		return fmt.Errorf("clickhouse: database %s appeared on the target during the restore, which creates it as in the backup; %s",
			strings.Join(names, ", "), tail)
	}
	var paths []backup.NativeKeeperPath
	for _, kp := range p.keeperPaths {
		if in[kp.Database] {
			paths = append(paths, kp)
		}
	}
	if err := s.checkKeeperPathsFree(ctx, p.keeper, paths, tail); err != nil {
		return fmt.Errorf("clickhouse: %w", err)
	}
	return nil
}

// testBeforeBatch, set by a test only, runs before the check of a later
// RESTORE of the structure (checkBatchFree).
var testBeforeBatch func(requestID string, batch int)

// only is p for databases dbs alone: what a failed restore compares, and
// may drop from, after a later RESTORE was refused.
func (p *nativeRestorePlan) only(dbs []string) *nativeRestorePlan {
	in := map[string]bool{}
	for _, db := range dbs {
		in[db] = true
	}
	q := *p
	q.databases, q.replicated, q.keeperPaths = nil, map[string]bool{}, nil
	for _, db := range p.databases {
		if in[db] {
			q.databases = append(q.databases, db)
		}
	}
	for db := range p.replicated {
		if in[db] {
			q.replicated[db] = true
		}
	}
	for _, kp := range p.keeperPaths {
		if in[kp.Database] {
			q.keeperPaths = append(q.keeperPaths, kp)
		}
	}
	return &q
}

// restoreStatement is the RESTORE of a native restore (design §6, R26, R51)
// of databases (a batch of restoreBatches), with id in system.backups and the
// phase's settings added. It holds the secret: never log it, log
// redactStatement of it.
func restoreStatement(p *nativeRestorePlan, nr NativeRestore, databases []string, requestID, settings string) string {
	var b strings.Builder
	b.WriteString("RESTORE ")
	for i, db := range databases {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("DATABASE " + quoteIdent(db))
		for j, d := range p.except[db] {
			if j == 0 {
				b.WriteString(" EXCEPT TABLES ")
			} else {
				b.WriteString(", ")
			}
			b.WriteString(quoteIdent(db) + "." + quoteIdent(d.Name))
		}
	}
	b.WriteString(" FROM S3(" + quoteString(nr.URL) + ", " + quoteString(nr.AccessKey) + ", " + quoteString(nr.Secret) + ")")
	// allow_s3_native_copy = 0 (R51): a target table on an S3 disk would
	// otherwise copy its files server-side (CopyObject through the disk's
	// own S3 client), past the endpoint's verified read.
	b.WriteString(" SETTINGS async = 1, allow_different_table_def = 1, allow_s3_native_copy = 0, " +
		"use_same_s3_credentials_for_base_backup = 1, id = " + quoteString(requestID))
	// Next to the source, a database that is Replicated in the backup is
	// restored into the Atomic one the restore created or found empty
	// (docs/design/clickhouse-replicated-databases.md, spike 3).
	if !p.asInBackup && len(p.replicated) > 0 {
		b.WriteString(", allow_different_database_def = 1")
	}
	if settings != "" {
		b.WriteString(", " + settings)
	}
	return b.String()
}

// RestoreNative restores a native copy into the target of rc (design §6,
// Execute): it creates the selected databases that do
// not exist (an existing one must be empty), then every allowed Replicated
// table from the backup's own CREATE TABLE with its Keeper path rewritten
// and its UUID dropped (replicatedCreate), then sends RESTORE … EXCEPT
// TABLES <every object left out> with async = 1, on a new connection in the
// first restored database, which fills the tables it finds and creates the
// others, and polls system.backups every 5 s. When
// nr.Stop delivers or ctx is cancelled, it KILLs the RESTORE on that
// connection, and on a new one when it lost track of it (an error wrapping
// backup.ErrNativeOrphan says that did not end it either). After RESTORED,
// every allowed table's row count must be the backup's; a table that
// differs fails the restore, named. With nr.BeforeData (a restore test),
// the RESTORE runs in two phases (restorePhases), BeforeData between them.
//
// The statement and its secret are never logged or returned.
func (Engine) RestoreNative(ctx context.Context, rc backup.RestoreContext, nr NativeRestore) (_ *backup.RestoreResult, err error) {
	res := &backup.RestoreResult{Items: []backup.RestoreItem{}, Notes: []string{}, Created: []string{}}
	defer func() {
		if err != nil {
			err = errors.New(maskSecret(err.Error(), nr.Secret))
		}
	}()
	if rc.Progress == nil {
		rc.Progress = func(backup.Progress) {}
	}
	if !isRunID(rc.RequestID) {
		return res, fmt.Errorf("clickhouse: request id %q is not a lower-case UUID", clip(rc.RequestID))
	}
	if !isRunID(nr.RunID) {
		return res, fmt.Errorf("clickhouse: native run id %q is not a lower-case UUID", clip(nr.RunID))
	}
	if nr.AccessKey == "" || nr.Secret == "" {
		return res, errors.New("clickhouse: a native restore needs its ingest credential")
	}
	if _, err := runURL(nr.URL, nr.RunID); err != nil {
		return res, err
	}
	plan, err := planNativeRestore(rc.RequestID, rc.Databases, nr)
	if err != nil {
		return res, err
	}
	opts, err := ParseOptions(rc.EngineContext.Options)
	if err != nil {
		return res, err
	}
	s, err := connect(ctx, rc.EngineContext, opts)
	if err != nil {
		return res, err
	}
	defer func() { s.close() }()
	ts, err := s.inspectTarget(ctx, plan.databases)
	if err != nil {
		return res, fmt.Errorf("clickhouse: %w", err)
	}
	major, minor, ok := parseVersion(ts.version)
	if !ok || major < 24 || major == 24 && minor < 8 {
		return res, fmt.Errorf("clickhouse: native backups are restored into ClickHouse 24.8 or later, and this target runs %s", clip(ts.version))
	}
	for _, db := range plan.databases {
		d, ok := ts.dbs[db]
		switch {
		case !ok:
		case plan.asInBackup:
			return res, fmt.Errorf("clickhouse: database %s exists on the target, and a restore as in the backup creates it: drop it, or "+
				"restore next to the source; nothing was written", clip(db))
		case d.objects > 0:
			return res, fmt.Errorf("clickhouse: database %s exists on the target with tables, views or dictionaries in it; nothing was written", clip(db))
		case len(plan.replicated) > 0 && d.engine != "Atomic":
			// The statements carry allow_different_database_def, which would
			// restore into any database it finds (security review v0.7.2,
			// finding 5): next to the source, with a database that is
			// Replicated in the backup, only an Atomic one is restored into.
			return res, fmt.Errorf("clickhouse: database %s exists on the target with the %s engine; next to the source, a restore "+
				"with a database that is Replicated in the backup goes into Atomic databases only; nothing was written", clip(db), shortName(d.engine))
		default:
			if why := databaseEngineProblem(d.engine); why != "" {
				return res, fmt.Errorf("clickhouse: database %s exists on the target, and %s; nothing was written", clip(db), why)
			}
		}
	}

	log := slog.Default().With("restore_id", rc.RequestID, "run", nr.RunID)
	// As in the backup: every Keeper path RESTORE will use must be free on
	// the target's Keeper, or the target would join a live replica set; and
	// what the target will show of a table whose engine names no path is the
	// backup's with the target's defaults.
	if plan.asInBackup {
		if plan.keeper, err = s.keeperTarget(ctx); err != nil {
			return res, fmt.Errorf("clickhouse: %w", err)
		}
		if err := s.checkKeeperPathsFree(ctx, plan.keeper, plan.keeperPaths, "nothing was written"); err != nil {
			return res, fmt.Errorf("clickhouse: %w", err)
		}
		if err := plan.fillApproved(plan.keeper); err != nil {
			return res, err
		}
	}
	// 1. The databases, 2. the Replicated tables: RESTORE fills a table it
	// finds (allow_different_table_def) and creates the others. As in the
	// backup, RESTORE creates them all.
	for _, db := range plan.databases {
		if _, ok := ts.dbs[db]; ok || plan.asInBackup {
			continue
		}
		if err := s.exec(ctx, databaseSQL(db)); err != nil {
			return res, fmt.Errorf("clickhouse: create database %s: %w", clip(db), err)
		}
		res.Created = append(res.Created, db)
		rc.Progress(backup.Progress{Phase: "restore", Database: db, Created: slices.Clone(res.Created)})
	}
	for _, db := range plan.databases {
		for _, d := range plan.tables[db] {
			stmt, ok := plan.creates[restoreKey(db, d.Name)]
			if !ok {
				continue
			}
			if err := s.exec(ctx, stmt); err != nil {
				return res, fmt.Errorf("clickhouse: create the Replicated table %s.%s: %w", clip(db), clip(d.Name), createError(err))
			}
			log.Info("clickhouse: created a Replicated table before its RESTORE", "database", db, "table", d.Name,
				"keeper_path", keeperPath(rc.RequestID, db, d.Name))
			rc.Progress(backup.Progress{Phase: "restore", Database: db, Table: d.Name, Created: slices.Clone(res.Created)})
		}
	}

	// 3. RESTORE, polled as a backup is, on a connection whose default
	// database is the first restored one (security review v0.4, finding 4):
	// RESTORE qualifies a definition's unqualified names with the session's
	// database, and that one held nothing before this restore (it created it
	// or found it empty), so such a name can only reach what the restore
	// creates, never system's tables. The allowlist refuses such a name, and
	// the definitions are compared after the restore, besides.
	// As in the backup no restored database exists before the RESTORE: the
	// session's database is an empty one of the restore's own, dropped after.
	sessionDB := plan.databases[0]
	if plan.asInBackup {
		sessionDB = scratchDatabase(rc.RequestID)
		if err := s.exec(ctx, "CREATE DATABASE "+quoteIdent(sessionDB)+" ENGINE = Atomic"); err != nil {
			return res, fmt.Errorf("clickhouse: create the restore's session database %s: %w", sessionDB, err)
		}
		defer func() {
			ds, derr := connect(context.WithoutCancel(ctx), rc.EngineContext, opts)
			if derr == nil {
				derr = ds.exec(context.WithoutCancel(ctx), "DROP DATABASE IF EXISTS "+quoteIdent(sessionDB)+" SYNC")
				ds.close()
			}
			if derr != nil {
				log.Error("clickhouse: could not drop the restore's session database", "database", sessionDB, "err", derr.Error())
				res.Notes = append(res.Notes, "The restore's empty session database "+sessionDB+" is left on the target: drop it ("+
					"DROP DATABASE "+quoteIdent(sessionDB)+" SYNC).")
			}
		}()
	}
	s.close()
	if s, err = connectIn(ctx, rc.EngineContext, opts, sessionDB); err != nil {
		return res, err
	}
	again := func(ctx context.Context) (*session, error) { return connect(ctx, rc.EngineContext, opts) }
	// A restore test's two phases: the structure, the step between (it
	// stops merges), then the data.
	batches := plan.restoreBatches()
	cleanup := plan
	for i, ph := range restorePhases(rc.RequestID, nr.BeforeData != nil) {
		var err error
		for j, dbs := range batches {
			// As in the backup, each later RESTORE of the structure checks
			// again that its databases and Keeper paths are free: the one
			// before it may have run for hours (security review v0.7.2,
			// finding 3).
			if plan.asInBackup && i == 0 && j > 0 {
				if testBeforeBatch != nil {
					testBeforeBatch(rc.RequestID, j)
				}
				if err = s.checkBatchFree(ctx, plan, dbs); err != nil {
					// What is in the databases of this RESTORE and the ones
					// after it is not the restore's: only those of the
					// RESTOREs that ran are compared (and dropped from).
					var ran []string
					for _, b := range batches[:j] {
						ran = append(ran, b...)
					}
					cleanup = plan.only(ran)
					break
				}
			}
			if err = s.runRestore(ctx, log, plan, nr, dbs, batchID(ph.id, j), ph.settings, again); err != nil {
				break
			}
		}
		if err == nil && i == 0 && nr.BeforeData != nil {
			if berr := nr.BeforeData(ctx); berr != nil {
				err = fmt.Errorf("clickhouse: between the structure and the data of the restore: %w", berr)
			}
		}
		if err != nil {
			// A RESTORE that failed or was ended leaves what it created (R52):
			// what of that is not what was approved, or was to be left out, is
			// dropped all the same (security review v0.4, finding 1). Not while
			// it may still run.
			if !errors.Is(err, ErrNativeOrphan) {
				if perr := s.checkAfterRestore(context.WithoutCancel(ctx), log, cleanup, again); perr != nil {
					err = fmt.Errorf("%w; besides, %v", err, strings.TrimPrefix(perr.Error(), "clickhouse: "))
				}
			}
			return res, err
		}
	}

	// 4. What the target holds now: exactly what was allowed, as it was
	// approved.
	if err := s.checkRestoredObjects(ctx, log, plan, false); err != nil {
		return res, err
	}

	// 5. The row counts.
	var mismatched []string
	for _, db := range plan.databases {
		item := backup.RestoreItem{Name: db, Status: "succeeded"}
		for _, d := range plan.tables[db] {
			n, err := s.queryValue(ctx, "SELECT toString(count()) FROM "+quoteIdent(db)+"."+quoteIdent(d.Name))
			if err != nil {
				return res, fmt.Errorf("clickhouse: count the rows of %s.%s: %w", clip(db), clip(d.Name), err)
			}
			got, err := strconv.ParseUint(n, 10, 64)
			if err != nil {
				return res, fmt.Errorf("clickhouse: the row count of %s.%s is %q", clip(db), clip(d.Name), clip(n))
			}
			want := nr.Rows[restoreKey(db, d.Name)]
			tr := backup.TableResult{Name: printable(d.Name), Kind: backup.TableKindTable, RowsBackup: rowsPtr(want), RowsRestored: rowsPtr(got),
				Status: backup.TableMatch}
			if got != want {
				mismatched = append(mismatched, fmt.Sprintf("%s.%s has %d rows, the backup %d", printable(db), printable(d.Name), got, want))
				item.Status = "failed"
				tr.Status, tr.Reason = backup.TableMismatch, fmt.Sprintf("%d rows on the target, the backup %d", got, want)
			}
			item.TableResults = append(item.TableResults, tr)
			item.Tables++
			item.Rows += int64(got)
		}
		// The other objects restored (views, dictionaries, ...), and those
		// left out, in the decisions' order.
		for _, d := range nr.Decisions {
			switch {
			case d.Database != db || d.Allowed && d.Kind == KindTable:
			case d.Allowed:
				item.TableResults = append(item.TableResults, backup.TableResult{Name: printable(d.Name), Kind: tableKind(d.Kind),
					Status: backup.TableCreated})
			default:
				item.TableResults = append(item.TableResults, backup.TableResult{Name: printable(d.Name), Kind: tableKind(d.Kind),
					Status: backup.TableLeftOut, Reason: printable(d.Reason)})
			}
		}
		for _, d := range plan.except[db] {
			item.Skipped = append(item.Skipped, printable(d.Name)+": "+d.Reason)
		}
		if item.Status == "failed" {
			item.Error = "row counts differ from the backup's"
		}
		item.CapTableResults()
		res.Items = append(res.Items, item)
		rc.Progress(backup.Progress{Phase: "restore", Database: db, Done: doneNames(res.Items), Created: slices.Clone(res.Created)})
	}
	if len(mismatched) > 0 {
		return res, fmt.Errorf("clickhouse: the restored row counts differ from the backup's: %s", strings.Join(mismatched, "; "))
	}
	return res, nil
}

// scratchDatabase is the session database of a restore as in the backup:
// empty, of the restore's own, so RESTORE qualifies an unqualified name with
// a database that holds nothing (security review v0.4, finding 4).
func scratchDatabase(requestID string) string {
	return "_olympos_restore_" + strings.ReplaceAll(requestID, "-", "")
}

func doneNames(items []backup.RestoreItem) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Name
	}
	return out
}

// runRestore sends the RESTORE and follows it to its end, as runBackup does
// a backup: once the statement may have reached the server, every way out
// that did not see the restore end goes through a KILL, on the run's
// connection when it still works, else on a new one.
func (s *session) runRestore(ctx context.Context, log *slog.Logger, p *nativeRestorePlan, nr NativeRestore, databases []string, requestID,
	settings string, again redial) error {
	select {
	case reason, ok := <-nr.Stop:
		return fmt.Errorf("clickhouse: native restore not started: the ingest session stopped (%s)", stopReason(reason, ok))
	default:
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("clickhouse: native restore not started: %w", err)
	}
	op := restoreOp(requestID, nr.Secret)
	stmt := restoreStatement(p, nr, databases, requestID, settings)
	log.Info("clickhouse: starting a native restore", "query_id", op.queryID, "statement", redactStatement(stmt))
	if nr.Sent != nil {
		nr.Sent()
	}
	if err := s.nativeExec(context.WithoutCancel(ctx), stmt, op.queryID, nativeRestoreSettings...); err != nil {
		if e, refused := ch.AsException(err); refused {
			// The server refused the statement: no restore runs. Its message
			// can quote the statement and the backup's DDL: only its summary.
			name := ""
			if e.Code.IsAError() {
				name = e.Code.String()
			}
			return fmt.Errorf("clickhouse: RESTORE refused: %s", serverErrorSummary(maskSecret(e.Message, nr.Secret), int(e.Code), name))
		}
		return op.orphanKill(log, again, "RESTORE: "+maskSecret(err.Error(), nr.Secret))
	}
	tick := time.NewTicker(nativePollInterval)
	defer tick.Stop()
	for {
		status, msg, err := s.backupStatus(context.WithoutCancel(ctx), requestID)
		if err != nil {
			return op.orphanKill(log, again, "read system.backups: "+maskSecret(err.Error(), nr.Secret))
		}
		switch status {
		case statusRestored:
			log.Info("clickhouse: native restore done")
			return nil
		case statusRestoreFailed, statusRestoreCancelled:
			// system.backups.error can quote the backup's DDL (R52): only its
			// summary, and where the whole message is.
			return fmt.Errorf("clickhouse: native restore %s: %s; the whole message: run SELECT error FROM system.backups WHERE id = %s on the target",
				status, serverErrorSummary(maskSecret(msg, nr.Secret), 0, ""), quoteString(requestID))
		case statusRestoring:
		case "":
			return op.orphanKill(log, again, "the native restore is no longer in system.backups (did the server restart?)")
		default:
			return op.orphanKill(log, again, fmt.Sprintf("the native restore has the unexpected status %q", clip(status)))
		}
		select {
		case <-tick.C:
		case reason, ok := <-nr.Stop:
			return op.kill(s, log, again, "the ingest session stopped: "+stopReason(reason, ok))
		case <-ctx.Done():
			return op.kill(s, log, again, ctx.Err().Error())
		}
	}
}

// nativeOp is a RESTORE that KILL ends: its id in system.backups, its query
// id, the secret to mask, and its statuses.
type nativeOp struct {
	id, queryID, secret, hint string
	running, done             string
	ended                     []string // the statuses KILL leaves
}

func restoreOp(requestID, secret string) nativeOp {
	return nativeOp{id: requestID, queryID: backup.NativeRestoreQueryID(requestID), secret: secret,
		hint: backup.NativeRestoreKillQuery(requestID), running: statusRestoring, done: statusRestored,
		ended: []string{statusRestoreFailed, statusRestoreCancelled}}
}

// kill ends a running restore with KILL QUERY … SYNC on s and waits up to
// nativeKillWait for system.backups to show it ended; when that fails, it
// tries once more on a new connection (orphanKill). It always returns an
// error that names why.
func (op nativeOp) kill(s *session, log *slog.Logger, again redial, why string) error {
	ctx, cancel := context.WithTimeout(context.Background(), nativeKillWait)
	defer cancel()
	log.Warn("clickhouse: ending the native restore with KILL QUERY", "query_id", op.queryID, "reason", why)
	status, err := op.killOn(ctx, s)
	switch {
	case slices.Contains(op.ended, status):
		log.Warn("clickhouse: native restore ended by KILL QUERY", "status", status)
		return fmt.Errorf("clickhouse: native restore ended (%s): KILL QUERY made it %s", why, status)
	case status == op.done:
		return fmt.Errorf("clickhouse: native restore ended (%s), although it was done before KILL QUERY", why)
	case err != nil:
		return op.orphanKill(log, again, why+"; KILL QUERY: "+maskSecret(err.Error(), op.secret))
	default:
		return op.orphanKill(log, again, fmt.Sprintf("%s; still %s %s after KILL QUERY", why, statusText(status), nativeKillWait))
	}
}

// orphanKill is the last try to end a restore the run lost track of: one
// KILL QUERY … SYNC on a new connection, within nativeKillWait. When that
// does not end it either, the error wraps ErrNativeRestoreOrphan and names the
// statement that ends it.
func (op nativeOp) orphanKill(log *slog.Logger, again redial, why string) error {
	ctx, cancel := context.WithTimeout(context.Background(), nativeKillWait)
	defer cancel()
	log.Warn("clickhouse: lost the native restore; KILL QUERY on a new connection", "query_id", op.queryID, "reason", why)
	var status string
	s, err := again(ctx)
	if err != nil {
		err = fmt.Errorf("a new connection: %s", maskSecret(err.Error(), op.secret))
	} else {
		defer s.close()
		status, err = op.killOn(ctx, s)
		if err != nil {
			err = errors.New(maskSecret(err.Error(), op.secret))
		}
	}
	switch {
	case slices.Contains(op.ended, status):
		return fmt.Errorf("clickhouse: native restore ended (%s): KILL QUERY on a new connection made it %s", why, status)
	case status == op.done:
		return fmt.Errorf("clickhouse: native restore ended (%s), although it was done", why)
	}
	end := "; run " + op.hint + " on the target"
	if err != nil {
		err = fmt.Errorf("%w (%s); KILL QUERY on a new connection failed: %v%s", ErrNativeRestoreOrphan, why, err, end)
	} else {
		err = fmt.Errorf("%w (%s); after KILL QUERY on a new connection it is %s%s", ErrNativeRestoreOrphan, why, statusText(status), end)
	}
	log.Error("clickhouse: the native restore may still run on the server", "query_id", op.queryID, "err", err)
	return err
}

// killOn sends KILL QUERY … SYNC for op on s and reads its status once a
// second until it is no longer running, ctx ends, or the row is missing.
func (op nativeOp) killOn(ctx context.Context, s *session) (string, error) {
	if err := s.nativeExec(ctx, "KILL QUERY WHERE query_id = "+quoteString(op.queryID)+" SYNC", ""); err != nil {
		return "", err
	}
	for {
		status, _, err := s.backupStatus(ctx, op.id)
		if err != nil {
			return "", err
		}
		if status != op.running {
			return status, nil
		}
		select {
		case <-ctx.Done():
			return status, nil
		case <-time.After(time.Second):
		}
	}
}

// serverErrorSummary is what is kept of a ClickHouse error message (R52):
// the message can quote the statement and the backup's DDL, and a
// dictionary's or a database's source can carry a password there. What is
// kept is the error code and name (code and name, or read from msg's
// "Code: N." and its last "(NAME)") and the start of its first line, cut
// before the first quote character or CREATE, at most 120 characters.
func serverErrorSummary(msg string, code int, name string) string {
	if code == 0 {
		if m := errorCodeRe.FindStringSubmatch(msg); m != nil {
			code, _ = strconv.Atoi(m[1])
		}
	}
	if name == "" || name == "UNKNOWN" {
		if m := errorNameRe.FindAllStringSubmatch(msg, -1); m != nil {
			name = m[len(m)-1][1]
		}
	}
	line, _, _ := strings.Cut(msg, "\n")
	line = errorNameRe.ReplaceAllString(errorCodeRe.ReplaceAllString(line, ""), "")
	for {
		t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "DB::Exception:"))
		if t == strings.TrimSpace(line) {
			break
		}
		line = t
	}
	if i := strings.IndexAny(line, "'\"`"); i >= 0 {
		line = line[:i]
	}
	if i := strings.Index(strings.ToUpper(line), "CREATE "); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimRight(strings.TrimSpace(line), ":,;( ")
	if r := []rune(line); len(r) > 120 {
		line = string(r[:120]) + "…"
	}
	line = printable(line)
	head := "Code " + strconv.Itoa(code)
	if code == 0 {
		head = "an error"
	}
	if name != "" && name != "UNKNOWN" {
		head += " " + name
	}
	if line == "" {
		return head
	}
	return head + ": " + line
}

var (
	errorCodeRe = regexp.MustCompile(`Code: (\d+)\.\s*`)
	errorNameRe = regexp.MustCompile(`\(([A-Z][A-Z0-9_]{2,})\)`)
)

// checkRestoredObjects checks, after RESTORED, that the restored databases
// hold what was allowed and nothing else: an object left out that is there
// (an EXCEPT TABLES name RESTORE did not match), or one the restore was not
// to create, fails the restore, named; so does an allowed one that is
// missing. A materialized view's inner table belongs to an allowed view of
// its database: .inner_id.<its UUID> or .inner.<its name>.
//
// Each allowed object must also be what was approved (security review v0.4,
// finding 1): its engine and create_table_query those of its approved
// definition, which the allowlist allows again, reading only what the
// restore was to create (restoredMismatch, innerMismatch). An object
// RESTORE created other than approved, or created although it was left out,
// is dropped at once, and the restore fails naming it: those databases held
// nothing before this restore, so the object is this restore's, and it may
// reach outside the target. An object the restore was not to create at all
// is someone else's: it is named, never dropped.
//
// After a RESTORE that failed (failed), what it did not get to is not a
// problem: only what it created other than approved, or left out, is.
func (s *session) checkRestoredObjects(ctx context.Context, log *slog.Logger, p *nativeRestorePlan, failed bool) error {
	quoted := make([]string, len(p.databases))
	for i, db := range p.databases {
		quoted[i] = quoteString(db)
	}
	rows, err := s.queryStrings(ctx, "SELECT database, name, toString(uuid), engine, create_table_query FROM system.tables WHERE database IN ("+
		strings.Join(quoted, ", ")+") ORDER BY database, name", schemaSettings...)
	if err != nil {
		return fmt.Errorf("clickhouse: list the restored objects: %w", err)
	}
	found := make([]restoredObject, len(rows))
	for i, r := range rows {
		found[i] = restoredObject{db: r[0], name: r[1], uuid: r[2], engine: r[3], query: r[4]}
	}
	problems, drop := p.restoredObjects(found, failed)
	if p.asInBackup && p.keeper != nil {
		problems = append(problems, s.checkRestoredPaths(ctx, p, found)...)
		var held []string
		drop, held = s.keepDropsOfLoneReplicas(ctx, p, drop)
		problems = append(problems, held...)
	}
	for _, o := range drop {
		stmt := dropStatement(o)
		if err := s.client.Do(ctx, ch.Query{Body: stmt, Settings: append(slices.Clone(ddlSettings), dropSettings...)}); err != nil {
			log.Error("clickhouse: could not drop an object the restore created other than approved", "database", o.db, "name", o.name,
				"err", err.Error())
			problems = append(problems, fmt.Sprintf("%s could not be dropped (%s): run %s on the target", objRef{o.db, o.name},
				serverErrorSummary(err.Error(), 0, ""), stmt))
			continue
		}
		log.Warn("clickhouse: dropped an object the restore created other than approved", "database", o.db, "name", o.name)
	}
	if len(problems) == 0 {
		return nil
	}
	slices.Sort(problems)
	if len(problems) > 5 {
		problems = append(problems[:5], fmt.Sprintf("and %d more", len(problems)-5))
	}
	return fmt.Errorf("clickhouse: the restored databases do not hold what was decided: %s", strings.Join(problems, "; "))
}

// checkAfterRestore is checkRestoredObjects after a RESTORE that did not end
// RESTORED, within nativeKillWait, on s or, when s fails, on a new
// connection.
func (s *session) checkAfterRestore(ctx context.Context, log *slog.Logger, p *nativeRestorePlan, again redial) error {
	ctx, cancel := context.WithTimeout(ctx, nativeKillWait)
	defer cancel()
	err := s.checkRestoredObjects(ctx, log, p, true)
	if _, refused := ch.AsException(err); err == nil || refused || !strings.Contains(err.Error(), "list the restored objects") {
		return err
	}
	ns, cerr := again(ctx)
	if cerr != nil {
		log.Error("clickhouse: could not check what a failed restore created", "err", cerr.Error())
		return err
	}
	defer ns.close()
	return ns.checkRestoredObjects(ctx, log, p, true)
}

// dropSettings let a drop go ahead when other objects depend on the one
// dropped (a dictionary on a table, a view on a view): what is dropped is
// not what was approved, whatever depends on it.
var dropSettings = []ch.Setting{{Key: "check_table_dependencies", Value: "0"}, {Key: "check_referential_table_dependencies", Value: "0"}}

// restoredObject is a row of system.tables.
type restoredObject struct{ db, name, uuid, engine, query string }

// restoredObjects is checkRestoredObjects on the rows found: the problems,
// and the objects to drop (each once: an inner table's view for the inner
// table).
func (p *nativeRestorePlan) restoredObjects(found []restoredObject, failed bool) (problems []string, drop []restoredObject) {
	views := map[string]string{} // "<db>\x00.inner_id.<uuid>" or ".inner.<name>" → the view
	byRef := map[objRef]restoredObject{}
	for _, o := range found {
		byRef[objRef{o.db, o.name}] = o
		if d, ok := p.allowed[objRef{o.db, o.name}]; ok && d.Kind == KindMaterializedView {
			views[o.db+"\x00.inner_id."+o.uuid] = o.name
			views[o.db+"\x00.inner."+o.name] = o.name
		}
	}
	excluded := map[objRef]bool{}
	for db, ds := range p.except {
		for _, d := range ds {
			excluded[objRef{db, d.Name}] = true
		}
	}
	dropped := map[objRef]bool{}
	dropIt := func(o restoredObject) {
		if r := (objRef{o.db, o.name}); !dropped[r] {
			dropped[r] = true
			drop = append(drop, o)
		}
	}
	seen := map[objRef]bool{}
	for _, o := range found {
		r := objRef{o.db, o.name}
		seen[r] = true
		switch view := views[o.db+"\x00"+o.name]; {
		case p.allowed[r].Name != "":
			if why := restoredMismatch(o, p.allowed[r].Kind, p.approved[r], p.allowed); why != "" {
				problems = append(problems, r.String()+" is not what was approved ("+why+"); it was dropped")
				dropIt(o)
			}
		case isInnerName(o.name) && view != "":
			mv := objRef{o.db, view}
			if why := innerMismatch(o, mv, p.approved[mv]); why != "" {
				problems = append(problems, r.String()+", the inner table of "+mv.String()+", is not what was approved ("+why+"); "+
					mv.String()+" was dropped")
				dropIt(byRef[mv])
			}
		case excluded[r]:
			problems = append(problems, r.String()+" was to be left out, and the target holds it; it was dropped")
			dropIt(o)
		case !failed:
			problems = append(problems, r.String()+" is not an object the restore was to create")
		}
	}
	for r := range p.allowed {
		if !seen[r] && !failed {
			problems = append(problems, r.String()+" was to be restored, and the target does not hold it")
		}
	}
	return problems, drop
}
