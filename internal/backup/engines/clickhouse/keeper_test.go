package clickhouse

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

// A restore as in the backup expands every Keeper path as ClickHouse does,
// with the target's macros (docs/design/clickhouse-replicated-databases.md).
func TestKeeperPathExpand(t *testing.T) {
	k := &keeperTarget{macros: map[string]string{"shard": "s1", "replica": "r1", "cluster": "c"},
		defaultPath: clickhouseDefaultReplicaPath, defaultName: clickhouseDefaultReplicaName}
	for _, c := range []struct {
		path, db, table, uuid, want string
		fresh                       bool
	}{
		{"/clickhouse/databases/prod", "prod", "", "", "/clickhouse/databases/prod", false},
		{"/clickhouse/databases/{database}/", "prod", "", "", "/clickhouse/databases/prod", false},
		{"/t/{shard}/{database}/{table}", "prod", "events", "", "/t/s1/prod/events", false},
		{"/{cluster}/{table}", "prod", "events", "", "/c/events", false},
		{"", "prod", "events", "", "/clickhouse/tables/{uuid}/s1", true},
		{"", "prod", "events", "1b2c", "/clickhouse/tables/1b2c/s1", false},
		{"/clickhouse/tables/{uuid}/{shard}", "prod", "events", "", "/clickhouse/tables/{uuid}/s1", true},
	} {
		got, fresh, err := k.expand(c.path, c.db, c.table, c.uuid)
		if err != nil || got != c.want || fresh != c.fresh {
			t.Errorf("expand(%q, %s.%s, %q) = %q, %v, %v; want %q, %v", c.path, c.db, c.table, c.uuid, got, fresh, err, c.want, c.fresh)
		}
	}
	for path, why := range map[string]string{
		"/t/{layer}/x":   "the target has no macro {layer}",
		"aux:/t/x":       "is not a path on the target's own Keeper",
		"t/x":            "is not a path on the target's own Keeper",
		"/t//x":          "/t//x",
		"/t/../x":        "/t/../x",
		"/t/{table}":     "{table} in a database's path",
		"/t/{shard}{x}/": "the target has no macro {x}",
	} {
		table := "events"
		if strings.Contains(path, "{table}") {
			table = ""
		}
		if _, _, err := k.expand(path, "prod", table, ""); !errors.Is(err, errKeeperPath) || !strings.Contains(err.Error(), why) {
			t.Errorf("expand(%q): %v, want %q", path, err, why)
		}
	}
	if _, _, err := k.expand("", "prod", "", ""); !errors.Is(err, errKeeperPath) {
		t.Errorf("a database's default path: %v", err)
	}
}

func TestReplicatedEnginePathAndUUID(t *testing.T) {
	if p, ok := replicatedEnginePath("Replicated('/clickhouse/databases/prod', '{shard}', '{replica}')"); !ok || p != "/clickhouse/databases/prod" {
		t.Fatalf("replicatedEnginePath: %q %v", p, ok)
	}
	for _, e := range []string{"Atomic", "Replicated(x, 's', 'r')", ""} {
		if _, ok := replicatedEnginePath(e); ok {
			t.Errorf("replicatedEnginePath(%q) read a path", e)
		}
	}
	ref := objRef{"prod", "events"}
	if u := definitionUUID(ref, "CREATE TABLE prod.events UUID '"+rrUUID+"' (`id` UInt64) ENGINE = Log"); u != rrUUID {
		t.Fatalf("definitionUUID: %q", u)
	}
	if u := definitionUUID(ref, "CREATE TABLE prod.events (`id` UInt64) ENGINE = Log"); u != "" {
		t.Fatalf("definitionUUID without one: %q", u)
	}
}

// What the target shows of a table of a Replicated database whose engine
// names no path: the backup's text with the default path and replica in
// front of the engine's own arguments; a named path is kept.
func TestFillImplicitArgs(t *testing.T) {
	head := "CREATE TABLE prod.r UUID '" + rrUUID + "' (`id` UInt64, `ver` UInt32) ENGINE = "
	for in, want := range map[string]string{
		"ReplicatedReplacingMergeTree(ver) ORDER BY id":      "ReplicatedReplacingMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}', ver) ORDER BY id",
		"ReplicatedMergeTree ORDER BY id":                    "ReplicatedMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}') ORDER BY id",
		"ReplicatedMergeTree('/p/{shard}', 'x') ORDER BY id": "ReplicatedMergeTree('/p/{shard}', 'x') ORDER BY id",
	} {
		got, err := fillImplicitArgs(head+in, "prod", "r", clickhouseDefaultReplicaPath, clickhouseDefaultReplicaName)
		if err != nil || got != head+want {
			t.Errorf("fillImplicitArgs(%q)\n got %q, %v\nwant %q", in, got, err, head+want)
		}
		if !sameDefinition(head+want, strings.Replace(head+want, rrUUID, "6f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e61", 1)) {
			t.Errorf("a new UUID is not the same definition: %q", in)
		}
	}
}

// The plan and the RESTORE of each form: as in the backup nothing is created
// and the statement is today's; next to the source a Replicated database of
// the backup adds allow_different_database_def, and its tables are created
// on Olympos's path, an engine with no path included.
func TestNativeRestorePlanByForm(t *testing.T) {
	const req = "4b1d6c2e-7f3a-4e5b-8c9d-0a1b2c3d4e5f"
	body := "CREATE TABLE prod.events UUID '" + rrUUID + "' (`id` UInt64) ENGINE = ReplicatedMergeTree ORDER BY id"
	key := restoreKey("prod", "events")
	base := NativeRestore{URL: nrURL + "/olympos/" + nrFull + "/", RunID: nrFull, AccessKey: "OLYKEY", Secret: "s3cr3t-canary",
		Decisions:   []Decision{{Database: "prod", Name: "events", Kind: KindTable, Allowed: true}},
		Rows:        map[string]uint64{key: 3},
		Definitions: map[string][]byte{key: []byte(body)}}

	next := base
	next.DDL = map[string][]byte{key: []byte(body)}
	next.Layout = backup.NativeLayout{ReplicatedDatabases: []string{"prod"}}
	p, err := planNativeRestore(req, []string{"prod"}, next)
	if err != nil {
		t.Fatal(err)
	}
	if want := "CREATE TABLE prod.events (`id` UInt64) ENGINE = ReplicatedMergeTree('/olympos-restore/" + req + "/prod/events', '{replica}') ORDER BY id"; p.creates[key] != want {
		t.Fatalf("next to the source creates\n%s\nwant\n%s", p.creates[key], want)
	}
	if stmt := restoreStatement(p, next, p.databases, req, ""); !strings.HasSuffix(stmt, "id = '"+req+"', allow_different_database_def = 1") {
		t.Fatalf("next to the source: %s", stmt)
	}

	asIs := base
	asIs.Layout = backup.NativeLayout{Form: backup.NativeAsInBackup, ReplicatedDatabases: []string{"prod"},
		KeeperPaths: []backup.NativeKeeperPath{{Database: "prod", Path: "/clickhouse/databases/prod"}, {Database: "prod", Table: "events"}}}
	p, err = planNativeRestore(req, []string{"prod"}, asIs)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.creates) != 0 || !p.asInBackup || len(p.keeperPaths) != 2 {
		t.Fatalf("as in the backup: %+v", p)
	}
	if stmt := restoreStatement(p, asIs, p.databases, req, ""); strings.Contains(stmt, "allow_different_database_def") || !strings.HasSuffix(stmt, "id = '"+req+"'") {
		t.Fatalf("as in the backup: %s", stmt)
	}
	if err := p.fillApproved(&keeperTarget{defaultPath: clickhouseDefaultReplicaPath, defaultName: clickhouseDefaultReplicaName}); err != nil {
		t.Fatal(err)
	}
	if want := "CREATE TABLE prod.events UUID '" + rrUUID + "' (`id` UInt64) ENGINE = ReplicatedMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}') ORDER BY id"; p.approved[objRef{"prod", "events"}] != want {
		t.Fatalf("approved as in the backup: %s", p.approved[objRef{"prod", "events"}])
	}

	// Refused: a form that is not one, a table to create as in the backup, a
	// Replicated database or a Keeper path that is not of the selection.
	for name, nr := range map[string]NativeRestore{
		"unknown form":         func() NativeRestore { n := asIs; n.Layout.Form = "rebuild"; return n }(),
		"DDL as in the backup": func() NativeRestore { n := asIs; n.DDL = map[string][]byte{key: []byte(body)}; return n }(),
		"a Replicated database not selected": func() NativeRestore {
			n := asIs
			n.Layout = backup.NativeLayout{Form: backup.NativeAsInBackup, ReplicatedDatabases: []string{"other"}}
			return n
		}(),
		"a database path of an Atomic database": func() NativeRestore {
			n := asIs
			n.Layout = backup.NativeLayout{Form: backup.NativeAsInBackup, KeeperPaths: []backup.NativeKeeperPath{{Database: "prod", Path: "/p"}}}
			return n
		}(),
	} {
		if _, err := planNativeRestore(req, []string{"prod"}, nr); err == nil {
			t.Errorf("%s: planned", name)
		}
	}
}

// Only the last DATABASE element of a RESTORE may leave tables out
// (ClickHouse 24.8 and 25.8 read EXCEPT TABLES as far as it goes, and refuse
// a name of another database in it; found by the restore test of a job of
// two databases): every database that leaves nothing out goes with the first
// that does, last; each other one has a RESTORE of its own, with its own id.
func TestNativeRestoreBatches(t *testing.T) {
	const req = "4b1d6c2e-7f3a-4e5b-8c9d-0a1b2c3d4e5f"
	p := &nativeRestorePlan{databases: []string{"a", "b", "c", "d"}, except: map[string][]Decision{
		"a": {{Database: "a", Name: "x"}}, "c": {{Database: "c", Name: "y"}, {Database: "c", Name: "z"}}}}
	got := p.restoreBatches()
	if want := [][]string{{"b", "d", "a"}, {"c"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("batches %q, want %q", got, want)
	}
	nr := NativeRestore{URL: "https://ingest.example/olympos/r/", AccessKey: "K", Secret: "S"}
	if s := restoreStatement(p, nr, got[0], req, ""); !strings.HasPrefix(s, "RESTORE DATABASE `b`, DATABASE `d`, DATABASE `a` EXCEPT TABLES `a`.`x` FROM S3(") {
		t.Fatalf("first: %s", s)
	}
	if s := restoreStatement(p, nr, got[1], batchID(req, 1), ""); !strings.HasPrefix(s, "RESTORE DATABASE `c` EXCEPT TABLES `c`.`y`, `c`.`z` FROM S3(") ||
		!strings.Contains(s, "id = '"+req+"-2'") {
		t.Fatalf("second: %s", s)
	}
	if b := (&nativeRestorePlan{databases: []string{"a", "b"}, except: map[string][]Decision{}}).restoreBatches(); !reflect.DeepEqual(b, [][]string{{"a", "b"}}) {
		t.Fatalf("nothing left out: %q", b)
	}
	if batchID(req, 0) != req || batchID(req+"-structure", 2) != req+"-structure-3" {
		t.Fatal("batch ids")
	}
}

// Security review v0.7.2, finding 2: a macro the target defines wins over
// {database}, {table} and {uuid} in ClickHouse, so Olympos, which cannot
// know which path ClickHouse would use, refuses a path that names one.
func TestKeeperPathExpandRefusesShadowingMacros(t *testing.T) {
	for _, name := range []string{"database", "table", "uuid"} {
		k := &keeperTarget{macros: map[string]string{"shard": "s1", name: "X"}, defaultPath: clickhouseDefaultReplicaPath}
		path := "/t/{" + name + "}/{shard}"
		table := "events"
		if _, _, err := k.expand(path, "prod", table, ""); !errors.Is(err, errKeeperPath) ||
			!strings.Contains(err.Error(), "the target defines the macro {"+name+"}") {
			t.Errorf("%s macro, path %q: %v", name, path, err)
		}
		// A path that does not name it is expanded as before.
		if got, _, err := k.expand("/t/{shard}", "prod", table, ""); err != nil || got != "/t/s1" {
			t.Errorf("%s macro, path /t/{shard}: %q %v", name, got, err)
		}
	}
	// The first problem of a path is the one named.
	k0 := &keeperTarget{macros: map[string]string{"uuid": "X"}}
	if _, _, err := k0.expand("/t/{uuid}/{shard}", "prod", "events", ""); err == nil || !strings.Contains(err.Error(), "defines the macro {uuid}") {
		t.Errorf("two problems: %v", err)
	}
	// The default path names {uuid}: a target with a uuid macro refuses it.
	k := &keeperTarget{macros: map[string]string{"shard": "s1", "uuid": "FIXED"}, defaultPath: clickhouseDefaultReplicaPath}
	if _, _, err := k.expand("", "prod", "events", ""); !errors.Is(err, errKeeperPath) {
		t.Errorf("default path with a uuid macro: %v", err)
	}
}

// Security review v0.7.2, finding 1: the nodes a path's check looks at for
// a replicated object's root are its ancestors, and for a {uuid} path the
// part before its first {uuid} component with its ancestors.
func TestKeeperPathAncestors(t *testing.T) {
	for path, want := range map[string][]string{
		"/clickhouse/tables/live/replicas/x": {"/clickhouse", "/clickhouse/tables", "/clickhouse/tables/live", "/clickhouse/tables/live/replicas"},
		"/ldb":                               nil,
		"/clickhouse/tables/{uuid}/s1":       {"/clickhouse", "/clickhouse/tables"},
		"/live/replicas/{uuid}":              {"/live", "/live/replicas"},
		"/{uuid}/x":                          nil,
		"/clickhouse/tables/p_{uuid}_q/s1/r": {"/clickhouse", "/clickhouse/tables"},
	} {
		if got := keeperAncestors(path); !reflect.DeepEqual(got, want) {
			t.Errorf("keeperAncestors(%q) = %q, want %q", path, got, want)
		}
	}
}
