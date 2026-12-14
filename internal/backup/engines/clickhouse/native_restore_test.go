package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/ingest"
)

// The restore check of a native backup (design docs/design/clickhouse-native.md
// §6, task 16): the copy's chain verifies, the DDL of every object is read
// from the chain through a checked reader, and the allowlist decides for the
// selected databases only, with the Replicated rewrite run at check time.

const (
	nrFull        = "a0000000-0000-4000-8000-000000000001"
	nrInc         = "a0000000-0000-4000-8000-000000000002"
	nrURL         = "https://ingest.olympos.test:9444"
	nrManifestKey = "olympos-manifest"
)

// nrObj is an object of a fixture run: a metadata/*.sql (an object of a
// database) when db is set.
type nrObj struct {
	db, name, kind, ddl string
}

// nrChain builds and signs a chain of fixture runs, the full first; inc
// holds the objects of an incremental on it (nil: a full only). An
// incremental reuses the full's DDL of every object it does not list
// again, as ClickHouse does for unchanged metadata.
type nrChain struct {
	kv     *fakeVault
	signed [][]byte
	runs   []string
	sums   []string          // each run's manifest SHA-256, as its copy row records it
	bodies map[string][]byte // by bucket-relative key
	bound  [][]backup.NativeChainManifest
	// dbDDL are the databases' own definitions the full writes (Atomic
	// when not set).
	dbDDL map[string]string
}

func nrDDLKey(run, db, name string) string {
	return run + "/metadata/" + escapeForFileName(db) + "/" + escapeForFileName(name) + ".sql"
}

func newNRChain(t *testing.T, full, inc []nrObj, baseURL string, dbDDL ...string) *nrChain {
	t.Helper()
	c := &nrChain{kv: newFakeVault(), bodies: map[string][]byte{}, dbDDL: map[string]string{}}
	for i := 0; i+1 < len(dbDDL); i += 2 {
		c.dbDDL[dbDDL[i]] = dbDDL[i+1]
	}
	m1 := c.manifest(full, nrFull, nil, "")
	c.sign(t, m1)
	if inc != nil {
		m2 := c.manifest(inc, nrInc, m1, baseURL)
		c.sign(t, m2)
	}
	return c
}

// manifest is the manifest of run with objs; on base, the objects of base
// that objs does not list are carried with the base's DDL key.
func (c *nrChain) manifest(objs []nrObj, run string, base *NativeManifest, baseURL string) *NativeManifest {
	m := &NativeManifest{Format: NativeManifestFormat, RunID: run, ServerVersion: "25.8.1.1",
		Settings: statementSettings(run, false, baseURL), PartRows: map[string]uint64{}}
	if base != nil {
		m.BaseRunID, m.BaseManifestSHA256 = base.RunID, base.SHA256()
	}
	add := func(key string, body []byte) {
		c.bodies[key] = body
		m.Objects = append(m.Objects, ingest.ObjectRecord{Key: key, Size: int64(len(body)), SHA256: sum(string(body))})
	}
	add(run+"/.backup", []byte("<config/>"))
	// A database's own definition is written by the full; an incremental
	// keeps it in its base, as ClickHouse does with unchanged metadata.
	if base == nil {
		dbs := map[string]bool{}
		for _, o := range objs {
			if !dbs[o.db] {
				dbs[o.db] = true
				ddl := c.dbDDL[o.db]
				if ddl == "" {
					ddl = "CREATE DATABASE " + o.db + " UUID '6f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e60' ENGINE = Atomic"
				}
				add(run+"/metadata/"+escapeForFileName(o.db)+".sql", []byte(ddl))
			}
		}
	}
	at := map[string]int{}
	listed := map[string]bool{}
	put := func(db string, o NativeObject) {
		i, ok := at[db]
		if !ok {
			i = len(m.Databases)
			at[db] = i
			m.Databases = append(m.Databases, NativeDatabase{Name: db})
		}
		m.Databases[i].Objects = append(m.Databases[i].Objects, o)
	}
	for _, o := range objs {
		key := nrDDLKey(run, o.db, o.name)
		add(key, []byte(o.ddl))
		put(o.db, NativeObject{Name: o.name, Kind: o.kind, DDLKey: key})
		listed[o.db+"."+o.name] = true
	}
	if base != nil {
		for _, d := range base.Databases {
			for _, o := range d.Objects {
				if !listed[d.Name+"."+o.Name] {
					put(d.Name, o)
				}
			}
		}
	}
	return m
}

func (c *nrChain) sign(t *testing.T, m *NativeManifest) {
	t.Helper()
	c.signed = append(c.signed, signedJSON(t, c.kv, nrManifestKey, m))
	c.runs = append(c.runs, m.RunID)
	c.sums = append(c.sums, m.SHA256())
}

// input is the check of the chain's last run for databases.
func (c *nrChain) input(databases ...string) backup.NativeRestoreInput {
	return backup.NativeRestoreInput{
		KV: c.kv, KeyName: nrManifestKey, RunID: c.runs[len(c.runs)-1], SHA256: c.sums[len(c.sums)-1], Signed: c.signed, IngestURL: nrURL, Databases: databases,
		Bind: func(ms []backup.NativeChainManifest) (backup.NativeObjectReader, error) {
			c.bound = append(c.bound, ms)
			listed := map[string]bool{}
			for _, m := range ms {
				for _, o := range m.Objects {
					listed[o.Key] = true
				}
			}
			return func(_ context.Context, key string, limit int64) ([]byte, error) {
				b, ok := c.bodies[key]
				if !listed[key] || !ok {
					return nil, fmt.Errorf("%s: %w", key, fs.ErrNotExist)
				}
				if int64(len(b)) > limit {
					return nil, fmt.Errorf("%s is over %d bytes", key, limit)
				}
				return b, nil
			}, nil
		},
	}
}

func nrDecisions(ds []backup.NativeDecision) []string {
	var out []string
	for _, d := range ds {
		s := d.Database + "." + d.Name + " " + d.Kind
		if d.Allowed {
			s += " allowed"
		} else {
			s += ": " + d.Reason
		}
		out = append(out, s)
	}
	return out
}

var nrSchema = []nrObj{
	{"shop", "orders", KindTable, "CREATE TABLE shop.orders (`id` UInt64) ENGINE = MergeTree ORDER BY id"},
	{"shop", "report", KindView, "CREATE VIEW shop.report (`id` UInt64) AS SELECT o.id FROM shop.orders AS o JOIN stats.daily AS d ON o.id = d.id"},
	{"stats", "daily", KindTable, "CREATE TABLE stats.daily (`id` UInt64) ENGINE = Log"},
	{"x", "live", KindOther, "CREATE LIVE VIEW x.live AS SELECT 1"},
}

// TestCheckNativeRestoreSelection: the decisions are for the selected
// databases only, and an object that reads a database left unselected is
// left out ("which is not restored"); an object of kind other is left out
// with its reason. Every database of the backup is listed.
func TestCheckNativeRestoreSelection(t *testing.T) {
	c := newNRChain(t, nrSchema, nil, "")
	got, err := Engine{}.CheckNativeRestore(context.Background(), c.input())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"shop", "stats", "x"}; !reflect.DeepEqual(got.Databases, want) {
		t.Fatalf("databases %v, want %v", got.Databases, want)
	}
	want := []string{"shop.orders table allowed", "shop.report view allowed", "stats.daily table allowed", "x.live other: a live view is not restored"}
	if d := nrDecisions(got.Objects); !reflect.DeepEqual(d, want) {
		t.Fatalf("all databases:\n got %q\nwant %q", d, want)
	}
	if len(got.Manifests) != 1 || got.Manifests[0].RunID != nrFull || len(c.bound) != 1 {
		t.Fatalf("manifests %+v, bound %d", got.Manifests, len(c.bound))
	}

	got, err = Engine{}.CheckNativeRestore(context.Background(), c.input("shop"))
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"shop.orders table allowed", "shop.report view: it reads stats.daily, which is not restored"}
	if d := nrDecisions(got.Objects); !reflect.DeepEqual(d, want) {
		t.Fatalf("shop only:\n got %q\nwant %q", d, want)
	}
	// The definition of every allowed object, which the restore compares
	// the target's with (security review v0.4, finding 1).
	if want := map[string][]byte{restoreKey("shop", "orders"): []byte(nrSchema[0].ddl)}; !reflect.DeepEqual(got.Definitions, want) {
		t.Fatalf("definitions %q, want %q", got.Definitions, want)
	}
	if !reflect.DeepEqual(got.Databases, []string{"shop", "stats", "x"}) {
		t.Fatalf("a selection lists every database of the backup: %v", got.Databases)
	}
}

// TestCheckNativeRestoreReplicatedRewrite: an allowed Replicated table whose
// Keeper path the rewrite refuses is left out at check time with the
// rewrite's reason, and so is what depends on it.
func TestCheckNativeRestoreReplicatedRewrite(t *testing.T) {
	c := newNRChain(t, []nrObj{
		{"shop", "good", KindTable, "CREATE TABLE shop.good (`id` UInt64) ENGINE = ReplicatedMergeTree('/clickhouse/tables/shop/good', '{replica}') ORDER BY id"},
		{"shop", "bad", KindTable, "CREATE TABLE shop.bad (`id` UInt64) ENGINE = ReplicatedMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}') ORDER BY id"},
		{"shop", "defaults", KindTable, "CREATE TABLE shop.defaults (`id` UInt64) ENGINE = ReplicatedMergeTree ORDER BY id"},
		{"shop", "to_bad", KindMaterializedView, "CREATE MATERIALIZED VIEW shop.to_bad TO shop.bad (`id` UInt64) AS SELECT id FROM shop.good"},
	}, nil, "")
	got, err := Engine{}.CheckNativeRestore(context.Background(), c.input())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"shop.bad table: its Replicated engine's Keeper path and replica could not be found exactly (its Keeper path holds {uuid})",
		"shop.defaults table: its Replicated engine's Keeper path and replica could not be found exactly (no Keeper path or replica (the server's defaults))",
		"shop.good table allowed",
		"shop.to_bad materialized_view: its target shop.bad is not restored",
	}
	if d := nrDecisions(got.Objects); !reflect.DeepEqual(d, want) {
		t.Fatalf("\n got %q\nwant %q", d, want)
	}
	// Task 17: the restore gets the definition of the allowed Replicated
	// table, which it creates itself, and the row count of every allowed
	// table; nothing of what is left out.
	key := restoreKey("shop", "good")
	if len(got.DDL) != 1 || !strings.Contains(string(got.DDL[key]), "/clickhouse/tables/shop/good") {
		t.Fatalf("DDL: %q", got.DDL)
	}
	if !reflect.DeepEqual(got.Rows, map[string]uint64{key: 0}) {
		t.Fatalf("rows: %v", got.Rows)
	}
}

// TestCheckNativeRestoreChain: an incremental's chain verifies, and the DDL
// it reuses is read from its base.
func TestCheckNativeRestoreChain(t *testing.T) {
	c := newNRChain(t, nrSchema[:3], []nrObj{
		{"shop", "orders", KindTable, "CREATE TABLE shop.orders (`id` UInt64, `n` UInt8) ENGINE = MergeTree ORDER BY id"},
	}, nrURL+"/olympos/"+nrFull+"/")
	in := c.input()
	in.IngestURL = nrURL + "/" // a trailing slash names the same endpoint
	got, err := Engine{}.CheckNativeRestore(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"shop.orders table allowed", "shop.report view allowed", "stats.daily table allowed"}
	if d := nrDecisions(got.Objects); !reflect.DeepEqual(d, want) {
		t.Fatalf("\n got %q\nwant %q", d, want)
	}
	if len(got.Manifests) != 2 || got.Manifests[0].RunID != nrFull || got.Manifests[1].RunID != nrInc {
		t.Fatalf("manifests %+v", got.Manifests)
	}
}

// TestCheckNativeRestoreNotVerified: a chain whose base manifest does not
// verify is refused (backup.ErrNativeNotVerified); the objects of the copy's
// own manifest, which verifies by itself, are listed, every one left out
// with "the backup's manifest does not verify", and nothing was read. A copy
// whose own manifest does not verify lists nothing.
func TestCheckNativeRestoreNotVerified(t *testing.T) {
	c := newNRChain(t, nrSchema[:3], []nrObj{nrSchema[0]}, nrURL+"/olympos/"+nrFull+"/")
	c.signed[0] = []byte(strings.Replace(string(c.signed[0]), `"server_version":"25.8.1.1"`, `"server_version":"25.8.1.2"`, 1))
	got, err := Engine{}.CheckNativeRestore(context.Background(), c.input("shop"))
	if !errors.Is(err, backup.ErrNativeNotVerified) || got == nil {
		t.Fatalf("a base that does not verify: %+v, %v", got, err)
	}
	want := []string{
		"shop.orders table: the backup's manifest does not verify",
		"shop.report view: the backup's manifest does not verify",
	}
	if d := nrDecisions(got.Objects); !reflect.DeepEqual(d, want) {
		t.Fatalf("\n got %q\nwant %q", d, want)
	}
	if len(c.bound) != 0 || got.Manifests != nil {
		t.Fatalf("an unverified chain was bound for reads: %d, %+v", len(c.bound), got.Manifests)
	}
	// The copy's manifest verifies alone but is not the one its copy row
	// records (a sidecar from elsewhere): nothing is listed.
	in := c.input("shop")
	in.SHA256 = sum("another manifest")
	got, err = Engine{}.CheckNativeRestore(context.Background(), in)
	if !errors.Is(err, backup.ErrNativeNotVerified) || got == nil || len(got.Objects) != 0 || len(got.Databases) != 0 {
		t.Fatalf("a copy row with another SHA-256: %+v, %v", got, err)
	}

	c = newNRChain(t, nrSchema[:3], nil, "")
	c.signed[0] = []byte(strings.Replace(string(c.signed[0]), `"server_version":"25.8.1.1"`, `"server_version":"25.8.1.2"`, 1))
	got, err = Engine{}.CheckNativeRestore(context.Background(), c.input())
	if !errors.Is(err, backup.ErrNativeNotVerified) || got == nil || len(got.Objects) != 0 || len(got.Databases) != 0 {
		t.Fatalf("a copy whose manifest does not verify: %+v, %v", got, err)
	}
}

// TestCheckNativeRestoreDDLUnreadable: a DDL object the checked reader
// refuses (changed in storage) refuses the check as not verified.
func TestCheckNativeRestoreDDLUnreadable(t *testing.T) {
	c := newNRChain(t, nrSchema[:1], nil, "")
	delete(c.bodies, nrDDLKey(nrFull, "shop", "orders"))
	if got, err := (Engine{}).CheckNativeRestore(context.Background(), c.input()); !errors.Is(err, backup.ErrNativeNotVerified) || got == nil || len(got.Objects) != 0 {
		t.Fatalf("an unreadable definition: %+v, %v", got, err)
	}
	c = newNRChain(t, nrSchema[:1], nil, "")
	in := c.input()
	in.Bind = func([]backup.NativeChainManifest) (backup.NativeObjectReader, error) {
		return nil, errors.New("the manifest of run x is not the one its copy was written with")
	}
	if _, err := (Engine{}).CheckNativeRestore(context.Background(), in); !errors.Is(err, backup.ErrNativeNotVerified) {
		t.Fatalf("a chain that cannot be bound: %v", err)
	}
}

// TestCheckNativeRestoreIngestURL: each .backup names its base by URL, so a
// chain taken through another ingest.url is refused (backup.ErrNativeChain):
// ClickHouse would read its base from the old endpoint.
func TestCheckNativeRestoreIngestURL(t *testing.T) {
	c := newNRChain(t, nrSchema[:1], []nrObj{nrSchema[0]}, "https://old-ingest.test:9444/olympos/"+nrFull+"/")
	got, err := Engine{}.CheckNativeRestore(context.Background(), c.input())
	if !errors.Is(err, backup.ErrNativeChain) || errors.Is(err, backup.ErrNativeNotVerified) ||
		!strings.Contains(err.Error(), "https://old-ingest.test:9444/olympos/"+nrFull+"/") {
		t.Fatalf("a chain through another endpoint: %+v, %v", got, err)
	}
	if got != nil && slices.ContainsFunc(got.Objects, func(d backup.NativeDecision) bool { return d.Allowed }) {
		t.Fatalf("an object is allowed on a refused chain: %+v", got.Objects)
	}
}

// TestNativeRestoreStatement (task 17): the RESTORE names the selected
// databases, each with EXCEPT TABLES of its objects left out, reads with the
// request's credential, and sets R26 and the request id; what is logged of
// it hides the secret.
func TestNativeRestoreStatement(t *testing.T) {
	const req = "4b1d6c2e-7f3a-4e5b-8c9d-0a1b2c3d4e5f"
	repl := "CREATE TABLE shop.r UUID '6f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e60' (`id` UInt64) ENGINE = ReplicatedMergeTree('/clickhouse/tables/s1/r', 'r1') ORDER BY id"
	nr := NativeRestore{URL: nrURL + "/olympos/" + nrFull + "/", RunID: nrFull, AccessKey: "OLYKEY", Secret: "s3cr3t-canary",
		Decisions: []Decision{
			{Database: "shop", Name: "orders", Kind: KindTable, Allowed: true},
			{Database: "shop", Name: "r", Kind: KindTable, Allowed: true},
			{Database: "shop", Name: "ext", Kind: KindTable, Reason: "the URL engine is not on the restore allowlist"},
			{Database: "shop", Name: "odd`name", Kind: KindOther, Reason: "the backup lists it as an object Olympos does not classify"},
			{Database: "stats", Name: "v", Kind: KindView, Allowed: true},
		},
		DDL:  map[string][]byte{restoreKey("shop", "r"): []byte(repl)},
		Rows: map[string]uint64{restoreKey("shop", "orders"): 3, restoreKey("shop", "r"): 2},
		Definitions: map[string][]byte{restoreKey("shop", "orders"): []byte("CREATE TABLE shop.orders (`id` UInt64) ENGINE = Log"),
			restoreKey("shop", "r"): []byte(repl), restoreKey("stats", "v"): []byte("CREATE VIEW stats.v AS SELECT 1")},
	}
	p, err := planNativeRestore(req, []string{"shop", "stats"}, nr)
	if err != nil {
		t.Fatal(err)
	}
	stmt := restoreStatement(p, nr, p.databases, req, "")
	want := "RESTORE DATABASE `shop` EXCEPT TABLES `shop`.`ext`, `shop`.`odd\\`name`, DATABASE `stats` FROM S3('" + nr.URL +
		"', 'OLYKEY', 's3cr3t-canary') SETTINGS async = 1, allow_different_table_def = 1, allow_s3_native_copy = 0, use_same_s3_credentials_for_base_backup = 1, id = '" + req + "'"
	if stmt != want {
		t.Fatalf("statement\n got %s\nwant %s", stmt, want)
	}
	if r := redactStatement(stmt); strings.Contains(r, nr.Secret) || !strings.Contains(r, "'OLYKEY', '[HIDDEN]'") {
		t.Fatalf("redacted: %s", r)
	}
	// The Replicated table is created with its path rewritten and no UUID.
	if got := p.creates[restoreKey("shop", "r")]; got != "CREATE TABLE shop.r (`id` UInt64) ENGINE = ReplicatedMergeTree('/olympos-restore/"+req+"/shop/r', '{replica}') ORDER BY id" {
		t.Fatalf("create: %s", got)
	}
	if !reflect.DeepEqual(nr.String(), "clickhouse.NativeRestore{run "+nrFull+", key OLYKEY, secret redacted}") ||
		strings.Contains(fmt.Sprintf("%v %+v %#v", nr, nr, nr), nr.Secret) {
		t.Fatal("a print of the restore holds the secret")
	}

	// What the plan refuses, before anything reaches the target.
	bad := func(name string, mut func(*NativeRestore), dbs ...string) {
		t.Helper()
		c := nr
		c.Decisions = slices.Clone(nr.Decisions)
		c.DDL, c.Rows, c.Definitions = maps.Clone(nr.DDL), maps.Clone(nr.Rows), maps.Clone(nr.Definitions)
		if mut != nil {
			mut(&c)
		}
		if len(dbs) == 0 {
			dbs = []string{"shop", "stats"}
		}
		if _, err := planNativeRestore(req, dbs, c); err == nil {
			t.Errorf("%s: planned", name)
		}
	}
	bad("an unselected database's decision", nil, "shop")
	bad("no database", nil, "")
	bad("a system database", nil, "system")
	bad("a decision twice", func(c *NativeRestore) { c.Decisions = append(c.Decisions, c.Decisions[0]) })
	bad("DDL of a table left out", func(c *NativeRestore) { c.DDL[restoreKey("shop", "ext")] = []byte(repl) })
	bad("DDL the rewrite refuses", func(c *NativeRestore) {
		c.DDL[restoreKey("shop", "r")] = []byte("CREATE TABLE shop.r (`id` UInt64) ENGINE = ReplicatedMergeTree ORDER BY id")
	})
	bad("no row count", func(c *NativeRestore) { delete(c.Rows, restoreKey("shop", "orders")) })
	bad("no approved definition", func(c *NativeRestore) { delete(c.Definitions, restoreKey("stats", "v")) })
	bad("a definition of an object not decided", func(c *NativeRestore) { c.Definitions[restoreKey("shop", "other")] = []byte(repl) })
}

// TestRestoreNativeRefusesInput: RestoreNative checks its input before it
// dials the target.
func TestRestoreNativeRefusesInput(t *testing.T) {
	const req = "4b1d6c2e-7f3a-4e5b-8c9d-0a1b2c3d4e5f"
	good := NativeRestore{URL: nrURL + "/olympos/" + nrFull + "/", RunID: nrFull, AccessKey: "OLYKEY", Secret: "s3cr3t-canary"}
	dialed := false
	rc := backup.RestoreContext{RequestID: req, Databases: []string{"shop"}, EngineContext: backup.EngineContext{
		Dial: func(context.Context) (net.Conn, error) { dialed = true; return nil, errors.New("no") }}}
	for name, mut := range map[string]func(*NativeRestore, *backup.RestoreContext){
		"request id":  func(_ *NativeRestore, rc *backup.RestoreContext) { rc.RequestID = "x" },
		"run id":      func(nr *NativeRestore, _ *backup.RestoreContext) { nr.RunID = "x" },
		"credential":  func(nr *NativeRestore, _ *backup.RestoreContext) { nr.Secret = "" },
		"another url": func(nr *NativeRestore, _ *backup.RestoreContext) { nr.URL = nrURL + "/olympos/" + nrInc + "/" },
		"no database": func(_ *NativeRestore, rc *backup.RestoreContext) { rc.Databases = nil },
	} {
		nr, c := good, rc
		mut(&nr, &c)
		if _, err := (Engine{}).RestoreNative(context.Background(), c, nr); err == nil || strings.Contains(err.Error(), nr.Secret+"x") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if dialed {
		t.Fatal("the target was dialed for a refused restore")
	}
}

// TestServerErrorSummary (R52): what is kept of a failed RESTORE's message
// is its code, its name and the start of its first line, never quoted text
// or DDL.
func TestServerErrorSummary(t *testing.T) {
	for _, tc := range []struct{ msg, want string }{
		{"Code: 608. DB::Exception: The table has a different definition: CREATE TABLE src.r UUID '887e' (`x` UInt64) ENGINE = MergeTree " +
			"comparing to its definition in the backup: CREATE DICTIONARY d SOURCE(CLICKHOUSE(PASSWORD 'pw-canary')): While checking table src.r. (CANNOT_RESTORE_TABLE) (version 24.8.14.39 (official build))",
			"Code 608 CANNOT_RESTORE_TABLE: The table has a different definition"},
		{"Code: 499. DB::Exception: Message: Access Denied, bucket olympos, key 'r/data/x.bin': (S3_ERROR)\nStack trace: CREATE …",
			"Code 499 S3_ERROR: Message: Access Denied, bucket olympos, key"},
		{"Code: 394. DB::Exception: Query was cancelled. (QUERY_WAS_CANCELLED)", "Code 394 QUERY_WAS_CANCELLED: Query was cancelled."},
		{"something odd with \"quotes\"", "an error: something odd with"},
		{"", "an error"},
	} {
		got := serverErrorSummary(tc.msg, 0, "")
		if got != tc.want || strings.Contains(got, "pw-canary") || strings.Contains(got, "CREATE") {
			t.Errorf("serverErrorSummary(%q)\n got %q\nwant %q", tc.msg, got, tc.want)
		}
	}
	if got := serverErrorSummary("Syntax error: failed at position 9 ('SETTINGS')", 62, "SYNTAX_ERROR"); got != "Code 62 SYNTAX_ERROR: Syntax error: failed at position 9" {
		t.Errorf("an exception's code and name: %q", got)
	}
	long := "Code: 1. DB::Exception: " + strings.Repeat("x", 300)
	if got := serverErrorSummary(long, 0, ""); len([]rune(got)) > 140 {
		t.Errorf("not clipped: %d runes", len([]rune(got)))
	}
}

// TestRestoredObjects: after RESTORED the restored databases hold
// exactly the allowed objects, with the inner tables of the allowed
// materialized views, each as it was approved; an object left out that is
// there, an object no one decided, an allowed one that is missing, or one
// that is not what was approved (security review v0.4, finding 1) fails the
// restore, named. What the restore created other than approved, or left out,
// is dropped; what no one decided is not.
func TestRestoredObjects(t *testing.T) {
	const req = "4b1d6c2e-7f3a-4e5b-8c9d-0a1b2c3d4e5f"
	const mvUUID = "6f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e60"
	defs := map[string]string{
		"orders": "CREATE TABLE shop.orders UUID '33333333-0d8e-4b7a-9c1e-1a2b3c4d5e60' (`id` UInt64) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192",
		"mv": "CREATE MATERIALIZED VIEW shop.mv UUID '" + mvUUID + "' TO INNER UUID '11111111-0d8e-4b7a-9c1e-1a2b3c4d5e60' (`id` UInt64) " +
			"ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192 AS SELECT id FROM shop.orders",
		"d": "CREATE DICTIONARY shop.d UUID '22222222-0d8e-4b7a-9c1e-1a2b3c4d5e60' (`id` UInt64) PRIMARY KEY id " +
			"SOURCE(CLICKHOUSE(DB 'shop' TABLE 'orders' USER 'u' PASSWORD 'pw')) LIFETIME(MIN 0 MAX 0) LAYOUT(FLAT())",
		"v":   "CREATE VIEW shop.v UUID '44444444-0d8e-4b7a-9c1e-1a2b3c4d5e60' (`id` UInt64) AS SELECT id FROM shop.orders",
		"bad": "CREATE VIEW shop.bad (`id` UInt64) AS SELECT id FROM shop.ext",
	}
	nr := NativeRestore{Decisions: []Decision{
		{Database: "shop", Name: "orders", Kind: KindTable, Allowed: true},
		{Database: "shop", Name: "mv", Kind: KindMaterializedView, Allowed: true},
		{Database: "shop", Name: "d", Kind: KindDictionary, Allowed: true},
		{Database: "shop", Name: "v", Kind: KindView, Allowed: true},
		// Allowed, and reading what is left out: a decision the check never
		// makes.
		{Database: "shop", Name: "bad", Kind: KindView, Allowed: true},
		{Database: "shop", Name: "ext", Kind: KindTable, Reason: "the URL engine is not on the restore allowlist"},
	}, Rows: map[string]uint64{restoreKey("shop", "orders"): 1}, Definitions: map[string][]byte{}}
	for name, d := range defs {
		nr.Definitions[restoreKey("shop", name)] = []byte(d)
	}
	p, err := planNativeRestore(req, []string{"shop"}, nr)
	if err != nil {
		t.Fatal(err)
	}
	// What ClickHouse 24.8 and 25.8 show for them: no UUIDs, the password
	// hidden.
	inner := restoredObject{"shop", ".inner_id." + mvUUID, "11111111-0d8e-4b7a-9c1e-1a2b3c4d5e60", "MergeTree",
		"CREATE TABLE shop.`.inner_id." + mvUUID + "` (`id` UInt64) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192"}
	good := []restoredObject{inner,
		{"shop", "d", "22222222-0d8e-4b7a-9c1e-1a2b3c4d5e60", "Dictionary", "CREATE DICTIONARY shop.d (`id` UInt64) PRIMARY KEY id " +
			"SOURCE(CLICKHOUSE(DB 'shop' TABLE 'orders' USER 'u' PASSWORD '[HIDDEN]')) LIFETIME(MIN 0 MAX 0) LAYOUT(FLAT())"},
		{"shop", "mv", mvUUID, "MaterializedView", "CREATE MATERIALIZED VIEW shop.mv (`id` UInt64) ENGINE = MergeTree ORDER BY id " +
			"SETTINGS index_granularity = 8192 AS SELECT id FROM shop.orders"},
		{"shop", "orders", "33333333-0d8e-4b7a-9c1e-1a2b3c4d5e60", "MergeTree", "CREATE TABLE shop.orders (`id` UInt64) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192"},
		{"shop", "v", "44444444-0d8e-4b7a-9c1e-1a2b3c4d5e60", "View", "CREATE VIEW shop.v (`id` UInt64) AS SELECT id FROM shop.orders"},
	}
	check := func(name string, found []restoredObject, wantDrop []string, want ...string) {
		t.Helper()
		problems, drop := p.restoredObjects(found, false)
		var dropped []string
		for _, o := range drop {
			dropped = append(dropped, o.name)
		}
		slices.Sort(dropped)
		if !slices.Equal(dropped, wantDrop) {
			t.Errorf("%s: dropped %v, want %v", name, dropped, wantDrop)
		}
		all := strings.Join(problems, "\n")
		if len(want) == 0 && len(problems) > 0 {
			t.Errorf("%s: %s", name, all)
		}
		for _, w := range want {
			if !strings.Contains(all, w) {
				t.Errorf("%s: problems %q, want %q", name, all, w)
			}
		}
	}
	with := func(changed ...restoredObject) []restoredObject {
		out := slices.Clone(good)
		for _, c := range changed {
			if i := slices.IndexFunc(out, func(o restoredObject) bool { return o.name == c.name }); i >= 0 {
				out[i] = c
			} else {
				out = append(out, c)
			}
		}
		return out
	}
	badView := restoredObject{"shop", "bad", "", "View", "CREATE VIEW shop.bad (`id` UInt64) AS SELECT id FROM shop.ext"}

	// The allowlist runs again on what the target holds.
	check("an allowed view that reads what is left out", with(badView), []string{"bad"},
		"shop.bad is not what was approved (on the target it reads shop.ext, which the restore was not to create); it was dropped")
	delete(p.allowed, objRef{"shop", "bad"})
	check("what was decided", good, nil)
	check("a left out object restored", with(restoredObject{"shop", "ext", "", "URL", "CREATE TABLE shop.ext (`x` UInt8) ENGINE = URL('http://x', 'CSV')"}),
		[]string{"ext"}, "shop.ext was to be left out, and the target holds it; it was dropped")
	check("objects no one decided", with(restoredObject{"shop", ".inner_id.99999999-0d8e-4b7a-9c1e-1a2b3c4d5e60", "", "MergeTree", ""},
		restoredObject{"shop", "surprise", "", "Log", ""}), nil,
		"shop.surprise is not an object the restore was to create", "shop..inner_id.99999999-0d8e-4b7a-9c1e-1a2b3c4d5e60 is not an object")
	// An inner table is never required (the view holds its data).
	check("an allowed view without its inner table", good[1:], nil)
	check("a missing allowed table", slices.DeleteFunc(slices.Clone(good), func(o restoredObject) bool { return o.name == "orders" }), nil,
		"shop.orders was to be restored, and the target does not hold it")

	// The review's attack: RESTORE created shop.v from another file of the
	// same size and checksum. It kept the name and the engine.
	check("a view other than approved", with(restoredObject{"shop", "v", "", "View", "CREATE VIEW shop.v (`name` String) AS SELECT name FROM system.users"}),
		[]string{"v"}, "shop.v is not what was approved (its definition is not the approved one); it was dropped")
	check("a table on another engine", with(restoredObject{"shop", "orders", "", "URL", "CREATE TABLE shop.orders (`id` UInt64) ENGINE = URL('http://example.invalid/x', 'CSV')"}),
		[]string{"orders"}, "shop.orders is not what was approved (it has the URL engine, not the approved MergeTree); it was dropped")
	check("a dictionary with a host", with(restoredObject{"shop", "d", "", "Dictionary", "CREATE DICTIONARY shop.d (`id` UInt64) PRIMARY KEY id " +
		"SOURCE(CLICKHOUSE(HOST 'example.invalid' DB 'shop' TABLE 'orders' USER 'u' PASSWORD '[HIDDEN]')) LIFETIME(MIN 0 MAX 0) LAYOUT(FLAT())"}),
		[]string{"d"}, "shop.d is not what was approved (its definition is not the approved one)")
	check("another password", with(restoredObject{"shop", "d", "", "Dictionary", "CREATE DICTIONARY shop.d (`id` UInt64) PRIMARY KEY id " +
		"SOURCE(CLICKHOUSE(DB 'shop' TABLE 'orders' USER 'u' PASSWORD 'other')) LIFETIME(MIN 0 MAX 0) LAYOUT(FLAT())"}),
		[]string{"d"}, "shop.d is not what was approved")
	check("the password shown", with(restoredObject{"shop", "d", "", "Dictionary", "CREATE DICTIONARY shop.d (`id` UInt64) PRIMARY KEY id " +
		"SOURCE(CLICKHOUSE(DB 'shop' TABLE 'orders' USER 'u' PASSWORD 'pw')) LIFETIME(MIN 0 MAX 0) LAYOUT(FLAT())"}), nil)
	check("the UUIDs shown", with(restoredObject{"shop", "orders", "", "MergeTree", defs["orders"]}), nil)
	// A view calling decrypt, as ClickHouse shows it (fix round 1, C); its
	// shown first argument changed is not what was approved.
	p.allowed[objRef{"shop", "dec"}] = Decision{Database: "shop", Name: "dec", Kind: KindView, Allowed: true}
	p.approved[objRef{"shop", "dec"}] = "CREATE VIEW shop.dec UUID '55555555-0d8e-4b7a-9c1e-1a2b3c4d5e60' (`p` String) AS SELECT decrypt('aes-256-ofb', toString(id), '12345678901234567890123456789012') AS p FROM shop.orders"
	check("a decrypt view", with(restoredObject{"shop", "dec", "", "View", "CREATE VIEW shop.dec (`p` String) AS SELECT decrypt('aes-256-ofb', '[HIDDEN]') AS p FROM shop.orders"}), nil)
	check("a decrypt view of another mode", with(restoredObject{"shop", "dec", "", "View", "CREATE VIEW shop.dec (`p` String) AS SELECT decrypt('aes-128-ecb', '[HIDDEN]') AS p FROM shop.orders"}),
		[]string{"dec"}, "shop.dec is not what was approved (its definition is not the approved one)")
	delete(p.allowed, objRef{"shop", "dec"})
	check("an inner table on an S3 disk", with(restoredObject{"shop", inner.name, inner.uuid, "MergeTree",
		"CREATE TABLE shop.`" + inner.name + "` (`id` UInt64) ENGINE = MergeTree ORDER BY id SETTINGS disk = 's3'"}),
		[]string{"mv"}, "shop..inner_id."+mvUUID+", the inner table of shop.mv, is not what was approved (the allowlist refuses its definition on the target: "+
			"its settings put it on the disk s3); shop.mv was dropped")
	// After a RESTORE that failed: what it did not get to, or what someone
	// else made, is not named; what it made other than approved is dropped.
	problems, drop := p.restoredObjects([]restoredObject{good[3], {"shop", "surprise", "", "Log", ""},
		{"shop", "v", "", "View", "CREATE VIEW shop.v (`name` String) AS SELECT name FROM system.users"}}, true)
	if len(problems) != 1 || !strings.Contains(problems[0], "shop.v is not what was approved") || len(drop) != 1 || drop[0].name != "v" {
		t.Errorf("after a failed RESTORE: %q, drop %v", problems, drop)
	}
	check("an inner table on another engine", with(restoredObject{"shop", inner.name, inner.uuid, "Log", "CREATE TABLE shop.`" + inner.name + "` (`id` UInt64) ENGINE = Log"}),
		[]string{"mv"}, "it has the Log engine, not its view's MergeTree")
}

// TestSameDefinition: what ClickHouse 24.8 and 25.8 showed in system.tables
// after a RESTORE (the same version and from 24.8 into 25.8) is the backup's
// statement without its UUIDs, a dictionary's password hidden.
func TestSameDefinition(t *testing.T) {
	for _, c := range []struct {
		backup, target string
		same           bool
	}{
		{"CREATE MATERIALIZED VIEW spike.big_amounts UUID '91f4c3f8-6e25-4c4c-b167-e0b90ad3c46c' TO INNER UUID 'ee5f2760-afcf-4347-b812-d3fe2e5f9b80' (`id` UInt64, `amount` Float64) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192 AS SELECT id, amount FROM spike.events WHERE amount > 900",
			"CREATE MATERIALIZED VIEW spike.big_amounts (`id` UInt64, `amount` Float64) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192 AS SELECT id, amount FROM spike.events WHERE amount > 900", true},
		{"CREATE DICTIONARY spike.cdict UUID '0b61829d-4e14-4f05-8835-61916bb932b1' (`id` UInt64, `name` String) PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'countries' USER 'default' PASSWORD 'pw')) LIFETIME(MIN 0 MAX 0) LAYOUT(HASHED())",
			"CREATE DICTIONARY spike.cdict (`id` UInt64, `name` String) PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'countries' USER 'default' PASSWORD '[HIDDEN]')) LIFETIME(MIN 0 MAX 0) LAYOUT(HASHED())", true},
		{"CREATE VIEW s2.v3 UUID '9e2f533e-0204-44b3-8c61-7bd3e7173e2d' (`id` UInt64) SQL SECURITY INVOKER AS WITH x AS (SELECT id FROM s2.t) SELECT * FROM x UNION ALL WITH x AS (SELECT id FROM s2.t) SELECT id FROM s2.t SAMPLE 1 / 2 OFFSET 1 / 2",
			"CREATE VIEW s2.v3 (`id` UInt64) SQL SECURITY INVOKER AS WITH x AS (SELECT id FROM s2.t) SELECT * FROM x UNION ALL WITH x AS (SELECT id FROM s2.t) SELECT id FROM s2.t SAMPLE 1 / 2 OFFSET 1 / 2", true},
		{"CREATE TABLE s2.t UUID 'cdf07f2a-b886-4c95-9106-dc7273b57ad6' (`id` UInt64, `e` Enum8('a' = 1, 'b' = 2), INDEX i2 n TYPE bloom_filter GRANULARITY 1, PROJECTION p (SELECT id, count() GROUP BY id)) ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (id, ts) SAMPLE BY id TTL ts + toIntervalYear(1) SETTINGS index_granularity = 4096 COMMENT 'hello'",
			"CREATE TABLE s2.t (`id` UInt64, `e` Enum8('a' = 1, 'b' = 2), INDEX i2 n TYPE bloom_filter GRANULARITY 1, PROJECTION p (SELECT id, count() GROUP BY id)) ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (id, ts) SAMPLE BY id TTL ts + toIntervalYear(1) SETTINGS index_granularity = 4096 COMMENT 'hello'", true},
		// ClickHouse 24.8 and 25.8 show the arguments of the encrypt functions
		// from the second on as one '[HIDDEN]' (fix round 1, C).
		{"CREATE TABLE e.t UUID '31a18b2d-80c8-4023-b266-25e99ee28a06' (`id` UInt64, `s` String, `c` String DEFAULT encrypt('aes-256-ofb', s, '12345678901234567890123456789012')) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192",
			"CREATE TABLE e2.t (`id` UInt64, `s` String, `c` String DEFAULT encrypt('aes-256-ofb', '[HIDDEN]')) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192", false},
		{"CREATE TABLE e.t UUID '31a18b2d-80c8-4023-b266-25e99ee28a06' (`id` UInt64, `s` String, `c` String DEFAULT encrypt('aes-256-ofb', s, '12345678901234567890123456789012')) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192",
			"CREATE TABLE e.t (`id` UInt64, `s` String, `c` String DEFAULT encrypt('aes-256-ofb', '[HIDDEN]')) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192", true},
		{"CREATE VIEW e.v2 UUID 'f902cbd2-9990-4f62-9ca6-6830d9892ff6' (`x` String, `y` Nullable(String)) AS SELECT encrypt('aes-256-gcm', s, '12345678901234567890123456789012', 'iviviviviviv', 'aad') AS x, tryDecrypt('aes-256-ofb', c, '12345678901234567890123456789012') AS y FROM e.t",
			"CREATE VIEW e.v2 (`x` String, `y` Nullable(String)) AS SELECT encrypt('aes-256-gcm', '[HIDDEN]') AS x, tryDecrypt('aes-256-ofb', '[HIDDEN]') AS y FROM e.t", true},
		{"CREATE VIEW e.v3 UUID '71c4b1c0-eb9c-4afc-84ed-06039c4a43b9' (`a` String, `b` String, `l` UInt64) AS SELECT aes_encrypt_mysql('aes-128-ecb', s, 'k') AS a, aes_decrypt_mysql('aes-128-ecb', unhex(c), concat('k', s)) AS b, length(encrypt('aes-128-ecb', s, '1234567890123456')) AS l FROM e.t",
			"CREATE VIEW e.v3 (`a` String, `b` String, `l` UInt64) AS SELECT aes_encrypt_mysql('aes-128-ecb', '[HIDDEN]') AS a, aes_decrypt_mysql('aes-128-ecb', '[HIDDEN]') AS b, length(encrypt('aes-128-ecb', '[HIDDEN]')) AS l FROM e.t", true},
		// A first argument of any form is kept, and compared.
		{"CREATE VIEW f.v AS SELECT decrypt(concat('aes-256', '-ofb'), s, 'k') AS a FROM f.t", "CREATE VIEW f.v AS SELECT decrypt(concat('aes-256', '-ofb'), '[HIDDEN]') AS a FROM f.t", true},
		{"CREATE VIEW f.v AS SELECT decrypt('aes-256-ofb', s, 'k') AS a FROM f.t", "CREATE VIEW f.v AS SELECT decrypt('aes-128-ecb', '[HIDDEN]') AS a FROM f.t", false},
		// The arguments shown are compared, and only these functions' are
		// masked: not another function's, not a call with one argument.
		{"CREATE VIEW f.v AS SELECT decrypt('aes-256-ofb', s, 'k') AS a FROM f.t", "CREATE VIEW f.v AS SELECT decrypt('aes-256-ofb', s, 'other') AS a FROM f.t", false},
		{"CREATE VIEW f.v AS SELECT concat('a', s, 'k') AS a FROM f.t", "CREATE VIEW f.v AS SELECT concat('a', '[HIDDEN]') AS a FROM f.t", false},
		{"CREATE VIEW f.v AS SELECT Decrypt('aes-256-ofb', s, 'k') AS a FROM f.t", "CREATE VIEW f.v AS SELECT Decrypt('aes-256-ofb', '[HIDDEN]') AS a FROM f.t", false},
		{"CREATE VIEW f.v AS SELECT decrypt('aes-256-ofb') AS a FROM f.t", "CREATE VIEW f.v AS SELECT decrypt('[HIDDEN]') AS a FROM f.t", false},
		{"CREATE VIEW f.v AS SELECT decrypt('aes-256-ofb', s, 'k') AS a FROM f.t", "CREATE VIEW f.v AS SELECT decrypt('aes-256-ofb', '[HIDDEN]', '[HIDDEN]') AS a FROM f.t", false},
		// A UUID elsewhere is not the object's.
		{"CREATE VIEW s.v AS SELECT 'x' AS UUID", "CREATE VIEW s.v AS SELECT 'y' AS UUID", false},
		{"CREATE VIEW s.v AS SELECT toUUID('6f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e60') AS u", "CREATE VIEW s.v AS SELECT toUUID('7f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e60') AS u", false},
		// [HIDDEN] stands for a password only.
		{"CREATE VIEW s.v AS SELECT 'pw' AS p", "CREATE VIEW s.v AS SELECT '[HIDDEN]' AS p", false},
		{"CREATE VIEW s.v AS SELECT 1", "CREATE VIEW s.v AS SELECT 1 -- x", false},
		{"CREATE VIEW s.v AS SELECT 1", "CREATE VIEW s.v AS SELECT 1, 2", false},
	} {
		if got := sameDefinition(c.backup, c.target); got != c.same {
			t.Errorf("sameDefinition(%q, %q) = %v", c.backup, c.target, got)
		}
	}
}

// TestCheckNativeRestoreDatabaseEngine (R52): a selected database whose own
// definition is not CREATE DATABASE … ENGINE = Atomic is refused with the
// reason; an incremental's databases are read from its base.
func TestCheckNativeRestoreDatabaseEngine(t *testing.T) {
	objs := []nrObj{
		{"shop", "orders", KindTable, "CREATE TABLE shop.orders (`id` UInt64) ENGINE = MergeTree ORDER BY id"},
		{"repl", "t", KindTable, "CREATE TABLE repl.t (`id` UInt64) ENGINE = MergeTree ORDER BY id"},
	}
	c := newNRChain(t, objs, []nrObj{objs[0]}, nrURL+"/olympos/"+nrFull+"/",
		"repl", "CREATE DATABASE repl ENGINE = Replicated('/clickhouse/db/repl', '{shard}', '{replica}')")
	// A Replicated database is restored (docs/design/clickhouse-replicated-
	// databases.md): next to the source as Atomic, as in the backup with its
	// own Keeper path, which the layout lists for the target's check.
	got, err := Engine{}.CheckNativeRestore(context.Background(), c.input())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.RefusedDatabases) != 0 || !reflect.DeepEqual(got.Layout, backup.NativeLayout{ReplicatedDatabases: []string{"repl"}}) {
		t.Fatalf("next to the source: refused %q, layout %+v", got.RefusedDatabases, got.Layout)
	}
	in := c.input()
	in.Form = backup.NativeAsInBackup
	got, err = Engine{}.CheckNativeRestore(context.Background(), in)
	wantLayout := backup.NativeLayout{Form: backup.NativeAsInBackup, ReplicatedDatabases: []string{"repl"},
		KeeperPaths: []backup.NativeKeeperPath{{Database: "repl", Path: "/clickhouse/db/repl"}}}
	if err != nil || len(got.RefusedDatabases) != 0 || !reflect.DeepEqual(got.Layout, wantLayout) {
		t.Fatalf("as in the backup: %v, refused %q, layout %+v", err, got.RefusedDatabases, got.Layout)
	}
	in.Form = "rebuild"
	if _, err := (Engine{}).CheckNativeRestore(context.Background(), in); err == nil {
		t.Fatal("an unknown form was taken")
	}
	if got, err := (Engine{}).CheckNativeRestore(context.Background(), c.input("shop")); err != nil || len(got.RefusedDatabases) != 0 {
		t.Fatalf("shop only: %v %v", got.RefusedDatabases, err)
	}

	for body, want := range map[string]string{
		"CREATE DATABASE db ENGINE = Atomic":                                             "",
		"CREATE DATABASE db UUID '6f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e60' ENGINE = Atomic": "",
		"CREATE DATABASE db ENGINE = Atomic COMMENT 'x'":                                 "its definition holds more than ENGINE = Atomic, which RESTORE would compare with the database a native restore creates",
		"CREATE DATABASE db ENGINE = Ordinary":                                           "it has the Ordinary database engine, not Atomic",
		"CREATE DATABASE other ENGINE = Atomic":                                          "its definition cannot be read with certainty",
		"CREATE DATABASE db ENGINE = Atomic -- x":                                        "its definition cannot be read with certainty",
	} {
		if got := atomicDatabase(nrFull+"/metadata/db.sql", "db", []byte(body)); got != want {
			t.Errorf("%s:\n got %q\nwant %q", body, got, want)
		}
	}
	const replicatedMore = "its definition holds more than ENGINE = Replicated('<path>', '<shard>', '<replica>')"
	for body, want := range map[string][2]string{
		"CREATE DATABASE db ENGINE = Atomic": {"", ""},
		"CREATE DATABASE db UUID '6f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e60' ENGINE = Replicated('/clickhouse/databases/db', '{shard}', '{replica}')": {
			"/clickhouse/databases/db", ""},
		"CREATE DATABASE db ENGINE = Replicated('/p', 's', 'r')":                {"/p", ""},
		"CREATE DATABASE db ENGINE = Replicated('/p', 's', 'r') SETTINGS x = 1": {"", replicatedMore},
		"CREATE DATABASE db ENGINE = Replicated('/p', 's', 'r') COMMENT 'c'":    {"", replicatedMore},
		"CREATE DATABASE db ENGINE = Replicated('/p', '{shard}')":               {"", replicatedMore},
		"CREATE DATABASE db ENGINE = Replicated('/p', 's', 'r', 'x')":           {"", replicatedMore},
		"CREATE DATABASE db ENGINE = Replicated('/p' || 'x', 's', 'r')":         {"", replicatedMore},
		"CREATE DATABASE db ENGINE = Replicated(concat('/p'), 's', 'r')":        {"", replicatedMore},
		"CREATE DATABASE db ENGINE = Replicated('', 's', 'r')":                  {"", "its Replicated engine's path, shard and replica are not three plain strings"},
		"CREATE DATABASE db ENGINE = Replicated('/p', s, 'r')":                  {"", "its Replicated engine's path, shard and replica are not three plain strings"},
		"CREATE DATABASE db ENGINE = Replicated('aux:/p', 's', 'r')":            {"", `its Keeper path is on an auxiliary Keeper ("aux:/p"), which Olympos does not restore`},
		"CREATE DATABASE db ENGINE = Lazy(10)":                                  {"", "it has the Lazy database engine; a native restore restores Atomic and Replicated databases only (leave it out)"},
		"CREATE DATABASE other ENGINE = Replicated('/p', 's', 'r')":             {"", "its definition cannot be read with certainty"},
	} {
		if path, why := databaseDefinition(nrFull+"/metadata/db.sql", "db", []byte(body)); path != want[0] || why != want[1] {
			t.Errorf("%s:\n got %q, %q\nwant %q, %q", body, path, why, want[0], want[1])
		}
	}
	// A database whose definition is not in the backup is refused.
	c2 := newNRChain(t, objs[:1], nil, "")
	delete(c2.bodies, nrFull+"/metadata/shop.sql")
	if got, err := (Engine{}).CheckNativeRestore(context.Background(), c2.input()); err == nil {
		t.Fatalf("an unreadable database definition: %v", got.RefusedDatabases)
	}
}

// TestRestoreOrphanSaysRestore: a restore the run lost track of, which a KILL
// on a new connection does not end either, is reported as a restore that may
// still run, and is still an ErrNativeOrphan for the callers that look for
// one.
func TestRestoreOrphanSaysRestore(t *testing.T) {
	op := restoreOp("2b1c7c1e-5d0a-4a43-9c2f-0d3b7a2f6e11", "secret")
	again := func(context.Context) (*session, error) { return nil, errors.New("dial: tunnel rejected by agent") }
	err := op.orphanKill(slog.New(slog.DiscardHandler), again, "read system.backups: EOF")
	if !errors.Is(err, ErrNativeOrphan) || !errors.Is(err, backup.ErrNativeOrphan) {
		t.Fatalf("not an orphan: %v", err)
	}
	if !strings.HasPrefix(err.Error(), "clickhouse: the native restore may still be running on the target (read system.backups: EOF)") ||
		strings.Contains(err.Error(), "native backup") || !strings.Contains(err.Error(), "olympos-restore-2b1c7c1e-5d0a-4a43-9c2f-0d3b7a2f6e11") {
		t.Fatalf("restore orphan: %v", err)
	}
}

// A restore test's native restore runs in two phases (ruling P16): the
// structure (its own id in system.backups), then the data into the tables
// it made; a restore request runs one RESTORE, as before.
func TestNativeRestorePhases(t *testing.T) {
	const req = "4b1d6c2e-7f3a-4e5b-8c9d-0a1b2c3d4e5f"
	if got := restorePhases(req, false); len(got) != 1 || got[0].id != req || got[0].settings != "" {
		t.Fatalf("one phase: %+v", got)
	}
	got := restorePhases(req, true)
	if len(got) != 2 || got[0].id != req+"-structure" || got[0].settings != "structure_only = 1" ||
		got[1].id != req || got[1].settings != "allow_non_empty_tables = 1" {
		t.Fatalf("two phases: %+v", got)
	}
	nr := NativeRestore{URL: nrURL + "/olympos/" + nrFull + "/", RunID: nrFull, AccessKey: "OLYKEY", Secret: "s3cr3t-canary",
		Decisions: []Decision{{Database: "shop", Name: "orders", Kind: KindTable, Allowed: true},
			{Database: "shop", Name: "ext", Kind: KindTable, Reason: "left out"}},
		Rows:        map[string]uint64{restoreKey("shop", "orders"): 3},
		Definitions: map[string][]byte{restoreKey("shop", "orders"): []byte("CREATE TABLE shop.orders (`id` UInt64) ENGINE = Log")}}
	p, err := planNativeRestore(req, []string{"shop"}, nr)
	if err != nil {
		t.Fatal(err)
	}
	for _, ph := range got {
		stmt := restoreStatement(p, nr, p.databases, ph.id, ph.settings)
		if !strings.Contains(stmt, "EXCEPT TABLES `shop`.`ext`") || !strings.HasSuffix(stmt, "id = '"+ph.id+"', "+ph.settings) {
			t.Fatalf("phase %s: %s", ph.id, stmt)
		}
	}
	if op := restoreOp(got[0].id, nr.Secret); op.queryID != backup.NativeRestoreQueryID(req+"-structure") {
		t.Fatalf("structure query id %s", op.queryID)
	}
}

// The Replicated tables of a check by form (docs/design/clickhouse-
// replicated-databases.md). In a Replicated database the backup holds an
// engine with no path: next to the source the restore creates it on its
// own path (DDL), as in the backup RESTORE creates it with the database's
// default, which the layout lists as "". In an Atomic database such an
// engine is left out in both forms, and a named path is listed as it is.
func TestCheckNativeRestoreReplicatedTablesByForm(t *testing.T) {
	objs := []nrObj{
		{"repl", "implicit", KindTable, "CREATE TABLE repl.implicit (`id` UInt64) ENGINE = ReplicatedMergeTree ORDER BY id"},
		{"repl", "rep", KindTable, "CREATE TABLE repl.rep (`id` UInt64, `v` UInt32) ENGINE = ReplicatedReplacingMergeTree(v) ORDER BY id"},
		{"repl", "plain", KindTable, "CREATE TABLE repl.plain (`id` UInt64) ENGINE = MergeTree ORDER BY id"},
		{"shop", "named", KindTable, "CREATE TABLE shop.named (`id` UInt64) ENGINE = ReplicatedMergeTree('/t/{shard}/named', '{replica}') ORDER BY id"},
		{"shop", "bare", KindTable, "CREATE TABLE shop.bare (`id` UInt64) ENGINE = ReplicatedMergeTree ORDER BY id"},
	}
	c := newNRChain(t, objs, nil, "", "repl", "CREATE DATABASE repl ENGINE = Replicated('/clickhouse/databases/repl', '{shard}', '{replica}')")
	allowed := func(chk *backup.NativeRestoreCheck) map[string]string {
		out := map[string]string{}
		for _, d := range chk.Objects {
			out[d.Database+"."+d.Name] = d.Reason
		}
		return out
	}
	const bare = "its Replicated engine's Keeper path and replica could not be found exactly (no Keeper path or replica (the server's defaults))"
	want := map[string]string{"repl.implicit": "", "repl.rep": "", "repl.plain": "", "shop.named": "", "shop.bare": bare}

	next, err := Engine{}.CheckNativeRestore(context.Background(), c.input())
	if err != nil {
		t.Fatal(err)
	}
	if got := allowed(next); !reflect.DeepEqual(got, want) {
		t.Fatalf("next to the source: %q", got)
	}
	var created []string
	for k := range next.DDL {
		created = append(created, k)
	}
	slices.Sort(created)
	if w := []string{"metadata/repl/implicit.sql", "metadata/repl/rep.sql", "metadata/shop/named.sql"}; !slices.Equal(created, w) || len(next.Layout.KeeperPaths) != 0 {
		t.Fatalf("next to the source creates %q, keeper paths %+v", created, next.Layout.KeeperPaths)
	}

	in := c.input()
	in.Form = backup.NativeAsInBackup
	asIs, err := Engine{}.CheckNativeRestore(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if got := allowed(asIs); !reflect.DeepEqual(got, want) {
		t.Fatalf("as in the backup: %q", got)
	}
	wantPaths := []backup.NativeKeeperPath{{Database: "repl", Path: "/clickhouse/databases/repl"},
		{Database: "repl", Table: "implicit"}, {Database: "repl", Table: "rep"}, {Database: "shop", Table: "named", Path: "/t/{shard}/named"}}
	if len(asIs.DDL) != 0 || !reflect.DeepEqual(asIs.Layout.KeeperPaths, wantPaths) {
		t.Fatalf("as in the backup: DDL %d, keeper paths %+v", len(asIs.DDL), asIs.Layout.KeeperPaths)
	}
}
