package clickhouse

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/ingest"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// TestRestoreNativeReplicatedDatabases (docs/design/clickhouse-replicated-
// databases.md) backs up a Replicated database (tables whose engines name no
// path, one with its own arguments, a MergeTree) and an Atomic database with
// a Replicated table on a named path, each with a table the allowlist leaves
// out (so each RESTORE phase runs two statements: restoreBatches), on 24.8
// and 25.8 in Docker, and restores them:
//
//   - as in the backup onto a server that shares the source's Keeper: refused
//     before anything is written, naming the path, and the source keeps one
//     replica;
//   - as in the backup onto a server with its own Keeper, in one RESTORE (a
//     restore request) and in two (a restore test): the database Replicated
//     on its own path, every table on the backup's engine and path, a {uuid}
//     path of a new UUID, every row;
//   - next to the source on the server that shares the Keeper: the database
//     Atomic, every Replicated table on Olympos's path, every row, and the
//     source's replica sets unchanged.
func TestRestoreNativeReplicatedDatabases(t *testing.T) {
	requireDocker(t)
	db := testutil.DB(t)
	for _, img := range captureImages {
		t.Run(img.ver, func(t *testing.T) {
			t.Parallel()
			testRestoreNativeReplicated(t, db, img.image, img.server)
		})
	}
}

const replicatedDBSchema = `
CREATE DATABASE prod ENGINE = Replicated('/clickhouse/databases/prod', '{shard}', '{replica}');
CREATE TABLE prod.events (id UInt64, v String) ENGINE = ReplicatedMergeTree ORDER BY id;
CREATE TABLE prod.rep (id UInt64, ver UInt32) ENGINE = ReplicatedReplacingMergeTree(ver) ORDER BY id;
CREATE TABLE prod.plain (id UInt64) ENGINE = MergeTree ORDER BY id;
INSERT INTO prod.events SELECT number, toString(number) FROM numbers(1000);
INSERT INTO prod.rep SELECT number, 1 FROM numbers(300);
INSERT INTO prod.plain SELECT number FROM numbers(500);
CREATE DATABASE shop;
CREATE TABLE shop.named (id UInt64) ENGINE = ReplicatedMergeTree('/t/{shard}/shop_named', '{replica}') ORDER BY id;
INSERT INTO shop.named SELECT number FROM numbers(70);
CREATE TABLE prod.ext (x UInt8) ENGINE = URL('http://example.invalid/x', 'CSV');
CREATE TABLE shop.ext (x UInt8) ENGINE = URL('http://example.invalid/x', 'CSV');
`

var replicatedDBRows = map[string]string{"prod.events": "1000", "prod.rep": "300", "prod.plain": "500", "shop.named": "70"}

func testRestoreNativeReplicated(t *testing.T, db *store.DB, image, wantServer string) {
	suffix := randHex(t, 4)
	network := "olympos-rdb-net-" + suffix
	mustDocker(t, time.Minute, "network", "create", network)
	t.Cleanup(func() { _, _ = dockerT(t, time.Minute, "network", "rm", network) })
	srcName := "olympos-rdb-src-" + suffix
	src := startNativeKeeperCH(t, image, wantServer, srcName, keeperXML, network)
	shared := startNativeKeeperCH(t, image, wantServer, "olympos-rdb-shared-"+suffix, sharedKeeperXML(srcName), network)
	own := startNativeKeeperCH(t, image, wantServer, "olympos-rdb-own-"+suffix, keeperXML, network)
	own2 := startNativeKeeperCH(t, image, wantServer, "olympos-rdb-own2-"+suffix, keeperXML, network)
	src.query(t, replicatedDBSchema)
	srcUUIDs := src.query(t, "SELECT groupArray(toString(uuid)) FROM system.tables WHERE database = 'prod'")

	b := backupReplicated(t, db, src, wantServer, "prod", "shop")
	check := func(t *testing.T, form backup.NativeForm) (*backup.NativeRestoreCheck, *backup.NativeRestoreSource) {
		t.Helper()
		c, rs := b.check(t, form, "prod", "shop")
		for _, d := range c.Objects {
			if d.Allowed == (d.Name == "ext") {
				t.Fatalf("%s.%s: allowed %v (%s)", d.Database, d.Name, d.Allowed, d.Reason)
			}
		}
		return c, rs
	}
	restore := func(t *testing.T, dst *nativeCH, c *backup.NativeRestoreCheck, rs ingest.Source, beforeData func(context.Context) error) (string, *backup.RestoreResult, error) {
		t.Helper()
		return b.restore(t, dst, c, rs, beforeData, "prod", "shop")
	}
	rows := func(t *testing.T, dst *nativeCH) {
		t.Helper()
		for table, want := range replicatedDBRows {
			if got := dst.query(t, "SELECT toString(count()) FROM "+table); got != want {
				t.Errorf("%s has %s rows, want %s", table, got, want)
			}
		}
	}
	srcReplicas := func(t *testing.T) {
		t.Helper()
		if got := src.query(t, "SELECT groupArray(name) FROM system.zookeeper WHERE path = '/clickhouse/databases/prod/replicas'"); got != "['s1|r1']" {
			t.Errorf("the source database's replicas: %s", got)
		}
		if got := src.query(t, "SELECT groupArray(name) FROM system.zookeeper WHERE path = '/t/s1/shop_named/replicas'"); got != "['r1']" {
			t.Errorf("the source table's replicas: %s", got)
		}
	}

	// As in the backup, on the shared Keeper: refused, nothing written.
	asIs, rs := check(t, backup.NativeAsInBackup)
	if _, _, err := restore(t, shared, asIs, rs, nil); err == nil || !strings.Contains(err.Error(), "exists on the target's Keeper") ||
		!strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("as in the backup on the shared Keeper: %v", err)
	}
	if got := shared.query(t, "SELECT count() FROM system.databases WHERE name IN ('prod', 'shop') OR startsWith(name, '_olympos_restore_')"); got != "0" {
		t.Fatalf("the refused restore created %s databases", got)
	}
	srcReplicas(t)

	// As in the backup, on its own Keeper: one RESTORE, then two.
	for _, c := range []struct {
		dst        *nativeCH
		beforeData func(context.Context) error
	}{{own, nil}, {own2, func(context.Context) error { return nil }}} {
		_, rs := check(t, backup.NativeAsInBackup)
		if _, res, err := restore(t, c.dst, asIs, rs, c.beforeData); err != nil {
			t.Fatalf("as in the backup on %s: %v (%+v)", c.dst.name, err, res)
		}
		rows(t, c.dst)
		if got := c.dst.query(t, "SELECT engine_full FROM system.databases WHERE name = 'prod'"); got != "Replicated(\\'/clickhouse/databases/prod\\', \\'{shard}\\', \\'{replica}\\')" &&
			got != "Replicated('/clickhouse/databases/prod', '{shard}', '{replica}')" {
			t.Errorf("%s: prod is %s", c.dst.name, got)
		}
		if got := c.dst.query(t, "SELECT zookeeper_path FROM system.replicas WHERE database = 'shop' AND table = 'named'"); got != "/t/s1/shop_named" {
			t.Errorf("%s: shop.named is on %s", c.dst.name, got)
		}
		got := c.dst.query(t, "SELECT groupArray(toString(uuid)) FROM system.tables WHERE database = 'prod'")
		for _, u := range strings.Split(strings.Trim(srcUUIDs, "[]"), ",") {
			if strings.Contains(got, strings.Trim(u, "'")) {
				t.Errorf("%s: a restored table kept the backup's UUID %s", c.dst.name, u)
			}
		}
		if n := c.dst.query(t, "SELECT count() FROM system.databases WHERE startsWith(name, '_olympos_restore_')"); n != "0" {
			t.Errorf("%s: the session database is left", c.dst.name)
		}
	}

	// Next to the source, on the shared Keeper.
	next, rs := check(t, "")
	id, res, err := restore(t, shared, next, rs, nil)
	if err != nil {
		t.Fatalf("next to the source: %v (%+v)", err, res)
	}
	rows(t, shared)
	if got := shared.query(t, "SELECT engine FROM system.databases WHERE name = 'prod'"); got != "Atomic" {
		t.Errorf("next to the source, prod is %s", got)
	}
	for _, table := range []string{"events", "rep"} {
		want := "/olympos-restore/" + id + "/prod/" + table
		if got := shared.query(t, "SELECT zookeeper_path FROM system.replicas WHERE database = 'prod' AND table = '"+table+"'"); got != want {
			t.Errorf("next to the source, prod.%s is on %s, want %s", table, got, want)
		}
	}
	srcReplicas(t)
}

// replicatedBackup is a native full backup of databases of src, through
// the test ingest endpoint into a directory, with its signed manifest.
type replicatedBackup struct {
	in     *nativeIngest
	st     *dirStore
	full   *nativeTestRun
	m      *NativeManifest
	kv     *fakeVault
	signed [][]byte
}

func backupReplicated(t *testing.T, db *store.DB, src *nativeCH, server string, databases ...string) *replicatedBackup {
	t.Helper()
	b := &replicatedBackup{in: newIngest(t, db), st: newDirStore(t, 0), kv: newFakeVault()}
	b.full = b.in.open(t, b.st, nil)
	if _, err := runNative(t, src, b.full, nil, databases...); err != nil {
		t.Fatalf("backup: %v", err)
	}
	b.full.s.Revoke("run ended")
	body := func(key string) ([]byte, bool) {
		if c, ok := b.full.s.Captured(key); ok {
			return c, true
		}
		c, err := os.ReadFile(b.st.path(key))
		return c, err == nil
	}
	var err error
	b.m, err = BuildNativeManifest(NativeBuild{RunID: b.full.id, ServerVersion: server, Settings: statementSettings(b.full.id, false, ""),
		Objects: b.full.s.Objects(), Body: body})
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	b.signed = [][]byte{signedJSON(t, b.kv, testManifestKey, b.m)}
	return b
}

// check is the restore check of databases in form, and the source the
// restore then reads.
func (b *replicatedBackup) check(t *testing.T, form backup.NativeForm, databases ...string) (*backup.NativeRestoreCheck, *backup.NativeRestoreSource) {
	t.Helper()
	dirs := []string{b.full.id}
	var whole *backup.NativeRestoreSource
	c, err := Engine{}.CheckNativeRestore(context.Background(), backup.NativeRestoreInput{KV: b.kv, KeyName: testManifestKey,
		RunID: b.full.id, SHA256: b.m.SHA256(), Signed: b.signed, IngestURL: b.in.url, Form: form, Databases: databases,
		Bind: func(ms []backup.NativeChainManifest) (backup.NativeObjectReader, error) {
			var err error
			whole, err = backup.NewNativeRestoreSource(dirReader{b.st.root}, ms, dirs, everyObject(ms), slog.Default())
			return readWhole(whole), err
		}})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	served, err := Engine{}.NativeServed(context.Background(), readWhole(whole), c.Manifests, nil, c.Objects)
	if err != nil {
		t.Fatalf("what the restore reads: %v", err)
	}
	rs, err := backup.NewNativeRestoreSource(dirReader{b.st.root}, c.Manifests, dirs, served, slog.Default())
	if err != nil {
		t.Fatalf("the restore source: %v", err)
	}
	return c, rs
}

// restore runs the restore of databases that c decided onto dst.
func (b *replicatedBackup) restore(t *testing.T, dst *nativeCH, c *backup.NativeRestoreCheck, rs ingest.Source,
	beforeData func(context.Context) error, databases ...string) (string, *backup.RestoreResult, error) {
	t.Helper()
	id := uuid.NewString()
	s, cred, err := b.in.reg.Open(context.Background(), ingest.OpenOptions{RunID: uuid.MustParse(id), Kind: ingest.KindRestore,
		Scope: ingest.Scope{Read: []string{b.full.id + "/"}}, TTL: time.Hour, Source: rs})
	if err != nil {
		t.Fatalf("open the restore session: %v", err)
	}
	t.Cleanup(func() { s.Revoke("test ended") })
	nr := NativeRestore{URL: b.in.url + "/olympos/" + b.full.id + "/", RunID: b.full.id, AccessKey: cred.AccessKey, Secret: cred.Secret,
		DDL: c.DDL, Rows: c.Rows, Definitions: c.Definitions, Layout: c.Layout, Stop: s.Stopped(), BeforeData: beforeData}
	for _, d := range c.Objects {
		nr.Decisions = append(nr.Decisions, Decision(d))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	res, err := Engine{}.RestoreNative(ctx, backup.RestoreContext{EngineContext: dst.ec(), RequestID: id, Databases: databases}, nr)
	return id, res, err
}

// TestRestoreNativeReviewV072 is the security review of v0.7.2's findings
// 1, 3, 4 and 5 (docs/security-review-v0.7.2.md), on 24.8 and 25.8 in
// Docker:
//
//   - as in the backup, a Keeper path that does not exist on the target but
//     lies inside the node of a live table or Replicated database there is
//     refused, at the check and before the RESTORE, and nothing is written
//     (finding 1);
//   - a later RESTORE of a restore checks its databases and paths again
//     (finding 3);
//   - Replicated databases whose paths hold macros and {uuid} are restored
//     as in the backup, and the checks after the RESTORE accept them
//     (finding 4);
//   - next to the source, with a Replicated database in the backup, an
//     existing database that is not Atomic is not restored into
//     (finding 5).
func TestRestoreNativeReviewV072(t *testing.T) {
	requireDocker(t)
	db := testutil.DB(t)
	// Not in parallel: testBeforeBatch is the package's.
	for _, img := range captureImages {
		t.Run(img.ver, func(t *testing.T) {
			testRestoreNativeReviewV072(t, db, img.image, img.server)
		})
	}
}

const reviewV072Schema = `
CREATE DATABASE mprod ENGINE = Replicated('/rdb/{database}/{shard}', '{shard}', '{replica}');
CREATE TABLE mprod.t (id UInt64) ENGINE = ReplicatedMergeTree ORDER BY id;
INSERT INTO mprod.t SELECT number FROM numbers(40);
CREATE DATABASE uprod ENGINE = Replicated('/rdb/u/{uuid}', '{shard}', '{replica}');
CREATE TABLE uprod.t (id UInt64) ENGINE = ReplicatedMergeTree ORDER BY id;
INSERT INTO uprod.t SELECT number FROM numbers(30);
CREATE DATABASE inside;
CREATE TABLE inside.t (id UInt64) ENGINE = ReplicatedMergeTree('/clickhouse/tables/live/replicas/x', '{replica}') ORDER BY id;
CREATE DATABASE ins2 ENGINE = Replicated('/ldb/replicas/s1|r9', '{shard}', '{replica}');
CREATE TABLE ins2.t (id UInt64) ENGINE = ReplicatedMergeTree ORDER BY id;
CREATE DATABASE sib;
CREATE TABLE sib.events (id UInt64) ENGINE = ReplicatedMergeTree('/clickhouse/tables/s1/sib/events', '{replica}') ORDER BY id;
CREATE DATABASE ba;
CREATE TABLE ba.t (id UInt64) ENGINE = MergeTree ORDER BY id;
INSERT INTO ba.t SELECT number FROM numbers(12);
CREATE TABLE ba.ext (x UInt8) ENGINE = URL('http://example.invalid/x', 'CSV');
CREATE DATABASE bb;
CREATE TABLE bb.t (id UInt64) ENGINE = MergeTree ORDER BY id;
CREATE TABLE bb.ext (x UInt8) ENGINE = URL('http://example.invalid/x', 'CSV');
`

func testRestoreNativeReviewV072(t *testing.T, db *store.DB, image, wantServer string) {
	suffix := randHex(t, 4)
	network := "olympos-rv-net-" + suffix
	mustDocker(t, time.Minute, "network", "create", network)
	t.Cleanup(func() { _, _ = dockerT(t, time.Minute, "network", "rm", network) })
	src := startNativeKeeperCH(t, image, wantServer, "olympos-rv-src-"+suffix, keeperXML, network)
	own := startNativeKeeperCH(t, image, wantServer, "olympos-rv-own-"+suffix, keeperXML, network)
	nt := startNativeKeeperCH(t, image, wantServer, "olympos-rv-nt-"+suffix, keeperXML, network)
	src.query(t, reviewV072Schema)
	// own's Keeper holds a live table and a live Replicated database.
	own.query(t, `CREATE DATABASE live; CREATE TABLE live.t (id UInt64) ENGINE = ReplicatedMergeTree('/clickhouse/tables/live', '{replica}') ORDER BY id;
CREATE DATABASE ldb ENGINE = Replicated('/ldb', '{shard}', '{replica}');
CREATE DATABASE d; CREATE TABLE d.replicas (id UInt64) ENGINE = ReplicatedMergeTree('/clickhouse/tables/s1/sib/replicas', '{replica}') ORDER BY id`)
	b := backupReplicated(t, db, src, wantServer, "mprod", "uprod", "inside", "ins2", "sib", "ba", "bb")
	ctx := context.Background()

	// Finding 1: inside a live table's node, and inside a live database's.
	for _, c := range []struct{ db, root string }{{"inside", "/clickhouse/tables/live"}, {"ins2", "/ldb"}} {
		chk, rs := b.check(t, backup.NativeAsInBackup, c.db)
		want := `is inside "` + c.root + `", the Keeper node of a replicated table or database on the target's Keeper`
		msg, err := Engine{}.CheckNativeKeeperPaths(ctx, own.ec(), chk.Layout.KeeperPaths)
		if err != nil || !strings.Contains(msg, want) {
			t.Errorf("check of %s: %q %v; want %q", c.db, msg, err, want)
		}
		if _, _, err := b.restore(t, own, chk, rs, nil, c.db); err == nil || !strings.Contains(err.Error(), want) ||
			!strings.Contains(err.Error(), "nothing was written") {
			t.Errorf("restore of %s: %v; want %q", c.db, err, want)
		}
		if n := own.query(t, "SELECT count() FROM system.databases WHERE name = '"+c.db+"' OR startsWith(name, '_olympos_restore_')"); n != "0" {
			t.Errorf("the refused restore of %s created %s databases", c.db, n)
		}
	}
	// A sibling of a table that is named replicas is not inside a
	// replicated object's node (the fix's own review).
	if chk, _ := b.check(t, backup.NativeAsInBackup, "sib"); true {
		if msg, err := (Engine{}).CheckNativeKeeperPaths(ctx, own.ec(), chk.Layout.KeeperPaths); msg != "" || err != nil {
			t.Errorf("check of sib, a sibling of a table named replicas: %q %v", msg, err)
		}
	}
	if got := own.query(t, "SELECT total_replicas FROM system.replicas WHERE database = 'live' AND table = 't'"); got != "1" {
		t.Errorf("the live table has %s replicas", got)
	}
	if got := own.query(t, "SELECT count() FROM system.clusters WHERE cluster = 'ldb'"); got != "1" {
		t.Errorf("the live database has %s replicas", got)
	}

	// Finding 4: database paths with macros and {uuid}, as in the backup.
	chk, rs := b.check(t, backup.NativeAsInBackup, "mprod", "uprod")
	if _, res, err := b.restore(t, own, chk, rs, nil, "mprod", "uprod"); err != nil {
		t.Fatalf("as in the backup, database paths with macros and {uuid}: %v (%+v)", err, res)
	}
	for table, want := range map[string]string{"mprod.t": "40", "uprod.t": "30"} {
		if got := own.query(t, "SELECT toString(count()) FROM "+table); got != want {
			t.Errorf("%s has %s rows, want %s", table, got, want)
		}
	}
	if got := own.query(t, "SELECT name FROM system.zookeeper WHERE path = '/rdb/mprod/s1/replicas'"); got != "s1|r1" {
		t.Errorf("mprod's replicas on /rdb/mprod/s1: %q", got)
	}
	srcU, ownU := src.query(t, "SELECT toString(uuid) FROM system.databases WHERE name = 'uprod'"), own.query(t, "SELECT toString(uuid) FROM system.databases WHERE name = 'uprod'")
	if srcU == ownU {
		t.Errorf("uprod kept the backup's UUID %s", srcU)
	}
	if got := own.query(t, "SELECT name FROM system.zookeeper WHERE path = '/rdb/u/"+ownU+"/replicas'"); got != "s1|r1" {
		t.Errorf("uprod's replicas on /rdb/u/%s: %q", ownU, got)
	}

	// Finding 3: a later RESTORE checks its databases and paths again.
	s, err := connect(ctx, own.ec(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	k, err := s.keeperTarget(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inside, _ := b.check(t, backup.NativeAsInBackup, "inside")
	plan := &nativeRestorePlan{keeper: k, keeperPaths: append(chk.Layout.KeeperPaths, inside.Layout.KeeperPaths...)}
	if err := s.checkBatchFree(ctx, plan, []string{"mprod"}); err == nil || !strings.Contains(err.Error(), `database "mprod" appeared on the target`) {
		t.Errorf("a later RESTORE of an existing database: %v", err)
	}
	if err := s.checkBatchFree(ctx, plan, []string{"inside"}); err == nil || !strings.Contains(err.Error(), `is inside "/clickhouse/tables/live"`) ||
		!strings.Contains(err.Error(), "the databases restored before it stay on the target") {
		t.Errorf("a later RESTORE of a path inside a live table: %v", err)
	}

	// Finding 3, end to end: a database that appears between two RESTOREs
	// stops the second, and what is in it, even a table of a name the
	// restore allows, is not the restore's to drop (the fix's own review).
	two, rs := b.check(t, backup.NativeAsInBackup, "ba", "bb")
	var hookErr error
	testBeforeBatch = func(requestID string, j int) {
		if j == 1 {
			_, hookErr = dockerT(t, time.Minute, "exec", nt.name, "clickhouse-client", "-u", nativeCHUser, "--password", nativeCHPassword, "-n", "-q",
				"CREATE DATABASE bb; CREATE TABLE bb.t (id UInt64, other String) ENGINE = MergeTree ORDER BY id; INSERT INTO bb.t VALUES (7, 'theirs')")
		}
	}
	_, _, err = b.restore(t, nt, two, rs, nil, "ba", "bb")
	testBeforeBatch = nil
	if hookErr != nil {
		t.Fatalf("create bb between the RESTOREs: %v", hookErr)
	}
	if err == nil || !strings.Contains(err.Error(), `database "bb" appeared on the target during the restore`) || strings.Contains(err.Error(), "dropped") {
		t.Errorf("a database that appeared between the RESTOREs: %v", err)
	}
	// bb.t has a name the restore allows, but another definition: it is
	// someone else's, and stays.
	if got, err := dockerT(t, time.Minute, "exec", nt.name, "clickhouse-client", "-u", nativeCHUser, "--password", nativeCHPassword, "-q",
		"SELECT other FROM bb.t"); err != nil || strings.TrimSpace(got) != "theirs" {
		t.Errorf("bb.t after the refused RESTORE: %q %v", got, err)
	}
	if got := nt.query(t, "SELECT toString(count()) FROM ba.t"); got != "12" {
		t.Errorf("ba.t, restored before: %q rows", got)
	}

	// Finding 5: next to the source, an existing empty Memory database.
	nt.query(t, "CREATE DATABASE inside ENGINE = Memory")
	next, rs := b.check(t, "", "mprod", "inside")
	if _, _, err := b.restore(t, nt, next, rs, nil, "mprod", "inside"); err == nil ||
		!strings.Contains(err.Error(), "goes into Atomic databases only; nothing was written") {
		t.Errorf("next to the source into a Memory database: %v", err)
	}
	if n := nt.query(t, "SELECT count() FROM system.databases WHERE name = 'mprod'"); n != "0" {
		t.Errorf("the refused restore created mprod")
	}
}
