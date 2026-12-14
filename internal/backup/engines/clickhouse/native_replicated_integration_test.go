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

	in := newIngest(t, db)
	st := newDirStore(t, 0)
	full := in.open(t, st, nil)
	if _, err := runNative(t, src, full, nil, "prod", "shop"); err != nil {
		t.Fatalf("backup: %v", err)
	}
	full.s.Revoke("run ended")
	body := func(key string) ([]byte, bool) {
		if b, ok := full.s.Captured(key); ok {
			return b, true
		}
		b, err := os.ReadFile(st.path(key))
		return b, err == nil
	}
	m, err := BuildNativeManifest(NativeBuild{RunID: full.id, ServerVersion: wantServer, Settings: statementSettings(full.id, false, ""),
		Objects: full.s.Objects(), Body: body})
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	kv := newFakeVault()
	signed := [][]byte{signedJSON(t, kv, testManifestKey, m)}
	dirs := []string{full.id}

	check := func(t *testing.T, form backup.NativeForm) (*backup.NativeRestoreCheck, *backup.NativeRestoreSource) {
		t.Helper()
		var whole *backup.NativeRestoreSource
		c, err := Engine{}.CheckNativeRestore(context.Background(), backup.NativeRestoreInput{KV: kv, KeyName: testManifestKey,
			RunID: full.id, SHA256: m.SHA256(), Signed: signed, IngestURL: in.url, Form: form,
			Bind: func(ms []backup.NativeChainManifest) (backup.NativeObjectReader, error) {
				var err error
				whole, err = backup.NewNativeRestoreSource(dirReader{st.root}, ms, dirs, everyObject(ms), slog.Default())
				return readWhole(whole), err
			}})
		if err != nil {
			t.Fatalf("check: %v", err)
		}
		for _, d := range c.Objects {
			if d.Allowed == (d.Name == "ext") {
				t.Fatalf("%s.%s: allowed %v (%s)", d.Database, d.Name, d.Allowed, d.Reason)
			}
		}
		served, err := Engine{}.NativeServed(context.Background(), readWhole(whole), c.Manifests, nil, c.Objects)
		if err != nil {
			t.Fatalf("what the restore reads: %v", err)
		}
		rs, err := backup.NewNativeRestoreSource(dirReader{st.root}, c.Manifests, dirs, served, slog.Default())
		if err != nil {
			t.Fatalf("the restore source: %v", err)
		}
		return c, rs
	}
	restore := func(t *testing.T, dst *nativeCH, c *backup.NativeRestoreCheck, rs ingest.Source, beforeData func(context.Context) error) (string, *backup.RestoreResult, error) {
		t.Helper()
		id := uuid.NewString()
		s, cred, err := in.reg.Open(context.Background(), ingest.OpenOptions{RunID: uuid.MustParse(id), Kind: ingest.KindRestore,
			Scope: ingest.Scope{Read: []string{full.id + "/"}}, TTL: time.Hour, Source: rs})
		if err != nil {
			t.Fatalf("open the restore session: %v", err)
		}
		t.Cleanup(func() { s.Revoke("test ended") })
		nr := NativeRestore{URL: in.url + "/olympos/" + full.id + "/", RunID: full.id, AccessKey: cred.AccessKey, Secret: cred.Secret,
			DDL: c.DDL, Rows: c.Rows, Definitions: c.Definitions, Layout: c.Layout, Stop: s.Stopped(), BeforeData: beforeData}
		for _, d := range c.Objects {
			nr.Decisions = append(nr.Decisions, Decision(d))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		res, err := Engine{}.RestoreNative(ctx, backup.RestoreContext{EngineContext: dst.ec(), RequestID: id, Databases: []string{"prod", "shop"}}, nr)
		return id, res, err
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
