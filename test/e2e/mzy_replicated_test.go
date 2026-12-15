//go:build e2e

// TestM15ReplicatedRestore lives in mzy_…: it runs after TestM10 and
// TestM14 (mz_…), whose destination and restore runner it uses.

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/restore"
)

// The servers of test/e2e/manifests/replicated-ch.yaml.
const (
	rebuildA        = "rebuild-a"
	rebuildB        = "rebuild-b"
	noMacroCH       = "nomacro-ch"
	macroCH         = "macro-ch"
	rebuildPW       = "CANARY-lab-rebuild-ch-password"
	rdbBackupPW     = "CANARY-lab-native-ch-rdb-password"
	rdbPath         = "/clickhouse/databases/rdb"
	ingestLocalPort = "9444"
)

// rdbSchema is the source on native-ch: a Replicated database (tables with
// the implicit ReplicatedMergeTree arguments, a materialized view feeding an
// aggregate, a view, and a URL table the allowlist leaves out) and an Atomic
// one that leaves a URL table out too, so that the restore of both is two
// RESTOREs. rdbbackup is the backup user of docs/clickhouse-backups.md for
// them.
var rdbSchema = []string{
	"DROP DATABASE IF EXISTS rdb SYNC",
	"DROP DATABASE IF EXISTS rdbx SYNC",
	"CREATE DATABASE rdb ENGINE = Replicated('" + rdbPath + "', '{shard}', '{replica}')",
	"CREATE TABLE rdb.events (d Date, service LowCardinality(String), v UInt64) ENGINE = ReplicatedMergeTree ORDER BY (service, d)",
	`CREATE TABLE rdb.daily (d Date, service LowCardinality(String), n AggregateFunction(count), total AggregateFunction(sum, UInt64))
		ENGINE = ReplicatedAggregatingMergeTree ORDER BY (d, service)`,
	"CREATE MATERIALIZED VIEW rdb.daily_mv TO rdb.daily AS SELECT d, service, countState() AS n, sumState(v) AS total FROM rdb.events GROUP BY d, service",
	"CREATE VIEW rdb.by_service AS SELECT service, count() AS n FROM rdb.events GROUP BY service",
	"CREATE TABLE rdb.feed (line String) ENGINE = URL('http://synth-web.lab.svc/health', 'LineAsString')",
	"CREATE DATABASE rdbx ENGINE = Atomic",
	"CREATE TABLE rdbx.items (k UInt64, name String) ENGINE = MergeTree ORDER BY k",
	"CREATE TABLE rdbx.items_feed (line String) ENGINE = URL('http://synth-web.lab.svc/health', 'LineAsString')",
	"INSERT INTO rdb.events SELECT toDate('2026-11-01') + number % 30, ['api', 'web', 'worker'][1 + number % 3], number FROM numbers(50000)",
	"INSERT INTO rdbx.items SELECT number, concat('item ', toString(number)) FROM numbers(1234)",
	"DROP USER IF EXISTS rdbbackup",
	"CREATE USER rdbbackup IDENTIFIED BY '" + rdbBackupPW + "'",
	"GRANT BACKUP ON rdb.* TO rdbbackup",
	"GRANT BACKUP ON rdbx.* TO rdbbackup",
	"GRANT SELECT ON system.backups TO rdbbackup",
	"GRANT SELECT ON system.clusters TO rdbbackup",
	"GRANT SELECT ON system.parts TO rdbbackup",
	"GRANT SELECT ON system.processes TO rdbbackup",
}

// rdbState is what a restore must reproduce: rows and a hash per table.
func rdbState(t *testing.T, deploy, user, password string) map[string]string {
	t.Helper()
	qs := map[string]string{
		"events": "SELECT count(), sum(cityHash64(d, service, v)) FROM rdb.events",
		"daily": "SELECT count(), sum(cityHash64(d, service, n, total)) FROM " +
			"(SELECT d, service, countMerge(n) AS n, sumMerge(total) AS total FROM rdb.daily GROUP BY d, service)",
		"items": "SELECT count(), sum(cityHash64(k, name)) FROM rdbx.items",
	}
	out := map[string]string{}
	for k, q := range qs {
		out[k] = chQuery(t, deploy, user, password, q)
	}
	return out
}

// TestM15ReplicatedRestore is v0.7.2's focused test plan in the lab
// (docs/design/clickhouse-replicated-databases.md): a native backup of a
// Replicated database restored as in the backup onto a system with its own
// Keeper, which a second server then joins; refused on a Keeper it shares
// with the source, with a database the target has, and with a macro the
// target lacks; restored next to the source; a request opened before the
// forms; and the restore test of the job on the lab's restore runner.
func TestM15ReplicatedRestore(t *testing.T) {
	if labClusterID == "" {
		t.Skip("needs TestM1EnrollInventoryDiscovery")
	}
	admin := login(t, devAdminOID, "Lab Admin")
	maker := grantedUser(t, admin, "native-maker", "operator")
	checker := grantedUser(t, admin, "native-checker", "operator")

	var cluster struct {
		TransferMode string `json:"transfer_mode"`
	}
	admin.must("GET", "/clusters/"+labClusterID, nil, &cluster, 200)
	admin.must("PATCH", "/clusters/"+labClusterID, map[string]any{"transfer_mode": "compressed"}, nil, 200)
	t.Cleanup(func() {
		admin.must("PATCH", "/clusters/"+labClusterID, map[string]any{"transfer_mode": cluster.TransferMode}, nil, 200)
	})
	syncNativeCA(t)

	// The servers with their own Keeper, new and empty.
	_, _ = runOK(t, "kubectl", "delete", "-f", "test/e2e/manifests/replicated-ch.yaml", "--ignore-not-found", "--wait=true", "--timeout=120s")
	run(t, "kubectl", "apply", "-f", "test/e2e/manifests/replicated-ch.yaml")
	for _, d := range []string{rebuildA, rebuildB, noMacroCH, macroCH} {
		run(t, "kubectl", "-n", "lab", "rollout", "status", "deploy/"+d, "--timeout=240s")
		eventually(t, 2*time.Minute, d+" reaches its Keeper", func() (bool, string) {
			out, err := chQueryOK(t, d, "restore", rebuildPW, "SELECT count() FROM system.zookeeper WHERE path = '/'")
			return err == nil, out
		})
	}
	q := func(t *testing.T, deploy, sql string) string { return chQuery(t, deploy, "restore", rebuildPW, sql) }

	// The source.
	for _, s := range rdbSchema {
		chQuery(t, nativeCH, "admin", nativeAdminPW, s)
	}
	t.Cleanup(func() {
		_, _ = chQueryOK(t, nativeCH, "admin", nativeAdminPW, "DROP DATABASE IF EXISTS rdb SYNC; DROP DATABASE IF EXISTS rdbx SYNC")
	})
	want := rdbState(t, nativeCH, "admin", nativeAdminPW)
	srcDDL := map[string]string{}
	for _, o := range []string{"rdb.events", "rdb.daily", "rdb.daily_mv", "rdb.by_service", "rdbx.items"} {
		srcDDL[o] = chQuery(t, nativeCH, "admin", nativeAdminPW, "SHOW CREATE "+o+" FORMAT TSVRaw")
	}
	sourceReplicas := func(t *testing.T) string {
		return chQuery(t, nativeCH, "admin", nativeAdminPW,
			"SELECT arrayStringConcat(arraySort(groupArray(name)), ',') FROM system.zookeeper WHERE path = '"+rdbPath+"/replicas'")
	}
	if r := sourceReplicas(t); r != "01|native-ch" {
		t.Fatalf("replicas of rdb on native-ch's Keeper: %q", r)
	}
	srcEventsPath := chQuery(t, nativeCH, "admin", nativeAdminPW, "SELECT zookeeper_path FROM system.replicas WHERE database = 'rdb' AND table = 'events'")

	// The job, on M10's MinIO destination, and its backup.
	s3ID := ensureDestination(t, admin, map[string]any{
		"name": "m10-minio-locked", "kind": "s3", "endpoint_override": "http://minio.olympos.svc:9000", "region": "us-east-1",
		"bucket": lockedBucket, "prefix": "native", "path_style": true, "auth": "access_key",
		"access_key_id": "olympos-backup", "secret_key": map[string]any{"source": "stored", "value": "lab-backup-secret-key"},
	})["id"].(string)
	src := labTarget(t, admin, nativeCH)
	var job backup.JobView
	admin.must("POST", "/backup/jobs", map[string]any{"target_id": src.ID, "destination_id": s3ID,
		"credential":     map[string]any{"source": "stored", "username": "rdbbackup", "password": rdbBackupPW},
		"engine_options": map[string]any{"databases": []string{"rdb", "rdbx"}, "method": "native"},
		"cron":           "0 2 * * *", "timezone": "UTC", "enabled": false}, &job, 201)
	t.Cleanup(func() {
		if code, raw := admin.do("DELETE", "/backup/jobs/"+job.ID.String(), nil, nil); code != 204 {
			t.Errorf("delete job: %d %s", code, raw)
		}
	})
	full := runAndWait(t, admin, job.ID.String(), "manual")
	if full.Status != "succeeded" || full.Method != "native" {
		t.Fatalf("native backup of rdb and rdbx: %s %q", full.Status, full.Error)
	}

	restoreIn := func(target, form string, user, pw string) map[string]any {
		in := map[string]any{"run_id": full.ID, "copy_destination_id": s3ID, "target_id": target, "databases": []string{"rdb", "rdbx"},
			"credential":    map[string]any{"source": "stored", "username": user, "password": pw},
			"justification": "e2e: native-ch lost, rebuild it from its backup (M15)"}
		if form != "" {
			in["native_form"] = form
		}
		return in
	}
	check := func(c *client, in map[string]any) nativeCheckResult {
		var ck nativeCheckResult
		c.must("POST", "/restores/check", in, &ck, 200)
		return ck
	}
	refused := func(t *testing.T, target string, in map[string]any, wantField string) {
		t.Helper()
		var ck nativeCheckResult
		eventually(t, time.Minute, target+" answers the check", func() (bool, string) {
			ck = check(maker.in(t), in)
			return ck.Fields["native_form"] != "" || ck.OK, fmt.Sprintf("%v %s %v", ck.OK, ck.Error, ck.Fields)
		})
		if ck.OK || !strings.Contains(ck.Fields["native_form"], wantField) {
			t.Fatalf("check on %s: ok %v, native_form %q; want refused with %q", target, ck.OK, ck.Fields["native_form"], wantField)
		}
		if code, raw := maker.in(t).do("POST", "/restores", in, nil); code != 422 {
			t.Fatalf("open on %s: %d %s; want 422", target, code, raw)
		}
		t.Logf("refused on %s: %s", target, ck.Fields["native_form"])
	}
	nativeRestoreTarget := restoreTargetID(t, admin, nativeRestoreCH)
	dropOn := func(t *testing.T, deploy, user, pw string) {
		chQuery(t, deploy, user, pw, "DROP DATABASE IF EXISTS rdb SYNC; DROP DATABASE IF EXISTS rdbx SYNC")
	}
	t.Cleanup(func() { dropOn(t, nativeRestoreCH, "restore", nativeRestorePW) })

	// 2. As in the backup on a Keeper the source shares: refused, naming the
	// database's path; nothing created, the source's replicas unchanged.
	t.Run("as-in-the-backup-refused-on-a-shared-keeper", func(t *testing.T) {
		dropOn(t, nativeRestoreCH, "restore", nativeRestorePW)
		refused(t, nativeRestoreCH, restoreIn(nativeRestoreTarget, "", "restore", nativeRestorePW),
			`the Keeper path of database "rdb", "`+rdbPath+`", exists on the target's Keeper`)
		if n := chQuery(t, nativeRestoreCH, "restore", nativeRestorePW,
			"SELECT count() FROM system.databases WHERE name IN ('rdb', 'rdbx') OR startsWith(name, '_olympos_restore_')"); n != "0" {
			t.Errorf("the refused check created %s databases", n)
		}
		if r := sourceReplicas(t); r != "01|native-ch" {
			t.Errorf("replicas of rdb after the refused check: %q", r)
		}
	})

	rebuildTarget, noMacroTarget := restoreTargetID(t, admin, rebuildA), restoreTargetID(t, admin, noMacroCH)

	// 6. A macro the target lacks, and a database the target has.
	t.Run("as-in-the-backup-refused-without-a-macro", func(t *testing.T) {
		refused(t, noMacroCH, restoreIn(noMacroTarget, "as_in_backup", "restore", rebuildPW), "the target has no macro {shard}")
	})
	// Security review v0.7.2, finding 1: a path inside the node of a live
	// Replicated database on the target's Keeper (here /clickhouse/databases,
	// above rdb's own path) is refused, naming the node.
	t.Run("as-in-the-backup-refused-inside-a-live-object", func(t *testing.T) {
		q(t, noMacroCH, "CREATE DATABASE live_root ENGINE = Replicated('/clickhouse/databases', 's', 'r')")
		refused(t, noMacroCH, restoreIn(noMacroTarget, "as_in_backup", "restore", rebuildPW),
			`the Keeper path of database "rdb", "`+rdbPath+`", is inside "/clickhouse/databases", the Keeper node of a replicated table or database`)
	})
	// Finding 2: a target that defines a {uuid} macro, which ClickHouse would
	// put in the tables' default path.
	t.Run("as-in-the-backup-refused-with-a-uuid-macro", func(t *testing.T) {
		refused(t, macroCH, restoreIn(restoreTargetID(t, admin, macroCH), "as_in_backup", "restore", rebuildPW),
			"the target defines the macro {uuid}, which ClickHouse puts in the path in place of the table's UUID")
	})
	t.Run("as-in-the-backup-refused-with-an-existing-database", func(t *testing.T) {
		q(t, rebuildA, "CREATE DATABASE rdbx ENGINE = Atomic")
		defer q(t, rebuildA, "DROP DATABASE IF EXISTS rdbx SYNC")
		refused(t, rebuildA, restoreIn(rebuildTarget, "as_in_backup", "restore", rebuildPW), "rdbx already exist on the target")
	})

	// 3 and 5. As in the backup onto a system with its own Keeper: every
	// database and table as the backup has it, in two RESTOREs (both
	// databases leave a URL table out); then rebuild-b joins rdb and gets
	// its tables and their data.
	t.Run("rebuild-on-its-own-keeper", func(t *testing.T) {
		admin, maker, checker := admin.in(t), maker.in(t), checker.in(t)
		in := restoreIn(rebuildTarget, "", "restore", rebuildPW)
		var ck nativeCheckResult
		eventually(t, time.Minute, "rebuild-a answers the check", func() (bool, string) {
			ck = check(maker, in)
			return ck.OK, fmt.Sprintf("%s %v", ck.Error, ck.Fields)
		})
		rq := openRestore(t, maker, in)
		var seen struct {
			Options struct {
				Native *restore.NativeOptions `json:"native"`
			} `json:"options"`
		}
		checker.must("GET", "/restores/"+rq.ID, nil, &seen, 200)
		if n := seen.Options.Native; n == nil || n.Form != backup.NativeAsInBackup || !slices.Equal(n.ReplicatedDatabases, []string{"rdb"}) ||
			len(n.Excluded) != 2 {
			t.Fatalf("the checker's view of the request: %+v", n)
		}
		approveRestore(t, maker, checker, rq.ID)
		done := waitNativeRestore(t, admin, rq.ID)
		if done.Status != "succeeded" {
			t.Fatalf("restore %s: %s (%s) %s", rq.ID, done.Status, done.Error, done.Result)
		}

		if got := q(t, rebuildA, "SELECT engine_full FROM system.databases WHERE name = 'rdb' FORMAT TSVRaw"); got !=
			"Replicated('"+rdbPath+"', '{shard}', '{replica}')" {
			t.Errorf("rdb on rebuild-a: %q", got)
		}
		if got := q(t, rebuildA, "SELECT engine FROM system.databases WHERE name = 'rdbx'"); got != "Atomic" {
			t.Errorf("rdbx on rebuild-a: %q", got)
		}
		if got := rdbState(t, rebuildA, "restore", rebuildPW); !mapsEqual(got, want) {
			t.Errorf("rebuilt data %v, the source's %v", got, want)
		}
		for o, w := range srcDDL {
			if got := q(t, rebuildA, "SHOW CREATE "+o+" FORMAT TSVRaw"); got != w {
				t.Errorf("%s on rebuild-a:\n%s\nsource:\n%s", o, got, w)
			}
		}
		if n := q(t, rebuildA, "SELECT count() FROM system.tables WHERE name IN ('feed', 'items_feed')"); n != "0" {
			t.Errorf("%s left-out URL tables created", n)
		}
		if p := q(t, rebuildA, "SELECT zookeeper_path FROM system.replicas WHERE database = 'rdb' AND table = 'events'"); p == srcEventsPath ||
			!strings.HasPrefix(p, "/clickhouse/tables/") {
			t.Errorf("rdb.events on rebuild-a is on %q (the source's %q)", p, srcEventsPath)
		}
		ids := q(t, rebuildA, "SELECT arrayStringConcat(arraySort(groupArray(id)), ',') FROM system.backups WHERE status = 'RESTORED'")
		if ids != rq.ID+","+rq.ID+"-2" {
			t.Errorf("RESTOREs on rebuild-a: %q; want %s and %s-2", ids, rq.ID, rq.ID)
		}
		if r := sourceReplicas(t); r != "01|native-ch" {
			t.Errorf("replicas of rdb on native-ch's Keeper after the rebuild: %q", r)
		}
		// The materialized view works on the rebuilt system.
		q(t, rebuildA, "INSERT INTO rdb.events SELECT toDate('2030-01-01'), 'web', number FROM numbers(77)")
		if got := q(t, rebuildA, "SELECT countMerge(n) FROM rdb.daily WHERE d = '2030-01-01'"); got != "77" {
			t.Errorf("materialized view on rebuild-a: %q rows for the new day", got)
		}

		// rebuild-b joins the rebuilt Replicated database.
		q(t, rebuildB, "CREATE DATABASE rdb ENGINE = Replicated('"+rdbPath+"', '{shard}', '{replica}')")
		wantB := q(t, rebuildA, "SELECT count(), sum(cityHash64(d, service, v)) FROM rdb.events")
		eventually(t, 3*time.Minute, "rebuild-b gets rdb's tables and data", func() (bool, string) {
			out, err := chQueryOK(t, rebuildB, "restore", rebuildPW, "SELECT count(), sum(cityHash64(d, service, v)) FROM rdb.events")
			return err == nil && out == wantB, out
		})
		if got := q(t, rebuildB, "SELECT countMerge(n) FROM rdb.daily WHERE d = '2030-01-01'"); got != "77" {
			t.Errorf("rdb.daily on rebuild-b: %q", got)
		}
		if r := q(t, rebuildA, "SELECT arrayStringConcat(arraySort(groupArray(name)), ',') FROM system.zookeeper WHERE path = '"+rdbPath+"/replicas'"); r !=
			"01|rebuild-a,01|rebuild-b" {
			t.Errorf("replicas of the rebuilt rdb: %q", r)
		}
		t.Logf("rebuilt rdb and rdbx on rebuild-a (%s); rebuild-b joined rdb", rq.ID)
	})

	// 4. Next to the source: Atomic, every Replicated table on Olympos's own
	// Keeper path, the source untouched.
	nextToSource := func(t *testing.T, rqID string) {
		t.Helper()
		if got := chQuery(t, nativeRestoreCH, "restore", nativeRestorePW, "SELECT engine FROM system.databases WHERE name = 'rdb'"); got != "Atomic" {
			t.Errorf("rdb next to the source: %q", got)
		}
		paths := chQuery(t, nativeRestoreCH, "restore", nativeRestorePW,
			"SELECT arrayStringConcat(arraySort(groupArray(zookeeper_path)), ',') FROM system.replicas WHERE database = 'rdb'")
		for _, p := range strings.Split(paths, ",") {
			if !strings.HasPrefix(p, "/olympos-restore/"+rqID+"/rdb/") {
				t.Errorf("a Replicated table of rdb next to the source is on %q", p)
			}
		}
		if got := rdbState(t, nativeRestoreCH, "restore", nativeRestorePW); !mapsEqual(got, want) {
			t.Errorf("restored data %v, the source's %v", got, want)
		}
		if r := sourceReplicas(t); r != "01|native-ch" {
			t.Errorf("replicas of rdb on native-ch's Keeper: %q", r)
		}
		if got := rdbState(t, nativeCH, "admin", nativeAdminPW); !mapsEqual(got, want) {
			t.Errorf("the source changed: %v, was %v", got, want)
		}
	}
	t.Run("next-to-the-source", func(t *testing.T) {
		admin, maker, checker := admin.in(t), maker.in(t), checker.in(t)
		dropOn(t, nativeRestoreCH, "restore", nativeRestorePW)
		in := restoreIn(nativeRestoreTarget, "next_to_source", "restore", nativeRestorePW)
		if ck := check(maker, in); !ck.OK {
			t.Fatalf("check next to the source: %s %v", ck.Error, ck.Fields)
		}
		rq := openRestore(t, maker, in)
		approveRestore(t, maker, checker, rq.ID)
		if done := waitNativeRestore(t, admin, rq.ID); done.Status != "succeeded" {
			t.Fatalf("restore %s: %s (%s) %s", rq.ID, done.Status, done.Error, done.Result)
		}
		nextToSource(t, rq.ID)
	})

	// 6. A request opened before the forms: its options have no form, as
	// v0.7.1 stored them, and it restores next to the source. v0.7.1 refused
	// a selected Replicated database, so such a request restores rdbx only.
	t.Run("a-request-opened-before-the-forms", func(t *testing.T) {
		admin, maker, checker := admin.in(t), maker.in(t), checker.in(t)
		dropOn(t, nativeRestoreCH, "restore", nativeRestorePW)
		in := restoreIn(nativeRestoreTarget, "next_to_source", "restore", nativeRestorePW)
		in["databases"] = []string{"rdbx"}
		rq := openRestore(t, maker, in)
		if n := olymposSQL(t, fmt.Sprintf(`WITH u AS (UPDATE restore_requests SET options = options #- '{native,form}'
			WHERE id = '%s' AND options->'native'->>'form' = 'next_to_source' AND NOT options->'native' ? 'replicated_databases'
			RETURNING 1) SELECT count(*) FROM u`, rq.ID)); n != "1" {
			t.Fatalf("take the form out of request %s: %q", rq.ID, n)
		}
		approveRestore(t, maker, checker, rq.ID)
		if done := waitNativeRestore(t, admin, rq.ID); done.Status != "succeeded" {
			t.Fatalf("restore %s: %s (%s) %s", rq.ID, done.Status, done.Error, done.Result)
		}
		dst := func(sql string) string { return chQuery(t, nativeRestoreCH, "restore", nativeRestorePW, sql) }
		if got := dst("SELECT arrayStringConcat(arraySort(groupArray(concat(name, ':', engine))), ',') FROM system.databases WHERE name IN ('rdb', 'rdbx')"); got != "rdbx:Atomic" {
			t.Errorf("databases on restore-native-ch: %q", got)
		}
		if got := dst("SELECT count(), sum(cityHash64(k, name)) FROM rdbx.items"); got != want["items"] {
			t.Errorf("rdbx.items restored %q, the source %q", got, want["items"])
		}
		if n := dst("SELECT count() FROM system.tables WHERE database = 'rdbx' AND name = 'items_feed'"); n != "0" {
			t.Error("the left-out URL table was created")
		}
	})

	// 1, and 5 in a test. The job's restore test on the lab's runner (left
	// by TestM14RestoreTests): passed, and rdb is Replicated on its test
	// server.
	t.Run("restore-test", func(t *testing.T) {
		admin := admin.in(t)
		machine := os.Getenv("E2E_RUNNER_MACHINE")
		if machine == "" {
			t.Skip("set E2E_RUNNER_MACHINE=olympos-runner-lab")
		}
		var runners struct {
			Items []struct{ ID, Name, Status string }
		}
		admin.must("GET", "/restore-runners", nil, &runners, 200)
		runnerID := ""
		for _, r := range runners.Items {
			if r.Name == labRunner && r.Status != "revoked" {
				runnerID = r.ID
			}
		}
		if runnerID == "" {
			t.Skip("needs the runner of TestM14RestoreTests")
		}
		port := os.Getenv("E2E_GATEWAY_PORT")
		if port == "" {
			port = "28443"
		}
		fw := startGatewayForward(t, port)
		ing := startServiceForward(t, "olympos-ingest", ingestLocalPort, "9444")
		runnerIngest(t, machine)
		eventually(t, runnerOnlineWait, "runner "+labRunner+" online", func() (bool, string) {
			fw.check(t)
			r := findRunner(t, admin, runnerID)
			return r.Status == "online", r.Status
		})

		var v backup.JobView
		admin.must("PATCH", "/backup/jobs/"+job.ID.String(), map[string]any{"enabled": true, "restore_test": map[string]any{}}, &v, 200)
		var tr restore.TestRun
		admin.must("POST", "/backup/jobs/"+job.ID.String()+"/restore-test/run", nil, &tr, 202)
		id := tr.ID.String()

		// The test server's rdb, read from its metadata while it runs.
		var mu sync.Mutex
		var rdbSQL string
		stop := make(chan struct{})
		watched := make(chan struct{})
		go func() {
			defer close(watched)
			for {
				select {
				case <-stop:
					return
				case <-time.After(2 * time.Second):
				}
				out, _ := runOK(t, "orb", "-m", machine, "-u", "root", "timeout", "20", "sh", "-c",
					`for c in $(docker ps -q --filter label=olympos.run=`+id+`); do docker exec "$c" cat /var/lib/clickhouse/metadata/rdb.sql 2>/dev/null; done`)
				if strings.Contains(out, "ENGINE") {
					mu.Lock()
					rdbSQL = out
					mu.Unlock()
					return
				}
			}
		}()
		eventually(t, restoreTestWait, "the restore test "+id+" to end (journalctl -u olympos-runner in "+machine+", and the server's log)", func() (bool, string) {
			fw.check(t)
			ing.check(t)
			admin.must("GET", "/restore-test-runs/"+id, nil, &tr, 200)
			return tr.Status != "queued" && tr.Status != "starting" && tr.Status != "running", fmt.Sprintf("%s %s", tr.Status, tr.Progress)
		})
		close(stop)
		<-watched
		if tr.Status != "succeeded" {
			t.Fatalf("restore test %s: %s (%s)\n%s", id, tr.Status, tr.Error, tr.Result)
		}
		mu.Lock()
		sql := rdbSQL
		mu.Unlock()
		if !strings.Contains(sql, "ENGINE = Replicated('"+rdbPath+"', '{shard}', '{replica}')") {
			t.Errorf("rdb on the test server: %q", sql)
		}
		var res struct {
			Items []struct {
				Name         string `json:"name"`
				Status       string `json:"status"`
				TableResults []struct {
					Name   string `json:"name"`
					Status string `json:"status"`
				} `json:"table_results"`
			} `json:"items"`
		}
		if err := json.Unmarshal(tr.Result, &res); err != nil {
			t.Fatalf("result of %s: %v\n%s", id, err, tr.Result)
		}
		left := map[string]bool{}
		for _, it := range res.Items {
			for _, r := range it.TableResults {
				if r.Status == string(backup.TableLeftOut) {
					left[it.Name+"."+r.Name] = true
				}
			}
		}
		if !left["rdb.feed"] || !left["rdbx.items_feed"] || len(left) != 2 {
			t.Errorf("left out by the test: %v\n%s", left, tr.Result)
		}
		if got := tableRows(t, tr.Result, "rdb", "events"); fmt.Sprint(got) != strings.Fields(want["events"])[0] {
			t.Errorf("rdb.events on the test server: %d rows, the source %s", got, want["events"])
		}
		eventually(t, 2*time.Minute, "the cleanup of restore test "+id, func() (bool, string) {
			admin.must("GET", "/restore-test-runs/"+id, nil, &tr, 200)
			return tr.CleanupState == "done", tr.CleanupState
		})
		t.Logf("restore test %s passed on %s; rdb on its server: %s", id, tr.RunnerName, strings.TrimSpace(sql))
	})
}

// runnerIngest gives the lab's runner the ingest endpoint of runner.yaml
// (docs/install-runner.md, ingest.host and ingest.port): the lab server's
// ingest.url is its in-cluster name, which the machine resolves to the
// Mac (host.orb.internal), where startServiceForward listens.
func runnerIngest(t *testing.T, machine string) {
	t.Helper()
	script := `set -eu
ip=$(getent ahostsv4 host.orb.internal | awk 'NR == 1 {print $1}')
[ -n "$ip" ]
sed -i '/olympos-ingest.olympos.svc/d' /etc/hosts
echo "$ip olympos-ingest.olympos.svc" >> /etc/hosts
if ! grep -q '^ingest:' /etc/olympos-runner/runner.yaml; then
  printf 'ingest:\n  host: olympos-ingest.olympos.svc\n  port: ` + ingestLocalPort + `\n' >> /etc/olympos-runner/runner.yaml
  systemctl restart olympos-runner
fi`
	if out, err := runStdin(t, script, "orb", "-m", machine, "-u", "root", "timeout", "60", "sh", "-s"); err != nil {
		t.Fatalf("the ingest endpoint in %s's runner.yaml: %v\n%s", machine, err, out)
	}
}
