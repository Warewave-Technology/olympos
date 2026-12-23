//go:build dev

package restore_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/backup/engines/clickhouse"
	"github.com/Warewave-Technology/olympos/internal/backup/engines/postgres"
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/ingest"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/restore"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/runner"
	"github.com/Warewave-Technology/olympos/internal/runner/docker"
	"github.com/Warewave-Technology/olympos/internal/runner/templates"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/targetid"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// TestRestoreTestsEndToEnd runs restore tests the whole way on this
// machine (docs/design/restore-tests.md): the server in process (API,
// gateway, the restore runners service, the backup worker, the restore
// test worker and its scheduler, the ingest endpoint), a real runner
// process enrolled with the install command and the shipped runner.yaml,
// backups taken by the backup worker from PostgreSQL 16 and ClickHouse
// 24.8 and 25.8 sources into MinIO, and the runner's throwaway servers on
// the local Docker daemon.
//
// The cases: PostgreSQL as the default test user (databases [] with the
// dump's postgres database, which tests its ownership), the same with a
// foreign table (failed: the test user may not create postgres_fdw, so
// nothing in that database is tested), as the superuser (roles, owners,
// the foreign table not read), and with names the table of contents makes
// ambiguous (partly tested, its other table read);
// ClickHouse 25.8 logical from the scheduler; ClickHouse native on 25.8 and
// 24.8 in two phases (a ReplacingMergeTree with unmerged duplicates keeps
// them, merges are really stopped, a ReplicatedMergeTree, what is left
// out), and a KILL in each phase; a damaged copy fails at verify; a missing
// extension fails, as nothing could be tested; a queued test's "did not start" reason on a
// replica the runner is not connected to; a queued test of a disabled job;
// a runner killed mid-restore fails the test as interrupted, and once it
// restarts its cleanup is done with restore_test.cleaned_up. At the end
// nothing of the test runs is left on the runner.
//
// Linux only, with a Docker daemon that remaps users and enforces volume
// quotas (docs/install-runner.md), the dev Postgres (OLYMPOS_TEST_PG_DSN),
// and a host name that resolves (the ingest endpoint's). Without Docker it
// skips unless OLYMPOS_REQUIRE_DOCKER=1; OLYMPOS_SKIP_DOCKER=1 skips it
// always.
//
//	OLYMPOS_REQUIRE_DOCKER=1 OLYMPOS_REQUIRE_DB=1 go test -tags dev ./internal/restore/ -run TestRestoreTestsEndToEnd -count=1 -v -timeout 60m
func TestRestoreTestsEndToEnd(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()

	// ---------------------------------------------------------- sources
	pg := l.startPostgres()
	pg.psql("postgres", `CREATE ROLE app_owner; CREATE ROLE app_reader LOGIN PASSWORD 'reader-pw';
CREATE DATABASE shop OWNER app_owner; CREATE DATABASE remote; CREATE DATABASE gis; CREATE DATABASE big; CREATE DATABASE twins;
CREATE TABLE public.settings (k text PRIMARY KEY, v text);
INSERT INTO public.settings VALUES ('a', '1'), ('b', '2'), ('c', '3');`)
	pg.psql("shop", `SET ROLE app_owner;
CREATE TABLE orders (id int PRIMARY KEY, total numeric NOT NULL);
INSERT INTO orders SELECT g, g * 1.5 FROM generate_series(1, 1000) g;
CREATE TABLE customers (id int, name text);
INSERT INTO customers SELECT g, 'c' || g FROM generate_series(1, 50) g;
CREATE MATERIALIZED VIEW order_count AS SELECT count(*) AS n FROM orders;
RESET ROLE;
GRANT SELECT ON orders TO app_reader;`)
	pg.psql("remote", `CREATE EXTENSION postgres_fdw;
CREATE SERVER elsewhere FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host 'elsewhere.invalid', dbname 'x');
CREATE FOREIGN TABLE remote_orders (id int) SERVER elsewhere;
CREATE TABLE local_notes (id int); INSERT INTO local_notes SELECT generate_series(1, 7);`)
	// A stand-in for PostGIS: an extension the official image does not have.
	pg.fakeExtension("postgis", "3.4.0")
	pg.psql("gis", `CREATE EXTENSION postgis; CREATE TABLE places (id int, name text); INSERT INTO places SELECT g, 'p' || g FROM generate_series(1, 5) g;`)
	pg.psql("big", `CREATE TABLE events AS SELECT g AS id, md5(g::text) AS h FROM generate_series(1, 3000000) g;`)
	// pg_restore --list prints both tables as "TABLE a b c postgres".
	pg.psql("twins", `CREATE SCHEMA "a b"; CREATE TABLE "a b".c (x int); CREATE SCHEMA a; CREATE TABLE a."b c" (x int);
CREATE TABLE public.kept (id int); INSERT INTO public.kept SELECT generate_series(1, 4);`)

	ch25 := l.startClickHouse("25.8")
	ch25.query(chLogicalSchema)
	ch25.query(chNativeSchema)
	ch24 := l.startClickHouse("24.8")
	ch24.query(chNativeSchema)

	// ------------------------------------------------------------- jobs
	jobPG := l.job("pg-shop", "postgresql", 5432, pg.addr, "postgres", pg.password, `{"databases":["postgres","shop"]}`)
	jobFDW := l.job("pg-remote", "postgresql", 5432, pg.addr, "postgres", pg.password, `{"databases":["shop","remote"]}`)
	jobGIS := l.job("pg-gis", "postgresql", 5432, pg.addr, "postgres", pg.password, `{"databases":["gis"]}`)
	jobBig := l.job("pg-big", "postgresql", 5432, pg.addr, "postgres", pg.password, `{"databases":["big"]}`)
	jobTwins := l.job("pg-twins", "postgresql", 5432, pg.addr, "postgres", pg.password, `{"databases":["twins"]}`)
	jobLogical := l.job("ch-logical", "clickhouse", 9000, ch25.addr, chUser, ch25.password, `{"method":"logical","databases":["logi"]}`)
	jobNative := map[string]uuid.UUID{
		"25.8": l.job("ch-native-25", "clickhouse", 9000, ch25.addr, chUser, ch25.password, `{"method":"native","databases":["nat","natr"]}`),
		"24.8": l.job("ch-native-24", "clickhouse", 9000, ch24.addr, chUser, ch24.password, `{"method":"native","databases":["nat","natr"]}`),
	}

	l.backup(jobPG)
	l.backup(jobFDW)
	l.backup(jobGIS)
	l.backup(jobBig)
	l.backup(jobTwins)
	l.backup(jobLogical)
	for _, v := range []string{"25.8", "24.8"} {
		l.backup(jobNative[v])
	}

	t.Run("postgres_default_user", func(t *testing.T) {
		l.enable(t, jobPG, map[string]any{"databases": []string{}})
		var seen guarded[[2]string]
		l.obs.set(&obsHooks{afterRestore: func(ctx context.Context, rc backup.RestoreContext, res *backup.RestoreResult, err error) {
			seen.set([2]string{l.serverSQL(t, rc, "shop", "SELECT tableowner FROM pg_tables WHERE tablename = 'orders'"),
				l.serverSQL(t, rc, "postgres", "SELECT count(*) FROM pg_roles WHERE rolname IN ('app_owner', 'app_reader')")})
		}})
		run := l.waitDone(t, l.runNow(t, jobPG), 15*time.Minute)
		res := l.wantStatus(t, run, "succeeded", false)
		owner, roles := seen.get()[0], seen.get()[1]
		// databases [] is every database of the backup, the dump's postgres
		// database included: the test user owns the server's own.
		wantTable(t, res, "postgres", "public.settings", backup.TableRead, 3)
		wantTable(t, res, "shop", "public.orders", backup.TableRead, 1000)
		wantTable(t, res, "shop", "public.customers", backup.TableRead, 50)
		if owner != "olympos_test" || roles != "0" {
			t.Errorf("as the test user: orders owned by %q, %s of the dump's roles restored", owner, roles)
		}
		t.Logf("table owner %s, roles restored %s, image %s, server %s", owner, roles, run.Image, run.ServerVersion)
		l.wantRemoved(t, run)
	})

	t.Run("postgres_foreign_table_default_user", func(t *testing.T) {
		// Rulings P15 and P22: the test user may not create postgres_fdw, so
		// the restore of remote stops before any of its tables exists.
		// Nothing in it was tested: the test fails, and says to test as the
		// superuser.
		l.enable(t, jobFDW, map[string]any{"databases": []string{}})
		l.obs.set(nil)
		run := l.waitDone(t, l.runNow(t, jobFDW), 15*time.Minute)
		res := l.wantStatus(t, run, "failed", false)
		if !strings.Contains(run.Error, "nothing in remote could be tested") || !strings.Contains(run.Error, "postgres_fdw") ||
			!strings.Contains(run.Error, "as_superuser") {
			t.Errorf("error %q, want nothing in remote tested, postgres_fdw and the superuser hint", run.Error)
		}
		if n := tablesRead(res, "remote"); n != 0 {
			t.Errorf("remote: %d tables read", n)
		}
		t.Logf("not tested: %s; tables read: shop %d, remote %d", run.Error, tablesRead(res, "shop"), tablesRead(res, "remote"))
		l.wantRemoved(t, run)
	})

	t.Run("postgres_as_superuser", func(t *testing.T) {
		l.enable(t, jobFDW, map[string]any{"databases": []string{}, "as_superuser": true})
		var seen guarded[[2]string]
		l.obs.set(&obsHooks{afterRestore: func(ctx context.Context, rc backup.RestoreContext, res *backup.RestoreResult, err error) {
			seen.set([2]string{l.serverSQL(t, rc, "shop", "SELECT tableowner FROM pg_tables WHERE tablename = 'orders'"),
				l.serverSQL(t, rc, "postgres", "SELECT string_agg(rolname, ',' ORDER BY rolname) FROM pg_roles WHERE rolname IN ('app_owner', 'app_reader')")})
		}})
		run := l.waitDone(t, l.runNow(t, jobFDW), 15*time.Minute)
		res := l.wantStatus(t, run, "succeeded", false)
		owner, roles := seen.get()[0], seen.get()[1]
		wantTable(t, res, "shop", "public.orders", backup.TableRead, 1000)
		wantTable(t, res, "remote", "public.local_notes", backup.TableRead, 7)
		ft := findTable(res, "remote", "public.remote_orders")
		if ft == nil || ft.Status != backup.TableNotRead || ft.Kind != backup.TableKindForeign {
			t.Errorf("the foreign table: %+v, want not_read", ft)
		}
		if roles != "app_owner,app_reader" || owner != "app_owner" {
			t.Errorf("as the superuser: roles %q, orders owned by %q", roles, owner)
		}
		t.Logf("roles %s, owner %s, foreign table %+v", roles, owner, ft)
		l.wantRemoved(t, run)
	})

	t.Run("postgres_partly_tested", func(t *testing.T) {
		// Minor 6 and ruling P22: two tables whose names the table of
		// contents makes the same are not read, so the test is partly
		// tested; the database's other table was read, so it passes.
		l.enable(t, jobTwins, map[string]any{"databases": []string{}})
		l.obs.set(nil)
		run := l.waitDone(t, l.runNow(t, jobTwins), 15*time.Minute)
		res := l.wantStatus(t, run, "succeeded", true)
		if !strings.Contains(run.Error, "ambiguous") {
			t.Errorf("partly tested for %q, want the ambiguous names", run.Error)
		}
		wantTable(t, res, "twins", "public.kept", backup.TableRead, 4)
		if n := tablesRead(res, "twins"); n != 1 {
			t.Errorf("twins: %d tables read, want 1", n)
		}
		t.Logf("partly tested: %s; twins read %d", run.Error, tablesRead(res, "twins"))
		l.wantRemoved(t, run)
	})

	t.Run("clickhouse_logical_25.8_scheduled", func(t *testing.T) {
		l.enable(t, jobLogical, map[string]any{"cron": "0 4 * * 0", "timezone": "UTC", "databases": []string{}})
		l.obs.set(nil)
		// The scheduler first records where it starts, then queues the
		// next Sunday 04:00 when its clock gets there.
		now := time.Now().UTC()
		l.clock.set(now)
		if err := l.sched.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		sunday := now.AddDate(0, 0, (7-int(now.Weekday()))%7)
		at := time.Date(sunday.Year(), sunday.Month(), sunday.Day(), 4, 0, 0, 0, time.UTC)
		if !at.After(now) {
			at = at.AddDate(0, 0, 7)
		}
		l.clock.set(at.Add(30 * time.Second))
		if err := l.sched.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		var id uuid.UUID
		l.scan(&id, `SELECT id FROM restore_test_runs WHERE job_id = $1 AND trigger = 'schedule' AND scheduled_for = $2`, jobLogical, at)
		run := l.waitDone(t, id, 15*time.Minute)
		res := l.wantStatus(t, run, "succeeded", false)
		for name, rows := range map[string]int64{"events": 5000, "r": 600} {
			tr := findTable(res, "logi", name)
			if tr == nil || tr.Status != backup.TableMatch || tr.RowsBackup == nil || tr.RowsRestored == nil || *tr.RowsBackup != rows || *tr.RowsRestored != rows {
				t.Errorf("logi.%s: %s, want match of %d rows", name, describe(tr), rows)
			}
		}
		if run.Trigger != "schedule" || run.ScheduledFor == nil || !run.ScheduledFor.Equal(at) {
			t.Errorf("trigger %s, scheduled for %v", run.Trigger, run.ScheduledFor)
		}
		l.wantRemoved(t, run)
	})

	for _, v := range []string{"25.8", "24.8"} {
		job := jobNative[v]
		t.Run("clickhouse_native_"+v, func(t *testing.T) {
			l.enable(t, job, map[string]any{"databases": []string{}})
			var got guarded[nativeSeen]
			l.obs.set(&obsHooks{native: func(ctx context.Context, rc backup.RestoreContext, run backup.NativeRestoreRun, inner nativeFunc) (*backup.RestoreResult, error) {
				var seen nativeSeen
				defer func() { got.set(seen) }()
				before := run.BeforeData
				run.BeforeData = func(ctx context.Context) error {
					seen.structureTables = l.serverSQL(t, rc, "", "SELECT count() FROM system.tables WHERE database = 'nat' AND name = 'r'")
					seen.structureRows = l.serverSQL(t, rc, "", "SELECT count() FROM nat.r")
					return before(ctx)
				}
				l.ingest.mark()
				res, err := inner(ctx, run)
				seen.requests = l.ingest.since()
				seen.observe(t, l, rc)
				return res, err
			}})
			run := l.waitDone(t, l.runNow(t, job), 15*time.Minute)
			res := l.wantStatus(t, run, "succeeded", false)
			seen := got.get()
			for name, rows := range map[string]int64{"r": 2000, "rep": 500, "m": 10000, "many": 2000} {
				tr := findTable(res, "nat", name)
				if tr == nil || tr.Status != backup.TableMatch || tr.RowsBackup == nil || tr.RowsRestored == nil || *tr.RowsBackup != rows ||
					*tr.RowsRestored != rows {
					t.Errorf("nat.%s: %s, want match of %d rows", name, describe(tr), rows)
				}
			}
			if tr := findTable(res, "nat", "ext"); tr == nil || tr.Status != backup.TableLeftOut || tr.Reason == "" {
				t.Errorf("nat.ext: %s, want left_out with a reason", describe(tr))
			} else {
				t.Logf("left out: nat.ext: %s", tr.Reason)
			}
			if tr := findTable(res, "nat", "v"); tr == nil || tr.Status != backup.TableCreated {
				t.Errorf("nat.v: %s, want created", describe(tr))
			}
			// The two phases: the structure without its data, then merges
			// stopped, and they stay stopped on the tables RESTORE created.
			if seen.structureTables != "1" || seen.structureRows != "0" {
				t.Errorf("after the structure phase: nat.r exists %s, holds %s rows", seen.structureTables, seen.structureRows)
			}
			if seen.rows != "2000" || seen.partsAfterWait < 2 || seen.merges != "0" || seen.rowsAfterWait != "2000" {
				t.Errorf("merges not stopped: nat.r %s rows, %d active parts after 10 s (%s rows), %s merges", seen.rows, seen.partsAfterWait,
					seen.rowsAfterWait, seen.merges)
			}
			if seen.mergedRows != "1000" {
				t.Errorf("nat.r after merges were started again and OPTIMIZE FINAL: %s rows, want the 1000 unique", seen.mergedRows)
			}
			if !strings.HasPrefix(seen.repEngine, "ReplicatedMergeTree") || seen.repRows != "500" {
				t.Errorf("nat.rep on the test server: %s, %s rows", seen.repEngine, seen.repRows)
			}
			if seen.extTables != "0" {
				t.Errorf("nat.ext, left out, is on the test server (%s)", seen.extTables)
			}
			// The Replicated database is rebuilt as the backup has it, on the
			// test server's own Keeper.
			if !strings.HasPrefix(seen.natrEngine, "Replicated(") || !strings.Contains(seen.natrEngine, "/clickhouse/databases/natr") || seen.natrRows != "700" {
				t.Errorf("natr on the test server: %s, %s rows", seen.natrEngine, seen.natrRows)
			}
			if tr := findTable(res, "natr", "events"); tr == nil || tr.Status != backup.TableMatch {
				t.Errorf("natr.events: %s, want a match", describe(tr))
			}
			for _, ph := range []string{run.ID.String() + "-structure", run.ID.String()} {
				if seen.backups[ph] != "RESTORED" {
					t.Errorf("system.backups %s: %q", ph, seen.backups[ph])
				}
			}
			t.Logf("ClickHouse %s: nat.r %s rows in %d parts, merges %s, after OPTIMIZE %s; nat.rep %s; ingest served %s", run.ServerVersion,
				seen.rows, seen.partsAfterWait, seen.merges, seen.mergedRows, seen.repEngine, seen.requests)
			l.wantRemoved(t, run)
		})
		for _, phase := range []string{"structure", "data"} {
			t.Run("clickhouse_native_"+v+"_kill_in_"+phase, func(t *testing.T) {
				var got guarded[killSeen]
				l.obs.set(&obsHooks{native: func(ctx context.Context, rc backup.RestoreContext, run backup.NativeRestoreRun, inner nativeFunc) (*backup.RestoreResult, error) {
					var k killSeen
					defer func() { got.set(k) }()
					return k.kill(t, l, ctx, rc, run, inner, phase)
				}})
				run := l.waitDone(t, l.runNow(t, job), 15*time.Minute)
				l.wantStatus(t, run, "failed", false)
				k := got.get()
				if !strings.Contains(run.Error, "KILL QUERY made it") {
					t.Errorf("error %q, want the RESTORE KILLed", run.Error)
				}
				structure, data := run.ID.String()+"-structure", run.ID.String()
				switch phase {
				case "structure":
					if k.beforeData || !strings.Contains(k.backups[structure], "CANCELLED") || k.backups[data] != "" {
						t.Errorf("KILL in the structure phase: the step between ran %v, system.backups %v", k.beforeData, k.backups)
					}
				case "data":
					if !k.beforeData || k.backups[structure] != "RESTORED" || !strings.Contains(k.backups[data], "CANCELLED") {
						t.Errorf("KILL in the data phase: the step between ran %v, system.backups %v", k.beforeData, k.backups)
					}
				}
				if k.processes != "0" {
					t.Errorf("%s RESTOREs still in system.processes after the KILL", k.processes)
				}
				t.Logf("KILL in the %s phase: %s; system.backups %v; ingest served %s", phase, run.Error, k.backups, k.requests)
				l.wantRemoved(t, run)
			})
		}
	}

	t.Run("damaged_copy", func(t *testing.T) {
		l.obs.set(nil)
		l.enable(t, jobPG, map[string]any{"databases": []string{}})
		restoresBefore := l.restores.Load()
		copyRun := l.backup(jobPG)
		key := l.str(`SELECT blob_path FROM backup_run_copies WHERE run_id = $1`, copyRun)
		l.flipByte(t, key)
		run := l.waitDone(t, l.runNow(t, jobPG), 15*time.Minute)
		l.wantStatus(t, run, "failed", false)
		if !strings.Contains(run.Error, "the backup copy is corrupted") {
			t.Errorf("error %q, want the copy corrupted", run.Error)
		}
		// The SHA-256 is checked in the verify phase, before any restore.
		if n := l.restores.Load(); n != restoresBefore {
			t.Errorf("%d restores ran on the damaged copy", n-restoresBefore)
		}
		t.Logf("damaged copy: %s", run.Error)
		l.wantRemoved(t, run)
	})

	t.Run("missing_extension", func(t *testing.T) {
		// Ruling P22: the restore of gis stops at CREATE EXTENSION, before
		// any of its tables: nothing in it was tested, so the test fails and
		// says to approve an image that has the extension.
		l.obs.set(nil)
		l.enable(t, jobGIS, map[string]any{"databases": []string{}})
		run := l.waitDone(t, l.runNow(t, jobGIS), 15*time.Minute)
		res := l.wantStatus(t, run, "failed", false)
		if !strings.Contains(run.Error, "nothing in gis could be tested") || !strings.Contains(run.Error, "postgis") ||
			!strings.Contains(run.Error, "approve an image") {
			t.Errorf("error %q, want nothing in gis tested, the missing postgis and the image hint", run.Error)
		}
		if n := tablesRead(res, "gis"); n != 0 {
			t.Errorf("gis: %d tables read", n)
		}
		t.Logf("not tested: %s; notes %v; tables %+v", run.Error, res.Notes, res.Items)
		l.wantRemoved(t, run)
	})

	t.Run("did_not_start_on_another_replica", func(t *testing.T) {
		// The runner has no room for the test (an admin cap of one byte):
		// this replica keeps it queued with its reason. Another replica, to
		// which no runner is connected, expires it with the reason it works
		// out itself.
		l.obs.set(nil)
		l.exec(`UPDATE restore_runners SET cap_disk_bytes = 1 WHERE id = $1`, l.runnerID)
		defer l.exec(`UPDATE restore_runners SET cap_disk_bytes = NULL WHERE id = $1`, l.runnerID)
		id := l.runNow(t, jobLogical)
		time.Sleep(2 * time.Second)
		if st := l.str(`SELECT status FROM restore_test_runs WHERE id = $1`, id); st != "queued" {
			t.Fatalf("status %s, want queued", st)
		}
		other := &restore.TestWorker{DB: l.e.DB, Log: l.log, Runners: noRunners{}, StartWindow: time.Second, Slots: restore.NewSlots(2)}
		if err := other.ExpireNotStarted(ctx); err != nil {
			t.Fatal(err)
		}
		run := l.waitDone(t, id, time.Minute)
		if run.Status != "failed" || !strings.HasPrefix(run.Error, "did not start: ") {
			t.Fatalf("expired: %s %q", run.Status, run.Error)
		}
		t.Logf("expired by a replica the runner is not connected to: %q", run.Error)
		if !strings.Contains(run.Error, "1 connected to other Olympos servers did not start it") {
			t.Errorf("the reason %q does not say that the runner is connected to another replica", run.Error)
		}
	})

	t.Run("queued_test_of_a_disabled_job", func(t *testing.T) {
		// Final fix wave: a queued test whose job is disabled (or paused, or
		// whose cluster was revoked) is cancelled, never started.
		l.obs.set(nil)
		l.exec(`UPDATE restore_runners SET cap_disk_bytes = 1 WHERE id = $1`, l.runnerID)
		defer l.exec(`UPDATE restore_runners SET cap_disk_bytes = NULL WHERE id = $1`, l.runnerID)
		id := l.runNow(t, jobLogical)
		time.Sleep(time.Second)
		l.exec(`UPDATE backup_jobs SET enabled = false WHERE id = $1`, jobLogical)
		defer l.exec(`UPDATE backup_jobs SET enabled = true WHERE id = $1`, jobLogical)
		l.exec(`UPDATE restore_runners SET cap_disk_bytes = NULL WHERE id = $1`, l.runnerID)
		run := l.waitDone(t, id, 15*time.Minute)
		if run.Status != "cancelled" || run.StartedAt != nil {
			t.Errorf("a queued test of a disabled job: %s (started %v) %q, want cancelled before it starts", run.Status, run.StartedAt, run.Error)
		}
		t.Logf("a queued test of a disabled job: %s %q", run.Status, run.Error)
		if run.StartedAt != nil {
			l.wantRemoved(t, run)
		}
	})

	t.Run("runner_killed_mid_restore", func(t *testing.T) {
		id := l.runAndKillInRestore(t, jobBig)
		run := l.waitDone(t, id, 5*time.Minute)
		l.wantStatus(t, run, "failed", false)
		if run.Error != "interrupted: the runner went away" || run.CleanupState != "pending" {
			t.Fatalf("after the kill: %q, cleanup %s", run.Error, run.CleanupState)
		}
		if n := l.outbox(notify.RestoreTestCleanupFailed, id); n != 1 {
			t.Errorf("restore_test.cleanup_failed: %d", n)
		}
		if out := dockerOut(t, "ps", "-aq", "--filter", "label=olympos.run="+id.String()); out == "" {
			t.Errorf("the killed runner's server is gone before the runner restarted")
		}
		l.startRunner()
		waitRunnerView(t, l.admin, l.runnerID, 5*time.Minute, func(r restorerunner.Runner) bool { return r.Status == "online" })
		deadline := time.Now().Add(5 * time.Minute)
		for l.str(`SELECT cleanup_state FROM restore_test_runs WHERE id = $1`, id) != "done" {
			if time.Now().After(deadline) {
				t.Fatalf("the cleanup is not done 5 min after the runner restarted")
			}
			time.Sleep(500 * time.Millisecond)
		}
		if n := l.outbox(notify.RestoreTestCleanedUp, id); n != 1 {
			t.Errorf("restore_test.cleaned_up: %d", n)
		}
		run = l.waitDone(t, id, time.Minute)
		t.Logf("killed mid-restore: %q; after the restart cleanup %s %s", run.Error, run.CleanupState, run.Cleanup)
		l.wantRemoved(t, run)
	})

	t.Run("over_quota_postgres", func(t *testing.T) {
		// About 1.5 GB of rows whose dump compresses to a few MB. With the
		// runner's disk capped at 1 GiB the test server gets 1 GiB and runs
		// out of disk in the restore: the error says so first. Without the
		// cap it gets the disk the runner has free, not the estimate, and
		// the same backup passes.
		l.obs.set(nil)
		pg.psql("postgres", `CREATE DATABASE huge;`)
		pg.psql("huge", `CREATE TABLE filler AS SELECT g AS id, repeat('x', 1000) AS t FROM generate_series(1, 1500000) g;`)
		defer pg.psql("postgres", `DROP DATABASE huge;`)
		jobHuge := l.job("pg-huge", "postgresql", 5432, pg.addr, "postgres", pg.password, `{"databases":["huge"]}`)
		l.backup(jobHuge)
		l.enable(t, jobHuge, map[string]any{"databases": []string{}})
		l.str(`UPDATE restore_runners SET cap_disk_bytes = 1073741824 WHERE id = $1 RETURNING name`, l.runnerID)
		defer l.str(`UPDATE restore_runners SET cap_disk_bytes = NULL WHERE id = $1 RETURNING name`, l.runnerID)
		run := l.waitDone(t, l.runNow(t, jobHuge), 15*time.Minute)
		res := l.wantStatus(t, run, "failed", false)
		if !strings.HasPrefix(run.Error, "The test server ran out of disk: it had 1.0 GiB") {
			t.Errorf("error %q, want it to start with the disk-full sentence and 1.0 GiB; notes %q", run.Error, res.Notes)
		}
		l.wantRemoved(t, run)
		if run = l.waitDone(t, run.ID, time.Minute); run.CleanupState != "done" {
			t.Errorf("cleanup %s, want done", run.CleanupState)
		}
		t.Logf("over the quota: %q", run.Error)

		l.str(`UPDATE restore_runners SET cap_disk_bytes = NULL WHERE id = $1 RETURNING name`, l.runnerID)
		run = l.waitDone(t, l.runNow(t, jobHuge), 15*time.Minute)
		l.wantStatus(t, run, "succeeded", false)
		if l.str(`SELECT (disk_bytes > 2 * 1073741824::bigint)::text FROM restore_test_runs WHERE id = $1`, run.ID) != "true" {
			t.Error("without the cap the test server did not get the runner's free disk")
		}
		l.wantRemoved(t, run)
	})

	t.Run("clickhouse_dictionary_reaches_out", func(t *testing.T) {
		// A dictionary whose source is a URL, on a test server with no
		// network: the restore does not depend on reaching out. The native
		// allowlist leaves the dictionary out; the table is restored and
		// its rows match.
		l.obs.set(nil)
		ch25.query(chDictionarySchema)
		jobDict := l.job("ch-dict-25", "clickhouse", 9000, ch25.addr, chUser, ch25.password, `{"method":"native","databases":["dict"]}`)
		l.backup(jobDict)
		l.enable(t, jobDict, map[string]any{"databases": []string{}})
		run := l.waitDone(t, l.runNow(t, jobDict), 15*time.Minute)
		var res backup.RestoreResult
		if len(run.Result) > 0 {
			if err := json.Unmarshal(run.Result, &res); err != nil {
				t.Fatalf("result %s: %v", run.Result, err)
			}
		}
		if run.Status == "failed" {
			t.Fatalf("run %s failed: %q\nresult %s", run.ID, run.Error, run.Result)
		}
		if tr := findTable(&res, "dict", "t"); tr == nil || tr.Status != backup.TableMatch || tr.RowsRestored == nil || *tr.RowsRestored != 1000 {
			t.Errorf("dict.t: %s, want match of 1000 rows", describe(tr))
		}
		d := findTable(&res, "dict", "d")
		if d == nil || (d.Status != backup.TableLeftOut && d.Status != backup.TableNotRead) {
			t.Errorf("dict.d: %s, want left out or not read", describe(d))
		}
		said := []string{run.Error}
		said = append(said, res.Notes...)
		for _, it := range res.Items {
			said = append(said, it.Error)
			said = append(said, it.Skipped...)
			for _, tr := range it.TableResults {
				said = append(said, tr.Reason)
			}
		}
		for _, m := range said {
			if reachedOut.MatchString(m) {
				t.Errorf("%q mentions a DNS lookup or a connection", m)
			}
		}
		t.Logf("a dictionary that reaches out: %s %q; dict.d %s", run.Status, run.Error, describe(d))
		l.wantRemoved(t, run)
	})

	t.Run("revoked_runner_with_pending_cleanup", func(t *testing.T) {
		// A runner killed mid-restore, then revoked: Olympos can no longer
		// remove the test's data, so its cleanup is abandoned and audited.
		// The wipe of docs/install-runner.md section 9 then removes what
		// the runner left, and a new runner is enrolled for what follows.
		id := l.runAndKillInRestore(t, jobBig)
		run := l.waitDone(t, id, 5*time.Minute)
		l.wantStatus(t, run, "failed", false)
		if run.Error != "interrupted: the runner went away" || run.CleanupState != "pending" {
			t.Fatalf("after the kill: %q, cleanup %s", run.Error, run.CleanupState)
		}
		// Revoke lists the pending cleanup before it confirms.
		old := l.runnerID
		waitRunnerView(t, l.admin, old, time.Minute, func(r restorerunner.Runner) bool {
			return slices.ContainsFunc(r.PendingCleanups, func(c restorerunner.PendingCleanup) bool { return c.RunID == id.String() })
		})
		if code := l.admin.Do("POST", "/api/v1/restore-runners/"+old.String()+"/revoke", nil, nil); code != 204 {
			t.Fatalf("revoke: %d", code)
		}
		var listed bool
		l.scan(&listed, `SELECT COALESCE(bool_or(details->'abandoned_cleanups' @> jsonb_build_array($2::text)), false) FROM activity_log
			WHERE action = 'restore_runner.revoked' AND object_id = $1`, old.String(), id.String())
		if !listed {
			t.Errorf("restore_runner.revoked does not list run %s under abandoned_cleanups", id)
		}
		if run = l.waitDone(t, id, time.Minute); run.CleanupState != "abandoned" {
			t.Errorf("cleanup %s, want abandoned", run.CleanupState)
		}
		var audited int
		l.scan(&audited, `SELECT count(*) FROM activity_log WHERE action = $1 AND object_type = 'restore_test_run' AND object_id = $2`,
			notify.RestoreTestCleanupAbandoned, id.String())
		if audited != 1 {
			t.Errorf("activity %s: %d rows, want 1", notify.RestoreTestCleanupAbandoned, audited)
		}
		if n := l.outbox(notify.RestoreTestCleanupAbandoned, id); n != 1 {
			t.Errorf("restore_test.cleanup_abandoned events: %d", n)
		}
		if out := dockerOut(t, "ps", "-aq", "--filter", "label=olympos.run="+id.String()); out == "" {
			t.Fatalf("the revoked runner's server is gone before the wipe")
		}

		// The wipe, as docs/install-runner.md section 9 says it: its
		// commands, read from the guide. The runner's process is stopped
		// already (step 1); the data dir is this test's, and this test's
		// user owns it and may use Docker, so it runs them without sudo.
		// (The documented form, with sudo, as an admin who does not own
		// the directory, was checked by hand: see wipeCommands.) The host's
		// crash directories are this test's too: one holds a core dump
		// and a crash report, the other does not exist, which the wipe
		// must not fail on.
		coredump, crash := filepath.Join(l.dir, "coredump"), filepath.Join(l.dir, "crash")
		if err := os.MkdirAll(filepath.Join(coredump, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"core.postgres.999.zst", "sub/report.crash"} {
			if err := os.WriteFile(filepath.Join(coredump, f), []byte("memory"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range wipeCommands(t, map[string]string{"/var/lib/olympos-runner/runs": filepath.Join(l.dir, "runs"),
			"/var/lib/systemd/coredump": coredump, "/var/crash": crash}) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			out, err := exec.CommandContext(ctx, "sh", "-c", c).CombinedOutput()
			cancel()
			if err != nil {
				t.Fatalf("%s: %v\n%s", c, err, out)
			}
		}
		if out := dockerOut(t, "ps", "-aq", "--filter", "label=olympos.run"); out != "" {
			t.Errorf("containers of runs left after the wipe: %s", out)
		}
		if out := dockerOut(t, "volume", "ls", "-q", "--filter", "label=olympos.run"); out != "" {
			t.Errorf("volumes of runs left after the wipe: %s", out)
		}
		if _, err := os.Stat(filepath.Join(l.dir, "runs", id.String())); err == nil {
			t.Errorf("run directory of %s left after the wipe", id)
		}
		if left, err := os.ReadDir(coredump); err != nil || len(left) != 0 {
			t.Errorf("core dumps left after the wipe (%v): %v", err, left)
		}
		if _, err := os.Stat(crash); err == nil {
			t.Error("the wipe made a crash directory")
		}

		// A new runner, for what follows: the revoked one is deleted, so
		// its name can be used again.
		if code := l.admin.Do("DELETE", "/api/v1/restore-runners/"+old.String(), nil, nil); code != 204 {
			t.Fatalf("delete the revoked runner: %d", code)
		}
		l.enroll(l.gatewayAddr, l.ingestPort)
		l.startRunner()
		waitRunnerView(t, l.admin, l.runnerID, 10*time.Minute, func(r restorerunner.Runner) bool { return r.Status == "online" && r.QuotaOK })
		t.Logf("revoked with a pending cleanup: run %s abandoned and audited; wiped; runner %s enrolled in its place", id, l.runnerID)
	})

	t.Run("nothing_left", func(t *testing.T) {
		l.obs.set(nil)
		if out := dockerOut(t, "ps", "-aq", "--filter", "label=olympos.runner="+l.runnerID.String()); out != "" {
			t.Errorf("containers of the runner left: %s", out)
		}
		if out := dockerOut(t, "volume", "ls", "-q", "--filter", "name=olympos-test-"); out != "" {
			t.Errorf("volumes of test runs left: %s", out)
		}
		if out := dockerOut(t, "network", "ls", "-q"); out != l.networks {
			t.Errorf("networks before the test:\n%s\nnow:\n%s", l.networks, out)
		}
		entries, _ := os.ReadDir(filepath.Join(l.dir, "runs"))
		for _, d := range entries {
			if _, err := uuid.Parse(d.Name()); err == nil {
				t.Errorf("run directory left: %s", d.Name())
			}
		}
		var active int
		l.scan(&active, `SELECT count(*) FROM restore_test_runs WHERE status IN ('queued', 'starting', 'running') OR cleanup_state = 'pending'`)
		if active != 0 {
			t.Errorf("%d test runs active or with a cleanup pending", active)
		}
		if !t.Failed() {
			t.Logf("nothing left: no container, volume or run directory of the runner; networks as before; no test run active")
		}
	})
}

// ---------------------------------------------------------------- schemas

const (
	chUser = "olympos"

	chLogicalSchema = `
CREATE DATABASE logi;
CREATE TABLE logi.events (id UInt64, name String, at DateTime) ENGINE = MergeTree ORDER BY id;
INSERT INTO logi.events SELECT number, toString(number), toDateTime('2026-01-01 00:00:00') + number FROM numbers(5000);
CREATE TABLE logi.r (id UInt64, v String) ENGINE = ReplacingMergeTree ORDER BY id;
SYSTEM STOP MERGES logi.r;
INSERT INTO logi.r SELECT number, 'a' FROM numbers(300);
INSERT INTO logi.r SELECT number, 'b' FROM numbers(300);
`
)

var (
	// chNativeSchema: a ReplacingMergeTree whose two parts hold the same
	// keys (merges stopped on the source), a ReplicatedMergeTree, a
	// MergeTree, a table of many parts (a long data phase for the KILL), a
	// table the allowlist leaves out and a view.
	chNativeSchema = `
CREATE DATABASE nat;
CREATE TABLE nat.r (id UInt64, v String) ENGINE = ReplacingMergeTree ORDER BY id;
SYSTEM STOP MERGES nat.r;
INSERT INTO nat.r SELECT number, 'a' FROM numbers(1000);
INSERT INTO nat.r SELECT number, 'b' FROM numbers(1000);
CREATE TABLE nat.rep (id UInt64, v String) ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/nat_rep', '{replica}') ORDER BY id;
INSERT INTO nat.rep SELECT number, toString(number) FROM numbers(500);
CREATE TABLE nat.m (id UInt64, s String) ENGINE = MergeTree ORDER BY id;
INSERT INTO nat.m SELECT number, toString(number) FROM numbers(10000);
CREATE TABLE nat.many (id UInt64, s String) ENGINE = MergeTree ORDER BY id;
SYSTEM STOP MERGES nat.many;
` + manyInserts + `
CREATE TABLE nat.ext (x UInt8) ENGINE = URL('http://example.invalid/x', 'CSV');
CREATE VIEW nat.v AS SELECT id FROM nat.r;
CREATE DATABASE natr ENGINE = Replicated('/clickhouse/databases/natr', '{shard}', '{replica}');
CREATE TABLE natr.events (id UInt64, v String) ENGINE = ReplicatedMergeTree ORDER BY id;
INSERT INTO natr.events SELECT number, toString(number) FROM numbers(700);
`
)

// wipeCommands are the commands of the wipe in docs/install-runner.md
// section 9 (its bash block, but the service's stop), with the paths of
// paths (the data dir and the host's crash directories) replaced and
// without sudo. The guide's own form was checked by hand on the lab VM, as
// an admin that is not the runner's user and has no Docker access of its
// own, on a runs directory of mode 0750.
func wipeCommands(t *testing.T, paths map[string]string) []string {
	t.Helper()
	b, err := os.ReadFile("../../docs/install-runner.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	start := strings.Index(doc, "## 9. Revoke and wipe a runner")
	end := strings.Index(doc, "## 10. Uninstall")
	if start < 0 || end < start {
		t.Fatal("no section 9 in docs/install-runner.md")
	}
	sec := doc[start:end]
	i := strings.Index(sec, "```bash\n")
	if i < 0 {
		t.Fatal("no bash block in section 9")
	}
	block, _, _ := strings.Cut(sec[i+len("```bash\n"):], "```")
	var out []string
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.Contains(line, "systemctl") {
			continue
		}
		line = strings.ReplaceAll(line, "sudo ", "")
		for from, to := range paths {
			line = strings.ReplaceAll(line, from, to)
		}
		out = append(out, line)
	}
	if len(out) != 4 {
		t.Fatalf("section 9's commands: %q", out)
	}
	for from, to := range paths {
		if !slices.ContainsFunc(out, func(c string) bool { return strings.Contains(c, to) }) || strings.Contains(strings.Join(out, "\n"), from) {
			t.Fatalf("section 9's commands do not use %s: %q", from, out)
		}
	}
	return out
}

// chDictionarySchema: a MergeTree table and a dictionary whose source is a
// URL. The source server loads a dictionary only when it is used.
const chDictionarySchema = `
CREATE DATABASE dict;
CREATE TABLE dict.t (id UInt64, v String) ENGINE = MergeTree ORDER BY id;
INSERT INTO dict.t SELECT number, toString(number) FROM numbers(1000);
CREATE DICTIONARY dict.d (k UInt64, v String) PRIMARY KEY k SOURCE(HTTP(url 'http://example.invalid/d.tsv' format 'TSV')) LAYOUT(FLAT()) LIFETIME(0);
`

// reachedOut matches what a server says when it tried to reach another
// host: a DNS lookup, a connection, ClickHouse's network errors.
var reachedOut = regexp.MustCompile(`(?i)\bdns\b|resolv|connection|connect to|unreachable|\bcode: (198|209|210)\b`)

// manyInserts are 20 inserts of 100 rows into nat.many: 20 parts.
var manyInserts = func() string {
	var b strings.Builder
	for i := range 20 {
		fmt.Fprintf(&b, "INSERT INTO nat.many SELECT number + %d, 'x' FROM numbers(100);\n", i*100)
	}
	return b.String()
}()

// ---------------------------------------------------------------- the lab

type lab struct {
	t        *testing.T
	e        *apitest.Env
	admin    *apitest.Client
	log      *slog.Logger
	logs     *syncLog
	dir      string
	bin      string
	cfgPath  string
	runnerID uuid.UUID
	images   map[string]string
	networks string
	suffix   string

	proc   *runnerProc
	procMu sync.Mutex

	creds   *backup.Credentials
	dialer  *directDialer
	backups *backup.Worker
	worker  *restore.TestWorker
	sched   *restore.TestScheduler
	clock   *fakeClock
	obs     *observer
	ingest  *labIngest
	// restores counts the restores that reached an engine.
	restores atomic.Int64

	s3      *minio.Client
	bucket  string
	dest    uuid.UUID
	cluster uuid.UUID
	channel uuid.UUID

	ingestHost string
	ingestCA   []byte
	chBin      string
	// gatewayAddr and ingestPort enroll a runner again.
	gatewayAddr string
	ingestPort  int
}

func newLab(t *testing.T) *lab {
	if testutil.DockerSkipped() {
		t.Skip("OLYMPOS_SKIP_DOCKER=1")
	}
	dk := docker.New(runner.DefaultDockerSocket)
	ictx, icancel := context.WithTimeout(context.Background(), 10*time.Second)
	info, err := dk.Info(ictx)
	icancel()
	if err != nil {
		if os.Getenv("OLYMPOS_REQUIRE_DOCKER") == "1" {
			t.Fatalf("docker not available: %v", err)
		}
		t.Skipf("docker not available (%v); set OLYMPOS_REQUIRE_DOCKER=1 to fail instead", err)
	}
	if !info.UsernsRemap {
		t.Skip("the Docker daemon does not remap users (userns-remap); the runner refuses such a daemon")
	}
	l := &lab{t: t, images: map[string]string{}, logs: &syncLog{}, clock: &fakeClock{}, suffix: randHex(t, 4)}
	l.obs = &observer{n: &l.restores}
	l.log = slog.New(slog.NewTextHandler(l.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	// The server's log, the runner's and the ingest endpoint's are shown
	// when the test fails.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("server log:\n%s", tail(l.logs.String(), 400))
			if b, err := os.ReadFile(filepath.Join(l.dir, "runner.log")); err == nil {
				t.Logf("runner log:\n%s", tail(string(b), 200))
			}
		}
	})
	for _, img := range restorerunner.OlymposImages() {
		l.images[img.Engine+"/"+img.Line] = img.Image
	}
	for _, k := range []string{"postgresql/16", "clickhouse/25.8", "clickhouse/24.8"} {
		if l.images[k] == "" {
			t.Fatalf("no %s image in runner_images.env", k)
		}
		// The runner runs the server's list as it is, so the lab has those
		// images ready; its own source servers run them from the test image
		// mirror when one is set (testutil.Image).
		pullMissing(t, l.images[k])
		if m := testutil.Image(l.images[k]); m != l.images[k] {
			pullMissing(t, m)
		}
	}
	l.networks = dockerOut(t, "network", "ls", "-q")
	l.dir = shortDir(t)

	// The runner's binary: it enrolls (the install command), runs, and is
	// the relay inside the test servers' network namespaces.
	l.bin = filepath.Join(l.dir, "olympos-runner")
	build := exec.Command("go", "build", "-o", l.bin, "../../cmd/olympos-runner")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the runner: %v\n%s", err, out)
	}

	// The ingest endpoint is reached by name: by the source ClickHouse (a
	// host entry to the Docker host) and by the runner, which hands it to
	// the test servers.
	host, _ := os.Hostname()
	if addrs, err := net.LookupHost(host); err != nil || len(addrs) == 0 || net.ParseIP(host) != nil || host == "localhost" {
		t.Fatalf("this machine's host name %q does not resolve (%v): the ingest endpoint is reached by name", host, err)
	}
	l.ingestHost = host
	gwl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gwl.Close() })
	inl, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	ingestPort := inl.Addr().(*net.TCPAddr).Port
	ingestURL := fmt.Sprintf("https://%s:%d", host, ingestPort)

	events := &restore.RunEvents{}
	l.dialer = &directDialer{addrs: map[string]string{}}
	var readers blob.ReaderResolver
	var blobs blob.Resolver
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		svc := &restorerunner.Service{DB: e.DB, Gateway: e.Gateway, Log: l.log.With("component", "restore-runners")}
		svc.InstallHooks(&e.Gateway.RunnerHooks)
		restore.InstallTestHooks(&e.Gateway.RunnerHooks, e.DB, events, l.log.With("component", "restore-tests"))
		l.creds = &backup.Credentials{KV: e.KV, Envelope: e.Envelope}
		blobs = blob.NewResolver(e.DB, e.KV, e.Envelope, nil)
		readers = blobs.(blob.ReaderResolver)
		return []server.Module{
			&restorerunner.API{Svc: svc, CA: e.CA, GatewayURL: gwl.Addr().String(), Version: "v0.7.0-e2e", Log: l.log},
			&backup.API{DB: e.DB, Log: l.log, Dialer: l.dialer, Creds: l.creds, IngestEnabled: true},
			&restore.API{DB: e.DB, Log: l.log, Envelope: e.Envelope, Creds: l.creds, Dialer: l.dialer, Blobs: readers},
		}
	}})
	l.e = e
	der, key, err := e.CA.IssueServerCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := e.Gateway.GRPCServer(e.Gateway.TLSConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}))
	go func() { _ = srv.Serve(gwl) }()
	t.Cleanup(srv.Stop)
	l.admin = e.Login(e.Principal("ada", "Member", "admin"))

	// The ingest endpoint, as the server runs it: TLS from the internal
	// CA, HTTP/1.1 only.
	ider, ikey, err := e.CA.IssueServerCert([]string{host}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reg := ingest.NewRegistry(e.DB, e.HMAC, 8, nil)
	l.ingest = &labIngest{h: ingest.NewHandler(reg, l.log.With("component", "ingest"), ingest.NewMetrics(), ingest.WithSpillDir(t.TempDir()))}
	isrv := &http.Server{Handler: l.ingest, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{ider}, PrivateKey: ikey}}},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	go func() { _ = isrv.ServeTLS(inl, "", "") }()
	t.Cleanup(func() { _ = isrv.Close() })
	l.ingestCA = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.CA.Cert.Raw})

	l.gatewayAddr, l.ingestPort = gwl.Addr().String(), ingestPort
	l.enroll(l.gatewayAddr, l.ingestPort)
	t.Cleanup(func() {
		l.stopRunner()
		cleanupRuns(l.runnerID.String())
	})
	l.startRunner()
	r := waitRunnerView(t, l.admin, l.runnerID, 10*time.Minute, func(r restorerunner.Runner) bool { return r.Status == "online" && r.QuotaOK })
	t.Logf("runner online: %d cpus, %d MiB memory, %d MiB free disk, docker %s, ingest %s", *r.CPUs, *r.MemoryBytes>>20, *r.FreeDiskBytes>>20,
		r.DockerVersion, ingestURL)

	// MinIO, a bucket, and a destination whose user may not delete.
	m := testutil.MinIO(t)
	t.Cleanup(testutil.StopMinIO)
	l.s3, err = minio.New(m.HostPort, &minio.Options{Creds: credentials.NewStaticV4(m.RootUser, m.RootPassword, ""), BucketLookup: minio.BucketLookupPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	l.bucket = "rt-e2e-" + l.suffix
	if err := l.s3.MakeBucket(ctx, l.bucket, minio.MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	ak, sk := m.MinIOUser(t, "rt-e2e-"+l.suffix, testutil.NoDeleteS3Policy(l.bucket))
	secret, err := l.creds.Insert(ctx, e.DB, backup.CredentialInput{Source: backup.SourceStored, Username: ak, Password: sk})
	if err != nil {
		t.Fatal(err)
	}
	l.scan(&l.dest, `INSERT INTO destinations (name, kind, account, container, bucket, region, prefix, endpoint_override, path_style, auth,
		access_key_id, secret_credential_id) VALUES ('minio', 's3', '', '', $1, 'us-east-1', 'olympos', $2, true, 'access_key', $3, $4) RETURNING id`,
		l.bucket, m.Endpoint, ak, secret)
	l.scan(&l.cluster, `INSERT INTO clusters (name, labels, status, last_seen_at, transfer_mode) VALUES ('lab', '{"env":"lab"}', 'online', now(), 'compressed')
		RETURNING id`)
	l.scan(&l.channel, `INSERT INTO notification_channels (slack_channel_id, name) VALUES ('C1', 'restore-tests') RETURNING id`)

	// The workers, as internal/app wires them.
	const manifestKey = "olympos-manifests"
	l.backups = &backup.Worker{DB: e.DB, Log: l.log.With("component", "backup"), Dialer: l.dialer, Blobs: blobs, Creds: l.creds, Global: 2, PerCluster: 2,
		Native: &backup.NativeConfig{Registry: reg, URL: ingestURL, KV: e.KV, ManifestKeyName: manifestKey}}
	l.worker = &restore.TestWorker{DB: e.DB, Log: l.log.With("component", "restore-tests", "loop", "worker"), Blobs: readers,
		Runners: labRunners{g: e.Gateway}, Events: events, Slots: restore.NewSlots(2),
		Native:   &backup.NativeRestoreConfig{KV: e.KV, ManifestKeyName: manifestKey, URL: ingestURL, Registry: reg},
		IngestCA: l.ingestCA, PerRunner: 1, Poll: 200 * time.Millisecond, Heartbeat: time.Second, ProgressEvery: 500 * time.Millisecond,
		StaleAfter: 5 * time.Minute}
	// The real engines: this package's other tests register fake
	// restorers and inspectors in their init.
	l.worker.SetRestorerForTest(l.obs.restorer)
	l.worker.SetInspectorForTest(func(engine string) (restore.TargetInspector, bool) {
		r, ok := realEngine(engine).(restore.TargetInspector)
		return r, ok
	})
	l.sched = &restore.TestScheduler{DB: e.DB, Log: l.log.With("component", "restore-tests", "loop", "scheduler"), Now: l.clock.now}
	wctx, wcancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { l.worker.Run(wctx) })
	wg.Go(func() { l.worker.RunMaintenance(wctx) })
	t.Cleanup(func() {
		wcancel()
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Minute):
			t.Errorf("the restore test worker did not stop within 2 min of its cancel")
		}
	})
	return l
}

// enroll adds the runner in the API and runs the install command's enroll
// line, with the token on standard input, on a copy of the shipped
// runner.yaml with this test's paths and the ingest endpoint.
func (l *lab) enroll(gateway string, ingestPort int) {
	t := l.t
	var created struct {
		Runner struct {
			ID string `json:"id"`
		} `json:"runner"`
		Command string `json:"command"`
	}
	if code := l.admin.Do("POST", "/api/v1/restore-runners", map[string]any{"name": "lab"}, &created); code != 201 {
		t.Fatalf("add the runner: %d", code)
	}
	l.runnerID = uuid.MustParse(created.Runner.ID)
	shipped, err := os.ReadFile("../../deploy/runner/runner.yaml")
	if err != nil {
		t.Fatal(err)
	}
	l.cfgPath = filepath.Join(l.dir, "runner.yaml")
	extra := fmt.Sprintf("caFile: %s\nidentityDir: %s\ndataDir: %s\ningest:\n  host: %s\n  port: %d\n", filepath.Join(l.dir, "ca.crt"),
		filepath.Join(l.dir, "identity"), filepath.Join(l.dir, "runs"), l.ingestHost, ingestPort)
	if err := os.WriteFile(l.cfgPath, append(shipped, []byte(extra)...), 0o600); err != nil {
		t.Fatal(err)
	}
	enrollLine := created.Command[strings.LastIndex(created.Command, "\n")+1:]
	argv, _, ok := strings.Cut(enrollLine, " <<< ")
	fields := strings.Fields(argv)
	if !ok || len(fields) < 5 || strings.Join(fields[:3], " ") != "sudo -u olympos-runner" || fields[3] != "olympos-runner" || fields[4] != "enroll" {
		t.Fatalf("install command %q", created.Command)
	}
	m := tokenRe.FindStringSubmatch(created.Command)
	if m == nil {
		t.Fatalf("no token in %q", created.Command)
	}
	enroll := exec.Command(l.bin, append(fields[4:], "--config", l.cfgPath)...)
	enroll.Stdin = strings.NewReader(m[1] + "\n")
	if out, err := enroll.CombinedOutput(); err != nil || !strings.Contains(string(out), "enrolled as runner "+l.runnerID.String()) {
		t.Fatalf("enroll: %v\n%s", err, out)
	}
	cfg, err := runner.LoadConfig(l.cfgPath)
	if err != nil || cfg.Server != gateway || cfg.Ingest == nil || cfg.Ingest.Port != ingestPort {
		t.Fatalf("runner.yaml after enroll: %+v %v", cfg, err)
	}
}

// runAndKillInRestore runs a test of job (a PostgreSQL job whose restore
// takes some seconds) and kills the runner's process (SIGKILL) 700 ms
// after its restore began. It returns the run once the runner is killed.
func (l *lab) runAndKillInRestore(t *testing.T, job uuid.UUID) uuid.UUID {
	t.Helper()
	l.enable(t, job, map[string]any{"databases": []string{}})
	killed := make(chan struct{})
	var killErr atomic.Value
	l.obs.set(&obsHooks{restore: func(ctx context.Context, rc backup.RestoreContext, inner restoreFunc) (*backup.RestoreResult, error) {
		type out struct {
			res *backup.RestoreResult
			err error
		}
		done := make(chan out, 1)
		go func() {
			res, err := inner(ctx, rc)
			done <- out{res, err}
		}()
		select {
		case o := <-done:
			killErr.Store("the restore ended before the runner was killed")
			close(killed)
			return o.res, o.err
		case <-time.After(700 * time.Millisecond):
		}
		if err := l.killRunner(); err != nil {
			killErr.Store(err.Error())
		}
		close(killed)
		select {
		case o := <-done:
			return o.res, o.err
		case <-time.After(5 * time.Minute):
			return nil, errors.New("e2e: the restore did not end within 5 min of the runner's kill")
		}
	}})
	id := l.runNow(t, job)
	deadline := time.Now().Add(15 * time.Minute)
wait:
	for {
		select {
		case <-killed:
			break wait
		case <-time.After(time.Second):
		}
		if st := l.str(`SELECT status FROM restore_test_runs WHERE id = $1`, id); st != "queued" && st != "starting" && st != "running" {
			t.Fatalf("the test ended (%s %q) before its restore started", st, l.str(`SELECT error FROM restore_test_runs WHERE id = $1`, id))
		}
		if time.Now().After(deadline) {
			t.Fatal("the restore did not start within 15 min")
		}
	}
	if v := killErr.Load(); v != nil {
		t.Fatalf("kill: %v", v)
	}
	return id
}

// runnerProc is the runner, `olympos-runner run`, as systemd runs it.
type runnerProc struct {
	cmd  *exec.Cmd
	done chan error
}

func (l *lab) startRunner() {
	l.procMu.Lock()
	defer l.procMu.Unlock()
	f, err := os.OpenFile(filepath.Join(l.dir, "runner.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		l.t.Fatal(err)
	}
	cmd := exec.Command(l.bin, "run", "--config", l.cfgPath)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		f.Close()
		l.t.Fatalf("start the runner: %v", err)
	}
	p := &runnerProc{cmd: cmd, done: make(chan error, 1)}
	go func() {
		p.done <- cmd.Wait()
		f.Close()
	}()
	l.proc = p
}

// killRunner kills the runner's process (SIGKILL): its servers stay.
func (l *lab) killRunner() error {
	l.procMu.Lock()
	p := l.proc
	l.proc = nil
	l.procMu.Unlock()
	if p == nil {
		return errors.New("the runner is not running")
	}
	if err := p.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		return err
	}
	select {
	case <-p.done:
		return nil
	case <-time.After(30 * time.Second):
		return errors.New("the runner did not exit within 30 s of SIGKILL")
	}
}

// stopRunner stops the runner as systemd does (SIGTERM, then SIGKILL).
func (l *lab) stopRunner() {
	l.procMu.Lock()
	p := l.proc
	l.proc = nil
	l.procMu.Unlock()
	if p == nil {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(time.Minute):
		l.t.Errorf("the runner did not stop within 1 min of SIGTERM; killed")
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

// job adds a target of the lab cluster reached at addr and its backup job
// to the MinIO destination, with a stored credential.
func (l *lab) job(service, engine string, port int, addr, user, password, engineOptions string) uuid.UUID {
	l.t.Helper()
	ctx := context.Background()
	target := targetid.Compute(l.cluster.String(), "lab", service, int32(port))
	l.exec(`INSERT INTO targets (id, cluster_id, namespace, service, port, engine) VALUES ($1, $2, 'lab', $3, $4, $5)`, target, l.cluster, service, port, engine)
	cred, err := l.creds.Insert(ctx, l.e.DB, backup.CredentialInput{Source: backup.SourceStored, Username: user, Password: password})
	if err != nil {
		l.t.Fatal(err)
	}
	var id uuid.UUID
	l.scan(&id, `INSERT INTO backup_jobs (target_id, destination_id, credential_id, engine_options, cron, timezone, enabled, notify_channel_id)
		VALUES ($1, $2, $3, $4, '0 2 * * *', 'UTC', true, $5) RETURNING id`, target, l.dest, cred, engineOptions, l.channel)
	l.dialer.add(target, addr)
	return id
}

// backup runs a manual backup of job to its end; it must succeed.
func (l *lab) backup(job uuid.UUID) uuid.UUID {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var run uuid.UUID
	l.scan(&run, `INSERT INTO backup_runs (job_id, trigger, status) VALUES ($1, 'manual', 'queued') RETURNING id`, job)
	id, err := l.backups.Claim(ctx)
	if err != nil || id != run {
		l.t.Fatalf("claim the backup: %v %v, want %v", id, err, run)
	}
	start := time.Now()
	l.backups.Execute(ctx, id)
	var status, msg string
	var size int64
	var objects *int
	l.scanRow([]any{&status, &msg, &size, &objects}, `SELECT status, error, bytes, objects FROM backup_runs WHERE id = $1`, run)
	if status != "succeeded" {
		l.t.Fatalf("backup of job %s: %s %q", job, status, msg)
	}
	native := ""
	if objects != nil {
		native = fmt.Sprintf(", native, %d objects", *objects)
	}
	l.t.Logf("backup %s of job %s: %d bytes%s in %s", run, job, size, native, time.Since(start).Round(time.Millisecond))
	return run
}

// enable turns the job's restore test option on (PATCH, as the UI does).
func (l *lab) enable(t *testing.T, job uuid.UUID, opt map[string]any) {
	t.Helper()
	var out map[string]any
	if code := l.admin.Do("PATCH", "/api/v1/backup/jobs/"+job.String(), map[string]any{"restore_test": opt}, &out); code != 200 {
		t.Fatalf("enable the restore test: %d %v", code, out)
	}
}

// runNow is Run test now.
func (l *lab) runNow(t *testing.T, job uuid.UUID) uuid.UUID {
	t.Helper()
	var run restore.TestRun
	if code := l.admin.Do("POST", "/api/v1/backup/jobs/"+job.String()+"/restore-test/run", nil, &run); code != 202 {
		t.Fatalf("run test now: %d", code)
	}
	return run.ID
}

// waitDone waits for the run to end, as the API shows it.
func (l *lab) waitDone(t *testing.T, id uuid.UUID, d time.Duration) restore.TestRun {
	t.Helper()
	deadline := time.Now().Add(d)
	var run restore.TestRun
	for {
		if code := l.admin.Do("GET", "/api/v1/restore-test-runs/"+id.String(), nil, &run); code != 200 {
			t.Fatalf("get the run: %d", code)
		}
		if run.Status != "queued" && run.Status != "starting" && run.Status != "running" {
			return run
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s still %s after %s (progress %s)", id, run.Status, d, run.Progress)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// wantStatus checks the run's status and partly_tested and returns its
// result.
func (l *lab) wantStatus(t *testing.T, run restore.TestRun, status string, partly bool) *backup.RestoreResult {
	t.Helper()
	var res backup.RestoreResult
	if len(run.Result) > 0 {
		if err := json.Unmarshal(run.Result, &res); err != nil {
			t.Fatalf("result %s: %v", run.Result, err)
		}
	}
	if run.Status != status || run.PartlyTested != partly {
		t.Fatalf("run %s: %s partly_tested=%v %q, want %s partly_tested=%v\nresult %s", run.ID, run.Status, run.PartlyTested, run.Error, status, partly,
			run.Result)
	}
	var took time.Duration
	if run.StartedAt != nil && run.FinishedAt != nil {
		took = run.FinishedAt.Sub(*run.StartedAt).Round(time.Second)
	}
	t.Logf("run %s: %s partly_tested=%v in %s on %s (%s %s); error %q", run.ID, run.Status, run.PartlyTested, took, run.RunnerName, run.Image,
		run.ServerVersion, run.Error)
	return &res
}

// wantRemoved waits for the run's cleanup and checks that the runner left
// nothing of it.
func (l *lab) wantRemoved(t *testing.T, run restore.TestRun) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for l.str(`SELECT cleanup_state FROM restore_test_runs WHERE id = $1`, run.ID) != "done" {
		if time.Now().After(deadline) {
			t.Fatalf("run %s: cleanup %s 2 min after it ended", run.ID, l.str(`SELECT cleanup_state FROM restore_test_runs WHERE id = $1`, run.ID))
		}
		time.Sleep(200 * time.Millisecond)
	}
	if out := dockerOut(t, "ps", "-aq", "--filter", "label=olympos.run="+run.ID.String()); out != "" {
		t.Errorf("containers of run %s left: %s", run.ID, out)
	}
	if out := dockerOut(t, "volume", "ls", "-q", "--filter", "label=olympos.run="+run.ID.String()); out != "" {
		t.Errorf("volumes of run %s left: %s", run.ID, out)
	}
	if _, err := os.Stat(filepath.Join(l.dir, "runs", run.ID.String())); err == nil {
		t.Errorf("run directory of %s left", run.ID)
	}
}

// flipByte changes one byte in the middle of the object, as root.
func (l *lab) flipByte(t *testing.T, key string) {
	t.Helper()
	ctx := context.Background()
	o, err := l.s3.GetObject(ctx, l.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(o)
	o.Close()
	if err != nil || len(b) < 2 {
		t.Fatalf("read %s: %d bytes, %v", key, len(b), err)
	}
	b[len(b)/2] ^= 0xff
	if _, err := l.s3.PutObject(ctx, l.bucket, key, bytes.NewReader(b), int64(len(b)), minio.PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Logf("flipped byte %d of %d in %s", len(b)/2, len(b), key)
}

// serverSQL runs a query on the test server of the restore rc belongs to,
// with rc's login, in its database container (docker exec): what it
// holds before the runner removes it.
func (l *lab) serverSQL(t *testing.T, rc backup.RestoreContext, db, q string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := rc.EngineContext.Credential(ctx)
	if err != nil {
		t.Errorf("credential of the test server: %v", err)
		return ""
	}
	name := "olympos-db-" + rc.RequestID
	var args []string
	if l.isClickHouse(name) {
		args = []string{"exec", name, "clickhouse-client", "-u", c.Username, "--password", string(c.Secret), "-q", q}
	} else {
		if db == "" {
			db = "postgres"
		}
		args = []string{"exec", "-e", "PGPASSWORD=" + string(c.Secret), name, "psql", "-h", "127.0.0.1", "-U", c.Username, "-d", db, "-Atc", q}
	}
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		t.Errorf("query the test server (%s): %v: %s", q, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (l *lab) isClickHouse(container string) bool {
	out, _ := exec.Command("docker", "inspect", "--format", "{{.Config.Image}}", container).Output()
	return strings.Contains(string(out), "clickhouse")
}

func (l *lab) outbox(eventType string, run uuid.UUID) int {
	var n int
	l.scan(&n, `SELECT count(*) FROM outbox WHERE event_type = $1 AND payload->>'restore_test_run_id' = $2`, eventType, run.String())
	return n
}

func (l *lab) exec(q string, args ...any) {
	l.t.Helper()
	if _, err := l.e.DB.Exec(context.Background(), q, args...); err != nil {
		l.t.Fatalf("%s: %v", q, err)
	}
}

func (l *lab) scan(dst any, q string, args ...any) {
	l.t.Helper()
	l.scanRow([]any{dst}, q, args...)
}

func (l *lab) scanRow(dst []any, q string, args ...any) {
	l.t.Helper()
	if err := l.e.DB.QueryRow(context.Background(), q, args...).Scan(dst...); err != nil {
		l.t.Fatalf("%s: %v", q, err)
	}
}

func (l *lab) str(q string, args ...any) string {
	l.t.Helper()
	var s string
	l.scan(&s, q, args...)
	return s
}

// ---------------------------------------------------------------- sources

// source is a database container the backups are taken from.
type source struct {
	l        *lab
	name     string
	addr     string
	password string
}

func (l *lab) startPostgres() *source {
	t := l.t
	s := &source{l: l, name: "olympos-e2e-pg-" + l.suffix, password: "pw-" + randHex(t, 12)}
	t.Cleanup(func() { _, _ = dockerT(time.Minute, "rm", "-f", "-v", s.name) })
	mustDocker(t, 2*time.Minute, "run", "-d", "--pull", "never", "--name", s.name, "-e", "POSTGRES_PASSWORD="+s.password,
		"-p", "127.0.0.1::5432", testutil.Image(l.images["postgresql/16"]))
	s.addr = strings.Split(mustDocker(t, 30*time.Second, "port", s.name, "5432/tcp"), "\n")[0]
	retry(t, 2*time.Minute, "postgres source ready", func() (string, error) {
		return dockerT(30*time.Second, "exec", "-e", "PGPASSWORD="+s.password, s.name, "psql", "-h", "127.0.0.1", "-U", "postgres", "-Atc", "SELECT 1")
	})
	// The server takes the closest pg_dump of the server's major or newer,
	// and a dump restores only into its own major or newer: the image's
	// own PostgreSQL 16 tools (backup.pgDumpDir's <major>/bin layout), as
	// the server image ships them.
	tools := filepath.Join(l.dir, "pg")
	if err := os.MkdirAll(filepath.Join(tools, "16"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustDocker(t, 2*time.Minute, "cp", s.name+":/usr/lib/postgresql/16/bin", filepath.Join(tools, "16", "bin"))
	postgres.SetDumpDir(tools)
	t.Cleanup(func() { postgres.SetDumpDir("") })
	return s
}

func (s *source) psql(db, sql string) {
	s.l.t.Helper()
	// From standard input: each statement on its own (CREATE DATABASE
	// cannot run in a transaction block).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", s.name, "psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", db, "-f", "-")
	cmd.Stdin = strings.NewReader(sql)
	out, err := cmd.CombinedOutput()
	if err != nil {
		s.l.t.Fatalf("psql %s: %v\n%s", db, err, out)
	}
}

// fakeExtension installs an extension of that name into the source's
// image only: a control file and a script with one function.
func (s *source) fakeExtension(name, version string) {
	s.l.t.Helper()
	share := strings.TrimSpace(mustDocker(s.l.t, 30*time.Second, "exec", s.name, "pg_config", "--sharedir"))
	script := fmt.Sprintf(`printf '%%s\n' "default_version = '%[2]s'" "comment = 'a stand-in for the restore test lab'" "relocatable = true" > %[3]s/extension/%[1]s.control
printf '%%s\n' "CREATE FUNCTION %[1]s_lab_version() RETURNS text LANGUAGE sql AS 'SELECT ''%[2]s''::text';" > %[3]s/extension/%[1]s--%[2]s.sql`,
		name, version, share)
	mustDocker(s.l.t, 30*time.Second, "exec", "-u", "root", s.name, "sh", "-c", script)
}

func (l *lab) startClickHouse(line string) *source {
	t := l.t
	s := &source{l: l, name: "olympos-e2e-ch" + strings.ReplaceAll(line, ".", "") + "-" + l.suffix, password: "pw-" + randHex(t, 12)}
	// The config files are read by the container's remapped root.
	dir, err := os.MkdirTemp("", "olr-e2e-ch-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ingestXML, err := templates.RenderClickHouseIngest("/etc/olympos-e2e/ingest-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"keeper.xml": []byte(chKeeperXML), "olympos-ingest.xml": ingestXML, "ingest-ca.pem": l.ingestCA} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = dockerT(time.Minute, "rm", "-f", "-v", s.name) })
	mustDocker(t, 2*time.Minute, "run", "-d", "--pull", "never", "--name", s.name,
		"--add-host", l.ingestHost+":host-gateway", "--ulimit", "nofile=262144:262144",
		"-e", "CLICKHOUSE_USER="+chUser, "-e", "CLICKHOUSE_PASSWORD="+s.password, "-e", "CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1",
		"-v", filepath.Join(dir, "keeper.xml")+":/etc/clickhouse-server/config.d/keeper.xml:ro",
		"-v", filepath.Join(dir, "olympos-ingest.xml")+":/etc/clickhouse-server/config.d/olympos-ingest.xml:ro",
		"-v", filepath.Join(dir, "ingest-ca.pem")+":/etc/olympos-e2e/ingest-ca.pem:ro",
		"-p", "127.0.0.1::9000", testutil.Image(l.images["clickhouse/"+line]))
	s.addr = strings.Split(mustDocker(t, 30*time.Second, "port", s.name, "9000/tcp"), "\n")[0]
	retry(t, 2*time.Minute, "clickhouse "+line+" source ready", func() (string, error) {
		return dockerT(30*time.Second, "exec", s.name, "clickhouse-client", "-u", chUser, "--password", s.password, "-q", "SELECT 1")
	})
	t.Logf("ClickHouse %s source: %s", line, strings.TrimSpace(s.query("SELECT version()")))
	// A logical restore runs the clickhouse client: the image's own.
	if l.chBin == "" {
		l.chBin = filepath.Join(l.dir, "clickhouse")
		mustDocker(t, 2*time.Minute, "cp", s.name+":/usr/bin/clickhouse", l.chBin)
		clickhouse.SetClientBin(l.chBin)
		t.Cleanup(func() { clickhouse.SetClientBin("") })
	}
	return s
}

func (s *source) query(q string) string {
	s.l.t.Helper()
	out, err := dockerT(5*time.Minute, "exec", s.name, "clickhouse-client", "-u", chUser, "--password", s.password, "-n", "-q", q)
	if err != nil {
		s.l.t.Fatalf("clickhouse-client: %v\n%s", err, out)
	}
	return out
}

// chKeeperXML gives the source ClickHouse an embedded Keeper and the
// macros of a Replicated table, as the runner's template does.
const chKeeperXML = `<clickhouse>
    <macros><shard>s1</shard><replica>r1</replica></macros>
    <keeper_server>
        <tcp_port>9181</tcp_port>
        <server_id>1</server_id>
        <log_storage_path>/var/lib/clickhouse/coordination/log</log_storage_path>
        <snapshot_storage_path>/var/lib/clickhouse/coordination/snapshots</snapshot_storage_path>
        <raft_configuration><server><id>1</id><hostname>127.0.0.1</hostname><port>9234</port></server></raft_configuration>
    </keeper_server>
    <zookeeper><node><host>127.0.0.1</host><port>9181</port></node></zookeeper>
</clickhouse>`

// ---------------------------------------------------------------- native checks

type nativeFunc func(ctx context.Context, run backup.NativeRestoreRun) (*backup.RestoreResult, error)
type restoreFunc func(ctx context.Context, rc backup.RestoreContext) (*backup.RestoreResult, error)

// nativeSeen is what the test server held after a native restore.
type nativeSeen struct {
	structureTables, structureRows string
	rows, merges, rowsAfterWait    string
	partsAfterWait                 int
	mergedRows                     string
	repEngine, repRows, extTables  string
	// natrEngine and natrRows: the Replicated database, rebuilt as in the
	// backup (docs/design/clickhouse-replicated-databases.md).
	natrEngine, natrRows string
	backups              map[string]string
	requests             string
}

func (s *nativeSeen) observe(t *testing.T, l *lab, rc backup.RestoreContext) {
	q := func(sql string) string { return l.serverSQL(t, rc, "", sql) }
	s.rows = q("SELECT count() FROM nat.r")
	s.merges = q("SELECT count() FROM system.merges")
	// Merges would collapse the two parts within seconds.
	time.Sleep(10 * time.Second)
	s.partsAfterWait, _ = strconv.Atoi(q("SELECT count() FROM system.parts WHERE database = 'nat' AND table = 'r' AND active"))
	s.rowsAfterWait = q("SELECT count() FROM nat.r")
	s.repEngine = q("SELECT engine FROM system.tables WHERE database = 'nat' AND name = 'rep'")
	s.repRows = q("SELECT count() FROM nat.rep")
	s.extTables = q("SELECT count() FROM system.tables WHERE database = 'nat' AND name = 'ext'")
	s.natrEngine = q("SELECT engine_full FROM system.databases WHERE name = 'natr'")
	s.natrRows = q("SELECT count() FROM natr.events")
	s.backups = backupStatuses(t, l, rc)
	// The duplicates are real: merged, they collapse.
	q("SYSTEM START MERGES nat.r")
	q("OPTIMIZE TABLE nat.r FINAL")
	s.mergedRows = q("SELECT count() FROM nat.r")
}

func backupStatuses(t *testing.T, l *lab, rc backup.RestoreContext) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(l.serverSQL(t, rc, "", "SELECT id, toString(status) FROM system.backups WHERE id LIKE '"+rc.RequestID+"%' FORMAT TSV"), "\n") {
		if id, st, ok := strings.Cut(line, "\t"); ok {
			out[id] = st
		}
	}
	return out
}

// killSeen is what a KILL in one phase left.
type killSeen struct {
	beforeData bool
	backups    map[string]string
	processes  string
	requests   string
}

// kill restores with the ingest endpoint slowed down from the start of
// phase, and cancels the restore at the phase's first request (as the
// maximum duration, a lost runner or a shutdown does): the engine KILLs the
// RESTORE of that phase.
func (k *killSeen) kill(t *testing.T, l *lab, ctx context.Context, rc backup.RestoreContext, run backup.NativeRestoreRun, inner nativeFunc,
	phase string) (*backup.RestoreResult, error) {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	before := run.BeforeData
	run.BeforeData = func(ctx context.Context) error {
		k.beforeData = true
		err := before(ctx)
		if phase == "data" {
			l.ingest.slowDown(cancel)
		}
		return err
	}
	l.ingest.mark()
	if phase == "structure" {
		l.ingest.slowDown(cancel)
	}
	res, err := inner(cctx, run)
	l.ingest.fast()
	k.requests = l.ingest.since()
	k.backups = backupStatuses(t, l, rc)
	k.processes = l.serverSQL(t, rc, "", "SELECT count() FROM system.processes WHERE query_id LIKE '"+rc.RequestID+"%' AND query NOT LIKE '%system.processes%'")
	return res, err
}

// ---------------------------------------------------------------- the observer

// observer wraps the registered restorers: the test looks at the test
// server around the restore, before the runner removes it. The engines'
// code runs unchanged.
type observer struct {
	mu sync.Mutex
	h  *obsHooks
	// n counts the restores that reached the engine.
	n *atomic.Int64
}

type obsHooks struct {
	afterRestore func(ctx context.Context, rc backup.RestoreContext, res *backup.RestoreResult, err error)
	restore      func(ctx context.Context, rc backup.RestoreContext, inner restoreFunc) (*backup.RestoreResult, error)
	native       func(ctx context.Context, rc backup.RestoreContext, run backup.NativeRestoreRun, inner nativeFunc) (*backup.RestoreResult, error)
}

func (o *observer) set(h *obsHooks) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.h = h
}

func (o *observer) get() *obsHooks {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.h == nil {
		return &obsHooks{}
	}
	return o.h
}

func (o *observer) restorer(engine string) (backup.Restorer, bool) {
	r, ok := realEngine(engine).(backup.Restorer)
	if !ok {
		return nil, false
	}
	return &observed{inner: r, o: o}, true
}

// realEngine is the engine's own restorer and inspector.
func realEngine(engine string) any {
	switch engine {
	case "postgresql":
		return &postgres.Engine{}
	case "clickhouse":
		return clickhouse.Engine{}
	}
	return nil
}

type observed struct {
	inner backup.Restorer
	o     *observer
}

func (x *observed) Restore(ctx context.Context, rc backup.RestoreContext) (*backup.RestoreResult, error) {
	x.o.n.Add(1)
	h := x.o.get()
	var res *backup.RestoreResult
	var err error
	if h.restore != nil {
		res, err = h.restore(ctx, rc, x.inner.Restore)
	} else {
		res, err = x.inner.Restore(ctx, rc)
	}
	if h.afterRestore != nil {
		h.afterRestore(ctx, rc, res, err)
	}
	return res, err
}

func (x *observed) PrepareTestServer(ctx context.Context, ec backup.EngineContext, p backup.TestServerPrep) error {
	prep, ok := x.inner.(backup.TestServerPreparer)
	if !ok {
		return errors.New("e2e: the engine prepares no test server")
	}
	return prep.PrepareTestServer(ctx, ec, p)
}

func (x *observed) CheckRestored(ctx context.Context, ec backup.EngineContext, databases []string, toc map[string]backup.RestoreTOC,
	deadline time.Time) ([]backup.RestoreItem, error) {
	c, ok := x.inner.(backup.RestoreChecker)
	if !ok {
		return nil, errors.New("e2e: the engine has no check")
	}
	return c.CheckRestored(ctx, ec, databases, toc, deadline)
}

func (x *observed) RestoreNativeBackup(ctx context.Context, rc backup.RestoreContext, run backup.NativeRestoreRun) (*backup.RestoreResult, error) {
	n, ok := x.inner.(backup.NativeRestorer)
	if !ok {
		return nil, errors.New("e2e: the engine has no native restore")
	}
	inner := func(ctx context.Context, run backup.NativeRestoreRun) (*backup.RestoreResult, error) {
		return n.RestoreNativeBackup(ctx, rc, run)
	}
	if h := x.o.get(); h.native != nil {
		return h.native(ctx, rc, run, inner)
	}
	return inner(ctx, run)
}

// ---------------------------------------------------------------- the ingest endpoint

// labIngest is the ingest handler with what it served counted, and a slow
// mode: each request waits before it is served, and the first one calls
// the slow mode's hook.
type labIngest struct {
	h http.Handler

	mu     sync.Mutex
	counts map[string]int
	from   map[string]int
	delay  time.Duration
	first  func()
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (in *labIngest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	in.mu.Lock()
	delay, first := in.delay, in.first
	in.first = nil
	in.mu.Unlock()
	if first != nil {
		// Cancel a moment after the phase's first request arrived.
		time.AfterFunc(300*time.Millisecond, first)
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
		}
	}
	sw := &statusWriter{ResponseWriter: w}
	defer func() {
		kind := r.Method
		if r.Header.Get("Range") != "" {
			kind += "+range"
		}
		in.mu.Lock()
		if in.counts == nil {
			in.counts = map[string]int{}
		}
		in.counts[fmt.Sprintf("%s %d", kind, sw.code)]++
		in.mu.Unlock()
	}()
	in.h.ServeHTTP(sw, r)
}

// mark starts a count of what is served; since reports it.
func (in *labIngest) mark() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.from = maps(in.counts)
}

func (in *labIngest) since() string {
	in.mu.Lock()
	defer in.mu.Unlock()
	var parts []string
	for k, n := range in.counts {
		if d := n - in.from[k]; d > 0 {
			parts = append(parts, fmt.Sprintf("%s ×%d", k, d))
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, ", ")
}

func (in *labIngest) slowDown(first func()) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.delay, in.first = 400*time.Millisecond, first
}

func (in *labIngest) fast() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.delay, in.first = 0, nil
}

func maps(m map[string]int) map[string]int {
	out := map[string]int{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------- adapters

// labRunners is restore.Runners over the gateway's runner streams, as
// internal/app's gatewayRunners.
type labRunners struct{ g *gateway.Gateway }

func (r labRunners) Connected(id uuid.UUID) bool { return r.g.RunnerConnected(id) }

func (r labRunners) Start(ctx context.Context, id uuid.UUID, build func(pub []byte) (*pb.StartServer, error)) error {
	return r.g.StartRunnerServer(ctx, id, func(info gateway.RunnerInfo) (*pb.StartServer, error) { return build(info.PublicKey) })
}

func (r labRunners) Stop(ctx context.Context, id uuid.UUID, runID string) error {
	return r.g.StopRunnerServer(ctx, id, runID)
}

func (r labRunners) EngineContext(id uuid.UUID, runID string, cred func(context.Context) (backup.Credential, error)) backup.EngineContext {
	return restorerunner.EngineContextFor(r.g, id, runID, cred)
}

// noRunners is the Runners of a replica no runner is connected to.
type noRunners struct{}

func (noRunners) Connected(uuid.UUID) bool { return false }
func (noRunners) Start(context.Context, uuid.UUID, func([]byte) (*pb.StartServer, error)) error {
	return gateway.ErrRunnerOffline
}
func (noRunners) Stop(context.Context, uuid.UUID, string) error { return gateway.ErrRunnerOffline }
func (noRunners) EngineContext(uuid.UUID, string, func(context.Context) (backup.Credential, error)) backup.EngineContext {
	return backup.EngineContext{}
}

// directDialer reaches the sources directly, standing in for the agents'
// tunnels of the backup worker.
type directDialer struct {
	mu    sync.Mutex
	addrs map[string]string
}

func (d *directDialer) add(target, addr string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addrs[target] = addr
}

func (d *directDialer) Connected(uuid.UUID) bool { return true }

func (d *directDialer) Dial(ctx context.Context, _ uuid.UUID, target string, _ gateway.DialOptions) (gateway.Conn, error) {
	d.mu.Lock()
	addr := d.addrs[target]
	d.mu.Unlock()
	if addr == "" {
		return nil, fmt.Errorf("e2e: no source for target %s", target)
	}
	c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return wireConn{c}, nil
}

type wireConn struct{ net.Conn }

func (wireConn) WireBytes() int64 { return 0 }

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.t.IsZero() {
		return time.Now()
	}
	return c.t
}

// ---------------------------------------------------------------- helpers

var tokenRe = regexp.MustCompile(`<<< '(olyr_[A-Za-z0-9_-]+)'`)

func findTable(res *backup.RestoreResult, db, name string) *backup.TableResult {
	for _, it := range res.Items {
		if it.Name != db {
			continue
		}
		for i := range it.TableResults {
			if it.TableResults[i].Name == name {
				return &it.TableResults[i]
			}
		}
	}
	return nil
}

// tablesRead counts the tables of db that the check read.
func tablesRead(res *backup.RestoreResult, db string) int {
	n := 0
	for _, it := range res.Items {
		if it.Name != db {
			continue
		}
		for _, tr := range it.TableResults {
			if tr.Status == backup.TableRead {
				n++
			}
		}
	}
	return n
}

// guarded is a value a hook sets on the worker's goroutine and the test
// reads on its own.
type guarded[T any] struct {
	mu sync.Mutex
	v  T
}

func (g *guarded[T]) set(v T) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.v = v
}

func (g *guarded[T]) get() T {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.v
}

func wantTable(t *testing.T, res *backup.RestoreResult, db, name, status string, rows int64) {
	t.Helper()
	tr := findTable(res, db, name)
	if tr == nil || tr.Status != status || tr.RowsRestored == nil || *tr.RowsRestored != rows {
		t.Errorf("%s %s: %s, want %s with %d rows", db, name, describe(tr), status, rows)
	}
}

func describe(tr *backup.TableResult) string {
	if tr == nil {
		return "missing"
	}
	b, _ := json.Marshal(tr)
	return string(b)
}

func waitRunnerView(t *testing.T, admin *apitest.Client, id uuid.UUID, d time.Duration, ok func(restorerunner.Runner) bool) restorerunner.Runner {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		var list struct {
			Items []restorerunner.Runner `json:"items"`
		}
		if code := admin.Do("GET", "/api/v1/restore-runners", nil, &list); code != 200 {
			t.Fatalf("list runners: %d", code)
		}
		for _, r := range list.Items {
			if r.ID == id && ok(r) {
				return r
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("runner %s: not as expected within %s: %+v", id, d, list.Items)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// shortDir is a temporary directory with a short path: the runs' sockets
// live under it (a Unix socket path has at most 107 bytes).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "olr-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// cleanupRuns removes whatever a failed test left of the runner's runs.
func cleanupRuns(runnerID string) {
	out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=olympos.runner="+runnerID).Output()
	for _, id := range strings.Fields(string(out)) {
		_ = exec.Command("docker", "rm", "-f", "-v", id).Run()
	}
	out, _ = exec.Command("docker", "volume", "ls", "-q", "--filter", "label=olympos.runner="+runnerID).Output()
	for _, v := range strings.Fields(string(out)) {
		_ = exec.Command("docker", "volume", "rm", "-f", v).Run()
	}
}

func dockerT(d time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if ctx.Err() != nil {
		return string(out), fmt.Errorf("docker %s: gave up after %s", args[0], d)
	}
	return strings.TrimSpace(string(out)), err
}

func mustDocker(t *testing.T, d time.Duration, args ...string) string {
	t.Helper()
	out, err := dockerT(d, args...)
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func dockerOut(t *testing.T, args ...string) string {
	t.Helper()
	return mustDocker(t, time.Minute, args...)
}

func pullMissing(t *testing.T, image string) {
	t.Helper()
	if _, err := dockerT(30*time.Second, "image", "inspect", "--format", "{{.Id}}", image); err == nil {
		return
	}
	mustDocker(t, 10*time.Minute, "pull", "--quiet", image)
}

// retry runs f until it succeeds, for up to d.
func retry(t *testing.T, d time.Duration, what string, f func() (string, error)) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		out, err := f()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s: %v %s", what, d, err, out)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func tail(s string, lines int) string {
	parts := strings.Split(s, "\n")
	if len(parts) > lines {
		parts = parts[len(parts)-lines:]
	}
	return strings.Join(parts, "\n")
}

type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncLog) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncLog) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
