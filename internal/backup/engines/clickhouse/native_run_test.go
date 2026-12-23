package clickhouse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ClickHouse/ch-go"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

const (
	nrRunID  = "6f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e61"
	nrBaseID = "6f1c2a52-0d8e-4b7a-9c1e-1a2b3c4d5e60"
	nrKey    = "OLYABCDEFGHIJKLMNOPQ"
	nrSecret = "secret-canary-0123456789abcdefghijklmnop"
)

func testNativeRun() NativeRun {
	return NativeRun{
		URL:       "https://olympos-ingest.contoso.internal:9444/olympos/" + nrRunID + "/",
		AccessKey: nrKey,
		Secret:    nrSecret,
		RunID:     nrRunID,
		Databases: []string{"db1", "web-shop"},
	}
}

func TestBackupStatementGolden(t *testing.T) {
	full := testNativeRun()
	incr := testNativeRun()
	incr.Base = &NativeBase{URL: "https://olympos-ingest.contoso.internal:9444/olympos/" + nrBaseID + "/", RunID: nrBaseID}
	structureOnly := testNativeRun()
	structureOnly.StructureOnly = true

	for _, tc := range []struct {
		name string
		nr   NativeRun
		want string
	}{
		{"full", full, "BACKUP DATABASE `db1`, DATABASE `web-shop` TO S3(" +
			"'https://olympos-ingest.contoso.internal:9444/olympos/" + nrRunID + "/', '" + nrKey + "', '" + nrSecret + "')" +
			" SETTINGS async = 1, allow_s3_native_copy = 0, id = '" + nrRunID + "'"},
		{"structure only", structureOnly, "BACKUP DATABASE `db1`, DATABASE `web-shop` TO S3(" +
			"'https://olympos-ingest.contoso.internal:9444/olympos/" + nrRunID + "/', '" + nrKey + "', '" + nrSecret + "')" +
			" SETTINGS async = 1, allow_s3_native_copy = 0, id = '" + nrRunID + "', structure_only = 1"},
		{"incremental", incr, "BACKUP DATABASE `db1`, DATABASE `web-shop` TO S3(" +
			"'https://olympos-ingest.contoso.internal:9444/olympos/" + nrRunID + "/', '" + nrKey + "', '" + nrSecret + "')" +
			" SETTINGS async = 1, allow_s3_native_copy = 0, id = '" + nrRunID + "'" +
			", base_backup = S3('https://olympos-ingest.contoso.internal:9444/olympos/" + nrBaseID + "/')" +
			", use_same_s3_credentials_for_base_backup = 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := backupStatement(tc.nr); got != tc.want {
				t.Fatalf("statement\n got %s\nwant %s", got, tc.want)
			}
		})
	}

	// Names are quoted, so a database name cannot end the statement's list.
	odd := testNativeRun()
	odd.Databases = []string{"a`b", "c'd"}
	if got, want := backupStatement(odd), "BACKUP DATABASE `a\\`b`, DATABASE `c'd` TO S3("; !strings.HasPrefix(got, want) {
		t.Fatalf("quoting: %s", got)
	}
}

func TestRedactStatement(t *testing.T) {
	full := testNativeRun()
	incr := testNativeRun()
	incr.Base = &NativeBase{URL: "https://olympos-ingest.contoso.internal:9444/olympos/" + nrBaseID + "/", RunID: nrBaseID}

	for name, stmt := range map[string]string{
		"full":        backupStatement(full),
		"incremental": backupStatement(incr),
		// A base with credentials of its own (the form R26 replaced) is
		// redacted as well.
		"base with credentials": backupStatement(full) + ", base_backup = S3('https://h/olympos/" + nrBaseID + "/', '" +
			nrKey + "', '" + nrSecret + "')",
		"lower case":  strings.Replace(backupStatement(full), "S3(", "s3(", 1),
		"spaces":      strings.Replace(backupStatement(full), "S3(", "S3 ( ", 1),
		"session key": strings.Replace(backupStatement(full), "')", "', 'token-"+nrSecret+"')", 1),
	} {
		t.Run(name, func(t *testing.T) {
			got := redactStatement(stmt)
			if strings.Contains(got, nrSecret) {
				t.Fatalf("the secret survived: %s", got)
			}
			for _, keep := range []string{nrKey, full.URL, "id = '" + nrRunID + "'", "DATABASE `web-shop`"} {
				if !strings.Contains(got, keep) {
					t.Fatalf("%q is gone: %s", keep, got)
				}
			}
			if !strings.Contains(got, "'[HIDDEN]'") {
				t.Fatalf("no [HIDDEN]: %s", got)
			}
		})
	}

	// A secret with quotes and backslashes is quoted in the statement and
	// still removed whole.
	odd := testNativeRun()
	odd.Secret = `it's\a-secret`
	if got := redactStatement(backupStatement(odd)); strings.Contains(got, "secret") || strings.Contains(got, `it\'s`) {
		t.Fatalf("an escaped secret survived: %s", got)
	}

	// A quoted name that holds "S3(" is not an S3 call.
	named := testNativeRun()
	named.Databases = []string{"S3('x', 'y', 'z')"}
	got := redactStatement(backupStatement(named))
	if !strings.Contains(got, "DATABASE `S3('x', 'y', 'z')`") || strings.Contains(got, nrSecret) {
		t.Fatalf("a quoted name: %s", got)
	}

	// What cannot be read is hidden from that point on.
	for _, bad := range []string{
		"BACKUP DATABASE a TO S3('https://h/olympos/r/', 'key', '" + nrSecret,
		"BACKUP DATABASE a TO S3('https://h/olympos/r/', 'key', concat('" + nrSecret + "'))",
		"BACKUP DATABASE a TO S3('https://h/olympos/r/', 'key' '" + nrSecret + "')",
		"BACKUP DATABASE `a TO S3('https://h/olympos/r/', 'key', '" + nrSecret + "')",
	} {
		got := redactStatement(bad)
		if strings.Contains(got, nrSecret) || !strings.HasPrefix(got, "BACKUP DATABASE ") || !strings.HasSuffix(got, "[HIDDEN]") {
			t.Errorf("unreadable statement: %s", got)
		}
	}
}

// fakeQuerier answers checkNativeTarget's queries by the first fragment of
// the query each answer names.
type fakeQuerier struct {
	answers map[string][][]string
	fail    map[string]error
	asked   []string
}

func (f *fakeQuerier) queryStrings(_ context.Context, body string, _ ...ch.Setting) ([][]string, error) {
	f.asked = append(f.asked, body)
	for frag, err := range f.fail {
		if strings.Contains(body, frag) {
			return nil, err
		}
	}
	for frag, rows := range f.answers {
		if strings.Contains(body, frag) {
			return rows, nil
		}
	}
	return nil, nil
}

func healthyTarget(version string) *fakeQuerier {
	return &fakeQuerier{answers: map[string][][]string{"version()": {{version}}}}
}

func TestCheckNativeTarget(t *testing.T) {
	dbs := []string{"db1", "web-shop"}
	for _, v := range []string{"24.8.14.39", "24.12.1.1", "25.8.33.6", "26.1.2.3"} {
		if err := checkNativeTarget(context.Background(), healthyTarget(v), dbs); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}

	for _, v := range []string{"24.3.12.75", "23.8.16.40", "22.12.1.1"} {
		err := checkNativeTarget(context.Background(), healthyTarget(v), dbs)
		if !errors.Is(err, ErrNativeVersion) || !strings.Contains(err.Error(), "24.8 or later") ||
			!strings.Contains(err.Error(), v) || !strings.Contains(err.Error(), "logical") {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []string{"", "24", "x.y.z", "24.x.1"} {
		if err := checkNativeTarget(context.Background(), healthyTarget(v), dbs); err == nil {
			t.Errorf("version %q: accepted", v)
		}
	}

	// A Distributed table in one of the run's databases.
	q := healthyTarget("24.8.14.39")
	q.answers["'Distributed'"] = [][]string{{"web-shop", "events_all"}}
	err := checkNativeTarget(context.Background(), q, dbs)
	if !errors.Is(err, ErrNativeSharded) || !strings.Contains(err.Error(), "web-shop.events_all") ||
		!strings.Contains(err.Error(), "one shard") || !strings.Contains(err.Error(), "logical") {
		t.Fatalf("distributed: %v", err)
	}
	var distributed string
	for _, a := range q.asked {
		if strings.Contains(a, "'Distributed'") {
			distributed = a
		}
	}
	if !strings.Contains(distributed, "'db1'") || !strings.Contains(distributed, "'web-shop'") {
		t.Fatalf("the Distributed check does not name the run's databases: %s", distributed)
	}

	// A cluster of this host with two shards.
	q = healthyTarget("25.8.33.6")
	q.answers["system.clusters"] = [][]string{{"analytics", "2"}}
	err = checkNativeTarget(context.Background(), q, dbs)
	if !errors.Is(err, ErrNativeSharded) || !strings.Contains(err.Error(), "analytics") || !strings.Contains(err.Error(), "2 shards") {
		t.Fatalf("clusters: %v", err)
	}

	// The Altinity operator's all-sharded alone does not refuse (R30); a
	// sharded cluster next to it does, and is named.
	q = healthyTarget("24.8.14.39")
	q.answers["system.clusters"] = [][]string{{"all-sharded", "2"}}
	if err := checkNativeTarget(context.Background(), q, dbs); err != nil {
		t.Fatalf("all-sharded alone: %v", err)
	}
	q.answers["system.clusters"] = [][]string{{"all-sharded", "2"}, {"events", "2"}}
	err = checkNativeTarget(context.Background(), q, dbs)
	if !errors.Is(err, ErrNativeSharded) || !strings.Contains(err.Error(), "events with 2 shards") || strings.Contains(err.Error(), "all-sharded") {
		t.Fatalf("all-sharded and a sharded cluster: %v", err)
	}
	// A Distributed table refuses even when all-sharded is the only cluster.
	q.answers["system.clusters"] = [][]string{{"all-sharded", "3"}}
	q.answers["'Distributed'"] = [][]string{{"db1", "all_events"}}
	if err := checkNativeTarget(context.Background(), q, dbs); !errors.Is(err, ErrNativeSharded) || !strings.Contains(err.Error(), "db1.all_events") {
		t.Fatalf("all-sharded and a Distributed table: %v", err)
	}

	// A check that cannot be made refuses the run.
	for _, frag := range []string{"version()", "'Distributed'", "system.clusters"} {
		q := healthyTarget("24.8.14.39")
		q.fail = map[string]error{frag: fmt.Errorf("ACCESS_DENIED")}
		if err := checkNativeTarget(context.Background(), q, dbs); err == nil || !strings.Contains(err.Error(), "ACCESS_DENIED") {
			t.Errorf("%s fails: %v", frag, err)
		}
	}
}

// TestNativeThrottle pins the query settings of the native statements (R29):
// put and get together stay under the endpoint's 200 requests a second per
// run, bursts included.
func TestNativeThrottle(t *testing.T) {
	asMap := func(settings []ch.Setting) map[string]string {
		m := map[string]string{}
		for _, s := range settings {
			if !s.Important {
				t.Errorf("%s is not important: a server that does not know it would run unthrottled", s.Key)
			}
			m[s.Key] = s.Value
		}
		return m
	}
	want := map[string]string{"s3_max_put_rps": "150", "s3_max_put_burst": "150", "s3_max_get_rps": "40", "s3_max_get_burst": "40"}
	if got := asMap(nativeBackupSettings); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("backup settings %v, want %v", got, want)
	}
	want = map[string]string{"s3_max_put_rps": "40", "s3_max_put_burst": "40", "s3_max_get_rps": "150", "s3_max_get_burst": "150"}
	if got := asMap(nativeRestoreSettings); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("restore settings %v, want %v", got, want)
	}
}

func TestNativeRunValidate(t *testing.T) {
	ok := testNativeRun()
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	incr := testNativeRun()
	incr.Base = &NativeBase{URL: "https://olympos-ingest.contoso.internal:9444/olympos/" + nrBaseID + "/", RunID: nrBaseID}
	if err := incr.validate(); err != nil {
		t.Fatal(err)
	}

	bad := map[string]func(*NativeRun){
		"run id upper case": func(n *NativeRun) { n.RunID = strings.ToUpper(n.RunID) },
		"run id not a uuid": func(n *NativeRun) { n.RunID = "run-1" },
		"url of another run": func(n *NativeRun) {
			n.URL = "https://olympos-ingest.contoso.internal:9444/olympos/" + nrBaseID + "/"
		},
		"url of another bucket":   func(n *NativeRun) { n.URL = "https://h:9444/backups/" + nrRunID + "/" },
		"url without slash":       func(n *NativeRun) { n.URL = strings.TrimSuffix(n.URL, "/") },
		"url with a query":        func(n *NativeRun) { n.URL += "?x=1" },
		"url with an empty query": func(n *NativeRun) { n.URL += "?" },
		"url with a fragment":     func(n *NativeRun) { n.URL += "#f" },
		"url with an escaped path": func(n *NativeRun) {
			n.URL = "https://h:9444/olympos%2F/olympos/" + nrRunID + "/"
		},
		"url with user info": func(n *NativeRun) { n.URL = "https://u:p@h:9444/olympos/" + nrRunID + "/" },
		"url not http":       func(n *NativeRun) { n.URL = "ftp://h/olympos/" + nrRunID + "/" },
		"no key":             func(n *NativeRun) { n.AccessKey = "" },
		"no secret":          func(n *NativeRun) { n.Secret = "" },
		"empty database":     func(n *NativeRun) { n.Databases = []string{"db1", ""} },
		"system database":    func(n *NativeRun) { n.Databases = []string{"system"} },
		"base is the run": func(n *NativeRun) {
			n.Base = &NativeBase{URL: n.URL, RunID: n.RunID}
		},
		"base url of another run": func(n *NativeRun) {
			n.Base = &NativeBase{URL: "https://olympos-ingest.contoso.internal:9444/olympos/" + nrRunID + "/", RunID: nrBaseID}
		},
		"base on another endpoint": func(n *NativeRun) {
			n.Base = &NativeBase{URL: "https://elsewhere:9444/olympos/" + nrBaseID + "/", RunID: nrBaseID}
		},
	}
	for name, mod := range bad {
		nr := testNativeRun()
		mod(&nr)
		err := nr.validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), nrSecret) {
			t.Errorf("%s: the error holds the secret: %v", name, err)
		}
	}
}

func TestNativeRunHidesSecret(t *testing.T) {
	nr := testNativeRun()
	for _, s := range []string{fmt.Sprint(nr), fmt.Sprintf("%v %+v %#v", nr, nr, nr), fmt.Sprint(&nr), nr.LogValue().String()} {
		if strings.Contains(s, nrSecret) {
			t.Fatalf("printed the secret: %s", s)
		}
	}
}

// TestOrphanResult: what a KILL on a new connection left decides whether
// the backup is reported as possibly still running (ErrNativeOrphan).
func TestOrphanResult(t *testing.T) {
	const why = "read system.backups: connection reset"
	for _, tc := range []struct {
		status string
		err    error
		orphan bool
		want   string
	}{
		{statusFailed, nil, false, "made it BACKUP_FAILED"},
		{statusCancelled, nil, false, "made it BACKUP_CANCELLED"},
		{statusCreated, nil, false, "although it was created"},
		{"", errors.New("dial: refused"), true, "failed: dial: refused"},
		{statusCreating, errors.New("timeout"), true, "failed: timeout"},
		{statusCreating, nil, true, `it is "CREATING_BACKUP"`},
		{"", nil, true, "not in system.backups"},
	} {
		err := orphanResult(why, nrRunID, tc.status, tc.err)
		if errors.Is(err, ErrNativeOrphan) != tc.orphan || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), why) {
			t.Errorf("status %q, error %v: %v", tc.status, tc.err, err)
		}
		// R41: an orphan's error names its query and the KILL that ends it.
		kill := "KILL QUERY WHERE query_id = 'olympos-backup-" + nrRunID + "' SYNC"
		if strings.Contains(err.Error(), kill) != tc.orphan {
			t.Errorf("status %q, error %v: %v", tc.status, tc.err, err)
		}
	}
}

// TestNativeEngine: the worker's side of the engine (backup.NativeEngine).
func TestNativeEngine(t *testing.T) {
	e := Engine{}
	for raw, want := range map[string]backup.NativeJob{
		`{"method":"native","databases":["b","a"]}`:             {Native: true, Databases: []string{"a", "b"}},
		`{"method":"native"}`:                                   {Native: true, Databases: []string{}},
		`{"method":"native","incremental":"weekly_full_daily"}`: {Native: true, Incremental: true, Databases: []string{}},
		`{"method":"logical"}`:                                  {Databases: []string{}},
		`{}`:                                                    {Databases: []string{}},
	} {
		got, err := e.NativeJob(json.RawMessage(raw))
		if err != nil || got.Native != want.Native || got.Incremental != want.Incremental || !slices.Equal(got.Databases, want.Databases) {
			t.Errorf("%s: %+v, %v", raw, got, err)
		}
	}
	if _, err := e.NativeJob(json.RawMessage(`{"method":"native","tables":["a.b"]}`)); err == nil {
		t.Error("native with tables is refused (R31)")
	}

	// The worker recognises a lost backup by backup.ErrNativeOrphan.
	err := orphanResult("lost", nrRunID, statusCreating, nil)
	if !errors.Is(err, ErrNativeOrphan) || !errors.Is(err, backup.ErrNativeOrphan) ||
		!strings.HasPrefix(err.Error(), "clickhouse: the native backup may still be running on the target") {
		t.Fatalf("orphan error: %v", err)
	}

	// The manifest records the settings the statement has, an
	// incremental's base too.
	for _, tc := range []struct{ so, base bool }{{false, false}, {true, false}, {false, true}} {
		so := tc.so
		nr := testNativeRun()
		nr.StructureOnly = so
		baseURL := ""
		if tc.base {
			nr.Base = &NativeBase{URL: strings.TrimSuffix(nr.URL, nrRunID+"/") + nrBaseID + "/", RunID: nrBaseID}
			baseURL = nr.Base.URL
		}
		stmt := backupStatement(nr)
		settings := statementSettings(nrRunID, so, baseURL)
		if _, ok := settings["base_backup"]; ok != tc.base {
			t.Errorf("base %v: settings %v", tc.base, settings)
		}
		if _, ok := settings["structure_only"]; ok != so {
			t.Errorf("structure only %v: settings %v", so, settings)
		}
		for k, v := range settings {
			if k == "id" {
				v = quoteString(v)
			}
			if !strings.Contains(stmt, k+" = "+v) {
				t.Errorf("setting %s = %s is not in %s", k, v, redactStatement(stmt))
			}
		}
	}
}

// databaseSizes counts the wanted tables of the wanted databases, and says
// nothing when it sees nothing: a user that sees no table must not make a
// large database look empty.
func TestDatabaseSizes(t *testing.T) {
	rows := map[string][][]string{"system.parts": {{"shop", "orders", "100"}, {"shop", "skipped", "7"}, {"other", "x", "9"}}}
	want := func(_, table string) bool { return table != "skipped" }
	got, err := databaseSizes(context.Background(), &fakeQuerier{answers: rows}, []string{"shop", "empty"}, want)
	if err != nil || len(got) != 2 || got["shop"] != 100 || got["empty"] != 0 {
		t.Fatalf("sizes %v, %v", got, err)
	}
	for name, answers := range map[string]map[string][][]string{"no table seen": nil, "all empty": {"system.parts": {{"shop", "orders", "0"}}}} {
		if got, err := databaseSizes(context.Background(), &fakeQuerier{answers: answers}, []string{"shop"}, nil); err != nil || got != nil {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

// nativeTargetState reads what the worker needs before the BACKUP: the
// bytes on disk of the run's databases' active parts (R39).
func TestNativeTargetState(t *testing.T) {
	q := &fakeQuerier{answers: map[string][][]string{"system.parts": {{"db1", "t", "214748364000"}, {"db1", "log", "800"}},
		// R41: the native backups that run on the server, by their query id.
		"system.processes": {{"olympos-backup-" + nrBaseID}, {"olympos-backup-" + nrRunID}, {"olympos-backup-NOT-A-RUN"}}}}
	got, err := nativeTargetState(context.Background(), q, []string{"db1", "web-shop"}, nrRunID, false)
	if err != nil || got.Bytes() != 200<<30 || len(got.Sizes) != 2 || got.Sizes["web-shop"] != 0 || !slices.Equal(got.Running, []string{nrBaseID}) {
		t.Fatalf("state %+v, %v", got, err)
	}
	if len(q.asked) != 2 || !strings.Contains(q.asked[0], "active") || !strings.Contains(q.asked[0], "database IN ('db1', 'web-shop')") ||
		!strings.Contains(q.asked[1], "startsWith(query_id, 'olympos-backup-')") {
		t.Fatalf("asked %q", q.asked)
	}
	// R44: the size counts the tables system.parts does not hold (Log,
	// StripeLog, Memory) from system.tables.
	if !strings.Contains(q.asked[0], "system.tables") || !strings.Contains(q.asked[0], "total_bytes") ||
		!strings.Contains(q.asked[0], "MergeTree") || !strings.Contains(q.asked[0], "engine != 'MaterializedView'") {
		t.Fatalf("the size leaves out the other tables: %s", q.asked[0])
	}
	// With ingest.maxRunBytes set the size is not needed: a backup user
	// without SELECT on system.parts can still back up.
	q = &fakeQuerier{answers: map[string][][]string{"system.processes": {{"olympos-backup-" + nrBaseID}}},
		fail: map[string]error{"system.parts": errors.New("ACCESS_DENIED")}}
	if got, err := nativeTargetState(context.Background(), q, []string{"db1"}, nrRunID, true); err != nil || got.Sizes != nil ||
		!slices.Equal(got.Running, []string{nrBaseID}) {
		t.Fatalf("size not readable: %+v %v, asked %q", got, err, q.asked)
	}
	for name, q := range map[string]*fakeQuerier{
		"unreadable": {answers: map[string][][]string{"system.parts": {{"db1", "t", "lots"}}}},
		"negative":   {answers: map[string][][]string{"system.parts": {{"db1", "t", "-1"}}}},
		"past 1 EiB": {answers: map[string][][]string{"system.parts": {{"db1", "t", "1152921504606846976"}, {"db1", "u", "1"}}}},
		"short row":  {answers: map[string][][]string{"system.parts": {{"1"}}}},
		"refused":    {fail: map[string]error{"system.parts": errors.New("ACCESS_DENIED")}},
	} {
		if _, err := nativeTargetState(context.Background(), q, []string{"db1"}, nrRunID, false); err == nil || !strings.Contains(err.Error(), "size of the databases") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Ending orphans is a clean-up: a process list that cannot be read does
	// not hold up the backup.
	q = &fakeQuerier{answers: map[string][][]string{"system.parts": {{"db1", "t", "1"}}}, fail: map[string]error{"system.processes": errors.New("ACCESS_DENIED")}}
	if got, err := nativeTargetState(context.Background(), q, []string{"db1"}, nrRunID, false); err != nil || got.Bytes() != 1 || len(got.Running) != 0 {
		t.Errorf("processes refused: %+v %v", got, err)
	}
}
