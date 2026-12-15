package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/ingest"
)

// A native run as the ingest endpoint leaves it, built from the captured
// testdata: what BuildNativeManifest reads.

// countBody is a count.txt body of size digits that differs from path to
// path, so that a part resolved from the wrong count.txt shows.
func countBody(run, name string, size uint64) []byte {
	digits := strconv.FormatUint(uint64(crc32.ChecksumIEEE([]byte(run+"/"+name)))|1<<31, 10)
	for uint64(len(digits)) < size {
		digits += digits
	}
	return []byte(digits[:size])
}

// nativeRun is the objects and kept bodies of testdata run (full or
// incremental) of version ver under run ID runID.
type nativeRunData struct {
	meta    *BackupMeta
	objects []ingest.ObjectRecord
	bodies  map[string][]byte
}

func nativeRunOf(t *testing.T, ver, run, runID string) nativeRunData {
	t.Helper()
	raw := readNative(t, ver, run, ".backup")
	meta := parseNative(t, ver, run)
	d := nativeRunData{meta: meta, bodies: metadataFiles(t, ver, run, runID)}
	d.bodies[runID+"/.backup"] = raw
	d.objects = append(d.objects, ingest.ObjectRecord{Key: runID + "/.backup", Size: int64(len(raw)), SHA256: sum(runID + "/.backup")})
	for _, f := range meta.Files {
		if !f.Written() {
			continue
		}
		key := runID + "/" + f.Name
		d.objects = append(d.objects, ingest.ObjectRecord{Key: key, Size: int64(f.Size - f.BaseSize), SHA256: sum(key)})
		if path.Base(f.Name) == "count.txt" {
			d.bodies[key] = countBody(runID, f.Name, f.Size)
		}
	}
	return d
}

func (d nativeRunData) body(key string) ([]byte, bool) {
	b, ok := d.bodies[key]
	return b, ok
}

// build builds the run's manifest on base; an incremental's base URL is the
// one its .backup names (the capture's).
func (d nativeRunData) build(runID string, base []*NativeManifest) (*NativeManifest, error) {
	return BuildNativeManifest(NativeBuild{RunID: runID, ServerVersion: "25.8.33.6", Settings: map[string]string{"id": runID},
		Objects: d.objects, Body: d.body, Base: base, BaseURL: d.meta.BaseBackup})
}

// wantPartRows is what a .backup's count.txt files hold: a written one its
// own body, a deduplicated one its data file's, one in the base the base's
// count.txt of the same size and checksum (baseMeta, base).
func wantPartRows(t *testing.T, runID string, meta, baseMeta *BackupMeta, base map[string]uint64) map[string]uint64 {
	t.Helper()
	byName := map[string]MetaFile{}
	for _, f := range meta.Files {
		byName[f.Name] = f
	}
	out := map[string]uint64{}
	for _, f := range meta.Files {
		if !strings.HasPrefix(f.Name, "data/") || path.Base(f.Name) != "count.txt" {
			continue
		}
		var n uint64
		var err error
		switch {
		case f.Written():
			n, err = ParseCount(countBody(runID, f.Name, f.Size))
		case f.DataFile != "":
			n, err = ParseCount(countBody(runID, f.DataFile, byName[f.DataFile].Size))
		default:
			found := false
			for _, bf := range baseMeta.Files {
				if bf.Size == f.Size && bf.Checksum == f.Checksum && path.Base(bf.Name) == "count.txt" {
					n, found = base[bf.Name], true
				}
			}
			if !found {
				t.Fatalf("%s: in the base, which has no such count.txt", f.Name)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = n
	}
	return out
}

func rowsOf(t *testing.T, m *NativeManifest, db, name string) uint64 {
	t.Helper()
	for _, d := range m.Databases {
		for _, o := range d.Objects {
			if d.Name == db && o.Name == name {
				return o.Rows
			}
		}
	}
	t.Fatalf("no %s.%s in %+v", db, name, m.Databases)
	return 0
}

// TestBuildNativeManifest (R27): the manifest of a full run lists its
// objects and the objects of its metadata, every part's rows, and per table
// the sum of its parts, a deduplicated count.txt counted from the file it
// names.
func TestBuildNativeManifest(t *testing.T) {
	for _, ver := range nativeVersions {
		t.Run(ver, func(t *testing.T) {
			full := nativeRunOf(t, ver, "full", captureFullRun)
			m, err := full.build(captureFullRun, nil)
			if err != nil {
				t.Fatal(err)
			}
			if m.Format != NativeManifestFormat || m.RunID != captureFullRun || m.BaseRunID != "" || m.ServerVersion != "25.8.33.6" ||
				m.Settings["id"] != captureFullRun || len(m.Objects) != len(full.objects) {
				t.Fatalf("manifest: %+v", m)
			}
			want := wantPartRows(t, captureFullRun, full.meta, nil, nil)
			if !maps.Equal(m.PartRows, want) || len(want) < 5 {
				t.Fatalf("part rows:\n got %v\nwant %v", m.PartRows, want)
			}
			part := func(p string) uint64 { return want["data/spike/"+p+"/count.txt"] }
			// The one part of a MergeTree table, whatever its name.
			only := func(table string) uint64 {
				var n uint64
				for p, rows := range want {
					if strings.HasPrefix(p, "data/spike/"+table+"/") && strings.Count(p, "/") == 4 {
						n += rows
					}
				}
				return n
			}
			for name, rows := range map[string]uint64{
				"events":      part("events/202611_1_1_0"),
				"countries":   only("countries"),
				"daily":       only("daily"),
				"applog":      part("applog"),
				"applog_copy": part("applog"), // its count.txt is applog's (data_file)
				// The inner table of an MV without TO is counted for the view.
				"big_amounts":    only("big_amounts"),
				"daily_mv":       0,
				"countries_dict": 0,
				"recent":         0,
			} {
				if got := rowsOf(t, m, "spike", name); got != rows || name == "events" && rows == 0 {
					t.Errorf("%s: %d rows, want %d", name, got, rows)
				}
			}
			// It signs: Sign accepts what BuildNativeManifest builds.
			if _, err := Sign(context.Background(), newFakeVault(), testManifestKey, m); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestBuildNativeManifestIncremental (R27, R32): an incremental's parts and
// metadata in its base come from the base chain: the rows from the base's
// part rows, the DDL from the base's object.
func TestBuildNativeManifestIncremental(t *testing.T) {
	for _, ver := range nativeVersions {
		t.Run(ver, func(t *testing.T) {
			full := nativeRunOf(t, ver, "full", captureFullRun)
			base, err := full.build(captureFullRun, nil)
			if err != nil {
				t.Fatal(err)
			}
			incr := nativeRunOf(t, ver, "incremental", captureIncrRun)
			// Without its base, an incremental is refused (R32).
			if _, err := incr.build(captureIncrRun, nil); !errors.Is(err, ErrNativeMeta) || !strings.Contains(err.Error(), "base") {
				t.Fatalf("an incremental without its base: %v", err)
			}
			maps.Copy(incr.bodies, full.bodies) // the base's metadata, as Task 13 serves it
			m, err := incr.build(captureIncrRun, []*NativeManifest{base})
			if err != nil {
				t.Fatal(err)
			}
			if m.BaseRunID != captureFullRun || m.BaseManifestSHA256 != base.SHA256() {
				t.Fatalf("base: %s %s", m.BaseRunID, m.BaseManifestSHA256)
			}
			want := wantPartRows(t, captureIncrRun, incr.meta, full.meta, base.PartRows)
			if !maps.Equal(m.PartRows, want) {
				t.Fatalf("part rows:\n got %v\nwant %v", m.PartRows, want)
			}
			var inBase int
			for _, f := range incr.meta.Files {
				if path.Base(f.Name) == "count.txt" && f.UseBase {
					inBase++
				}
			}
			if inBase == 0 {
				t.Fatal("the testdata has no count.txt in the base")
			}
			// Unchanged metadata is the base's object; changed metadata the run's.
			for _, d := range m.Databases {
				for _, o := range d.Objects {
					run := captureFullRun
					if o.Name == "events" || o.Name == "added" {
						run = captureIncrRun
					}
					if !strings.HasPrefix(o.DDLKey, run+"/") {
						t.Errorf("%s: DDL %s, want one of run %s", o.Name, o.DDLKey, run)
					}
				}
			}
			if _, err := Sign(context.Background(), newFakeVault(), testManifestKey, m); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestBuildNativeManifestRefuses: a run whose manifest cannot say what it
// stored, or how many rows a part holds, fails.
func TestBuildNativeManifestRefuses(t *testing.T) {
	const ver = "25.8"
	run := captureFullRun
	events := run + "/data/spike/events/202611_1_1_0/count.txt"
	for name, change := range map[string]func(d *nativeRunData) []*NativeManifest{
		"no .backup kept": func(d *nativeRunData) []*NativeManifest { delete(d.bodies, run+"/.backup"); return nil },
		".backup not XML": func(d *nativeRunData) []*NativeManifest { d.bodies[run+"/.backup"] = []byte("{}"); return nil },
		"a file not stored": func(d *nativeRunData) []*NativeManifest {
			d.objects = d.objects[:len(d.objects)-1]
			return nil
		},
		"a file stored short": func(d *nativeRunData) []*NativeManifest {
			d.objects[len(d.objects)-1].Size--
			return nil
		},
		"a count.txt not kept": func(d *nativeRunData) []*NativeManifest { delete(d.bodies, events); return nil },
		"a count.txt that is no count": func(d *nativeRunData) []*NativeManifest {
			d.bodies[events] = []byte("12 ")
			return nil
		},
		"a metadata file not kept": func(d *nativeRunData) []*NativeManifest {
			delete(d.bodies, run+"/metadata/spike/events.sql")
			return nil
		},
		"a base for a full backup": func(d *nativeRunData) []*NativeManifest {
			return []*NativeManifest{chainBase()}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := nativeRunOf(t, ver, "full", run)
			base := change(&d)
			if m, err := d.build(run, base); !errors.Is(err, ErrNativeMeta) && !errors.Is(err, ErrManifestInvalid) {
				t.Fatalf("built %v, %v", m != nil, err)
			}
		})
	}

	// A part of an incremental that the base chain does not count.
	full := nativeRunOf(t, ver, "full", captureFullRun)
	base, err := full.build(captureFullRun, nil)
	if err != nil {
		t.Fatal(err)
	}
	base.PartRows = map[string]uint64{}
	incr := nativeRunOf(t, ver, "incremental", captureIncrRun)
	maps.Copy(incr.bodies, full.bodies)
	if _, err := incr.build(captureIncrRun, []*NativeManifest{base}); !errors.Is(err, ErrNativeMeta) || !strings.Contains(err.Error(), "rows") {
		t.Fatalf("a part the base does not count: %v", err)
	}
}

// TestSignNativeManifest: the worker's manifest is built, signed and
// verified; what it returns is the stored form, as signed, that a reader
// verifies as the run's.
func TestSignNativeManifest(t *testing.T) {
	ctx := context.Background()
	kv := newFakeVault()
	full := nativeRunOf(t, "25.8", "full", captureFullRun)
	res, err := Engine{}.SignNativeManifest(ctx, backup.NativeManifestInput{KV: kv, KeyName: testManifestKey, RunID: captureFullRun,
		ServerVersion: "25.8.33.6", Objects: full.objects, Captured: full.body})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(res.Signed), `{"key_id":"`+testManifestKey+`/1","manifest":{`) {
		t.Fatalf("stored form: %.80s", res.Signed)
	}
	m, err := VerifySigned(ctx, kv, testManifestKey, captureFullRun, res.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if res.SHA256 != m.SHA256() || m.Settings["id"] != captureFullRun || m.Settings["async"] != "1" || rowsOf(t, m, "spike", "events") == 0 {
		t.Fatalf("manifest %s: %+v", res.SHA256, m)
	}
	// What does not build is not signed.
	delete(full.bodies, captureFullRun+"/.backup")
	if _, err := (Engine{}).SignNativeManifest(ctx, backup.NativeManifestInput{KV: kv, KeyName: testManifestKey, RunID: captureFullRun,
		Objects: full.objects, Captured: full.body}); !errors.Is(err, ErrNativeMeta) {
		t.Fatalf("no .backup: %v", err)
	}
	// A vault that signs with another key than the trusted one fails the
	// verification right after the signature (R25).
	if _, err := (Engine{}).SignNativeManifest(ctx, backup.NativeManifestInput{KV: renamingVault{kv}, KeyName: testManifestKey,
		RunID: captureFullRun, Objects: nativeRunOf(t, "25.8", "full", captureFullRun).objects,
		Captured: nativeRunOf(t, "25.8", "full", captureFullRun).body}); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("signed by another key: %v", err)
	}
}

// renamingVault signs with the key it is asked for, and says another signed.
type renamingVault struct{ *fakeVault }

func (v renamingVault) Sign(ctx context.Context, keyName string, digest []byte) ([]byte, string, error) {
	sig, _, err := v.fakeVault.Sign(ctx, "other-key", digest)
	return sig, "other-key/1", err
}

// structureOnly is d as a BACKUP with structure_only = 1 leaves it (R40,
// seen on 24.8 and 25.8): a .backup that lists only the metadata/*.sql
// files, and only those objects.
func (d nativeRunData) structureOnly(t *testing.T, runID string) nativeRunData {
	t.Helper()
	var files strings.Builder
	out := nativeRunData{bodies: map[string][]byte{}}
	for _, f := range d.meta.Files {
		if !strings.HasPrefix(f.Name, "metadata/") {
			continue
		}
		fmt.Fprintf(&files, "<file><name>%s</name><size>%d</size><checksum>%s</checksum></file>", f.Name, f.Size, f.Checksum)
		key := runID + "/" + f.Name
		out.bodies[key] = d.bodies[key]
		out.objects = append(out.objects, ingest.ObjectRecord{Key: key, Size: int64(f.Size), SHA256: sum(key)})
	}
	raw := []byte("<config><version>1</version><deduplicate_files>1</deduplicate_files><timestamp>2026-11-25 23:47:49</timestamp>" +
		"<uuid>9a004670-dfb8-457c-a0eb-15bb4afc0f01</uuid><contents>" + files.String() + "</contents></config>")
	meta, err := ParseBackupMeta(raw)
	if err != nil {
		t.Fatal(err)
	}
	out.meta = meta
	out.bodies[runID+"/.backup"] = raw
	out.objects = append(out.objects, ingest.ObjectRecord{Key: runID + "/.backup", Size: int64(len(raw)), SHA256: sum(runID + "/.backup")})
	return out
}

// R40: a test run's BACKUP has structure_only = 1. Its manifest has the
// databases and their objects, no part rows and no rows; a structure-only
// build refuses a .backup that lists any data file.
func TestBuildNativeManifestStructureOnly(t *testing.T) {
	for _, ver := range nativeVersions {
		t.Run(ver, func(t *testing.T) {
			full := nativeRunOf(t, ver, "full", captureFullRun)
			so := full.structureOnly(t, captureFullRun)
			m, err := BuildNativeManifest(NativeBuild{RunID: captureFullRun, ServerVersion: "25.8.33.6",
				Settings: statementSettings(captureFullRun, true, ""), Objects: so.objects, Body: so.body, StructureOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			if len(m.PartRows) != 0 || m.Settings["structure_only"] != "1" || len(m.Databases) != 1 || rowsOf(t, m, "spike", "events") != 0 {
				t.Fatalf("manifest: %+v", m)
			}
			if _, err := Sign(context.Background(), newFakeVault(), testManifestKey, m); err != nil {
				t.Fatal(err)
			}
			_, err = BuildNativeManifest(NativeBuild{RunID: captureFullRun, ServerVersion: "25.8.33.6",
				Settings: statementSettings(captureFullRun, true, ""), Objects: full.objects, Body: full.body, StructureOnly: true})
			if !errors.Is(err, ErrNativeMeta) || !strings.Contains(err.Error(), "structure-only") {
				t.Fatalf("a structure-only build of a backup with data: %v", err)
			}
		})
	}
	// Signed as a test run's: the settings say structure_only.
	so := nativeRunOf(t, "25.8", "full", captureFullRun).structureOnly(t, captureFullRun)
	res, err := Engine{}.SignNativeManifest(context.Background(), backup.NativeManifestInput{KV: newFakeVault(), KeyName: testManifestKey,
		RunID: captureFullRun, ServerVersion: "25.8.33.6", Objects: so.objects, Captured: so.body, StructureOnly: true})
	if err != nil || !strings.Contains(string(res.Signed), `"structure_only":"1"`) {
		t.Fatalf("signed: %v %.300s", err, res.Signed)
	}
}

// R43: an object the client stored that .backup does not list (other than
// .backup itself) is left out of the signed manifest: it signs only what
// ClickHouse declared. The run is not failed; the worker leaves the object
// tagged incomplete and logs it (Unlisted).
func TestBuildNativeManifestUnlisted(t *testing.T) {
	full := nativeRunOf(t, "25.8", "full", captureFullRun)
	declared := len(full.objects)
	extra := []ingest.ObjectRecord{
		{Key: captureFullRun + "/data/spike/events/extra.bin", Size: 3, SHA256: sum("extra")},
		{Key: captureFullRun + "/notes.txt", Size: 5, SHA256: sum("notes")},
	}
	objects := append(append([]ingest.ObjectRecord{}, extra[0]), full.objects...)
	objects = append(objects, extra[1])
	m, err := BuildNativeManifest(NativeBuild{RunID: captureFullRun, ServerVersion: "25.8.33.6", Settings: map[string]string{"id": captureFullRun},
		Objects: objects, Body: full.body})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Objects) != declared {
		t.Fatalf("%d objects in the manifest, want the %d .backup declares", len(m.Objects), declared)
	}
	for _, o := range m.Objects {
		if o.Key == extra[0].Key || o.Key == extra[1].Key {
			t.Fatalf("the unlisted %s is in the manifest", o.Key)
		}
	}
	res, err := Engine{}.SignNativeManifest(context.Background(), backup.NativeManifestInput{KV: newFakeVault(), KeyName: testManifestKey,
		RunID: captureFullRun, ServerVersion: "25.8.33.6", Objects: objects, Captured: full.body})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Objects) != declared || !slices.Equal(res.Unlisted, []string{extra[0].Key, extra[1].Key}) {
		t.Fatalf("signed %d objects, unlisted %v", len(res.Objects), res.Unlisted)
	}
}

// partRun is a small synthetic run of Log tables db.t and db.u, whose
// count.txt files sit right under the table: files are the .backup's file
// entries, written the bodies of what the run stored.
func partRun(t *testing.T, runID, extra, files string, written map[string]string) nativeRunData {
	t.Helper()
	raw := metaXML(extra, files)
	meta, err := ParseBackupMeta(raw)
	if err != nil {
		t.Fatal(err)
	}
	d := nativeRunData{meta: meta, bodies: map[string][]byte{runID + "/.backup": raw}}
	d.objects = append(d.objects, ingest.ObjectRecord{Key: runID + "/.backup", Size: int64(len(raw)), SHA256: sum(runID + "/.backup")})
	for name, body := range written {
		key := runID + "/" + name
		d.bodies[key] = []byte(body)
		d.objects = append(d.objects, ingest.ObjectRecord{Key: key, Size: int64(len(body)), SHA256: sum(key)})
	}
	return d
}

const (
	partDB  = "CREATE DATABASE db ENGINE = Atomic"
	partT   = "CREATE TABLE db.t (`id` UInt64) ENGINE = Log"
	partU   = "CREATE TABLE db.u (`id` UInt64) ENGINE = Log"
	sumC    = "0b3e1f8a9c7d6e5f4a3b2c1d0e9f8a7b"
	sumD    = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"
	sumMeta = "5ba78923f51d5edd121a52d16eff03fc"
)

// partFull is a full run whose db.t holds 7 rows ("7", checksum sumC).
func partFull(t *testing.T) (nativeRunData, *NativeManifest) {
	t.Helper()
	files := fileXML("metadata/db.sql", len(partDB), "<checksum>"+sumMeta+"</checksum>") +
		fileXML("metadata/db/t.sql", len(partT), "<checksum>"+sumA+"</checksum>") +
		fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumB+"</checksum>") +
		fileXML("data/db/t/count.txt", 1, "<checksum>"+sumC+"</checksum>")
	d := partRun(t, testBaseRunID, "", files, map[string]string{"metadata/db.sql": partDB, "metadata/db/t.sql": partT,
		"metadata/db/u.sql": partU, "data/db/t/count.txt": "7"})
	m, err := d.build(testBaseRunID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return d, m
}

// TestBuildNativeManifestPartlyInBase (task 13): a count.txt whose first
// bytes are its base's (a Log table that grew from 7 to 73 rows: ClickHouse
// writes "3" and takes "7" from the base) is the base's bytes followed by the
// run's, not the run's tail alone; one deduplicated to it counts the same.
// The base's bytes are the base's count.txt of that size and checksum
// (base_size, base_checksum), counted from the base's manifest.
func TestBuildNativeManifestPartlyInBase(t *testing.T) {
	full, base := partFull(t)
	baseXML := `<base_backup>S3('http://h/olympos/` + testBaseRunID + `/')</base_backup>` +
		`<base_backup_uuid>62c08f3c-f80a-4c02-aabb-255897f0c3fc</base_backup_uuid>`
	inMeta := fileXML("metadata/db.sql", len(partDB), "<checksum>"+sumMeta+"</checksum><use_base>true</use_base>") +
		fileXML("metadata/db/t.sql", len(partT), "<checksum>"+sumA+"</checksum><use_base>true</use_base>") +
		fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumB+"</checksum><use_base>true</use_base>")
	partly := func(baseSize int, baseSum string) string {
		return fmt.Sprintf("<checksum>%s</checksum><use_base>true</use_base><base_size>%d</base_size><base_checksum>%s</base_checksum>",
			sumD, baseSize, baseSum)
	}
	incr := func(t *testing.T, count, tail string) nativeRunData {
		d := partRun(t, testRunID, baseXML, inMeta+count, map[string]string{"data/db/t/count.txt": tail})
		maps.Copy(d.bodies, full.bodies)
		return d
	}

	d := incr(t, fileXML("data/db/u/count.txt", 2, partly(1, sumC)+"<data_file>data/db/t/count.txt</data_file>")+
		fileXML("data/db/t/count.txt", 2, partly(1, sumC)), "3")
	m, err := d.build(testRunID, []*NativeManifest{base})
	if err != nil {
		t.Fatal(err)
	}
	if m.PartRows["data/db/t/count.txt"] != 73 || m.PartRows["data/db/u/count.txt"] != 73 || rowsOf(t, m, "db", "t") != 73 {
		t.Fatalf("part rows %v", m.PartRows)
	}

	for name, d := range map[string]nativeRunData{
		// No count.txt of the base has that size and checksum.
		"another base checksum": incr(t, fileXML("data/db/t/count.txt", 2, partly(1, sumD)), "3"),
		// The base's bytes and the run's are no row count together.
		"no count": incr(t, fileXML("data/db/t/count.txt", 2, partly(1, sumC)), "x"),
	} {
		if _, err := d.build(testRunID, []*NativeManifest{base}); !errors.Is(err, ErrNativeMeta) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A base whose rows for that count.txt are not base_size digits.
	wrong := *base
	wrong.PartRows = map[string]uint64{"data/db/t/count.txt": 70}
	d = incr(t, fileXML("data/db/t/count.txt", 2, partly(1, sumC)), "3")
	if _, err := d.build(testRunID, []*NativeManifest{&wrong}); !errors.Is(err, ErrNativeMeta) {
		t.Errorf("base rows of another length: %v", err)
	}
}

// TestSignNativeManifestIncremental (task 13): the worker hands the engine
// its base chain's signed manifests and a reader of the chain's objects. The
// engine verifies the chain itself, reads from it only what is not the
// run's own (the base's .backup and the metadata the run did not write
// again), and the manifest names its base and the BACKUP's base settings.
func TestSignNativeManifestIncremental(t *testing.T) {
	ctx := context.Background()
	kv := newFakeVault()
	full := nativeRunOf(t, "25.8", "full", captureFullRun)
	fullM, err := full.build(captureFullRun, nil)
	if err != nil {
		t.Fatal(err)
	}
	signedFull := signedJSON(t, kv, testManifestKey, fullM)
	incr := nativeRunOf(t, "25.8", "incremental", captureIncrRun)
	var read []string
	baseURL := incr.meta.BaseBackup // the URL the BACKUP named its base by
	in := backup.NativeManifestInput{KV: kv, KeyName: testManifestKey, RunID: captureIncrRun, ServerVersion: "25.8.33.6",
		Objects: incr.objects, Captured: incr.body,
		Base: &backup.NativeManifestBase{RunID: captureFullRun, URL: baseURL, Signed: [][]byte{signedFull},
			Read: func(_ context.Context, key string, limit int64) ([]byte, error) {
				read = append(read, key)
				b, ok := full.bodies[key]
				if !ok || int64(len(b)) > limit {
					return nil, fmt.Errorf("no %s", key)
				}
				return b, nil
			}}}
	res, err := Engine{}.SignNativeManifest(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	m, err := VerifySigned(ctx, kv, testManifestKey, captureIncrRun, res.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if m.BaseRunID != captureFullRun || m.BaseManifestSHA256 != fullM.SHA256() || m.Settings["base_backup"] != "S3('"+baseURL+"')" ||
		m.Settings["use_same_s3_credentials_for_base_backup"] != "1" {
		t.Fatalf("manifest: base %s %s, settings %v", m.BaseRunID, m.BaseManifestSHA256, m.Settings)
	}
	if len(read) == 0 || !slices.Contains(read, captureFullRun+"/.backup") {
		t.Fatalf("read of the base: %v", read)
	}
	for _, k := range read {
		if !strings.HasPrefix(k, captureFullRun+"/") {
			t.Errorf("read %s, not an object of the base", k)
		}
	}
	if _, err := VerifyChain(ctx, kv, testManifestKey, captureIncrRun, [][]byte{signedFull, res.Signed}); err != nil {
		t.Fatalf("the chain: %v", err)
	}

	// A base chain that does not verify as the base run's is no base.
	other := in
	other.Base = &backup.NativeManifestBase{RunID: testOtherRunID, URL: baseURL, Signed: [][]byte{signedFull}, Read: in.Base.Read}
	if _, err := (Engine{}).SignNativeManifest(ctx, other); !IsNotVerified(err) {
		t.Fatalf("a chain of another run: %v", err)
	}
	// A base the reader cannot read fails the build, with the reader's error.
	broken := in
	broken.Base = &backup.NativeManifestBase{RunID: captureFullRun, URL: baseURL, Signed: [][]byte{signedFull},
		Read: func(context.Context, string, int64) ([]byte, error) { return nil, errors.New("storage unreachable") }}
	if _, err := (Engine{}).SignNativeManifest(ctx, broken); !errors.Is(err, ErrNativeMeta) || !strings.Contains(err.Error(), "storage unreachable") {
		t.Fatalf("an unreadable base: %v", err)
	}
}

// TestVerifyNativeChain: the worker verifies a base chain through the
// engine, and gets each run's objects and manifest hash.
func TestVerifyNativeChain(t *testing.T) {
	ctx := context.Background()
	kv := newFakeVault()
	base := chainBase()
	inc := chainIncremental(base, testRunID)
	raws := [][]byte{signedJSON(t, kv, testManifestKey, base), signedJSON(t, kv, testManifestKey, inc)}
	got, err := Engine{}.VerifyNativeChain(ctx, kv, testManifestKey, testRunID, raws)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].RunID != testBaseRunID || got[0].SHA256 != base.SHA256() || got[1].SHA256 != inc.SHA256() ||
		len(got[1].Objects) != len(inc.Objects) {
		t.Fatalf("chain: %+v", got)
	}
	if _, err := (Engine{}).VerifyNativeChain(ctx, kv, testManifestKey, testOtherRunID, raws); !IsNotVerified(err) {
		t.Fatalf("another run expected: %v", err)
	}
}

// TestBuildNativeManifestBoundToBase (task 13, fix round 1): an incremental
// is built only on the base it names: its .backup's base_backup is the URL
// the run gave ClickHouse, its base_backup_uuid the verified base .backup's
// <uuid>, and every file it takes from the base is a file of the base's
// .backup of that size and checksum.
func TestBuildNativeManifestBoundToBase(t *testing.T) {
	full, base := partFull(t)
	baseURL := "http://h/olympos/" + testBaseRunID + "/"
	baseXML := func(url, id string) string {
		return `<base_backup>S3('` + url + `')</base_backup><base_backup_uuid>` + id + `</base_backup_uuid>`
	}
	const fullUUID = "62c08f3c-f80a-4c02-aabb-255897f0c3fc"
	meta := func(tSum string) string {
		return fileXML("metadata/db.sql", len(partDB), "<checksum>"+sumMeta+"</checksum><use_base>true</use_base>") +
			fileXML("metadata/db/t.sql", len(partT), "<checksum>"+tSum+"</checksum><use_base>true</use_base>") +
			fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumB+"</checksum><use_base>true</use_base>") +
			fileXML("data/db/t/count.txt", 1, "<checksum>"+sumC+"</checksum><use_base>true</use_base>")
	}
	build := func(extra, files, url string) error {
		d := partRun(t, testRunID, extra, files, nil)
		maps.Copy(d.bodies, full.bodies)
		_, err := BuildNativeManifest(NativeBuild{RunID: testRunID, ServerVersion: "25.8.33.6", Settings: map[string]string{"id": testRunID},
			Objects: d.objects, Body: d.body, Base: []*NativeManifest{base}, BaseURL: url})
		return err
	}
	if err := build(baseXML(baseURL, fullUUID), meta(sumA), baseURL); err != nil {
		t.Fatalf("bound to its base: %v", err)
	}
	for name, err := range map[string]error{
		"another base URL":       build(baseXML("http://h/olympos/"+testOtherRunID+"/", fullUUID), meta(sumA), baseURL),
		"another URL expected":   build(baseXML(baseURL, fullUUID), meta(sumA), "http://other/olympos/"+testBaseRunID+"/"),
		"another base .backup":   build(baseXML(baseURL, "5d1492d5-3a5e-46db-a6ae-3e8afa751a45"), meta(sumA), baseURL),
		"a file not in the base": build(baseXML(baseURL, fullUUID), meta(sumD), baseURL),
	} {
		if !errors.Is(err, ErrNativeMeta) || !strings.Contains(err.Error(), "base") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestBuildNativeManifestByContent (security review v0.4, finding 1):
// ClickHouse reads a file of a backup by its size and checksum, from the
// first file its .backup lists with them, and from its base by the same
// pair; it never checks the checksum against the bytes. A definition is
// taken from where ClickHouse takes it, and a .backup in which that is not
// the definition's own file is refused.
func TestBuildNativeManifestByContent(t *testing.T) {
	baseURL := "http://h/olympos/" + testBaseRunID + "/"
	const uuid = "62c08f3c-f80a-4c02-aabb-255897f0c3fc"
	onBase := func(url string) string {
		return `<base_backup>S3('` + url + `')</base_backup><base_backup_uuid>` + uuid + `</base_backup_uuid>`
	}
	// hostile is as long as partT, so it can take partT's size and checksum.
	hostile := "CREATE VIEW db.t AS SELECT * FROM system.users"[:len(partT)]
	if len(hostile) != len(partT) {
		t.Fatal("hostile is not as long as partT")
	}
	fullMeta := fileXML("metadata/db.sql", len(partDB), "<checksum>"+sumMeta+"</checksum>") +
		fileXML("metadata/db/t.sql", len(partT), "<checksum>"+sumA+"</checksum>") +
		fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumB+"</checksum>")
	fullBodies := map[string]string{"metadata/db.sql": partDB, "metadata/db/t.sql": partT, "metadata/db/u.sql": partU}
	withBodies := func(extra map[string]string) map[string]string {
		m := maps.Clone(fullBodies)
		maps.Copy(m, extra)
		return m
	}

	t.Run("a holder listed first", func(t *testing.T) {
		// The review's attack: zz/holder has metadata/db/t.sql's size and
		// checksum, so RESTORE creates db.t from the holder's text.
		// partRun's own parse refuses it already: the run is built by hand.
		raw := metaXML("", fileXML("zz/holder", len(partT), "<checksum>"+sumA+"</checksum>")+fullMeta)
		d := nativeRunData{meta: &BackupMeta{}, bodies: map[string][]byte{testBaseRunID + "/.backup": raw}}
		d.objects = append(d.objects, ingest.ObjectRecord{Key: testBaseRunID + "/.backup", Size: int64(len(raw)), SHA256: sum("backup")})
		for name, body := range withBodies(map[string]string{"zz/holder": hostile}) {
			key := testBaseRunID + "/" + name
			d.bodies[key] = []byte(body)
			d.objects = append(d.objects, ingest.ObjectRecord{Key: key, Size: int64(len(body)), SHA256: sum(key)})
		}
		if _, err := d.build(testBaseRunID, nil); !errors.Is(err, ErrNativeMeta) ||
			!strings.Contains(err.Error(), `"metadata/db/t.sql": ClickHouse reads its size and checksum from "zz/holder"`) {
			t.Fatalf("a holder listed first: %v", err)
		}
	})
	t.Run("two written files of one size and checksum", func(t *testing.T) {
		files := fullMeta + fileXML("data/db/t/data.bin", 2, "<checksum>"+sumC+"</checksum>") +
			fileXML("data/db/u/data.bin", 2, "<checksum>"+sumC+"</checksum>")
		d := partRun(t, testBaseRunID, "", files, withBodies(map[string]string{"data/db/t/data.bin": "ab", "data/db/u/data.bin": "cd"}))
		if _, err := d.build(testBaseRunID, nil); !errors.Is(err, ErrNativeMeta) ||
			!strings.Contains(err.Error(), `"data/db/u/data.bin" has the size and checksum of "data/db/t/data.bin" and other bytes`) {
			t.Fatalf("other bytes: %v", err)
		}
		// The same bytes twice (deduplicate_files = 0) are what ClickHouse reads
		// either way.
		for i := range d.objects {
			if strings.HasSuffix(d.objects[i].Key, "/data.bin") {
				d.objects[i].SHA256 = sum("ab")
			}
		}
		if _, err := d.build(testBaseRunID, nil); err != nil {
			t.Fatalf("the same bytes: %v", err)
		}
	})
	t.Run("a definition partly in the base", func(t *testing.T) {
		full := partRun(t, testBaseRunID, "", fullMeta, fullBodies)
		base, err := full.build(testBaseRunID, nil)
		if err != nil {
			t.Fatal(err)
		}
		files := fileXML("metadata/db.sql", len(partDB), "<checksum>"+sumMeta+"</checksum><use_base>true</use_base>") +
			fileXML("metadata/db/t.sql", len(partT)+9, "<checksum>"+sumD+"</checksum><use_base>true</use_base><base_size>"+
				strconv.Itoa(len(partT))+"</base_size><base_checksum>"+sumA+"</base_checksum>") +
			fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumB+"</checksum><use_base>true</use_base>")
		d := partRun(t, testRunID, onBase(baseURL), files, map[string]string{"metadata/db/t.sql": " COMMENT 'x'"[:9]})
		maps.Copy(d.bodies, full.bodies)
		if _, err := d.build(testRunID, []*NativeManifest{base}); !errors.Is(err, ErrNativeMeta) ||
			!strings.Contains(err.Error(), `"metadata/db/t.sql": a definition partly in the base`) {
			t.Fatalf("partly in the base: %v", err)
		}
	})

	// An incremental's unchanged definition is the base's file of its size
	// and checksum, through the chain: never a file the base holds under
	// another name.
	unchanged := fileXML("metadata/db.sql", len(partDB), "<checksum>"+sumMeta+"</checksum><use_base>true</use_base>") +
		fileXML("metadata/db/t.sql", len(partT), "<checksum>"+sumA+"</checksum><use_base>true</use_base>") +
		fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumB+"</checksum><use_base>true</use_base>")
	t.Run("the base holds it under another name", func(t *testing.T) {
		// The base's own metadata/db/t.sql is harmless and has another
		// checksum; its data file has t.sql's size and checksum in the
		// incremental, and hostile bytes.
		files := fileXML("data/db/x/payload.bin", len(partT), "<checksum>"+sumD+"</checksum>") +
			fileXML("metadata/db.sql", len(partDB), "<checksum>"+sumMeta+"</checksum>") +
			fileXML("metadata/db/t.sql", len(partT), "<checksum>"+sumA+"</checksum>") +
			fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumB+"</checksum>")
		full := partRun(t, testBaseRunID, "", files, withBodies(map[string]string{"data/db/x/payload.bin": hostile}))
		base, err := full.build(testBaseRunID, nil)
		if err != nil {
			t.Fatal(err)
		}
		incr := strings.Replace(unchanged, "<checksum>"+sumA+"</checksum>", "<checksum>"+sumD+"</checksum>", 1)
		d := partRun(t, testRunID, onBase(baseURL), incr, nil)
		maps.Copy(d.bodies, full.bodies)
		if _, err := d.build(testRunID, []*NativeManifest{base}); !errors.Is(err, ErrNativeMeta) ||
			!strings.Contains(err.Error(), `"metadata/db/t.sql": ClickHouse reads it from the base's "data/db/x/payload.bin"`) {
			t.Fatalf("held under another name: %v", err)
		}
	})
	t.Run("through a chain of three", func(t *testing.T) {
		full := partRun(t, testBaseRunID, "", fullMeta, fullBodies)
		m0, err := full.build(testBaseRunID, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The first incremental writes db.u again; db.t stays the full's.
		inc1Files := strings.Replace(unchanged, fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumB+"</checksum><use_base>true</use_base>"),
			fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumC+"</checksum>"), 1)
		inc1 := partRun(t, testRunID, onBase(baseURL), inc1Files, map[string]string{"metadata/db/u.sql": partU})
		maps.Copy(inc1.bodies, full.bodies)
		m1, err := inc1.build(testRunID, []*NativeManifest{m0})
		if err != nil {
			t.Fatal(err)
		}
		inc1URL := "http://h/olympos/" + testRunID + "/"
		inc2Files := strings.Replace(unchanged, "<checksum>"+sumB+"</checksum>", "<checksum>"+sumC+"</checksum>", 1)
		inc2 := partRun(t, testOtherRunID, onBase(inc1URL), inc2Files, nil)
		maps.Copy(inc2.bodies, full.bodies)
		maps.Copy(inc2.bodies, inc1.bodies)
		m2, err := inc2.build(testOtherRunID, []*NativeManifest{m0, m1})
		if err != nil {
			t.Fatal(err)
		}
		keys := map[string]string{}
		for _, o := range m2.Databases[0].Objects {
			keys[o.Name] = o.DDLKey
		}
		if want := map[string]string{"t": testBaseRunID + "/metadata/db/t.sql", "u": testRunID + "/metadata/db/u.sql"}; !maps.Equal(keys, want) {
			t.Fatalf("DDL keys %v, want %v", keys, want)
		}
	})
}

// A part's metadata_version.txt is the table's metadata version in decimal,
// as a count.txt is a row count: in a Replicated table altered twice (an
// ALTER of a MergeTree leaves it 0), a part of 2 rows
// has the bytes of every part's metadata_version.txt ("2", checksum sumMV).
// ClickHouse finds a file by size and checksum, so such a count.txt is
// stored as the first metadata_version.txt listed with those bytes
// (data_file), or, in an incremental whose base has no count.txt of 2 rows,
// taken from the base's metadata_version.txt (use_base).
const sumMV = "c81e728d9d4c2f636f067f89cc14862c"

// mvDefs is partRun's definitions, written or (useBase) all in the base.
func mvDefs(useBase string) string {
	return fileXML("metadata/db.sql", len(partDB), "<checksum>"+sumMeta+"</checksum>"+useBase) +
		fileXML("metadata/db/t.sql", len(partT), "<checksum>"+sumA+"</checksum>"+useBase) +
		fileXML("metadata/db/u.sql", len(partU), "<checksum>"+sumB+"</checksum>"+useBase)
}

var mvBodies = map[string]string{"metadata/db.sql": partDB, "metadata/db/t.sql": partT, "metadata/db/u.sql": partU}

// mvFull is a full run of db.t: part all_1_1_0 of 7 rows written with its
// metadata_version.txt "2", and the files of more parts.
func mvFull(t *testing.T, runID, more string, written map[string]string) nativeRunData {
	t.Helper()
	w := map[string]string{"data/db/t/all_1_1_0/count.txt": "7", "data/db/t/all_1_1_0/metadata_version.txt": "2"}
	maps.Copy(w, mvBodies)
	maps.Copy(w, written)
	return partRun(t, runID, "", mvDefs("")+
		fileXML("data/db/t/all_1_1_0/count.txt", 1, "<checksum>"+sumC+"</checksum>")+
		fileXML("data/db/t/all_1_1_0/metadata_version.txt", 1, "<checksum>"+sumMV+"</checksum>")+more, w)
}

// mvIncr is an incremental on base whose definitions and part all_1_1_0 are
// all in the base, with the files of more parts, and the bodies of the base
// chain's runs, which SignNativeManifest reads from the chain.
func mvIncr(t *testing.T, runID, base, more string, written map[string]string, chain ...nativeRunData) nativeRunData {
	t.Helper()
	ub := "<use_base>true</use_base>"
	d := partRun(t, runID, `<base_backup>S3('http://h/olympos/`+base+`/')</base_backup>`+
		`<base_backup_uuid>62c08f3c-f80a-4c02-aabb-255897f0c3fc</base_backup_uuid>`, mvDefs(ub)+
		fileXML("data/db/t/all_1_1_0/count.txt", 1, "<checksum>"+sumC+"</checksum>"+ub)+
		fileXML("data/db/t/all_1_1_0/metadata_version.txt", 1, "<checksum>"+sumMV+"</checksum>"+ub)+more, written)
	for _, c := range chain {
		maps.Copy(d.bodies, c.bodies)
	}
	return d
}

// TestBuildNativeManifestMetadataVersion: a count.txt with the bytes of a
// part's metadata_version.txt counts its rows from that file, in the run
// (the endpoint keeps a metadata_version.txt's body as it keeps a
// count.txt's) or in the base chain (read from the run that stored it).
func TestBuildNativeManifestMetadataVersion(t *testing.T) {
	t.Run("data_file in the run", func(t *testing.T) {
		d := mvFull(t, testRunID, fileXML("data/db/t/all_2_2_0/count.txt", 1,
			"<checksum>"+sumMV+"</checksum><data_file>data/db/t/all_1_1_0/metadata_version.txt</data_file>"), nil)
		m, err := d.build(testRunID, nil)
		if err != nil {
			t.Fatal(err)
		}
		if m.PartRows["data/db/t/all_2_2_0/count.txt"] != 2 || rowsOf(t, m, "db", "t") != 9 {
			t.Fatalf("part rows %v", m.PartRows)
		}
		// Without that body the manifest is not built, and the error names
		// the count.txt and the file ClickHouse stored it as.
		delete(d.bodies, testRunID+"/data/db/t/all_1_1_0/metadata_version.txt")
		_, err = d.build(testRunID, nil)
		if !errors.Is(err, ErrNativeMeta) || !strings.Contains(err.Error(), "all_2_2_0/count.txt") ||
			!strings.Contains(err.Error(), "all_1_1_0/metadata_version.txt") {
			t.Fatalf("without the body: %v", err)
		}
	})

	full := mvFull(t, testBaseRunID, "", nil)
	fullM, err := full.build(testBaseRunID, nil)
	if err != nil {
		t.Fatal(err)
	}
	newPart := fileXML("data/db/t/all_2_2_0/count.txt", 1, "<checksum>"+sumMV+"</checksum><use_base>true</use_base>") +
		fileXML("data/db/t/all_2_2_0/metadata_version.txt", 1, "<checksum>"+sumMV+"</checksum><use_base>true</use_base>")

	t.Run("use_base on the base", func(t *testing.T) {
		d := mvIncr(t, testRunID, testBaseRunID, newPart, nil, full)
		m, err := d.build(testRunID, []*NativeManifest{fullM})
		if err != nil {
			t.Fatal(err)
		}
		if m.PartRows["data/db/t/all_2_2_0/count.txt"] != 2 || m.PartRows["data/db/t/all_1_1_0/count.txt"] != 7 || rowsOf(t, m, "db", "t") != 9 {
			t.Fatalf("part rows %v", m.PartRows)
		}
	})

	t.Run("use_base down the chain", func(t *testing.T) {
		// The middle run takes its metadata_version.txt from the full: the
		// bytes are read from the full, which stored them.
		mid := mvIncr(t, testOtherRunID, testBaseRunID, "", nil, full)
		midM, err := mid.build(testOtherRunID, []*NativeManifest{fullM})
		if err != nil {
			t.Fatal(err)
		}
		var read []string
		last := mvIncr(t, testRunID, testOtherRunID, newPart, nil, mid)
		body := last.body
		m, err := BuildNativeManifest(NativeBuild{RunID: testRunID, ServerVersion: "25.8.33.6", Settings: map[string]string{"id": testRunID},
			Objects: last.objects, BaseURL: last.meta.BaseBackup, Base: []*NativeManifest{fullM, midM},
			Body: func(key string) ([]byte, bool) { read = append(read, key); return body(key) }})
		if err != nil {
			t.Fatal(err)
		}
		if m.PartRows["data/db/t/all_2_2_0/count.txt"] != 2 || rowsOf(t, m, "db", "t") != 9 {
			t.Fatalf("part rows %v", m.PartRows)
		}
		if !slices.Contains(read, testBaseRunID+"/data/db/t/all_1_1_0/metadata_version.txt") {
			t.Fatalf("read %v", read)
		}
	})

	t.Run("partly in the base", func(t *testing.T) {
		// A Log table's count.txt that grew from 2 to 23 rows, whose "2" the
		// base holds only as a metadata_version.txt.
		d := mvIncr(t, testRunID, testBaseRunID, fileXML("data/db/u/count.txt", 2, fmt.Sprintf(
			"<checksum>%s</checksum><use_base>true</use_base><base_size>1</base_size><base_checksum>%s</base_checksum>", sumD, sumMV)),
			map[string]string{"data/db/u/count.txt": "3"}, full)
		m, err := d.build(testRunID, []*NativeManifest{fullM})
		if err != nil {
			t.Fatal(err)
		}
		if m.PartRows["data/db/u/count.txt"] != 23 || rowsOf(t, m, "db", "u") != 23 {
			t.Fatalf("part rows %v", m.PartRows)
		}
	})

	t.Run("refused", func(t *testing.T) {
		// The base's file of those bytes is no row count.
		notCount := mvFull(t, testBaseRunID, "", map[string]string{"data/db/t/all_1_1_0/metadata_version.txt": "x"})
		notCountM, err := notCount.build(testBaseRunID, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The base's file of those bytes, no count.txt, is the part after
		// its own base's bytes (an append), which Olympos does not read.
		appended := mvIncr(t, testOtherRunID, testBaseRunID, fileXML("data/db/u/data.bin", 2, fmt.Sprintf(
			"<checksum>%s</checksum><use_base>true</use_base><base_size>1</base_size><base_checksum>%s</base_checksum>", sumD, sumMV)),
			map[string]string{"data/db/u/data.bin": "3"}, full)
		appendedM, err := appended.build(testOtherRunID, []*NativeManifest{fullM})
		if err != nil {
			t.Fatal(err)
		}
		// The chain cannot read the object that has the bytes.
		unread := mvFull(t, testBaseRunID, "", nil)
		delete(unread.bodies, testBaseRunID+"/data/db/t/all_1_1_0/metadata_version.txt")
		// A base file of 65 bytes, longer than a count.txt, is not read.
		long := mvFull(t, testBaseRunID, fileXML("data/db/t/all_1_1_0/columns.txt", 65, "<checksum>"+sumD+"</checksum>"),
			map[string]string{"data/db/t/all_1_1_0/columns.txt": strings.Repeat("1", 65)})
		longM, err := long.build(testBaseRunID, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The base's manifest does not hold the object that has the bytes.
		unsigned := *fullM
		unsigned.Objects = slices.DeleteFunc(slices.Clone(fullM.Objects), func(o ingest.ObjectRecord) bool {
			return strings.HasSuffix(o.Key, "/metadata_version.txt")
		})
		for name, c := range map[string]struct {
			d    nativeRunData
			base []*NativeManifest
		}{
			"no row count":   {mvIncr(t, testRunID, testBaseRunID, newPart, nil, notCount), []*NativeManifest{notCountM}},
			"not signed":     {mvIncr(t, testRunID, testBaseRunID, newPart, nil, full), []*NativeManifest{&unsigned}},
			"unread":         {mvIncr(t, testRunID, testBaseRunID, newPart, nil, unread), []*NativeManifest{fullM}},
			"appended there": {mvIncr(t, testRunID, testOtherRunID, fileXML("data/db/v/count.txt", 2, "<checksum>"+sumD+"</checksum><use_base>true</use_base>"), nil, full, appended), []*NativeManifest{fullM, appendedM}},
			"too long": {mvIncr(t, testRunID, testBaseRunID, fileXML("data/db/t/all_2_2_0/count.txt", 65,
				"<checksum>"+sumD+"</checksum><use_base>true</use_base>"), nil, long), []*NativeManifest{longM}},
		} {
			if _, err := c.d.build(testRunID, c.base); !errors.Is(err, ErrNativeMeta) {
				t.Errorf("%s: %v", name, err)
			} else {
				t.Logf("%s: %v", name, err)
			}
		}
	})

	// Security review v0.8.1: the bytes are read where ClickHouse reads
	// them, the first file of a run listed with them, once per size and
	// checksum, and only from a data file, whose bytes no error quotes.
	t.Run("first holder", func(t *testing.T) {
		ub := "<use_base>true</use_base>"
		// A run lists the metadata_version.txt "2" it takes from the full
		// first, then a count.txt of its own with those size and checksum
		// and other bytes: ClickHouse reads the full's "2".
		own := mvIncr(t, testOtherRunID, testBaseRunID, fileXML("data/db/t/all_3_3_0/count.txt", 1, "<checksum>"+sumMV+"</checksum>"),
			map[string]string{"data/db/t/all_3_3_0/count.txt": "9"}, full)
		ownM, err := own.build(testOtherRunID, []*NativeManifest{fullM})
		if err != nil {
			t.Fatal(err)
		}
		if ownM.PartRows["data/db/t/all_3_3_0/count.txt"] != 2 {
			t.Fatalf("a run's count.txt after a holder in the base: %v", ownM.PartRows)
		}
		// The middle run lists it first too, then a file of its own with
		// those size and checksum and other bytes: the next run's count.txt
		// of those bytes counts the full's "2".
		mid := mvIncr(t, testOtherRunID, testBaseRunID, fileXML("data/db/t/all_1_1_0/columns.txt", 1, "<checksum>"+sumMV+"</checksum>"),
			map[string]string{"data/db/t/all_1_1_0/columns.txt": "9"}, full)
		midM, err := mid.build(testOtherRunID, []*NativeManifest{fullM})
		if err != nil {
			t.Fatal(err)
		}
		var read []string
		last := mvIncr(t, testRunID, testOtherRunID, newPart+
			fileXML("data/db/t/all_4_4_0/count.txt", 1, "<checksum>"+sumMV+"</checksum>"+ub), nil, mid)
		body := last.body
		m, err := BuildNativeManifest(NativeBuild{RunID: testRunID, ServerVersion: "25.8.33.6", Settings: map[string]string{"id": testRunID},
			Objects: last.objects, BaseURL: last.meta.BaseBackup, Base: []*NativeManifest{fullM, midM},
			Body: func(key string) ([]byte, bool) { read = append(read, key); return body(key) }})
		if err != nil {
			t.Fatal(err)
		}
		if m.PartRows["data/db/t/all_2_2_0/count.txt"] != 2 || m.PartRows["data/db/t/all_4_4_0/count.txt"] != 2 {
			t.Fatalf("part rows %v", m.PartRows)
		}
		reads := 0
		for _, k := range read {
			if strings.HasSuffix(k, "/metadata_version.txt") || strings.HasSuffix(k, "/columns.txt") {
				reads++
			}
		}
		if reads != 1 {
			t.Fatalf("the bytes of one size and checksum read %d times: %v", reads, read)
		}

		// The middle run lists, first, a file whose bytes follow its
		// base's (an append), then one of the same size and checksum all
		// in the base: the append is what ClickHouse reads, and it is not
		// read here.
		appendFirst := mvIncr(t, testOtherRunID, testBaseRunID, fileXML("data/db/u/data.bin", 2, fmt.Sprintf(
			"<checksum>%s</checksum>%s<base_size>1</base_size><base_checksum>%s</base_checksum>", sumD, ub, sumMV))+
			fileXML("data/db/t/all_1_1_0/primary.idx", 2, "<checksum>"+sumD+"</checksum>"+ub),
			map[string]string{"data/db/u/data.bin": "3"}, full)
		fullD := mvFull(t, testBaseRunID, fileXML("data/db/t/all_1_1_0/primary.idx", 2, "<checksum>"+sumD+"</checksum>"),
			map[string]string{"data/db/t/all_1_1_0/primary.idx": "55"})
		fullDM, err := fullD.build(testBaseRunID, nil)
		if err != nil {
			t.Fatal(err)
		}
		maps.Copy(appendFirst.bodies, fullD.bodies)
		appendFirstM, err := appendFirst.build(testOtherRunID, []*NativeManifest{fullDM})
		if err != nil {
			t.Fatal(err)
		}
		d := mvIncr(t, testRunID, testOtherRunID, fileXML("data/db/t/all_2_2_0/count.txt", 2, "<checksum>"+sumD+"</checksum>"+ub),
			nil, fullD, appendFirst)
		if _, err := d.build(testRunID, []*NativeManifest{fullDM, appendFirstM}); !errors.Is(err, ErrNativeMeta) {
			t.Errorf("an append listed first: %v", err)
		}

		// A count.txt with the bytes of a definition of the base: refused,
		// and the definition is not quoted.
		def := mvIncr(t, testRunID, testBaseRunID, fileXML("data/db/t/all_2_2_0/count.txt", len(partDB),
			"<checksum>"+sumMeta+"</checksum>"+ub), nil, full)
		_, err = def.build(testRunID, []*NativeManifest{fullM})
		if !errors.Is(err, ErrNativeMeta) || strings.Contains(err.Error(), "CREATE") {
			t.Errorf("a definition's bytes: %v", err)
		}
		// Nor are the bytes of a data file that is no row count.
		notCount := mvFull(t, testBaseRunID, "", map[string]string{"data/db/t/all_1_1_0/metadata_version.txt": "#"})
		notCountM, err := notCount.build(testBaseRunID, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = mvIncr(t, testRunID, testBaseRunID, newPart, nil, notCount).build(testRunID, []*NativeManifest{notCountM})
		if !errors.Is(err, ErrNativeMeta) || strings.Contains(err.Error(), `"#"`) {
			t.Errorf("a data file that is no row count: %v", err)
		}
	})
}
