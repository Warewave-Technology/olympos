package clickhouse

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/ingest"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// faultyReader is a destination that misbehaves in one object, whose path
// ends in suffix: it stalls once at offset at, or alters byte alter while
// the object is open for the first time.
type faultyReader struct {
	dirReader
	suffix string
	at     int64
	stall  time.Duration
	alter  int64
	opens  atomic.Int64
	fired  atomic.Bool
}

type faultyObject struct {
	blob.Object
	r     *faultyReader
	first bool
}

func (r *faultyReader) Open(ctx context.Context, path string) (blob.Object, error) {
	o, err := r.dirReader.Open(ctx, path)
	if err != nil || !strings.HasSuffix(path, r.suffix) {
		return o, err
	}
	return faultyObject{o, r, r.opens.Add(1) == 1}, nil
}

func (o faultyObject) ReadAt(p []byte, off int64) (int, error) {
	if o.r.stall > 0 && off >= o.r.at && o.r.fired.CompareAndSwap(false, true) {
		time.Sleep(o.r.stall)
	}
	n, err := o.Object.ReadAt(p, off)
	if a := o.r.alter; a > 0 && o.first && off <= a && a < off+int64(n) {
		p[a-off] ^= 1
	}
	return n, err
}

// cutter cuts the connection of the first GET of an object, whose path ends
// in suffix, after bytes of its body.
type cutter struct {
	h      http.Handler
	suffix string
	after  int64
	fired  atomic.Bool
}

type cutWriter struct {
	http.ResponseWriter
	c *cutter
	n int64
}

func (w *cutWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *cutWriter) Write(b []byte) (int, error) {
	if w.n >= w.c.after && w.c.fired.CompareAndSwap(false, true) {
		panic(http.ErrAbortHandler)
	}
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}

func (c *cutter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, c.suffix) {
		w = &cutWriter{ResponseWriter: w, c: c}
	}
	c.h.ServeHTTP(w, r)
}

// resumed counts the GETs with a Range from the recorder's request from on,
// by whether they were served.
func (in *nativeIngest) resumed(from int) (served, refused int) {
	for _, r := range in.rec.all()[from:] {
		switch {
		case r.method != http.MethodGet || r.rng == "":
		case r.status == http.StatusPartialContent:
			served++
		default:
			refused++
		}
	}
	return served, refused
}

// TestNativeReadGoesOn: ClickHouse goes on with a read of a large object
// that broke off, by a GET with a Range, and the restore succeeds with the
// backup's content: when no byte came for longer than its 500 ms, and when
// the connection was cut. An object that was altered only while it was read
// before the break fails the restore: the bytes that ClickHouse kept count.
// The same break in the base's .backup does not fail an incremental.
func TestNativeReadGoesOn(t *testing.T) {
	requireDocker(t)
	db := testutil.DB(t)
	for _, img := range captureImages {
		t.Run(img.ver, func(t *testing.T) {
			t.Parallel()
			chc := startNativeClickHouse(t, img.image, img.server)
			mustDocker(t, 30*time.Second, "update", "--memory", "2g", "--memory-swap", "2g", chc.name)
			const content = "SELECT toString(count()) || ':' || toString(sum(cityHash64(*))) FROM goon.big"
			// v.bin has 24 MB that do not compress.
			chc.query(t, `
CREATE DATABASE goon;
CREATE TABLE goon.big (id UInt64, v String CODEC(NONE)) ENGINE = MergeTree ORDER BY id SETTINGS min_bytes_for_wide_part = 0;
INSERT INTO goon.big SELECT number, randomString(4000) FROM numbers(6000) SETTINGS max_threads = 1;
CREATE TABLE goon.parts (id UInt64) ENGINE = MergeTree PARTITION BY id ORDER BY id;
INSERT INTO goon.parts SELECT number FROM numbers(12);
`)
			want := chc.query(t, content)
			in := newIngest(t, db)
			st := newDirStore(t, 0)
			full := in.open(t, st, nil)
			if _, err := runNative(t, chc, full, nil, "goon"); err != nil {
				t.Fatalf("backup: %v", err)
			}
			full.s.Revoke("run ended")
			m, err := BuildNativeManifest(NativeBuild{RunID: full.id, ServerVersion: img.server, Settings: statementSettings(full.id, false, ""),
				Objects: full.s.Objects(), Body: func(key string) ([]byte, bool) {
					if b, ok := full.s.Captured(key); ok {
						return b, true
					}
					b, err := os.ReadFile(st.path(key))
					return b, err == nil
				}})
			if err != nil {
				t.Fatalf("manifest: %v", err)
			}
			kv := newFakeVault()
			ctx := context.Background()
			c, err := Engine{}.CheckNativeRestore(ctx, backup.NativeRestoreInput{KV: kv, KeyName: testManifestKey, RunID: full.id, SHA256: m.SHA256(),
				Signed: [][]byte{signedJSON(t, kv, testManifestKey, m)}, IngestURL: in.url, Databases: []string{"goon"},
				Bind: func(ms []backup.NativeChainManifest) (backup.NativeObjectReader, error) {
					src, err := backup.NewNativeRestoreSource(dirReader{st.root}, ms, []string{full.id}, everyObject(ms), slog.Default())
					return readWhole(src), err
				}})
			if err != nil {
				t.Fatalf("check: %v", err)
			}
			handler := in.rec.h
			restore := func(t *testing.T, r blob.Reader) (*backup.NativeRestoreSource, error) {
				t.Helper()
				src, err := backup.NewNativeRestoreSource(r, c.Manifests, []string{full.id}, everyObject(c.Manifests), slog.Default())
				if err != nil {
					t.Fatal(err)
				}
				id := uuid.New()
				s, cred, err := in.reg.Open(ctx, ingest.OpenOptions{RunID: id, Kind: ingest.KindRestore,
					Scope: ingest.Scope{Read: []string{full.id + "/"}}, TTL: time.Hour, Source: src})
				if err != nil {
					t.Fatal(err)
				}
				defer s.Revoke("test ended")
				nr := NativeRestore{URL: in.url + "/olympos/" + full.id + "/", RunID: full.id, AccessKey: cred.AccessKey, Secret: cred.Secret,
					DDL: c.DDL, Rows: c.Rows, Definitions: c.Definitions, Decisions: decisionsOf(c), Stop: s.Stopped()}
				chc.query(t, "DROP DATABASE IF EXISTS goon SYNC")
				rctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
				defer cancel()
				_, err = Engine{}.RestoreNative(rctx, backup.RestoreContext{EngineContext: chc.ec(), RequestID: id.String(), Databases: []string{"goon"}}, nr)
				return src, err
			}
			const half = 12 << 20
			broken := func(name string, r *faultyReader, cut bool, check func(t *testing.T, src *backup.NativeRestoreSource, err error)) {
				t.Run(name, func(t *testing.T) {
					r.dirReader, r.suffix = dirReader{st.root}, "/v.bin"
					in.rec.h = handler
					if cut {
						in.rec.h = &cutter{h: handler, suffix: "/v.bin", after: half}
					}
					from := len(in.rec.all())
					src, err := restore(t, r)
					in.rec.h = handler
					if served, refused := in.resumed(from); served == 0 || refused != 0 && err == nil {
						t.Errorf("%d resumed GETs served, %d refused", served, refused)
					}
					check(t, src, err)
				})
			}
			same := func(t *testing.T, _ *backup.NativeRestoreSource, err error) {
				if err != nil {
					t.Fatalf("restore: %v", err)
				}
				if got := chc.query(t, content); got != want {
					t.Errorf("restored %s, want %s", got, want)
				}
			}
			broken("no byte for 700 ms", &faultyReader{at: half, stall: 700 * time.Millisecond}, false, same)
			broken("connection cut", &faultyReader{}, true, same)
			broken("altered before the break", &faultyReader{alter: 1 << 20}, true, func(t *testing.T, src *backup.NativeRestoreSource, err error) {
				if err == nil {
					t.Fatal("the restore succeeded with a byte that is not the backup's")
				}
				if !strings.HasSuffix(src.Failed(), "/v.bin") {
					t.Errorf("Failed() = %q (%v)", src.Failed(), err)
				}
			})

			// One read at a time, while the restore reads its parts at once: the
			// endpoint tells the others to come again, and ClickHouse does.
			t.Run("too many reads at once", func(t *testing.T) {
				in.rec.h = ingest.NewHandler(in.reg, nil, nil, ingest.WithMaxReads(1))
				defer func() { in.rec.h = handler }()
				from := len(in.rec.all())
				src, err := restore(t, &faultyReader{dirReader: dirReader{st.root}, suffix: "/v.bin", at: half, stall: 300 * time.Millisecond})
				same(t, src, err)
				refused := 0
				for _, r := range in.rec.all()[from:] {
					if r.method == http.MethodGet && r.status == http.StatusServiceUnavailable {
						refused++
					}
				}
				if refused == 0 {
					t.Error("no read was refused: the limit was not reached")
				}
				t.Logf("%d reads were told to come again", refused)
			})

			t.Run("an incremental's base", func(t *testing.T) {
				// Some 3000 files make a .backup of over 1 MiB: ClickHouse
				// reads a shorter one again from its start.
				chc.query(t, `
CREATE DATABASE parts;
CREATE TABLE parts.p (id UInt64, a String, b String, c String) ENGINE = MergeTree PARTITION BY id ORDER BY id SETTINGS min_bytes_for_wide_part = 0;
SYSTEM STOP MERGES parts.p;
INSERT INTO parts.p SELECT number, randomString(9), randomString(9), randomString(9) FROM numbers(500) SETTINGS max_partitions_per_insert_block = 0;
`)
				base := in.open(t, st, nil)
				if _, err := runNative(t, chc, base, nil, "parts"); err != nil {
					t.Fatalf("base: %v", err)
				}
				base.s.Revoke("run ended")
				ms := []backup.NativeChainManifest{{RunID: base.id, Objects: base.s.Objects()}}
				r := &faultyReader{dirReader: dirReader{st.root}, suffix: "/.backup", at: 1 << 20, stall: 700 * time.Millisecond}
				src, err := backup.NewNativeRestoreSource(r, ms, []string{base.id}, everyObject(ms), slog.Default())
				if err != nil {
					t.Fatal(err)
				}
				chc.query(t, "INSERT INTO parts.p SELECT 1000, 'x', 'y', 'z'")
				inc := in.openWith(t, st, src, []string{base.id + "/"})
				from := len(in.rec.all())
				if _, err := runNative(t, chc, inc, &NativeBase{URL: in.url + "/olympos/" + base.id + "/", RunID: base.id}, "parts"); err != nil {
					t.Fatalf("incremental: %v", err)
				}
				if served, refused := in.resumed(from); served == 0 || refused != 0 {
					t.Errorf("%d resumed GETs served, %d refused", served, refused)
				}
			})
		})
	}
}
