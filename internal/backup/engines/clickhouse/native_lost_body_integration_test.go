package clickhouse

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/ingest"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// connKey is the request context's net.Conn (newIngest).
type connKey struct{}

// bodyFault breaks one PUT of an object whose path ends in suffix, the first
// that comes with query in its query string, after bytes of its body: it
// closes the connection.
type bodyFault struct {
	h             http.Handler
	suffix, query string
	after         int64
	fired         atomic.Bool
}

type faultyBody struct {
	io.ReadCloser
	f    *bodyFault
	conn net.Conn
	n    int64
}

func (b *faultyBody) Read(p []byte) (int, error) {
	if b.n >= b.f.after && b.f.fired.CompareAndSwap(false, true) {
		_ = b.conn.Close()
	}
	n, err := b.ReadCloser.Read(p)
	b.n += int64(n)
	return n, err
}

func (f *bodyFault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, f.suffix) && strings.Contains(r.URL.RawQuery, f.query) {
		r.Body = &faultyBody{ReadCloser: r.Body, f: f, conn: r.Context().Value(connKey{}).(net.Conn)}
	}
	f.h.ServeHTTP(w, r)
}

// stallingSink is a destination that takes nothing for stall, once, in the
// middle of an object whose key ends in suffix.
type stallingSink struct {
	ingest.Sink
	suffix string
	after  int64
	stall  time.Duration
	fired  atomic.Bool
}

type stallingReader struct {
	io.Reader
	s *stallingSink
	n int64
}

func (r *stallingReader) Read(p []byte) (int, error) {
	if r.n >= r.s.after && r.s.fired.CompareAndSwap(false, true) {
		time.Sleep(r.s.stall)
	}
	n, err := r.Reader.Read(p)
	r.n += int64(n)
	return n, err
}

func (s *stallingSink) Put(ctx context.Context, key string, r io.Reader) (ingest.ObjectRecord, error) {
	if strings.HasSuffix(key, s.suffix) {
		r = &stallingReader{Reader: r, s: s}
	}
	return s.Sink.Put(ctx, key, r)
}

// TestNativeBackupSendsAgain: a backup outlives a body that breaks off, for
// ClickHouse sends it again: when a destination takes nothing for longer
// than the 1 s its first try waits, and when the connection is cut, in a
// file sent whole (up to 32 MiB) and in one sent in parts. What is stored is
// the file as ClickHouse has it.
func TestNativeBackupSendsAgain(t *testing.T) {
	requireDocker(t)
	db := testutil.DB(t)
	for _, img := range captureImages {
		t.Run(img.ver, func(t *testing.T) {
			t.Parallel()
			chc := startNativeClickHouse(t, img.image, img.server)
			mustDocker(t, 30*time.Second, "update", "--memory", "2g", "--memory-swap", "2g", chc.name)
			// One v.bin of 28 MB and one of 48 MB, which do not compress.
			for name, rows := range map[string]string{"small": "7000", "large": "12000"} {
				chc.query(t, `
CREATE DATABASE `+name+`;
CREATE TABLE `+name+`.t (id UInt64, v String CODEC(NONE)) ENGINE = MergeTree ORDER BY id SETTINGS min_bytes_for_wide_part = 0;
INSERT INTO `+name+`.t SELECT number, randomString(4000) FROM numbers(`+rows+`) SETTINGS max_threads = 1;
`)
			}
			for _, tc := range []struct {
				name, db, query string
				stall           time.Duration
			}{
				{name: "slow destination", db: "small", stall: 1500 * time.Millisecond},
				{name: "connection cut", db: "small"},
				{name: "connection cut in a part", db: "large", query: "partNumber=1&"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					const half = 8 << 20
					in := newIngest(t, db)
					st := newDirStore(t, 0)
					var sink ingest.Sink = st
					if tc.stall > 0 {
						sink = &stallingSink{Sink: st, suffix: "/v.bin", after: half, stall: tc.stall}
					} else {
						in.rec.h = &bodyFault{h: in.rec.h, suffix: "/v.bin", query: tc.query, after: half}
					}
					r := in.openSink(t, sink)
					if _, err := runNative(t, chc, r, nil, tc.db); err != nil {
						t.Fatalf("backup: %v", err)
					}
					if !strings.Contains(in.logs.String(), `"broke_off"`) {
						t.Error("no body broke off")
					}
					files := 0
					for _, o := range r.s.Objects() {
						rel, ok := strings.CutPrefix(o.Key, r.id+"/data/")
						if !ok || !strings.HasSuffix(rel, "/v.bin") {
							continue
						}
						files++
						if got := mustDocker(t, time.Minute, "exec", chc.name, "sha256sum", "/var/lib/clickhouse/data/"+rel); !strings.HasPrefix(got, o.SHA256) {
							t.Errorf("%s: stored %s, ClickHouse has %s", rel, o.SHA256, got)
						}
						st.mu.Lock()
						stored := st.recs[o.Key]
						st.mu.Unlock()
						if stored != o {
							t.Errorf("the destination has %+v, the run recorded %+v", stored, o)
						}
					}
					if files != 1 {
						t.Errorf("%d v.bin stored, want 1", files)
					}
				})
			}
		})
	}
}
