package blob_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/blob"
)

// readerPayload is deterministic and not periodic at small offsets, so a
// misplaced range shows up as a content mismatch.
func readerPayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*131 + i/251) % 251)
	}
	return b
}

// checkObject runs the io.ReaderAt contract against an Object whose content
// is want.
func checkObject(t *testing.T, o blob.Object, want []byte) {
	t.Helper()
	if o.Size() != int64(len(want)) {
		t.Fatalf("size = %d, want %d", o.Size(), len(want))
	}
	for _, c := range []struct{ off, n int }{{0, 10}, {7, 100}, {len(want) - 10, 10}, {len(want) / 2, 4096}, {0, len(want)}} {
		p := make([]byte, c.n)
		n, err := o.ReadAt(p, int64(c.off))
		if err != nil && !(errors.Is(err, io.EOF) && c.off+c.n >= len(want)) {
			t.Fatalf("ReadAt(%d,%d): %v", c.off, c.n, err)
		}
		if n != c.n || !bytes.Equal(p, want[c.off:c.off+c.n]) {
			t.Fatalf("ReadAt(%d,%d): n=%d, content mismatch", c.off, c.n, n)
		}
	}
	// A read that crosses the end returns what is there plus io.EOF.
	p := make([]byte, 50)
	n, err := o.ReadAt(p, int64(len(want)-20))
	if n != 20 || !errors.Is(err, io.EOF) || !bytes.Equal(p[:n], want[len(want)-20:]) {
		t.Fatalf("ReadAt across end: n=%d err=%v", n, err)
	}
	// At and past the end: 0, io.EOF.
	for _, off := range []int64{int64(len(want)), int64(len(want)) + 1000} {
		if n, err := o.ReadAt(make([]byte, 8), off); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("ReadAt(%d) past end: n=%d err=%v", off, n, err)
		}
	}
	if n, err := o.ReadAt(nil, 0); n != 0 || err != nil {
		t.Fatalf("empty read: n=%d err=%v", n, err)
	}
	if _, err := o.ReadAt(make([]byte, 1), -1); err == nil {
		t.Fatal("negative offset must fail")
	}
}

func TestFSReader(t *testing.T) {
	root, _ := nfsRoot(t)
	ctx := context.Background()
	w, err := blob.OpenFS(blob.FSTarget{Name: "nas", Path: root + "/nas/olympos/backups", Prefix: "pfx"}, blob.StorageOptions{NFSRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	payload := readerPayload(300_000)
	p := blob.Join(w.Prefix(), "prod/db/orders/run1.zip")
	if _, err := w.Upload(ctx, p, bytes.NewReader(payload), "application/zip", nil); err != nil {
		t.Fatal(err)
	}
	var r blob.Reader = w
	o, err := r.Open(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	checkObject(t, o, payload)

	sum := sha256.Sum256(payload)
	got, err := blob.SequentialSHA256(ctx, o)
	if err != nil || got != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha: %q %v", got, err)
	}

	if _, err := r.Open(ctx, blob.Join(w.Prefix(), "nope.zip")); err == nil {
		t.Fatal("opening a missing file must fail")
	}
	if _, err := r.Open(ctx, "../escape"); err == nil {
		t.Fatal("path traversal must fail")
	}
	if _, err := r.Open(ctx, blob.Join(w.Prefix(), "prod")); err == nil {
		t.Fatal("opening a directory must fail")
	}
}

func TestFSReaderEmptyFile(t *testing.T) {
	root, _ := nfsRoot(t)
	w, err := blob.OpenFS(blob.FSTarget{Name: "nas", Path: root + "/nas/olympos/backups"}, blob.StorageOptions{NFSRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Upload(context.Background(), "empty.bin", bytes.NewReader(nil), "", nil); err != nil {
		t.Fatal(err)
	}
	o, err := w.Open(context.Background(), "empty.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if o.Size() != 0 {
		t.Fatal(o.Size())
	}
	got, err := blob.SequentialSHA256(context.Background(), o)
	sum := sha256.Sum256(nil)
	if err != nil || got != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha: %q %v", got, err)
	}
}

func TestSequentialSHA256HonoursContext(t *testing.T) {
	root, _ := nfsRoot(t)
	w, err := blob.OpenFS(blob.FSTarget{Name: "nas", Path: root + "/nas/olympos"}, blob.StorageOptions{NFSRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Upload(context.Background(), "x", bytes.NewReader(readerPayload(1<<20)), "", nil); err != nil {
		t.Fatal(err)
	}
	o, err := w.Open(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := blob.SequentialSHA256(ctx, o); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

// fakeS3 answers HEAD and ranged GET of one object under /<bucket>/<key>
// and records every request.
type fakeS3 struct {
	mu       sync.Mutex
	data     []byte
	etag     string
	hang     chan struct{} // when set, GETs signal here and wait for the client to go away
	cuts     int           // how many GETs are cut in the middle of their body
	deaf     bool          // GETs get no answer: the connection is closed
	whole    bool          // Range is ignored, as some proxies do
	requests []string      // "METHOD Range"
	srv      *httptest.Server
}

func newFakeS3(t *testing.T, bucket, key string, data []byte) *fakeS3 {
	f := &fakeS3{data: data, etag: `"abc"`}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.Header.Get("Range"))
		f.mu.Unlock()
		if r.URL.Path != "/"+bucket+"/"+key {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>no</Message></Error>`))
			return
		}
		f.mu.Lock()
		etag, hang, deaf, whole := f.etag, f.hang, f.deaf && r.Method == http.MethodGet, f.whole
		f.mu.Unlock()
		if hang != nil && r.Method == http.MethodGet {
			hang <- struct{}{}
			<-r.Context().Done()
			return
		}
		if deaf {
			panic(http.ErrAbortHandler)
		}
		if whole {
			r.Header.Del("Range")
		}
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		if r.Method == http.MethodGet && f.cut() {
			w = &cutWriter{ResponseWriter: w}
		}
		// ServeContent answers HEAD and Range (206 + Content-Range).
		http.ServeContent(w, r, "", time.Unix(1_700_000_000, 0), bytes.NewReader(f.data))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// cut reports whether this GET is one of the next cuts.
func (f *fakeS3) cut() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cuts--
	return f.cuts >= 0
}

// cutWriter cuts the connection after the first half of the first write.
type cutWriter struct{ http.ResponseWriter }

func (w *cutWriter) Write(p []byte) (int, error) {
	_, _ = w.ResponseWriter.Write(p[:len(p)/2])
	_ = http.NewResponseController(w.ResponseWriter).Flush()
	panic(http.ErrAbortHandler)
}

// Storage that cuts the connection in the middle of an answer: the read goes
// on from there, a few times, and never mixes in another version.
func TestS3ReaderGoesOnAfterACut(t *testing.T) {
	payload := readerPayload(100_000)
	f := newFakeS3(t, "bkt", "k", payload)
	o := newFakeS3Reader(t, f, "k", context.Background())
	gets := func(cuts int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.cuts, f.requests = cuts, nil
	}
	for cuts := range 3 {
		gets(cuts)
		got := make([]byte, 20_000)
		if n, err := o.ReadAt(got, 1000); n != len(got) || err != nil || !bytes.Equal(got, payload[1000:21_000]) {
			t.Fatalf("%d cuts: %d bytes, %v", cuts, n, err)
		}
		if len(f.requests) != cuts+1 || cuts > 0 && f.requests[1] != "GET bytes=11000-20999" {
			t.Fatalf("%d cuts: %q", cuts, f.requests)
		}
	}
	gets(100)
	if _, err := o.ReadAt(make([]byte, 20_000), 1000); err == nil || len(f.requests) != 3 {
		t.Fatalf("always cut: %v after %q", err, f.requests)
	}
	// An answer is not asked for again.
	gets(0)
	f.etag = `"changed"`
	if _, err := o.ReadAt(make([]byte, 10), 0); !errors.Is(err, blob.ErrObjectChanged) || len(f.requests) != 1 {
		t.Fatalf("changed: %v after %q", err, f.requests)
	}
}

// What the retry must not do: repeat the client's own tries when there is no
// answer, take the object's start for its rest, or mix two versions.
func TestS3ReaderCutsItDoesNotGoOnFrom(t *testing.T) {
	payload := readerPayload(100_000)
	read := func(f *fakeS3, off int64) (int, error) {
		n, err := newFakeS3Reader(t, f, "k", context.Background()).ReadAt(make([]byte, 20_000), off)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = slices.DeleteFunc(f.requests, func(r string) bool { return !strings.HasPrefix(r, "GET") })
		return n, err
	}
	f := newFakeS3(t, "bkt", "k", payload)
	f.deaf = true
	// The client's 4 tries, and one that Go's transport may repeat itself.
	if n, err := read(f, 0); n != 0 || err == nil || len(f.requests) > 5 {
		t.Fatalf("no answer: %d bytes, %v after %q", n, err, f.requests)
	}
	f = newFakeS3(t, "bkt", "k", payload)
	f.whole = true
	if n, err := read(f, 1000); n != 0 || err == nil || !strings.Contains(err.Error(), "did not answer with the part") {
		t.Fatalf("Range ignored: %d bytes, %v", n, err)
	}
	f = newFakeS3(t, "bkt", "k", payload)
	f.etag, f.cuts = "", 1
	if n, err := read(f, 0); n != 10_000 || !errors.Is(err, io.ErrUnexpectedEOF) || len(f.requests) != 1 {
		t.Fatalf("no ETag: %d bytes, %v after %q", n, err, f.requests)
	}
}

func TestS3Reader(t *testing.T) {
	ctx := context.Background()
	payload := readerPayload(200_000)
	f := newFakeS3(t, "bkt", "pfx/run1.zip", payload)
	s, err := blob.OpenS3(blob.S3Target{Name: "s3", Bucket: "bkt", Prefix: "pfx", EndpointOverride: f.srv.URL, PathStyle: true,
		AccessKeyID: "ak", SecretKey: "sk"}, blob.StorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var r blob.Reader = s
	o, err := r.Open(ctx, "pfx/run1.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	checkObject(t, o, payload)

	// Every data read was a ranged GET; the object was never fetched whole.
	f.mu.Lock()
	for _, req := range f.requests {
		if strings.HasPrefix(req, "GET ") && !strings.HasPrefix(req, "GET bytes=") {
			t.Errorf("unranged request: %q", req)
		}
	}
	f.mu.Unlock()

	sum := sha256.Sum256(payload)
	got, err := blob.SequentialSHA256(ctx, o)
	if err != nil || got != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha: %q %v", got, err)
	}

	if _, err := r.Open(ctx, "pfx/missing.zip"); err == nil {
		t.Fatal("opening a missing object must fail")
	}
	if _, err := r.Open(ctx, "/abs"); err == nil {
		t.Fatal("invalid path must fail")
	}
}

func newFakeS3Reader(t *testing.T, f *fakeS3, key string, ctx context.Context) blob.Object {
	t.Helper()
	s, err := blob.OpenS3(blob.S3Target{Name: "s3", Bucket: "bkt", EndpointOverride: f.srv.URL, PathStyle: true,
		AccessKeyID: "ak", SecretKey: "sk"}, blob.StorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	o, err := s.Open(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o
}

func TestS3ReaderHonoursContext(t *testing.T) {
	f := newFakeS3(t, "bkt", "k", readerPayload(1000))
	ctx, cancel := context.WithCancel(context.Background())
	o := newFakeS3Reader(t, f, "k", ctx)
	cancel()
	if _, err := o.ReadAt(make([]byte, 10), 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadAt after cancel: %v", err)
	}
}

func TestS3ReaderCancelMidRequest(t *testing.T) {
	f := newFakeS3(t, "bkt", "k", readerPayload(1000))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := newFakeS3Reader(t, f, "k", ctx)
	f.mu.Lock()
	f.hang = make(chan struct{}, 1)
	f.mu.Unlock()
	errc := make(chan error, 1)
	go func() {
		_, err := o.ReadAt(make([]byte, 10), 0)
		errc <- err
	}()
	<-f.hang
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("mid-request cancel: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ReadAt did not return after cancel")
	}
}

// A blob replaced after Open fails the next read instead of mixing bytes of
// two versions.
func TestS3ReaderPinsETag(t *testing.T) {
	f := newFakeS3(t, "bkt", "k", readerPayload(1000))
	o := newFakeS3Reader(t, f, "k", context.Background())
	if _, err := o.ReadAt(make([]byte, 10), 0); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.etag = `"changed"`
	f.mu.Unlock()
	_, err := o.ReadAt(make([]byte, 10), 0)
	if !errors.Is(err, blob.ErrObjectChanged) || !strings.Contains(err.Error(), "changed while it was being read") {
		t.Fatalf("changed object: %v", err)
	}
}

func TestFSReaderRefusesSymlinkOutsideMount(t *testing.T) {
	root, outside := nfsRoot(t)
	if err := os.WriteFile(filepath.Join(outside, "secret.zip"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := root + "/nas/olympos/backups"
	w, err := blob.OpenFS(blob.FSTarget{Name: "nas", Path: dir}, blob.StorageOptions{NFSRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.EnsureDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.zip"), filepath.Join(w.Dir(), "link.zip")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Open(context.Background(), "link.zip"); err == nil || !strings.Contains(err.Error(), "outside mount") {
		t.Fatalf("symlink to a file outside the mount: %v", err)
	}
	// A symlink that stays inside the mount is fine.
	if _, err := w.Upload(context.Background(), "real.zip", strings.NewReader("data"), "", nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(w.Dir(), "real.zip"), filepath.Join(w.Dir(), "alias.zip")); err != nil {
		t.Fatal(err)
	}
	o, err := w.Open(context.Background(), "alias.zip")
	if err != nil {
		t.Fatal(err)
	}
	_ = o.Close()
}
