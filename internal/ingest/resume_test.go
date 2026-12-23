package ingest_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7/pkg/signer"

	"github.com/Warewave-Technology/olympos/internal/ingest"
)

// resumeSource is a wholeSource whose objects were read up to given.
type resumeSource struct {
	*wholeSource
	given  int64
	starts []int64
}

func (r *resumeSource) OpenAt(ctx context.Context, key string, start int64) (io.ReadCloser, ingest.ObjectRecord, error) {
	r.starts = append(r.starts, start)
	if start > r.given {
		return nil, ingest.ObjectRecord{}, fmt.Errorf("%s: %w", key, ingest.ErrNotResumable)
	}
	rc, rec, err := r.fakeSource.Open(ctx, key)
	if err != nil {
		return nil, rec, err
	}
	_, err = io.CopyN(io.Discard, rc, start)
	return rc, rec, err
}

// TestHandlerResume: a GET that goes on with a broken read of a checked
// object is served from the source's OpenAt, as 206 with the rest of the
// object. Every other range of such an object is refused before it is
// opened, and a refusal does not stop the run.
func TestHandlerResume(t *testing.T) {
	e := newEnv(t)
	base := uuid.NewString() + "/"
	target := "/olympos/" + base + "data/x.bin"
	src := &resumeSource{wholeSource: &wholeSource{fakeSource: &fakeSource{objects: map[string]string{base + "data/x.bin": "0123456789"}}}, given: 6}
	ro := e.restore(t, src, base)

	for _, tc := range []struct{ rng, body, contentRange string }{
		{"bytes=4-", "456789", "bytes 4-9/10"},
		{"bytes=6-", "6789", "bytes 6-9/10"},
	} {
		r := e.do(t, ro.cred, http.MethodGet, target, "", withHeader("Range", tc.rng))
		if r.status != http.StatusPartialContent || r.body != tc.body || r.header.Get("Content-Range") != tc.contentRange {
			t.Errorf("%s: %s, Content-Range %q", tc.rng, r, r.header.Get("Content-Range"))
		}
	}
	if !slices.Equal(src.starts, []int64{4, 6}) {
		t.Fatalf("opened at %v", src.starts)
	}

	// Not a resumed read: a range with an end, a suffix, several, no number.
	src.starts = nil
	for _, rng := range []string{"bytes=2-4", "bytes=4-9", "bytes=-3", "bytes=0-1,4-", "bytes=-", "bytes=+4-", "bytes=99999999999999999999-", "items=4-"} {
		wantRefused(t, e.do(t, ro.cred, http.MethodGet, target, "", withHeader("Range", rng)), http.StatusForbidden, "AccessDenied")
	}
	if len(src.starts) != 0 || src.opened != 0 {
		t.Fatalf("a refused range opened the object: at %v, whole %d times", src.starts, src.opened)
	}
	// Past what was read before, and a key that does not exist.
	wantRefused(t, e.do(t, ro.cred, http.MethodGet, target, "", withHeader("Range", "bytes=7-")), http.StatusForbidden, "AccessDenied")
	wantRefused(t, e.do(t, ro.cred, http.MethodGet, "/olympos/"+base+"data/y.bin", "", withHeader("Range", "bytes=1-")), http.StatusNotFound, "NoSuchKey")
	notStopped(t, ro.s)
	if n := ro.s.Transferred(); n != 10 {
		t.Errorf("transferred %d bytes, want 10", n)
	}
}

// TestHandlerLogsBrokenRead: a GET that ends early says in the log how much
// was sent, how long it took, the longest wait for the source and why it
// ended; one that was served says no error.
func TestHandlerLogsBrokenRead(t *testing.T) {
	e := newEnv(t, ingest.WithWriteTimeout(200*time.Millisecond))
	base := uuid.NewString() + "/"
	src := &fakeSource{objects: map[string]string{base + "data/big.bin": strings.Repeat("b", 64<<20), base + "data/x.bin": "0123456789"}}
	ro := e.restore(t, src, base)
	req := mustRequest(t, http.MethodGet, e.srv.URL+"/olympos/"+base+"data/big.bin")
	req.Header.Set("X-Amz-Content-Sha256", hexSHA256(""))
	resp, err := e.srv.Client().Do(signer.SignV4(*req, ro.cred.AccessKey, ro.cred.Secret, "", testRegion))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	line := func(status string) string {
		for _, l := range strings.Split(e.logs.String(), "\n") {
			if strings.Contains(l, `"ingest request"`) && strings.Contains(l, `"status":"`+status+`"`) {
				return l
			}
		}
		return ""
	}
	deadline := time.Now().Add(10 * time.Second)
	for line("aborted") == "" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	l := line("aborted")
	for _, want := range []string{`"sent_bytes":`, `"object_bytes":67108864`, `"took_ms":`, `"source_wait_ms":`, `i/o timeout`} {
		if !strings.Contains(l, want) {
			t.Errorf("the log of a broken read lacks %s: %s", want, l)
		}
	}
	wantStatus(t, e.do(t, ro.cred, http.MethodGet, "/olympos/"+base+"data/x.bin", ""), http.StatusOK)
	if l := line("200"); !strings.Contains(l, `"sent_bytes":10`) || strings.Contains(l, `"broke_off"`) {
		t.Errorf("the log of a served read: %s", l)
	}
}

// heldSource is a fakeSource whose Open waits until release is closed.
type heldSource struct {
	*fakeSource
	opened  chan struct{}
	release chan struct{}
}

func (h *heldSource) Open(ctx context.Context, key string) (io.ReadCloser, ingest.ObjectRecord, error) {
	h.opened <- struct{}{}
	<-h.release
	return h.fakeSource.Open(ctx, key)
}

// TestHandlerReadsAtOnce: each GET of a source's object holds a buffer of
// the server, so a run has only so many at once. One more is told to come
// again (503 SlowDown, which ClickHouse does), and the run goes on.
func TestHandlerReadsAtOnce(t *testing.T) {
	const most = 3
	e := newEnv(t, ingest.WithMaxReads(most))
	base := uuid.NewString() + "/"
	target := "/olympos/" + base + "data/x.bin"
	src := &heldSource{fakeSource: &fakeSource{objects: map[string]string{base + "data/x.bin": "0123456789"}},
		opened: make(chan struct{}, most+1), release: make(chan struct{})}
	ro := e.restore(t, src, base)
	var wg sync.WaitGroup
	for range most {
		wg.Go(func() {
			if r := e.do(t, ro.cred, http.MethodGet, target, ""); r.status != http.StatusOK || r.body != "0123456789" {
				t.Errorf("a read within the limit: %s", r)
			}
		})
	}
	for range most {
		select {
		case <-src.opened:
		case <-time.After(10 * time.Second):
			t.Fatal("the reads within the limit did not all reach the source")
		}
	}
	over := make(chan reply, 1)
	go func() { over <- e.do(t, ro.cred, http.MethodGet, target, "") }()
	select {
	case r := <-over:
		wantRefused(t, r, http.StatusServiceUnavailable, "SlowDown")
	case <-src.opened:
		t.Error("a read over the limit reached the source")
	case <-time.After(10 * time.Second):
		t.Error("a read over the limit was not answered")
	}
	close(src.release)
	wg.Wait()
	// The places are free again.
	wantStatus(t, e.do(t, ro.cred, http.MethodGet, target, ""), http.StatusOK)
	notStopped(t, ro.s)
}
