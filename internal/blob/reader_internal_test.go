package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"testing"
)

// failingBody fails mid-read with the transport error the Azure SDK's
// retrying reader produces: a *url.Error carrying the full request URL.
type failingBody struct{ err error }

func (b failingBody) Read([]byte) (int, error) { return 3, b.err }
func (b failingBody) Close() error             { return nil }

func TestRangeObjectScrubsBodyErrors(t *testing.T) {
	const sig = "SECRETSIGNATURE%2Bvalue"
	cause := context.DeadlineExceeded
	uerr := &url.Error{Op: "Get", URL: "https://acct.blob.core.windows.net/c/b.zip?sv=2022-11-02&se=2030-01-01&sig=" + sig, Err: cause}
	o := &rangeObject{ctx: context.Background(), size: 100, scrub: scrubAzure,
		fetch: func(context.Context, int64, int64) (io.ReadCloser, string, error) { return failingBody{uerr}, "", nil }}
	_, err := o.ReadAt(make([]byte, 10), 0)
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "sig=") || strings.Contains(err.Error(), sig) {
		t.Fatalf("error leaks the SAS: %q", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error chain lost: %v", err)
	}
}

// halfBody gives one byte, then ends early.
type halfBody struct{ onEnd func() }

func (b *halfBody) Read(p []byte) (int, error) {
	if b.onEnd == nil {
		return 0, io.EOF
	}
	b.onEnd()
	b.onEnd = nil
	p[0] = 'x'
	return 1, nil
}
func (b *halfBody) Close() error { return nil }

// A reader that went away while its answer broke off sees its own end, not
// a storage that failed (the ingest endpoint stops a run for that).
func TestRangeObjectEndsWithItsReader(t *testing.T) {
	for last := 1; last <= readTries; last++ {
		ctx, cancel := context.WithCancel(context.Background())
		tries := 0
		o := &rangeObject{ctx: ctx, size: 100, scrub: scrubAzure, pinned: true,
			fetch: func(_ context.Context, off, _ int64) (io.ReadCloser, string, error) {
				tries++
				return &halfBody{onEnd: func() {
					if tries == last {
						cancel()
					}
				}}, fmt.Sprintf("bytes %d-9/100", off), nil
			}}
		if n, err := o.ReadAt(make([]byte, 10), 0); n != last || !errors.Is(err, context.Canceled) || tries != last {
			t.Fatalf("gone in try %d: %d bytes after %d tries: %v", last, n, tries, err)
		}
		cancel()
	}
}

func TestRangeObjectScrubsFetchErrors(t *testing.T) {
	uerr := &url.Error{Op: "Get", URL: "https://acct.blob.core.windows.net/c/b.zip?sig=SECRETSIG", Err: context.Canceled}
	o := &rangeObject{ctx: context.Background(), size: 100, scrub: scrubAzure,
		fetch: func(context.Context, int64, int64) (io.ReadCloser, string, error) { return nil, "", uerr }}
	_, err := o.ReadAt(make([]byte, 10), 0)
	if err == nil || strings.Contains(err.Error(), "SECRETSIG") || !errors.Is(err, context.Canceled) {
		t.Fatalf("fetch error: %v", err)
	}
}
