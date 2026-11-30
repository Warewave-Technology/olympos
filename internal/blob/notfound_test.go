package blob_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/blob"
)

// A missing object is ErrObjectNotFound on every reader; storage that does
// not answer, refuses, or (NFS) a destination directory that is not there
// is not, so callers can tell a deleted object from an outage.
func TestReaderObjectNotFound(t *testing.T) {
	ctx := context.Background()

	t.Run("nfs", func(t *testing.T) {
		root, _ := nfsRoot(t)
		w, err := blob.OpenFS(blob.FSTarget{Name: "nas", Path: root + "/nas/olympos/reports"}, blob.StorageOptions{NFSRoot: root})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Upload(ctx, "run1/report.json", bytes.NewReader([]byte("{}")), "", nil); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"run1/report.pdf", "run2/report.json"} { // a file, a whole directory
			if _, err := w.Open(ctx, p); !errors.Is(err, blob.ErrObjectNotFound) || !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s: %v, want ErrObjectNotFound", p, err)
			}
		}
		// The share not mounted: the destination directory is gone.
		if err := os.Rename(w.Dir(), w.Dir()+".away"); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Open(ctx, "run1/report.json"); err == nil || errors.Is(err, blob.ErrObjectNotFound) {
			t.Errorf("without the destination directory: %v, want an error that is not ErrObjectNotFound", err)
		}
	})

	t.Run("s3", func(t *testing.T) {
		f := newFakeS3(t, "bkt", "pfx/report.json", []byte("{}"))
		s, err := blob.OpenS3(blob.S3Target{Name: "s3", Bucket: "bkt", Prefix: "pfx", EndpointOverride: f.srv.URL, PathStyle: true,
			AccessKeyID: "ak", SecretKey: "sk"}, blob.StorageOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Open(ctx, "pfx/report.pdf"); !errors.Is(err, blob.ErrObjectNotFound) {
			t.Errorf("missing key: %v, want ErrObjectNotFound", err)
		}
		for _, code := range []int{http.StatusForbidden, http.StatusServiceUnavailable} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
			s, err := blob.OpenS3(blob.S3Target{Name: "s3", Bucket: "bkt", EndpointOverride: srv.URL, PathStyle: true,
				AccessKeyID: "ak", SecretKey: "sk"}, blob.StorageOptions{})
			if err != nil {
				t.Fatal(err)
			}
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if _, err := s.Open(cctx, "pfx/report.json"); err == nil || errors.Is(err, blob.ErrObjectNotFound) {
				t.Errorf("HTTP %d: %v, want an error that is not ErrObjectNotFound", code, err)
			}
			cancel()
			srv.Close()
		}
	})

	t.Run("azure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/missing.json"):
				w.Header().Set("x-ms-error-code", "BlobNotFound")
				w.WriteHeader(http.StatusNotFound)
			default:
				w.Header().Set("x-ms-error-code", "AuthorizationFailure")
				w.WriteHeader(http.StatusForbidden)
			}
		}))
		t.Cleanup(srv.Close)
		a, err := blob.Open(blob.Target{Name: "az", Account: "acct", Container: "c", Auth: blob.AuthSAS, EndpointOverride: srv.URL,
			SAS: "sp=rcwt&sr=c&se=2099-01-01T00:00:00Z&sig=x"}, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Open(ctx, "reports/missing.json"); !errors.Is(err, blob.ErrObjectNotFound) {
			t.Errorf("missing blob: %v, want ErrObjectNotFound", err)
		}
		if _, err := a.Open(ctx, "reports/refused.json"); err == nil || errors.Is(err, blob.ErrObjectNotFound) {
			t.Errorf("403: %v, want an error that is not ErrObjectNotFound", err)
		}
	})
}
