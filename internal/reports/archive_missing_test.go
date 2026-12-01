//go:build dev

package reports_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/email/smtptest"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// archivedObjects are the objects of an archive with a PDF.
var archivedObjects = []string{reports.ObjectReport, reports.ObjectPDF, reports.ObjectManifest, reports.ObjectSignature}

// A deleted object of an archived run is a refusal, as a changed one is
// (security review v0.6, finding 10): on the NFS archive each missing
// object shows nothing, answers 409 and emits report.verification_failed.
// Storage that is not there (the share not mounted) or a Key Vault that does
// not answer is an outage: 503, no alert.
func TestArchiveMissingObjectNFS(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	def := x.define(t, nil, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	a := archivedRunOf(t, x.DB, def)
	if a.status != "archived" {
		t.Fatalf("archive %+v", a)
	}
	ctx := context.Background()
	for i, name := range archivedObjects {
		p := filepath.Join(x.dir, a.path, name)
		if err := os.Rename(p, p+".away"); err != nil {
			t.Fatal(err)
		}
		*x.now = x.now.AddDate(0, 0, 1) // report.verification_failed is once per run and day
		_, err := x.arch.Open(ctx, uuid.MustParse(run))
		if !errors.Is(err, reports.ErrArchiveRefused) || !strings.Contains(err.Error(), name+" is missing from the archive") {
			t.Fatalf("without %s: %v, want a refusal", name, err)
		}
		for _, view := range []string{"/view", "/pdf"} {
			code, _, body := get(t, x.admin, x.Srv.URL, "/api/v1/reports/runs/"+run+view)
			if code != 409 || strings.Contains(body, "<html") || strings.Contains(body, "%PDF") || !strings.Contains(body, "deleted") {
				t.Fatalf("%s without %s: %d %s", view, name, code, body)
			}
		}
		if n := x.events(t, notify.ReportVerificationFailed); n != i+1 {
			t.Fatalf("without %s: %d report.verification_failed, want %d", name, n, i+1)
		}
		if err := os.Rename(p+".away", p); err != nil {
			t.Fatal(err)
		}
		if _, err := x.arch.Open(ctx, uuid.MustParse(run)); err != nil {
			t.Fatalf("%s back: %v", name, err)
		}
	}
	if !strings.Contains(x.LogBuf.String(), "is missing from the archive") {
		t.Fatal("the refusal is not logged")
	}

	// An outage is not a refusal: the share not mounted, a vault that does
	// not answer.
	events := x.events(t, notify.ReportVerificationFailed)
	*x.now = x.now.AddDate(0, 0, 1)
	if err := os.Rename(x.dir, x.dir+".unmounted"); err != nil {
		t.Fatal(err)
	}
	if _, err := x.arch.Open(ctx, uuid.MustParse(run)); err == nil || errors.Is(err, reports.ErrArchiveRefused) {
		t.Fatalf("share not mounted: %v, want an error that is not a refusal", err)
	}
	if code, _, _ := get(t, x.admin, x.Srv.URL, "/api/v1/reports/runs/"+run+"/view"); code != 503 {
		t.Fatalf("share not mounted: %d, want 503", code)
	}
	if err := os.Rename(x.dir+".unmounted", x.dir); err != nil {
		t.Fatal(err)
	}
	kv := x.arch.KV
	x.arch.KV = vaultDown{kv}
	if code, _, _ := get(t, x.admin, x.Srv.URL, "/api/v1/reports/runs/"+run+"/view"); code != 503 {
		t.Fatalf("Key Vault down: %d, want 503", code)
	}
	x.arch.KV = kv
	if n := x.events(t, notify.ReportVerificationFailed); n != events {
		t.Fatalf("an outage emitted report.verification_failed (%d, was %d)", n, events)
	}
}

// vaultDown is a Key Vault whose Verify does not answer.
type vaultDown struct{ secrets.KeyVault }

func (vaultDown) Verify(context.Context, string, []byte, []byte) error {
	return errors.New("key vault: connection refused")
}

// Delivery of a run whose archived object was deleted fails at once, sends
// nothing and is not tried again; the outage of the same storage defers it.
func TestDeliveryArchiveMissingObject(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	def := x.define(t, []string{"a@contoso.com"}, true)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	a := archivedRunOf(t, x.DB, def)

	// The share not mounted: tried again later, nothing failed.
	if err := os.Rename(x.dir, x.dir+".unmounted"); err != nil {
		t.Fatal(err)
	}
	x.dispatch(t)
	for _, d := range x.deliveries(t, run) {
		if d.status != "pending" {
			t.Fatalf("an outage ended a delivery: %+v", d)
		}
	}
	if err := os.Rename(x.dir+".unmounted", x.dir); err != nil {
		t.Fatal(err)
	}

	// report.pdf deleted: every delivery fails at once.
	p := filepath.Join(x.dir, a.path, reports.ObjectPDF)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	x.due()
	x.dispatch(t)
	got := x.deliveries(t, run)
	if len(got) != 2 {
		t.Fatalf("deliveries %+v", got)
	}
	for _, d := range got {
		if d.status != "failed" || !strings.Contains(d.detail, "does not verify") {
			t.Fatalf("%+v", d)
		}
	}
	if msgs := x.smtp.Received(); len(msgs) != 0 {
		t.Fatalf("sent %d emails", len(msgs))
	}
	if posts := x.slack.Posts(); len(posts) != 0 {
		t.Fatalf("posted %d times to Slack", len(posts))
	}
	if status, _ := x.runState(t, run); status != "failed" || x.events(t, notify.ReportFailed) != 1 ||
		x.events(t, notify.ReportVerificationFailed) != 1 ||
		count(t, x.DB, `SELECT count(*) FROM outbox WHERE event_type = 'report.delivery' AND delivered_at IS NULL`) != 0 {
		t.Fatalf("run %s", status)
	}
}

// On S3 with Object Lock a delete without a version leaves the locked
// version and makes a delete marker: the key answers 404 and the archived
// run is refused, for each of its objects, until the marker is removed.
func TestArchiveMissingObjectS3(t *testing.T) {
	srv := testutil.MinIO(t)
	db, ctx := testutil.DB(t), context.Background()
	r := raw{t, db, ctx}
	rc, err := minio.New(srv.HostPort, &minio.Options{Creds: credentials.NewStaticV4(srv.RootUser, srv.RootPassword, ""), BucketLookup: minio.BucketLookupPath})
	if err != nil {
		t.Fatal(err)
	}
	bucket := "r-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	if err := rc.MakeBucket(ctx, bucket, minio.MakeBucketOptions{ObjectLocking: true}); err != nil {
		t.Fatal(err)
	}
	ak, sk := srv.MinIOUser(t, "reports-"+bucket[2:10], testutil.NoDeleteS3Policy(bucket))
	s3, err := blob.OpenS3(blob.S3Target{Name: "s3", Bucket: bucket, Prefix: "olympos", EndpointOverride: srv.Endpoint, PathStyle: true,
		AccessKeyID: ak, SecretKey: sk}, blob.StorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dest := r.id(`INSERT INTO destinations (name, account, container, prefix, auth) VALUES ('reports-s3', 'acct', 'c', 'olympos', 'managed_identity') RETURNING id::text`)
	def := definition(r, "executive", "monthly", 1, "UTC", "all", ts("2026-11-15T00:00:00Z"))
	r.exec(`UPDATE report_definitions SET archive_destination_id = $2 WHERE id = $1`, def, dest)
	now := ts("2026-12-01T09:00:00Z")
	arch := archiver(db, &secrets.LocalKeyVault{Dir: t.TempDir()}, fixedArchive{s3}, &now)
	arch.PDF = fakePDF
	sch := &reports.Scheduler{DB: db, Log: quiet(), Now: func() time.Time { return now }, Archive: arch, Issuer: authz.IssuerLocal}
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	a := archivedRunOf(t, db, def)
	if a.status != "archived" || !a.locked {
		t.Fatalf("archive %+v", a)
	}
	id := uuid.MustParse(a.id)
	for i, name := range archivedObjects {
		key := a.path + name
		if err := rc.RemoveObject(ctx, bucket, key, minio.RemoveObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		now = now.AddDate(0, 0, 1)
		if _, err := arch.Open(ctx, id); !errors.Is(err, reports.ErrArchiveRefused) || !strings.Contains(err.Error(), name+" is missing from the archive") {
			t.Fatalf("without %s: %v, want a refusal", name, err)
		}
		if n := count(t, db, `SELECT count(*) FROM outbox WHERE event_type = $1`, notify.ReportVerificationFailed); n != i+1 {
			t.Fatalf("without %s: %d report.verification_failed, want %d", name, n, i+1)
		}
		// The locked version is still there: remove the marker, and it verifies.
		marker := ""
		for o := range rc.ListObjects(ctx, bucket, minio.ListObjectsOptions{Prefix: key, WithVersions: true}) {
			if o.Err != nil {
				t.Fatal(o.Err)
			}
			if o.Key == key && o.IsDeleteMarker {
				marker = o.VersionID
			}
		}
		if marker == "" {
			t.Fatalf("%s: no delete marker", name)
		}
		if err := rc.RemoveObject(ctx, bucket, key, minio.RemoveObjectOptions{VersionID: marker}); err != nil {
			t.Fatal(err)
		}
		if _, err := arch.Open(ctx, id); err != nil {
			t.Fatalf("%s back: %v", name, err)
		}
	}
}
