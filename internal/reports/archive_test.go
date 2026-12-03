//go:build dev

package reports_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testutil.StopMinIO()
	os.Exit(code)
}

const signingKey = "olympos-report-signing"

// nfsArchive is an NFS destination below a temporary root, and the
// resolver that writes to it.
func nfsArchive(t *testing.T, r raw) (dest string, dir string, res *blob.DestResolver) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "vol"), 0o700); err != nil {
		t.Fatal(err)
	}
	dest = r.id(`INSERT INTO destinations (name, kind, account, container, path, prefix, auth)
		VALUES ('reports-nfs', 'nfs', '', '', $1, 'olympos', 'none') RETURNING id::text`, filepath.Join(root, "vol", "archive"))
	w, err := blob.OpenFS(blob.FSTarget{Path: filepath.Join(root, "vol", "archive")}, blob.StorageOptions{NFSRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	return dest, w.Dir(), &blob.DestResolver{DB: r.db, Storage: blob.StorageOptions{NFSRoot: root}}
}

// backupWeek seeds a cluster and a week of backup runs (2 to 8 November
// 2026): succeeded scheduled activations and failed ones, every day rolled.
func backupWeek(r raw, succeeded, failed int) {
	c := r.id(`INSERT INTO clusters (name, labels, api_version) VALUES ('prod-1', '{"team":"payments","env":"prod"}', 'v1.35.1') RETURNING id::text`)
	for d := 2; d <= 8; d++ {
		r.exec(`INSERT INTO metrics_rollups (source, day) VALUES ('backup_runs', $1)`, time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC))
	}
	r.exec(`INSERT INTO metrics_daily (day, cluster_id, metric, value, dims) VALUES
		('2026-11-03', $1, 'backup.runs', $2, '{"target_id":"t1","job_id":"j1","engine":"postgresql","outcome":"succeeded"}'),
		('2026-11-04', $1, 'backup.runs', $3, '{"target_id":"t1","job_id":"j1","engine":"postgresql","outcome":"failed"}')`, c, succeeded, failed)
}

func archiver(db *store.DB, kv secrets.KeyVault, res reports.ArchiveWriter, now *time.Time) *reports.Archiver {
	return &reports.Archiver{DB: db, KV: kv, KeyName: signingKey, Blob: res, Log: quiet(), Now: func() time.Time { return *now }}
}

type archivedRun struct {
	id, status, path, keyID, sig string
	manifest                     []byte
	locked                       bool
	lockUntil                    *time.Time
	generatedAt                  time.Time
}

func archivedRunOf(t *testing.T, db *store.DB, def string) archivedRun {
	t.Helper()
	var a archivedRun
	if err := db.QueryRow(context.Background(), `SELECT id::text, archive_status, archive_path, signature_key_id, signature, manifest,
		archive_locked, archive_lock_until, generated_at FROM report_runs WHERE definition_id = $1`, def).
		Scan(&a.id, &a.status, &a.path, &a.keyID, &a.sig, &a.manifest, &a.locked, &a.lockUntil, &a.generatedAt); err != nil {
		t.Fatal(err)
	}
	return a
}

// A generated run is signed and archived; viewing it reads the archive
// only, and shows the archived numbers after the data changed (spec §10,
// snapshot integrity). A changed report.json is refused, logged and alerted.
func TestArchiveAndView(t *testing.T) {
	arch := &reports.Archiver{}
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		return []server.Module{&reports.API{DB: e.DB, Archive: arch, Log: e.Log}}
	}})
	db, ctx := e.DB, context.Background()
	r := raw{t, db, ctx}
	dest, dir, res := nfsArchive(t, r)
	now := ts("2026-11-09T09:00:00Z")
	*arch = *archiver(db, e.KV, res, &now)
	arch.Log = e.Log
	// The PDF with the pinned Typst (none locally without it: then the run is
	// archived without one, as a manifest may be).
	pdf := reports.PDFForTest(t)
	if pdf != nil {
		arch.PDF = pdf.RenderPDF
	}
	backupWeek(r, 9, 1)
	def := definition(r, "backups", "weekly", 1, "UTC", "all", ts("2026-11-03T00:00:00Z"))
	r.exec(`UPDATE report_definitions SET archive_destination_id = $2 WHERE id = $1`, def, dest)
	sch := &reports.Scheduler{DB: db, Log: quiet(), Now: func() time.Time { return now }, Archive: arch, Issuer: authz.IssuerLocal}
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	run := runs(t, db, def)
	a := archivedRunOf(t, db, def)
	if len(run) != 1 || a.status != "archived" || a.locked || !strings.HasPrefix(a.keyID, signingKey+"/") {
		t.Fatalf("run %+v, archive %+v", run, a)
	}
	wantPath := "olympos/reports/" + def + "/2026-11-02_2026-11-08/"
	if a.path != wantPath || a.lockUntil == nil || !a.lockUntil.Equal(a.generatedAt.AddDate(7, 0, 0)) {
		t.Fatalf("archive path %q, lock until %v (generated %v)", a.path, a.lockUntil, a.generatedAt)
	}

	// The objects: report.json is the stored snapshot byte for byte, the
	// manifest names its hash and the signature verifies over the manifest.
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, a.path, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !bytes.Equal(read(reports.ObjectReport), run[0].snapshot) || !bytes.Equal(read(reports.ObjectManifest), a.manifest) {
		t.Fatal("archived objects are not the stored snapshot and manifest")
	}
	var m reports.Manifest
	if err := json.Unmarshal(a.manifest, &m); err != nil {
		t.Fatal(err)
	}
	if m.Format != reports.ManifestFormat || m.RunID != run[0].id || m.Definition != def || m.Period.Start != "2026-11-02" ||
		m.Period.Last != "2026-11-08" || m.DataSHA256 != run[0].sum || (m.PDFSHA256 != "") != (pdf != nil) || m.TemplateVersion != reports.TemplateVersion {
		t.Fatalf("manifest %+v", m)
	}
	var sf reports.SignatureFile
	if err := json.Unmarshal(read(reports.ObjectSignature), &sf); err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(sf.Signature)
	d := sha256.Sum256(a.manifest)
	if sf.Algorithm != "ES256" || sf.KeyID != a.keyID || e.KV.Verify(ctx, sf.KeyID, d[:], sig) != nil {
		t.Fatalf("signature file %+v", sf)
	}
	if pdf != nil {
		// report.pdf is the snapshot's PDF, byte for byte, and its hash is signed.
		want, err := pdf.RenderPDF(ctx, mustDecode(t, run[0].snapshot))
		if err != nil {
			t.Fatal(err)
		}
		if got := read(reports.ObjectPDF); !bytes.Equal(got, want) || m.PDFSHA256 != sha256Hex(got) {
			t.Fatal("report.pdf is not the snapshot's PDF, or not the one the manifest names")
		}
	} else if _, err := os.Stat(filepath.Join(dir, a.path, reports.ObjectPDF)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a PDF without a renderer: %v", err)
	}

	// Change the data: a report made now for the same week counts the new
	// numbers, the archived one keeps its own.
	r.exec(`UPDATE metrics_daily SET value = 5 WHERE metric = 'backup.runs' AND dims->>'outcome' = 'failed'`)
	live := definition(r, "backups", "weekly", 1, "UTC", "all", ts("2026-11-03T00:00:00Z"))
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	liveSnap, err := reports.DecodeSnapshot(runs(t, db, live)[0].snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if got := liveSnap.Current.Backups.Runs; got.Num != 9 || got.Den != 14 {
		t.Fatalf("live numbers %+v, want 9 of 14", got)
	}
	got, err := arch.Open(ctx, uuid.MustParse(run[0].id))
	if err != nil {
		t.Fatal(err)
	}
	if n := got.Snapshot.Current.Backups.Runs; n.Num != 9 || n.Den != 10 || got.KeyID != a.keyID {
		t.Fatalf("archived numbers %+v, want 9 of 10", n)
	}
	admin := e.Login(e.Principal("admin", "Member", "admin"))
	viewer := e.Login(e.Principal("viewer", "Member", "viewer"))
	view := func(c *apitest.Client, id string) (int, http.Header, string) {
		t.Helper()
		resp, err := c.HTTP.Get(e.Srv.URL + "/api/v1/reports/runs/" + id + "/view")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}
	code, h, body := view(admin, run[0].id)
	wantHTML, _ := reports.RenderHTML(got.Snapshot)
	if code != 200 || body != string(wantHTML) || !strings.HasPrefix(h.Get("Content-Security-Policy"), "sandbox;") ||
		h.Get("X-Olympos-Report-Data-Sha256") != run[0].sum {
		t.Fatalf("view: %d %v", code, h)
	}
	if !strings.Contains(body, "90.0") && !strings.Contains(body, "90 %") && !strings.Contains(body, "90%") {
		t.Fatalf("the view does not show the archived 90 %% success")
	}
	if code, _, _ := view(viewer, run[0].id); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
	if code, _, body := view(admin, runs(t, db, live)[0].id); code != 409 || !strings.Contains(body, "not archived") {
		t.Fatalf("a run without an archive: %d %s", code, body)
	}
	if code, _, _ := view(admin, uuid.NewString()); code != 404 {
		t.Fatalf("unknown run: %d", code)
	}

	// The PDF is served only verified; a changed report.pdf is refused.
	getPDF := func() (int, []byte) {
		t.Helper()
		resp, err := admin.HTTP.Get(e.Srv.URL + "/api/v1/reports/runs/" + run[0].id + "/pdf")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if pdf == nil {
		if code, _ := getPDF(); code != 404 {
			t.Fatalf("pdf of a run archived without one: %d", code)
		}
	} else {
		orig := read(reports.ObjectPDF)
		if code, b := getPDF(); code != 200 || !bytes.Equal(b, orig) {
			t.Fatalf("pdf: %d, %d bytes", code, len(b))
		}
		pp := filepath.Join(dir, a.path, reports.ObjectPDF)
		changedPDF := bytes.Clone(orig)
		changedPDF[len(changedPDF)/2] ^= 1
		if err := os.Chmod(pp, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pp, changedPDF, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := arch.Open(ctx, uuid.MustParse(run[0].id)); !errors.Is(err, reports.ErrArchiveRefused) || !strings.Contains(err.Error(), "pdf_sha256") {
			t.Fatalf("changed report.pdf: %v", err)
		}
		if code, b := getPDF(); code != 409 || bytes.Contains(b, []byte("%PDF")) {
			t.Fatalf("changed report.pdf served: %d", code)
		}
		if code, _, _ := view(admin, run[0].id); code != 409 {
			t.Fatalf("a report with a changed PDF viewed: %d", code)
		}
		if err := os.WriteFile(pp, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := arch.Open(ctx, uuid.MustParse(run[0].id)); err != nil {
			t.Fatalf("the original PDF back: %v", err)
		}
	}

	// Change report.json in the archive: refused, nothing shown, logged and
	// report.verification_failed emitted.
	p := filepath.Join(dir, a.path, reports.ObjectReport)
	changed := bytes.Replace(read(reports.ObjectReport), []byte(`"num": 9`), []byte(`"num": 10`), 1)
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := arch.Open(ctx, uuid.MustParse(run[0].id)); !errors.Is(err, reports.ErrArchiveRefused) || !strings.Contains(err.Error(), "data_sha256") {
		t.Fatalf("changed report.json: %v", err)
	}
	code, _, body = view(admin, run[0].id)
	if code != 409 || strings.Contains(body, "<html") || strings.Contains(body, "Backups") {
		t.Fatalf("changed report.json shown: %d %s", code, body)
	}
	var events int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE event_type = $1 AND payload->>'run_id' = $2`,
		notify.ReportVerificationFailed, run[0].id).Scan(&events); err != nil || events != 1 {
		t.Fatalf("report.verification_failed: %d events, %v (one per run and day)", events, err)
	}
	if !strings.Contains(e.LogBuf.String(), "archived report refused") {
		t.Fatal("the refusal is not logged")
	}

	// The archive is write-once: the manifest and where it went cannot
	// change, and an archived run stays archived.
	for _, q := range []string{
		`UPDATE report_runs SET manifest = 'x' WHERE id = $1`,
		`UPDATE report_runs SET archive_path = 'elsewhere/' WHERE id = $1`,
		`UPDATE report_runs SET signature_key_id = 'other/1' WHERE id = $1`,
		`UPDATE report_runs SET archive_status = 'pending', archived_at = NULL WHERE id = $1`,
	} {
		if _, err := db.Exec(ctx, q, run[0].id); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: %v", q, err)
		}
	}
	// G may still change the delivery status.
	r.exec(`UPDATE report_runs SET status = 'sent' WHERE id = $1`, run[0].id)
}

// The tamper cases of VerifyArchive, on objects as Archiver writes them:
// every change of report.json, report.pdf or the manifest, and every
// signature that is not the report signing key's over this run's
// manifest, is refused.
func TestVerifyArchiveRefuses(t *testing.T) {
	ctx := context.Background()
	kv := &secrets.LocalKeyVault{Dir: t.TempDir()}
	run, def := uuid.New(), uuid.New()
	report := []byte(`{"schema":1,"template_version":"1","report":{"definition_id":"` + def.String() + `","run_id":"` + run.String() + `"}}` + "\n")
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	pdf := []byte("%PDF-1.7 report")
	manifest := func(mod func(*reports.Manifest)) []byte {
		m := reports.Manifest{Format: reports.ManifestFormat, RunID: run.String(), Definition: def.String(),
			Period: reports.ManifestPeriod{Start: "2026-11-01", Last: "2026-11-30"}, DataSHA256: sum(report), PDFSHA256: sum(pdf),
			TemplateVersion: "1", GeneratedAt: "2026-12-01T08:00:00Z"}
		if mod != nil {
			mod(&m)
		}
		b, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sign := func(key string, raw []byte) []byte {
		sf, err := reports.SignManifest(ctx, kv, key, raw)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(sf)
		return b
	}
	good := manifest(nil)
	want := reports.Expected{RunID: run, Definition: def, PeriodStart: "2026-11-01", PeriodLast: "2026-11-30", DataSHA256: sum(report), Manifest: good}
	files := reports.ArchivedFiles{Report: report, PDF: pdf, Manifest: good, Signature: sign(signingKey, good)}
	if _, snap, err := reports.VerifyArchive(ctx, kv, signingKey, want, files); err != nil || snap.Report.RunID != run.String() {
		t.Fatalf("the archive as written: %v", err)
	}
	if _, _, err := reports.VerifyArchive(ctx, kv, strings.ToUpper(signingKey), want, files); err != nil {
		t.Fatalf("key names are case-insensitive: %v", err)
	}

	flip := func(b []byte, i int) []byte { c := bytes.Clone(b); c[i] ^= 1; return c }
	otherRun := manifest(func(m *reports.Manifest) { m.RunID = uuid.NewString() })
	otherPeriod := manifest(func(m *reports.Manifest) { m.Period.Last = "2026-11-29" })
	noPDF := manifest(func(m *reports.Manifest) { m.PDFSHA256 = "" })
	var sf reports.SignatureFile
	_ = json.Unmarshal(files.Signature, &sf)
	sigBytes, _ := base64.StdEncoding.DecodeString(sf.Signature)
	wrongSig, _ := json.Marshal(reports.SignatureFile{Algorithm: "ES256", KeyID: sf.KeyID, Signature: base64.StdEncoding.EncodeToString(flip(sigBytes, 10))})
	otherAlg, _ := json.Marshal(reports.SignatureFile{Algorithm: "RS256", KeyID: sf.KeyID, Signature: sf.Signature})
	unknownKey, _ := json.Marshal(reports.SignatureFile{Algorithm: "ES256", KeyID: signingKey + "/9", Signature: sf.Signature})
	for _, c := range []struct {
		name string
		mod  func(*reports.ArchivedFiles, *reports.Expected)
		says string
	}{
		{"report.json changed", func(f *reports.ArchivedFiles, _ *reports.Expected) { f.Report = flip(report, 30) }, "data_sha256"},
		{"report.json of another run", func(f *reports.ArchivedFiles, w *reports.Expected) {
			f.Report = bytes.Replace(report, []byte(run.String()), []byte(uuid.NewString()), 1)
			m := manifest(func(m *reports.Manifest) { m.DataSHA256 = sum(f.Report) })
			f.Manifest, f.Signature, w.Manifest, w.DataSHA256 = m, sign(signingKey, m), m, sum(f.Report)
		}, "another run"},
		{"report.pdf changed", func(f *reports.ArchivedFiles, _ *reports.Expected) { f.PDF = flip(pdf, 3) }, "pdf_sha256"},
		{"a PDF the manifest does not name", func(f *reports.ArchivedFiles, w *reports.Expected) {
			f.Manifest, f.Signature, w.Manifest = noPDF, sign(signingKey, noPDF), noPDF
		}, "names no PDF"},
		{"manifest changed", func(f *reports.ArchivedFiles, _ *reports.Expected) { f.Manifest = flip(good, 40) }, "signature does not verify"},
		{"manifest of another run, signed", func(f *reports.ArchivedFiles, w *reports.Expected) {
			f.Manifest, f.Signature, w.Manifest = otherRun, sign(signingKey, otherRun), otherRun
		}, "manifest of run"},
		{"manifest of another period, signed", func(f *reports.ArchivedFiles, w *reports.Expected) {
			f.Manifest, f.Signature, w.Manifest = otherPeriod, sign(signingKey, otherPeriod), otherPeriod
		}, "period"},
		{"a validly signed manifest that is not the run's", func(f *reports.ArchivedFiles, _ *reports.Expected) {
			f.Manifest, f.Signature = otherRun, sign(signingKey, otherRun)
		}, "not the manifest signed"},
		{"wrong signature", func(f *reports.ArchivedFiles, _ *reports.Expected) { f.Signature = wrongSig }, "signature does not verify"},
		{"signed by another key", func(f *reports.ArchivedFiles, _ *reports.Expected) { f.Signature = sign("olympos-manifest", good) }, "not by the report signing key"},
		{"unknown key version", func(f *reports.ArchivedFiles, _ *reports.Expected) { f.Signature = unknownKey }, "not found"},
		{"another algorithm", func(f *reports.ArchivedFiles, _ *reports.Expected) { f.Signature = otherAlg }, "algorithm"},
		{"signature file with an extra field", func(f *reports.ArchivedFiles, _ *reports.Expected) {
			f.Signature = bytes.Replace(files.Signature, []byte(`{`), []byte(`{"x":1,`), 1)
		}, "unknown field"},
		{"no signature", func(f *reports.ArchivedFiles, _ *reports.Expected) { f.Signature = nil }, "manifest.json.sig"},
	} {
		f, w := files, want
		c.mod(&f, &w)
		_, _, err := reports.VerifyArchive(ctx, kv, signingKey, w, f)
		if !errors.Is(err, reports.ErrArchiveRefused) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// fixedArchive writes to and reads from one S3 bucket, whatever the
// destination.
type fixedArchive struct{ s *blob.S3 }

func (f fixedArchive) ForDestination(context.Context, uuid.UUID) (blob.Writer, error) {
	return f.s, nil
}
func (f fixedArchive) ReaderFor(context.Context, uuid.UUID) (blob.Reader, error) { return f.s, nil }

// On a bucket with Object Lock every archived object is written with a
// compliance-mode retention until the generation time plus the report tier,
// and tagged olympos-tier=report; a retry after a failed attempt writes the
// same objects again and keeps those already there.
func TestArchiveS3ObjectLock(t *testing.T) {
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

	kv := &secrets.LocalKeyVault{Dir: t.TempDir()}
	now := ts("2026-12-01T09:00:00Z")
	arch := archiver(db, kv, fixedArchive{s3}, &now)
	arch.RetentionYears = 7
	arch.PDF = fakePDF
	sch := &reports.Scheduler{DB: db, Log: quiet(), Now: func() time.Time { return now }, Issuer: authz.IssuerLocal}
	if err := sch.Tick(ctx); err != nil { // generated, not archived
		t.Fatal(err)
	}
	// A first attempt that stopped after report.json, locked for a day only.
	// MinIO refuses a retain-until date in its past, so the day runs from
	// the real clock, not from the test's fixed now.
	run := runs(t, db, def)
	if len(run) != 1 || run[0].status != "generated" {
		t.Fatalf("runs %+v", run)
	}
	pre := reports.ArchivePath("olympos", uuid.MustParse(def), "2026-11-01", "2026-11-30")
	if _, err := s3.UploadLocked(ctx, pre+reports.ObjectReport, bytes.NewReader(run[0].snapshot), "application/json",
		map[string]string{"olympos-tier": reports.ReportTier}, time.Now().Add(blob.ShortLock)); err != nil {
		t.Fatal(err)
	}
	sch.Archive = arch
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	a := archivedRunOf(t, db, def)
	if a.status != "archived" || !a.locked || a.path != pre {
		t.Fatalf("archive %+v", a)
	}
	until := a.generatedAt.AddDate(7, 0, 0)
	for _, name := range []string{reports.ObjectReport, reports.ObjectPDF, reports.ObjectManifest, reports.ObjectSignature} {
		mode, got, err := rc.GetObjectRetention(ctx, bucket, pre+name, "")
		if err != nil || mode == nil || *mode != minio.Compliance || got == nil || !got.Equal(until.UTC().Truncate(time.Second)) {
			t.Errorf("%s: retention %v until %v (want %s), %v", name, mode, got, until.UTC(), err)
		}
		tags, err := rc.GetObjectTagging(ctx, bucket, pre+name, minio.GetObjectTaggingOptions{})
		if err != nil || tags.ToMap()["olympos-tier"] != reports.ReportTier {
			t.Errorf("%s: tags %v, %v", name, tags, err)
		}
	}
	if got, err := arch.Open(ctx, uuid.MustParse(run[0].id)); err != nil || !got.Locked || !got.LockUntil.Equal(until) {
		t.Fatalf("open: %+v %v", got, err)
	}
}

// An archive that cannot be written is tried again, spaced out, and fails
// after MaxArchiveAttempts with report.archive_failed; the manifest is
// signed once, so every attempt would write the same bytes.
func TestArchiveRetriesThenFails(t *testing.T) {
	db, ctx := testutil.DB(t), context.Background()
	r := raw{t, db, ctx}
	dest := r.id(`INSERT INTO destinations (name, account, container, prefix, auth) VALUES ('unreachable', 'acct', 'c', '', 'managed_identity') RETURNING id::text`)
	def := definition(r, "executive", "monthly", 1, "UTC", "all", ts("2026-11-15T00:00:00Z"))
	r.exec(`UPDATE report_definitions SET archive_destination_id = $2 WHERE id = $1`, def, dest)
	now := ts("2026-12-01T09:00:00Z")
	arch := archiver(db, &secrets.LocalKeyVault{Dir: t.TempDir()}, failingArchive{}, &now)
	arch.PDF = fakePDF
	sch := &reports.Scheduler{DB: db, Log: quiet(), Now: func() time.Time { return now }, Archive: arch, Issuer: authz.IssuerLocal}
	var first []byte
	for i := 0; i < reports.MaxArchiveAttempts; i++ {
		if err := sch.Tick(ctx); err == nil || !strings.Contains(err.Error(), "storage down") {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
		a := archivedRunOf(t, db, def)
		if first == nil {
			first = a.manifest
		}
		if !bytes.Equal(a.manifest, first) {
			t.Fatal("the manifest was signed again")
		}
		// Not before the next attempt is due.
		if err := sch.Tick(ctx); err != nil && i < reports.MaxArchiveAttempts-1 {
			t.Fatalf("a tick before the retry is due tried again: %v", err)
		}
		now = now.Add(4*time.Hour + time.Minute)
	}
	if a := archivedRunOf(t, db, def); a.status != "failed" {
		t.Fatalf("after %d attempts: %s", reports.MaxArchiveAttempts, a.status)
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE event_type = $1`, notify.ReportArchiveFailed).Scan(&n); err != nil || n != 1 {
		t.Fatalf("report.archive_failed: %d, %v", n, err)
	}
	if err := sch.Tick(ctx); err != nil {
		t.Fatalf("a failed archive is not tried again: %v", err)
	}
}

// failingArchive is a destination whose storage does not answer.
type failingArchive struct{}

type failingWriter struct{}

func (failingWriter) Upload(context.Context, string, io.Reader, string, map[string]string) (blob.UploadResult, error) {
	return blob.UploadResult{}, errors.New("storage down")
}
func (failingWriter) Prefix() string { return "" }

func (failingArchive) ForDestination(context.Context, uuid.UUID) (blob.Writer, error) {
	return failingWriter{}, nil
}
func (failingArchive) ReaderFor(context.Context, uuid.UUID) (blob.Reader, error) {
	return nil, errors.New("storage down")
}

// fakePDF is a deterministic stand-in for the Typst renderer.
func fakePDF(_ context.Context, s *reports.Snapshot) ([]byte, error) {
	return []byte("%PDF-1.7 report " + s.Report.RunID + "\n"), nil
}

func mustDecode(t *testing.T, b []byte) *reports.Snapshot {
	t.Helper()
	s, err := reports.DecodeSnapshot(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
