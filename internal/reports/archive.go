package reports

// Sign and archive (docs/design/scheduled-reports.md, milestone E, spec §4
// steps 4 and 6).
//
// A generated run is archived to its definition's archive destination under
// <prefix>/reports/<definition-id>/<period start>_<period last>/:
//
//	report.json        the stored snapshot, byte for byte
//	report.pdf         the PDF (Archiver.PDF, pdf.go)
//	manifest.json      Manifest: the run, its period and the SHA-256 of both
//	manifest.json.sig  the ES256 signature of manifest.json (SignatureFile)
//
// The signature covers the SHA-256 of manifest.json exactly as stored, not a
// canonical form: the manifest is made once, kept in report_runs.manifest
// and written as it is, so nothing re-encodes it. It is made with the Key
// Vault key keyVault.reportSigningKeyName in the vault and verified with
// its cached public key (secrets.KeyVault).
//
// Every object carries olympos-tier=report and, where the destination locks
// objects (blob.Locker), is locked until the generation time plus the
// report tier (reports.archiveRetentionYears, default 7). Elsewhere the
// tier's lifecycle rule keeps it, and nothing stops a compromised server
// from overwriting it; the signature still shows that it changed.
//
// An archived report is read back only from those objects (Archiver.Open):
// the signature, the manifest's run and period, the hashes of report.json
// and report.pdf and the manifest stored at archive time all have to agree,
// and every object has to be there, or nothing is shown, the refusal is
// logged and report.verification_failed is emitted.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

const (
	// ManifestFormat is the Format of a report manifest.
	ManifestFormat = "olympos.report.manifest/v1"
	// ReportTier is the olympos-tier of archived report objects.
	ReportTier = "report"
	// DefaultArchiveRetentionYears is the report tier's default length.
	DefaultArchiveRetentionYears = 7
	// MaxArchiveAttempts is how often a run's archive is tried before it
	// fails (report.archive_failed). The attempts are spaced 1, 2, 4 …
	// minutes apart, at most 4 hours: about 8 hours in all.
	MaxArchiveAttempts = 10

	// The archived objects' names.
	ObjectReport    = "report.json"
	ObjectPDF       = "report.pdf"
	ObjectManifest  = "manifest.json"
	ObjectSignature = "manifest.json.sig"

	// Reads of the archive are capped: a report is far below these.
	maxReportBytes    = 32 << 20
	maxPDFBytes       = 64 << 20
	maxManifestBytes  = 64 << 10
	maxSignatureBytes = 4 << 10
)

// ErrNotArchived is returned by Open for a run that has no archive (yet).
var ErrNotArchived = errors.New("the report is not archived")

// ErrArchiveRefused is returned when an archived report does not verify: a
// changed or missing report.json, report.pdf, manifest or signature, a wrong
// signature, a key that is not the report signing key, or objects of
// another run. Nothing of such
// an archive is shown. Other errors from Open (storage or Key Vault not
// answering) are not refusals: the archive could not be checked.
var ErrArchiveRefused = errors.New("the archived report does not verify")

// Manifest is what the signature covers (spec §4 step 4), plus the format
// and the run, so that an archive cannot pass for another run's.
type Manifest struct {
	Format string `json:"format"`
	RunID  string `json:"run_id"`
	// Definition is the report definition's ID.
	Definition string         `json:"definition"`
	Period     ManifestPeriod `json:"period"`
	// DataSHA256 is the hex SHA-256 of report.json; PDFSHA256 of
	// report.pdf, "" when the run has no PDF.
	DataSHA256      string `json:"data_sha256"`
	PDFSHA256       string `json:"pdf_sha256"`
	TemplateVersion string `json:"template_version"`
	// GeneratedAt is when the snapshot was collected, RFC 3339 in UTC.
	GeneratedAt string `json:"generated_at"`
}

// ManifestPeriod is the period, as dates in the definition's time zone.
type ManifestPeriod struct {
	Start string `json:"start"` // first day
	Last  string `json:"last"`  // last day
}

// SignatureFile is manifest.json.sig.
type SignatureFile struct {
	// Algorithm is ES256: ECDSA P-256 over the SHA-256 of manifest.json.
	Algorithm string `json:"alg"`
	// KeyID is <name>/<version> of the Key Vault key that signed.
	KeyID string `json:"key_id"`
	// Signature is r||s, 64 bytes, base64 (standard, padded).
	Signature string `json:"signature"`
}

// Encode is the manifest's stored form.
func (m *Manifest) Encode() ([]byte, error) { return encodeJSON(m) }

func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeStrict decodes exactly one JSON value into v, refusing unknown
// fields and trailing data.
func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the JSON value")
	}
	return nil
}

// CheckKeyID checks that keyID names the trusted key: a key ID read from
// storage can name any key in the vault, and KeyVault.Verify does not decide
// which one is trusted. Key Vault key names are case-insensitive.
func CheckKeyID(keyID, trusted string) error {
	name, err := secrets.KeyIDName(keyID)
	if err != nil {
		return err
	}
	if trusted == "" || !strings.EqualFold(name, trusted) {
		return fmt.Errorf("signed by key %q, not by the report signing key %q", clip80(name), clip80(trusted))
	}
	return nil
}

// clip80 shortens a value read from storage for an error message.
func clip80(s string) string { return clip(s, 80) }

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// SignManifest signs raw, a manifest's stored form, with the newest version
// of keyName.
func SignManifest(ctx context.Context, kv secrets.KeyVault, keyName string, raw []byte) (SignatureFile, error) {
	d := sha256.Sum256(raw)
	sig, keyID, err := kv.Sign(ctx, keyName, d[:])
	if err != nil {
		return SignatureFile{}, fmt.Errorf("sign the report manifest: %w", err)
	}
	if err := CheckKeyID(keyID, keyName); err != nil {
		return SignatureFile{}, fmt.Errorf("sign the report manifest: %w", err)
	}
	return SignatureFile{Algorithm: "ES256", KeyID: keyID, Signature: base64.StdEncoding.EncodeToString(sig)}, nil
}

// Expected is what an archive must be of: the run as report_runs holds it.
type Expected struct {
	RunID       uuid.UUID
	Definition  uuid.UUID
	PeriodStart string // YYYY-MM-DD
	PeriodLast  string
	DataSHA256  string
	// Manifest is report_runs.manifest, the bytes signed at archive time.
	Manifest []byte
}

// ArchivedFiles are the objects read back from the archive. PDF is nil when
// it was not read.
type ArchivedFiles struct {
	Report, PDF, Manifest, Signature []byte
}

// VerifyArchive checks archived objects against the run they must be of and
// returns the manifest and the snapshot from report.json. Every mismatch is
// ErrArchiveRefused; an error of the vault that is not about the signature
// (it did not answer) is returned as it is.
func VerifyArchive(ctx context.Context, kv secrets.KeyVault, keyName string, want Expected, f ArchivedFiles) (*Manifest, *Snapshot, error) {
	refuse := func(format string, a ...any) (*Manifest, *Snapshot, error) {
		return nil, nil, fmt.Errorf("%w: %s", ErrArchiveRefused, fmt.Sprintf(format, a...))
	}
	var sf SignatureFile
	if err := decodeStrict(f.Signature, &sf); err != nil {
		return refuse("%s: %s", ObjectSignature, clip80(err.Error()))
	}
	if sf.Algorithm != "ES256" {
		return refuse("%s: algorithm %q, want ES256", ObjectSignature, clip80(sf.Algorithm))
	}
	if err := CheckKeyID(sf.KeyID, keyName); err != nil {
		return refuse("%s: %s", ObjectSignature, err)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(sf.Signature)
	if err != nil || len(sig) != 64 {
		return refuse("%s: not a 64-byte ES256 signature", ObjectSignature)
	}
	d := sha256.Sum256(f.Manifest)
	if err := kv.Verify(ctx, sf.KeyID, d[:], sig); err != nil {
		if errors.Is(err, secrets.ErrSignatureInvalid) || errors.Is(err, secrets.ErrKeyNotFound) || errors.Is(err, secrets.ErrKeyDisabled) {
			return refuse("%s: %v", ObjectManifest, err)
		}
		return nil, nil, fmt.Errorf("verify the report manifest: %w", err)
	}
	// The signature holds; what follows checks that it is this run's.
	if len(want.Manifest) == 0 || !bytes.Equal(f.Manifest, want.Manifest) {
		return refuse("%s is not the manifest signed when the run was archived", ObjectManifest)
	}
	var m Manifest
	if err := decodeStrict(f.Manifest, &m); err != nil {
		return refuse("%s: %s", ObjectManifest, clip80(err.Error()))
	}
	switch {
	case m.Format != ManifestFormat:
		return refuse("manifest format %q, want %s", clip80(m.Format), ManifestFormat)
	case m.RunID != want.RunID.String():
		return refuse("the manifest of run %s, not of run %s", clip80(m.RunID), want.RunID)
	case m.Definition != want.Definition.String():
		return refuse("the manifest of definition %s, not of %s", clip80(m.Definition), want.Definition)
	case m.Period.Start != want.PeriodStart || m.Period.Last != want.PeriodLast:
		return refuse("the manifest of period %s to %s, not %s to %s", clip80(m.Period.Start), clip80(m.Period.Last), want.PeriodStart, want.PeriodLast)
	case m.DataSHA256 != sha256Hex(f.Report):
		return refuse("%s does not match the manifest's data_sha256", ObjectReport)
	case m.DataSHA256 != want.DataSHA256:
		return refuse("the manifest's data_sha256 is not the run's")
	case m.PDFSHA256 != "" && f.PDF != nil && m.PDFSHA256 != sha256Hex(f.PDF):
		return refuse("%s does not match the manifest's pdf_sha256", ObjectPDF)
	case m.PDFSHA256 == "" && f.PDF != nil:
		return refuse("%s is archived, but the manifest names no PDF", ObjectPDF)
	}
	snap, err := DecodeSnapshot(f.Report)
	if err != nil {
		return refuse("%s: %s", ObjectReport, clip80(err.Error()))
	}
	if snap.Report.RunID != want.RunID.String() || snap.TemplateVersion != m.TemplateVersion {
		return refuse("%s is of another run or template version", ObjectReport)
	}
	return &m, snap, nil
}

// ArchiveWriter opens Writers and Readers for destinations
// (blob.DestResolver).
type ArchiveWriter interface {
	blob.Resolver
	blob.ReaderResolver
}

// Archiver archives generated runs and reads archived ones back.
type Archiver struct {
	DB *store.DB
	KV secrets.KeyVault
	// KeyName is keyVault.reportSigningKeyName.
	KeyName string
	Blob    ArchiveWriter
	// RetentionYears is the report tier (default
	// DefaultArchiveRetentionYears).
	RetentionYears int
	// PDF renders a snapshot's PDF ((*PDF).RenderPDF). nil: runs are
	// archived without one and pdf_sha256 is "". It must give the same
	// bytes for the same snapshot: a retry renders again and checks them
	// against the signed hash. A PDF that cannot be rendered (no Typst)
	// fails the attempt, like a storage error.
	PDF func(context.Context, *Snapshot) ([]byte, error)
	Log *slog.Logger
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

func (a *Archiver) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Archiver) years() int {
	if a.RetentionYears > 0 {
		return a.RetentionYears
	}
	return DefaultArchiveRetentionYears
}

// pending is a run waiting for its archive.
type pending struct {
	id, def           uuid.UUID
	start, last       time.Time
	snapshot          []byte
	dataSHA, template string
	generatedAt       time.Time
	manifest          []byte
	signature, keyID  string
	path              string
	lockUntil         *time.Time
	attempts          int
	dest              uuid.UUID
}

// Tick archives the generated runs whose definition has an archive
// destination, oldest first. It runs on the leader of the reports
// scheduler.
func (a *Archiver) Tick(ctx context.Context) error {
	now := a.now()
	rows, err := a.DB.Query(ctx, `SELECT r.id, r.definition_id, r.period_start, r.period_end, r.snapshot, r.data_sha256,
		r.template_version, r.generated_at, r.manifest, r.signature, r.signature_key_id, r.archive_path, r.archive_lock_until,
		r.archive_attempts, COALESCE(r.archive_destination_id, d.archive_destination_id)
		FROM report_runs r JOIN report_definitions d ON d.id = r.definition_id
		WHERE r.archive_status = 'pending' AND r.snapshot IS NOT NULL
		  AND COALESCE(r.archive_destination_id, d.archive_destination_id) IS NOT NULL
		  AND (r.archive_retry_at IS NULL OR r.archive_retry_at <= $1)
		ORDER BY r.generated_at, r.id LIMIT 20`, now)
	if err != nil {
		return err
	}
	var list []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.def, &p.start, &p.last, &p.snapshot, &p.dataSHA, &p.template, &p.generatedAt, &p.manifest,
			&p.signature, &p.keyID, &p.path, &p.lockUntil, &p.attempts, &p.dest); err != nil {
			rows.Close()
			return err
		}
		list = append(list, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, p := range list {
		err := a.archive(ctx, p)
		if err == nil {
			continue
		}
		errs = append(errs, fmt.Errorf("archive report run %s: %w", p.id, err))
		if ferr := a.failed(ctx, p, err, now); ferr != nil {
			errs = append(errs, ferr)
		}
	}
	return errors.Join(errs...)
}

// failed counts a failed attempt; the last one fails the archive and emits
// report.archive_failed.
func (a *Archiver) failed(ctx context.Context, p pending, cause error, now time.Time) error {
	msg := cause.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	attempts := p.attempts + 1
	status := "pending"
	if attempts >= MaxArchiveAttempts {
		status = "failed"
	}
	delay := time.Duration(1<<min(attempts-1, 8)) * time.Minute
	if delay > 4*time.Hour {
		delay = 4 * time.Hour
	}
	return store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE report_runs SET archive_attempts = $2, archive_error = $3, archive_status = $4,
			archive_retry_at = $5 WHERE id = $1 AND archive_status = 'pending'`, p.id, attempts, msg, status, now.Add(delay))
		if err != nil || tag.RowsAffected() == 0 || status != "failed" {
			return err
		}
		a.Log.Error("report archive failed", "run_id", p.id, "definition_id", p.def, "attempts", attempts, "err", msg)
		return notify.Emit(ctx, tx, notify.Event{
			Type: notify.ReportArchiveFailed,
			// Once per failed round: a retry (Reports › Archive) starts another.
			Key:   notify.ReportArchiveFailed + ":" + p.id.String() + ":" + now.UTC().Format(time.RFC3339Nano),
			Title: "A report could not be archived: " + p.start.Format(time.DateOnly) + " to " + p.last.Format(time.DateOnly),
			Link:  "/reports?run=" + p.id.String(),
			Fields: map[string]string{
				"period":   p.start.Format(time.DateOnly) + " – " + p.last.Format(time.DateOnly),
				"attempts": fmt.Sprint(attempts),
			},
			Payload: map[string]any{"run_id": p.id.String(), "definition_id": p.def.String()},
		})
	})
}

// archive writes one run's objects, reads them back verified and marks the
// run archived. The manifest and its signature are made at the first
// attempt and stored before anything is uploaded, so every retry writes the
// same bytes; an object a previous attempt wrote is kept when it holds them.
func (a *Archiver) archive(ctx context.Context, p pending) error {
	w, err := a.Blob.ForDestination(ctx, p.dest)
	if err != nil {
		return err
	}
	snap, err := DecodeSnapshot(p.snapshot)
	if err != nil {
		return err
	}
	var pdf []byte
	if a.PDF != nil {
		if pdf, err = a.PDF(ctx, snap); err != nil {
			return fmt.Errorf("render the PDF: %w", err)
		}
	}
	if p.manifest == nil {
		if err := a.sign(ctx, &p, w.Prefix(), pdf); err != nil {
			return err
		}
	}
	var m Manifest
	if err := decodeStrict(p.manifest, &m); err != nil {
		return fmt.Errorf("the stored manifest: %w", err)
	}
	if m.PDFSHA256 == "" {
		pdf = nil // signed without a PDF
	} else if pdf == nil || sha256Hex(pdf) != m.PDFSHA256 {
		return errors.New("the PDF rendered now is not the one the manifest names: PDF rendering must be deterministic")
	}
	sig, err := encodeJSON(SignatureFile{Algorithm: "ES256", KeyID: p.keyID, Signature: p.signature})
	if err != nil {
		return err
	}
	objects := []struct {
		name, ctype string
		data        []byte
	}{
		{ObjectReport, "application/json", p.snapshot},
		{ObjectPDF, "application/pdf", pdf},
		{ObjectManifest, "application/json", p.manifest},
		{ObjectSignature, "application/json", sig}, // last: the archive is complete once it is there
	}
	for _, o := range objects {
		if o.data == nil {
			continue
		}
		if err := putOnce(ctx, w, p.path+o.name, o.data, o.ctype, *p.lockUntil); err != nil {
			return err
		}
	}
	locked := false
	if l, ok := w.(blob.Locker); ok {
		locked, _ = l.Locks(ctx)
		if blob.LockDenied(ctx, w) {
			a.Log.Warn("report archived without an Object Lock of Olympos's own: grant s3:GetBucketObjectLockConfiguration",
				"run_id", p.id, "destination_id", p.dest)
		}
	}
	want := Expected{RunID: p.id, Definition: p.def, PeriodStart: p.start.Format(time.DateOnly), PeriodLast: p.last.Format(time.DateOnly),
		DataSHA256: p.dataSHA, Manifest: p.manifest}
	if _, _, _, err := a.readVerified(ctx, p.dest, p.path, want, m.PDFSHA256 != ""); err != nil {
		if errors.Is(err, ErrArchiveRefused) {
			a.refused(ctx, p.id, p.def, err)
		}
		return fmt.Errorf("read the archive back: %w", err)
	}
	now := a.now()
	if _, err := a.DB.Exec(ctx, `UPDATE report_runs SET archive_status = 'archived', archived_at = $2, archive_locked = $3,
		archive_attempts = archive_attempts + 1, archive_error = '', archive_retry_at = NULL WHERE id = $1 AND archive_status = 'pending'`,
		p.id, now, locked); err != nil {
		return err
	}
	a.Log.Info("report archived", "run_id", p.id, "definition_id", p.def, "path", p.path, "locked", locked,
		"lock_until", p.lockUntil.UTC().Format(time.RFC3339))
	return nil
}

// sign makes the run's manifest, signs it and stores both with where they
// go, once.
func (a *Archiver) sign(ctx context.Context, p *pending, prefix string, pdf []byte) error {
	start, last := p.start.Format(time.DateOnly), p.last.Format(time.DateOnly)
	m := Manifest{Format: ManifestFormat, RunID: p.id.String(), Definition: p.def.String(),
		Period: ManifestPeriod{Start: start, Last: last}, DataSHA256: sha256Hex(p.snapshot), TemplateVersion: p.template,
		GeneratedAt: p.generatedAt.UTC().Format(time.RFC3339)}
	if m.DataSHA256 != p.dataSHA {
		return errors.New("the stored snapshot does not match its data_sha256")
	}
	if pdf != nil {
		m.PDFSHA256 = sha256Hex(pdf)
	}
	raw, err := m.Encode()
	if err != nil {
		return err
	}
	sf, err := SignManifest(ctx, a.KV, a.KeyName, raw)
	if err != nil {
		return err
	}
	dir := ArchivePath(prefix, p.def, start, last)
	until := p.generatedAt.AddDate(a.years(), 0, 0)
	tag, err := a.DB.Exec(ctx, `UPDATE report_runs SET manifest = $2, signature = $3, signature_key_id = $4, archive_destination_id = $5,
		archive_path = $6, archive_lock_until = $7 WHERE id = $1 AND manifest IS NULL AND archive_status = 'pending'`,
		p.id, raw, sf.Signature, sf.KeyID, p.dest, dir, until)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("the run's manifest was set concurrently")
	}
	p.manifest, p.signature, p.keyID, p.path, p.lockUntil = raw, sf.Signature, sf.KeyID, dir, &until
	return nil
}

// ArchivePath is the directory of a run's objects, ending in "/".
func ArchivePath(prefix string, def uuid.UUID, start, last string) string {
	return strings.TrimPrefix(path.Join(strings.Trim(prefix, "/"), "reports", def.String(), start+"_"+last), "/") + "/"
}

// putOnce uploads data to p, locked until until where w locks objects. An
// object already there (a previous attempt) is kept when it holds the same
// bytes, and its lock extended to until; anything else there is an error.
func putOnce(ctx context.Context, w blob.Writer, p string, data []byte, ctype string, until time.Time) error {
	_, err := blob.UploadUntil(ctx, w, p, bytes.NewReader(data), ctype, map[string]string{"olympos-tier": ReportTier}, until)
	if err == nil {
		return nil
	}
	r, ok := w.(blob.Reader)
	if !ok {
		return err
	}
	got, rerr := readObject(ctx, r, p, int64(len(data)))
	if rerr != nil || !bytes.Equal(got, data) {
		return err
	}
	return blob.ExtendLock(ctx, w, p, until)
}

// readObject reads a whole object of at most max bytes.
func readObject(ctx context.Context, r blob.Reader, p string, max int64) ([]byte, error) {
	o, err := r.Open(ctx, p)
	if err != nil {
		return nil, err
	}
	defer o.Close()
	if o.Size() > max {
		return nil, fmt.Errorf("%s: %d bytes, over the %d expected", p, o.Size(), max)
	}
	b := make([]byte, o.Size())
	if _, err := io.ReadFull(io.NewSectionReader(o, 0, o.Size()), b); err != nil {
		return nil, err
	}
	return b, nil
}

// readVerified reads a run's archived objects and verifies them. An object
// that is not there (blob.ErrObjectNotFound) is refused like a changed one;
// storage that does not answer is not a refusal.
func (a *Archiver) readVerified(ctx context.Context, dest uuid.UUID, dir string, want Expected, withPDF bool) (*Manifest, *Snapshot, []byte, error) {
	r, err := a.Blob.ReaderFor(ctx, dest)
	if err != nil {
		return nil, nil, nil, err
	}
	var f ArchivedFiles
	for _, o := range []struct {
		name string
		max  int64
		into *[]byte
		read bool
	}{
		{ObjectSignature, maxSignatureBytes, &f.Signature, true},
		{ObjectManifest, maxManifestBytes, &f.Manifest, true},
		{ObjectReport, maxReportBytes, &f.Report, true},
		{ObjectPDF, maxPDFBytes, &f.PDF, withPDF},
	} {
		if !o.read {
			continue
		}
		if *o.into, err = readObject(ctx, r, dir+o.name, o.max); err != nil {
			if errors.Is(err, blob.ErrObjectNotFound) {
				// Deleted: the run is archived, so its objects were there.
				return nil, nil, nil, fmt.Errorf("%w: %s is missing from the archive", ErrArchiveRefused, o.name)
			}
			return nil, nil, nil, fmt.Errorf("read %s: %w", o.name, err)
		}
	}
	m, snap, err := VerifyArchive(ctx, a.KV, a.KeyName, want, f)
	if err != nil {
		return nil, nil, nil, err
	}
	return m, snap, f.PDF, nil
}

// refused logs a refused archive and emits report.verification_failed, once
// per run and day.
func (a *Archiver) refused(ctx context.Context, runID, def uuid.UUID, cause error) {
	a.Log.Error("archived report refused", "run_id", runID, "definition_id", def, "err", cause)
	day := a.now().UTC().Format(time.DateOnly)
	if err := notify.Emit(ctx, a.DB, notify.Event{
		Type:    notify.ReportVerificationFailed,
		Key:     notify.ReportVerificationFailed + ":" + runID.String() + ":" + day,
		Title:   "An archived report does not verify: it was changed or deleted, or is not the run's",
		Link:    "/reports?run=" + runID.String(),
		Fields:  map[string]string{"reason": clip80(strings.TrimPrefix(cause.Error(), ErrArchiveRefused.Error()+": "))},
		Payload: map[string]any{"run_id": runID.String(), "definition_id": def.String()},
	}); err != nil {
		a.Log.Error("emit report.verification_failed", "run_id", runID, "err", err)
	}
}

// Archived is a verified archived report.
type Archived struct {
	Manifest *Manifest
	Snapshot *Snapshot
	// PDF is the archived report.pdf, nil when the manifest names none.
	PDF []byte
	// KeyID is the key version that signed the manifest.
	KeyID string
	// Path is the archive directory on Destination.
	Destination uuid.UUID
	Path        string
	// Locked: the destination locked the objects, until LockUntil.
	Locked    bool
	LockUntil time.Time
}

// Open reads an archived run back from its archive only, never from
// report_runs.snapshot, and verifies it (VerifyArchive). A refusal is
// logged and emits report.verification_failed; it is ErrArchiveRefused. A
// run without an archive is ErrNotArchived, one that does not exist
// store.ErrNotFound.
func (a *Archiver) Open(ctx context.Context, runID uuid.UUID) (*Archived, error) {
	var (
		want      = Expected{RunID: runID}
		start     time.Time
		last      time.Time
		status    string
		dest      *uuid.UUID
		out       Archived
		lockUntil *time.Time
	)
	err := a.DB.QueryRow(ctx, `SELECT definition_id, period_start, period_end, data_sha256, manifest, archive_status,
		archive_destination_id, archive_path, signature_key_id, archive_locked, archive_lock_until FROM report_runs WHERE id = $1`, runID).
		Scan(&want.Definition, &start, &last, &want.DataSHA256, &want.Manifest, &status, &dest, &out.Path, &out.KeyID, &out.Locked, &lockUntil)
	if err != nil {
		return nil, store.NotFound(err)
	}
	if status != "archived" || dest == nil {
		return nil, ErrNotArchived
	}
	want.PeriodStart, want.PeriodLast = start.Format(time.DateOnly), last.Format(time.DateOnly)
	var m Manifest
	withPDF := decodeStrict(want.Manifest, &m) == nil && m.PDFSHA256 != ""
	man, snap, pdf, err := a.readVerified(ctx, *dest, out.Path, want, withPDF)
	if err != nil {
		if errors.Is(err, ErrArchiveRefused) {
			a.refused(ctx, runID, want.Definition, err)
		}
		return nil, err
	}
	out.Manifest, out.Snapshot, out.PDF, out.Destination = man, snap, pdf, *dest
	if lockUntil != nil {
		out.LockUntil = *lockUntil
	}
	return &out, nil
}
