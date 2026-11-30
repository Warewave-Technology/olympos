package reports

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// API serves archived reports. Global admins only until milestone F adds
// the role report-admin and its scope rule.
type API struct {
	Archive *Archiver
	Log     *slog.Logger
}

// Routes implements server.Module.
func (a *API) Routes(r chi.Router) {
	r.Get("/reports/runs/{id}/view", a.view)
	r.Get("/reports/runs/{id}/pdf", a.pdf)
}

// viewCSP lets the report page use what it is built from (inline CSS and
// SVG, data: images) and nothing else: no script, no request, no form, and
// a sandbox, whatever a name in the snapshot holds.
const viewCSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"

// open reads a verified archived run for a global admin, or answers.
func (a *API) open(w http.ResponseWriter, r *http.Request) (*Archived, bool) {
	if !httpx.Subject(r).CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "")
		return nil, false
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return nil, false
	}
	got, err := a.Archive.Open(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.NotFound(w)
	case errors.Is(err, ErrNotArchived):
		httpx.Error(w, http.StatusConflict, "the report is not archived (yet): it is viewed from its archive only")
	case errors.Is(err, ErrArchiveRefused):
		// Logged and report.verification_failed emitted by Open.
		httpx.Error(w, http.StatusConflict, "the archived report does not verify: it was changed or is not this run's, so nothing of it is shown")
	case err != nil:
		a.Log.Warn("archived report unavailable", "run_id", id, "err", err)
		httpx.Error(w, http.StatusServiceUnavailable, "the archive or Key Vault could not be read; try again later")
	default:
		return got, true
	}
	return nil, false
}

func verifiedHeaders(h http.Header, got *Archived) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Olympos-Report-Signed-By", got.KeyID)
	h.Set("X-Olympos-Report-Data-Sha256", got.Manifest.DataSHA256)
	if got.Manifest.PDFSHA256 != "" {
		h.Set("X-Olympos-Report-Pdf-Sha256", got.Manifest.PDFSHA256)
	}
}

// view renders an archived run from its archive only (Archiver.Open): a
// report that does not verify shows nothing.
func (a *API) view(w http.ResponseWriter, r *http.Request) {
	got, ok := a.open(w, r)
	if !ok {
		return
	}
	html, err := RenderHTML(got.Snapshot)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", viewCSP)
	verifiedHeaders(h, got)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(html)
}

// pdf serves an archived run's report.pdf, verified like view. A run
// archived without a PDF answers 404.
func (a *API) pdf(w http.ResponseWriter, r *http.Request) {
	got, ok := a.open(w, r)
	if !ok {
		return
	}
	if got.PDF == nil {
		httpx.Error(w, http.StatusNotFound, "the report was archived without a PDF")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/pdf")
	h.Set("Content-Disposition", `attachment; filename="report-`+got.Manifest.Period.Start+`.pdf"`)
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	verifiedHeaders(h, got)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(got.PDF)
}
