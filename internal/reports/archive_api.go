package reports

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// API serves report definitions and runs (definitions_api.go) and the
// archived reports, to report-admin and admin within their scope
// (scope.go).
type API struct {
	DB      *store.DB
	Archive *Archiver
	Log     *slog.Logger
	// Now is the clock (time.Now when nil).
	Now func() time.Time
	// Delivery (milestone G, delivery_api.go). Email holds the SMTP
	// settings (nil: email is not configured); PDF renders the test send's
	// PDF (nil: none); Link makes absolute links; Issuer is the sign-in
	// mode's issuer (local users are offered as recipients in local mode).
	Email  *email.Service
	PDF    func(context.Context, *Snapshot) ([]byte, error)
	Link   func(path string) string
	Issuer string
	// MaxDefinitions and MaxDefinitionsPerOwner limit the definitions a
	// create may add, in the install and owned by the caller
	// (reports.maxDefinitions; 0: the defaults).
	MaxDefinitions, MaxDefinitionsPerOwner int
}

// Routes implements server.Module.
func (a *API) Routes(r chi.Router) {
	r.Route("/reports", func(r chi.Router) {
		r.Use(httpx.RequireAny(authz.PermReportEdit))
		r.Get("/definitions", a.listDefinitions)
		r.Post("/definitions", a.createDefinition)
		r.Get("/definitions/{id}", a.getDefinition)
		r.Put("/definitions/{id}", a.updateDefinition)
		r.Get("/preview", a.preview)
		r.Get("/delivery-options", a.deliveryOptions)
		r.Post("/send-test", a.sendTest)
		r.Get("/runs", a.listRuns)
		r.Get("/runs/{id}", a.getRun)
		r.Post("/runs/{id}/retry-archive", a.retryArchive)
		r.Get("/runs/{id}/view", a.view)
		r.Get("/runs/{id}/pdf", a.pdf)
	})
}

// viewCSP lets the report page use what it is built from (inline CSS and
// SVG, data: images) and nothing else: no script, no request, no form, and
// a sandbox, whatever a name in the snapshot holds.
const viewCSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"

// open reads a verified archived run in the caller's scope, or answers: the
// run's definition and its stored snapshot must lie inside the caller's
// report-admin scope before the archive is read, and the archived snapshot
// too once it is (a run outside the scope is not found).
func (a *API) open(w http.ResponseWriter, r *http.Request) (*Archived, bool) {
	run, ok := a.loadRun(w, r, a.DB, false)
	if !ok {
		return nil, false
	}
	id := run.ID
	got, err := a.Archive.Open(r.Context(), id)
	if err == nil && ScopeRefusal(httpx.Subject(r), got.Snapshot.Scope.Selector) != "" {
		httpx.NotFound(w)
		return nil, false
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.NotFound(w)
	case errors.Is(err, ErrNotArchived):
		httpx.Error(w, http.StatusConflict, "the report is not archived (yet): it is viewed from its archive only")
	case errors.Is(err, ErrArchiveRefused):
		// Logged and report.verification_failed emitted by Open.
		httpx.Error(w, http.StatusConflict, "the archived report does not verify: it was changed or deleted, or is not this run's, so nothing of it is shown")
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
	// The Reports page shows it in a frame (frame-ancestors 'self').
	h.Set("X-Frame-Options", "SAMEORIGIN")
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
