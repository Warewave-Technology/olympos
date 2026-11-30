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
}

// viewCSP lets the report page use what it is built from (inline CSS and
// SVG, data: images) and nothing else: no script, no request, no form, and
// a sandbox, whatever a name in the snapshot holds.
const viewCSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"

// view renders an archived run from its archive only (Archiver.Open): a
// report that does not verify shows nothing.
func (a *API) view(w http.ResponseWriter, r *http.Request) {
	if !httpx.Subject(r).CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "")
		return
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	got, err := a.Archive.Open(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.NotFound(w)
		return
	case errors.Is(err, ErrNotArchived):
		httpx.Error(w, http.StatusConflict, "the report is not archived (yet): it is viewed from its archive only")
		return
	case errors.Is(err, ErrArchiveRefused):
		// Logged and report.verification_failed emitted by Open.
		httpx.Error(w, http.StatusConflict, "the archived report does not verify: it was changed or is not this run's, so nothing of it is shown")
		return
	case err != nil:
		a.Log.Warn("archived report unavailable", "run_id", id, "err", err)
		httpx.Error(w, http.StatusServiceUnavailable, "the archive or Key Vault could not be read; try again later")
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
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Olympos-Report-Signed-By", got.KeyID)
	h.Set("X-Olympos-Report-Data-Sha256", got.Manifest.DataSHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(html)
}
