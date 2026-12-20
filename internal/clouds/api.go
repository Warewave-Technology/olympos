package clouds

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// API serves /clouds/* (SPEC §22.7, §22.8). Every route needs read on some
// scope; each handler checks its own scope and role.
type API struct {
	*Service
	// CheckTimeout bounds the check a save or Check again runs (default
	// 2 minutes).
	CheckTimeout time.Duration
}

// Routes mounts the module under /api/v1.
func (a *API) Routes(r chi.Router) {
	r.Route("/clouds", func(r chi.Router) {
		r.Use(httpx.RequireAny(authz.PermRead))
		r.Get("/status", a.status)
		r.Get("/azure/subscriptions", a.listSubscriptions)
		r.Get("/azure/subscriptions/{subscriptionId}", a.getSubscription)
		r.Patch("/azure/subscriptions/{subscriptionId}", a.patchSubscription)
		r.Get("/azure/subscriptions/{subscriptionId}/resources", a.listResources)
		r.Get("/azure/subscriptions/{subscriptionId}/findings", a.listFindings)
		r.Put("/azure/subscriptions/{subscriptionId}/findings/{findingId}/acceptance", a.acceptFinding)
		r.Delete("/azure/subscriptions/{subscriptionId}/findings/{findingId}/acceptance", a.unacceptFinding)
		r.Get("/azure/subscriptions/{subscriptionId}/changes", a.listChanges)
		r.Get("/azure/subscriptions/{subscriptionId}/cost", a.getCost)
		r.Put("/azure/subscriptions/{subscriptionId}/budget", a.putBudget)
		r.Delete("/azure/subscriptions/{subscriptionId}/budget", a.deleteBudget)
		r.Get("/azure/subscriptions/{subscriptionId}/cost-alerts", a.getCostRules)
		r.Put("/azure/subscriptions/{subscriptionId}/cost-alerts", a.putCostRules)
		r.Get("/azure/connection", a.getConnection)
		r.Put("/azure/connection", a.putConnection)
		r.Delete("/azure/connection", a.deleteConnection)
		r.Post("/azure/connection/check", a.checkConnection)
		r.Get("/settings", a.getSettings)
		r.Put("/settings", a.putSettings)
	})
}

// status says whether a cloud is connected: the navigation shows Clouds
// only then (SPEC §22.1).
func (a *API) status(w http.ResponseWriter, r *http.Request) {
	var n int
	if err := a.DB.QueryRow(r.Context(), `SELECT count(*) FROM cloud_connections WHERE provider = $1`, ProviderAzure).Scan(&n); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"azure": map[string]bool{"connected": n > 0}})
}

func admin(w http.ResponseWriter, r *http.Request) bool {
	if !httpx.Subject(r).CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "Clouds settings need admin with scope all")
		return false
	}
	return true
}

// IdentityView is the identity as the API shows it: never the certificate.
type IdentityView struct {
	Kind                  string     `json:"kind"`
	ClientID              string     `json:"client_id"`
	ObjectID              string     `json:"object_id"`
	CertificateThumbprint string     `json:"certificate_thumbprint,omitempty"`
	CertificateExpiresAt  *time.Time `json:"certificate_expires_at,omitempty"`
	TokenFile             string     `json:"token_file,omitempty"`
}

// ConnectionSubscription is a row of Settings › Clouds.
type ConnectionSubscription struct {
	SubscriptionID string            `json:"subscription_id"`
	Name           string            `json:"name"`
	State          string            `json:"state"`
	Monitored      bool              `json:"monitored"`
	Gone           bool              `json:"gone"`
	Roles          azure.Roles       `json:"roles"`
	WriteRoles     []azure.WriteRole `json:"write_roles"`
	RolesError     string            `json:"roles_error,omitempty"`
	Status         string            `json:"status"`
}

// ConnectionView is GET /clouds/azure/connection.
type ConnectionView struct {
	Connected    bool   `json:"connected"`
	TenantID     string `json:"tenant_id,omitempty"`
	TenantDomain string `json:"tenant_domain,omitempty"`
	// TenantName is the tenant's display name, when Azure returns it; the
	// page shows the domain, else the name, else the tenant ID.
	TenantName     string                   `json:"tenant_name,omitempty"`
	Identity       *IdentityView            `json:"identity,omitempty"`
	Graph          string                   `json:"graph"`
	LastCheckAt    *time.Time               `json:"last_check_at,omitempty"`
	LastCheckError string                   `json:"last_check_error,omitempty"`
	WriteRoles     []azure.WriteRole        `json:"write_roles"`
	Subscriptions  []ConnectionSubscription `json:"subscriptions"`
}

// Status of a subscription's roles, as Settings › Clouds shows it.
func Status(monitored bool, r azure.Roles) string {
	switch {
	case !monitored:
		return "Not monitored"
	case !r.Reader:
		return "No Reader"
	case !r.SecurityReader && !r.CostManagementReader:
		return "Reader only"
	case !r.SecurityReader:
		return "No Security Reader"
	case !r.CostManagementReader:
		return "No Cost Management Reader"
	}
	return "OK"
}

func (a *API) connectionView(ctx context.Context, q store.Querier) (ConnectionView, error) {
	v := ConnectionView{Graph: "not_used", WriteRoles: []azure.WriteRole{}, Subscriptions: []ConnectionSubscription{}}
	c, err := LoadConnection(ctx, q)
	if errors.Is(err, ErrNotConnected) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	v.Connected, v.TenantID, v.TenantDomain, v.TenantName = true, c.TenantID, c.TenantDomain, c.TenantName
	v.Identity = &IdentityView{Kind: c.Kind, ClientID: c.ClientID, ObjectID: c.ObjectID, CertificateThumbprint: c.CertificateThumb,
		CertificateExpiresAt: c.CertificateExpiresAt, TokenFile: c.TokenFile}
	v.LastCheckAt, v.LastCheckError = c.LastCheckAt, c.LastCheckError
	if c.WriteRoles != nil {
		v.WriteRoles = c.WriteRoles
	}
	rows, err := q.Query(ctx, `SELECT subscription_id, name, state, monitored, gone_at IS NOT NULL, roles, write_roles, roles_error
		FROM cloud_subscriptions WHERE connection_id = $1 ORDER BY gone_at IS NOT NULL, lower(name), subscription_id`, c.ID)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	for rows.Next() {
		var s ConnectionSubscription
		if err := rows.Scan(&s.SubscriptionID, &s.Name, &s.State, &s.Monitored, &s.Gone, &s.Roles, &s.WriteRoles, &s.RolesError); err != nil {
			return v, err
		}
		if s.WriteRoles == nil {
			s.WriteRoles = []azure.WriteRole{}
		}
		s.Status = Status(s.Monitored, s.Roles)
		if s.Gone {
			s.Status = "No longer listed"
		}
		v.Subscriptions = append(v.Subscriptions, s)
	}
	return v, rows.Err()
}

func (a *API) getConnection(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	v, err := a.connectionView(r.Context(), a.DB)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, v)
}

type connectionInput struct {
	TenantID       string  `json:"tenant_id"`
	Kind           string  `json:"kind"`
	ClientID       string  `json:"client_id"`
	CertificatePEM *string `json:"certificate_pem"`
	TokenFile      string  `json:"token_file"`
}

func (a *API) putConnection(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var in connectionInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	in.TenantID, in.ClientID = strings.ToLower(strings.TrimSpace(in.TenantID)), strings.ToLower(strings.TrimSpace(in.ClientID))
	if in.Kind == azure.WorkloadIdentity && in.TokenFile == "" {
		in.TokenFile = azure.DefaultTokenFile
	}
	if in.Kind != azure.WorkloadIdentity {
		in.TokenFile = ""
	}
	id := azure.Identity{Kind: in.Kind, TenantID: in.TenantID, ClientID: in.ClientID, TokenFile: in.TokenFile}
	if in.CertificatePEM != nil && in.Kind == azure.Certificate {
		id.CertificatePEM = []byte(*in.CertificatePEM)
	}
	ctx := r.Context()
	old, err := LoadConnection(ctx, a.DB)
	if err != nil && !errors.Is(err, ErrNotConnected) {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	hasSealed := err == nil && old.CertificateSealed != nil && old.TenantID == in.TenantID && old.ClientID == in.ClientID
	if f := id.Validate(a.ServerClientIDs, hasSealed); len(f) > 0 {
		httpx.FieldErrors(w, "Invalid connection.", f)
		return
	}
	connID := old.ID
	if errors.Is(err, ErrNotConnected) {
		connID = uuid.New()
	}
	var thumb string
	var notAfter *time.Time
	var ct, dek []byte
	var kek *string
	switch {
	case in.Kind == azure.Certificate && len(id.CertificatePEM) > 0:
		info, _, _, perr := azure.ParseCertificate(id.CertificatePEM)
		if perr != nil {
			httpx.FieldErrors(w, "Invalid connection.", map[string]string{"certificate_pem": perr.Error()})
			return
		}
		sealed, serr := a.Envelope.Seal(ctx, id.CertificatePEM, certAAD(connID))
		if serr != nil {
			httpx.Internal(w, r, a.Log, serr)
			return
		}
		thumb, notAfter, ct, dek, kek = info.Thumbprint, &info.NotAfter, sealed.Ciphertext, sealed.WrappedDEK, &sealed.KEKVersion
	case in.Kind == azure.Certificate:
		s := old.CertificateSealed
		thumb, notAfter, ct, dek, kek = old.CertificateThumb, old.CertificateExpiresAt, s.Ciphertext, s.WrappedDEK, &s.KEKVersion
	}
	err = store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		// Another tenant or identity: what the old one read goes.
		if old.ID != uuid.Nil && (old.TenantID != in.TenantID || old.ClientID != in.ClientID || old.Kind != in.Kind) {
			if _, err := tx.Exec(ctx, `DELETE FROM metrics_daily WHERE cluster_id IS NULL AND metric IN ($1, $2)`, MetricCostActual, MetricCostAmortized); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM cloud_subscriptions WHERE connection_id = $1`, connID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cloud_connections (id, provider, tenant_id, identity_kind, client_id, certificate_ciphertext,
			  certificate_wrapped_dek, certificate_kek_version, certificate_thumbprint, certificate_expires_at, token_file, updated_by)
			VALUES ($1, 'azure', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (provider) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, identity_kind = EXCLUDED.identity_kind,
			  client_id = EXCLUDED.client_id, certificate_ciphertext = EXCLUDED.certificate_ciphertext,
			  certificate_wrapped_dek = EXCLUDED.certificate_wrapped_dek, certificate_kek_version = EXCLUDED.certificate_kek_version,
			  certificate_thumbprint = EXCLUDED.certificate_thumbprint, certificate_expires_at = EXCLUDED.certificate_expires_at,
			  token_file = EXCLUDED.token_file, updated_by = EXCLUDED.updated_by, updated_at = now(),
			  object_id = CASE WHEN cloud_connections.client_id = EXCLUDED.client_id AND cloud_connections.tenant_id = EXCLUDED.tenant_id
			                   THEN cloud_connections.object_id ELSE '' END,
			  tenant_domain = CASE WHEN cloud_connections.tenant_id = EXCLUDED.tenant_id THEN cloud_connections.tenant_domain ELSE '' END,
			  tenant_name = CASE WHEN cloud_connections.tenant_id = EXCLUDED.tenant_id THEN cloud_connections.tenant_name ELSE '' END,
			  write_roles = '[]'`,
			connID, in.TenantID, in.Kind, in.ClientID, ct, dek, kek, thumb, notAfter, in.TokenFile, httpx.ActorID(r)); err != nil {
			return err
		}
		details := map[string]any{"tenant_id": in.TenantID, "kind": in.Kind, "client_id": in.ClientID}
		if thumb != "" {
			details["certificate_thumbprint"] = thumb
		}
		if in.TokenFile != "" {
			details["token_file"] = in.TokenFile
		}
		return httpx.Record(r, tx, "cloud.connection.updated", "cloud_connection", connID.String(), nil, details)
	})
	secrets.Zero(id.CertificatePEM)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.forget()
	a.runCheck(r)
	a.respondConnection(w, r)
}

// runCheck runs the connection check for a request; its error is stored
// on the connection and shown, not returned.
func (a *API) runCheck(r *http.Request) error {
	d := a.CheckTimeout
	if d == 0 {
		d = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), d)
	defer cancel()
	err := a.Check(ctx)
	if err != nil && !errors.Is(err, ErrCheckRunning) {
		a.Log.Info("clouds connection check", "err", err)
	}
	return err
}

func (a *API) respondConnection(w http.ResponseWriter, r *http.Request) {
	v, err := a.connectionView(r.Context(), a.DB)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, v)
}

func (a *API) checkConnection(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	switch err := a.runCheck(r); {
	case errors.Is(err, ErrNotConnected):
		httpx.NotFound(w)
		return
	case errors.Is(err, ErrCheckRunning):
		httpx.Error(w, http.StatusConflict, "A check is running.")
		return
	}
	a.respondConnection(w, r)
}

func (a *API) deleteConnection(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var in struct {
		ConfirmTenantID string `json:"confirm_tenant_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	c, err := LoadConnection(ctx, a.DB)
	if errors.Is(err, ErrNotConnected) {
		httpx.NotFound(w)
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(in.ConfirmTenantID), c.TenantID) {
		httpx.FieldErrors(w, "Type the tenant ID to disconnect.", map[string]string{"confirm_tenant_id": "Does not match the tenant ID."})
		return
	}
	err = store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM cloud_connections WHERE id = $1`, c.ID); err != nil {
			return err
		}
		// The cost rows of metrics_daily (SPEC §22.2).
		if _, err := tx.Exec(ctx, `DELETE FROM metrics_daily WHERE cluster_id IS NULL AND metric IN ($1, $2)`, MetricCostActual, MetricCostAmortized); err != nil {
			return err
		}
		return httpx.Record(r, tx, "cloud.connection.removed", "cloud_connection", c.ID.String(), nil,
			map[string]any{"tenant_id": c.TenantID, "client_id": c.ClientID, "kind": c.Kind})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.forget()
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) patchSubscription(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var in struct {
		Monitored *bool `json:"monitored"`
	}
	if err := httpx.Decode(r, &in); err != nil || in.Monitored == nil {
		httpx.FieldErrors(w, "Invalid subscription.", map[string]string{"monitored": "Required: true or false."})
		return
	}
	sub := strings.ToLower(chi.URLParam(r, "subscriptionId"))
	ctx := r.Context()
	c, err := LoadConnection(ctx, a.DB)
	if errors.Is(err, ErrNotConnected) || !azure.IsGUID(sub) {
		httpx.NotFound(w)
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	found := false
	err = store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		var id uuid.UUID
		var before bool
		err := tx.QueryRow(ctx, `SELECT id, monitored FROM cloud_subscriptions WHERE connection_id = $1 AND subscription_id = $2 FOR UPDATE`,
			c.ID, sub).Scan(&id, &before)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		if _, err := tx.Exec(ctx, `UPDATE cloud_subscriptions SET monitored = $2 WHERE id = $1`, id, *in.Monitored); err != nil {
			return err
		}
		// An unticked subscription keeps no data (SPEC §22.4).
		if !*in.Monitored {
			for _, q := range []string{`DELETE FROM cloud_resources WHERE subscription_id = $1`, `DELETE FROM cloud_inventory_runs WHERE subscription_id = $1`,
				`DELETE FROM cloud_findings WHERE subscription_id = $1`, `DELETE FROM cloud_changes WHERE subscription_id = $1`,
				`DELETE FROM cloud_resource_costs WHERE subscription_id = $1`,
				`DELETE FROM metrics_daily WHERE cluster_id IS NULL AND metric IN ('cloud.cost.actual', 'cloud.cost.amortized')
				   AND dims->>'subscription' = (SELECT subscription_id FROM cloud_subscriptions WHERE id = $1)`,
				`UPDATE cloud_subscriptions SET last_inventory_at = NULL, last_inventory_status = '', last_inventory_error = '', failures = 0,
				  secure_score = NULL, secure_score_max = NULL, defender_plans = NULL, posture_at = NULL, posture_status = '', posture_error = '',
				  posture_sources = '{}', posture_failures = 0, changes_until = NULL, changes_at = NULL, changes_status = '', changes_error = '',
				  cost_at = NULL, cost_status = '', cost_error = '', cost_failures = 0, cost_currency = '', cost_up_to = NULL,
				  cost_backfilled = false, cost_backfill_from = NULL, forecast = NULL, azure_budget = NULL
				  WHERE id = $1`} {
				if _, err := tx.Exec(ctx, q, id); err != nil {
					return err
				}
			}
		}
		return httpx.Record(r, tx, "cloud.subscription.updated", "cloud_subscription", sub, nil,
			map[string]any{"before": map[string]bool{"monitored": before}, "after": map[string]bool{"monitored": *in.Monitored}})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if !found {
		httpx.NotFound(w)
		return
	}
	if err := a.selfCheck(ctx, c.ID); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	v, err := a.connectionView(ctx, a.DB)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	for _, s := range v.Subscriptions {
		if s.SubscriptionID == sub {
			httpx.JSON(w, http.StatusOK, s)
			return
		}
	}
	httpx.NotFound(w)
}

// SettingsView is GET /clouds/settings.
type SettingsView struct {
	InventoryIntervalMinutes int `json:"inventory_interval_minutes"`
	MaxResources             int `json:"max_resources"`
	PostureIntervalMinutes   int `json:"posture_interval_minutes"`
	ChangesIntervalMinutes   int `json:"changes_interval_minutes"`
	CostIntervalMinutes      int `json:"cost_interval_minutes"`
}

func settingsView(s Collection) SettingsView {
	return SettingsView{InventoryIntervalMinutes: int(s.InventoryInterval / time.Minute), MaxResources: s.MaxResources,
		PostureIntervalMinutes: int(s.PostureInterval / time.Minute), ChangesIntervalMinutes: int(s.ChangesInterval / time.Minute),
		CostIntervalMinutes: int(s.CostInterval / time.Minute)}
}

// settingsInput is PUT /clouds/settings: the posture and changes
// intervals (C2) may be left out, which keeps them.
type settingsInput struct {
	InventoryIntervalMinutes int  `json:"inventory_interval_minutes"`
	MaxResources             int  `json:"max_resources"`
	PostureIntervalMinutes   *int `json:"posture_interval_minutes"`
	ChangesIntervalMinutes   *int `json:"changes_interval_minutes"`
	CostIntervalMinutes      *int `json:"cost_interval_minutes"`
}

func (a *API) getSettings(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	a.Settings.Forget()
	httpx.JSON(w, http.StatusOK, settingsView(a.Settings.Get(r.Context())))
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var in settingsInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	f := map[string]string{}
	if m := time.Duration(in.InventoryIntervalMinutes) * time.Minute; m < MinInventoryInterval || m > MaxInventoryInterval {
		f["inventory_interval_minutes"] = "From 5 to 1440 minutes."
	}
	if in.MaxResources < MinMaxResources || in.MaxResources > CeilMaxResources {
		f["max_resources"] = "From 1,000 to 200,000."
	}
	if _, ok := minutes(in.PostureIntervalMinutes, MinPostureInterval, MaxInventoryInterval); in.PostureIntervalMinutes != nil && !ok {
		f["posture_interval_minutes"] = "From 15 to 1440 minutes."
	}
	if _, ok := minutes(in.ChangesIntervalMinutes, MinChangesInterval, MaxInventoryInterval); in.ChangesIntervalMinutes != nil && !ok {
		f["changes_interval_minutes"] = "From 5 to 1440 minutes."
	}
	if _, ok := minutes(in.CostIntervalMinutes, MinCostInterval, MaxInventoryInterval); in.CostIntervalMinutes != nil && !ok {
		f["cost_interval_minutes"] = "From 60 to 1440 minutes."
	}
	if len(f) > 0 {
		httpx.FieldErrors(w, "Invalid collection settings.", f)
		return
	}
	ctx := r.Context()
	a.Settings.Forget()
	before := a.Settings.Get(ctx)
	after := settingsView(before)
	after.InventoryIntervalMinutes, after.MaxResources = in.InventoryIntervalMinutes, in.MaxResources
	if in.PostureIntervalMinutes != nil {
		after.PostureIntervalMinutes = *in.PostureIntervalMinutes
	}
	if in.ChangesIntervalMinutes != nil {
		after.ChangesIntervalMinutes = *in.ChangesIntervalMinutes
	}
	if in.CostIntervalMinutes != nil {
		after.CostIntervalMinutes = *in.CostIntervalMinutes
	}
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		val, _ := json.Marshal(collectionJSON{InventoryIntervalMinutes: &after.InventoryIntervalMinutes, MaxResources: &after.MaxResources,
			PostureIntervalMinutes: &after.PostureIntervalMinutes, ChangesIntervalMinutes: &after.ChangesIntervalMinutes,
			CostIntervalMinutes: &after.CostIntervalMinutes})
		if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, $2)
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, CollectionSettingsKey, val); err != nil {
			return err
		}
		return httpx.Record(r, tx, "cloud.settings.updated", "settings", CollectionSettingsKey, nil, map[string]any{
			"before": settingsView(before),
			"after":  after})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.Settings.Forget()
	httpx.JSON(w, http.StatusOK, after)
}
