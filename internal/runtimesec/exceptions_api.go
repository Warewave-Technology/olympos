package runtimesec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/findings"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

const exceptionCols = `x.id, x.rule, x.cluster_selector, x.namespace, x.workload_kind, x.workload_name, x.exe_path, x.reason, x.expires_at,
	x.hits, x.last_hit_at, COALESCE(pc.upn_snapshot, ''), x.created_at, COALESCE(pu.upn_snapshot, ''), x.updated_at,
	(x.expires_at IS NOT NULL AND x.expires_at <= now())`

const exceptionFrom = ` FROM runtime_exceptions x LEFT JOIN principals pc ON pc.id = x.created_by LEFT JOIN principals pu ON pu.id = x.updated_by`

func scanException(row pgx.Row) (Exception, error) {
	var x Exception
	err := row.Scan(&x.ID, &x.Rule, &x.ClusterSelector, &x.Namespace, &x.WorkloadKind, &x.WorkloadName, &x.ExePath, &x.Reason, &x.ExpiresAt,
		&x.Hits, &x.LastHitAt, &x.CreatedBy, &x.CreatedAt, &x.UpdatedBy, &x.UpdatedAt, &x.Expired)
	return x, err
}

// visible reports whether a reader sees an exception: "all" is visible to
// anyone who reads a cluster; a selector, to whoever reads a cluster it
// matches.
func visible(sub *authz.Subject, selector string, clusters []map[string]string) bool {
	sc, err := authz.ParseScope(selector)
	if err != nil {
		return false
	}
	for _, lbl := range clusters {
		if sc.Matches(lbl) && sub.Can(authz.PermRead, lbl) {
			return true
		}
	}
	return false
}

func clusterLabels(ctx context.Context, q store.Querier) ([]map[string]string, error) {
	rows, err := q.Query(ctx, `SELECT labels FROM clusters WHERE status <> 'revoked'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]string
	for rows.Next() {
		var l map[string]string
		if err := rows.Scan(&l); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// listExceptions returns the exceptions the caller sees, active ones first,
// expired ones as history. Deleted ones are only in the activity log.
func (a *API) listExceptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	labels, err := clusterLabels(ctx, a.DB)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	rows, err := a.DB.Query(ctx, `SELECT `+exceptionCols+exceptionFrom+` WHERE x.deleted_at IS NULL
		ORDER BY (x.expires_at IS NOT NULL AND x.expires_at <= now()), x.rule, x.created_at`)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	sub := httpx.Subject(r)
	out := []Exception{}
	for rows.Next() {
		x, err := scanException(rows)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		if visible(sub, x.ClusterSelector, labels) {
			out = append(out, x)
		}
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"exceptions": out})
}

type exceptionBody struct {
	Rule            string     `json:"rule"`
	ClusterSelector string     `json:"cluster_selector"`
	Namespace       string     `json:"namespace"`
	WorkloadKind    string     `json:"workload_kind"`
	WorkloadName    string     `json:"workload_name"`
	ExePath         string     `json:"exe_path"`
	Reason          string     `json:"reason"`
	ExpiresAt       *time.Time `json:"expires_at"`
}

func (b exceptionBody) exception() Exception {
	return Exception{Rule: b.Rule, ClusterSelector: b.ClusterSelector, Namespace: b.Namespace, WorkloadKind: b.WorkloadKind,
		WorkloadName: b.WorkloadName, ExePath: b.ExePath, Reason: b.Reason, ExpiresAt: b.ExpiresAt}
}

func (a *API) readException(w http.ResponseWriter, r *http.Request) (Exception, bool) {
	var b exceptionBody
	if err := httpx.Decode(r, &b); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return Exception{}, false
	}
	x := b.exception()
	if errs := x.validate(time.Now()); len(errs) > 0 {
		httpx.FieldErrors(w, "invalid exception", errs)
		return x, false
	}
	return x, true
}

func (a *API) refuse(w http.ResponseWriter, r *http.Request, selector string) bool {
	msg, err := editRefusal(r.Context(), a.DB, httpx.Subject(r), selector)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return true
	}
	if msg != "" {
		httpx.Forbidden(w, msg)
		return true
	}
	return false
}

func (a *API) changed(ctx context.Context, tx pgx.Tx, r *http.Request, action string, x Exception) error {
	details := map[string]any{"rule": x.Rule, "applies_to": x.appliesTo(), "reason": x.Reason}
	if x.ExpiresAt != nil {
		details["expires_at"] = x.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if err := httpx.Record(r, tx, "runtime.exception_"+action, "runtime_exception", x.ID.String(), nil, details); err != nil {
		return err
	}
	return notify.Emit(ctx, tx, exceptionEvent(action, x, actor(r)))
}

func actor(r *http.Request) string {
	if s := httpx.Subject(r); s != nil && s.Principal.UPN != "" {
		return s.Principal.UPN
	}
	return "unknown"
}

func exceptionEvent(action string, x Exception, by string) notify.Event {
	expires := "never"
	if x.ExpiresAt != nil {
		expires = x.ExpiresAt.UTC().Format("2006-01-02")
	}
	return notify.Event{
		Type: notify.RuntimeExceptionChanged, Key: fmt.Sprintf("%s:%s:%s:%d", notify.RuntimeExceptionChanged, x.ID, action, time.Now().UnixNano()),
		Title:  fmt.Sprintf("Runtime exception %s: %s on %s", action, x.Rule, x.appliesTo()),
		Link:   "/security/runtime/sensors#exceptions",
		Fields: map[string]string{"Change": action, "Rule": x.Rule, "Applies to": x.appliesTo(), "Reason": clip(x.Reason, 300), "Expires": expires, "By": by},
	}
}

func (a *API) createException(w http.ResponseWriter, r *http.Request) {
	x, ok := a.readException(w, r)
	if !ok || a.refuse(w, r, x.ClusterSelector) {
		return
	}
	ctx := r.Context()
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO runtime_exceptions (rule, cluster_selector, namespace, workload_kind, workload_name, exe_path, reason, expires_at, created_by, updated_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9) RETURNING id`,
			x.Rule, x.ClusterSelector, x.Namespace, x.WorkloadKind, x.WorkloadName, x.ExePath, x.Reason, x.ExpiresAt, httpx.ActorID(r)).Scan(&x.ID); err != nil {
			return err
		}
		return a.changed(ctx, tx, r, "created", x)
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.answerException(w, r, x.ID, http.StatusCreated)
}

// loadException returns a live (not deleted) exception for update.
func (a *API) loadException(w http.ResponseWriter, r *http.Request, q store.Querier) (Exception, bool) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return Exception{}, false
	}
	x, err := scanException(q.QueryRow(r.Context(), `SELECT `+exceptionCols+exceptionFrom+` WHERE x.id = $1 AND x.deleted_at IS NULL FOR UPDATE OF x`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.NotFound(w)
		return x, false
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return x, false
	}
	labels, err := clusterLabels(r.Context(), q)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return x, false
	}
	if !visible(httpx.Subject(r), x.ClusterSelector, labels) {
		httpx.NotFound(w)
		return x, false
	}
	return x, true
}

// updateException replaces an exception's fields (the counters stay). The
// caller needs the role for the old and the new selector.
func (a *API) updateException(w http.ResponseWriter, r *http.Request) {
	nx, ok := a.readException(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var id uuid.UUID
	var refused bool
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		old, ok := a.loadException(w, r, tx)
		if !ok || a.refuse(w, r, old.ClusterSelector) || a.refuse(w, r, nx.ClusterSelector) {
			refused = true
			return errAbort
		}
		id, nx.ID = old.ID, old.ID
		if _, err := tx.Exec(ctx, `UPDATE runtime_exceptions SET rule = $2, cluster_selector = $3, namespace = $4, workload_kind = $5, workload_name = $6,
			exe_path = $7, reason = $8, expires_at = $9, updated_by = $10, updated_at = now(), expiry_notified = false WHERE id = $1`,
			old.ID, nx.Rule, nx.ClusterSelector, nx.Namespace, nx.WorkloadKind, nx.WorkloadName, nx.ExePath, nx.Reason, nx.ExpiresAt, httpx.ActorID(r)); err != nil {
			return err
		}
		return a.changed(ctx, tx, r, "edited", nx)
	})
	if refused {
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.answerException(w, r, id, http.StatusOK)
}

// deleteException marks it deleted: it stops matching, the record stays.
func (a *API) deleteException(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var refused bool
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		x, ok := a.loadException(w, r, tx)
		if !ok || a.refuse(w, r, x.ClusterSelector) {
			refused = true
			return errAbort
		}
		if _, err := tx.Exec(ctx, `UPDATE runtime_exceptions SET deleted_at = now(), deleted_by = $2 WHERE id = $1`, x.ID, httpx.ActorID(r)); err != nil {
			return err
		}
		return a.changed(ctx, tx, r, "deleted", x)
	})
	if refused {
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// covered lists the active incidents an exception covers on clusters where
// the caller has p.
func (a *API) covered(ctx context.Context, q store.Querier, sub *authz.Subject, x Exception, p authz.Permission) ([]Incident, error) {
	sc, err := authz.ParseScope(x.ClusterSelector)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `SELECT `+incidentCols+`, c.labels,
		COALESCE((SELECT e.process->>'exe_path' FROM runtime_events e WHERE e.incident_id = i.id ORDER BY e.event_time DESC LIMIT 1), '')`+incidentFrom+`
		WHERE i.state <> 'resolved' AND i.rule = $1`, x.Rule)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		var i Incident
		var lbl map[string]string
		var exe string
		if err := rows.Scan(&i.ID, &i.ClusterID, &i.ClusterName, &i.Rule, &i.Namespace, &i.WorkloadKind, &i.WorkloadName, &i.Severity, &i.State,
			&i.Resolution, &i.FirstSeenAt, &i.LastSeenAt, &i.EventCount, &i.AcknowledgedAt, &i.AcknowledgedBy, &i.ResolvedAt, &i.ResolvedBy,
			&i.LastCommand, &lbl, &exe); err != nil {
			return nil, err
		}
		if sc.Matches(lbl) && sub.Can(p, lbl) && wild(x.Namespace, i.Namespace) && wild(x.WorkloadKind, i.WorkloadKind) &&
			wild(x.WorkloadName, i.WorkloadName) && (x.ExePath == "" || x.ExePath == exe) {
			out = append(out, i)
		}
	}
	return out, rows.Err()
}

func (a *API) answerException(w http.ResponseWriter, r *http.Request, id uuid.UUID, code int) {
	ctx := r.Context()
	x, err := scanException(a.DB.QueryRow(ctx, `SELECT `+exceptionCols+exceptionFrom+` WHERE x.id = $1`, id))
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	cov, err := a.covered(ctx, a.DB, httpx.Subject(r), x, authz.PermRuntimeTriage)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, code, map[string]any{"exception": x, "covered_open": len(cov)})
}

// getException returns the exception and how many active incidents it
// covers that the caller could resolve.
func (a *API) getException(w http.ResponseWriter, r *http.Request) {
	x, ok := a.loadException(w, r, a.DB)
	if !ok {
		return
	}
	a.answerException(w, r, x.ID, http.StatusOK)
}

// resolveCovered resolves the active incidents an exception covers (on the
// clusters where the caller may triage), with the exception's reason as
// the note. Creating an exception does not do this by itself.
func (a *API) resolveCovered(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var n int
	var refused bool
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		x, ok := a.loadException(w, r, tx)
		if !ok {
			refused = true
			return errAbort
		}
		if !httpx.Subject(r).CanAny(authz.PermRuntimeTriage) {
			httpx.Forbidden(w, "")
			refused = true
			return errAbort
		}
		cov, err := a.covered(ctx, tx, httpx.Subject(r), x, authz.PermRuntimeTriage)
		if err != nil {
			return err
		}
		note := clip("Covered by the runtime exception: "+x.Reason, MaxNote)
		for _, i := range cov {
			if _, err := tx.Exec(ctx, `UPDATE runtime_incidents SET state = 'resolved', resolution = 'manual', resolved_at = now(), resolved_by = $2
				WHERE id = $1 AND state <> 'resolved'`, i.ID, httpx.ActorID(r)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO runtime_incident_notes (incident_id, author_id, body) VALUES ($1, $2, $3)`, i.ID, httpx.ActorID(r), note); err != nil {
				return err
			}
			if _, err := findings.Resolve(ctx, tx, findings.SourceRuntime, i.ClusterID, i.Rule, workloadRef(i.Namespace, i.WorkloadKind, i.WorkloadName), nil); err != nil {
				return err
			}
			if err := httpx.Record(r, tx, "runtime.incident_resolved", "runtime_incident", i.ID.String(), &i.ClusterID,
				map[string]any{"resolution": "manual", "rule": i.Rule, "exception_id": x.ID.String()}); err != nil {
				return err
			}
		}
		n = len(cov)
		return nil
	})
	if refused {
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"resolved": n})
}
