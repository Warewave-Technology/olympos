package promread

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// API serves the instance routes of /metrics (M1, SPEC §23.2): which
// Prometheus each cluster uses, and an admin's choice. Later milestones add
// their routes to the same /metrics group.
type API struct {
	DB        *store.DB
	Log       *slog.Logger
	Instances *Service
	Agents    Agents
	// Reader is told when a cluster's choice changes (it may be nil).
	Reader *Reader
	// More adds routes to the /metrics group (dashboards, Explore, …).
	More []func(r chi.Router)
}

// Routes mounts /metrics under /api/v1. Every route needs read on some
// scope (RequireAny); each handler checks its own scope and role.
func (a *API) Routes(r chi.Router) {
	r.Route("/metrics", func(r chi.Router) {
		r.Use(httpx.RequireAny(authz.PermRead))
		r.Get("/instances", a.listInstances)
		r.Put("/clusters/{id}/instance", a.putInstance)
		for _, f := range a.More {
			f(r)
		}
	})
}

func (a *API) listInstances(w http.ResponseWriter, r *http.Request) {
	ids, err := httpx.ScopedClusters(r.Context(), a.DB, httpx.Subject(r), authz.PermRead)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if c := r.URL.Query().Get("cluster"); c != "" {
		id, err := uuid.Parse(c)
		if err != nil {
			httpx.FieldErrors(w, "Invalid filter.", map[string]string{"cluster": "Not a cluster ID."})
			return
		}
		keep := ids[:0]
		for _, x := range ids {
			if x == id {
				keep = append(keep, x)
			}
		}
		ids = keep
	}
	items := []ClusterInstances{}
	if len(ids) > 0 {
		items, err = a.Instances.Load(r.Context(), a.Agents, ids)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		if items == nil {
			items = []ClusterInstances{}
		}
	}
	if r.URL.Query().Get("cluster") != "" && a.Reader != nil {
		// One cluster (Settings › Clusters & agents): the instance in use
		// shows Prometheus's own version and retention.
		for k := range items {
			a.describe(r, &items[k])
		}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items})
}

// describe sets the version and retention of a cluster's instance in use
// from Prometheus itself, within DescribeTimeout.
func (a *API) describe(r *http.Request, ci *ClusterInstances) {
	if !ci.Usable || ci.InUse == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), DescribeTimeout)
	defer cancel()
	who := "user:?"
	if s := httpx.Subject(r); s != nil {
		who = "user:" + s.Principal.ID.String()
	}
	v, ret := Describe(ctx, a.Reader, ci.ClusterID, who)
	for i := range ci.Instances {
		if ci.Instances[i].InstanceID != *ci.InUse {
			continue
		}
		if v != "" {
			ci.Instances[i].Version = v
		}
		if ret != "" {
			ci.Instances[i].Retention = ret
		}
	}
}

// DescribeTimeout bounds Settings' read of a Prometheus's version.
const DescribeTimeout = 3 * time.Second

// putInstance: Settings › Clusters & agents, an admin with scope all
// chooses a cluster's Prometheus, none, or the automatic one.
func (a *API) putInstance(w http.ResponseWriter, r *http.Request) {
	if !httpx.Subject(r).CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "choosing a cluster's Prometheus needs admin with scope all")
		return
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		InstanceID *string `json:"instance_id"`
		Automatic  bool    `json:"automatic"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid body")
		return
	}
	var name string
	if err := a.DB.QueryRow(r.Context(), `SELECT name FROM clusters WHERE id = $1 AND status <> 'revoked'`, id).Scan(&name); err != nil {
		if errors.Is(store.NotFound(err), store.ErrNotFound) {
			httpx.NotFound(w)
			return
		}
		httpx.Internal(w, r, a.Log, err)
		return
	}
	all, err := a.Instances.Load(r.Context(), a.Agents, []uuid.UUID{id})
	if err != nil || len(all) != 1 {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	var chosen *Instance
	if !in.Automatic && in.InstanceID != nil {
		for i := range all[0].Instances {
			if all[0].Instances[i].InstanceID == *in.InstanceID {
				chosen = &all[0].Instances[i]
			}
		}
		switch {
		case chosen == nil:
			httpx.FieldErrors(w, "Unknown instance.", map[string]string{"instance_id": "Not an instance this cluster's agent found."})
			return
		case chosen.TLS:
			httpx.FieldErrors(w, "Not supported.", map[string]string{"instance_id": "A Prometheus that serves only HTTPS is not supported in this version."})
			return
		}
	}
	before := describeChoice(all[0])
	err = store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		var first *Instance
		if in.Automatic {
			// Back to the automatic choice: pinned at once if there is
			// exactly one operator instance now, else the cluster waits for
			// an admin (several, or annotation only). The cluster's row is
			// locked as a report locks it, so that the two never mix.
			if _, err := tx.Exec(r.Context(), `SELECT 1 FROM clusters WHERE id = $1 FOR UPDATE`, id); err != nil {
				return err
			}
			now, err := loadInstances(r.Context(), tx, id)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `DELETE FROM metrics_cluster_settings WHERE cluster_id = $1`, id); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE prometheus_reports SET several = $2 WHERE cluster_id = $1`, id, operators(now) > 1); err != nil {
				return err
			}
			if first, _, _ = Choose(now, Setting{}); first != nil {
				if _, err := tx.Exec(r.Context(), `INSERT INTO metrics_cluster_settings (cluster_id, instance_id, chosen_by, automatic)
					VALUES ($1, $2, NULL, true)`, id, first.InstanceID); err != nil {
					return err
				}
			}
		} else {
			var inst *string
			if chosen != nil {
				inst = &chosen.InstanceID
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO metrics_cluster_settings (cluster_id, instance_id, chosen_by, chosen_at) VALUES ($1, $2, $3, now())
				ON CONFLICT (cluster_id) DO UPDATE SET instance_id = EXCLUDED.instance_id, chosen_by = EXCLUDED.chosen_by,
				  automatic = false, chosen_at = now()`, id, inst, httpx.ActorID(r)); err != nil {
				return err
			}
		}
		after := "automatic"
		switch {
		case first != nil:
			after = "automatic: " + first.Namespace + "/" + first.Name
		case chosen != nil:
			after = chosen.Namespace + "/" + chosen.Name
		case !in.Automatic:
			after = "none"
		}
		return httpx.Record(r, tx, "metrics.instance.chosen", "cluster", id.String(), &id,
			map[string]any{"cluster": name, "before": before, "after": after})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if a.Reader != nil {
		a.Reader.Forget(id)
	}
	out, err := a.Instances.Load(r.Context(), a.Agents, []uuid.UUID{id})
	if err != nil || len(out) != 1 {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out[0])
}

func describeChoice(ci ClusterInstances) string {
	switch {
	case ci.Choice == ChoiceNone:
		return "none"
	case ci.Choice == ChoiceAutomatic && ci.InUse == nil:
		return "automatic"
	}
	prefix := ""
	if ci.Choice == ChoiceAutomatic {
		prefix = "automatic: "
	}
	for _, i := range ci.Instances {
		if ci.InUse != nil && i.InstanceID == *ci.InUse {
			return prefix + i.Namespace + "/" + i.Name
		}
	}
	return "gone"
}

// WriteError answers a Reader error: 422 for a refusal, 400 for an invalid
// query or Prometheus's own error, 503 with Retry-After when the cluster
// cannot be read now, 504 for a timeout.
func WriteError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error) {
	var inv *ErrInvalid
	var pe *PromError
	if ref, ok := AsRefusal(err); ok {
		httpx.JSON(w, http.StatusUnprocessableEntity, map[string]any{"error": ref.Error(), "refused": ref})
		return
	}
	if u, ok := AsUnavailable(err); ok {
		// Retry-After only for a moment (busy, not answering): a state of
		// the cluster (no Prometheus, an old agent) has none.
		if u.RetryAfter > 0 {
			secs := int(u.RetryAfter.Round(time.Second) / time.Second)
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		httpx.JSON(w, http.StatusServiceUnavailable, map[string]any{"error": UnavailableText(u.Reason), "unavailable": map[string]any{"reason": u.Reason}})
		return
	}
	switch {
	case errors.As(err, &inv):
		httpx.Error(w, http.StatusBadRequest, inv.Msg)
	case errors.As(err, &pe):
		httpx.JSON(w, http.StatusBadRequest, map[string]any{"error": "Prometheus: " + pe.Message, "prometheus": pe})
	case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		// The caller's own deadline, or a caller gone: not a failure of
		// the server's.
		httpx.Error(w, http.StatusGatewayTimeout, ErrTimeout.Error())
	default:
		httpx.Internal(w, r, log, err)
	}
}

// UnavailableText says why a cluster cannot be read, for people.
func UnavailableText(reason string) string {
	switch reason {
	case ProblemNoInstance:
		return "No Prometheus was found in this cluster."
	case ProblemNoneChosen:
		return "An admin turned Metrics off for this cluster: Prometheus None in Settings › Clusters & agents."
	case ProblemSeveral:
		return "Olympos found several Prometheus Operator instances in this cluster: an admin chooses one in Settings › Clusters & agents."
	case ProblemAnnotationOnly:
		return "This cluster's Prometheus was found only through the olympos.io/prometheus annotation: an admin chooses it in Settings › Clusters & agents."
	case ProblemChosenGone:
		return "The Prometheus this cluster used is gone; Olympos does not switch to another by itself: an admin chooses one in Settings › Clusters & agents."
	case ProblemTLS:
		return "This cluster's Prometheus serves only HTTPS, which is not supported in this version."
	case ProblemNoReadyEndpoint:
		return "This cluster's Prometheus has no ready pod."
	case ProblemAgentTooOld:
		return "This cluster's agent is too old for Metrics: update the agent."
	case ProblemAgentOffline:
		return "This cluster's agent is offline."
	case ReasonBusy:
		return "Prometheus on this cluster is busy with other queries; try again in a moment."
	case ReasonNotAnswering:
		return "Prometheus on this cluster is not answering."
	case ReasonExploreStopped:
		return "Your last Explore queries on this cluster timed out; Explore waits before it asks this Prometheus again."
	case ReasonRefused:
		return "The agent refused to read this cluster's Prometheus."
	case ReasonUnreachable:
		return "The agent could not reach this cluster's Prometheus."
	}
	return "This cluster's Prometheus cannot be read now."
}
