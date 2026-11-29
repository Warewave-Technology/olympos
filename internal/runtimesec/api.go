package runtimesec

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/findings"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// API serves /security/runtime/*. Reading needs read on the incident's
// cluster; acknowledging, resolving and notes need triage there (operator,
// security-admin, admin); exceptions need security-admin or admin on every
// cluster they apply to.
type API struct {
	DB  *store.DB
	Log *slog.Logger
}

// Routes mounts the module under /api/v1.
func (a *API) Routes(r chi.Router) {
	r.Get("/security/runtime/incidents", a.listIncidents)
	r.Get("/security/runtime/incidents/{id}", a.getIncident)
	r.Post("/security/runtime/incidents/{id}/acknowledge", a.acknowledge)
	r.Post("/security/runtime/incidents/{id}/resolve", a.resolve)
	r.Post("/security/runtime/incidents/{id}/notes", a.addNote)
	r.Get("/security/runtime/sensors", a.listSensors)
	r.Get("/security/runtime/clusters", a.listClusters)
	r.Get("/security/runtime/baselines", a.listBaselines)
	r.Get("/security/runtime/exceptions", a.listExceptions)
	r.Post("/security/runtime/exceptions", a.createException)
	r.Get("/security/runtime/exceptions/{id}", a.getException)
	r.Put("/security/runtime/exceptions/{id}", a.updateException)
	r.Delete("/security/runtime/exceptions/{id}", a.deleteException)
	r.Post("/security/runtime/exceptions/{id}/resolve-covered", a.resolveCovered)
}

// MaxNote is the longest note, in bytes.
const MaxNote = 4096

// Incident is the API shape of an incident.
type Incident struct {
	ID             uuid.UUID  `json:"id"`
	ClusterID      uuid.UUID  `json:"cluster_id"`
	ClusterName    string     `json:"cluster_name"`
	Rule           string     `json:"rule"`
	Namespace      string     `json:"namespace"`
	WorkloadKind   string     `json:"workload_kind"`
	WorkloadName   string     `json:"workload_name"`
	Severity       string     `json:"severity"`
	State          string     `json:"state"`
	Resolution     string     `json:"resolution,omitempty"`
	FirstSeenAt    time.Time  `json:"first_seen_at"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	EventCount     int64      `json:"event_count"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string     `json:"acknowledged_by,omitempty"`
	ResolvedAt     *time.Time `json:"resolved_at,omitempty"`
	ResolvedBy     string     `json:"resolved_by,omitempty"`
	// The latest event's redacted command line, for the list.
	LastCommand string `json:"last_command"`
}

const incidentCols = `i.id, i.cluster_id, c.name, i.rule, i.namespace, i.workload_kind, i.workload_name, i.severity, i.state,
	COALESCE(i.resolution, ''), i.first_seen_at, i.last_seen_at, i.event_count, i.acknowledged_at, COALESCE(pa.upn_snapshot, ''),
	i.resolved_at, COALESCE(pr.upn_snapshot, ''),
	COALESCE((SELECT e.process->>'redacted_cmdline' FROM runtime_events e WHERE e.incident_id = i.id ORDER BY e.event_time DESC LIMIT 1), '')`

const incidentFrom = ` FROM runtime_incidents i JOIN clusters c ON c.id = i.cluster_id
	LEFT JOIN principals pa ON pa.id = i.acknowledged_by LEFT JOIN principals pr ON pr.id = i.resolved_by`

func scanIncident(row pgx.Row) (Incident, error) {
	var x Incident
	err := row.Scan(&x.ID, &x.ClusterID, &x.ClusterName, &x.Rule, &x.Namespace, &x.WorkloadKind, &x.WorkloadName, &x.Severity, &x.State,
		&x.Resolution, &x.FirstSeenAt, &x.LastSeenAt, &x.EventCount, &x.AcknowledgedAt, &x.AcknowledgedBy, &x.ResolvedAt, &x.ResolvedBy,
		&x.LastCommand)
	return x, err
}

// scoped returns the readable clusters, narrowed by ?cluster= (ID or name).
func (a *API) scoped(r *http.Request) ([]uuid.UUID, error) {
	vis, err := httpx.ScopedClusters(r.Context(), a.DB, httpx.Subject(r), authz.PermRead)
	if err != nil {
		return nil, err
	}
	want := strings.TrimSpace(r.URL.Query().Get("cluster"))
	if want == "" {
		return vis, nil
	}
	var id uuid.UUID
	if err := a.DB.QueryRow(r.Context(), `SELECT id FROM clusters WHERE id::text = $1 OR name = $1 LIMIT 1`, want).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return []uuid.UUID{}, nil
		}
		return nil, err
	}
	for _, v := range vis {
		if v == id {
			return []uuid.UUID{id}, nil
		}
	}
	return []uuid.UUID{}, nil
}

// listIncidents: ?state=active (default: open and acknowledged) | open |
// acknowledged | resolved (the last 7 days) | all; ?severity=; ?q= (rule,
// namespace, workload); ?limit= (default 200, at most 1000).
func (a *API) listIncidents(w http.ResponseWriter, r *http.Request) {
	ids, err := a.scoped(r)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	q := r.URL.Query()
	where := []string{"i.cluster_id = ANY($1)"}
	args := []any{ids}
	switch st := q.Get("state"); st {
	case "", "active":
		where = append(where, "i.state <> 'resolved'")
	case "open", "acknowledged":
		args = append(args, st)
		where = append(where, "i.state = $2")
	case "resolved":
		where = append(where, "i.state = 'resolved' AND i.resolved_at > now() - interval '7 days'")
	case "all":
	default:
		httpx.FieldErrors(w, "invalid state", map[string]string{"state": "active, open, acknowledged, resolved or all"})
		return
	}
	if sev := q.Get("severity"); sev != "" {
		if severityRank[sev] == 0 {
			httpx.FieldErrors(w, "invalid severity", map[string]string{"severity": "critical, high, medium or low"})
			return
		}
		args = append(args, sev)
		where = append(where, "i.severity = $"+strconv.Itoa(len(args)))
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		args = append(args, "%"+strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.ToLower(s))+"%")
		n := "$" + strconv.Itoa(len(args))
		where = append(where, "(lower(i.rule) LIKE "+n+" OR lower(i.namespace) LIKE "+n+" OR lower(i.workload_name) LIKE "+n+")")
	}
	limit := min(max(httpx.IntQuery(r, "limit", 200), 1), 1000)
	args = append(args, limit)
	rows, err := a.DB.Query(r.Context(), `SELECT `+incidentCols+incidentFrom+` WHERE `+strings.Join(where, " AND ")+`
		ORDER BY CASE i.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC, i.last_seen_at DESC
		LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	out := []Incident{}
	for rows.Next() {
		x, err := scanIncident(rows)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"incidents": out})
}

// Event is the API shape of a stored event (already redacted by the agent).
type Event struct {
	EventID     string          `json:"event_id"`
	Time        time.Time       `json:"time"`
	Priority    string          `json:"priority"`
	Severity    string          `json:"severity"`
	Node        string          `json:"node"`
	Pod         string          `json:"pod"`
	Container   string          `json:"container"`
	ImageDigest string          `json:"image_digest"`
	Process     json.RawMessage `json:"process"`
	Ancestors   json.RawMessage `json:"ancestors"`
	Fields      json.RawMessage `json:"fields"`
	Tags        []string        `json:"tags"`
	Count       int             `json:"count"`
}

// Note is an incident note.
type Note struct {
	ID        uuid.UUID `json:"id"`
	Author    string    `json:"author"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// load returns an incident the caller can see with permission p (404 when
// invisible, 403 when visible without p). ok is false when a response was
// written.
func (a *API) load(w http.ResponseWriter, r *http.Request, q store.Querier, p authz.Permission, lock bool) (Incident, bool) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return Incident{}, false
	}
	sql := `SELECT ` + incidentCols + incidentFrom + ` WHERE i.id = $1`
	if lock {
		sql += ` FOR UPDATE OF i`
	}
	x, err := scanIncident(q.QueryRow(r.Context(), sql, id))
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.NotFound(w)
		return x, false
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return x, false
	}
	allowed, visible, err := httpx.CanCluster(r.Context(), q, httpx.Subject(r), x.ClusterID, p)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return x, false
	}
	if !visible {
		httpx.NotFound(w)
		return x, false
	}
	if !allowed {
		httpx.Forbidden(w, "")
		return x, false
	}
	return x, true
}

// getIncident returns the incident, its latest 200 events and its notes.
func (a *API) getIncident(w http.ResponseWriter, r *http.Request) {
	x, ok := a.load(w, r, a.DB, authz.PermRead, false)
	if !ok {
		return
	}
	ctx := r.Context()
	events, err := a.events(ctx, x.ID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	notes, err := a.notes(ctx, x.ID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	// can_operate: whether acknowledge, resolve and notes are allowed here,
	// so that the UI shows only what the server accepts.
	canOperate, _, err := httpx.CanCluster(ctx, a.DB, httpx.Subject(r), x.ClusterID, authz.PermRuntimeTriage)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"incident": x, "events": events, "notes": notes, "can_operate": canOperate})
}

func (a *API) events(ctx context.Context, id uuid.UUID) ([]Event, error) {
	rows, err := a.DB.Query(ctx, `SELECT event_id, event_time, priority, severity, node, pod, container, image_digest, process, ancestors, fields, tags, count
		FROM runtime_events WHERE incident_id = $1 ORDER BY event_time DESC LIMIT 200`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.EventID, &e.Time, &e.Priority, &e.Severity, &e.Node, &e.Pod, &e.Container, &e.ImageDigest,
			&e.Process, &e.Ancestors, &e.Fields, &e.Tags, &e.Count); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (a *API) notes(ctx context.Context, id uuid.UUID) ([]Note, error) {
	rows, err := a.DB.Query(ctx, `SELECT n.id, COALESCE(p.upn_snapshot, ''), n.body, n.created_at FROM runtime_incident_notes n
		LEFT JOIN principals p ON p.id = n.author_id WHERE n.incident_id = $1 ORDER BY n.created_at`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Note{}
	for rows.Next() {
		var n Note
		if err := rows.Scan(&n.ID, &n.Author, &n.Body, &n.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

type noteBody struct {
	Note string `json:"note"`
}

// readNote decodes {"note": ...}; required reports whether it may be empty.
func readNote(w http.ResponseWriter, r *http.Request, required bool) (string, bool) {
	var in noteBody
	if r.ContentLength != 0 || required {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Error(w, http.StatusBadRequest, err.Error())
			return "", false
		}
	}
	in.Note = strings.TrimSpace(in.Note)
	switch {
	case required && in.Note == "":
		httpx.FieldErrors(w, "a note is required", map[string]string{"note": "say what you found or did"})
		return "", false
	case len(in.Note) > MaxNote:
		httpx.FieldErrors(w, "note too long", map[string]string{"note": "at most 4 KiB"})
		return "", false
	case !utf8.ValidString(in.Note):
		httpx.FieldErrors(w, "invalid note", map[string]string{"note": "not UTF-8"})
		return "", false
	}
	return in.Note, true
}

func (a *API) addNoteTx(ctx context.Context, tx pgx.Tx, r *http.Request, id uuid.UUID, body string) error {
	_, err := tx.Exec(ctx, `INSERT INTO runtime_incident_notes (incident_id, author_id, body) VALUES ($1, $2, $3)`, id, httpx.ActorID(r), body)
	return err
}

// acknowledge: open → acknowledged. Events keep attaching; the finding
// stays open. An optional note is added.
func (a *API) acknowledge(w http.ResponseWriter, r *http.Request) {
	note, ok := readNote(w, r, false)
	if !ok {
		return
	}
	a.transition(w, r, func(ctx context.Context, tx pgx.Tx, x Incident) (int, string) {
		if x.State != "open" {
			return http.StatusConflict, "only an open incident can be acknowledged (it is " + x.State + ")"
		}
		if _, err := tx.Exec(ctx, `UPDATE runtime_incidents SET state = 'acknowledged', acknowledged_at = now(), acknowledged_by = $2 WHERE id = $1`,
			x.ID, httpx.ActorID(r)); err != nil {
			return 0, err.Error()
		}
		if note != "" {
			if err := a.addNoteTx(ctx, tx, r, x.ID, note); err != nil {
				return 0, err.Error()
			}
		}
		if err := httpx.Record(r, tx, "runtime.incident_acknowledged", "runtime_incident", x.ID.String(), &x.ClusterID,
			map[string]any{"rule": x.Rule, "workload": workloadRef(x.Namespace, x.WorkloadKind, x.WorkloadName)}); err != nil {
			return 0, err.Error()
		}
		return 0, ""
	})
}

// resolve: open or acknowledged → resolved (manual), with a required note.
// The finding resolves; a later event opens a new incident.
func (a *API) resolve(w http.ResponseWriter, r *http.Request) {
	note, ok := readNote(w, r, true)
	if !ok {
		return
	}
	a.transition(w, r, func(ctx context.Context, tx pgx.Tx, x Incident) (int, string) {
		if x.State == "resolved" {
			return http.StatusConflict, "the incident is already resolved"
		}
		if _, err := tx.Exec(ctx, `UPDATE runtime_incidents SET state = 'resolved', resolution = 'manual', resolved_at = now(), resolved_by = $2 WHERE id = $1`,
			x.ID, httpx.ActorID(r)); err != nil {
			return 0, err.Error()
		}
		if err := a.addNoteTx(ctx, tx, r, x.ID, note); err != nil {
			return 0, err.Error()
		}
		if _, err := findings.Resolve(ctx, tx, findings.SourceRuntime, x.ClusterID, x.Rule, workloadRef(x.Namespace, x.WorkloadKind, x.WorkloadName), nil); err != nil {
			return 0, err.Error()
		}
		if err := httpx.Record(r, tx, "runtime.incident_resolved", "runtime_incident", x.ID.String(), &x.ClusterID,
			map[string]any{"resolution": "manual", "rule": x.Rule, "workload": workloadRef(x.Namespace, x.WorkloadKind, x.WorkloadName)}); err != nil {
			return 0, err.Error()
		}
		return 0, ""
	})
}

// addNote appends a note to an incident in any state.
func (a *API) addNote(w http.ResponseWriter, r *http.Request) {
	note, ok := readNote(w, r, true)
	if !ok {
		return
	}
	a.transition(w, r, func(ctx context.Context, tx pgx.Tx, x Incident) (int, string) {
		if err := a.addNoteTx(ctx, tx, r, x.ID, note); err != nil {
			return 0, err.Error()
		}
		if err := httpx.Record(r, tx, "runtime.incident_note_added", "runtime_incident", x.ID.String(), &x.ClusterID,
			map[string]any{"rule": x.Rule}); err != nil {
			return 0, err.Error()
		}
		return 0, ""
	})
}

var errAbort = errors.New("aborted")

// transition loads the incident for update with triage permission, runs
// change, and answers with the incident as it is afterwards. change returns
// (status, message) to refuse, (0, message) for an internal error, or
// (0, "") when done.
func (a *API) transition(w http.ResponseWriter, r *http.Request, change func(context.Context, pgx.Tx, Incident) (int, string)) {
	ctx := r.Context()
	var refused bool
	var id uuid.UUID
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		x, ok := a.load(w, r, tx, authz.PermRuntimeTriage, true)
		if !ok {
			refused = true
			return errAbort
		}
		id = x.ID
		code, msg := change(ctx, tx, x)
		switch {
		case code != 0:
			httpx.Error(w, code, msg)
			refused = true
			return errAbort
		case msg != "":
			return errors.New(msg)
		}
		return nil
	})
	if refused {
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	x, err := scanIncident(a.DB.QueryRow(ctx, `SELECT `+incidentCols+incidentFrom+` WHERE i.id = $1`, id))
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"incident": x})
}

// Sensor is one node's sensor.
type Sensor struct {
	ClusterID     uuid.UUID       `json:"cluster_id"`
	ClusterName   string          `json:"cluster_name"`
	Node          string          `json:"node"`
	State         string          `json:"state"`
	Reason        string          `json:"reason"`
	FalcoVersion  string          `json:"falco_version"`
	Engine        string          `json:"engine"`
	RuleLayers    json.RawMessage `json:"rule_layers"`
	KernelVersion string          `json:"kernel_version"`
	StateSince    time.Time       `json:"state_since"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

func (a *API) listSensors(w http.ResponseWriter, r *http.Request) {
	ids, err := a.scoped(r)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	rows, err := a.DB.Query(r.Context(), `SELECT s.cluster_id, c.name, s.node, s.state, s.reason, s.falco_version, s.engine, s.rule_layers,
		s.kernel_version, s.state_since, s.updated_at FROM runtime_sensors s JOIN clusters c ON c.id = s.cluster_id
		WHERE s.cluster_id = ANY($1) ORDER BY c.name, (s.state = 'running'), s.node`, ids)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	out := []Sensor{}
	for rows.Next() {
		var s Sensor
		if err := rows.Scan(&s.ClusterID, &s.ClusterName, &s.Node, &s.State, &s.Reason, &s.FalcoVersion, &s.Engine, &s.RuleLayers,
			&s.KernelVersion, &s.StateSince, &s.UpdatedAt); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"sensors": out})
}

// ClusterSummary is one cluster's runtime detection at a glance: whether
// its agent runs it, the sensors, the active incidents and the agent's
// counters of the last 24 h.
type ClusterSummary struct {
	ClusterID       uuid.UUID `json:"cluster_id"`
	ClusterName     string    `json:"cluster_name"`
	Enabled         bool      `json:"enabled"`
	Sensors         int       `json:"sensors"`
	SensorsRunning  int       `json:"sensors_running"`
	ActiveIncidents int       `json:"active_incidents"`
	ActiveCritical  int       `json:"active_critical"`
	Sent24h         int64     `json:"sent_24h"`
	Collapsed24h    int64     `json:"collapsed_24h"`
	// Dropped24h: over the agent's cap plus batches lost while disconnected.
	Dropped24h    int64            `json:"dropped_24h"`
	Unmatched24h  int64            `json:"unmatched_24h"`
	DroppedByRule map[string]int64 `json:"dropped_by_rule_24h"`
	// The process baseline: whether the agent runs it, and its workloads.
	Baseline          bool `json:"baseline"`
	BaselineLearnDays int  `json:"baseline_learn_days"`
	BaselineLearning  int  `json:"baseline_learning"`
	BaselineActive    int  `json:"baseline_active"`
}

func (a *API) listClusters(w http.ResponseWriter, r *http.Request) {
	ids, err := a.scoped(r)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	rows, err := a.DB.Query(r.Context(), `SELECT c.id, c.name, c.runtime_enabled, c.runtime_baseline, c.runtime_baseline_learn_days,
		(SELECT count(*) FROM runtime_baselines b WHERE b.cluster_id = c.id AND b.state <> 'active' AND b.learn_until > now()),
		(SELECT count(*) FROM runtime_baselines b WHERE b.cluster_id = c.id AND (b.state = 'active' OR b.learn_until <= now())),
		(SELECT count(*) FROM runtime_sensors s WHERE s.cluster_id = c.id),
		(SELECT count(*) FROM runtime_sensors s WHERE s.cluster_id = c.id AND s.state = 'running'),
		(SELECT count(*) FROM runtime_incidents i WHERE i.cluster_id = c.id AND i.state <> 'resolved'),
		(SELECT count(*) FROM runtime_incidents i WHERE i.cluster_id = c.id AND i.state <> 'resolved' AND i.severity = 'critical'),
		COALESCE(k.sent, 0), COALESCE(k.collapsed, 0), COALESCE(k.dropped, 0), COALESCE(k.unmatched, 0), COALESCE(k.by_rule, '{}')
		FROM clusters c LEFT JOIN LATERAL (
		  SELECT sum(sent) AS sent, sum(collapsed) AS collapsed, sum(buffer_dropped) AS dropped, sum(unmatched) AS unmatched,
		    (SELECT jsonb_object_agg(rule, n) FROM (SELECT d.key AS rule, sum(d.value::bigint) AS n FROM runtime_counters rc2, jsonb_each_text(rc2.dropped_by_rule) d
		      WHERE rc2.cluster_id = c.id AND rc2.hour > now() - interval '24 hours' GROUP BY d.key) per) AS by_rule
		  FROM runtime_counters rc WHERE rc.cluster_id = c.id AND rc.hour > now() - interval '24 hours') k ON true
		WHERE c.id = ANY($1) ORDER BY c.name`, ids)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	out := []ClusterSummary{}
	for rows.Next() {
		var s ClusterSummary
		var byRule []byte
		if err := rows.Scan(&s.ClusterID, &s.ClusterName, &s.Enabled, &s.Baseline, &s.BaselineLearnDays, &s.BaselineLearning, &s.BaselineActive,
			&s.Sensors, &s.SensorsRunning, &s.ActiveIncidents, &s.ActiveCritical,
			&s.Sent24h, &s.Collapsed24h, &s.Dropped24h, &s.Unmatched24h, &byRule); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		s.DroppedByRule = map[string]int64{}
		_ = json.Unmarshal(byRule, &s.DroppedByRule)
		for _, n := range s.DroppedByRule {
			s.Dropped24h += n
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"clusters": out})
}

// listBaselines returns the baselines of the workloads in read scope:
// learning (with learn_until), relearning after an image change, or
// active, with how many pairs were learned and how many opened incidents.
func (a *API) listBaselines(w http.ResponseWriter, r *http.Request) {
	ids, err := a.scoped(r)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	rows, err := a.DB.Query(r.Context(), `SELECT b.cluster_id, c.name, b.namespace, b.workload_kind, b.workload_name, b.image_digest,
		CASE WHEN b.state <> 'active' AND b.learn_until <= now() THEN 'active' ELSE b.state END, b.learn_until, b.started_at, b.last_seen_at,
		(SELECT count(*) FROM runtime_baseline_pairs p WHERE p.cluster_id = b.cluster_id AND p.namespace = b.namespace AND p.workload_kind = b.workload_kind AND p.workload_name = b.workload_name AND p.learned),
		(SELECT count(*) FROM runtime_baseline_pairs p WHERE p.cluster_id = b.cluster_id AND p.namespace = b.namespace AND p.workload_kind = b.workload_kind AND p.workload_name = b.workload_name AND NOT p.learned)
		FROM runtime_baselines b JOIN clusters c ON c.id = b.cluster_id WHERE b.cluster_id = ANY($1)
		ORDER BY c.name, b.namespace, b.workload_kind, b.workload_name LIMIT 2000`, ids)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	out := []BaselineWorkload{}
	for rows.Next() {
		var b BaselineWorkload
		if err := rows.Scan(&b.ClusterID, &b.ClusterName, &b.Namespace, &b.WorkloadKind, &b.WorkloadName, &b.ImageDigest, &b.State, &b.LearnUntil,
			&b.StartedAt, &b.LastSeenAt, &b.Pairs, &b.Detected); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"baselines": out})
}
