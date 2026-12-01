package reports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The endpoints of report definitions and runs (milestone F). Every one
// needs report-admin or admin, and shows or changes only what lies inside
// the caller's scope (ScopeRefusal): a definition outside it, and a run
// whose definition or snapshot is outside it, is not found. Definitions are
// never deleted; disabling one stops its runs.

// DefinitionView is a definition as the API shows it.
type DefinitionView struct {
	ID            uuid.UUID `json:"id"`
	Name          string    `json:"name"`
	Type          Type      `json:"type"`
	ScopeSelector string    `json:"scope_selector"`
	// Clusters is how many clusters the scope matches now.
	Clusters int     `json:"clusters"`
	Cadence  Cadence `json:"cadence"`
	SendDay  int     `json:"send_day"`
	SendTime string  `json:"send_time"`
	Timezone string  `json:"timezone"`
	// Thresholds are the effective values: the defaults with the
	// definition's own.
	Thresholds             Thresholds `json:"thresholds"`
	ProcessOwner           string     `json:"process_owner"`
	ArchiveDestinationID   *uuid.UUID `json:"archive_destination_id"`
	ArchiveDestinationName string     `json:"archive_destination_name"`
	Enabled                bool       `json:"enabled"`
	// Delivery (milestone G): see DefinitionInput.
	Recipients       []string   `json:"recipients"`
	Email            bool       `json:"email"`
	AttachPDF        bool       `json:"attach_pdf"`
	SlackChannelID   *uuid.UUID `json:"slack_channel_id"`
	SlackChannelName string     `json:"slack_channel_name"`
	// Owner saved the definition last; its runs are made while the owner
	// holds report-admin over the scope.
	Owner     string    `json:"owner"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Covers names the period a report covers; NextSendAt and NextPeriod
	// the next report (none while disabled).
	Covers     string     `json:"covers"`
	NextSendAt *time.Time `json:"next_send_at"`
	NextPeriod string     `json:"next_period"`
	LastRun    *RunView   `json:"last_run"`
}

// RunView is a run as the API shows it: no snapshot, which is read from
// the archive only (view, pdf).
type RunView struct {
	ID              uuid.UUID  `json:"id"`
	DefinitionID    uuid.UUID  `json:"definition_id"`
	DefinitionName  string     `json:"definition_name"`
	Type            Type       `json:"type"`
	PeriodStart     string     `json:"period_start"`
	PeriodEnd       string     `json:"period_end"`
	SendAt          time.Time  `json:"send_at"`
	Late            bool       `json:"late"`
	Status          string     `json:"status"`
	Error           string     `json:"error"`
	GeneratedAt     *time.Time `json:"generated_at"`
	DataSHA256      string     `json:"data_sha256"`
	TemplateVersion string     `json:"template_version"`
	// The archive (milestone E): pending, archived or failed; a failed one
	// can be retried.
	ArchiveStatus          string     `json:"archive_status"`
	ArchiveError           string     `json:"archive_error"`
	ArchiveAttempts        int        `json:"archive_attempts"`
	ArchivedAt             *time.Time `json:"archived_at"`
	ArchiveLocked          bool       `json:"archive_locked"`
	ArchiveLockUntil       *time.Time `json:"archive_lock_until"`
	ArchiveDestinationName string     `json:"archive_destination_name"`
	SignatureKeyID         string     `json:"signature_key_id"`
	// PDF: the signed manifest names a report.pdf.
	PDF bool `json:"pdf"`
	// Delivery (milestone G): "" until the run is archived, then none,
	// skipped (a late run with a newer one: not delivered), pending or done;
	// DeliveryCounts its recipients by channel and status, and Deliveries
	// each one (GET /reports/runs/{id} only).
	Delivery       string                    `json:"delivery"`
	DeliveryCounts map[string]map[string]int `json:"delivery_counts"`
	Deliveries     []DeliveryView            `json:"deliveries,omitempty"`

	defScope, snapScope string
}

// DeliveryView is one recipient of a run: accepted means accepted by the
// mail server (or by Slack), not delivered to a mailbox.
type DeliveryView struct {
	Channel   string     `json:"channel"`
	Recipient string     `json:"recipient"`
	Status    string     `json:"status"`
	Code      int        `json:"code"`
	Detail    string     `json:"detail"`
	Attempts  int        `json:"attempts"`
	At        *time.Time `json:"at"`
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

const defViewCols = `d.id, d.name, d.type, d.scope_selector, d.cadence, d.send_day, d.send_time, d.timezone, d.thresholds,
	d.process_owner, d.archive_destination_id, COALESCE(dst.name, ''), d.enabled,
	COALESCE(NULLIF(p.upn_snapshot, ''), p.display_name_snapshot, ''), d.created_at, d.updated_at,
	d.recipients, d.email, d.attach_pdf, d.slack_channel_id, COALESCE(nc.name, '')`

const defViewFrom = ` FROM report_definitions d LEFT JOIN destinations dst ON dst.id = d.archive_destination_id
	LEFT JOIN principals p ON p.id = d.owner_principal_id LEFT JOIN notification_channels nc ON nc.id = d.slack_channel_id`

func scanDefView(row pgx.Row) (*DefinitionView, error) {
	var v DefinitionView
	var thresholds []byte
	if err := row.Scan(&v.ID, &v.Name, &v.Type, &v.ScopeSelector, &v.Cadence, &v.SendDay, &v.SendTime, &v.Timezone, &thresholds,
		&v.ProcessOwner, &v.ArchiveDestinationID, &v.ArchiveDestinationName, &v.Enabled, &v.Owner, &v.CreatedAt, &v.UpdatedAt,
		&v.Recipients, &v.Email, &v.AttachPDF, &v.SlackChannelID, &v.SlackChannelName); err != nil {
		return nil, err
	}
	var err error
	if v.Thresholds, err = ParseThresholds(thresholds); err != nil {
		v.Thresholds = DefaultThresholds
	}
	return &v, nil
}

// finish fills what a view computes: the schedule and the cluster count.
func (v *DefinitionView) finish(now time.Time, clusters []map[string]string) {
	if sch, err := NewSchedule(v.Cadence, v.SendDay, v.SendTime, v.Timezone); err == nil {
		v.Covers = sch.Covers()
		if v.Enabled {
			p, at := sch.NextSend(now)
			v.NextSendAt, v.NextPeriod = &at, sch.Label(p)
		}
	}
	if sc, err := authz.ParseScope(v.ScopeSelector); err == nil {
		for _, l := range clusters {
			if sc.Matches(l) {
				v.Clusters++
			}
		}
	}
}

// snapScopeExpr is the scope selector stored in a run's snapshot ("" with
// none yet).
const snapScopeExpr = `CASE WHEN r.snapshot IS NULL THEN '' ELSE COALESCE(convert_from(r.snapshot, 'UTF8')::jsonb #>> '{scope,selector}', '') END`

const runViewCols = `r.id, r.definition_id, d.name, d.type, r.period_start::text, r.period_end::text, r.send_at, r.late, r.status, r.error,
	r.generated_at, r.data_sha256, r.template_version, r.archive_status, r.archive_error, r.archive_attempts, r.archived_at,
	r.archive_locked, r.archive_lock_until, COALESCE(ad.name, ''), r.signature_key_id, r.manifest, r.delivery,
	COALESCE((SELECT jsonb_object_agg(g.channel, g.counts) FROM (SELECT x.channel, jsonb_object_agg(x.status, x.n) AS counts
		FROM (SELECT channel, status, count(*) AS n FROM report_deliveries WHERE run_id = r.id GROUP BY channel, status) x
		GROUP BY x.channel) g), '{}'), d.scope_selector, ` + snapScopeExpr

const runViewFrom = ` FROM report_runs r JOIN report_definitions d ON d.id = r.definition_id
	LEFT JOIN destinations ad ON ad.id = COALESCE(r.archive_destination_id, d.archive_destination_id)`

func scanRunView(row pgx.Row) (*RunView, error) {
	var v RunView
	var manifest []byte
	if err := row.Scan(&v.ID, &v.DefinitionID, &v.DefinitionName, &v.Type, &v.PeriodStart, &v.PeriodEnd, &v.SendAt, &v.Late, &v.Status,
		&v.Error, &v.GeneratedAt, &v.DataSHA256, &v.TemplateVersion, &v.ArchiveStatus, &v.ArchiveError, &v.ArchiveAttempts, &v.ArchivedAt,
		&v.ArchiveLocked, &v.ArchiveLockUntil, &v.ArchiveDestinationName, &v.SignatureKeyID, &manifest, &v.Delivery, &v.DeliveryCounts,
		&v.defScope, &v.snapScope); err != nil {
		return nil, err
	}
	var m Manifest
	v.PDF = manifest != nil && json.Unmarshal(manifest, &m) == nil && m.PDFSHA256 != ""
	return &v, nil
}

// visible reports whether sub sees a run: its definition's scope and the
// scope its snapshot was made with both lie inside sub's.
func (v *RunView) visible(sub *authz.Subject) bool {
	return ScopeRefusal(sub, v.defScope) == "" && (v.snapScope == "" || ScopeRefusal(sub, v.snapScope) == "")
}

func liveClusterLabels(ctx context.Context, q store.Querier) ([]map[string]string, error) {
	rows, err := q.Query(ctx, `SELECT labels FROM clusters WHERE status <> 'revoked'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]string
	for rows.Next() {
		l := map[string]string{}
		if err := rows.Scan(&l); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// listDefinitions returns the definitions in the caller's scope, each with
// its last run, and the default thresholds (for a new one).
func (a *API) listDefinitions(w http.ResponseWriter, r *http.Request) {
	ctx, sub := r.Context(), httpx.Subject(r)
	clusters, err := liveClusterLabels(ctx, a.DB)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	rows, err := a.DB.Query(ctx, `SELECT `+defViewCols+defViewFrom+` WHERE d.deleted_at IS NULL ORDER BY d.name, d.id`)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	out := []*DefinitionView{}
	byID := map[uuid.UUID]*DefinitionView{}
	for rows.Next() {
		v, err := scanDefView(rows)
		if err != nil {
			rows.Close()
			httpx.Internal(w, r, a.Log, err)
			return
		}
		if ScopeRefusal(sub, v.ScopeSelector) != "" {
			continue
		}
		v.finish(a.now(), clusters)
		out = append(out, v)
		byID[v.ID] = v
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	last, err := a.DB.Query(ctx, `SELECT DISTINCT ON (r.definition_id) `+runViewCols+runViewFrom+`
		ORDER BY r.definition_id, r.period_start DESC`)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer last.Close()
	for last.Next() {
		run, err := scanRunView(last)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		if d := byID[run.DefinitionID]; d != nil && run.visible(sub) {
			d.LastRun = run
		}
	}
	if err := last.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": out, "default_thresholds": DefaultThresholds})
}

// loadDefinition returns a live definition in the caller's scope, or
// answers (404 outside it).
func (a *API) loadDefinition(w http.ResponseWriter, r *http.Request, q store.Querier, forUpdate bool) (*DefinitionView, bool) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return nil, false
	}
	lock := ""
	if forUpdate {
		lock = " FOR UPDATE OF d"
	}
	v, err := scanDefView(q.QueryRow(r.Context(), `SELECT `+defViewCols+defViewFrom+` WHERE d.id = $1 AND d.deleted_at IS NULL`+lock, id))
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.NotFound(w)
		return nil, false
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return nil, false
	}
	if ScopeRefusal(httpx.Subject(r), v.ScopeSelector) != "" {
		httpx.NotFound(w)
		return nil, false
	}
	return v, true
}

func (a *API) answerDefinition(w http.ResponseWriter, r *http.Request, id uuid.UUID, code int) {
	ctx := r.Context()
	v, err := scanDefView(a.DB.QueryRow(ctx, `SELECT `+defViewCols+defViewFrom+` WHERE d.id = $1`, id))
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	clusters, err := liveClusterLabels(ctx, a.DB)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	v.finish(a.now(), clusters)
	run, err := scanRunView(a.DB.QueryRow(ctx, `SELECT `+runViewCols+runViewFrom+` WHERE r.definition_id = $1 ORDER BY r.period_start DESC LIMIT 1`, id))
	switch {
	case err == nil && run.visible(httpx.Subject(r)):
		v.LastRun = run
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, code, v)
}

func (a *API) getDefinition(w http.ResponseWriter, r *http.Request) {
	v, ok := a.loadDefinition(w, r, a.DB, false)
	if ok {
		a.answerDefinition(w, r, v.ID, http.StatusOK)
	}
}

// readDefinition decodes and checks a definition from the request body,
// with its scope inside the caller's and an archive destination that
// exists, or answers.
func (a *API) readDefinition(w http.ResponseWriter, r *http.Request) (*checked, bool) {
	var in DefinitionInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	c, errs := in.check(true)
	if len(errs) == 0 {
		var n int
		if err := a.DB.QueryRow(r.Context(), `SELECT count(*) FROM destinations WHERE id = $1`, c.ArchiveDestinationID).Scan(&n); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return nil, false
		}
		if n == 0 {
			errs["archive_destination_id"] = "no such destination"
		}
		if err := a.checkDelivery(r.Context(), a.DB, c, errs); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return nil, false
		}
	}
	if len(errs) > 0 {
		httpx.FieldErrors(w, "invalid report definition", errs)
		return nil, false
	}
	if msg := ScopeRefusal(httpx.Subject(r), c.ScopeSelector); msg != "" {
		httpx.Forbidden(w, msg)
		return nil, false
	}
	return c, true
}

func scheduleText(c *checked) string {
	return string(c.Cadence) + " · day " + strconv.Itoa(c.SendDay) + " · " + c.SendTime + " " + c.Timezone
}

func (c *checked) details() map[string]any {
	var th map[string]any
	_ = json.Unmarshal(c.stored, &th)
	slack := ""
	if c.SlackChannelID != nil {
		slack = c.SlackChannelID.String()
	}
	return map[string]any{"name": c.Name, "type": c.Type, "scope": c.ScopeSelector, "schedule": scheduleText(c),
		"thresholds": th, "process_owner": c.ProcessOwner, "archive_destination_id": c.ArchiveDestinationID.String(),
		"recipients": c.Recipients, "email": c.Email, "attach_pdf": *c.AttachPDF, "slack_channel_id": slack}
}

// createDefinition saves a new definition, owned by the caller. Its runs
// start with the first period sent after now.
func (a *API) createDefinition(w http.ResponseWriter, r *http.Request) {
	c, ok := a.readDefinition(w, r)
	if !ok {
		return
	}
	enabled := c.Enabled == nil || *c.Enabled
	ctx := r.Context()
	var id uuid.UUID
	var full string
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		var err error
		if full, err = a.definitionsFull(ctx, tx, httpx.ActorID(r)); err != nil || full != "" {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO report_definitions (name, type, scope_selector, cadence, send_day, send_time, timezone,
			thresholds, process_owner, archive_destination_id, owner_principal_id, enabled, schedule_from,
			recipients, email, attach_pdf, slack_channel_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now(),$13,$14,$15,$16) RETURNING id`,
			c.Name, c.Type, c.ScopeSelector, c.Cadence, c.SendDay, c.SendTime, c.Timezone, c.stored, c.ProcessOwner,
			c.ArchiveDestinationID, httpx.ActorID(r), enabled, c.Recipients, c.Email, *c.AttachPDF, c.SlackChannelID).Scan(&id); err != nil {
			return err
		}
		d := c.details()
		d["enabled"] = enabled
		return httpx.Record(r, tx, "report.created", "report_definition", id.String(), nil, d)
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if full != "" {
		httpx.Error(w, http.StatusConflict, full)
		return
	}
	a.answerDefinition(w, r, id, http.StatusCreated)
}

// Definition limits when the API's are 0 (config reports.maxDefinitions).
const (
	DefaultMaxDefinitions         = 200
	DefaultMaxDefinitionsPerOwner = 25
)

// definitionsFull says why a new definition would be one too many, or "".
// Definitions are never deleted, so disabled ones count. The table lock
// serialises creates, so two cannot both take the last one.
func (a *API) definitionsFull(ctx context.Context, tx pgx.Tx, owner *uuid.UUID) (string, error) {
	limit, perOwner := a.MaxDefinitions, a.MaxDefinitionsPerOwner
	if limit <= 0 {
		limit = DefaultMaxDefinitions
	}
	if perOwner <= 0 {
		perOwner = DefaultMaxDefinitionsPerOwner
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE report_definitions IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return "", err
	}
	var all, mine int
	if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE owner_principal_id = $1) FROM report_definitions
		WHERE deleted_at IS NULL`, owner).Scan(&all, &mine); err != nil {
		return "", err
	}
	switch {
	case all >= limit:
		return fmt.Sprintf("this install has %d report definitions, its limit (reports.maxDefinitions); disabled ones count too", all), nil
	case mine >= perOwner:
		return fmt.Sprintf("you own %d report definitions, the limit per person (reports.maxDefinitionsPerOwner); disabled ones count too", mine), nil
	}
	return "", nil
}

// updateDefinition replaces a definition's fields; the caller needs the
// scope of the old and of the new definition, and becomes its owner.
// Enabling it again, or changing when it is sent, restarts its schedule
// from now: the periods sent in between are not made afterwards.
func (a *API) updateDefinition(w http.ResponseWriter, r *http.Request) {
	c, ok := a.readDefinition(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var id uuid.UUID
	var answered bool
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		old, ok := a.loadDefinition(w, r, tx, true)
		if !ok {
			answered = true
			return errAbort
		}
		id = old.ID
		enabled := old.Enabled
		if c.Enabled != nil {
			enabled = *c.Enabled
		}
		var oldStored []byte
		var oldOwner *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT thresholds, owner_principal_id FROM report_definitions WHERE id = $1`, id).Scan(&oldStored, &oldOwner); err != nil {
			return err
		}
		var changed []string
		add := func(name string, differs bool) {
			if differs {
				changed = append(changed, name)
			}
		}
		add("name", old.Name != c.Name)
		add("type", old.Type != c.Type)
		add("scope_selector", old.ScopeSelector != c.ScopeSelector)
		rescheduled := old.Cadence != c.Cadence || old.SendDay != c.SendDay || old.SendTime != c.SendTime || old.Timezone != c.Timezone
		add("schedule", rescheduled)
		add("thresholds", !jsonEqual(oldStored, c.stored))
		add("process_owner", old.ProcessOwner != c.ProcessOwner)
		add("archive_destination_id", old.ArchiveDestinationID == nil || *old.ArchiveDestinationID != *c.ArchiveDestinationID)
		add("enabled", old.Enabled != enabled)
		add("recipients", strings.Join(old.Recipients, ",") != strings.Join(c.Recipients, ","))
		add("email", old.Email != c.Email)
		add("attach_pdf", old.AttachPDF != *c.AttachPDF)
		add("slack_channel_id", (old.SlackChannelID == nil) != (c.SlackChannelID == nil) ||
			old.SlackChannelID != nil && *old.SlackChannelID != *c.SlackChannelID)
		actor := httpx.ActorID(r)
		add("owner", actor == nil || oldOwner == nil || *actor != *oldOwner)
		restart := rescheduled || (enabled && !old.Enabled)
		if _, err := tx.Exec(ctx, `UPDATE report_definitions SET name = $2, type = $3, scope_selector = $4, cadence = $5, send_day = $6,
			send_time = $7, timezone = $8, thresholds = $9, process_owner = $10, archive_destination_id = $11, owner_principal_id = $12,
			enabled = $13, schedule_from = CASE WHEN $14 THEN now() ELSE schedule_from END,
			recipients = $15, email = $16, attach_pdf = $17, slack_channel_id = $18 WHERE id = $1`,
			id, c.Name, c.Type, c.ScopeSelector, c.Cadence, c.SendDay, c.SendTime, c.Timezone, c.stored, c.ProcessOwner,
			c.ArchiveDestinationID, actor, enabled, restart, c.Recipients, c.Email, *c.AttachPDF, c.SlackChannelID); err != nil {
			return err
		}
		// Turning it on or off alone is its own entry.
		action := "report.edited"
		if len(changed) > 0 && changed[0] == "enabled" && (len(changed) == 1 || len(changed) == 2 && changed[1] == "owner") {
			action = "report.disabled"
			if enabled {
				action = "report.enabled"
			}
		}
		d := c.details()
		d["enabled"], d["changed"] = enabled, changed
		return httpx.Record(r, tx, action, "report_definition", id.String(), nil, d)
	})
	if answered {
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.answerDefinition(w, r, id, http.StatusOK)
}

var errAbort = errors.New("aborted")

func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xb, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	return string(xb) == string(yb)
}

// MaxRuns is the most runs a list returns, newest first.
const MaxRuns = 200

// listRuns returns the runs in the caller's scope, newest first; with
// ?definition=<id>, that definition's.
func (a *API) listRuns(w http.ResponseWriter, r *http.Request) {
	ctx, sub := r.Context(), httpx.Subject(r)
	where, args := ` WHERE d.deleted_at IS NULL`, []any{}
	if s := r.URL.Query().Get("definition"); s != "" {
		id, err := uuid.Parse(s)
		if err != nil {
			httpx.FieldErrors(w, "invalid query", map[string]string{"definition": "a definition ID"})
			return
		}
		where, args = where+` AND r.definition_id = $1`, append(args, id)
	}
	rows, err := a.DB.Query(ctx, `SELECT `+runViewCols+runViewFrom+where+` ORDER BY r.send_at DESC, r.id`, args...)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	out := []*RunView{}
	for rows.Next() {
		v, err := scanRunView(rows)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		if v.visible(sub) && len(out) < MaxRuns {
			out = append(out, v)
		}
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": out})
}

// loadRun returns a run in the caller's scope, or answers (404 outside it).
func (a *API) loadRun(w http.ResponseWriter, r *http.Request, q store.Querier, forUpdate bool) (*RunView, bool) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return nil, false
	}
	lock := ""
	if forUpdate {
		lock = " FOR UPDATE OF r"
	}
	v, err := scanRunView(q.QueryRow(r.Context(), `SELECT `+runViewCols+runViewFrom+` WHERE r.id = $1`+lock, id))
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.NotFound(w)
		return nil, false
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return nil, false
	}
	if !v.visible(httpx.Subject(r)) {
		httpx.NotFound(w)
		return nil, false
	}
	return v, true
}

func (a *API) getRun(w http.ResponseWriter, r *http.Request) {
	v, ok := a.loadRun(w, r, a.DB, false)
	if !ok {
		return
	}
	rows, err := a.DB.Query(r.Context(), `SELECT channel, recipient, status, code, detail, attempts, at FROM report_deliveries
		WHERE run_id = $1 ORDER BY channel, recipient`, v.ID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var d DeliveryView
		if err := rows.Scan(&d.Channel, &d.Recipient, &d.Status, &d.Code, &d.Detail, &d.Attempts, &d.At); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		v.Deliveries = append(v.Deliveries, d)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, v)
}

// retryArchive gives a failed archive a new round of attempts (the same
// manifest and bytes when it was signed already).
func (a *API) retryArchive(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var v *RunView
	var answered bool
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		var ok bool
		if v, ok = a.loadRun(w, r, tx, true); !ok {
			answered = true
			return errAbort
		}
		if v.ArchiveStatus != "failed" {
			httpx.Error(w, http.StatusConflict, "only a failed archive can be retried; this one is "+v.ArchiveStatus)
			answered = true
			return errAbort
		}
		if v.ArchiveDestinationName == "" {
			httpx.Error(w, http.StatusConflict, "the report has no archive destination: set one in its definition first")
			answered = true
			return errAbort
		}
		if _, err := tx.Exec(ctx, `UPDATE report_runs SET archive_status = 'pending', archive_attempts = 0, archive_error = '',
			archive_retry_at = NULL WHERE id = $1 AND archive_status = 'failed'`, v.ID); err != nil {
			return err
		}
		return httpx.Record(r, tx, "report.archive_retried", "report_run", v.ID.String(), nil, map[string]any{
			"definition_id": v.DefinitionID.String(), "report": v.DefinitionName, "period": v.PeriodStart + " – " + v.PeriodEnd,
			"previous_error": v.ArchiveError})
	})
	if answered {
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if v, ok := a.loadRun(w, r, a.DB, false); ok {
		httpx.JSON(w, http.StatusOK, v)
	}
}

const (
	// MaxPreviews is how many previews (and test sends) a server collects
	// at once; one more is answered 429. Each holds a database connection
	// and a snapshot's metrics in memory while it runs.
	MaxPreviews = 2
	// PreviewTimeout stops a preview's collection; it is answered 503.
	PreviewTimeout = 30 * time.Second
)

var (
	errPreviewBusy = errors.New("preview busy")
	previewTimeout = PreviewTimeout // shorter in tests
	// previews holds a token per preview being collected, for the whole
	// server (every API value).
	previews = make(chan struct{}, MaxPreviews)
)

// previewSnapshot collects a definition as typed for its last full period
// from live data, in a read-only repeatable-read transaction: not stored.
// At most MaxPreviews run at once, each for at most PreviewTimeout.
func (a *API) previewSnapshot(ctx context.Context, c *checked) (*Snapshot, error) {
	select {
	case previews <- struct{}{}:
		defer func() { <-previews }()
	default:
		return nil, errPreviewBusy
	}
	ctx, cancel := context.WithTimeout(ctx, previewTimeout)
	defer cancel()
	now := a.now()
	def := &Definition{Name: c.Name, Type: c.Type, ScopeSelector: c.ScopeSelector, Schedule: c.schedule, Thresholds: c.thresholds,
		ProcessOwner: c.ProcessOwner, Enabled: true}
	p := c.schedule.LastFull(now)
	snap, err := func() (*Snapshot, error) {
		tx, err := a.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return nil, err
		}
		defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // read-only
		return Collect(ctx, tx, def, Run{Period: p, SendAt: c.schedule.SendAt(p)}, now)
	}()
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, context.DeadlineExceeded
	}
	return snap, err
}

// previewFailed answers a preview (or test send) that was not collected.
func (a *API) previewFailed(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errPreviewBusy):
		w.Header().Set("Retry-After", "10")
		httpx.Error(w, http.StatusTooManyRequests, "other previews are being made: try again in a few seconds")
	case errors.Is(err, context.DeadlineExceeded):
		httpx.Error(w, http.StatusServiceUnavailable, "the preview took longer than "+PreviewTimeout.String()+" and was stopped: try again later")
	default:
		httpx.Internal(w, r, a.Log, err)
	}
}

// preview renders a definition from live data for its last full period,
// unsaved, unsigned and not archived: ?definition=<the editor's JSON>. It
// needs the scope like a save; the archive destination may still be empty.
func (a *API) preview(w http.ResponseWriter, r *http.Request) {
	var in DefinitionInput
	dec := json.NewDecoder(strings.NewReader(r.URL.Query().Get("definition")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		httpx.Error(w, http.StatusBadRequest, "definition: the editor's definition as JSON")
		return
	}
	c, errs := in.check(false)
	if len(errs) > 0 {
		httpx.FieldErrors(w, "invalid report definition", errs)
		return
	}
	if msg := ScopeRefusal(httpx.Subject(r), c.ScopeSelector); msg != "" {
		httpx.Forbidden(w, msg)
		return
	}
	snap, err := a.previewSnapshot(r.Context(), c)
	if err != nil {
		a.previewFailed(w, r, err)
		return
	}
	html, err := RenderHTML(snap)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", viewCSP)
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Olympos-Report-Preview", "live data, not signed or archived")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(html)
}
