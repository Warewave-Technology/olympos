package queues

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The settings API of Queues (SPEC §21.5, §21.7):
//   - the default alerts (GET /queues/alert-settings, PUT …/{alert}):
//     read by every role; changed by operator with scope all, because the
//     channels are notification routes, which are global;
//   - a cluster's alerts and overrides (GET /queues/clusters/{id}/alerts,
//     PUT and DELETE …/{alert}): read by viewer and up, changed by
//     operator, scoped by the cluster's labels;
//   - the collection settings (GET and PUT /queues/collection): read by
//     every role, changed by admin with scope all.

// AlertSetting is one default alert in Settings › Queues.
type AlertSetting struct {
	AlertDef
	Event         string   `json:"event"`
	ResolvedEvent string   `json:"resolved_event"`
	Enabled       bool     `json:"enabled"`
	Values        Params   `json:"values"`
	Defaults      Params   `json:"defaults"`
	WhenText      string   `json:"when_text"`
	ChannelIDs    []string `json:"channel_ids"`
	// ResolvedChannelIDs are the routes of the resolved event; they differ
	// from ChannelIDs only when someone changed one of them in Settings ›
	// Notifications.
	ResolvedChannelIDs []string `json:"resolved_channel_ids"`
}

func defaultParams(d AlertDef) Params {
	p := Params{}
	for _, s := range d.Params {
		p[s.Key] = s.Default
	}
	return p
}

// defaultRows reads the default rows of the alerts.
func defaultRows(ctx context.Context, q store.Querier) (map[string]Rule, error) {
	rows, err := q.Query(ctx, `SELECT alert, enabled, params FROM queue_alert_rules WHERE queue_cluster_id IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Rule{}
	for rows.Next() {
		var alert string
		var r Rule
		var raw []byte
		if err := rows.Scan(&alert, &r.Enabled, &raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &r.Params)
		out[alert] = r
	}
	return out, rows.Err()
}

func merged(d AlertDef, p Params) Params {
	out := defaultParams(d)
	for k, v := range p {
		if _, ok := out[k]; ok {
			out[k] = v
		}
	}
	return out
}

func routesOf(ctx context.Context, q store.Querier, events []string) (map[string][]string, error) {
	rows, err := q.Query(ctx, `SELECT event_type, channel_id::text FROM notification_routes WHERE event_type = ANY($1) ORDER BY channel_id`, events)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var e, id string
		if err := rows.Scan(&e, &id); err != nil {
			return nil, err
		}
		out[e] = append(out[e], id)
	}
	return out, rows.Err()
}

func (a *API) alertSettings(ctx context.Context, q store.Querier) ([]AlertSetting, error) {
	rows, err := defaultRows(ctx, q)
	if err != nil {
		return nil, err
	}
	var events []string
	for _, d := range AlertDefs {
		events = append(events, d.Event(), d.ResolvedEvent())
	}
	routes, err := routesOf(ctx, q, events)
	if err != nil {
		return nil, err
	}
	out := make([]AlertSetting, 0, len(AlertDefs))
	for _, d := range AlertDefs {
		s := AlertSetting{AlertDef: d, Event: d.Event(), ResolvedEvent: d.ResolvedEvent(), Enabled: true, Defaults: defaultParams(d),
			ChannelIDs: nonNil(routes[d.Event()]), ResolvedChannelIDs: nonNil(routes[d.ResolvedEvent()])}
		s.Values = s.Defaults
		if r, ok := rows[d.Name]; ok {
			s.Enabled, s.Values = r.Enabled, merged(d, r.Params)
		}
		s.WhenText = WhenText(d, s.Values)
		out = append(out, s)
	}
	return out, nil
}

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func (a *API) getAlertSettings(w http.ResponseWriter, r *http.Request) {
	out, err := a.alertSettings(r.Context(), a.DB)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"alerts": out, "can_edit": httpx.Subject(r).CanGlobal(authz.PermOperate)})
}

// AlertInput changes an alert: on or off, thresholds, and the channels
// (default) or channel (override).
type AlertInput struct {
	Enabled    *bool    `json:"enabled"`
	Params     Params   `json:"params"`
	ChannelIDs []string `json:"channel_ids"`
	// ChannelID: an override's channel; null for the event's routes.
	ChannelID *string `json:"channel_id"`
}

func actor(r *http.Request) string {
	if s := httpx.Subject(r); s != nil {
		if s.Principal.UPN != "" {
			return s.Principal.UPN
		}
		return s.Principal.DisplayName
	}
	return ""
}

func (a *API) putAlertSetting(w http.ResponseWriter, r *http.Request) {
	if !httpx.Subject(r).CanGlobal(authz.PermOperate) {
		httpx.Forbidden(w, "default alerts and their channels need operator with scope all (channels are notification routes, which are global)")
		return
	}
	d, ok := alertDef(chi.URLParam(r, "alert"))
	if !ok {
		httpx.NotFound(w)
		return
	}
	var in AlertInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	params, fields := CheckParams(d.Name, in.Params)
	if in.Enabled == nil {
		fields["enabled"] = "Required."
	}
	if in.ChannelID != nil {
		fields["channel_id"] = "Only an override has a channel of its own; the defaults use channel_ids."
	}
	chans := map[uuid.UUID]bool{}
	for _, s := range in.ChannelIDs {
		id, err := uuid.Parse(s)
		if err != nil {
			fields["channel_ids"] = "Not a channel id: " + clip(s, 40)
			continue
		}
		chans[id] = true
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "Invalid alert setting.", fields)
		return
	}
	var out []AlertSetting
	err := store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		for id := range chans {
			var n int
			if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM notification_channels WHERE id = $1`, id).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				fields["channel_ids"] = "Unknown channel " + id.String()
				return errInvalid
			}
		}
		before, err := a.alertSettings(r.Context(), tx)
		if err != nil {
			return err
		}
		pj, _ := json.Marshal(params)
		if _, err := tx.Exec(r.Context(), `INSERT INTO queue_alert_rules (queue_cluster_id, alert, enabled, params, updated_by)
			VALUES (NULL, $1, $2, $3, $4)
			ON CONFLICT ((COALESCE(queue_cluster_id, '00000000-0000-0000-0000-000000000000'::uuid)), alert)
			DO UPDATE SET enabled = EXCLUDED.enabled, params = EXCLUDED.params, updated_by = EXCLUDED.updated_by`,
			d.Name, *in.Enabled, pj, actor(r)); err != nil {
			return err
		}
		// The alert and its resolution go to the same channels.
		events := []string{d.Event(), d.ResolvedEvent()}
		if _, err := tx.Exec(r.Context(), `DELETE FROM notification_routes WHERE event_type = ANY($1)`, events); err != nil {
			return err
		}
		for id := range chans {
			for _, e := range events {
				if _, err := tx.Exec(r.Context(), `INSERT INTO notification_routes (event_type, channel_id) VALUES ($1, $2)`, e, id); err != nil {
					return err
				}
			}
		}
		if out, err = a.alertSettings(r.Context(), tx); err != nil {
			return err
		}
		var b, n AlertSetting
		for i := range out {
			if out[i].Name == d.Name {
				b, n = before[i], out[i]
			}
		}
		return httpx.Record(r, tx, "queue.alert_default.updated", "queue_alert", d.Name, nil, map[string]any{
			"before": settingAudit(b), "after": settingAudit(n)})
	})
	switch {
	case errors.Is(err, errInvalid):
		httpx.FieldErrors(w, "Invalid alert setting.", fields)
		return
	case err != nil:
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"alerts": out, "can_edit": true})
}

func settingAudit(s AlertSetting) map[string]any {
	return map[string]any{"enabled": s.Enabled, "params": s.Values, "channel_ids": s.ChannelIDs}
}

var errInvalid = errors.New("invalid")

// ClusterAlert is an alert of a cluster: firing or resolved.
type ClusterAlert struct {
	ID         uuid.UUID  `json:"id"`
	Alert      string     `json:"alert"`
	Label      string     `json:"label"`
	Key        string     `json:"key"`
	State      string     `json:"state"`
	Severity   string     `json:"severity"`
	Title      string     `json:"title"`
	Detail     string     `json:"detail"`
	Object     string     `json:"object"`
	Account    string     `json:"account"`
	Stream     string     `json:"stream"`
	Consumer   string     `json:"consumer"`
	Server     string     `json:"server"`
	Resolution string     `json:"resolution"`
	OpenedAt   time.Time  `json:"opened_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
}

// ClusterRule is an alert's effective setting on a cluster.
type ClusterRule struct {
	AlertDef
	Event      string `json:"event"`
	Enabled    bool   `json:"enabled"`
	Values     Params `json:"values"`
	WhenText   string `json:"when_text"`
	Overridden bool   `json:"overridden"`
	// ChannelID: the override's channel (null: the event's routes).
	ChannelID *uuid.UUID `json:"channel_id"`
	// Default is the default setting the override replaces.
	Default struct {
		Enabled  bool   `json:"enabled"`
		Values   Params `json:"values"`
		WhenText string `json:"when_text"`
	} `json:"default"`
}

// maxRecentAlerts is how many resolved alerts the Alerts tab lists.
const maxRecentAlerts = 50

func (a *API) clusterRules(ctx context.Context, q store.Querier, qc uuid.UUID) ([]ClusterRule, error) {
	defs, err := defaultRows(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `SELECT alert, enabled, params, channel_id FROM queue_alert_rules WHERE queue_cluster_id = $1`, qc)
	if err != nil {
		return nil, err
	}
	type ov struct {
		r  Rule
		ch *uuid.UUID
	}
	ovs := map[string]ov{}
	for rows.Next() {
		var alert string
		var o ov
		var raw []byte
		if err := rows.Scan(&alert, &o.r.Enabled, &raw, &o.ch); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal(raw, &o.r.Params)
		ovs[alert] = o
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]ClusterRule, 0, len(AlertDefs))
	for _, d := range AlertDefs {
		cr := ClusterRule{AlertDef: d, Event: d.Event()}
		cr.Default.Enabled, cr.Default.Values = true, defaultParams(d)
		if r, ok := defs[d.Name]; ok {
			cr.Default.Enabled, cr.Default.Values = r.Enabled, merged(d, r.Params)
		}
		cr.Default.WhenText = WhenText(d, cr.Default.Values)
		cr.Enabled, cr.Values = cr.Default.Enabled, cr.Default.Values
		if o, ok := ovs[d.Name]; ok {
			cr.Overridden, cr.Enabled, cr.Values, cr.ChannelID = true, o.r.Enabled, merged(d, o.r.Params), o.ch
		}
		cr.WhenText = WhenText(d, cr.Values)
		out = append(out, cr)
	}
	return out, nil
}

func (a *API) clusterAlerts(ctx context.Context, qc uuid.UUID) (open, recent []ClusterAlert, err error) {
	rows, err := a.DB.Query(ctx, `(SELECT id, alert, key, state, severity, title, detail, object, account, stream, consumer, server,
			resolution, opened_at, resolved_at
		FROM queue_alerts WHERE queue_cluster_id = $1 AND state = 'firing' ORDER BY opened_at DESC, id)
		UNION ALL
		(SELECT id, alert, key, state, severity, title, detail, object, account, stream, consumer, server, resolution, opened_at, resolved_at
		FROM queue_alerts WHERE queue_cluster_id = $1 AND state = 'resolved' ORDER BY resolved_at DESC, id LIMIT $2)`, qc, maxRecentAlerts)
	if err != nil {
		return nil, nil, err
	}
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ClusterAlert, error) {
		var x ClusterAlert
		err := r.Scan(&x.ID, &x.Alert, &x.Key, &x.State, &x.Severity, &x.Title, &x.Detail, &x.Object, &x.Account, &x.Stream, &x.Consumer,
			&x.Server, &x.Resolution, &x.OpenedAt, &x.ResolvedAt)
		if d, ok := alertDef(x.Alert); ok {
			x.Label = d.Label
		}
		return x, err
	})
	if err != nil {
		return nil, nil, err
	}
	open, recent = []ClusterAlert{}, []ClusterAlert{}
	for _, x := range all {
		if x.State == "firing" {
			open = append(open, x)
		} else {
			recent = append(recent, x)
		}
	}
	return open, recent, nil
}

func (a *API) getClusterAlerts(w http.ResponseWriter, r *http.Request) {
	l, ok := a.one(w, r, false)
	if !ok {
		return
	}
	open, recent, err := a.clusterAlerts(r.Context(), l.ID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	rules, err := a.clusterRules(r.Context(), a.DB, l.ID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"open": open, "recent": recent, "rules": rules,
		"can_edit": httpx.Subject(r).Can(authz.PermOperate, l.Labels)})
}

// overrideTarget loads the cluster and the alert of an override request,
// answering 404 or 403 itself.
func (a *API) overrideTarget(w http.ResponseWriter, r *http.Request) (*loaded, AlertDef, bool) {
	l, ok := a.one(w, r, false)
	if !ok {
		return nil, AlertDef{}, false
	}
	d, ok := alertDef(chi.URLParam(r, "alert"))
	if !ok {
		httpx.NotFound(w)
		return nil, AlertDef{}, false
	}
	if !httpx.Subject(r).Can(authz.PermOperate, l.Labels) {
		httpx.Forbidden(w, "per-cluster alerts need operator on the cluster")
		return nil, AlertDef{}, false
	}
	return l, d, true
}

func (a *API) putOverride(w http.ResponseWriter, r *http.Request) {
	l, d, ok := a.overrideTarget(w, r)
	if !ok {
		return
	}
	var in AlertInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	params, fields := CheckParams(d.Name, in.Params)
	if in.Enabled == nil {
		fields["enabled"] = "Required."
	}
	if in.ChannelIDs != nil {
		fields["channel_ids"] = "An override has one channel (channel_id) or the event's routes (null)."
	}
	var ch *uuid.UUID
	if in.ChannelID != nil {
		id, err := uuid.Parse(*in.ChannelID)
		if err != nil {
			fields["channel_id"] = "Not a channel id."
		} else {
			ch = &id
		}
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "Invalid alert override.", fields)
		return
	}
	var out []ClusterRule
	err := store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		if ch != nil {
			var n int
			if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM notification_channels WHERE id = $1`, *ch).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				fields["channel_id"] = "Unknown channel."
				return errInvalid
			}
		}
		pj, _ := json.Marshal(params)
		if _, err := tx.Exec(r.Context(), `INSERT INTO queue_alert_rules (queue_cluster_id, alert, enabled, params, channel_id, updated_by)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT ((COALESCE(queue_cluster_id, '00000000-0000-0000-0000-000000000000'::uuid)), alert)
			DO UPDATE SET enabled = EXCLUDED.enabled, params = EXCLUDED.params, channel_id = EXCLUDED.channel_id,
			  updated_by = EXCLUDED.updated_by`, l.ID, d.Name, *in.Enabled, pj, ch, actor(r)); err != nil {
			return err
		}
		var err error
		if out, err = a.clusterRules(r.Context(), tx, l.ID); err != nil {
			return err
		}
		details := map[string]any{"queue_cluster": l.DisplayName, "alert": d.Name, "enabled": *in.Enabled, "params": params}
		if ch != nil {
			details["channel_id"] = ch.String()
		}
		return httpx.Record(r, tx, "queue.alert_override.set", "queue_cluster", l.ID.String(), &l.ClusterID, details)
	})
	switch {
	case errors.Is(err, errInvalid):
		httpx.FieldErrors(w, "Invalid alert override.", fields)
		return
	case err != nil:
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"rules": out})
}

func (a *API) deleteOverride(w http.ResponseWriter, r *http.Request) {
	l, d, ok := a.overrideTarget(w, r)
	if !ok {
		return
	}
	var out []ClusterRule
	err := store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `DELETE FROM queue_alert_rules WHERE queue_cluster_id = $1 AND alert = $2`, l.ID, d.Name)
		if err != nil {
			return err
		}
		if out, err = a.clusterRules(r.Context(), tx, l.ID); err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		return httpx.Record(r, tx, "queue.alert_override.removed", "queue_cluster", l.ID.String(), &l.ClusterID,
			map[string]any{"queue_cluster": l.DisplayName, "alert": d.Name})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"rules": out})
}

// CollectionView is the collection settings in Settings › Queues.
type CollectionView struct {
	IntervalSeconds     int  `json:"interval_seconds"`
	SampleRetentionDays int  `json:"sample_retention_days"`
	HourlyRetentionDays int  `json:"hourly_retention_days"`
	Set                 bool `json:"set"`
	Defaults            struct {
		IntervalSeconds     int `json:"interval_seconds"`
		SampleRetentionDays int `json:"sample_retention_days"`
		HourlyRetentionDays int `json:"hourly_retention_days"`
	} `json:"defaults"`
	CanEdit bool `json:"can_edit"`
}

func days(d time.Duration) int { return int((d + 12*time.Hour) / (24 * time.Hour)) }

func (a *API) collectionView(ctx context.Context, q store.Querier, r *http.Request) (CollectionView, error) {
	def := a.Settings.defaults()
	if a.SampleRetention > 0 && a.Settings == nil {
		def.SampleRetention = a.SampleRetention
	}
	if a.HourlyRetention > 0 && a.Settings == nil {
		def.HourlyRetention = a.HourlyRetention
	}
	c, set, err := ReadCollection(ctx, q, def, a.Log)
	if err != nil {
		return CollectionView{}, err
	}
	v := CollectionView{IntervalSeconds: int(c.Interval / time.Second), SampleRetentionDays: days(c.SampleRetention),
		HourlyRetentionDays: days(c.HourlyRetention), Set: set, CanEdit: httpx.Subject(r).CanGlobal(authz.PermAdmin)}
	v.Defaults.IntervalSeconds = int(def.Interval / time.Second)
	v.Defaults.SampleRetentionDays = days(def.SampleRetention)
	v.Defaults.HourlyRetentionDays = days(def.HourlyRetention)
	return v, nil
}

func (a *API) getCollection(w http.ResponseWriter, r *http.Request) {
	v, err := a.collectionView(r.Context(), a.DB, r)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, v)
}

func (a *API) putCollection(w http.ResponseWriter, r *http.Request) {
	if !httpx.Subject(r).CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "collection settings need admin with scope all")
		return
	}
	var in struct {
		IntervalSeconds     *int `json:"interval_seconds"`
		SampleRetentionDays *int `json:"sample_retention_days"`
		HourlyRetentionDays *int `json:"hourly_retention_days"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	fields := map[string]string{}
	switch {
	case in.IntervalSeconds == nil:
		fields["interval_seconds"] = "Required."
	case *in.IntervalSeconds < int(MinInterval/time.Second) || *in.IntervalSeconds > int(MaxInterval/time.Second):
		fields["interval_seconds"] = "From 15 to 300 seconds."
	}
	switch {
	case in.SampleRetentionDays == nil:
		fields["sample_retention_days"] = "Required."
	case *in.SampleRetentionDays < MinSampleRetentionDays || *in.SampleRetentionDays > MaxSampleRetentionDays:
		fields["sample_retention_days"] = "From 1 to 30 days."
	}
	switch {
	case in.HourlyRetentionDays == nil:
		fields["hourly_retention_days"] = "Required."
	case *in.HourlyRetentionDays > MaxHourlyRetentionDays:
		fields["hourly_retention_days"] = "At most 400 days."
	case in.SampleRetentionDays != nil && *in.HourlyRetentionDays < *in.SampleRetentionDays:
		fields["hourly_retention_days"] = "At least the full-detail retention."
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "Invalid collection settings.", fields)
		return
	}
	var out CollectionView
	err := store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		before, err := a.collectionView(r.Context(), tx, r)
		if err != nil {
			return err
		}
		val, _ := json.Marshal(collectionJSON{IntervalSeconds: in.IntervalSeconds, SampleRetentionDays: in.SampleRetentionDays,
			HourlyRetentionDays: in.HourlyRetentionDays})
		if _, err := tx.Exec(r.Context(), `INSERT INTO settings (key, value) VALUES ($1, $2)
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, CollectionSettingsKey, val); err != nil {
			return err
		}
		if out, err = a.collectionView(r.Context(), tx, r); err != nil {
			return err
		}
		return httpx.Record(r, tx, "queue.collection.updated", "settings", CollectionSettingsKey, nil, map[string]any{
			"before": map[string]int{"interval_seconds": before.IntervalSeconds, "sample_retention_days": before.SampleRetentionDays,
				"hourly_retention_days": before.HourlyRetentionDays},
			"after": map[string]int{"interval_seconds": out.IntervalSeconds, "sample_retention_days": out.SampleRetentionDays,
				"hourly_retention_days": out.HourlyRetentionDays}})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.Settings.Forget()
	httpx.JSON(w, http.StatusOK, out)
}
