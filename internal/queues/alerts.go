package queues

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Alerts runs the diagnoses after each collection, stores what they found
// (queue_findings) and opens and resolves the alerts (queue_alerts), on the
// model of synthetic monitoring's alerts (SPEC §21.5, §14):
//   - an active finding whose alert is on opens one firing row per
//     cluster, alert and key; the row resolves when the finding goes, the
//     alert is turned off, or the workload is no longer monitored;
//   - the messages are written to the outbox in the transaction that opens
//     or resolves the rows, one per alert and evaluation (the rows of one
//     alert that open together share a message), with an idempotency key
//     of the first row's id; a resolution is sent only for a row whose
//     opening was;
//   - a cluster's override channel replaces the event's routes; otherwise
//     the routes of the event decide (Settings › Queues writes them for the
//     alert and its resolved event both).
//
// It runs in the collector, which collects one cluster at a time on the
// leader, so one cluster is never evaluated twice at once.
type Alerts struct {
	DB  *store.DB
	Log *slog.Logger
}

// Evaluation is one collection to evaluate.
type Evaluation struct {
	Target  Target
	Outcome Outcome
	// Unanswered is the run of collections that reached the agent and in
	// which no server answered (Streak.Unanswered).
	Unanswered int
	Interval   time.Duration
}

// Resolutions of an alert (queue_alerts.resolution).
const (
	ResolvedCleared      = "cleared"
	ResolvedTurnedOff    = "turned_off"
	ResolvedNotMonitored = "not_monitored"
)

// sampleMargin is read before the longest window, so that a window's
// first interval has a sample before it.
const sampleMargin = 2 * time.Minute

// Evaluate diagnoses one collection and moves the alerts.
func (a *Alerts) Evaluate(ctx context.Context, e Evaluation) error {
	o := e.Outcome
	qc := e.Target.QueueClusterID
	now := o.At.UTC()
	rules, chans, err := LoadRules(ctx, a.DB, qc)
	if err != nil {
		return err
	}
	in := DiagnoseInput{Now: now, Interval: e.Interval, Snapshot: o.Snapshot, Expected: e.Target.Expected, Failures: e.Unanswered,
		FailKind: o.FailKind, LastError: o.Err, Rules: rules}
	if in.Interval <= 0 {
		in.Interval = DefaultInterval
	}
	if s := o.Snapshot; s != nil {
		srvWin := max(time.Duration(get(rules, AlertSlowConsumer, ParamMinutes)), time.Duration(get(rules, AlertServerDown, ParamMinutes))) * time.Minute
		if in.Servers, err = serverSamples(ctx, a.DB, qc, now.Add(-srvWin-sampleMargin), now); err != nil {
			return err
		}
		if s.Health != HealthDown {
			conWin := max(get(rules, AlertConsumerLag, ParamMinutes), get(rules, AlertConsumerStuck, ParamMinutes), redeliveryWindow.Minutes())
			if in.Consumers, err = consumerSamples(ctx, a.DB, qc, now.Add(-time.Duration(conWin*float64(time.Minute))-sampleMargin), now); err != nil {
				return err
			}
			if in.KnownSince, err = knownSince(ctx, a.DB, qc, s, now); err != nil {
				return err
			}
			if in.Dropped1h, err = droppedIfNeeded(ctx, a.DB, qc, s, rules, now); err != nil {
				return err
			}
			if in.Pods, err = podIndex(ctx, a.DB, e.Target.ClusterID); err != nil {
				return err
			}
		}
	}
	return store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		c, err := lockCluster(ctx, tx, qc)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // gone meanwhile
		}
		if err != nil {
			return err
		}
		if in.Prev, err = loadFindings(ctx, tx, qc); err != nil {
			return err
		}
		fs := Diagnose(in)
		if err := writeFindings(ctx, tx, qc, fs, now); err != nil {
			return err
		}
		return moveAlerts(ctx, tx, c, fs, rules, chans, now)
	})
}

// LoadRules returns the effective alert settings of a cluster (the
// defaults, then its overrides) and its override channels.
func LoadRules(ctx context.Context, q store.Querier, qc uuid.UUID) (map[string]Rule, map[string]*uuid.UUID, error) {
	rules := DefaultRules()
	chans := map[string]*uuid.UUID{}
	rows, err := q.Query(ctx, `SELECT queue_cluster_id IS NOT NULL, alert, enabled, params, channel_id FROM queue_alert_rules
		WHERE queue_cluster_id IS NULL OR queue_cluster_id = $1
		ORDER BY queue_cluster_id NULLS FIRST`, qc)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var override, enabled bool
		var alert string
		var raw []byte
		var ch *uuid.UUID
		if err := rows.Scan(&override, &alert, &enabled, &raw, &ch); err != nil {
			return nil, nil, err
		}
		r, ok := rules[alert]
		if !ok {
			continue
		}
		var p Params
		_ = json.Unmarshal(raw, &p)
		np := Params{}
		for k, v := range r.Params {
			np[k] = v
		}
		for k, v := range p {
			if _, known := np[k]; known {
				np[k] = v
			}
		}
		rules[alert] = Rule{Enabled: enabled, Params: np}
		if override && ch != nil {
			chans[alert] = ch
		}
	}
	return rules, chans, rows.Err()
}

func serverSamples(ctx context.Context, q store.Querier, qc uuid.UUID, from, to time.Time) (map[string][]ServerSample, error) {
	rows, err := q.Query(ctx, `SELECT server, ts, up, slow_consumers FROM queue_server_samples
		WHERE queue_cluster_id = $1 AND ts > $2 AND ts <= $3 ORDER BY server, ts`, qc, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]ServerSample{}
	for rows.Next() {
		var pod string
		var s ServerSample
		if err := rows.Scan(&pod, &s.TS, &s.Up, &s.SlowConsumers); err != nil {
			return nil, err
		}
		out[pod] = append(out[pod], s)
	}
	return out, rows.Err()
}

func consumerSamples(ctx context.Context, q store.Querier, qc uuid.UUID, from, to time.Time) (map[ReaderID][]ConsumerSample, error) {
	rows, err := q.Query(ctx, `SELECT d.account, d.name, r.name, s.ts, s.pending, s.redelivered, s.delivered, s.ack_pending, s.waiting,
			s.last_delivery, s.last_ack
		FROM queue_destinations d JOIN queue_readers r ON r.destination_id = d.id
		JOIN queue_consumer_samples s ON s.reader_id = r.id
		WHERE d.queue_cluster_id = $1 AND s.ts > $2 AND s.ts <= $3
		ORDER BY d.account, d.name, r.name, s.ts`, qc, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[ReaderID][]ConsumerSample{}
	for rows.Next() {
		var id ReaderID
		var s ConsumerSample
		var ack, waiting int32
		if err := rows.Scan(&id.Account, &id.Stream, &id.Name, &s.TS, &s.Pending, &s.Redelivered, &s.Delivered, &ack, &waiting,
			&s.LastDelivery, &s.LastAck); err != nil {
			return nil, err
		}
		s.AckPending, s.Waiting = int64(ack), int64(waiting)
		out[id] = append(out[id], s)
	}
	return out, rows.Err()
}

// knownSince is each pod's oldest sample of the last day and a bit, read
// only when a server started within the day (the restart rule).
func knownSince(ctx context.Context, q store.Querier, qc uuid.UUID, s *Snapshot, now time.Time) (map[string]time.Time, error) {
	recent := false
	for _, n := range s.Nodes {
		if n.Up && n.StartedAt != nil && now.Sub(*n.StartedAt) <= restartWindow {
			recent = true
		}
	}
	out := map[string]time.Time{}
	if !recent {
		return out, nil
	}
	rows, err := q.Query(ctx, `SELECT server, min(ts) FROM queue_server_samples
		WHERE queue_cluster_id = $1 AND ts > $2 AND ts <= $3 GROUP BY server`, qc, now.Add(-restartWindow-time.Hour), now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pod string
		var ts time.Time
		if err := rows.Scan(&pod, &ts); err != nil {
			return nil, err
		}
		out[pod] = ts
	}
	return out, rows.Err()
}

// droppedIfNeeded reads how far the first sequence of the streams moved in
// the hour, when a stream that discards old messages is near its limit.
func droppedIfNeeded(ctx context.Context, q store.Querier, qc uuid.UUID, s *Snapshot, rules map[string]Rule, now time.Time) (map[DestID]int64, error) {
	at := get(rules, AlertStreamLimit, ParamPercent)
	need := false
	for _, d := range s.Destinations {
		sd := decode[natsStream](d.Details)
		if p, _ := limitPct(d, sd.FirstTS, now); sd.Discard == "old" && p != nil && *p >= at {
			need = true
		}
	}
	if !need {
		return nil, nil
	}
	m, err := dropped1h(ctx, q, qc, now)
	if err != nil {
		return nil, err
	}
	out := map[DestID]int64{}
	for k, v := range m {
		out[DestID{k.account, k.name}] = v
	}
	return out, nil
}

// clusterInfo names a NATS cluster in messages.
type clusterInfo struct {
	id                                 uuid.UUID
	name, cluster, namespace, workload string
}

func lockCluster(ctx context.Context, tx pgx.Tx, qc uuid.UUID) (clusterInfo, error) {
	c := clusterInfo{id: qc}
	err := tx.QueryRow(ctx, `SELECT q.display_name, c.name, q.namespace, q.name FROM queue_clusters q JOIN clusters c ON c.id = q.cluster_id
		WHERE q.id = $1 FOR NO KEY UPDATE OF q`, qc).Scan(&c.name, &c.cluster, &c.namespace, &c.workload)
	return c, err
}

const findingCols = `rule, key, severity, active, title, detail, slack, object, account, stream, consumer, server, first_seen_at`

func scanFinding(r pgx.CollectableRow) (Finding, error) {
	var f Finding
	err := r.Scan(&f.Rule, &f.Key, &f.Severity, &f.Active, &f.Title, &f.Detail, &f.Slack, &f.Object, &f.Account, &f.Stream, &f.Consumer,
		&f.Server, &f.FirstSeen)
	return f, err
}

func loadFindings(ctx context.Context, q store.Querier, qc uuid.UUID) ([]Finding, error) {
	rows, err := q.Query(ctx, `SELECT `+findingCols+` FROM queue_findings WHERE queue_cluster_id = $1`, qc)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanFinding)
}

// writeFindings replaces the cluster's findings.
func writeFindings(ctx context.Context, tx pgx.Tx, qc uuid.UUID, fs []Finding, now time.Time) error {
	if _, err := tx.Exec(ctx, `DELETE FROM queue_findings WHERE queue_cluster_id = $1`, qc); err != nil {
		return err
	}
	if len(fs) == 0 {
		return nil
	}
	rows := make([][]any, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, []any{qc, f.Rule, f.Key, f.Severity, f.Active, clip(f.Title, 500), clip(f.Detail, 2000), clip(f.Slack, 500),
			clip(f.Object, 500), f.Account, f.Stream, f.Consumer, f.Server, f.FirstSeen.UTC(), now})
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"queue_findings"},
		[]string{"queue_cluster_id", "rule", "key", "severity", "active", "title", "detail", "slack", "object", "account", "stream",
			"consumer", "server", "first_seen_at", "evaluated_at"}, pgx.CopyFromRows(rows))
	return err
}

// firingAlert is an open queue_alerts row.
type firingAlert struct {
	id       uuid.UUID
	alert    string
	key      string
	object   string
	title    string
	openedAt time.Time
}

func loadFiring(ctx context.Context, tx pgx.Tx, qc uuid.UUID) ([]firingAlert, error) {
	rows, err := tx.Query(ctx, `SELECT id, alert, key, object, title, opened_at FROM queue_alerts
		WHERE queue_cluster_id = $1 AND state = 'firing' ORDER BY opened_at, id FOR UPDATE`, qc)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (firingAlert, error) {
		var x firingAlert
		return x, r.Scan(&x.id, &x.alert, &x.key, &x.object, &x.title, &x.openedAt)
	})
}

// alertItem is one row in a message.
type alertItem struct {
	id       uuid.UUID
	f        Finding
	openedAt time.Time
}

// moveAlerts opens, updates and resolves the cluster's alerts by the
// findings, and writes their messages.
func moveAlerts(ctx context.Context, tx pgx.Tx, c clusterInfo, fs []Finding, rules map[string]Rule, chans map[string]*uuid.UUID, now time.Time) error {
	firing, err := loadFiring(ctx, tx, c.id)
	if err != nil {
		return err
	}
	type akey struct{ alert, key string }
	want := map[akey]Finding{}
	off := map[akey]bool{}
	for _, f := range fs {
		alert := AlertOfRule(f.Rule)
		if alert == "" || !f.Active {
			continue
		}
		if !rules[alert].Enabled {
			off[akey{alert, f.Key}] = true
			continue
		}
		want[akey{alert, f.Key}] = f
	}
	opens := map[string][]alertItem{}
	resolves := map[string][]alertItem{}
	why := map[string]string{}
	have := map[akey]bool{}
	for _, x := range firing {
		k := akey{x.alert, x.key}
		have[k] = true
		if f, ok := want[k]; ok {
			if _, err := tx.Exec(ctx, `UPDATE queue_alerts SET severity = $2, title = $3, detail = $4, object = $5 WHERE id = $1`,
				x.id, f.Severity, clip(f.Title, 500), clip(f.Detail, 2000), clip(f.Object, 500)); err != nil {
				return err
			}
			continue
		}
		res := ResolvedCleared
		if off[k] {
			res = ResolvedTurnedOff
		}
		if _, err := tx.Exec(ctx, `UPDATE queue_alerts SET state = 'resolved', resolved_at = $2::timestamptz, resolution = $3,
			resolved_notified_at = CASE WHEN notified_at IS NOT NULL THEN $2::timestamptz END WHERE id = $1`, x.id, now, res); err != nil {
			return err
		}
		resolves[x.alert] = append(resolves[x.alert], alertItem{id: x.id, f: Finding{Title: x.title, Object: x.object, Key: x.key}, openedAt: x.openedAt})
		if why[x.alert] == "" || res == ResolvedCleared {
			why[x.alert] = res
		}
	}
	keys := make([]akey, 0, len(want))
	for k := range want {
		if !have[k] {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].alert != keys[j].alert {
			return keys[i].alert < keys[j].alert
		}
		return keys[i].key < keys[j].key
	})
	for _, k := range keys {
		f := want[k]
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `INSERT INTO queue_alerts (queue_cluster_id, alert, key, state, severity, title, detail, object, account,
				stream, consumer, server, opened_at, notified_at)
			VALUES ($1, $2, $3, 'firing', $4, $5, $6, $7, $8, $9, $10, $11, $12, $12) RETURNING id`,
			c.id, k.alert, k.key, f.Severity, clip(f.Title, 500), clip(f.Detail, 2000), clip(f.Object, 500), f.Account, f.Stream,
			f.Consumer, f.Server, now).Scan(&id); err != nil {
			return err
		}
		opens[k.alert] = append(opens[k.alert], alertItem{id: id, f: f, openedAt: now})
	}
	return emitAlerts(ctx, tx, c, opens, resolves, why, chans, now)
}

// emitAlerts writes one message per alert that opened and one per alert
// that resolved: resolutions first, in AlertDefs order.
func emitAlerts(ctx context.Context, tx pgx.Tx, c clusterInfo, opens, resolves map[string][]alertItem, why map[string]string,
	chans map[string]*uuid.UUID, now time.Time) error {
	seq := 0
	emit := func(e notify.Event) error {
		e.Seq = seq
		seq++
		return notify.Emit(ctx, tx, e)
	}
	for _, d := range AlertDefs {
		if items := resolves[d.Name]; len(items) > 0 {
			if err := emit(resolvedEvent(d, c, items, why[d.Name], chans[d.Name], now)); err != nil {
				return err
			}
		}
	}
	for _, d := range AlertDefs {
		if items := opens[d.Name]; len(items) > 0 {
			if err := emit(openEvent(d, c, items, chans[d.Name])); err != nil {
				return err
			}
		}
	}
	return nil
}

// maxMessageItems is the most objects a message lists.
const maxMessageItems = 10

// objectsWord names what an alert's keys are, for a message that groups
// several.
func objectsWord(alert string, n int) string {
	switch alert {
	case AlertConsumerLag, AlertConsumerStuck:
		return plural(n, "consumer", "consumers")
	case AlertStreamLimit, AlertReplicaBehind:
		return plural(n, "stream", "streams")
	case AlertSlowConsumer, AlertStorageHigh:
		return plural(n, "server", "servers")
	}
	return plural(n, "finding", "findings")
}

func (c clusterInfo) where() string { return "NATS " + c.name + " on " + c.cluster }

func (c clusterInfo) fields() map[string]string {
	return map[string]string{"cluster": c.cluster, "NATS cluster": c.name, "namespace": c.namespace}
}

func openEvent(d AlertDef, c clusterInfo, items []alertItem, ch *uuid.UUID) notify.Event {
	fields := c.fields()
	lines := make([]string, 0, min(len(items), maxMessageItems))
	for i, it := range items {
		if i == maxMessageItems {
			lines = append(lines, fmt.Sprintf("and %d more", len(items)-maxMessageItems))
			break
		}
		lines = append(lines, it.f.Slack)
	}
	fields["found"] = strings.Join(lines, "\n")
	title := items[0].f.Title + " · " + c.where()
	link := alertLink(c.id, items[0].f)
	if len(items) > 1 {
		title = fmt.Sprintf("%s: %s · %s", d.Label, objectsWord(d.Name, len(items)), c.where())
		link = "/queues/" + c.id.String() + "?tab=alerts"
	}
	return notify.Event{Type: d.Event(), Key: d.Event() + ":" + items[0].id.String(), ChannelID: ch, Title: title, Link: link,
		Fields: fields, Payload: map[string]any{"queue_cluster_id": c.id.String(), "alert": d.Name, "count": len(items)}}
}

var resolutionText = map[string]string{
	ResolvedCleared:      "the condition cleared",
	ResolvedTurnedOff:    "the alert was turned off",
	ResolvedNotMonitored: "the workload is no longer monitored",
}

func resolvedEvent(d AlertDef, c clusterInfo, items []alertItem, why string, ch *uuid.UUID, now time.Time) notify.Event {
	fields := c.fields()
	lines := make([]string, 0, min(len(items), maxMessageItems))
	for i, it := range items {
		if i == maxMessageItems {
			lines = append(lines, fmt.Sprintf("and %d more", len(items)-maxMessageItems))
			break
		}
		what := it.f.Object
		if what == "" {
			what = d.Label
		}
		lines = append(lines, fmt.Sprintf("%s (open for %s)", what, span(now.Sub(it.openedAt))))
	}
	fields["resolved"] = strings.Join(lines, "\n")
	fields["resolution"] = resolutionText[why]
	title := "Resolved · " + d.Label + " · " + c.where()
	if o := items[0].f.Object; len(items) == 1 && o != "" {
		title = "Resolved · " + d.Label + ": " + o + " · " + c.where()
	} else if len(items) > 1 {
		title = fmt.Sprintf("Resolved · %s: %s · %s", d.Label, objectsWord(d.Name, len(items)), c.where())
	}
	return notify.Event{Type: d.ResolvedEvent(), Key: d.ResolvedEvent() + ":" + items[0].id.String(), ChannelID: ch, Title: title,
		Link: "/queues/" + c.id.String() + "?tab=alerts", Fields: fields,
		Payload: map[string]any{"queue_cluster_id": c.id.String(), "alert": d.Name, "count": len(items), "resolution": why}}
}

// alertLink is the page of what a finding is about.
func alertLink(qc uuid.UUID, f Finding) string {
	base := "/queues/" + qc.String()
	switch {
	case f.Consumer != "":
		return base + "?" + url.Values{"tab": {"streams"}, "stream": {f.Stream}, "account": {f.Account}, "consumer": {f.Consumer}}.Encode()
	case f.Stream != "":
		return base + "?" + url.Values{"tab": {"streams"}, "stream": {f.Stream}, "account": {f.Account}}.Encode()
	case f.Rule == RuleSlowConsumer:
		return base + "?tab=connections&state=slow"
	}
	return base
}

// ResolveUnmonitored resolves the firing alerts of workloads that are no
// longer monitored (the annotation or the workload went, or the cluster
// was revoked), with a message, and drops their findings.
func (a *Alerts) ResolveUnmonitored(ctx context.Context) error {
	rows, err := a.DB.Query(ctx, `SELECT DISTINCT a.queue_cluster_id FROM queue_alerts a
		JOIN queue_clusters q ON q.id = a.queue_cluster_id JOIN clusters c ON c.id = q.cluster_id
		WHERE a.state = 'firing' AND (q.status <> 'present' OR c.status = 'revoked')`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	var errs []error
	for _, qc := range ids {
		err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
			c, err := lockCluster(ctx, tx, qc)
			if err != nil {
				return err
			}
			var monitored bool
			if err := tx.QueryRow(ctx, `SELECT q.status = 'present' AND c.status <> 'revoked' FROM queue_clusters q
				JOIN clusters c ON c.id = q.cluster_id WHERE q.id = $1`, qc).Scan(&monitored); err != nil || monitored {
				return err
			}
			_, chans, err := LoadRules(ctx, tx, qc)
			if err != nil {
				return err
			}
			firing, err := loadFiring(ctx, tx, qc)
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			resolves := map[string][]alertItem{}
			why := map[string]string{}
			for _, x := range firing {
				if _, err := tx.Exec(ctx, `UPDATE queue_alerts SET state = 'resolved', resolved_at = $2::timestamptz, resolution = $3,
					resolved_notified_at = CASE WHEN notified_at IS NOT NULL THEN $2::timestamptz END WHERE id = $1`, x.id, now, ResolvedNotMonitored); err != nil {
					return err
				}
				resolves[x.alert] = append(resolves[x.alert], alertItem{id: x.id, f: Finding{Title: x.title, Object: x.object}, openedAt: x.openedAt})
				why[x.alert] = ResolvedNotMonitored
			}
			if _, err := tx.Exec(ctx, `DELETE FROM queue_findings WHERE queue_cluster_id = $1`, qc); err != nil {
				return err
			}
			return emitAlerts(ctx, tx, c, nil, resolves, why, chans, now)
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("cluster %s: %w", qc, err))
		}
	}
	return errors.Join(errs...)
}
