// Package runtimesec is the server side of runtime detection
// (docs/design/runtime-security.md › Server): it stores the redacted Falco
// events the agents send, keeps one incident per (cluster, rule, workload),
// mirrors incidents as findings, alerts, and keeps each node's sensor state.
package runtimesec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/findings"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Service ingests and maintains runtime detection data.
type Service struct {
	DB  *store.DB
	Log *slog.Logger
	now func() time.Time

	limits     *limits // per-cluster budgets (limits.go)
	limitsOnce sync.Once
}

func (s *Service) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Hooks installs the gateway hooks.
func (s *Service) Hooks(h *gateway.Hooks) {
	h.RuntimeEvents = s.Events
	h.SensorStatus = s.Sensors
	h.BaselineDelta = s.Baseline
}

// Severities, highest first.
var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

// Severity maps a Falco priority to an Olympos severity (the design's
// table). An unknown priority is medium.
func Severity(priority string) string {
	switch strings.ToLower(priority) {
	case "emergency", "alert", "critical":
		return "critical"
	case "error", "warning":
		return "high"
	case "notice":
		return "medium"
	case "informational", "info", "debug":
		return "low"
	}
	return "medium"
}

// alerting reports whether a severity is alerted on (Critical and High).
func alerting(sev string) bool { return severityRank[sev] >= severityRank["high"] }

// Limits on what an agent can make the server store.
const (
	maxBatchEvents = 1000
	maxText        = 1024
	maxRule        = 200
)

// Events stores one batch: each new event attaches to its incident (opening
// or escalating it); an event the server already has is skipped, and one an
// exception covers only counts on that exception. An event whose names are
// not Kubernetes names is dropped and counted as malformed; one past the
// cluster's events budget is dropped and counted on its rule. The counters
// go to the cluster's hourly row.
func (s *Service) Events(ctx context.Context, clusterID uuid.UUID, b *pb.RuntimeEventBatch) error {
	if len(b.GetEvents()) > maxBatchEvents {
		return fmt.Errorf("runtime batch with %d events (max %d)", len(b.Events), maxBatchEvents)
	}
	lim := s.budgets()
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var cluster string
		if err := tx.QueryRow(ctx, `SELECT name FROM clusters WHERE id = $1`, clusterID).Scan(&cluster); err != nil {
			return err
		}
		xs, err := activeExceptions(ctx, tx, clusterID, s.clock())
		if err != nil {
			return err
		}
		hits := map[uuid.UUID]int64{}
		c := &pb.RuntimeCounters{DroppedByRule: map[string]uint64{}}
		if bc := b.GetCounters(); bc != nil {
			c = &pb.RuntimeCounters{Sent: bc.Sent, Collapsed: bc.Collapsed, Unmatched: bc.Unmatched, Host: bc.Host, Malformed: bc.Malformed,
				BufferDropped: bc.BufferDropped, DroppedByRule: map[string]uint64{}}
			for k, v := range bc.DroppedByRule {
				c.DroppedByRule[k] = v
			}
		}
		var malformed, overBudget, held int
		for i, e := range b.GetEvents() {
			if !kubernetesNames(e.GetNamespace(), e.GetWorkloadName(), e.GetPod(), e.GetNode()) {
				malformed++
				c.Malformed++
				continue
			}
			// An excepted event is counted on its exception, and nothing
			// else: no event row, no incident, no alert.
			if id, ok := excepted(xs, e); ok {
				hits[id] += eventCount(e.GetCount())
				continue
			}
			if !lim.events.take(clusterID, s.clock()) {
				overBudget++
				c.DroppedByRule[clip(e.GetRule(), maxRule)] += uint64(eventCount(e.GetCount()))
				continue
			}
			if err := s.event(ctx, tx, clusterID, cluster, e, i, &held); err != nil {
				return err
			}
		}
		if malformed > 0 {
			s.Log.Warn("runtime events with names that are not Kubernetes names: dropped", "cluster_id", clusterID, "events", malformed)
		}
		s.overBudget(clusterID, "runtime events", overBudget, held)
		if err := recordHits(ctx, tx, hits, s.clock()); err != nil {
			return err
		}
		if b.GetCounters() == nil && malformed+overBudget == 0 {
			return nil
		}
		return s.counters(ctx, tx, clusterID, c)
	})
}

// overBudget logs what a batch dropped past the events budget and the alerts
// it did not send past the alerts budget.
func (s *Service) overBudget(clusterID uuid.UUID, what string, dropped, held int) {
	if dropped > 0 {
		s.Log.Warn(what+" over the cluster's budget: dropped", "cluster_id", clusterID, "dropped", dropped)
	}
	if held > 0 {
		s.Log.Warn("runtime alerts over the cluster's budget: not sent", "cluster_id", clusterID, "alerts", held)
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// workloadRef is the finding's resource: <namespace>/<kind>/<name>, or
// <kind>/<name> without a namespace (a node).
func workloadRef(ns, kind, name string) string {
	if ns == "" {
		return kind + "/" + name
	}
	return ns + "/" + kind + "/" + name
}

// event stores one event. held counts the alerts the alerts budget did not
// send.
func (s *Service) event(ctx context.Context, tx pgx.Tx, clusterID uuid.UUID, cluster string, e *pb.RuntimeEvent, seq int, held *int) error {
	if e.GetEventId() == "" || e.GetRule() == "" || e.GetWorkloadKind() == "" || e.GetWorkloadName() == "" {
		s.Log.Warn("runtime event without id, rule or workload: dropped", "cluster_id", clusterID)
		return nil
	}
	var dup bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM runtime_events WHERE cluster_id = $1 AND event_id = $2)`,
		clusterID, clip(e.EventId, 64)).Scan(&dup); err != nil || dup {
		return err
	}
	rule := clip(e.Rule, maxRule)
	ns, kind, name := clip(e.Namespace, 253), clip(e.WorkloadKind, 63), clip(e.WorkloadName, 253)
	sev := Severity(e.Priority)
	at := time.Unix(0, e.TimeUnixNano).UTC()
	if e.TimeUnixNano <= 0 || at.After(s.clock().Add(time.Hour)) {
		at = s.clock().UTC()
	}
	count := eventCount(e.Count)

	var id uuid.UUID
	var prevSev string
	err := tx.QueryRow(ctx, `SELECT id, severity FROM runtime_incidents
		WHERE cluster_id = $1 AND rule = $2 AND namespace = $3 AND workload_kind = $4 AND workload_name = $5 AND state <> 'resolved'
		FOR UPDATE`, clusterID, rule, ns, kind, name).Scan(&id, &prevSev)
	opened := errors.Is(err, pgx.ErrNoRows)
	switch {
	case opened:
		if err := tx.QueryRow(ctx, `INSERT INTO runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name, severity,
			first_seen_at, last_seen_at, event_count) VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8) RETURNING id`,
			clusterID, rule, ns, kind, name, sev, at, count).Scan(&id); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		newSev := prevSev
		if severityRank[sev] > severityRank[prevSev] {
			newSev = sev
		}
		if _, err := tx.Exec(ctx, `UPDATE runtime_incidents SET severity = $2, event_count = `+addEvents+`,
			first_seen_at = LEAST(first_seen_at, $4), last_seen_at = GREATEST(last_seen_at, $4) WHERE id = $1`,
			id, newSev, count, at); err != nil {
			return err
		}
		sev = newSev
	}

	process, _ := json.Marshal(processJSON(e.GetProcess()))
	ancestors, _ := json.Marshal(ancestorsJSON(e.GetAncestors()))
	fields := map[string]string{}
	for k, v := range e.GetFields() {
		if len(fields) < 16 {
			fields[clip(k, 64)] = clip(v, maxText)
		}
	}
	fj, _ := json.Marshal(fields)
	tags := []string{}
	for _, t := range e.GetTags() {
		if len(tags) < maxTags {
			tags = append(tags, clip(t, maxTag))
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO runtime_events (cluster_id, event_id, incident_id, rule, priority, severity, event_time,
		node, pod, container, image_digest, process, ancestors, fields, tags, count)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) ON CONFLICT DO NOTHING`,
		clusterID, clip(e.EventId, 64), id, rule, clip(e.Priority, 32), Severity(e.Priority), at, clip(e.Node, 253), clip(e.Pod, 253),
		clip(e.Container, 253), clip(e.ImageDigest, 100), process, ancestors, fj, tags, count); err != nil {
		return err
	}

	if _, err := findings.Open(ctx, tx, findings.Finding{
		Source: findings.SourceRuntime, ClusterID: clusterID, ControlID: rule, Severity: sev,
		ResourceRef: workloadRef(ns, kind, name), Title: rule,
		Details: map[string]any{"incident_id": id.String(), "namespace": ns, "workload_kind": kind, "workload_name": name},
	}, nil); err != nil {
		return err
	}

	var events int64
	if err := tx.QueryRow(ctx, `SELECT event_count FROM runtime_incidents WHERE id = $1`, id).Scan(&events); err != nil {
		return err
	}
	ev := notify.Event{Link: "/security/runtime/incidents/" + id.String(), Seq: seq, Fields: map[string]string{
		"Severity": titleCase(sev), "Rule": rule, "Cluster": cluster, "Workload": workloadRef(ns, kind, name),
		"Events": strconv.FormatInt(events, 10),
	}}
	switch {
	case opened && alerting(sev):
		ev.Type, ev.Key = notify.RuntimeIncidentOpened, notify.RuntimeIncidentOpened+":"+id.String()
		ev.Title = fmt.Sprintf("%s runtime incident: %s on %s (%s)", titleCase(sev), rule, workloadRef(ns, kind, name), cluster)
	case !opened && sev != prevSev && alerting(sev):
		ev.Type, ev.Key = notify.RuntimeIncidentEscalated, notify.RuntimeIncidentEscalated+":"+id.String()+":"+sev
		ev.Title = fmt.Sprintf("Runtime incident escalated to %s: %s on %s (%s)", titleCase(sev), rule, workloadRef(ns, kind, name), cluster)
	default:
		return nil
	}
	if !s.budgets().alerts.take(clusterID, s.clock()) {
		*held++
		return nil
	}
	return notify.Emit(ctx, tx, ev)
}

func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func processJSON(p *pb.RuntimeProcess) map[string]any {
	return map[string]any{
		"exe_path": clip(p.GetExePath(), maxText), "name": clip(p.GetName(), 64), "pid": p.GetPid(), "ppid": p.GetPpid(),
		"user": clip(p.GetUser(), 64), "uid": p.GetUid(),
		"redacted_cmdline": clip(p.GetRedactedCmdline(), maxText), "cmdline_truncated": p.GetCmdlineTruncated(),
	}
}

func ancestorsJSON(as []*pb.RuntimeAncestor) []map[string]any {
	out := []map[string]any{}
	for i, a := range as {
		if i == 8 {
			break
		}
		m := map[string]any{"name": clip(a.GetName(), 64)}
		if a.GetRedactedCmdline() != "" {
			m["redacted_cmdline"] = clip(a.GetRedactedCmdline(), maxText)
			m["cmdline_truncated"] = a.GetCmdlineTruncated()
		}
		out = append(out, m)
	}
	return out
}

func (s *Service) counters(ctx context.Context, tx pgx.Tx, clusterID uuid.UUID, c *pb.RuntimeCounters) error {
	if c == nil {
		return nil
	}
	dropped := map[string]int64{}
	for k, v := range c.GetDroppedByRule() {
		if len(dropped) < 64 {
			dropped[clip(k, maxRule)] = clipCounter(v)
		}
	}
	dj, _ := json.Marshal(dropped)
	// dropped_by_rule adds per rule: jsonb_each over the new counts.
	_, err := tx.Exec(ctx, `INSERT INTO runtime_counters AS c (cluster_id, hour, sent, collapsed, unmatched, host, malformed, buffer_dropped, dropped_by_rule)
		VALUES ($1, date_trunc('hour', $2::timestamptz), $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (cluster_id, hour) DO UPDATE SET sent = c.sent + EXCLUDED.sent, collapsed = c.collapsed + EXCLUDED.collapsed,
		  unmatched = c.unmatched + EXCLUDED.unmatched, host = c.host + EXCLUDED.host, malformed = c.malformed + EXCLUDED.malformed,
		  buffer_dropped = c.buffer_dropped + EXCLUDED.buffer_dropped,
		  dropped_by_rule = (SELECT COALESCE(jsonb_object_agg(k, to_jsonb(COALESCE((c.dropped_by_rule->>k)::bigint, 0) + COALESCE((EXCLUDED.dropped_by_rule->>k)::bigint, 0))), '{}')
		    FROM (SELECT jsonb_object_keys(c.dropped_by_rule) AS k UNION SELECT jsonb_object_keys(EXCLUDED.dropped_by_rule)) keys)`,
		clusterID, s.clock(), clipCounter(c.Sent), clipCounter(c.Collapsed), clipCounter(c.Unmatched), clipCounter(c.Host), clipCounter(c.Malformed),
		clipCounter(c.BufferDropped), dj)
	return err
}

var sensorStates = map[string]bool{"running": true, "starting": true, "driver_failed": true, "kernel_too_old": true, "not_scheduled": true, "dropping": true}

// Sensors replaces a cluster's sensor rows with the report. A node's
// state_since moves only when its state changes.
func (s *Service) Sensors(ctx context.Context, clusterID uuid.UUID, r *pb.SensorStatusReport) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		nodes := []string{}
		for i, x := range r.GetSensors() {
			if i == 5000 {
				break
			}
			state := x.GetState()
			if !sensorStates[state] || x.GetNode() == "" {
				continue
			}
			layers := []map[string]string{}
			for _, l := range x.GetRuleLayers() {
				if len(layers) < 16 {
					layers = append(layers, map[string]string{"file": clip(l.GetFile(), 128), "sha256": clip(l.GetSha256(), 64)})
				}
			}
			lj, _ := json.Marshal(layers)
			node := clip(x.Node, 253)
			nodes = append(nodes, node)
			if _, err := tx.Exec(ctx, `INSERT INTO runtime_sensors AS s (cluster_id, node, state, reason, falco_version, engine, rule_layers, kernel_version, state_since, updated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)
				ON CONFLICT (cluster_id, node) DO UPDATE SET state = EXCLUDED.state, reason = EXCLUDED.reason,
				  falco_version = EXCLUDED.falco_version, engine = EXCLUDED.engine, rule_layers = EXCLUDED.rule_layers,
				  kernel_version = EXCLUDED.kernel_version, updated_at = EXCLUDED.updated_at,
				  state_since = CASE WHEN s.state = EXCLUDED.state THEN s.state_since ELSE EXCLUDED.state_since END`,
				clusterID, node, state, clip(x.GetReason(), maxText), clip(x.GetFalcoVersion(), 64), clip(x.GetEngine(), 64), lj,
				clip(x.GetKernelVersion(), 128), s.clock()); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `DELETE FROM runtime_sensors WHERE cluster_id = $1 AND NOT (node = ANY($2))`, clusterID, nodes)
		return err
	})
}
