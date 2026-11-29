package runtimesec

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/findings"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Maintenance (docs/design/runtime-security.md › Incidents, Alerts, Data
// and retention).
const (
	MaintenanceInterval = time.Minute
	// QuietAfter resolves an incident without events for this long.
	QuietAfter = 24 * time.Hour
	// DegradedAfter alerts on a sensor not running for this long.
	DegradedAfter  = 10 * time.Minute
	EventRetention = 30 * 24 * time.Hour
	IncidentRetain = 400 * 24 * time.Hour
	CounterRetain  = 30 * 24 * time.Hour
	// BaselineRetain keeps a baseline this long after its workload stopped
	// running.
	BaselineRetain  = 30 * 24 * time.Hour
	retentionBatch  = 10000
	maintenanceRows = 500
)

// RunMaintenance is the leader loop of LockRuntimeMaintenance.
func (s *Service) RunMaintenance(ctx context.Context) {
	schedule.RunLeader(ctx, s.DB, schedule.LockRuntimeMaintenance, MaintenanceInterval, s.Log.With("loop", "maintenance"), s.Maintain)
}

// Maintain resolves quiet incidents, sends the sensor alerts and applies
// the retention. Each part is idempotent; an error in one does not stop the
// others.
func (s *Service) Maintain(ctx context.Context) error {
	return errors.Join(s.resolveQuiet(ctx), s.sensorAlerts(ctx), s.expireExceptions(ctx), s.baselineMaintenance(ctx), s.retention(ctx))
}

func (s *Service) resolveQuiet(ctx context.Context) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE runtime_incidents SET state = 'resolved', resolution = 'quiet', resolved_at = $1
			WHERE id IN (SELECT id FROM runtime_incidents WHERE state <> 'resolved' AND last_seen_at < $2 LIMIT $3)
			RETURNING id, cluster_id, rule, namespace, workload_kind, workload_name`,
			s.clock(), s.clock().Add(-QuietAfter), maintenanceRows)
		if err != nil {
			return err
		}
		type inc struct {
			id, cluster          uuid.UUID
			rule, ns, kind, name string
		}
		var done []inc
		for rows.Next() {
			var x inc
			if err := rows.Scan(&x.id, &x.cluster, &x.rule, &x.ns, &x.kind, &x.name); err != nil {
				rows.Close()
				return err
			}
			done = append(done, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, x := range done {
			if _, err := findings.Resolve(ctx, tx, findings.SourceRuntime, x.cluster, x.rule, workloadRef(x.ns, x.kind, x.name), nil); err != nil {
				return err
			}
			if err := activity.Record(ctx, tx, activity.Entry{ActorKind: "system", Action: "runtime.incident_resolved", ObjectType: "runtime_incident",
				ObjectID: x.id.String(), ClusterID: &x.cluster, Details: map[string]any{"resolution": "quiet", "rule": x.rule}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// sensorAlerts sends runtime.sensor_degraded once per degradation (a node
// not running for DegradedAfter, or dropping events) and
// runtime.sensor_recovered when that node runs again.
func (s *Service) sensorAlerts(ctx context.Context) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		// Sensors of clusters whose agent no longer runs runtime detection.
		if _, err := tx.Exec(ctx, `DELETE FROM runtime_sensors s USING clusters c WHERE c.id = s.cluster_id AND NOT c.runtime_enabled`); err != nil {
			return err
		}
		type sensor struct {
			cluster              uuid.UUID
			name, node, state, r string
			since                time.Time
		}
		scan := func(sql string, args ...any) ([]sensor, error) {
			rows, err := tx.Query(ctx, sql, args...)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			var out []sensor
			for rows.Next() {
				var x sensor
				if err := rows.Scan(&x.cluster, &x.name, &x.node, &x.state, &x.r, &x.since); err != nil {
					return nil, err
				}
				out = append(out, x)
			}
			return out, rows.Err()
		}
		degraded, err := scan(`SELECT s.cluster_id, c.name, s.node, s.state, s.reason, s.state_since FROM runtime_sensors s JOIN clusters c ON c.id = s.cluster_id
			WHERE NOT s.degraded_alerted AND ((s.state <> 'running' AND s.state_since < $1) OR s.state = 'dropping')
			ORDER BY c.name, s.node LIMIT $2 FOR UPDATE OF s`, s.clock().Add(-DegradedAfter), maintenanceRows)
		if err != nil {
			return err
		}
		for i, x := range degraded {
			if err := notify.Emit(ctx, tx, notify.Event{
				Type: notify.RuntimeSensorDegraded, Key: fmt.Sprintf("%s:%s:%s:%d", notify.RuntimeSensorDegraded, x.cluster, x.node, x.since.UnixNano()),
				Title: fmt.Sprintf("Runtime sensor %s on %s (%s): nothing that runs there is fully detected", stateLabel(x.state), x.node, x.name),
				Link:  "/security/runtime/sensors?cluster=" + x.cluster.String(), Seq: i,
				Fields: map[string]string{"Cluster": x.name, "Node": x.node, "State": stateLabel(x.state), "Reason": clip(x.r, 300)},
			}); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE runtime_sensors SET degraded_alerted = true WHERE cluster_id = $1 AND node = $2`, x.cluster, x.node); err != nil {
				return err
			}
		}
		recovered, err := scan(`SELECT s.cluster_id, c.name, s.node, s.state, s.reason, s.state_since FROM runtime_sensors s JOIN clusters c ON c.id = s.cluster_id
			WHERE s.degraded_alerted AND s.state = 'running' ORDER BY c.name, s.node LIMIT $1 FOR UPDATE OF s`, maintenanceRows)
		if err != nil {
			return err
		}
		for i, x := range recovered {
			if err := notify.Emit(ctx, tx, notify.Event{
				Type: notify.RuntimeSensorRecovered, Key: fmt.Sprintf("%s:%s:%s:%d", notify.RuntimeSensorRecovered, x.cluster, x.node, x.since.UnixNano()),
				Title: fmt.Sprintf("Runtime sensor running again on %s (%s)", x.node, x.name),
				Link:  "/security/runtime/sensors?cluster=" + x.cluster.String(), Seq: i,
				Fields: map[string]string{"Cluster": x.name, "Node": x.node},
			}); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE runtime_sensors SET degraded_alerted = false WHERE cluster_id = $1 AND node = $2`, x.cluster, x.node); err != nil {
				return err
			}
		}
		return nil
	})
}

// expireExceptions sends runtime.exception_changed once when an exception
// expires. It stops matching at expires_at whether or not this ran.
func (s *Service) expireExceptions(ctx context.Context) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE runtime_exceptions SET expiry_notified = true
			WHERE id IN (SELECT id FROM runtime_exceptions WHERE deleted_at IS NULL AND NOT expiry_notified AND expires_at <= $1 LIMIT $2)
			RETURNING id, rule, cluster_selector, namespace, workload_kind, workload_name, exe_path, reason, expires_at`, s.clock(), maintenanceRows)
		if err != nil {
			return err
		}
		var done []Exception
		for rows.Next() {
			var x Exception
			if err := rows.Scan(&x.ID, &x.Rule, &x.ClusterSelector, &x.Namespace, &x.WorkloadKind, &x.WorkloadName, &x.ExePath, &x.Reason, &x.ExpiresAt); err != nil {
				rows.Close()
				return err
			}
			done = append(done, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, x := range done {
			if err := activity.Record(ctx, tx, activity.Entry{ActorKind: "system", Action: "runtime.exception_expired", ObjectType: "runtime_exception",
				ObjectID: x.ID.String(), Details: map[string]any{"rule": x.Rule, "applies_to": x.appliesTo()}}); err != nil {
				return err
			}
			if err := notify.Emit(ctx, tx, exceptionEvent("expired", x, "Olympos")); err != nil {
				return err
			}
		}
		return nil
	})
}

// baselineMaintenance activates the baselines that finished learning (one
// runtime.baseline_ready per cluster and day), keeps last_seen_at of the
// workloads still running (from the image report), and drops the
// baselines of workloads gone for BaselineRetain.
func (s *Service) baselineMaintenance(ctx context.Context) error {
	now := s.clock()
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		ready, err := activateLearned(ctx, tx, now)
		if err != nil {
			return err
		}
		for id, n := range ready {
			var name string
			if err := tx.QueryRow(ctx, `SELECT name FROM clusters WHERE id = $1`, id).Scan(&name); err != nil {
				return err
			}
			day := now.UTC().Format("2006-01-02")
			if err := notify.Emit(ctx, tx, notify.Event{
				Type: notify.RuntimeBaselineReady, Key: notify.RuntimeBaselineReady + ":" + id.String() + ":" + day + ":" + itoa(n),
				Title:  fmt.Sprintf("Process baseline ready for %d workloads on %s", n, name),
				Link:   "/security/runtime/sensors?cluster=" + id.String() + "#baselines",
				Fields: map[string]string{"Cluster": name, "Workloads": itoa(n)},
			}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE runtime_baselines b SET last_seen_at = $1 WHERE b.last_seen_at < $1::timestamptz - interval '1 hour' AND EXISTS (
			SELECT 1 FROM image_usage u WHERE u.cluster_id = b.cluster_id AND u.namespace = b.namespace AND u.workload_kind = b.workload_kind AND u.workload_name = b.workload_name)`, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM runtime_baselines WHERE last_seen_at < $1`, now.Add(-BaselineRetain))
		return err
	})
}

var stateLabels = map[string]string{
	"running": "Running", "starting": "Starting", "driver_failed": "Driver failed", "kernel_too_old": "Kernel too old",
	"not_scheduled": "Not scheduled", "dropping": "Dropping events",
}

func stateLabel(s string) string {
	if l := stateLabels[s]; l != "" {
		return l
	}
	return s
}

func (s *Service) retention(ctx context.Context) error {
	now := s.clock()
	_, e1 := s.DB.Exec(ctx, `DELETE FROM runtime_events WHERE ctid IN (SELECT ctid FROM runtime_events WHERE received_at < $1 LIMIT $2)`,
		now.Add(-EventRetention), retentionBatch)
	_, e2 := s.DB.Exec(ctx, `DELETE FROM runtime_incidents WHERE id IN (SELECT id FROM runtime_incidents WHERE resolved_at < $1 LIMIT $2)`,
		now.Add(-IncidentRetain), retentionBatch)
	_, e3 := s.DB.Exec(ctx, `DELETE FROM runtime_counters WHERE hour < $1`, now.Add(-CounterRetain))
	return errors.Join(e1, e2, e3)
}
