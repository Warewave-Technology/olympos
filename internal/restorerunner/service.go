// Package restorerunner owns the restore runners on the server side
// (docs/design/restore-tests.md): their rows and state, the gateway's
// runner hooks, the offline and duplicate-connection alerts, the admin API
// under /api/v1/restore-runners, and the images a restore test may run.
package restorerunner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

const (
	// DefaultOfflineAlertAfter is restoreRunners.offlineAlertAfter's
	// default: restore_runner.offline once an outage lasts this long.
	DefaultOfflineAlertAfter = 5 * time.Minute
	// AlertsInterval is how often the leader checks for runners gone
	// offline.
	AlertsInterval = 15 * time.Second
	// ClaimStaleAfter frees a runner's stream claim that its replica has
	// not refreshed (Seen) for this long: two pings and a margin. A stream
	// with traffic refreshes it at least every PingInterval.
	ClaimStaleAfter = 2*gateway.PingInterval + 5*time.Second
	// DuplicateAlertEvery throttles restore_runner.duplicate_connection
	// per runner.
	DuplicateAlertEvery = 30 * time.Minute
)

// eventLink is where the runner events point.
const eventLink = "/settings/restore-runners"

// errRunnerGone refuses a stream whose runner was revoked or deleted after
// the gateway checked its identity.
var errRunnerGone = errors.New("restore runner revoked or deleted")

// Service is the restore runners' server side.
type Service struct {
	DB      *store.DB
	Gateway *gateway.Gateway
	Log     *slog.Logger
	// OfflineAlertAfter is restoreRunners.offlineAlertAfter; zero uses
	// DefaultOfflineAlertAfter.
	OfflineAlertAfter time.Duration
	// Started is when this server came up: runners need up to
	// gateway.OfflineAfter to reconnect after a restart, so CheckOffline
	// waits that long and counts an outage from Started at the earliest.
	Started time.Time
	// Replica names this server process in restore_runners.stream_replica:
	// the app passes its server_instances id. Empty: a random id made at
	// first use, which is as good within one process.
	Replica string

	replicaOnce sync.Once
	replica     string
}

func (s *Service) alertAfter() time.Duration {
	if s.OfflineAlertAfter > 0 {
		return s.OfflineAlertAfter
	}
	return DefaultOfflineAlertAfter
}

func (s *Service) replicaID() string {
	s.replicaOnce.Do(func() {
		s.replica = s.Replica
		if s.replica == "" {
			b := make([]byte, 16)
			_, _ = rand.Read(b)
			s.replica = "process-" + hex.EncodeToString(b)
		}
	})
	return s.replica
}

func interval(d time.Duration) string { return fmt.Sprintf("%d milliseconds", d.Milliseconds()) }

// InstallHooks connects the service to the gateway's RunnerGateway.
// RunningRuns stays unset until restore tests exist (RT2): every
// ReconcileList is empty until then.
func (s *Service) InstallHooks(h *gateway.RunnerHooks) {
	h.Connected = s.connected
	h.Seen = s.seen
	h.Capacity = s.capacity
	// What a runner reports is clipped before it is logged.
	h.Ready = func(_ context.Context, runnerID uuid.UUID, m *pb.ServerReady) {
		s.Log.Info("restore runner server ready", "runner_id", runnerID, "run_id", runnerwire.Clip(m.GetRunId()))
	}
	h.Failed = func(_ context.Context, runnerID uuid.UUID, m *pb.ServerFailed) {
		s.Log.Warn("restore runner server failed", "runner_id", runnerID, "run_id", runnerwire.Clip(m.GetRunId()),
			"code", runnerwire.Clip(m.GetCode()))
	}
	h.Removed = func(_ context.Context, runnerID uuid.UUID, m *pb.ServerRemoved) {
		s.Log.Info("restore runner server removed", "runner_id", runnerID, "run_id", runnerwire.Clip(m.GetRunId()),
			"error_code", runnerwire.Clip(m.GetErrorCode()))
	}
	h.Duplicate = s.duplicate
}

// RunAlerts is the leader loop of LockRunnerAlerts: CheckOffline every
// AlertsInterval.
func (s *Service) RunAlerts(ctx context.Context) {
	schedule.RunLeader(ctx, s.DB, schedule.LockRunnerAlerts, AlertsInterval, s.Log.With("loop", "runner-alerts"), s.CheckOffline)
}

// connected is the gateway's Connected hook. The runner's one stream across
// replicas is a claim on its row: this replica takes it when nobody holds
// it, when it holds it already (a reconnect here: the gateway keeps one
// stream per replica), or when the holder has not refreshed it for
// ClaimStaleAfter. Otherwise the stream is refused as a duplicate. With the
// claim the hello is recorded and the runner is online.
func (s *Service) connected(ctx context.Context, runnerID uuid.UUID, h *pb.RunnerHello, peer string) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var prev string
		var claimable bool
		err := tx.QueryRow(ctx, `SELECT status,
				stream_replica IS NULL OR stream_replica = $2 OR stream_seen_at IS NULL OR stream_seen_at < now() - $3::interval
			FROM restore_runners WHERE id = $1 FOR UPDATE`, runnerID, s.replicaID(), interval(ClaimStaleAfter)).Scan(&prev, &claimable)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && prev == "revoked" {
			return errRunnerGone
		}
		if err != nil {
			return err
		}
		if !claimable {
			return gateway.ErrRunnerAlreadyConnected
		}
		if _, err := tx.Exec(ctx, `UPDATE restore_runners SET stream_replica = $2, stream_peer = $3, stream_seen_at = now(),
				last_seen_at = now(), last_peer = $3, version = $4, docker_version = $5, arch = $6, docker_userns = $7, quota_ok = $8,
				cpus = $9, memory_bytes = $10, free_disk_bytes = $11
			WHERE id = $1`, runnerID, s.replicaID(), peer, clip(h.GetVersion(), 64), clip(h.GetDockerVersion(), 64), clip(h.GetArch(), 32),
			h.GetDockerUserns(), h.GetQuotaOk(), h.GetCpus(), h.GetMemoryBytes(), h.GetFreeDiskBytes()); err != nil {
			return err
		}
		if prev == "pending" {
			if _, err := tx.Exec(ctx, `UPDATE restore_runners SET status = 'online', offline_since = NULL, offline_alerted = false WHERE id = $1`,
				runnerID); err != nil {
				return err
			}
			return activity.Record(ctx, tx, activity.Entry{ActorKind: "agent", Action: "restore_runner.connected", ObjectType: "restore_runner",
				ObjectID: runnerID.String(), Details: map[string]any{"runner_version": clip(h.GetVersion(), 64), "peer": peer}})
		}
		return markOnline(ctx, tx, runnerID)
	})
}

// clip bounds what a runner reports before it is stored.
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// markOnline moves an offline runner back online (the caller holds the
// row). restore_runner.online is sent only when restore_runner.offline was:
// one message pair per outage, none for a short blip.
func markOnline(ctx context.Context, tx pgx.Tx, runnerID uuid.UUID) error {
	var name, prev string
	var alerted bool
	var since *time.Time
	err := tx.QueryRow(ctx, `UPDATE restore_runners r SET status = 'online', offline_since = NULL, offline_alerted = false
		FROM (SELECT id, status, offline_alerted, offline_since FROM restore_runners WHERE id = $1) o
		WHERE r.id = o.id AND r.status IN ('online','offline')
		RETURNING r.name, o.status, o.offline_alerted, o.offline_since`, runnerID).Scan(&name, &prev, &alerted, &since)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && prev != "offline" {
		return nil
	}
	if err != nil {
		return err
	}
	details := map[string]any{}
	if since != nil {
		details["offline_for_s"] = int(time.Since(*since).Seconds())
	}
	if alerted {
		key := "restore_runner.online:" + runnerID.String()
		if since != nil {
			key += fmt.Sprintf(":%d", since.Unix())
		}
		if err := notify.Emit(ctx, tx, notify.Event{Type: notify.RestoreRunnerOnline, Key: key, Title: "Restore runner back online: " + name,
			Link: eventLink, Fields: map[string]string{"runner": name}}); err != nil {
			return err
		}
	}
	return activity.Record(ctx, tx, activity.Entry{ActorKind: "agent", Action: "restore_runner.online", ObjectType: "restore_runner",
		ObjectID: runnerID.String(), Details: details})
}

// seen is the gateway's Seen hook (throttled by the gateway). It records
// the runner's traffic and refreshes the stream claim, only for a stream
// of the current certificate on the replica that holds the claim; a runner
// marked offline while its stream stayed open comes back online.
//
// A stream whose row no longer matches is dropped: the runner was revoked
// or deleted, its certificate was superseded, another replica took the
// claim, or the claim was cleared (a revoke or a source network change
// saved on any replica clears it). That is how such a change reaches the
// replica that holds the stream, within one ping. A runner that may still
// connect comes back through the identity and source network checks.
func (s *Service) seen(ctx context.Context, runnerID uuid.UUID, certSerial string) {
	var st string
	err := s.DB.QueryRow(ctx, `UPDATE restore_runners SET last_seen_at = now(), stream_seen_at = now()
		WHERE id = $1 AND status IN ('online','offline') AND cert_serial <> '' AND cert_serial = $2 AND stream_replica = $3
		RETURNING status`, runnerID, certSerial, s.replicaID()).Scan(&st)
	if errors.Is(err, pgx.ErrNoRows) {
		s.Log.Warn("restore runner stream no longer matches its row (revoked, superseded, or claim cleared or taken), dropping it",
			"runner_id", runnerID)
		if s.Gateway != nil {
			s.Gateway.DisconnectRunner(runnerID)
		}
		return
	}
	if err == nil && st == "offline" {
		err = store.Tx(ctx, s.DB, func(tx pgx.Tx) error { return markOnline(ctx, tx, runnerID) })
	}
	if err != nil && ctx.Err() == nil {
		s.Log.Warn("update restore runner last seen", "runner_id", runnerID, "err", err)
	}
}

// capacity records what the runner reports it has free, and the quota
// self-test's result so far (the test runs after the hello).
func (s *Service) capacity(ctx context.Context, runnerID uuid.UUID, c *pb.RunnerCapacity) {
	if _, err := s.DB.Exec(ctx, `UPDATE restore_runners SET free_disk_bytes = $2, memory_bytes = $3, quota_ok = $4
		WHERE id = $1 AND status <> 'revoked'`,
		runnerID, c.GetFreeDiskBytes(), c.GetMemoryBytes(), c.GetQuotaOk()); err != nil && ctx.Err() == nil {
		s.Log.Warn("update restore runner capacity", "runner_id", runnerID, "err", err)
	}
}

// host is the host part of a peer address ("host:port"), or the address.
func host(peer string) string {
	if h, _, err := net.SplitHostPort(peer); err == nil {
		return h
	}
	return peer
}

// duplicate is the gateway's Duplicate hook: a Connect refused because the
// runner already has a stream. A refusal from the host of the stream that
// holds the claim is a runner reconnecting before its old stream ended
// (after a renewal, or a network change): it is only logged, and the runner
// retries. One from another host is recorded in the activity log, and sends
// restore_runner.duplicate_connection at most once per DuplicateAlertEvery:
// the runner's certificate may have been copied.
func (s *Service) duplicate(ctx context.Context, runnerID uuid.UUID, refusedPeer, existingPeer string) {
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var name, streamPeer string
		if err := tx.QueryRow(ctx, `SELECT name, stream_peer FROM restore_runners WHERE id = $1 FOR UPDATE`, runnerID).Scan(&name, &streamPeer); err != nil {
			return err
		}
		if existingPeer == "" {
			existingPeer = streamPeer
		}
		if existingPeer != "" && host(existingPeer) == host(refusedPeer) {
			s.Log.Info("restore runner reconnecting from the host of its stream, refused until that stream ends",
				"runner_id", runnerID, "peer", refusedPeer, "existing_peer", existingPeer)
			return nil
		}
		if err := activity.Record(ctx, tx, activity.Entry{Action: "restore_runner.duplicate_connection", ObjectType: "restore_runner",
			ObjectID: runnerID.String(), Details: map[string]any{"refused_peer": refusedPeer, "existing_peer": existingPeer}}); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE restore_runners SET duplicate_alerted_at = now()
			WHERE id = $1 AND (duplicate_alerted_at IS NULL OR duplicate_alerted_at < now() - $2::interval)`, runnerID, interval(DuplicateAlertEvery))
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		connectedFrom := existingPeer
		if connectedFrom == "" {
			connectedFrom = "unknown"
		}
		return notify.Emit(ctx, tx, notify.Event{Type: notify.RestoreRunnerDuplicate, Title: "Restore runner connected twice: " + name,
			Link: eventLink, Fields: map[string]string{"runner": name, "refused from": refusedPeer, "connected from": connectedFrom}})
	})
	if err != nil && ctx.Err() == nil {
		s.Log.Warn("record restore runner duplicate connection", "runner_id", runnerID, "err", err)
	}
}

// CheckOffline is one pass of the offline check (leader, LockRunnerAlerts),
// the agent's rules (F18): a runner with no traffic for
// gateway.OfflineAfter is offline, without a message (short blips are
// common); once an outage lasts OfflineAlertAfter, one
// restore_runner.offline. markOnline sends the one restore_runner.online
// that follows.
func (s *Service) CheckOffline(ctx context.Context) error {
	if !s.Started.IsZero() && time.Since(s.Started) < gateway.OfflineAfter {
		return nil
	}
	alertAfter := s.alertAfter()
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		type row struct {
			id    uuid.UUID
			name  string
			since *time.Time
		}
		scan := func(rows pgx.Rows) ([]row, error) {
			defer rows.Close()
			var out []row
			for rows.Next() {
				var x row
				if err := rows.Scan(&x.id, &x.name, &x.since); err != nil {
					return nil, err
				}
				out = append(out, x)
			}
			return out, rows.Err()
		}
		var started *time.Time
		if !s.Started.IsZero() {
			started = &s.Started
		}
		rows, err := tx.Query(ctx, `UPDATE restore_runners SET status = 'offline',
				offline_since = GREATEST(last_seen_at, $2::timestamptz), offline_alerted = false
			WHERE status = 'online' AND (last_seen_at IS NULL OR last_seen_at < now() - $1::interval)
			RETURNING id, name, offline_since`, interval(gateway.OfflineAfter), started)
		if err != nil {
			return err
		}
		gone, err := scan(rows)
		if err != nil {
			return err
		}
		for _, x := range gone {
			if err := activity.Record(ctx, tx, activity.Entry{Action: "restore_runner.offline", ObjectType: "restore_runner",
				ObjectID: x.id.String()}); err != nil {
				return err
			}
			s.Log.Warn("restore runner offline", "runner", x.name)
		}
		rows, err = tx.Query(ctx, `UPDATE restore_runners SET offline_alerted = true
			WHERE status = 'offline' AND NOT offline_alerted AND COALESCE(offline_since, last_seen_at, created_at) < now() - $1::interval
			RETURNING id, name, offline_since`, interval(alertAfter))
		if err != nil {
			return err
		}
		alert, err := scan(rows)
		if err != nil {
			return err
		}
		for _, x := range alert {
			key := "restore_runner.offline:" + x.id.String()
			if x.since != nil {
				key += fmt.Sprintf(":%d", x.since.Unix())
			}
			if err := notify.Emit(ctx, tx, notify.Event{Type: notify.RestoreRunnerOffline, Key: key, Title: "Restore runner offline: " + x.name,
				Link: eventLink, Fields: map[string]string{"runner": x.name, "offline for": "more than " + alertAfter.String()}}); err != nil {
				return err
			}
		}
		return nil
	})
}
