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
	"net/netip"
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

// claimHeld is the SQL condition, on a restore_runners row, that a stream
// holds the runner: a replica took the claim and refreshed it within the
// interval in parameter param (ClaimStaleAfter). The one-stream rule and
// the renewal rule use it both.
func claimHeld(param string) string {
	return "COALESCE(stream_replica IS NOT NULL AND stream_seen_at >= now() - " + param + "::interval, false)"
}

// InstallHooks connects the service to the gateway's RunnerGateway: the
// runner's state (Connected, Seen, Disconnected, Capacity), the renewal
// rule (Renewing) and the duplicate connection alert. The hooks about runs (Ready, Failed,
// Removed, RunningRuns) are the restore tests' (restore.InstallTestHooks),
// installed after these.
func (s *Service) InstallHooks(h *gateway.RunnerHooks) {
	h.Connected = s.connected
	h.Seen = s.seen
	h.Capacity = s.capacity
	h.Disconnected = s.disconnected
	h.Renewing = s.renewing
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
		err := tx.QueryRow(ctx, `SELECT status, stream_replica IS NOT DISTINCT FROM $2 OR NOT `+claimHeld("$3")+`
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
			h.GetDockerUserns(), h.GetQuotaOk(), h.GetCpus(),
			runnerwire.ClampBytes(h.GetMemoryBytes()), runnerwire.ClampBytes(h.GetFreeDiskBytes())); err != nil {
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
		runnerID, runnerwire.ClampBytes(c.GetFreeDiskBytes()), runnerwire.ClampBytes(c.GetMemoryBytes()), c.GetQuotaOk()); err != nil && ctx.Err() == nil {
		s.Log.Warn("update restore runner capacity", "runner_id", runnerID, "err", err)
	}
}

// sameHost reports whether two peer addresses ("host:port") are of the
// same host: the same IP, whatever the port. IPv4-mapped IPv6 addresses
// are their IPv4 address. An address without an IP is compared as text.
func sameHost(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ha, hb := a, b
	if h, _, err := net.SplitHostPort(a); err == nil {
		ha = h
	}
	if h, _, err := net.SplitHostPort(b); err == nil {
		hb = h
	}
	ia, errA := netip.ParseAddr(ha)
	ib, errB := netip.ParseAddr(hb)
	if errA != nil || errB != nil {
		return ha == hb
	}
	return ia.WithZone("").Unmap() == ib.WithZone("").Unmap()
}

// disconnected is the gateway's Disconnected hook: a stream that held the
// claim ended, and releases it, so that the runner may renew at once. Only
// the stream's own claim is cleared: this replica's, with the stream's
// peer. A newer stream's claim (another replica's, or another connection's)
// stays. A replica that stops ends its runner streams before it closes its
// database (Gateway.EndRunnerStreams), so this runs for each of them; one
// that is killed or crashes, or loses its database first, leaves the
// claim to lapse after ClaimStaleAfter.
func (s *Service) disconnected(ctx context.Context, runnerID uuid.UUID, peer string) {
	if _, err := s.DB.Exec(ctx, `UPDATE restore_runners SET stream_replica = NULL, stream_seen_at = NULL
		WHERE id = $1 AND stream_replica = $2 AND stream_peer = $3`, runnerID, s.replicaID(), peer); err != nil {
		s.Log.Warn("release restore runner stream claim; it lapses on its own", "runner_id", runnerID, "err", err)
	}
}

// renewing is the gateway's Renewing hook. While a stream holds the
// runner's claim (claimHeld, the one-stream rule's freshness), no renewal
// is accepted, from any host: the runner closes its stream before it
// renews, and the stream's end releases the claim (disconnected). A
// renewal while the claim is held would make a copy's certificate the
// current one; the runner's stream would then be dropped and the runner
// refused. It is refused with ErrRunnerAlreadyConnected, which the gateway
// records through the Duplicate hook. The rule does not look at addresses:
// behind a load balancer the gateway may see a node's address for every
// peer.
func (s *Service) renewing(ctx context.Context, runnerID uuid.UUID) error {
	var held bool
	err := s.DB.QueryRow(ctx, `SELECT `+claimHeld("$2")+` FROM restore_runners WHERE id = $1`,
		runnerID, interval(ClaimStaleAfter)).Scan(&held)
	if errors.Is(err, pgx.ErrNoRows) {
		// Deleted since the identity check: the renewal finds nothing to
		// replace and is refused there.
		return nil
	}
	if err != nil {
		return err
	}
	if !held {
		return nil
	}
	return fmt.Errorf("a stream of runner %s holds it: %w", runnerID, gateway.ErrRunnerAlreadyConnected)
}

// refusedText says, in the event, what was refused.
var refusedText = map[gateway.RunnerRefusal]string{
	gateway.RefusedSecondStream: "a second connection",
	gateway.RefusedRenewal:      "a certificate renewal while the runner was connected",
	gateway.RefusedSuperseded:   "a superseded certificate",
}

// duplicate is the gateway's Duplicate hook, and the one place a refused
// use of a runner's identity is recorded: a second Connect while the runner
// has a stream, a renewal while a stream holds the runner, or a superseded
// certificate (why). A second Connect from the host of the stream that
// holds the claim is a runner reconnecting before its old stream ended (a
// network change): it is only logged, and the runner retries. Every other
// refusal sends restore_runner.duplicate_connection at most once per
// DuplicateAlertEvery, and is recorded in the activity log at most once per
// gateway.RunnerRecordEvery and kind of refusal, and with every event (the
// gateway logs each one): the runner's identity file may have been copied.
// In normal operation the runner does not renew while its stream holds it
// (it closes the stream first) and does not hold a superseded certificate.
func (s *Service) duplicate(ctx context.Context, runnerID uuid.UUID, why gateway.RunnerRefusal, refusedPeer, existingPeer string) {
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var name, streamPeer string
		if err := tx.QueryRow(ctx, `SELECT name, stream_peer FROM restore_runners WHERE id = $1 FOR UPDATE`, runnerID).Scan(&name, &streamPeer); err != nil {
			return err
		}
		if existingPeer == "" {
			existingPeer = streamPeer
		}
		if why == gateway.RefusedSecondStream && sameHost(existingPeer, refusedPeer) {
			s.Log.Info("restore runner reconnecting from the host of its stream, refused until that stream ends",
				"runner_id", runnerID, "peer", refusedPeer, "existing_peer", existingPeer)
			return nil
		}
		tag, err := tx.Exec(ctx, `UPDATE restore_runners SET duplicate_alerted_at = now()
			WHERE id = $1 AND (duplicate_alerted_at IS NULL OR duplicate_alerted_at < now() - $2::interval)`, runnerID, interval(DuplicateAlertEvery))
		if err != nil {
			return err
		}
		alert := tag.RowsAffected() == 1
		// The row lock above serializes this check per runner.
		var recorded bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM activity_log WHERE at > now() - $3::interval
				AND action = 'restore_runner.duplicate_connection' AND object_type = 'restore_runner' AND object_id = $1
				AND details->>'refused' = $2)`, runnerID.String(), string(why), interval(gateway.RunnerRecordEvery)).Scan(&recorded); err != nil {
			return err
		}
		if alert || !recorded {
			if err := activity.Record(ctx, tx, activity.Entry{Action: "restore_runner.duplicate_connection", ObjectType: "restore_runner",
				ObjectID: runnerID.String(), Details: map[string]any{"refused": string(why), "refused_peer": refusedPeer, "existing_peer": existingPeer}}); err != nil {
				return err
			}
		}
		if !alert {
			return nil
		}
		connectedFrom := existingPeer
		if connectedFrom == "" {
			connectedFrom = "unknown"
		}
		refused := refusedText[why]
		if refused == "" {
			refused = string(why)
		}
		return notify.Emit(ctx, tx, notify.Event{Type: notify.RestoreRunnerDuplicate, Title: "Restore runner identity used elsewhere: " + name,
			Link: eventLink, Fields: map[string]string{"runner": name, "refused": refused, "refused from": refusedPeer, "connected from": connectedFrom}})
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
