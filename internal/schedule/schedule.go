// Package schedule provides cron parsing with time zones and a single-active
// leader loop guarded by a Postgres advisory lock (SPEC §10.5). Backups and
// audits both use it; the scheduling loop is ours, robfig/cron is only the
// parser.
package schedule

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/robfig/cron/v3"

	"github.com/Warewave-Technology/olympos/internal/store"
)

var parser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)

// Spec is a parsed cron expression in a time zone.
type Spec struct {
	sched cron.Schedule
	loc   *time.Location
	Expr  string
}

// Parse validates a 5-field cron expression (or @daily etc.) and an IANA zone.
func Parse(expr, tz string) (Spec, error) {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "TZ=") || strings.HasPrefix(expr, "CRON_TZ=") {
		return Spec{}, fmt.Errorf("set the time zone separately, not inside the cron expression")
	}
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return Spec{}, fmt.Errorf("unknown time zone %q", tz)
	}
	s, err := parser.Parse(expr)
	if err != nil {
		return Spec{}, fmt.Errorf("invalid cron expression: %w", err)
	}
	return Spec{sched: s, loc: loc, Expr: expr}, nil
}

// Location is the spec's time zone.
func (s Spec) Location() *time.Location { return s.loc }

// Next returns the first activation strictly after t.
func (s Spec) Next(t time.Time) time.Time { return s.sched.Next(t.In(s.loc)).UTC() }

// NextN returns n activations after t.
func (s Spec) NextN(t time.Time, n int) []time.Time {
	out := make([]time.Time, 0, n)
	for i := 0; i < n; i++ {
		t = s.Next(t)
		out = append(out, t)
	}
	return out
}

// Between returns activations in (from, to], capped at max.
func (s Spec) Between(from, to time.Time, max int) []time.Time {
	var out []time.Time
	for t := s.Next(from); !t.After(to) && len(out) < max; t = s.Next(t) {
		out = append(out, t)
	}
	return out
}

// Interval estimates the average period (for transfer estimates).
func (s Spec) Interval(from time.Time) time.Duration {
	ts := s.NextN(from, 8)
	if len(ts) < 2 {
		return 24 * time.Hour
	}
	return ts[len(ts)-1].Sub(ts[0]) / time.Duration(len(ts)-1)
}

// MaxInterval is the longest time between two consecutive activations in
// the year after from, looking at most at n activations: for a schedule that
// skips weekends, the weekend.
func (s Spec) MaxInterval(from time.Time, n int) time.Duration {
	end := from.AddDate(1, 0, 0)
	var longest time.Duration
	prev := s.Next(from)
	if prev.IsZero() {
		return 24 * time.Hour
	}
	for i := 1; i < n && !prev.After(end); i++ {
		t := s.Next(prev)
		if t.IsZero() {
			break
		}
		longest = max(longest, t.Sub(prev))
		prev = t
	}
	if longest == 0 {
		return 24 * time.Hour
	}
	return longest
}

// Advisory lock keys. EVERY Olympos advisory lock key lives here so keys
// cannot collide (a session-level leader lock on a key another module uses
// for short transaction locks blocks that module forever). The test in
// schedule_test.go checks uniqueness.
const (
	LockBackupScheduler int64 = 0x4f4c5901
	LockAuditScheduler  int64 = 0x4f4c5902
	LockMaintenance     int64 = 0x4f4c5903
	LockSASExpiry       int64 = 0x4f4c5910
	LockBackupClaim     int64 = 0x4f4c5920 // transaction-scoped
	LockVaults          int64 = 0x4f4c5931
	LockScanner         int64 = 0x4f4c5951
	LockSelfBackup      int64 = 0x4f4c5960
	LockRestores        int64 = 0x4f4c5970
	// Synthetic monitoring: the scheduler, the alert loop (probe offline
	// and alert messages) and maintenance (retention, credential expiry).
	LockSyntheticScheduler   int64 = 0x4f4c5980
	LockSyntheticAlerts      int64 = 0x4f4c5981
	LockSyntheticMaintenance int64 = 0x4f4c5982
	// Runtime detection: quiet incidents, sensor alerts, retention.
	LockRuntimeMaintenance int64 = 0x4f4c5990
	// LockLocalUsers: the stale check and failed sign-in digest of local
	// accounts.
	LockLocalUsers int64 = 0x4f4c59a0
	// LockReportsRollup: the nightly metrics rollup of scheduled reports
	// (metrics_daily).
	LockReportsRollup int64 = 0x4f4c59b0
	// LockReportsScheduler: the scheduled reports' runs (report_runs).
	LockReportsScheduler int64 = 0x4f4c59b1
	// LockRunnerAlerts: restore runners going offline, and their
	// restore_runner.offline messages.
	LockRunnerAlerts int64 = 0x4f4c59c0
	// LockRunnerRecords (transaction-scoped): the throttled activity rows
	// about restore runners that the gateway writes (refusals outside the
	// source network, streams dropped for their messages), so that rows
	// written at once are one.
	LockRunnerRecords int64 = 0x4f4c59c1
	// LockRestoreTests: the scheduler that queues scheduled restore tests.
	LockRestoreTests int64 = 0x4f4c59d0
	// LockQueuesCollector: the collector of the NATS monitoring ports
	// (SPEC §21.4).
	LockQueuesCollector int64 = 0x4f4c59e0
	// LockQueuesMaintenance: the hourly rollup, the sample partitions and
	// the retention of Queues.
	LockQueuesMaintenance int64 = 0x4f4c59e1
	// LockQueuesPartitions (transaction-scoped): creating the partitions of
	// the Queues sample tables, which the collector and the maintenance
	// loop both do.
	LockQueuesPartitions int64 = 0x4f4c59e2
	// LockCloudsInventory: the inventory collector of Clouds (SPEC §22.5).
	LockCloudsInventory int64 = 0x4f4c59f0
	// LockCloudsCheck: the daily connection check of Clouds (SPEC §22.4).
	LockCloudsCheck int64 = 0x4f4c59f1
	// LockCloudsMaintenance: the 90-day retention of Clouds.
	LockCloudsMaintenance int64 = 0x4f4c59f2
	// LockCloudsPosture: the posture collector of Clouds (SPEC §22.6).
	LockCloudsPosture int64 = 0x4f4c59f3
	// LockCloudsChanges: the risky changes collector of Clouds (SPEC §22.6).
	LockCloudsChanges int64 = 0x4f4c59f4
	// LockCloudsCost: the cost collector of Clouds (SPEC §22.6).
	LockCloudsCost int64 = 0x4f4c59f5
	// LockMetricsDataIn: the daily check of which metrics each cluster's
	// Prometheus has, per dashboard (SPEC §23.5).
	LockMetricsDataIn int64 = 0x4f4c5a00
	// LockDisplays: display.offline after 24 h unseen, and the cleanup of
	// old pairing codes (SPEC §23.8).
	LockDisplays int64 = 0x4f4c5a01
)

// AllLocks lists every key (for the uniqueness test, which also checks that
// every Lock constant above is in it).
var AllLocks = []int64{LockBackupScheduler, LockAuditScheduler, LockMaintenance, LockSASExpiry, LockBackupClaim, LockVaults, LockScanner, LockSelfBackup, LockRestores,
	LockSyntheticScheduler, LockSyntheticAlerts, LockSyntheticMaintenance, LockRuntimeMaintenance, LockLocalUsers, LockReportsRollup,
	LockReportsScheduler, LockRunnerAlerts, LockRunnerRecords, LockRestoreTests, LockQueuesCollector, LockQueuesMaintenance,
	LockQueuesPartitions, LockCloudsInventory, LockCloudsCheck, LockCloudsMaintenance,
	LockCloudsPosture, LockCloudsChanges, LockCloudsCost, LockMetricsDataIn, LockDisplays}

// RunLeader runs tick every interval while holding the advisory lock. Only
// one replica holds it at a time; others retry each interval.
//
// The lock is held on a dedicated connection outside the pool: a session lock
// pins its connection for as long as leadership lasts, and with one pinned
// pool connection per leader a small pool (pgxpool's default is the CPU
// count) is exhausted, leaving ticks and /readyz waiting forever.
func RunLeader(ctx context.Context, db *store.DB, key int64, interval time.Duration, log *slog.Logger, tick func(ctx context.Context) error) {
	for {
		held := func() bool {
			conn, err := pgx.ConnectConfig(ctx, db.Config().ConnConfig.Copy())
			if err != nil {
				return false
			}
			defer func() { _ = conn.Close(context.Background()) }()
			var ok bool
			if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&ok); err != nil || !ok {
				return false
			}
			defer func() { _, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, key) }()
			log.Info("scheduler leadership acquired", "lock", key)
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				if err := tick(ctx); err != nil && ctx.Err() == nil {
					log.Error("scheduler tick", "lock", key, "err", err)
				}
				// Keep the session alive and detect a lost connection.
				if err := conn.Ping(ctx); err != nil {
					return true
				}
				select {
				case <-ctx.Done():
					return true
				case <-t.C:
				}
			}
		}()
		_ = held
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
