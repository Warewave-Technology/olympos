package queues

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Retention of Queues (SPEC §21.4): samples DefaultSampleRetention (14
// days), hourly values DefaultHourlyRetention (90 days).
const (
	// MaintenanceInterval is how often the leader of LockQueuesMaintenance
	// rolls up, manages the partitions and prunes.
	MaintenanceInterval    = 10 * time.Minute
	DefaultSampleRetention = 14 * 24 * time.Hour
	DefaultHourlyRetention = 90 * 24 * time.Hour
	// partitionsAhead: partitions exist for today and this many days more.
	partitionsAhead = 2
	// lookback is how far before an hour the rollup looks for the sample
	// that a counter's first increase in the hour is counted from (more
	// than the longest interval, 5 minutes).
	lookback = "10 minutes"
)

// Maintenance is the leader loop of the sample partitions, the hourly
// rollup and retention.
type Maintenance struct {
	DB              *store.DB
	Log             *slog.Logger
	SampleRetention time.Duration
	HourlyRetention time.Duration
	// Settings, when set, gives the retentions an admin chose.
	Settings *Settings
	// Alerts resolves the alerts of workloads no longer monitored (nil:
	// not done).
	Alerts *Alerts
	Now    func() time.Time
}

func (m *Maintenance) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

// Run runs Maintain every MaintenanceInterval on the leader.
func (m *Maintenance) Run(ctx context.Context) {
	schedule.RunLeader(ctx, m.DB, schedule.LockQueuesMaintenance, MaintenanceInterval, m.Log.With("loop", "queues-maintenance"), m.Maintain)
}

// Maintain, every step idempotent:
//
//  1. creates the partitions of today and the next two days;
//  2. rolls up the finished hours into the hourly tables, from the newest
//     rolled hour on (computed again: its row is replaced, not added to)
//     but not before the oldest kept day;
//  3. for each partition past the sample retention, fills the hours it
//     holds that have no hourly row yet (never overwriting), then drops
//     it: a sample is never dropped before it is rolled up;
//  4. deletes hourly rows past the hourly retention;
//  5. deletes the streams and consumers not seen for the hourly retention
//     (their samples are gone by then; their hourly rows go with them).
//
// The rollups insert in key order, so that two leaders that overlap take
// their row locks in the same order.
func (m *Maintenance) Maintain(ctx context.Context) error {
	now := m.now()
	sampleRet := orDefault(m.SampleRetention, DefaultSampleRetention)
	hourlyRet := orDefault(m.HourlyRetention, DefaultHourlyRetention)
	if m.Settings != nil {
		c := m.Settings.Get(ctx)
		sampleRet, hourlyRet = c.SampleRetention, c.HourlyRetention
	}
	keepFrom := dayOf(now).Add(-sampleRet) // the oldest kept day
	boundary := now.Truncate(time.Hour)    // the current hour is not finished
	hourlyCut := now.Add(-hourlyRet).Truncate(time.Hour)

	if err := EnsurePartitions(ctx, m.DB, now, now.Add(partitionsAhead*24*time.Hour)); err != nil {
		return err
	}
	var errs []error
	for _, r := range rollups {
		if err := m.rollupFrom(ctx, r, keepFrom, boundary); err != nil {
			errs = append(errs, fmt.Errorf("rollup %s: %w", r.hourly, err))
		}
	}
	parts, err := Partitions(ctx, m.DB)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, p := range parts {
		if !p.Day.Before(keepFrom) {
			continue
		}
		if err := m.dropPartition(ctx, p); err != nil {
			errs = append(errs, fmt.Errorf("drop %s: %w", p.Name, err))
		}
	}
	for _, q := range []string{
		`DELETE FROM queue_server_hourly WHERE hour < $1`,
		`DELETE FROM queue_stream_hourly WHERE hour < $1`,
		`DELETE FROM queue_consumer_hourly WHERE hour < $1`,
		`DELETE FROM queue_readers WHERE last_seen_at < $1`,
		`DELETE FROM queue_destinations d WHERE last_seen_at < $1
		   AND NOT EXISTS (SELECT 1 FROM queue_readers r WHERE r.destination_id = d.id)`,
	} {
		if _, err := m.DB.Exec(ctx, q, hourlyCut); err != nil {
			errs = append(errs, err)
		}
	}
	// Resolved alerts go after the hourly retention.
	if _, err := m.DB.Exec(ctx, `DELETE FROM queue_alerts WHERE state = 'resolved' AND resolved_at < $1`, hourlyCut); err != nil {
		errs = append(errs, err)
	}
	if m.Alerts != nil {
		if err := m.Alerts.ResolveUnmonitored(ctx); err != nil {
			errs = append(errs, fmt.Errorf("resolve alerts of workloads no longer monitored: %w", err))
		}
	}
	return errors.Join(errs...)
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// rollup is one hourly table and the statement that fills it from its
// samples in [$1, $2).
type rollup struct {
	samples, hourly, conflict, update string
	sql                               string
}

// inc is the increase of a counter from the previous sample (p_ts is its
// time): a counter that went down (a restart) counts from zero, and a
// previous sample more than the lookback before (the collector was not
// running) counts nothing, so that the result does not depend on where a
// pass of the rollup starts.
func inc(v, prev string) string {
	return fmt.Sprintf("CASE WHEN %[1]s IS NULL OR %[2]s IS NULL OR ts - p_ts > interval '%[3]s' THEN 0 "+
		"WHEN %[1]s >= %[2]s THEN %[1]s - %[2]s ELSE %[1]s END", v, prev, lookback)
}

var rollups = []rollup{
	{
		samples: "queue_server_samples", hourly: "queue_server_hourly", conflict: "queue_cluster_id, server, hour",
		sql: `INSERT INTO queue_server_hourly (queue_cluster_id, server, hour, samples, up_samples, restarts, cpu_avg, cpu_max, mem_max,
  connections_max, in_msgs, out_msgs, in_bytes, out_bytes, slow_consumers, js_api_errors, storage_used_max, storage_max)
SELECT queue_cluster_id, server, date_trunc('hour', ts, 'UTC') AS h, count(*), count(*) FILTER (WHERE up),
  count(DISTINCT started_at) FILTER (WHERE date_trunc('hour', started_at, 'UTC') = date_trunc('hour', ts, 'UTC')),
  avg(cpu)::real, max(cpu), max(mem_bytes), max(connections),
  sum(` + inc("in_msgs", "p_in_msgs") + `), sum(` + inc("out_msgs", "p_out_msgs") + `),
  sum(` + inc("in_bytes", "p_in_bytes") + `), sum(` + inc("out_bytes", "p_out_bytes") + `),
  sum(` + inc("slow_consumers", "p_slow") + `), sum(` + inc("js_api_errors", "p_api") + `),
  max(storage_used), max(storage_max)
FROM (SELECT s.*, lag(ts) OVER w AS p_ts, lag(in_msgs) OVER w AS p_in_msgs, lag(out_msgs) OVER w AS p_out_msgs, lag(in_bytes) OVER w AS p_in_bytes,
        lag(out_bytes) OVER w AS p_out_bytes, lag(slow_consumers) OVER w AS p_slow, lag(js_api_errors) OVER w AS p_api
      FROM queue_server_samples s WHERE ts >= $1::timestamptz - interval '` + lookback + `' AND ts < $2
      WINDOW w AS (PARTITION BY queue_cluster_id, server ORDER BY ts)) x
WHERE ts >= $1
GROUP BY queue_cluster_id, server, h
ORDER BY queue_cluster_id, server, h
`,
		update: `samples = EXCLUDED.samples, up_samples = EXCLUDED.up_samples, restarts = EXCLUDED.restarts, cpu_avg = EXCLUDED.cpu_avg,
  cpu_max = EXCLUDED.cpu_max, mem_max = EXCLUDED.mem_max, connections_max = EXCLUDED.connections_max, in_msgs = EXCLUDED.in_msgs,
  out_msgs = EXCLUDED.out_msgs, in_bytes = EXCLUDED.in_bytes, out_bytes = EXCLUDED.out_bytes, slow_consumers = EXCLUDED.slow_consumers,
  js_api_errors = EXCLUDED.js_api_errors, storage_used_max = EXCLUDED.storage_used_max, storage_max = EXCLUDED.storage_max`,
	},
	{
		samples: "queue_stream_samples", hourly: "queue_stream_hourly", conflict: "destination_id, hour",
		sql: `INSERT INTO queue_stream_hourly (destination_id, hour, samples, messages_avg, messages_max, bytes_max, first_seq, last_seq, stored)
SELECT destination_id, date_trunc('hour', ts, 'UTC') AS h, count(*), round(avg(messages))::bigint, max(messages), max(bytes),
  (array_agg(first_seq ORDER BY ts DESC))[1], (array_agg(last_seq ORDER BY ts DESC))[1], sum(` + inc("last_seq", "p_last") + `)
FROM (SELECT s.*, lag(ts) OVER w AS p_ts, lag(last_seq) OVER w AS p_last
      FROM queue_stream_samples s WHERE ts >= $1::timestamptz - interval '` + lookback + `' AND ts < $2
      WINDOW w AS (PARTITION BY destination_id ORDER BY ts)) x
WHERE ts >= $1
GROUP BY destination_id, h
ORDER BY destination_id, h
`,
		update: `samples = EXCLUDED.samples, messages_avg = EXCLUDED.messages_avg, messages_max = EXCLUDED.messages_max,
  bytes_max = EXCLUDED.bytes_max, first_seq = EXCLUDED.first_seq, last_seq = EXCLUDED.last_seq, stored = EXCLUDED.stored`,
	},
	{
		samples: "queue_consumer_samples", hourly: "queue_consumer_hourly", conflict: "reader_id, hour",
		sql: `INSERT INTO queue_consumer_hourly (reader_id, hour, samples, pending_avg, pending_max, ack_pending_max, waiting_max,
  redelivered_max, delivered, last_delivery, last_ack)
SELECT reader_id, date_trunc('hour', ts, 'UTC') AS h, count(*), round(avg(pending))::bigint, max(pending), max(ack_pending),
  max(waiting), max(redelivered), sum(` + inc("delivered", "p_delivered") + `), max(last_delivery), max(last_ack)
FROM (SELECT s.*, lag(ts) OVER w AS p_ts, lag(delivered) OVER w AS p_delivered
      FROM queue_consumer_samples s WHERE ts >= $1::timestamptz - interval '` + lookback + `' AND ts < $2
      WINDOW w AS (PARTITION BY reader_id ORDER BY ts)) x
WHERE ts >= $1
GROUP BY reader_id, h
ORDER BY reader_id, h
`,
		update: `samples = EXCLUDED.samples, pending_avg = EXCLUDED.pending_avg, pending_max = EXCLUDED.pending_max,
  ack_pending_max = EXCLUDED.ack_pending_max, waiting_max = EXCLUDED.waiting_max, redelivered_max = EXCLUDED.redelivered_max,
  delivered = EXCLUDED.delivered, last_delivery = EXCLUDED.last_delivery, last_ack = EXCLUDED.last_ack`,
	},
}

func (r rollup) replace() string {
	return r.sql + "ON CONFLICT (" + r.conflict + ") DO UPDATE SET " + r.update
}

func (r rollup) fill() string { return r.sql + "ON CONFLICT (" + r.conflict + ") DO NOTHING" }

// rollupFrom rolls up [from, boundary), where from is the newest rolled
// hour, or keepFrom when that is older or there is none.
func (m *Maintenance) rollupFrom(ctx context.Context, r rollup, keepFrom, boundary time.Time) error {
	var last *time.Time
	if err := m.DB.QueryRow(ctx, `SELECT max(hour) FROM `+r.hourly).Scan(&last); err != nil {
		return err
	}
	from := keepFrom
	if last != nil && last.After(from) {
		from = *last
	}
	if !from.Before(boundary) {
		return nil
	}
	_, err := m.DB.Exec(ctx, r.replace(), from, boundary)
	return err
}

// dropPartition fills the hourly rows of the partition's day that are
// missing, then drops it, in one transaction.
func (m *Maintenance) dropPartition(ctx context.Context, p Partition) error {
	var r *rollup
	for i := range rollups {
		if rollups[i].samples == p.Table {
			r = &rollups[i]
		}
	}
	if r == nil {
		return fmt.Errorf("no rollup for %s", p.Table)
	}
	return store.Tx(ctx, m.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, r.fill(), p.Day, p.Day.Add(24*time.Hour)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DROP TABLE `+pgx.Identifier{p.Name}.Sanitize())
		return err
	})
}
