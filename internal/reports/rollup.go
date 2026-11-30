package reports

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

const (
	// RollupInterval is how often the leader of LockReportsRollup looks for
	// days to roll up. The first look is at leadership, so a new install (or
	// an upgrade) back-fills at start.
	RollupInterval = time.Hour
	// Settle is how long after a day ends it is rolled up: the synthetic
	// maintenance (every 10 minutes) has rolled up its last hour by then.
	Settle = 30 * time.Minute
	// RetentionMonths is how long metrics_daily keeps a day.
	RetentionMonths = 25

	defaultSyntheticRetention = 9600 * time.Hour
)

// Service is the nightly metrics rollup of scheduled reports.
type Service struct {
	DB  *store.DB
	Log *slog.Logger
	// Now is the clock (time.Now when nil).
	Now func() time.Time
	// SyntheticAggregateRetention is synthetic.aggregateRetention, how long
	// synthetic_hourly keeps an hour (0: the default, 400 days).
	SyntheticAggregateRetention time.Duration
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) syntheticRetention() time.Duration {
	if s.SyntheticAggregateRetention > 0 {
		return s.SyntheticAggregateRetention
	}
	return defaultSyntheticRetention
}

// Run is the leader loop: one replica rolls up, every RollupInterval.
func (s *Service) Run(ctx context.Context) {
	schedule.RunLeader(ctx, s.DB, schedule.LockReportsRollup, RollupInterval, s.Log.With("loop", "reports-rollup"), s.Rollup)
}

// Rollup is one pass: each source in its own transaction, so that one that
// fails does not hold up the others (it is tried again on the next pass),
// then the retention.
func (s *Service) Rollup(ctx context.Context) error {
	now := s.now().UTC()
	last := Day(now.Add(-Settle)).Add(-day) // the last day that is over
	cut := Day(now).AddDate(0, -RetentionMonths, 0)
	var errs []error
	for _, src := range sources {
		if err := s.rollSource(ctx, src, last, cut); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", src.name, err))
		}
	}
	if err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM metrics_daily WHERE day < $1`, date(cut)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM metrics_rollups WHERE day < $1`, date(cut))
		return err
	}); err != nil {
		errs = append(errs, fmt.Errorf("retention: %w", err))
	}
	return errors.Join(errs...)
}

// rollSource rolls up the days of src that are due, up to last. An event
// source is back-filled on its first pass, from its earliest day (not before
// cut); afterwards it rolls from the day after its last rolled one, and its
// last reroll days again. A state source takes the snapshot of last once.
func (s *Service) rollSource(ctx context.Context, src source, last, cut time.Time) error {
	var from, to time.Time
	backfill := false
	err := store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL TimeZone = 'UTC'`); err != nil {
			return err
		}
		// Two leaders that overlap (a lock lost and regained) take turns.
		if _, err := tx.Exec(ctx, `LOCK TABLE metrics_rollups IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		var first, lastRolled *time.Time
		if err := tx.QueryRow(ctx, `SELECT min(day), max(day) FROM metrics_rollups WHERE source = $1`, src.name).
			Scan(&first, &lastRolled); err != nil {
			return err
		}
		to = last.Add(day)
		switch {
		case src.state:
			if lastRolled != nil && !Day(*lastRolled).Before(last) {
				return nil
			}
			from = last
		case lastRolled == nil:
			backfill = true
			e, err := src.earliest(ctx, tx, s)
			if err != nil {
				return err
			}
			from = last
			if e != nil {
				from = Day(*e)
			}
			if from.Before(cut) {
				from = cut
			}
		default:
			from = Day(*lastRolled).Add(day)
			if again := last.AddDate(0, 0, 1-src.reroll); again.Before(from) {
				from = again
			}
			if f := Day(*first); from.Before(f) {
				from = f
			}
		}
		if !from.Before(to) {
			from, to = time.Time{}, time.Time{}
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM metrics_daily WHERE metric = ANY($3) AND day >= $1 AND day < $2`,
			date(from), date(to), src.metrics); err != nil {
			return err
		}
		if err := src.roll(ctx, tx, s, from, to); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO metrics_rollups (source, day)
			SELECT $1, d::date FROM generate_series($2::date, $3::date - 1, interval '1 day') d
			ON CONFLICT (source, day) DO UPDATE SET rolled_at = now()`, src.name, date(from), date(to))
		return err
	})
	if err == nil && backfill && !from.IsZero() {
		s.Log.Info("metrics back-filled", "source", src.name, "from", from.Format(time.DateOnly), "to", to.Add(-day).Format(time.DateOnly))
	}
	return err
}
