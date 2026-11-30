package reports

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

const (
	// SchedulerInterval is how often the leader of LockReportsScheduler
	// looks for due reports. The first look is at leadership, so the runs
	// missed while the server was down are made on start.
	SchedulerInterval = time.Minute
	// LateAfter: a run made more than this after its send time is late.
	LateAfter = 10 * time.Minute
	// DataReady is how long after a period's last UTC day ends its snapshot
	// waits: the rollup has rolled the day and taken the state snapshots by
	// then (Settle, then at most one RollupInterval).
	DataReady = Settle + RollupInterval
	// MaxAttempts is how often a run's snapshot is tried before the run
	// fails.
	MaxAttempts = 5
)

// Scheduler makes the runs of the report definitions.
type Scheduler struct {
	DB  *store.DB
	Log *slog.Logger
	// Now is the clock (time.Now when nil).
	Now func() time.Time
	// Archive signs and archives the generated runs (archive.go); nil:
	// nothing is archived.
	Archive *Archiver
	// Deliver queues the delivery of the archived runs (deliver.go); nil:
	// nothing is delivered.
	Deliver *Deliverer
	// Issuer is the install's sign-in mode's issuer (authz.EntraIssuer or
	// authz.IssuerLocal): a run is made only while the definition's owner,
	// in that mode, holds report-admin over its scope (scope.go).
	Issuer string
}

func (s *Scheduler) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Run is the leader loop.
func (s *Scheduler) Run(ctx context.Context) {
	schedule.RunLeader(ctx, s.DB, schedule.LockReportsScheduler, SchedulerInterval, s.Log.With("loop", "reports-scheduler"), s.Tick)
}

// Tick is one pass: queue the runs that are due, collect the snapshots
// whose data is ready, archive the generated runs, then queue the delivery
// of the archived ones.
func (s *Scheduler) Tick(ctx context.Context) error {
	now := s.now()
	err := errors.Join(s.queue(ctx, now), s.generate(ctx, now))
	if s.Archive != nil {
		err = errors.Join(err, s.Archive.Tick(ctx))
	}
	if s.Deliver != nil {
		err = errors.Join(err, s.Deliver.Queue(ctx))
	}
	return err
}

// queue makes a run, status queued, for each period of an enabled
// definition whose send time has come: from its last run's period, or from
// schedule_from, but no further back than metrics_daily keeps. A run made
// more than LateAfter after its send time (the server was down) is late.
func (s *Scheduler) queue(ctx context.Context, now time.Time) error {
	rows, err := s.DB.Query(ctx, `SELECT `+definitionColumns+`,
		(SELECT max(r.send_at) FROM report_runs r WHERE r.definition_id = d.id)
		FROM report_definitions d WHERE d.enabled AND d.deleted_at IS NULL ORDER BY d.id`)
	if err != nil {
		return err
	}
	type due struct {
		def  *Definition
		last *time.Time
	}
	var defs []due
	for rows.Next() {
		var last *time.Time
		var dd due
		d, err := scanDefinition(scanTail{rows, &last})
		if err != nil {
			s.Log.Error("report definition skipped", "err", err)
			continue
		}
		dd.def, dd.last = d, last
		defs = append(defs, dd)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	floor := now.AddDate(0, -RetentionMonths, 0)
	var errs []error
	for _, d := range defs {
		from := d.def.ScheduleFrom
		if d.last != nil && d.last.Add(time.Second).After(from) {
			from = d.last.Add(time.Second)
		}
		if from.Before(floor) {
			from = floor
		}
		for _, p := range d.def.Schedule.Due(from, now) {
			at := d.def.Schedule.SendAt(p)
			late := now.Sub(at) > LateAfter
			tag, err := s.DB.Exec(ctx, `INSERT INTO report_runs (definition_id, period_start, period_end, send_at, late)
				VALUES ($1, $2, $3, $4, $5) ON CONFLICT (definition_id, period_start) DO NOTHING`,
				d.def.ID, p.Start.Format(time.DateOnly), p.Last().Format(time.DateOnly), at, late)
			if err != nil {
				errs = append(errs, fmt.Errorf("definition %s: %w", d.def.ID, err))
				break
			}
			if tag.RowsAffected() > 0 && late {
				s.Log.Warn("report run made late", "definition_id", d.def.ID, "period_start", p.Start.Format(time.DateOnly),
					"send_at", at.UTC().Format(time.RFC3339))
			}
		}
	}
	return errors.Join(errs...)
}

// scanTail scans a definition row followed by more columns.
type scanTail struct {
	rows pgx.Rows
	tail any
}

func (t scanTail) Scan(dest ...any) error { return t.rows.Scan(append(dest, t.tail)...) }

// generate collects the snapshot of each queued run whose data is ready,
// oldest first.
func (s *Scheduler) generate(ctx context.Context, now time.Time) error {
	rows, err := s.DB.Query(ctx, `SELECT r.id, r.definition_id, r.period_start, r.period_end, r.send_at, r.late, r.attempts
		FROM report_runs r JOIN report_definitions d ON d.id = r.definition_id
		WHERE r.status = 'queued' ORDER BY r.send_at, r.id LIMIT 50`)
	if err != nil {
		return err
	}
	type queued struct {
		run      Run
		def      uuid.UUID
		start    time.Time
		last     time.Time
		attempts int
	}
	var list []queued
	for rows.Next() {
		var q queued
		if err := rows.Scan(&q.run.ID, &q.def, &q.start, &q.last, &q.run.SendAt, &q.run.Late, &q.attempts); err != nil {
			rows.Close()
			return err
		}
		list = append(list, q)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, q := range list {
		if q.attempts >= MaxAttempts {
			// Every attempt was counted before its collection, and none
			// ended: the server stopped while collecting (out of memory,
			// say), so another try would stop it again.
			if _, err := s.DB.Exec(ctx, `UPDATE report_runs SET status = 'failed', error = $2 WHERE id = $1 AND status = 'queued'`,
				q.run.ID, fmt.Sprintf("the snapshot was not collected: the server stopped during each of %d attempts", q.attempts)); err != nil {
				errs = append(errs, err)
			}
			s.Log.Error("report run failed: the server stopped during each collection", "run_id", q.run.ID, "attempts", q.attempts)
			continue
		}
		counted := false
		def, err := LoadDefinition(ctx, s.DB, q.def)
		if err == nil {
			// The stored period, whatever the definition's cadence is now.
			loc := def.Schedule.Location
			q.run.Period = LocalPeriod{
				Start: time.Date(q.start.Year(), q.start.Month(), q.start.Day(), 0, 0, 0, 0, loc),
				End:   time.Date(q.last.Year(), q.last.Month(), q.last.Day()+1, 0, 0, 0, 0, loc),
			}
			if now.Before(ReadyAt(q.run)) {
				continue
			}
			refused, rerr := s.refuse(ctx, def, q.run)
			if refused {
				if rerr != nil {
					errs = append(errs, fmt.Errorf("report run %s: %w", q.run.ID, rerr))
				}
				continue
			}
			err = rerr
			if err == nil {
				// The attempt is counted before collecting: a collection
				// that stops the server still counts.
				if _, err = s.DB.Exec(ctx, `UPDATE report_runs SET attempts = attempts + 1 WHERE id = $1 AND status = 'queued'`, q.run.ID); err == nil {
					counted = true
					err = s.generateRun(ctx, def, q.run, now)
				}
			}
		}
		if err == nil {
			continue
		}
		errs = append(errs, fmt.Errorf("report run %s: %w", q.run.ID, err))
		status := "queued"
		if q.attempts+1 >= MaxAttempts {
			status = "failed"
		}
		msg := err.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		inc := 1
		if counted {
			inc = 0
		}
		if _, uerr := s.DB.Exec(ctx, `UPDATE report_runs SET attempts = attempts + $4, error = $2, status = $3 WHERE id = $1`,
			q.run.ID, msg, status, inc); uerr != nil {
			errs = append(errs, uerr)
		}
	}
	return errors.Join(errs...)
}

// refuse fails a run at once, with report.scope_refused, when the
// definition's owner no longer holds report-admin over its scope: a report
// that silently covered fewer clusters would read as complete, and one that
// covered them all would show data outside anyone's grant. The definition
// stays enabled; the next period's run is made once someone with the scope
// saves it (and so becomes its owner) or the owner's grant is back.
func (s *Scheduler) refuse(ctx context.Context, def *Definition, run Run) (bool, error) {
	msg, err := OwnerRefusal(ctx, s.DB, def.Owner, s.Issuer, def.ScopeSelector)
	if err != nil || msg == "" {
		return false, err
	}
	period := run.Period.Start.Format(time.DateOnly) + " – " + run.Period.Last().Format(time.DateOnly)
	err = store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE report_runs SET status = 'failed', attempts = attempts + 1, error = $2 WHERE id = $1 AND status = 'queued'`,
			run.ID, clip(msg, 500))
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return notify.Emit(ctx, tx, notify.Event{
			Type:  notify.ReportScopeRefused,
			Key:   notify.ReportScopeRefused + ":" + run.ID.String(),
			Title: "A report was not made: " + def.Name + ", " + period,
			Link:  "/reports?definition=" + def.ID.String(),
			Fields: map[string]string{
				"report": def.Name,
				"period": period,
				"scope":  def.ScopeSelector,
				"reason": "whoever saved the definition last no longer holds report-admin over its scope",
			},
			Payload: map[string]any{"run_id": run.ID.String(), "definition_id": def.ID.String()},
		})
	})
	if err != nil {
		return true, err
	}
	s.Log.Warn("report run refused: the owner's scope", "run_id", run.ID, "definition_id", def.ID, "reason", msg)
	return true, nil
}

// ReadyAt is when a run's snapshot can be collected: at its send time, but
// not before its last UTC day is rolled up.
func ReadyAt(r Run) time.Time {
	ready := r.Period.UTC().End.Add(DataReady)
	if r.SendAt.After(ready) {
		return r.SendAt
	}
	return ready
}

// generateRun collects and stores a run's snapshot. The collector reads in
// one repeatable-read transaction, so the snapshot is of one moment.
func (s *Scheduler) generateRun(ctx context.Context, def *Definition, run Run, now time.Time) error {
	tx, err := s.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	snap, err := Collect(ctx, tx, def, run, now)
	_ = tx.Rollback(ctx)
	if err != nil {
		return err
	}
	data, err := snap.Encode()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	_, err = s.DB.Exec(ctx, `UPDATE report_runs SET status = 'generated', snapshot = $2, data_sha256 = $3, template_version = $4,
		generated_at = $5, error = '' WHERE id = $1 AND status = 'queued'`,
		run.ID, data, hex.EncodeToString(sum[:]), snap.TemplateVersion, now)
	if err == nil {
		s.Log.Info("report snapshot generated", "run_id", run.ID, "definition_id", def.ID, "period_start", run.Period.Start.Format(time.DateOnly),
			"late", run.Late)
	}
	return err
}

// RenderRun renders a run's stored snapshot as HTML: what the UI view and
// the email show (milestones F and G), from the snapshot only.
func RenderRun(ctx context.Context, q store.Querier, runID uuid.UUID) ([]byte, error) {
	var raw []byte
	if err := q.QueryRow(ctx, `SELECT snapshot FROM report_runs WHERE id = $1 AND snapshot IS NOT NULL`, runID).Scan(&raw); err != nil {
		return nil, err
	}
	snap, err := DecodeSnapshot(raw)
	if err != nil {
		return nil, err
	}
	return RenderHTML(snap)
}
