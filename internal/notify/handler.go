package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/metrics"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Handler delivers one outbox event itself, for events that carry work
// rather than a message (a scheduled report's delivery: what to send, to
// whom, is in the payload and the handler's own tables).
//
// Handlers run apart from the message batches, one event at a time, and
// outside any transaction of the dispatcher (security review v0.6, finding
// 5): a slow mail server or Slack upload delays no alert. The dispatcher
// claims the event in a short transaction, which counts the attempt and
// leases the event for HandlerTimeout plus a margin (no other replica takes
// it meanwhile), then calls the handler, then records its result in another
// short transaction. The handler makes its own transactions, and keeps its
// network calls outside them. A crash before the result is recorded tries
// the event again once the lease ends.
//
// nil: delivered. *RetryError: try again after its delay. *PermanentError:
// give up, the event ends with outcome 'failed'. Any other error: try again
// with the dispatcher's backoff. After MaxHandlerAttempts the event ends
// with outcome 'failed' whatever the handler returns: Delivery.Last tells
// the handler that this attempt is the last, so that it can end its own
// state.
type Handler func(ctx context.Context, d Delivery) error

// Delivery is the event a handler gets.
type Delivery struct {
	Key       string
	EventType string
	Payload   map[string]any
	// Attempts is how many times the event was tried before.
	Attempts int
	// Last: this attempt is the last one; an error ends the event.
	Last      bool
	CreatedAt time.Time
}

// RetryError asks for another attempt after After.
type RetryError struct {
	After time.Duration
	Err   error
}

func (e *RetryError) Error() string { return e.Err.Error() }
func (e *RetryError) Unwrap() error { return e.Err }

// PermanentError ends the event: it is not tried again.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Permanent wraps err so that the event is not tried again.
func Permanent(err error) error { return &PermanentError{Err: err} }

// RetryAfter wraps err so that the event is tried again after d.
func RetryAfter(d time.Duration, err error) error { return &RetryError{After: d, Err: err} }

// handlerTypes are the event types that have a handler.
func (d *Dispatcher) handlerTypes() []string {
	out := []string{}
	for t := range d.Handlers {
		out = append(out, t)
	}
	return out
}

// HandleDue hands up to Batch due events that have a handler to it, one at
// a time. It returns the number of events handled.
func (d *Dispatcher) HandleDue(ctx context.Context) (int, error) {
	d.defaults()
	for n := 0; n < d.Batch; n++ {
		ok, err := d.HandleOnce(ctx)
		if err != nil || !ok {
			return n, err
		}
	}
	return d.Batch, nil
}

// claimed is an event leased to this dispatcher.
type claimed struct {
	outboxRow
	lease time.Time
}

// HandleOnce claims the next due event that has a handler, hands it to its
// handler and records the result. false: no event was due.
func (d *Dispatcher) HandleOnce(ctx context.Context) (bool, error) {
	d.defaults()
	if len(d.Handlers) == 0 {
		return false, nil
	}
	it, err := d.claim(ctx)
	if err != nil || it == nil {
		return false, err
	}
	h := d.Handlers[it.eventType]
	last := it.attempts+1 >= d.MaxHandlerAttempts
	hctx, cancel := context.WithTimeout(ctx, d.HandlerTimeout)
	start := time.Now()
	herr := h(hctx, Delivery{Key: it.key, EventType: it.eventType, Payload: it.payload, Attempts: it.attempts, Last: last, CreatedAt: it.createdAt})
	cancel()
	status := "ok"
	if herr != nil {
		status = "error"
	}
	metrics.NotificationSendDuration.WithLabelValues("handler", status).Observe(time.Since(start).Seconds())
	// The result is recorded even when ctx ends meanwhile (a shutdown): the
	// send happened.
	rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer rcancel()
	return true, d.record(rctx, it, herr, last)
}

// claim leases the next due event with a handler: its attempt counted
// before the handler runs, and its next attempt moved past the handler's
// timeout, so that no other replica takes it while it runs.
func (d *Dispatcher) claim(ctx context.Context) (*claimed, error) {
	var it *claimed
	err := store.Tx(ctx, d.DB, func(tx pgx.Tx) error {
		var c claimed
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT id, event_type, payload, channel_id, idempotency_key, attempts, created_at, delivered_channels
			FROM outbox WHERE delivered_at IS NULL AND next_attempt_at <= now() AND event_type = ANY($1)
			ORDER BY next_attempt_at, created_at LIMIT 1 FOR UPDATE SKIP LOCKED`, d.handlerTypes()).
			Scan(&c.id, &c.eventType, &raw, &c.channelID, &c.key, &c.attempts, &c.createdAt, &c.delivered)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		_ = json.Unmarshal(raw, &c.payload)
		lease := d.HandlerTimeout + time.Minute
		if err := tx.QueryRow(ctx, `UPDATE outbox SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => $2)
			WHERE id = $1 RETURNING next_attempt_at`, c.id, lease.Seconds()).Scan(&c.lease); err != nil {
			return err
		}
		it = &c
		return nil
	})
	return it, err
}

// record ends or reschedules a claimed event by its handler's result. The
// lease is the claim's token: an event whose lease ended and that another
// dispatcher claimed again is left to it.
func (d *Dispatcher) record(ctx context.Context, it *claimed, herr error, last bool) error {
	var perm *PermanentError
	var retry *RetryError
	var sql string
	args := []any{it.id, it.lease}
	switch {
	case herr == nil:
		metrics.NotificationDeliveries.WithLabelValues("delivered").Inc()
		sql = `UPDATE outbox SET delivered_at = now(), outcome = 'delivered', last_error = '' WHERE id = $1 AND next_attempt_at = $2 AND delivered_at IS NULL`
	case errors.As(herr, &perm) || last:
		if !errors.As(herr, &perm) {
			herr = fmt.Errorf("gave up after %d attempts: %w", it.attempts+1, herr)
		}
		metrics.NotificationDeliveries.WithLabelValues("failed").Inc()
		d.Log.Warn("notification handler gave up", "event", it.eventType, "key", it.key, "err", sanitizeError(herr.Error()))
		sql = `UPDATE outbox SET delivered_at = now(), outcome = 'failed', last_error = $3 WHERE id = $1 AND next_attempt_at = $2 AND delivered_at IS NULL`
		args = append(args, sanitizeError(herr.Error()))
	default:
		delay := d.Backoff(it.attempts + 1)
		if errors.As(herr, &retry) {
			delay = retry.After
		}
		metrics.NotificationDeliveries.WithLabelValues("retry").Inc()
		d.Log.Warn("notification handler failed; will retry", "event", it.eventType, "key", it.key, "attempts", it.attempts+1,
			"retry_in", delay.String(), "err", sanitizeError(herr.Error()))
		sql = `UPDATE outbox SET next_attempt_at = now() + make_interval(secs => $3), last_error = $4
			WHERE id = $1 AND next_attempt_at = $2 AND delivered_at IS NULL`
		args = append(args, delay.Seconds(), sanitizeError(herr.Error()))
	}
	tag, err := d.DB.Exec(ctx, sql, args...)
	if err == nil && tag.RowsAffected() == 0 {
		d.Log.Warn("notification handler outlived its lease; its result is not recorded", "event", it.eventType, "key", it.key)
	}
	return err
}
