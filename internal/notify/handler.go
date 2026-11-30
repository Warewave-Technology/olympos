package notify

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/metrics"
)

// Handler delivers one outbox event itself, for events that carry work
// rather than a message (a scheduled report's delivery: what to send, to
// whom, is in the payload and the handler's own tables). It runs in the
// dispatcher's transaction, which holds the event's row, after a savepoint:
// what it writes commits with the event's new state, whatever it returns,
// unless it failed the transaction (then it is rolled back to the savepoint
// and the event is retried with the backoff). It must not commit or roll
// back tx.
//
// nil: delivered. *RetryError: try again after its delay. *PermanentError:
// give up, the event ends with outcome 'failed'. Any other error: try again
// with the dispatcher's backoff, without limit.
type Handler func(ctx context.Context, tx pgx.Tx, d Delivery) error

// Delivery is the event a handler gets.
type Delivery struct {
	Key       string
	EventType string
	Payload   map[string]any
	// Attempts is how many times the event was tried before.
	Attempts  int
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

func (d *Dispatcher) handle(ctx context.Context, tx pgx.Tx, it outboxRow, h Handler) error {
	if _, err := tx.Exec(ctx, `SAVEPOINT olympos_handler`); err != nil {
		return err
	}
	hctx, cancel := context.WithTimeout(ctx, d.HandlerTimeout)
	start := time.Now()
	herr := h(hctx, tx, Delivery{Key: it.key, EventType: it.eventType, Payload: it.payload, Attempts: it.attempts, CreatedAt: it.createdAt})
	cancel()
	status := "ok"
	if herr != nil {
		status = "error"
	}
	metrics.NotificationSendDuration.WithLabelValues("handler", status).Observe(time.Since(start).Seconds())
	if _, cerr := tx.Exec(ctx, `RELEASE SAVEPOINT olympos_handler`); cerr != nil {
		// The handler's statements failed the transaction: undo them, so the
		// event's row can still be updated, and try again.
		if _, rerr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT olympos_handler`); rerr != nil {
			return errors.Join(cerr, rerr)
		}
		// A plain error: retried with the backoff, whatever the handler said.
		herr = fmt.Errorf("handler transaction: %v (handler: %v)", cerr, herr)
	}
	var perm *PermanentError
	var retry *RetryError
	switch {
	case herr == nil:
		metrics.NotificationDeliveries.WithLabelValues("delivered").Inc()
		_, err := tx.Exec(ctx, `UPDATE outbox SET delivered_at = now(), outcome = 'delivered', attempts = attempts + 1, last_error = ''
			WHERE id = $1`, it.id)
		return err
	case errors.As(herr, &perm):
		metrics.NotificationDeliveries.WithLabelValues("failed").Inc()
		d.Log.Warn("notification handler gave up", "event", it.eventType, "key", it.key, "err", sanitizeError(herr.Error()))
		_, err := tx.Exec(ctx, `UPDATE outbox SET delivered_at = now(), outcome = 'failed', attempts = attempts + 1, last_error = $2
			WHERE id = $1`, it.id, sanitizeError(herr.Error()))
		return err
	}
	delay := d.Backoff(it.attempts + 1)
	if errors.As(herr, &retry) {
		delay = retry.After
	}
	metrics.NotificationDeliveries.WithLabelValues("retry").Inc()
	d.Log.Warn("notification handler failed; will retry", "event", it.eventType, "key", it.key, "attempts", it.attempts+1,
		"retry_in", delay.String(), "err", sanitizeError(herr.Error()))
	_, err := tx.Exec(ctx, `UPDATE outbox SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => $2), last_error = $3
		WHERE id = $1`, it.id, delay.Seconds(), sanitizeError(herr.Error()))
	return err
}
