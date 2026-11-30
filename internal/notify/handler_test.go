package notify_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// An event with a handler is handed to it, not routed: nil delivers it, a
// RetryError retries after its delay, a PermanentError ends it as failed, a
// plain error retries with the backoff. What the handler writes commits with
// the event, unless it failed the transaction (then it is undone).
func TestHandler(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	if _, err := db.Exec(ctx, `CREATE TABLE handled (key text)`); err != nil {
		t.Fatal(err)
	}
	results := map[string]error{
		"ok":        nil,
		"retry":     notify.RetryAfter(7*time.Minute, errors.New("deferred")),
		"permanent": notify.Permanent(errors.New("refused")),
		"plain":     errors.New("down"),
		"broken":    nil, // fails the transaction
	}
	var calls []notify.Delivery
	d := &notify.Dispatcher{DB: db, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), BaseBackoff: 30 * time.Second,
		Handlers: map[string]notify.Handler{"test.work": func(ctx context.Context, tx pgx.Tx, dl notify.Delivery) error {
			calls = append(calls, dl)
			key := dl.Payload["case"].(string)
			if key == "broken" {
				_, _ = tx.Exec(ctx, `INSERT INTO handled VALUES ($1)`, key)
				_, err := tx.Exec(ctx, `SELECT 1/0`)
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO handled VALUES ($1)`, key); err != nil {
				return err
			}
			return results[key]
		}}}
	for k := range results {
		if err := notify.Emit(ctx, db, notify.Event{Type: "test.work", Key: "test.work:" + k, Payload: map[string]any{"case": k}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.DispatchOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 5 {
		t.Fatalf("%d calls", len(calls))
	}
	type row struct {
		outcome   string
		delivered bool
		attempts  int
		wait      float64
		handled   int
	}
	for k, want := range map[string]row{
		"ok":        {"delivered", true, 1, 0, 1},
		"retry":     {"", false, 1, 420, 1},
		"permanent": {"failed", true, 1, 0, 1},
		"plain":     {"", false, 1, 30, 1},
		"broken":    {"", false, 1, 30, 0},
	} {
		var got row
		if err := db.QueryRow(ctx, `SELECT outcome, delivered_at IS NOT NULL, attempts,
			CASE WHEN delivered_at IS NULL THEN round(extract(epoch FROM next_attempt_at - now())) ELSE 0 END,
			(SELECT count(*) FROM handled WHERE key = $2) FROM outbox WHERE idempotency_key = $1`, "test.work:"+k, k).
			Scan(&got.outcome, &got.delivered, &got.attempts, &got.wait, &got.handled); err != nil {
			t.Fatal(err)
		}
		if got.wait > want.wait-5 && got.wait <= want.wait+1 {
			got.wait = want.wait
		}
		if got != want {
			t.Errorf("%s: %+v, want %+v", k, got, want)
		}
	}
}
