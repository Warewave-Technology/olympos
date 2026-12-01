package notify_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// An event with a handler is handed to it, not routed: nil delivers it, a
// RetryError retries after its delay, a PermanentError ends it as failed, a
// plain error retries with the backoff, and after MaxHandlerAttempts the
// event fails whatever the handler says. The attempt is counted when the
// event is claimed, before the handler runs.
func TestHandler(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	results := map[string]error{
		"ok":        nil,
		"retry":     notify.RetryAfter(7*time.Minute, errors.New("deferred")),
		"permanent": notify.Permanent(errors.New("refused")),
		"plain":     errors.New("down"),
		"last":      errors.New("still down"),
	}
	var mu sync.Mutex
	calls := map[string]notify.Delivery{}
	d := &notify.Dispatcher{DB: db, Log: quiet, BaseBackoff: 30 * time.Second, MaxHandlerAttempts: 3,
		Handlers: map[string]notify.Handler{"test.work": func(ctx context.Context, dl notify.Delivery) error {
			key := dl.Payload["case"].(string)
			mu.Lock()
			calls[key] = dl
			mu.Unlock()
			// Claimed: counted, and leased past the handler's timeout.
			if s := state(t, db, "test.work:"+key); s.Attempts != dl.Attempts+1 || s.DueIn < 3*time.Minute {
				t.Errorf("%s: claimed as %+v", key, s)
			}
			return results[key]
		}}}
	for k := range results {
		emit(t, db, notify.Event{Type: "test.work", Key: "test.work:" + k, Payload: map[string]any{"case": k}})
	}
	if _, err := db.Exec(ctx, `UPDATE outbox SET attempts = 2 WHERE idempotency_key = 'test.work:last'`); err != nil {
		t.Fatal(err)
	}
	// The message batches leave them alone.
	if n, err := d.DispatchOnce(ctx); err != nil || n != 0 || len(calls) != 0 {
		t.Fatalf("DispatchOnce took %d handler events (%v)", n, err)
	}
	if n, err := d.HandleDue(ctx); err != nil || n != 5 {
		t.Fatalf("HandleDue: %d %v", n, err)
	}
	if !calls["last"].Last || calls["ok"].Last || calls["last"].Attempts != 2 {
		t.Fatalf("calls %+v", calls)
	}
	for k, want := range map[string]outboxState{
		"ok":        {Delivered: true, Outcome: "delivered", Attempts: 1},
		"retry":     {Outcome: "", Attempts: 1, DueIn: 7 * time.Minute},
		"permanent": {Delivered: true, Outcome: "failed", Attempts: 1},
		"plain":     {Outcome: "", Attempts: 1, DueIn: 30 * time.Second},
		"last":      {Delivered: true, Outcome: "failed", Attempts: 3},
	} {
		got := state(t, db, "test.work:"+k)
		if got.Delivered || want.Delivered {
			got.DueIn = 0
		} else if got.DueIn > want.DueIn-5*time.Second && got.DueIn <= want.DueIn+time.Second {
			got.DueIn = want.DueIn
		}
		got.LastError, got.Channels = "", nil
		if got.Delivered != want.Delivered || got.Outcome != want.Outcome || got.Attempts != want.Attempts || got.DueIn != want.DueIn {
			t.Errorf("%s: %+v, want %+v", k, got, want)
		}
	}
	if s := state(t, db, "test.work:last"); s.LastError != "gave up after 3 attempts: still down" {
		t.Errorf("last: %q", s.LastError)
	}
	if n, _ := d.HandleDue(ctx); n != 0 {
		t.Fatalf("handled again: %d", n)
	}
}

// A slow handler delays no alert: while it runs, no transaction of the
// dispatcher holds its event, the alert is delivered, and a second
// dispatcher (another replica) does not take the leased event.
func TestSlowHandlerDelaysNoAlert(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	ch := mkChannel(t, db, "#ops")
	route(t, db, notify.BackupFailed, ch)
	sink := &fakeSink{}
	started, release := make(chan struct{}), make(chan struct{})
	var calls int
	var mu sync.Mutex
	h := func(ctx context.Context, dl notify.Delivery) error {
		mu.Lock()
		calls++
		mu.Unlock()
		close(started)
		<-release
		return nil
	}
	newDispatcher := func() *notify.Dispatcher {
		return &notify.Dispatcher{DB: db, Log: quiet, Sinks: map[string]notify.Sink{"slack": sink}, Handlers: map[string]notify.Handler{"test.slow": h}}
	}
	emit(t, db, notify.Event{Type: "test.slow", Key: "test.slow:1"})
	emit(t, db, notify.Event{Type: notify.BackupFailed, Key: "k-alert", Title: "backup failed"})
	done := make(chan error, 1)
	go func() {
		_, err := newDispatcher().HandleDue(ctx)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the handler did not start within 10s")
	}
	// The event's row is not locked by an open transaction.
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM outbox WHERE idempotency_key = 'test.slow:1' FOR UPDATE NOWAIT`); err != nil {
		t.Errorf("the handler's event is locked while it runs: %v", err)
	}
	_ = tx.Rollback(ctx)
	other := newDispatcher()
	if n, err := other.DispatchOnce(ctx); err != nil || n != 1 || len(sink.all()) != 1 {
		t.Errorf("the alert waited for the handler: %d %v", n, err)
	}
	if n, err := other.HandleDue(ctx); err != nil || n != 0 {
		t.Errorf("another replica took the leased event: %d %v", n, err)
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the handler did not end within 10s")
	}
	if s := state(t, db, "test.slow:1"); !s.Delivered || s.Outcome != "delivered" || calls != 1 {
		t.Fatalf("after the handler: %+v, %d calls", s, calls)
	}
}
