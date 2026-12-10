package gateway_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"

	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/restore"
)

// What the server takes from a runner is bounded (findings 8 and 9 of the
// v0.7 security review).

// eventsOf counts the restore_runner.duplicate_connection events about the
// runner.
func (e *env) eventsOf(t *testing.T, id uuid.UUID) int {
	t.Helper()
	var n int
	if err := e.gw.DB.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE event_type = $1
		AND payload::text LIKE '%' || (SELECT name FROM restore_runners WHERE id = $2) || '%'`, notify.RestoreRunnerDuplicate, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// refusedRows counts the runner's restore_runner.duplicate_connection rows
// that refused why.
func (e *env) refusedRows(t *testing.T, id uuid.UUID, why gateway.RunnerRefusal) int {
	t.Helper()
	var n int
	if err := e.gw.DB.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE object_type = 'restore_runner'
		AND object_id = $1 AND action = 'restore_runner.duplicate_connection' AND details->>'refused' = $2`, id.String(), string(why)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// ageRunnerRecords makes the runner's activity rows, and its last alert,
// older than the throttle (the activity log is append-only, so its trigger
// is off for the update; each test has its own database).
func (e *env) ageRunnerRecords(t *testing.T, id uuid.UUID, by time.Duration) {
	t.Helper()
	ctx := context.Background()
	ago := fmt.Sprintf("%d seconds", int(by.Seconds()))
	for _, q := range []string{
		`ALTER TABLE activity_log DISABLE TRIGGER activity_log_append_only`,
		`UPDATE activity_log SET at = at - '` + ago + `'::interval WHERE object_type = 'restore_runner' AND object_id = '` + id.String() + `'`,
		`ALTER TABLE activity_log ENABLE TRIGGER activity_log_append_only`,
		`UPDATE restore_runners SET duplicate_alerted_at = duplicate_alerted_at - '` + ago + `'::interval WHERE id = '` + id.String() + `'`,
	} {
		if _, err := e.gw.DB.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// A refused use of a runner's identity writes its activity row at most once
// per 30 minutes per runner and kind of refusal, like the event; the server
// log has every one. The first refusal of each kind writes its row and
// raises its event, a second of another kind writes its own row, and once
// the 30 minutes are over a refusal is recorded again.
func TestRefusalRowsThrottled(t *testing.T) {
	e := start(t)
	e.runnerService(t)
	other := e.otherHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	online := func() (uuid.UUID, *fakeRunner, func() error, func() error) {
		id, cert := e.enrolledRunner(t)
		r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
		if err != nil {
			t.Fatal(err)
		}
		waitRunner(t, e.gw, id)
		second := func() error { return refusedRunner(t, e.dialRunnerAt(t, other, cert)) }
		renew := func() error { _, err := e.renewRunner(t, cert); return err }
		return id, r, second, renew
	}
	twice := func(what string, id uuid.UUID, why gateway.RunnerRefusal, refuse func() error, code codes.Code) {
		t.Helper()
		for i := range 2 {
			wantCode(t, fmt.Sprintf("%s (%d)", what, i+1), refuse(), code)
			if rows, events := e.refusedRows(t, id, why), e.eventsOf(t, id); rows != 1 || events != 1 {
				t.Fatalf("%s (%d): %d rows and %d events, want 1 and 1", what, i+1, rows, events)
			}
		}
	}

	// A second connection from another host.
	a, ra, secondA, renewA := online()
	twice("second stream from another host", a, gateway.RefusedSecondStream, secondA, codes.AlreadyExists)

	// A renewal while the runner is connected.
	b, rb, _, renewB := online()
	twice("renewal while connected", b, gateway.RefusedRenewal, renewB, codes.PermissionDenied)

	// A superseded certificate: a copy renewed while the runner was offline
	// and connected; the runner's certificate is refused on every call.
	c, first := e.enrolledRunner(t)
	renewed, err := e.renewRunner(t, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connectRunner(t, ctx, e.dialRunner(t, renewed)); err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, c)
	calls := 0
	twice("superseded certificate", c, gateway.RefusedSuperseded, func() error {
		calls++
		if calls == 1 {
			return refusedRunner(t, e.dialRunner(t, first))
		}
		_, err := e.renewRunner(t, first)
		return err
	}, codes.PermissionDenied)

	// From outside the runner's source network (no event for this one):
	// a Connect and a renewal, one row.
	d, cert := e.enrolledRunner(t)
	if _, err := e.gw.DB.Exec(ctx, `UPDATE restore_runners SET source_cidr = '10.99.0.0/16' WHERE id = $1`, d); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "Connect from outside the network", refusedRunner(t, e.dialRunner(t, cert)), codes.PermissionDenied)
	_, err = e.renewRunner(t, cert)
	wantCode(t, "RenewCert from outside the network", err, codes.PermissionDenied)
	if n := e.runnerActivity(t, d, "restore_runner.refused"); n != 1 {
		t.Fatalf("restore_runner.refused rows: %d, want 1", n)
	}

	// Another kind on runner a: its own row; the event is throttled per
	// runner.
	wantCode(t, "renewal while connected, runner a", renewA(), codes.PermissionDenied)
	if rows, events := e.refusedRows(t, a, gateway.RefusedRenewal), e.eventsOf(t, a); rows != 1 || events != 1 {
		t.Fatalf("another kind: %d rows and %d events, want 1 and 1", rows, events)
	}

	// 30 minutes later, recorded again, with the event.
	e.ageRunnerRecords(t, a, 31*time.Minute)
	wantCode(t, "second stream, 31 minutes later", secondA(), codes.AlreadyExists)
	if rows, events := e.refusedRows(t, a, gateway.RefusedSecondStream), e.eventsOf(t, a); rows != 2 || events != 2 {
		t.Fatalf("31 minutes later: %d rows and %d events, want 2 and 2", rows, events)
	}
	e.ageRunnerRecords(t, d, 31*time.Minute)
	wantCode(t, "Connect from outside the network, 31 minutes later", refusedRunner(t, e.dialRunner(t, cert)), codes.PermissionDenied)
	if n := e.runnerActivity(t, d, "restore_runner.refused"); n != 2 {
		t.Fatalf("restore_runner.refused rows 31 minutes later: %d, want 2", n)
	}

	// The refusals changed nothing for the runners that are connected.
	e.stillServed(t, ra, a)
	e.stillServed(t, rb, b)
}

// unknownRunner is a runner stream whose run hooks hold no run but
// "sentinel", whose messages a test waits for: the gateway handles a
// stream's messages in order.
type unknownRunner struct {
	sentinel chan struct{}
}

func (u *unknownRunner) held(runID string) bool {
	if runID == "sentinel" {
		u.sentinel <- struct{}{}
		return true
	}
	return false
}

func (u *unknownRunner) install(h *gateway.RunnerHooks) {
	h.Ready = func(_ context.Context, _ uuid.UUID, m *pb.ServerReady) bool { return u.held(m.RunId) }
	h.Failed = func(_ context.Context, _ uuid.UUID, m *pb.ServerFailed) bool { return u.held(m.RunId) }
	h.Removed = func(_ context.Context, _ uuid.UUID, m *pb.ServerRemoved) bool { return u.held(m.RunId) }
}

// aboutUnknownRun is the i-th of a mix of messages about runs and tunnels
// the server does not hold.
func aboutUnknownRun(i int) *pb.RunnerMessage {
	id := fmt.Sprintf("not-held-%d", i)
	switch i % 4 {
	case 0:
		return &pb.RunnerMessage{Msg: &pb.RunnerMessage_Ready{Ready: &pb.ServerReady{RunId: id}}}
	case 1:
		return &pb.RunnerMessage{Msg: &pb.RunnerMessage_Failed{Failed: &pb.ServerFailed{RunId: id, Code: "internal"}}}
	case 2:
		return &pb.RunnerMessage{Msg: &pb.RunnerMessage_Removed{Removed: &pb.ServerRemoved{RunId: id}}}
	}
	return &pb.RunnerMessage{Msg: &pb.RunnerMessage_TunnelRejected{TunnelRejected: &pb.TunnelRejected{TunnelId: id, Reason: "no such run"}}}
}

// sendAll sends msgs on the runner's stream, then the sentinel, and waits
// until the server handled them.
func (u *unknownRunner) sendAll(t *testing.T, r *fakeRunner, msgs ...*pb.RunnerMessage) {
	t.Helper()
	for _, m := range append(msgs, &pb.RunnerMessage{Msg: &pb.RunnerMessage_Ready{Ready: &pb.ServerReady{RunId: "sentinel"}}}) {
		if err := r.st.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-u.sentinel:
	case err := <-r.done:
		t.Fatalf("the runner's stream ended: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not handle the messages")
	}
}

// A runner that sends more than 30 messages in a minute about runs or
// tunnels the server does not hold for it (unknown, another runner's, or
// finished) loses its stream, with a warning and an activity row at most
// once per 30 minutes. Messages about its own runs do not count. It may
// connect again, and starts afresh.
func TestStreamDroppedOnMessageFlood(t *testing.T) {
	e := start(t)
	var logBuf syncBuffer
	e.gw.Log = slog.New(slog.NewTextHandler(&logBuf, nil))
	u := &unknownRunner{sentinel: make(chan struct{}, 1)}
	u.install(&e.gw.RunnerHooks)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)

	for round := range 2 {
		r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
		if err != nil {
			t.Fatal(err)
		}
		waitRunner(t, e.gw, id)
		// Its own runs: any number.
		for range 2 * gateway.UnknownRunLimit {
			u.sendAll(t, r)
		}
		// Up to the limit: ignored, and the stream stays.
		var flood []*pb.RunnerMessage
		for i := range gateway.UnknownRunLimit {
			flood = append(flood, aboutUnknownRun(i))
		}
		u.sendAll(t, r, flood...)
		if !e.gw.RunnerConnected(id) {
			t.Fatalf("round %d: stream dropped at the limit", round)
		}
		// One more: the stream goes.
		if err := r.st.Send(aboutUnknownRun(gateway.UnknownRunLimit)); err != nil {
			t.Fatal(err)
		}
		wantCode(t, fmt.Sprintf("round %d: stream past the limit", round), r.ended(t), codes.ResourceExhausted)
		if n := e.runnerActivity(t, id, "restore_runner.stream_dropped"); n != 1 {
			t.Fatalf("round %d: %d restore_runner.stream_dropped rows, want 1", round, n)
		}
		if n := strings.Count(logBuf.String(), "runner sent too many messages about runs it does not hold"); n != round+1 {
			t.Fatalf("round %d: %d warnings, want %d:\n%s", round, n, round+1, logBuf.String())
		}
	}
}

// Every message about a run or a tunnel counts toward a ceiling of 300 a
// minute per stream, expected or not; past it the stream is dropped, with a
// reason that names the ceiling.
func TestStreamDroppedAtRunMessageCeiling(t *testing.T) {
	e := start(t)
	var logBuf syncBuffer
	e.gw.Log = slog.New(slog.NewTextHandler(&logBuf, nil))
	u := &unknownRunner{sentinel: make(chan struct{}, 1)}
	u.install(&e.gw.RunnerHooks)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	// The sentinel is expected: each sendAll is one message.
	for range gateway.RunMessageCeiling {
		u.sendAll(t, r)
	}
	if !e.gw.RunnerConnected(id) {
		t.Fatal("stream dropped at the ceiling")
	}
	if err := r.st.Send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_Ready{Ready: &pb.ServerReady{RunId: "sentinel"}}}); err != nil {
		t.Fatal(err)
	}
	err = r.ended(t)
	wantCode(t, "stream past the ceiling", err, codes.ResourceExhausted)
	if !strings.Contains(err.Error(), "300") {
		t.Fatalf("the reason does not name the ceiling: %v", err)
	}
	var reason string
	if err := e.gw.DB.QueryRow(ctx, `SELECT details->>'reason' FROM activity_log WHERE object_id = $1 AND action = 'restore_runner.stream_dropped'`,
		id.String()).Scan(&reason); err != nil || reason != "run_message_ceiling" {
		t.Fatalf("row reason %q %v", reason, err)
	}
	if !strings.Contains(logBuf.String(), "more than 300 messages about runs in a minute") {
		t.Fatalf("no warning:\n%s", logBuf.String())
	}
}

// Through the restore tests' own hooks: a runner that reconnects and sweeps
// 40 leftovers the server does not attribute to it, removed, keeps its
// stream; 31 removals of such runs that failed drop it.
func TestReconnectSweepNotDropped(t *testing.T) {
	e := start(t)
	restore.InstallTestHooks(&e.gw.RunnerHooks, e.gw.DB, &restore.RunEvents{}, slog.New(slog.DiscardHandler))
	handled := make(chan bool, 128)
	removed := e.gw.RunnerHooks.Removed
	e.gw.RunnerHooks.Removed = func(ctx context.Context, id uuid.UUID, m *pb.ServerRemoved) bool {
		ok := removed(ctx, id, m)
		handled <- ok
		return ok
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, cert := e.enrolledRunner(t)
	r, err := connectRunner(t, ctx, e.dialRunner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	waitRunner(t, e.gw, id)
	send := func(n int, code string) {
		t.Helper()
		for range n {
			if err := r.st.Send(&pb.RunnerMessage{Msg: &pb.RunnerMessage_Removed{Removed: &pb.ServerRemoved{RunId: uuid.NewString(),
				ErrorCode: code}}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	send(40, "")
	for i := range 40 {
		select {
		case ok := <-handled:
			if !ok {
				t.Fatalf("removal %d not expected", i+1)
			}
		case err := <-r.done:
			t.Fatalf("stream ended during the sweep: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("the sweep was not handled")
		}
	}
	if !e.gw.RunnerConnected(id) {
		t.Fatal("stream dropped by the sweep")
	}
	send(gateway.UnknownRunLimit+1, "remove_failed")
	wantCode(t, "31 failed removals of unknown runs", r.ended(t), codes.ResourceExhausted)
}
