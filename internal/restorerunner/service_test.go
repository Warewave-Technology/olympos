package restorerunner_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type svcEnv struct {
	t  *testing.T
	db *store.DB
	gw *gateway.Gateway
}

func newSvcEnv(t *testing.T) *svcEnv {
	t.Helper()
	db := testutil.DB(t)
	return &svcEnv{t: t, db: db, gw: gateway.New(db, pki.NewForTest(), quiet)}
}

// service returns a service of replica with its hooks.
func (e *svcEnv) service(replica string) (*restorerunner.Service, *gateway.RunnerHooks) {
	s := &restorerunner.Service{DB: e.db, Gateway: e.gw, Log: quiet, OfflineAlertAfter: 5 * time.Minute, Replica: replica}
	h := &gateway.RunnerHooks{}
	s.InstallHooks(h)
	return s, h
}

func (e *svcEnv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.db.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func (e *svcEnv) str(sql string, args ...any) string {
	e.t.Helper()
	var s string
	if err := e.db.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return s
}

func (e *svcEnv) runner(name, status string) uuid.UUID {
	e.t.Helper()
	var id uuid.UUID
	if err := e.db.QueryRow(context.Background(), `INSERT INTO restore_runners (name, status, cert_serial, last_seen_at)
		VALUES ($1, $2, 'serial-1', now()) RETURNING id`, name, status).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *svcEnv) events(typ string) int {
	e.t.Helper()
	var n int
	if err := e.db.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE event_type = $1`, typ).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func hello() *pb.RunnerHello {
	return &pb.RunnerHello{Version: "v0.6.0", DockerVersion: "29.1.3", Arch: "arm64", Cpus: 4, MemoryBytes: 8 << 30,
		FreeDiskBytes: 100 << 30, DockerUserns: true, QuotaOk: true}
}

// The hello's fields, the peer and the claim are stored; a second replica
// is refused while the claim is fresh, the same replica is not, and a
// stale claim is taken over.
func TestConnectedClaimsTheRunner(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	_, a := e.service("replica-a")
	_, b := e.service("replica-b")
	id := e.runner("r1", "pending")

	if err := a.Connected(ctx, id, hello(), "10.0.0.5:40000"); err != nil {
		t.Fatal(err)
	}
	got := e.str(`SELECT concat_ws('|', status, version, docker_version, arch, docker_userns, quota_ok, cpus, memory_bytes, free_disk_bytes,
		last_peer, stream_peer, stream_replica, stream_seen_at IS NOT NULL) FROM restore_runners WHERE id = $1`, id)
	if want := "online|v0.6.0|29.1.3|arm64|t|t|4|8589934592|107374182400|10.0.0.5:40000|10.0.0.5:40000|replica-a|t"; got != want {
		t.Fatalf("row %s, want %s", got, want)
	}
	if n := e.str(`SELECT count(*)::text FROM activity_log WHERE action = 'restore_runner.connected' AND object_id = $1`, id.String()); n != "1" {
		t.Fatalf("connected activity %s", n)
	}

	if err := b.Connected(ctx, id, hello(), "10.0.0.6:40000"); !errors.Is(err, gateway.ErrRunnerAlreadyConnected) {
		t.Fatalf("second replica: %v", err)
	}
	if got := e.str(`SELECT stream_replica || '|' || stream_peer FROM restore_runners WHERE id = $1`, id); got != "replica-a|10.0.0.5:40000" {
		t.Fatalf("claim moved: %s", got)
	}
	// The same replica again (a reconnect there).
	if err := a.Connected(ctx, id, hello(), "10.0.0.5:40001"); err != nil {
		t.Fatalf("same replica: %v", err)
	}
	// A claim not refreshed for 35 s is free.
	e.exec(`UPDATE restore_runners SET stream_seen_at = now() - interval '40 seconds' WHERE id = $1`, id)
	if err := b.Connected(ctx, id, hello(), "10.0.0.6:40000"); err != nil {
		t.Fatalf("stale claim: %v", err)
	}
	if got := e.str(`SELECT stream_replica || '|' || stream_peer FROM restore_runners WHERE id = $1`, id); got != "replica-b|10.0.0.6:40000" {
		t.Fatalf("claim %s", got)
	}

	// A revoked runner is refused, but not as a duplicate.
	e.exec(`UPDATE restore_runners SET status = 'revoked' WHERE id = $1`, id)
	if err := b.Connected(ctx, id, hello(), "10.0.0.6:40000"); err == nil || errors.Is(err, gateway.ErrRunnerAlreadyConnected) {
		t.Fatalf("revoked: %v", err)
	}
	if err := a.Connected(ctx, uuid.New(), hello(), "10.0.0.6:40000"); err == nil || errors.Is(err, gateway.ErrRunnerAlreadyConnected) {
		t.Fatalf("unknown runner: %v", err)
	}
}

// Seen refreshes the runner only for the current certificate on the
// replica that holds the claim; Capacity updates the free disk and memory.
func TestSeenAndCapacity(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	_, a := e.service("replica-a")
	_, b := e.service("replica-b")
	id := e.runner("r1", "pending")
	if err := a.Connected(ctx, id, hello(), "10.0.0.5:40000"); err != nil {
		t.Fatal(err)
	}
	old := `UPDATE restore_runners SET last_seen_at = now() - interval '1 hour', stream_seen_at = now() - interval '20 seconds' WHERE id = $1`
	fresh := `SELECT (last_seen_at > now() - interval '1 minute')::text FROM restore_runners WHERE id = $1`

	e.exec(old, id)
	a.Seen(ctx, id, "old-serial")
	if e.str(fresh, id) != "false" {
		t.Fatal("seen with a superseded certificate")
	}
	b.Seen(ctx, id, "serial-1")
	if e.str(fresh, id) != "false" {
		t.Fatal("seen on a replica without the claim")
	}
	a.Seen(ctx, id, "serial-1")
	if e.str(fresh, id) != "true" || e.str(`SELECT (stream_seen_at > now() - interval '5 seconds')::text FROM restore_runners WHERE id = $1`, id) != "true" {
		t.Fatal("seen not recorded")
	}

	a.Capacity(ctx, id, &pb.RunnerCapacity{FreeDiskBytes: 5 << 30, MemoryBytes: 6 << 30})
	if got := e.str(`SELECT free_disk_bytes || '|' || memory_bytes || '|' || quota_ok FROM restore_runners WHERE id = $1`, id); got != "5368709120|6442450944|false" {
		t.Fatalf("capacity %s", got)
	}
	// Sizes no machine has are held to runnerwire's bounds, here and in the
	// hello: sums of them must not overflow the placement query.
	bounds := fmt.Sprintf("%d|0", int64(runnerwire.MaxBytes))
	sizes := `SELECT free_disk_bytes || '|' || memory_bytes FROM restore_runners WHERE id = $1`
	a.Capacity(ctx, id, &pb.RunnerCapacity{FreeDiskBytes: math.MaxInt64, MemoryBytes: math.MinInt64})
	if got := e.str(sizes, id); got != bounds {
		t.Fatalf("absurd capacity stored as %s, want %s", got, bounds)
	}
	liar := e.runner("r2", "pending")
	h := hello()
	h.FreeDiskBytes, h.MemoryBytes = math.MaxInt64, math.MinInt64
	if err := a.Connected(ctx, liar, h, "10.0.0.6:40000"); err != nil {
		t.Fatal(err)
	}
	if got := e.str(sizes, liar); got != bounds {
		t.Fatalf("absurd hello stored as %s, want %s", got, bounds)
	}
	// The quota self-test runs after the hello: its result comes with a
	// capacity report.
	a.Capacity(ctx, id, &pb.RunnerCapacity{FreeDiskBytes: 5 << 30, MemoryBytes: 6 << 30, QuotaOk: true})
	if got := e.str(`SELECT quota_ok::text FROM restore_runners WHERE id = $1`, id); got != "true" {
		t.Fatalf("quota_ok %s", got)
	}
}

// A runner silent for more than 60 s goes offline without an event; past
// offlineAlertAfter one restore_runner.offline; back online one
// restore_runner.online; and nothing more after that.
func TestRunnerOfflineAlertDebounce(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	svc, h := e.service("replica-a")
	id := e.runner("r1", "pending")
	if err := h.Connected(ctx, id, hello(), "10.0.0.5:40000"); err != nil {
		t.Fatal(err)
	}
	quietRunner := e.runner("r2", "online")

	e.exec(`UPDATE restore_runners SET last_seen_at = now() - interval '90 seconds' WHERE id = $1`, id)
	if err := svc.CheckOffline(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.str(`SELECT status FROM restore_runners WHERE id = $1`, id); got != "offline" {
		t.Fatalf("status %s", got)
	}
	if got := e.str(`SELECT status FROM restore_runners WHERE id = $1`, quietRunner); got != "online" {
		t.Fatalf("a runner seen just now: %s", got)
	}
	if n := e.events(notify.RestoreRunnerOffline); n != 0 {
		t.Fatalf("%d offline events before the debounce", n)
	}
	if n := e.str(`SELECT count(*)::text FROM activity_log WHERE action = 'restore_runner.offline' AND object_id = $1`, id.String()); n != "1" {
		t.Fatalf("offline activity %s", n)
	}

	e.exec(`UPDATE restore_runners SET offline_since = now() - interval '6 minutes', last_seen_at = now() - interval '6 minutes' WHERE id = $1`, id)
	for range 2 {
		if err := svc.CheckOffline(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.events(notify.RestoreRunnerOffline); n != 1 {
		t.Fatalf("%d offline events, want 1", n)
	}
	var payload string
	if err := e.db.QueryRow(ctx, `SELECT payload::text FROM outbox WHERE event_type = $1`, notify.RestoreRunnerOffline).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Restore runner offline: r1", "/settings/restore-runners", "more than 5m0s"} {
		if !strings.Contains(payload, want) {
			t.Errorf("payload %s lacks %q", payload, want)
		}
	}

	if err := h.Connected(ctx, id, hello(), "10.0.0.5:40001"); err != nil {
		t.Fatal(err)
	}
	if got := e.str(`SELECT status || '|' || offline_alerted || '|' || (offline_since IS NULL) FROM restore_runners WHERE id = $1`, id); got != "online|false|true" {
		t.Fatalf("back online: %s", got)
	}
	if err := svc.CheckOffline(ctx); err != nil {
		t.Fatal(err)
	}
	if off, on := e.events(notify.RestoreRunnerOffline), e.events(notify.RestoreRunnerOnline); off != 1 || on != 1 {
		t.Fatalf("offline %d, online %d; want 1 and 1", off, on)
	}
}

// A short outage ends through Seen (the stream stayed open) without any
// event; revoked and pending runners never go offline.
func TestShortOutageSendsNothing(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	svc, h := e.service("replica-a")
	id := e.runner("r1", "pending")
	if err := h.Connected(ctx, id, hello(), "10.0.0.5:40000"); err != nil {
		t.Fatal(err)
	}
	revoked := e.runner("r2", "revoked")
	pending := e.runner("r3", "pending")
	e.exec(`UPDATE restore_runners SET last_seen_at = now() - interval '90 seconds'`)
	if err := svc.CheckOffline(ctx); err != nil {
		t.Fatal(err)
	}
	h.Seen(ctx, id, "serial-1")
	if got := e.str(`SELECT status FROM restore_runners WHERE id = $1`, id); got != "online" {
		t.Fatalf("status %s", got)
	}
	for _, x := range []uuid.UUID{revoked, pending} {
		if got := e.str(`SELECT status FROM restore_runners WHERE id = $1`, x); got != "revoked" && got != "pending" {
			t.Fatalf("status %s", got)
		}
	}
	if n := e.events(notify.RestoreRunnerOffline) + e.events(notify.RestoreRunnerOnline); n != 0 {
		t.Fatalf("%d events", n)
	}
	if n := e.str(`SELECT count(*)::text FROM activity_log WHERE action = 'restore_runner.online' AND object_id = $1`, id.String()); n != "1" {
		t.Fatalf("online activity %s", n)
	}
}

// The server just started: runners get OfflineAfter to reconnect.
func TestCheckOfflineWaitsAfterStart(t *testing.T) {
	e := newSvcEnv(t)
	svc, _ := e.service("replica-a")
	svc.Started = time.Now()
	id := e.runner("r1", "online")
	e.exec(`UPDATE restore_runners SET last_seen_at = now() - interval '1 hour' WHERE id = $1`, id)
	if err := svc.CheckOffline(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.str(`SELECT status FROM restore_runners WHERE id = $1`, id); got != "online" {
		t.Fatalf("status %s", got)
	}
}

// Two duplicates from another host within 30 minutes give one event and
// one activity row; a refusal from the host of the stream that holds the
// claim (a runner reconnecting after a renewal) gives none; after 30
// minutes another.
func TestDuplicateConnectionEventThrottled(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	_, h := e.service("replica-a")
	id := e.runner("r1", "pending")
	if err := h.Connected(ctx, id, hello(), "10.0.0.5:40000"); err != nil {
		t.Fatal(err)
	}

	h.Duplicate(ctx, id, gateway.RefusedSecondStream, "203.0.113.9:5000", "10.0.0.5:40000")
	h.Duplicate(ctx, id, gateway.RefusedSecondStream, "203.0.113.9:5001", "")
	if n := e.events(notify.RestoreRunnerDuplicate); n != 1 {
		t.Fatalf("%d duplicate events, want 1", n)
	}
	var payload string
	if err := e.db.QueryRow(ctx, `SELECT payload::text FROM outbox WHERE event_type = $1`, notify.RestoreRunnerDuplicate).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"r1", "203.0.113.9:5000", "10.0.0.5:40000", "/settings/restore-runners"} {
		if !strings.Contains(payload, want) {
			t.Errorf("payload %s lacks %q", payload, want)
		}
	}

	e.exec(`UPDATE restore_runners SET duplicate_alerted_at = NULL WHERE id = $1`, id)
	// The same host as the stream's (existingPeer "" reads it from the row).
	h.Duplicate(ctx, id, gateway.RefusedSecondStream, "10.0.0.5:40100", "")
	h.Duplicate(ctx, id, gateway.RefusedSecondStream, "10.0.0.5:40101", "10.0.0.5:40000")
	if n := e.events(notify.RestoreRunnerDuplicate); n != 1 {
		t.Fatalf("same host: %d duplicate events, want 1", n)
	}

	e.exec(`UPDATE restore_runners SET duplicate_alerted_at = now() - interval '31 minutes' WHERE id = $1`, id)
	h.Duplicate(ctx, id, gateway.RefusedSecondStream, "203.0.113.9:5002", "")
	if n := e.events(notify.RestoreRunnerDuplicate); n != 2 {
		t.Fatalf("after 30 minutes: %d duplicate events, want 2", n)
	}
	// The second refusal within 30 minutes wrote no row; the event after
	// 30 minutes brought its own.
	if n := e.str(`SELECT count(*)::text FROM activity_log WHERE action = 'restore_runner.duplicate_connection' AND object_id = $1`, id.String()); n != "2" {
		t.Fatalf("duplicate activity %s, want 2 (one per kind and 30 minutes, and one with each event)", n)
	}
}

// While a stream holds the runner's claim, on any replica, no renewal is
// accepted; without a fresh claim, one is.
func TestRenewingRefusedWhileTheClaimIsHeld(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	_, a := e.service("replica-a")
	_, b := e.service("replica-b")
	id := e.runner("r1", "pending")
	if err := a.Connected(ctx, id, hello(), "10.0.0.5:40000"); err != nil {
		t.Fatal(err)
	}
	for _, h := range []*gateway.RunnerHooks{a, b} {
		if err := h.Renewing(ctx, id); !errors.Is(err, gateway.ErrRunnerAlreadyConnected) {
			t.Fatalf("renewal while the stream holds the runner: %v", err)
		}
	}
	e.exec(`UPDATE restore_runners SET stream_seen_at = now() - interval '40 seconds' WHERE id = $1`, id)
	if err := b.Renewing(ctx, id); err != nil {
		t.Fatalf("renewal with a stale claim: %v", err)
	}
	e.exec(`UPDATE restore_runners SET stream_replica = NULL, stream_seen_at = NULL WHERE id = $1`, id)
	if err := b.Renewing(ctx, id); err != nil {
		t.Fatalf("renewal with the claim released: %v", err)
	}
	if err := b.Renewing(ctx, uuid.New()); err != nil {
		t.Fatalf("renewal of a deleted runner (refused by the gateway's update): %v", err)
	}
}

// A stream's end releases its own claim only: this replica's, with its
// peer.
func TestDisconnectedReleasesOnlyItsOwnClaim(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	_, a := e.service("replica-a")
	_, b := e.service("replica-b")
	id := e.runner("r1", "pending")
	if err := a.Connected(ctx, id, hello(), "10.0.0.5:40000"); err != nil {
		t.Fatal(err)
	}
	claim := func() string {
		return e.str(`SELECT COALESCE(stream_replica || '|' || stream_peer || '|' || (stream_seen_at IS NOT NULL)::text, '') FROM restore_runners WHERE id = $1`, id)
	}
	b.Disconnected(ctx, id, "10.0.0.5:40000")
	a.Disconnected(ctx, id, "10.0.0.5:40001")
	if c := claim(); c != "replica-a|10.0.0.5:40000|true" {
		t.Fatalf("claim %q after another replica's and another stream's end, want it kept", c)
	}
	a.Disconnected(ctx, id, "10.0.0.5:40000")
	if c := claim(); c != "" {
		t.Fatalf("claim %q after its stream's end, want none", c)
	}
	if got := e.str(`SELECT status FROM restore_runners WHERE id = $1`, id); got != "online" {
		t.Fatalf("status %s: the offline check decides, after OfflineAfter", got)
	}
	if err := a.Renewing(ctx, id); err != nil {
		t.Fatalf("renewal after the stream's end: %v", err)
	}
}

// The runner waits as long as the server's claim lasts.
func TestClaimLapseMatchesTheRunner(t *testing.T) {
	if restorerunner.ClaimStaleAfter != runnerwire.ClaimLapse {
		t.Fatalf("ClaimStaleAfter %v, the runner waits %v", restorerunner.ClaimStaleAfter, runnerwire.ClaimLapse)
	}
}

// A refused renewal and a superseded certificate are recorded and alerted
// even from the stream's host: the runner does neither in normal
// operation. They share the second stream's throttle.
func TestDuplicateRenewalAndSupersededAlert(t *testing.T) {
	e := newSvcEnv(t)
	ctx := context.Background()
	_, h := e.service("replica-a")
	id := e.runner("r1", "pending")
	if err := h.Connected(ctx, id, hello(), "10.0.0.5:40000"); err != nil {
		t.Fatal(err)
	}
	h.Duplicate(ctx, id, gateway.RefusedSuperseded, "10.0.0.5:40100", "")
	if n := e.events(notify.RestoreRunnerDuplicate); n != 1 {
		t.Fatalf("%d duplicate events, want 1", n)
	}
	var payload string
	if err := e.db.QueryRow(ctx, `SELECT payload::text FROM outbox WHERE event_type = $1`, notify.RestoreRunnerDuplicate).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"r1", "a superseded certificate", "10.0.0.5:40100", "10.0.0.5:40000"} {
		if !strings.Contains(payload, want) {
			t.Errorf("payload %s lacks %q", payload, want)
		}
	}
	h.Duplicate(ctx, id, gateway.RefusedRenewal, "203.0.113.9:5000", "")
	h.Duplicate(ctx, id, gateway.RefusedSecondStream, "203.0.113.9:5001", "")
	if n := e.events(notify.RestoreRunnerDuplicate); n != 1 {
		t.Fatalf("throttled: %d duplicate events, want 1", n)
	}
	got := e.str(`SELECT string_agg(details->>'refused', ',' ORDER BY at) FROM activity_log
		WHERE action = 'restore_runner.duplicate_connection' AND object_id = $1`, id.String())
	if got != "superseded_certificate,renewal,second_stream" {
		t.Fatalf("activity rows %q", got)
	}
}
