package runtimesec

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

func mkCluster(t *testing.T, db *store.DB, name string, labels map[string]string) uuid.UUID {
	t.Helper()
	if labels == nil {
		labels = map[string]string{}
	}
	var id uuid.UUID
	if err := db.QueryRow(context.Background(), `INSERT INTO clusters (name, labels, status, runtime_enabled) VALUES ($1, $2, 'online', true) RETURNING id`,
		name, labels).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newService(t *testing.T) (*Service, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)}
	return &Service{DB: testutil.DB(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: c.now}, c
}

func ev(id, rule, priority, pod string, at time.Time) *pb.RuntimeEvent {
	return &pb.RuntimeEvent{
		EventId: id, Rule: rule, Priority: priority, TimeUnixNano: at.UnixNano(), Node: "worker", Namespace: "shop",
		WorkloadKind: "Deployment", WorkloadName: "web", Pod: pod, Container: "app", Count: 1, Tags: []string{"container"},
		Process:   &pb.RuntimeProcess{Name: "sh", Pid: 42, RedactedCmdline: "sh -c mysql -p•••"},
		Ancestors: []*pb.RuntimeAncestor{{Name: "bash", RedactedCmdline: "bash /run.sh"}, {Name: "containerd-shim"}},
		Fields:    map[string]string{"evt.type": "execve"},
	}
}

type outboxRow struct{ Type, Title string }

func outbox(t *testing.T, db *store.DB) []outboxRow {
	t.Helper()
	rows, err := db.Query(context.Background(), `SELECT event_type, payload->>'title' FROM outbox ORDER BY created_at, id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []outboxRow
	for rows.Next() {
		var r outboxRow
		if err := rows.Scan(&r.Type, &r.Title); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

type incRow struct {
	ID              uuid.UUID
	Severity, State string
	Events          int64
}

func incidents(t *testing.T, db *store.DB) []incRow {
	t.Helper()
	rows, err := db.Query(context.Background(), `SELECT id, severity, state, event_count FROM runtime_incidents ORDER BY created_at, id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []incRow
	for rows.Next() {
		var r incRow
		if err := rows.Scan(&r.ID, &r.Severity, &r.State, &r.Events); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func finding(t *testing.T, db *store.DB) (sev, status string) {
	t.Helper()
	if err := db.QueryRow(context.Background(), `SELECT severity, status FROM findings WHERE source = 'runtime' ORDER BY first_seen_at DESC LIMIT 1`).Scan(&sev, &status); err != nil {
		t.Fatal(err)
	}
	return sev, status
}

func TestSeverity(t *testing.T) {
	for p, want := range map[string]string{
		"Emergency": "critical", "Alert": "critical", "Critical": "critical", "Error": "high", "Warning": "high",
		"Notice": "medium", "Informational": "low", "Debug": "low", "": "medium", "weird": "medium",
	} {
		if got := Severity(p); got != want {
			t.Errorf("Severity(%q) = %s, want %s", p, got, want)
		}
	}
}

func TestEventsOpenEscalateAndDedupe(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	cl := mkCluster(t, s.DB, "edge", nil)
	t0 := c.t.Add(-time.Minute)

	// A Notice (medium) incident: stored, mirrored, not alerted.
	b := &pb.RuntimeEventBatch{Generation: 1, Seq: 1, Events: []*pb.RuntimeEvent{ev("e1", "Terminal shell in container", "Notice", "web-1", t0)},
		Counters: &pb.RuntimeCounters{Sent: 1, Unmatched: 3, Host: 5, DroppedByRule: map[string]uint64{"Terminal shell in container": 2}}}
	if err := s.Events(ctx, cl, b); err != nil {
		t.Fatal(err)
	}
	inc := incidents(t, s.DB)
	if len(inc) != 1 || inc[0].Severity != "medium" || inc[0].State != "open" || inc[0].Events != 1 {
		t.Fatalf("incidents %+v", inc)
	}
	if o := outbox(t, s.DB); len(o) != 0 {
		t.Fatalf("a medium incident must not alert: %+v", o)
	}
	if sev, st := finding(t, s.DB); sev != "medium" || st != "open" {
		t.Fatalf("finding %s %s", sev, st)
	}
	// The same batch again (a re-send after a reconnect): nothing changes.
	if err := s.Events(ctx, cl, b); err != nil {
		t.Fatal(err)
	}
	if inc := incidents(t, s.DB); len(inc) != 1 || inc[0].Events != 1 {
		t.Fatalf("a re-sent batch counted twice: %+v", inc)
	}
	// A Warning of the same rule and workload escalates it to high.
	if err := s.Events(ctx, cl, &pb.RuntimeEventBatch{Seq: 2, Events: []*pb.RuntimeEvent{ev("e2", "Terminal shell in container", "Warning", "web-2", t0.Add(time.Second))}}); err != nil {
		t.Fatal(err)
	}
	inc = incidents(t, s.DB)
	if len(inc) != 1 || inc[0].Severity != "high" || inc[0].Events != 2 {
		t.Fatalf("after the escalation %+v", inc)
	}
	o := outbox(t, s.DB)
	if len(o) != 1 || o[0].Type != "runtime.incident_escalated" || !strings.Contains(o[0].Title, "High") {
		t.Fatalf("outbox %+v", o)
	}
	if sev, _ := finding(t, s.DB); sev != "high" {
		t.Fatalf("finding severity %s", sev)
	}
	// A lower one does not lower it, and alerts nothing.
	if err := s.Events(ctx, cl, &pb.RuntimeEventBatch{Seq: 3, Events: []*pb.RuntimeEvent{ev("e3", "Terminal shell in container", "Debug", "web-1", t0)}}); err != nil {
		t.Fatal(err)
	}
	if inc := incidents(t, s.DB); inc[0].Severity != "high" || len(outbox(t, s.DB)) != 1 {
		t.Fatalf("a lower event changed the incident: %+v", inc)
	}
	// A Critical of another rule: a new incident, alerted once.
	crit := ev("e4", "Drop and execute new binary in container", "Critical", "web-1", t0)
	if err := s.Events(ctx, cl, &pb.RuntimeEventBatch{Seq: 4, Events: []*pb.RuntimeEvent{crit, ev("e5", crit.Rule, "Critical", "web-2", t0)}}); err != nil {
		t.Fatal(err)
	}
	o = outbox(t, s.DB)
	if len(o) != 2 || o[1].Type != "runtime.incident_opened" || !strings.HasPrefix(o[1].Title, "Critical runtime incident: Drop and execute new binary in container on shop/Deployment/web (edge)") {
		t.Fatalf("outbox %+v", o)
	}

	// The stored event is the redacted one, as sent; the alerts carry no
	// command line.
	var proc, anc []byte
	if err := s.DB.QueryRow(ctx, `SELECT process, ancestors FROM runtime_events WHERE event_id = 'e1'`).Scan(&proc, &anc); err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	_ = json.Unmarshal(proc, &p)
	if p["redacted_cmdline"] != "sh -c mysql -p•••" || !strings.Contains(string(anc), "bash /run.sh") {
		t.Fatalf("stored process %s ancestors %s", proc, anc)
	}
	var payloads string
	if err := s.DB.QueryRow(ctx, `SELECT string_agg(payload::text, ' ') FROM outbox`).Scan(&payloads); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payloads, "mysql") || strings.Contains(payloads, "run.sh") || strings.Contains(payloads, "•••") {
		t.Fatalf("an alert carries a command line: %s", payloads)
	}

	// Counters add up per hour, dropped_by_rule per rule.
	var unmatched, host int64
	var dropped []byte
	if err := s.DB.QueryRow(ctx, `SELECT unmatched, host, dropped_by_rule FROM runtime_counters WHERE cluster_id = $1`, cl).Scan(&unmatched, &host, &dropped); err != nil {
		t.Fatal(err)
	}
	if unmatched != 6 || host != 10 || string(dropped) != `{"Terminal shell in container": 4}` {
		t.Fatalf("counters unmatched=%d host=%d dropped=%s", unmatched, host, dropped)
	}
}

func TestEventAfterResolveOpensANewIncident(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	cl := mkCluster(t, s.DB, "edge", nil)
	if err := s.Events(ctx, cl, &pb.RuntimeEventBatch{Events: []*pb.RuntimeEvent{ev("e1", "Read sensitive file untrusted", "Warning", "web-1", c.t)}}); err != nil {
		t.Fatal(err)
	}
	// 24 h without events: resolved as quiet, finding resolved.
	c.t = c.t.Add(QuietAfter + time.Minute)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	inc := incidents(t, s.DB)
	var res string
	_ = s.DB.QueryRow(ctx, `SELECT resolution FROM runtime_incidents`).Scan(&res)
	if len(inc) != 1 || inc[0].State != "resolved" || res != "quiet" {
		t.Fatalf("quiet resolve %+v %s", inc, res)
	}
	if _, st := finding(t, s.DB); st != "resolved" {
		t.Fatalf("finding %s", st)
	}
	if err := s.Events(ctx, cl, &pb.RuntimeEventBatch{Events: []*pb.RuntimeEvent{ev("e2", "Read sensitive file untrusted", "Warning", "web-1", c.t)}}); err != nil {
		t.Fatal(err)
	}
	inc = incidents(t, s.DB)
	if len(inc) != 2 || inc[1].State != "open" {
		t.Fatalf("an event after the resolve: %+v", inc)
	}
	if o := outbox(t, s.DB); len(o) != 2 {
		t.Fatalf("the new incident alerts again: %+v", o)
	}
}

func TestEventsRejectsOversizedAndIncompleteEvents(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	cl := mkCluster(t, s.DB, "edge", nil)
	big := &pb.RuntimeEventBatch{}
	for range maxBatchEvents + 1 {
		big.Events = append(big.Events, ev(uuid.NewString(), "x", "Warning", "p", c.t))
	}
	if err := s.Events(ctx, cl, big); err == nil {
		t.Fatal("an oversized batch was accepted")
	}
	e := ev("e1", "", "Warning", "p", c.t)
	long := ev("e2", strings.Repeat("r", 500), "Warning", "p", c.t)
	long.Process.RedactedCmdline = strings.Repeat("é", 2000)
	if err := s.Events(ctx, cl, &pb.RuntimeEventBatch{Events: []*pb.RuntimeEvent{e, long}}); err != nil {
		t.Fatal(err)
	}
	var n int
	var rule string
	var proc []byte
	if err := s.DB.QueryRow(ctx, `SELECT count(*) OVER (), rule, process FROM runtime_events`).Scan(&n, &rule, &proc); err != nil {
		t.Fatal(err)
	}
	var p map[string]string
	_ = json.Unmarshal(proc, &p)
	if n != 1 || len(rule) != maxRule || len(p["redacted_cmdline"]) > maxText {
		t.Fatalf("stored %d events, rule %d bytes, cmdline %d bytes", n, len(rule), len(p["redacted_cmdline"]))
	}
}

func TestSensorsAndAlerts(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	cl := mkCluster(t, s.DB, "edge", nil)
	report := func(states ...string) {
		t.Helper()
		r := &pb.SensorStatusReport{}
		for i, st := range states {
			r.Sensors = append(r.Sensors, &pb.SensorStatus{Node: []string{"cp", "worker", "extra"}[i], State: st, FalcoVersion: "0.45.2",
				Engine: "modern_bpf", RuleLayers: []*pb.RuntimeRuleLayer{{File: "olympos_rules_yaml", Sha256: "abc"}}, Reason: "libpman: x"})
		}
		if err := s.Sensors(ctx, cl, r); err != nil {
			t.Fatal(err)
		}
	}
	since := func(node string) time.Time {
		var at time.Time
		_ = s.DB.QueryRow(ctx, `SELECT state_since FROM runtime_sensors WHERE cluster_id = $1 AND node = $2`, cl, node).Scan(&at)
		return at
	}
	report("running", "driver_failed", "running")
	failedSince := since("worker")
	c.t = c.t.Add(5 * time.Minute)
	report("running", "driver_failed")
	if !since("worker").Equal(failedSince) {
		t.Fatal("state_since moved without a state change")
	}
	var n int
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FROM runtime_sensors`).Scan(&n)
	if n != 2 {
		t.Fatalf("a node missing from the report must go: %d rows", n)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if o := outbox(t, s.DB); len(o) != 0 {
		t.Fatalf("alerted before 10 min: %+v", o)
	}
	c.t = c.t.Add(6 * time.Minute)
	for range 2 {
		if err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	o := outbox(t, s.DB)
	if len(o) != 1 || o[0].Type != "runtime.sensor_degraded" || !strings.Contains(o[0].Title, "Driver failed on worker (edge)") {
		t.Fatalf("degraded alert %+v", o)
	}
	report("running", "running")
	for range 2 {
		if err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	o = outbox(t, s.DB)
	if len(o) != 2 || o[1].Type != "runtime.sensor_recovered" {
		t.Fatalf("recovered alert %+v", o)
	}
	// Dropping alerts at once.
	report("dropping", "running")
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if o := outbox(t, s.DB); len(o) != 3 || o[2].Type != "runtime.sensor_degraded" {
		t.Fatalf("dropping %+v", o)
	}
	// An agent that turned runtime detection off: its sensors go.
	if _, err := s.DB.Exec(ctx, `UPDATE clusters SET runtime_enabled = false WHERE id = $1`, cl); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FROM runtime_sensors`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d sensors left after runtime was turned off", n)
	}
}

func TestRetention(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	cl := mkCluster(t, s.DB, "edge", nil)
	if err := s.Events(ctx, cl, &pb.RuntimeEventBatch{Events: []*pb.RuntimeEvent{ev("e1", "Read sensitive file untrusted", "Warning", "p", c.t)},
		Counters: &pb.RuntimeCounters{Sent: 1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(ctx, `UPDATE runtime_events SET received_at = $1`, c.t.Add(-EventRetention-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(ctx, `UPDATE runtime_counters SET hour = $1`, c.t.Add(-CounterRetain-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	var events, counters, incs int
	_ = s.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM runtime_events), (SELECT count(*) FROM runtime_counters), (SELECT count(*) FROM runtime_incidents)`).Scan(&events, &counters, &incs)
	if events != 0 || counters != 0 || incs != 1 {
		t.Fatalf("after 30 days: %d events, %d counters, %d incidents", events, counters, incs)
	}
	// A resolved incident goes after 400 days, with its notes.
	if _, err := s.DB.Exec(ctx, `UPDATE runtime_incidents SET state = 'resolved', resolution = 'quiet', resolved_at = $1`, c.t.Add(-IncidentRetain-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FROM runtime_incidents`).Scan(&incs)
	if incs != 0 {
		t.Fatalf("%d incidents after 400 days", incs)
	}
}
