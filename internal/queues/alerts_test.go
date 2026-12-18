package queues_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/queues"
	"github.com/Warewave-Technology/olympos/internal/queues/nats"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The golden 2.11 cluster was captured at 10:41:42 on 2026-12-16; the
// alert tests start then, so that its times read as recent.
var goldenNow = time.Date(2026, 12, 16, 10, 42, 0, 0, time.UTC)

type outboxRow struct {
	typ, key, title string
	fields          map[string]string
}

func outbox(t *testing.T, db *store.DB, prefix string) []outboxRow {
	t.Helper()
	rows, err := db.Query(context.Background(), `SELECT event_type, idempotency_key, payload FROM outbox
		WHERE event_type LIKE $1 ORDER BY created_at, event_type`, prefix+"%")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []outboxRow
	for rows.Next() {
		var r outboxRow
		var raw []byte
		if err := rows.Scan(&r.typ, &r.key, &raw); err != nil {
			t.Fatal(err)
		}
		var p struct {
			Title  string            `json:"title"`
			Fields map[string]string `json:"fields"`
		}
		_ = json.Unmarshal(raw, &p)
		r.title, r.fields = p.Title, p.Fields
		out = append(out, r)
	}
	return out
}

func types(rs []outboxRow) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.typ)
	}
	return out
}

func alertCollector(db *store.DB, g *fakeGateway, now *time.Time) *queues.Collector {
	c := newCollector(db, g, slog.New(slog.NewTextHandler(os.Stderr, nil)), func() time.Time { return *now })
	c.Interval = 30 * time.Second
	c.Alerts = &queues.Alerts{DB: db, Log: quiet()}
	return c
}

// ackedAudit is n3's /jsz with the audit consumer acking again: nothing
// pending to ack.
func ackedAudit(t *testing.T) func(http.ResponseWriter) {
	b, err := os.ReadFile(filepath.Join("nats", "testdata", "nats-2.11-cluster", "n3", "jsz_full.json"))
	if err != nil {
		t.Fatal(err)
	}
	var j map[string]any
	if err := json.Unmarshal(b, &j); err != nil {
		t.Fatal(err)
	}
	for _, a := range j["account_details"].([]any) {
		for _, s := range a.(map[string]any)["stream_detail"].([]any) {
			cs, _ := s.(map[string]any)["consumer_detail"].([]any)
			for _, c := range cs {
				c := c.(map[string]any)
				if c["name"] == "audit" {
					c["num_ack_pending"] = 0
					c["ack_floor"] = map[string]any{"consumer_seq": 340, "stream_seq": 20, "last_active": "2026-12-16T10:45:00Z"}
				}
			}
		}
	}
	out, _ := json.Marshal(j)
	return jsonAnswer(string(out))
}

// TestAlertStuckOnAcks: the golden cluster's audit consumer has its ack
// pending at its max (20) and never acked. After 5 minutes of
// collections the stuck-on-acks alert opens with one message; when it
// acks again it resolves with its resolved message, which goes where the
// alert went.
func TestAlertStuckOnAcks(t *testing.T) {
	db, _, qc := setup(t)
	ctx := context.Background()
	pods := goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")
	g := &fakeGateway{pods: pods}
	now := goldenNow
	c := alertCollector(db, g, &now)
	firing := func() int {
		return count(t, db, `SELECT count(*) FROM queue_alerts WHERE queue_cluster_id = $1 AND alert = 'consumer_stuck' AND state = 'firing'
			AND key = 'APP/ORDERS/audit'`, qc)
	}
	opened := -1
	for i := 0; i <= 12; i++ {
		if err := c.CollectNow(ctx); err != nil {
			t.Fatal(err)
		}
		if opened < 0 && firing() == 1 {
			opened = i
		}
		now = now.Add(30 * time.Second)
	}
	// The run at the max starts with the first collection: 5 minutes is
	// the 11th.
	if opened != 10 {
		t.Fatalf("opened at collection %d", opened)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_findings WHERE rule = 'consumer_stuck' AND active
		AND title = 'ORDERS › audit is stuck on acks'`); n != 1 {
		t.Fatal("finding")
	}
	ev := outbox(t, db, "queue.consumer_stuck")
	if len(ev) != 1 || !strings.HasPrefix(ev[0].title, "ORDERS › audit is stuck on acks · NATS bus on lab") ||
		!strings.HasPrefix(ev[0].key, "queue.consumer_stuck:") || !strings.Contains(ev[0].fields["found"], "ack pending 20/20") ||
		ev[0].fields["cluster"] != "lab" || ev[0].fields["NATS cluster"] != "bus" {
		t.Fatalf("message: %+v", ev)
	}
	for _, f := range ev[0].fields {
		if strings.Contains(f, "192.168.") {
			t.Fatalf("an address in a message: %q", f)
		}
	}

	// It acks again.
	pods["n3"].(*podServer).over[norm("/jsz?accounts=true&streams=true&consumers=true&config=true")] = ackedAudit(t)
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if firing() != 0 {
		t.Fatal("still firing")
	}
	if n := count(t, db, `SELECT count(*) FROM queue_alerts WHERE state = 'resolved' AND resolution = 'cleared'
		AND resolved_notified_at IS NOT NULL`); n != 1 {
		t.Fatal("resolved row")
	}
	ev = outbox(t, db, "queue.consumer_stuck")
	if got := types(ev); len(got) != 2 || got[1] != "queue.consumer_stuck_resolved" {
		t.Fatalf("events %v", got)
	}
	if r := ev[1]; r.title != "Resolved · Consumer stuck on acks: ORDERS › audit · NATS bus on lab" ||
		!strings.Contains(r.fields["resolved"], "ORDERS › audit (open for ") || r.fields["resolution"] != "the condition cleared" {
		t.Fatalf("resolved message: %+v", r)
	}
	// Nothing more while nothing changes.
	now = now.Add(30 * time.Second)
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(outbox(t, db, "queue.consumer_stuck")); n != 2 {
		t.Fatalf("%d messages", n)
	}
}

// cutProvider is the NATS provider whose snapshots leave out the consumer
// cut names, as a collection cut by the memory the collections under way
// share does.
type cutProvider struct {
	queues.QueueProvider
	cut *string
}

func (p cutProvider) Collect(ctx context.Context, t queues.Target, m queues.Monitor) (*queues.Snapshot, error) {
	s, err := p.QueueProvider.Collect(ctx, t, m)
	if err != nil || *p.cut == "" {
		return s, err
	}
	kept := s.Readers[:0]
	for _, r := range s.Readers {
		if r.Name != *p.cut {
			kept = append(kept, r)
		}
	}
	s.Readers = kept
	s.Note("memory: this collection held its 16 MiB and the collections under way on this server the other 128 MiB they share; kept 3 of 4 consumers")
	return s, nil
}

// TestAlertNotResolvedByACut: a collection cut by a bound leaves the stuck
// consumer out of its snapshot. Before, the healthy cluster's missing
// consumer counted as judged: its alert resolved with a Resolved message
// and opened again at the next full collection (docs/security-review-v0.9.md
// finding 14). It now stays open, and nothing is sent.
func TestAlertNotResolvedByACut(t *testing.T) {
	db, _, qc := setup(t)
	ctx := context.Background()
	g := &fakeGateway{pods: goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")}
	now := goldenNow
	c := alertCollector(db, g, &now)
	cut := ""
	c.Providers[nats.Broker] = cutProvider{c.Providers[nats.Broker], &cut}
	firing := func() int {
		return count(t, db, `SELECT count(*) FROM queue_alerts WHERE queue_cluster_id = $1 AND alert = 'consumer_stuck' AND state = 'firing'
			AND key = 'APP/ORDERS/audit'`, qc)
	}
	collect := func() {
		t.Helper()
		if err := c.CollectNow(ctx); err != nil {
			t.Fatal(err)
		}
		now = now.Add(30 * time.Second)
	}
	for range 11 {
		collect()
	}
	if firing() != 1 {
		t.Fatal("the alert did not open")
	}
	cut = "audit"
	collect()
	if firing() != 1 || count(t, db, `SELECT count(*) FROM queue_findings WHERE rule = 'consumer_stuck' AND active`) != 1 ||
		count(t, db, `SELECT count(*) FROM queue_findings WHERE rule = 'collection_truncated'`) != 1 {
		t.Fatal("the cut resolved the alert or its finding")
	}
	cut = ""
	collect()
	if got := types(outbox(t, db, "queue.consumer_stuck")); len(got) != 1 || got[0] != "queue.consumer_stuck" {
		t.Fatalf("events %v", got)
	}
}

// overCap is the agent's answer when what NATS answered is over its 8 MiB
// cap.
func overCap(w http.ResponseWriter) {
	w.Header().Set("X-Olympos-Queue-Monitor", "failed")
	http.Error(w, "olympos queue monitor: the answer is over 8 MiB", http.StatusBadGateway)
}

// TestAlertNotResolvedByAnAnswerOverTheCap: account APP's /jsz is over the
// agent's 8 MiB cap on every server, so APP's streams and consumers are
// left out of the snapshot. Before, nothing marked the snapshot cut: the
// healthy cluster's missing consumer counted as judged, and its alert
// resolved with a Resolved message (rc.4 lab test, defect 1). The snapshot
// is now cut, says why, and the alert stays open.
func TestAlertNotResolvedByAnAnswerOverTheCap(t *testing.T) {
	db, _, qc := setup(t)
	ctx := context.Background()
	pods := goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")
	g := &fakeGateway{pods: pods}
	now := goldenNow
	c := alertCollector(db, g, &now)
	firing := func() int {
		return count(t, db, `SELECT count(*) FROM queue_alerts WHERE queue_cluster_id = $1 AND alert = 'consumer_stuck' AND state = 'firing'
			AND key = 'APP/ORDERS/audit'`, qc)
	}
	collect := func() {
		t.Helper()
		if err := c.CollectNow(ctx); err != nil {
			t.Fatal(err)
		}
		now = now.Add(30 * time.Second)
	}
	for range 11 {
		collect()
	}
	if firing() != 1 {
		t.Fatal("the alert did not open")
	}
	for _, p := range pods {
		over := p.(*podServer).over
		over[norm("/jsz?accounts=true&streams=true&consumers=true&config=true")] = overCap
		over[norm("/jsz?acc=APP&streams=true&consumers=true&config=true")] = overCap
		for _, acc := range []string{"OPS", "%24G", "SYS"} {
			over[norm("/jsz?acc="+acc+"&streams=true&consumers=true&config=true")] = jsonAnswer(`{"account_details":[]}`)
		}
	}
	collect()
	// The cut is said in the Partly collected finding; APP's streams are
	// not in the snapshot.
	if n := count(t, db, `SELECT count(*) FROM queue_findings WHERE queue_cluster_id = $1 AND rule = 'collection_truncated'
		AND title LIKE '%streams and consumers: n1 did not give /jsz for account APP (the answer is over the agent''s 8 MiB cap)%'`, qc); n != 1 {
		t.Fatal("the snapshot does not say it was cut")
	}
	if n := count(t, db, `SELECT count(*) FROM queue_snapshots s, jsonb_array_elements(s.data->'destinations') x
		WHERE s.queue_cluster_id = $1 AND x->>'account' = 'APP'`, qc); n != 0 {
		t.Fatalf("%d of APP's streams were read", n)
	}
	if firing() != 1 || count(t, db, `SELECT count(*) FROM queue_findings WHERE rule = 'consumer_stuck' AND active`) != 1 {
		t.Fatal("the answer over the cap resolved the alert or its finding")
	}
	if got := types(outbox(t, db, "queue.consumer_stuck")); len(got) != 1 {
		t.Fatalf("events %v", got)
	}
}

// TestDeletedConsumerResolvesUnderAConnectionsCut
// (docs/security-review-v0.9.md finding 16): every server's /connz of
// account APP fails, so every collection is cut, but only its connections.
// The consumer APP/ORDERS/audit, stuck and alerting, is then deleted: its
// alert resolves, because a cut of connections cannot have left it out.
func TestDeletedConsumerResolvesUnderAConnectionsCut(t *testing.T) {
	db, _, qc := setup(t)
	ctx := context.Background()
	pods := goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")
	g := &fakeGateway{pods: pods}
	now := goldenNow
	c := alertCollector(db, g, &now)
	firing := func() int {
		return count(t, db, `SELECT count(*) FROM queue_alerts WHERE queue_cluster_id = $1 AND alert = 'consumer_stuck' AND state = 'firing'
			AND key = 'APP/ORDERS/audit'`, qc)
	}
	collect := func() {
		t.Helper()
		if err := c.CollectNow(ctx); err != nil {
			t.Fatal(err)
		}
		now = now.Add(30 * time.Second)
	}
	connz := norm("/connz?acc=APP&subs=detail&limit=" + strconv.Itoa(nats.ConnzPage))
	for _, p := range pods {
		p.(*podServer).over[connz] = func(w http.ResponseWriter) { http.Error(w, "boom", http.StatusInternalServerError) }
	}
	for range 11 {
		collect()
	}
	if firing() != 1 {
		t.Fatal("the alert did not open under the cut")
	}
	if n := count(t, db, `SELECT count(*) FROM queue_findings WHERE queue_cluster_id = $1 AND rule = 'collection_truncated'
		AND title LIKE '%connections: n1 did not give /connz for account APP%'`, qc); n != 1 {
		t.Fatal("the snapshot does not say it was cut")
	}
	// audit is deleted: no server lists it any more.
	for _, p := range pods {
		ps := p.(*podServer)
		k := norm("/jsz?accounts=true&streams=true&consumers=true&config=true")
		b, err := os.ReadFile(filepath.Join(ps.dir, ps.files[k][1]))
		if err != nil {
			t.Fatal(err)
		}
		var j map[string]any
		if err := json.Unmarshal(b, &j); err != nil {
			t.Fatal(err)
		}
		for _, a := range j["account_details"].([]any) {
			for _, st := range a.(map[string]any)["stream_detail"].([]any) {
				st := st.(map[string]any)
				cs, _ := st["consumer_detail"].([]any)
				kept := []any{}
				for _, c := range cs {
					if c.(map[string]any)["name"] != "audit" {
						kept = append(kept, c)
					}
				}
				st["consumer_detail"] = kept
			}
		}
		b, _ = json.Marshal(j)
		ps.over[k] = jsonAnswer(string(b))
	}
	collect()
	if count(t, db, `SELECT count(*) FROM queue_findings WHERE queue_cluster_id = $1 AND rule = 'collection_truncated'`, qc) != 1 {
		t.Fatal("the collection is no longer cut")
	}
	if firing() != 0 || count(t, db, `SELECT count(*) FROM queue_findings WHERE rule = 'consumer_stuck' AND key = 'APP/ORDERS/audit'`) != 0 {
		t.Fatal("the deleted consumer's alert or finding stayed under a connections cut")
	}
	if got := types(outbox(t, db, "queue.consumer_stuck")); len(got) != 2 {
		t.Fatalf("events %v", got)
	}
}

// TestAlertOverrideAndTurnedOff: a cluster's override channel replaces the
// routes; turning the alert off resolves it, and the finding stays.
func TestAlertOverrideAndTurnedOff(t *testing.T) {
	db, _, qc := setup(t)
	ctx := context.Background()
	g := &fakeGateway{pods: goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")}
	now := goldenNow
	c := alertCollector(db, g, &now)
	var ch uuid.UUID
	if err := db.QueryRow(ctx, `INSERT INTO notification_channels (slack_channel_id, name) VALUES ('C0123ABCD', 'oncall') RETURNING id`).
		Scan(&ch); err != nil {
		t.Fatal(err)
	}
	// Stuck after 1 minute on this cluster, to its own channel.
	if _, err := db.Exec(ctx, `INSERT INTO queue_alert_rules (queue_cluster_id, alert, enabled, params, channel_id)
		VALUES ($1, 'consumer_stuck', true, '{"minutes": 1}', $2)`, qc, ch); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := c.CollectNow(ctx); err != nil {
			t.Fatal(err)
		}
		now = now.Add(30 * time.Second)
	}
	if n := count(t, db, `SELECT count(*) FROM outbox WHERE event_type = 'queue.consumer_stuck' AND channel_id = $1`, ch); n != 1 {
		t.Fatalf("%d messages to the override channel", n)
	}
	if _, err := db.Exec(ctx, `UPDATE queue_alert_rules SET enabled = false WHERE queue_cluster_id = $1`, qc); err != nil {
		t.Fatal(err)
	}
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_alerts WHERE state = 'resolved' AND resolution = 'turned_off'`); n != 1 {
		t.Fatal("turned off")
	}
	if n := count(t, db, `SELECT count(*) FROM outbox WHERE event_type = 'queue.consumer_stuck_resolved' AND channel_id = $1`, ch); n != 1 {
		t.Fatal("resolved to the override channel")
	}
	if n := count(t, db, `SELECT count(*) FROM queue_findings WHERE rule = 'consumer_stuck' AND active`); n != 1 {
		t.Fatal("the finding stays on the screens")
	}

	// The workload goes: what still fires resolves as not monitored.
	if _, err := db.Exec(ctx, `UPDATE queue_alert_rules SET enabled = true WHERE queue_cluster_id = $1`, qc); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if err := c.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE queue_clusters SET status = 'gone'`); err != nil {
		t.Fatal(err)
	}
	m := &queues.Maintenance{DB: db, Log: quiet(), Alerts: &queues.Alerts{DB: db, Log: quiet()}, Now: func() time.Time { return now }}
	if err := m.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM queue_alerts WHERE state = 'firing'`); n != 0 {
		t.Fatal("still firing")
	}
	// The stream at its limit (EVENTS) and the stuck consumer, opened again.
	if n := count(t, db, `SELECT count(*) FROM queue_alerts WHERE resolution = 'not_monitored' AND alert IN ('stream_limit', 'consumer_stuck')`); n != 2 {
		t.Fatalf("%d resolved as not monitored", n)
	}
	if n := count(t, db, `SELECT count(*) FROM outbox WHERE event_type = 'queue.consumer_stuck_resolved' AND channel_id = $1
		AND payload->'fields'->>'resolution' = 'the workload is no longer monitored'`, ch); n != 1 {
		t.Fatal("not monitored message")
	}
	if n := count(t, db, `SELECT count(*) FROM queue_findings`); n != 0 {
		t.Fatal("findings of a workload no longer monitored")
	}
}

// TestAlertCollectionFailed: queue.collection_failed opens after 3
// collections in a row with no pod answering, but not while the agent is
// offline (agent.offline alerts for that); server_down opens after 2
// minutes. Both resolve when the pods answer again.
func TestAlertCollectionFailed(t *testing.T) {
	db, _, _ := setup(t)
	ctx := context.Background()
	pods := goldenPods(t, "nats-2.11-cluster", "n1", "n2", "n3")
	g := &fakeGateway{pods: pods}
	now := goldenNow
	c := alertCollector(db, g, &now)
	collect := func(n int) {
		for i := 0; i < n; i++ {
			if err := c.CollectNow(ctx); err != nil {
				t.Fatal(err)
			}
			now = now.Add(30 * time.Second)
		}
	}
	collect(1)
	// The golden cluster has a stream at its limit (EVENTS, 100 of 100
	// messages): that alert opens at once.
	before := types(outbox(t, db, "queue."))
	if strings.Join(before, " ") != "queue.stream_limit" {
		t.Fatalf("first collection: %v", before)
	}
	g.mu.Lock()
	g.offline = true
	g.mu.Unlock()
	collect(5)
	if n := len(outbox(t, db, "queue.")); n != 1 {
		t.Fatalf("%d queue messages while the agent is offline", n-1)
	}
	g.mu.Lock()
	g.offline, g.pods = false, map[string]http.Handler{}
	g.mu.Unlock()
	// The attempts while the agent was offline do not count: the third
	// in a row with no pod answering opens it.
	collect(2)
	if n := len(outbox(t, db, "queue.collection_failed")); n != 0 {
		t.Fatal("collection_failed after 2")
	}
	collect(1)
	if got := types(outbox(t, db, "queue.collection_failed")); len(got) != 1 {
		t.Fatalf("collection_failed: %v", got)
	}
	if n := len(outbox(t, db, "queue.server_down")); n != 0 {
		t.Fatal("server_down before 2 minutes")
	}
	collect(3)
	ev := outbox(t, db, "queue.server_down")
	if len(ev) != 1 || !strings.HasPrefix(ev[0].title, "0 of 3 servers answer, for ") {
		t.Fatalf("server_down: %+v", ev)
	}
	// The other findings stayed while nothing answered: the stream at its
	// limit does not open again, and the stuck consumer, at its max
	// before and after, opens now.
	g.mu.Lock()
	g.pods = pods
	g.mu.Unlock()
	collect(1)
	if got := types(outbox(t, db, "queue.")); strings.Join(got, " ") != "queue.stream_limit queue.collection_failed queue.server_down "+
		"queue.server_down_resolved queue.collection_failed_resolved queue.consumer_stuck" {
		t.Fatalf("events %v", got)
	}
}
