//go:build dev

package queues_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// TestAlertSettingsAPI: the default alerts are read by every role and
// changed by operator with scope all; picking channels routes the alert
// and its resolved event both.
func TestAlertSettingsAPI(t *testing.T) {
	r := newReadEnv(t)
	ctx := context.Background()
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	scopedOp := r.e.Login(r.e.Principal("sam", "Member", "operator@env=prod"))
	op := r.e.Login(r.e.Principal("olga", "Member", "operator"))
	var ch uuid.UUID
	if err := r.e.DB.QueryRow(ctx, `INSERT INTO notification_channels (slack_channel_id, name) VALUES ('C0123ABCD', 'platform') RETURNING id`).
		Scan(&ch); err != nil {
		t.Fatal(err)
	}

	var got struct {
		Alerts  []queues.AlertSetting
		CanEdit bool `json:"can_edit"`
	}
	if code := viewer.Do("GET", "/api/v1/queues/alert-settings", nil, &got); code != 200 || len(got.Alerts) != 9 || got.CanEdit {
		t.Fatalf("get: %d %+v", code, got)
	}
	lag := got.Alerts[0]
	if lag.Name != "consumer_lag" || !lag.Enabled || lag.Values["minutes"] != 15 || lag.Values["pending"] != 1000 ||
		lag.WhenText != "Pending grows for 15 min and is above 1,000" || len(lag.ChannelIDs) != 0 || lag.Event != "queue.consumer_lag" ||
		lag.ResolvedEvent != "queue.consumer_lag_resolved" {
		t.Fatalf("defaults %+v", lag)
	}
	// No route is seeded.
	if n := count(t, r.e.DB, `SELECT count(*) FROM notification_routes WHERE event_type LIKE 'queue.%'`); n != 0 {
		t.Fatalf("%d routes", n)
	}

	body := map[string]any{"enabled": true, "params": map[string]any{"minutes": 20, "pending": 5000}, "channel_ids": []string{ch.String()}}
	for _, c := range []*struct {
		name string
		code int
	}{{"viewer", 403}, {"scoped operator", 403}} {
		cl := viewer
		if c.name == "scoped operator" {
			cl = scopedOp
		}
		if code := cl.Do("PUT", "/api/v1/queues/alert-settings/consumer_lag", body, nil); code != c.code {
			t.Fatalf("%s: %d", c.name, code)
		}
	}
	if code := op.Do("PUT", "/api/v1/queues/alert-settings/consumer_lag", body, &got); code != 200 {
		t.Fatalf("put: %d", code)
	}
	if got.Alerts[0].Values["minutes"] != 20 || len(got.Alerts[0].ChannelIDs) != 1 || len(got.Alerts[0].ResolvedChannelIDs) != 1 {
		t.Fatalf("after %+v", got.Alerts[0])
	}
	if n := count(t, r.e.DB, `SELECT count(*) FROM notification_routes WHERE channel_id = $1
		AND event_type IN ('queue.consumer_lag', 'queue.consumer_lag_resolved')`, ch); n != 2 {
		t.Fatalf("%d routes", n)
	}
	if n := count(t, r.e.DB, `SELECT count(*) FROM activity_log WHERE action = 'queue.alert_default.updated'`); n != 1 {
		t.Fatal("audit")
	}
	// No channel: both routes go.
	body["channel_ids"] = []string{}
	if code := op.Do("PUT", "/api/v1/queues/alert-settings/consumer_lag", body, nil); code != 200 {
		t.Fatalf("put: %d", code)
	}
	if n := count(t, r.e.DB, `SELECT count(*) FROM notification_routes WHERE event_type LIKE 'queue.%'`); n != 0 {
		t.Fatalf("%d routes", n)
	}
	for _, bad := range []map[string]any{
		{"enabled": true, "params": map[string]any{"minutes": 1}},
		{"enabled": true, "params": map[string]any{"bogus": 1}},
		{"params": map[string]any{}},
		{"enabled": true, "channel_ids": []string{uuid.NewString()}},
		{"enabled": true, "channel_id": ch.String()},
	} {
		if code := op.Do("PUT", "/api/v1/queues/alert-settings/consumer_lag", bad, nil); code != 422 {
			t.Fatalf("%v: %d", bad, code)
		}
	}
	if code := op.Do("PUT", "/api/v1/queues/alert-settings/nope", body, nil); code != 404 {
		t.Fatalf("unknown alert: %d", code)
	}
}

// TestClusterAlertsAPI: a cluster's alerts and overrides, changed by an
// operator scoped to it; the diagnoses on the read API.
func TestClusterAlertsAPI(t *testing.T) {
	r := newReadEnv(t)
	ctx := context.Background()
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	scopedOp := r.e.Login(r.e.Principal("sam", "Member", "operator@env=prod"))
	stagingOp := r.e.Login(r.e.Principal("stan", "Member", "operator@env=staging"))

	// Evaluate the collection: the golden cluster has a stream at its limit.
	r.col.Alerts = &queues.Alerts{DB: r.e.DB, Log: quiet()}
	r.now = r.now.Add(30 * time.Second)
	if err := r.col.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	var al struct {
		Open, Recent []queues.ClusterAlert
		Rules        []queues.ClusterRule
		CanEdit      bool `json:"can_edit"`
	}
	if code := viewer.Do("GET", r.path("/alerts"), nil, &al); code != 200 || len(al.Rules) != 9 || al.CanEdit {
		t.Fatalf("alerts: %d %+v", code, al)
	}
	if len(al.Open) != 1 || al.Open[0].Alert != "stream_limit" || al.Open[0].Stream != "EVENTS" || al.Open[0].Label != "Stream near a limit" {
		t.Fatalf("open %+v", al.Open)
	}
	var d queues.ClusterDetail
	if code := viewer.Do("GET", r.path(""), nil, &d); code != 200 || d.OpenAlerts != 1 || len(d.Attention) < 2 {
		t.Fatalf("cluster: %d %+v", code, d.ClusterRow)
	}
	var list struct {
		Summary queues.Summary
	}
	if code := viewer.Do("GET", "/api/v1/queues/clusters", nil, &list); code != 200 || list.Summary.OpenAlerts != 1 ||
		list.Summary.OpenAlertFirst == "" {
		t.Fatalf("summary: %d %+v", code, list.Summary)
	}
	var streams struct{ Items []queues.Stream }
	if code := viewer.Do("GET", r.path("/streams"), nil, &streams); code != 200 {
		t.Fatal(code)
	}
	for _, s := range streams.Items {
		if s.Name == "EVENTS" && (len(s.Attention) != 1 || s.Attention[0].Rule != "stream_limit" || s.Attention[0].Alert != "stream_limit") {
			t.Fatalf("EVENTS attention %+v", s.Attention)
		}
	}
	var cons struct{ Items []queues.Consumer }
	if code := viewer.Do("GET", r.path("/consumers?state=ok"), nil, &cons); code != 200 || len(cons.Items) == 0 {
		t.Fatalf("consumers: %d", code)
	}
	for _, c := range cons.Items {
		if c.State != "ok" || c.Attention == nil {
			t.Fatalf("consumer %+v", c)
		}
	}
	if code := viewer.Do("GET", r.path("/consumers?state=sleepy"), nil, nil); code != 422 {
		t.Fatalf("bad state: %d", code)
	}

	// Overrides.
	body := map[string]any{"enabled": false, "params": map[string]any{"percent": 99}, "channel_id": nil}
	if code := viewer.Do("PUT", r.path("/alerts/stream_limit"), body, nil); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
	if code := stagingOp.Do("PUT", r.path("/alerts/stream_limit"), body, nil); code != 404 {
		t.Fatalf("out of scope: %d", code)
	}
	var rules struct{ Rules []queues.ClusterRule }
	if code := scopedOp.Do("PUT", r.path("/alerts/stream_limit"), body, &rules); code != 200 {
		t.Fatalf("put: %d", code)
	}
	var sl queues.ClusterRule
	for _, x := range rules.Rules {
		if x.Name == "stream_limit" {
			sl = x
		}
	}
	if !sl.Overridden || sl.Enabled || sl.Values["percent"] != 99 || !sl.Default.Enabled || sl.Default.Values["percent"] != 90 {
		t.Fatalf("override %+v", sl)
	}
	// The next collection resolves the alert: turned off.
	r.now = r.now.Add(30 * time.Second)
	if err := r.col.CollectNow(ctx); err != nil {
		t.Fatal(err)
	}
	if code := viewer.Do("GET", r.path("/alerts"), nil, &al); code != 200 || len(al.Open) != 0 || len(al.Recent) != 1 ||
		al.Recent[0].Resolution != "turned_off" {
		t.Fatalf("after override: %+v", al)
	}
	if code := scopedOp.Do("PUT", r.path("/alerts/stream_limit"), map[string]any{"enabled": true, "channel_id": "nope"}, nil); code != 422 {
		t.Fatalf("bad channel: %d", code)
	}
	if code := scopedOp.Do("DELETE", r.path("/alerts/stream_limit"), nil, &rules); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	for _, x := range rules.Rules {
		if x.Overridden {
			t.Fatalf("still overridden: %+v", x)
		}
	}
	if n := count(t, r.e.DB, `SELECT count(*) FROM activity_log WHERE action IN ('queue.alert_override.set', 'queue.alert_override.removed')`); n != 2 {
		t.Fatalf("%d audit entries", n)
	}
}

// TestCollectionSettingsAPI: admin only, within the bounds.
func TestCollectionSettingsAPI(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	op := r.e.Login(r.e.Principal("olga", "Member", "operator"))
	admin := r.e.Login(r.e.Principal("ada", "Member", "admin"))
	var v queues.CollectionView
	if code := viewer.Do("GET", "/api/v1/queues/collection", nil, &v); code != 200 || v.IntervalSeconds != 30 || v.SampleRetentionDays != 14 ||
		v.HourlyRetentionDays != 90 || v.Set || v.CanEdit {
		t.Fatalf("get: %d %+v", code, v)
	}
	body := map[string]any{"interval_seconds": 60, "sample_retention_days": 7, "hourly_retention_days": 30}
	if code := op.Do("PUT", "/api/v1/queues/collection", body, nil); code != 403 {
		t.Fatalf("operator: %d", code)
	}
	if code := admin.Do("PUT", "/api/v1/queues/collection", body, &v); code != 200 || v.IntervalSeconds != 60 || v.SampleRetentionDays != 7 ||
		!v.Set || v.Defaults.IntervalSeconds != 30 {
		t.Fatalf("put: %d %+v", code, v)
	}
	c, set, err := queues.ReadCollection(context.Background(), r.e.DB, queues.Collection{}, nil)
	if err != nil || !set || c.Interval.Seconds() != 60 || c.HourlyRetention.Hours() != 30*24 {
		t.Fatalf("stored %+v %v %v", c, set, err)
	}
	for _, bad := range []map[string]any{
		{"interval_seconds": 10, "sample_retention_days": 7, "hourly_retention_days": 30},
		{"interval_seconds": 301, "sample_retention_days": 7, "hourly_retention_days": 30},
		{"interval_seconds": 30, "sample_retention_days": 0, "hourly_retention_days": 30},
		{"interval_seconds": 30, "sample_retention_days": 14, "hourly_retention_days": 7},
		{"interval_seconds": 30, "sample_retention_days": 14},
	} {
		if code := admin.Do("PUT", "/api/v1/queues/collection", bad, nil); code != 422 {
			t.Fatalf("%v: %d", bad, code)
		}
	}
	if n := count(t, r.e.DB, `SELECT count(*) FROM activity_log WHERE action = 'queue.collection.updated'`); n != 1 {
		t.Fatal("audit")
	}
	// A principal without any grant reads neither the collection settings
	// nor the alert settings (docs/security-review-v0.9.md finding 8): one
	// signed in whose grants were then removed.
	nadia := r.e.Principal("nadia", "Member", "viewer")
	nobody := r.e.Login(nadia)
	if code := nobody.Do("GET", "/api/v1/queues/collection", nil, nil); code != 200 {
		t.Fatalf("viewer: %d", code)
	}
	if _, err := r.e.DB.Exec(context.Background(), `DELETE FROM grants WHERE principal_id = $1`, nadia.ID); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/api/v1/queues/collection", "/api/v1/queues/alert-settings", "/api/v1/queues/workloads",
		"/api/v1/queues/clusters"} {
		if code := nobody.Do("GET", p, nil, nil); code != 403 && code != 401 {
			t.Fatalf("%s without a grant: %d", p, code)
		}
	}
}

// TestCollectionSettingsCheckedOnRead: a stored row out of the bounds (a
// restored database, a manual fix) is not applied as it is: each value out
// of its bounds takes its default (docs/security-review-v0.9.md finding 7).
func TestCollectionSettingsCheckedOnRead(t *testing.T) {
	r := newReadEnv(t)
	ctx := context.Background()
	def := queues.Collection{Interval: 30 * time.Second, SampleRetention: 14 * 24 * time.Hour, HourlyRetention: 90 * 24 * time.Hour}
	for raw, want := range map[string]queues.Collection{
		`{"interval_seconds":0,"sample_retention_days":0,"hourly_retention_days":0}`:     def,
		`{"interval_seconds":-5,"sample_retention_days":31,"hourly_retention_days":401}`: def,
		`{"interval_seconds":14,"sample_retention_days":7,"hourly_retention_days":3}`: {Interval: 30 * time.Second,
			SampleRetention: 7 * 24 * time.Hour, HourlyRetention: 7 * 24 * time.Hour},
		`{"interval_seconds":300,"sample_retention_days":30,"hourly_retention_days":400}`: {Interval: 5 * time.Minute,
			SampleRetention: 30 * 24 * time.Hour, HourlyRetention: 400 * 24 * time.Hour},
	} {
		if _, err := r.e.DB.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, $2)
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, queues.CollectionSettingsKey, raw); err != nil {
			t.Fatal(err)
		}
		got, set, err := queues.ReadCollection(ctx, r.e.DB, def, nil)
		if err != nil || !set || got != want {
			t.Errorf("%s: %+v, want %+v (%v)", raw, got, want, err)
		}
		s := &queues.Settings{DB: r.e.DB, Defaults: def}
		if iv := s.Get(ctx).Interval; iv < queues.MinInterval || iv > queues.MaxInterval {
			t.Errorf("%s: interval %s in force", raw, iv)
		}
	}
}
