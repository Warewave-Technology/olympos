//go:build dev

package server_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/apitest"
)

// The restore runners' activity rows (restore_runner.*,
// restore_runner_image.*) have no cluster, and Settings › Restore runners
// is for admins of scope all: the activity list shows them to those admins
// only (finding 11 of the v0.7 security review). Other rows without a
// cluster stay visible to every reader, and a cluster's rows to its
// readers.
func TestRunnerActivityHiddenFromScopedReader(t *testing.T) {
	e := apitest.New(t, apitest.Options{})
	ctx := context.Background()
	var dev string
	if err := e.DB.QueryRow(ctx, `INSERT INTO clusters (name, labels) VALUES ('dev-1', '{"env":"dev"}') RETURNING id::text`).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO activity_log (actor_kind, action, object_type, object_id, details) VALUES ('system', 'restore_runner.enrolled', 'restore_runner', 'r1', '{"cert_serial":"5e7a1"}')`,
		`INSERT INTO activity_log (actor_kind, action, object_type, object_id, details) VALUES ('system', 'restore_runner.refused', 'restore_runner', 'r1', '{"peer":"10.0.0.9"}')`,
		`INSERT INTO activity_log (actor_kind, action, object_type, object_id, details) VALUES ('system', 'restore_runner_image.approved', 'restore_runner_image', 'i1', '{}')`,
		`INSERT INTO activity_log (actor_kind, action, object_type, object_id, details) VALUES ('system', 'destination.created', 'destination', 'd1', '{}')`,
		`INSERT INTO activity_log (actor_kind, action, object_type, object_id, cluster_id, details) VALUES ('system', 'backup.started', 'backup_job', 'j1', '` + dev + `', '{}')`,
	} {
		if _, err := e.DB.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	runnerRows := []string{"restore_runner.enrolled", "restore_runner.refused", "restore_runner_image.approved"}
	others := []string{"destination.created", "backup.started"}
	for _, c := range []struct {
		grant   string
		runners bool
	}{
		{"admin", true},
		{"viewer", false},
		{"admin@env=dev", false},
		{"viewer@env=dev", false},
	} {
		t.Run(c.grant, func(t *testing.T) {
			cl := e.Login(e.Principal(strings.NewReplacer("@", "-", "=", "-").Replace(c.grant), "Member", c.grant))
			var got struct {
				Items []struct {
					Action string `json:"action"`
				} `json:"items"`
			}
			// Each query, and the runner rows it finds when they are shown.
			for q, finds := range map[string][]string{"": runnerRows, "?q=restore_runner": runnerRows, "?action=restore_runner": runnerRows,
				"?object_type=restore_runner": runnerRows[:2]} {
				got.Items = nil
				if code := cl.Do("GET", "/api/v1/activity"+q, nil, &got); code != 200 {
					t.Fatalf("activity%s: %d", q, code)
				}
				var actions []string
				for _, it := range got.Items {
					actions = append(actions, it.Action)
				}
				for _, a := range finds {
					if slices.Contains(actions, a) != c.runners {
						t.Errorf("activity%s: %s shown %v, want %v (%v)", q, a, !c.runners, c.runners, actions)
					}
				}
				if q != "" {
					continue
				}
				for _, a := range others {
					if !slices.Contains(actions, a) {
						t.Errorf("activity: %s hidden (%v)", a, actions)
					}
				}
			}
		})
	}
}

// cr.opened rows written before v0.8 carry items[].fingerprint. The rows
// stay as they are (the log is append-only), but the API never returns the
// fingerprints and the search does not match them: otherwise anyone who
// reads the activity log could test guesses against an old fingerprint.
func TestActivityHidesLegacyFingerprints(t *testing.T) {
	e := apitest.New(t, apitest.Options{})
	ctx := context.Background()
	if _, err := e.DB.Exec(ctx, `INSERT INTO activity_log (actor_kind, action, object_type, object_id, details)
		VALUES ('system', 'cr.opened', 'change_request', 'legacy-cr', '{"vault":"payments","items":[{"op":"put","ref":"secret/app","key":"db_password","fingerprint":"hm:aaaa·bbbb·cccc"}]}')`); err != nil {
		t.Fatal(err)
	}
	cl := e.Login(e.Principal("reader", "Member", "viewer"))
	type row struct {
		Action   string         `json:"action"`
		ObjectID string         `json:"object_id"`
		Details  map[string]any `json:"details"`
	}
	var got struct {
		Items []row `json:"items"`
	}
	if code := cl.Do("GET", "/api/v1/activity?action=cr.opened", nil, &got); code != 200 {
		t.Fatalf("activity: %d", code)
	}
	var legacy *row
	for i := range got.Items {
		if got.Items[i].ObjectID == "legacy-cr" {
			legacy = &got.Items[i]
		}
	}
	if legacy == nil {
		t.Fatalf("legacy cr.opened row not listed: %+v", got.Items)
	}
	items, _ := legacy.Details["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items: %v", legacy.Details)
	}
	it, _ := items[0].(map[string]any)
	if _, ok := it["fingerprint"]; ok {
		t.Fatalf("fingerprint returned: %v", it)
	}
	if it["key"] != "db_password" || it["op"] != "put" {
		t.Fatalf("other item fields lost: %v", it)
	}
	if legacy.Details["vault"] != "payments" {
		t.Fatalf("details lost: %v", legacy.Details)
	}
	for _, q := range []string{"hm:aaaa", "bbbb", "fingerprint"} {
		got.Items = nil
		if code := cl.Do("GET", "/api/v1/activity?q="+q, nil, &got); code != 200 {
			t.Fatalf("activity?q=%s: %d", q, code)
		}
		for _, r := range got.Items {
			if r.ObjectID == "legacy-cr" {
				t.Fatalf("?q=%s matches the legacy row's fingerprint", q)
			}
		}
	}
	// The rest of the row stays searchable.
	got.Items = nil
	if code := cl.Do("GET", "/api/v1/activity?q=db_password", nil, &got); code != 200 || len(got.Items) == 0 || got.Items[0].ObjectID != "legacy-cr" {
		t.Fatalf("?q=db_password: %d %+v", code, got.Items)
	}
	// The database keeps the row unchanged.
	var raw string
	if err := e.DB.QueryRow(ctx, `SELECT details::text FROM activity_log WHERE object_id = 'legacy-cr'`).Scan(&raw); err != nil || !strings.Contains(raw, "hm:aaaa") {
		t.Fatalf("legacy row changed: %q %v", raw, err)
	}
}
