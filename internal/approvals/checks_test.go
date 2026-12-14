package approvals

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/environment"
)

func TestCheckMessages(t *testing.T) {
	id := uuid.MustParse("0123abcd-0000-4000-8000-000000000000")
	cases := []struct {
		got  Check
		want Check
	}{
		{baseCheck(3, 3, ""), Check{ID: CheckBaseVersion, OK: true, Blocking: true, Message: "Secret is still at v3", CurrentVersion: 3}},
		{baseCheck(3, 4, "ada → bob"), Check{ID: CheckBaseVersion, Blocking: true, CurrentVersion: 4, ChangedBy: "ada → bob",
			Message: "Changed to v4 by ada → bob, review your draft again"}},
		{baseCheck(3, 0, ""), Check{ID: CheckBaseVersion, Blocking: true, Message: "The secret no longer exists; review your draft again"}},
		{openCheck(nil), Check{ID: CheckOpenRequest, OK: true, Blocking: true, Message: "No other open request on this secret"}},
		{openCheck(&id), Check{ID: CheckOpenRequest, Blocking: true, OpenRequestID: &id, Message: "CR-0123abcd is open on this secret"}},
		{approversCheck(0), Check{ID: CheckEligibleApprovers, Blocking: true,
			Message: "Nobody else can approve this request. An admin can grant vault-approver on this vault's cluster."}},
		{approversCheck(1), Check{ID: CheckEligibleApprovers, OK: true, Blocking: true, Message: "1 person can approve"}},
		{approversCheck(2), Check{ID: CheckEligibleApprovers, OK: true, Blocking: true, Message: "2 people can approve"}},
		{reuseCheck(nil), Check{ID: CheckReuse, OK: true, Message: "Not values you wrote before"}},
		{reuseCheck([]string{"A", "B"}), Check{ID: CheckReuse, Message: "The new value of A, B is a value you wrote here before"}},
		{expiryCheck(time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC)), Check{ID: CheckExpiry, OK: true, Message: "Expires at 2026-12-17 09:30 UTC if nobody decides"}},
	}
	for _, c := range cases {
		g, w := c.got, c.want
		if g.ID != w.ID || g.OK != w.OK || g.Blocking != w.Blocking || g.Message != w.Message || g.CurrentVersion != w.CurrentVersion ||
			g.ChangedBy != w.ChangedBy || (g.OpenRequestID == nil) != (w.OpenRequestID == nil) {
			t.Fatalf("got %+v, want %+v", g, w)
		}
	}
}

func preflightOf(checks ...Check) *Preflight {
	pf := &Preflight{Environment: environment.Classify(map[string]string{"env": "prod"})}
	pf.Checks = checks
	pf.OK = blockingOK(checks)
	return pf
}

func TestSubmitRefusalOrder(t *testing.T) {
	id := uuid.New()
	green := []Check{baseCheck(3, 3, ""), openCheck(nil), approversCheck(1), reuseCheck(nil), expiryCheck(time.Now())}
	all := []Check{baseCheck(3, 4, "outside Olympos"), openCheck(&id), approversCheck(0), reuseCheck([]string{"K"}), expiryCheck(time.Now())}
	if pf := preflightOf(green...); !pf.OK || submitRefusal(pf, true, false) != nil {
		t.Fatal("a green preflight refuses nothing")
	}
	if pf := preflightOf(green...); submitRefusal(pf, false, false).code != "production_confirmation_required" {
		t.Fatal("production needs the confirmation")
	}
	dev := preflightOf(green...)
	dev.Environment = environment.Classify(map[string]string{"env": "dev"})
	if submitRefusal(dev, false, false) != nil {
		t.Fatal("dev needs no confirmation")
	}
	// Order: open request, base moved, approvers, production, reuse.
	want := []struct {
		status int
		code   string
	}{
		{http.StatusConflict, "path_locked"},
		{http.StatusConflict, "base_version_moved"},
		{http.StatusUnprocessableEntity, "no_eligible_approvers"},
		{http.StatusUnprocessableEntity, "production_confirmation_required"},
		{http.StatusUnprocessableEntity, "reuse_not_acknowledged"},
	}
	checks := append([]Check(nil), all...)
	pass := map[string]Check{CheckOpenRequest: openCheck(nil), CheckBaseVersion: baseCheck(3, 3, ""), CheckEligibleApprovers: approversCheck(1)}
	confirmed := false
	for i, w := range want {
		r := submitRefusal(preflightOf(checks...), confirmed, false)
		if r == nil || r.status != w.status || r.code != w.code {
			t.Fatalf("step %d: got %+v, want %d %s", i, r, w.status, w.code)
		}
		switch w.code {
		case "path_locked":
			if r.body["open_request_id"] != id {
				t.Fatalf("path_locked body: %v", r.body)
			}
		case "base_version_moved":
			if r.body["current_version"] != 4 {
				t.Fatalf("base_version_moved body: %v", r.body)
			}
		case "production_confirmation_required":
			confirmed = true
			continue
		}
		for j := range checks {
			if p, ok := pass[checks[j].ID]; ok && checks[j].ID == idOf(w.code) {
				checks[j] = p
			}
		}
	}
	if r := submitRefusal(preflightOf(checks...), true, true); r != nil {
		t.Fatalf("acknowledged reuse: %+v", r)
	}
}

func idOf(code string) string {
	return map[string]string{"path_locked": CheckOpenRequest, "base_version_moved": CheckBaseVersion,
		"no_eligible_approvers": CheckEligibleApprovers}[code]
}

func TestRefusalBodiesCarryNoFingerprint(t *testing.T) {
	pf := preflightOf(baseCheck(3, 3, ""), openCheck(nil), approversCheck(1), reuseCheck([]string{"PASSWORD"}), expiryCheck(time.Now()))
	pf.Items = []PreflightItem{{Key: "PASSWORD", Op: OpReplace, Fingerprint: "hm:aaaa·bbbb·cccc", Reused: true}}
	r := submitRefusal(pf, true, false)
	if r == nil || r.code != "reuse_not_acknowledged" {
		t.Fatalf("refusal: %+v", r)
	}
	for k, v := range r.body {
		if s, ok := v.(string); ok && strings.Contains(s, "hm:") {
			t.Fatalf("%s carries a fingerprint: %v", k, v)
		}
	}
}

func TestExpiringTitle(t *testing.T) {
	for _, c := range []struct {
		left time.Duration
		want string
	}{
		{12 * time.Hour, "Change request expires in 12 hours"},
		{11*time.Hour + time.Second, "Change request expires in 12 hours"},
		{11 * time.Hour, "Change request expires in 11 hours"},
		{90 * time.Minute, "Change request expires in 2 hours"},
		{time.Hour, "Change request expires in 1 hour"},
		{time.Minute, "Change request expires in 1 hour"},
		{-time.Minute, "Change request expires in 1 hour"},
	} {
		if got := expiringTitle(c.left); got != c.want {
			t.Errorf("%v: %q, want %q", c.left, got, c.want)
		}
	}
}
