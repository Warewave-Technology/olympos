package azure

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure/armtest"
)

// argTables serves Resource Graph queries by their table: the posture
// tests' one handler for every query.
func argTables(t *testing.T, rec *armtest.Recorder, files map[string]string) {
	t.Helper()
	rec.Handle("POST", "/providers/Microsoft.ResourceGraph/resources", func(req *http.Request) (int, http.Header, []byte) {
		var b struct {
			Subscriptions []string
			Query         string
			Options       map[string]any
		}
		_ = json.NewDecoder(req.Body).Decode(&b)
		if len(b.Subscriptions) != 1 || b.Subscriptions[0] != prodSub {
			t.Errorf("subscriptions %v", b.Subscriptions)
		}
		table, _, _ := strings.Cut(strings.TrimSpace(b.Query), "\n")
		table = strings.TrimSpace(table)
		if table == "securityresources" && strings.Contains(b.Query, "securescores") {
			table = "securescores"
		}
		if skip, _ := b.Options["$skipToken"].(string); skip != "" {
			table += " " + skip
		}
		f, ok := files[table]
		if !ok {
			t.Errorf("no recorded answer for %q", table)
			return 404, nil, []byte(`{}`)
		}
		return 200, nil, mustRead(t, f)
	})
}

// The posture reads keep only the subscription's rows, page through
// Resource Graph, and decode the positive lists.
func TestPostureReads(t *testing.T) {
	r, rec := reader(t)
	argTables(t, rec, map[string]string{
		"resources":              "testdata/arg-posture-1.json",
		"resources cG9zdHVyZS0y": "testdata/arg-posture-2.json",
		"authorizationresources": "testdata/arg-authorization.json",
		"securityresources":      "testdata/arg-defender.json",
		"securescores":           "testdata/arg-securescore.json",
		"policyresources":        "testdata/arg-policy.json",
		"advisorresources":       "testdata/arg-advisor.json",
	})
	rec.File("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.Security/pricings", "testdata/pricings.json")
	ctx := context.Background()

	var res []PostureResource
	trunc, err := r.PostureResources(ctx, prodSub, 1000, func(p PostureResource) error { res = append(res, p); return nil })
	if err != nil || trunc || len(res) != 4 {
		t.Fatalf("posture: %v %v %d", trunc, err, len(res))
	}
	env := Env{SubscriptionID: prodSub, Now: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)}
	var fs []Finding
	for _, p := range res {
		f, err := EvaluateResource(env, p)
		if err != nil {
			t.Fatal(err)
		}
		fs = append(fs, f...)
	}
	for _, want := range []string{RuleStoragePublicBlob, RuleStorageSharedKey, RuleNSGOpenAdminPort, RuleUnattachedDisk} {
		if !has(fs, want) {
			t.Errorf("no %s in %+v", want, fs)
		}
	}
	if len(fs) != 4 {
		t.Errorf("%d findings: %+v", len(fs), fs)
	}

	as, roles, trunc, err := r.Authorization(ctx, prodSub, 1000)
	if err != nil || trunc || len(as) != 1 || len(roles) != 1 || as[0].PrincipalType != "ServicePrincipal" || !strings.HasSuffix(as[0].RoleDefinitionID, RoleContributor) {
		t.Fatalf("authorization: %v %+v %+v", err, as, roles)
	}
	if fs := EvaluateAuthorization(env, as, roles); !has(fs, RuleRBACPrivilegedSP) || !has(fs, RuleRBACWildcardRole) {
		t.Errorf("rbac %+v", fs)
	}

	ass, trunc, err := r.Assessments(ctx, prodSub, 1000)
	if err != nil || trunc || len(ass) != 2 {
		t.Fatalf("assessments: %v %+v", err, ass)
	}
	cur, max, ok, err := r.SecureScore(ctx, prodSub)
	if err != nil || !ok || cur != 31.5 || max != 58 {
		t.Fatalf("score %v %v %v %v", cur, max, ok, err)
	}
	plans, err := r.Pricings(ctx, prodSub)
	if err != nil || len(plans) != 3 || plans["VirtualMachines"] != "Standard" || plans["StorageAccounts"] != "Free" {
		t.Fatalf("pricings %v %v", plans, err)
	}
	ps, _, err := r.PolicyStates(ctx, prodSub, 1000)
	if err != nil || len(ps) != 2 {
		t.Fatalf("policy %v %+v", err, ps)
	}
	ad, _, err := r.Advices(ctx, prodSub, 1000)
	if err != nil || len(ad) != 1 || ad[0].Impact != "Medium" {
		t.Fatalf("advisor %v %+v", err, ad)
	}

	merged := Merge(fs, ass, ps, ad, func(string) (string, string) { return "", "" })
	var shared *Finding
	for i := range merged {
		if merged[i].RuleID == RuleStorageSharedKey {
			shared = &merged[i]
		}
	}
	if shared == nil || strings.Join(shared.Sources, ",") != "defender,olympos,policy" {
		t.Fatalf("merged shared key %+v", shared)
	}
	// 4 Olympos + 1 unmapped Defender + 1 unmapped policy + 1 Advisor.
	if len(merged) != 7 {
		t.Errorf("%d merged: %+v", len(merged), merged)
	}
}

// Without Defender, there is no secure score: ok is false, no error.
func TestSecureScoreAbsent(t *testing.T) {
	r, rec := reader(t)
	rec.JSON("POST", "/providers/Microsoft.ResourceGraph/resources", 200, `{"totalRecords":0,"count":0,"data":[]}`)
	_, _, ok, err := r.SecureScore(context.Background(), prodSub)
	if ok || err != nil {
		t.Fatal(ok, err)
	}
}

// A refused read (the identity lacks the role) is a 403 the caller can
// tell apart.
func TestPricingsForbidden(t *testing.T) {
	r, rec := reader(t)
	rec.JSON("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.Security/pricings", 403, `{"error":{"code":"AuthorizationFailed","message":"no"}}`)
	_, err := r.Pricings(context.Background(), prodSub)
	if !arm.Forbidden(err) {
		t.Fatalf("%v", err)
	}
}

// The Activity Log is read for a UTC window with the allowlisted filter
// only, page by page, and decodes no more than the risky changes need.
func TestActivityLog(t *testing.T) {
	r, rec := reader(t)
	path := "/subscriptions/" + prodSub + "/providers/Microsoft.Insights/eventtypes/management/values"
	rec.Handle("GET", path, func(req *http.Request) (int, http.Header, []byte) {
		f := req.URL.Query().Get("$filter")
		if f != "eventTimestamp ge '2026-12-20T09:45:00Z' and eventTimestamp le '2026-12-20T10:15:00Z'" {
			t.Errorf("filter %q", f)
		}
		if req.URL.Query().Get("$skiptoken") == "page2" {
			return 200, nil, mustRead(t, "testdata/activity-log-2.json")
		}
		return 200, nil, mustRead(t, "testdata/activity-log-1.json")
	})
	loc := time.FixedZone("x", 3600)
	var evs []ActivityEvent
	trunc, err := r.ActivityLog(context.Background(), prodSub, time.Date(2026, 12, 20, 10, 45, 0, 0, loc), time.Date(2026, 12, 20, 11, 15, 0, 0, loc), 100,
		func(e ActivityEvent) error { evs = append(evs, e); return nil })
	if err != nil || trunc || len(evs) != 6 {
		t.Fatalf("%v %v %d", trunc, err, len(evs))
	}
	e := evs[1]
	if e.Operation != "microsoft.network/networksecuritygroups/securityrules/write" || e.Status != "Succeeded" || e.Caller != "ops@contoso.example" ||
		!strings.HasSuffix(e.ResourceID, "/securityrules/ssh") || e.At.IsZero() {
		t.Fatalf("%+v", e)
	}
	trunc, err = r.ActivityLog(context.Background(), prodSub, time.Date(2026, 12, 20, 9, 45, 0, 0, time.UTC), time.Date(2026, 12, 20, 10, 15, 0, 0, time.UTC), 2,
		func(ActivityEvent) error { return nil })
	if err != nil || !trunc {
		t.Fatalf("max: %v %v", trunc, err)
	}
}

func TestPublicAccessChanges(t *testing.T) {
	r, rec := reader(t)
	rec.Handle("POST", "/providers/Microsoft.ResourceGraph/resources", func(req *http.Request) (int, http.Header, []byte) {
		var b struct{ Query string }
		_ = json.NewDecoder(req.Body).Decode(&b)
		if !strings.HasPrefix(b.Query, "resourcechanges") || !strings.Contains(b.Query, "datetime(2026-12-20T09:45:00Z)") {
			t.Errorf("query %q", b.Query)
		}
		return 200, nil, mustRead(t, "testdata/arg-resourcechanges.json")
	})
	cs, _, err := r.PublicAccessChanges(context.Background(), prodSub, time.Date(2026, 12, 20, 9, 45, 0, 0, time.UTC), time.Date(2026, 12, 20, 10, 15, 0, 0, time.UTC), 100)
	if err != nil || len(cs) != 1 || cs[0].AllowBlobPublicAccess != "true" || cs[0].ChangedBy != "devops@contoso.example" {
		t.Fatalf("%v %+v", err, cs)
	}
}
