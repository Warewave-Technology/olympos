//go:build dev

package clouds

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
)

// posture answers the C2 reads of the prod subscription; each field can
// be changed between runs.
type postureAnswers struct {
	mu         sync.Mutex
	posture1   string // the first page of the posture query (a file or inline JSON)
	posture2   string // its second page, or "" for none
	policy     int    // the status of the policy query (200 or an error)
	pricings   int    // the status of the pricings read
	activity2  string // the second Activity Log page
	policyFile string
}

func (p *postureAnswers) get() postureAnswers {
	p.mu.Lock()
	defer p.mu.Unlock()
	return postureAnswers{posture1: p.posture1, posture2: p.posture2, policy: p.policy, pricings: p.pricings, activity2: p.activity2, policyFile: p.policyFile}
}

func (p *postureAnswers) set(f func(*postureAnswers)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}

func body(t *testing.T, s string) []byte {
	if strings.HasPrefix(s, "{") {
		return []byte(s)
	}
	return read(t, td+s)
}

// postureFixtures replaces the Resource Graph answers with one per table,
// and records the pricings, the Activity Log and the resource changes.
func postureFixtures(t *testing.T, x *env) *postureAnswers {
	ans := &postureAnswers{posture1: "arg-posture-1.json", posture2: "arg-posture-2.json", policy: 200, pricings: 200, activity2: "activity-log-2.json",
		policyFile: "arg-policy.json"}
	x.rec.Handle("POST", "/providers/Microsoft.ResourceGraph/resources", func(r *http.Request) (int, http.Header, []byte) {
		var b struct {
			Subscriptions []string
			Query         string
			Options       map[string]any
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if len(b.Subscriptions) != 1 {
			t.Errorf("subscriptions %v", b.Subscriptions)
		}
		if b.Subscriptions[0] != prodSub {
			return 200, nil, []byte(`{"data":[]}`)
		}
		a := ans.get()
		skip, _ := b.Options["$skipToken"].(string)
		table, _, _ := strings.Cut(strings.TrimSpace(b.Query), "\n")
		switch strings.TrimSpace(table) {
		case "resources":
			if !strings.Contains(b.Query, "type in~") {
				if skip == "cGFnZS0y" {
					return 200, nil, read(t, td+"arg-inventory-2.json")
				}
				return 200, nil, read(t, td+"arg-inventory-1.json")
			}
			if skip == "cG9zdHVyZS0y" {
				return 200, nil, body(t, a.posture2)
			}
			out := body(t, a.posture1)
			if a.posture2 == "" {
				var m map[string]any
				_ = json.Unmarshal(out, &m)
				delete(m, "$skipToken")
				out, _ = json.Marshal(m)
			}
			return 200, nil, out
		case "authorizationresources":
			return 200, nil, read(t, td+"arg-authorization.json")
		case "securityresources":
			if strings.Contains(b.Query, "securescores") {
				return 200, nil, read(t, td+"arg-securescore.json")
			}
			return 200, nil, read(t, td+"arg-defender.json")
		case "policyresources":
			if a.policy != 200 {
				return a.policy, nil, []byte(`{"error":{"code":"BadRequest","message":"policy query failed"}}`)
			}
			return 200, nil, body(t, a.policyFile)
		case "advisorresources":
			return 200, nil, read(t, td+"arg-advisor.json")
		case "resourcechanges":
			return 200, nil, read(t, td+"arg-resourcechanges.json")
		}
		t.Errorf("unexpected query %q", table)
		return 400, nil, []byte(`{}`)
	})
	x.rec.Handle("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.Security/pricings", func(*http.Request) (int, http.Header, []byte) {
		if s := ans.get().pricings; s != 200 {
			return s, nil, []byte(`{"error":{"code":"AuthorizationFailed","message":"no"}}`)
		}
		return 200, nil, read(t, td+"pricings.json")
	})
	// dev: Reader, no Defender plans; legacy: its roles cannot be read.
	x.rec.JSON("GET", "/subscriptions/"+legacy+"/providers/Microsoft.Security/pricings", 403, `{"error":{"code":"AuthorizationFailed","message":"no"}}`)
	for _, sub := range []string{devSub, legacy} {
		if sub == devSub {
			x.rec.JSON("GET", "/subscriptions/"+sub+"/providers/Microsoft.Security/pricings", 200, `{"value":[]}`)
		}
		x.rec.JSON("GET", "/subscriptions/"+sub+"/providers/Microsoft.Insights/eventtypes/management/values", 200, `{"value":[]}`)
	}
	x.rec.Handle("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.Insights/eventtypes/management/values", func(r *http.Request) (int, http.Header, []byte) {
		if r.URL.Query().Get("$skiptoken") == "page2" {
			return 200, nil, body(t, ans.get().activity2)
		}
		return 200, nil, read(t, td+"activity-log-1.json")
	})
	return ans
}

func runPosture(t *testing.T, x *env) {
	t.Helper()
	x.e.DB.Exec(context.Background(), `UPDATE cloud_subscriptions SET posture_at = posture_at - interval '1 day'`)
	if err := (&Posture{Service: x.svc}).Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
}

type storedRow struct {
	state, severity string
	sources         []string
}

func findings(t *testing.T, x *env) map[string]storedRow {
	t.Helper()
	rows, err := x.e.DB.Query(context.Background(), `SELECT f.resource_name, f.rule_id, f.state, f.severity, f.sources FROM cloud_findings f
		JOIN cloud_subscriptions s ON s.id = f.subscription_id WHERE s.subscription_id = $1`, prodSub)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]storedRow{}
	for rows.Next() {
		var name, rule string
		var r storedRow
		if err := rows.Scan(&name, &rule, &r.state, &r.severity, &r.sources); err != nil {
			t.Fatal(err)
		}
		out[name+" "+rule] = r
	}
	return out
}

const findingEvents = `SELECT count(*) FROM outbox WHERE event_type IN ('cloud.finding_new', 'cloud.exposure_new', 'cloud.aks_unmanaged')`

// TestPosture: the first run stores findings from every source, merged,
// and sends nothing (the baseline); a later run resolves what complete
// sources no longer report, keeps what a failed source reported, and sends
// one event per new finding.
func TestPosture(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	collect(t, x)
	ans := postureFixtures(t, x)
	runPosture(t, x)
	ctx := context.Background()

	fs := findings(t, x)
	for _, want := range []string{
		"stshopdata " + azure.RuleStoragePublicBlob, "stshopdata " + azure.RuleStorageSharedKey, "nsg-shop " + azure.RuleNSGOpenAdminPort,
		"olddisk " + azure.RuleUnattachedDisk, "Shop operators " + azure.RuleRBACWildcardRole, "aks-prod-neu-01 " + azure.RuleAKSNotInOlympos,
		"aks-batch-neu " + azure.RuleAKSEndOfSupport, prodSub + " " + azure.RuleIdentityCanWrite,
		"nsg-shop defender:a1b2c3d4-0000-4000-8000-0000000000bb", "kv-shop policy:require-cost-center-tag",
		"kv-shop advisor:88bbc99c-e5af-ddd7-6105-6150b2bfa519",
	} {
		if r, ok := fs[want]; !ok || r.state != "open" {
			t.Errorf("no open %s", want)
		}
	}
	if r := fs["stshopdata "+azure.RuleStorageSharedKey]; strings.Join(r.sources, ",") != "defender,olympos,policy" {
		t.Errorf("shared key sources %v", r.sources)
	}
	for k := range fs {
		if strings.Contains(k, "elsewhere") {
			t.Errorf("a finding of another subscription: %s", k)
		}
	}
	if n := count(t, x.e.DB, findingEvents); n != 0 {
		t.Fatalf("baseline sent %d events", n)
	}
	var score *float64
	var plans map[string]string
	var status string
	var sources map[string]string
	if err := x.e.DB.QueryRow(ctx, `SELECT secure_score, defender_plans, posture_status, posture_sources FROM cloud_subscriptions WHERE subscription_id = $1`, prodSub).
		Scan(&score, &plans, &status, &sources); err != nil || score == nil || *score != 31.5 || plans["VirtualMachines"] != "Standard" || status != "ok" ||
		sources["defender"] != "ok" || sources["policy"] != "ok" {
		t.Fatalf("subscription: %v %v %v %s %v", err, score, plans, status, sources)
	}

	// Run 2: the NSG and the disk are gone (one page), a new Key Vault is
	// public, the policy read fails and Defender's plans are refused.
	ans.set(func(a *postureAnswers) {
		a.posture2 = ""
		a.posture1 = `{"data":[{"id":"/subscriptions/` + prodSub + `/resourceGroups/rg-shop/providers/Microsoft.Storage/storageAccounts/stshopdata","name":"stshopdata","type":"microsoft.storage/storageaccounts",
		  "props":{"allowBlobPublicAccess":true,"publicNetworkAccess":"Enabled","defaultAction":"Allow","allowSharedKeyAccess":true,"minimumTlsVersion":"TLS1_2"}},
		  {"id":"/subscriptions/` + prodSub + `/resourceGroups/rg-shop/providers/Microsoft.KeyVault/vaults/kv-open","name":"kv-open","type":"microsoft.keyvault/vaults",
		  "props":{"publicNetworkAccess":"Enabled","defaultAction":"Allow","enablePurgeProtection":true,"enableRbacAuthorization":true}}]}`
		a.policy = 500
		a.pricings = 403
	})
	runPosture(t, x)
	fs = findings(t, x)
	if fs["nsg-shop "+azure.RuleNSGOpenAdminPort].state != "resolved" || fs["olddisk "+azure.RuleUnattachedDisk].state != "resolved" {
		t.Errorf("not resolved: %+v %+v", fs["nsg-shop "+azure.RuleNSGOpenAdminPort], fs["olddisk "+azure.RuleUnattachedDisk])
	}
	// Defender still reports nsg-shop; the failed policy read keeps its
	// finding open and its label on the merged one.
	if fs["nsg-shop defender:a1b2c3d4-0000-4000-8000-0000000000bb"].state != "open" || fs["kv-shop policy:require-cost-center-tag"].state != "open" ||
		strings.Join(fs["stshopdata "+azure.RuleStorageSharedKey].sources, ",") != "defender,olympos,policy" {
		t.Errorf("kept: %+v", fs)
	}
	if fs["kv-open "+azure.RuleKeyVaultPublic].state != "open" {
		t.Fatalf("new exposure: %+v", fs)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = 'cloud.exposure_new' AND payload::text LIKE '%kv-open%'`); n != 1 {
		t.Fatalf("exposure events: %d", n)
	}
	if n := count(t, x.e.DB, findingEvents); n != 1 {
		t.Fatalf("finding events: %d", n)
	}
	if err := x.e.DB.QueryRow(ctx, `SELECT posture_status, posture_sources, defender_plans FROM cloud_subscriptions WHERE subscription_id = $1`, prodSub).
		Scan(&status, &sources, &plans); err != nil || status != "partial" || sources["policy"] != "failed" || sources["defender"] != "forbidden" || plans != nil {
		t.Fatalf("run 2: %v %s %v %v", err, status, sources, plans)
	}

	// Run 3: the policy read works again and no longer reports the
	// custom tag policy: that finding is resolved.
	ans.set(func(a *postureAnswers) {
		a.policy = 200
		a.pricings = 200
		a.policyFile = `{"data":[{"resourceId":"/subscriptions/` + prodSub + `/resourcegroups/rg-shop/providers/microsoft.storage/storageaccounts/stshopdata",
		  "definition":"8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54","assignment":"security-baseline"}]}`
	})
	runPosture(t, x)
	fs = findings(t, x)
	if fs["kv-shop policy:require-cost-center-tag"].state != "resolved" || fs["stshopdata "+azure.RuleStorageSharedKey].state != "open" {
		t.Errorf("run 3: %+v", fs)
	}
	if err := x.e.DB.QueryRow(ctx, `SELECT posture_status FROM cloud_subscriptions WHERE subscription_id = $1`, prodSub).Scan(&status); err != nil || status != "ok" {
		t.Fatalf("run 3 status %s %v", status, err)
	}
	// Every call was on the allowlist; nothing listed a key.
	for _, c := range x.rec.Calls() {
		if strings.Contains(strings.ToLower(c), "/list") {
			t.Fatalf("a list call: %s", c)
		}
	}
}

// TestAcceptanceEndsWhenResolved: an acceptance is for the finding it was
// given for. When the finding resolves, the acceptance ends, in the
// activity log; when it comes back it is open, counted and sent again
// (security review of v0.10, finding 4). A finding resolved with an
// acceptance before this rule loses it when it comes back.
func TestAcceptanceEndsWhenResolved(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	collect(t, x)
	ans := postureFixtures(t, x)
	runPosture(t, x)
	ctx := context.Background()
	base := "/api/v1/clouds/azure/subscriptions/" + prodSub + "/findings"
	sec := x.e.Login(x.e.Principal("sec", "Member", "security-admin@env=prod"))
	var l FindingList
	if code := sec.Do("GET", base+"?q=nsg-shop&quick=exposed", nil, &l); code != 200 || len(l.Items) != 1 {
		t.Fatalf("nsg: %d %+v", code, l.Items)
	}
	nsg := l.Items[0].ID
	until := time.Now().Add(300 * 24 * time.Hour).UTC().Truncate(time.Second)
	if code := sec.Do("PUT", base+"/"+nsg.String()+"/acceptance", map[string]any{"reason": "Opened for the migration", "until": until}, nil); code != 200 {
		t.Fatalf("accept: %d", code)
	}
	acceptance := func(name string) (until *time.Time, reason string) {
		t.Helper()
		if err := x.e.DB.QueryRow(ctx, `SELECT accepted_until, accepted_reason FROM cloud_findings WHERE resource_name = $1 AND rule_id IN ($2, $3)`,
			name, azure.RuleNSGOpenAdminPort, azure.RuleUnattachedDisk).Scan(&until, &reason); err != nil {
			t.Fatal(err)
		}
		return until, reason
	}
	systemRows := `SELECT count(*) FROM activity_log WHERE action = 'cloud.finding.acceptance_removed' AND actor_kind = 'system'`

	// Run 2: the NSG rule and the disk are gone; the NSG's acceptance ends.
	ans.set(func(a *postureAnswers) {
		a.posture2 = ""
		a.posture1 = `{"data":[{"id":"/subscriptions/` + prodSub + `/resourceGroups/rg-shop/providers/Microsoft.Storage/storageAccounts/stshopdata","name":"stshopdata","type":"microsoft.storage/storageaccounts",
		  "props":{"allowBlobPublicAccess":true,"publicNetworkAccess":"Enabled","defaultAction":"Allow","allowSharedKeyAccess":true,"minimumTlsVersion":"TLS1_2"}}]}`
	})
	runPosture(t, x)
	if fs := findings(t, x); fs["nsg-shop "+azure.RuleNSGOpenAdminPort].state != "resolved" || fs["olddisk "+azure.RuleUnattachedDisk].state != "resolved" {
		t.Fatalf("not resolved: %+v", fs)
	}
	if u, r := acceptance("nsg-shop"); u != nil || r != "" {
		t.Fatalf("the resolved finding is still accepted: %v %q", u, r)
	}
	if n := count(t, x.e.DB, systemRows); n != 1 {
		t.Fatalf("activity rows: %d", n)
	}
	// The disk was resolved with an acceptance before this rule.
	x.e.DB.Exec(ctx, `UPDATE cloud_findings SET accepted_reason = 'Kept for the audit', accepted_until = now() + interval '30 days', accepted_at = now()
		WHERE resource_name = 'olddisk'`)

	// Run 3: both come back: open, not accepted, and the exposure is sent.
	ans.set(func(a *postureAnswers) {
		a.posture1, a.posture2 = "arg-posture-1.json", "arg-posture-2.json"
	})
	runPosture(t, x)
	fs := findings(t, x)
	for _, k := range []string{"nsg-shop " + azure.RuleNSGOpenAdminPort, "olddisk " + azure.RuleUnattachedDisk} {
		if fs[k].state != "open" {
			t.Errorf("%s: %+v", k, fs[k])
		}
	}
	for _, name := range []string{"nsg-shop", "olddisk"} {
		if u, r := acceptance(name); u != nil || r != "" {
			t.Errorf("%s came back accepted: %v %q", name, u, r)
		}
	}
	if n := count(t, x.e.DB, systemRows); n != 2 {
		t.Fatalf("activity rows: %d", n)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = 'cloud.exposure_new' AND payload::text LIKE '%nsg-shop%'`); n != 1 {
		t.Fatalf("exposure events: %d", n)
	}
	if code := sec.Do("GET", base+"?q=nsg-shop&quick=exposed", nil, &l); code != 200 || len(l.Items) != 1 || l.Items[0].State == StateAccepted || l.Items[0].Accepted != nil {
		t.Fatalf("after: %d %+v", code, l.Items)
	}
}

// TestFindingsAPI: the Security tab's list with its filters, and accepting
// a finding, which needs security-admin on the subscription.
func TestFindingsAPI(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	collect(t, x)
	postureFixtures(t, x)
	runPosture(t, x)
	ctx := context.Background()
	base := "/api/v1/clouds/azure/subscriptions/" + prodSub + "/findings"

	viewer := x.e.Login(x.e.Principal("pv", "Member", "viewer@env=prod"))
	var l FindingList
	if code := viewer.Do("GET", base, nil, &l); code != 200 || l.Total == 0 || l.CanAccept || l.Items[0].Severity != "high" || l.Counts.High == 0 {
		t.Fatalf("list: %d %+v", code, l)
	}
	if code := viewer.Do("GET", base+"?source=policy&per_page=100", nil, &l); code != 200 || l.Total != 2 {
		t.Fatalf("policy: %d %d", code, l.Total)
	}
	if code := viewer.Do("GET", base+"?quick=exposed", nil, &l); code != 200 || l.Total != l.Counts.Exposed {
		t.Fatalf("exposed: %d %d %d", code, l.Total, l.Counts.Exposed)
	}
	for _, q := range []string{"?state=x", "?severity=critical", "?sort=cost", "?per_page=7", "?quick=cheap", "?source=aws"} {
		if code := viewer.Do("GET", base+q, nil, nil); code != 422 {
			t.Errorf("%s: %d", q, code)
		}
	}
	devViewer := x.e.Login(x.e.Principal("dv", "Member", "viewer@env=dev"))
	if code := devViewer.Do("GET", base, nil, nil); code != 404 {
		t.Fatalf("dev viewer: %d", code)
	}

	var nsg FindingView
	viewer.Do("GET", base+"?q=nsg-shop&quick=exposed", nil, &l)
	if len(l.Items) != 1 {
		t.Fatalf("nsg: %+v", l.Items)
	}
	nsg = l.Items[0]
	acc := base + "/" + nsg.ID.String() + "/acceptance"
	until := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	in := map[string]any{"reason": "Jump host, replaced in Q1", "until": until}
	op := x.e.Login(x.e.Principal("op", "Member", "operator@all"))
	if code := op.Do("PUT", acc, in, nil); code != 403 {
		t.Fatalf("operator: %d", code)
	}
	if code := viewer.Do("PUT", acc, in, nil); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
	sec := x.e.Login(x.e.Principal("sec", "Member", "security-admin@env=prod"))
	for _, bad := range []map[string]any{
		{"reason": "x", "until": until},
		{"reason": "ok reason", "until": time.Now().Add(400 * 24 * time.Hour)},
		{"reason": "ok reason", "until": time.Now().Add(-time.Hour)},
	} {
		if code := sec.Do("PUT", acc, bad, nil); code != 422 {
			t.Errorf("%v: %d", bad, code)
		}
	}
	var v FindingView
	if code := sec.Do("PUT", acc, in, &v); code != 200 || v.State != StateAccepted || v.Accepted == nil || v.Accepted.Reason != "Jump host, replaced in Q1" || !v.Accepted.Until.Equal(until) {
		t.Fatalf("accept: %d %+v", code, v)
	}
	if code := sec.Do("GET", base, nil, &l); code != 200 || !l.CanAccept || l.Counts.Accepted != 1 {
		t.Fatalf("after accept: %d %+v", code, l.Counts)
	}
	if code := sec.Do("GET", base+"?state=open&per_page=100", nil, &l); code != 200 {
		t.Fatal(code)
	}
	for _, f := range l.Items {
		if f.ID == nsg.ID {
			t.Fatal("accepted finding in state=open")
		}
	}
	// The overview counts no accepted finding.
	var list SubscriptionList
	if code := sec.Do("GET", "/api/v1/clouds/azure/subscriptions", nil, &list); code != 200 || list.Items[0].Exposed != l.Counts.Exposed {
		t.Fatalf("overview: %d %+v", code, list.Items[0])
	}
	var un FindingView
	if code := sec.Do("DELETE", acc, nil, &un); code != 200 || un.Accepted != nil || un.State == StateAccepted {
		t.Fatalf("unaccept: %d %+v", code, un)
	}
	if code := sec.Do("DELETE", acc, nil, nil); code != 404 {
		t.Fatalf("unaccept twice: %d", code)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM activity_log WHERE action IN ('cloud.finding.accepted', 'cloud.finding.acceptance_removed')`); n != 2 {
		t.Fatalf("activity: %d", n)
	}
	// An acceptance that ended is cleared by maintenance.
	sec.Do("PUT", acc, in, nil)
	x.e.DB.Exec(ctx, `UPDATE cloud_findings SET accepted_until = now() - interval '1 minute' WHERE id = $1`, nsg.ID)
	if err := (&Maintenance{DB: x.e.DB, Log: x.svc.Log}).Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_findings WHERE accepted_until IS NOT NULL OR accepted_reason <> ''`); n != 0 {
		t.Fatalf("expired acceptances: %d", n)
	}
	// Unticking the subscription deletes its findings and changes.
	if code := x.admin().Do("PATCH", "/api/v1/clouds/azure/subscriptions/"+prodSub, map[string]any{"monitored": false}, nil); code != 200 {
		t.Fatal(code)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_findings`); n != 0 {
		t.Fatalf("findings after untick: %d", n)
	}
}

// TestRiskyChanges: the first run is the baseline; a later run stores the
// new changes once and sends cloud.risky_change without the caller.
func TestRiskyChanges(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	ans := postureFixtures(t, x)
	ctx := context.Background()
	conn, err := LoadConnection(ctx, x.e.DB)
	if err != nil {
		t.Fatal(err)
	}
	var id = subID(t, x, prodSub)
	c := &Changes{Service: x.svc}
	now := time.Date(2026, 12, 20, 10, 15, 0, 0, time.UTC)
	if err := c.Collect(ctx, conn, id, prodSub, now); err != nil {
		t.Fatal(err)
	}
	// Succeeded NSG rule write, role assignment write and lock delete, and
	// the public access change; not the Started, the VM write or the
	// failed diagnostic setting delete.
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_changes`); n != 4 {
		t.Fatalf("changes: %d", n)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = 'cloud.risky_change'`); n != 0 {
		t.Fatalf("baseline events: %d", n)
	}
	ans.set(func(a *postureAnswers) {
		a.activity2 = `{"value":[{"eventDataId":"e0000000-0000-4000-8000-000000000007","eventTimestamp":"2026-12-20T10:20:00Z","caller":"ops@contoso.example",
		  "operationName":{"value":"Microsoft.KeyVault/vaults/accessPolicies/write"},"status":{"value":"Succeeded"},
		  "resourceId":"/subscriptions/` + prodSub + `/resourceGroups/rg-shop/providers/Microsoft.KeyVault/vaults/kv-shop/accessPolicies/add",
		  "resourceType":{"value":"Microsoft.KeyVault/vaults/accessPolicies"}}]}`
	})
	if err := c.Collect(ctx, conn, id, prodSub, now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_changes`); n != 5 {
		t.Fatalf("changes: %d", n)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = 'cloud.risky_change'`); n != 1 {
		t.Fatalf("events: %d", n)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE payload::text LIKE '%contoso.example%'`); n != 0 {
		t.Fatal("an event names the caller")
	}
	var until time.Time
	if err := x.e.DB.QueryRow(ctx, `SELECT changes_until FROM cloud_subscriptions WHERE id = $1`, id).Scan(&until); err != nil || !until.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("until %v %v", until, err)
	}
	var out struct {
		Items []ChangeView
		Total int
	}
	viewer := x.e.Login(x.e.Principal("pv", "Member", "viewer@env=prod"))
	if code := viewer.Do("GET", "/api/v1/clouds/azure/subscriptions/"+prodSub+"/changes?kind=role_assignment", nil, &out); code != 200 || out.Total != 1 ||
		out.Items[0].Caller != "ops@contoso.example" || out.Items[0].Operation != "Role assignment created" {
		t.Fatalf("changes API: %d %+v", code, out)
	}
	if code := viewer.Do("GET", "/api/v1/clouds/azure/subscriptions/"+prodSub+"/changes?kind=all", nil, nil); code != 422 {
		t.Fatalf("bad kind: %d", code)
	}
	// Changes are kept for the retention.
	x.e.DB.Exec(ctx, `UPDATE cloud_changes SET created_at = now() - interval '91 days'`)
	if err := (&Maintenance{DB: x.e.DB, Log: x.svc.Log}).Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_changes`); n != 0 {
		t.Fatalf("retention: %d", n)
	}
}

// TestRiskyChangesCut: a run that reaches the event limit is partial, says
// what it did not read, and moves the window only as far as it read from
// its start, so the next run reads the rest (security review of v0.10,
// finding 3). The recorded Activity Log ignores the window, so the second
// pass gets the same events, makes no progress and stops.
func TestRiskyChangesCut(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	postureFixtures(t, x)
	ctx := context.Background()
	conn, err := LoadConnection(ctx, x.e.DB)
	if err != nil {
		t.Fatal(err)
	}
	id := subID(t, x, prodSub)
	now := time.Date(2026, 12, 20, 10, 15, 0, 0, time.UTC)
	cut := &Changes{Service: x.svc, maxEvents: 2}
	if err := cut.Collect(ctx, conn, id, prodSub, now); err != nil {
		t.Fatal(err)
	}
	var until time.Time
	var status, msg string
	state := func() {
		t.Helper()
		if err := x.e.DB.QueryRow(ctx, `SELECT changes_until, changes_status, changes_error FROM cloud_subscriptions WHERE id = $1`, id).
			Scan(&until, &status, &msg); err != nil {
			t.Fatal(err)
		}
	}
	state()
	// The first two events (10:01 and 10:02) were read: the window ends at
	// the second, not at now.
	if last := time.Date(2026, 12, 20, 10, 2, 0, 123456000, time.UTC); status != "partial" || !until.Equal(last) {
		t.Fatalf("cut run: %s until %v", status, until)
	}
	if !strings.Contains(msg, "not read") || !strings.Contains(msg, "2026-12-20 10:02") || !strings.Contains(msg, "10:15 UTC") {
		t.Fatalf("cut run message: %q", msg)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_changes`); n != 2 {
		t.Fatalf("cut run changes: %d", n)
	}
	// The next run reads the rest, and its window ends at its now.
	if err := (&Changes{Service: x.svc}).Collect(ctx, conn, id, prodSub, now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	state()
	if status != "ok" || msg != "" || !until.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("next run: %s %q until %v", status, msg, until)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_changes`); n != 4 {
		t.Fatalf("next run changes: %d", n)
	}
}

// The posture and changes intervals are settings, and a PUT without them
// keeps them.
func TestPostureSettings(t *testing.T) {
	x := newEnv(t)
	a := x.admin()
	var v SettingsView
	if code := a.Do("GET", "/api/v1/clouds/settings", nil, &v); code != 200 || v.PostureIntervalMinutes != 60 || v.ChangesIntervalMinutes != 15 || v.CostIntervalMinutes != 360 {
		t.Fatalf("%d %+v", code, v)
	}
	if code := a.Do("PUT", "/api/v1/clouds/settings", map[string]any{"inventory_interval_minutes": 30, "max_resources": 50000, "posture_interval_minutes": 120}, &v); code != 200 ||
		v.PostureIntervalMinutes != 120 || v.ChangesIntervalMinutes != 15 {
		t.Fatalf("%d %+v", code, v)
	}
	if code := a.Do("PUT", "/api/v1/clouds/settings", map[string]any{"inventory_interval_minutes": 30, "max_resources": 50000}, &v); code != 200 || v.PostureIntervalMinutes != 120 {
		t.Fatalf("kept: %d %+v", code, v)
	}
	var e struct{ Fields map[string]string }
	if code := a.Do("PUT", "/api/v1/clouds/settings", map[string]any{"inventory_interval_minutes": 30, "max_resources": 50000, "posture_interval_minutes": 5, "changes_interval_minutes": 2}, &e); code != 422 ||
		e.Fields["posture_interval_minutes"] == "" || e.Fields["changes_interval_minutes"] == "" {
		t.Fatalf("%d %+v", code, e)
	}
}

func subID(t *testing.T, x *env, sub string) (id uuid.UUID) {
	t.Helper()
	if err := x.e.DB.QueryRow(context.Background(), `SELECT id FROM cloud_subscriptions WHERE subscription_id = $1`, sub).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
