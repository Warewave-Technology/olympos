package reports_test

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// cloudCanaries are values of the cloud tables a report must never show:
// what is not a name or a number (titles, remediation, callers, change
// details, tags, properties, errors), and the subscriptions a report does
// not cover (not monitored, gone).
var cloudCanaries = []string{
	"CANARY-sub-tag",            // a subscription tag other than env
	"CANARY-roles-error",        // a subscription's roles error
	"CANARY-cost-error",         // a subscription's cost error
	"CANARY-cloud-title",        // a finding's title
	"CANARY-cloud-remediation",  // a finding's remediation
	"CANARY-acceptance-reason",  // a finding's acceptance reason
	"CANARY-caller@example.com", // a risky change's caller
	"CANARY-change-operation",   // a risky change's operation
	"CANARY-change-detail",      // a risky change's detail
	"CANARY-change-resource",    // a risky change's resource
	"CANARY-resource-prop",      // a resource's properties
	"CANARY-resource-tag",       // a resource's tags
	"CANARY-unmonitored-sub",    // a subscription not monitored
	"CANARY-gone-sub",           // a subscription gone
	"CANARY-unmonitored-svc",    // the cost of a subscription not monitored
}

const (
	shopSub        = "5b0c0e1a-0000-4000-8000-000000000001"
	devSub         = "5b0c0e1a-0000-4000-8000-000000000002"
	unmonitoredSub = "5b0c0e1a-0000-4000-8000-000000000003"
	goneSub        = "5b0c0e1a-0000-4000-8000-000000000004"
)

// cloudConnection connects Azure.
func cloudConnection(r raw) string {
	return r.id(`INSERT INTO cloud_connections (provider, tenant_id, identity_kind, client_id)
		VALUES ('azure', '0000aaaa-0000-4000-8000-000000000001', 'managed_identity', '0000aaaa-0000-4000-8000-000000000002') RETURNING id::text`)
}

// cloudCost writes daily actual cost of a service of a subscription from
// one day to another (inclusive), and an amortized cost a report must not
// read.
func cloudCost(r raw, sub, service string, daily float64, from, to string) {
	for metric, v := range map[string]float64{"cloud.cost.actual": daily, "cloud.cost.amortized": daily * 100} {
		r.exec(`INSERT INTO metrics_daily (day, cluster_id, metric, value, dims)
			SELECT d, NULL, $1, $2, jsonb_build_object('subscription', $3::text, 'service', $4::text, 'resource_group', 'rg')
			FROM generate_series($5::date, $6::date, '1 day') d`, metric, v, sub, service, from, to)
	}
}

// cloudFinding inserts a finding with canaries in its title and
// remediation.
func cloudFinding(r raw, sub, resource, rule, severity string, exposed bool, firstSeen string, resolved *string) {
	state := "open"
	if resolved != nil {
		state = "resolved"
	}
	r.exec(`INSERT INTO cloud_findings (subscription_id, resource_id, resource_type, resource_name, rule_id, severity, title, remediation,
		sources, exposed, state, first_seen_at, resolved_at)
		VALUES ($1, '/subscriptions/x/' || $2, 'microsoft.compute/virtualmachines', $2, $3, $4, 'CANARY-cloud-title', 'CANARY-cloud-remediation',
		'{olympos}', $5, $6, $7, $8)`, sub, resource, rule, severity, exposed, state, firstSeen, resolved)
}

// cloudChange inserts a risky change with canaries in what is not counted.
func cloudChange(r raw, sub, event, at string) {
	r.exec(`INSERT INTO cloud_changes (subscription_id, source, event_id, at, kind, operation, resource_id, resource_name, caller, detail)
		VALUES ($1, 'activity_log', $2, $3, 'nsg_rule', 'CANARY-change-operation', '/x/CANARY-change-resource', 'CANARY-change-resource',
		'CANARY-caller@example.com', 'CANARY-change-detail')`, sub, event, at)
}

// cloudFixture gives the connection a production subscription, shop-prod,
// with a row in every cloud table a report reads (and those it does not),
// in October and November 2026; and a subscription not monitored and one
// gone, each with cost and findings. shop-prod's November: 390 EUR (360
// of Virtual Machines, up from 310, and 30 of Storage, down from 31),
// complete, against an Azure budget of 350 (an Olympos one of 9,999 too:
// Azure's wins); open high findings: an exposed VM first seen in
// September, an AKS cluster not in Olympos opened on the 20th, an exposed
// Key Vault accepted in October (not counted); a medium one resolved on
// the 10th; an unattached disk opened on the 5th, 31 EUR in November; two
// risky changes (one in October).
func cloudFixture(r raw, conn string) (shop string) {
	shop = r.id(`INSERT INTO cloud_subscriptions (connection_id, subscription_id, name, tags, cost_currency, cost_up_to, secure_score,
		  secure_score_max, defender_plans, posture_at, forecast, azure_budget, roles_error, cost_error)
		VALUES ($1, $2, 'shop-prod', '{"env":"prod","owner":"CANARY-sub-tag"}', 'EUR', '2026-11-30', 31, 58,
		  '{"VirtualMachines":"Standard","StorageAccounts":"Free"}', '2026-11-30T12:00:00Z', '{"month":"2026-11","days":{}}',
		  '{"name":"shop-budget","amount":350,"time_grain":"Monthly","current_spend":390}', 'CANARY-roles-error', 'CANARY-cost-error')
		RETURNING id::text`, conn, shopSub)
	r.exec(`INSERT INTO cloud_budgets (subscription_id, amount, currency) VALUES ($1, 9999, 'EUR')`, shop)
	cloudCost(r, shopSub, "Virtual Machines", 10, "2026-10-01", "2026-10-31")
	cloudCost(r, shopSub, "Virtual Machines", 12, "2026-11-01", "2026-11-30")
	cloudCost(r, shopSub, "Storage", 1, "2026-10-01", "2026-11-30")
	resolved := "2026-11-10T00:00:00Z"
	cloudFinding(r, shop, "vm1", "azure.network.vm_public_ip", "high", true, "2026-09-01T00:00:00Z", nil)
	cloudFinding(r, shop, "aks1", "azure.aks.not_in_olympos", "high", false, "2026-11-20T00:00:00Z", nil)
	cloudFinding(r, shop, "stg1", "azure.storage.min_tls", "medium", false, "2026-10-01T00:00:00Z", &resolved)
	cloudFinding(r, shop, "kv1", "azure.keyvault.public_network", "high", true, "2026-10-05T00:00:00Z", nil)
	r.exec(`UPDATE cloud_findings SET accepted_reason = 'CANARY-acceptance-reason', accepted_until = '2027-06-01', accepted_at = '2026-10-15'
		WHERE subscription_id = $1 AND resource_name = 'kv1'`, shop)
	cloudFinding(r, shop, "disk-old", "azure.hygiene.unattached_disk", "low", false, "2026-11-05T00:00:00Z", nil)
	r.exec(`INSERT INTO cloud_resource_costs (subscription_id, month, resource_id, cost) VALUES ($1, '2026-11-01', '/subscriptions/x/disk-old', 31)`, shop)
	r.exec(`INSERT INTO cloud_resources (subscription_id, resource_id, type, name, tags, props, hash)
		VALUES ($1, '/subscriptions/x/vm1', 'microsoft.compute/virtualmachines', 'vm1', '{"x":"CANARY-resource-tag"}',
		'{"secret":"CANARY-resource-prop"}', '\x00')`, shop)
	cloudChange(r, shop, "e1", "2026-11-03T10:00:00Z")
	cloudChange(r, shop, "e2", "2026-11-25T10:00:00Z")
	cloudChange(r, shop, "e3", "2026-10-25T10:00:00Z")

	for _, s := range []struct{ id, name, extra string }{
		{unmonitoredSub, "CANARY-unmonitored-sub", "monitored = false"},
		{goneSub, "CANARY-gone-sub", "gone_at = '2026-11-15'"},
	} {
		other := r.id(`INSERT INTO cloud_subscriptions (connection_id, subscription_id, name, tags, cost_currency, cost_up_to, posture_at)
			VALUES ($1, $2, $3, '{"env":"prod"}', 'EUR', '2026-11-30', now()) RETURNING id::text`, conn, s.id, s.name)
		r.exec(`UPDATE cloud_subscriptions SET `+s.extra+` WHERE id = $1`, other)
		cloudCost(r, s.id, "CANARY-unmonitored-svc", 5000, "2026-10-01", "2026-11-30")
		cloudFinding(r, other, s.name+"-vm", "azure.network.vm_public_ip", "high", true, "2026-08-01T00:00:00Z", nil)
		cloudChange(r, other, "x-"+s.id, "2026-11-12T10:00:00Z")
	}
	return shop
}

// checkCloudCanaries checks that each cloud canary is in the database and
// in none of the outputs.
func checkCloudCanaries(t *testing.T, r raw, out map[string]string) {
	t.Helper()
	for _, c := range cloudCanaries {
		if n := count(t, r.db, `SELECT count(*) FROM (
			SELECT tags::text || name || roles_error || cost_error AS v FROM cloud_subscriptions
			UNION ALL SELECT title || remediation || accepted_reason FROM cloud_findings
			UNION ALL SELECT caller || detail || operation || resource_name FROM cloud_changes
			UNION ALL SELECT COALESCE(props::text, '') || tags::text FROM cloud_resources
			UNION ALL SELECT dims::text FROM metrics_daily WHERE cluster_id IS NULL) x
			WHERE v LIKE '%' || $1 || '%'`, c); n == 0 {
			t.Errorf("cloud canary %s is not in the fixtures", c)
		}
		for what, v := range out {
			if strings.Contains(v, c) {
				t.Errorf("cloud canary %s in the %s", c, what)
			}
		}
	}
}

// checkShop checks shop-prod's November facts (cloudFixture) and the
// scope's totals, for a scope with shop-prod alone.
func checkShop(t *testing.T, snap *reports.Snapshot) {
	t.Helper()
	cf := snap.Current.Cloud
	if cf == nil || len(cf.Subscriptions) != 1 {
		t.Fatalf("cloud facts %+v", cf)
	}
	x := cf.Subscriptions[0]
	f := func(p *float64) string {
		if p == nil {
			return "nil"
		}
		return fmt.Sprint(*p)
	}
	got := fmt.Sprintf("%s %s %s %v cost %s prev %s %s up to %s forecast %s/%s %s %s budget %s score %s/%s defender %d/%d "+
		"high %d old %d opened %d resolved %d exposed %d aks %d changes %d idle %d %v",
		x.ID, x.Name, x.Environment, x.Prod, f(x.Cost), f(x.PreviousCost), x.CostCoverage, x.CostUpTo, x.ForecastMonth, f(x.Forecast),
		f(x.Budget), x.BudgetSource, f(x.ForecastPct), f(x.SecureScore), f(x.SecureScoreMax), x.DefenderOn, x.DefenderTotal,
		x.HighOpen, x.HighOpenOld, x.FindingsOpened, x.FindingsResolved, x.Exposed, x.AKSNotInOlympos, x.RiskyChanges, x.Idle, x.IdleMonthly)
	want := shopSub + " shop-prod Production true cost 390 prev 341 full up to 2026-11-30 forecast 2026-11/390 350 azure budget 111.4 " +
		"score 31/58 defender 1/2 high 2 old 1 opened 2 resolved 1 exposed 1 aks 1 changes 2 idle 1 31"
	if got != want {
		t.Errorf("shop-prod\n got %s\nwant %s", got, want)
	}
	tt := cf.Totals
	if cf.Currency != "EUR" || tt.Subscriptions != 1 || f(tt.Cost) != "390" || f(tt.Previous) != "341" || f(tt.Forecast) != "390" ||
		f(tt.Budget) != "350" || f(tt.IdleMonthly) != "31" || tt.Exposed != 1 || tt.ExposedProd != 1 || tt.HighOpenOld != 1 ||
		tt.AKSNotInOlympos != 1 || tt.RiskyChanges != 2 || tt.IdleResources != 1 {
		t.Errorf("totals %s %+v", cf.Currency, tt)
	}
	if len(cf.TopIncreases) != 1 || cf.TopIncreases[0] != (reports.CloudIncreaseFact{Service: "Virtual Machines", Subscription: "shop-prod",
		Currency: "EUR", Cost: 360, Previous: 310, Delta: 50}) {
		t.Errorf("top increases %+v", cf.TopIncreases)
	}
	if len(cf.Idle) != 1 || cf.Idle[0] != (reports.CloudIdleFact{Subscription: "shop-prod", Resource: "disk-old",
		Type: "microsoft.compute/virtualmachines", Rule: "azure.hygiene.unattached_disk", Currency: "EUR", Monthly: 31}) {
		t.Errorf("idle %+v", cf.Idle)
	}
	// The trend: no cost data before October.
	var trend []string
	for _, p := range snap.Trend {
		trend = append(trend, p.Label+"="+f(p.CloudCost))
	}
	if got := strings.Join(trend, " "); got != "Jun=nil Jul=nil Aug=nil Sep=nil Oct=341 Nov=390" {
		t.Errorf("trend %s", got)
	}
	// The period before, at its end: the VM exposed, the Key Vault accepted.
	if p := snap.Previous; p == nil || p.Cloud == nil || p.Cloud.Subscriptions != nil || f(p.Cloud.Totals.Cost) != "341" ||
		p.Cloud.Totals.Exposed != 1 || p.Cloud.Totals.HighOpen != 1 || p.Cloud.Totals.RiskyChanges != 1 {
		t.Errorf("previous %+v", p)
	}
}

// The cloud report from raw tables: its numbers, the Cloud area, its
// pages; no canary in any output. An executive summary over a team has
// no subscription: neither a Cloud area nor cloud facts.
func TestCloudSnapshotFromRawTables(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	r.exec(`INSERT INTO clusters (name, labels, api_version) VALUES ('pay-1', '{"team":"payments","env":"prod"}', 'v1.35.1')`)
	cloudFixture(r, cloudConnection(r))

	now := ts("2026-12-01T03:00:00Z")
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	def := definition(r, "cloud", "monthly", 1, "Europe/Istanbul", "all", ts("2026-11-02T00:00:00Z"))
	now = ts("2026-12-01T05:00:00Z")
	if err := scheduler(db, &now).Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got := runs(t, db, def)
	if len(got) != 1 || got[0].status != "generated" {
		t.Fatalf("runs %v", got)
	}
	snap, err := reports.DecodeSnapshot(got[0].snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Schema != 5 || snap.TemplateVersion != "5" || snap.Report.Type != reports.Cloud {
		t.Fatalf("schema %d template %s type %s", snap.Schema, snap.TemplateVersion, snap.Report.Type)
	}
	if s := snap.Scope.Subscriptions; len(s) != 1 || s[0] != (reports.SubscriptionInfo{ID: shopSub, Name: "shop-prod"}) {
		t.Fatalf("subscriptions %+v", s)
	}
	c := snap.Current
	if c.Backups != nil || c.Security != nil || c.Availability != nil || c.Runtime != nil || c.Platform != nil || c.Change != nil || c.Access != nil {
		t.Errorf("a cloud report holds other sections: %+v", c)
	}
	checkShop(t, snap)
	if a := snap.Summary.Areas; len(a) != 1 || a[0].Area != reports.AreaCloud || a[0].Status != reports.Act ||
		a[0].Change != "▲ from 341\u00a0EUR" {
		t.Errorf("areas %+v", a)
	}
	out := outputs(t, db, got[0].id, snap)
	checkCloudCanaries(t, r, out)
	for _, want := range []string{"Cloud cost", "Cloud posture", "Cost and budget by subscription · EUR", "shop-prod", "111\u00a0%",
		"Virtual Machines", "disk-old", "All clusters and subscriptions (1 cluster and 1 subscription)", "Page 1 of 3"} {
		if !strings.Contains(out["HTML"], want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
	if !strings.Contains(out["email text"], "across all 1 cluster and 1 subscription") || !strings.Contains(out["email text"], "Cloud: Act") {
		t.Errorf("email text %s", out["email text"])
	}
	if pdf, ok := out["PDF"]; ok && !strings.Contains(pdf, "shop-prod") {
		t.Error("the PDF lacks the subscription")
	}

	// A report-admin of team=payments: the report holds no subscription.
	owner := r.id(`INSERT INTO principals (issuer, subject, upn_snapshot, display_name_snapshot, user_type, account_enabled)
		VALUES ('local', gen_random_uuid()::text, 'pay@contoso.com', 'pay', 'Member', true) RETURNING id::text`)
	r.exec(`INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'report-admin', 'team=payments')`, owner)
	team := r.id(`INSERT INTO report_definitions (name, type, cadence, send_day, send_time, timezone, scope_selector, schedule_from, owner_principal_id)
		VALUES ('Payments', 'executive', 'monthly', 1, '08:00', 'UTC', 'team=payments', '2026-11-02', $1) RETURNING id::text`, owner)
	now = ts("2026-12-01T08:00:00Z")
	if err := scheduler(db, &now).Tick(ctx); err != nil {
		t.Fatal(err)
	}
	tr := runs(t, db, team)
	if len(tr) != 1 || tr[0].status != "generated" {
		t.Fatalf("team runs %v", tr)
	}
	tsnap, err := reports.DecodeSnapshot(tr[0].snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(tsnap.Scope.Subscriptions) != 0 || tsnap.Current.Cloud != nil || tsnap.Previous.Cloud != nil || len(tsnap.Scope.Clusters) != 1 {
		t.Fatalf("a team=payments report holds subscriptions: %+v %+v", tsnap.Scope, tsnap.Current.Cloud)
	}
	for _, a := range tsnap.Summary.Areas {
		if a.Area == reports.AreaCloud {
			t.Fatal("a team=payments report has a Cloud area")
		}
	}
	for what, v := range outputs(t, db, tr[0].id, tsnap) {
		if strings.Contains(v, "shop-prod") || strings.Contains(v, shopSub) {
			t.Errorf("the team report's %s names a subscription", what)
		}
	}
}

// A subscription outside the scope reaches nothing: an env=prod report
// narrowed from all, whose October report named the dev subscription,
// holds neither its cost (this period, vs previous or the trend), its
// services, its idle resources, findings nor changes. A fleet report of
// the same month names it, so the fixture would show a leak.
func TestCloudSnapshotOutOfScope(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	r.exec(`INSERT INTO clusters (name, labels, api_version) VALUES ('pay-1', '{"team":"payments","env":"prod"}', 'v1.35.1')`)
	conn := cloudConnection(r)
	cloudFixture(r, conn)
	dev := r.id(`INSERT INTO cloud_subscriptions (connection_id, subscription_id, name, tags, cost_currency, cost_up_to, posture_at,
		  secure_score, secure_score_max, defender_plans, forecast, azure_budget)
		VALUES ($1, $2, 'CANARY-dev-sub', '{"Env":"dev"}', 'EUR', '2026-11-30', now(), 12, 58, '{"CANARY-dev-plan":"Standard"}',
		  '{"month":"2026-11","days":{}}', '{"name":"CANARY-dev-budget","amount":1,"time_grain":"Monthly","current_spend":1}')
		RETURNING id::text`, conn, devSub)
	cloudCost(r, devSub, "CANARY-dev-service", 100, "2026-09-01", "2026-10-31")
	cloudCost(r, devSub, "CANARY-dev-service", 900, "2026-11-01", "2026-11-30")
	cloudFinding(r, dev, "CANARY-dev-resource", "azure.network.vm_public_ip", "high", true, "2026-08-01T00:00:00Z", nil)
	cloudFinding(r, dev, "CANARY-dev-disk", "azure.hygiene.unattached_disk", "low", false, "2026-10-01T00:00:00Z", nil)
	r.exec(`INSERT INTO cloud_resource_costs (subscription_id, month, resource_id, cost) VALUES ($1, '2026-11-01', '/subscriptions/x/CANARY-dev-disk', 77777)`, dev)
	cloudChange(r, dev, "dev-1", "2026-11-04T10:00:00Z")
	cloudChange(r, dev, "dev-2", "2026-10-04T10:00:00Z")

	// 1 November: the October report over everything.
	now := ts("2026-11-01T03:00:00Z")
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	def := definition(r, "cloud", "monthly", 1, "UTC", "all", ts("2026-10-02T00:00:00Z"))
	fleet := definition(r, "cloud", "monthly", 1, "UTC", "all", ts("2026-11-02T00:00:00Z"))
	now = ts("2026-11-01T08:00:00Z")
	sch := scheduler(db, &now)
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	oct := runs(t, db, def)
	if len(oct) != 1 || oct[0].status != "generated" || !strings.Contains(string(oct[0].snapshot), `"name": "CANARY-dev-sub"`) {
		t.Fatalf("October runs %v", oct)
	}

	// Narrowed to env=prod; 1 December: the November reports. shop-prod is
	// now tagged as people often tag it: the env=prod scope still covers it.
	r.exec(`UPDATE report_definitions SET scope_selector = 'env=prod' WHERE id = $1`, def)
	r.exec(`UPDATE cloud_subscriptions SET tags = '{"Env":" Production ","owner":"CANARY-sub-tag"}' WHERE subscription_id = $1`, shopSub)
	now = ts("2026-12-01T03:00:00Z")
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	now = ts("2026-12-01T08:00:00Z")
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got := runs(t, db, def)
	if len(got) != 2 || got[1].status != "generated" {
		t.Fatalf("November runs %v", got)
	}
	snap, err := reports.DecodeSnapshot(got[1].snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for what, v := range outputs(t, db, got[1].id, snap) {
		if i := strings.Index(v, "CANARY"); i >= 0 {
			t.Errorf("the %s holds %q", what, v[i:min(len(v), i+40)])
		}
		if strings.Contains(v, devSub) || strings.Contains(v, "77,777") || strings.Contains(v, "77777") {
			t.Errorf("the %s holds the dev subscription", what)
		}
	}
	if snap.Scope.Selector != "env=prod" || len(snap.Scope.Subscriptions) != 1 {
		t.Fatalf("scope %+v", snap.Scope)
	}
	checkShop(t, snap)

	// The fleet report names the dev subscription, its service, its disk.
	f := runs(t, db, fleet)
	if len(f) != 1 || f[0].status != "generated" {
		t.Fatalf("fleet runs %v", f)
	}
	for _, want := range []string{`"CANARY-dev-sub"`, `"CANARY-dev-service"`, `"CANARY-dev-disk"`, devSub} {
		if !strings.Contains(string(f[0].snapshot), want) {
			t.Errorf("the fleet snapshot lacks %s", want)
		}
	}
	fs, err := reports.DecodeSnapshot(f[0].snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if fs.Current.Cloud.Totals.Subscriptions != 2 || fs.Current.Cloud.Totals.RiskyChanges != 3 || *fs.Trend[4].CloudCost != 341+3100 {
		t.Errorf("fleet totals %+v, trend %v", fs.Current.Cloud.Totals, *fs.Trend[4].CloudCost)
	}
}

// Load never reads the cloud cost: an executive summary over all reads
// it as sums, so its memory does not grow with the cost rows.
func TestCollectSkipsCloudRows(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	cloudCost(r, shopSub, "Virtual Machines", 10, "2026-06-01", "2026-11-30")
	d, err := reports.Load(ctx, db, reports.Period{Start: ts("2026-06-01T00:00:00Z"), End: ts("2026-12-01T00:00:00Z")}, reports.AllRows)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range d.Rows {
		if strings.HasPrefix(x.Metric, "cloud.") {
			t.Fatalf("Load read %s", x.Metric)
		}
	}
}

// The first v5 report after a v4 one: the stored schema 4 snapshot has no
// cloud facts, so the period before's are computed from the cloud tables,
// for the subscriptions of the scope.
func TestCloudPreviousFromSchema4(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	r := raw{t, db, ctx}
	r.exec(`INSERT INTO clusters (name, labels, api_version) VALUES ('pay-1', '{"team":"payments","env":"prod"}', 'v1.35.1')`)
	cloudFixture(r, cloudConnection(r))
	now := ts("2026-12-01T03:00:00Z")
	if err := service(db, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	sched, err := reports.NewSchedule(reports.Monthly, 1, "08:00", "UTC")
	if err != nil {
		t.Fatal(err)
	}
	p := sched.LastFull(ts("2026-12-01T08:00:00Z"))
	defID := uuid.MustParse(definition(r, "executive", "monthly", 1, "UTC", "all", ts("2026-10-01T00:00:00Z")))
	def := &reports.Definition{ID: defID, Name: "r", Type: reports.Executive, ScopeSelector: "all", Schedule: sched}
	collect := func() *reports.Snapshot {
		t.Helper()
		s, err := reports.Collect(ctx, db, def, reports.Run{ID: uuid.New(), Period: p, SendAt: sched.SendAt(p)}, ts("2026-12-01T08:00:00Z"))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	snap := collect()
	fresh := snap.Previous.Cloud
	if fresh == nil || fresh.Totals.Exposed != 1 {
		t.Fatalf("previous cloud facts %+v", fresh)
	}
	v4 := &reports.Snapshot{Schema: 4, TemplateVersion: "4", Report: snap.Report, Scope: snap.Scope, Current: *snap.Previous}
	v4.Scope.Subscriptions, v4.Current.Cloud = nil, nil
	v4.Current.Availability.Availability = reports.RatioFact{Num: 1, Den: 7, Coverage: reports.CoverageFull} // a stored figure
	stored, err := v4.Encode()
	if err != nil {
		t.Fatal(err)
	}
	r.exec(`INSERT INTO report_runs (definition_id, period_start, period_end, send_at, status, snapshot, template_version, generated_at)
		VALUES ($1, '2026-10-01', '2026-10-31', '2026-11-01T08:00:00Z', 'generated', $2, '4', now())`, defID, stored)
	again := collect()
	if again.Previous.Availability.Availability.Den != 7 {
		t.Error("the stored schema 4 snapshot was not used for the other facts")
	}
	if got := again.Previous.Cloud; got == nil || !reflect.DeepEqual(got.Totals, fresh.Totals) || got.Subscriptions != nil {
		t.Errorf("previous cloud facts %+v after a stored v4 snapshot, want the recomputed %+v", got, fresh)
	}
	// A stored schema 5 snapshot is used as it is, its lists left out.
	defID2 := uuid.MustParse(definition(r, "executive", "monthly", 1, "UTC", "all", ts("2026-10-01T00:00:00Z")))
	def.ID = defID2
	v5 := &reports.Snapshot{Schema: 5, TemplateVersion: "5", Report: snap.Report, Scope: snap.Scope, Current: *snap.Previous}
	stored5 := *snap.Current.Cloud
	stored5.Totals.Exposed = 9
	v5.Current.Cloud = &stored5
	stored, err = v5.Encode()
	if err != nil {
		t.Fatal(err)
	}
	r.exec(`INSERT INTO report_runs (definition_id, period_start, period_end, send_at, status, snapshot, template_version, generated_at)
		VALUES ($1, '2026-10-01', '2026-10-31', '2026-11-01T08:00:00Z', 'generated', $2, '5', now())`, defID2, stored)
	third := collect()
	if got := third.Previous.Cloud; got == nil || got.Totals.Exposed != 9 || got.Subscriptions != nil || got.Idle != nil || got.TopIncreases != nil {
		t.Errorf("previous cloud facts %+v after a stored v5 snapshot", got)
	}
}
