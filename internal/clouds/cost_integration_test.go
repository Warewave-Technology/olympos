//go:build dev

package clouds

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/armtest"
)

// costNow is the fake clock of the cost tests: Dec 20, so the month to
// date is Dec 1 to 19.
var costNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

const (
	vmDaily, storageDaily, spikeDay = 100.0, 10.0, 400.0
	forecastDaily                   = 120.0
)

// costFixtures serves Cost Management for the prod subscription from any
// period it is asked for: Virtual Machines in rg-shop at 100 a day (400 on
// Dec 19, a spike), Storage in rg-data at 10; amortized is 90 %; the
// forecast is 120 a day; the Azure budget is 1,500 EUR (budgets.json). It
// returns the handler of the query and the forecast, for a test to wrap.
func costFixtures(t *testing.T, x *env) armtest.Handler {
	type q struct {
		Type       string
		TimePeriod struct{ From, To string }
		Dataset    struct {
			Grouping []struct{ Name string }
		}
	}
	gen := func(r *http.Request) (int, http.Header, []byte) {
		var b q
		_ = json.NewDecoder(r.Body).Decode(&b)
		from, _ := time.Parse(time.RFC3339, b.TimePeriod.From)
		to, _ := time.Parse(time.RFC3339, b.TimePeriod.To)
		factor := 1.0
		if b.Type == "AmortizedCost" {
			factor = 0.9
		}
		props := map[string]any{}
		var rows [][]any
		switch {
		case strings.HasSuffix(r.URL.Path, "/forecast"):
			props["columns"] = []map[string]string{{"name": "Cost"}, {"name": "UsageDate"}, {"name": "CostStatus"}, {"name": "Currency"}}
			for d := from; !d.After(to); d = d.AddDate(0, 0, 1) {
				rows = append(rows, []any{forecastDaily, d.Format("20060102"), "Forecast", "EUR"})
			}
		case len(b.Dataset.Grouping) == 1 && b.Dataset.Grouping[0].Name == "ResourceId":
			props["columns"] = []map[string]string{{"name": "Cost"}, {"name": "ResourceId"}, {"name": "Currency"}}
			rows = [][]any{
				{38.0, "/subscriptions/" + prodSub + "/resourceGroups/rg-shop/providers/Microsoft.Compute/disks/olddisk", "EUR"},
				{600.0, "/subscriptions/" + prodSub + "/resourceGroups/rg-data/providers/Microsoft.Storage/storageAccounts/stbatchexportneu", "EUR"},
				{900.0, "/subscriptions/" + prodSub + "/resourcegroups/mc_rg-aks-prod_aks-prod-neu-01_northeurope/providers/microsoft.compute/virtualmachinescalesets/aks-system", "EUR"},
			}
		default:
			props["columns"] = []map[string]string{{"name": "Cost"}, {"name": "UsageDate"}, {"name": "ServiceName"}, {"name": "ResourceGroupName"}, {"name": "Currency"}}
			for d := from; !d.After(to); d = d.AddDate(0, 0, 1) {
				vm := vmDaily
				if d.Format("2006-01-02") == "2026-12-19" {
					vm = spikeDay
				}
				rows = append(rows, []any{vm * factor, d.Format("20060102"), "Virtual Machines", "rg-shop", "EUR"},
					[]any{storageDaily * factor, d.Format("20060102"), "Storage", "RG-DATA", "EUR"})
			}
		}
		props["rows"] = rows
		out, _ := json.Marshal(map[string]any{"properties": props})
		return 200, nil, out
	}
	x.rec.Handle("POST", "/subscriptions/"+prodSub+"/providers/Microsoft.CostManagement/query", gen)
	x.rec.Handle("POST", "/subscriptions/"+prodSub+"/providers/Microsoft.CostManagement/forecast", gen)
	x.rec.File("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.Consumption/budgets", td+"budgets.json")
	for _, s := range []string{devSub, legacy} {
		x.rec.JSON("POST", "/subscriptions/"+s+"/providers/Microsoft.CostManagement/query", 403, `{"error":{"code":"AuthorizationFailed","message":"no"}}`)
	}
	return gen
}

func runCost(t *testing.T, x *env, now time.Time) {
	t.Helper()
	ctx := context.Background()
	conn, err := LoadConnection(ctx, x.e.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Cost{Service: x.svc}).Collect(ctx, conn, subID(t, x, prodSub), prodSub, now, 50000); err != nil {
		t.Fatal(err)
	}
}

func near(a, b float64) bool { return math.Abs(a-b) < 0.01 }

// TestCost: the first run reads six months into metrics_daily and sends
// nothing; a later run checks the rules: the budget's 100 %, the forecast
// over budget and the spike of Dec 19, each once a day; the Cost tab, the
// budget and the rules API.
func TestCost(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	collect(t, x)
	postureFixtures(t, x)
	runPosture(t, x)
	costFixtures(t, x)
	ctx := context.Background()
	runCost(t, x, costNow)

	if n := count(t, x.e.DB, `SELECT count(DISTINCT date_trunc('month', day)) FROM metrics_daily WHERE metric = 'cloud.cost.actual' AND dims->>'subscription' = $1`, prodSub); n != 6 {
		t.Fatalf("months back-filled: %d", n)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM metrics_daily WHERE metric = 'cloud.cost.actual' AND day >= '2026-12-20'`); n != 0 {
		t.Fatal("today or later in the actual cost")
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM metrics_daily WHERE dims->>'resource_group' = 'RG-DATA'`); n != 0 {
		t.Fatal("resource groups are lower-case")
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type LIKE 'cost.%'`); n != 0 {
		t.Fatalf("baseline sent %d cost events", n)
	}
	var status, cur string
	if err := x.e.DB.QueryRow(ctx, `SELECT cost_status, cost_currency FROM cloud_subscriptions WHERE subscription_id = $1`, prodSub).Scan(&status, &cur); err != nil || status != "ok" || cur != "EUR" {
		t.Fatalf("%v %s %s", err, status, cur)
	}

	// A later run: three rules fire; the same day again sends nothing new.
	x.e.DB.Exec(ctx, `UPDATE cloud_findings SET first_seen_at = $1 WHERE resource_name = 'olddisk'`, costNow.Add(-time.Hour))
	x.e.DB.Exec(ctx, `UPDATE cloud_resources SET first_seen_at = $1 WHERE name = 'stbatchexportneu'`, costNow.AddDate(0, 0, -2))
	runCost(t, x, costNow.Add(time.Hour))
	runCost(t, x, costNow.Add(2*time.Hour))
	for ev, n := range map[string]int{"cost.budget_threshold": 1, "cost.forecast_over_budget": 1, "cost.daily_spike": 1, "cost.new_costly_resource": 1, "cost.idle_resource": 1} {
		if got := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = $1`, ev); got != n {
			t.Errorf("%s: %d events, want %d", ev, got, n)
		}
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = 'cost.budget_threshold' AND payload::text LIKE '%100%'`); n != 1 {
		t.Error("the 100 % threshold, not 80 %")
	}

	// The Cost tab.
	viewer := x.e.Login(x.e.Principal("pv", "Member", "viewer@env=prod"))
	base := "/api/v1/clouds/azure/subscriptions/" + prodSub
	var v CostView
	if code := viewer.Do("GET", base+"/cost", nil, &v); code != 200 {
		t.Fatal(code)
	}
	mtd := 18*(vmDaily+storageDaily) + spikeDay + storageDaily
	if v.Currency != "EUR" || v.UpTo != "2026-12-19" || !near(v.MTD, mtd) || v.Forecast == nil || !near(*v.Forecast, mtd+12*forecastDaily) ||
		v.Budget == nil || v.Budget.Source != "azure" || v.Budget.Amount != 1500 || len(v.Days) != 31 || !v.Days[18].Spike || v.Days[19].Forecast == nil ||
		v.Days[19].Actual != nil || v.CanEdit {
		t.Fatalf("cost view: %+v", v)
	}
	if !near(v.LastMonthSame, 19*(vmDaily+storageDaily)) {
		t.Errorf("last month to the same day: %v", v.LastMonthSame)
	}
	if len(v.Groups) != 2 || v.Groups[0].Key != "Virtual Machines" {
		t.Errorf("groups %+v", v.Groups)
	}
	if len(v.Idle) != 1 || v.Idle[0].Name != "olddisk" || !near(v.Idle[0].Monthly, 38.0/19*30) {
		t.Errorf("idle %+v", v.Idle)
	}
	v = CostView{}
	if code := viewer.Do("GET", base+"/cost?view=amortized&group=resource_group", nil, &v); code != 200 || !near(v.MTD, 0.9*mtd) || v.Forecast != nil || v.Groups[0].Key != "rg-shop" {
		t.Fatalf("amortized: %d %+v", code, v)
	}
	v = CostView{}
	if code := viewer.Do("GET", base+"/cost?group=aks", nil, &v); code != 200 || len(v.Groups) != 2 || v.Groups[0].Key != "aks-prod-neu-01" || !near(v.Groups[0].MTD, 900) {
		t.Fatalf("aks: %d %+v", code, v.Groups)
	}
	for _, bad := range []string{"?view=net", "?group=tag"} {
		if code := viewer.Do("GET", base+"/cost"+bad, nil, nil); code != 422 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	var list SubscriptionList
	if code := viewer.Do("GET", "/api/v1/clouds/azure/subscriptions?attention=forecast_over_budget", nil, &list); code != 200 || len(list.Items) != 1 ||
		list.KPIs.Cost == nil || !near(list.KPIs.Cost.MTD, mtd) || list.Items[0].Cost == nil {
		t.Fatalf("overview: %d %+v", code, list)
	}

	// The Olympos budget: operator on the subscription; Azure's wins.
	op := x.e.Login(x.e.Principal("op", "Member", "operator@env=prod"))
	if code := viewer.Do("PUT", base+"/budget", map[string]any{"amount": 2000, "currency": "EUR"}, nil); code != 403 {
		t.Fatalf("viewer budget: %d", code)
	}
	if code := op.Do("PUT", base+"/budget", map[string]any{"amount": 2000, "currency": "USD"}, nil); code != 422 {
		t.Fatalf("currency: %d", code)
	}
	if code := op.Do("PUT", base+"/budget", map[string]any{"amount": 2000, "currency": "eur"}, nil); code != 200 {
		t.Fatalf("budget: %d", code)
	}
	v = CostView{}
	op.Do("GET", base+"/cost", nil, &v)
	if v.Budget.Source != "azure" || v.OlymposBudget == nil || v.OlymposBudget.Amount != 2000 || !v.CanEdit {
		t.Fatalf("budget view %+v", v)
	}
	x.rec.JSON("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.Consumption/budgets", 200, `{"value":[]}`)
	runCost(t, x, costNow.Add(3*time.Hour))
	v = CostView{}
	op.Do("GET", base+"/cost", nil, &v)
	if v.Budget == nil || v.Budget.Source != "olympos" || v.Budget.Amount != 2000 {
		t.Fatalf("olympos budget %+v", v.Budget)
	}

	// The rules.
	var rv CostRulesView
	if code := viewer.Do("GET", base+"/cost-alerts", nil, &rv); code != 200 || len(rv.Rules) != 5 || rv.CanEdit {
		t.Fatalf("rules: %d %+v", code, rv)
	}
	var e struct{ Fields map[string]string }
	if code := op.Do("PUT", base+"/cost-alerts", map[string]any{"rules": []map[string]any{{"rule": "daily_spike", "enabled": true, "params": map[string]any{"factor": 1, "min_increase": 10}}}}, &e); code != 422 || e.Fields["rules.daily_spike"] == "" {
		t.Fatalf("bad rule: %d %+v", code, e)
	}
	if code := op.Do("PUT", base+"/cost-alerts", map[string]any{"rules": []map[string]any{{"rule": "budget", "enabled": false, "params": map[string]any{"thresholds": []int{100, 50}}}}}, &rv); code != 200 {
		t.Fatalf("rules put: %d", code)
	}
	for _, r := range rv.Rules {
		if r.Rule == RuleBudget && (r.Enabled || fmt.Sprint(r.Params.Thresholds) != "[50 100]") {
			t.Fatalf("budget rule %+v", r)
		}
	}

	// Unticking deletes the cost.
	if code := x.admin().Do("PATCH", base, map[string]any{"monitored": false}, nil); code != 200 {
		t.Fatal(code)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM metrics_daily WHERE dims->>'subscription' = $1`, prodSub); n != 0 {
		t.Fatalf("cost rows after untick: %d", n)
	}
}

// Without Cost Management Reader the cost read is refused: the status says
// so and nothing is stored.
func TestCostForbidden(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	costFixtures(t, x)
	ctx := context.Background()
	conn, _ := LoadConnection(ctx, x.e.DB)
	err := (&Cost{Service: x.svc}).Collect(ctx, conn, subID(t, x, devSub), devSub, costNow, 50000)
	if err == nil {
		t.Fatal("no error")
	}
	var status string
	x.e.DB.QueryRow(ctx, `SELECT cost_status FROM cloud_subscriptions WHERE subscription_id = $1`, devSub).Scan(&status)
	if status != "forbidden" {
		t.Fatalf("status %q", status)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM metrics_daily`); n != 0 {
		t.Fatal(n)
	}
}

const (
	costQueryPath    = "/subscriptions/" + prodSub + "/providers/Microsoft.CostManagement/query"
	costForecastPath = "/subscriptions/" + prodSub + "/providers/Microsoft.CostManagement/forecast"
	costBudgetsPath  = "/subscriptions/" + prodSub + "/providers/Microsoft.Consumption/budgets"
)

// throttled is Cost Management's 429 as Azure sent it in the v0.10.0-rc.1
// lab test: its own retry-after headers and no Retry-After. 600 s is above
// the client's cap, so it is not waited.
func throttled() (int, http.Header, []byte) {
	h := http.Header{}
	h.Set("x-ms-ratelimit-microsoft.costmanagement-clienttype-retry-after", "600")
	h.Set("x-ms-ratelimit-microsoft.costmanagement-entity-retry-after", "600")
	return 429, h, []byte(`{"error":{"code":"429","message":"Too many requests. Please retry."}}`)
}

// costState is what a cost run left on the subscription.
type costState struct {
	Status, Error, Currency string
	UpTo, BackfillFrom      *time.Time
	Backfilled              bool
	Budget                  []byte
}

func loadCostState(t *testing.T, x *env) costState {
	t.Helper()
	var s costState
	if err := x.e.DB.QueryRow(context.Background(), `SELECT cost_status, cost_error, cost_currency, cost_up_to, cost_backfill_from, cost_backfilled, azure_budget
		FROM cloud_subscriptions WHERE subscription_id = $1`, prodSub).Scan(&s.Status, &s.Error, &s.Currency, &s.UpTo, &s.BackfillFrom, &s.Backfilled, &s.Budget); err != nil {
		t.Fatal(err)
	}
	return s
}

// A forecast Azure cannot make yet (424: too little cost history, as in the
// lab test) leaves the rest of the read: the daily cost, the currency, the
// last day and the budget are stored, the run is ok, and the Cost tab says
// there is no forecast yet and why.
func TestCostForecastNotEnoughData(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	costFixtures(t, x)
	x.rec.JSON("POST", costForecastPath, 424, `{"error":{"code":"424","message":"Can't do forecast - 5 points is not enough cost training data"}}`)
	runCost(t, x, costNow)
	s := loadCostState(t, x)
	if s.Status != "ok" || s.Error != "" || s.Currency != "EUR" || s.UpTo == nil || s.UpTo.Format("2006-01-02") != "2026-12-19" || len(s.Budget) == 0 || !s.Backfilled {
		t.Fatalf("%+v", s)
	}
	var v CostView
	if code := x.admin().Do("GET", "/api/v1/clouds/azure/subscriptions/"+prodSub+"/cost", nil, &v); code != 200 {
		t.Fatal(code)
	}
	if v.Forecast != nil || v.ForecastNote != ForecastNotEnoughData || v.Budget == nil || v.Budget.Amount != 1500 || v.Currency != "EUR" || v.MTD == 0 {
		t.Fatalf("cost view: %+v", v)
	}
}

// Any other forecast or budgets failure keeps what was read: the run is
// partial and says what is missing; the Azure budget read before stays.
func TestCostForecastAndBudgetsFailureKeepTheCost(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	costFixtures(t, x)
	runCost(t, x, costNow)
	x.rec.JSON("POST", costForecastPath, 500, `{"error":{"code":"InternalServerError","message":"boom"}}`)
	x.rec.JSON("GET", costBudgetsPath, 500, `{"error":{"code":"InternalServerError","message":"boom"}}`)
	runCost(t, x, costNow.Add(time.Hour))
	s := loadCostState(t, x)
	if s.Status != "partial" || !strings.Contains(s.Error, "forecast") || !strings.Contains(s.Error, "budget") || s.Currency != "EUR" || len(s.Budget) == 0 {
		t.Fatalf("%+v", s)
	}
	var v CostView
	x.admin().Do("GET", "/api/v1/clouds/azure/subscriptions/"+prodSub+"/cost", nil, &v)
	if v.Status != "partial" || v.Budget == nil || v.Budget.Source != "azure" || v.Forecast == nil {
		t.Fatalf("the forecast and the budget read before are kept: %+v", v)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = 'cloud.collection_failed'`); n != 0 {
		t.Fatal("a partial run counts as a failure")
	}
}

// A throttled backfill keeps the months it stored and goes on from the
// oldest of them on the next run; the subscription is backfilled only when
// all six months are in, and no cost rule fires before.
func TestCostBackfillResumes(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	gen := costFixtures(t, x)
	ctx := context.Background()
	var throttle bool
	var months []string
	x.rec.Handle("POST", costQueryPath, func(r *http.Request) (int, http.Header, []byte) {
		b, _ := io.ReadAll(r.Body)
		var q struct{ TimePeriod struct{ From string } }
		_ = json.Unmarshal(b, &q)
		from := q.TimePeriod.From[:7]
		if throttle && from < "2026-09" {
			return throttled()
		}
		months = append(months, from)
		r.Body = io.NopCloser(bytes.NewReader(b))
		return gen(r)
	})
	monthsStored := func() int {
		return count(t, x.e.DB, `SELECT count(DISTINCT date_trunc('month', day)) FROM metrics_daily WHERE metric = 'cloud.cost.actual' AND dims->>'subscription' = $1`, prodSub)
	}

	// Run 1: Cost Management throttles from August on.
	throttle = true
	runCost(t, x, costNow)
	s := loadCostState(t, x)
	if s.Status != "partial" || !strings.Contains(s.Error, "Sep 2026") || s.Backfilled || s.BackfillFrom == nil || s.BackfillFrom.Format("2006-01-02") != "2026-09-01" ||
		s.Currency != "EUR" || s.UpTo == nil || len(s.Budget) == 0 {
		t.Fatalf("run 1: %+v", s)
	}
	if n := monthsStored(); n != 4 {
		t.Fatalf("run 1 stored %d months", n)
	}
	// A partial backfill is due again soon, not after the cost interval.
	x.e.DB.Exec(ctx, `UPDATE cloud_subscriptions SET cost_at = now() - interval '20 minutes' WHERE subscription_id = $1`, prodSub)
	conn, _ := LoadConnection(ctx, x.e.DB)
	isDue := func() bool {
		list, err := dueCost(ctx, x.e.DB, conn.ID, 6*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range list {
			if d.sub == prodSub {
				return true
			}
		}
		return false
	}
	if !isDue() {
		t.Fatal("a partial backfill is not due after 20 minutes")
	}

	// Run 2: the rest, from August back; September to November are not
	// read again.
	throttle, months = false, nil
	x.e.DB.Exec(ctx, `UPDATE cloud_findings SET first_seen_at = $1 WHERE resource_name = 'olddisk'`, costNow.Add(-time.Hour))
	runCost(t, x, costNow.Add(time.Hour))
	s = loadCostState(t, x)
	if s.Status != "ok" || !s.Backfilled || monthsStored() != 6 {
		t.Fatalf("run 2: %+v, %d months", s, monthsStored())
	}
	for _, m := range months {
		if m == "2026-09" || m == "2026-10" || m == "2026-11" {
			t.Fatalf("run 2 read %s again: %v", m, months)
		}
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type LIKE 'cost.%'`); n != 0 {
		t.Fatalf("the backfill's runs sent %d cost events", n)
	}
	x.e.DB.Exec(ctx, `UPDATE cloud_subscriptions SET cost_at = now() - interval '20 minutes' WHERE subscription_id = $1`, prodSub)
	if isDue() {
		t.Fatal("a backfilled subscription is due before its interval")
	}

	// Run 3: the rules are checked.
	runCost(t, x, costNow.Add(2*time.Hour))
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = 'cost.budget_threshold'`); n != 1 {
		t.Fatalf("after the backfill: %d budget events", n)
	}
}

// Before the subscription's currency is known, the Olympos budget takes a
// three-letter code but not XXX, ISO 4217's "no currency" (the lab test
// stored 50 XXX).
func TestBudgetCurrencyBeforeCostIsKnown(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	a := x.admin()
	base := "/api/v1/clouds/azure/subscriptions/" + prodSub + "/budget"
	for _, cur := range []string{"XXX", "xxx", "EU", "E1R", ""} {
		var e struct{ Fields map[string]string }
		if code := a.Do("PUT", base, map[string]any{"amount": 50, "currency": cur}, &e); code != 422 || e.Fields["currency"] == "" {
			t.Errorf("%q: %d %v", cur, code, e.Fields)
		}
	}
	if code := a.Do("PUT", base, map[string]any{"amount": 50, "currency": "gbp"}, nil); code != 200 {
		t.Fatalf("GBP: %d", code)
	}
}
