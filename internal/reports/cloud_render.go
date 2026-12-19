package reports

import (
	"fmt"
	"math"
)

// The cloud parts of the view (template 5): the executive page's Cloud
// block, and the cloud report's Cloud cost and Cloud posture pages.

// MaxCloudRows is how many subscriptions a cloud table shows, MaxCloudBudgetRows
// the executive page's; MaxCloudIdleRows how many idle resources.
const (
	MaxCloudRows       = 8
	MaxCloudBudgetRows = 5
	MaxCloudIdleRows   = 5
)

// execCloudView is the executive summary's Cloud page (template 5).
type execCloudView struct {
	PageHead
	KPIs                []kpi
	Title, ChangeHeader string
	Rows                []cloudBudgetRow
	More, Empty         string
	Trend               chart
	Increases           []increaseRow
}

// cloudBudgetRow is a subscription's cost against its budget; Class is the
// pill's of its forecast in percent of the budget.
type cloudBudgetRow struct {
	Subscription, Env, Cost, Change, Forecast, Budget, Pct, Class string
}

type increaseRow struct{ Service, Subscription, Cost, Change string }

type idleRow struct{ Resource, Where, Monthly string }

type cloudCostView struct {
	PageHead
	// Lead is the summary's lead sentence: the cloud report's one area.
	Lead                      []Segment
	KPIs                      []kpi
	Trend                     chart
	Increases                 []increaseRow
	BudgetTitle, ChangeHeader string
	Budgets                   []cloudBudgetRow
	BudgetsMore, Empty        string
}

type postureRow struct {
	Subscription, Env, Score, Defender, High, Old, Findings, Exposed, AKS, Changes string
}

type cloudPostureView struct {
	PageHead
	KPIs        []kpi
	Rows        []postureRow
	More, Empty string
	// Idle are the idle and orphaned resources: hygiene findings, with
	// their cost.
	IdleTitle, IdleNote string
	Idle                []idleRow
	IdleMore            string
}

// scopeCount is "14 clusters", or with cloud subscriptions (schema 5)
// "14 clusters and 3 subscriptions".
func scopeCount(s *Snapshot) string {
	out := plural(int64(len(s.Scope.Clusters)), "cluster", "clusters")
	if n := len(s.Scope.Subscriptions); n > 0 {
		out += " and " + plural(int64(n), "subscription", "subscriptions")
	}
	return out
}

// amount is an amount in the table's currency: without the code when the
// table names it, "—" for nil.
func amount(v *float64, currency string, named bool) string {
	if v == nil {
		return "—"
	}
	if named {
		return money(*v, "")
	}
	return money(*v, currency)
}

// pctChange is "▲ 8 %" from prev to cur, "=" without a change, "—"
// without a previous figure.
func pctChange(cur, prev *float64) string {
	if cur == nil || prev == nil {
		return "—"
	}
	if *prev == 0 {
		if math.Round(*cur) == 0 {
			return "="
		}
		return "new"
	}
	d := round(100*(*cur-*prev)/(*prev), 0)
	switch {
	case d > 0:
		return "▲ " + pct(d, 0)
	case d < 0:
		return "▼ " + pct(-d, 0)
	}
	return "="
}

// budgetClass is the pill of a forecast in percent of the budget, by the
// Cloud area's thresholds.
func budgetClass(p *float64, t Thresholds) (string, string) {
	switch {
	case p == nil:
		return "—", "n"
	case *p > t.CloudForecastActPct:
		return pct(*p, 0), "r"
	case *p > t.CloudForecastWatchPct:
		return pct(*p, 0), "a"
	}
	return pct(*p, 0), "g"
}

func budgetRows(s *Snapshot, n int) ([]cloudBudgetRow, string) {
	cf := s.Current.Cloud
	named := cf.Currency != ""
	var rows []cloudBudgetRow
	for i, x := range cf.Subscriptions {
		if i == n {
			break
		}
		r := cloudBudgetRow{Subscription: x.Name, Env: x.Environment, Cost: amount(x.Cost, x.Currency, named),
			Change: pctChange(x.Cost, x.PreviousCost), Forecast: amount(x.Forecast, x.Currency, named), Budget: amount(x.Budget, x.Currency, named)}
		r.Pct, r.Class = budgetClass(x.ForecastPct, s.Report.Thresholds)
		rows = append(rows, r)
	}
	more := ""
	if all := max(cf.Totals.Subscriptions, int64(len(cf.Subscriptions))); all > int64(len(rows)) {
		more = fmt.Sprintf("+ %s more %s (", num(all-int64(len(rows))), verb(all-int64(len(rows)), "subscription", "subscriptions"))
		if all > int64(len(cf.Subscriptions)) {
			more += fmt.Sprintf("the report's data lists the first %d).", MaxObjects)
		} else {
			more += "the full list is in the report's data)."
		}
	}
	return rows, more
}

// unit is the currency to print with an amount of a table: none when the
// table's title names the common one.
func unit(cf *CloudFacts, currency string) string {
	if cf.Currency != "" {
		return ""
	}
	return currency
}

// inCurrency is " · EUR" for a table whose amounts share a currency.
func inCurrency(cf *CloudFacts) string {
	if cf.Currency == "" {
		return ""
	}
	return " · " + cf.Currency
}

// execCloud is the executive summary's Cloud page: the cost against the
// period before, exposed resources against it, AKS clusters not in Olympos
// and old high findings; forecast against budget per subscription, the
// worst first; and the cost's trend.
func execCloud(s *Snapshot) *execCloudView {
	cf := s.Current.Cloud
	if cf == nil {
		return nil
	}
	vs := s.Period.PreviousShort
	e := &execCloudView{Title: "Forecast vs budget" + inCurrency(cf), ChangeHeader: "vs " + vs}
	e.Rows, e.More = budgetRows(s, MaxCloudBudgetRows)
	if len(e.Rows) == 0 {
		e.Empty = "No cloud subscription in this scope."
	}
	t := cf.Totals
	cost := kpi{Label: "Cloud cost", Value: "no data"}
	switch {
	case cf.Currency != "" && t.Cost != nil:
		cost.Value = money(*t.Cost, cf.Currency)
		if ch := pctChange(t.Cost, t.Previous); ch != "—" {
			cost.Note = ch + " vs " + vs
		}
	case t.WithCost > 0:
		cost.Value, cost.Note = "—", "currencies differ: by subscription below"
	}
	exposed := kpi{Label: "Exposed resources", Value: num(t.Exposed), Note: num(t.ExposedProd) + " in production"}
	if p := s.Previous; p != nil && p.Cloud != nil {
		d, tr := delta(float64(t.Exposed), float64(p.Cloud.Totals.Exposed), "", 0, false, vs)
		exposed.Note, exposed.Trend = d+" · "+exposed.Note, tr
	}
	aks := kpi{Label: "AKS not in Olympos", Value: num(t.AKSNotInOlympos), Note: "AKS clusters Olympos does not manage"}
	if t.AKSNotInOlympos > 0 {
		aks.Trend = "bad"
	}
	high := kpi{Label: "High open · 30 d+", Value: num(t.HighOpenOld), Note: "of " + plural(t.HighOpen, "high finding", "high findings") + " open"}
	if t.HighOpenOld > 0 {
		high.Trend = "bad"
	}
	e.KPIs = []kpi{cost, exposed, aks, high}
	e.Trend = cloudTrend(s)
	e.Increases = increaseRows(cf)
	return e
}

// increaseRows are the Top services by increase table's rows.
func increaseRows(cf *CloudFacts) []increaseRow {
	var out []increaseRow
	for _, x := range cf.TopIncreases {
		out = append(out, increaseRow{Service: x.Service, Subscription: x.Subscription,
			Cost: money(x.Cost, unit(cf, x.Currency)), Change: "+" + money(x.Delta, unit(cf, x.Currency))})
	}
	return out
}

// cloudTrend is the chart of the cloud cost per period.
func cloudTrend(s *Snapshot) chart {
	return trendChart("Cloud cost · "+periodsWord(s), s.Trend, cloudStatus(s), func(p TrendPoint) (float64, bool, string) {
		if p.CloudCost == nil {
			return 0, false, ""
		}
		return *p.CloudCost, true, money(*p.CloudCost, "")
	}, 0)
}

func joinDot(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += " · "
		}
		out += p
	}
	return out
}

func cloudStatus(s *Snapshot) Status {
	for _, a := range s.Summary.Areas {
		if a.Area == AreaCloud {
			return a.Status
		}
	}
	return NoData
}

func cloudCostPage(s *Snapshot) *cloudCostView {
	cf := s.Current.Cloud
	vs := s.Period.PreviousShort
	v := &cloudCostView{ChangeHeader: "vs " + vs, Lead: s.Summary.Lead}
	v.Trend = cloudTrend(s)
	if cf == nil {
		v.KPIs = []kpi{{Label: "Cloud cost", Value: "no data"}, {Label: "Forecast", Value: "no data"},
			{Label: "Over budget", Value: "no data"}, {Label: "Idle and orphaned", Value: "no data"}}
		v.BudgetTitle, v.Empty = "Cost and budget by subscription", "No cloud subscription in this report's scope."
		return v
	}
	t := cf.Totals
	cost := kpi{Label: "Cloud cost", Value: "no data"}
	switch {
	case cf.Currency != "" && t.Cost != nil:
		cost.Value = money(*t.Cost, cf.Currency)
		if ch := pctChange(t.Cost, t.Previous); ch != "—" {
			cost.Note = ch + " vs " + vs
		}
	case t.WithCost > 0:
		cost.Value, cost.Note = "—", "currencies differ: by subscription below"
	}
	forecast := kpi{Label: "Forecast · this month", Value: "no data"}
	if cf.Currency != "" && t.Forecast != nil {
		forecast.Value = money(*t.Forecast, cf.Currency)
		if t.Budget != nil {
			forecast.Note = "budget " + money(*t.Budget, cf.Currency)
		}
	}
	over := overBudget(cf, s.Report.Thresholds.CloudForecastActPct)
	withBudget := int64(0)
	for _, x := range cf.Subscriptions {
		if x.ForecastPct != nil {
			withBudget++
		}
	}
	ob := kpi{Label: "Over budget", Value: "no data"}
	if withBudget > 0 {
		ob.Value = num(int64(len(over))) + " / " + num(withBudget)
		ob.Note = "subscriptions with a budget"
		if len(over) > 0 {
			ob.Note, ob.Trend = "worst: "+over[0].Name+" "+pct(*over[0].ForecastPct, 0), "bad"
		}
	}
	idle := kpi{Label: "Idle and orphaned", Value: num(t.IdleResources), Note: plural(t.IdleResources, "resource", "resources")}
	if cf.Currency != "" && t.IdleMonthly != nil {
		idle.Value, idle.Note = money(*t.IdleMonthly, cf.Currency), plural(t.IdleResources, "resource", "resources")+" · a month"
	}
	v.KPIs = []kpi{cost, forecast, ob, idle}

	v.Increases = increaseRows(cf)
	v.BudgetTitle = "Cost and budget by subscription" + inCurrency(cf)
	v.Budgets, v.BudgetsMore = budgetRows(s, MaxCloudRows)
	return v
}

func cloudPosturePage(s *Snapshot) *cloudPostureView {
	cf := s.Current.Cloud
	vs := s.Period.PreviousShort
	v := &cloudPostureView{}
	if cf == nil {
		v.KPIs = []kpi{{Label: "Exposed resources", Value: "no data"}, {Label: "High findings open", Value: "no data"},
			{Label: "Findings opened", Value: "no data"}, {Label: "Risky changes", Value: "no data"}}
		v.Empty = "No cloud subscription in this report's scope."
		v.IdleTitle = "Idle and orphaned resources"
		return v
	}
	t := cf.Totals
	var prev *CloudTotals
	if s.Previous != nil && s.Previous.Cloud != nil {
		prev = &s.Previous.Cloud.Totals
	}
	exposed := kpi{Label: "Exposed resources", Value: num(t.Exposed), Note: num(t.ExposedProd) + " in production"}
	if prev != nil {
		d, tr := delta(float64(t.Exposed), float64(prev.Exposed), "", 0, false, vs)
		exposed.Note, exposed.Trend = d+" · "+exposed.Note, tr
	}
	high := kpi{Label: "High findings open", Value: num(t.HighOpen), Note: num(t.HighOpenOld) + " open over 30 days"}
	if t.HighOpenOld > 0 {
		high.Trend = "bad"
	}
	opened := kpi{Label: "Findings opened", Value: num(t.FindingsOpened), Note: num(t.FindingsResolved) + " resolved"}
	changes := kpi{Label: "Risky changes", Value: num(t.RiskyChanges), Note: plural(t.AKSNotInOlympos, "AKS cluster", "AKS clusters") + " not in Olympos"}
	v.KPIs = []kpi{exposed, high, opened, changes}
	for i, x := range cf.Subscriptions {
		if i == MaxCloudRows {
			break
		}
		r := postureRow{Subscription: x.Name, Env: x.Environment, Score: "—", Defender: "—", High: num(x.HighOpen), Old: num(x.HighOpenOld),
			Findings: "+" + num(x.FindingsOpened) + " / −" + num(x.FindingsResolved), Exposed: num(x.Exposed), AKS: num(x.AKSNotInOlympos),
			Changes: num(x.RiskyChanges)}
		if x.SecureScore != nil && x.SecureScoreMax != nil && *x.SecureScoreMax > 0 {
			r.Score = pct(100**x.SecureScore / *x.SecureScoreMax, 0)
		}
		if x.DefenderTotal > 0 {
			r.Defender = num(x.DefenderOn) + " / " + num(x.DefenderTotal)
		}
		if !x.Posture {
			r.High, r.Old, r.Findings, r.Exposed, r.AKS = "—", "—", "—", "—", "—"
		}
		v.Rows = append(v.Rows, r)
	}
	if len(v.Rows) == 0 {
		v.Empty = "No cloud subscription in this report's scope."
	}
	if all := max(t.Subscriptions, int64(len(cf.Subscriptions))); all > int64(len(v.Rows)) {
		v.More = fmt.Sprintf("+ %s more %s (", num(all-int64(len(v.Rows))), verb(all-int64(len(v.Rows)), "subscription", "subscriptions"))
		if all > int64(len(cf.Subscriptions)) {
			v.More += fmt.Sprintf("the report's data lists the first %d).", MaxObjects)
		} else {
			v.More += "the full list is in the report's data)."
		}
	}
	v.IdleTitle = "Idle and orphaned resources" + inCurrency(cf)
	v.IdleNote = plural(t.IdleResources, "resource", "resources") + " now"
	if cf.Currency != "" && t.IdleMonthly != nil {
		v.IdleNote += ", " + money(*t.IdleMonthly, cf.Currency) + " a month"
	}
	v.IdleNote += "."
	for i, x := range cf.Idle {
		if i == MaxCloudIdleRows {
			break
		}
		v.Idle = append(v.Idle, idleRow{Resource: x.Resource, Where: x.Subscription + " · " + x.Type,
			Monthly: money(x.Monthly, unit(cf, x.Currency))})
	}
	if n := max(t.IdleResources, int64(len(cf.Idle))); n > int64(len(v.Idle)) {
		where := "the full list is in the report's data"
		if n > int64(len(cf.Idle)) {
			where = fmt.Sprintf("the report's data lists the first %d", MaxObjects)
		}
		v.IdleMore = fmt.Sprintf("+ %s more (%s).", num(n-int64(len(v.Idle))), where)
	}
	return v
}

// cloudThresholdRows are the Cloud area's rows of the thresholds table.
func cloudThresholdRows(t Thresholds) []thresholdRow {
	exposed := "—"
	if t.CloudExposedProdWatch > 0 {
		exposed = "at least " + num(t.CloudExposedProdWatch)
	}
	return []thresholdRow{
		{"Cloud: a subscription's forecast", "over " + pct(t.CloudForecastWatchPct, 0) + " of its budget", "over " + pct(t.CloudForecastActPct, 0) + " of its budget"},
		{"Cloud: exposed resources in production subscriptions", exposed, "—"},
		{"Cloud: high findings open over 30 days", "at least 1", "—"},
	}
}
