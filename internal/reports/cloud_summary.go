package reports

import (
	"fmt"
	"strings"
)

// The Cloud area's rules (template 5): its status by the thresholds, what
// happened and its Top actions, from the snapshot alone, as summary.go.

// overBudget are the subscriptions whose forecast is above pct percent of
// their budget, the worst first.
func overBudget(cf *CloudFacts, pct float64) []CloudSubscriptionFact {
	var out []CloudSubscriptionFact
	for _, x := range cf.Subscriptions {
		if x.ForecastPct != nil && *x.ForecastPct > pct {
			out = append(out, x)
		}
	}
	return out
}

// budgetNames names subscriptions with their forecast in percent of their
// budget, the worst first: "shop-prod (112 %)", "shop-prod (112 %) and
// data-prod (95 %)", "5 subscriptions, the worst shop-prod (112 %)".
func budgetNames(l []CloudSubscriptionFact) string {
	one := func(x CloudSubscriptionFact) string { return fmt.Sprintf("%s (%s)", x.Name, pct(*x.ForecastPct, 0)) }
	switch len(l) {
	case 1:
		return one(l[0])
	case 2:
		return one(l[0]) + " and " + one(l[1])
	}
	return fmt.Sprintf("%s, the worst %s", plural(int64(len(l)), "subscription", "subscriptions"), one(l[0]))
}

// subNames lists the subscriptions for which has holds, at most MaxNames.
func subNames(cf *CloudFacts, has func(CloudSubscriptionFact) bool) string {
	var s []string
	for _, x := range cf.Subscriptions {
		if has(x) {
			s = append(s, x.Name)
		}
	}
	return capped(s)
}

func budgetHeadline(l []CloudSubscriptionFact, threshold float64) string {
	if len(l) == 1 {
		return fmt.Sprintf("the forecast of %s is %s of its budget", l[0].Name, pct(*l[0].ForecastPct, 0))
	}
	return fmt.Sprintf("%s forecast over %s of their budget", plural(int64(len(l)), "subscription is", "subscriptions are"), pct(threshold, 0))
}

// cloudArea computes the Cloud area's row: Act when a subscription's
// forecast is above cloud_forecast_act_pct of its budget; Watch above
// cloud_forecast_watch_pct, at cloud_exposed_prod_watch exposed resources in
// production subscriptions, or with a high finding open over 30 days; no
// data without a subscription, or without cost and posture data.
func cloudArea(s *Snapshot, prev *Facts, a *AreaSummary) {
	cf, t := s.Current.Cloud, s.Report.Thresholds
	if cf == nil {
		a.Text = "No cloud subscription in this report's scope."
		return
	}
	tt := cf.Totals
	if tt.WithCost == 0 && tt.WithPosture == 0 {
		return
	}
	act, watch := overBudget(cf, t.CloudForecastActPct), overBudget(cf, t.CloudForecastWatchPct)
	conds := []struct {
		status   Status
		holds    bool
		headline func() string
	}{
		{Act, len(act) > 0, func() string { return budgetHeadline(act, t.CloudForecastActPct) }},
		{Watch, len(watch) > 0, func() string { return budgetHeadline(watch, t.CloudForecastWatchPct) }},
		{Watch, atLeast(tt.ExposedProd, t.CloudExposedProdWatch), func() string {
			return fmt.Sprintf("%s exposed in production subscriptions", plural(tt.ExposedProd, "resource is", "resources are"))
		}},
		{Watch, tt.HighOpenOld > 0, func() string {
			return fmt.Sprintf("%s open over 30 days", plural(tt.HighOpenOld, "high cloud finding has been", "high cloud findings have been"))
		}},
	}
	a.Status = OnTrack
	for _, c := range conds {
		if c.holds {
			a.Status, a.Headline = c.status, c.headline()
			break
		}
	}
	subs := plural(tt.Subscriptions, "subscription", "subscriptions")
	switch {
	case cf.Currency != "" && tt.Cost != nil:
		a.Text = fmt.Sprintf("%s across %s.", money(*tt.Cost, cf.Currency), subs)
	case tt.WithCost > 0:
		a.Text = capital(subs) + ", billed in different currencies."
	default:
		a.Text = capital(subs) + ", no cost data."
	}
	switch {
	case len(act) > 0:
		a.Text += " Forecast over budget: " + budgetNames(act) + "."
	case len(watch) > 0:
		a.Text += " Forecast near budget: " + budgetNames(watch) + "."
	default:
		for _, x := range cf.Subscriptions {
			if x.ForecastPct != nil {
				a.Text += " Every forecast is within its budget."
				break
			}
		}
	}
	if tt.Exposed > 0 {
		a.Text += fmt.Sprintf(" %s exposed (%s in production).", plural(tt.Exposed, "resource", "resources"), num(tt.ExposedProd))
	}
	if tt.HighOpenOld > 0 {
		a.Text += fmt.Sprintf(" %s open over 30 days.", plural(tt.HighOpenOld, "high finding", "high findings"))
	}
	if tt.AKSNotInOlympos > 0 {
		a.Text += fmt.Sprintf(" %s not in Olympos.", plural(tt.AKSNotInOlympos, "AKS cluster", "AKS clusters"))
	}
	for _, x := range cf.Subscriptions {
		if x.CostCoverage == CoveragePartial {
			a.Text += partial(CoveragePartial)
			break
		}
	}
	switch {
	case cf.Currency != "" && tt.Cost != nil && tt.Previous != nil:
		// More cost is not worse by itself.
		a.Change, _ = change(round(*tt.Cost, 0), round(*tt.Previous, 0), money(*tt.Previous, cf.Currency), true)
	case prev.Cloud != nil:
		a.Change, a.Trend = change(float64(tt.Exposed), float64(prev.Cloud.Totals.Exposed), num(prev.Cloud.Totals.Exposed)+" exposed", false)
	}
}

// cloudRules are the Cloud area's rows of the rule table: process actions,
// owned by the report's process owner (a subscription has no team).
var cloudRules = []rule{
	{"CL1", AreaCloud, true, func(s *Snapshot) *firing {
		cf := s.Current.Cloud
		if cf == nil {
			return nil
		}
		l := overBudget(cf, s.Report.Thresholds.CloudForecastWatchPct)
		if len(l) == 0 {
			return nil
		}
		return &firing{"Bring cloud spend back within budget: " + budgetNames(l), int64(len(l)), nil}
	}},
	{"CL2", AreaCloud, true, func(s *Snapshot) *firing {
		cf := s.Current.Cloud
		if cf == nil || cf.Totals.ExposedProd == 0 {
			return nil
		}
		n := cf.Totals.ExposedProd
		return &firing{fmt.Sprintf("Close the internet exposure of %s in production subscriptions: %s", plural(n, "resource", "resources"),
			subNames(cf, func(x CloudSubscriptionFact) bool { return x.Prod && x.Exposed > 0 })), n, nil}
	}},
	{"CL3", AreaCloud, true, func(s *Snapshot) *firing {
		cf := s.Current.Cloud
		if cf == nil || cf.Totals.HighOpenOld == 0 {
			return nil
		}
		n := cf.Totals.HighOpenOld
		return &firing{fmt.Sprintf("Fix or accept %s open over 30 days: %s", plural(n, "high cloud finding", "high cloud findings"),
			subNames(cf, func(x CloudSubscriptionFact) bool { return x.HighOpenOld > 0 })), n, nil}
	}},
	{"CL4", AreaCloud, true, func(s *Snapshot) *firing {
		cf := s.Current.Cloud
		if cf == nil || cf.Totals.AKSNotInOlympos == 0 {
			return nil
		}
		n := cf.Totals.AKSNotInOlympos
		return &firing{fmt.Sprintf("Add %s to Olympos: %s", plural(n, "AKS cluster", "AKS clusters"),
			subNames(cf, func(x CloudSubscriptionFact) bool { return x.AKSNotInOlympos > 0 })), n, nil}
	}},
	{"CL5", AreaCloud, true, func(s *Snapshot) *firing {
		cf := s.Current.Cloud
		if cf == nil || cf.Totals.IdleMonthly == nil || *cf.Totals.IdleMonthly < 1 || len(cf.Idle) == 0 {
			return nil
		}
		var first []string
		for i, x := range cf.Idle {
			if i == MaxNames {
				break
			}
			first = append(first, x.Resource)
		}
		return &firing{fmt.Sprintf("Remove %s costing %s a month, starting with %s",
			plural(cf.Totals.IdleResources, "idle or orphaned resource", "idle or orphaned resources"),
			money(*cf.Totals.IdleMonthly, cf.Currency), strings.Join(first, ", ")), cf.Totals.IdleResources, nil}
	}},
}

// The rule table (summary.go) ends with the Cloud area's rows.
func init() { rules = append(rules, cloudRules...) }
