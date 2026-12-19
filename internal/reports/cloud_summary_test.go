package reports

import (
	"encoding/json"
	"strings"
	"testing"
)

// withCloud is onTrack with one production subscription in EUR, its
// forecast at pct percent of its budget, nothing exposed and no old
// finding: the Cloud area on track below the Watch threshold.
func withCloud(pct float64) *Snapshot {
	s := onTrack()
	s.Current.Cloud = &CloudFacts{Currency: "EUR",
		Subscriptions: []CloudSubscriptionFact{{ID: "s1", Name: "shop-prod", Environment: "Production", Prod: true, Currency: "EUR",
			Cost: ptr(9000), PreviousCost: ptr(8000), CostCoverage: CoverageFull, Forecast: ptr(pct * 100), Budget: ptr(10000),
			BudgetSource: "azure", ForecastPct: ptr(pct), Posture: true}},
		Totals: CloudTotals{Subscriptions: 1, WithCost: 1, WithPosture: 1, Cost: ptr(9000), Previous: ptr(8000)}}
	s.Scope.Subscriptions = []SubscriptionInfo{{ID: "s1", Name: "shop-prod"}}
	return s
}

// The Cloud area at its threshold edges: a forecast above the Watch and
// the Act percentage of the budget (not at it), exposed resources in
// production at the count, a high finding open over 30 days; no data
// without cost and posture data; a definition's own thresholds.
func TestCloudAreaStatus(t *testing.T) {
	cases := []struct {
		name string
		s    *Snapshot
		set  func(s *Snapshot)
		want Status
	}{
		{"forecast 80 %", withCloud(80), nil, OnTrack},
		{"forecast at 90 % exactly", withCloud(90), nil, OnTrack},
		{"forecast 90.1 %", withCloud(90.1), nil, Watch},
		{"forecast at 100 % exactly", withCloud(100), nil, Watch},
		{"forecast 100.1 %", withCloud(100.1), nil, Act},
		{"no budget", withCloud(50), func(s *Snapshot) {
			x := &s.Current.Cloud.Subscriptions[0]
			x.Budget, x.ForecastPct = nil, nil
		}, OnTrack},
		{"one exposed in production", withCloud(50), func(s *Snapshot) {
			s.Current.Cloud.Totals.Exposed, s.Current.Cloud.Totals.ExposedProd = 1, 1
		}, Watch},
		{"exposed outside production only", withCloud(50), func(s *Snapshot) { s.Current.Cloud.Totals.Exposed = 3 }, OnTrack},
		{"exposed rule off", withCloud(50), func(s *Snapshot) {
			s.Current.Cloud.Totals.Exposed, s.Current.Cloud.Totals.ExposedProd = 1, 1
			s.Report.Thresholds.CloudExposedProdWatch = 0
		}, OnTrack},
		{"exposed below its own threshold", withCloud(50), func(s *Snapshot) {
			s.Current.Cloud.Totals.Exposed, s.Current.Cloud.Totals.ExposedProd = 2, 2
			s.Report.Thresholds.CloudExposedProdWatch = 3
		}, OnTrack},
		{"a high finding open over 30 days", withCloud(50), func(s *Snapshot) { s.Current.Cloud.Totals.HighOpenOld = 1 }, Watch},
		{"own Act threshold", withCloud(95), func(s *Snapshot) {
			s.Report.Thresholds.CloudForecastWatchPct, s.Report.Thresholds.CloudForecastActPct = 80, 90
		}, Act},
		{"posture only", withCloud(50), func(s *Snapshot) {
			cf := s.Current.Cloud
			cf.Subscriptions[0].Cost, cf.Subscriptions[0].ForecastPct, cf.Totals.WithCost, cf.Totals.Cost = nil, nil, 0, nil
		}, OnTrack},
		{"no cost nor posture data", withCloud(120), func(s *Snapshot) {
			s.Current.Cloud.Totals.WithCost, s.Current.Cloud.Totals.WithPosture = 0, 0
		}, NoData},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.set != nil {
				c.set(c.s)
			}
			if got := statusOf(c.s, AreaCloud); got != c.want {
				t.Errorf("status %s, want %s", got, c.want)
			}
		})
	}
}

// Cloud is in the executive summary only with a subscription in its scope;
// the cloud report always has it, as no data without one.
func TestCloudAreaPresence(t *testing.T) {
	s := onTrack()
	for _, a := range Summarize(s).Areas {
		if a.Area == AreaCloud {
			t.Fatal("an executive summary without subscriptions has a Cloud area")
		}
	}
	s.Report.Type = Cloud
	s.Current = Facts{}
	sum := Summarize(s)
	if len(sum.Areas) != 1 || sum.Areas[0].Area != AreaCloud || sum.Areas[0].Status != NoData ||
		sum.Areas[0].Text != "No cloud subscription in this report's scope." {
		t.Fatalf("areas %+v", sum.Areas)
	}
	if len(sum.Actions) != 0 {
		t.Fatalf("a cloud report has Top actions: %+v", sum.Actions)
	}
}

// What the Cloud area says, its headline and its vs previous cell.
func TestCloudAreaText(t *testing.T) {
	s := withCloud(112)
	cf := s.Current.Cloud
	cf.Totals.Exposed, cf.Totals.ExposedProd, cf.Totals.HighOpenOld, cf.Totals.AKSNotInOlympos = 4, 3, 2, 1
	a := area(s, AreaCloud)
	want := "9,000\u00a0EUR across 1 subscription. Forecast over budget: shop-prod (112\u00a0%). 4 resources exposed (3 in production). " +
		"2 high findings open over 30 days. 1 AKS cluster not in Olympos."
	if a.Status != Act || a.Text != want || a.Headline != "the forecast of shop-prod is 112\u00a0% of its budget" ||
		a.Change != "▲ from 8,000\u00a0EUR" || a.Trend != "" {
		t.Fatalf("%s %q %q %q %q", a.Status, a.Text, a.Headline, a.Change, a.Trend)
	}
	// Three over budget: the worst is named.
	for _, n := range []string{"data-prod", "web-prod"} {
		x := cf.Subscriptions[0]
		x.Name, x.ForecastPct = n, ptr(105)
		cf.Subscriptions = append(cf.Subscriptions, x)
	}
	if a := area(s, AreaCloud); !strings.Contains(a.Text, "Forecast over budget: 3 subscriptions, the worst shop-prod (112\u00a0%).") ||
		a.Headline != "3 subscriptions are forecast over 100\u00a0% of their budget" {
		t.Fatalf("%q %q", a.Text, a.Headline)
	}
	// Different currencies: no amounts; the change is the exposed count.
	s = withCloud(50)
	s.Current.Cloud.Currency, s.Current.Cloud.Totals.Cost, s.Current.Cloud.Totals.Previous = "", nil, nil
	s.Current.Cloud.Totals.Exposed = 2
	s.Previous = &Facts{Cloud: &CloudFacts{Totals: CloudTotals{Exposed: 5}}}
	if a := area(s, AreaCloud); !strings.HasPrefix(a.Text, "1 subscription, billed in different currencies.") ||
		a.Change != "▼ from 5 exposed" || a.Trend != "good" {
		t.Fatalf("%q %q %q", a.Text, a.Change, a.Trend)
	}
}

// The Cloud area's Top actions: process actions for the report's process
// owner, only while the area is Watch or Act, after the other areas'.
func TestCloudRules(t *testing.T) {
	s := withCloud(112)
	cf := s.Current.Cloud
	cf.Subscriptions[0].Exposed, cf.Subscriptions[0].HighOpenOld, cf.Subscriptions[0].AKSNotInOlympos = 3, 2, 1
	cf.Totals.Exposed, cf.Totals.ExposedProd, cf.Totals.HighOpenOld, cf.Totals.AKSNotInOlympos = 3, 3, 2, 1
	cf.Idle = []CloudIdleFact{{Subscription: "shop-prod", Resource: "disk-old", Type: "microsoft.compute/disks", Currency: "EUR", Monthly: 212}}
	cf.Totals.IdleResources, cf.Totals.IdleMonthly = 1, ptr(212)
	acts := Summarize(s).Actions
	var got []string
	for _, a := range acts {
		got = append(got, a.Rule+" "+string(a.Status)+" "+a.Owner+" "+a.Due+" "+a.Text)
	}
	want := []string{
		"CL1 act Platform team 2026-12-14 Bring cloud spend back within budget: shop-prod (112\u00a0%)",
		"CL2 act Platform team 2026-12-14 Close the internet exposure of 3 resources in production subscriptions: shop-prod",
		"CL3 act Platform team 2026-12-14 Fix or accept 2 high cloud findings open over 30 days: shop-prod",
		"CL4 act Platform team 2026-12-14 Add 1 AKS cluster to Olympos: shop-prod",
		"CL5 act Platform team 2026-12-14 Remove 1 idle or orphaned resource costing 212\u00a0EUR a month, starting with disk-old",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("actions\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// On track: none fires.
	s = withCloud(50)
	s.Current.Cloud.Totals.AKSNotInOlympos = 1
	if acts := Summarize(s).Actions; len(acts) != 0 {
		t.Fatalf("actions %+v", acts)
	}
}

// The cloud thresholds: parsed, defaulted, checked (Act not before Watch),
// and shown from template 5 on, in the reports with the Cloud area.
func TestCloudThresholds(t *testing.T) {
	th, err := ParseThresholds([]byte(`{"cloud_forecast_watch_pct": 85, "cloud_exposed_prod_watch": 2}`))
	if err != nil || th.CloudForecastWatchPct != 85 || th.CloudForecastActPct != 100 || th.CloudExposedProdWatch != 2 {
		t.Fatalf("%+v %v", th, err)
	}
	for _, c := range []struct {
		in, field string
	}{
		{`{"cloud_forecast_watch_pct": 95, "cloud_forecast_act_pct": 90}`, "thresholds.cloud_forecast_act_pct"},
		{`{"cloud_forecast_act_pct": 1001}`, "thresholds.cloud_forecast_act_pct"},
		{`{"cloud_forecast_watch_pct": -1}`, "thresholds.cloud_forecast_watch_pct"},
		{`{"cloud_exposed_prod_watch": -1}`, "thresholds.cloud_exposed_prod_watch"},
	} {
		if _, _, errs := checkThresholds(json.RawMessage(c.in)); errs[c.field] == "" {
			t.Errorf("%s: no error on %s (%v)", c.in, c.field, errs)
		}
	}
	_, stored, errs := checkThresholds(json.RawMessage(`{"cloud_forecast_act_pct": 120, "cloud_forecast_watch_pct": 90}`))
	if len(errs) != 0 || string(stored) != `{"cloud_forecast_act_pct":120}` {
		t.Fatalf("%s %v", stored, errs)
	}
	area := func(rows []thresholdRow) (n int) {
		for _, r := range rows {
			if strings.HasPrefix(r.Area, "Cloud: ") {
				n++
			}
		}
		return n
	}
	if n := area(thresholdRows(DefaultThresholds, "4", Executive)); n != 0 {
		t.Errorf("template 4 shows %d cloud rows", n)
	}
	if n := area(thresholdRows(DefaultThresholds, "5", Backups)); n != 0 {
		t.Errorf("the backups report shows %d cloud rows", n)
	}
	if rows := thresholdRows(DefaultThresholds, "5", Executive); area(rows) != 3 || len(rows) != 14 {
		t.Errorf("the executive summary shows %d rows, %d cloud", len(rows), area(rows))
	}
	if rows := thresholdRows(DefaultThresholds, "5", Cloud); area(rows) != 3 || len(rows) != 3 ||
		rows[0].Watch != "over 90\u00a0% of its budget" || rows[0].Act != "over 100\u00a0% of its budget" {
		t.Errorf("the cloud report's rows %+v", rows)
	}
}

// The scope says how many subscriptions it covers, in the footer and the
// email; a snapshot without subscriptions says what it said before.
func TestCloudScopeText(t *testing.T) {
	s := sampleOf(Cloud)
	if got := ScopeText(s); got != "all 1 cluster and 3 subscriptions" {
		t.Errorf("scope text %q", got)
	}
	if html := render(t, s); !strings.Contains(html, "All clusters and subscriptions (1 cluster and 3 subscriptions)") {
		t.Error("the footer does not count the subscriptions")
	}
	s.Scope.Selector = "env=prod"
	s.Scope.Subscriptions = s.Scope.Subscriptions[:1]
	if got := ScopeText(s); got != "the 1 cluster and 1 subscription of env=prod" {
		t.Errorf("scope text %q", got)
	}
	s = sampleOf(Backups)
	if got := ScopeText(s); got != "the 1 cluster" {
		t.Errorf("scope text %q", got)
	}
}
