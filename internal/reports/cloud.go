package reports

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/clouds"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/environment"
)

// Clouds in a report (milestone C4, SPEC §22.6): the executive summary's
// Cloud area and the report type cloud. A report covers the cloud
// subscriptions its scope matches (ScopeInfo.Subscriptions) and reads their
// data only, by queries filtered by their IDs, and the cost as sums: never a
// subscription's rows one by one.
//
// What it reads is names and numbers (spec §8): a subscription's name, ID,
// currency and environment (its env tag; no other tag reaches a report), its
// daily cost (metrics_daily) and the cost of its idle and orphaned
// resources (cloud_resource_costs), the forecast and budget the Cost tab
// shows (clouds.LoadCostSummary), the secure score and the Defender plans'
// tiers; of its findings (cloud_findings) the severity, rule, resource name
// and type, the exposed flag and the dates; of its risky changes
// (cloud_changes) how many there were. Never a finding's title or
// remediation, a change's caller, operation or detail, a resource's
// properties or tags: the canary test in collect_test.go puts such values
// in every cloud table.

// CloudFacts are the cost and posture of the scope's cloud subscriptions.
// Cost is the actual cost (cloud.cost.actual) of the period's UTC days.
type CloudFacts struct {
	// Currency is the subscriptions' common cost currency; "" when they
	// differ (or none has cost data): then the totals have no amounts and
	// each subscription shows its own.
	Currency string `json:"currency"`
	// Subscriptions are the scope's subscriptions, the worst first
	// (forecast as a percentage of budget, then cost), at most MaxObjects;
	// Totals.Subscriptions counts them all. Current facts only.
	Subscriptions []CloudSubscriptionFact `json:"subscriptions,omitempty"`
	// TopIncreases are the services whose cost grew most against the
	// period before, across the scope (MaxCloudIncreases). Current facts
	// only.
	TopIncreases []CloudIncreaseFact `json:"top_increases,omitempty"`
	// Idle are the idle and orphaned resources (open, not accepted hygiene
	// findings) when the report is made, the costliest first, at most
	// MaxObjects; Totals.IdleResources counts them all. Current facts only.
	Idle   []CloudIdleFact `json:"idle,omitempty"`
	Totals CloudTotals     `json:"totals"`
}

// CloudTotals are the counts over every subscription of the scope, and the
// amounts when they share a currency (nil otherwise, or without data).
type CloudTotals struct {
	Subscriptions int64 `json:"subscriptions"`
	// WithCost and WithPosture are the subscriptions with cost data for the
	// period and with a posture run.
	WithCost    int64 `json:"with_cost"`
	WithPosture int64 `json:"with_posture"`
	// Exposed are the exposed resources at period end, ExposedProd those of
	// production subscriptions.
	Exposed     int64 `json:"exposed"`
	ExposedProd int64 `json:"exposed_prod"`
	// HighOpen are the high findings open at period end, HighOpenOld those
	// of them first seen more than CloudFindingAge before it.
	HighOpen         int64 `json:"high_open"`
	HighOpenOld      int64 `json:"high_open_old"`
	FindingsOpened   int64 `json:"findings_opened"`
	FindingsResolved int64 `json:"findings_resolved"`
	AKSNotInOlympos  int64 `json:"aks_not_in_olympos"`
	RiskyChanges     int64 `json:"risky_changes"`
	IdleResources    int64 `json:"idle_resources"`
	// The amounts, in Currency.
	Cost        *float64 `json:"cost,omitempty"`
	Previous    *float64 `json:"previous,omitempty"`
	Forecast    *float64 `json:"forecast,omitempty"`
	Budget      *float64 `json:"budget,omitempty"`
	IdleMonthly *float64 `json:"idle_monthly,omitempty"`
}

// CloudSubscriptionFact is one subscription's cost and posture.
type CloudSubscriptionFact struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Environment is its environment badge's label (environment.Classify
	// of its labels); Prod is true when it counts as production.
	Environment string `json:"environment"`
	Prod        bool   `json:"prod,omitempty"`
	Currency    string `json:"currency"`
	// Cost and PreviousCost are the actual cost of the period and of the
	// period before; nil without data. CostCoverage is the period's.
	Cost         *float64 `json:"cost,omitempty"`
	PreviousCost *float64 `json:"previous_cost,omitempty"`
	CostCoverage Coverage `json:"cost_coverage"`
	// CostUpTo is the last day with cost data (cost lags a day).
	CostUpTo string `json:"cost_up_to,omitempty"`
	// The month of the forecast (2026-12) as it is when the report is
	// made: its expected total, the budget (azure or olympos) and the
	// forecast in percent of it.
	ForecastMonth string   `json:"forecast_month,omitempty"`
	Forecast      *float64 `json:"forecast,omitempty"`
	Budget        *float64 `json:"budget,omitempty"`
	BudgetSource  string   `json:"budget_source,omitempty"`
	ForecastPct   *float64 `json:"forecast_pct,omitempty"`
	// Posture is true once a posture run read the subscription. The
	// secure score (nil without Defender) and the Defender plans on (tier
	// Standard) out of all are as they are when the report is made.
	Posture        bool     `json:"posture"`
	SecureScore    *float64 `json:"secure_score,omitempty"`
	SecureScoreMax *float64 `json:"secure_score_max,omitempty"`
	DefenderOn     int64    `json:"defender_on"`
	DefenderTotal  int64    `json:"defender_total"`
	// Findings: as CloudTotals.
	HighOpen         int64 `json:"high_open"`
	HighOpenOld      int64 `json:"high_open_old"`
	FindingsOpened   int64 `json:"findings_opened"`
	FindingsResolved int64 `json:"findings_resolved"`
	Exposed          int64 `json:"exposed"`
	AKSNotInOlympos  int64 `json:"aks_not_in_olympos"`
	RiskyChanges     int64 `json:"risky_changes"`
	// Idle and IdleMonthly: its idle and orphaned resources and their cost
	// a month.
	Idle        int64   `json:"idle"`
	IdleMonthly float64 `json:"idle_monthly"`
}

// CloudIncreaseFact is a service whose cost grew against the period before.
type CloudIncreaseFact struct {
	Service      string  `json:"service"`
	Subscription string  `json:"subscription"` // its name
	Currency     string  `json:"currency"`
	Cost         float64 `json:"cost"`
	Previous     float64 `json:"previous"`
	Delta        float64 `json:"delta"`
}

// CloudIdleFact is an idle or orphaned resource and its cost a month.
type CloudIdleFact struct {
	Subscription string  `json:"subscription"` // its name
	Resource     string  `json:"resource"`     // its name
	Type         string  `json:"type"`
	Rule         string  `json:"rule"`
	Currency     string  `json:"currency"`
	Monthly      float64 `json:"monthly"`
}

const (
	// MaxCloudIncreases is how many services TopIncreases names.
	MaxCloudIncreases = 5
	// CloudFindingAge is the age of a high finding that makes the Cloud
	// area Watch.
	CloudFindingAge = 30 * day
)

// cloudSub is what the collector knows of a subscription of the scope.
type cloudSub struct {
	id              uuid.UUID
	subID, name     string
	env             environment.Environment
	currency        string
	upTo, firstDay  *time.Time
	score, scoreMax *float64
	plans           map[string]string
	posture         bool
	cost            map[time.Time]float64 // by the UTC start of a trend period
}

// hasCloud is whether a report type reads cloud data.
func hasCloud(t Type) bool { return t == Executive || t == Cloud }

// loadSubscriptions reads the cloud subscriptions of the scope: monitored,
// not gone, of a connected cloud, whose labels the selector matches.
func (c *collector) loadSubscriptions() error {
	scope, err := authz.ParseScope(c.def.ScopeSelector)
	if err != nil {
		return err
	}
	rows, err := c.q.Query(c.ctx, `SELECT cs.id, cs.subscription_id, cs.name, cs.tags, cs.cost_currency, cs.cost_up_to,
		  cs.secure_score, cs.secure_score_max, cs.defender_plans, cs.posture_at IS NOT NULL
		FROM cloud_subscriptions cs JOIN cloud_connections cc ON cc.id = cs.connection_id
		WHERE cc.provider = 'azure' AND cs.monitored AND cs.gone_at IS NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s cloudSub
		var tags, plans []byte
		if err := rows.Scan(&s.id, &s.subID, &s.name, &tags, &s.currency, &s.upTo, &s.score, &s.scoreMax, &plans, &s.posture); err != nil {
			return err
		}
		t := map[string]string{}
		_ = json.Unmarshal(tags, &t) // tags are strings; anything else is no tag
		labels := authz.SubscriptionLabels(s.subID, t)
		if !scope.Matches(labels) {
			continue
		}
		s.env = environment.Classify(labels)
		if len(plans) > 0 {
			_ = json.Unmarshal(plans, &s.plans)
		}
		if s.upTo != nil {
			u := Day(*s.upTo)
			s.upTo = &u
		}
		s.cost = map[time.Time]float64{}
		c.subs = append(c.subs, &s)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	sort.Slice(c.subs, func(i, j int) bool {
		if c.subs[i].name != c.subs[j].name {
			return c.subs[i].name < c.subs[j].name
		}
		return c.subs[i].subID < c.subs[j].subID
	})
	return nil
}

func (c *collector) subIDs() []string {
	out := make([]string, len(c.subs))
	for i, s := range c.subs {
		out[i] = s.subID
	}
	return out
}

func (c *collector) subUUIDs() []uuid.UUID {
	out := make([]uuid.UUID, len(c.subs))
	for i, s := range c.subs {
		out[i] = s.id
	}
	return out
}

// loadCloudCost reads the actual cost of each subscription in each trend
// period, summed in SQL, and the first day with cost of each since the
// trend's start.
func (c *collector) loadCloudCost(periods []Period) error {
	c.cloudPeriods = periods
	if len(c.subs) == 0 {
		return nil
	}
	by := map[string]*cloudSub{}
	for _, s := range c.subs {
		by[s.subID] = s
	}
	starts, ends := make([]time.Time, len(periods)), make([]time.Time, len(periods))
	for i, p := range periods {
		starts[i], ends[i] = p.Start, p.End
	}
	rows, err := c.q.Query(c.ctx, `SELECT p.s, m.dims->>'subscription', sum(m.value)::float8
		FROM unnest($2::date[], $3::date[]) AS p(s, e)
		JOIN metrics_daily m ON m.day >= p.s AND m.day < p.e
		WHERE m.cluster_id IS NULL AND m.metric = $4 AND m.dims->>'subscription' = ANY($1)
		GROUP BY 1, 2`, c.subIDs(), utcDays(starts), utcDays(ends), clouds.MetricCostActual)
	if err != nil {
		return err
	}
	for rows.Next() {
		var start time.Time
		var sub string
		var v float64
		if err := rows.Scan(&start, &sub, &v); err != nil {
			rows.Close()
			return err
		}
		if s := by[sub]; s != nil {
			s.cost[Day(start)] = v
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rows, err = c.q.Query(c.ctx, `SELECT dims->>'subscription', min(day) FROM metrics_daily
		WHERE cluster_id IS NULL AND metric = $2 AND dims->>'subscription' = ANY($1) AND day >= $3 AND day < $4
		GROUP BY 1`, c.subIDs(), clouds.MetricCostActual, date(periods[0].Start), date(periods[len(periods)-1].End))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var sub string
		var first time.Time
		if err := rows.Scan(&sub, &first); err != nil {
			return err
		}
		if s := by[sub]; s != nil {
			f := Day(first)
			s.firstDay = &f
		}
	}
	return rows.Err()
}

func utcDays(ts []time.Time) []time.Time {
	out := make([]time.Time, len(ts))
	for i, t := range ts {
		out[i] = Day(t)
	}
	return out
}

// costCoverage is how many days of p a subscription has cost data for:
// from its first day with cost (since the trend's start) to its last
// (cost_up_to).
func (s *cloudSub) costCoverage(p Period) Coverage {
	if s.upTo == nil || s.firstDay == nil {
		return CoverageNone
	}
	from, to := p.Start, p.End.Add(-day)
	if s.firstDay.After(from) {
		from = *s.firstDay
	}
	if s.upTo.Before(to) {
		to = *s.upTo
	}
	switch {
	case from.After(to):
		return CoverageNone
	case from.Equal(p.Start) && to.Equal(p.End.Add(-day)):
		return CoverageFull
	}
	return CoveragePartial
}

// costOf is a subscription's cost of p, nil without data.
func (s *cloudSub) costOf(p Period) *float64 {
	if s.costCoverage(p) == CoverageNone {
		return nil
	}
	v := round(s.cost[p.Start], 2)
	return &v
}

// currency is the subscriptions' common cost currency, "" when they differ
// or none has one.
func (c *collector) currency() string {
	cur := ""
	for _, s := range c.subs {
		switch {
		case s.currency == "":
		case cur == "":
			cur = s.currency
		case cur != s.currency:
			return ""
		}
	}
	return cur
}

// cloudCost is the scope's cost of p for the trend: when the subscriptions
// share a currency and one has data for p.
func (c *collector) cloudCost(p Period) *float64 {
	if len(c.subs) == 0 || c.currency() == "" {
		return nil
	}
	var sum *float64
	for _, s := range c.subs {
		if v := s.costOf(p); v != nil {
			sum = add(sum, *v)
		}
	}
	return sum
}

func add(sum *float64, v float64) *float64 {
	if sum == nil {
		x := round(v, 2)
		return &x
	}
	x := round(*sum+v, 2)
	return &x
}

// previousPeriod is the trend period before p, false when p is the first.
func (c *collector) previousPeriod(p Period) (Period, bool) {
	for i, x := range c.cloudPeriods {
		if x.Start.Equal(p.Start) && i > 0 {
			return c.cloudPeriods[i-1], true
		}
	}
	return Period{}, false
}

// cloudFacts computes the cloud facts of p; with current, also the lists
// and the facts that exist only as they are now (forecast, budget, secure
// score, Defender plans, idle resources).
func (c *collector) cloudFacts(p Period, current bool) (*CloudFacts, error) {
	if len(c.subs) == 0 {
		return nil, nil
	}
	f := &CloudFacts{Currency: c.currency(), Totals: CloudTotals{Subscriptions: int64(len(c.subs))}}
	prevP, hasPrev := c.previousPeriod(p)
	facts := make([]CloudSubscriptionFact, len(c.subs))
	idx := map[uuid.UUID]int{}
	for i, s := range c.subs {
		idx[s.id] = i
		x := CloudSubscriptionFact{ID: s.subID, Name: s.name, Environment: s.env.Label, Prod: s.env.TreatedAsProduction,
			Currency: s.currency, Cost: s.costOf(p), CostCoverage: s.costCoverage(p), Posture: s.posture}
		if hasPrev {
			x.PreviousCost = s.costOf(prevP)
		}
		if s.upTo != nil {
			x.CostUpTo = s.upTo.Format(time.DateOnly)
		}
		if x.Cost != nil {
			f.Totals.WithCost++
		}
		if s.posture {
			f.Totals.WithPosture++
		}
		facts[i] = x
	}

	// Findings at period end: open (first seen before it, not resolved by
	// it) and not accepted at it; opened and resolved in the period.
	rows, err := c.q.Query(c.ctx, `SELECT subscription_id,
		  count(*) FILTER (WHERE severity = 'high' AND open),
		  count(*) FILTER (WHERE severity = 'high' AND open AND first_seen_at < $4),
		  count(*) FILTER (WHERE first_seen_at >= $2 AND first_seen_at < $3),
		  count(*) FILTER (WHERE resolved_at >= $2 AND resolved_at < $3),
		  count(DISTINCT resource_id) FILTER (WHERE exposed AND open),
		  count(*) FILTER (WHERE rule_id = $5 AND open)
		FROM (SELECT subscription_id, resource_id, rule_id, severity, exposed, first_seen_at, resolved_at,
		        first_seen_at < $3 AND (resolved_at IS NULL OR resolved_at >= $3)
		        AND NOT (accepted_until IS NOT NULL AND accepted_until > $3 AND COALESCE(accepted_at, first_seen_at) < $3) AS open
		      FROM cloud_findings WHERE subscription_id = ANY($1)) f
		GROUP BY subscription_id`, c.subUUIDs(), p.Start, p.End, p.End.Add(-CloudFindingAge), azure.RuleAKSNotInOlympos)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id uuid.UUID
		var high, old, opened, resolved, exposed, aks int64
		if err := rows.Scan(&id, &high, &old, &opened, &resolved, &exposed, &aks); err != nil {
			rows.Close()
			return nil, err
		}
		x := &facts[idx[id]]
		x.HighOpen, x.HighOpenOld, x.FindingsOpened, x.FindingsResolved, x.Exposed, x.AKSNotInOlympos = high, old, opened, resolved, exposed, aks
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Risky changes in the period: how many, nothing else.
	rows, err = c.q.Query(c.ctx, `SELECT subscription_id, count(*) FROM cloud_changes
		WHERE subscription_id = ANY($1) AND at >= $2 AND at < $3 GROUP BY 1`, c.subUUIDs(), p.Start, p.End)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id uuid.UUID
		var n int64
		if err := rows.Scan(&id, &n); err != nil {
			rows.Close()
			return nil, err
		}
		facts[idx[id]].RiskyChanges = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if current {
		if err := c.cloudNow(facts); err != nil {
			return nil, err
		}
	}
	for _, x := range facts {
		t := &f.Totals
		t.Exposed += x.Exposed
		if x.Prod {
			t.ExposedProd += x.Exposed
		}
		t.HighOpen += x.HighOpen
		t.HighOpenOld += x.HighOpenOld
		t.FindingsOpened += x.FindingsOpened
		t.FindingsResolved += x.FindingsResolved
		t.AKSNotInOlympos += x.AKSNotInOlympos
		t.RiskyChanges += x.RiskyChanges
		t.IdleResources += x.Idle
	}
	if f.Currency != "" {
		t := &f.Totals
		for _, x := range facts {
			if x.Cost != nil {
				t.Cost = add(t.Cost, *x.Cost)
			}
			if x.PreviousCost != nil {
				t.Previous = add(t.Previous, *x.PreviousCost)
			}
			if x.Forecast != nil {
				t.Forecast = add(t.Forecast, *x.Forecast)
			}
			if x.Budget != nil {
				t.Budget = add(t.Budget, *x.Budget)
			}
			if current && x.Idle > 0 {
				t.IdleMonthly = add(t.IdleMonthly, x.IdleMonthly)
			}
		}
		if current && t.IdleMonthly == nil {
			zero := 0.0
			t.IdleMonthly = &zero
		}
	}
	if !current {
		return f, nil
	}
	sort.SliceStable(facts, func(i, j int) bool { return worseCloud(facts[i], facts[j]) })
	if len(facts) > MaxObjects {
		facts = facts[:MaxObjects]
	}
	f.Subscriptions = facts
	if hasPrev {
		if f.TopIncreases, err = c.topIncreases(p, prevP); err != nil {
			return nil, err
		}
	}
	if f.Idle, err = c.idleList(); err != nil {
		return nil, err
	}
	return f, nil
}

// worseCloud orders subscriptions the worst first: the forecast as a
// percentage of the budget (those without one last), then cost, then name.
func worseCloud(a, b CloudSubscriptionFact) bool {
	if (a.ForecastPct != nil) != (b.ForecastPct != nil) {
		return a.ForecastPct != nil
	}
	if a.ForecastPct != nil && *a.ForecastPct != *b.ForecastPct {
		return *a.ForecastPct > *b.ForecastPct
	}
	ac, bc := 0.0, 0.0
	if a.Cost != nil {
		ac = *a.Cost
	}
	if b.Cost != nil {
		bc = *b.Cost
	}
	if ac != bc {
		return ac > bc
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.ID < b.ID
}

// cloudNow fills what exists only as it is when the report is made: the
// forecast and budget of the month the cost data reaches, the secure score,
// the Defender plans and the idle resources' cost.
func (c *collector) cloudNow(facts []CloudSubscriptionFact) error {
	for i, s := range c.subs {
		x := &facts[i]
		if s.plans != nil {
			x.DefenderTotal = int64(len(s.plans))
			for _, tier := range s.plans {
				if strings.EqualFold(tier, "Standard") {
					x.DefenderOn++
				}
			}
		}
		if s.score != nil {
			v := round(*s.score, 2)
			x.SecureScore = &v
		}
		if s.scoreMax != nil {
			v := round(*s.scoreMax, 2)
			x.SecureScoreMax = &v
		}
		if s.upTo == nil {
			continue
		}
		cs, err := clouds.LoadCostSummary(c.ctx, c.q, s.id, s.subID, clouds.MetricCostActual)
		if err != nil {
			return fmt.Errorf("cost summary: %w", err)
		}
		if cs.UpTo == nil {
			continue
		}
		x.ForecastMonth = cs.Month.Format("2006-01")
		// The month's expected total: its actual cost once it is over,
		// else with Cost Management's forecast of the days left.
		if Day(*cs.UpTo).Equal(cs.Month.AddDate(0, 1, -1)) || cs.ForecastByDay != nil {
			v := round(cs.Forecast(), 2)
			x.Forecast = &v
		}
		if cs.BudgetAmount > 0 {
			b := round(cs.BudgetAmount, 2)
			x.Budget, x.BudgetSource = &b, cs.BudgetSource
			if x.Forecast != nil {
				v := round(100**x.Forecast/cs.BudgetAmount, 1)
				x.ForecastPct = &v
			}
		}
	}
	// Idle and orphaned resources: open hygiene findings not accepted now,
	// with their cost this month projected to a month, per subscription.
	rows, err := c.q.Query(c.ctx, `SELECT f.subscription_id, count(*),
		  COALESCE(sum(COALESCE(rc.cost, 0) / GREATEST(extract(day FROM cs.cost_up_to), 1) * 30), 0)::float8
		FROM cloud_findings f JOIN cloud_subscriptions cs ON cs.id = f.subscription_id
		LEFT JOIN cloud_resource_costs rc ON rc.subscription_id = f.subscription_id AND rc.resource_id = f.resource_id
		  AND rc.month = date_trunc('month', cs.cost_up_to)::date
		WHERE f.subscription_id = ANY($1) AND f.state = 'open' AND f.rule_id = ANY($2) AND (f.accepted_until IS NULL OR f.accepted_until <= $3)
		GROUP BY 1`, c.subUUIDs(), hygieneRules, c.now)
	if err != nil {
		return err
	}
	defer rows.Close()
	idx := map[uuid.UUID]int{}
	for i, s := range c.subs {
		idx[s.id] = i
	}
	for rows.Next() {
		var id uuid.UUID
		var n int64
		var monthly float64
		if err := rows.Scan(&id, &n, &monthly); err != nil {
			return err
		}
		facts[idx[id]].Idle, facts[idx[id]].IdleMonthly = n, round(monthly, 2)
	}
	return rows.Err()
}

// hygieneRules are the Olympos rules of idle and orphaned resources, as
// the Cost tab lists them (clouds.IdleResources).
var hygieneRules = []string{azure.RuleUnattachedDisk, azure.RuleUnassociatedPublicIP, azure.RuleUnattachedNIC, azure.RuleOldSnapshot, azure.RuleStoppedVM}

// idleList names the costliest idle and orphaned resources of the scope,
// at most MaxObjects.
func (c *collector) idleList() ([]CloudIdleFact, error) {
	rows, err := c.q.Query(c.ctx, `SELECT cs.name, cs.cost_currency, f.resource_name, f.resource_type, f.rule_id,
		  (COALESCE(rc.cost, 0) / GREATEST(extract(day FROM cs.cost_up_to), 1) * 30)::float8 AS monthly
		FROM cloud_findings f JOIN cloud_subscriptions cs ON cs.id = f.subscription_id
		LEFT JOIN cloud_resource_costs rc ON rc.subscription_id = f.subscription_id AND rc.resource_id = f.resource_id
		  AND rc.month = date_trunc('month', cs.cost_up_to)::date
		WHERE f.subscription_id = ANY($1) AND f.state = 'open' AND f.rule_id = ANY($2) AND (f.accepted_until IS NULL OR f.accepted_until <= $3)
		ORDER BY 6 DESC, f.resource_name, f.resource_id LIMIT $4`, c.subUUIDs(), hygieneRules, c.now, MaxObjects)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CloudIdleFact{}
	for rows.Next() {
		var x CloudIdleFact
		if err := rows.Scan(&x.Subscription, &x.Currency, &x.Resource, &x.Type, &x.Rule, &x.Monthly); err != nil {
			return nil, err
		}
		x.Monthly = round(x.Monthly, 2)
		out = append(out, x)
	}
	return out, rows.Err()
}

// topIncreases are the services whose cost grew most from prev to p,
// across the subscriptions with cost data for both.
func (c *collector) topIncreases(p, prev Period) ([]CloudIncreaseFact, error) {
	var ids []string
	subs := map[string]*cloudSub{}
	for _, s := range c.subs {
		if s.costCoverage(p) != CoverageNone && s.costCoverage(prev) != CoverageNone {
			ids = append(ids, s.subID)
			subs[s.subID] = s
		}
	}
	out := []CloudIncreaseFact{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.q.Query(c.ctx, `SELECT sub, service, cur, prev FROM (
		  SELECT dims->>'subscription' AS sub, dims->>'service' AS service,
		    COALESCE(sum(value) FILTER (WHERE day >= $2), 0)::float8 AS cur,
		    COALESCE(sum(value) FILTER (WHERE day < $2), 0)::float8 AS prev
		  FROM metrics_daily
		  WHERE cluster_id IS NULL AND metric = $5 AND dims->>'subscription' = ANY($1) AND day >= $4 AND day < $3
		  GROUP BY 1, 2) x
		WHERE cur > prev ORDER BY cur - prev DESC, service, sub LIMIT $6`,
		ids, date(p.Start), date(p.End), date(prev.Start), clouds.MetricCostActual, MaxCloudIncreases)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sub string
		var x CloudIncreaseFact
		if err := rows.Scan(&sub, &x.Service, &x.Cost, &x.Previous); err != nil {
			return nil, err
		}
		s := subs[sub]
		x.Subscription, x.Currency = s.name, s.currency
		x.Cost, x.Previous = round(x.Cost, 2), round(x.Previous, 2)
		x.Delta = round(x.Cost-x.Previous, 2)
		out = append(out, x)
	}
	return out, rows.Err()
}

// cloudScope is the subscriptions of the scope as ScopeInfo shows them.
func (c *collector) cloudScope() []SubscriptionInfo {
	var out []SubscriptionInfo
	for _, s := range c.subs {
		out = append(out, SubscriptionInfo{ID: s.subID, Name: s.name})
	}
	return out
}

// money is an amount in whole units of its currency: "41,200 EUR".
func money(v float64, currency string) string {
	s := num(int64(math.Round(v)))
	if currency == "" {
		return s
	}
	return s + "\u00a0" + currency
}
