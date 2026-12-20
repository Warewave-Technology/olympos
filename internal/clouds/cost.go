package clouds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Cost (SPEC §22.6, milestone C3).
const (
	MetricCostActual    = "cloud.cost.actual"
	MetricCostAmortized = "cloud.cost.amortized"
	// BackfillMonths are read on a subscription's first cost run, for the
	// month-over-month figures and the reports' six-month trend.
	BackfillMonths = 6
	// MaxCostRows bounds the rows of one cost query.
	MaxCostRows    = 200000
	CostTimeout    = 10 * time.Minute
	costMonthsKept = 2 // months of cloud_resource_costs
)

// Cost reads the cost of each monitored subscription.
type Cost struct {
	*Service
}

// Run is the leader loop.
func (c *Cost) Run(ctx context.Context) {
	schedule.RunLeader(ctx, c.DB, schedule.LockCloudsCost, tick, c.Log, c.Tick)
}

// Tick reads the subscriptions that are due.
func (c *Cost) Tick(ctx context.Context) error {
	conn, err := LoadConnection(ctx, c.DB)
	if err == ErrNotConnected {
		return nil
	}
	if err != nil {
		return err
	}
	if conn.ObjectID == "" {
		return nil
	}
	set := c.Settings.Get(ctx)
	list, err := dueCost(ctx, c.DB, conn.ID, set.CostInterval)
	if err != nil {
		return err
	}
	return parallel(ctx, list, func(d due) {
		if err := c.Collect(ctx, conn, d.id, d.sub, time.Now().UTC(), set.MaxResources); err != nil {
			c.Log.Warn("clouds cost", "subscription", d.sub, "err", err)
		}
	})
}

// BackfillRetry is how soon a subscription whose backfill stopped part-way
// (status partial) is read again, instead of the cost interval.
const BackfillRetry = 15 * time.Minute

// dueCost lists the subscriptions whose cost is due: every interval, and
// BackfillRetry after a run that left the backfill part-way.
func dueCost(ctx context.Context, q store.Querier, connID uuid.UUID, every time.Duration) ([]due, error) {
	rows, err := q.Query(ctx, `SELECT id, subscription_id FROM cloud_subscriptions
		WHERE connection_id = $1 AND monitored AND gone_at IS NULL
		  AND (cost_at IS NULL OR cost_at < now() - make_interval(secs => $2)
		    OR (NOT cost_backfilled AND cost_status = 'partial' AND cost_at < now() - make_interval(secs => $3)))
		ORDER BY cost_at NULLS FIRST`, connID, every.Seconds(), BackfillRetry.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.sub); err != nil {
			return nil, err
		}
		list = append(list, d)
	}
	return list, rows.Err()
}

func day(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC) }

func monthOf(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC) }

func monthEnd(m time.Time) time.Time { return m.AddDate(0, 1, -1) }

// costKey is a metrics_daily row's key.
type costKey struct {
	day            time.Time
	service, group string
}

// ForecastNotEnoughData is the forecast's note when Azure answered 424: it
// has too little cost history of the subscription to forecast yet.
const ForecastNotEnoughData = "not_enough_data"

// Collect reads one subscription's cost up to yesterday (UTC) and stores it:
// first the current month (and the one before until the 5th), the month by
// resource, the forecast and the budgets; then, until it is complete, the
// six-month backfill, newest month first, from where the last run stopped.
// Only a failure of the current month's daily cost fails the run. Any other
// read that fails leaves the rest stored and makes the run partial; a
// forecast Azure cannot make yet (424) is not a failure.
func (c *Cost) Collect(ctx context.Context, conn Connection, id uuid.UUID, subID string, now time.Time, maxResources int) (err error) {
	ctx, cancel := context.WithTimeout(ctx, CostTimeout)
	defer cancel()
	var backfilled bool
	var backfillFrom *time.Time
	var name string
	if err := c.DB.QueryRow(ctx, `SELECT cost_backfilled, cost_backfill_from, name FROM cloud_subscriptions WHERE id = $1`, id).
		Scan(&backfilled, &backfillFrom, &name); err != nil {
		return err
	}
	// The rules are not checked until the six months are in: the first
	// figures are a baseline.
	baseline := !backfilled
	status := "ok"
	var notes []string
	partial := func(note string) { notes = append(notes, note) }
	defer func() {
		if rec := recover(); rec != nil {
			c.Log.Error("clouds cost panic", "subscription", subID, "panic", rec, "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", rec)
		}
		msg := ""
		switch {
		case err != nil:
			status, msg = "failed", trimErr(err)
			if arm.Forbidden(err) {
				status = "forbidden"
			}
		case len(notes) > 0:
			status, msg = "partial", strings.Join(notes, " ")
		}
		if serr := c.finish(context.WithoutCancel(ctx), id, subID, name, status, msg, baseline, now); serr != nil && err == nil {
			err = serr
		}
	}()
	cl, err := c.client(ctx, conn)
	if err != nil {
		return err
	}
	r := &azure.Reader{C: cl}
	yesterday := day(now).AddDate(0, 0, -1)
	cur := monthOf(yesterday)
	months := []time.Time{cur}
	if now.Day() <= 5 {
		months = []time.Time{cur.AddDate(0, -1, 0), cur} // late corrections of the month before
	}
	var currency string
	var upTo *time.Time
	readMonth := func(m time.Time) error {
		to := monthEnd(m)
		if to.After(yesterday) {
			to = yesterday
		}
		perMetric := map[string]map[costKey]float64{}
		for metric, typ := range map[string]string{MetricCostActual: azure.CostActual, MetricCostAmortized: azure.CostAmortized} {
			rows, trunc, err := r.Daily(ctx, subID, typ, m, to, MaxCostRows)
			if err != nil {
				return err
			}
			if trunc {
				partial("More cost rows than the limit in " + m.Format("Jan 2006") + ".")
			}
			sums := map[costKey]float64{}
			for _, x := range rows {
				sums[costKey{day(x.Day), x.Service, x.ResourceGroup}] += x.Cost
				if x.Currency != "" {
					currency = x.Currency
				}
				if metric == MetricCostActual && (upTo == nil || x.Day.After(*upTo)) {
					d := day(x.Day)
					upTo = &d
				}
			}
			perMetric[metric] = sums
		}
		return c.writeDaily(ctx, id, subID, m, to, perMetric, !backfilled)
	}
	for _, m := range months {
		if err := readMonth(m); err != nil {
			return err
		}
	}
	// The current month by resource.
	res, trunc, rerr := r.ByResource(ctx, subID, cur, yesterday, maxResources)
	switch {
	case rerr != nil:
		partial("The cost by resource could not be read: " + trimErr(rerr) + ".")
	case trunc:
		partial("More resources with cost than the limit.")
	}
	// The forecast of the rest of the month (none on its last day).
	var forecast []byte
	if end := monthEnd(monthOf(now)); !day(now).After(end) {
		days, ferr := r.Forecast(ctx, subID, day(now), end)
		f := map[string]any{"month": monthOf(now).Format("2006-01")}
		switch {
		case notEnoughData(ferr):
			f["none"] = ForecastNotEnoughData
		case ferr != nil:
			partial("The forecast could not be read: " + trimErr(ferr) + ".")
			f = nil
		default:
			fc := map[string]float64{}
			for _, d := range days {
				fc[d.Day.Format("2006-01-02")] += d.Cost
			}
			f["days"] = fc
		}
		if f != nil {
			forecast, _ = json.Marshal(f)
		}
	} else {
		forecast, _ = json.Marshal(map[string]any{"month": monthOf(now).Format("2006-01"), "days": map[string]float64{}})
	}
	// The Azure budget: the monthly cost budget with the smallest amount.
	// Azure refusing the read (403) means no Azure budget.
	budgets, berr := r.Budgets(ctx, subID, now)
	keepBudget := berr != nil && !arm.Forbidden(berr)
	if keepBudget {
		partial("The Azure budgets could not be read: " + trimErr(berr) + ".")
	}
	var budget []byte
	var smallest *azure.Budget
	for i := range budgets {
		if smallest == nil || budgets[i].Amount < smallest.Amount {
			smallest = &budgets[i]
		}
	}
	if smallest != nil {
		budget, _ = json.Marshal(smallest)
	}
	// What was read is stored even when the run's time ran out reading it.
	wctx, wcancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer wcancel()
	if err := store.Tx(wctx, c.DB, func(tx pgx.Tx) error {
		if rerr == nil {
			if _, err := tx.Exec(wctx, `DELETE FROM cloud_resource_costs WHERE subscription_id = $1 AND (month = $2 OR month < $3)`,
				id, cur, cur.AddDate(0, -(costMonthsKept-1), 0)); err != nil {
				return err
			}
			batch := &pgx.Batch{}
			for _, x := range res {
				batch.Queue(`INSERT INTO cloud_resource_costs (subscription_id, month, resource_id, cost) VALUES ($1, $2, $3, $4)
					ON CONFLICT (subscription_id, month, resource_id) DO UPDATE SET cost = cloud_resource_costs.cost + EXCLUDED.cost`, id, cur, x.ResourceID, x.Cost)
			}
			if batch.Len() > 0 {
				if err := tx.SendBatch(wctx, batch).Close(); err != nil {
					return err
				}
			}
		}
		_, err := tx.Exec(wctx, `UPDATE cloud_subscriptions SET cost_currency = CASE WHEN $2 <> '' THEN $2 ELSE cost_currency END,
			cost_up_to = COALESCE($3, cost_up_to), forecast = COALESCE($4, forecast),
			azure_budget = CASE WHEN $6 THEN azure_budget ELSE $5 END WHERE id = $1`,
			id, currency, upTo, forecast, budget, keepBudget)
		return err
	}); err != nil {
		return err
	}
	if backfilled {
		return nil
	}
	// The backfill, newest month first, from the oldest month stored.
	oldest := cur.AddDate(0, -(BackfillMonths - 1), 0)
	next := months[0]
	if backfillFrom != nil && backfillFrom.Before(next) {
		next = *backfillFrom
	}
	for m := next.AddDate(0, -1, 0); !m.Before(oldest); m = m.AddDate(0, -1, 0) {
		if err := readMonth(m); err != nil {
			if ctx.Err() != nil {
				err = errors.New("the run ran out of time")
			}
			partial(fmt.Sprintf("Six months of cost history are read back to %s; the next runs read the rest (%s).", next.Format("Jan 2006"), trimErr(err)))
			return nil
		}
		next = m
	}
	_, err = c.DB.Exec(ctx, `UPDATE cloud_subscriptions SET cost_backfilled = true WHERE id = $1`, id)
	return err
}

// notEnoughData reports whether err is the forecast's 424: Azure has too
// little cost history of the subscription to forecast ("Can't do forecast
// - 5 points is not enough cost training data").
func notEnoughData(err error) bool {
	var re *arm.ResponseError
	return errors.As(err, &re) && re.Status == http.StatusFailedDependency
}

// writeDaily replaces a month's cost rows of the subscription in
// metrics_daily; during the backfill it moves cost_backfill_from to the
// month in the same transaction.
func (c *Cost) writeDaily(ctx context.Context, id uuid.UUID, subID string, from, to time.Time, perMetric map[string]map[costKey]float64, backfill bool) error {
	return store.Tx(ctx, c.DB, func(tx pgx.Tx) error {
		if backfill {
			if _, err := tx.Exec(ctx, `UPDATE cloud_subscriptions SET cost_backfill_from = LEAST(COALESCE(cost_backfill_from, $2), $2) WHERE id = $1`,
				id, from); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM metrics_daily WHERE cluster_id IS NULL AND metric IN ($1, $2) AND dims->>'subscription' = $3
			AND day >= $4 AND day <= $5`, MetricCostActual, MetricCostAmortized, subID, from, to); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for metric, sums := range perMetric {
			for k, v := range sums {
				dims, _ := json.Marshal(map[string]string{"subscription": subID, "service": k.service, "resource_group": k.group})
				batch.Queue(`INSERT INTO metrics_daily (day, cluster_id, metric, value, dims) VALUES ($1, NULL, $2, $3, $4)`,
					k.day, metric, math.Round(v*10000)/10000, dims)
			}
		}
		if batch.Len() == 0 {
			return nil
		}
		return tx.SendBatch(ctx, batch).Close()
	})
}

// finish records the run and, after the baseline run, checks the cost
// alert rules.
func (c *Cost) finish(ctx context.Context, id uuid.UUID, subID, name, status, msg string, baseline bool, now time.Time) error {
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	return store.Tx(ctx, c.DB, func(tx pgx.Tx) error {
		var failures int
		if err := tx.QueryRow(ctx, `UPDATE cloud_subscriptions SET cost_at = now(), cost_status = $2, cost_error = $3,
			cost_failures = CASE WHEN $2 = 'failed' THEN cost_failures + 1 ELSE 0 END WHERE id = $1 RETURNING cost_failures`,
			id, status, msg).Scan(&failures); err != nil {
			return err
		}
		if status == "failed" && failures == FailuresToAlert {
			if err := notify.Emit(ctx, tx, notify.Event{
				Type:   notify.CloudCollectionFailed,
				Key:    fmt.Sprintf("%s:cost:%s:%d", notify.CloudCollectionFailed, id, now.Unix()),
				Title:  fmt.Sprintf("Cost failed %d times in a row · %s", failures, name),
				Link:   "/clouds/azure/" + subID + "?tab=cost",
				Fields: map[string]string{"Subscription": name, "ID": subID},
			}); err != nil {
				return err
			}
		}
		if baseline || status == "failed" || status == "forbidden" {
			return nil
		}
		return checkCostRules(ctx, tx, id, subID, name, now)
	})
}

// Cost alert rules (docs/design/dialog-cloud-cost-alerts.html).
const (
	RuleBudget            = "budget"
	RuleForecast          = "forecast"
	RuleDailySpike        = "daily_spike"
	RuleNewCostlyResource = "new_costly_resource"
	RuleIdleResource      = "idle_resource"
)

// CostRule is a cost alert rule with its parameters.
type CostRule struct {
	Rule    string         `json:"rule"`
	Enabled bool           `json:"enabled"`
	Params  CostRuleParams `json:"params"`
}

// CostRuleParams are every rule's parameters; each rule reads its own.
type CostRuleParams struct {
	Thresholds  []int   `json:"thresholds,omitempty"`   // budget: percentages
	Factor      float64 `json:"factor,omitempty"`       // daily_spike: × the 14-day median
	MinIncrease float64 `json:"min_increase,omitempty"` // daily_spike: and at least this much more
	MonthlyCost float64 `json:"monthly_cost,omitempty"` // new_costly_resource, idle_resource: per month
	WithinDays  int     `json:"within_days,omitempty"`  // new_costly_resource: of its first days
}

// DefaultCostRules are the rules of a subscription without rows.
func DefaultCostRules() []CostRule {
	return []CostRule{
		{RuleBudget, true, CostRuleParams{Thresholds: []int{80, 100}}},
		{RuleForecast, true, CostRuleParams{}},
		{RuleDailySpike, true, CostRuleParams{Factor: 1.5, MinIncrease: 100}},
		{RuleNewCostlyResource, true, CostRuleParams{MonthlyCost: 500, WithinDays: 7}},
		{RuleIdleResource, true, CostRuleParams{MonthlyCost: 50}},
	}
}

// LoadCostRules reads a subscription's rules over the defaults.
func LoadCostRules(ctx context.Context, q store.Querier, id uuid.UUID) ([]CostRule, error) {
	rules := DefaultCostRules()
	rows, err := q.Query(ctx, `SELECT rule, enabled, params FROM cloud_cost_alert_rules WHERE subscription_id = $1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var enabled bool
		var p CostRuleParams
		if err := rows.Scan(&name, &enabled, &p); err != nil {
			return nil, err
		}
		for i := range rules {
			if rules[i].Rule == name {
				rules[i].Enabled, rules[i].Params = enabled, p
			}
		}
	}
	return rules, rows.Err()
}

// CostSummary is what the Cost tab and the alert rules read of a
// subscription's month.
type CostSummary struct {
	Currency      string
	Month         time.Time
	UpTo          *time.Time
	MTD           float64
	LastMonthSame float64 // the month before, to the same day of month
	ForecastRest  float64 // the forecast of the days after UpTo
	BudgetAmount  float64
	BudgetSource  string // azure, olympos or ""
	BudgetName    string
	ForecastByDay map[string]float64
	// ForecastNote says why there is no forecast of the month:
	// ForecastNotEnoughData, or "".
	ForecastNote string
}

// Forecast is the month's expected total.
func (s CostSummary) Forecast() float64 { return s.MTD + s.ForecastRest }

// LoadCostSummary reads a subscription's month from what the collector
// stored.
func LoadCostSummary(ctx context.Context, q store.Querier, id uuid.UUID, subID, metric string) (CostSummary, error) {
	var s CostSummary
	var fc, ab []byte
	var olymposAmount *float64
	if err := q.QueryRow(ctx, `SELECT cs.cost_currency, cs.cost_up_to, cs.forecast, cs.azure_budget, b.amount
		FROM cloud_subscriptions cs LEFT JOIN cloud_budgets b ON b.subscription_id = cs.id WHERE cs.id = $1`, id).
		Scan(&s.Currency, &s.UpTo, &fc, &ab, &olymposAmount); err != nil {
		return s, err
	}
	if s.UpTo == nil {
		return s, nil
	}
	s.Month = monthOf(*s.UpTo)
	upTo := *s.UpTo
	last := s.Month.AddDate(0, -1, 0)
	lastTo := last.AddDate(0, 0, upTo.Day()-1)
	if e := monthEnd(last); lastTo.After(e) {
		lastTo = e
	}
	if err := q.QueryRow(ctx, `SELECT COALESCE(sum(value) FILTER (WHERE day >= $3 AND day <= $4), 0)::float8,
		  COALESCE(sum(value) FILTER (WHERE day >= $5 AND day <= $6), 0)::float8
		FROM metrics_daily WHERE cluster_id IS NULL AND metric = $1 AND dims->>'subscription' = $2 AND day >= $5 AND day <= $4`,
		metric, subID, s.Month, upTo, last, lastTo).Scan(&s.MTD, &s.LastMonthSame); err != nil {
		return s, err
	}
	var f struct {
		Month string             `json:"month"`
		Days  map[string]float64 `json:"days"`
		None  string             `json:"none"`
	}
	if len(fc) > 0 && json.Unmarshal(fc, &f) == nil && f.Month == s.Month.Format("2006-01") && f.None != "" {
		s.ForecastNote = f.None
	} else if len(fc) > 0 && json.Unmarshal(fc, &f) == nil && f.Month == s.Month.Format("2006-01") {
		s.ForecastByDay = map[string]float64{}
		for d, v := range f.Days {
			if t, err := time.Parse("2006-01-02", d); err == nil && t.After(upTo) && !t.After(monthEnd(s.Month)) {
				s.ForecastRest += v
				s.ForecastByDay[d] = v
			}
		}
	}
	var b azure.Budget
	switch {
	case len(ab) > 0 && json.Unmarshal(ab, &b) == nil && b.Amount > 0:
		s.BudgetAmount, s.BudgetSource, s.BudgetName = b.Amount, "azure", b.Name
	case olymposAmount != nil:
		s.BudgetAmount, s.BudgetSource = *olymposAmount, "olympos"
	}
	return s, nil
}

// checkCostRules checks a subscription's cost alert rules after a run: at
// most one event per rule a day (each rule's key holds the day), and a
// budget threshold once a month.
func checkCostRules(ctx context.Context, tx pgx.Tx, id uuid.UUID, subID, name string, now time.Time) error {
	rules, err := LoadCostRules(ctx, tx, id)
	if err != nil {
		return err
	}
	s, err := LoadCostSummary(ctx, tx, id, subID, MetricCostActual)
	if err != nil || s.UpTo == nil {
		return err
	}
	today := day(now).Format("2006-01-02")
	link := "/clouds/azure/" + subID + "?tab=cost"
	money := func(v float64) string { return fmt.Sprintf("%.2f %s", v, s.Currency) }
	emit := func(typ, key, title string, fields map[string]string) error {
		fields["Subscription"] = name
		return notify.Emit(ctx, tx, notify.Event{Type: typ, Key: key, Title: title, Link: link, Fields: fields})
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		switch r.Rule {
		case RuleBudget:
			if s.BudgetAmount <= 0 {
				continue
			}
			used := s.MTD / s.BudgetAmount * 100
			hit := 0
			for _, t := range r.Params.Thresholds {
				if used >= float64(t) && t > hit {
					hit = t
				}
			}
			if hit > 0 {
				if err := emit(notify.CostBudgetThreshold, fmt.Sprintf("%s:%s:%s:%d", notify.CostBudgetThreshold, id, s.Month.Format("2006-01"), hit),
					fmt.Sprintf("%d%% of the budget used · %s", hit, name),
					map[string]string{"Month to date": money(s.MTD), "Budget": money(s.BudgetAmount)}); err != nil {
					return err
				}
			}
		case RuleForecast:
			if s.BudgetAmount > 0 && s.ForecastByDay != nil && s.Forecast() > s.BudgetAmount {
				if err := emit(notify.CostForecastOverBudget, fmt.Sprintf("%s:%s:%s", notify.CostForecastOverBudget, id, today),
					"Forecast over budget · "+name, map[string]string{"Forecast": money(s.Forecast()), "Budget": money(s.BudgetAmount)}); err != nil {
					return err
				}
			}
		case RuleDailySpike:
			spikes, err := dailySpikes(ctx, tx, subID, *s.UpTo, r.Params)
			if err != nil {
				return err
			}
			if len(spikes) > 0 {
				x := spikes[0]
				if err := emit(notify.CostDailySpike, fmt.Sprintf("%s:%s:%s", notify.CostDailySpike, id, today),
					fmt.Sprintf("Daily cost spike · %s · %s", x.Service, name),
					map[string]string{"Day": s.UpTo.Format("2006-01-02"), "Cost": money(x.Cost), "Usual": money(x.Median), "Services": fmt.Sprint(len(spikes))}); err != nil {
					return err
				}
			}
		case RuleNewCostlyResource:
			list, err := newCostlyResources(ctx, tx, id, *s.UpTo, now, r.Params)
			if err != nil {
				return err
			}
			if len(list) > 0 {
				if err := emit(notify.CostNewCostlyResource, fmt.Sprintf("%s:%s:%s", notify.CostNewCostlyResource, id, today),
					fmt.Sprintf("New costly resource · %s · %s", list[0].Name, name),
					map[string]string{"Per month": money(list[0].Monthly), "Resources": fmt.Sprint(len(list))}); err != nil {
					return err
				}
			}
		case RuleIdleResource:
			list, err := IdleResources(ctx, tx, id, *s.UpTo, time.Time{})
			if err != nil {
				return err
			}
			var fresh []IdleResource
			for _, x := range list {
				if x.Monthly >= r.Params.MonthlyCost && x.FirstSeen.After(now.Add(-24*time.Hour)) {
					fresh = append(fresh, x)
				}
			}
			if len(fresh) > 0 {
				if err := emit(notify.CostIdleResource, fmt.Sprintf("%s:%s:%s", notify.CostIdleResource, id, today),
					fmt.Sprintf("Idle resource · %s · %s", fresh[0].Name, name),
					map[string]string{"Per month": money(fresh[0].Monthly), "Resources": fmt.Sprint(len(fresh))}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Spike is a service whose cost of a day was far above its usual.
type Spike struct {
	Service string
	Cost    float64
	Median  float64
}

// dailySpikes finds the services whose cost on the last day with data is
// above factor × the median of the 14 days before and at least
// min_increase more, the largest increase first.
func dailySpikes(ctx context.Context, q store.Querier, subID string, upTo time.Time, p CostRuleParams) ([]Spike, error) {
	rows, err := q.Query(ctx, `SELECT dims->>'service', day, sum(value)::float8 FROM metrics_daily
		WHERE cluster_id IS NULL AND metric = $1 AND dims->>'subscription' = $2 AND day >= $3 AND day <= $4 GROUP BY 1, 2`,
		MetricCostActual, subID, upTo.AddDate(0, 0, -14), upTo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type series struct {
		last float64
		prev map[time.Time]float64
	}
	by := map[string]*series{}
	for rows.Next() {
		var svc string
		var d time.Time
		var v float64
		if err := rows.Scan(&svc, &d, &v); err != nil {
			return nil, err
		}
		x := by[svc]
		if x == nil {
			x = &series{prev: map[time.Time]float64{}}
			by[svc] = x
		}
		if day(d).Equal(upTo) {
			x.last = v
		} else {
			x.prev[day(d)] = v
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []Spike
	for svc, x := range by {
		vals := make([]float64, 0, 14)
		for i := 1; i <= 14; i++ {
			vals = append(vals, x.prev[upTo.AddDate(0, 0, -i)]) // a day without cost counts as 0
		}
		sort.Float64s(vals)
		med := (vals[6] + vals[7]) / 2
		if x.last > p.Factor*med && x.last-med >= p.MinIncrease {
			out = append(out, Spike{Service: svc, Cost: x.last, Median: med})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cost-out[i].Median > out[j].Cost-out[j].Median })
	return out, nil
}

// CostlyResource is a new resource whose cost runs above a monthly amount.
type CostlyResource struct {
	ResourceID string
	Name       string
	Type       string
	Monthly    float64
}

// monthly projects a cost of days days to 30 days.
func monthly(cost float64, days int) float64 {
	if days < 1 {
		days = 1
	}
	return cost / float64(days) * 30
}

func newCostlyResources(ctx context.Context, q store.Querier, id uuid.UUID, upTo, now time.Time, p CostRuleParams) ([]CostlyResource, error) {
	rows, err := q.Query(ctx, `SELECT r.resource_id, r.name, r.type, c.cost::float8, r.first_seen_at FROM cloud_resource_costs c
		JOIN cloud_resources r ON r.subscription_id = c.subscription_id AND r.resource_id = c.resource_id
		WHERE c.subscription_id = $1 AND c.month = $2 AND r.deleted_at IS NULL AND r.first_seen_at > $3`,
		id, monthOf(upTo), now.AddDate(0, 0, -p.WithinDays))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CostlyResource
	for rows.Next() {
		var x CostlyResource
		var cost float64
		var first time.Time
		if err := rows.Scan(&x.ResourceID, &x.Name, &x.Type, &cost, &first); err != nil {
			return nil, err
		}
		from := day(first)
		if m := monthOf(upTo); from.Before(m) {
			from = m
		}
		x.Monthly = monthly(cost, int(upTo.Sub(from).Hours()/24)+1)
		if x.Monthly > p.MonthlyCost {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Monthly > out[j].Monthly })
	return out, rows.Err()
}

// hygieneRules are the Olympos rules of idle and orphaned resources.
var hygieneRules = []string{azure.RuleUnattachedDisk, azure.RuleUnassociatedPublicIP, azure.RuleUnattachedNIC, azure.RuleOldSnapshot, azure.RuleStoppedVM}

// IdleResource is an idle or orphaned resource with its monthly cost.
type IdleResource struct {
	ResourceID string    `json:"resource_id"`
	Name       string    `json:"resource_name"`
	Type       string    `json:"resource_type"`
	RuleID     string    `json:"rule_id"`
	Title      string    `json:"title"`
	Monthly    float64   `json:"monthly_cost"`
	FirstSeen  time.Time `json:"first_seen"`
}

// IdleResources lists the open hygiene findings of a subscription with
// their monthly cost (this month's, projected), the costliest first.
// Accepted findings are left out.
func IdleResources(ctx context.Context, q store.Querier, id uuid.UUID, upTo time.Time, _ time.Time) ([]IdleResource, error) {
	rows, err := q.Query(ctx, `SELECT f.resource_id, f.resource_name, f.resource_type, f.rule_id, f.title, f.first_seen_at, COALESCE(c.cost, 0)::float8
		FROM cloud_findings f LEFT JOIN cloud_resource_costs c ON c.subscription_id = f.subscription_id AND c.resource_id = f.resource_id AND c.month = $3
		WHERE f.subscription_id = $1 AND f.state = 'open' AND f.rule_id = ANY($2) AND (f.accepted_until IS NULL OR f.accepted_until <= now())`,
		id, hygieneRules, monthOf(upTo))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IdleResource{}
	for rows.Next() {
		var x IdleResource
		var cost float64
		if err := rows.Scan(&x.ResourceID, &x.Name, &x.Type, &x.RuleID, &x.Title, &x.FirstSeen, &cost); err != nil {
			return nil, err
		}
		x.Monthly = math.Round(monthly(cost, upTo.Day())*100) / 100
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Monthly != out[j].Monthly {
			return out[i].Monthly > out[j].Monthly
		}
		return strings.Compare(out[i].ResourceID, out[j].ResourceID) < 0
	})
	return out, rows.Err()
}
