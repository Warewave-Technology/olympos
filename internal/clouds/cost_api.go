package clouds

import (
	"context"
	"errors"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// CostBudget is the budget a subscription's cost is held against.
type CostBudget struct {
	Source string  `json:"source"` // azure or olympos
	Name   string  `json:"name,omitempty"`
	Amount float64 `json:"amount"`
}

// CostDay is a day of the Cost tab's chart.
type CostDay struct {
	Day      string   `json:"day"`
	Actual   *float64 `json:"actual,omitempty"`
	Forecast *float64 `json:"forecast,omitempty"`
	Spike    bool     `json:"spike,omitempty"`
}

// CostGroup is a row of the Cost tab's breakdown.
type CostGroup struct {
	Key           string   `json:"key"`
	MTD           float64  `json:"mtd"`
	LastMonthSame *float64 `json:"last_month_same_days,omitempty"`
}

// CostView is GET …/{subscriptionId}/cost.
type CostView struct {
	Status        string     `json:"status"` // "", ok, partial, failed, forbidden
	Error         string     `json:"error,omitempty"`
	CostAt        *time.Time `json:"cost_at,omitempty"`
	View          string     `json:"view"`
	Group         string     `json:"group"`
	Currency      string     `json:"currency,omitempty"`
	Month         string     `json:"month,omitempty"`
	UpTo          string     `json:"up_to,omitempty"`
	MTD           float64    `json:"mtd"`
	LastMonthSame float64    `json:"last_month_same_days"`
	Forecast      *float64   `json:"forecast,omitempty"`
	// ForecastNote is why there is no forecast: not_enough_data when Azure
	// has too little cost history of the subscription yet.
	ForecastNote  string         `json:"forecast_note,omitempty"`
	Budget        *CostBudget    `json:"budget,omitempty"`
	DailyPace     *float64       `json:"daily_budget_pace,omitempty"`
	Days          []CostDay      `json:"days"`
	Groups        []CostGroup    `json:"groups"`
	Idle          []IdleResource `json:"idle"`
	IdleTotal     float64        `json:"idle_total"`
	OlymposBudget *struct {
		Amount   float64 `json:"amount"`
		Currency string  `json:"currency"`
	} `json:"olympos_budget,omitempty"`
	CanEdit bool `json:"can_edit"`
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func ptr(v float64) *float64 { v = round2(v); return &v }

func (a *API) getCost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	x, ok := a.findReadable(w, r)
	if !ok {
		return
	}
	qv := r.URL.Query()
	v := CostView{View: qv.Get("view"), Group: qv.Get("group"), Days: []CostDay{}, Groups: []CostGroup{}, Idle: []IdleResource{},
		CanEdit: httpx.Subject(r).Can(authz.PermOperate, x.labels)}
	if v.View == "" {
		v.View = "actual"
	}
	if v.Group == "" {
		v.Group = "service"
	}
	f := map[string]string{}
	metric := MetricCostActual
	switch v.View {
	case "actual":
	case "amortized":
		metric = MetricCostAmortized
	default:
		f["view"] = "actual or amortized."
	}
	if v.Group != "service" && v.Group != "resource_group" && v.Group != "aks" {
		f["group"] = "service, resource_group or aks."
	}
	if len(f) > 0 {
		httpx.FieldErrors(w, "Invalid view.", f)
		return
	}
	if err := a.DB.QueryRow(ctx, `SELECT cost_status, cost_error, cost_at FROM cloud_subscriptions WHERE id = $1`, x.id).Scan(&v.Status, &v.Error, &v.CostAt); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	var ob struct {
		Amount   float64 `json:"amount"`
		Currency string  `json:"currency"`
	}
	if err := a.DB.QueryRow(ctx, `SELECT amount::float8, currency FROM cloud_budgets WHERE subscription_id = $1`, x.id).Scan(&ob.Amount, &ob.Currency); err == nil {
		v.OlymposBudget = &ob
	} else if !errors.Is(err, pgx.ErrNoRows) {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	s, err := LoadCostSummary(ctx, a.DB, x.id, x.SubscriptionID, metric)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if s.UpTo == nil {
		httpx.JSON(w, http.StatusOK, v)
		return
	}
	upTo := *s.UpTo
	v.Currency, v.Month, v.UpTo = s.Currency, s.Month.Format("2006-01"), upTo.Format("2006-01-02")
	v.MTD, v.LastMonthSame = round2(s.MTD), round2(s.LastMonthSame)
	if s.ForecastByDay != nil && metric == MetricCostActual {
		v.Forecast = ptr(s.Forecast())
	}
	if metric == MetricCostActual {
		v.ForecastNote = s.ForecastNote
	}
	if s.BudgetAmount > 0 {
		v.Budget = &CostBudget{Source: s.BudgetSource, Name: s.BudgetName, Amount: round2(s.BudgetAmount)}
		v.DailyPace = ptr(s.BudgetAmount / float64(monthEnd(s.Month).Day()))
	}
	// The chart: every day of the month, actual to UpTo, forecast after.
	actual := map[string]float64{}
	rows, err := a.DB.Query(ctx, `SELECT day, sum(value)::float8 FROM metrics_daily WHERE cluster_id IS NULL AND metric = $1
		AND dims->>'subscription' = $2 AND day >= $3 AND day <= $4 GROUP BY 1`, metric, x.SubscriptionID, s.Month, upTo)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	for rows.Next() {
		var d time.Time
		var c float64
		if err := rows.Scan(&d, &c); err != nil {
			rows.Close()
			httpx.Internal(w, r, a.Log, err)
			return
		}
		actual[d.Format("2006-01-02")] = c
	}
	rows.Close()
	spikeDay := ""
	if metric == MetricCostActual {
		rules, err := LoadCostRules(ctx, a.DB, x.id)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		for _, rl := range rules {
			if rl.Rule == RuleDailySpike {
				if sp, err := dailySpikes(ctx, a.DB, x.SubscriptionID, upTo, rl.Params); err == nil && len(sp) > 0 {
					spikeDay = upTo.Format("2006-01-02")
				}
			}
		}
	}
	for d := s.Month; !d.After(monthEnd(s.Month)); d = d.AddDate(0, 0, 1) {
		k := d.Format("2006-01-02")
		cd := CostDay{Day: k, Spike: k == spikeDay}
		if !d.After(upTo) {
			cd.Actual = ptr(actual[k])
		} else if fc, ok := s.ForecastByDay[k]; ok {
			cd.Forecast = ptr(fc)
		}
		v.Days = append(v.Days, cd)
	}
	// The breakdown.
	if v.Group == "aks" {
		if v.Groups, err = aksCost(ctx, a.DB, x.id, x.SubscriptionID, s.Month); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
	} else {
		last := s.Month.AddDate(0, -1, 0)
		lastTo := last.AddDate(0, 0, upTo.Day()-1)
		if e := monthEnd(last); lastTo.After(e) {
			lastTo = e
		}
		rows, err := a.DB.Query(ctx, `SELECT dims->>$7, COALESCE(sum(value) FILTER (WHERE day >= $3), 0)::float8,
			  COALESCE(sum(value) FILTER (WHERE day <= $6), 0)::float8
			FROM metrics_daily WHERE cluster_id IS NULL AND metric = $1 AND dims->>'subscription' = $2
			  AND ((day >= $3 AND day <= $4) OR (day >= $5 AND day <= $6)) GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 100`,
			metric, x.SubscriptionID, s.Month, upTo, last, lastTo, v.Group)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		for rows.Next() {
			var g CostGroup
			var lm float64
			if err := rows.Scan(&g.Key, &g.MTD, &lm); err != nil {
				rows.Close()
				httpx.Internal(w, r, a.Log, err)
				return
			}
			g.MTD, g.LastMonthSame = round2(g.MTD), ptr(lm)
			v.Groups = append(v.Groups, g)
		}
		rows.Close()
	}
	if v.Idle, err = IdleResources(ctx, a.DB, x.id, upTo, time.Time{}); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	for _, i := range v.Idle {
		v.IdleTotal += i.Monthly
	}
	v.IdleTotal = round2(v.IdleTotal)
	httpx.JSON(w, http.StatusOK, v)
}

// aksCost is the month's cost of each AKS cluster: its own resource and
// every resource in its node resource group.
func aksCost(ctx context.Context, q store.Querier, id uuid.UUID, subID string, month time.Time) ([]CostGroup, error) {
	rows, err := q.Query(ctx, `SELECT a.name, COALESCE(sum(c.cost), 0)::float8
		FROM cloud_resources a LEFT JOIN cloud_resource_costs c ON c.subscription_id = a.subscription_id AND c.month = $3
		  AND (c.resource_id = a.resource_id OR c.resource_id LIKE '/subscriptions/' || $2 || '/resourcegroups/' || lower(a.props->>'node_resource_group') || '/%')
		WHERE a.subscription_id = $1 AND a.type = $4 AND a.deleted_at IS NULL
		GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 100`, id, subID, month, azure.AKSType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CostGroup{}
	for rows.Next() {
		var g CostGroup
		if err := rows.Scan(&g.Key, &g.MTD); err != nil {
			return nil, err
		}
		g.MTD = round2(g.MTD)
		out = append(out, g)
	}
	return out, rows.Err()
}

var currencyCode = regexp.MustCompile(`^[A-Z]{3}$`)

// operable is the subscription of the URL when the caller may set its
// budget and cost alert rules (operator on it).
func (a *API) operable(w http.ResponseWriter, r *http.Request) (*sub, bool) {
	x, ok := a.findReadable(w, r)
	if !ok {
		return nil, false
	}
	if !httpx.Subject(r).Can(authz.PermOperate, x.labels) {
		httpx.Error(w, http.StatusForbidden, "Budgets and cost alert rules need operator on the subscription.")
		return nil, false
	}
	return x, true
}

func (a *API) putBudget(w http.ResponseWriter, r *http.Request) {
	x, ok := a.operable(w, r)
	if !ok {
		return
	}
	var in struct {
		Amount   float64 `json:"amount"`
		Currency string  `json:"currency"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	in.Currency = strings.ToUpper(strings.TrimSpace(in.Currency))
	f := map[string]string{}
	if in.Amount <= 0 || in.Amount > 1e9 || math.IsNaN(in.Amount) {
		f["amount"] = "More than 0 and at most 1,000,000,000."
	}
	var cur string
	if err := a.DB.QueryRow(ctx, `SELECT cost_currency FROM cloud_subscriptions WHERE id = $1`, x.id).Scan(&cur); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	switch {
	case !currencyCode.MatchString(in.Currency) || in.Currency == "XXX": // XXX: ISO 4217's "no currency"
		f["currency"] = "A three-letter currency code."
	case cur != "" && in.Currency != cur:
		f["currency"] = "The subscription's cost is in " + cur + "."
	}
	if len(f) > 0 {
		httpx.FieldErrors(w, "Invalid budget.", f)
		return
	}
	in.Amount = round2(in.Amount)
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO cloud_budgets (subscription_id, amount, currency, updated_by) VALUES ($1, $2, $3, $4)
			ON CONFLICT (subscription_id) DO UPDATE SET amount = EXCLUDED.amount, currency = EXCLUDED.currency, updated_by = EXCLUDED.updated_by, updated_at = now()`,
			x.id, in.Amount, in.Currency, httpx.ActorID(r)); err != nil {
			return err
		}
		return httpx.Record(r, tx, "cloud.budget.updated", "cloud_subscription", x.SubscriptionID, nil, map[string]any{"amount": in.Amount, "currency": in.Currency})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, in)
}

func (a *API) deleteBudget(w http.ResponseWriter, r *http.Request) {
	x, ok := a.operable(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	gone := false
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM cloud_budgets WHERE subscription_id = $1`, x.id)
		if err != nil || tag.RowsAffected() == 0 {
			gone = err == nil
			return err
		}
		return httpx.Record(r, tx, "cloud.budget.removed", "cloud_subscription", x.SubscriptionID, nil, nil)
	})
	switch {
	case err != nil:
		httpx.Internal(w, r, a.Log, err)
	case gone:
		httpx.NotFound(w)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// CostRulesView is GET and PUT …/{subscriptionId}/cost-alerts.
type CostRulesView struct {
	Rules   []CostRule `json:"rules"`
	CanEdit bool       `json:"can_edit"`
}

func (a *API) getCostRules(w http.ResponseWriter, r *http.Request) {
	x, ok := a.findReadable(w, r)
	if !ok {
		return
	}
	rules, err := LoadCostRules(r.Context(), a.DB, x.id)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, CostRulesView{Rules: rules, CanEdit: httpx.Subject(r).Can(authz.PermOperate, x.labels)})
}

// validCostRule checks a rule's parameters into f.
func validCostRule(rl CostRule, f map[string]string) {
	p := rl.Params
	k := "rules." + rl.Rule
	switch rl.Rule {
	case RuleBudget:
		if len(p.Thresholds) == 0 || len(p.Thresholds) > 5 {
			f[k] = "From 1 to 5 thresholds."
		}
		for _, t := range p.Thresholds {
			if t < 1 || t > 200 {
				f[k] = "Thresholds from 1 to 200 %."
			}
		}
	case RuleForecast:
	case RuleDailySpike:
		if p.Factor < 1.1 || p.Factor > 100 || p.MinIncrease < 0 || p.MinIncrease > 1e9 {
			f[k] = "A factor from 1.1 to 100 and an increase from 0."
		}
	case RuleNewCostlyResource:
		if p.MonthlyCost <= 0 || p.MonthlyCost > 1e9 || p.WithinDays < 1 || p.WithinDays > 30 {
			f[k] = "A monthly cost above 0 and 1 to 30 days."
		}
	case RuleIdleResource:
		if p.MonthlyCost < 0 || p.MonthlyCost > 1e9 {
			f[k] = "A monthly cost from 0."
		}
	default:
		f["rules"] = "Unknown rule " + rl.Rule + "."
	}
}

func (a *API) putCostRules(w http.ResponseWriter, r *http.Request) {
	x, ok := a.operable(w, r)
	if !ok {
		return
	}
	var in struct {
		Rules []CostRule `json:"rules"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	f := map[string]string{}
	seen := map[string]bool{}
	for _, rl := range in.Rules {
		if seen[rl.Rule] {
			f["rules"] = "A rule is given twice."
		}
		seen[rl.Rule] = true
		validCostRule(rl, f)
	}
	if len(f) > 0 {
		httpx.FieldErrors(w, "Invalid cost alert rules.", f)
		return
	}
	ctx := r.Context()
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		for _, rl := range in.Rules {
			sort.Ints(rl.Params.Thresholds)
			if _, err := tx.Exec(ctx, `INSERT INTO cloud_cost_alert_rules (subscription_id, rule, enabled, params, updated_by) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (subscription_id, rule) DO UPDATE SET enabled = EXCLUDED.enabled, params = EXCLUDED.params,
				  updated_by = EXCLUDED.updated_by, updated_at = now()`, x.id, rl.Rule, rl.Enabled, rl.Params, httpx.ActorID(r)); err != nil {
				return err
			}
		}
		return httpx.Record(r, tx, "cloud.cost_alerts.updated", "cloud_subscription", x.SubscriptionID, nil, map[string]any{"rules": in.Rules})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.getCostRules(w, r)
}
