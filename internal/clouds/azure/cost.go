package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
)

// Cost reads (SPEC §22.6, milestone C3): Cost Management query and
// forecast, and Consumption budgets. Cost data lags Azure by 8 to 24
// hours, so a read never asks for today.

// Cost types.
const (
	CostActual    = "ActualCost"
	CostAmortized = "AmortizedCost"
)

// maxCostPages bounds the pages of one query.
const maxCostPages = 100

// costQuery is a Cost Management query body.
type costQuery struct {
	Type       string `json:"type"`
	Timeframe  string `json:"timeframe"`
	TimePeriod struct {
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"timePeriod"`
	Dataset struct {
		Granularity string `json:"granularity"`
		Aggregation map[string]struct {
			Name     string `json:"name"`
			Function string `json:"function"`
		} `json:"aggregation"`
		Grouping []struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"grouping,omitempty"`
	} `json:"dataset"`
	IncludeActualCost       *bool `json:"includeActualCost,omitempty"`
	IncludeFreshPartialCost *bool `json:"includeFreshPartialCost,omitempty"`
}

func newQuery(typ, granularity string, from, to time.Time, groupBy ...string) costQuery {
	var q costQuery
	q.Type, q.Timeframe = typ, "Custom"
	q.TimePeriod.From = from.UTC().Format("2006-01-02") + "T00:00:00Z"
	q.TimePeriod.To = to.UTC().Format("2006-01-02") + "T23:59:59Z"
	q.Dataset.Granularity = granularity
	q.Dataset.Aggregation = map[string]struct {
		Name     string `json:"name"`
		Function string `json:"function"`
	}{"totalCost": {Name: "Cost", Function: "Sum"}}
	for _, g := range groupBy {
		q.Dataset.Grouping = append(q.Dataset.Grouping, struct {
			Type string `json:"type"`
			Name string `json:"name"`
		}{"Dimension", g})
	}
	return q
}

// table is Cost Management's answer: columns and rows.
type table struct {
	Properties struct {
		NextLink string `json:"nextLink"`
		Columns  []struct {
			Name string `json:"name"`
		} `json:"columns"`
		Rows [][]json.RawMessage `json:"rows"`
	} `json:"properties"`
}

// row reads a row by column name.
type row struct {
	cols map[string]int
	vals []json.RawMessage
}

func (r row) str(name string) string {
	i, ok := r.cols[strings.ToLower(name)]
	if !ok || i >= len(r.vals) {
		return ""
	}
	var s string
	if json.Unmarshal(r.vals[i], &s) == nil {
		return s
	}
	return strings.Trim(string(r.vals[i]), `"`)
}

func (r row) num(name string) (float64, bool) {
	i, ok := r.cols[strings.ToLower(name)]
	if !ok || i >= len(r.vals) {
		return 0, false
	}
	var f float64
	if json.Unmarshal(r.vals[i], &f) == nil {
		return f, true
	}
	f, err := strconv.ParseFloat(strings.Trim(string(r.vals[i]), `"`), 64)
	return f, err == nil
}

// day reads UsageDate (yyyymmdd as a number, or a date string).
func (r row) day(name string) (time.Time, bool) {
	s := r.str(name)
	if len(s) >= 8 && !strings.Contains(s[:8], "-") {
		t, err := time.Parse("20060102", s[:8])
		return t, err == nil
	}
	if len(s) >= 10 {
		t, err := time.Parse("2006-01-02", s[:10])
		return t, err == nil
	}
	return time.Time{}, false
}

// query runs a query on a subscription and calls each for every row, page
// by page, at most max rows.
func (r *Reader) query(ctx context.Context, subscriptionID, op string, body costQuery, max int, each func(row) error) (truncated bool, err error) {
	var t table
	if err := r.C.Post(ctx, "/subscriptions/"+subscriptionID+"/providers/Microsoft.CostManagement/"+op, q(arm.APIVersionCostManagement), body, &t); err != nil {
		return false, err
	}
	seen := 0
	for i := 0; ; i++ {
		cols := map[string]int{}
		for j, c := range t.Properties.Columns {
			cols[strings.ToLower(c.Name)] = j
		}
		for _, v := range t.Properties.Rows {
			if seen == max {
				return true, nil
			}
			if err := each(row{cols: cols, vals: v}); err != nil {
				return false, err
			}
			seen++
		}
		if t.Properties.NextLink == "" || op != "query" {
			return false, nil
		}
		if i == maxCostPages {
			return false, fmt.Errorf("cost: more than %d pages", maxCostPages)
		}
		next := t.Properties.NextLink
		t = table{}
		if err := r.C.PostNext(ctx, next, body, &t); err != nil {
			return false, err
		}
	}
}

// DailyCost is one day's cost of a service in a resource group.
type DailyCost struct {
	Day           time.Time
	Service       string
	ResourceGroup string // lower-case
	Cost          float64
	Currency      string
}

// Daily reads the daily cost from..to (whole days, UTC) by service and
// resource group, of type ActualCost or AmortizedCost.
func (r *Reader) Daily(ctx context.Context, subscriptionID, typ string, from, to time.Time, max int) (out []DailyCost, truncated bool, err error) {
	truncated, err = r.query(ctx, subscriptionID, "query", newQuery(typ, "Daily", from, to, "ServiceName", "ResourceGroupName"), max, func(x row) error {
		d, ok := x.day("UsageDate")
		c, ok2 := x.num("Cost")
		if !ok || !ok2 {
			return fmt.Errorf("cost row without a date or a cost")
		}
		out = append(out, DailyCost{Day: d, Service: bound(x.str("ServiceName"), 200), ResourceGroup: strings.ToLower(bound(x.str("ResourceGroupName"), 90)),
			Cost: c, Currency: bound(x.str("Currency"), 3)})
		return nil
	})
	return out, truncated, err
}

// ResourceCost is a resource's cost over a period.
type ResourceCost struct {
	ResourceID string // lower-case
	Cost       float64
	Currency   string
}

// ByResource reads the actual cost from..to of each resource, at most max.
func (r *Reader) ByResource(ctx context.Context, subscriptionID string, from, to time.Time, max int) (out []ResourceCost, truncated bool, err error) {
	truncated, err = r.query(ctx, subscriptionID, "query", newQuery(CostActual, "None", from, to, "ResourceId"), max, func(x row) error {
		c, ok := x.num("Cost")
		id := strings.ToLower(x.str("ResourceId"))
		if ok && inSubscription(id, subscriptionID) {
			out = append(out, ResourceCost{ResourceID: id, Cost: c, Currency: bound(x.str("Currency"), 3)})
		}
		return nil
	})
	return out, truncated, err
}

// ForecastDay is the forecast cost of one day.
type ForecastDay struct {
	Day      time.Time
	Cost     float64
	Currency string
}

// Forecast reads the daily actual-cost forecast from..to.
func (r *Reader) Forecast(ctx context.Context, subscriptionID string, from, to time.Time) (out []ForecastDay, err error) {
	q := newQuery(CostActual, "Daily", from, to)
	f := false
	q.IncludeActualCost, q.IncludeFreshPartialCost = &f, &f
	_, err = r.query(ctx, subscriptionID, "forecast", q, 400, func(x row) error {
		d, ok := x.day("UsageDate")
		c, ok2 := x.num("Cost")
		if ok && ok2 && (x.str("CostStatus") == "" || strings.EqualFold(x.str("CostStatus"), "Forecast")) {
			out = append(out, ForecastDay{Day: d, Cost: c, Currency: bound(x.str("Currency"), 3)})
		}
		return nil
	})
	return out, err
}

// Budget is an Azure budget on the subscription: what Clouds shows of it.
// Its notifications (contact e-mail addresses, groups, roles) are never
// decoded.
type Budget struct {
	Name         string  `json:"name"`
	Amount       float64 `json:"amount"`
	TimeGrain    string  `json:"time_grain"`
	CurrentSpend float64 `json:"current_spend"`
	Currency     string  `json:"currency,omitempty"`
}

// Budgets reads the subscription's monthly cost budgets that cover now.
func (r *Reader) Budgets(ctx context.Context, subscriptionID string, now time.Time) ([]Budget, error) {
	var out []Budget
	err := r.C.GetPages(ctx, "/subscriptions/"+subscriptionID+"/providers/Microsoft.Consumption/budgets", q(arm.APIVersionConsumption), func(raw json.RawMessage) error {
		var b struct {
			Name       string `json:"name"`
			Properties struct {
				Category   string  `json:"category"`
				Amount     float64 `json:"amount"`
				TimeGrain  string  `json:"timeGrain"`
				TimePeriod struct {
					StartDate time.Time  `json:"startDate"`
					EndDate   *time.Time `json:"endDate"`
				} `json:"timePeriod"`
				CurrentSpend *struct {
					Amount float64 `json:"amount"`
					Unit   string  `json:"unit"`
				} `json:"currentSpend"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &b); err != nil {
			return fmt.Errorf("budget does not decode: %w", err)
		}
		p := b.Properties
		if !strings.EqualFold(p.Category, "Cost") || !strings.EqualFold(p.TimeGrain, "Monthly") || p.Amount <= 0 ||
			p.TimePeriod.StartDate.After(now) || (p.TimePeriod.EndDate != nil && p.TimePeriod.EndDate.Before(now)) || len(out) == 100 {
			return nil
		}
		x := Budget{Name: bound(b.Name, 200), Amount: p.Amount, TimeGrain: p.TimeGrain}
		if p.CurrentSpend != nil {
			x.CurrentSpend, x.Currency = p.CurrentSpend.Amount, bound(p.CurrentSpend.Unit, 3)
		}
		out = append(out, x)
		return nil
	})
	return out, err
}
