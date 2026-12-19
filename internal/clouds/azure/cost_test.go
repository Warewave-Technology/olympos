package azure

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The daily cost pages through nextLink by POSTing the same query again,
// asks for whole days without today, and reads dates in both shapes.
func TestDailyCost(t *testing.T) {
	r, rec := reader(t)
	path := "/subscriptions/" + prodSub + "/providers/Microsoft.CostManagement/query"
	var bodies []string
	rec.Handle("POST", path, func(req *http.Request) (int, http.Header, []byte) {
		var b costQuery
		_ = json.NewDecoder(req.Body).Decode(&b)
		raw, _ := json.Marshal(b)
		bodies = append(bodies, string(raw))
		if req.URL.Query().Get("$skiptoken") == "page2" {
			return 200, nil, mustRead(t, "testdata/cost-daily-2.json")
		}
		return 200, nil, mustRead(t, "testdata/cost-daily-1.json")
	})
	from, to := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	rows, trunc, err := r.Daily(context.Background(), prodSub, CostActual, from, to, 1000)
	if err != nil || trunc || len(rows) != 5 {
		t.Fatalf("%v %v %d", err, trunc, len(rows))
	}
	if len(bodies) != 2 || bodies[0] != bodies[1] {
		t.Fatalf("the next page must POST the same query: %v", bodies)
	}
	for _, want := range []string{`"type":"ActualCost"`, `"from":"2026-12-01T00:00:00Z"`, `"to":"2026-12-19T23:59:59Z"`, `"granularity":"Daily"`, `"ServiceName"`, `"ResourceGroupName"`} {
		if !strings.Contains(bodies[0], want) {
			t.Errorf("query lacks %s: %s", want, bodies[0])
		}
	}
	if rows[1].ResourceGroup != "rg-data" || rows[1].Cost != 12.5 || rows[1].Currency != "EUR" || !rows[4].Day.Equal(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", rows)
	}
	_, trunc, _ = r.Daily(context.Background(), prodSub, CostAmortized, from, to, 2)
	if !trunc {
		t.Fatal("max")
	}
}

func TestByResourceForecastBudgets(t *testing.T) {
	r, rec := reader(t)
	rec.File("POST", "/subscriptions/"+prodSub+"/providers/Microsoft.CostManagement/query", "testdata/cost-resources.json")
	rec.Handle("POST", "/subscriptions/"+prodSub+"/providers/Microsoft.CostManagement/forecast", func(req *http.Request) (int, http.Header, []byte) {
		var b map[string]any
		_ = json.NewDecoder(req.Body).Decode(&b)
		if b["includeActualCost"] != false {
			t.Errorf("forecast body %v", b)
		}
		return 200, nil, mustRead(t, "testdata/cost-forecast.json")
	})
	rec.File("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.Consumption/budgets", "testdata/budgets.json")
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	rc, _, err := r.ByResource(ctx, prodSub, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), now, 1000)
	if err != nil || len(rc) != 2 || !strings.HasSuffix(rc[1].ResourceID, "/disks/olddisk") || rc[1].ResourceID != strings.ToLower(rc[1].ResourceID) {
		t.Fatalf("%v %+v", err, rc)
	}
	fc, err := r.Forecast(ctx, prodSub, now, time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC))
	if err != nil || len(fc) != 3 || fc[2].Cost != 60 {
		t.Fatalf("%v %+v", err, fc)
	}
	bs, err := r.Budgets(ctx, prodSub, now)
	if err != nil || len(bs) != 1 || bs[0].Name != "prod-monthly" || bs[0].Amount != 1500 || bs[0].CurrentSpend != 1012.33 || bs[0].Currency != "EUR" {
		t.Fatalf("%v %+v", err, bs)
	}
	raw, _ := json.Marshal(bs)
	if strings.Contains(string(raw), "canary") {
		t.Fatal("a budget's contact kept")
	}
}
