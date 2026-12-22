package dashboards

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/promread"
)

// eventQuerier answers a panel's query with no series, and the presence
// check with the names it has.
type eventQuerier struct {
	names []string
	asked []promread.Query
}

func (q *eventQuerier) Do(_ context.Context, pq promread.Query) (*promread.Answer, error) {
	q.asked = append(q.asked, pq)
	if pq.Endpoint == promread.EPLabelValues {
		return &promread.Answer{Result: &promread.Result{Values: q.names}, Query: pq}, nil
	}
	return &promread.Answer{Result: &promread.Result{ResultType: "matrix"}, Query: pq}, nil
}

// A panel of events (restarts, reconnects) that selects no series says
// what did not happen when its metric exists, and No data only when it
// does not (v0.11.0-rc.1 lab test).
func TestEventPanelSaysNone(t *testing.T) {
	set, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ dash, panel, metric, none string }{
		{"k8s-cluster", "restarts", "kube_pod_container_status_restarts_total", "No restarts in this range"},
		{"k8s-workloads", "restarts", "kube_pod_container_status_restarts_total", "No restarts in the last hour"},
		{"olympos", "reconnects", "olympos_agent_reconnects_total", "No reconnects counted in this range"},
	}
	now := time.Now()
	for _, c := range cases {
		d, ok := set.Get(c.dash)
		if !ok {
			t.Fatalf("no dashboard %s", c.dash)
		}
		p, ok := d.Panel(c.panel)
		if !ok {
			t.Fatalf("%s: no panel %s", c.dash, c.panel)
		}
		vals, _ := CheckValues(d, Values{})
		for _, v := range d.Variables {
			if len(vals[v.Name]) == 0 {
				vals[v.Name] = []string{"x"}
			}
		}
		req := PanelRequest{Dashboard: d, Panel: p, Cluster: uuid.New(), Principal: "test", From: now.Add(-time.Hour), To: now, Values: vals}
		q := &eventQuerier{names: []string{c.metric}}
		data, err := RunPanel(context.Background(), q, req)
		if err != nil {
			t.Fatal(err)
		}
		if data.Status != "none" || data.None != c.none || len(data.Expects) != 0 {
			t.Errorf("%s/%s with its metric: %s %q", c.dash, c.panel, data.Status, data.None)
		}
		if last := q.asked[len(q.asked)-1]; last.Endpoint != promread.EPLabelValues || last.Match[0] != `{__name__=~"`+c.metric+`"}` {
			t.Errorf("%s/%s presence check: %+v", c.dash, c.panel, last)
		}
		data, err = RunPanel(context.Background(), &eventQuerier{}, req)
		if err != nil {
			t.Fatal(err)
		}
		if data.Status != "no_data" || data.None != "" || len(data.Expects) == 0 {
			t.Errorf("%s/%s without its metric: %s", c.dash, c.panel, data.Status)
		}
	}
}
