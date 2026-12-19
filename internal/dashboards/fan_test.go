package dashboards

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/promread"
)

// slowQuerier answers fast for one cluster and stalls for another.
type slowQuerier struct{ slow uuid.UUID }

func (s slowQuerier) Do(ctx context.Context, q promread.Query) (*promread.Answer, error) {
	if q.Cluster == s.slow {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &promread.Answer{Query: q, Result: &promread.Result{ResultType: "vector",
		Series: []promread.Series{{Labels: map[string]string{"pod": "a"}, Values: []promread.Sample{{T: 1, V: 0.5}}}}}}, nil
}

// A tv panel fans out to every cluster: a late cluster says so in its
// status, one without Prometheus is not asked, and the others render,
// their series labelled with the cluster.
func TestFanPanel(t *testing.T) {
	old := FanTimeout
	FanTimeout = 200 * time.Millisecond
	defer func() { FanTimeout = old }()
	fast, slow, none := uuid.New(), uuid.New(), uuid.New()
	d := &Dashboard{ID: "w", Layout: "tv", Panels: []Panel{{ID: "cpu", Type: "stat", Queries: []Query{{Expr: "up", Legend: "{{olympos_cluster}}"}}, Expects: []string{"up"}}}}
	start := time.Now()
	out := RunFanPanel(context.Background(), slowQuerier{slow: slow}, PanelRequest{Dashboard: d, Panel: &d.Panels[0], Principal: "test",
		From: time.Now().Add(-time.Hour), To: time.Now()}, []FanCluster{
		{ID: fast, Name: "prod-1", Env: "prod"}, {ID: slow, Name: "prod-2"}, {ID: none, Name: "dev-1", Problem: promread.ProblemNoInstance}})
	if d := time.Since(start); d > time.Second {
		t.Fatalf("a stalled cluster held the panel %v", d)
	}
	got := map[string]string{}
	for _, c := range out.Clusters {
		got[c.ClusterName] = c.Status
	}
	if got["prod-1"] != "ok" || got["prod-2"] != "late" || got["dev-1"] != "no_prometheus" || out.Clusters[0].Env != "prod" {
		t.Fatalf("statuses: %+v", out.Clusters)
	}
	if len(out.Series) != 1 || out.Series[0].Labels[ClusterLabel] != "prod-1" || out.Series[0].Labels[ClusterIDLabel] != fast.String() ||
		out.Series[0].Legend != "prod-1" {
		t.Fatalf("series: %+v", out.Series)
	}
}
