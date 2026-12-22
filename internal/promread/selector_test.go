package promread

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The v0.11.0-rc.1 lab test: {__name__=~".+"} over 5 minutes and
// max_over_time(max_over_time(vector(1)[1h:1ms])[1h:1s]) each OOM-killed
// a cluster's Prometheus. Explore refuses both before they are sent.
func TestCheckExploreRefusesQueriesThatReadEveryMetric(t *testing.T) {
	refused := map[string]Limit{
		`{__name__=~".+"}`:                                       LimitSelector,
		`{__name__=~".*", job=~".+"}`:                            LimitSelector,
		`{__name__=~"..+"}`:                                      LimitSelector, // rc.2's lab test
		`{__name__=~"[a-z].+"}`:                                  LimitSelector,
		`{__name__=~".+_.+|go_.*"}`:                              LimitSelector,
		`{__name__!=""}`:                                         LimitSelector,
		`{__name__!~"up"}`:                                       LimitSelector,
		`{job="node"}`:                                           LimitSelector,
		`{ __name__ =~ '.+' }`:                                   LimitSelector,
		"{__name__=~`[a-zA-Z_:][a-zA-Z0-9_:]*`}":                 LimitSelector,
		`{"__name__"=~".+"}`:                                     LimitSelector,
		`count({__name__=~".+"})`:                                LimitSelector,
		`up and {__name__=~".+"}`:                                LimitSelector,
		`up AND ON(job) {job="a"}`:                               LimitSelector,
		`up * on(job) group_left {job="a"}`:                      LimitSelector,
		`sum(rate({__name__=~"(?i).*"}[5m]))`:                    LimitSelector,
		"up # {job=\"x\"}\n+ {job=\"x\"}":                        LimitSelector,
		`{__name__="up" or job="x"}`:                             LimitSelector,
		`{}`:                                                     LimitSelector,
		`max_over_time(max_over_time(vector(1)[1h:1ms])[1h:1s])`: LimitSubquery,
		`max_over_time(rate(up[5m])[7d:1s])`:                     LimitSubquery,
		`avg_over_time(up[1d:5s])`:                               LimitSubquery,
	}
	for q, limit := range refused {
		err := CheckExplore(q, 11000)
		ref, ok := AsRefusal(err)
		if !ok || ref.Limit != limit {
			t.Errorf("%s: %v, want a %s refusal", q, err, limit)
			continue
		}
		if !strings.HasPrefix(ref.Error(), "Refused: ") {
			t.Errorf("%s: %q", q, ref.Error())
		}
	}
	if err := CheckExplore(`max_over_time(max_over_time(vector(1)[1h:1ms])[1h:1s])`, 11000); err == nil ||
		err.Error() != "Refused: a subquery of 3600000 steps, more than 11000; use a larger resolution, as in [1h:1m]" {
		t.Errorf("subquery text: %v", err)
	}
	if err := CheckExplore(`{__name__=~".+"}`, 11000); err == nil ||
		err.Error() != `Refused: a selector that does not name a metric reads every metric; name one, as in up{job="api"}` {
		t.Errorf("selector text: %v", err)
	}
}

func TestCheckExploreLetsOrdinaryQueriesThrough(t *testing.T) {
	for _, q := range []string{
		`up`,
		`up{}`,
		`up{job="api"}`,
		`up {job="api"}`,
		`{__name__="up"}`,
		`{__name__="up", job=~".+"}`,
		`{__name__=~"up|kube_pod_info"}`,
		`{__name__=~"node_.*_bytes"}`,
		`{__name__=~".*_total", job="api"}`,
		`{"http.server.duration", job="api"}`,
		`{"up"}`,
		`kube:pod:cpu{namespace="a"}`,
		`sum by (namespace) (rate(container_cpu_usage_seconds_total{container!=""}[5m]))`,
		`histogram_quantile(0.95, sum by (le) (rate(apiserver_request_duration_seconds_bucket{verb!="WATCH"}[5m])))`,
		`label_replace(up, "a", "{__name__=~\".+\"}", "job", "(.*)")`,
		"label_replace(up, 'a', '{job}', `job`, '(.*)')",
		`max_over_time(rate(up[5m])[1h:1m])`,
		`max_over_time(rate(up[5m])[1h:])`,
		`max_over_time(rate(up[5m])[1h:1s])`,
		`up offset 5m and on(job) up`,
		`up @ 1734600000`,
		`count(up == 1) or vector(0)`,
		`sum(kube_pod_container_status_restarts_total) or on() vector(0)`,
		`rate(up[5m+1m])`, // duration arithmetic: left to Prometheus
		`up{job="a"`,      // a syntax error: left to Prometheus
		`"unterminated`,
		`{job=}`,
	} {
		if err := CheckExplore(q, 11000); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}

// Explore's queries are checked in Plan, before the cache and the tunnel;
// the dashboards' fixed queries are not (they are checked by their test).
func TestPlanChecksExploreSelectors(t *testing.T) {
	l := DefaultLimits()
	now := time.Now()
	c := uuid.New()
	for _, q := range []Query{
		{Cluster: c, Endpoint: EPQuery, Expr: `{__name__=~".+"}`, Explore: true},
		{Cluster: c, Endpoint: EPQueryRange, Expr: `{__name__=~".+"}`, Explore: true, Start: now.Add(-5 * time.Minute), End: now},
	} {
		if _, err := l.Plan(q, now); !isRefusal(err) {
			t.Errorf("%s: %v", q.Endpoint, err)
		}
	}
	if _, err := l.Plan(Query{Cluster: c, Endpoint: EPQuery, Expr: `up`, Explore: true}, now); err != nil {
		t.Fatal(err)
	}
}

// The v0.11.0-rc.3 lab test: 7 nested label_replace made a label of 10 MB
// on 105 series and OOM-killed the lab's Prometheus, which no limit on
// samples sees.
func TestCheckExploreBoundsLabels(t *testing.T) {
	grow := `up`
	for range 7 {
		grow = `label_replace(` + grow + `, "x", "$1$1$1$1$1$1$1$1$1$1", "x", "(.*)")`
	}
	long := strings.Repeat("a", 5000)
	for _, q := range []string{
		grow,
		`sum by (x) (` + grow + `)`,
		`label_replace((label_replace(up, ("x"), ("$1$1$1$1$1$1$1$1"), "job", "(.*)")), "x", '$1$1$1$1$1$1', "x", "(.*)")`,
		`label_join(label_join(up, "x", "", "a","a","a","a","a","a"), "x", "", "x","x","x","x","x","x")`,
		`label_replace(up, "x", "` + long + `", "", "")`,
		`label_join(up, "x", "` + long + `", "a", "b")`,
	} {
		ref, ok := AsRefusal(CheckExplore(q, 11000))
		if !ok || ref.Limit != LimitLabel || ref.Max != 4096 || ref.Got <= 4096 {
			t.Errorf("%.80s: %v", q, ref)
		}
	}
	mapped := `kube_pod_info`
	for _, l := range []string{"node", "pod", "namespace", "host_ip", "pod_ip", "uid"} {
		mapped = `label_replace(` + mapped + `, "` + l + `2", "$1", "` + l + `", "(.*)")`
	}
	for _, q := range []string{
		mapped,
		`label_join(` + mapped + `, "id", "/", "namespace", "pod", "container", "node", "uid")`,
		`label_replace(up, "a", "$1:9100", "instance", "([^:]+).*") * on(a) label_replace(up, "a", "$1-$2", "b", "(.*)-(.*)")`,
	} {
		if err := CheckExplore(q, 11000); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func FuzzCheckExplore(f *testing.F) {
	for _, s := range []string{`{__name__=~".+"}`, `up{job="a"}[5m:1s]`, "`", `'\'`, `{"a"`, `[`, `x[1h:]`, "#\n{", `up @ -1 offset -5m`, `label_replace(up,("a"),"$1$1","b","")`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, err := readExpr(s, 11000)
		if err == nil && c.steps(time.Hour, time.Second) < 3601 {
			t.Fatalf("%q: %d steps", s, c.steps(time.Hour, time.Second))
		}
	})
}
