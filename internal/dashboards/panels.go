package dashboards

import (
	"context"
	"errors"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/promread"
)

// Querier runs a query (promread.Reader).
type Querier interface {
	Do(ctx context.Context, q promread.Query) (*promread.Answer, error)
}

// PanelRequest asks for one panel's data.
type PanelRequest struct {
	Dashboard *Dashboard
	Panel     *Panel
	Cluster   uuid.UUID
	Principal string
	From, To  time.Time
	Values    Values
}

// PanelSeries is one series of a panel.
type PanelSeries struct {
	Query  int               `json:"query"`
	Labels map[string]string `json:"labels"`
	Legend string            `json:"legend"`
	Values []promread.Sample `json:"values"`
}

// TableRow is one row of a table panel: its labels, a value per column
// (null for none) and its link.
type TableRow struct {
	Labels map[string]string `json:"labels"`
	Values []*float64        `json:"values"`
	Link   string            `json:"link,omitempty"`
}

// PanelData is a panel's answer (SPEC §23.5).
type PanelData struct {
	// Status: ok, no_data (no series: Expects and Hint say what was
	// expected, shown in the normal panel style), or none (no series of a
	// panel of events whose metric exists: None says what did not
	// happen).
	Status      string        `json:"status"`
	StepSeconds int64         `json:"step_seconds,omitempty"`
	From        time.Time     `json:"from"`
	To          time.Time     `json:"to"`
	Cached      bool          `json:"cached"`
	Series      []PanelSeries `json:"series"`
	Rows        []TableRow    `json:"rows,omitempty"`
	Expects     []string      `json:"expects,omitempty"`
	Hint        string        `json:"hint,omitempty"`
	None        string        `json:"none,omitempty"`
	// Queries are the queries as run, variables placed (Copy query,
	// Explore this query).
	Queries []string `json:"queries"`
}

// rangeQuery: a panel reads a range (a chart), or one instant.
func (p *Panel) rangeQuery() bool {
	return p.Type == "timeseries" || p.Type == "stat" && p.Sparkline
}

// RunPanel reads a panel: each query through the reader (guard, cache,
// isolation), its series shaped for the panel type.
func RunPanel(ctx context.Context, q Querier, r PanelRequest) (*PanelData, error) {
	p := r.Panel
	out := &PanelData{Status: "ok", From: r.From, To: r.To, Series: []PanelSeries{}, Queries: []string{}}
	if p.Type == "text" {
		return out, nil
	}
	cached := true
	for qi, pq := range p.Queries {
		expr, err := Interpolate(pq.Expr, r.Dashboard, r.Values)
		if err != nil {
			return nil, &promread.ErrInvalid{Msg: err.Error()}
		}
		out.Queries = append(out.Queries, expr)
		query := promread.Query{Cluster: r.Cluster, Principal: r.Principal, Expr: expr, Endpoint: promread.EPQuery, Time: r.To}
		if p.rangeQuery() {
			query.Endpoint, query.Start, query.End, query.Time = promread.EPQueryRange, r.From, r.To, time.Time{}
		}
		ans, err := q.Do(ctx, query)
		if err != nil {
			return nil, err
		}
		cached = cached && ans.Cached
		if p.rangeQuery() {
			out.StepSeconds = int64(ans.Query.Step / time.Second)
			out.From, out.To = ans.Query.Start, ans.Query.End
		}
		if ans.Scalar != nil {
			out.Series = append(out.Series, PanelSeries{Query: qi, Labels: map[string]string{}, Legend: pq.Legend,
				Values: []promread.Sample{*ans.Scalar}})
			continue
		}
		for _, s := range ans.Series {
			out.Series = append(out.Series, PanelSeries{Query: qi, Labels: s.Labels, Legend: Legend(pq.Legend, s.Labels), Values: s.Values})
		}
	}
	out.Cached = cached
	if p.Type == "table" {
		out.Rows = tableRows(p, out.Series, r)
	}
	if len(out.Series) == 0 {
		out.Status, out.Expects, out.Hint = "no_data", p.Expects, p.Hint
		if p.None != "" {
			exists, err := metricsExist(ctx, q, r, p.Expects)
			if err != nil {
				return nil, err
			}
			if exists {
				out.Status, out.Expects, out.Hint, out.None = "none", nil, "", p.None
			}
		}
	}
	return out, nil
}

// metricsExist says whether one of the names is in the cluster's
// Prometheus over the panel's range: one label-values read, as the data in
// check makes, cached like every read.
func metricsExist(ctx context.Context, q Querier, r PanelRequest, names []string) (bool, error) {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = regexp.QuoteMeta(n)
	}
	ans, err := q.Do(ctx, promread.Query{Cluster: r.Cluster, Principal: r.Principal, Endpoint: promread.EPLabelValues, Label: "__name__",
		Match: []string{`{__name__=~"` + strings.Join(quoted, "|") + `"}`}, Start: r.From, End: r.To})
	if err != nil {
		return false, err
	}
	return len(ans.Values) > 0, nil
}

// tableRows joins the queries' series into rows by the row labels, one
// value per column, sorted by the first column and cut to the limit (the
// panel shows the top rows; the guard has already refused an answer over
// its series cap).
func tableRows(p *Panel, series []PanelSeries, r PanelRequest) []TableRow {
	key := func(l map[string]string) string {
		parts := make([]string, len(p.RowLabels))
		for i, n := range p.RowLabels {
			parts[i] = l[n]
		}
		return strings.Join(parts, "\x00")
	}
	rows := map[string]*TableRow{}
	var order []string
	for _, s := range series {
		k := key(s.Labels)
		row, ok := rows[k]
		if !ok {
			labels := map[string]string{}
			for _, n := range p.RowLabels {
				labels[n] = s.Labels[n]
			}
			row = &TableRow{Labels: labels, Values: make([]*float64, len(p.Columns))}
			rows[k] = row
			order = append(order, k)
		}
		if len(s.Values) == 0 {
			continue
		}
		v := s.Values[len(s.Values)-1].V
		if math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		for ci, c := range p.Columns {
			if c.Query == s.Query {
				x := v
				row.Values[ci] = &x
			}
		}
	}
	out := make([]TableRow, 0, len(order))
	for _, k := range order {
		row := rows[k]
		// A row needs a value in its first column (the query that
		// selects it); the others may be missing.
		if len(row.Values) == 0 || row.Values[0] == nil {
			continue
		}
		if p.RowLink != nil {
			row.Link = ExpandLink(p.RowLink.To, r.Cluster, r.Values, row.Labels)
		}
		out = append(out, *row)
	}
	desc := p.Sort != "asc"
	sort.SliceStable(out, func(i, j int) bool {
		a, b := *out[i].Values[0], *out[j].Values[0]
		if a != b {
			return a > b == desc
		}
		return strings.Join(mapValues(out[i].Labels, p.RowLabels), "/") < strings.Join(mapValues(out[j].Labels, p.RowLabels), "/")
	})
	if p.Limit > 0 && len(out) > p.Limit {
		out = out[:p.Limit]
	}
	return out
}

func mapValues(m map[string]string, keys []string) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = m[k]
	}
	return out
}

var linkVarRe = regexp.MustCompile(`\$(cluster|[a-z][a-z0-9_]{0,31})`)

// ExpandLink fills a link template: $cluster, $<variable> (its first value)
// and {{label}} of a row, each URL-escaped, so a value can never change the
// link's path or add a parameter.
func ExpandLink(tmpl string, cluster uuid.UUID, vals Values, labels map[string]string) string {
	s := legendRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		return url.QueryEscape(labels[legendRe.FindStringSubmatch(m)[1]])
	})
	return linkVarRe.ReplaceAllStringFunc(s, func(m string) string {
		name := m[1:]
		if name == "cluster" {
			return cluster.String()
		}
		if v := vals[name]; len(v) > 0 && v[0] != AllValue {
			return url.QueryEscape(v[0])
		}
		return ""
	})
}

// ClusterLabel and ClusterIDLabel name the cluster of a series of a tv
// dashboard's panel (the war room), which fans out to every cluster.
const (
	ClusterLabel   = "olympos_cluster"
	ClusterIDLabel = "olympos_cluster_id"
)

// FanTimeout bounds one cluster's part of a tv panel: a later cluster says
// so in its status, and the others render.
var FanTimeout = 10 * time.Second

// FanCluster is a cluster a tv panel reads.
type FanCluster struct {
	ID   uuid.UUID
	Name string
	Env  string
	// Problem, when set, is why the cluster cannot be read (no usable
	// Prometheus, an agent offline): it is not asked.
	Problem string
}

// ClusterStatus is one cluster's part of a tv panel.
type ClusterStatus struct {
	ClusterID   uuid.UUID `json:"cluster_id"`
	ClusterName string    `json:"cluster_name"`
	Env         string    `json:"env"`
	// Status: ok, no_data, refused, late, unavailable, no_prometheus.
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// FanPanelData is a tv panel's answer: the series of every cluster,
// labelled with olympos_cluster and olympos_cluster_id, and each cluster's
// status.
type FanPanelData struct {
	PanelData
	Clusters []ClusterStatus `json:"clusters"`
}

// RunFanPanel reads a tv panel on every cluster at once, each within its
// own limits and FanTimeout.
func RunFanPanel(ctx context.Context, q Querier, r PanelRequest, clusters []FanCluster) *FanPanelData {
	out := &FanPanelData{PanelData: PanelData{Status: "ok", From: r.From, To: r.To, Series: []PanelSeries{}, Queries: []string{}},
		Clusters: make([]ClusterStatus, len(clusters))}
	type result struct {
		data *PanelData
		err  error
	}
	results := make([]result, len(clusters))
	var wg sync.WaitGroup
	for i, c := range clusters {
		out.Clusters[i] = ClusterStatus{ClusterID: c.ID, ClusterName: c.Name, Env: c.Env}
		if c.Problem != "" {
			continue
		}
		wg.Add(1)
		go func(i int, c FanCluster) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, FanTimeout)
			defer cancel()
			req := r
			req.Cluster = c.ID
			type got struct {
				d   *PanelData
				err error
			}
			ch := make(chan got, 1)
			go func() {
				d, err := RunPanel(cctx, q, req)
				ch <- got{d, err}
			}()
			select {
			case g := <-ch:
				results[i] = result{g.d, g.err}
			case <-cctx.Done():
				results[i] = result{nil, context.DeadlineExceeded}
			}
		}(i, c)
	}
	wg.Wait()
	for i, c := range clusters {
		st := &out.Clusters[i]
		if c.Problem != "" {
			st.Status, st.Reason = "no_prometheus", c.Problem
			if c.Problem == promread.ProblemAgentOffline {
				st.Status = "unavailable"
			}
			continue
		}
		res := results[i]
		switch {
		case errors.Is(res.err, context.DeadlineExceeded) || errors.Is(res.err, promread.ErrTimeout):
			st.Status = "late"
		case res.err != nil:
			st.Status = "unavailable"
			if ref, ok := promread.AsRefusal(res.err); ok {
				st.Status, st.Reason = "refused", ref.Error()
			} else if u, ok := promread.AsUnavailable(res.err); ok {
				st.Reason = u.Reason
			}
		case res.data.Status == "no_data":
			st.Status = "no_data"
		default:
			st.Status = "ok"
			if out.StepSeconds == 0 {
				out.StepSeconds, out.From, out.To = res.data.StepSeconds, res.data.From, res.data.To
			}
			for _, s := range res.data.Series {
				labels := make(map[string]string, len(s.Labels)+2)
				for k, v := range s.Labels {
					labels[k] = v
				}
				labels[ClusterLabel], labels[ClusterIDLabel] = c.Name, c.ID.String()
				s.Labels, s.Legend = labels, Legend(r.Panel.Queries[s.Query].Legend, labels)
				out.Series = append(out.Series, s)
			}
		}
		if res.data != nil && len(out.Queries) == 0 {
			out.Queries = res.data.Queries
		}
	}
	if len(out.Series) == 0 {
		out.Status, out.Expects, out.Hint = "no_data", r.Panel.Expects, r.Panel.Hint
	}
	return out
}
