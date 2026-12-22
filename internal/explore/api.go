// Package explore serves Metrics' Explore (SPEC §23.6): free PromQL on one
// cluster's Prometheus, through the same guard, isolation and cache as the
// dashboards, with Explore's own limits. Who may use it is
// metrics.exploreRole on the cluster; a person runs at most
// metrics.exploreQueriesPerMinute queries a minute; every run, refused ones
// included, writes the activity row metrics.explore.query.
package explore

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/dashboards"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/metrics"
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Action is the activity row of a query.
const Action = "metrics.explore.query"

// HistorySize is how many of the caller's queries History lists.
const HistorySize = 50

// API serves /metrics/explore (mounted through promread.API.More).
type API struct {
	DB     *store.DB
	Log    *slog.Logger
	Reader dashboards.Querier
	// Perm is metrics.exploreRole as a permission: PermRead (viewer),
	// PermOperate (operator) or PermAdmin (admin).
	Perm authz.Permission
	// PerMinute is metrics.exploreQueriesPerMinute.
	PerMinute int
	// Limits are metrics.*'s, as the reader applies them, for the page's
	// footnote; zero means promread.DefaultLimits.
	Limits promread.Limits
	Now    func() time.Time

	mu       sync.Mutex
	limiters map[uuid.UUID]*limiter
}

type limiter struct {
	l    *rate.Limiter
	used time.Time
}

// PermOf maps metrics.exploreRole to the permission it needs.
func PermOf(role string) authz.Permission {
	switch role {
	case "viewer":
		return authz.PermRead
	case "admin":
		return authz.PermAdmin
	}
	return authz.PermOperate
}

// Mount adds the routes to the /metrics group.
func (a *API) Mount(r chi.Router) {
	r.Post("/explore/query", a.query)
	r.Get("/explore/labels", a.labels)
	r.Get("/explore/label-values", a.labelValues)
	r.Get("/explore/series", a.series)
	r.Get("/explore/history", a.history)
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// allow takes one of the caller's queries of this minute; when none is
// left it returns how long to wait.
func (a *API) allow(who uuid.UUID) (time.Duration, bool) {
	per := a.PerMinute
	if per <= 0 {
		per = 30
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.limiters == nil {
		a.limiters = map[uuid.UUID]*limiter{}
	}
	if len(a.limiters) > 1000 {
		for k, l := range a.limiters {
			if now.Sub(l.used) > 10*time.Minute {
				delete(a.limiters, k)
			}
		}
	}
	l, ok := a.limiters[who]
	if !ok {
		l = &limiter{l: rate.NewLimiter(rate.Every(time.Minute/time.Duration(per)), per)}
		a.limiters[who] = l
	}
	l.used = now
	res := l.l.ReserveN(now, 1)
	if d := res.DelayFrom(now); d > 0 {
		res.CancelAt(now)
		return d, false
	}
	return 0, true
}

// clusterFor checks the Explore role on a cluster: 404 outside the
// caller's read scope, 403 below the role.
func (a *API) clusterFor(w http.ResponseWriter, r *http.Request, raw string) (uuid.UUID, bool) {
	id, err := uuid.Parse(raw)
	if err != nil {
		httpx.FieldErrors(w, "Invalid cluster.", map[string]string{"cluster": "A cluster ID is required."})
		return uuid.Nil, false
	}
	allowed, visible, err := httpx.CanCluster(r.Context(), a.DB, httpx.Subject(r), id, a.Perm)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return uuid.Nil, false
	}
	if !visible {
		httpx.NotFound(w)
		return uuid.Nil, false
	}
	if !allowed {
		httpx.Forbidden(w, "Explore needs a higher role on this cluster (metrics.exploreRole)")
		return uuid.Nil, false
	}
	return id, true
}

func who(r *http.Request) string {
	if s := httpx.Subject(r); s != nil {
		return "user:" + s.Principal.ID.String()
	}
	return "user:?"
}

// Query is the body of POST /metrics/explore/query.
type Query struct {
	Cluster     string `json:"cluster"`
	Query       string `json:"query"`
	Instant     bool   `json:"instant"`
	From        string `json:"from"`
	To          string `json:"to"`
	StepSeconds int64  `json:"step_seconds"`
}

// Stats are a series' last, min, max and mean.
type Stats struct {
	Last *float64 `json:"last"`
	Min  *float64 `json:"min"`
	Max  *float64 `json:"max"`
	Mean *float64 `json:"mean"`
}

// Result is an Explore answer.
type Result struct {
	Status      string                   `json:"status"` // ok, no_data
	ResultType  string                   `json:"result_type"`
	StepSeconds int64                    `json:"step_seconds,omitempty"`
	From        time.Time                `json:"from"`
	To          time.Time                `json:"to"`
	Cached      bool                     `json:"cached"`
	Series      []dashboards.PanelSeries `json:"series"`
	Stats       []Stats                  `json:"stats"`
	Points      int                      `json:"points"`
	Bytes       int64                    `json:"bytes"`
	DurationMS  int64                    `json:"duration_ms"`
	Warnings    []string                 `json:"warnings,omitempty"`
}

// StatsOf computes a series' stats over its finite values.
func StatsOf(values []promread.Sample) Stats {
	var st Stats
	sum, n := 0.0, 0
	for _, s := range values {
		if math.IsNaN(s.V) || math.IsInf(s.V, 0) {
			continue
		}
		v := s.V
		st.Last = &v
		if st.Min == nil || v < *st.Min {
			x := v
			st.Min = &x
		}
		if st.Max == nil || v > *st.Max {
			x := v
			st.Max = &x
		}
		sum += v
		n++
	}
	if n > 0 {
		m := sum / float64(n)
		st.Mean = &m
	}
	return st
}

func (a *API) query(w http.ResponseWriter, r *http.Request) {
	var in Query
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	cluster, ok := a.clusterFor(w, r, in.Cluster)
	if !ok {
		return
	}
	subj := httpx.Subject(r)
	if wait, ok := a.allow(subj.Principal.ID); !ok {
		// Counted, never logged: a script cannot fill the log faster than
		// the rate (SPEC §23.6).
		metrics.ExploreRateLimited.Inc()
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		httpx.Error(w, http.StatusTooManyRequests, "More than the queries a minute Explore allows; try again in a moment.")
		return
	}
	now := a.now()
	from, to := now.Add(-time.Hour), now
	if in.From != "" {
		if from, ok = dashboards.ParseTime(in.From, now); !ok {
			httpx.FieldErrors(w, "Invalid range.", map[string]string{"from": "RFC 3339, a Unix time, now or now-1h."})
			return
		}
	}
	if in.To != "" {
		if to, ok = dashboards.ParseTime(in.To, now); !ok {
			httpx.FieldErrors(w, "Invalid range.", map[string]string{"to": "RFC 3339, a Unix time, now or now-1h."})
			return
		}
	}
	if strings.ContainsRune(in.Query, 0) {
		// Prometheus would refuse it, and the log cannot keep it.
		httpx.FieldErrors(w, "Invalid query.", map[string]string{"query": "A query has no NUL byte."})
		return
	}
	q := promread.Query{Cluster: cluster, Principal: who(r), Explore: true, Expr: in.Query, Endpoint: promread.EPQueryRange,
		Start: from, End: to, Step: time.Duration(in.StepSeconds) * time.Second}
	if in.Instant {
		q.Endpoint, q.Start, q.End, q.Step, q.Time = promread.EPQuery, time.Time{}, time.Time{}, 0, to
	}
	start := time.Now()
	ans, err := a.Reader.Do(r.Context(), q)
	elapsed := time.Since(start)
	details := map[string]any{"query": logged(in.Query), "instant": in.Instant, "from": from.UTC().Format(time.RFC3339),
		"to": to.UTC().Format(time.RFC3339), "duration_ms": elapsed.Milliseconds()}
	if len(in.Query) > promread.MaxQueryBytes {
		details["query_bytes"] = len(in.Query)
	}
	var res Result
	if err == nil {
		res = shape(ans)
		res.DurationMS = elapsed.Milliseconds()
		details["series"], details["points"], details["bytes"], details["cached"], details["step_seconds"] =
			len(res.Series), res.Points, res.Bytes, res.Cached, res.StepSeconds
	} else {
		details["result"] = errorKind(err)
		if ref, ok := promread.AsRefusal(err); ok {
			details["refused"] = map[string]any{"limit": ref.Limit, "max": ref.Max, "got": ref.Got}
		}
	}
	// Also when the caller has gone: the query may still run in Prometheus,
	// and the log says who ran it (security review of the v0.11 fixes,
	// finding 16).
	lctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), logTimeout)
	defer cancel()
	if rerr := httpx.Record(r.WithContext(lctx), a.DB, Action, "cluster", cluster.String(), &cluster, details); rerr != nil {
		httpx.Internal(w, r, a.Log, rerr)
		return
	}
	if err != nil {
		promread.WriteError(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, res)
}

// logTimeout bounds the write of a query's activity row, which does not
// end with the request.
const logTimeout = 10 * time.Second

// logged is a query as the activity log keeps it: at most
// promread.MaxQueryBytes, whole characters. A longer one was refused; the
// log is never purged (finding 17).
func logged(q string) string {
	if len(q) <= promread.MaxQueryBytes {
		return q
	}
	n := promread.MaxQueryBytes
	for n > 0 && !utf8.RuneStart(q[n]) {
		n--
	}
	return q[:n]
}

func errorKind(err error) string {
	var inv *promread.ErrInvalid
	var pe *promread.PromError
	switch {
	case errors.As(err, &inv):
		return "invalid"
	case errors.As(err, &pe):
		return "prometheus_error"
	case errors.Is(err, promread.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "caller_left" // the query may have gone on without them
	}
	if _, ok := promread.AsRefusal(err); ok {
		return "refused"
	}
	if u, ok := promread.AsUnavailable(err); ok {
		return "unavailable:" + u.Reason
	}
	return "error"
}

// shape turns an answer into an Explore result.
func shape(ans *promread.Answer) Result {
	res := Result{Status: "ok", ResultType: ans.ResultType, Cached: ans.Cached, Bytes: ans.Bytes, Warnings: ans.Warnings,
		Series: []dashboards.PanelSeries{}, Stats: []Stats{}}
	q := ans.Query
	if q.Endpoint == promread.EPQueryRange {
		res.StepSeconds, res.From, res.To = int64(q.Step/time.Second), q.Start, q.End
	} else {
		res.From, res.To = q.Time, q.Time
	}
	if ans.Scalar != nil {
		res.Series = append(res.Series, dashboards.PanelSeries{Labels: map[string]string{}, Legend: "scalar", Values: []promread.Sample{*ans.Scalar}})
	}
	for _, s := range ans.Series {
		res.Series = append(res.Series, dashboards.PanelSeries{Labels: s.Labels, Legend: dashboards.Legend("", s.Labels), Values: s.Values})
	}
	for _, s := range res.Series {
		res.Points += len(s.Values)
		res.Stats = append(res.Stats, StatsOf(s.Values))
	}
	if len(res.Series) == 0 {
		res.Status = "no_data"
	}
	return res
}

// labels: the metric browser's label names (optionally for a selector).
func (a *API) labels(w http.ResponseWriter, r *http.Request) {
	a.list(w, r, promread.EPLabels, "")
}

// labelValues: a label's values; name=__name__ lists metric names.
func (a *API) labelValues(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		httpx.FieldErrors(w, "Invalid label.", map[string]string{"name": "A label name is required."})
		return
	}
	a.list(w, r, promread.EPLabelValues, name)
}

func (a *API) list(w http.ResponseWriter, r *http.Request, ep promread.Endpoint, label string) {
	cluster, ok := a.clusterFor(w, r, r.URL.Query().Get("cluster"))
	if !ok {
		return
	}
	q := promread.Query{Cluster: cluster, Principal: who(r), Explore: true, Endpoint: ep, Label: label}
	if m := r.URL.Query().Get("match"); m != "" {
		q.Match = []string{m}
	}
	ans, err := a.Reader.Do(r.Context(), q)
	if err != nil {
		promread.WriteError(w, r, a.Log, err)
		return
	}
	out := append([]string{}, ans.Values...)
	sort.Strings(out)
	httpx.JSON(w, http.StatusOK, map[string]any{"values": out})
}

// series: the series of a selector in the last hour (the metric browser).
func (a *API) series(w http.ResponseWriter, r *http.Request) {
	cluster, ok := a.clusterFor(w, r, r.URL.Query().Get("cluster"))
	if !ok {
		return
	}
	m := r.URL.Query().Get("match")
	if m == "" {
		httpx.FieldErrors(w, "Invalid selector.", map[string]string{"match": "A series selector is required."})
		return
	}
	ans, err := a.Reader.Do(r.Context(), promread.Query{Cluster: cluster, Principal: who(r), Explore: true, Endpoint: promread.EPSeries,
		Match: []string{m}})
	if err != nil {
		promread.WriteError(w, r, a.Log, err)
		return
	}
	items := ans.LabelSets
	if items == nil {
		items = []map[string]string{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items})
}

// HistoryItem is one of the caller's past queries.
type HistoryItem struct {
	Query       string    `json:"query"`
	ClusterID   uuid.UUID `json:"cluster_id"`
	ClusterName string    `json:"cluster_name"`
	At          time.Time `json:"at"`
}

// history lists the caller's last distinct queries, from the activity log,
// on clusters still in their scope.
func (a *API) history(w http.ResponseWriter, r *http.Request) {
	subj := httpx.Subject(r)
	if !subj.CanAny(a.Perm) {
		httpx.Forbidden(w, "Explore needs a higher role (metrics.exploreRole)")
		return
	}
	ids, err := httpx.ScopedClusters(r.Context(), a.DB, subj, a.Perm)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	items, err := History(r.Context(), a.DB, subj.Principal.ID, ids)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items, "limits": a.limits()})
}

// Limits are Explore's limits, as the page's footnote says them: per
// query, and the queries a person runs a minute.
type Limits struct {
	MaxRangeSeconds  int64 `json:"max_range_seconds"`
	MaxPoints        int   `json:"max_points"`
	MaxSeries        int   `json:"max_series"`
	MaxSamples       int64 `json:"max_samples"`
	TimeoutSeconds   int64 `json:"timeout_seconds"`
	MaxResponseBytes int64 `json:"max_response_bytes"`
	QueriesPerMinute int   `json:"queries_per_minute"`
}

func (a *API) limits() Limits {
	l := a.Limits
	if l == (promread.Limits{}) {
		l = promread.DefaultLimits()
	}
	per := a.PerMinute
	if per <= 0 {
		per = 30
	}
	return Limits{MaxRangeSeconds: int64(l.MaxRange / time.Second), MaxPoints: l.ExploreMaxPoints, MaxSeries: l.ExploreMaxSeries, MaxSamples: l.ExploreMaxSamples,
		TimeoutSeconds: int64(promread.QueryTimeout / time.Second), MaxResponseBytes: l.MaxResponseBytes, QueriesPerMinute: per}
}

// History reads a person's last HistorySize distinct queries on the given
// clusters, without those the log had to cut (query_bytes).
func History(ctx context.Context, db store.Querier, principal uuid.UUID, clusters []uuid.UUID) ([]HistoryItem, error) {
	out := []HistoryItem{}
	if len(clusters) == 0 {
		return out, nil
	}
	rows, err := db.Query(ctx, `
		SELECT h.query, h.cluster_id, c.name, h.at FROM (
		  SELECT details->>'query' AS query, cluster_id, max(at) AS at
		  FROM activity_log
		  WHERE action = $1 AND actor_principal_id = $2 AND cluster_id = ANY($3) AND details ? 'query' AND NOT details ? 'query_bytes'
		  GROUP BY 1, 2
		) h JOIN clusters c ON c.id = h.cluster_id
		ORDER BY h.at DESC LIMIT $4`, Action, principal, clusters, HistorySize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h HistoryItem
		if err := rows.Scan(&h.Query, &h.ClusterID, &h.ClusterName, &h.At); err != nil {
			return nil, err
		}
		if strings.TrimSpace(h.Query) != "" {
			out = append(out, h)
		}
	}
	return out, rows.Err()
}
