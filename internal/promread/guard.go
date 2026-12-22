package promread

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Limits are the guard's (SPEC §23.4): config metrics.* and fixed values.
type Limits struct {
	MaxRange           time.Duration
	DashboardMaxPoints int
	ExploreMaxPoints   int
	DashboardMaxSeries int
	ExploreMaxSeries   int
	MaxResponseBytes   int64
	// ExploreMaxSamples is how many samples an Explore query may make
	// Prometheus hold (series × steps), and all of a cluster's Explore
	// queries at once.
	ExploreMaxSamples int64
}

// DefaultLimits are the defaults of config metrics.*.
func DefaultLimits() Limits {
	return Limits{MaxRange: 7 * 24 * time.Hour, DashboardMaxPoints: 1100, ExploreMaxPoints: 11000, DashboardMaxSeries: 500,
		ExploreMaxSeries: 2000, MaxResponseBytes: 16 << 20, ExploreMaxSamples: 2_000_000}
}

// Fixed limits.
const (
	// MaxQueryBytes is the longest PromQL text.
	MaxQueryBytes = 16 << 10
	// MaxMatchBytes is the longest series selector.
	MaxMatchBytes = 4 << 10
	// MaxMatches is how many selectors one request may carry.
	MaxMatches = 20
	// QueryTimeout is Prometheus's timeout of every query; RequestTimeout
	// the server's own, a little over the agent's 35 s.
	QueryTimeout   = 30 * time.Second
	RequestTimeout = 37 * time.Second
	// MaxListValues is the most values a list answer (series, labels,
	// label values) may carry; more is refused, never cut.
	MaxListValues = 10000
)

// Endpoint is one of the allowlisted Prometheus reads.
type Endpoint string

// Endpoints.
const (
	EPQuery       Endpoint = "query"
	EPQueryRange  Endpoint = "query_range"
	EPSeries      Endpoint = "series"
	EPLabels      Endpoint = "labels"
	EPLabelValues Endpoint = "label_values"
	EPAlerts      Endpoint = "alerts"
	EPRules       Endpoint = "rules"
	EPBuildInfo   Endpoint = "buildinfo"
	EPRuntimeInfo Endpoint = "runtimeinfo"
)

// Query is one read of a cluster's Prometheus. The server builds it: a
// dashboard's viewer never sends PromQL; Explore's does.
type Query struct {
	Cluster uuid.UUID
	// Principal names who asks, for the per-principal share of a cluster's
	// slots ("user:<id>" or "display:<id>").
	Principal string
	Endpoint  Endpoint
	// Explore selects the Explore column of the limits.
	Explore bool

	Expr       string        // query, query_range
	Time       time.Time     // query (zero: now)
	Start, End time.Time     // query_range, series, labels, label values
	Step       time.Duration // query_range
	Match      []string      // series, labels, label values
	Label      string        // label values
	RuleType   string        // rules: "", alert or record

	// samples is what an Explore query takes of its cluster's
	// ExploreMaxSamples while it runs, and count marks a count of the
	// series before it, of which a cluster runs one at a time (estimate.go).
	samples int64
	count   bool
}

// Limit names a refused limit.
type Limit string

// Limits that refuse a query (422 refused.limit).
const (
	LimitRange  Limit = "range"
	LimitPoints Limit = "points"
	LimitSeries Limit = "series"
	LimitBytes  Limit = "bytes"
	LimitQuery  Limit = "query"
)

// Refusal is a query the guard refused, with its reason: never a cut
// answer (422 {error, refused: {limit, max, got}}).
type Refusal struct {
	Limit Limit `json:"limit"`
	Max   int64 `json:"max"`
	Got   int64 `json:"got"`
}

func (r *Refusal) Error() string {
	switch r.Limit {
	case LimitRange:
		return fmt.Sprintf("Refused: a range of %s, more than %s", humanDuration(time.Duration(r.Got)*time.Second),
			humanDuration(time.Duration(r.Max)*time.Second))
	case LimitPoints:
		return fmt.Sprintf("Refused: %d points per series, more than %d; use a larger step or a shorter range", r.Got, r.Max)
	case LimitSeries:
		return fmt.Sprintf("Refused: more than %d series; narrow the variables or the query", r.Max)
	case LimitBytes:
		return fmt.Sprintf("Refused: the answer is larger than %d MiB; narrow the query", r.Max>>20)
	case LimitQuery:
		return fmt.Sprintf("Refused: the query is longer than %d KiB", r.Max>>10)
	case LimitSelector:
		return `Refused: a selector that does not name a metric reads every metric; name one, as in up{job="api"}`
	case LimitSubquery:
		return fmt.Sprintf("Refused: a subquery of %d steps, more than %d; use a larger resolution, as in [1h:1m]", r.Got, r.Max)
	case LimitSamples:
		return fmt.Sprintf("Refused: about %d samples (series × steps), more than %d; narrow the selectors, or use a larger step or a shorter range",
			r.Got, r.Max)
	case LimitLabel:
		return fmt.Sprintf("Refused: label_replace or label_join could make a label of about %d bytes, more than %d; nest fewer of them, or repeat fewer labels in one",
			r.Got, r.Max)
	}
	return "Refused"
}

func humanDuration(d time.Duration) string {
	if d%(24*time.Hour) == 0 && d >= 24*time.Hour {
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	return d.String()
}

// AsRefusal returns the refusal in err, if any.
func AsRefusal(err error) (*Refusal, bool) {
	var r *Refusal
	return r, errors.As(err, &r)
}

// ErrInvalid is a query that cannot be asked (a bad range or label).
type ErrInvalid struct{ Msg string }

func (e *ErrInvalid) Error() string { return e.Msg }

// MaxSeries is the series cap of a query.
func (l Limits) MaxSeries(explore bool) int {
	if explore {
		return l.ExploreMaxSeries
	}
	return l.DashboardMaxSeries
}

// Plan checks a query before it leaves the server and settles its range
// and step: a dashboard's step is raised so that a series has at most
// DashboardMaxPoints points, and so is Explore's when it asks for none;
// Explore's own step is refused when it would give more than
// ExploreMaxPoints. Explore's PromQL goes through CheckExplore. The range
// is aligned to the step, so that viewers who ask within the same step
// share one cached answer. now is the clock.
func (l Limits) Plan(q Query, now time.Time) (Query, error) {
	if !utf8.ValidString(q.Expr) || strings.IndexByte(q.Expr, 0) >= 0 {
		return q, &ErrInvalid{"the query is not valid text"}
	}
	if len(q.Expr) > MaxQueryBytes {
		return q, &Refusal{Limit: LimitQuery, Max: MaxQueryBytes, Got: int64(len(q.Expr))}
	}
	if len(q.Match) > MaxMatches {
		return q, &ErrInvalid{fmt.Sprintf("at most %d selectors", MaxMatches)}
	}
	for _, m := range q.Match {
		if m == "" || len(m) > MaxMatchBytes || !utf8.ValidString(m) || strings.IndexByte(m, 0) >= 0 {
			return q, &ErrInvalid{"a selector is empty, too long or not valid text"}
		}
	}
	if q.Explore && (q.Endpoint == EPQuery || q.Endpoint == EPQueryRange) {
		if err := CheckExplore(q.Expr, l.ExploreMaxPoints); err != nil {
			return q, err
		}
	}
	switch q.Endpoint {
	case EPQuery:
		if q.Expr == "" {
			return q, &ErrInvalid{"no query"}
		}
		if q.Time.IsZero() {
			q.Time = now
		}
		// Instant queries share an answer within the step of 15 s.
		q.Time = align(q.Time, 15*time.Second)
	case EPQueryRange:
		if q.Expr == "" {
			return q, &ErrInvalid{"no query"}
		}
		if err := l.checkRange(q.Start, q.End); err != nil {
			return q, err
		}
		rng := q.End.Sub(q.Start)
		stepFor := func(points int) time.Duration {
			s := time.Duration(math.Ceil(float64(rng)/float64(points)/float64(time.Second))) * time.Second
			return max(s, time.Second)
		}
		// Explore's own step may give up to ExploreMaxPoints; without one
		// it aims at the dashboards' points, as Prometheus evaluates every
		// series at every step (v0.11.0-rc.1 lab test).
		autoStep := stepFor(l.DashboardMaxPoints)
		switch {
		case q.Explore && q.Step > 0 && q.Step < time.Second:
			return q, &ErrInvalid{"the step must be at least 1 s"}
		case q.Explore && q.Step > 0 && q.Step < stepFor(l.ExploreMaxPoints):
			return q, &Refusal{Limit: LimitPoints, Max: int64(l.ExploreMaxPoints), Got: int64(rng/q.Step) + 1}
		case q.Explore && q.Step > 0:
		case q.Step < autoStep:
			q.Step = autoStep
		}
		q.Step = q.Step.Truncate(time.Second)
		q.Start = align(q.Start, q.Step)
		q.End = align(q.End, q.Step)
		if !q.End.After(q.Start) {
			q.End = q.Start.Add(q.Step)
		}
	case EPSeries, EPLabels, EPLabelValues:
		if q.Endpoint == EPSeries && len(q.Match) == 0 {
			return q, &ErrInvalid{"a selector is required"}
		}
		if q.Endpoint == EPLabelValues && !labelName(q.Label) {
			return q, &ErrInvalid{"not a label name"}
		}
		if q.Start.IsZero() {
			q.Start = now.Add(-time.Hour)
		}
		if q.End.IsZero() {
			q.End = now
		}
		if err := l.checkRange(q.Start, q.End); err != nil {
			return q, err
		}
		q.Start, q.End = align(q.Start, time.Minute), align(q.End, time.Minute).Add(time.Minute)
	case EPRules:
		if q.RuleType != "" && q.RuleType != "alert" && q.RuleType != "record" {
			return q, &ErrInvalid{"rule type"}
		}
	case EPAlerts, EPBuildInfo, EPRuntimeInfo:
	default:
		return q, &ErrInvalid{"unknown endpoint"}
	}
	return q, nil
}

// align rounds t down to a multiple of d since the Unix epoch, as
// Prometheus evaluates a range at start + k·step.
func align(t time.Time, d time.Duration) time.Time {
	s := int64(d / time.Second)
	if s <= 0 {
		return t
	}
	u := t.Unix()
	u -= ((u % s) + s) % s
	return time.Unix(u, 0).UTC()
}

func (l Limits) checkRange(start, end time.Time) error {
	if start.IsZero() || end.IsZero() || !end.After(start) {
		return &ErrInvalid{"the range must end after it starts"}
	}
	if rng := end.Sub(start); rng > l.MaxRange {
		return &Refusal{Limit: LimitRange, Max: int64(l.MaxRange / time.Second), Got: int64(rng / time.Second)}
	}
	return nil
}

// labelName is Prometheus's classic label-name grammar.
func labelName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// request is the path and form a planned query is sent as.
func (q Query) request(maxSeries int) (path string, form url.Values, post bool) {
	form = url.Values{}
	ts := func(t time.Time) string { return strconv.FormatFloat(float64(t.UnixMilli())/1000, 'f', -1, 64) }
	switch q.Endpoint {
	case EPQuery:
		form.Set("query", q.Expr)
		form.Set("time", ts(q.Time))
		form.Set("timeout", "30s")
		return "/api/v1/query", form, true
	case EPQueryRange:
		form.Set("query", q.Expr)
		form.Set("start", ts(q.Start))
		form.Set("end", ts(q.End))
		form.Set("step", strconv.FormatInt(int64(q.Step/time.Second), 10))
		form.Set("timeout", "30s")
		return "/api/v1/query_range", form, true
	case EPSeries, EPLabels, EPLabelValues:
		for _, m := range q.Match {
			form.Add("match[]", m)
		}
		form.Set("start", ts(q.Start))
		form.Set("end", ts(q.End))
		limit := MaxListValues
		if q.Endpoint == EPSeries {
			limit = maxSeries
		}
		// One past the cap: an answer of limit+1 is refused, never cut.
		form.Set("limit", strconv.Itoa(limit+1))
		p := "/api/v1/" + string(q.Endpoint)
		if q.Endpoint == EPLabelValues {
			p = "/api/v1/label/" + q.Label + "/values"
		}
		// Prometheus takes a form POST on series and labels, never on a
		// label's values.
		return p, form, len(q.Match) > 0 && q.Endpoint != EPLabelValues
	case EPRules:
		if q.RuleType != "" {
			form.Set("type", q.RuleType)
		}
		return "/api/v1/rules", form, false
	case EPAlerts:
		return "/api/v1/alerts", form, false
	case EPBuildInfo:
		return "/api/v1/status/buildinfo", form, false
	case EPRuntimeInfo:
		return "/api/v1/status/runtimeinfo", form, false
	}
	return "", form, false
}

// key is the cache key of a planned query: cluster, instance, endpoint,
// query, range rounded to the step, step, and the series cap it was read
// under (a cached refusal must not stand for a larger cap).
func (q Query) key(instance string, maxSeries int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%s|%d|", q.Cluster, instance, q.Endpoint, maxSeries)
	path, form, _ := q.request(maxSeries)
	b.WriteString(path)
	b.WriteByte('?')
	b.WriteString(form.Encode())
	return b.String()
}
