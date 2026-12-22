package promread

import (
	"context"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The estimate of what an Explore query costs its cluster's Prometheus,
// before it is sent. Prometheus holds one sample per series and step while
// it evaluates, and again as text when it answers; its own bound on them
// (--query.max-samples, 50,000,000 by default) is far above what a
// Prometheus of 1 GiB survives: 19 million killed the lab's twice
// (v0.11.0-rc.1 and rc.2), and rules on the query's text let the next
// spelling through. So Explore counts: the reader asks Prometheus how many
// series the query's selectors select, which costs a few samples a series,
// and multiplies by the steps. The estimate is there for the query that is
// heavy by mistake: rc.3's lab test still found queries, written to do so,
// that it does not see.

const (
	// countPoints is at how many instants of the range the series are
	// counted; the largest count is taken.
	countPoints = 5
	// minAutoPoints is how few points per series the automatic step may
	// leave to fit the limit; a query that would leave fewer is refused.
	minAutoPoints = 60
)

// fit estimates a planned Explore query's samples and makes it fit
// ExploreMaxSamples: the automatic step is raised, as a dashboard's is for
// its points; a step of the person's, or a query no step makes fit, is
// refused. asked is the query before Plan.
func (r *Reader) fit(ctx context.Context, inst Instance, asked, q Query) (Query, error) {
	limit := r.Limits.ExploreMaxSamples
	cost, err := readExpr(q.Expr, r.Limits.ExploreMaxPoints)
	if err != nil {
		return q, err
	}
	rng := q.End.Sub(q.Start) // 0 for an instant query
	steps := cost.steps(rng, q.Step)
	if steps == 1 && len(cost.uses) < 2 {
		// One sample a series, or a range of a few minutes: the count
		// would cost as much as the query.
		return q, nil
	}
	enough := limit / steps
	if asked.Step == 0 && q.Endpoint == EPQueryRange {
		enough = max(enough, limit/minAutoPoints)
	}
	series, err := r.countSeries(ctx, inst, q, cost, enough)
	if err != nil {
		return q, err
	}
	series = max(series, 1) // vector(1)[1h:1s]
	if series > limit/steps && asked.Step == 0 && q.Endpoint == EPQueryRange {
		if points := limit / series; points >= minAutoPoints {
			// One point fewer: aligning the range to the new step may add one.
			raised := asked
			raised.Step = max(q.Step, time.Duration(math.Ceil(rng.Seconds()/float64(points-2)))*time.Second)
			if raised, err = r.Limits.Plan(raised, r.Now()); err != nil {
				return q, err
			}
			q, steps = raised, cost.steps(raised.End.Sub(raised.Start), raised.Step)
		}
	}
	if series > limit/steps {
		got := int64(math.MaxInt64)
		if series <= math.MaxInt64/steps {
			got = series * steps
		}
		return q, &Refusal{Limit: LimitSamples, Max: limit, Got: got}
	}
	q.samples = series * steps
	return q, nil
}

// countSeries asks Prometheus how many series the expression's selectors
// select together, one instant of what the query reads after another, and
// returns the most; it stops at the first count over enough. Each is an
// instant query, which reads a few minutes of each series: one range query
// over the same instants reads all that lies between them, and over a day
// that took 418 MiB (v0.11.0-rc.3 lab test).
func (r *Reader) countSeries(ctx context.Context, inst Instance, q Query, cost exprCost, enough int64) (int64, error) {
	if len(cost.uses) == 0 {
		return 0, nil
	}
	start, end := q.Start, q.End
	if q.Endpoint == EPQuery {
		start, end = q.Time, q.Time
	}
	expr := countExpr(cost.uses, start, end)
	if len(expr) > MaxQueryBytes {
		return 0, &Refusal{Limit: LimitQuery, Max: MaxQueryBytes, Got: int64(len(expr))}
	}
	// All of the counts together take no longer than one query may.
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	most := int64(0)
	back := max(time.Duration(min(cost.subRange, r.Limits.MaxRange.Seconds())*float64(time.Second)), cost.lookback)
	for _, at := range countTimes(end, end.Sub(start)+back, r.Limits.MaxRange) {
		// Explore: a count that times out is the person's timeout, not the
		// cluster's.
		ans, err := r.run(ctx, inst, Query{Cluster: q.Cluster, Principal: q.Principal, Explore: true, Endpoint: EPQuery,
			Expr: expr, Time: at, count: true})
		var pe *PromError
		if errors.As(err, &pe) {
			// A selector Prometheus refuses, such as a regex it cannot read. The
			// position it names is the count's, not the person's.
			return 0, &PromError{Type: pe.Type, Message: errorPosition.ReplaceAllString(pe.Message, "")}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return 0, ErrTimeout
		}
		if err != nil {
			return 0, err
		}
		for _, s := range ans.Series {
			for _, v := range s.Values {
				most = max(most, int64(v.V))
			}
		}
		if most > enough {
			break
		}
	}
	return most, nil
}

// countExpr counts the series of uses, each as often as it is written.
func countExpr(uses []use, start, end time.Time) string {
	times := map[string]int{}
	var sels []string
	for _, u := range uses {
		s := u.promQL(start, end)
		if times[s]++; times[s] == 1 {
			sels = append(sels, s)
		}
	}
	for i, s := range sels {
		sels[i] = "(count(" + s + ") or vector(0))"
		if n := times[s]; n > 1 {
			sels[i] += " * " + strconv.Itoa(n)
		}
	}
	return strings.Join(sels, " + ")
}

// countTimes are the instants of the span before end at which the series
// are counted: its two ends first, then between them.
func countTimes(end time.Time, span, most time.Duration) []time.Time {
	if span <= 0 {
		return []time.Time{end}
	}
	step := max((min(span, most) / (countPoints - 1)).Truncate(time.Second), time.Second)
	times := []time.Time{end}
	for _, k := range []int{4, 2, 1, 3} {
		times = append(times, end.Add(-time.Duration(k)*step))
	}
	return times
}

// errorPosition is a position in the query, as in "1:7: parse error: …".
var errorPosition = regexp.MustCompile(`\b[0-9]+:[0-9]+: `)
