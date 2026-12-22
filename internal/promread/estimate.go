package promread

import (
	"context"
	"errors"
	"math"
	"regexp"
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
// and multiplies by the steps.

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
	if steps == 1 {
		// One sample a series: the count would cost as much as the query.
		return q, nil
	}
	series, err := r.countSeries(ctx, inst, q, cost)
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
// select, together, at countPoints instants of what the query reads, and
// returns the most. offset and @ are not followed: the count is of the
// query's own range.
func (r *Reader) countSeries(ctx context.Context, inst Instance, q Query, cost exprCost) (int64, error) {
	if len(cost.selectors) == 0 {
		return 0, nil
	}
	parts := make([]string, len(cost.selectors))
	for i, s := range cost.selectors {
		parts[i] = "(count(" + s + ") or vector(0))"
	}
	expr := strings.Join(parts, " + ")
	if len(expr) > MaxQueryBytes {
		return 0, &Refusal{Limit: LimitQuery, Max: MaxQueryBytes, Got: int64(len(expr))}
	}
	end, span := q.End, q.End.Sub(q.Start).Seconds()
	if q.Endpoint == EPQuery {
		end = q.Time
	}
	span = min(span+max(cost.subRange, cost.window.Seconds()), r.Limits.MaxRange.Seconds())
	step := max(time.Duration(span/(countPoints-1))*time.Second, time.Second)
	// Explore: a count that times out is the person's timeout, not the
	// cluster's.
	ans, err := r.run(ctx, inst, Query{Cluster: q.Cluster, Principal: q.Principal, Explore: true, Endpoint: EPQueryRange,
		Expr: expr, Start: end.Add(-(countPoints - 1) * step), End: end, Step: step})
	var pe *PromError
	if errors.As(err, &pe) {
		// A selector Prometheus refuses, such as a regex it cannot read. The
		// position it names is the count's, not the person's.
		return 0, &PromError{Type: pe.Type, Message: errorPosition.ReplaceAllString(pe.Message, "")}
	}
	if err != nil {
		return 0, err
	}
	most := 0.0
	for _, s := range ans.Series {
		for _, v := range s.Values {
			most = max(most, v.V)
		}
	}
	return int64(most), nil
}

// errorPosition is a position in the query, as in "1:7: parse error: …".
var errorPosition = regexp.MustCompile(`\b[0-9]+:[0-9]+: `)
