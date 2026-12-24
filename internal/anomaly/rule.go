// Package anomaly finds what is unusual now in each cluster's Prometheus:
// a value far from what it was at the same hour of the 7 days before
// (docs/design/metrics-anomalies.md). The past is read, never stored.
package anomaly

import (
	"math"
	"slices"
)

// The past an object is compared with: the same UTC hour, and 30 minutes on
// each side, of each of the 7 days before.
const (
	Days   = 7
	Points = 9 // 15 minutes apart
	// MinDays of the past must be known, each with MinPoints; until then an
	// object is learning.
	MinDays   = 4
	MinPoints = 5
	// Factor: how many times the median, or what part of it, is far off.
	Factor = 2.0
)

// Direction is the side of the usual a value is on.
type Direction string

const (
	Above Direction = "above"
	Below Direction = "below"
)

// Past is an object's past at an hour: [0] is yesterday, NaN is no value.
type Past [Days][Points]float64

// NoPast is a past without a value.
func NoPast() Past {
	var p Past
	for d := range p {
		for i := range p[d] {
			p[d][i] = math.NaN()
		}
	}
	return p
}

// Usual sums a past up: the lowest, highest and middle of the medians of
// the days that count, and the extremes of every point.
type Usual struct {
	Low, High, Median float64
	Min, Max          float64
	Days              int
}

// Usual is zero for a past without a value.
func (p Past) Usual() Usual {
	var u Usual
	var medians []float64
	seen := false
	for _, day := range p {
		var vals []float64
		for _, v := range day {
			if math.IsNaN(v) {
				continue
			}
			vals = append(vals, v)
			if !seen || v < u.Min {
				u.Min = v
			}
			if !seen || v > u.Max {
				u.Max = v
			}
			seen = true
		}
		if len(vals) >= MinPoints {
			medians = append(medians, median(vals))
		}
	}
	u.Days = len(medians)
	if u.Days > 0 {
		u.Low, u.High, u.Median = slices.Min(medians), slices.Max(medians), median(medians)
	}
	return u
}

// median sorts vals; of an even count it is the mean of the two in the
// middle.
func median(vals []float64) float64 {
	slices.Sort(vals)
	n := len(vals)
	if n%2 == 1 {
		return vals[n/2]
	}
	return (vals[n/2-1] + vals[n/2]) / 2
}

// FillZeros gives an object 0 at the points where another one has a value,
// from its own first point on: a service that vanishes from Traefik has no
// requests. What lies before its first point stays unknown.
func FillZeros(all map[string]Past) {
	var scraped [Days][Points]bool
	for _, p := range all {
		for d := range p {
			for i := range p[d] {
				scraped[d][i] = scraped[d][i] || !math.IsNaN(p[d][i])
			}
		}
	}
	for object, p := range all {
		exists := false
		for d := Days - 1; d >= 0; d-- { // oldest first
			for i := range p[d] {
				switch {
				case !math.IsNaN(p[d][i]):
					exists = true
				case exists && scraped[d][i]:
					p[d][i] = 0
				}
			}
		}
		all[object] = p
	}
}

// Rule says when a signal's value matters.
type Rule struct {
	Floor      float64 // how far over the median, at least
	Least      float64 // how high the value itself, at least
	RankBy     float64 // what Rank divides by; 0: Floor
	Drops      bool    // a drop is flagged too
	DropMedian float64 // when the median is at least this
}

// Far says whether v is far from the usual and matters (the design's
// conditions 2 and 3): what keeps a finding open.
func (r Rule) Far(v float64, u Usual, d Direction) bool {
	if d == Below {
		return r.Drops && u.Median >= r.DropMedian && v <= u.Median/Factor
	}
	return v > 0 && v >= Factor*u.Median && v-u.Median >= r.Floor && v >= r.Least
}

// Unusual says whether v opens a finding, and on which side: it is far off,
// was not seen at this hour, and the past is known (conditions 1, 2, 3 and
// 5; that it lasts, the 4th, is the checker's).
func (r Rule) Unusual(v float64, u Usual) (Direction, bool) {
	switch {
	case u.Days < MinDays:
	case v > u.Max && r.Far(v, u, Above):
		return Above, true
	case v < u.Min && r.Far(v, u, Below):
		return Below, true
	}
	return "", false
}

// Rank orders findings of different signals: how many floors v is away
// from the median.
func (r Rule) Rank(v float64, u Usual) float64 {
	by := r.RankBy
	if by == 0 {
		by = r.Floor
	}
	return math.Abs(v-u.Median) / by
}
