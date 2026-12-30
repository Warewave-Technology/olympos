package anomaly

import (
	"math"
	"testing"
)

// flat is a past with the same value at every point of the given days (all
// of them when none is given; 0 is yesterday).
func flat(v float64, days ...int) Past {
	p := NoPast()
	if len(days) == 0 {
		days = []int{0, 1, 2, 3, 4, 5, 6}
	}
	for _, d := range days {
		for i := range p[d] {
			p[d][i] = v
		}
	}
	return p
}

func TestUnusual(t *testing.T) {
	cpu := Rule{Floor: 0.5}
	requests := Rule{Floor: 10, Drops: true, DropMedian: 1}
	volumes := Rule{RankBy: 1.0 / 7}
	errors := Rule{Least: 0.02, RankBy: 0.02}
	with := func(p Past, day, point int, v float64) Past { p[day][point] = v; return p }
	peak := flat(1)
	for i := range peak[6] {
		peak[6][i] = 4
	}
	quiet := flat(40)
	for i := range quiet[0] {
		quiet[0][i] = 0
	}
	few := NoPast()
	for d := range few {
		for i := 0; i < MinPoints-1; i++ {
			few[d][i] = 1
		}
	}
	for _, tc := range []struct {
		name string
		rule Rule
		past Past
		now  float64
		want Direction
	}{
		{"spike", cpu, flat(1), 3.1, Above},
		{"less than twice the usual", cpu, flat(2), 3.9, ""},
		{"exactly twice the usual", cpu, flat(2), 4, Above},
		{"below the floor", cpu, flat(0.1), 0.5, ""},
		{"a median of 0", cpu, flat(0), 0.6, Above},
		{"0 where 0 is usual", volumes, flat(0), 0, ""},
		{"a volume that starts to fill", volumes, flat(0), 0.2, Above},
		{"a share under the least", errors, flat(0), 0.019, ""},
		{"a share over the least", errors, flat(0), 0.02, Above},
		{"seen once, on one day", cpu, with(flat(1), 3, 4, 3.2), 3.1, ""},
		{"a Monday peak", cpu, peak, 3.5, ""},
		{"3 days of past", cpu, flat(1, 0, 1, 2), 9, ""},
		{"4 days of past", cpu, flat(1, 0, 1, 2, 3), 9, Above},
		{"days with too few points", cpu, few, 9, ""},
		{"no past", cpu, NoPast(), 9, ""},
		{"a drop to 0", requests, flat(40), 0, Below},
		{"a drop to half", requests, flat(40), 20, Below},
		{"a drop to more than half", requests, flat(40), 21, ""},
		{"a small service's drop", requests, flat(0.5), 0, ""},
		{"a drop of CPU", cpu, flat(4), 0, ""},
		{"0 since yesterday", requests, quiet, 0, ""},
		{"more requests", requests, flat(40), 90, Above},
	} {
		d, ok := tc.rule.Unusual(tc.now, tc.past.Usual())
		if d != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %q %v, want %q", tc.name, d, ok, tc.want)
		}
	}
}

// Far has no say about what was seen before: it keeps a finding open while
// the value is still far off, though yesterday was as high (condition 1).
func TestFarIgnoresWhatWasSeen(t *testing.T) {
	p := flat(1)
	p[0][4] = 9
	u := p.Usual()
	r := Rule{Floor: 0.5}
	if _, ok := r.Unusual(3, u); ok {
		t.Error("unusual, though it was seen yesterday")
	}
	if !r.Far(3, u, Above) || r.Far(1.9, u, Above) || r.Far(3, u, Below) {
		t.Error("Far must hold for 3 above, and not for 1.9 or for a drop")
	}
}

func TestUsual(t *testing.T) {
	p := NoPast()
	for d, v := range []float64{4, 1, 3, 2} { // four days count: the median of 1..4 is 2.5
		for i := range p[d] {
			p[d][i] = v
		}
	}
	p[0][0] = 100 // one point: in Max, not in the day's median
	p[5][0] = 0.5 // a day of one point: in Min, not among the days
	if u := p.Usual(); u != (Usual{Low: 1, High: 4, Median: 2.5, Min: 0.5, Max: 100, Days: 4}) {
		t.Errorf("%+v", u)
	}
	if u := NoPast().Usual(); u != (Usual{}) {
		t.Errorf("no past: %+v", u)
	}
}

func TestRank(t *testing.T) {
	if r := (Rule{Floor: 0.5}).Rank(3, flat(1).Usual()); r != 4 {
		t.Errorf("cpu %v", r)
	}
	if r := (Rule{Floor: 10}).Rank(0, flat(40).Usual()); r != 4 {
		t.Errorf("a drop %v", r)
	}
	if r := (Rule{Least: 0.02, RankBy: 0.02}).Rank(0.5, flat(0.25).Usual()); r != 12.5 {
		t.Errorf("errors %v", r)
	}
}

// A service missing where another has requests had none, from its own first
// point on; before it, it did not exist yet.
func TestFillZeros(t *testing.T) {
	vanished, fresh := flat(5, 1, 2, 3, 4, 5, 6), flat(7, 0)
	fresh[0][0] = math.NaN()
	all := map[string]Past{"vanished": vanished, "fresh": fresh, "steady": flat(3, 0, 1, 2, 3, 5, 6)}
	FillZeros(all)
	if v := all["vanished"][0]; v != [Points]float64{} {
		t.Errorf("the day it was gone: %v", v)
	}
	if !math.IsNaN(all["fresh"][0][0]) || !math.IsNaN(all["fresh"][1][8]) || all["fresh"][0][1] != 7 {
		t.Errorf("before it existed: %v", all["fresh"])
	}
	// Day 4: only "vanished" has values, which makes "steady" 0 there.
	if all["steady"][4][0] != 0 {
		t.Errorf("another service had requests: %v", all["steady"][4])
	}
	none := map[string]Past{"a": flat(3, 0, 2)}
	FillZeros(none)
	if !math.IsNaN(none["a"][1][0]) {
		t.Error("a day on which nothing was scraped is not 0")
	}
}
