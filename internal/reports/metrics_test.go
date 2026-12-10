package reports

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Table-driven tests of every metric of spec §5 on metrics_daily fixtures.
// The edge cases of spec §10 that are about the raw tables (missed runs,
// partial runs, retried copies, a restore from another target, probe offline)
// are also in rollup_test.go, from the raw rows up.

var (
	c1 = uuid.MustParse("00000000-0000-0000-0000-0000000000c1")
	c2 = uuid.MustParse("00000000-0000-0000-0000-0000000000c2")
	// november is the period of every test: 2026-11-01 to 2026-11-30.
	november = Days(d("2026-11-01"), 30)
)

func d(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// fixture builds Data: rolled maps a source to "from..to" (inclusive) or a
// single day, rows are the metrics_daily rows.
func fixture(rolled map[string][]string, rows ...Row) *Data {
	data := &Data{Rolled: map[string]map[time.Time]bool{}, Rows: rows}
	for src, spans := range rolled {
		for _, span := range spans {
			from, to := span, span
			if len(span) > 10 {
				from, to = span[:10], span[12:]
			}
			for t := d(from); !t.After(d(to)); t = t.Add(day) {
				data.mark(src, t)
			}
		}
	}
	return data
}

// row is a metrics_daily row; dims are key, value pairs.
func row(day string, c *uuid.UUID, metric string, v float64, dims ...string) Row {
	r := Row{Day: d(day), Cluster: c, Metric: metric, Value: v, Dims: map[string]string{}}
	for i := 0; i+1 < len(dims); i += 2 {
		r.Dims[dims[i]] = dims[i+1]
	}
	return r
}

// points are a target's recovery points, one row set per day.
func points(c *uuid.UUID, target string, ts ...string) []Row {
	byDay := map[string][]time.Time{}
	var days []string
	for _, s := range ts {
		t := at(s)
		k := t.Format(time.DateOnly)
		if byDay[k] == nil {
			days = append(days, k)
		}
		byDay[k] = append(byDay[k], t)
	}
	var out []Row
	for _, k := range days {
		pts := byDay[k]
		var gap time.Duration
		for i := 1; i < len(pts); i++ {
			gap = max(gap, pts[i].Sub(pts[i-1]))
		}
		out = append(out,
			row(k, c, MetricPointFirst, float64(pts[0].Unix()), "target_id", target),
			row(k, c, MetricPointLast, float64(pts[len(pts)-1].Unix()), "target_id", target),
			row(k, c, MetricPointMaxGap, gap.Seconds(), "target_id", target))
	}
	return out
}

// daily is one point a day at 02:00 from from to to (inclusive), skipping
// the days in skip.
func daily(c *uuid.UUID, target, from, to string, skip ...string) []Row {
	var ts []string
	for t := d(from); !t.After(d(to)); t = t.Add(day) {
		k := t.Format(time.DateOnly)
		skipped := false
		for _, s := range skip {
			skipped = skipped || s == k
		}
		if !skipped {
			ts = append(ts, k+"T02:00:00Z")
		}
	}
	return points(c, target, ts...)
}

// every is a point each step from from to to (inclusive), but for skip.
func every(c *uuid.UUID, target, from, to string, step time.Duration, skip ...string) []Row {
	var ts []string
	for t := at(from); !t.After(at(to)); t = t.Add(step) {
		k := t.Format(time.RFC3339)
		skipped := false
		for _, s := range skip {
			skipped = skipped || s == k
		}
		if !skipped {
			ts = append(ts, k)
		}
	}
	return points(c, target, ts...)
}

// rpoRows are backup.target_rpo rows on every day of the period.
func rpoRows(c *uuid.UUID, target string, rpo time.Duration, from, to string) []Row {
	var out []Row
	for t := d(from); !t.After(d(to)); t = t.Add(day) {
		out = append(out, row(t.Format(time.DateOnly), c, MetricTargetRPO, rpo.Seconds(), "target_id", target))
	}
	return out
}

func cat(rows ...[]Row) []Row {
	var out []Row
	for _, r := range rows {
		out = append(out, r...)
	}
	return out
}

func ratio(t *testing.T, name string, got Ratio, num, den int64, cov Coverage) {
	t.Helper()
	if got.Num != num || got.Den != den || got.Coverage != cov {
		t.Errorf("%s: %d/%d %s, want %d/%d %s", name, got.Num, got.Den, got.Coverage, num, den, cov)
	}
}

var whole = map[string][]string{
	SourceBackupRuns: {"2026-07-01..2026-11-30"}, SourceRestores: {"2026-07-01..2026-11-30"},
	SourceBackupTargets: {"2026-11-30"}, SourceSynthetic: {"2026-11-01..2026-11-30"}, SourceScenarios: {"2026-11-30"},
	SourceCVEs: {"2026-10-31..2026-11-30"}, SourceKyverno: {"2026-11-01..2026-11-30"}, SourceKubeBench: {"2026-11-01..2026-11-30"},
	SourceSecretChanges: {"2026-11-01..2026-11-30"}, SourceGrants: {"2026-11-01..2026-11-30"}, SourceAccess: {"2026-11-30"},
	SourceRuntime: {"2026-11-01..2026-11-30"}, SourcePlatform: {"2026-11-30"},
}

// only is whole with the sources replaced.
func only(over map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range whole {
		out[k] = v
	}
	for k, v := range over {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

func runs(day string, c *uuid.UUID, outcome string, n float64) Row {
	return row(day, c, MetricBackupRuns, n, "target_id", "t1", "job_id", "j1", "engine", "postgresql", "outcome", outcome)
}

func TestBackupRunSuccess(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		data                 *Data
		scope                Scope
		num, den             int64
		cov                  Coverage
		succ, part, fail, ms int64
	}{
		{name: "no data before the back-fill", data: fixture(only(map[string][]string{SourceBackupRuns: nil})),
			scope: AllClusters, cov: CoverageNone},
		{name: "every run succeeded", data: fixture(whole, runs("2026-11-02", &c1, "succeeded", 30)),
			scope: AllClusters, num: 30, den: 30, cov: CoverageFull, succ: 30},
		{name: "partial is not success", data: fixture(whole, runs("2026-11-02", &c1, "succeeded", 3), runs("2026-11-03", &c1, "partial", 1)),
			scope: AllClusters, num: 3, den: 4, cov: CoverageFull, succ: 3, part: 1},
		{name: "missed and failed runs count", data: fixture(whole, runs("2026-11-02", &c1, "succeeded", 2), runs("2026-11-03", &c1, "failed", 1),
			runs("2026-11-04", &c1, "missed", 1)), scope: AllClusters, num: 2, den: 4, cov: CoverageFull, succ: 2, fail: 1, ms: 1},
		{name: "other periods and clusters are left out", data: fixture(whole, runs("2026-10-31", &c1, "failed", 5), runs("2026-11-05", &c1, "succeeded", 1),
			runs("2026-11-05", &c2, "failed", 1)), scope: ClusterScope(c1), num: 1, den: 1, cov: CoverageFull, succ: 1},
		{name: "partly back-filled", data: fixture(only(map[string][]string{SourceBackupRuns: {"2026-11-15..2026-11-30"}}), runs("2026-11-20", &c1, "succeeded", 1)),
			scope: AllClusters, num: 1, den: 1, cov: CoveragePartial, succ: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := BackupRunSuccess(tc.data, november, tc.scope)
			ratio(t, "success", got.Ratio, tc.num, tc.den, tc.cov)
			if got.Succeeded != tc.succ || got.Partial != tc.part || got.Failed != tc.fail || got.Missed != tc.ms {
				t.Errorf("counts %d/%d/%d/%d, want %d/%d/%d/%d", got.Succeeded, got.Partial, got.Failed, got.Missed, tc.succ, tc.part, tc.fail, tc.ms)
			}
			if _, ok := got.Value(); ok != (tc.cov != CoverageNone && tc.den > 0) {
				t.Errorf("Value ok = %v", ok)
			}
		})
	}
}

func target(day string, c *uuid.UUID, id string, covered bool) Row {
	v := 0.0
	if covered {
		v = 1
	}
	return row(day, c, MetricTarget, v, "target_id", id, "engine", "postgresql")
}

func TestBackupCoverage(t *testing.T) {
	for _, tc := range []struct {
		name     string
		data     *Data
		scope    Scope
		num, den int64
		cov      Coverage
		at       string
	}{
		{name: "at period end", data: fixture(whole, target("2026-11-30", &c1, "a", true), target("2026-11-30", &c1, "b", true),
			target("2026-11-30", &c2, "c", false), target("2026-11-29", &c1, "d", false)),
			scope: AllClusters, num: 2, den: 3, cov: CoverageFull, at: "2026-11-30"},
		{name: "scoped", data: fixture(whole, target("2026-11-30", &c1, "a", true), target("2026-11-30", &c2, "c", false)),
			scope: ClusterScope(c2), num: 0, den: 1, cov: CoverageFull, at: "2026-11-30"},
		{name: "last snapshot before period end", data: fixture(only(map[string][]string{SourceBackupTargets: {"2026-11-20"}}),
			target("2026-11-20", &c1, "a", true)), scope: AllClusters, num: 1, den: 1, cov: CoveragePartial, at: "2026-11-20"},
		{name: "no snapshot in the period", data: fixture(only(map[string][]string{SourceBackupTargets: {"2026-12-01"}}),
			target("2026-12-01", &c1, "a", true)), scope: AllClusters, cov: CoverageNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := BackupCoverage(tc.data, november, tc.scope)
			ratio(t, "coverage", got, tc.num, tc.den, tc.cov)
			if tc.at != "" && !got.At.Equal(d(tc.at)) {
				t.Errorf("at %v, want %s", got.At, tc.at)
			}
		})
	}
}

func TestRPOMet(t *testing.T) {
	const h = time.Hour
	type want struct {
		gap time.Duration
		met bool
	}
	for _, tc := range []struct {
		name     string
		rows     []Row
		rolled   map[string][]string
		num, den int64
		targets  map[string]want
	}{
		{name: "daily backups within 36 h",
			rows: cat(daily(&c1, "a", "2026-10-31", "2026-11-30"), rpoRows(&c1, "a", 36*h, "2026-11-01", "2026-11-30")),
			num:  1, den: 1, targets: map[string]want{"a": {24 * h, true}}},
		{name: "two missed days",
			rows: cat(daily(&c1, "a", "2026-10-31", "2026-11-30", "2026-11-10", "2026-11-11"), rpoRows(&c1, "a", 36*h, "2026-11-01", "2026-11-30")),
			den:  1, targets: map[string]want{"a": {72 * h, false}}},
		{name: "a gap within a day",
			rows: cat(every(&c1, "a", "2026-10-31T20:00:00Z", "2026-11-30T20:00:00Z", 4*h, "2026-11-15T08:00:00Z"),
				rpoRows(&c1, "a", 6*h, "2026-11-01", "2026-11-30")),
			den: 1, targets: map[string]want{"a": {8 * h, false}}},
		{name: "every 4 hours within 6 h",
			rows: cat(every(&c1, "a", "2026-10-31T20:00:00Z", "2026-11-30T20:00:00Z", 4*h), rpoRows(&c1, "a", 6*h, "2026-11-01", "2026-11-30")),
			num:  1, den: 1, targets: map[string]want{"a": {4 * h, true}}},
		{name: "no point in the period",
			rows: cat(daily(&c1, "a", "2026-10-25", "2026-10-31"), rpoRows(&c1, "a", 36*h, "2026-11-01", "2026-11-30")),
			den:  1, targets: map[string]want{"a": {30*24*h + 22*h, false}}},
		{name: "no point at all",
			rows: rpoRows(&c1, "a", 36*h, "2026-11-01", "2026-11-30"),
			den:  1, targets: map[string]want{"a": {30 * 24 * h, false}}},
		{name: "the last point stops before period end",
			rows: cat(daily(&c1, "a", "2026-10-31", "2026-11-27"), rpoRows(&c1, "a", 36*h, "2026-11-01", "2026-11-30")),
			den:  1, targets: map[string]want{"a": {4*24*h - 2*h, false}}},
		{name: "a new target is not penalised before its first point",
			rows: cat(daily(&c1, "a", "2026-11-20", "2026-11-30"), rpoRows(&c1, "a", 36*h, "2026-11-20", "2026-11-30")),
			num:  1, den: 1, targets: map[string]want{"a": {24 * h, true}}},
		{name: "the RPO at period end counts",
			rows: cat(daily(&c1, "a", "2026-10-31", "2026-11-30", "2026-11-10"), rpoRows(&c1, "a", 36*h, "2026-11-01", "2026-11-15"),
				rpoRows(&c1, "a", 72*h, "2026-11-16", "2026-11-30")),
			num: 1, den: 1, targets: map[string]want{"a": {48 * h, true}}},
		{name: "a target without a scheduled activation is not counted",
			rows: daily(&c1, "a", "2026-11-01", "2026-11-30")},
		{name: "a point before the lookback is not looked at",
			rows: cat(points(&c1, "a", "2026-07-01T02:00:00Z"), daily(&c1, "a", "2026-11-05", "2026-11-30"),
				rpoRows(&c1, "a", 36*h, "2026-11-01", "2026-11-30")),
			num: 1, den: 1, targets: map[string]want{"a": {24 * h, true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rolled := tc.rolled
			if rolled == nil {
				rolled = whole
			}
			got := RPOMet(fixture(rolled, tc.rows...), november, AllClusters)
			ratio(t, "rpo met", got.Ratio, tc.num, tc.den, CoverageFull)
			if len(got.Targets) != len(tc.targets) {
				t.Fatalf("targets %+v, want %v", got.Targets, tc.targets)
			}
			for _, r := range got.Targets {
				w := tc.targets[r.TargetID]
				if r.WorstGap != w.gap || r.Met != w.met {
					t.Errorf("%s: gap %v met %v, want %v %v", r.TargetID, r.WorstGap, r.Met, w.gap, w.met)
				}
			}
		})
	}
}

func restoreRow(day string, c *uuid.UUID, target, outcome string) Row {
	return row(day, c, MetricRestores, 1, "target_id", target, "outcome", outcome, "break_glass", "false")
}

func TestRestoreTested(t *testing.T) {
	covered := []Row{target("2026-11-30", &c1, "a", true), target("2026-11-30", &c1, "b", true), target("2026-11-30", &c2, "c", true),
		target("2026-11-30", &c2, "u", false)}
	for _, tc := range []struct {
		name     string
		data     *Data
		scope    Scope
		num, den int64
		cov      Coverage
	}{
		{name: "restored in the 90 days", data: fixture(whole, cat(covered, []Row{restoreRow("2026-10-15", &c1, "a", "succeeded")})...),
			scope: AllClusters, num: 1, den: 3, cov: CoverageFull},
		{name: "a failed restore is not a test", data: fixture(whole, cat(covered, []Row{restoreRow("2026-11-15", &c1, "b", "failed")})...),
			scope: AllClusters, den: 3, cov: CoverageFull},
		{name: "a restore before the 90 days", data: fixture(whole, cat(covered, []Row{restoreRow("2026-08-15", &c1, "a", "succeeded")})...),
			scope: AllClusters, den: 3, cov: CoverageFull},
		{name: "a target without a job is not counted", data: fixture(whole, cat(covered, []Row{restoreRow("2026-11-15", &c2, "u", "succeeded")})...),
			scope: AllClusters, den: 3, cov: CoverageFull},
		{name: "scoped", data: fixture(whole, cat(covered, []Row{restoreRow("2026-11-15", &c2, "c", "succeeded")})...),
			scope: ClusterScope(c2), num: 1, den: 1, cov: CoverageFull},
		{name: "restores rolled for part of the window",
			data:  fixture(only(map[string][]string{SourceRestores: {"2026-11-01..2026-11-30"}}), cat(covered, []Row{restoreRow("2026-11-15", &c1, "a", "succeeded")})...),
			scope: AllClusters, num: 1, den: 3, cov: CoveragePartial},
		{name: "no target snapshot", data: fixture(only(map[string][]string{SourceBackupTargets: nil})), scope: AllClusters, cov: CoverageNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ratio(t, "restore-tested", RestoreTested(tc.data, november, tc.scope), tc.num, tc.den, tc.cov)
		})
	}
}

func scenario(day, id, tier string, slo float64) Row {
	return row(day, nil, MetricScenario, slo, "scenario_id", id, "tier", tier)
}

func synth(day string, c *uuid.UUID, id, outcome string, n float64) Row {
	return row(day, c, MetricSyntheticRuns, n, "scenario_id", id, "outcome", outcome)
}

func TestAvailabilityAndSLO(t *testing.T) {
	tiers := []Row{scenario("2026-11-30", "s1", "customer_facing", 99.9), scenario("2026-11-30", "s2", "internal", 99.9),
		scenario("2026-11-30", "s3", "customer_facing", 99.95)}
	for _, tc := range []struct {
		name               string
		data               *Data
		scope              Scope
		num, den           int64
		cov                Coverage
		sloNum, sloDen     int64
		met                map[string]bool
		availabilityPeriod Period
	}{
		{name: "exactly on the SLO is met; internal scenarios are left out",
			data: fixture(whole, cat(tiers, []Row{synth("2026-11-03", &c1, "s1", "passed", 999), synth("2026-11-03", &c1, "s1", "failed", 1),
				synth("2026-11-03", &c1, "s2", "failed", 50)})...),
			scope: AllClusters, num: 999, den: 1000, cov: CoverageFull, sloNum: 1, sloDen: 1, met: map[string]bool{"s1": true, "s2": false}},
		{name: "below the SLO",
			data: fixture(whole, cat(tiers, []Row{synth("2026-11-03", &c1, "s1", "passed", 998), synth("2026-11-04", &c2, "s1", "failed", 2),
				synth("2026-11-03", &c1, "s3", "passed", 100)})...),
			scope: AllClusters, num: 1098, den: 1100, cov: CoverageFull, sloNum: 1, sloDen: 2, met: map[string]bool{"s1": false, "s3": true}},
		{name: "scoped to one cluster",
			data:  fixture(whole, cat(tiers, []Row{synth("2026-11-03", &c1, "s1", "passed", 998), synth("2026-11-04", &c2, "s1", "failed", 2)})...),
			scope: ClusterScope(c1), num: 998, den: 998, cov: CoverageFull, sloNum: 1, sloDen: 1, met: map[string]bool{"s1": true}},
		{name: "a back-filled period takes the tiers of the first snapshot",
			data: fixture(only(map[string][]string{SourceScenarios: {"2026-12-05"}}), scenario("2026-12-05", "s1", "customer_facing", 99),
				synth("2026-11-03", &c1, "s1", "passed", 99), synth("2026-11-03", &c1, "s1", "failed", 1)),
			scope: AllClusters, num: 99, den: 100, cov: CoverageFull, sloNum: 1, sloDen: 1, met: map[string]bool{"s1": true}},
		{name: "a scenario in no snapshot is left out",
			data:  fixture(whole, cat(tiers, []Row{synth("2026-11-03", &c1, "gone", "failed", 10)})...),
			scope: AllClusters, cov: CoverageFull, met: map[string]bool{}},
		{name: "no scenario snapshot at all",
			data:  fixture(only(map[string][]string{SourceScenarios: nil}), synth("2026-11-03", &c1, "s1", "passed", 1)),
			scope: AllClusters, cov: CoverageNone, met: map[string]bool{}},
		{name: "no synthetic data", data: fixture(only(map[string][]string{SourceSynthetic: nil}), tiers...),
			scope: AllClusters, cov: CoverageNone, met: map[string]bool{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ratio(t, "availability", Availability(tc.data, november, tc.scope), tc.num, tc.den, tc.cov)
			slo := SLOMet(tc.data, november, tc.scope)
			ratio(t, "slo met", slo.Ratio, tc.sloNum, tc.sloDen, tc.cov)
			got := map[string]bool{}
			for _, s := range slo.Scenarios {
				got[s.ScenarioID] = s.Met
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.met) {
				t.Errorf("met %v, want %v", got, tc.met)
			}
		})
	}
}

func TestCriticalCVEMTTR(t *testing.T) {
	resolved := func(day string, c *uuid.UUID, cve string, days float64) Row {
		return row(day, c, MetricCVEResolved, days*86400, "cve_id", cve)
	}
	for _, tc := range []struct {
		name string
		data *Data
		mean float64 // days
		n    int64
		cov  Coverage
	}{
		{name: "mean of the resolved", data: fixture(whole, resolved("2026-11-03", &c1, "CVE-1", 3), resolved("2026-11-20", &c2, "CVE-1", 5),
			resolved("2026-10-31", &c1, "CVE-2", 100)), mean: 4, n: 2, cov: CoverageFull},
		{name: "nothing resolved", data: fixture(whole), cov: CoverageFull},
		{name: "the first snapshot is in the period", data: fixture(only(map[string][]string{SourceCVEs: {"2026-11-01..2026-11-30"}}),
			resolved("2026-11-03", &c1, "CVE-1", 3)), mean: 3, n: 1, cov: CoveragePartial},
		{name: "no snapshot", data: fixture(only(map[string][]string{SourceCVEs: nil})), cov: CoverageNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CriticalCVEMTTR(tc.data, november, AllClusters)
			if got.N != tc.n || got.Coverage != tc.cov || math.Abs(got.Value-tc.mean*86400) > 1e-6 {
				t.Errorf("%+v, want mean %v d over %d, %s", got, tc.mean, tc.n, tc.cov)
			}
		})
	}
}

func TestFixableCriticals(t *testing.T) {
	open := func(day string, c *uuid.UUID, cve, fixable string) Row {
		return row(day, c, MetricCVEOpen, 1.7e9, "cve_id", cve, "fixable", fixable)
	}
	rows := []Row{open("2026-11-30", &c1, "CVE-1", "true"), open("2026-11-30", &c2, "CVE-1", "true"), open("2026-11-30", &c2, "CVE-2", "true"),
		open("2026-11-30", &c1, "CVE-3", "false"), open("2026-11-29", &c1, "CVE-4", "true")}
	for _, tc := range []struct {
		name  string
		data  *Data
		scope Scope
		n     int64
		cov   Coverage
	}{
		{name: "distinct over the clusters, at period end", data: fixture(whole, rows...), scope: AllClusters, n: 2, cov: CoverageFull},
		{name: "scoped", data: fixture(whole, rows...), scope: ClusterScope(c1), n: 1, cov: CoverageFull},
		{name: "no snapshot", data: fixture(only(map[string][]string{SourceCVEs: nil}), rows...), scope: AllClusters, cov: CoverageNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := FixableCriticals(tc.data, november, tc.scope); got.N != tc.n || got.Coverage != tc.cov {
				t.Errorf("%+v, want %d %s", got, tc.n, tc.cov)
			}
		})
	}
}

func TestPolicyViolations(t *testing.T) {
	rows := []Row{row("2026-11-29", &c1, MetricPolicyViolations, 9), row("2026-11-30", &c1, MetricPolicyViolations, 4),
		row("2026-11-30", &c2, MetricPolicyViolations, 3)}
	for _, tc := range []struct {
		name string
		data *Data
		n    int64
		cov  Coverage
	}{
		{name: "open at period end", data: fixture(whole, rows...), n: 7, cov: CoverageFull},
		{name: "none open (a rolled day without rows)", data: fixture(whole), cov: CoverageFull},
		{name: "rolled up to the 29th", data: fixture(only(map[string][]string{SourceKyverno: {"2026-11-01..2026-11-29"}}), rows...), n: 9, cov: CoveragePartial},
		{name: "no data", data: fixture(only(map[string][]string{SourceKyverno: nil}), rows...), cov: CoverageNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PolicyViolations(tc.data, november, AllClusters); got.N != tc.n || got.Coverage != tc.cov {
				t.Errorf("%+v, want %d %s", got, tc.n, tc.cov)
			}
		})
	}
}

func TestCISScore(t *testing.T) {
	for _, tc := range []struct {
		name string
		data *Data
		mean float64
		n    int64
		cov  Coverage
	}{
		{name: "the latest run of each cluster", data: fixture(whole, row("2026-11-05", &c1, MetricCISScore, 60), row("2026-11-20", &c1, MetricCISScore, 90),
			row("2026-11-10", &c2, MetricCISScore, 70), row("2026-12-01", &c2, MetricCISScore, 10)), mean: 80, n: 2, cov: CoverageFull},
		{name: "no run in the period", data: fixture(whole, row("2026-10-20", &c1, MetricCISScore, 90)), cov: CoverageFull},
		{name: "no data", data: fixture(only(map[string][]string{SourceKubeBench: nil})), cov: CoverageNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CISScore(tc.data, november, AllClusters)
			if got.N != tc.n || got.Coverage != tc.cov || got.Value != tc.mean {
				t.Errorf("%+v, want %v over %d, %s", got, tc.mean, tc.n, tc.cov)
			}
		})
	}
}

func TestSecretChangesApproved(t *testing.T) {
	change := func(day, kind string, n float64) Row { return row(day, &c1, MetricSecretChanges, n, "kind", kind) }
	for _, tc := range []struct {
		name                string
		data                *Data
		num, den            int64
		cov                 Coverage
		approved, unap, out int64
	}{
		{name: "changes outside Olympos count against", data: fixture(whole, change("2026-11-02", "approved", 8), change("2026-11-09", "outside", 2)),
			num: 8, den: 10, cov: CoverageFull, approved: 8, out: 2},
		{name: "an unapproved applied change", data: fixture(whole, change("2026-11-02", "approved", 3), change("2026-11-02", "unapproved", 1)),
			num: 3, den: 4, cov: CoverageFull, approved: 3, unap: 1},
		{name: "no changes", data: fixture(whole), cov: CoverageFull},
		{name: "no data", data: fixture(only(map[string][]string{SourceSecretChanges: nil})), cov: CoverageNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := SecretChangesApproved(tc.data, november, AllClusters)
			ratio(t, "approved", got.Ratio, tc.num, tc.den, tc.cov)
			if got.Approved != tc.approved || got.Unapproved != tc.unap || got.Outside != tc.out {
				t.Errorf("counts %+v", got)
			}
		})
	}
}

func TestAccessReview(t *testing.T) {
	rows := []Row{row("2026-11-03", nil, MetricGrantsAdded, 2), row("2026-11-20", nil, MetricGrantsAdded, 1), row("2026-11-21", nil, MetricGrantsRemoved, 1),
		row("2026-11-29", nil, MetricPrincipalsActive, 9), row("2026-11-30", nil, MetricPrincipalsActive, 8),
		row("2026-11-30", nil, MetricGrantsStale, 2), row("2026-11-30", nil, MetricGuestApprovers, 1)}
	n := func(c Count) string { return fmt.Sprintf("%d %s", c.N, c.Coverage) }
	for _, tc := range []struct {
		name                                  string
		data                                  *Data
		scope                                 Scope
		active, added, removed, stale, guests string
	}{
		{name: "the whole install", data: fixture(whole, rows...), scope: AllClusters,
			active: "8 full", added: "3 full", removed: "1 full", stale: "2 full", guests: "1 full"},
		{name: "a cluster scope has no grants", data: fixture(whole, rows...), scope: ClusterScope(c1),
			active: "0 none", added: "0 none", removed: "0 none", stale: "0 none", guests: "0 none"},
		{name: "grants back-filled, no state snapshot", data: fixture(only(map[string][]string{SourceAccess: nil}), rows...), scope: AllClusters,
			active: "8 full", added: "3 full", removed: "1 full", stale: "0 none", guests: "0 none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := AccessReview(tc.data, november, tc.scope)
			got := []string{n(a.PrincipalsActive), n(a.GrantsAdded), n(a.GrantsRemoved), n(a.StaleGrants), n(a.GuestApprovers)}
			want := []string{tc.active, tc.added, tc.removed, tc.stale, tc.guests}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("%v, want %v", got, want)
			}
		})
	}
}

func TestRuntimeIncidents(t *testing.T) {
	opened := func(day, sev string, n float64) Row { return row(day, &c1, MetricIncidentsOpened, n, "severity", sev) }
	ack := func(day, id string, s float64) Row {
		return row(day, &c1, MetricAckSeconds, s, "incident_id", id, "severity", "high")
	}
	for _, tc := range []struct {
		name   string
		data   *Data
		opened string
		total  int64
		median time.Duration
		acked  int64
		cov    Coverage
	}{
		{name: "by severity, odd median", data: fixture(whole, opened("2026-11-02", "critical", 1), opened("2026-11-03", "high", 2),
			opened("2026-10-30", "low", 5), ack("2026-11-02", "i1", 60), ack("2026-11-03", "i2", 600), ack("2026-11-04", "i3", 120)),
			opened: "map[critical:1 high:2]", total: 3, median: 2 * time.Minute, acked: 3, cov: CoverageFull},
		{name: "even median", data: fixture(whole, ack("2026-11-02", "i1", 60), ack("2026-11-03", "i2", 180)),
			opened: "map[]", median: 2 * time.Minute, acked: 2, cov: CoverageFull},
		{name: "no incidents", data: fixture(whole), opened: "map[]", cov: CoverageFull},
		{name: "no data", data: fixture(only(map[string][]string{SourceRuntime: nil})), opened: "map[]", cov: CoverageNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := RuntimeIncidents(tc.data, november, AllClusters)
			if fmt.Sprint(got.Opened) != tc.opened || got.Total != tc.total || got.MedianTTA != tc.median || got.Acknowledged != tc.acked || got.Coverage != tc.cov {
				t.Errorf("%+v", got)
			}
		})
	}
}

func TestEOL(t *testing.T) {
	c3 := uuid.MustParse("00000000-0000-0000-0000-0000000000c3")
	rows := []Row{row("2026-11-30", &c1, MetricK8sMinor, 30), row("2026-11-30", &c2, MetricK8sMinor, 35), row("2026-11-30", &c3, MetricK8sMinor, 36)}
	ids := func(vs []ClusterVersion) []uuid.UUID {
		out := []uuid.UUID{}
		for _, v := range vs {
			out = append(out, v.ClusterID)
		}
		return out
	}
	for _, tc := range []struct {
		name       string
		data       *Data
		past, soon []uuid.UUID
		clusters   int64
		cov        Coverage
	}{
		// 1.30 ended 2025-06-28; 1.35 ends 2027-02-28, within 90 days of
		// 2026-12-01; 1.36 ends 2027-06-28.
		{name: "past and within 90 days", data: fixture(whole, rows...), past: []uuid.UUID{c1}, soon: []uuid.UUID{c2}, clusters: 3, cov: CoverageFull},
		{name: "no snapshot", data: fixture(only(map[string][]string{SourcePlatform: nil}), rows...), past: []uuid.UUID{}, soon: []uuid.UUID{}, cov: CoverageNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EOL(tc.data, november, AllClusters)
			if fmt.Sprint(ids(got.PastEOL)) != fmt.Sprint(tc.past) || fmt.Sprint(ids(got.EOLSoon)) != fmt.Sprint(tc.soon) ||
				got.Clusters != tc.clusters || got.Coverage != tc.cov {
				t.Errorf("%+v", got)
			}
		})
	}
}

func TestTeams(t *testing.T) {
	c3 := uuid.MustParse("00000000-0000-0000-0000-0000000000c3")
	teams := Teams(map[uuid.UUID]map[string]string{c1: {"team": "payments"}, c2: {"team": "payments", "env": "prod"}, c3: {}})
	if len(teams) != 2 || !teams["payments"].Clusters[c1] || !teams["payments"].Clusters[c2] || !teams[Unassigned].Clusters[c3] || teams["payments"].All {
		t.Fatalf("%+v", teams)
	}
	// A team's metrics are the metrics of its clusters.
	data := fixture(whole, runs("2026-11-02", &c1, "succeeded", 1), runs("2026-11-02", &c3, "failed", 1))
	if got := BackupRunSuccess(data, november, teams["payments"]); got.Num != 1 || got.Den != 1 {
		t.Fatalf("payments %+v", got)
	}
	if got := BackupRunSuccess(data, november, teams[Unassigned]); got.Num != 0 || got.Den != 1 {
		t.Fatalf("unassigned %+v", got)
	}
}
