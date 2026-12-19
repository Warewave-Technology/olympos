// Package reports holds scheduled reports (docs/design/scheduled-reports.md,
// issue #105): the nightly rollup of the raw tables into metrics_daily
// (rollup.go, sources.go), the metric definitions of spec §5 over it (this
// file), the scheduler that makes a run per period (period.go, scheduler.go),
// the snapshot it collects (collect.go, snapshot.go), the rules that turn a
// snapshot into status, lead sentence and Top actions (summary.go), and the
// HTML rendered from the snapshot alone (render.go, templates/).
package reports

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Warewave-Technology/olympos/internal/inventory"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The metrics of metrics_daily. Dimension values are strings. A state metric
// is a snapshot taken once a day, the others count what happened that day.
const (
	// Scheduled activations of a job by outcome (succeeded, partial, failed,
	// missed); dims target_id, job_id, engine, outcome.
	MetricBackupRuns = "backup.runs"
	// A target's recovery points of the day (successful scheduled or manual
	// runs): the first and last as Unix seconds, and the longest gap between
	// two of them in seconds; dims target_id.
	MetricPointFirst  = "backup.point_first"
	MetricPointLast   = "backup.point_last"
	MetricPointMaxGap = "backup.point_max_gap"
	// The target RPO in seconds on a day the target's jobs had a scheduled
	// activation (the smallest of them); dims target_id.
	MetricTargetRPO = "backup.target_rpo"
	// Finished restores from a target's backups; dims target_id (the backup's
	// target, not the one restored into), outcome, break_glass.
	MetricRestores = "backup.restores"
	// State: 1 for a discovered target with an enabled job, 0 without;
	// dims target_id, engine.
	MetricTarget = "backup.target"
	// Counted synthetic runs; dims scenario_id, outcome (passed, failed).
	MetricSyntheticRuns = "synthetic.runs"
	// State, for the whole install: a scenario's SLO target in percent;
	// dims scenario_id, tier.
	MetricScenario = "synthetic.scenario"
	// State: an open critical CVE in a running image of the cluster, valued
	// at when it was first seen (Unix seconds); dims cve_id, fixable.
	MetricCVEOpen = "cve.critical_open"
	// A critical CVE gone from the cluster's running images since the
	// previous snapshot, valued at the seconds it was open; dims cve_id.
	MetricCVEResolved = "cve.critical_resolved"
	// Kyverno failures open at the end of the day.
	MetricPolicyViolations = "policy.violations_open"
	// The kube-bench score (0–100) of the cluster's last run of the day.
	MetricCISScore = "cis.score"
	// Applied secret changes; dims kind: approved (a change request with a
	// second-person approval), unapproved (applied without one, which should
	// be impossible), outside (a version written outside Olympos).
	MetricSecretChanges = "secrets.changes"
	// Grants, for the whole install: added and removed that day, principals
	// with an active grant at the end of the day, and (state) stale grants
	// and guests with an approver role.
	MetricGrantsAdded      = "access.grants_added"
	MetricGrantsRemoved    = "access.grants_removed"
	MetricPrincipalsActive = "access.principals_active"
	MetricGrantsStale      = "access.grants_stale"
	MetricGuestApprovers   = "access.guest_approvers"
	// Runtime incidents opened that day; dims severity.
	MetricIncidentsOpened = "runtime.incidents_opened"
	// An incident's time to acknowledge in seconds, on the day it was
	// acknowledged (or resolved by a person without an acknowledgement);
	// dims incident_id, severity.
	MetricAckSeconds = "runtime.ack_seconds"
	// State: the Kubernetes minor version of the cluster's API server.
	MetricK8sMinor = "platform.k8s_minor"
)

const (
	day = 24 * time.Hour
	// Lookback is how far before a period Load reads: the 90 days of
	// Restore-tested, and a target's last recovery point before the period.
	Lookback = 100 * day
	// RestoreWindow is the window of Restore-tested (90 d).
	RestoreWindow = 90 * day
	// EOLWarning is the horizon of "EOL within 90 days".
	EOLWarning = 90 * day
)

// Period is a report period of whole UTC days, End exclusive.
type Period struct{ Start, End time.Time }

// Days builds the period of n days starting on the UTC day of start.
func Days(start time.Time, n int) Period {
	s := Day(start)
	return Period{Start: s, End: s.AddDate(0, 0, n)}
}

// Day is the UTC day of t, at midnight.
func Day(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// Scope is the clusters a report covers. Rows of the whole install (no
// cluster: grants) are only in an All scope.
type Scope struct {
	All      bool
	Clusters map[uuid.UUID]bool
}

// AllClusters is the scope of every cluster.
var AllClusters = Scope{All: true}

// ClusterScope is the scope of the given clusters.
func ClusterScope(ids ...uuid.UUID) Scope {
	s := Scope{Clusters: map[uuid.UUID]bool{}}
	for _, id := range ids {
		s.Clusters[id] = true
	}
	return s
}

func (s Scope) has(c *uuid.UUID) bool {
	if c == nil {
		return s.All
	}
	return s.All || s.Clusters[*c]
}

// TeamLabel is the cluster label that names the owning team (decision 14:
// the cluster's label only; namespace labels are not reported by the agent).
const TeamLabel = "team"

// Unassigned is the team of a cluster without a team label.
const Unassigned = "Unassigned"

// Teams groups clusters by their team label, for per-team results: Compute
// with each team's scope.
func Teams(labels map[uuid.UUID]map[string]string) map[string]Scope {
	out := map[string]Scope{}
	for id, l := range labels {
		team := l[TeamLabel]
		if team == "" {
			team = Unassigned
		}
		s, ok := out[team]
		if !ok {
			s = Scope{Clusters: map[uuid.UUID]bool{}}
			out[team] = s
		}
		s.Clusters[id] = true
	}
	return out
}

// Row is a metrics_daily row.
type Row struct {
	Day     time.Time
	Cluster *uuid.UUID
	Metric  string
	Value   float64
	Dims    map[string]string
}

// Data is what a period's metrics are computed from: the rows of the period
// and of the Lookback before it, the scenario snapshot that gives the tiers
// (scenarioDay), and the days each source rolled up. A day a source did not
// roll up has no data; a rolled day without rows is zero.
type Data struct {
	Rows   []Row
	Rolled map[string]map[time.Time]bool
}

// Filter is what Load reads, in SQL: what a report reads in Go must not
// cost memory for rows it would skip (an install's metrics_daily outside the
// scope can be millions of rows).
type Filter struct {
	// Scope: the rows of its clusters; for All, also the install's (no
	// cluster). The scenario snapshot, install-wide, is read for every
	// scope: it only gives tiers and SLO targets.
	Scope Scope
	// Metrics are the metrics read; nil reads them all but the cloud ones
	// (cloud.*), which Load never reads: a report reads the cloud cost as
	// sums over the subscriptions of its scope (cloud.go).
	Metrics []string
	// StatePeriods, when set, are the only periods whose open critical CVEs
	// are read: the snapshot of each one's end (stateDay). The CVE snapshot
	// has a row per open CVE, cluster and day, so the days in between are
	// most of metrics_daily.
	StatePeriods []Period
}

// AllRows is the Filter of every row.
var AllRows = Filter{Scope: AllClusters}

// Load reads the Data of p.
func Load(ctx context.Context, q store.Querier, p Period, f Filter) (*Data, error) {
	d := &Data{Rolled: map[string]map[time.Time]bool{}}
	rows, err := q.Query(ctx, `SELECT source, day FROM metrics_rollups`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var src string
		var dd time.Time
		if err := rows.Scan(&src, &dd); err != nil {
			rows.Close()
			return nil, err
		}
		d.mark(src, dd)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	scen, _ := d.scenarioDay(p)
	clusters := []uuid.UUID{}
	for id := range f.Scope.Clusters {
		clusters = append(clusters, id)
	}
	var cveDays []pgtype.Date // nil: every day
	if f.StatePeriods != nil {
		cveDays = []pgtype.Date{}
		for _, sp := range f.StatePeriods {
			if at, cov := d.stateDay(SourceCVEs, sp); cov != CoverageNone {
				cveDays = append(cveDays, date(at))
			}
		}
	}
	rows, err = q.Query(ctx, `SELECT day, cluster_id, metric, value::float8, dims FROM metrics_daily
		WHERE ((day >= $1 AND day < $2) OR (metric = $4 AND day = $3))
		  AND ($5::text[] IS NULL OR metric = ANY($5)) AND metric NOT LIKE 'cloud.%'
		  AND ($6 OR cluster_id = ANY($7) OR (cluster_id IS NULL AND metric = $4))
		  AND ($9::date[] IS NULL OR metric <> $8 OR day = ANY($9))`,
		date(p.Start.Add(-Lookback)), date(p.End), date(scen), MetricScenario,
		f.Metrics, f.Scope.All, clusters, MetricCVEOpen, cveDays)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r Row
		var dims []byte
		if err := rows.Scan(&r.Day, &r.Cluster, &r.Metric, &r.Value, &dims); err != nil {
			return nil, err
		}
		r.Day = Day(r.Day)
		if err := json.Unmarshal(dims, &r.Dims); err != nil {
			return nil, fmt.Errorf("metrics_daily dims: %w", err)
		}
		d.Rows = append(d.Rows, r)
	}
	return d, rows.Err()
}

func date(t time.Time) pgtype.Date { return pgtype.Date{Time: Day(t), Valid: !t.IsZero()} }

func (d *Data) mark(source string, dd time.Time) {
	if d.Rolled[source] == nil {
		d.Rolled[source] = map[time.Time]bool{}
	}
	d.Rolled[source][Day(dd)] = true
}

// each calls f for the rows of metric in scope on the days [from, to).
func (d *Data) each(metric string, s Scope, from, to time.Time, f func(Row)) {
	for _, r := range d.Rows {
		if r.Metric == metric && !r.Day.Before(from) && r.Day.Before(to) && s.has(r.Cluster) {
			f(r)
		}
	}
}

// Coverage says how much of a window a source rolled up.
type Coverage string

const (
	// CoverageFull: every day of the window has data.
	CoverageFull Coverage = "full"
	// CoveragePartial: some days have data, or a snapshot is from before the
	// period's last day. The value is computed from what there is.
	CoveragePartial Coverage = "partial"
	// CoverageNone: no data. The value means nothing: show "no data", never
	// zero.
	CoverageNone Coverage = "none"
)

// coverage is how many days of [from, to) source rolled up.
func (d *Data) coverage(source string, from, to time.Time) Coverage {
	n, of := 0, 0
	for t := from; t.Before(to); t = t.Add(day) {
		of++
		if d.Rolled[source][t] {
			n++
		}
	}
	switch {
	case n == 0:
		return CoverageNone
	case n == of:
		return CoverageFull
	}
	return CoveragePartial
}

func worst(cs ...Coverage) Coverage {
	out := CoverageFull
	for _, c := range cs {
		if c == CoverageNone {
			return CoverageNone
		}
		if c == CoveragePartial {
			out = CoveragePartial
		}
	}
	return out
}

// stateDay is the last day of p that source took a snapshot of: the state
// "at period end" (spec §5). Partial when it is not the period's last day.
func (d *Data) stateDay(source string, p Period) (time.Time, Coverage) {
	for t := p.End.Add(-day); !t.Before(p.Start); t = t.Add(-day) {
		if d.Rolled[source][t] {
			if t.Equal(p.End.Add(-day)) {
				return t, CoverageFull
			}
			return t, CoveragePartial
		}
	}
	return time.Time{}, CoverageNone
}

// scenarioDay is the scenario snapshot that gives the tiers and SLO targets
// of p: the last one before p ends, else (a back-filled period) the first
// one. ok is false when there is none.
func (d *Data) scenarioDay(p Period) (time.Time, bool) {
	var before, after time.Time
	for t := range d.Rolled[SourceScenarios] {
		if t.Before(p.End) {
			if t.After(before) {
				before = t
			}
		} else if after.IsZero() || t.Before(after) {
			after = t
		}
	}
	if !before.IsZero() {
		return before, true
	}
	return after, !after.IsZero()
}

// Ratio is Num out of Den.
type Ratio struct {
	Num, Den int64
	Coverage Coverage
	// At is the day of the snapshot a state metric is from.
	At time.Time
}

// Value is Num/Den; false when there is no data or nothing to count.
func (r Ratio) Value() (float64, bool) {
	if r.Coverage == CoverageNone || r.Den == 0 {
		return 0, false
	}
	return float64(r.Num) / float64(r.Den), true
}

// Count is a number of things.
type Count struct {
	N        int64
	Coverage Coverage
	// At is the day of the snapshot a state metric is from.
	At time.Time
}

// Mean is the mean of N values; Value means nothing when N is 0.
type Mean struct {
	Value    float64
	N        int64
	Coverage Coverage
}

// RunSuccess is Backup run success: succeeded ÷ (succeeded + partial +
// failed + missed) scheduled activations in the period. An activation counts
// once, with the outcome of its last attempt (retries after an agent
// disconnect are attempts); one still running counts once it ends. Dry runs
// and manual runs are not scheduled activations; repairs of a partial run
// complete its copies but leave its outcome partial.
type RunSuccess struct {
	Ratio
	Succeeded, Partial, Failed, Missed int64
}

// BackupRunSuccess computes RunSuccess.
func BackupRunSuccess(d *Data, p Period, s Scope) RunSuccess {
	var r RunSuccess
	r.Coverage = d.coverage(SourceBackupRuns, p.Start, p.End)
	d.each(MetricBackupRuns, s, p.Start, p.End, func(x Row) {
		n := int64(x.Value)
		switch x.Dims["outcome"] {
		case "succeeded":
			r.Succeeded += n
		case "partial":
			r.Partial += n
		case "failed":
			r.Failed += n
		case "missed":
			r.Missed += n
		}
	})
	r.Num, r.Den = r.Succeeded, r.Succeeded+r.Partial+r.Failed+r.Missed
	return r
}

// coveredTargets reads a backup_targets snapshot: target → covered.
func (d *Data) coveredTargets(at time.Time, s Scope) map[string]bool {
	out := map[string]bool{}
	d.each(MetricTarget, s, at, at.Add(day), func(x Row) { out[x.Dims["target_id"]] = x.Value > 0 })
	return out
}

// BackupCoverage is Coverage: discovered backup targets (not gone) with at
// least one enabled job ÷ all discovered targets, at period end.
func BackupCoverage(d *Data, p Period, s Scope) Ratio {
	at, c := d.stateDay(SourceBackupTargets, p)
	r := Ratio{Coverage: c, At: at}
	if c == CoverageNone {
		return r
	}
	for _, covered := range d.coveredTargets(at, s) {
		r.Den++
		if covered {
			r.Num++
		}
	}
	return r
}

// TargetRPO is one target's RPO result.
type TargetRPO struct {
	TargetID  string
	ClusterID uuid.UUID
	RPO       time.Duration
	// WorstGap is the longest time without a recovery point that the period
	// saw: between two points, from the last point before the period to the
	// first in it, and from the last point to the period's end.
	WorstGap time.Duration
	Met      bool
}

// RPO is RPO met: targets whose longest gap between consecutive successful
// copies (any destination) during the period ≤ their target RPO, out of the
// targets with a scheduled activation in the period. A recovery point is a
// successful (or partial: some copy succeeded) scheduled or manual run, at
// the time it started; a repair writes copies of the same dump, not a new
// point. A target with no point in the period has a gap of the whole period.
// The point before the period is looked for in the Lookback; a target with
// none is not penalised for the time before its first point.
type RPO struct {
	Ratio
	Targets []TargetRPO // by target ID
}

type dayPoints struct {
	day         time.Time
	first, last time.Time
	maxGap      time.Duration
}

// RPOMet computes RPO.
func RPOMet(d *Data, p Period, s Scope) RPO {
	out := RPO{Ratio: Ratio{Coverage: d.coverage(SourceBackupRuns, p.Start, p.End)}}
	type tgt struct {
		cluster uuid.UUID
		rpoDay  time.Time
		rpo     time.Duration
		days    map[time.Time]*dayPoints
	}
	ts := map[string]*tgt{}
	get := func(x Row) *tgt {
		t := ts[x.Dims["target_id"]]
		if t == nil {
			t = &tgt{cluster: *x.Cluster, days: map[time.Time]*dayPoints{}}
			ts[x.Dims["target_id"]] = t
		}
		return t
	}
	d.each(MetricTargetRPO, s, p.Start, p.End, func(x Row) {
		if t := get(x); !x.Day.Before(t.rpoDay) {
			t.rpoDay, t.rpo = x.Day, time.Duration(x.Value)*time.Second
		}
	})
	for _, m := range []string{MetricPointFirst, MetricPointLast, MetricPointMaxGap} {
		d.each(m, s, p.Start.Add(-Lookback), p.End, func(x Row) {
			t := ts[x.Dims["target_id"]]
			if t == nil {
				return // no scheduled activation in the period
			}
			dp := t.days[x.Day]
			if dp == nil {
				dp = &dayPoints{day: x.Day}
				t.days[x.Day] = dp
			}
			switch m {
			case MetricPointFirst:
				dp.first = time.Unix(int64(x.Value), 0).UTC()
			case MetricPointLast:
				dp.last = time.Unix(int64(x.Value), 0).UTC()
			case MetricPointMaxGap:
				dp.maxGap = time.Duration(x.Value) * time.Second
			}
		})
	}
	for id, t := range ts {
		days := make([]*dayPoints, 0, len(t.days))
		for _, dp := range t.days {
			days = append(days, dp)
		}
		sort.Slice(days, func(i, j int) bool { return days[i].day.Before(days[j].day) })
		var cursor time.Time // the latest point so far
		var gap time.Duration
		for _, dp := range days {
			if dp.day.Before(p.Start) {
				cursor = dp.last
				continue
			}
			if !cursor.IsZero() {
				gap = max(gap, dp.first.Sub(cursor))
			}
			gap = max(gap, dp.maxGap)
			cursor = dp.last
		}
		if cursor.IsZero() {
			gap = p.End.Sub(p.Start)
		} else {
			gap = max(gap, p.End.Sub(cursor))
		}
		r := TargetRPO{TargetID: id, ClusterID: t.cluster, RPO: t.rpo, WorstGap: gap, Met: gap <= t.rpo}
		out.Targets = append(out.Targets, r)
		out.Den++
		if r.Met {
			out.Num++
		}
	}
	sort.Slice(out.Targets, func(i, j int) bool { return out.Targets[i].TargetID < out.Targets[j].TargetID })
	return out
}

// RestoreTested is Restore-tested (90 d): the targets covered at period end
// with at least one successful restore from one of their backups (into any
// target) in the 90 days before period end, out of the targets covered at
// period end.
func RestoreTested(d *Data, p Period, s Scope) Ratio {
	at, c := d.stateDay(SourceBackupTargets, p)
	from := p.End.Add(-RestoreWindow)
	r := Ratio{Coverage: worst(c, d.coverage(SourceRestores, from, p.End)), At: at}
	if c == CoverageNone {
		return r
	}
	restored := map[string]bool{}
	d.each(MetricRestores, s, from, p.End, func(x Row) {
		if x.Dims["outcome"] == "succeeded" && x.Value > 0 {
			restored[x.Dims["target_id"]] = true
		}
	})
	for id, covered := range d.coveredTargets(at, s) {
		if covered {
			r.Den++
			if restored[id] {
				r.Num++
			}
		}
	}
	return r
}

type scenarioInfo struct {
	tier string
	slo  float64
}

// scenarios reads the scenario snapshot of p.
func (d *Data) scenarios(p Period) (map[string]scenarioInfo, bool) {
	at, ok := d.scenarioDay(p)
	if !ok {
		return nil, false
	}
	out := map[string]scenarioInfo{}
	d.each(MetricScenario, AllClusters, at, at.Add(day), func(x Row) {
		out[x.Dims["scenario_id"]] = scenarioInfo{tier: x.Dims["tier"], slo: x.Value}
	})
	return out, true
}

// ScenarioSLO is one scenario's SLO result.
type ScenarioSLO struct {
	ScenarioID     string
	Tier           string
	SLO            float64 // percent
	Passed, Failed int64
	Met            bool
}

// SLO is SLO met: the customer-facing scenarios whose availability (passed
// ÷ (passed + failed) runs, over the scope's clusters) is at least their SLO
// target, out of those with runs in the period. Scenarios lists every
// scenario with runs, internal ones too.
type SLO struct {
	Ratio
	Scenarios []ScenarioSLO // by scenario ID
}

// availability counts the passed and failed runs of each scenario in p.
func (d *Data) availability(p Period, s Scope) map[string]*ScenarioSLO {
	out := map[string]*ScenarioSLO{}
	d.each(MetricSyntheticRuns, s, p.Start, p.End, func(x Row) {
		id := x.Dims["scenario_id"]
		sc := out[id]
		if sc == nil {
			sc = &ScenarioSLO{ScenarioID: id}
			out[id] = sc
		}
		switch x.Dims["outcome"] {
		case "passed":
			sc.Passed += int64(x.Value)
		case "failed":
			sc.Failed += int64(x.Value)
		}
	})
	return out
}

// Availability is passed ÷ (passed + failed) runs of customer-facing
// scenarios in the period. Probe-offline and skipped runs are never counted
// (synthetic_hourly leaves them out), nor are the runs of a scenario that is
// in no snapshot (deleted before the rollup started): its tier is unknown.
// The tiers are those of the last scenario snapshot of the period, or of the
// first snapshot for a back-filled period.
func Availability(d *Data, p Period, s Scope) Ratio {
	r := Ratio{Coverage: d.coverage(SourceSynthetic, p.Start, p.End)}
	info, ok := d.scenarios(p)
	if !ok {
		r.Coverage = CoverageNone
		return r
	}
	for id, sc := range d.availability(p, s) {
		if info[id].tier == "customer_facing" {
			r.Num += sc.Passed
			r.Den += sc.Passed + sc.Failed
		}
	}
	return r
}

// SLOMet computes SLO.
func SLOMet(d *Data, p Period, s Scope) SLO {
	out := SLO{Ratio: Ratio{Coverage: d.coverage(SourceSynthetic, p.Start, p.End)}}
	info, ok := d.scenarios(p)
	if !ok {
		out.Coverage = CoverageNone
		return out
	}
	for id, sc := range d.availability(p, s) {
		in, known := info[id]
		total := sc.Passed + sc.Failed
		if !known || total == 0 {
			continue
		}
		sc.Tier, sc.SLO = in.tier, in.slo
		// In thousandths of a percent, as slo_target is stored: no float
		// rounding decides a met SLO.
		sc.Met = sc.Passed*100_000 >= int64(math.Round(in.slo*1000))*total
		out.Scenarios = append(out.Scenarios, *sc)
		if sc.Tier == "customer_facing" {
			out.Den++
			if sc.Met {
				out.Num++
			}
		}
	}
	sort.Slice(out.Scenarios, func(i, j int) bool { return out.Scenarios[i].ScenarioID < out.Scenarios[j].ScenarioID })
	return out
}

// CriticalCVEMTTR is Critical CVE MTTR in seconds: the mean of (resolved −
// first seen) of the critical CVEs in running images resolved during the
// period, per cluster: resolved is the first snapshot in which no running
// image of the cluster has it. A resolution is found by comparing a snapshot
// with the one before, so the day before the period needs a snapshot too.
func CriticalCVEMTTR(d *Data, p Period, s Scope) Mean {
	m := Mean{Coverage: d.coverage(SourceCVEs, p.Start.Add(-day), p.End)}
	var sum float64
	d.each(MetricCVEResolved, s, p.Start, p.End, func(x Row) {
		sum += x.Value
		m.N++
	})
	if m.N > 0 {
		m.Value = sum / float64(m.N)
	}
	return m
}

// FixableCriticals is the number of distinct open critical CVEs with a fixed
// version available in a running image of the scope, at period end.
func FixableCriticals(d *Data, p Period, s Scope) Count {
	at, c := d.stateDay(SourceCVEs, p)
	out := Count{Coverage: c, At: at}
	if c == CoverageNone {
		return out
	}
	seen := map[string]bool{}
	d.each(MetricCVEOpen, s, at, at.Add(day), func(x Row) {
		if x.Dims["fixable"] == "true" && !seen[x.Dims["cve_id"]] {
			seen[x.Dims["cve_id"]] = true
			out.N++
		}
	})
	return out
}

// PolicyViolations is the number of open Kyverno failures at period end.
func PolicyViolations(d *Data, p Period, s Scope) Count {
	at, c := d.stateDay(SourceKyverno, p)
	out := Count{Coverage: c, At: at}
	if c == CoverageNone {
		return out
	}
	d.each(MetricPolicyViolations, s, at, at.Add(day), func(x Row) { out.N += int64(x.Value) })
	return out
}

// ClusterScore is a cluster's kube-bench score.
type ClusterScore struct {
	ClusterID uuid.UUID
	Score     float64
	Day       time.Time
}

// CIS is CIS score: the mean kube-bench score (decision 3) of the latest
// run per cluster in the period. Clusters without a run in the period are
// left out.
type CIS struct {
	Mean
	Clusters []ClusterScore // by cluster ID
}

// CISScore computes CIS.
func CISScore(d *Data, p Period, s Scope) CIS {
	out := CIS{Mean: Mean{Coverage: d.coverage(SourceKubeBench, p.Start, p.End)}}
	latest := map[uuid.UUID]ClusterScore{}
	d.each(MetricCISScore, s, p.Start, p.End, func(x Row) {
		if cur, ok := latest[*x.Cluster]; !ok || x.Day.After(cur.Day) {
			latest[*x.Cluster] = ClusterScore{ClusterID: *x.Cluster, Score: x.Value, Day: x.Day}
		}
	})
	var sum float64
	for _, c := range latest {
		out.Clusters = append(out.Clusters, c)
		sum += c.Score
	}
	sort.Slice(out.Clusters, func(i, j int) bool { return out.Clusters[i].ClusterID.String() < out.Clusters[j].ClusterID.String() })
	out.N = int64(len(out.Clusters))
	if out.N > 0 {
		out.Value = sum / float64(out.N)
	}
	return out
}

// SecretChanges is Secret changes approved: applied change requests with a
// second-person approval ÷ all applied changes, those made outside Olympos
// (each version found by drift detection) included.
type SecretChanges struct {
	Ratio
	Approved, Unapproved, Outside int64
}

// SecretChangesApproved computes SecretChanges.
func SecretChangesApproved(d *Data, p Period, s Scope) SecretChanges {
	var r SecretChanges
	r.Coverage = d.coverage(SourceSecretChanges, p.Start, p.End)
	d.each(MetricSecretChanges, s, p.Start, p.End, func(x Row) {
		switch x.Dims["kind"] {
		case "approved":
			r.Approved += int64(x.Value)
		case "unapproved":
			r.Unapproved += int64(x.Value)
		case "outside":
			r.Outside += int64(x.Value)
		}
	})
	r.Num, r.Den = r.Approved, r.Approved+r.Unapproved+r.Outside
	return r
}

// Access is Access review. Grants are global, so it has data only in an All
// scope. PrincipalsActive, StaleGrants and GuestApprovers are at period end
// (a guest approver holds an active vault-approver or admin grant).
type Access struct {
	PrincipalsActive, GrantsAdded, GrantsRemoved, StaleGrants, GuestApprovers Count
}

// AccessReview computes Access.
func AccessReview(d *Data, p Period, s Scope) Access {
	sum := func(metric string, from, to time.Time, c Coverage, at time.Time) Count {
		out := Count{Coverage: c, At: at}
		if !s.All {
			out.Coverage = CoverageNone
		}
		d.each(metric, s, from, to, func(x Row) { out.N += int64(x.Value) })
		return out
	}
	var a Access
	events := d.coverage(SourceGrants, p.Start, p.End)
	a.GrantsAdded = sum(MetricGrantsAdded, p.Start, p.End, events, time.Time{})
	a.GrantsRemoved = sum(MetricGrantsRemoved, p.Start, p.End, events, time.Time{})
	at, c := d.stateDay(SourceGrants, p)
	a.PrincipalsActive = sum(MetricPrincipalsActive, at, at.Add(day), c, at)
	at, c = d.stateDay(SourceAccess, p)
	a.StaleGrants = sum(MetricGrantsStale, at, at.Add(day), c, at)
	a.GuestApprovers = sum(MetricGuestApprovers, at, at.Add(day), c, at)
	return a
}

// Runtime is Runtime incidents: incidents opened in the period by severity,
// and the median time to acknowledge of the incidents acknowledged in the
// period (a person resolving one without acknowledging it counts as its
// acknowledgement; one resolved because it went quiet has none).
type Runtime struct {
	Opened       map[string]int64 // critical, high, medium, low
	Total        int64
	MedianTTA    time.Duration
	Acknowledged int64 // the incidents MedianTTA is over; 0: no median
	Coverage     Coverage
}

// RuntimeIncidents computes Runtime.
func RuntimeIncidents(d *Data, p Period, s Scope) Runtime {
	r := Runtime{Opened: map[string]int64{}, Coverage: d.coverage(SourceRuntime, p.Start, p.End)}
	d.each(MetricIncidentsOpened, s, p.Start, p.End, func(x Row) {
		r.Opened[x.Dims["severity"]] += int64(x.Value)
		r.Total += int64(x.Value)
	})
	var tta []float64
	d.each(MetricAckSeconds, s, p.Start, p.End, func(x Row) { tta = append(tta, x.Value) })
	if n := len(tta); n > 0 {
		sort.Float64s(tta)
		med := tta[n/2]
		if n%2 == 0 {
			med = (tta[n/2-1] + tta[n/2]) / 2
		}
		r.MedianTTA = time.Duration(med * float64(time.Second))
		r.Acknowledged = int64(n)
	}
	return r
}

// ClusterVersion is a cluster's Kubernetes minor version and its upstream
// end of life (zero when the built-in table does not have it).
type ClusterVersion struct {
	ClusterID uuid.UUID
	Minor     int
	EOL       time.Time
}

// Platform is EOL: the clusters whose API server minor version is past
// upstream end of life at period end, and those reaching it within 90 days
// of period end, by the built-in table (inventory.EOL).
type Platform struct {
	PastEOL, EOLSoon []ClusterVersion // by cluster ID
	Clusters         int64
	Coverage         Coverage
	At               time.Time
}

// EOL computes Platform.
func EOL(d *Data, p Period, s Scope) Platform {
	at, c := d.stateDay(SourcePlatform, p)
	out := Platform{Coverage: c, At: at}
	d.each(MetricK8sMinor, s, at, at.Add(day), func(x Row) {
		v := ClusterVersion{ClusterID: *x.Cluster, Minor: int(x.Value), EOL: inventory.EOL[int(x.Value)]}
		out.Clusters++
		switch {
		case inventory.IsEOL(v.Minor, p.End):
			out.PastEOL = append(out.PastEOL, v)
		case !v.EOL.IsZero() && !v.EOL.After(p.End.Add(EOLWarning)):
			out.EOLSoon = append(out.EOLSoon, v)
		}
	})
	byID := func(vs []ClusterVersion) {
		sort.Slice(vs, func(i, j int) bool { return vs[i].ClusterID.String() < vs[j].ClusterID.String() })
	}
	byID(out.PastEOL)
	byID(out.EOLSoon)
	return out
}

// Metrics are the metrics of spec §5 for one period and scope.
type Metrics struct {
	BackupRunSuccess      RunSuccess
	Coverage              Ratio
	RPOMet                RPO
	RestoreTested         Ratio
	Availability          Ratio
	SLOMet                SLO
	CriticalCVEMTTR       Mean
	FixableCriticals      Count
	PolicyViolations      Count
	CISScore              CIS
	SecretChangesApproved SecretChanges
	AccessReview          Access
	RuntimeIncidents      Runtime
	EOL                   Platform
}

// Compute computes every metric of spec §5.
func Compute(d *Data, p Period, s Scope) Metrics {
	return Metrics{
		BackupRunSuccess:      BackupRunSuccess(d, p, s),
		Coverage:              BackupCoverage(d, p, s),
		RPOMet:                RPOMet(d, p, s),
		RestoreTested:         RestoreTested(d, p, s),
		Availability:          Availability(d, p, s),
		SLOMet:                SLOMet(d, p, s),
		CriticalCVEMTTR:       CriticalCVEMTTR(d, p, s),
		FixableCriticals:      FixableCriticals(d, p, s),
		PolicyViolations:      PolicyViolations(d, p, s),
		CISScore:              CISScore(d, p, s),
		SecretChangesApproved: SecretChangesApproved(d, p, s),
		AccessReview:          AccessReview(d, p, s),
		RuntimeIncidents:      RuntimeIncidents(d, p, s),
		EOL:                   EOL(d, p, s),
	}
}
