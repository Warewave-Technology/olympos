package reports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/restore"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The snapshot collector. It reads metrics_daily (Load, Compute) for the
// period's numbers, and the current tables for names and for the few facts
// that have no daily history (state at period end where the raw tables keep
// timestamps, else at the time of collection, which the snapshot says).
//
// What it may read is what a report may show (spec §8): every query below
// selects names and numbers only. It never reads credentials, secret
// values, change request contents, runtime events (where command lines
// are), finding titles or details, synthetic responses or notes. The canary
// test in collect_test.go puts such values in every table it touches.

// Definition is a report definition.
type Definition struct {
	ID            uuid.UUID
	Name          string
	Type          Type
	ScopeSelector string
	Schedule      Schedule
	Thresholds    Thresholds
	ProcessOwner  string
	Enabled       bool
	ScheduleFrom  time.Time
	// Owner saved the definition last: its runs are made only while the
	// owner holds report-admin over the scope (scope.go). Nil for one made
	// outside the API.
	Owner *uuid.UUID
}

const definitionColumns = `id, name, type, scope_selector, cadence, send_day, send_time, timezone, thresholds,
	process_owner, enabled, schedule_from, owner_principal_id`

func scanDefinition(row pgx.Row) (*Definition, error) {
	var d Definition
	var cadence, sendTime, tz string
	var sendDay int
	var thresholds []byte
	if err := row.Scan(&d.ID, &d.Name, &d.Type, &d.ScopeSelector, &cadence, &sendDay, &sendTime, &tz, &thresholds,
		&d.ProcessOwner, &d.Enabled, &d.ScheduleFrom, &d.Owner); err != nil {
		return nil, err
	}
	var err error
	if d.Schedule, err = NewSchedule(Cadence(cadence), sendDay, sendTime, tz); err != nil {
		return nil, fmt.Errorf("report definition %s: %w", d.ID, err)
	}
	if d.Thresholds, err = ParseThresholds(thresholds); err != nil {
		return nil, fmt.Errorf("report definition %s: %w", d.ID, err)
	}
	if _, err := authz.ParseScope(d.ScopeSelector); err != nil {
		return nil, fmt.Errorf("report definition %s: %w", d.ID, err)
	}
	return &d, nil
}

// LoadDefinition reads a definition.
func LoadDefinition(ctx context.Context, q store.Querier, id uuid.UUID) (*Definition, error) {
	return scanDefinition(q.QueryRow(ctx, `SELECT `+definitionColumns+` FROM report_definitions WHERE id = $1`, id))
}

// Run is the run a snapshot is collected for.
type Run struct {
	ID     uuid.UUID
	Period LocalPeriod
	SendAt time.Time
	Late   bool
}

// TrendPeriods is the length of a trend, this period included.
const TrendPeriods = 6

// cluster is what the collector knows of a cluster.
type cluster struct {
	name    string
	team    string
	prod    bool
	runtime bool
}

// ProdLabel and ProdValue mark a production cluster: production first in
// the names of an action, and the namespaces without default-deny that
// count.
const (
	ProdLabel = "env"
	ProdValue = "prod"
)

type collector struct {
	ctx      context.Context
	q        store.Querier
	def      *Definition
	scope    Scope
	inScope  []uuid.UUID // the clusters of the scope (all known ones for All)
	clusters map[uuid.UUID]cluster
	data     *Data
	now      time.Time
	// subs are the cloud subscriptions of the scope (cloud.go), for the
	// types that read cloud data; cloudPeriods the trend's UTC periods.
	subs         []*cloudSub
	cloudPeriods []Period
}

// Collect builds the snapshot of run.
func Collect(ctx context.Context, q store.Querier, def *Definition, run Run, now time.Time) (*Snapshot, error) {
	c := &collector{ctx: ctx, q: q, def: def, clusters: map[uuid.UUID]cluster{}, now: now}
	if err := c.loadClusters(); err != nil {
		return nil, fmt.Errorf("clusters: %w", err)
	}
	if hasCloud(def.Type) {
		if err := c.loadSubscriptions(); err != nil {
			return nil, fmt.Errorf("cloud subscriptions: %w", err)
		}
	}
	sch := def.Schedule
	p := run.Period
	periods := []LocalPeriod{p}
	for len(periods) < TrendPeriods {
		periods = append([]LocalPeriod{sch.Previous(periods[0])}, periods...)
	}
	f := Filter{Scope: c.scope, Metrics: typeMetrics(def.Type)}
	for _, tp := range periods {
		f.StatePeriods = append(f.StatePeriods, tp.UTC())
	}
	var err error
	if c.data, err = Load(ctx, q, Period{Start: periods[0].UTC().Start, End: p.UTC().End}, f); err != nil {
		return nil, fmt.Errorf("metrics: %w", err)
	}
	if err := c.loadCloudCost(f.StatePeriods); err != nil {
		return nil, fmt.Errorf("cloud cost: %w", err)
	}
	loc := sch.Location
	next := sch.Next(p)
	s := &Snapshot{
		Schema: SnapshotSchema, TemplateVersion: TemplateVersion,
		Report: ReportInfo{
			DefinitionID: def.ID.String(), RunID: run.ID.String(), Name: def.Name, Type: def.Type,
			Cadence: sch.Cadence, Timezone: loc.String(), ProcessOwner: def.ProcessOwner, Thresholds: def.Thresholds,
			GeneratedAt: now.In(loc).Truncate(time.Second).Format(time.RFC3339), Late: run.Late,
		},
		Period: PeriodInfo{
			Start: p.Start.Format(time.DateOnly), Last: p.Last().Format(time.DateOnly),
			Label: sch.Label(p), Short: sch.ShortLabel(p), PreviousShort: sch.ShortLabel(sch.Previous(p)), NextLabel: sch.Label(next),
			UTCStart: p.UTC().Start.Format(time.DateOnly), UTCEnd: p.UTC().End.Format(time.DateOnly),
			SendAt: run.SendAt.In(loc).Format(time.RFC3339), NextSendAt: sch.SendAt(next).In(loc).Format(time.RFC3339),
		},
		Scope: c.scopeInfo(),
	}
	if s.Current, s.Objects, err = c.facts(p.UTC(), true); err != nil {
		return nil, err
	}
	if s.Previous, err = c.previous(sch.Previous(p), s.Scope.Selector); err != nil {
		return nil, err
	}
	for _, tp := range periods {
		u := tp.UTC()
		point := TrendPoint{Label: sch.ShortLabel(tp), BackupSuccess: RatioFact{Coverage: CoverageNone},
			CriticalOpen: CountFact{Coverage: CoverageNone}, Restores: CountFact{Coverage: CoverageNone}}
		if def.Type != Cloud {
			b := BackupRunSuccess(c.data, u, c.scope)
			open, _ := c.criticalOpen(u)
			r := c.restores(u)
			point.BackupSuccess, point.CriticalOpen, point.Restores = ratioFact(b.Ratio), open, CountFact{N: r.Succeeded, Coverage: r.Coverage}
		}
		if hasCloud(def.Type) {
			point.CloudCost = c.cloudCost(u)
		}
		s.Trend = append(s.Trend, point)
	}
	s.Summary = Summarize(s)
	cut(&s.Objects)
	return s, nil
}

// cut keeps at most MaxObjects of each list: those its rule (or its table)
// puts first, in the list's own order, and counts them all in Totals. The
// summary is made before, from the whole lists.
func cut(o *Objects) {
	for _, l := range []struct {
		list  *[]Object
		total *int64
		less  func(a, b Object) bool
		prod  bool // ranked production first, as its rule does
	}{
		{&o.NoJob, &o.Totals.NoJob, nil, true},
		{&o.RPOMissed, &o.Totals.RPOMissed, worstGap, true},
		{&o.FailingJobs, &o.Totals.FailingJobs, mostCount, true},
		{&o.Untested, &o.Totals.Untested, nil, true},
		{&o.FixableCVEs, &o.Totals.FixableCVEs, mostCount, true},
		{&o.RiskyImages, &o.Totals.RiskyImages, nil, false}, // the table shows the list's order: most CVEs first
		{&o.ConfigMapCredentials, &o.Totals.ConfigMapCredentials, mostCount, true},
		{&o.NoDefaultDenyProd, &o.Totals.NoDefaultDenyProd, nil, true},
		{&o.PastEOL, &o.Totals.PastEOL, nil, true},
		{&o.EOLSoon, &o.Totals.EOLSoon, soonestEOL, true},
		{&o.SLOMissed, &o.Totals.SLOMissed, lowestValue, true},
		{&o.Unapproved, &o.Totals.Unapproved, mostCount, true},
		{&o.Outside, &o.Totals.Outside, mostCount, true},
		{&o.Unacknowledged, &o.Totals.Unacknowledged, criticalFirst, true},
		{&o.SensorsDown, &o.Totals.SensorsDown, nil, true},
		{&o.Unattended, &o.Totals.Unattended, criticalFirst, true},
	} {
		*l.total = int64(len(*l.list))
		switch {
		case len(*l.list) <= MaxObjects:
		case l.prod:
			*l.list = firstOf(*l.list, l.less, MaxObjects)
		default:
			*l.list = (*l.list)[:MaxObjects]
		}
	}
}

func (c *collector) loadClusters() error {
	scope, err := authz.ParseScope(c.def.ScopeSelector)
	if err != nil {
		return err
	}
	rows, err := c.q.Query(c.ctx, `SELECT id, name, labels, runtime_enabled FROM clusters`)
	if err != nil {
		return err
	}
	defer rows.Close()
	c.scope = ClusterScope()
	for rows.Next() {
		var id uuid.UUID
		var name string
		var raw []byte
		var runtime bool
		if err := rows.Scan(&id, &name, &raw, &runtime); err != nil {
			return err
		}
		labels := map[string]string{}
		_ = json.Unmarshal(raw, &labels) // labels are strings; anything else is no label
		team := labels[TeamLabel]
		if team == "" {
			team = Unassigned
		}
		c.clusters[id] = cluster{name: name, team: team, prod: labels[ProdLabel] == ProdValue, runtime: runtime}
		if scope.Matches(labels) {
			c.scope.Clusters[id] = true
			c.inScope = append(c.inScope, id)
		}
	}
	if scope.All() {
		c.scope = AllClusters
	}
	return rows.Err()
}

func (c *collector) scopeInfo() ScopeInfo {
	sel, _ := authz.ParseScope(c.def.ScopeSelector)
	info := ScopeInfo{Selector: sel.String(), Clusters: []ClusterInfo{}}
	for _, id := range c.inScope {
		cl := c.clusters[id]
		info.Clusters = append(info.Clusters, ClusterInfo{Name: cl.name, Team: cl.team, Prod: cl.prod})
	}
	sort.Slice(info.Clusters, func(i, j int) bool { return info.Clusters[i].Name < info.Clusters[j].Name })
	info.Subscriptions = c.cloudScope()
	return info
}

// cluster is a cluster by ID; one removed since has no name.
func (c *collector) cluster(id uuid.UUID) cluster {
	if cl, ok := c.clusters[id]; ok {
		return cl
	}
	return cluster{name: "removed cluster " + id.String()[:8], team: Unassigned}
}

// object is an Object on the given clusters.
func (c *collector) object(name string, ids ...uuid.UUID) Object {
	o := Object{Name: name, Clusters: []string{}, Teams: []string{}}
	seen := map[string]bool{}
	for _, id := range ids {
		cl := c.cluster(id)
		o.Clusters = append(o.Clusters, cl.name)
		o.Prod = o.Prod || cl.prod
		if !seen[cl.team] {
			seen[cl.team] = true
			o.Teams = append(o.Teams, cl.team)
		}
	}
	sort.Strings(o.Clusters)
	sort.Strings(o.Teams)
	return o
}

func ratioFact(r Ratio) RatioFact { return RatioFact{Num: r.Num, Den: r.Den, Coverage: r.Coverage} }
func countFact(n Count) CountFact { return CountFact{N: n.N, Coverage: n.Coverage} }

// previous is the facts of the period before: the previous run's snapshot,
// when it has one of schema 4 or later with the same scope selector and
// type, else metrics_daily. A definition narrowed since must not carry the
// wider scope's clusters into its next report; one whose type changed holds
// other sections. An older snapshot's Restore-tested counted restores only
// (schema 4 counts restore tests too): the first v4 report compares with
// the period before recomputed, not with a lower figure. A schema 4
// snapshot has no cloud facts (nor one made before a subscription was in
// the scope): the report computes the period before's from the cloud
// tables, of the subscriptions in its own scope.
func (c *collector) previous(p LocalPeriod, selector string) (*Facts, error) {
	var raw []byte
	err := c.q.QueryRow(c.ctx, `SELECT snapshot FROM report_runs WHERE definition_id = $1 AND period_start = $2 AND snapshot IS NOT NULL`,
		c.def.ID, p.Start.Format(time.DateOnly)).Scan(&raw)
	switch {
	case err == nil:
		if prev, derr := DecodeSnapshot(raw); derr == nil && prev.Schema >= 4 && prev.Scope.Selector == selector && prev.Report.Type == c.def.Type {
			if b := prev.Current.Backups; b != nil {
				// The period before's restore tests compare with nothing.
				b.RestoreTests, b.RestoreTestsTotal = nil, 0
			}
			switch {
			case prev.Current.Cloud == nil && hasCloud(c.def.Type):
				if prev.Current.Cloud, err = c.cloudFacts(p.UTC(), false); err != nil {
					return nil, fmt.Errorf("previous cloud facts: %w", err)
				}
			case prev.Current.Cloud != nil:
				// Its lists compare with nothing.
				cf := prev.Current.Cloud
				cf.Subscriptions, cf.TopIncreases, cf.Idle = nil, nil, nil
			}
			return &prev.Current, nil
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	f, _, err := c.facts(p.UTC(), false)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// sections are the facts each report type holds (and hasCloud).
func sections(t Type) (backups, security bool) {
	switch t {
	case Backups:
		return true, false
	case Security:
		return false, true
	case Cloud:
		return false, false
	}
	return true, true
}

// typeMetrics are the metrics_daily metrics a report type reads (nil: all
// of them but the cloud ones, for the executive summary). Each type but
// cloud also reads backup runs, restores and open critical CVEs for its
// trend. The cloud cost is read apart, as sums (cloud.go): Load never reads
// it.
func typeMetrics(t Type) []string {
	trend := []string{MetricBackupRuns, MetricRestores, MetricCVEOpen}
	switch t {
	case Cloud:
		return []string{}
	case Backups:
		return append(trend, MetricPointFirst, MetricPointLast, MetricPointMaxGap, MetricTargetRPO, MetricTarget)
	case Security:
		return append(trend, MetricCVEResolved, MetricPolicyViolations, MetricCISScore, MetricSecretChanges,
			MetricGrantsAdded, MetricGrantsRemoved, MetricPrincipalsActive, MetricGrantsStale, MetricGuestApprovers,
			MetricIncidentsOpened, MetricAckSeconds)
	}
	return nil
}

// facts computes a period's facts; with objects, also the lists that name
// things, and the facts that exist only as current state.
func (c *collector) facts(p Period, current bool) (Facts, Objects, error) {
	var f Facts
	o := Objects{}
	m := Compute(c.data, p, c.scope)
	backups, security := sections(c.def.Type)
	if backups {
		bf, err := c.backupFacts(p, m, current)
		if err != nil {
			return f, o, fmt.Errorf("backup facts: %w", err)
		}
		f.Backups = bf
		if current {
			if err := c.backupObjects(p, m, &o); err != nil {
				return f, o, fmt.Errorf("backup objects: %w", err)
			}
		}
	}
	if c.def.Type == Executive {
		f.Availability = &AvailabilityFacts{Availability: ratioFact(m.Availability), SLOMet: ratioFact(m.SLOMet.Ratio)}
		f.Platform = &PlatformFacts{Clusters: m.EOL.Clusters, PastEOL: int64(len(m.EOL.PastEOL)),
			EOLSoon: int64(len(m.EOL.EOLSoon)), Coverage: m.EOL.Coverage}
		if current {
			if err := c.availabilityObjects(p, m, &o); err != nil {
				return f, o, fmt.Errorf("availability objects: %w", err)
			}
			c.platformObjects(m, &o)
		}
	}
	if security {
		sf, err := c.securityFacts(p, m, current)
		if err != nil {
			return f, o, fmt.Errorf("security facts: %w", err)
		}
		f.Security = sf
		rf, err := c.runtimeFacts(p, m, current)
		if err != nil {
			return f, o, fmt.Errorf("runtime facts: %w", err)
		}
		f.Runtime = rf
		r := c.restores(p)
		sc := m.SecretChangesApproved
		f.Change = &ChangeFacts{Approved: sc.Approved, Unapproved: sc.Unapproved, Outside: sc.Outside, Coverage: sc.Coverage,
			Restores: r.Succeeded + r.Failed, BreakGlass: r.BreakGlass, RestoreCoverage: r.Coverage}
		a := m.AccessReview
		f.Access = &AccessFacts{PrincipalsActive: countFact(a.PrincipalsActive), GrantsAdded: countFact(a.GrantsAdded),
			GrantsRemoved: countFact(a.GrantsRemoved), StaleGrants: countFact(a.StaleGrants), GuestApprovers: countFact(a.GuestApprovers)}
		if current {
			if err := c.securityObjects(p, &o); err != nil {
				return f, o, fmt.Errorf("security objects: %w", err)
			}
			if err := c.changeObjects(p, &o); err != nil {
				return f, o, fmt.Errorf("change objects: %w", err)
			}
			if err := c.runtimeObjects(p, &o); err != nil {
				return f, o, fmt.Errorf("runtime objects: %w", err)
			}
		}
	}
	if hasCloud(c.def.Type) {
		cf, err := c.cloudFacts(p, current)
		if err != nil {
			return f, o, fmt.Errorf("cloud facts: %w", err)
		}
		f.Cloud = cf
	}
	return f, o, nil
}

// restores counts the restores finished in p from metrics_daily.
func (c *collector) restores(p Period) RestoreFacts {
	r := RestoreFacts{Coverage: c.data.coverage(SourceRestores, p.Start, p.End)}
	c.data.each(MetricRestores, c.scope, p.Start, p.End, func(x Row) {
		n := int64(x.Value)
		switch x.Dims["outcome"] {
		case "succeeded":
			r.Succeeded += n
		case "failed":
			r.Failed += n
		}
		if x.Dims["break_glass"] == "true" {
			r.BreakGlass += n
		}
	})
	return r
}

type targetRef struct {
	id      string
	cluster uuid.UUID
}

// targetsAt is the backup_targets snapshot of p's end: target → covered,
// with its cluster and engine.
func (c *collector) targetsAt(p Period) (map[string]bool, map[string]targetRef, map[string]string) {
	at, cov := c.data.stateDay(SourceBackupTargets, p)
	covered, refs, engines := map[string]bool{}, map[string]targetRef{}, map[string]string{}
	if cov == CoverageNone {
		return covered, refs, engines
	}
	c.data.each(MetricTarget, c.scope, at, at.Add(day), func(x Row) {
		id := x.Dims["target_id"]
		covered[id] = x.Value > 0
		refs[id] = targetRef{id: id, cluster: *x.Cluster}
		engines[id] = x.Dims["engine"]
	})
	return covered, refs, engines
}

// restoredTargets are the targets restore-tested in the 90 days before p's
// end: with a successful restore of their backups (metrics_daily), or a
// passed or partly tested restore test of one of their jobs
// (restore_test_runs, which keeps every test).
func (c *collector) restoredTargets(p Period) (map[string]bool, error) {
	out := map[string]bool{}
	c.data.each(MetricRestores, c.scope, p.End.Add(-RestoreWindow), p.End, func(x Row) {
		if x.Dims["outcome"] == "succeeded" && x.Value > 0 {
			out[x.Dims["target_id"]] = true
		}
	})
	rows, err := c.q.Query(c.ctx, `SELECT DISTINCT j.target_id
		FROM restore_test_runs x JOIN backup_jobs j ON j.id = x.job_id JOIN targets t ON t.id = j.target_id
		WHERE x.status = 'succeeded' AND x.finished_at >= $2 AND x.finished_at < $3 AND t.cluster_id = ANY($1)`,
		c.inScope, p.End.Add(-RestoreWindow), p.End)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func (c *collector) backupFacts(p Period, m Metrics, current bool) (*BackupFacts, error) {
	b := m.BackupRunSuccess
	f := &BackupFacts{
		Runs:     ratioFact(b.Ratio),
		Outcomes: Outcomes{Succeeded: b.Succeeded, Partial: b.Partial, Failed: b.Failed, Missed: b.Missed},
		Coverage: ratioFact(m.Coverage), RPOMet: ratioFact(m.RPOMet.Ratio), RestoreTested: ratioFact(m.RestoreTested),
		Restores: c.restores(p), Engines: []EngineFacts{},
	}
	covered, _, engines := c.targetsAt(p)
	restored, err := c.restoredTargets(p)
	if err != nil {
		return nil, fmt.Errorf("restore-tested: %w", err)
	}
	// Restore-tested (90 d) counts restore tests too: RestoreTested
	// (metrics.go) has the covered targets and the coverage, the restores
	// only.
	if f.RestoreTested.Coverage != CoverageNone {
		f.RestoreTested.Num = 0
		for id, ok := range covered {
			if ok && restored[id] {
				f.RestoreTested.Num++
			}
		}
	}
	byEngine := map[string]*EngineFacts{}
	get := func(e string) *EngineFacts {
		if byEngine[e] == nil {
			byEngine[e] = &EngineFacts{Engine: e,
				Runs:          RatioFact{Coverage: b.Coverage},
				RestoreTested: RatioFact{Coverage: m.RestoreTested.Coverage}}
		}
		return byEngine[e]
	}
	for id, e := range engines {
		ef := get(e)
		ef.Targets++
		if covered[id] {
			ef.RestoreTested.Den++
			if restored[id] {
				ef.RestoreTested.Num++
			}
		}
	}
	c.data.each(MetricBackupRuns, c.scope, p.Start, p.End, func(x Row) {
		ef := get(x.Dims["engine"])
		n := int64(x.Value)
		switch x.Dims["outcome"] {
		case "succeeded":
			ef.Runs.Num += n
			ef.Runs.Den += n
		case "partial", "failed", "missed":
			ef.Runs.Den += n
		}
	})
	for _, ef := range byEngine {
		f.Engines = append(f.Engines, *ef)
	}
	sort.Slice(f.Engines, func(i, j int) bool { return f.Engines[i].Engine < f.Engines[j].Engine })
	if current {
		if f.RestoreTests, err = c.restoreTests(p); err != nil {
			return nil, fmt.Errorf("restore tests: %w", err)
		}
		f.RestoreTestsTotal = int64(len(f.RestoreTests))
		if len(f.RestoreTests) > MaxObjects {
			f.RestoreTests = f.RestoreTests[:MaxObjects]
		}
	}
	return f, nil
}

// restoreTestRank orders the Restore tests section: what needs a look
// first.
var restoreTestRank = map[string]int{"failed": 0, "missed": 1, "partly": 2, "none": 3, "cancelled": 4, "passed": 5}

// maxReasonRunes is the length of a restore test's reason in a report, as
// the web UI shortens it.
const maxReasonRunes = 72

// restoreTests are the jobs' restore tests at p's end: the jobs of the
// scope with the option on (enabled and not deleted, as the scheduler
// tests them) and those with it off that had a test end in p, each with
// its latest test finished before p's end. Pending cleanups are as they
// are when the report is made. A reason is the test's restore.SafeReason,
// never its full error: a test server's error can quote a row of the
// backup, and a report reaches recipients with no Olympos login.
func (c *collector) restoreTests(p Period) ([]RestoreTestFact, error) {
	rows, err := c.q.Query(c.ctx, `SELECT t.service, t.namespace, t.cluster_id, t.engine,
		  x.status, x.partly_tested, x.error, COALESCE(x.started_at, x.scheduled_for, x.created_at),
		  extract(epoch FROM x.started_at - COALESCE(bc.started_at, bb.started_at))::float8,
		  EXISTS (SELECT 1 FROM restore_test_runs y WHERE y.job_id = j.id AND y.cleanup_state = 'pending')
		FROM backup_jobs j JOIN targets t ON t.id = j.target_id
		LEFT JOIN LATERAL (
		  SELECT r.* FROM restore_test_runs r
		  WHERE r.job_id = j.id AND r.status IN ('succeeded', 'failed', 'missed', 'cancelled') AND r.finished_at < $3
		  ORDER BY r.created_at DESC, r.id DESC LIMIT 1) x ON true
		LEFT JOIN backup_runs bb ON bb.id = x.backup_run_id
		LEFT JOIN backup_runs bc ON bc.id = x.copy_run_id
		WHERE t.cluster_id = ANY($1) AND j.deleted_at IS NULL
		  AND ((j.enabled AND jsonb_typeof(j.restore_test) = 'object')
		    OR EXISTS (SELECT 1 FROM restore_test_runs y WHERE y.job_id = j.id AND y.finished_at >= $2 AND y.finished_at < $3))`,
		c.inScope, p.Start, p.End)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	loc := c.def.Schedule.Location
	if loc == nil {
		loc = time.UTC
	}
	out := []RestoreTestFact{}
	for rows.Next() {
		var service, namespace, engine string
		var cluster uuid.UUID
		var status, errText *string
		var partly *bool
		var at *time.Time
		var age *float64
		var f RestoreTestFact
		if err := rows.Scan(&service, &namespace, &cluster, &engine, &status, &partly, &errText, &at, &age, &f.CleanupPending); err != nil {
			return nil, err
		}
		f.Job, f.Cluster, f.Engine, f.Status = service+" · "+namespace, c.cluster(cluster).name, engine, "none"
		if status != nil {
			f.Status = *status
			switch {
			case f.Status == "succeeded" && *partly:
				f.Status = "partly"
				f.Reason = shortReason(strings.TrimPrefix(restore.SafeReason(*errText), "partly tested: "))
			case f.Status == "succeeded":
				f.Status = "passed"
			case f.Status == "failed" || f.Status == "missed":
				f.Reason = shortReason(restore.SafeReason(*errText))
			}
			t := at.In(loc).Truncate(time.Second)
			f.TestedAt = &t
			if age != nil && *age > 0 {
				f.BackupAge = time.Duration(*age) * time.Second
			}
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := restoreTestRank[a.Status], restoreTestRank[b.Status]; ra != rb {
			return ra < rb
		}
		if a.Job != b.Job {
			return a.Job < b.Job
		}
		return a.Cluster < b.Cluster
	})
	return out, nil
}

// shortReason is the first line of an error, at most maxReasonRunes long.
func shortReason(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxReasonRunes {
		s = strings.TrimRight(string(r[:maxReasonRunes-1]), " ") + "…"
	}
	return s
}

// targetNames reads the names (service) of targets.
func (c *collector) targetNames(ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := c.q.Query(c.ctx, `SELECT id, service FROM targets WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

func (c *collector) backupObjects(p Period, m Metrics, o *Objects) error {
	covered, refs, _ := c.targetsAt(p)
	restored, err := c.restoredTargets(p)
	if err != nil {
		return err
	}
	type failing struct {
		cluster uuid.UUID
		target  string
		engine  string
		n       int64
	}
	jobs := map[string]*failing{}
	c.data.each(MetricBackupRuns, c.scope, p.Start, p.End, func(x Row) {
		id := x.Dims["job_id"]
		if jobs[id] == nil {
			jobs[id] = &failing{cluster: *x.Cluster, target: x.Dims["target_id"], engine: x.Dims["engine"]}
		}
		if out := x.Dims["outcome"]; out == "failed" || out == "missed" {
			jobs[id].n += int64(x.Value)
		}
	})
	last, err := c.lastActivations(p)
	if err != nil {
		return err
	}
	ids := []string{}
	for id := range refs {
		ids = append(ids, id)
	}
	for _, t := range m.RPOMet.Targets {
		ids = append(ids, t.TargetID)
	}
	for _, j := range jobs {
		ids = append(ids, j.target)
	}
	names, err := c.targetNames(ids)
	if err != nil {
		return err
	}
	name := func(id string) string {
		if n := names[id]; n != "" {
			return n
		}
		return id
	}
	o.NoJob, o.Untested = []Object{}, []Object{}
	for id, ok := range covered {
		switch {
		case !ok:
			o.NoJob = append(o.NoJob, c.object(name(id), refs[id].cluster))
		case !restored[id]:
			o.Untested = append(o.Untested, c.object(name(id), refs[id].cluster))
		}
	}
	o.RPOMissed = []Object{}
	for _, t := range m.RPOMet.Targets {
		if !t.Met {
			ob := c.object(name(t.TargetID), t.ClusterID)
			ob.Value, ob.Limit = t.WorstGap.Seconds(), t.RPO.Seconds()
			o.RPOMissed = append(o.RPOMissed, ob)
		}
	}
	o.FailingJobs = []Object{}
	for id, j := range jobs {
		lastOutcome := last[id]
		if j.n >= 2 || lastOutcome == "failed" || lastOutcome == "missed" {
			ob := c.object(name(j.target), j.cluster)
			ob.Detail, ob.Count = lastOutcome, j.n
			if j.engine != "" {
				ob.Name += " (" + j.engine + ")"
			}
			o.FailingJobs = append(o.FailingJobs, ob)
		}
	}
	for _, l := range [][]Object{o.NoJob, o.Untested, o.RPOMissed, o.FailingJobs} {
		sortObjects(l)
	}
	return nil
}

// lastActivations is the outcome of each job's last scheduled activation in
// p (its last attempt), from backup_runs, which keeps every run.
func (c *collector) lastActivations(p Period) (map[string]string, error) {
	rows, err := c.q.Query(c.ctx, `SELECT DISTINCT ON (r.job_id) r.job_id::text, r.status
		FROM backup_runs r
		WHERE r.trigger = 'schedule' AND r.repair_of IS NULL AND r.scheduled_for >= $1 AND r.scheduled_for < $2
		  AND r.status IN ('succeeded', 'partial', 'failed', 'missed')
		ORDER BY r.job_id, r.scheduled_for DESC, r.attempt DESC`, p.Start, p.End)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var job, status string
		if err := rows.Scan(&job, &status); err != nil {
			return nil, err
		}
		out[job] = status
	}
	return out, rows.Err()
}

func (c *collector) availabilityObjects(p Period, m Metrics, o *Objects) error {
	o.SLOMissed = []Object{}
	missed := map[string]ScenarioSLO{}
	for _, sc := range m.SLOMet.Scenarios {
		if sc.Tier == "customer_facing" && !sc.Met {
			missed[sc.ScenarioID] = sc
		}
	}
	if len(missed) == 0 {
		return nil
	}
	clusters := map[string]map[uuid.UUID]bool{}
	c.data.each(MetricSyntheticRuns, c.scope, p.Start, p.End, func(x Row) {
		id := x.Dims["scenario_id"]
		if _, ok := missed[id]; ok && x.Cluster != nil {
			if clusters[id] == nil {
				clusters[id] = map[uuid.UUID]bool{}
			}
			clusters[id][*x.Cluster] = true
		}
	})
	var ids []string
	for id := range missed {
		ids = append(ids, id)
	}
	rows, err := c.q.Query(c.ctx, `SELECT id::text, name FROM scenarios WHERE id::text = ANY($1)`, ids)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return err
		}
		names[id] = name
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for id, sc := range missed {
		var cs []uuid.UUID
		for cl := range clusters[id] {
			cs = append(cs, cl)
		}
		name := names[id]
		if name == "" {
			name = "removed scenario"
		}
		ob := c.object(name, cs...)
		ob.Value = 100 * float64(sc.Passed) / float64(sc.Passed+sc.Failed)
		ob.Limit = sc.SLO
		o.SLOMissed = append(o.SLOMissed, ob)
	}
	sortObjects(o.SLOMissed)
	return nil
}

func (c *collector) platformObjects(m Metrics, o *Objects) {
	list := func(vs []ClusterVersion) []Object {
		out := []Object{}
		for _, v := range vs {
			ob := c.object(c.cluster(v.ClusterID).name, v.ClusterID)
			ob.Detail = fmt.Sprintf("1.%d", v.Minor)
			if !v.EOL.IsZero() {
				ob.Limit = float64(v.EOL.Unix())
			}
			out = append(out, ob)
		}
		sortObjects(out)
		return out
	}
	o.PastEOL, o.EOLSoon = list(m.EOL.PastEOL), list(m.EOL.EOLSoon)
}

// openCVE is an open critical CVE of a cluster at a period's end.
type openCVE struct {
	cluster   uuid.UUID
	cve       string
	fixable   bool
	firstSeen time.Time
}

// openCVEs reads the CVE snapshot of p's end.
func (c *collector) openCVEs(p Period) ([]openCVE, Coverage) {
	at, cov := c.data.stateDay(SourceCVEs, p)
	var out []openCVE
	if cov == CoverageNone {
		return nil, cov
	}
	c.data.each(MetricCVEOpen, c.scope, at, at.Add(day), func(x Row) {
		out = append(out, openCVE{cluster: *x.Cluster, cve: x.Dims["cve_id"], fixable: x.Dims["fixable"] == "true",
			firstSeen: time.Unix(int64(x.Value), 0).UTC()})
	})
	return out, cov
}

// criticalOpen is the number of distinct open critical CVEs at p's end, and
// the age of the oldest in days.
func (c *collector) criticalOpen(p Period) (CountFact, float64) {
	open, cov := c.openCVEs(p)
	seen := map[string]bool{}
	var oldest time.Time
	for _, v := range open {
		seen[v.cve] = true
		if oldest.IsZero() || v.firstSeen.Before(oldest) {
			oldest = v.firstSeen
		}
	}
	age := 0.0
	if !oldest.IsZero() {
		age = math.Max(0, p.End.Sub(oldest).Hours()/24)
	}
	return CountFact{N: int64(len(seen)), Coverage: cov}, age
}

func (c *collector) securityFacts(p Period, m Metrics, current bool) (*SecurityFacts, error) {
	open, oldest := c.criticalOpen(p)
	f := &SecurityFacts{
		CVEMTTRDays:      MeanFact{Value: m.CriticalCVEMTTR.Value / 86400, N: m.CriticalCVEMTTR.N, Coverage: m.CriticalCVEMTTR.Coverage},
		CriticalOpen:     open,
		FixableCriticals: countFact(m.FixableCriticals),
		OldestOpenDays:   oldest,
		PolicyViolations: countFact(m.PolicyViolations),
		CIS:              MeanFact{Value: m.CISScore.Value, N: m.CISScore.N, Coverage: m.CISScore.Coverage},
		CISClusters:      []ClusterScoreFact{},
	}
	for _, s := range m.CISScore.Clusters {
		f.CISClusters = append(f.CISClusters, ClusterScoreFact{Cluster: c.cluster(s.ClusterID).name, Score: s.Score})
	}
	sort.Slice(f.CISClusters, func(i, j int) bool { return f.CISClusters[i].Cluster < f.CISClusters[j].Cluster })
	// Credential findings keep their history: open at period end.
	var n int64
	if err := c.q.QueryRow(c.ctx, `SELECT count(*) FROM findings WHERE source = 'sensitive-data' AND cluster_id = ANY($1)
		AND first_seen_at < $2 AND (resolved_at IS NULL OR resolved_at >= $2)`,
		c.inScope, p.End).Scan(&n); err != nil {
		return nil, err
	}
	f.ConfigMapCredentials = CountFact{N: n, Coverage: CoverageFull}
	f.NoDefaultDeny = CountFact{Coverage: CoverageNone}
	if current {
		// NetworkPolicy state has no history: as it is now.
		rows, err := c.q.Query(c.ctx, `SELECT cluster_id, count(*) FROM network_policy_status
			WHERE cluster_id = ANY($1) AND NOT excluded AND NOT default_deny GROUP BY cluster_id`, c.inScope)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		f.NoDefaultDeny.Coverage = CoverageFull
		for rows.Next() {
			var id uuid.UUID
			var k int64
			if err := rows.Scan(&id, &k); err != nil {
				return nil, err
			}
			f.NoDefaultDeny.N += k
			if c.cluster(id).prod {
				f.NoDefaultDenyProd += k
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// imageRef names an image as an in-scope cluster's workload references it
// (image_usage), else by the start of its digest. Not images.repo and tags:
// an image has one row per digest, with the repository the first cluster
// reported and the tags of every cluster, another team's among them.
const imageRef = `CASE WHEN u.image = '' THEN left(u.digest, 19) ELSE u.image END`

func (c *collector) securityObjects(p Period, o *Objects) error {
	open, _ := c.openCVEs(p)
	o.FixableCVEs, o.RiskyImages = []Object{}, []Object{}
	if len(open) > 0 {
		clusters, cves := make([]uuid.UUID, len(open)), make([]string, len(open))
		for i, v := range open {
			clusters[i], cves[i] = v.cluster, v.cve
		}
		// The running images now with the CVEs open at period end, per
		// image: its clusters, its critical CVEs, and the first fix.
		rows, err := c.q.Query(c.ctx, `WITH open AS (SELECT * FROM unnest($1::uuid[], $2::text[]) AS x(cluster_id, cve_id)),
		hits AS (
			SELECT DISTINCT `+imageRef+` AS image, u.cluster_id, v.cve_id, v.package, v.fixed_in
			FROM image_vulns v JOIN image_usage u ON u.digest = v.digest
			JOIN open ON open.cluster_id = u.cluster_id AND open.cve_id = v.cve_id
			WHERE v.severity = 'critical')
		SELECT image, array_agg(DISTINCT cluster_id), count(DISTINCT cve_id),
		       count(DISTINCT cve_id) FILTER (WHERE fixed_in <> ''),
		       COALESCE(min(package || ' ' || fixed_in) FILTER (WHERE fixed_in <> ''), '')
		FROM hits GROUP BY image`, clusters, cves)
		if err != nil {
			return err
		}
		for rows.Next() {
			var image, fix string
			var ids []uuid.UUID
			var crit, fixN int64
			if err := rows.Scan(&image, &ids, &crit, &fixN, &fix); err != nil {
				rows.Close()
				return err
			}
			ob := c.object(image, ids...)
			ob.Count, ob.Detail = crit, fix
			if fix == "" {
				ob.Detail = "none"
			}
			o.RiskyImages = append(o.RiskyImages, ob)
			if fixN > 0 {
				fo := ob
				fo.Count, fo.Detail = fixN, fix
				o.FixableCVEs = append(o.FixableCVEs, fo)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	byCount := func(l []Object) {
		sort.SliceStable(l, func(i, j int) bool {
			if l[i].Count != l[j].Count {
				return l[i].Count > l[j].Count
			}
			return l[i].Name < l[j].Name
		})
	}
	byCount(o.RiskyImages)
	byCount(o.FixableCVEs)

	// Credentials in ConfigMaps open at period end, by namespace.
	o.ConfigMapCredentials = []Object{}
	rows, err := c.q.Query(c.ctx, `SELECT cluster_id, split_part(resource_ref, '/', 1), count(*) FROM findings
		WHERE source = 'sensitive-data' AND cluster_id = ANY($1) AND first_seen_at < $2
		  AND (resolved_at IS NULL OR resolved_at >= $2)
		GROUP BY 1, 2`, c.inScope, p.End)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id uuid.UUID
		var ns string
		var n int64
		if err := rows.Scan(&id, &ns, &n); err != nil {
			rows.Close()
			return err
		}
		ob := c.object(ns, id)
		ob.Count = n
		o.ConfigMapCredentials = append(o.ConfigMapCredentials, ob)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	sortObjects(o.ConfigMapCredentials)

	// Production namespaces without default-deny, now.
	o.NoDefaultDenyProd = []Object{}
	rows, err = c.q.Query(c.ctx, `SELECT cluster_id, namespace FROM network_policy_status
		WHERE cluster_id = ANY($1) AND NOT excluded AND NOT default_deny`, c.inScope)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var ns string
		if err := rows.Scan(&id, &ns); err != nil {
			return err
		}
		if c.cluster(id).prod {
			o.NoDefaultDenyProd = append(o.NoDefaultDenyProd, c.object(ns, id))
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	sortObjects(o.NoDefaultDenyProd)
	return nil
}

// changeObjects names the vaults of the changes applied without approval and
// of those made outside Olympos in p.
func (c *collector) changeObjects(p Period, o *Objects) error {
	read := func(sql string) ([]Object, error) {
		rows, err := c.q.Query(c.ctx, sql, c.inScope, p.Start, p.End)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []Object{}
		for rows.Next() {
			var id uuid.UUID
			var name string
			var n int64
			if err := rows.Scan(&id, &name, &n); err != nil {
				return nil, err
			}
			ob := c.object(name, id)
			ob.Count = n
			out = append(out, ob)
		}
		sortObjects(out)
		return out, rows.Err()
	}
	var err error
	if o.Unapproved, err = read(`SELECT t.cluster_id, t.service, count(*)
		FROM change_requests cr JOIN vaults v ON v.id = cr.vault_id JOIN targets t ON t.id = v.target_id
		WHERE cr.status = 'applied' AND cr.checker_principal_id IS NULL AND t.cluster_id = ANY($1)
		  AND cr.applied_at >= $2 AND cr.applied_at < $3
		GROUP BY t.cluster_id, t.service`); err != nil {
		return err
	}
	o.Outside, err = read(`SELECT t.cluster_id, t.service, count(*)
		FROM activity_log a JOIN vaults v ON v.id::text = a.object_id JOIN targets t ON t.id = v.target_id
		WHERE a.action = 'vault.unmanaged_write' AND a.cluster_id = ANY($1) AND a.at >= $2 AND a.at < $3
		GROUP BY t.cluster_id, t.service`)
	return err
}

func (c *collector) runtimeFacts(p Period, m Metrics, current bool) (*RuntimeFacts, error) {
	r := m.RuntimeIncidents
	f := &RuntimeFacts{
		Opened:   Severities{Critical: r.Opened["critical"], High: r.Opened["high"], Medium: r.Opened["medium"], Low: r.Opened["low"]},
		Coverage: r.Coverage, MedianTTASeconds: r.MedianTTA.Seconds(), Acknowledged: r.Acknowledged,
		Unacknowledged: CountFact{Coverage: r.Coverage},
	}
	for _, id := range c.inScope {
		f.Enabled = f.Enabled || c.clusters[id].runtime
	}
	// Incidents keep their timestamps for 400 days: open and not
	// acknowledged at period end, opened more than UnackedGrace before it;
	// and those that went quiet in the period without being acknowledged.
	if err := c.q.QueryRow(c.ctx, `SELECT count(*) FROM runtime_incidents WHERE cluster_id = ANY($1)
		AND severity IN ('critical', 'high') AND created_at < $3
		AND (acknowledged_at IS NULL OR acknowledged_at >= $2) AND (resolved_at IS NULL OR resolved_at >= $2)`,
		c.inScope, p.End, p.End.Add(-UnackedGrace)).Scan(&f.Unacknowledged.N); err != nil {
		return nil, err
	}
	if err := c.q.QueryRow(c.ctx, `SELECT count(*) FILTER (WHERE severity = 'critical'), count(*) FILTER (WHERE severity = 'high')
		FROM runtime_incidents WHERE cluster_id = ANY($1) AND resolution = 'quiet' AND acknowledged_at IS NULL
		AND resolved_at >= $2 AND resolved_at < $3`, c.inScope, p.Start, p.End).Scan(&f.UnattendedCritical, &f.UnattendedHigh); err != nil {
		return nil, err
	}
	if current {
		if err := c.q.QueryRow(c.ctx, `SELECT count(*), count(*) FILTER (WHERE s.state <> 'running' AND s.state_since < $2)
			FROM runtime_sensors s JOIN clusters c ON c.id = s.cluster_id WHERE s.cluster_id = ANY($1) AND c.runtime_enabled`,
			c.inScope, p.End.Add(-SensorGrace)).Scan(&f.Sensors, &f.SensorsNotRunning); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func (c *collector) runtimeObjects(p Period, o *Objects) error {
	var err error
	if o.Unacknowledged, err = c.incidents(`AND created_at < $3
		AND (acknowledged_at IS NULL OR acknowledged_at >= $2) AND (resolved_at IS NULL OR resolved_at >= $2)`, p.End, p.End.Add(-UnackedGrace)); err != nil {
		return err
	}
	if o.Unattended, err = c.incidents(`AND resolution = 'quiet' AND acknowledged_at IS NULL
		AND resolved_at >= $2 AND resolved_at < $3`, p.Start, p.End); err != nil {
		return err
	}
	o.SensorsDown = []Object{}
	rows, err := c.q.Query(c.ctx, `SELECT s.cluster_id, s.node, s.state FROM runtime_sensors s JOIN clusters c ON c.id = s.cluster_id
		WHERE s.cluster_id = ANY($1) AND c.runtime_enabled AND s.state <> 'running' AND s.state_since < $2`, c.inScope, p.End.Add(-SensorGrace))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var node, state string
		if err := rows.Scan(&id, &node, &state); err != nil {
			return err
		}
		ob := c.object(node, id)
		ob.Detail = state
		o.SensorsDown = append(o.SensorsDown, ob)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	sortObjects(o.SensorsDown)
	return nil
}

// incidents lists the critical and high incidents of the scope that match
// where (over $2 and $3) by workload, Detail their rule, Count 1 for critical
// and 2 for high: critical first.
func (c *collector) incidents(where string, a, b time.Time) ([]Object, error) {
	out := []Object{}
	rows, err := c.q.Query(c.ctx, `SELECT cluster_id, CASE WHEN namespace = '' THEN workload_name ELSE namespace || '/' || workload_name END,
		rule, severity FROM runtime_incidents WHERE cluster_id = ANY($1) AND severity IN ('critical', 'high') `+where, c.inScope, a, b)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var workload, rule, sev string
		if err := rows.Scan(&id, &workload, &rule, &sev); err != nil {
			return nil, err
		}
		ob := c.object(workload, id)
		ob.Detail, ob.Count = rule, 2
		if sev == "critical" {
			ob.Count = 1
		}
		out = append(out, ob)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Count != y.Count {
			return x.Count < y.Count // critical first
		}
		if x.Name != y.Name {
			return x.Name < y.Name
		}
		return x.Detail < y.Detail
	})
	return out, nil
}

// sortObjects orders a list by name, then clusters: the stable base order
// that the rules reorder (production first, then their own order).
func sortObjects(l []Object) {
	sort.SliceStable(l, func(i, j int) bool {
		if l[i].Name != l[j].Name {
			return l[i].Name < l[j].Name
		}
		return strings.Join(l[i].Clusters, ",") < strings.Join(l[j].Clusters, ",")
	})
}
