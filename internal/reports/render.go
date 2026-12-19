package reports

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The HTML renderer: html/template over the snapshot, for the UI view and
// the email body. A stored snapshot renders with the templates of its
// TemplateVersion (templates/v<version>/), so an archived report reads the
// same after an upgrade. The page is self-contained: inline CSS and SVG, no
// script, no remote font or image.

//go:embed templates
var templateFS embed.FS

var (
	templatesMu sync.Mutex
	templates   = map[string]*template.Template{}
)

func templateSet(version string) (*template.Template, error) {
	templatesMu.Lock()
	defer templatesMu.Unlock()
	if t, ok := templates[version]; ok {
		return t, nil
	}
	dir := "templates/v" + version
	if _, err := templateFS.ReadDir(dir); err != nil || strings.ContainsAny(version, "/.") {
		return nil, fmt.Errorf("report template version %q: not in this server", version)
	}
	t, err := template.New("report").ParseFS(templateFS, dir+"/*.html")
	if err != nil {
		return nil, err
	}
	templates[version] = t
	return t, nil
}

// RenderHTML renders a snapshot as an HTML document.
func RenderHTML(s *Snapshot) ([]byte, error) {
	t, err := templateSet(s.TemplateVersion)
	if err != nil {
		return nil, err
	}
	v, err := newView(s)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "report", v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// The view: what the templates print, formatted from the snapshot.
type view struct {
	Title     string
	Executive *execView
	// ExecCloud is the executive summary's Cloud page (template 5); nil
	// without cloud facts.
	ExecCloud *execCloudView
	Backups   *backupsView
	Security  *securityView
	// CloudCost and CloudPosture are the cloud report's pages (template 5).
	CloudCost    *cloudCostView
	CloudPosture *cloudPostureView
	Definitions  *defsView
}

// PageHead is a page's heading and footer.
type PageHead struct {
	Kicker, Heading string
	Foot            foot
}

type foot struct {
	Text, Note  string
	Page, Pages int
}

type kpi struct{ Label, Value, Note, Trend string }

type areaRow struct{ Area, Status, Class, Text, Change, Trend string }

type actionRow struct {
	N                int
	Text, Owner, Due string
}

type bar struct {
	Label, Title, Class string
	Height              int // percent of the chart
}

type chart struct {
	Title, Note string
	Bars        []bar
}

type execView struct {
	PageHead
	Lead         []Segment
	KPIs         []kpi
	ChangeHeader string
	Areas        []areaRow
	ActionsTitle string
	Actions      []actionRow
	NoActions    string
	Trends       []chart
}

type attentionRow struct {
	Database, Cluster, Issue, RPO, Gap string
	GapBad                             bool
}

type engineRow struct{ Engine, Targets, Success, RestoreTested string }

// restoreTestRow is a row of the Restore tests table (template 4): the
// result's pill (Class as statusClass), a Cleanup pending pill, and the
// reason under them.
type restoreTestRow struct {
	Job, Where, Tested, Result, Class, Reason, Age string
	Cleanup                                        bool
}

type backupsView struct {
	PageHead
	KPIs      []kpi
	Attention []attentionRow
	More      string
	Trends    []chart
	Engines   []engineRow
	// RestoreTests and TestsMore are template 4's; empty for an older
	// snapshot, which has no restore tests.
	RestoreTests []restoreTestRow
	TestsMore    string
}

type imageRow struct{ Image, Critical, Fix string }

type evidenceRow struct{ Control, Period, Status, Class string }

type scoreRow struct{ Cluster, Score, Change, Trend string }

type securityView struct {
	PageHead
	KPIs     []kpi
	Trend    chart
	Images   []imageRow
	Evidence []evidenceRow
	Runtime  []evidenceRow
	Scores   []scoreRow
	PrevName string
}

type thresholdRow struct{ Area, Watch, Act string }

type defsView struct {
	PageHead
	Thresholds []thresholdRow
	Days       string
	Version    string
	// ClusterTerms and CloudTerms are which definitions the page gives
	// (template 5): the cloud report's are the cloud ones only.
	ClusterTerms, CloudTerms bool
}

var reportNames = map[Type]string{Executive: "executive summary", Backups: "backups and recoverability", Security: "security and compliance",
	Cloud: "cloud cost and posture"}

var cadenceNames = map[Cadence]string{Weekly: "Weekly", Monthly: "Monthly", Quarterly: "Quarterly"}

func statusClass(s Status) string {
	switch s {
	case OnTrack:
		return "g"
	case Watch:
		return "a"
	case Act:
		return "r"
	}
	return "n"
}

func newView(s *Snapshot) (*view, error) {
	gen, err := time.Parse(time.RFC3339, s.Report.GeneratedAt)
	if err != nil {
		return nil, fmt.Errorf("snapshot generated_at: %w", err)
	}
	name := cadenceNames[s.Report.Cadence] + " " + reportNames[s.Report.Type]
	scope := "All clusters"
	if len(s.Scope.Subscriptions) > 0 {
		scope = "All clusters and subscriptions"
	}
	if s.Scope.Selector != "all" {
		scope = "Scope " + s.Scope.Selector
	}
	v := &view{Title: fmt.Sprintf("Olympos — %s, %s", name, s.Period.Label)}
	f := foot{
		Text: fmt.Sprintf("%s · %s (%s) · generated %s %s", s.Report.Name, scope, scopeCount(s),
			gen.Format("Jan 02 2006 15:04"), s.Report.Timezone),
		Note: "UTC days " + s.Period.UTCStart + " to " + dayBefore(s.Period.UTCEnd) + " · template " + s.TemplateVersion,
	}
	if s.Report.Late {
		f.Note = "made late (Olympos was down at the send time) · " + f.Note
	}
	var heads []*PageHead
	head := func(heading string) PageHead {
		h := PageHead{Kicker: fmt.Sprintf("%s · page %d", s.Period.Label, len(heads)+1), Heading: heading, Foot: f}
		h.Foot.Page = len(heads) + 1
		return h
	}
	backups, security := sections(s.Report.Type)
	if s.Report.Type == Executive {
		v.Executive = execPage(s)
		v.Executive.PageHead = head(s.Period.Label)
		v.Executive.Kicker = capital(name)
		heads = append(heads, &v.Executive.PageHead)
		if v.ExecCloud = execCloud(s); v.ExecCloud != nil {
			v.ExecCloud.PageHead = head("Cloud")
			heads = append(heads, &v.ExecCloud.PageHead)
		}
	}
	if backups {
		v.Backups = backupsPage(s)
		v.Backups.PageHead = head("Backups and recoverability")
		heads = append(heads, &v.Backups.PageHead)
	}
	if security {
		v.Security = securityPage(s)
		v.Security.PageHead = head("Security and compliance")
		heads = append(heads, &v.Security.PageHead)
	}
	if s.Report.Type == Cloud {
		v.CloudCost = cloudCostPage(s)
		v.CloudCost.PageHead = head("Cloud cost")
		heads = append(heads, &v.CloudCost.PageHead)
		v.CloudPosture = cloudPosturePage(s)
		v.CloudPosture.PageHead = head("Cloud posture")
		heads = append(heads, &v.CloudPosture.PageHead)
	}
	v.Definitions = &defsView{Thresholds: thresholdRows(s.Report.Thresholds, s.TemplateVersion, s.Report.Type),
		Days: s.Period.UTCStart + " to " + dayBefore(s.Period.UTCEnd), Version: s.TemplateVersion,
		ClusterTerms: s.Report.Type != Cloud, CloudTerms: hasCloud(s.Report.Type)}
	v.Definitions.PageHead = head("Definitions")
	heads = append(heads, &v.Definitions.PageHead)
	for _, h := range heads {
		h.Foot.Pages = len(heads)
	}
	return v, nil
}

func dayBefore(date string) string {
	t, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return date
	}
	return t.AddDate(0, 0, -1).Format(time.DateOnly)
}

func shortDate(date string) string {
	t, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return date
	}
	return t.Format("Jan 02")
}

// ratioText is "27 / 38", or "no data".
func ratioText(r RatioFact) string {
	if r.Coverage == CoverageNone {
		return "no data"
	}
	return num(r.Num) + " / " + num(r.Den)
}

func pctText(r RatioFact, places int) string {
	v, ok := r.Value()
	if !ok {
		return "no data"
	}
	return pct(v, places)
}

func countText(c CountFact) string {
	if !c.Known() {
		return "no data"
	}
	return num(c.N)
}

// delta is a KPI's change: "▼ 1.3 pt vs Oct"; trend good or bad.
func delta(cur, prev float64, unit string, places int, upIsGood bool, vs string) (string, string) {
	d := round(cur, places) - round(prev, places)
	if math.Abs(d) < math.Pow(10, -float64(places))/2 {
		return "= vs " + vs, ""
	}
	arrow, good := "▲", upIsGood
	if d < 0 {
		arrow, good = "▼", !upIsGood
	}
	return fmt.Sprintf("%s %s%s vs %s", arrow, decimal(math.Abs(d), places), unit, vs), trend(good)
}

func execPage(s *Snapshot) *execView {
	cur, prev := s.Current, s.Previous
	vs := s.Period.PreviousShort
	e := &execView{Lead: s.Summary.Lead, ChangeHeader: "vs " + vs,
		ActionsTitle: "Top actions for " + s.Period.NextLabel}

	k := kpi{Label: "Backup success", Value: pctText(cur.Backups.Runs, 1)}
	if v, ok := cur.Backups.Runs.Value(); ok && prev != nil && prev.Backups != nil {
		if pv, ok := prev.Backups.Runs.Value(); ok {
			k.Note, k.Trend = delta(v, pv, " pt", 1, true, vs)
		}
	}
	e.KPIs = append(e.KPIs, k)

	k = kpi{Label: "Availability", Value: pctText(cur.Availability.Availability, 2)}
	if slo := cur.Availability.SLOMet; slo.Coverage != CoverageNone && slo.Den > 0 {
		if slo.Num == slo.Den {
			k.Note, k.Trend = "SLO met · "+plural(slo.Den, "scenario", "scenarios"), "good"
		} else {
			k.Note, k.Trend = fmt.Sprintf("SLO missed · %s of %s", num(slo.Den-slo.Num), plural(slo.Den, "scenario", "scenarios")), "bad"
		}
	}
	e.KPIs = append(e.KPIs, k)

	sf := cur.Security
	k = kpi{Label: "Critical CVEs open", Value: countText(sf.CriticalOpen)}
	if sf.CriticalOpen.Known() {
		k.Note = has(sf.FixableCriticals.N) + " a fix"
		if prev != nil && prev.Security != nil && prev.Security.CriticalOpen.Known() {
			d, t := delta(float64(sf.CriticalOpen.N), float64(prev.Security.CriticalOpen.N), "", 0, false, vs)
			k.Note, k.Trend = d+" · "+k.Note, t
		}
	}
	e.KPIs = append(e.KPIs, k)

	rt := cur.Backups.RestoreTested
	k = kpi{Label: "Restore-tested · 90 d", Value: ratioText(rt)}
	if rt.Coverage != CoverageNone {
		k.Note = num(rt.Den-rt.Num) + " not tested"
	}
	e.KPIs = append(e.KPIs, k)

	for _, a := range s.Summary.Areas {
		e.Areas = append(e.Areas, areaRow{Area: a.Area, Status: a.Status.Label(), Class: statusClass(a.Status),
			Text: a.Text, Change: a.Change, Trend: a.Trend})
	}
	for i, a := range s.Summary.Actions {
		e.Actions = append(e.Actions, actionRow{N: i + 1, Text: a.Text, Owner: a.Owner, Due: shortDate(a.Due)})
	}
	if len(e.Actions) == 0 {
		e.NoActions = NoActions
	}
	areas := map[string]Status{}
	for _, a := range s.Summary.Areas {
		areas[a.Area] = a.Status
	}
	e.Trends = []chart{
		trendChart("Backup success · "+periodsWord(s), s.Trend, areas[AreaBackups], func(p TrendPoint) (float64, bool, string) {
			v, ok := p.BackupSuccess.Value()
			return v, ok, pct(v, 1)
		}, 100),
		trendChart("Critical CVEs open · period end", s.Trend, areas[AreaSecurity], func(p TrendPoint) (float64, bool, string) {
			return float64(p.CriticalOpen.N), p.CriticalOpen.Known(), num(p.CriticalOpen.N)
		}, 0),
	}
	return e
}

func periodsWord(s *Snapshot) string {
	switch s.Report.Cadence {
	case Weekly:
		return fmt.Sprintf("%d weeks", TrendPeriods)
	case Quarterly:
		return fmt.Sprintf("%d quarters", TrendPeriods)
	}
	return fmt.Sprintf("%d months", TrendPeriods)
}

// trendChart draws one bar per period; scale 0 scales to the largest value.
// The last bar has the colour of its area's status, the others are muted; a
// period without data has an empty bar marked "no data".
func trendChart(title string, points []TrendPoint, st Status, value func(TrendPoint) (float64, bool, string), scale float64) chart {
	c := chart{Title: title}
	top := scale
	if top == 0 {
		for _, p := range points {
			if v, ok, _ := value(p); ok {
				top = math.Max(top, v)
			}
		}
	}
	for i, p := range points {
		v, ok, text := value(p)
		b := bar{Label: p.Label, Class: "m", Title: p.Label + ": " + text}
		if !ok {
			b.Class, b.Title = "nd", p.Label+": no data"
		} else if top > 0 {
			b.Height = int(math.Round(100 * v / top))
		}
		if ok && i == len(points)-1 {
			b.Class = "s" + statusClass(st)
		}
		if ok && b.Height < 2 {
			b.Height = 2
		}
		c.Bars = append(c.Bars, b)
	}
	return c
}

var engineNames = map[string]string{"postgresql": "PostgreSQL", "clickhouse": "ClickHouse", "vault": "Vault", "openbao": "OpenBao"}

// MaxRestoreTestRows is how many rows the backups page's Restore tests
// table shows; the rest are counted below it.
const MaxRestoreTestRows = 4

// MaxAttentionRows is how many rows the backups page's Needs attention table
// shows; the rest are counted below it.
const MaxAttentionRows = 6

func backupsPage(s *Snapshot) *backupsView {
	b := s.Current.Backups
	o := s.Objects
	v := &backupsView{}
	cov := kpi{Label: "Coverage", Value: ratioText(b.Coverage)}
	if x, ok := b.Coverage.Value(); ok {
		cov.Note = pct(x, 0) + " of discovered databases"
	}
	runs := kpi{Label: "Run success", Value: pctText(b.Runs, 1)}
	if b.Runs.Coverage != CoverageNone {
		runs.Note = fmt.Sprintf("%s ok · %s partial · %s failed · %s missed", num(b.Outcomes.Succeeded), num(b.Outcomes.Partial),
			num(b.Outcomes.Failed), num(b.Outcomes.Missed))
	}
	rpo := kpi{Label: "RPO met", Value: ratioText(b.RPOMet)}
	if b.RPOMet.Coverage != CoverageNone {
		rpo.Note = plural(b.RPOMet.Den-b.RPOMet.Num, "database", "databases") + " missed " + its(int(b.RPOMet.Den-b.RPOMet.Num)) + " RPO"
	}
	rt := kpi{Label: "Restore-tested · 90 d", Value: ratioText(b.RestoreTested)}
	if b.RestoreTested.Coverage != CoverageNone {
		rt.Note = num(b.RestoreTested.Den-b.RestoreTested.Num) + " not tested"
		if b.RestoreTested.Den > b.RestoreTested.Num {
			rt.Trend = "bad"
		}
	}
	v.KPIs = []kpi{cov, runs, rpo, rt}

	var rows []attentionRow
	for _, x := range prodFirst(o.NoJob, nil) {
		rows = append(rows, attentionRow{Database: x.Name, Cluster: strings.Join(x.Clusters, ", "), Issue: "No backup job", RPO: "—", Gap: "never backed up"})
	}
	for _, x := range prodFirst(o.RPOMissed, worstGap) {
		rows = append(rows, attentionRow{Database: x.Name, Cluster: strings.Join(x.Clusters, ", "), Issue: "RPO missed",
			RPO: hours(x.Limit), Gap: hours(x.Value), GapBad: true})
	}
	for _, x := range prodFirst(o.FailingJobs, mostCount) {
		issue := plural(x.Count, "failed or missed run", "failed or missed runs")
		if x.Detail == "failed" || x.Detail == "missed" {
			issue += "; the last one " + x.Detail
		}
		rows = append(rows, attentionRow{Database: x.Name, Cluster: strings.Join(x.Clusters, ", "), Issue: capital(issue), RPO: "—", Gap: "—"})
	}
	// A failed restore test, or a test server still to be removed (template 4).
	var tests int64
	for _, x := range b.RestoreTests {
		var issue string
		switch {
		case x.Status == "failed" && x.CleanupPending:
			issue = "Restore test failed; cleanup pending"
		case x.Status == "failed":
			issue = "Restore test failed"
		case x.CleanupPending:
			issue = "Restore test cleanup pending"
		default:
			continue
		}
		tests++
		rows = append(rows, attentionRow{Database: x.Job, Cluster: x.Cluster, Issue: issue, RPO: "—", Gap: "—"})
	}
	untested := prodFirst(o.Untested, nil)
	for _, x := range untested {
		rows = append(rows, attentionRow{Database: x.Name, Cluster: strings.Join(x.Clusters, ", "), Issue: "Not restore-tested in 90 days", RPO: "—", Gap: "—"})
	}
	shown := min(len(rows), MaxAttentionRows)
	if n := total(o.NoJob, o.Totals.NoJob) + total(o.RPOMissed, o.Totals.RPOMissed) + total(o.FailingJobs, o.Totals.FailingJobs) +
		tests + total(o.Untested, o.Totals.Untested); n > int64(shown) {
		where := "the full lists are in the report's data"
		if n > int64(len(rows)) {
			where = fmt.Sprintf("the report's data lists the first %d of each kind", MaxObjects)
		}
		v.More = fmt.Sprintf("+ %s more (%s).", num(n-int64(shown)), where)
	}
	rows = rows[:shown]
	v.Attention = rows

	areas := map[string]Status{}
	for _, a := range s.Summary.Areas {
		areas[a.Area] = a.Status
	}
	v.Trends = []chart{
		trendChart("Restores tested per period", s.Trend, areas[AreaRecoverability], func(p TrendPoint) (float64, bool, string) {
			return float64(p.Restores.N), p.Restores.Known(), num(p.Restores.N)
		}, 0),
		trendChart("Backup success · "+periodsWord(s), s.Trend, areas[AreaBackups], func(p TrendPoint) (float64, bool, string) {
			x, ok := p.BackupSuccess.Value()
			return x, ok, pct(x, 1)
		}, 100),
	}
	for _, e := range b.Engines {
		label := engineNames[e.Engine]
		if label == "" {
			label = e.Engine
		}
		v.Engines = append(v.Engines, engineRow{Engine: label, Targets: num(e.Targets), Success: pctText(e.Runs, 1),
			RestoreTested: ratioText(e.RestoreTested)})
	}
	for i, x := range b.RestoreTests {
		if i == MaxRestoreTestRows {
			break
		}
		r := restoreTestRow{Job: x.Job, Where: x.Cluster, Tested: "never", Reason: x.Reason, Age: "—", Cleanup: x.CleanupPending}
		if e := x.Engine; e != "" {
			if label := engineNames[e]; label != "" {
				e = label
			}
			r.Where += " · " + e
		}
		r.Result, r.Class = restoreTestResult(x.Status)
		if x.TestedAt != nil {
			r.Tested = x.TestedAt.Format("Jan 02 15:04")
		}
		if x.BackupAge > 0 {
			r.Age = ageText(x.BackupAge)
		}
		v.RestoreTests = append(v.RestoreTests, r)
	}
	if n := max(b.RestoreTestsTotal, int64(len(b.RestoreTests))); n > int64(len(v.RestoreTests)) {
		where := "the full list is in the report's data"
		if n > int64(len(b.RestoreTests)) {
			where = fmt.Sprintf("the report's data lists the first %d", MaxObjects)
		}
		v.TestsMore = fmt.Sprintf("+ %s more (%s).", num(n-int64(len(v.RestoreTests))), where)
	}
	return v
}

// restoreTestResult is a restore test's pill: its label and class, in the
// web UI's tones (passed ok, partly tested warn, failed and missed crit,
// cancelled and never tested muted).
func restoreTestResult(status string) (string, string) {
	switch status {
	case "passed":
		return "Passed", "g"
	case "partly":
		return "Partly tested", "a"
	case "failed":
		return "Failed", "r"
	case "missed":
		return "Missed", "r"
	case "cancelled":
		return "Cancelled", "n"
	case "none":
		return "Not tested yet", "n"
	}
	return capital(status), "n"
}

// ageText is a backup's age as the web UI says it: "40 min", "26 h",
// "3 days".
func ageText(d time.Duration) string {
	s := int64(math.Round(d.Seconds()))
	if s < 60 {
		return num(s) + "\u00a0s"
	}
	m := int64(math.Round(float64(s) / 60))
	if m < 60 {
		return num(m) + "\u00a0min"
	}
	h := int64(math.Round(float64(m) / 60))
	if h < 48 {
		return num(h) + "\u00a0h"
	}
	return num(int64(math.Round(float64(h)/24))) + "\u00a0days" // 48 h and more: at least 2 days
}

func securityPage(s *Snapshot) *securityView {
	cur, prev := s.Current, s.Previous
	sf, cf, af := cur.Security, cur.Change, cur.Access
	t := s.Report.Thresholds
	vs := s.Period.PreviousShort
	v := &securityView{PrevName: vs}

	mttr := kpi{Label: "Critical CVE MTTR", Value: "no data"}
	if sf.CVEMTTRDays.Coverage != CoverageNone {
		if sf.CVEMTTRDays.N > 0 {
			mttr.Value = decimal(sf.CVEMTTRDays.Value, 1) + " d"
			mttr.Note = "target " + decimal(t.CVEMTTRActDays, 0) + " d"
			if prev != nil && prev.Security != nil && prev.Security.CVEMTTRDays.N > 0 {
				d, tr := delta(sf.CVEMTTRDays.Value, prev.Security.CVEMTTRDays.Value, " d", 1, false, vs)
				mttr.Note, mttr.Trend = d+" · "+mttr.Note, tr
			}
		} else {
			mttr.Value, mttr.Note = "—", "no critical CVE fixed"
		}
	}
	fix := kpi{Label: "Fixable criticals", Value: "no data"}
	if sf.CriticalOpen.Known() {
		fix.Value, fix.Note = num(sf.FixableCriticals.N)+" / "+num(sf.CriticalOpen.N), "fix released, not deployed"
	}
	pol := kpi{Label: "Policy violations", Value: countText(sf.PolicyViolations)}
	if sf.PolicyViolations.Known() && prev != nil && prev.Security != nil && prev.Security.PolicyViolations.Known() {
		pol.Note, pol.Trend = delta(float64(sf.PolicyViolations.N), float64(prev.Security.PolicyViolations.N), "", 0, false, vs)
	}
	cis := kpi{Label: "CIS score · fleet", Value: "no data"}
	if sf.CIS.Coverage != CoverageNone && sf.CIS.N > 0 {
		cis.Value = decimal(sf.CIS.Value, 0) + " %"
		cis.Note = "kube-bench, " + plural(sf.CIS.N, "cluster", "clusters")
		if prev != nil && prev.Security != nil && prev.Security.CIS.N > 0 {
			cis.Note, cis.Trend = delta(sf.CIS.Value, prev.Security.CIS.Value, " pt", 1, true, vs)
		}
	}
	v.KPIs = []kpi{mttr, fix, pol, cis}

	areas := map[string]Status{}
	for _, a := range s.Summary.Areas {
		areas[a.Area] = a.Status
	}
	v.Trend = trendChart("Critical CVEs open · period end", s.Trend, areas[AreaSecurity], func(p TrendPoint) (float64, bool, string) {
		return float64(p.CriticalOpen.N), p.CriticalOpen.Known(), num(p.CriticalOpen.N)
	}, 0)
	for i, im := range s.Objects.RiskyImages {
		if i == 5 {
			break
		}
		v.Images = append(v.Images, imageRow{Image: im.Name, Critical: num(im.Count), Fix: im.Detail})
	}

	ev := func(control, text string, st Status) evidenceRow {
		return evidenceRow{Control: control, Period: text, Status: st.Label(), Class: statusClass(st)}
	}
	flag := func(bad bool, st Status) Status {
		if bad {
			return st
		}
		return OnTrack
	}
	if cf.Coverage == CoverageNone {
		v.Evidence = append(v.Evidence, ev("Secret changes approved by a second person", "no data", NoData),
			ev("Changes made outside Olympos", "no data", NoData))
	} else {
		total := cf.Approved + cf.Unapproved
		v.Evidence = append(v.Evidence,
			ev("Secret changes approved by a second person", fmt.Sprintf("%s of %s", num(cf.Approved), num(total)), flag(cf.Unapproved > 0, Act)),
			ev("Changes made outside Olympos", outsideText(cf.Outside, s.Objects.Outside, s.Objects.Totals.Outside), flag(atLeast(cf.Outside, t.OutsideChangesWatch), Watch)))
	}
	if cf.RestoreCoverage == CoverageNone {
		v.Evidence = append(v.Evidence, ev("Restore requests", "no data", NoData))
	} else {
		v.Evidence = append(v.Evidence, ev("Restore requests", fmt.Sprintf("%s finished · %s break-glass", num(cf.Restores), num(cf.BreakGlass)),
			flag(cf.BreakGlass > 0, Act)))
	}
	if !af.PrincipalsActive.Known() {
		v.Evidence = append(v.Evidence, ev("Access review", "all-cluster reports only", NoData))
	} else {
		v.Evidence = append(v.Evidence, ev("Access review", fmt.Sprintf("%s with access · %s added · %s removed · %s · %s with approval rights",
			plural(af.PrincipalsActive.N, "person", "people"), plural(af.GrantsAdded.N, "grant", "grants"), num(af.GrantsRemoved.N),
			plural(af.StaleGrants.N, "stale grant", "stale grants"), plural(af.GuestApprovers.N, "guest", "guests")),
			flag(af.StaleGrants.N > 0 || af.GuestApprovers.N > 0, Watch)))
	}
	v.Evidence = append(v.Evidence, ev("Credentials in ConfigMaps", fmt.Sprintf("%s open at period end%s", num(sf.ConfigMapCredentials.N),
		inNames(s.Objects.ConfigMapCredentials, s.Objects.Totals.ConfigMapCredentials)), flag(sf.ConfigMapCredentials.N > 0, Watch)))
	if sf.NoDefaultDeny.Known() {
		v.Evidence = append(v.Evidence, ev("Namespaces without default-deny", fmt.Sprintf("%s · %s in production",
			num(sf.NoDefaultDeny.N), num(sf.NoDefaultDenyProd)), flag(sf.NoDefaultDenyProd > 0, Watch)))
	}

	for _, a := range s.Summary.Areas {
		if a.Area == AreaRuntime {
			v.Runtime = append(v.Runtime, evidenceRow{Control: "Runtime detection (Falco)", Period: a.Text, Status: a.Status.Label(), Class: statusClass(a.Status)})
		}
	}

	prevScores := map[string]float64{}
	if prev != nil && prev.Security != nil {
		for _, c := range prev.Security.CISClusters {
			prevScores[c.Cluster] = c.Score
		}
	}
	scores := append([]ClusterScoreFact(nil), sf.CISClusters...)
	sort.SliceStable(scores, func(i, j int) bool { return scores[i].Score > scores[j].Score })
	for _, c := range scores {
		r := scoreRow{Cluster: c.Cluster, Score: decimal(c.Score, 0) + " %", Change: "—"}
		if p, ok := prevScores[c.Cluster]; ok {
			d := round(c.Score, 0) - round(p, 0)
			switch {
			case d > 0:
				r.Change, r.Trend = "+"+decimal(d, 0), "good"
			case d < 0:
				r.Change, r.Trend = "−"+decimal(-d, 0), "bad"
			default:
				r.Change = "0"
			}
		}
		v.Scores = append(v.Scores, r)
	}
	return v
}

func outsideText(n int64, l []Object, of int64) string {
	if n == 0 {
		return "none"
	}
	return num(n) + inNames(l, of)
}

// inNames is " (a, b and c)" of the objects' names, or "", for a list cut
// from n objects.
func inNames(l []Object, n int64) string {
	if len(l) == 0 {
		return ""
	}
	return " (" + namesOf(l, total(l, n)) + ")"
}

// thresholdRows are the table of a snapshot's thresholds, as its template
// version had them: an archived report renders as it was made. Template 5
// adds the Cloud rows to the reports with the Cloud area; the cloud
// report has those only.
func thresholdRows(t Thresholds, version string, typ Type) []thresholdRow {
	if version == "1" || version == "2" {
		return thresholdRowsV2(t)
	}
	var cloud []thresholdRow
	if v, _ := strconv.Atoi(version); v >= 5 && hasCloud(typ) {
		cloud = cloudThresholdRows(t)
		if typ == Cloud {
			return cloud
		}
	}
	n := func(v int64) string { return num(v) }
	// least is a count condition; 0 turns it off.
	least := func(v int64, what string) string {
		if v == 0 {
			return "off"
		}
		return "at least " + num(v) + what
	}
	return append([]thresholdRow{
		{"Backups: run success", "below " + pct(t.BackupSuccessWatch, 1), "below " + pct(t.BackupSuccessAct, 1)},
		{"Recoverability: backups not restore-tested in 90 days", "more than " + n(t.UntestedWatch), "more than " + pct(t.UntestedActPercent, 0) + " of covered"},
		{"Availability: customer-facing", "below " + pct(t.AvailabilityWatch, 2), "a scenario below its SLO"},
		{"Security: critical CVE MTTR (or oldest open, when none fixed)", "over " + decimal(t.CVEMTTRWatchDays, 1) + " d", "over " + decimal(t.CVEMTTRActDays, 1) + " d"},
		{"Security: fixable CVEs · ConfigMap credentials · no default-deny (production) · stale access",
			each(least, t.CVEFixableWatch, t.ConfigMapCredentialsWatch, t.NoDefaultDenyWatch, t.StaleAccessWatch), "—"},
		{"Runtime: critical or high unacknowledged at period end, open over 4 h", "—", least(t.RuntimeUnackedAct, "")},
		{"Runtime: incidents closed unacknowledged", least(t.RuntimeUnattendedHighWatch, " critical or high"), least(t.RuntimeUnattendedCriticalAct, " critical")},
		{"Runtime: sensors down over 1 h", least(t.RuntimeSensorsWatch, ""), "—"},
		{"Runtime: median time to acknowledge", "over " + decimal(t.RuntimeTTAWatchHours, 0) + " h", "over " + decimal(t.RuntimeTTAActHours, 0) + " h"},
		{"Platform: clusters", least(t.EOLSoonWatch, " reaching end of life in 90 days"), least(t.PastEOLAct, " past end of life")},
		{"Change control", least(t.OutsideChangesWatch, " change outside Olympos"), least(t.UnapprovedAct, " unapproved change or break-glass restore")},
	}, cloud...)
}

// each is one count condition per value, or "at least n each" when they
// are the same.
func each(least func(int64, string) string, v ...int64) string {
	same := true
	for _, x := range v[1:] {
		same = same && x == v[0]
	}
	if same && v[0] > 0 {
		return least(v[0], " each")
	}
	parts := make([]string, len(v))
	for i, x := range v {
		parts[i] = least(x, "")
	}
	return strings.Join(parts, " · ")
}

// thresholdRowsV2 is the table of templates 1 and 2.
func thresholdRowsV2(t Thresholds) []thresholdRow {
	n := func(v int64) string { return num(v) }
	return []thresholdRow{
		{"Backups: run success", "below " + pct(t.BackupSuccessWatch, 1), "below " + pct(t.BackupSuccessAct, 1)},
		{"Recoverability: backups not restore-tested in 90 days", "more than " + n(t.UntestedWatch), "more than " + pct(t.UntestedActPercent, 0) + " of covered"},
		{"Availability: customer-facing", "below " + pct(t.AvailabilityWatch, 2), "a scenario below its SLO"},
		{"Security: critical CVE MTTR (or oldest open, when none fixed)", "over " + decimal(t.CVEMTTRWatchDays, 1) + " d", "over " + decimal(t.CVEMTTRActDays, 1) + " d"},
		{"Runtime: critical or high incidents not acknowledged at period end", "—", "at least " + n(t.RuntimeUnackedAct)},
		{"Runtime: sensors not running", "at least " + n(t.RuntimeSensorsWatch), "—"},
		{"Runtime: median time to acknowledge", "over " + decimal(t.RuntimeTTAWatchHours, 0) + " h", "over " + decimal(t.RuntimeTTAActHours, 0) + " h"},
		{"Platform: clusters", "at least " + n(t.EOLSoonWatch) + " reaching end of life in 90 days", "at least " + n(t.PastEOLAct) + " past end of life"},
		{"Change control", "at least " + n(t.OutsideChangesWatch) + " change outside Olympos", "at least " + n(t.UnapprovedAct) + " unapproved change or break-glass restore"},
	}
}
