package reports

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The text rules: each area's status by the thresholds (spec §6), what
// happened, the lead sentence and the Top actions (the rule table of
// docs/design/scheduled-reports.md). Everything is computed from the
// snapshot alone, by rules, never by a language model: the same snapshot
// always gives the same text. A change here that changes what a snapshot
// says is a new TemplateVersion.

// Status is an area's status.
type Status string

const (
	OnTrack Status = "on_track"
	Watch   Status = "watch"
	Act     Status = "act"
	NoData  Status = "no_data"
)

// Label is how a status is shown: always in words, never by colour alone.
func (s Status) Label() string {
	switch s {
	case OnTrack:
		return "On track"
	case Watch:
		return "Watch"
	case Act:
		return "Act"
	}
	return "No data"
}

// The areas.
const (
	AreaChange         = "Change control"
	AreaRecoverability = "Recoverability"
	AreaBackups        = "Backups"
	AreaSecurity       = "Security"
	AreaRuntime        = "Runtime"
	AreaPlatform       = "Platform"
	AreaAvailability   = "Availability"
	AreaCloud          = "Cloud"
)

// ruleAreas is the order of the Top actions [decided, 2026-11-30]: data
// loss and integrity first, Runtime right after Security; Cloud (template
// 5) last.
var ruleAreas = []string{AreaChange, AreaRecoverability, AreaBackups, AreaSecurity, AreaRuntime, AreaPlatform, AreaAvailability, AreaCloud}

// displayAreas is the order of the status-by-area table (spec §2).
var displayAreas = []string{AreaBackups, AreaRecoverability, AreaAvailability, AreaSecurity, AreaRuntime, AreaPlatform, AreaChange, AreaCloud}

// typeAreas are the areas each report type has. The executive summary has
// Cloud only when a cloud subscription is in its scope (Facts.Cloud).
func typeAreas(t Type) []string {
	switch t {
	case Backups:
		return []string{AreaBackups, AreaRecoverability}
	case Security:
		return []string{AreaSecurity, AreaRuntime, AreaChange}
	case Cloud:
		return []string{AreaCloud}
	}
	return displayAreas
}

// AreaSummary is one row of the status-by-area table.
type AreaSummary struct {
	Area   string `json:"area"`
	Status Status `json:"status"`
	// Text is what happened; Headline the phrase the lead sentence uses for
	// a Watch or Act area.
	Text     string `json:"text"`
	Headline string `json:"headline,omitempty"`
	// Change is the "vs previous period" cell; Trend "good", "bad" or "".
	Change string `json:"change"`
	Trend  string `json:"trend,omitempty"`
}

// Segment is a piece of the lead sentence; Strong ones are in bold.
type Segment struct {
	Text   string `json:"text"`
	Strong bool   `json:"strong,omitempty"`
}

// Action is one of the Top actions.
type Action struct {
	Rule   string `json:"rule"`
	Area   string `json:"area"`
	Status Status `json:"status"`
	Text   string `json:"text"`
	Owner  string `json:"owner"`
	Due    string `json:"due"` // a date in the definition's time zone
	Count  int64  `json:"count"`
}

// Summary is what the rules say of a snapshot.
type Summary struct {
	Areas   []AreaSummary `json:"areas"`
	Lead    []Segment     `json:"lead"`
	Actions []Action      `json:"actions"`
}

// MaxActions is how many Top actions a report lists.
const MaxActions = 5

// NoActions is what the Top actions say when no rule fires.
const NoActions = "No actions this period."

// Summarize applies the rules to a snapshot.
func Summarize(s *Snapshot) Summary {
	out := Summary{Areas: []AreaSummary{}, Lead: []Segment{}, Actions: []Action{}}
	status := map[string]Status{}
	for _, a := range typeAreas(s.Report.Type) {
		if a == AreaCloud && s.Report.Type == Executive && s.Current.Cloud == nil {
			continue
		}
		as := area(s, a)
		status[a] = as.Status
		out.Areas = append(out.Areas, as)
	}
	out.Lead = lead(out.Areas)
	if s.Report.Type == Executive {
		out.Actions = actions(s, status)
	}
	return out
}

// area computes one area's row.
func area(s *Snapshot, name string) AreaSummary {
	cur, prev := &s.Current, s.Previous
	if prev == nil {
		prev = &Facts{}
	}
	t := s.Report.Thresholds
	o := &s.Objects
	a := AreaSummary{Area: name, Status: NoData, Text: "No data for this period.", Change: "—"}
	switch name {
	case AreaBackups:
		b := cur.Backups
		v, ok := b.Runs.Value()
		if !ok {
			break
		}
		a.Status = below(v, t.BackupSuccessWatch, t.BackupSuccessAct)
		a.Text = fmt.Sprintf("%s of %s runs succeeded.", pct(v, 1), num(b.Runs.Den))
		if n := len(o.NoJob); n > 0 {
			a.Text += fmt.Sprintf(" %s without a backup job.", plural(int64(n), "database", "databases"))
		}
		if n := len(o.RPOMissed); n > 0 {
			a.Text += fmt.Sprintf(" %s missed %s RPO.", plural(int64(n), "database", "databases"), its(n))
		}
		a.Headline = fmt.Sprintf("only %s of backup runs succeeded", pct(v, 1))
		if prev.Backups != nil {
			if pv, ok := prev.Backups.Runs.Value(); ok {
				a.Change, a.Trend = change(round(v, 1), round(pv, 1), pct(pv, 1), true)
			}
		}
		a.Text += partial(b.Runs.Coverage)
	case AreaRecoverability:
		b := cur.Backups
		r := b.RestoreTested
		if r.Coverage == CoverageNone {
			break
		}
		untested := r.Den - r.Num
		a.Status = OnTrack
		switch {
		case r.Den > 0 && float64(untested)*100 > t.UntestedActPercent*float64(r.Den):
			a.Status = Act
		case untested > t.UntestedWatch:
			a.Status = Watch
		}
		tested := plural(b.Restores.Succeeded, "restore", "restores") + " tested this period"
		switch {
		case r.Den == 0:
			a.Text = tested + "; no database has a backup job."
		case untested == 0:
			a.Text = tested + "; every backup was restore-tested in 90 days."
		default:
			a.Text = fmt.Sprintf("%s, but %s of %s backups (%s) were not restore-tested in 90 days.", tested,
				num(untested), num(r.Den), pct(100*float64(untested)/float64(r.Den), 0))
		}
		a.Headline = fmt.Sprintf("%s not restore-tested in 90 days", plural(untested, "backup was", "backups were"))
		if pb := prev.Backups; pb != nil && pb.RestoreTested.Coverage != CoverageNone {
			pu := pb.RestoreTested.Den - pb.RestoreTested.Num
			a.Change, a.Trend = change(float64(untested), float64(pu), num(pu), false)
		}
		a.Text += partial(r.Coverage)
	case AreaAvailability:
		av := cur.Availability
		v, ok := av.Availability.Value()
		if !ok {
			break
		}
		missed := av.SLOMet.Den - av.SLOMet.Num
		a.Status = OnTrack
		switch {
		case missed > 0:
			a.Status = Act
		case v < t.AvailabilityWatch:
			a.Status = Watch
		}
		a.Text = fmt.Sprintf("Customer-facing checks %s.", pct(v, 2))
		if missed > 0 {
			a.Text += fmt.Sprintf(" %s of %s below %s SLO.", num(missed), plural(av.SLOMet.Den, "scenario", "scenarios"), its(int(missed)))
			a.Headline = fmt.Sprintf("%s missed %s SLO", plural(missed, "customer-facing scenario", "customer-facing scenarios"), its(int(missed)))
		} else {
			a.Text += " Every scenario met its SLO."
			a.Headline = fmt.Sprintf("customer-facing availability was %s", pct(v, 2))
		}
		if prev.Availability != nil {
			if pv, ok := prev.Availability.Availability.Value(); ok {
				a.Change, a.Trend = change(round(v, 2), round(pv, 2), pct(pv, 2), true)
			}
		}
		a.Text += partial(av.Availability.Coverage)
	case AreaSecurity:
		sf := cur.Security
		days, fixed, ok := securityDays(sf)
		hygiene := securityWatch(s)
		if !ok {
			// No CVE data (no image scanned in the scope): the findings with
			// data still make the area Watch; else it has no data.
			var texts []string
			for _, h := range hygiene {
				if h.text != "" {
					texts = append(texts, h.text)
				}
			}
			for _, h := range hygiene {
				if h.watch {
					a.Status, a.Headline = Watch, h.headline
					a.Text = "No image was scanned. " + strings.Join(texts, " ")
					break
				}
			}
			break
		}
		a.Status = above(days, t.CVEMTTRWatchDays, t.CVEMTTRActDays)
		a.Text = fmt.Sprintf("%s open (%s a fix).", plural(sf.CriticalOpen.N, "critical CVE", "critical CVEs"),
			has(sf.FixableCriticals.N))
		if fixed {
			a.Text += fmt.Sprintf(" Critical fixes take %s days on average, target %s.", decimal(days, 1), decimal(t.CVEMTTRActDays, 0))
			a.Headline = fmt.Sprintf("critical fixes take %s days on average", decimal(days, 1))
		} else {
			a.Text += " No critical CVE was fixed this period"
			if sf.CriticalOpen.N > 0 {
				a.Text += fmt.Sprintf("; the oldest open one is %s days old", decimal(days, 0))
			}
			a.Text += "."
			a.Headline = fmt.Sprintf("the oldest open critical CVE is %s days old", decimal(days, 0))
		}
		// Fixes not deployed and the hygiene findings make the area at least
		// Watch, whatever the time to fix (decided 2026-12-01). The first one
		// that does is the headline when the time rule alone is On track.
		for _, h := range hygiene {
			if h.text != "" {
				a.Text += " " + h.text
			}
		}
		if a.Status == OnTrack {
			for _, h := range hygiene {
				if h.watch {
					a.Status, a.Headline = Watch, h.headline
					break
				}
			}
		}
		if ps := prev.Security; ps != nil {
			if pd, pfixed, ok := securityDays(ps); ok && pfixed && fixed {
				a.Change, a.Trend = change(round(days, 1), round(pd, 1), decimal(pd, 1)+" d", false)
			}
		}
		a.Text += partial(sf.CVEMTTRDays.Coverage)
	case AreaRuntime:
		rf := cur.Runtime
		if !rf.Enabled && rf.Opened.Total() == 0 {
			a.Text = "Runtime detection is not enabled in this scope."
			break
		}
		if rf.Coverage == CoverageNone {
			break
		}
		tta := time.Duration(rf.MedianTTASeconds * float64(time.Second))
		ttaHours := tta.Hours()
		unattended := rf.UnattendedCritical + rf.UnattendedHigh
		ttaText := "runtime incidents take " + duration(tta) + " to acknowledge"
		unattendedText := fmt.Sprintf("%s without being acknowledged", plural(unattended,
			"critical or high runtime incident closed", "critical or high runtime incidents closed"))
		// Act's conditions, then Watch's: the first that holds sets the
		// status and names the headline.
		conds := []struct {
			status   Status
			holds    bool
			headline string
		}{
			{Act, atLeast(rf.Unacknowledged.N, t.RuntimeUnackedAct), fmt.Sprintf("%s not acknowledged",
				plural(rf.Unacknowledged.N, "critical or high runtime incident was", "critical or high runtime incidents were"))},
			{Act, atLeast(rf.UnattendedCritical, t.RuntimeUnattendedCriticalAct), unattendedText},
			{Act, rf.Acknowledged > 0 && t.RuntimeTTAActHours > 0 && ttaHours > t.RuntimeTTAActHours, ttaText},
			// A critical one is at least as bad as a high one: Watch counts both.
			{Watch, atLeast(unattended, t.RuntimeUnattendedHighWatch), unattendedText},
			{Watch, atLeast(rf.SensorsNotRunning, t.RuntimeSensorsWatch), fmt.Sprintf("%s not running",
				plural(rf.SensorsNotRunning, "runtime sensor is", "runtime sensors are"))},
			{Watch, rf.Acknowledged > 0 && t.RuntimeTTAWatchHours > 0 && ttaHours > t.RuntimeTTAWatchHours, ttaText},
		}
		a.Status, a.Headline = OnTrack, ttaText
		for _, c := range conds {
			if c.holds {
				a.Status, a.Headline = c.status, c.headline
				break
			}
		}
		a.Text = fmt.Sprintf("%s opened (%s critical, %s high).", plural(rf.Opened.Total(), "incident", "incidents"),
			num(rf.Opened.Critical), num(rf.Opened.High))
		if rf.Acknowledged > 0 {
			a.Text += " Median time to acknowledge " + duration(tta) + "."
		}
		if n := rf.Unacknowledged.N; n > 0 {
			a.Text += fmt.Sprintf(" %s critical or high open and not acknowledged at period end.", num(n))
		}
		if unattended > 0 {
			a.Text += fmt.Sprintf(" %s critical or high closed without being acknowledged.", num(unattended))
		}
		if rf.SensorsNotRunning > 0 {
			a.Text += fmt.Sprintf(" %s of %s not running.", num(rf.SensorsNotRunning), plural(rf.Sensors, "sensor", "sensors"))
		}
		if pr := prev.Runtime; pr != nil && pr.Coverage != CoverageNone {
			a.Change, a.Trend = change(float64(rf.Opened.Total()), float64(pr.Opened.Total()), num(pr.Opened.Total()), true)
			a.Trend = "" // more incidents are not worse by themselves
		}
		a.Text += partial(rf.Coverage)
	case AreaPlatform:
		pf := cur.Platform
		if pf.Coverage == CoverageNone {
			break
		}
		a.Status = OnTrack
		switch {
		case atLeast(pf.PastEOL, t.PastEOLAct):
			a.Status = Act
		case atLeast(pf.EOLSoon, t.EOLSoonWatch):
			a.Status = Watch
		}
		switch {
		case pf.PastEOL > 0:
			a.Text = fmt.Sprintf("%s on Kubernetes %s (end of life).", plural(pf.PastEOL, "cluster", "clusters"), versions(o.PastEOL))
			a.Headline = fmt.Sprintf("%s a Kubernetes version past end of life", plural(pf.PastEOL, "cluster runs", "clusters run"))
		case pf.Clusters == 0:
			a.Text = "No cluster reported its Kubernetes version."
		default:
			a.Text = fmt.Sprintf("All %s run a supported Kubernetes version.", plural(pf.Clusters, "cluster", "clusters"))
		}
		if pf.EOLSoon > 0 {
			more := ""
			if pf.PastEOL > 0 {
				more = " more"
			}
			a.Text += fmt.Sprintf(" %s%s %s end of life by %s.", num(pf.EOLSoon), more, verb(pf.EOLSoon, "reaches", "reach"), lastEOL(o.EOLSoon))
			if pf.PastEOL == 0 {
				a.Headline = fmt.Sprintf("%s end of life by %s", plural(pf.EOLSoon, "cluster reaches", "clusters reach"), lastEOL(o.EOLSoon))
			}
		}
		if pp := prev.Platform; pp != nil && pp.Coverage != CoverageNone {
			a.Change, a.Trend = change(float64(pf.PastEOL), float64(pp.PastEOL), num(pp.PastEOL), false)
		}
		a.Text += partial(pf.Coverage)
	case AreaChange:
		cf := cur.Change
		if cf.Coverage == CoverageNone {
			break
		}
		a.Status = OnTrack
		switch {
		case atLeast(cf.Unapproved, t.UnapprovedAct) || atLeast(cf.BreakGlass, t.UnapprovedAct):
			a.Status = Act
		case atLeast(cf.Outside, t.OutsideChangesWatch):
			a.Status = Watch
		}
		total := cf.Approved + cf.Unapproved
		switch {
		case total == 0:
			a.Text = "No secret changes through Olympos."
		case cf.Unapproved == 0:
			a.Text = fmt.Sprintf("%s, every one approved by a second person.", plural(total, "secret change", "secret changes"))
		default:
			a.Text = fmt.Sprintf("%s, %s applied without a second-person approval.", plural(total, "secret change", "secret changes"), num(cf.Unapproved))
		}
		if cf.Outside > 0 {
			a.Text += fmt.Sprintf(" %s outside Olympos.", plural(cf.Outside, "change made", "changes made"))
		}
		if cf.BreakGlass > 0 {
			a.Text += fmt.Sprintf(" %s.", plural(cf.BreakGlass, "break-glass restore", "break-glass restores"))
		}
		switch {
		case cf.Unapproved > 0:
			a.Headline = fmt.Sprintf("%s applied without approval", plural(cf.Unapproved, "secret change was", "secret changes were"))
		case cf.BreakGlass > 0:
			a.Headline = fmt.Sprintf("%s made", plural(cf.BreakGlass, "break-glass restore was", "break-glass restores were"))
		default:
			a.Headline = fmt.Sprintf("%s outside Olympos", plural(cf.Outside, "change was made", "changes were made"))
		}
		if pc := prev.Change; pc != nil && pc.Coverage != CoverageNone {
			a.Change, a.Trend = change(float64(total), float64(pc.Approved+pc.Unapproved), num(pc.Approved+pc.Unapproved), true)
			a.Trend = ""
		}
		a.Text += partial(cf.Coverage)
	case AreaCloud:
		cloudArea(s, prev, &a)
	}
	if a.Status == OnTrack || a.Status == NoData {
		a.Headline = ""
	}
	return a
}

// securityFinding is a Security fact that the area's text names and that,
// at its threshold, makes the area Watch.
type securityFinding struct {
	text, headline string
	watch          bool
}

// securityWatch: the open critical CVEs with a fix, the credentials in
// ConfigMaps, the production namespaces without default-deny, and the stale
// grants and guest approvers, in the order their headline is chosen.
func securityWatch(s *Snapshot) []securityFinding {
	sf, t := s.Current.Security, s.Report.Thresholds
	var out []securityFinding
	if n := sf.FixableCriticals.N; sf.FixableCriticals.Known() && n > 0 {
		// The area's text names the fixable count already ("n have a fix").
		out = append(out, securityFinding{"", fmt.Sprintf("%s a fix not deployed", plural(n, "critical CVE has", "critical CVEs have")),
			atLeast(n, t.CVEFixableWatch)})
	}
	if n := sf.ConfigMapCredentials.N; sf.ConfigMapCredentials.Known() && n > 0 {
		out = append(out, securityFinding{fmt.Sprintf("%s in ConfigMaps.", plural(n, "credential", "credentials")),
			fmt.Sprintf("%s in ConfigMaps", plural(n, "credential is", "credentials are")), atLeast(n, t.ConfigMapCredentialsWatch)})
	}
	if n := sf.NoDefaultDenyProd; sf.NoDefaultDeny.Known() && n > 0 {
		out = append(out, securityFinding{fmt.Sprintf("%s without default-deny.", plural(n, "production namespace", "production namespaces")),
			fmt.Sprintf("%s no default-deny", plural(n, "production namespace has", "production namespaces have")), atLeast(n, t.NoDefaultDenyWatch)})
	}
	if a := s.Current.Access; a != nil {
		var n int64
		var parts []string
		if a.StaleGrants.Known() && a.StaleGrants.N > 0 {
			n += a.StaleGrants.N
			parts = append(parts, plural(a.StaleGrants.N, "stale grant", "stale grants"))
		}
		if a.GuestApprovers.Known() && a.GuestApprovers.N > 0 {
			n += a.GuestApprovers.N
			parts = append(parts, plural(a.GuestApprovers.N, "guest approver", "guest approvers"))
		}
		if n > 0 {
			out = append(out, securityFinding{capital(list(parts)) + ".", list(parts) + " to review", atLeast(n, t.StaleAccessWatch)})
		}
	}
	return out
}

// securityDays is what Security compares with its thresholds: the critical
// CVE MTTR in days, or, when no critical CVE was resolved in the period, the
// age of the oldest open one (fixed false). ok is false without data.
func securityDays(sf *SecurityFacts) (days float64, fixed, ok bool) {
	if sf.CVEMTTRDays.Coverage != CoverageNone && sf.CVEMTTRDays.N > 0 {
		return sf.CVEMTTRDays.Value, true, true
	}
	if !sf.CriticalOpen.Known() {
		return 0, false, false
	}
	return sf.OldestOpenDays, false, true
}

func below(v, watch, act float64) Status {
	switch {
	case v < act:
		return Act
	case v < watch:
		return Watch
	}
	return OnTrack
}

func above(v, watch, act float64) Status {
	switch {
	case v > act:
		return Act
	case v > watch:
		return Watch
	}
	return OnTrack
}

// atLeast: n reaches a count threshold; a threshold of 0 is off.
func atLeast(n, threshold int64) bool { return threshold > 0 && n >= threshold }

func partial(c Coverage) string {
	if c == CoveragePartial {
		return " Data for part of the period only."
	}
	return ""
}

// change is the "vs previous" cell: the direction of the number and the
// previous value; good is the direction that is better.
func change(cur, prev float64, prevText string, upIsGood bool) (string, string) {
	switch {
	case cur > prev:
		return "▲ from " + prevText, trend(upIsGood)
	case cur < prev:
		return "▼ from " + prevText, trend(!upIsGood)
	}
	return "= " + prevText, ""
}

func trend(good bool) string {
	if good {
		return "good"
	}
	return "bad"
}

// lead is the plain-language lead sentence.
func lead(areas []AreaSummary) []Segment {
	by := map[Status][]AreaSummary{}
	for _, a := range areas {
		by[a.Status] = append(by[a.Status], a)
	}
	areaNames := func(l []AreaSummary) []string {
		out := make([]string, len(l))
		for i, a := range l {
			out[i] = a.Area
		}
		return out
	}
	heads := func(l []AreaSummary) []string {
		out := make([]string, len(l))
		for i, a := range l {
			out[i] = a.Headline
		}
		return out
	}
	var segs []Segment
	add := func(text string, strong bool) {
		if len(segs) > 0 {
			text = " " + text
		}
		segs = append(segs, Segment{Text: text, Strong: strong})
	}
	switch on := by[OnTrack]; {
	case len(on) == len(areas):
		add("Every area is on track this period.", false)
	case len(on) > 0:
		add(fmt.Sprintf("%s %s on track.", list(areaNames(on)), verb(int64(len(on)), "is", "are")), false)
	}
	if act := by[Act]; len(act) > 0 {
		add(fmt.Sprintf("%s %s leadership attention:", capital(word(len(act))), verb(int64(len(act)), "thing needs", "things need")), true)
		segs = append(segs, Segment{Text: " " + list(heads(act)) + "."})
	}
	if w := by[Watch]; len(w) > 0 {
		prefix := "To watch: "
		if len(by[Act]) > 0 {
			prefix = "Also to watch: "
		}
		add(prefix+list(heads(w))+".", false)
	}
	if nd := by[NoData]; len(nd) > 0 && len(nd) < len(areas) {
		add(fmt.Sprintf("There is no data for %s.", strings.ToLower(list(areaNames(nd)))), false)
	} else if len(nd) == len(areas) {
		add("There is no data for this period.", false)
	}
	return segs
}

// rule is a row of the rule table.
type rule struct {
	id      string
	area    string
	process bool
	// fire returns the objects named and the count of the text, or nil.
	fire func(s *Snapshot) *firing
}

type firing struct {
	text    string
	count   int64
	objects []Object // in the rule's own order
}

// rules is the rule table, in each area's order.
var rules = []rule{
	{"C1", AreaChange, true, func(s *Snapshot) *firing {
		n := s.Current.Change.Unapproved
		if n == 0 {
			return nil
		}
		l := prodFirst(s.Objects.Unapproved, mostCount)
		return &firing{fmt.Sprintf("Investigate %s applied without approval: %s",
			plural(n, "secret change", "secret changes"), names(l)), n, l}
	}},
	{"C2", AreaChange, true, func(s *Snapshot) *firing {
		n := s.Current.Change.BreakGlass
		if n == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Review break-glass use: %s in %s", num(n), s.Period.Label), n, nil}
	}},
	{"C3", AreaChange, false, func(s *Snapshot) *firing {
		n := s.Current.Change.Outside
		if n == 0 {
			return nil
		}
		l := prodFirst(s.Objects.Outside, mostCount)
		return &firing{fmt.Sprintf("Review %s outside Olympos: %s", plural(n, "change made", "changes made"),
			names(l)), n, l}
	}},
	{"R1", AreaRecoverability, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.Untested, nil)
		if len(l) == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Restore-test %s not tested in 90 days, starting with %s",
			plural(int64(len(l)), "backup", "backups"), names(l)), int64(len(l)), l}
	}},
	{"B1", AreaBackups, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.NoJob, nil)
		if len(l) == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Add backup jobs for %s without one: %s",
			plural(int64(len(l)), "database", "databases"), names(l)), int64(len(l)), l}
	}},
	{"B2", AreaBackups, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.RPOMissed, worstGap)
		if len(l) == 0 {
			return nil
		}
		w := l[0]
		return &firing{fmt.Sprintf("Bring %s back within their RPO: %s (worst gap %s vs %s)",
			plural(int64(len(l)), "database", "databases"), w.Name, hours(w.Value), hours(w.Limit)), int64(len(l)), l}
	}},
	{"B3", AreaBackups, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.FailingJobs, mostCount)
		if len(l) == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Fix %s: %s", plural(int64(len(l)), "failing backup job", "failing backup jobs"), names(l)),
			int64(len(l)), l}
	}},
	{"S1", AreaSecurity, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.FixableCVEs, mostCount)
		n := s.Current.Security.FixableCriticals.N
		if len(l) == 0 || n == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Deploy fixes for %s, starting with %s (%s)", plural(n, "critical CVE", "critical CVEs"),
			l[0].Name, l[0].Detail), n, l}
	}},
	{"S2", AreaSecurity, true, func(s *Snapshot) *firing {
		days, fixed, ok := securityDays(s.Current.Security)
		target := s.Report.Thresholds.CVEMTTRWatchDays
		if !ok || days <= target {
			return nil
		}
		if fixed {
			return &firing{fmt.Sprintf("Critical fixes take %s days against a target of %s: review the patch process",
				decimal(days, 1), decimal(target, 0)), 1, nil}
		}
		return &firing{fmt.Sprintf("The oldest open critical CVE is %s days old against a target of %s: review the patch process",
			decimal(days, 0), decimal(target, 0)), 1, nil}
	}},
	{"S3", AreaSecurity, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.ConfigMapCredentials, mostCount)
		n := s.Current.Security.ConfigMapCredentials.N
		if len(l) == 0 || n == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Move %s out of ConfigMaps: %s", plural(n, "credential", "credentials"), names(l)), n, l}
	}},
	{"S4", AreaSecurity, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.NoDefaultDenyProd, nil)
		if len(l) == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Add default-deny NetworkPolicies to %s: %s",
			plural(int64(len(l)), "production namespace", "production namespaces"), names(l)), int64(len(l)), l}
	}},
	{"S5", AreaSecurity, true, func(s *Snapshot) *firing {
		a := s.Current.Access
		if a == nil || !a.StaleGrants.Known() || a.StaleGrants.N == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Revoke %s", plural(a.StaleGrants.N, "stale grant", "stale grants")), a.StaleGrants.N, nil}
	}},
	{"S5", AreaSecurity, true, func(s *Snapshot) *firing {
		a := s.Current.Access
		if a == nil || !a.GuestApprovers.Known() || a.GuestApprovers.N == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Remove approver roles from %s", plural(a.GuestApprovers.N, "guest", "guests")), a.GuestApprovers.N, nil}
	}},
	{"T1", AreaRuntime, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.Unacknowledged, criticalFirst)
		if len(l) == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Acknowledge %s open at period end: %s",
			plural(int64(len(l)), "critical or high runtime incident", "critical or high runtime incidents"), names(l)), int64(len(l)), l}
	}},
	{"T1", AreaRuntime, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.Unattended, criticalFirst)
		if len(l) == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Review %s that closed without being acknowledged: %s",
			plural(int64(len(l)), "critical or high runtime incident", "critical or high runtime incidents"), names(l)), int64(len(l)), l}
	}},
	{"T2", AreaRuntime, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.SensorsDown, nil)
		if len(l) == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Restore %s on %s", plural(int64(len(l)), "runtime sensor", "runtime sensors"),
			names(l)), int64(len(l)), l}
	}},
	{"T3", AreaRuntime, true, func(s *Snapshot) *firing {
		rf := s.Current.Runtime
		target := s.Report.Thresholds.RuntimeTTAWatchHours
		tta := time.Duration(rf.MedianTTASeconds * float64(time.Second))
		if rf.Acknowledged == 0 || target <= 0 || tta.Hours() <= target {
			return nil
		}
		return &firing{fmt.Sprintf("Runtime incidents take %s to acknowledge (median) against a target of %s: review the on-call process",
			duration(tta), duration(time.Duration(target*float64(time.Hour)))), 1, nil}
	}},
	{"P1", AreaPlatform, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.PastEOL, nil)
		if len(l) == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Upgrade %s off Kubernetes %s (end of life)", plural(int64(len(l)), "cluster", "clusters"),
			versions(l)), int64(len(l)), l}
	}},
	{"P2", AreaPlatform, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.EOLSoon, soonestEOL)
		if len(l) == 0 {
			return nil
		}
		return &firing{fmt.Sprintf("Plan upgrades of %s reaching end of life by %s", plural(int64(len(l)), "cluster", "clusters"),
			lastEOL(l)), int64(len(l)), l}
	}},
	{"A1", AreaAvailability, false, func(s *Snapshot) *firing {
		l := prodFirst(s.Objects.SLOMissed, lowestValue)
		if len(l) == 0 {
			return nil
		}
		w := l[0]
		text := fmt.Sprintf("Investigate %s on %s: %s against an SLO of %s", w.Name, capped(w.Clusters), pct(w.Value, 2), pct(w.Limit, 2))
		if len(l) > 1 {
			text += fmt.Sprintf(" (and %s)", plural(int64(len(l)-1), "more scenario", "more scenarios"))
		}
		return &firing{text, int64(len(l)), l}
	}},
}

// ActDueDays is the time an Act action is due after the period's last day
// [decided, 2026-11-30].
const ActDueDays = 14

// candidate is an action that fired, with what orders it.
type candidate struct {
	Action
	rank  int    // the rule's number: its first row in the table
	first string // the first object's name
}

// actions applies the rule table.
func actions(s *Snapshot, status map[string]Status) []Action {
	last, _ := time.Parse(time.DateOnly, s.Period.Last)
	actDue := last.AddDate(0, 0, ActDueDays).Format(time.DateOnly)
	watchDue := s.Period.NextSendAt
	if len(watchDue) >= 10 {
		watchDue = watchDue[:10]
	}
	rank := map[string]int{}
	var all []candidate
	for i, r := range rules {
		if _, ok := rank[r.id]; !ok {
			rank[r.id] = i
		}
		st := status[r.area]
		if st != Watch && st != Act {
			continue
		}
		f := r.fire(s)
		if f == nil {
			continue
		}
		a := Action{Rule: r.id, Area: r.area, Status: st, Text: f.text, Count: f.count, Due: watchDue}
		if st == Act {
			a.Due = actDue
		}
		a.Owner = s.Report.ProcessOwner
		if !r.process {
			a.Owner = owner(f.objects)
		}
		first := ""
		if len(f.objects) > 0 {
			first = f.objects[0].Name
		}
		all = append(all, candidate{a, rank[r.id], first})
	}
	return order(all)
}

// order sorts the actions that fired and keeps the first MaxActions: by
// status (Act first), area (ruleAreas), the rule's number, the count of
// affected objects (highest first), and the first object's name (A–Z).
func order(all []candidate) []Action {
	areaRank := map[string]int{}
	for i, a := range ruleAreas {
		areaRank[a] = i
	}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if (a.Status == Act) != (b.Status == Act) {
			return a.Status == Act
		}
		if areaRank[a.Area] != areaRank[b.Area] {
			return areaRank[a.Area] < areaRank[b.Area]
		}
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.first < b.first
	})
	out := []Action{}
	for _, c := range all {
		if len(out) == MaxActions {
			break
		}
		out = append(out, c.Action)
	}
	return out
}

// owner is the team with the most objects, plus "+N teams" for the others;
// a team tie goes to the first name A–Z. Objects of clusters without a team
// label are Unassigned's.
func owner(objects []Object) string {
	n := map[string]int{}
	for _, o := range objects {
		for _, t := range o.Teams {
			n[t]++
		}
	}
	if len(n) == 0 {
		return Unassigned
	}
	teams := make([]string, 0, len(n))
	for t := range n {
		teams = append(teams, t)
	}
	sort.Slice(teams, func(i, j int) bool {
		if n[teams[i]] != n[teams[j]] {
			return n[teams[i]] > n[teams[j]]
		}
		return teams[i] < teams[j]
	})
	if len(teams) == 1 {
		return teams[0]
	}
	return fmt.Sprintf("%s +%s", teams[0], plural(int64(len(teams)-1), "team", "teams"))
}

// prodFirst orders objects production first, then by less (the rule's own
// order), then by name.
func prodFirst(l []Object, less func(a, b Object) bool) []Object {
	out := append([]Object(nil), l...)
	sort.SliceStable(out, func(i, j int) bool { return prodBefore(out[i], out[j], less) })
	return out
}

// prodBefore is prodFirst's order.
func prodBefore(a, b Object, less func(a, b Object) bool) bool {
	if a.Prod != b.Prod {
		return a.Prod
	}
	if less != nil && less(a, b) != less(b, a) {
		return less(a, b)
	}
	return a.Name < b.Name
}

// firstOf keeps the n objects of l that prodFirst(l, less) puts first, in
// l's own order.
func firstOf(l []Object, less func(a, b Object) bool, n int) []Object {
	if len(l) <= n {
		return l
	}
	idx := make([]int, len(l))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(i, j int) bool { return prodBefore(l[idx[i]], l[idx[j]], less) })
	keep := idx[:n]
	sort.Ints(keep)
	out := make([]Object, n)
	for i, k := range keep {
		out[i] = l[k]
	}
	return out
}

// The orders of the lists in their rules, after production first.
var (
	mostCount     = func(a, b Object) bool { return a.Count > b.Count }
	criticalFirst = func(a, b Object) bool { return a.Count < b.Count } // Unacknowledged: Count 1 is critical
	worstGap      = func(a, b Object) bool { return a.Value/a.Limit > b.Value/b.Limit }
	soonestEOL    = func(a, b Object) bool { return a.Limit < b.Limit }
	lowestValue   = func(a, b Object) bool { return a.Value < b.Value }
)

// MaxNames is how many names an action lists before "and N more".
const MaxNames = 3

// names lists the objects' names, at most MaxNames.
func names(l []Object) string { return namesOf(l, int64(len(l))) }

// namesOf is names of a list cut from n objects: "a, b, c and 22 more".
func namesOf(l []Object, n int64) string {
	k := min(len(l), MaxNames)
	s := make([]string, k)
	for i, o := range l[:k] {
		s[i] = o.Name
	}
	if int64(k) >= n {
		return list(s)
	}
	return strings.Join(s, ", ") + fmt.Sprintf(" and %d more", n-int64(k))
}

// capped lists at most MaxNames of s: "a, b and c", "a, b, c and 2 more".
func capped(s []string) string {
	if len(s) <= MaxNames {
		return list(s)
	}
	return strings.Join(s[:MaxNames], ", ") + fmt.Sprintf(" and %d more", len(s)-MaxNames)
}

// list is "a", "a and b", "a, b and c".
func list(s []string) string {
	switch len(s) {
	case 0:
		return ""
	case 1:
		return s[0]
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

// versions lists the Kubernetes versions of clusters, lowest first.
func versions(l []Object) string {
	seen := map[string]bool{}
	var vs []string
	for _, o := range l {
		if !seen[o.Detail] {
			seen[o.Detail] = true
			vs = append(vs, o.Detail)
		}
	}
	sort.Slice(vs, func(i, j int) bool {
		a, _ := strconv.Atoi(strings.TrimPrefix(vs[i], "1."))
		b, _ := strconv.Atoi(strings.TrimPrefix(vs[j], "1."))
		return a < b
	})
	return list(vs)
}

// lastEOL is the latest end of life of clusters, as "Feb 28".
func lastEOL(l []Object) string {
	var t float64
	for _, o := range l {
		t = math.Max(t, o.Limit)
	}
	return time.Unix(int64(t), 0).UTC().Format("Jan 2")
}

// The number formats. Every one is deterministic: fixed precision, no
// locale.

// num is an integer with thousands separators: 4,212.
func num(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func round(v float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return math.Round(v*p) / p
}

// decimal is v with places decimals.
func decimal(v float64, places int) string {
	return strconv.FormatFloat(round(v, places), 'f', places, 64)
}

// pct is a percentage: "97.8 %" (no-break space).
func pct(v float64, places int) string { return decimal(v, places) + " %" }

// hours is a duration in seconds as whole hours, or minutes under one.
func hours(seconds float64) string {
	d := time.Duration(seconds * float64(time.Second))
	if d < time.Hour {
		return fmt.Sprintf("%d m", int64(math.Round(d.Minutes())))
	}
	return fmt.Sprintf("%d h", int64(math.Round(d.Hours())))
}

// duration is "1 h 12 m", "45 m", "3 d 4 h".
func duration(d time.Duration) string {
	m := int64(math.Round(d.Minutes()))
	switch {
	case m < 60:
		return fmt.Sprintf("%d m", m)
	case m < 48*60:
		return fmt.Sprintf("%d h %d m", m/60, m%60)
	}
	h := int64(math.Round(d.Hours()))
	return fmt.Sprintf("%d d %d h", h/24, h%24)
}

// plural is "1 database", "3 databases".
func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return num(n) + " " + many
}

// verb is the words alone, by n: "thing needs", "things need".
func verb(n int64, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func its(n int) string {
	if n == 1 {
		return "its"
	}
	return "their"
}

// has is "1 has", "5 have", "none has".
func has(n int64) string {
	switch n {
	case 0:
		return "none has"
	case 1:
		return "1 has"
	}
	return num(n) + " have"
}

func word(n int) string {
	w := []string{"no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"}
	if n < len(w) {
		return w[n]
	}
	return strconv.Itoa(n)
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
