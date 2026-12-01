package reports

import (
	"strings"
	"testing"
)

// Table-driven tests of the text rules (summary.go): each area's status by
// its thresholds, every rule of the rule table, their order, the cap of
// five, owners, names and due dates.

func full(num, den int64) RatioFact { return RatioFact{Num: num, Den: den, Coverage: CoverageFull} }
func n(v int64) CountFact           { return CountFact{N: v, Coverage: CoverageFull} }

// onTrack is an executive snapshot of November 2026 in Europe/Istanbul with
// every area on track and nothing to name.
func onTrack() *Snapshot {
	return &Snapshot{
		Schema: SnapshotSchema, TemplateVersion: TemplateVersion,
		Report: ReportInfo{DefinitionID: "d", RunID: "r", Name: "Monthly", Type: Executive, Cadence: Monthly,
			Timezone: "Europe/Istanbul", ProcessOwner: "Platform team", Thresholds: DefaultThresholds,
			GeneratedAt: "2026-12-01T08:00:00+03:00"},
		Period: PeriodInfo{Start: "2026-11-01", Last: "2026-11-30", Label: "November 2026", Short: "Nov", PreviousShort: "Oct",
			NextLabel: "December 2026", UTCStart: "2026-11-01", UTCEnd: "2026-12-01",
			SendAt: "2026-12-01T08:00:00+03:00", NextSendAt: "2027-01-01T08:00:00+03:00"},
		Scope: ScopeInfo{Selector: "all", Clusters: []ClusterInfo{{Name: "prod-1", Team: "payments", Prod: true}}},
		Current: Facts{
			Backups: &BackupFacts{Runs: full(995, 1000), Outcomes: Outcomes{Succeeded: 995, Failed: 5}, Coverage: full(10, 10),
				RPOMet: full(10, 10), RestoreTested: full(10, 10), Restores: RestoreFacts{Succeeded: 4, Coverage: CoverageFull},
				Engines: []EngineFacts{}},
			Availability: &AvailabilityFacts{Availability: full(99990, 100000), SLOMet: full(3, 3)},
			Security: &SecurityFacts{CVEMTTRDays: MeanFact{Value: 3, N: 2, Coverage: CoverageFull}, CriticalOpen: n(0),
				FixableCriticals: n(0), PolicyViolations: n(0), CIS: MeanFact{Value: 80, N: 1, Coverage: CoverageFull},
				CISClusters: []ClusterScoreFact{}, ConfigMapCredentials: n(0), NoDefaultDeny: n(0)},
			Runtime:  &RuntimeFacts{Enabled: true, Coverage: CoverageFull, Unacknowledged: n(0), Sensors: 3},
			Platform: &PlatformFacts{Clusters: 1, Coverage: CoverageFull},
			Change:   &ChangeFacts{Approved: 10, Coverage: CoverageFull, RestoreCoverage: CoverageFull},
			Access: &AccessFacts{PrincipalsActive: n(5), GrantsAdded: n(0), GrantsRemoved: n(0), StaleGrants: n(0),
				GuestApprovers: n(0)},
		},
		Trend: []TrendPoint{},
		Objects: Objects{NoJob: []Object{}, RPOMissed: []Object{}, FailingJobs: []Object{}, Untested: []Object{},
			FixableCVEs: []Object{}, RiskyImages: []Object{}, ConfigMapCredentials: []Object{}, NoDefaultDenyProd: []Object{},
			PastEOL: []Object{}, EOLSoon: []Object{}, SLOMissed: []Object{}, Unapproved: []Object{}, Outside: []Object{},
			Unacknowledged: []Object{}, SensorsDown: []Object{}, Unattended: []Object{}},
	}
}

// obj is an object of one cluster's team; prod marks a production cluster.
func obj(name, team string, prod bool) Object {
	return Object{Name: name, Clusters: []string{team + "-cluster"}, Teams: []string{team}, Prod: prod}
}

func statusOf(s *Snapshot, area string) Status {
	for _, a := range Summarize(s).Areas {
		if a.Area == area {
			return a.Status
		}
	}
	return ""
}

func TestAreaStatus(t *testing.T) {
	cases := []struct {
		name string
		area string
		set  func(s *Snapshot)
		want Status
	}{
		{"backups on track", AreaBackups, func(s *Snapshot) {}, OnTrack},
		{"backups at 99 % exactly", AreaBackups, func(s *Snapshot) { s.Current.Backups.Runs = full(99, 100) }, OnTrack},
		{"backups below 99 %", AreaBackups, func(s *Snapshot) { s.Current.Backups.Runs = full(980, 1000) }, Watch},
		{"backups at 97 % exactly", AreaBackups, func(s *Snapshot) { s.Current.Backups.Runs = full(97, 100) }, Watch},
		{"backups below 97 %", AreaBackups, func(s *Snapshot) { s.Current.Backups.Runs = full(96, 100) }, Act},
		{"backups no data", AreaBackups, func(s *Snapshot) { s.Current.Backups.Runs = RatioFact{Coverage: CoverageNone} }, NoData},
		{"backups no runs", AreaBackups, func(s *Snapshot) { s.Current.Backups.Runs = full(0, 0) }, NoData},
		{"backups own threshold", AreaBackups, func(s *Snapshot) { s.Report.Thresholds.BackupSuccessWatch = 99.9 }, Watch},

		{"recoverability all tested", AreaRecoverability, func(s *Snapshot) {}, OnTrack},
		{"recoverability one untested", AreaRecoverability, func(s *Snapshot) { s.Current.Backups.RestoreTested = full(37, 38) }, Watch},
		{"recoverability 20 % untested", AreaRecoverability, func(s *Snapshot) { s.Current.Backups.RestoreTested = full(8, 10) }, Watch},
		{"recoverability over 20 % untested", AreaRecoverability, func(s *Snapshot) { s.Current.Backups.RestoreTested = full(27, 38) }, Act},
		{"recoverability nothing covered", AreaRecoverability, func(s *Snapshot) { s.Current.Backups.RestoreTested = full(0, 0) }, OnTrack},
		{"recoverability no data", AreaRecoverability, func(s *Snapshot) {
			s.Current.Backups.RestoreTested = RatioFact{Coverage: CoverageNone}
		}, NoData},

		{"availability on track", AreaAvailability, func(s *Snapshot) {}, OnTrack},
		{"availability below 99.95 %", AreaAvailability, func(s *Snapshot) {
			s.Current.Availability.Availability = full(9994, 10000)
		}, Watch},
		{"availability scenario below SLO", AreaAvailability, func(s *Snapshot) { s.Current.Availability.SLOMet = full(2, 3) }, Act},
		{"availability no data", AreaAvailability, func(s *Snapshot) {
			s.Current.Availability.Availability = RatioFact{Coverage: CoverageNone}
		}, NoData},

		{"security on track", AreaSecurity, func(s *Snapshot) {}, OnTrack},
		{"security MTTR 6 d", AreaSecurity, func(s *Snapshot) { s.Current.Security.CVEMTTRDays.Value = 6 }, Watch},
		{"security MTTR 7 d exactly", AreaSecurity, func(s *Snapshot) { s.Current.Security.CVEMTTRDays.Value = 7 }, Watch},
		{"security MTTR 8 d", AreaSecurity, func(s *Snapshot) { s.Current.Security.CVEMTTRDays.Value = 8 }, Act},
		{"security none fixed, oldest open 10 d", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.CVEMTTRDays.N = 0
			s.Current.Security.CriticalOpen, s.Current.Security.OldestOpenDays = n(2), 10
		}, Act},
		{"security none fixed, none open", AreaSecurity, func(s *Snapshot) { s.Current.Security.CVEMTTRDays.N = 0 }, OnTrack},
		{"security no data", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.CVEMTTRDays.Coverage = CoverageNone
			s.Current.Security.CriticalOpen = CountFact{Coverage: CoverageNone}
		}, NoData},
		// Decided 2026-12-01: what makes Security Watch whatever the time.
		{"security fixes not deployed, all recent (the rc.1 lab)", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.CVEMTTRDays.N = 0
			s.Current.Security.CriticalOpen, s.Current.Security.FixableCriticals, s.Current.Security.OldestOpenDays = n(18), n(15), 0
		}, Watch},
		{"security fixes not deployed, MTTR on track", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.CriticalOpen, s.Current.Security.FixableCriticals = n(3), n(1)
		}, Watch},
		{"security fixable rule off", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.CriticalOpen, s.Current.Security.FixableCriticals = n(3), n(1)
			s.Report.Thresholds.CVEFixableWatch = 0
		}, OnTrack},
		{"security fixable below its threshold", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.CriticalOpen, s.Current.Security.FixableCriticals = n(3), n(2)
			s.Report.Thresholds.CVEFixableWatch = 3
		}, OnTrack},
		{"security fixes not deployed and MTTR 8 d", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.CriticalOpen, s.Current.Security.FixableCriticals = n(3), n(1)
			s.Current.Security.CVEMTTRDays.Value = 8
		}, Act},
		{"security credential in a ConfigMap", AreaSecurity, func(s *Snapshot) { s.Current.Security.ConfigMapCredentials = n(1) }, Watch},
		{"security production namespace without default-deny", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.NoDefaultDeny, s.Current.Security.NoDefaultDenyProd = n(3), 1
		}, Watch},
		{"security namespaces without default-deny, none production", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.NoDefaultDeny = n(3)
		}, OnTrack},
		{"security stale grant", AreaSecurity, func(s *Snapshot) { s.Current.Access.StaleGrants = n(1) }, Watch},
		{"security guest approver", AreaSecurity, func(s *Snapshot) { s.Current.Access.GuestApprovers = n(1) }, Watch},
		{"security stale access off", AreaSecurity, func(s *Snapshot) {
			s.Current.Access.StaleGrants = n(2)
			s.Report.Thresholds.StaleAccessWatch = 0
		}, OnTrack},
		{"security stale access, scoped report (no access facts)", AreaSecurity, func(s *Snapshot) { s.Current.Access = nil }, OnTrack},
		{"security no CVE data, a credential in a ConfigMap", AreaSecurity, func(s *Snapshot) {
			s.Current.Security.CVEMTTRDays.Coverage = CoverageNone
			s.Current.Security.CriticalOpen, s.Current.Security.FixableCriticals = CountFact{Coverage: CoverageNone}, CountFact{Coverage: CoverageNone}
			s.Current.Security.ConfigMapCredentials = n(3)
		}, Watch},

		{"runtime on track", AreaRuntime, func(s *Snapshot) {}, OnTrack},
		{"runtime unacknowledged", AreaRuntime, func(s *Snapshot) { s.Current.Runtime.Unacknowledged = n(1) }, Act},
		{"runtime sensor down", AreaRuntime, func(s *Snapshot) { s.Current.Runtime.SensorsNotRunning = 1 }, Watch},
		{"runtime TTA 5 h", AreaRuntime, func(s *Snapshot) {
			s.Current.Runtime.Acknowledged, s.Current.Runtime.MedianTTASeconds = 3, 5*3600
		}, Watch},
		{"runtime TTA 25 h", AreaRuntime, func(s *Snapshot) {
			s.Current.Runtime.Acknowledged, s.Current.Runtime.MedianTTASeconds = 3, 25*3600
		}, Act},
		{"runtime off", AreaRuntime, func(s *Snapshot) { s.Current.Runtime.Enabled = false }, NoData},
		{"runtime unacknowledged rule off", AreaRuntime, func(s *Snapshot) {
			s.Current.Runtime.Unacknowledged = n(4)
			s.Report.Thresholds.RuntimeUnackedAct = 0
		}, OnTrack},
		// Decided 2026-12-01: incidents that went quiet unacknowledged.
		{"runtime critical closed unacknowledged", AreaRuntime, func(s *Snapshot) { s.Current.Runtime.UnattendedCritical = 1 }, Act},
		{"runtime high closed unacknowledged", AreaRuntime, func(s *Snapshot) { s.Current.Runtime.UnattendedHigh = 1 }, Watch},
		{"runtime closed unacknowledged, rules off", AreaRuntime, func(s *Snapshot) {
			s.Current.Runtime.UnattendedCritical, s.Current.Runtime.UnattendedHigh = 2, 3
			s.Report.Thresholds.RuntimeUnattendedCriticalAct, s.Report.Thresholds.RuntimeUnattendedHighWatch = 0, 0
		}, OnTrack},
		{"runtime critical closed unacknowledged, critical rule off", AreaRuntime, func(s *Snapshot) {
			s.Current.Runtime.UnattendedCritical = 1
			s.Report.Thresholds.RuntimeUnattendedCriticalAct = 0
		}, Watch},
		{"runtime high closed unacknowledged and TTA 25 h", AreaRuntime, func(s *Snapshot) {
			s.Current.Runtime.UnattendedHigh = 1
			s.Current.Runtime.Acknowledged, s.Current.Runtime.MedianTTASeconds = 3, 25*3600
		}, Act},

		{"platform on track", AreaPlatform, func(s *Snapshot) {}, OnTrack},
		{"platform EOL soon", AreaPlatform, func(s *Snapshot) { s.Current.Platform.EOLSoon = 1 }, Watch},
		{"platform past EOL", AreaPlatform, func(s *Snapshot) { s.Current.Platform.PastEOL, s.Current.Platform.EOLSoon = 1, 2 }, Act},
		{"platform no data", AreaPlatform, func(s *Snapshot) { s.Current.Platform.Coverage = CoverageNone }, NoData},

		{"change on track", AreaChange, func(s *Snapshot) {}, OnTrack},
		{"change outside Olympos", AreaChange, func(s *Snapshot) { s.Current.Change.Outside = 1 }, Watch},
		{"change unapproved", AreaChange, func(s *Snapshot) { s.Current.Change.Unapproved = 1 }, Act},
		{"change break-glass", AreaChange, func(s *Snapshot) { s.Current.Change.BreakGlass = 1 }, Act},
		{"change no data", AreaChange, func(s *Snapshot) { s.Current.Change.Coverage = CoverageNone }, NoData},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := onTrack()
			c.set(s)
			if got := statusOf(s, c.area); got != c.want {
				t.Fatalf("%s: %s, want %s", c.area, got, c.want)
			}
		})
	}
}

// Each rule of the rule table, alone: its area is Watch or Act, and the rule
// gives one action with its text and owner.
func TestRules(t *testing.T) {
	cases := []struct {
		rule  string
		set   func(s *Snapshot)
		text  string
		owner string
	}{
		{"C1", func(s *Snapshot) {
			s.Current.Change.Unapproved = 2
			s.Objects.Unapproved = []Object{obj("vault-a", "payments", true)}
		}, "Investigate 2 secret changes applied without approval: vault-a", "Platform team"},
		{"C2", func(s *Snapshot) { s.Current.Change.BreakGlass = 1 }, "Review break-glass use: 1 in November 2026", "Platform team"},
		{"C3", func(s *Snapshot) {
			s.Current.Change.Outside = 1
			s.Objects.Outside = []Object{obj("openbao", "platform", false)}
		}, "Review 1 change made outside Olympos: openbao", "platform"},
		{"R1", func(s *Snapshot) {
			s.Current.Backups.RestoreTested = full(9, 10)
			s.Objects.Untested = []Object{obj("billing-pg", "data", false)}
		}, "Restore-test 1 backup not tested in 90 days, starting with billing-pg", "data"},
		{"B1", func(s *Snapshot) {
			s.Current.Backups.Runs = full(98, 100)
			s.Objects.NoJob = []Object{obj("mes-pg", "factory", false), obj("events-ch", "data", false)}
		}, "Add backup jobs for 2 databases without one: events-ch and mes-pg", "data +1 team"},
		{"B2", func(s *Snapshot) {
			s.Current.Backups.Runs = full(98, 100)
			a, b := obj("orders-pg", "data", true), obj("metrics-ch", "data", false)
			a.Value, a.Limit = 9*3600, 6*3600
			b.Value, b.Limit = 61*3600, 24*3600
			s.Objects.RPOMissed = []Object{b, a}
		}, "Bring 2 databases back within their RPO: orders-pg (worst gap 9 h vs 6 h)", "data"},
		{"B3", func(s *Snapshot) {
			s.Current.Backups.Runs = full(96, 100)
			a, b := obj("a-pg (postgresql)", "data", false), obj("b-ch (clickhouse)", "data", false)
			a.Count, b.Count = 2, 5
			s.Objects.FailingJobs = []Object{a, b}
		}, "Fix 2 failing backup jobs: b-ch (clickhouse) and a-pg (postgresql)", "data"},
		{"S1", func(s *Snapshot) {
			s.Current.Security.FixableCriticals = n(5) // Watch by itself (decided 2026-12-01)
			im := obj("payments-api:2.14.1", "payments", true)
			im.Count, im.Detail = 3, "openssl 3.0.15"
			s.Objects.FixableCVEs = []Object{im}
		}, "Deploy fixes for 5 critical CVEs, starting with payments-api:2.14.1 (openssl 3.0.15)", "payments"},
		{"S2", func(s *Snapshot) { s.Current.Security.CVEMTTRDays.Value = 6.24 },
			"Critical fixes take 6.2 days against a target of 5: review the patch process", "Platform team"},
		{"S3", func(s *Snapshot) {
			s.Current.Security.CVEMTTRDays.Value = 6
			s.Current.Security.ConfigMapCredentials = n(2)
			s.Objects.ConfigMapCredentials = []Object{obj("orders", "payments", false), obj("mes", "factory", false)}
		}, "Move 2 credentials out of ConfigMaps: mes and orders", "factory +1 team"},
		{"S4", func(s *Snapshot) {
			s.Current.Security.CVEMTTRDays.Value = 6
			s.Objects.NoDefaultDenyProd = []Object{obj("payments", "payments", true)}
		}, "Add default-deny NetworkPolicies to 1 production namespace: payments", "payments"},
		{"S5", func(s *Snapshot) {
			s.Current.Security.CVEMTTRDays.Value = 6
			s.Current.Access.StaleGrants = n(3)
		}, "Revoke 3 stale grants", "Platform team"},
		{"S5", func(s *Snapshot) {
			s.Current.Security.CVEMTTRDays.Value = 6
			s.Current.Access.GuestApprovers = n(1)
		}, "Remove approver roles from 1 guest", "Platform team"},
		{"T1", func(s *Snapshot) {
			s.Current.Runtime.Unacknowledged = n(1)
			s.Objects.Unacknowledged = []Object{obj("payments/api", "payments", true)}
		}, "Acknowledge 1 critical or high runtime incident open at period end: payments/api", "payments"},
		{"T1", func(s *Snapshot) {
			s.Current.Runtime.UnattendedHigh = 2
			a, b := obj("shop/web", "shop", false), obj("payments/api", "payments", true)
			a.Count, b.Count = 2, 1
			s.Objects.Unattended = []Object{a, b}
		}, "Review 2 critical or high runtime incidents that closed without being acknowledged: payments/api and shop/web", "payments +1 team"},
		{"T2", func(s *Snapshot) {
			s.Current.Runtime.SensorsNotRunning = 1
			s.Objects.SensorsDown = []Object{obj("node-1", "platform", false)}
		}, "Restore 1 runtime sensor on node-1", "platform"},
		{"T3", func(s *Snapshot) {
			s.Current.Runtime.Acknowledged, s.Current.Runtime.MedianTTASeconds = 2, 5*3600+12*60
		},
			"Runtime incidents take 5 h 12 m to acknowledge (median) against a target of 4 h 0 m: review the on-call process",
			"Platform team"},
		{"P1", func(s *Snapshot) {
			s.Current.Platform.PastEOL = 2
			a, b := obj("edge-1", "edge", false), obj("prod-1", "payments", true)
			a.Detail, b.Detail = "1.30", "1.29"
			s.Objects.PastEOL = []Object{a, b}
		}, "Upgrade 2 clusters off Kubernetes 1.29 and 1.30 (end of life)", "edge +1 team"},
		{"P2", func(s *Snapshot) {
			s.Current.Platform.EOLSoon = 1
			a := obj("prod-2", "payments", true)
			a.Detail, a.Limit = "1.35", float64(d("2027-02-28").Unix())
			s.Objects.EOLSoon = []Object{a}
		}, "Plan upgrades of 1 cluster reaching end of life by Feb 28", "payments"},
		{"A1", func(s *Snapshot) {
			s.Current.Availability.SLOMet = full(1, 3)
			a := Object{Name: "checkout", Clusters: []string{"c1", "c2", "c3", "c4"}, Teams: []string{"payments"}, Value: 99.1, Limit: 99.9}
			b := Object{Name: "login", Clusters: []string{"c1"}, Teams: []string{"identity"}, Value: 99.5, Limit: 99.9}
			s.Objects.SLOMissed = []Object{a, b}
		}, "Investigate checkout on c1, c2, c3 and 1 more: 99.10 % against an SLO of 99.90 % (and 1 more scenario)",
			"identity +1 team"},
	}
	for _, c := range cases {
		t.Run(c.rule, func(t *testing.T) {
			s := onTrack()
			c.set(s)
			acts := Summarize(s).Actions
			var got []Action
			for _, a := range acts {
				if a.Rule == c.rule {
					got = append(got, a)
				}
			}
			if len(got) != 1 {
				t.Fatalf("%s: %d actions of the rule, want 1: %+v", c.rule, len(got), acts)
			}
			if got[0].Text != c.text {
				t.Errorf("text:\n got %q\nwant %q", got[0].Text, c.text)
			}
			if got[0].Owner != c.owner {
				t.Errorf("owner %q, want %q", got[0].Owner, c.owner)
			}
		})
	}
}

// The decided Security and Runtime conditions name the area's headline when
// they alone make it Watch or Act, and the text says what they found.
func TestDecidedRulesText(t *testing.T) {
	area := func(s *Snapshot, name string) AreaSummary {
		for _, a := range Summarize(s).Areas {
			if a.Area == name {
				return a
			}
		}
		t.Fatalf("no %s", name)
		return AreaSummary{}
	}
	s := onTrack()
	sf := s.Current.Security
	sf.CVEMTTRDays.N = 0
	sf.CriticalOpen, sf.FixableCriticals, sf.OldestOpenDays = n(18), n(15), 0
	sf.ConfigMapCredentials, sf.NoDefaultDeny, sf.NoDefaultDenyProd = n(2), n(4), 1
	s.Current.Access.StaleGrants, s.Current.Access.GuestApprovers = n(3), n(1)
	a := area(s, AreaSecurity)
	if a.Status != Watch || a.Headline != "15 critical CVEs have a fix not deployed" {
		t.Errorf("security: %s %q", a.Status, a.Headline)
	}
	want := "18 critical CVEs open (15 have a fix). No critical CVE was fixed this period; the oldest open one is 0 days old. " +
		"2 credentials in ConfigMaps. 1 production namespace without default-deny. 3 stale grants and 1 guest approver."
	if a.Text != want {
		t.Errorf("security text:\n got %q\nwant %q", a.Text, want)
	}
	s.Report.Thresholds.CVEFixableWatch = 0
	if a := area(s, AreaSecurity); a.Headline != "2 credentials are in ConfigMaps" {
		t.Errorf("security, fixable off: %q", a.Headline)
	}

	s = onTrack()
	rf := s.Current.Runtime
	rf.Opened = Severities{Critical: 1, High: 2}
	rf.UnattendedCritical, rf.UnattendedHigh = 1, 1
	rf.Acknowledged, rf.MedianTTASeconds = 1, 2*3600
	a = area(s, AreaRuntime)
	if a.Status != Act || a.Headline != "2 critical or high runtime incidents closed without being acknowledged" {
		t.Errorf("runtime: %s %q", a.Status, a.Headline)
	}
	if want := "3 incidents opened (1 critical, 2 high). Median time to acknowledge 2\u00a0h 0\u00a0m. 2 critical or high closed without being acknowledged."; a.Text != want {
		t.Errorf("runtime text:\n got %q\nwant %q", a.Text, want)
	}
	// Act's conditions name the headline before Watch's.
	rf.UnattendedCritical, rf.MedianTTASeconds = 0, 30*3600
	if a := area(s, AreaRuntime); a.Status != Act || a.Headline != "runtime incidents take 30\u00a0h 0\u00a0m to acknowledge" {
		t.Errorf("runtime, TTA 30 h and a high closed unacknowledged: %s %q", a.Status, a.Headline)
	}
}

// A rule does not fire while its area is on track.
func TestRuleNeedsWatchOrAct(t *testing.T) {
	s := onTrack()
	s.Objects.NoJob = []Object{obj("mes-pg", "factory", false)} // Backups at 99.5 %: on track
	if acts := Summarize(s).Actions; len(acts) != 0 {
		t.Fatalf("actions %+v, want none", acts)
	}
}

func TestNoActions(t *testing.T) {
	s := onTrack()
	sum := Summarize(s)
	if len(sum.Actions) != 0 {
		t.Fatalf("actions %+v", sum.Actions)
	}
	html := render(t, s)
	if !strings.Contains(html, NoActions) {
		t.Fatalf("HTML without %q", NoActions)
	}
	if got := text(sum.Lead); got != "Every area is on track this period." {
		t.Fatalf("lead %q", got)
	}
}

func text(segs []Segment) string {
	var b strings.Builder
	for _, s := range segs {
		b.WriteString(s.Text)
	}
	return b.String()
}

// Order: status (Act first), then area (Change control, Recoverability,
// Backups, Security, Runtime, Platform, Availability), then the rule's
// number, then the count, highest first, then the first name; five at most.
func TestActionOrderAndCap(t *testing.T) {
	s := onTrack()
	// Act: Platform (P1), Recoverability (R1), Runtime (T1).
	s.Current.Platform.PastEOL = 1
	p := obj("edge-1", "edge", false)
	p.Detail = "1.29"
	s.Objects.PastEOL = []Object{p}
	s.Current.Backups.RestoreTested = full(5, 10)
	s.Objects.Untested = []Object{obj("billing-pg", "data", false)}
	s.Current.Runtime.Unacknowledged = n(1)
	s.Objects.Unacknowledged = []Object{obj("payments/api", "payments", true)}
	// Watch: Change control (C3), Backups (B1, B3), Security (S5 twice: 5
	// guests before 3 stale grants).
	s.Current.Change.Outside = 1
	s.Objects.Outside = []Object{obj("openbao", "platform", false)}
	s.Current.Backups.Runs = full(98, 100)
	s.Objects.NoJob = []Object{obj("mes-pg", "factory", false)}
	f := obj("orders-pg (postgresql)", "data", false)
	f.Count = 2
	s.Objects.FailingJobs = []Object{f}
	s.Current.Security.CVEMTTRDays.Value = 5.5 // Watch; S2 fires too
	s.Current.Access.StaleGrants, s.Current.Access.GuestApprovers = n(3), n(5)

	sum := Summarize(s)
	var rules []string
	for _, a := range sum.Actions {
		rules = append(rules, a.Rule+" "+string(a.Status))
	}
	want := []string{"R1 act", "T1 act", "P1 act", "C3 watch", "B1 watch"}
	if strings.Join(rules, ", ") != strings.Join(want, ", ") {
		t.Fatalf("actions %v, want %v", rules, want)
	}

	// Without the cap: B3, then Security's S2 and S5 (guests, then grants).
	s.Current.Platform.PastEOL, s.Current.Backups.RestoreTested, s.Current.Runtime.Unacknowledged = 0, full(10, 10), n(0)
	s.Current.Change.Outside = 0
	rules = nil
	for _, a := range Summarize(s).Actions {
		rules = append(rules, a.Rule+" "+a.Text)
	}
	want = []string{"B1 Add backup jobs for 1 database without one: mes-pg", "B3 Fix 1 failing backup job: orders-pg (postgresql)",
		"S2 Critical fixes take 5.5 days against a target of 5: review the patch process",
		"S5 Remove approver roles from 5 guests", "S5 Revoke 3 stale grants"}
	if strings.Join(rules, "\n") != strings.Join(want, "\n") {
		t.Fatalf("actions\n%s\nwant\n%s", strings.Join(rules, "\n"), strings.Join(want, "\n"))
	}
}

// The order's last keys: within one rule number, the count (highest
// first), then the first object's name.
func TestActionOrderTies(t *testing.T) {
	c := func(rule, first string, rank int, count int64) candidate {
		return candidate{Action{Rule: rule, Area: AreaBackups, Status: Watch, Count: count, Text: rule + " " + first}, rank, first}
	}
	got := order([]candidate{c("B3", "zeta", 6, 2), c("B1", "mes", 4, 1), c("B3", "alpha", 6, 2), c("B3", "big", 6, 9)})
	var texts []string
	for _, a := range got {
		texts = append(texts, a.Text)
	}
	if want := "B1 mes, B3 big, B3 alpha, B3 zeta"; strings.Join(texts, ", ") != want {
		t.Fatalf("order %v, want %s", texts, want)
	}
}

// Owners: the team with the most objects and "+N teams", a tie to the first
// name A–Z, "Unassigned" without a label, and the process owner.
func TestOwner(t *testing.T) {
	cases := []struct {
		objects []Object
		want    string
	}{
		{[]Object{obj("a", "payments", false), obj("b", "payments", false), obj("c", "data", false)}, "payments +1 team"},
		{[]Object{obj("a", "zeta", false), obj("b", "alpha", false), obj("c", "mid", false)}, "alpha +2 teams"},
		{[]Object{obj("a", Unassigned, false)}, Unassigned},
		{[]Object{obj("a", Unassigned, false), obj("b", Unassigned, false), obj("c", "data", false)}, "Unassigned +1 team"},
		{nil, Unassigned},
	}
	for _, c := range cases {
		if got := owner(c.objects); got != c.want {
			t.Errorf("owner of %v: %q, want %q", c.objects, got, c.want)
		}
	}
	s := onTrack()
	s.Report.ProcessOwner = "Security office"
	s.Current.Change.BreakGlass = 1
	if acts := Summarize(s).Actions; len(acts) != 1 || acts[0].Owner != "Security office" {
		t.Fatalf("process action %+v", acts)
	}
}

// Names: at most three, production first, then the rule's own order, then
// "and N more".
func TestNamesCappedProductionFirst(t *testing.T) {
	s := onTrack()
	s.Current.Backups.RestoreTested = full(5, 10)
	s.Objects.Untested = []Object{obj("a-pg", "data", false), obj("b-pg", "data", true), obj("c-pg", "data", false),
		obj("d-pg", "data", false), obj("e-pg", "data", true)}
	acts := Summarize(s).Actions
	if len(acts) != 1 {
		t.Fatalf("actions %+v", acts)
	}
	if want := "Restore-test 5 backups not tested in 90 days, starting with b-pg, e-pg, a-pg and 2 more"; acts[0].Text != want {
		t.Fatalf("text %q, want %q", acts[0].Text, want)
	}
	for _, c := range []struct {
		in   []string
		want string
	}{
		{[]string{"a"}, "a"}, {[]string{"a", "b"}, "a and b"}, {[]string{"a", "b", "c"}, "a, b and c"},
		{[]string{"a", "b", "c", "d"}, "a, b, c and 1 more"},
	} {
		if got := capped(c.in); got != c.want {
			t.Errorf("capped %v: %q, want %q", c.in, got, c.want)
		}
	}
}

// Due dates come from the period: Act 14 days after its last day, Watch the
// next report's send date.
func TestDueDates(t *testing.T) {
	s := onTrack()
	s.Current.Change.BreakGlass = 1 // Act
	s.Current.Backups.Runs = full(98, 100)
	s.Objects.NoJob = []Object{obj("mes-pg", "factory", false)} // Watch
	due := map[string]string{}
	for _, a := range Summarize(s).Actions {
		due[a.Rule] = a.Due
	}
	if due["C2"] != "2026-12-14" || due["B1"] != "2027-01-01" {
		t.Fatalf("due %v", due)
	}
	// A weekly report of 23–29 Nov, sent on Monday 30 Nov; the next one
	// on Monday 7 Dec.
	s.Report.Cadence = Weekly
	s.Period.Last, s.Period.NextSendAt = "2026-11-29", "2026-12-07T08:00:00+03:00"
	due = map[string]string{}
	for _, a := range Summarize(s).Actions {
		due[a.Rule] = a.Due
	}
	if due["C2"] != "2026-12-13" || due["B1"] != "2026-12-07" {
		t.Fatalf("weekly due %v", due)
	}
}

// The lead sentence names the areas on track, then what needs attention.
func TestLead(t *testing.T) {
	s := onTrack()
	s.Current.Backups.RestoreTested = full(27, 38)
	s.Current.Platform.PastEOL = 2
	s.Objects.PastEOL = []Object{obj("a", "x", false), obj("b", "x", false)}
	s.Current.Security.CVEMTTRDays.Value = 6.2
	s.Current.Runtime.Enabled = false
	sum := Summarize(s)
	want := "Backups, Availability and Change control are on track. Two things need leadership attention: " +
		"11 backups were not restore-tested in 90 days and 2 clusters run a Kubernetes version past end of life. " +
		"Also to watch: critical fixes take 6.2 days on average. There is no data for runtime."
	if got := text(sum.Lead); got != want {
		t.Fatalf("lead\n got %q\nwant %q", got, want)
	}
	if !sum.Lead[1].Strong || sum.Lead[0].Strong {
		t.Fatalf("strong %+v", sum.Lead)
	}
}

// What happened and the change since the previous period.
func TestAreaText(t *testing.T) {
	s := onTrack()
	s.Current.Backups.Runs = full(4119, 4212)
	s.Objects.NoJob = []Object{obj("a", "x", true), obj("b", "x", false), obj("c", "x", false)}
	prev := onTrack().Current
	prev.Backups.Runs = full(991, 1000)
	s.Previous = &prev
	var a AreaSummary
	for _, x := range Summarize(s).Areas {
		if x.Area == AreaBackups {
			a = x
		}
	}
	if want := "97.8 % of 4,212 runs succeeded. 3 databases without a backup job."; a.Text != want {
		t.Fatalf("text %q, want %q", a.Text, want)
	}
	if a.Change != "▼ from 99.1 %" || a.Trend != "bad" {
		t.Fatalf("change %q %q", a.Change, a.Trend)
	}
}
