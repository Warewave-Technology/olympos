package reports

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the golden HTML files in testdata")

func render(t *testing.T, s *Snapshot) string {
	t.Helper()
	b, err := RenderHTML(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sample is a snapshot with something in every area, as the mockups.
func sample() *Snapshot {
	s := onTrack()
	s.Current.Backups.Runs = full(4119, 4212)
	s.Current.Backups.Outcomes = Outcomes{Succeeded: 4119, Partial: 61, Failed: 27, Missed: 5}
	s.Current.Backups.Coverage = full(35, 38)
	s.Current.Backups.RPOMet = full(33, 35)
	s.Current.Backups.RestoreTested = full(27, 38)
	s.Current.Backups.Restores = RestoreFacts{Succeeded: 9, Coverage: CoverageFull}
	s.Current.Backups.Engines = []EngineFacts{
		{Engine: "clickhouse", Targets: 8, Runs: full(93, 100), RestoreTested: full(4, 8)},
		{Engine: "postgresql", Targets: 24, Runs: full(991, 1000), RestoreTested: full(19, 24)},
	}
	s.Current.Availability.Availability = full(99960, 100000)
	s.Current.Security.CVEMTTRDays.Value = 6.2
	s.Current.Security.CriticalOpen, s.Current.Security.FixableCriticals = n(7), n(5)
	s.Current.Security.PolicyViolations = n(23)
	s.Current.Security.CISClusters = []ClusterScoreFact{{Cluster: "prod-aks-weu-01", Score: 84}, {Cluster: "edge-1", Score: 71}}
	s.Current.Security.ConfigMapCredentials = n(2)
	s.Current.Security.NoDefaultDeny, s.Current.Security.NoDefaultDenyProd = n(9), 3
	s.Current.Runtime.Opened = Severities{Critical: 1, High: 2, Medium: 4}
	s.Current.Runtime.Acknowledged, s.Current.Runtime.MedianTTASeconds = 3, 72*60
	s.Current.Platform = &PlatformFacts{Clusters: 14, PastEOL: 2, EOLSoon: 3, Coverage: CoverageFull}
	s.Current.Change.Approved, s.Current.Change.Outside = 42, 1
	s.Current.Change.Restores = 3
	prev := onTrack().Current
	prev.Backups.Runs = full(991, 1000)
	prev.Backups.RestoreTested = full(24, 38)
	prev.Security.CVEMTTRDays.Value = 9.8
	prev.Security.CriticalOpen = n(12)
	prev.Security.PolicyViolations = n(31)
	prev.Security.CISClusters = []ClusterScoreFact{{Cluster: "prod-aks-weu-01", Score: 82}}
	s.Previous = &prev
	for i, l := range []string{"Jun", "Jul", "Aug", "Sep", "Oct", "Nov"} {
		s.Trend = append(s.Trend, TrendPoint{Label: l, BackupSuccess: full(int64(990-i), 1000), CriticalOpen: n(int64(18 - 2*i)),
			Restores: n(int64(2 + i))})
	}
	s.Trend[0].BackupSuccess = RatioFact{Coverage: CoverageNone}
	eol := func(name, v string, prod bool) Object { o := obj(name, "platform", prod); o.Detail = v; return o }
	s.Objects.PastEOL = []Object{eol("onprem-factory-01", "1.29", false), eol("onprem-ist-lab", "1.29", false)}
	soon := eol("prod-aks-weu-01", "1.31", true)
	soon.Limit = float64(d("2027-02-28").Unix())
	s.Objects.EOLSoon = []Object{soon}
	s.Objects.Untested = []Object{obj("billing-pg", "data", true), obj("orders-pg", "data", true), obj("metrics-ch", "data", false),
		obj("events-ch", "data", false)}
	s.Objects.NoJob = []Object{obj("billing-replica-pg", "data", true), obj("mes-pg", "factory", false), obj("events-ch-2", "data", false)}
	gap := obj("metrics-ch", "data", false)
	gap.Value, gap.Limit = 61*3600, 24*3600
	s.Objects.RPOMissed = []Object{gap}
	img := obj("payments-api:2.14.1", "payments", true)
	img.Count, img.Detail = 3, "openssl 3.0.15"
	s.Objects.RiskyImages = []Object{img}
	s.Objects.FixableCVEs = []Object{img}
	s.Objects.Outside = []Object{obj("openbao", "platform", false)}
	s.Objects.ConfigMapCredentials = []Object{obj("orders", "payments", true), obj("mes", "factory", false)}
	s.Current.Backups.RestoreTests = sampleRestoreTests()
	s.Current.Cloud = sampleCloud()
	s.Previous.Cloud = &CloudFacts{Currency: "EUR", Totals: CloudTotals{Subscriptions: 3, WithCost: 3, WithPosture: 2, Exposed: 2,
		ExposedProd: 2, HighOpen: 7, HighOpenOld: 1, FindingsOpened: 4, FindingsResolved: 6, AKSNotInOlympos: 1, RiskyChanges: 2,
		Cost: ptr(58650), Previous: ptr(55900)}}
	s.Scope.Subscriptions = []SubscriptionInfo{{ID: "1c0e2a4b-0000-4000-8000-000000000001", Name: "data-prod"},
		{ID: "1c0e2a4b-0000-4000-8000-000000000002", Name: "dev-sandbox"}, {ID: "1c0e2a4b-0000-4000-8000-000000000003", Name: "shop-prod"}}
	for i, v := range []*float64{nil, ptr(52000), ptr(55400), ptr(57100), ptr(58650), ptr(61840.5)} {
		s.Trend[i].CloudCost = v
	}
	s.Summary = Summarize(s)
	return s
}

func ptr(v float64) *float64 { return &v }

// sampleCloud are the sample's cloud facts: three subscriptions in EUR,
// shop-prod forecast over its budget, data-prod near it, dev-sandbox
// without a budget nor a posture run.
func sampleCloud() *CloudFacts {
	return &CloudFacts{Currency: "EUR",
		Subscriptions: []CloudSubscriptionFact{
			{ID: "1c0e2a4b-0000-4000-8000-000000000003", Name: "shop-prod", Environment: "Production", Prod: true, Currency: "EUR",
				Cost: ptr(41230.5), PreviousCost: ptr(38100), CostCoverage: CoverageFull, CostUpTo: "2026-11-30", ForecastMonth: "2026-11",
				Forecast: ptr(41230.5), Budget: ptr(40000), BudgetSource: "azure", ForecastPct: ptr(103.1), Posture: true,
				SecureScore: ptr(31), SecureScoreMax: ptr(58), DefenderOn: 9, DefenderTotal: 14, HighOpen: 6, HighOpenOld: 2,
				FindingsOpened: 5, FindingsResolved: 3, Exposed: 3, AKSNotInOlympos: 1, RiskyChanges: 4, Idle: 2, IdleMonthly: 312.4},
			{ID: "1c0e2a4b-0000-4000-8000-000000000001", Name: "data-prod", Environment: "Production", Prod: true, Currency: "EUR",
				Cost: ptr(18400), PreviousCost: ptr(17950), CostCoverage: CoverageFull, CostUpTo: "2026-11-30", ForecastMonth: "2026-11",
				Forecast: ptr(18400), Budget: ptr(20000), BudgetSource: "olympos", ForecastPct: ptr(92), Posture: true,
				SecureScore: ptr(44), SecureScoreMax: ptr(58), DefenderOn: 14, DefenderTotal: 14, HighOpen: 2, FindingsOpened: 2,
				FindingsResolved: 1, Exposed: 1, RiskyChanges: 1, Idle: 1, IdleMonthly: 48.2},
			{ID: "1c0e2a4b-0000-4000-8000-000000000002", Name: "dev-sandbox", Environment: "Dev", Currency: "EUR",
				Cost: ptr(2210), PreviousCost: ptr(2600), CostCoverage: CoverageFull, CostUpTo: "2026-11-30", ForecastMonth: "2026-11",
				Forecast: ptr(2210)},
		},
		TopIncreases: []CloudIncreaseFact{
			{Service: "Virtual Machines", Subscription: "shop-prod", Currency: "EUR", Cost: 24100, Previous: 21200, Delta: 2900},
			{Service: "Storage", Subscription: "data-prod", Currency: "EUR", Cost: 6200, Previous: 5800, Delta: 400},
			{Service: "Azure Kubernetes Service", Subscription: "shop-prod", Currency: "EUR", Cost: 9100, Previous: 8950, Delta: 150},
		},
		Idle: []CloudIdleFact{
			{Subscription: "shop-prod", Resource: "disk-old-01", Type: "microsoft.compute/disks", Rule: "azure.hygiene.unattached_disk",
				Currency: "EUR", Monthly: 212.4},
			{Subscription: "shop-prod", Resource: "pip-legacy", Type: "microsoft.network/publicipaddresses",
				Rule: "azure.hygiene.unassociated_public_ip", Currency: "EUR", Monthly: 100},
			{Subscription: "data-prod", Resource: "snap-2025-q1", Type: "microsoft.compute/snapshots", Rule: "azure.hygiene.old_snapshot",
				Currency: "EUR", Monthly: 48.2},
		},
		Totals: CloudTotals{Subscriptions: 3, WithCost: 3, WithPosture: 2, Exposed: 4, ExposedProd: 4, HighOpen: 8, HighOpenOld: 2,
			FindingsOpened: 7, FindingsResolved: 4, AKSNotInOlympos: 1, RiskyChanges: 5, IdleResources: 3,
			Cost: ptr(61840.5), Previous: ptr(58650), Forecast: ptr(61840.5), Budget: ptr(60000), IdleMonthly: ptr(360.6)},
	}
}

// sampleRestoreTests are the restore tests of the sample, as the collector
// orders them: a failed test whose cleanup is pending, a partly tested
// one, a job never tested and a passed one.
func sampleRestoreTests() []RestoreTestFact {
	ist := time.FixedZone("", 3*3600)
	at := func(day, hour int) *time.Time { t := time.Date(2026, 11, day, hour, 0, 0, 0, ist); return &t }
	return []RestoreTestFact{
		{Job: "billing-pg · data", Cluster: "data-cluster", Engine: "postgresql", Status: "failed",
			Reason: "the restore left out every table", TestedAt: at(29, 4), BackupAge: 3 * time.Hour, CleanupPending: true},
		{Job: "ledger-pg · payments", Cluster: "payments-cluster", Engine: "postgresql", Status: "partly",
			Reason: "extension postgis is not on the image", TestedAt: at(29, 5), BackupAge: 26 * time.Hour},
		{Job: "metrics-ch · data", Cluster: "data-cluster", Engine: "clickhouse", Status: "none"},
		{Job: "queue-pg · data", Cluster: "data-cluster", Engine: "postgresql", Status: "passed", TestedAt: at(30, 4),
			BackupAge: 40 * time.Minute},
	}
}

// The same snapshot renders to the same bytes, before and after a round
// trip through its stored JSON; and the output is the golden file
// (go test ./internal/reports -run TestRenderDeterministic -update).
func TestRenderDeterministic(t *testing.T) {
	for _, typ := range []Type{Executive, Backups, Security, Cloud} {
		t.Run(string(typ), func(t *testing.T) {
			s := sampleOf(typ)
			first := render(t, s)
			data, err := s.Encode()
			if err != nil {
				t.Fatal(err)
			}
			again, err := DecodeSnapshot(data)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				if got := render(t, again); got != first {
					t.Fatal("the same snapshot rendered to different HTML")
				}
			}
			data2, _ := again.Encode()
			if !bytes.Equal(data, data2) {
				t.Fatal("the snapshot JSON changed on a round trip")
			}
			golden := filepath.Join("testdata", "report-"+string(typ)+".html")
			if *update {
				if err := os.WriteFile(golden, []byte(first), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if first != string(want) {
				t.Fatalf("HTML differs from %s: a change to what a snapshot renders to is a new TemplateVersion (then run with -update)", golden)
			}
		})
	}
}

// sampleOf is sample as a report of type typ.
func sampleOf(typ Type) *Snapshot {
	s := sample()
	s.Report.Type = typ
	switch typ {
	case Backups, Security:
		if typ == Backups {
			s.Current.Security, s.Current.Runtime, s.Current.Change, s.Current.Access = nil, nil, nil, nil
		} else {
			s.Current.Backups = nil
		}
		s.Current.Availability, s.Current.Platform, s.Current.Cloud = nil, nil, nil
		s.Previous = nil
		s.Scope.Subscriptions = nil
		for i := range s.Trend {
			s.Trend[i].CloudCost = nil
		}
	case Cloud:
		s.Current = Facts{Cloud: s.Current.Cloud}
		s.Previous = &Facts{Cloud: s.Previous.Cloud}
		s.Objects = Objects{}
		for i := range s.Trend {
			s.Trend[i].BackupSuccess, s.Trend[i].CriticalOpen, s.Trend[i].Restores =
				RatioFact{Coverage: CoverageNone}, CountFact{Coverage: CoverageNone}, CountFact{Coverage: CoverageNone}
		}
	}
	s.Summary = Summarize(s)
	return s
}

// storedV2 is the sample as template 2 stored it, with the summary its
// rules made (testdata/v2, written before template 3).
func storedV2(t *testing.T, typ Type) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "v2", "snapshot-"+string(typ)+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A snapshot stored by template 3 renders as it did then, without the
// Restore tests section: the golden files of template 3 (testdata/v3,
// written before template 4).
func TestRenderVersion3(t *testing.T) { renderStored(t, "3") }

// A snapshot stored by template 4 (schema 4) still decodes and renders as
// it did then, without cloud facts, the Cloud area or the subscriptions in
// its footer: the golden files of template 4 (testdata/v4, written before
// template 5).
func TestRenderVersion4(t *testing.T) { renderStored(t, "4") }

func renderStored(t *testing.T, version string) {
	for _, typ := range []Type{Executive, Backups, Security} {
		data, err := os.ReadFile(filepath.Join("testdata", "v"+version, "snapshot-"+string(typ)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := DecodeSnapshot(data)
		if err != nil {
			t.Fatal(err)
		}
		if s.TemplateVersion != version || s.Schema != map[string]int{"3": 3, "4": 4}[version] {
			t.Fatalf("%s: schema %d, template %q", typ, s.Schema, s.TemplateVersion)
		}
		want, err := os.ReadFile(filepath.Join("testdata", "v"+version, "report-"+string(typ)+".html"))
		if err != nil {
			t.Fatal(err)
		}
		if got := render(t, s); got != string(want) {
			t.Errorf("%s: a template %s snapshot renders differently from before", typ, version)
		}
	}
}

// The backups page's Restore tests section: a row per job with its result
// as a pill and the reason under it; a failed test and a pending cleanup
// also need attention; without a job it says so; a long list is cut.
func TestRenderRestoreTests(t *testing.T) {
	s := sampleOf(Backups)
	html := render(t, s)
	for _, want := range []string{
		`<div class="h2">Restore tests</div>`,
		"<th>Job</th><th>Last test</th><th>Result</th><th>Backup age</th>",
		`<span class="rag r">Failed</span> <span class="rag r">Cleanup pending</span><div class="sub">the restore left out every table</div>`,
		`<span class="rag a">Partly tested</span><div class="sub">extension postgis is not on the image</div>`,
		`<span class="rag n">Not tested yet</span>`, `<span class="rag g">Passed</span>`,
		"Nov 30 04:00", "26\u00a0h", "40\u00a0min",
		"<td class=\"mono\">billing-pg · data</td><td class=\"mono\">data-cluster</td><td>Restore test failed; cleanup pending</td>",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
	if strings.Contains(html, "No job has restore tests turned on.") {
		t.Error("the empty line is shown with jobs")
	}
	s.Current.Backups.RestoreTests = nil
	if html := render(t, s); !strings.Contains(html, "No job has restore tests turned on.") || strings.Contains(html, "Restore test failed") {
		t.Error("without jobs: no empty line, or a failed test row in Needs attention")
	}
	// A long list shows the worst first and counts the rest.
	s.Current.Backups.RestoreTests = nil
	for i := 0; i < 10; i++ {
		s.Current.Backups.RestoreTests = append(s.Current.Backups.RestoreTests,
			RestoreTestFact{Job: fmt.Sprintf("db-%02d · data", i), Cluster: "data-cluster", Engine: "postgresql", Status: "none"})
	}
	html = render(t, s)
	if !strings.Contains(html, fmt.Sprintf("db-%02d · data", MaxRestoreTestRows-1)) || strings.Contains(html, fmt.Sprintf("db-%02d · data", MaxRestoreTestRows)) ||
		!strings.Contains(html, fmt.Sprintf("&#43; %d more (the full list is in the report&#39;s data).", 10-MaxRestoreTestRows)) {
		t.Errorf("a long list is not cut at %d rows", MaxRestoreTestRows)
	}
	s.Current.Backups.RestoreTestsTotal = 40
	if html := render(t, s); !strings.Contains(html, fmt.Sprintf("&#43; %d more (the report&#39;s data lists the first %d).", 40-MaxRestoreTestRows, MaxObjects)) {
		t.Error("a list cut in the snapshot does not say so")
	}
}

// A snapshot stored by template 2 renders as it did then, with the summary
// it was made with: the golden files of template 2.
func TestRenderVersion2(t *testing.T) {
	for _, typ := range []Type{Executive, Backups, Security} {
		s, err := DecodeSnapshot(storedV2(t, typ))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("testdata", "v2", "report-"+string(typ)+".html"))
		if err != nil {
			t.Fatal(err)
		}
		if got := render(t, s); got != string(want) {
			t.Errorf("%s: a template 2 snapshot renders differently from before", typ)
		}
	}
}

// A snapshot stored before the lists were cut (schema 1, template 1)
// renders as it did then: the golden files of template 1.
func TestRenderVersion1(t *testing.T) {
	for _, typ := range []Type{Executive, Backups, Security} {
		var doc map[string]any
		if err := json.Unmarshal(storedV2(t, typ), &doc); err != nil {
			t.Fatal(err)
		}
		doc["schema"], doc["template_version"] = 1, "1"
		delete(doc["objects"].(map[string]any), "totals") // schema 1 had none
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		s, err := DecodeSnapshot(data)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("testdata", "v1", "report-"+string(typ)+".html"))
		if err != nil {
			t.Fatal(err)
		}
		if got := render(t, s); got != string(want) {
			t.Errorf("%s: a template 1 snapshot renders differently from before", typ)
		}
	}
}

// The page is self-contained: no script, no remote resource.
func TestRenderSelfContained(t *testing.T) {
	html := render(t, sample())
	for _, bad := range []string{"<script", "http://", "https://", "<link", "@import", "url("} {
		if strings.Contains(html, bad) {
			t.Errorf("HTML contains %q", bad)
		}
	}
	for _, want := range []string{"Monthly executive summary", "Top actions for December 2026", "Restore-test 4 backups",
		"Page 1 of 5", "billing-replica-pg", "payments-api:2.14.1", "Runtime detection (Falco)", "Thresholds of this report"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
}

// Text from the snapshot is escaped: a name cannot inject markup.
func TestRenderEscapes(t *testing.T) {
	s := sample()
	s.Objects.NoJob = []Object{obj(`<img src=x onerror=alert(1)>`, "data", true)}
	s.Summary = Summarize(s)
	if html := render(t, s); strings.Contains(html, "<img src=x") {
		t.Fatal("a name was not escaped")
	}
}

// A snapshot renders with the templates of its version; an unknown version
// is refused, never rendered with other templates.
func TestRenderVersion(t *testing.T) {
	s := sample()
	s.TemplateVersion = "0"
	if _, err := RenderHTML(s); err == nil {
		t.Fatal("unknown template version rendered")
	}
	s.TemplateVersion = "../v1"
	if _, err := RenderHTML(s); err == nil {
		t.Fatal("path as template version rendered")
	}
}

// A snapshot keeps at most MaxObjects of a list, those its rule puts first,
// and the total; the summary, made before the cut, and the tables count
// them all.
func TestObjectCaps(t *testing.T) {
	s := sampleOf(Executive)
	s.Current.Cloud = nil // its Act actions would come first
	s.Objects.NoJob, s.Objects.Outside = nil, nil
	for i := 0; i < 40; i++ {
		s.Objects.NoJob = append(s.Objects.NoJob, obj(fmt.Sprintf("db-%02d", i), "data", i >= 30))
		o := obj(fmt.Sprintf("vault-%02d", i), "platform", false)
		o.Count = int64(i)
		s.Objects.Outside = append(s.Objects.Outside, o)
	}
	s.Current.Change.Outside = 40
	s.Summary = Summarize(s)
	cut(&s.Objects)
	o := s.Objects
	if len(o.NoJob) != MaxObjects || o.Totals.NoJob != 40 || len(o.Outside) != MaxObjects || o.Totals.Outside != 40 {
		t.Fatalf("cut: %d of %d, %d of %d", len(o.NoJob), o.Totals.NoJob, len(o.Outside), o.Totals.Outside)
	}
	// Production first, then by name, kept in the list's order.
	if o.NoJob[0].Name != "db-00" || o.NoJob[MaxObjects-11].Name != "db-14" || o.NoJob[MaxObjects-10].Name != "db-30" ||
		o.NoJob[MaxObjects-1].Name != "db-39" {
		t.Fatalf("kept %s … %s, %s … %s", o.NoJob[0].Name, o.NoJob[MaxObjects-11].Name, o.NoJob[MaxObjects-10].Name, o.NoJob[MaxObjects-1].Name)
	}
	// The most changed vaults.
	if o.Outside[0].Name != "vault-15" || o.Outside[MaxObjects-1].Name != "vault-39" {
		t.Fatalf("kept %s … %s", o.Outside[0].Name, o.Outside[MaxObjects-1].Name)
	}
	html := render(t, s)
	for _, want := range []string{"Add backup jobs for 40 databases without one: db-30, db-31, db-32 and 37 more",
		fmt.Sprintf("more (the report&#39;s data lists the first %d of each kind).", MaxObjects), "and 37 more)"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
	data, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "db-29") || strings.Contains(string(data), "vault-14") {
		t.Error("a cut object is in the JSON")
	}
}
