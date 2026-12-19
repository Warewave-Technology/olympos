package reports

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// The snapshot is a report's data: one JSON document per run, collected once
// (collect.go) and never changed. Everything a report shows comes from it:
// the templates (render.go) and, from milestone D, the PDF read nothing
// else. It holds names of clusters, namespaces, workloads, databases, vaults,
// scenarios and images, and aggregate numbers (spec §8), never a secret
// value, a credential, a command line or a response body.
//
// SnapshotSchema changes when the JSON changes shape; TemplateVersion when
// the templates or the text rules (summary.go) change what a snapshot
// renders to. Both are stored in it, and a stored snapshot renders with the
// templates of its version. Schema 2 caps the object lists (MaxObjects) and
// adds their totals; a schema 1 snapshot, without totals, is still read.
// Schema 3 and template 3 add the Security and Runtime conditions decided on
// 2026-12-01 (thresholds.go) and the incidents that closed without being
// acknowledged; older snapshots keep the summary they were made with.
// Schema 4 and template 4 add the backups page's Restore tests section
// (BackupFacts.RestoreTests) and count a passed or partly tested restore
// test in Restore-tested (90 d).
// Schema 5 and template 5 add Clouds (milestone C4): the scope's cloud
// subscriptions (ScopeInfo.Subscriptions), their cost and posture
// (Facts.Cloud), the cloud cost of each trend period (TrendPoint.CloudCost),
// the executive summary's Cloud area and the report type cloud.
const (
	SnapshotSchema  = 5
	TemplateVersion = "5"
)

// MaxObjects is how many objects each list of a snapshot keeps: more than
// any table or sentence of the report shows (MaxAttentionRows, MaxNames,
// the five riskiest images), so the lists cannot grow with the install.
// The kept ones are those the rules rank first; Objects.Totals counts them
// all.
const MaxObjects = 25

// Type is a report type (spec §2).
type Type string

const (
	Executive Type = "executive"
	Backups   Type = "backups"
	Security  Type = "security"
	Cloud     Type = "cloud"
)

// Snapshot is a report's data.
type Snapshot struct {
	Schema          int        `json:"schema"`
	TemplateVersion string     `json:"template_version"`
	Report          ReportInfo `json:"report"`
	Period          PeriodInfo `json:"period"`
	Scope           ScopeInfo  `json:"scope"`
	// Current is the period's facts; Previous the period before's ("vs
	// previous period"), from the previous run's snapshot when there is one,
	// else from metrics_daily.
	Current  Facts  `json:"current"`
	Previous *Facts `json:"previous,omitempty"`
	// Trend is the last six periods, this one last.
	Trend   []TrendPoint `json:"trend"`
	Objects Objects      `json:"objects"`
	Summary Summary      `json:"summary"`
}

// ReportInfo is the definition as it was when the run was made.
type ReportInfo struct {
	DefinitionID string     `json:"definition_id"`
	RunID        string     `json:"run_id"`
	Name         string     `json:"name"`
	Type         Type       `json:"type"`
	Cadence      Cadence    `json:"cadence"`
	Timezone     string     `json:"timezone"`
	ProcessOwner string     `json:"process_owner"`
	Thresholds   Thresholds `json:"thresholds"`
	// GeneratedAt is when the snapshot was collected, RFC 3339 with the
	// definition's UTC offset.
	GeneratedAt string `json:"generated_at"`
	Late        bool   `json:"late"`
}

// PeriodInfo is the period, as dates in the definition's time zone.
type PeriodInfo struct {
	Start string `json:"start"` // first day
	Last  string `json:"last"`  // last day
	Label string `json:"label"` // "November 2026"
	Short string `json:"short"` // "Nov"
	// PreviousShort and NextLabel name the periods before and after.
	PreviousShort string `json:"previous_short"`
	NextLabel     string `json:"next_label"`
	// UTCStart and UTCEnd are the UTC days the numbers cover, [start, end).
	UTCStart string `json:"utc_start"`
	UTCEnd   string `json:"utc_end"`
	// SendAt is when this report was due, NextSendAt when the next one is
	// (the due date of Watch actions); RFC 3339 with the zone's offset.
	SendAt     string `json:"send_at"`
	NextSendAt string `json:"next_send_at"`
}

// ScopeInfo is the scope: its selector and the clusters it matched, and
// (schema 5) the cloud subscriptions it matched: monitored, not gone, of a
// connected cloud, whose labels (authz.SubscriptionLabels) the selector
// matches.
type ScopeInfo struct {
	Selector      string             `json:"selector"`
	Clusters      []ClusterInfo      `json:"clusters"`                // by name
	Subscriptions []SubscriptionInfo `json:"subscriptions,omitempty"` // by name
}

// SubscriptionInfo is a cloud subscription of the scope: its ID and name.
type SubscriptionInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ClusterInfo is a cluster of the scope.
type ClusterInfo struct {
	Name string `json:"name"`
	Team string `json:"team"`
	Prod bool   `json:"prod,omitempty"`
}

// RatioFact is Num out of Den.
type RatioFact struct {
	Num      int64    `json:"num"`
	Den      int64    `json:"den"`
	Coverage Coverage `json:"coverage"`
}

// Value is Num/Den in percent; false when there is no data or nothing to
// count.
func (r RatioFact) Value() (float64, bool) {
	if r.Coverage == CoverageNone || r.Den == 0 {
		return 0, false
	}
	return 100 * float64(r.Num) / float64(r.Den), true
}

// CountFact is a number of things.
type CountFact struct {
	N        int64    `json:"n"`
	Coverage Coverage `json:"coverage"`
}

// Known is false when there is no data.
func (c CountFact) Known() bool { return c.Coverage != CoverageNone }

// MeanFact is the mean of N values; Value means nothing when N is 0.
type MeanFact struct {
	Value    float64  `json:"value"`
	N        int64    `json:"n"`
	Coverage Coverage `json:"coverage"`
}

// Facts are a period's numbers. A report type holds the sections it shows:
// all of them for the executive summary, Backups for the backups report,
// Security, Runtime, Change and Access for the security report.
type Facts struct {
	Backups      *BackupFacts       `json:"backups,omitempty"`
	Availability *AvailabilityFacts `json:"availability,omitempty"`
	Security     *SecurityFacts     `json:"security,omitempty"`
	Runtime      *RuntimeFacts      `json:"runtime,omitempty"`
	Platform     *PlatformFacts     `json:"platform,omitempty"`
	Change       *ChangeFacts       `json:"change,omitempty"`
	Access       *AccessFacts       `json:"access,omitempty"`
	// Cloud (schema 5) is the executive summary's and the cloud report's;
	// nil when no cloud subscription is in the scope.
	Cloud *CloudFacts `json:"cloud,omitempty"`
}

// BackupFacts: Backups and Recoverability.
type BackupFacts struct {
	Runs          RatioFact     `json:"runs"`
	Outcomes      Outcomes      `json:"outcomes"`
	Coverage      RatioFact     `json:"coverage"`
	RPOMet        RatioFact     `json:"rpo_met"`
	RestoreTested RatioFact     `json:"restore_tested"`
	Restores      RestoreFacts  `json:"restores"`
	Engines       []EngineFacts `json:"engines"` // by engine
	// RestoreTests are the jobs' restore tests at period end (schema 4),
	// the worst first (restoreTestRank), at most MaxObjects of them;
	// RestoreTestsTotal counts them all. Current facts only.
	RestoreTests      []RestoreTestFact `json:"restore_tests,omitempty"`
	RestoreTestsTotal int64             `json:"restore_tests_total,omitempty"`
}

// RestoreTestFact is a job's restore test: one per job with the option on,
// and per job with it off that had a test in the period. Its last test is
// its latest finished one as of period end.
type RestoreTestFact struct {
	Job     string `json:"job"` // service · namespace
	Cluster string `json:"cluster"`
	Engine  string `json:"engine"`
	// Status is passed, partly (passed, partly tested), failed, missed,
	// cancelled, or none (never tested).
	Status string `json:"status"`
	// Reason is why a test failed, was missed or is only partly tested:
	// its error's safe reason (restore.SafeReason), shortened. It can name
	// a database or a backup object, but never quotes a value or the test
	// server's message.
	Reason string `json:"reason,omitempty"`
	// TestedAt is when the test started (a missed one: its slot), in the
	// definition's time zone.
	TestedAt *time.Time `json:"tested_at,omitempty"`
	// BackupAge is how old the tested backup was when the test started.
	BackupAge time.Duration `json:"backup_age,omitempty"`
	// CleanupPending is true when a test server of the job is still to be
	// removed, when the report is made.
	CleanupPending bool `json:"cleanup_pending,omitempty"`
}

// Outcomes are the scheduled activations by outcome.
type Outcomes struct {
	Succeeded int64 `json:"succeeded"`
	Partial   int64 `json:"partial"`
	Failed    int64 `json:"failed"`
	Missed    int64 `json:"missed"`
}

// RestoreFacts are the restores finished in the period.
type RestoreFacts struct {
	Succeeded  int64    `json:"succeeded"`
	Failed     int64    `json:"failed"`
	BreakGlass int64    `json:"break_glass"`
	Coverage   Coverage `json:"coverage"`
}

// EngineFacts are one engine's backup numbers.
type EngineFacts struct {
	Engine        string    `json:"engine"`
	Targets       int64     `json:"targets"`
	Runs          RatioFact `json:"runs"`
	RestoreTested RatioFact `json:"restore_tested"`
}

// AvailabilityFacts: customer-facing availability and SLO met.
type AvailabilityFacts struct {
	Availability RatioFact `json:"availability"` // passed out of passed + failed runs
	SLOMet       RatioFact `json:"slo_met"`
}

// SecurityFacts: CVEs, policy, CIS, ConfigMaps and NetworkPolicies.
type SecurityFacts struct {
	CVEMTTRDays      MeanFact  `json:"cve_mttr_days"`
	CriticalOpen     CountFact `json:"critical_open"`
	FixableCriticals CountFact `json:"fixable_criticals"`
	// OldestOpenDays is the age at period end of the oldest open critical
	// CVE (0 with none).
	OldestOpenDays   float64            `json:"oldest_open_days"`
	PolicyViolations CountFact          `json:"policy_violations"`
	CIS              MeanFact           `json:"cis"`
	CISClusters      []ClusterScoreFact `json:"cis_clusters"` // by cluster name
	// ConfigMapCredentials are the credential findings in ConfigMaps open at
	// period end.
	ConfigMapCredentials CountFact `json:"configmap_credentials"`
	// NoDefaultDeny are the namespaces without a default-deny policy, and
	// those of them on production clusters, when the report is made
	// (Olympos keeps no history of them).
	NoDefaultDeny     CountFact `json:"no_default_deny"`
	NoDefaultDenyProd int64     `json:"no_default_deny_prod"`
}

// ClusterScoreFact is a cluster's kube-bench score.
type ClusterScoreFact struct {
	Cluster string  `json:"cluster"`
	Score   float64 `json:"score"`
}

// RuntimeFacts: runtime detection (Falco).
type RuntimeFacts struct {
	// Enabled is true when a cluster of the scope has runtime detection on.
	Enabled bool `json:"enabled"`
	// Opened are the incidents opened in the period by severity.
	Opened   Severities `json:"opened"`
	Coverage Coverage   `json:"coverage"`
	// MedianTTASeconds is the median time to acknowledge of the Acknowledged
	// incidents acknowledged in the period.
	MedianTTASeconds float64 `json:"median_tta_seconds"`
	Acknowledged     int64   `json:"acknowledged"`
	// Unacknowledged are the critical and high incidents open and not
	// acknowledged at period end, opened more than UnackedGrace before it.
	Unacknowledged CountFact `json:"unacknowledged"`
	// UnattendedCritical and UnattendedHigh are the incidents of that
	// severity that went quiet in the period (resolved after 24 h without
	// events) without anyone acknowledging them.
	UnattendedCritical int64 `json:"unattended_critical"`
	UnattendedHigh     int64 `json:"unattended_high"`
	// Sensors and SensorsNotRunning count the nodes' sensors, and those not
	// running since more than SensorGrace before period end, when the report
	// is made (Olympos keeps each sensor's current state only).
	Sensors           int64 `json:"sensors"`
	SensorsNotRunning int64 `json:"sensors_not_running"`
}

// Severities counts incidents by severity.
type Severities struct {
	Critical int64 `json:"critical"`
	High     int64 `json:"high"`
	Medium   int64 `json:"medium"`
	Low      int64 `json:"low"`
}

// Total is the sum.
func (s Severities) Total() int64 { return s.Critical + s.High + s.Medium + s.Low }

// PlatformFacts: Kubernetes end of life.
type PlatformFacts struct {
	Clusters int64    `json:"clusters"`
	PastEOL  int64    `json:"past_eol"`
	EOLSoon  int64    `json:"eol_soon"`
	Coverage Coverage `json:"coverage"`
}

// ChangeFacts: change control.
type ChangeFacts struct {
	Approved   int64    `json:"approved"`
	Unapproved int64    `json:"unapproved"`
	Outside    int64    `json:"outside"`
	Coverage   Coverage `json:"coverage"`
	// Restores and BreakGlass are the restores finished in the period, and
	// those made by break-glass.
	Restores        int64    `json:"restores"`
	BreakGlass      int64    `json:"break_glass"`
	RestoreCoverage Coverage `json:"restore_coverage"`
}

// AccessFacts: access review (all-cluster scopes only).
type AccessFacts struct {
	PrincipalsActive CountFact `json:"principals_active"`
	GrantsAdded      CountFact `json:"grants_added"`
	GrantsRemoved    CountFact `json:"grants_removed"`
	StaleGrants      CountFact `json:"stale_grants"`
	GuestApprovers   CountFact `json:"guest_approvers"`
}

// TrendPoint is one period of a trend.
type TrendPoint struct {
	Label         string    `json:"label"`
	BackupSuccess RatioFact `json:"backup_success"`
	CriticalOpen  CountFact `json:"critical_open"`
	Restores      CountFact `json:"restores"` // successful restores
	// CloudCost (schema 5) is the actual cloud cost of the scope's
	// subscriptions in the period, when they share a currency and one of
	// them has cost data for it; nil is no data, never 0.
	CloudCost *float64 `json:"cloud_cost,omitempty"`
}

// Object is a thing a rule names: a database, a namespace, a cluster, a
// scenario, an image, a vault, a workload or a node. Teams are the teams of
// its clusters, Prod is true when one of them is a production cluster
// (label env=prod). Detail, Count, Value and Limit mean what the list says.
type Object struct {
	Name     string   `json:"name"`
	Clusters []string `json:"clusters"`
	Teams    []string `json:"teams"`
	Prod     bool     `json:"prod,omitempty"`
	Detail   string   `json:"detail,omitempty"`
	Count    int64    `json:"count,omitempty"`
	Value    float64  `json:"value,omitempty"`
	Limit    float64  `json:"limit,omitempty"`
}

// Objects are the lists the rules and the tables name, each by name.
type Objects struct {
	// NoJob: discovered databases without an enabled job at period end.
	NoJob []Object `json:"no_job"`
	// RPOMissed: Value the worst gap and Limit the target RPO, in seconds.
	RPOMissed []Object `json:"rpo_missed"`
	// FailingJobs: a job (by its database and engine), Count its failed and
	// missed activations, Detail the outcome of its last one.
	FailingJobs []Object `json:"failing_jobs"`
	// Untested: covered databases not restore-tested in 90 days.
	Untested []Object `json:"untested"`
	// FixableCVEs: an image, Count its open fixable critical CVEs, Detail
	// "package fixed-version" of the first.
	FixableCVEs []Object `json:"fixable_cves"`
	// RiskyImages: an image, Count its open critical CVEs, Detail the fixed
	// version of the first or "none".
	RiskyImages []Object `json:"risky_images"`
	// ConfigMapCredentials: a namespace, Count its open findings.
	ConfigMapCredentials []Object `json:"configmap_credentials"`
	// NoDefaultDenyProd: a namespace of a production cluster.
	NoDefaultDenyProd []Object `json:"no_default_deny_prod"`
	// PastEOL and EOLSoon: a cluster, Detail its version ("1.29"), Limit its
	// end of life as Unix seconds.
	PastEOL []Object `json:"past_eol"`
	EOLSoon []Object `json:"eol_soon"`
	// SLOMissed: a customer-facing scenario, Value its availability and
	// Limit its SLO target, in percent.
	SLOMissed []Object `json:"slo_missed"`
	// Unapproved and Outside: a vault, Count its changes applied without
	// approval or made outside Olympos.
	Unapproved []Object `json:"unapproved"`
	Outside    []Object `json:"outside"`
	// Unacknowledged: a workload (namespace/name), Detail the incident's rule
	// and Count 1 for critical, 2 for high.
	Unacknowledged []Object `json:"unacknowledged"`
	// SensorsDown: a node, Detail its sensor's state.
	SensorsDown []Object `json:"sensors_down"`
	// Unattended: a workload, as Unacknowledged, of the critical and high
	// incidents that went quiet in the period without being acknowledged.
	Unattended []Object `json:"unattended"`
	// Totals are the lists' lengths before they were cut at MaxObjects.
	Totals ObjectTotals `json:"totals"`
}

// ObjectTotals are how many objects each list of Objects had.
type ObjectTotals struct {
	NoJob                int64 `json:"no_job"`
	RPOMissed            int64 `json:"rpo_missed"`
	FailingJobs          int64 `json:"failing_jobs"`
	Untested             int64 `json:"untested"`
	FixableCVEs          int64 `json:"fixable_cves"`
	RiskyImages          int64 `json:"risky_images"`
	ConfigMapCredentials int64 `json:"configmap_credentials"`
	NoDefaultDenyProd    int64 `json:"no_default_deny_prod"`
	PastEOL              int64 `json:"past_eol"`
	EOLSoon              int64 `json:"eol_soon"`
	SLOMissed            int64 `json:"slo_missed"`
	Unapproved           int64 `json:"unapproved"`
	Outside              int64 `json:"outside"`
	Unacknowledged       int64 `json:"unacknowledged"`
	SensorsDown          int64 `json:"sensors_down"`
	Unattended           int64 `json:"unattended"`
}

// total is a list's length before it was cut: its total, or (a schema 1
// snapshot, whose lists were whole) its length.
func total(l []Object, n int64) int64 { return max(n, int64(len(l))) }

// Encode is the snapshot's JSON, the bytes stored and hashed.
func (s *Snapshot) Encode() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeSnapshot reads a stored snapshot; unknown fields are refused.
func DecodeSnapshot(b []byte) (*Snapshot, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var s Snapshot
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	if s.Schema < 1 || s.Schema > SnapshotSchema {
		return nil, fmt.Errorf("snapshot schema %d: this server reads 1 to %d", s.Schema, SnapshotSchema)
	}
	return &s, nil
}
