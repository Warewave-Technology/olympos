package reports

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Thresholds decide each area's status (spec §6). A definition stores only
// the values it changes; the others are the defaults. Percentages are in
// percent, durations in the unit of their name.
type Thresholds struct {
	// Backups: backup run success below these.
	BackupSuccessWatch float64 `json:"backup_success_watch"`
	BackupSuccessAct   float64 `json:"backup_success_act"`
	// Recoverability: covered targets not restore-tested in 90 days. Watch
	// above this many, Act above this percentage of the covered targets.
	UntestedWatch      int64   `json:"untested_watch"`
	UntestedActPercent float64 `json:"untested_act_percent"`
	// Availability: Watch when customer-facing availability is below this;
	// Act when a customer-facing scenario misses its own SLO target.
	AvailabilityWatch float64 `json:"availability_watch"`
	// Security: critical CVE MTTR above these, in days. When no critical
	// CVE was resolved in the period, the age of the oldest open one at
	// period end is compared instead.
	CVEMTTRWatchDays float64 `json:"cve_mttr_watch_days"`
	CVEMTTRActDays   float64 `json:"cve_mttr_act_days"`
	// Security, Watch at this many [decided, 2026-12-01]: open critical CVEs
	// with a fixed version; credentials in ConfigMaps; production namespaces
	// without default-deny; stale grants and guests with approver roles
	// (all-cluster reports only). So a fleet with fixes not deployed is not
	// On track however recent its CVEs are.
	CVEFixableWatch           int64 `json:"cve_fixable_watch"`
	ConfigMapCredentialsWatch int64 `json:"configmap_credentials_watch"`
	NoDefaultDenyWatch        int64 `json:"no_default_deny_watch"`
	StaleAccessWatch          int64 `json:"stale_access_watch"`
	// Runtime [decided, 2026-12-01]: Act at this many critical or high
	// incidents open and not acknowledged at period end (for longer than
	// UnackedGrace); Watch at this many sensors not running at period end
	// (for longer than SensorGrace). Incidents that went quiet in the period
	// without anyone acknowledging them: Act at this many critical, Watch at
	// this many critical or high. The median time to acknowledge above these,
	// in hours.
	RuntimeUnackedAct            int64   `json:"runtime_unacked_act"`
	RuntimeSensorsWatch          int64   `json:"runtime_sensors_watch"`
	RuntimeUnattendedCriticalAct int64   `json:"runtime_unattended_critical_act"`
	RuntimeUnattendedHighWatch   int64   `json:"runtime_unattended_high_watch"`
	RuntimeTTAWatchHours         float64 `json:"runtime_tta_watch_hours"`
	RuntimeTTAActHours           float64 `json:"runtime_tta_act_hours"`
	// Platform: Watch at this many clusters reaching end of life within 90
	// days, Act at this many past it.
	EOLSoonWatch int64 `json:"eol_soon_watch"`
	PastEOLAct   int64 `json:"past_eol_act"`
	// Change control: Watch at this many changes made outside Olympos; Act
	// at this many applied changes without a second-person approval or
	// break-glass restores.
	OutsideChangesWatch int64 `json:"outside_changes_watch"`
	UnapprovedAct       int64 `json:"unapproved_act"`
	// Cloud (template 5): Watch when a subscription's forecast is above
	// CloudForecastWatchPct percent of its budget, Act above
	// CloudForecastActPct; Watch too at CloudExposedProdWatch exposed
	// resources in production subscriptions, and with a high finding open
	// for more than 30 days (CloudFindingAge).
	CloudForecastWatchPct float64 `json:"cloud_forecast_watch_pct"`
	CloudForecastActPct   float64 `json:"cloud_forecast_act_pct"`
	CloudExposedProdWatch int64   `json:"cloud_exposed_prod_watch"`
}

// DefaultThresholds are the defaults of spec §6, with the Security and
// Runtime conditions decided with the owner on 2026-12-01.
var DefaultThresholds = Thresholds{
	BackupSuccessWatch:           99,
	BackupSuccessAct:             97,
	UntestedWatch:                0,
	UntestedActPercent:           20,
	AvailabilityWatch:            99.95,
	CVEMTTRWatchDays:             5,
	CVEMTTRActDays:               7,
	CVEFixableWatch:              1,
	ConfigMapCredentialsWatch:    1,
	NoDefaultDenyWatch:           1,
	StaleAccessWatch:             1,
	RuntimeUnackedAct:            1,
	RuntimeSensorsWatch:          1,
	RuntimeUnattendedCriticalAct: 1,
	RuntimeUnattendedHighWatch:   1,
	RuntimeTTAWatchHours:         4,
	RuntimeTTAActHours:           24,
	EOLSoonWatch:                 1,
	PastEOLAct:                   1,
	OutsideChangesWatch:          1,
	UnapprovedAct:                1,
	CloudForecastWatchPct:        90,
	CloudForecastActPct:          100,
	CloudExposedProdWatch:        1,
}

// UnackedGrace and SensorGrace are how long an incident must have been open,
// and a sensor not running, at period end to count [decided, 2026-12-01]:
// an incident opened minutes before the period ended is not yet a lapse.
// UnackedGrace equals the default Watch time to acknowledge, but is fixed: it
// does not follow a definition's runtime_tta_watch_hours.
const (
	UnackedGrace = 4 * time.Hour
	SensorGrace  = time.Hour
)

// ParseThresholds lays a definition's stored values over the defaults.
// Unknown keys are refused, so a typo does not silently keep a default.
func ParseThresholds(stored []byte) (Thresholds, error) {
	t := DefaultThresholds
	if len(bytes.TrimSpace(stored)) == 0 {
		return t, nil
	}
	dec := json.NewDecoder(bytes.NewReader(stored))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return Thresholds{}, fmt.Errorf("thresholds: %w", err)
	}
	return t, nil
}
