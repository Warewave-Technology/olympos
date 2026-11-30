package reports

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	// Runtime [draft, owner review]: Act at this many critical or high
	// incidents open and not acknowledged at period end; Watch at this many
	// sensors not running at period end. The median time to acknowledge
	// above these, in hours.
	RuntimeUnackedAct    int64   `json:"runtime_unacked_act"`
	RuntimeSensorsWatch  int64   `json:"runtime_sensors_watch"`
	RuntimeTTAWatchHours float64 `json:"runtime_tta_watch_hours"`
	RuntimeTTAActHours   float64 `json:"runtime_tta_act_hours"`
	// Platform: Watch at this many clusters reaching end of life within 90
	// days, Act at this many past it.
	EOLSoonWatch int64 `json:"eol_soon_watch"`
	PastEOLAct   int64 `json:"past_eol_act"`
	// Change control: Watch at this many changes made outside Olympos; Act
	// at this many applied changes without a second-person approval or
	// break-glass restores.
	OutsideChangesWatch int64 `json:"outside_changes_watch"`
	UnapprovedAct       int64 `json:"unapproved_act"`
}

// DefaultThresholds are the defaults of spec §6, and the Runtime row's
// drafted ones.
var DefaultThresholds = Thresholds{
	BackupSuccessWatch:   99,
	BackupSuccessAct:     97,
	UntestedWatch:        0,
	UntestedActPercent:   20,
	AvailabilityWatch:    99.95,
	CVEMTTRWatchDays:     5,
	CVEMTTRActDays:       7,
	RuntimeUnackedAct:    1,
	RuntimeSensorsWatch:  1,
	RuntimeTTAWatchHours: 4,
	RuntimeTTAActHours:   24,
	EOLSoonWatch:         1,
	PastEOLAct:           1,
	OutsideChangesWatch:  1,
	UnapprovedAct:        1,
}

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
