package reports

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/email"
)

// Report definitions as the API takes them (milestone F). The scope rule is
// in scope.go, the endpoints in definitions_api.go.

// DefinitionInput is a definition as the editor sends it. Thresholds hold
// any of the keys of Thresholds; the stored definition keeps only the ones
// that differ from the defaults.
type DefinitionInput struct {
	Name          string          `json:"name"`
	Type          Type            `json:"type"`
	ScopeSelector string          `json:"scope_selector"`
	Cadence       Cadence         `json:"cadence"`
	SendDay       int             `json:"send_day"`
	SendTime      string          `json:"send_time"`
	Timezone      string          `json:"timezone"`
	Thresholds    json.RawMessage `json:"thresholds"`
	ProcessOwner  string          `json:"process_owner"`
	// ArchiveDestinationID is required to save: a report is viewed from its
	// archive only, so one without an archive could never be seen.
	ArchiveDestinationID *uuid.UUID `json:"archive_destination_id"`
	// Enabled defaults to true on create.
	Enabled *bool `json:"enabled"`
	// Delivery (milestone G). Recipients are email addresses in the allowed
	// recipient domains (Settings › Email), checked here and again at send
	// time; Email sends them the report, AttachPDF (default true) with the
	// archived PDF. SlackChannelID is a notification channel an admin made:
	// the summary and the PDF are posted there.
	Recipients     []string   `json:"recipients"`
	Email          bool       `json:"email"`
	AttachPDF      *bool      `json:"attach_pdf"`
	SlackChannelID *uuid.UUID `json:"slack_channel_id"`
}

// MaxRecipients is the most recipients a definition has.
const MaxRecipients = 50

// checked is a validated input, normalized.
type checked struct {
	DefinitionInput
	schedule   Schedule
	thresholds Thresholds
	// stored is the thresholds column: only the keys that differ from the
	// defaults.
	stored []byte
}

// later are the report types of spec §2 that the editor shows as "Later".
var later = map[Type]bool{"availability": true, "platform": true}

// check validates and normalizes an input; it returns field errors (empty
// when valid). forSave requires the archive destination.
func (in DefinitionInput) check(forSave bool) (*checked, map[string]string) {
	errs := map[string]string{}
	c := &checked{DefinitionInput: in}
	c.Name = strings.TrimSpace(c.Name)
	if msg := textRule(c.Name, 120); msg != "" {
		errs["name"] = msg
	}
	switch {
	case c.Type == Executive || c.Type == Backups || c.Type == Security || c.Type == Cloud:
	case later[c.Type]:
		errs["type"] = "this report type comes in a later release"
	default:
		errs["type"] = "executive, backups, security or cloud"
	}
	sc, err := authz.ParseScope(c.ScopeSelector)
	if err != nil {
		errs["scope_selector"] = "all, or a label selector such as team=payments"
	} else {
		c.ScopeSelector = sc.String()
	}
	if c.SendDay == 0 {
		c.SendDay = 1
	}
	if c.SendTime == "" {
		c.SendTime = "08:00"
	}
	if c.Timezone == "" {
		c.Timezone = "UTC"
	}
	switch c.Cadence {
	case Weekly, Monthly, Quarterly:
		c.schedule, err = NewSchedule(c.Cadence, c.SendDay, c.SendTime, c.Timezone)
		switch {
		case err == nil:
		case strings.HasPrefix(err.Error(), "time zone"):
			errs["timezone"] = "an IANA time zone such as Europe/Istanbul"
		case strings.HasPrefix(err.Error(), "send day") && c.Cadence == Weekly:
			errs["send_day"] = "a weekday, 1 (Monday) to 7 (Sunday)"
		case strings.HasPrefix(err.Error(), "send day"):
			errs["send_day"] = "a day of the month, 1 to 28"
		default:
			errs["send_time"] = "HH:MM, 24-hour"
		}
	default:
		errs["cadence"] = "weekly, monthly or quarterly"
	}
	var terrs map[string]string
	c.thresholds, c.stored, terrs = checkThresholds(c.Thresholds)
	for k, v := range terrs {
		errs[k] = v
	}
	c.ProcessOwner = strings.TrimSpace(c.ProcessOwner)
	if c.ProcessOwner == "" {
		c.ProcessOwner = "Platform team"
	}
	if msg := textRule(c.ProcessOwner, 80); msg != "" {
		errs["process_owner"] = msg
	}
	if forSave && c.ArchiveDestinationID == nil {
		errs["archive_destination_id"] = "required: a report is viewed from its archive only"
	}
	if c.AttachPDF == nil {
		t := true
		c.AttachPDF = &t
	}
	recipients, msg := checkRecipients(c.Recipients)
	c.Recipients = recipients
	if msg != "" {
		errs["recipients"] = msg
	} else if c.Email && len(c.Recipients) == 0 {
		errs["recipients"] = "add at least one address, or turn email off"
	}
	return c, errs
}

// checkRecipients parses the addresses (no CR or LF, net/mail), lowercased
// and without duplicates. The allowed domains are checked by the caller,
// with the settings in effect.
func checkRecipients(in []string) ([]string, string) {
	out := []string{}
	seen := map[string]bool{}
	for _, r := range in {
		a, err := email.ParseAddress(r)
		if err != nil {
			return out, fmt.Sprintf("%q: %v", clip80(r), err)
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if len(out) > MaxRecipients {
		return out, fmt.Sprintf("at most %d recipients: use a mailing list's address", MaxRecipients)
	}
	return out, ""
}

// textRule checks a name shown in the report, the UI, email subjects and
// Slack: 1 to max characters of UTF-8, no control characters (no CR or LF
// in a header), and no format characters or line and paragraph separators
// (Unicode Cf, Zl and Zp), which can reverse or hide part of a subject or
// a Slack header (U+202E, U+2028).
func textRule(s string, max int) string {
	switch {
	case s == "":
		return "required"
	case !utf8.ValidString(s) || utf8.RuneCountInString(s) > max:
		return fmt.Sprintf("at most %d characters", max)
	case strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }) >= 0:
		return "no line breaks, control or format characters"
	}
	return ""
}

// checkThresholds lays the input over the defaults, checks every value and
// returns the full thresholds and the stored form (only what differs).
func checkThresholds(raw json.RawMessage) (Thresholds, []byte, map[string]string) {
	errs := map[string]string{}
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		raw = json.RawMessage("{}")
	}
	t, err := ParseThresholds(raw)
	if err != nil {
		errs["thresholds"] = "an object of the threshold keys, with numbers: " + strings.TrimPrefix(err.Error(), "thresholds: ")
		return DefaultThresholds, []byte("{}"), errs
	}
	pct := func(key string, v float64) {
		if v < 0 || v > 100 {
			errs["thresholds."+key] = "a percentage, 0 to 100"
		}
	}
	count := func(key string, v int64) {
		if v < 0 || v > 1_000_000 {
			errs["thresholds."+key] = "a count, 0 or more (0 turns the condition off)"
		}
	}
	between := func(key string, v, max float64, unit string) {
		if v < 0 || v > max {
			errs["thresholds."+key] = fmt.Sprintf("0 to %g %s", max, unit)
		}
	}
	pct("backup_success_watch", t.BackupSuccessWatch)
	pct("backup_success_act", t.BackupSuccessAct)
	pct("untested_act_percent", t.UntestedActPercent)
	pct("availability_watch", t.AvailabilityWatch)
	count("untested_watch", t.UntestedWatch)
	count("runtime_unacked_act", t.RuntimeUnackedAct)
	count("runtime_sensors_watch", t.RuntimeSensorsWatch)
	count("runtime_unattended_critical_act", t.RuntimeUnattendedCriticalAct)
	count("runtime_unattended_high_watch", t.RuntimeUnattendedHighWatch)
	count("cve_fixable_watch", t.CVEFixableWatch)
	count("configmap_credentials_watch", t.ConfigMapCredentialsWatch)
	count("no_default_deny_watch", t.NoDefaultDenyWatch)
	count("stale_access_watch", t.StaleAccessWatch)
	count("eol_soon_watch", t.EOLSoonWatch)
	count("past_eol_act", t.PastEOLAct)
	count("outside_changes_watch", t.OutsideChangesWatch)
	count("unapproved_act", t.UnapprovedAct)
	between("cve_mttr_watch_days", t.CVEMTTRWatchDays, 3650, "days")
	between("cve_mttr_act_days", t.CVEMTTRActDays, 3650, "days")
	between("runtime_tta_watch_hours", t.RuntimeTTAWatchHours, 8760, "hours")
	between("runtime_tta_act_hours", t.RuntimeTTAActHours, 8760, "hours")
	// A forecast can run far over its budget: up to ten times it.
	between("cloud_forecast_watch_pct", t.CloudForecastWatchPct, 1000, "percent of the budget")
	between("cloud_forecast_act_pct", t.CloudForecastActPct, 1000, "percent of the budget")
	count("cloud_exposed_prod_watch", t.CloudExposedProdWatch)
	// Act is the worse state: it must not be reached before Watch.
	if _, bad := errs["thresholds.backup_success_act"]; !bad && t.BackupSuccessAct > t.BackupSuccessWatch {
		errs["thresholds.backup_success_act"] = "at most the Watch value: Act is below Watch"
	}
	if _, bad := errs["thresholds.cve_mttr_act_days"]; !bad && t.CVEMTTRActDays < t.CVEMTTRWatchDays {
		errs["thresholds.cve_mttr_act_days"] = "at least the Watch value: Act is above Watch"
	}
	if _, bad := errs["thresholds.runtime_tta_act_hours"]; !bad && t.RuntimeTTAActHours < t.RuntimeTTAWatchHours {
		errs["thresholds.runtime_tta_act_hours"] = "at least the Watch value: Act is above Watch"
	}
	if _, bad := errs["thresholds.cloud_forecast_act_pct"]; !bad && t.CloudForecastActPct < t.CloudForecastWatchPct {
		errs["thresholds.cloud_forecast_act_pct"] = "at least the Watch value: Act is above Watch"
	}
	stored, err := storedThresholds(t)
	if err != nil {
		errs["thresholds"] = err.Error()
	}
	return t, stored, errs
}

// storedThresholds is the JSON object of the values that differ from the
// defaults, keys sorted (json.Marshal sorts map keys).
func storedThresholds(t Thresholds) ([]byte, error) {
	toMap := func(t Thresholds) (map[string]any, error) {
		b, err := json.Marshal(t)
		if err != nil {
			return nil, err
		}
		m := map[string]any{}
		return m, json.Unmarshal(b, &m)
	}
	got, err := toMap(t)
	if err != nil {
		return nil, err
	}
	def, err := toMap(DefaultThresholds)
	if err != nil {
		return nil, err
	}
	for k, v := range got {
		if def[k] == v {
			delete(got, k)
		}
	}
	return json.Marshal(got)
}
