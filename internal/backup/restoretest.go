package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The restore test option of a job (docs/design/restore-tests.md › The job
// option): its defaults and bounds.
const (
	// DefaultRestoreTestCron is weekly, Sunday 04:00 in the job's time zone.
	DefaultRestoreTestCron = "0 4 * * 0"
	// DefaultRestoreTestMaxDuration is 6 hours.
	DefaultRestoreTestMaxDuration = 21600
	minRestoreTestDuration        = 1800
	maxRestoreTestDuration        = 86400
	maxRestoreTestDatabases       = 1000
)

// RestoreTestOption is backup_jobs.restore_test: a job that has one restores
// its latest backup into a throwaway server on a restore runner on a
// schedule. Nil (the column null) is off.
type RestoreTestOption struct {
	Cron     string `json:"cron"`
	Timezone string `json:"timezone"`
	// Databases: empty means every database of the backup.
	Databases          []string `json:"databases"`
	MaxDurationSeconds int      `json:"max_duration_seconds"`
	// Image: an approved image of the backup's version line by digest
	// (repo@sha256:…), or nil for the line's Olympos image.
	Image *string `json:"image"`
	// AsSuperuser: a PostgreSQL test restores as the server's superuser,
	// which also tests roles, owners and privileges, instead of a
	// non-superuser test user (decision 7).
	AsSuperuser bool `json:"as_superuser"`
	// LastScheduledFor is the scheduler's own record, stored in the column
	// as last_scheduled_for and never shown.
	LastScheduledFor *time.Time `json:"-"`
}

// restoreTestStored is the option as the column holds it.
type restoreTestStored struct {
	RestoreTestOption
	LastScheduledFor *time.Time `json:"last_scheduled_for,omitempty"`
}

// parseRestoreTest reads backup_jobs.restore_test: nil for null.
func parseRestoreTest(raw []byte) *RestoreTestOption {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var s restoreTestStored
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil
	}
	o := s.RestoreTestOption
	o.LastScheduledFor = s.LastScheduledFor
	if o.Databases == nil {
		o.Databases = []string{}
	}
	return &o
}

// stored is the option as the column holds it; nil for off.
func (o *RestoreTestOption) stored() []byte {
	if o == nil {
		return nil
	}
	b, _ := json.Marshal(restoreTestStored{RestoreTestOption: *o, LastScheduledFor: o.LastScheduledFor})
	return b
}

// sameRestoreTest reports whether a and b are the same option, whatever
// their scheduler records.
func sameRestoreTest(a, b *RestoreTestOption) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

// RestoreTestInput is the restore_test object of BackupJobInput: omitted
// fields take their defaults.
type RestoreTestInput struct {
	Cron               *string  `json:"cron"`
	Timezone           *string  `json:"timezone"`
	Databases          []string `json:"databases"`
	MaxDurationSeconds *int     `json:"max_duration_seconds"`
	Image              *string  `json:"image"`
	AsSuperuser        *bool    `json:"as_superuser"`
}

// Option is the option the input asks for, with the defaults filled in:
// the time zone defaults to the job's.
func (in *RestoreTestInput) Option(jobTimezone string) *RestoreTestOption {
	o := &RestoreTestOption{Cron: DefaultRestoreTestCron, Timezone: jobTimezone, Databases: []string{},
		MaxDurationSeconds: DefaultRestoreTestMaxDuration}
	if o.Timezone == "" {
		o.Timezone = "UTC"
	}
	if in.Cron != nil {
		o.Cron = strings.TrimSpace(*in.Cron)
	}
	if in.Timezone != nil && *in.Timezone != "" {
		o.Timezone = *in.Timezone
	}
	if in.Databases != nil {
		o.Databases = in.Databases
	}
	if in.MaxDurationSeconds != nil {
		o.MaxDurationSeconds = *in.MaxDurationSeconds
	}
	if in.Image != nil && strings.TrimSpace(*in.Image) != "" {
		img := strings.TrimSpace(*in.Image)
		o.Image = &img
	}
	if in.AsSuperuser != nil {
		o.AsSuperuser = *in.AsSuperuser
	}
	return o
}

// optRestoreTest distinguishes an absent restore_test (keep it) from null
// (off) and an object (on, with that option).
type optRestoreTest struct {
	Set bool
	V   *RestoreTestInput
}

func (o *optRestoreTest) UnmarshalJSON(b []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		o.V = nil
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var in RestoreTestInput
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("restore_test: %w", err)
	}
	o.V = &in
	return nil
}

// imageDigestRe is the only image form a restore runner runs, as
// restorerunner checks it (and the database check of
// restore_runner_images.image).
var imageDigestRe = regexp.MustCompile(`^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$`)

// ValidateRestoreTest returns the field errors of a job's restore test
// option (nil o: off, always valid). engine is the job's target engine and
// system its system name ("" for a user's job). ingestMax caps the maximum
// duration of a native ClickHouse job (ingest.maxRunDuration, the longest
// a run's ingest session lives); pass 0 for every other job.
func ValidateRestoreTest(engine string, system string, o *RestoreTestOption, ingestMax time.Duration) map[string]string {
	fields := map[string]string{}
	if o == nil {
		return fields
	}
	if system != "" {
		fields["restore_test"] = "Olympos's own backup (" + system + ") has no restore tests: restore it as docs/restore-olympos.md says"
		return fields
	}
	if engine != "postgresql" && engine != "clickhouse" {
		fields["restore_test"] = "restore tests are for PostgreSQL and ClickHouse jobs"
		return fields
	}
	if spec, err := schedule.Parse(o.Cron, o.Timezone); err != nil {
		if strings.Contains(err.Error(), "time zone") {
			fields["restore_test.timezone"] = err.Error()
		} else {
			fields["restore_test.cron"] = err.Error()
		}
	} else if !atMostDaily(spec, time.Now()) {
		fields["restore_test.cron"] = "a restore test runs at most once a day"
	}
	seen := map[string]bool{}
	for _, d := range o.Databases {
		switch {
		case strings.TrimSpace(d) == "":
			fields["restore_test.databases"] = "a database name is empty"
		case seen[d]:
			fields["restore_test.databases"] = fmt.Sprintf("%q is listed twice", d)
		}
		seen[d] = true
	}
	if len(o.Databases) > maxRestoreTestDatabases {
		fields["restore_test.databases"] = fmt.Sprintf("at most %d databases; an empty list tests them all", maxRestoreTestDatabases)
	}
	switch {
	case o.MaxDurationSeconds < minRestoreTestDuration || o.MaxDurationSeconds > maxRestoreTestDuration:
		fields["restore_test.max_duration_seconds"] = fmt.Sprintf("between %d (30 minutes) and %d (24 hours)", minRestoreTestDuration, maxRestoreTestDuration)
	case ingestMax > 0 && time.Duration(o.MaxDurationSeconds)*time.Second > ingestMax:
		fields["restore_test.max_duration_seconds"] = fmt.Sprintf("at most %d (ingest.maxRunDuration, %s) for a native ClickHouse job: "+
			"its restore reads the backup through an ingest session that lives that long", int64(ingestMax/time.Second), ingestMax)
	}
	if o.Image != nil && !imageDigestRe.MatchString(*o.Image) {
		fields["restore_test.image"] = "an approved image by digest (repo@sha256:<64 hex>), or null for the Olympos image of the backup's version line"
	}
	return fields
}

// atMostDaily reports whether the schedule fires at most once a day: no two
// of its next 400 activations after from are less than 24 hours apart on the
// wall clock of its time zone. The wall clock keeps a daily schedule daily
// across a DST change (23 or 25 hours apart), and an activation at the
// same wall time as the one before (the hour that repeats when the clocks
// go back) is the same activation.
func atMostDaily(spec schedule.Spec, from time.Time) bool {
	loc := spec.Location()
	if loc == nil {
		loc = time.UTC
	}
	wall := func(t time.Time) time.Time {
		l := t.In(loc)
		return time.Date(l.Year(), l.Month(), l.Day(), l.Hour(), l.Minute(), l.Second(), 0, time.UTC)
	}
	prev := spec.Next(from)
	if prev.IsZero() {
		return true
	}
	for i := 1; i < 400; i++ {
		t := spec.Next(prev)
		if t.IsZero() {
			return true
		}
		gap := wall(t).Sub(wall(prev))
		if gap == 0 {
			prev = t
			continue
		}
		if gap < 24*time.Hour {
			return false
		}
		prev = t
	}
	return true
}

// nativeOptions reports whether a job of engine with these engine options
// takes native ClickHouse backups (as runSelect tells a job's method).
func nativeOptions(engine string, opts json.RawMessage) bool {
	if engine != "clickhouse" {
		return false
	}
	var o struct {
		Method string `json:"method"`
	}
	_ = json.Unmarshal(opts, &o)
	return o.Method == "native"
}

// RestoreTestRunSummary is a job's latest restore test (JobView), for the
// jobs table: its badge, when it ran, and the backup it proved.
type RestoreTestRunSummary struct {
	ID           uuid.UUID  `json:"id"`
	Status       string     `json:"status"`
	PartlyTested bool       `json:"partly_tested"`
	Trigger      string     `json:"trigger"`
	ScheduledFor *time.Time `json:"scheduled_for"`
	StartedAt    *time.Time `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at"`
	Error        string     `json:"error"`
	CleanupState string     `json:"cleanup_state"`
	// CleanupPending is the job's: a test of the job, this one or an older
	// one, whose data may still be on a runner (a newer test does not wait
	// for an older one's cleanup on another runner).
	CleanupPending bool `json:"cleanup_pending"`
	// BackupRunID is the backup the test restored; BackupStartedAt is when
	// the run that wrote the tested copy started (a repair's copy is the
	// repair's), from which the backup's age is shown.
	BackupRunID     *uuid.UUID `json:"backup_run_id"`
	BackupStartedAt *time.Time `json:"backup_started_at"`
	CreatedAt       time.Time  `json:"created_at"`
}

// lastRestoreTest loads a job's latest restore test; nil when it has none.
func lastRestoreTest(ctx context.Context, q store.Querier, jobID uuid.UUID) (*RestoreTestRunSummary, error) {
	var s RestoreTestRunSummary
	err := q.QueryRow(ctx, `SELECT x.id, x.status, x.partly_tested, x.trigger, x.scheduled_for, x.started_at, x.finished_at, x.error,
		x.cleanup_state, EXISTS (SELECT 1 FROM restore_test_runs y WHERE y.job_id = x.job_id AND y.cleanup_state = 'pending'),
		x.backup_run_id, COALESCE(c.started_at, b.started_at), x.created_at
		FROM restore_test_runs x LEFT JOIN backup_runs b ON b.id = x.backup_run_id LEFT JOIN backup_runs c ON c.id = x.copy_run_id
		WHERE x.job_id = $1 ORDER BY x.created_at DESC, x.id DESC LIMIT 1`, jobID).
		Scan(&s.ID, &s.Status, &s.PartlyTested, &s.Trigger, &s.ScheduledFor, &s.StartedAt, &s.FinishedAt, &s.Error,
			&s.CleanupState, &s.CleanupPending, &s.BackupRunID, &s.BackupStartedAt, &s.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// CancelQueuedTestsTx cancels a job's queued restore test, with reason as
// its error; a starting or running one finishes with its cleanup. It returns
// how many it cancelled, for the caller to count (metrics.RestoreTestRuns)
// once its transaction has committed.
func CancelQueuedTestsTx(ctx context.Context, tx store.Querier, jobID uuid.UUID, reason string) (int, error) {
	tag, err := tx.Exec(ctx, `UPDATE restore_test_runs SET status = 'cancelled', error = $2, finished_at = now()
		WHERE job_id = $1 AND status = 'queued'`, jobID, reason)
	return int(tag.RowsAffected()), err
}

// HumanBytes formats a size in binary units ("1.5 GiB"), as events show it.
func HumanBytes(n int64) string { return humanBytes(n) }

// NativeChainBytes is the size of what a restore of the native copy src
// reads: the sum of the succeeded copies on src's destination of every run
// of its chain (the full and the incrementals up to the copy's run), as
// the native restore resolves the chain (restoreChain), from the database
// only. A chain that does not resolve wraps ErrNativeChain.
func NativeChainBytes(ctx context.Context, q store.Querier, src *RestoreSource) (int64, error) {
	runs, _, err := restoreChain(ctx, q, src)
	if err != nil {
		return 0, err
	}
	var n int64
	err = q.QueryRow(ctx, `SELECT COALESCE(sum(bytes), 0)::bigint FROM backup_run_copies
		WHERE run_id = ANY($1) AND destination_id = $2 AND status = 'succeeded'`, runs, src.DestinationID).Scan(&n)
	return n, err
}
