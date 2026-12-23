package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/inventory"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Retention is the GFS retention (enforced by Blob lifecycle rules, not by
// the server; stored for rendering the rules and the UI).
type Retention struct {
	Daily   int `json:"daily"`
	Weekly  int `json:"weekly"`
	Monthly int `json:"monthly"`
}

// DefaultRetention matches the column default.
var DefaultRetention = Retention{Daily: 7, Weekly: 4, Monthly: 12}

// Job is a backup_jobs row joined with its target, cluster and destination
// (or destination group).
type Job struct {
	ID              uuid.UUID
	Target          inventory.Target
	ClusterLabels   map[string]string
	ClusterStatus   string
	TransferMode    string
	EgressRatePerGB *float64
	CredentialID    *uuid.UUID
	// Exactly one of DestinationID and DestinationGroupID is set;
	// DestinationName is the destination's or the group's name.
	DestinationID      *uuid.UUID
	DestinationGroupID *uuid.UUID
	DestinationName    string
	EngineOptions      json.RawMessage
	Cron               string
	Timezone           string
	Retention          Retention
	Enabled            bool
	PausedReason       string
	NotifyChannelID    *uuid.UUID
	NotifyOnSuccess    bool
	LastScheduledFor   *time.Time
	// TargetRPO is the job's recovery point objective; nil is the default
	// (DefaultTargetRPO).
	TargetRPO *time.Duration
	// System names a job of Olympos itself (olympos-self); "" for a
	// user's job.
	System string
	// RestoreTest is the job's restore test option; nil when it is off.
	RestoreTest *RestoreTestOption
	CreatedAt   time.Time
}

// DefaultTargetRPO is the recovery point objective of a job that sets none:
// 1.5 × the longest interval of its schedule, so that one late run is not a
// miss but a missed run is. The longest, not the average: a weekday schedule
// would otherwise miss its RPO every weekend. It is measured over the year
// from a fixed date, so a schedule's default never moves (and is computed
// once per schedule).
func DefaultTargetRPO(cron, tz string) time.Duration {
	key := cron + "\x00" + tz
	if v, ok := defaultRPOs.Load(key); ok {
		return v.(time.Duration)
	}
	d := 36 * time.Hour
	if spec, err := schedule.Parse(cron, tz); err == nil {
		d = spec.MaxInterval(rpoAnchor, 2000) * 3 / 2
	}
	defaultRPOs.Store(key, d)
	return d
}

var (
	defaultRPOs sync.Map // cron + NUL + time zone → time.Duration
	rpoAnchor   = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

// EffectiveTargetRPO is the job's TargetRPO, else the default.
func (j *Job) EffectiveTargetRPO() time.Duration {
	if j.TargetRPO != nil {
		return *j.TargetRPO
	}
	return DefaultTargetRPO(j.Cron, j.Timezone)
}

// TargetInfo converts the job's target for engines.
func (j *Job) TargetInfo() TargetInfo {
	t := j.Target
	name := t.TLSServerName
	if name == "" {
		name = t.Service + "." + t.Namespace + ".svc"
	}
	return TargetInfo{ID: t.ID, ClusterID: t.ClusterID.String(), ClusterName: t.ClusterName, Namespace: t.Namespace,
		Service: t.Service, Port: t.Port, Engine: t.Engine, VaultProvider: t.VaultProvider, TLSServerName: name}
}

const jobSelectBase = `SELECT j.id, j.credential_id, j.destination_id, j.destination_group_id, COALESCE(d.name, g.name, ''),
	j.engine_options, j.cron, j.timezone, j.retention, j.enabled, j.paused_reason, j.notify_channel_id, j.notify_on_success, j.last_scheduled_for, j.created_at,
	extract(epoch FROM j.target_rpo)::bigint, t.id, t.cluster_id, c.name, c.labels, c.status, c.transfer_mode, c.egress_rate_per_gb::float8, t.namespace, t.service, t.port,
	t.port_name, t.engine, t.vault_provider, t.tls_server_name, t.detected_version, t.tls_ok, t.status, t.first_seen_at, t.last_seen_at,
	j.system, j.restore_test
	FROM backup_jobs j JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
	LEFT JOIN destinations d ON d.id = j.destination_id LEFT JOIN destination_groups g ON g.id = j.destination_group_id`

const jobSelect = jobSelectBase + ` WHERE j.deleted_at IS NULL`

func scanJob(row pgx.Row) (*Job, error) {
	var j Job
	var ret, rt []byte
	var rpo *int64
	t := &j.Target
	if err := row.Scan(&j.ID, &j.CredentialID, &j.DestinationID, &j.DestinationGroupID, &j.DestinationName,
		&j.EngineOptions, &j.Cron, &j.Timezone, &ret, &j.Enabled, &j.PausedReason, &j.NotifyChannelID, &j.NotifyOnSuccess, &j.LastScheduledFor, &j.CreatedAt,
		&rpo, &t.ID, &t.ClusterID, &t.ClusterName, &j.ClusterLabels, &j.ClusterStatus, &j.TransferMode, &j.EgressRatePerGB,
		&t.Namespace, &t.Service, &t.Port, &t.PortName, &t.Engine, &t.VaultProvider, &t.TLSServerName, &t.DetectedVersion,
		&t.TLSOK, &t.Status, &t.FirstSeenAt, &t.LastSeenAt, &j.System, &rt); err != nil {
		return nil, err
	}
	if rpo != nil {
		d := time.Duration(*rpo) * time.Second
		j.TargetRPO = &d
	}
	j.Retention = DefaultRetention
	_ = json.Unmarshal(ret, &j.Retention)
	j.RestoreTest = parseRestoreTest(rt)
	if len(j.EngineOptions) == 0 {
		j.EngineOptions = json.RawMessage(`{}`)
	}
	return &j, nil
}

// LoadJob loads a live (not deleted) job.
func LoadJob(ctx context.Context, q store.Querier, id uuid.UUID) (*Job, error) {
	j, err := scanJob(q.QueryRow(ctx, jobSelect+` AND j.id = $1`, id))
	return j, store.NotFound(err)
}

func listJobs(ctx context.Context, q store.Querier, where string, args ...any) ([]*Job, error) {
	rows, err := q.Query(ctx, jobSelect+where+` ORDER BY c.name, t.namespace, t.service, j.created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// Run is the API shape of a backup run.
type Run struct {
	ID            uuid.UUID  `json:"id"`
	JobID         uuid.UUID  `json:"job_id"`
	TargetService string     `json:"target_service"`
	ClusterName   string     `json:"cluster_name"`
	Engine        string     `json:"engine"`
	Trigger       string     `json:"trigger"`
	Status        string     `json:"status"`
	ScheduledFor  *time.Time `json:"scheduled_for"`
	Tier          string     `json:"tier"`
	StartedAt     *time.Time `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at"`
	Bytes         int64      `json:"bytes"`
	WireBytes     int64      `json:"wire_bytes"`
	BlobPath      string     `json:"blob_path"`
	SHA256        string     `json:"sha256"`
	Error         string     `json:"error"`
	CreatedAt     time.Time  `json:"created_at"`
	// Attempt counts every run queued for one activation (or manual
	// request): 1 for the first, +1 for each retry after an agent disconnect
	// (F18) and for each repair of a partial run.
	Attempt int `json:"attempt"`
	// Steps: dry-run checklist (F10); empty for other runs.
	Steps []Step `json:"steps"`
	// RepairOf: the run whose missing copies this run completes.
	RepairOf *uuid.UUID `json:"repair_of"`
	// NotBefore: a queued run is not started before then (repairs wait
	// RepairDelays); null = as soon as a worker is free.
	NotBefore *time.Time `json:"not_before"`
	// DestinationName: the destination the run wrote to when it wrote to
	// exactly one, else the job's destination or group name at read time.
	DestinationName string `json:"destination_name"`
	// Copies: one result per destination, in the order the run wrote them;
	// empty for runs from before destination groups.
	Copies []RunCopy `json:"copies"`
	// Method: "native" for a ClickHouse native run (design §10), else
	// "logical". A finished run is native when it recorded Objects; a queued
	// or running one has its job's method.
	Method string `json:"method"`
	// Objects: how many objects a native run stored; nil for other runs.
	Objects *int `json:"objects"`
	// SourceBytes: what the run's databases held on disk when it read them,
	// in all; nil when it is not known (backup_runs.source_sizes).
	SourceBytes *int64 `json:"source_bytes"`
	// KeptAs: the tier a native run's copies are kept as since an
	// incremental based on it succeeded, when that is longer than the tier
	// it was written with (R45: "weekly" for a daily member of a chain); ""
	// otherwise. Set by LoadRun only.
	KeptAs string `json:"kept_as,omitempty"`

	clusterID     uuid.UUID
	clusterLabels map[string]string
	destIDs       []uuid.UUID
}

// RunCopy is the result of a run on one destination.
type RunCopy struct {
	DestinationID   uuid.UUID `json:"destination_id"`
	DestinationName string    `json:"destination_name"`
	DestinationKind string    `json:"destination_kind"`
	Status          string    `json:"status"` // succeeded | failed
	BlobPath        string    `json:"blob_path"`
	Bytes           int64     `json:"bytes"`
	SHA256          string    `json:"sha256"`
	Tier            string    `json:"tier"`
	Error           string    `json:"error"`
}

// sourceBytesSQL is the sum of a run's source_sizes; NULL without them.
const sourceBytesSQL = `(SELECT sum(z.value::bigint)::bigint FROM jsonb_each_text(r.source_sizes) z)`

const runSelect = `SELECT r.id, r.job_id, t.service, c.name, t.engine, r.trigger, r.status, r.scheduled_for, r.tier,
	r.started_at, r.finished_at, r.bytes, ` + wireBytesSQL + `, r.blob_path, r.sha256, r.error, r.created_at, r.attempt, r.steps, c.id, c.labels,
	r.repair_of, r.destination_ids, COALESCE(d.name, g.name, ''), r.not_before, r.objects, ` + sourceBytesSQL + `,
	CASE WHEN r.objects IS NOT NULL OR r.finished_at IS NULL AND j.engine_options->>'method' = 'native' THEN 'native' ELSE 'logical' END
	FROM backup_runs r JOIN backup_jobs j ON j.id = r.job_id JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
	LEFT JOIN destinations d ON d.id = j.destination_id LEFT JOIN destination_groups g ON g.id = j.destination_group_id`

func scanRun(row pgx.Row) (*Run, error) {
	var r Run
	err := row.Scan(&r.ID, &r.JobID, &r.TargetService, &r.ClusterName, &r.Engine, &r.Trigger, &r.Status, &r.ScheduledFor, &r.Tier,
		&r.StartedAt, &r.FinishedAt, &r.Bytes, &r.WireBytes, &r.BlobPath, &r.SHA256, &r.Error, &r.CreatedAt, &r.Attempt, &r.Steps, &r.clusterID, &r.clusterLabels,
		&r.RepairOf, &r.destIDs, &r.DestinationName, &r.NotBefore, &r.Objects, &r.SourceBytes, &r.Method)
	if err != nil {
		return nil, err
	}
	r.Copies = []RunCopy{}
	return &r, nil
}

// attachCopies loads the copies of runs with one query and sets each run's
// Copies (in destination_ids order) and DestinationName.
func attachCopies(ctx context.Context, q store.Querier, runs ...*Run) error {
	if len(runs) == 0 {
		return nil
	}
	byID := make(map[uuid.UUID]*Run, len(runs))
	ids := make([]uuid.UUID, 0, len(runs))
	for _, r := range runs {
		byID[r.ID] = r
		ids = append(ids, r.ID)
	}
	rows, err := q.Query(ctx, `SELECT c.run_id, c.destination_id, d.name, d.kind, c.status, c.blob_path, c.bytes, c.sha256, c.tier, c.error
		FROM backup_run_copies c JOIN backup_runs r ON r.id = c.run_id JOIN destinations d ON d.id = c.destination_id
		WHERE c.run_id = ANY($1) ORDER BY c.run_id, COALESCE(array_position(r.destination_ids, c.destination_id), 1000), d.name`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var runID uuid.UUID
		var c RunCopy
		if err := rows.Scan(&runID, &c.DestinationID, &c.DestinationName, &c.DestinationKind, &c.Status, &c.BlobPath, &c.Bytes, &c.SHA256, &c.Tier, &c.Error); err != nil {
			return err
		}
		r := byID[runID]
		r.Copies = append(r.Copies, c)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range runs {
		if len(r.Copies) == 1 {
			r.DestinationName = r.Copies[0].DestinationName
		}
	}
	return nil
}

// LoadRun loads one run with its copies.
func LoadRun(ctx context.Context, q store.Querier, id uuid.UUID) (*Run, error) {
	r, err := scanRun(q.QueryRow(ctx, runSelect+` WHERE r.id = $1`, id))
	if err != nil {
		return nil, store.NotFound(err)
	}
	if r.Method == "native" && tierRank(r.Tier) >= 0 && tierRank(r.Tier) < tierRank("weekly") {
		// An incremental re-tags its chain's shorter members weekly before
		// any of its copies succeeds (retagChain), so one that succeeded
		// says this run is kept weekly. Every incremental is a daily copy,
		// so weekly is as long as a re-tag goes.
		var based bool
		if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ingest_credentials c JOIN backup_runs b ON b.id = c.run_id
			WHERE c.kind = 'backup' AND c.scope -> 'read' ? $1 AND b.status = 'succeeded')`, id.String()+"/").Scan(&based); err != nil {
			return nil, err
		}
		if based {
			r.KeptAs = "weekly"
		}
	}
	return r, attachCopies(ctx, q, r)
}

// JobDestination is the destination of a job that writes to one.
type JobDestination struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// JobDestinationGroup is the destination group of a job, with its member
// names in position order.
type JobDestinationGroup struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	Members []string  `json:"members"`
}

// DestinationLastSuccess is when a job last wrote a successful copy to one of
// its destinations (nil: never).
type DestinationLastSuccess struct {
	DestinationID uuid.UUID  `json:"destination_id"`
	Name          string     `json:"name"`
	LastSuccessAt *time.Time `json:"last_success_at"`
}

// destinationsLastSuccess lists a job's current destinations (its
// destination, or its group's members in position order) with the finish
// time of the latest succeeded copy of a non-test run (repairs included).
// Runs from before destination groups have no copy rows: a succeeded one
// counts for the job's destination when the job writes to one, as the
// restore guide assumes for such runs.
func destinationsLastSuccess(ctx context.Context, q store.Querier, jobID uuid.UUID) ([]DestinationLastSuccess, error) {
	rows, err := q.Query(ctx, `SELECT d.id, d.name, GREATEST(
			(SELECT max(c.finished_at) FROM backup_run_copies c JOIN backup_runs r ON r.id = c.run_id
				WHERE r.job_id = j.id AND r.trigger <> 'test' AND c.destination_id = d.id AND c.status = 'succeeded'),
			(SELECT max(r.finished_at) FROM backup_runs r WHERE j.destination_id = d.id AND r.job_id = j.id AND r.trigger <> 'test'
				AND r.status = 'succeeded' AND NOT EXISTS (SELECT 1 FROM backup_run_copies c WHERE c.run_id = r.id)))
		FROM backup_jobs j LEFT JOIN destination_group_members m ON m.group_id = j.destination_group_id
		JOIN destinations d ON d.id = COALESCE(j.destination_id, m.destination_id)
		WHERE j.id = $1 ORDER BY m.position`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DestinationLastSuccess{}
	for rows.Next() {
		var l DestinationLastSuccess
		if err := rows.Scan(&l.DestinationID, &l.Name, &l.LastSuccessAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// JobView is the API shape of a job (BackupJob in openapi).
type JobView struct {
	ID         uuid.UUID        `json:"id"`
	Target     inventory.Target `json:"target"`
	Engine     string           `json:"engine"`
	Credential *CredentialView  `json:"credential"`
	// Destination is set for a job that writes to one destination,
	// DestinationGroup for a job that writes to a group; the other is null.
	Destination      *JobDestination      `json:"destination"`
	DestinationGroup *JobDestinationGroup `json:"destination_group"`
	EngineOptions    json.RawMessage      `json:"engine_options"`
	Cron             string               `json:"cron"`
	Timezone         string               `json:"timezone"`
	Retention        Retention            `json:"retention"`
	Enabled          bool                 `json:"enabled"`
	PausedReason     string               `json:"paused_reason"`
	NotifyChannelID  *uuid.UUID           `json:"notify_channel_id"`
	NotifyOnSuccess  bool                 `json:"notify_on_success"`
	// TargetRPOSeconds is the job's own recovery point objective, null for
	// the default; EffectiveTargetRPOSeconds is what reports measure
	// against (the default when TargetRPOSeconds is null).
	TargetRPOSeconds          *int64     `json:"target_rpo_seconds"`
	EffectiveTargetRPOSeconds int64      `json:"effective_target_rpo_seconds"`
	NextRunAt                 *time.Time `json:"next_run_at"`
	LastRun                   *Run       `json:"last_run"`
	// DestinationsLastSuccess: per current destination, in member order,
	// when the job last wrote a successful copy there.
	DestinationsLastSuccess []DestinationLastSuccess `json:"destinations_last_success"`
	EstimatedMonthlyBytes   int64                    `json:"estimated_monthly_bytes"`
	EstimatedMonthlyCost    *float64                 `json:"estimated_monthly_cost"`
	// RestoreTest is the job's restore test option (null: off);
	// LastRestoreTest its latest test, whether the option is on or not.
	RestoreTest     *RestoreTestOption     `json:"restore_test"`
	LastRestoreTest *RestoreTestRunSummary `json:"last_restore_test"`
	CreatedAt       time.Time              `json:"created_at"`
}

// wireBytesSQL reads a run's (r) wire bytes. A native run (objects is set)
// from before they had what ClickHouse sends past the tunnel has the
// tunnel's bytes only, and a finished run is append-only: the size of what
// it stored is added here. A run that counted it is never under its size.
const wireBytesSQL = `(CASE WHEN r.objects IS NOT NULL AND r.wire_bytes < r.bytes THEN r.wire_bytes + r.bytes ELSE r.wire_bytes END)`

// The transfer estimate averages the runs of the estimateWindow that ends
// with the latest one, and at least the last estimateRuns. A job of native
// incrementals makes a full backup each week: the last few runs alone would
// often leave it out. The window goes by when the runs were due, and is two
// hours short of a week: the run of the same time a week before, another
// full, stays out also when the clocks changed in between.
const (
	estimateRuns   = 5
	estimateWindow = 7*24*time.Hour - 2*time.Hour
)

// bytesPerGB is the unit of clusters.egress_rate_per_gb (GiB, as cloud
// egress price sheets bill).
const bytesPerGB = 1 << 30

// MonthlyEstimate returns wire bytes per month for an average run size and
// a schedule (SPEC §7: last runs × frequency).
func MonthlyEstimate(avgWireBytes float64, spec schedule.Spec, now time.Time) int64 {
	iv := spec.Interval(now)
	if iv <= 0 || avgWireBytes <= 0 {
		return 0
	}
	perMonth := float64(30*24*time.Hour) / float64(iv)
	return int64(avgWireBytes * perMonth)
}

// View builds the API shape: next run, last run and transfer estimates.
func (j *Job) View(ctx context.Context, q store.Querier, creds *Credentials, now time.Time) (*JobView, error) {
	v := &JobView{ID: j.ID, Target: j.Target, Engine: j.Target.Engine, EngineOptions: j.EngineOptions, Cron: j.Cron, Timezone: j.Timezone,
		Retention: j.Retention, Enabled: j.Enabled, PausedReason: j.PausedReason, NotifyChannelID: j.NotifyChannelID, NotifyOnSuccess: j.NotifyOnSuccess, CreatedAt: j.CreatedAt,
		EffectiveTargetRPOSeconds: int64(j.EffectiveTargetRPO() / time.Second), RestoreTest: j.RestoreTest}
	if j.TargetRPO != nil {
		sec := int64(*j.TargetRPO / time.Second)
		v.TargetRPOSeconds = &sec
	}
	if j.DestinationID != nil {
		v.Destination = &JobDestination{ID: *j.DestinationID, Name: j.DestinationName}
	} else if j.DestinationGroupID != nil {
		members, err := groupMembers(ctx, q, *j.DestinationGroupID)
		if err != nil {
			return nil, fmt.Errorf("group members: %w", err)
		}
		v.DestinationGroup = &JobDestinationGroup{ID: *j.DestinationGroupID, Name: j.DestinationName, Members: append([]string{}, members...)}
	}
	if j.CredentialID != nil {
		cv, err := creds.View(ctx, q, *j.CredentialID)
		if err != nil {
			return nil, fmt.Errorf("credential view: %w", err)
		}
		v.Credential = cv
	}
	spec, specErr := schedule.Parse(j.Cron, j.Timezone)
	if specErr == nil && j.Enabled && j.PausedReason == "" {
		n := spec.Next(now)
		v.NextRunAt = &n
	}
	// A repair waiting for its not_before is not the last run yet: the job
	// keeps showing the partial run it repairs.
	last, err := scanRun(q.QueryRow(ctx, runSelect+` WHERE r.job_id = $1 AND r.trigger <> 'test'
		AND NOT (r.status = 'queued' AND r.not_before IS NOT NULL AND r.not_before > now()) ORDER BY r.created_at DESC LIMIT 1`, j.ID))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if last != nil {
		if err := attachCopies(ctx, q, last); err != nil {
			return nil, err
		}
	}
	v.LastRun = last
	if v.LastRestoreTest, err = lastRestoreTest(ctx, q, j.ID); err != nil {
		return nil, fmt.Errorf("last restore test: %w", err)
	}
	if v.DestinationsLastSuccess, err = destinationsLastSuccess(ctx, q, j.ID); err != nil {
		return nil, fmt.Errorf("destinations last success: %w", err)
	}
	var avg *float64
	if err := q.QueryRow(ctx, `SELECT avg(wire_bytes)::float8 FROM (
		SELECT `+wireBytesSQL+` AS wire_bytes, COALESCE(r.scheduled_for, r.started_at) AS due,
			max(COALESCE(r.scheduled_for, r.started_at)) OVER () AS latest, row_number() OVER (ORDER BY r.finished_at DESC) AS n
		FROM backup_runs r WHERE r.job_id = $1 AND r.status = 'succeeded' AND r.trigger <> 'test') x
		WHERE n <= $2 OR due > latest - $3::interval`, j.ID, estimateRuns, estimateWindow).Scan(&avg); err != nil {
		return nil, err
	}
	if avg != nil && specErr == nil {
		v.EstimatedMonthlyBytes = MonthlyEstimate(*avg, spec, now)
		if j.EgressRatePerGB != nil {
			c := float64(v.EstimatedMonthlyBytes) / bytesPerGB * *j.EgressRatePerGB
			c = float64(int64(c*100+0.5)) / 100
			v.EstimatedMonthlyCost = &c
		}
	}
	return v, nil
}
