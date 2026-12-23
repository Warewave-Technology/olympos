package restore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/restorerunner"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The restore test routes (docs/design/restore-tests.md › API): Run test
// now, the fit check, and the runs. The option itself is part of the job
// (PATCH /backup/jobs/{id}, internal/backup).
func (a *API) testRoutes(r chi.Router) {
	r.Post("/backup/jobs/{id}/restore-test/run", a.runTestNow)
	r.Get("/backup/jobs/{id}/restore-test/fit", a.testFit)
	r.Get("/backup/jobs/{id}/restore-test/images", a.testImages)
	r.Get("/restore-test-runs", a.listTestRuns)
	r.Get("/restore-test-runs/{id}", a.getTestRun)
}

// TestRun is the API shape of a restore test run (RestoreTestRun in
// openapi). Its result and error were scrubbed of the runner's passwords
// when they were written; the runner is shown by name.
type TestRun struct {
	ID              uuid.UUID  `json:"id"`
	JobID           uuid.UUID  `json:"job_id"`
	ClusterID       uuid.UUID  `json:"cluster_id"`
	ClusterName     string     `json:"cluster_name"`
	TargetNamespace string     `json:"target_namespace"`
	TargetService   string     `json:"target_service"`
	Engine          string     `json:"engine"`
	Trigger         string     `json:"trigger"`
	TriggeredBy     *uuid.UUID `json:"triggered_by"`
	TriggeredByName string     `json:"triggered_by_name"`
	ScheduledFor    *time.Time `json:"scheduled_for"`
	Status          string     `json:"status"`
	PartlyTested    bool       `json:"partly_tested"`
	// The copy under test, chosen when the run was queued; BackupStartedAt
	// is when the run that wrote it started (a repair's copy is the
	// repair's).
	BackupRunID     *uuid.UUID `json:"backup_run_id"`
	CopyRunID       *uuid.UUID `json:"copy_run_id"`
	DestinationID   *uuid.UUID `json:"destination_id"`
	DestinationName string     `json:"destination_name"`
	BackupStartedAt *time.Time `json:"backup_started_at"`
	// Where it ran: the runner keeps its name when it is removed.
	RunnerName string `json:"runner_name"`
	Image      string `json:"image"`
	// ServerVersion is the version of the server the backup was taken
	// from; Line is the version line the test ran (TestLine), newer for a
	// PostgreSQL dump of a newer pg_dump ("" before it starts).
	ServerVersion string          `json:"server_version"`
	Line          string          `json:"line"`
	EstimateBytes int64           `json:"estimate_bytes"`
	StartedAt     *time.Time      `json:"started_at"`
	FinishedAt    *time.Time      `json:"finished_at"`
	Progress      json.RawMessage `json:"progress"`
	Result        json.RawMessage `json:"result"`
	Error         string          `json:"error"`
	Cleanup       json.RawMessage `json:"cleanup"`
	CleanupState  string          `json:"cleanup_state"`
	CreatedAt     time.Time       `json:"created_at"`

	labels map[string]string
}

// testRunSelect never selects the runner's id: only its name.
const testRunSelect = `SELECT x.id, x.job_id, c.id, c.name, c.labels, t.namespace, t.service, t.engine, x.trigger, x.triggered_by,
	COALESCE(p.display_name_snapshot, ''), x.scheduled_for, x.status, x.partly_tested, x.backup_run_id, x.copy_run_id, x.destination_id,
	COALESCE(d.name, ''), COALESCE(cr.started_at, br.started_at), x.runner_name, x.image, x.server_version, x.line, x.estimate_bytes,
	x.started_at, x.finished_at, x.progress - ` + progressFields + `, x.result, x.error, x.cleanup, x.cleanup_state, x.created_at
	FROM restore_test_runs x JOIN backup_jobs j ON j.id = x.job_id JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
	LEFT JOIN principals p ON p.id = x.triggered_by LEFT JOIN destinations d ON d.id = x.destination_id
	LEFT JOIN backup_runs br ON br.id = x.backup_run_id LEFT JOIN backup_runs cr ON cr.id = x.copy_run_id`

func scanTestRun(row pgx.Row) (*TestRun, error) {
	var r TestRun
	err := row.Scan(&r.ID, &r.JobID, &r.ClusterID, &r.ClusterName, &r.labels, &r.TargetNamespace, &r.TargetService, &r.Engine, &r.Trigger,
		&r.TriggeredBy, &r.TriggeredByName, &r.ScheduledFor, &r.Status, &r.PartlyTested, &r.BackupRunID, &r.CopyRunID, &r.DestinationID,
		&r.DestinationName, &r.BackupStartedAt, &r.RunnerName, &r.Image, &r.ServerVersion, &r.Line, &r.EstimateBytes,
		&r.StartedAt, &r.FinishedAt, &r.Progress, &r.Result, &r.Error, &r.Cleanup, &r.CleanupState, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// LoadTestRun loads a restore test run without any scope check.
func LoadTestRun(ctx context.Context, q store.Querier, id uuid.UUID) (*TestRun, error) {
	r, err := scanTestRun(q.QueryRow(ctx, testRunSelect+` WHERE x.id = $1`, id))
	return r, store.NotFound(err)
}

// scopedJob loads a live job and checks p on its cluster: 404 without read
// there, 403 without p.
func (a *API) scopedJob(w http.ResponseWriter, r *http.Request, p authz.Permission) (*backup.Job, bool) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return nil, false
	}
	j, err := backup.LoadJob(r.Context(), a.DB, id)
	if errors.Is(err, store.ErrNotFound) {
		httpx.NotFound(w)
		return nil, false
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return nil, false
	}
	s := httpx.Subject(r)
	if !s.Can(authz.PermRead, j.ClusterLabels) {
		httpx.NotFound(w)
		return nil, false
	}
	if !s.Can(p, j.ClusterLabels) {
		httpx.Forbidden(w, "")
		return nil, false
	}
	return j, true
}

var errTestsOff = errors.New("restore tests are off for this job")

// testRefused is why Run test now refuses a job whose test would not run:
// it is disabled or paused, or its cluster was revoked (testGoneReason).
type testRefused string

func (e testRefused) Error() string { return string(e) }

// runTestNow is Run test now: operate on the job's cluster, like the job's
// Run now. It queues the test as the scheduler does (QueueTestRun); a job
// that is disabled or paused, or whose cluster was revoked, is refused
// (409), as the claim would cancel its test.
func (a *API) runTestNow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	j, ok := a.scopedJob(w, r, authz.PermOperate)
	if !ok {
		return
	}
	clusterID := j.Target.ClusterID
	var runID uuid.UUID
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		// Serialize with the job's PATCH and with other requests. A test the
		// claim would cancel (ClaimTest) is refused now (ruling P20).
		var on bool
		var gone string
		if err := tx.QueryRow(ctx, `SELECT j.restore_test IS NOT NULL, `+testGoneReason+`
			FROM backup_jobs j JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
			WHERE j.id = $1 AND j.deleted_at IS NULL FOR UPDATE OF j`, j.ID).Scan(&on, &gone); err != nil {
			return store.NotFound(err)
		}
		if !on {
			return errTestsOff
		}
		if gone != "" {
			return testRefused(gone)
		}
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM restore_test_runs WHERE job_id = $1 AND status IN ('queued', 'starting', 'running'))`,
			j.ID).Scan(&active); err != nil {
			return err
		}
		if active {
			return ErrTestActive
		}
		id, err := QueueTestRun(ctx, tx, j.ID, TestTriggerManual, nil, httpx.ActorID(r))
		if err != nil {
			return err
		}
		runID = id
		return httpx.Record(r, tx, "restore_test.run_now", "restore_test_run", id.String(), &clusterID,
			map[string]any{"job_id": j.ID.String()})
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.NotFound(w)
		return
	case errors.As(err, new(testRefused)):
		httpx.Error(w, http.StatusConflict, "a restore test of this job would not run: "+err.Error())
		return
	case errors.Is(err, errTestsOff):
		httpx.Error(w, http.StatusConflict, "restore tests are off for this job: turn on Test restores in the job first")
		return
	case errors.Is(err, ErrTestActive):
		httpx.Error(w, http.StatusConflict, "a restore test of this job is already queued or running")
		return
	case errors.Is(err, ErrNoBackupToTest):
		httpx.Error(w, http.StatusConflict, ErrNoBackupToTest.Error())
		return
	case err != nil:
		httpx.Internal(w, r, a.Log, err)
		return
	}
	run, err := LoadTestRun(ctx, a.DB, runID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusAccepted, run)
}

// testFit says whether the job's latest backup fits on a restore runner,
// with read on the job's cluster; it names no runner.
func (a *API) testFit(w http.ResponseWriter, r *http.Request) {
	j, ok := a.scopedJob(w, r, authz.PermRead)
	if !ok {
		return
	}
	f, err := testFit(r.Context(), a.DB, j.ID, j.Target.Engine)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, f)
}

// TestImages is the images a test of a job may run (RestoreTestImages in
// openapi): those approved for the version line of its latest backup, in
// the order a test with no chosen image prefers them. It carries no admin
// identity and no image ids.
type TestImages struct {
	// Line is the version line of the latest restorable backup ("16",
	// "25.8"); "" without a backup, or when its version is not known.
	Line   string      `json:"line"`
	Images []TestImage `json:"images"`
}

// TestImage is an approved image; Default marks the one a null image of
// the job's option resolves to (exactly one when there are any).
type TestImage struct {
	Image   string `json:"image"`
	Label   string `json:"label"`
	Default bool   `json:"default"`
}

// testImages lists the images approved for the job's backup, with read on
// the job's cluster.
func (a *API) testImages(w http.ResponseWriter, r *http.Request) {
	j, ok := a.scopedJob(w, r, authz.PermRead)
	if !ok {
		return
	}
	out, err := testImagesOf(r.Context(), a.DB, j.ID, j.Target.Engine, j.Target.DetectedVersion)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

// testImagesOf resolves the version line of the job's latest restorable
// backup and lists its approved images (restorerunner.ImagesFor, the list
// ChooseImage picks from: the first is the default). The line is in the
// backup's manifest in storage, which a request does not read: the
// database knows it from the latest test of that same backup
// (restore_test_runs.line, which the test resolved from the manifest:
// TestLine; server_version's line for a test from before that column),
// else from the target's last detected version.
func testImagesOf(ctx context.Context, q store.Querier, jobID uuid.UUID, engine, detected string) (TestImages, error) {
	none := TestImages{Images: []TestImage{}}
	src, _, err := latestRestorableCopy(ctx, q, jobID)
	if errors.Is(err, ErrNoBackupToTest) {
		return none, nil
	}
	if err != nil {
		return none, err
	}
	version := detected
	var tested, testedLine string
	err = q.QueryRow(ctx, `SELECT server_version, line FROM restore_test_runs WHERE job_id = $1 AND backup_run_id = $2 AND server_version <> ''
		ORDER BY created_at DESC, id DESC LIMIT 1`, jobID, src.RunID).Scan(&tested, &testedLine)
	if err == nil {
		version = tested
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return none, err
	}
	line, err := restorerunner.LineOf(engine, version)
	if err != nil {
		return none, nil
	}
	if testedLine != "" {
		line = testedLine
	}
	images, err := restorerunner.ImagesFor(ctx, q, engine, line)
	if err != nil {
		return none, err
	}
	out := TestImages{Line: line, Images: []TestImage{}}
	for i, im := range images {
		out.Images = append(out.Images, TestImage{Image: im.Image, Label: im.Label, Default: i == 0})
	}
	return out, nil
}

func (a *API) listTestRuns(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ids, err := httpx.ScopedClusters(ctx, a.DB, httpx.Subject(r), authz.PermRead)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	q := r.URL.Query()
	var jobID *uuid.UUID
	if s := q.Get("job_id"); s != "" {
		u, err := uuid.Parse(s)
		if err != nil {
			httpx.FieldErrors(w, "invalid filter", map[string]string{"job_id": "must be a UUID"})
			return
		}
		jobID = &u
	}
	limit := httpx.IntQuery(r, "limit", 50)
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := a.DB.Query(ctx, testRunSelect+` WHERE c.id = ANY($1) AND ($2::uuid IS NULL OR x.job_id = $2) AND ($3 = '' OR x.status = $3)
		ORDER BY x.created_at DESC, x.id DESC LIMIT $4`, ids, jobID, q.Get("status"), limit)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	out := []*TestRun{}
	for rows.Next() {
		run, err := scanTestRun(rows)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		out = append(out, run)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": out})
}

func (a *API) getTestRun(w http.ResponseWriter, r *http.Request) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	run, err := LoadTestRun(r.Context(), a.DB, id)
	if errors.Is(err, store.ErrNotFound) {
		httpx.NotFound(w)
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if !httpx.Subject(r).Can(authz.PermRead, run.labels) {
		httpx.NotFound(w)
		return
	}
	httpx.JSON(w, http.StatusOK, run)
}

// minTestDisk is the smallest disk quota of a test server: the empty
// server's own files (PostgreSQL's initdb and WAL, ClickHouse's system
// tables and Keeper logs), which the estimate of a small backup does not
// cover. Found in the lab: a test of a 10 KB dump got a 48 KB volume, and
// the server could not even initialize its data directory.
const minTestDisk = 1 << 30

// diskNeed is the disk a test is placed with for what it needs (testNeed's
// expected or least): that + 10%, and at least minTestDisk. Its quota is what the runner
// can give (runnerRow.quota).
func diskNeed(need int64) int64 { return max(need+need/10, minTestDisk) }

// Fit says whether a job's latest backup fits on a restore runner, without
// naming runners (the runner list is admin-only).
type Fit struct {
	Fits bool `json:"fits"`
	// EstimateBytes is the disk the restore of the latest backup is thought
	// to need, before the 10% margin; 0 without a backup.
	EstimateBytes int64 `json:"estimate_bytes"`
	// Reason says why it does not fit; "" when it fits.
	Reason string `json:"reason"`
	// Hint says that it fits, but may need more than the largest runner has:
	// the test runs all the same; "" otherwise.
	Hint string `json:"hint"`
}

// testFit answers whether the latest backup of the job fits on a runner
// that can run tests: enrolled, not revoked, with its disk quota and user
// namespaces working, and enough free disk within its admin cap. It is a
// hint, from what runners last reported: placement books runners by the
// estimates of the tests on them.
func testFit(ctx context.Context, q store.Querier, jobID uuid.UUID, engine string) (Fit, error) {
	_, n, err := latestTestNeed(ctx, q, jobID, engine)
	if errors.Is(err, ErrNoBackupToTest) {
		return Fit{Reason: "no backup to test: a test restores the job's latest successful backup"}, nil
	}
	if err != nil {
		return Fit{}, err
	}
	f := Fit{EstimateBytes: n.expected}
	expected, least := diskNeed(n.expected), diskNeed(n.least)
	var total, ready int
	var largest *int64
	if err := q.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE ready),
		max(LEAST(GREATEST(COALESCE(free_disk_bytes, 0) - $1, 0), cap_disk_bytes)) FILTER (WHERE ready)
		FROM (SELECT free_disk_bytes, cap_disk_bytes, status IN ('online', 'offline') AND quota_ok AND docker_userns AS ready
			FROM restore_runners WHERE status <> 'revoked') r`, int64(runnerwire.DiskReserve)).Scan(&total, &ready, &largest); err != nil {
		return Fit{}, err
	}
	switch {
	case total == 0:
		f.Reason = "no restore runner: tests fail until an admin adds one (Settings › Restore runners)"
	case ready == 0:
		f.Reason = "no restore runner can run tests yet: an admin must finish enrolling one, with its disk quota and user namespaces working"
	case largest == nil || *largest < least:
		var free int64
		if largest != nil {
			free = *largest
		}
		about := "about"
		if least < expected {
			about = "at least"
		}
		f.Reason = fmt.Sprintf("the latest backup needs %s %s of disk on a runner; the largest can give %s", about, backup.HumanBytes(least), backup.HumanBytes(free))
	default:
		f.Fits = true
		if *largest < expected && n.source != nil {
			held := "its database"
			if n.databases > 1 {
				held = "its databases"
			}
			f.Hint = fmt.Sprintf("the latest backup may not fit: a test may need %s of disk (%s held %s when it was backed up), and the largest runner can give %s. "+
				"The test runs anyway", backup.HumanBytes(expected), held, backup.HumanBytes(*n.source), backup.HumanBytes(*largest))
		}
	}
	return f, nil
}
