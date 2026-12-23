//go:build dev

package restore_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/restore"
)

const testOption = `{"cron":"0 4 * * 0","timezone":"UTC","databases":[],"max_duration_seconds":21600,"image":null,"as_superuser":false}`

// pgJob is the job of the env's succeeded PostgreSQL run.
func (e *env) pgJob() uuid.UUID {
	var job uuid.UUID
	e.scan(&job, `SELECT job_id FROM backup_runs WHERE id = $1`, e.pgRun)
	return job
}

// Run test now: operate on the job's cluster; one test per job; the option
// must be on.
func TestRunTestNow(t *testing.T) {
	e := newEnv(t)
	job := e.pgJob()
	op := e.login("ada", "operator@env=prod")
	viewer := e.login("vic", "viewer@env=prod")
	path := "/api/v1/backup/jobs/" + job.String() + "/restore-test/run"
	var eb errBody
	if code := e.do(op, "POST", path, nil, &eb); code != http.StatusConflict || !strings.Contains(eb.Error, "off") {
		t.Fatalf("option off: %d %+v", code, eb)
	}
	e.exec(`UPDATE backup_jobs SET restore_test = $2, enabled = true WHERE id = $1`, job, testOption)
	if code := e.do(viewer, "POST", path, nil, nil); code != http.StatusForbidden {
		t.Fatalf("viewer: %d", code)
	}
	var r restore.TestRun
	if code := e.do(op, "POST", path, nil, &r); code != http.StatusAccepted {
		t.Fatalf("run: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	if r.Status != "queued" || r.Trigger != "manual" || r.JobID != job || r.BackupRunID == nil || *r.BackupRunID != e.pgRun ||
		r.DestinationID == nil || *r.DestinationID != e.dest || r.TriggeredBy == nil {
		t.Fatalf("queued run: %+v", r)
	}
	var acts int
	e.scan(&acts, `SELECT count(*) FROM activity_log WHERE action = 'restore_test.run_now' AND object_id = $1 AND details->>'job_id' = $2`,
		r.ID.String(), job.String())
	if acts != 1 {
		t.Fatalf("%d restore_test.run_now entries", acts)
	}
	eb = errBody{}
	if code := e.do(op, "POST", path, nil, &eb); code != http.StatusConflict || !strings.Contains(eb.Error, "queued or running") {
		t.Fatalf("while queued: %d %+v", code, eb)
	}
	// Off: the queued test is cancelled with the option (the job's PATCH),
	// and Run test now is refused.
	e.exec(`UPDATE backup_jobs SET restore_test = NULL WHERE id = $1`, job)
	e.exec(`UPDATE restore_test_runs SET status = 'cancelled', finished_at = now() WHERE id = $1`, r.ID)
	eb = errBody{}
	if code := e.do(op, "POST", path, nil, &eb); code != http.StatusConflict || !strings.Contains(eb.Error, "off") {
		t.Fatalf("option off again: %d %+v", code, eb)
	}
	if code := e.do(e.login("eve", "operator@env=stage"), "POST", path, nil, nil); code != http.StatusNotFound {
		t.Fatalf("operator of another cluster: %d", code)
	}

	// Ruling P7: a job without a restorable backup answers 409 at once,
	// with no run and no event, however often it is asked.
	failedRun := e.run(e.target(e.prod, "orders-pg-2", "postgresql", ""), "failed", "manual", "zip", nil)
	var empty uuid.UUID
	e.scan(&empty, `SELECT job_id FROM backup_runs WHERE id = $1`, failedRun)
	e.exec(`UPDATE backup_jobs SET restore_test = $2, enabled = true WHERE id = $1`, empty, testOption)
	for i := 0; i < 2; i++ {
		eb = errBody{}
		if code := e.do(op, "POST", "/api/v1/backup/jobs/"+empty.String()+"/restore-test/run", nil, &eb); code != http.StatusConflict ||
			eb.Error != "no backup to test" {
			t.Fatalf("no backup: %d %+v", code, eb)
		}
	}
	var runs, events, acts2 int
	e.scan(&runs, `SELECT count(*) FROM restore_test_runs WHERE job_id = $1`, empty)
	e.scan(&events, `SELECT count(*) FROM outbox WHERE event_type LIKE 'restore_test.%'`)
	e.scan(&acts2, `SELECT count(*) FROM activity_log WHERE action = 'restore_test.run_now' AND details->>'job_id' = $1`, empty.String())
	if runs != 0 || events != 0 || acts2 != 0 {
		t.Fatalf("no backup: %d runs, %d events, %d activity entries", runs, events, acts2)
	}
}

// Ruling P20: Run test now on a job that would not be tested answers 409
// with why (a disabled or paused job, a revoked cluster), as the claim
// would cancel the test; a deleted job is not found. Nothing is queued.
func TestRunTestNowRefusedForJobNotTested(t *testing.T) {
	e := newEnv(t)
	job := e.pgJob()
	op := e.login("ada", "operator@env=prod")
	path := "/api/v1/backup/jobs/" + job.String() + "/restore-test/run"
	e.exec(`UPDATE backup_jobs SET restore_test = $2, enabled = false WHERE id = $1`, job, testOption)
	var clusterStatus string
	e.scan(&clusterStatus, `SELECT c.status FROM backup_jobs j JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
		WHERE j.id = $1`, job)
	for _, c := range []struct {
		name, set, want string
	}{
		{"disabled", `UPDATE backup_jobs SET enabled = false WHERE id = $1`, "the job is disabled"},
		{"paused", `UPDATE backup_jobs SET enabled = true, paused_reason = 'destination unreachable' WHERE id = $1`, "the job is paused (destination unreachable)"},
		{"revoked cluster", `UPDATE clusters SET status = 'revoked' WHERE id = (SELECT t.cluster_id FROM backup_jobs j JOIN targets t ON t.id = j.target_id
			WHERE j.id = $1)`, "the job's cluster was revoked"},
	} {
		if c.name == "revoked cluster" {
			e.exec(`UPDATE backup_jobs SET paused_reason = '' WHERE id = $1`, job)
		}
		e.exec(c.set, job)
		var eb errBody
		if code := e.do(op, "POST", path, nil, &eb); code != http.StatusConflict || !strings.Contains(eb.Error, c.want) {
			t.Fatalf("%s: %d %+v", c.name, code, eb)
		}
	}
	e.exec(`UPDATE clusters SET status = $2 WHERE id = (SELECT t.cluster_id FROM backup_jobs j JOIN targets t ON t.id = j.target_id
		WHERE j.id = $1)`, job, clusterStatus)
	e.exec(`UPDATE backup_jobs SET deleted_at = now() WHERE id = $1`, job)
	if code := e.do(op, "POST", path, nil, nil); code != http.StatusNotFound {
		t.Fatalf("deleted: %d", code)
	}
	var runs int
	e.scan(&runs, `SELECT count(*) FROM restore_test_runs WHERE job_id = $1`, job)
	if runs != 0 {
		t.Fatalf("%d runs queued", runs)
	}
}

// Test runs are visible with read on the job's cluster; runner names are
// shown on runs but never by the fit check.
func TestRestoreTestRunsVisibility(t *testing.T) {
	e := newEnv(t)
	job := e.pgJob()
	reader := e.login("vic", "viewer@env=prod")
	outsider := e.login("eve", "viewer@env=stage")
	e.exec(`UPDATE backup_jobs SET restore_test = $2 WHERE id = $1`, job, testOption)
	// A newer backup of 1000 bytes: a PostgreSQL restore needs 4 × that.
	latest := uuid.New()
	e.exec(`INSERT INTO backup_runs (id, job_id, trigger, status, blob_path, sha256, started_at, finished_at, destination_ids)
		VALUES ($1, $2, 'manual', 'succeeded', 'p/latest.zip', 'abc', now(), now(), ARRAY[$3::uuid])`, latest, job, e.dest)
	e.exec(`INSERT INTO backup_run_copies (run_id, destination_id, status, blob_path, sha256, bytes) VALUES ($1, $2, 'succeeded', 'p/latest.zip', 'abc', 1000)`,
		latest, e.dest)
	fitPath := "/api/v1/backup/jobs/" + job.String() + "/restore-test/fit"

	var fit struct {
		Fits          bool   `json:"fits"`
		EstimateBytes int64  `json:"estimate_bytes"`
		Reason        string `json:"reason"`
		Hint          string `json:"hint"`
	}
	if code := e.do(reader, "GET", fitPath, nil, &fit); code != http.StatusOK || fit.Fits || fit.EstimateBytes != 4000 ||
		!strings.Contains(fit.Reason, "no restore runner") {
		t.Fatalf("no runner: %d %+v", code, fit)
	}
	var runner uuid.UUID
	e.scan(&runner, `INSERT INTO restore_runners (name, status, quota_ok, docker_userns, free_disk_bytes) VALUES ('runner-secret-name', 'online', true, true, 1000)
		RETURNING id`)
	if code := e.do(reader, "GET", fitPath, nil, &fit); code != http.StatusOK || fit.Fits || fit.Reason == "" {
		t.Fatalf("too small: %d %+v", code, fit)
	}
	e.exec(`UPDATE restore_runners SET free_disk_bytes = $2 WHERE id = $1`, runner, int64(2)<<30)
	if code := e.do(reader, "GET", fitPath, nil, &fit); code != http.StatusOK || !fit.Fits || fit.Reason != "" || fit.Hint != "" {
		t.Fatalf("fits: %d %+v", code, fit)
	}
	e.exec(`UPDATE restore_runners SET cap_disk_bytes = 4000 WHERE id = $1`, runner)
	if code := e.do(reader, "GET", fitPath, nil, &fit); code != http.StatusOK || fit.Fits {
		t.Fatalf("over the admin's cap (the estimate + 10%%): %d %+v", code, fit)
	}
	e.exec(`UPDATE restore_runners SET cap_disk_bytes = NULL, quota_ok = false WHERE id = $1`, runner)
	if code := e.do(reader, "GET", fitPath, nil, &fit); code != http.StatusOK || fit.Fits {
		t.Fatalf("a runner without its disk quota: %d %+v", code, fit)
	}
	// A backup that recorded what its database held: the fit goes by that.
	const gib = int64(1) << 30
	sized := uuid.New()
	e.exec(`INSERT INTO backup_runs (id, job_id, trigger, status, blob_path, sha256, started_at, finished_at, destination_ids, source_sizes)
		VALUES ($1, $2, 'manual', 'succeeded', 'p/sized.zip', 'abc', now(), now(), ARRAY[$3::uuid], $4)`, sized, job, e.dest, map[string]int64{"shop": 200 * gib})
	e.exec(`INSERT INTO backup_run_copies (run_id, destination_id, status, blob_path, sha256, bytes) VALUES ($1, $2, 'succeeded', 'p/sized.zip', 'abc', $3)`,
		sized, e.dest, 10*gib)
	for _, c := range []struct {
		free         int64
		fits         bool
		reason, hint string
	}{
		{300 * gib, true, "", ""},
		{100 * gib, true, "", "the latest backup may not fit: a test may need 222.2 GiB of disk (its database held 200.0 GiB when it was backed up), " +
			"and the largest runner can give 99.0 GiB. The test runs anyway"},
		{30 * gib, false, "the latest backup needs at least 44.0 GiB of disk on a runner; the largest can give 29.0 GiB", ""},
	} {
		e.exec(`UPDATE restore_runners SET quota_ok = true, free_disk_bytes = $2 WHERE id = $1`, runner, c.free)
		if code := e.do(reader, "GET", fitPath, nil, &fit); code != http.StatusOK || fit.Fits != c.fits || fit.EstimateBytes != 202*gib ||
			fit.Reason != c.reason || fit.Hint != c.hint {
			t.Fatalf("%d GiB free: %d %+v", c.free/gib, code, fit)
		}
	}
	for _, b := range e.bodies {
		if strings.Contains(b, "runner-secret-name") || strings.Contains(b, runner.String()) {
			t.Fatalf("the fit check names a runner: %s", b)
		}
	}

	var id uuid.UUID
	e.scan(&id, `INSERT INTO restore_test_runs (job_id, backup_run_id, copy_run_id, destination_id, trigger, runner_id, runner_name, status,
		started_at, finished_at, result, cleanup_state) VALUES ($1, $2, $2, $3, 'manual', $4, 'runner-secret-name', 'succeeded', now(), now(),
		'{"items":[{"database":"shop","status":"succeeded"}]}', 'done') RETURNING id`, job, e.pgRun, e.dest, runner)
	var list struct{ Items []restore.TestRun }
	if code := e.do(reader, "GET", "/api/v1/restore-test-runs?job_id="+job.String(), nil, &list); code != http.StatusOK || len(list.Items) != 1 {
		t.Fatalf("reader list: %d %+v", code, list)
	}
	r := list.Items[0]
	if r.ID != id || r.RunnerName != "runner-secret-name" || r.Status != "succeeded" || r.CleanupState != "done" ||
		!strings.Contains(string(r.Result), `"shop"`) || r.TargetService != "orders-pg" || r.ClusterName != "prod" || r.DestinationName != "dest" {
		t.Fatalf("run: %+v", r)
	}
	var one restore.TestRun
	if code := e.do(reader, "GET", "/api/v1/restore-test-runs/"+id.String(), nil, &one); code != http.StatusOK || one.ID != id {
		t.Fatalf("reader get: %d", code)
	}

	// Without read on the job's cluster: 404, and an empty list.
	if code := e.do(outsider, "GET", "/api/v1/restore-test-runs/"+id.String(), nil, nil); code != http.StatusNotFound {
		t.Fatalf("outsider get: %d", code)
	}
	if code := e.do(outsider, "GET", "/api/v1/backup/jobs/"+job.String()+"/restore-test/fit", nil, nil); code != http.StatusNotFound {
		t.Fatalf("outsider fit: %d", code)
	}
	list.Items = nil
	for _, q := range []string{"", "?job_id=" + job.String()} {
		if code := e.do(outsider, "GET", "/api/v1/restore-test-runs"+q, nil, &list); code != http.StatusOK || len(list.Items) != 0 {
			t.Fatalf("outsider list %q: %d %+v", q, code, list)
		}
	}
	var eb errBody
	if code := e.do(reader, "GET", "/api/v1/restore-test-runs?job_id=nope", nil, &eb); code != http.StatusUnprocessableEntity || eb.Fields["job_id"] == "" {
		t.Fatalf("bad job_id: %d %+v", code, eb)
	}
}

// The images a job's test may run: those approved for the version line of
// its latest backup, the default first, with no admin identity; none
// without a backup; read on the job's cluster.
func TestTestImagesForJob(t *testing.T) {
	e := newEnv(t)
	job := e.pgJob()
	reader := e.login("vic", "viewer@env=prod")
	outsider := e.login("eve", "viewer@env=stage")
	path := "/api/v1/backup/jobs/" + job.String() + "/restore-test/images"
	const admin = "registry.example/postgis@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	e.exec(`INSERT INTO restore_runner_images (engine, line, image, label) VALUES ('postgresql', '16', $1, 'PostGIS')`, admin)
	e.exec(`UPDATE targets SET detected_version = '16.4' WHERE id = (SELECT target_id FROM backup_jobs WHERE id = $1)`, job)

	var raw map[string]any
	if code := e.do(reader, "GET", path, nil, &raw); code != http.StatusOK {
		t.Fatalf("images: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	body := e.bodies[len(e.bodies)-1]
	var got restore.TestImages
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.Line != "16" || len(got.Images) != 2 || !got.Images[0].Default || got.Images[1].Default || got.Images[1].Image != admin ||
		got.Images[1].Label != "PostGIS" || got.Images[0].Image == "" {
		t.Fatalf("images: %s", body)
	}
	for _, k := range []string{"added_by", "added_at", "\"id\""} {
		if strings.Contains(body, k) {
			t.Fatalf("the response carries %s: %s", k, body)
		}
	}
	// The line of a test of that backup, read from its manifest, wins over
	// the target's detected version.
	e.exec(`INSERT INTO restore_runner_images (engine, line, image, label) VALUES ('postgresql', '15', $1, 'PostGIS 15')`, admin)
	e.exec(`INSERT INTO restore_test_runs (job_id, backup_run_id, trigger, status, server_version) VALUES ($1, $2, 'manual', 'succeeded', '15.4')`,
		job, e.pgRun)
	if code := e.do(reader, "GET", path, nil, &got); code != http.StatusOK || got.Line != "15" || len(got.Images) != 1 || got.Images[0].Image != admin ||
		!got.Images[0].Default {
		t.Fatalf("line 15: %d %+v", code, got)
	}
	// A test that ran a newer line than the backup's server (a PostgreSQL
	// dump of a newer pg_dump) recorded it: that line's images.
	e.exec(`INSERT INTO restore_test_runs (job_id, backup_run_id, trigger, status, server_version, line) VALUES ($1, $2, 'manual', 'succeeded', '15.4', '16')`,
		job, e.pgRun)
	if code := e.do(reader, "GET", path, nil, &got); code != http.StatusOK || got.Line != "16" || len(got.Images) != 2 || got.Images[1].Image != admin {
		t.Fatalf("line 16 of a 15.4 backup: %d %+v", code, got)
	}
	if code := e.do(outsider, "GET", path, nil, nil); code != http.StatusNotFound {
		t.Fatalf("outsider: %d", code)
	}
	// No backup yet: no line, no images.
	var fresh uuid.UUID
	e.scan(&fresh, `INSERT INTO backup_jobs (target_id, destination_id, cron) SELECT target_id, destination_id, cron FROM backup_jobs WHERE id = $1 RETURNING id`, job)
	path = "/api/v1/backup/jobs/" + fresh.String() + "/restore-test/images"
	if code := e.do(reader, "GET", path, nil, &got); code != http.StatusOK || got.Line != "" || got.Images == nil || len(got.Images) != 0 {
		t.Fatalf("no backup: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	if b := e.bodies[len(e.bodies)-1]; !strings.Contains(b, `"images":[]`) {
		t.Fatalf("images is not an empty list: %s", b)
	}
}
