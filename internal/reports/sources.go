package reports

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/inventory"
	"github.com/Warewave-Technology/olympos/internal/runtimesec"
)

// The sources of metrics_daily, as metrics_rollups names them.
const (
	SourceBackupRuns    = "backup_runs"
	SourceRestores      = "restores"
	SourceSynthetic     = "synthetic"
	SourceKubeBench     = "kube_bench"
	SourceKyverno       = "kyverno"
	SourceSecretChanges = "secret_changes"
	SourceGrants        = "grants"
	SourceRuntime       = "runtime"
	// State sources: a snapshot of the current state, once a day.
	SourceBackupTargets = "backup_targets"
	SourceCVEs          = "cves"
	SourceScenarios     = "scenarios"
	SourceAccess        = "access"
	SourcePlatform      = "platform"
)

// A source rolls one raw table (or a few) up into its metrics.
//
// An event source counts what happened on each day. It is computed again
// from the raw tables for every day it rolls, rows replaced, so rolling a day
// twice changes nothing. Its first rollup back-fills it from the first day
// the raw tables hold completely (earliest); afterwards each rollup rolls the
// days since its last one, and the last reroll days again for data that
// arrives late.
//
// A state source records the state at the time of the rollup, as the state
// at the end of the day before; it cannot be back-filled, and a day the
// server was down has no snapshot.
type source struct {
	name    string
	metrics []string
	state   bool
	reroll  int
	// earliest returns the first day the raw tables hold completely, nil when
	// they hold nothing (the source then starts with the day just ended).
	earliest func(ctx context.Context, tx pgx.Tx, s *Service) (*time.Time, error)
	// roll writes the source's rows of the days [from, to); a state source
	// is called with one day, at s.now().
	roll func(ctx context.Context, tx pgx.Tx, s *Service, from, to time.Time) error
}

// minTime is the earliest of a query's single timestamp, nil when NULL.
func minTime(sql string) func(ctx context.Context, tx pgx.Tx, s *Service) (*time.Time, error) {
	return func(ctx context.Context, tx pgx.Tx, _ *Service) (*time.Time, error) {
		var t *time.Time
		err := tx.QueryRow(ctx, sql).Scan(&t)
		return t, err
	}
}

// exec runs the statements in order with from and to as $1 and $2.
func exec(stmts ...string) func(ctx context.Context, tx pgx.Tx, s *Service, from, to time.Time) error {
	return func(ctx context.Context, tx pgx.Tx, _ *Service, from, to time.Time) error {
		for _, q := range stmts {
			if _, err := tx.Exec(ctx, q, from, to); err != nil {
				return err
			}
		}
		return nil
	}
}

// snapshot runs the statements in order with the day as $1.
func snapshot(stmts ...string) func(ctx context.Context, tx pgx.Tx, s *Service, from, to time.Time) error {
	return func(ctx context.Context, tx pgx.Tx, _ *Service, from, _ time.Time) error {
		for _, q := range stmts {
			if _, err := tx.Exec(ctx, q, from); err != nil {
				return err
			}
		}
		return nil
	}
}

// insert is the head of every statement that writes rows.
const insert = `INSERT INTO metrics_daily (day, cluster_id, metric, value, dims) `

// The statements below run with the transaction's TimeZone set to UTC, so
// that ::date is the UTC day.

// backupRunsSQL counts each scheduled activation once, with the status of its
// last attempt: plain retries after an agent disconnect share the
// activation's scheduled_for; repairs (repair_of) complete copies and are left
// out. An activation whose last attempt has not ended is not counted yet. The
// self-backup has no target and is not a cluster's.
const backupRunsSQL = `WITH a AS (
  SELECT DISTINCT ON (r.job_id, r.scheduled_for) r.job_id, r.scheduled_for, r.status
  FROM backup_runs r
  WHERE r.trigger = 'schedule' AND r.repair_of IS NULL AND r.scheduled_for >= $1 AND r.scheduled_for < $2
  ORDER BY r.job_id, r.scheduled_for, r.attempt DESC)
` + insert + `
SELECT a.scheduled_for::date, t.cluster_id, 'backup.runs', count(*),
       jsonb_build_object('target_id', t.id, 'job_id', j.id::text, 'engine', t.engine, 'outcome', a.status)
FROM a JOIN backup_jobs j ON j.id = a.job_id JOIN targets t ON t.id = j.target_id
WHERE a.status IN ('succeeded', 'partial', 'failed', 'missed')
GROUP BY a.scheduled_for::date, t.cluster_id, t.id, j.id, t.engine, a.status`

// recoveryPointsSQL: a recovery point is a scheduled or manual run (not a
// dry run, not a repair) that wrote at least one copy, at the time it
// started. Per target and day: the first and last point and the longest gap
// between two points of the day.
const recoveryPointsSQL = `WITH p AS (
  SELECT t.cluster_id, t.id AS target_id, COALESCE(r.started_at, r.finished_at) AS at
  FROM backup_runs r JOIN backup_jobs j ON j.id = r.job_id JOIN targets t ON t.id = j.target_id
  WHERE r.trigger IN ('schedule', 'manual') AND r.repair_of IS NULL AND r.status IN ('succeeded', 'partial')
    AND COALESCE(r.started_at, r.finished_at) >= $1 AND COALESCE(r.started_at, r.finished_at) < $2),
g AS (
  SELECT cluster_id, target_id, at::date AS day, at,
         at - lag(at) OVER (PARTITION BY target_id, at::date ORDER BY at) AS gap
  FROM p),
d AS (
  SELECT day, cluster_id, target_id, min(at) AS first, max(at) AS last, COALESCE(max(gap), interval '0') AS max_gap
  FROM g GROUP BY day, cluster_id, target_id)
` + insert + `
SELECT d.day, d.cluster_id, m.metric, m.value, jsonb_build_object('target_id', d.target_id)
FROM d CROSS JOIN LATERAL (VALUES ('backup.point_first', extract(epoch FROM d.first)),
  ('backup.point_last', extract(epoch FROM d.last)), ('backup.point_max_gap', extract(epoch FROM d.max_gap))) AS m(metric, value)`

// rollTargetRPO writes backup.target_rpo: on each day with a scheduled
// activation of a target's jobs, the smallest of their RPOs. The default RPO
// comes from the cron expression, so it is computed here, once per job.
func rollTargetRPO(ctx context.Context, tx pgx.Tx, s *Service, from, to time.Time) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT r.scheduled_for::date, t.cluster_id, t.id, j.id, j.cron, j.timezone,
		extract(epoch FROM j.target_rpo)::bigint
		FROM backup_runs r JOIN backup_jobs j ON j.id = r.job_id JOIN targets t ON t.id = j.target_id
		WHERE r.trigger = 'schedule' AND r.repair_of IS NULL AND r.scheduled_for >= $1 AND r.scheduled_for < $2`, from, to)
	if err != nil {
		return err
	}
	type key struct {
		day     time.Time
		cluster uuid.UUID
		target  string
	}
	rpo := map[key]int64{}
	perJob := map[uuid.UUID]int64{}
	for rows.Next() {
		var k key
		var job uuid.UUID
		var cron, tz string
		var set *int64
		if err := rows.Scan(&k.day, &k.cluster, &k.target, &job, &cron, &tz, &set); err != nil {
			rows.Close()
			return err
		}
		v, ok := perJob[job]
		if !ok {
			if set != nil {
				v = *set
			} else {
				v = int64(backup.DefaultTargetRPO(cron, tz) / time.Second)
			}
			perJob[job] = v
		}
		if cur, ok := rpo[k]; !ok || v < cur {
			rpo[k] = v
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var days []time.Time
	var clusters []uuid.UUID
	var targets []string
	var values []int64
	for k, v := range rpo {
		days, clusters, targets, values = append(days, k.day), append(clusters, k.cluster), append(targets, k.target), append(values, v)
	}
	_, err = tx.Exec(ctx, insert+`SELECT d, c, 'backup.target_rpo', v, jsonb_build_object('target_id', t)
		FROM unnest($1::date[], $2::uuid[], $3::text[], $4::bigint[]) AS x(d, c, t, v)`, days, clusters, targets, values)
	return err
}

// restoresSQL counts the finished restores by the target whose backup was
// restored: a restore into another target tests the source's backups.
const restoresSQL = insert + `
SELECT q.finished_at::date, t.cluster_id, 'backup.restores', count(*),
       jsonb_build_object('target_id', t.id, 'outcome', q.status, 'break_glass', q.break_glass::text)
FROM restore_requests q JOIN backup_runs r ON r.id = q.source_run_id
  JOIN backup_jobs j ON j.id = r.job_id JOIN targets t ON t.id = j.target_id
WHERE q.status IN ('succeeded', 'failed') AND q.finished_at >= $1 AND q.finished_at < $2
GROUP BY q.finished_at::date, t.cluster_id, t.id, q.status, q.break_glass`

// syntheticSQL reads synthetic_hourly, which rolls up every finished hour of
// the raw runs before one is deleted (internal/synthetic, Maintain): it holds
// the 30 days of raw runs as well as the 400 days before them, so reading the
// raw runs too would count them twice. Skipped runs (probe offline) and test
// runs are not in it; failed counts failed and error runs.
const syntheticSQL = insert + `
SELECT h.hour::date, h.cluster_id, 'synthetic.runs', sum(m.n), jsonb_build_object('scenario_id', h.scenario_id::text, 'outcome', m.outcome)
FROM synthetic_hourly h CROSS JOIN LATERAL (VALUES ('passed', h.passed), ('failed', h.failed)) AS m(outcome, n)
WHERE h.hour >= $1 AND h.hour < $2
GROUP BY h.hour::date, h.cluster_id, h.scenario_id, m.outcome
HAVING sum(m.n) > 0`

// kubeBenchSQL keeps the score of each cluster's last succeeded kube-bench
// run of the day.
const kubeBenchSQL = insert + `
SELECT DISTINCT ON (r.cluster_id, r.finished_at::date) r.finished_at::date, r.cluster_id, 'cis.score', r.score, '{}'::jsonb
FROM audit_runs r
WHERE r.tool = 'kube-bench' AND r.status = 'succeeded' AND r.score IS NOT NULL AND r.finished_at >= $1 AND r.finished_at < $2
ORDER BY r.cluster_id, r.finished_at::date, r.finished_at DESC`

// kyvernoSQL counts the Kyverno findings open at the end of each day; the
// findings keep their history, so this back-fills.
const kyvernoSQL = insert + `
SELECT d::date, f.cluster_id, 'policy.violations_open', count(*), '{}'::jsonb
FROM generate_series($1::date, $2::date - 1, interval '1 day') d
JOIN findings f ON f.source = 'kyverno' AND f.first_seen_at < d + interval '1 day'
  AND ((f.status = 'open' AND f.resolved_at IS NULL) OR f.resolved_at >= d + interval '1 day')
GROUP BY d::date, f.cluster_id`

// secretChangesSQL counts applied change requests, with and without a
// checker, and the versions drift detection found written outside Olympos
// (one vault.unmanaged_write activity each).
const secretChangesSQL = insert + `
SELECT x.day, x.cluster_id, 'secrets.changes', count(*), jsonb_build_object('kind', x.kind)
FROM (
  SELECT cr.applied_at::date AS day, t.cluster_id,
         CASE WHEN cr.checker_principal_id IS NULL THEN 'unapproved' ELSE 'approved' END AS kind
  FROM change_requests cr JOIN vaults v ON v.id = cr.vault_id JOIN targets t ON t.id = v.target_id
  WHERE cr.status = 'applied' AND cr.applied_at >= $1 AND cr.applied_at < $2
  UNION ALL
  SELECT a.at::date, a.cluster_id, 'outside'
  FROM activity_log a
  WHERE a.action = 'vault.unmanaged_write' AND a.cluster_id IS NOT NULL AND a.at >= $1 AND a.at < $2) x
GROUP BY x.day, x.cluster_id, x.kind`

// grantsSQL: grants are never deleted (a revoke sets revoked_at), so the
// days back-fill.
const grantsSQL = insert + `
SELECT granted_at::date, NULL::uuid, 'access.grants_added', count(*), '{}'::jsonb
FROM grants WHERE granted_at >= $1 AND granted_at < $2 GROUP BY granted_at::date
UNION ALL
SELECT revoked_at::date, NULL::uuid, 'access.grants_removed', count(*), '{}'::jsonb
FROM grants WHERE revoked_at >= $1 AND revoked_at < $2 GROUP BY revoked_at::date
UNION ALL
SELECT d::date, NULL::uuid, 'access.principals_active', count(DISTINCT g.principal_id), '{}'::jsonb
FROM generate_series($1::date, $2::date - 1, interval '1 day') d
JOIN grants g ON g.granted_at < d + interval '1 day' AND (g.revoked_at IS NULL OR g.revoked_at >= d + interval '1 day')
GROUP BY d::date`

// runtimeSQL counts incidents by the day Olympos opened them, and the time
// to acknowledge of each on the day of the acknowledgement: acknowledged_at,
// or resolved_at of an incident a person resolved without acknowledging it.
const runtimeSQL = insert + `
SELECT created_at::date, cluster_id, 'runtime.incidents_opened', count(*), jsonb_build_object('severity', severity)
FROM runtime_incidents WHERE created_at >= $1 AND created_at < $2
GROUP BY created_at::date, cluster_id, severity
UNION ALL
SELECT x.at::date, i.cluster_id, 'runtime.ack_seconds', GREATEST(extract(epoch FROM x.at - i.created_at), 0),
       jsonb_build_object('incident_id', i.id::text, 'severity', i.severity)
FROM runtime_incidents i
CROSS JOIN LATERAL (SELECT COALESCE(i.acknowledged_at, CASE WHEN i.resolution = 'manual' THEN i.resolved_at END) AS at) x
WHERE x.at >= $1 AND x.at < $2`

// backupTargetsSQL: every discovered target that is not gone, covered when
// it has an enabled job.
const backupTargetsSQL = insert + `
SELECT $1::date, t.cluster_id, 'backup.target',
       CASE WHEN EXISTS (SELECT 1 FROM backup_jobs j WHERE j.target_id = t.id AND j.enabled AND j.deleted_at IS NULL) THEN 1 ELSE 0 END,
       jsonb_build_object('target_id', t.id, 'engine', t.engine)
FROM targets t WHERE t.status <> 'gone' AND t.engine <> ''`

// The critical CVEs in the running images (image_usage) of each cluster
// now. A CVE that was open in the previous snapshot keeps its first-seen
// time, so an image rebuilt with the same CVE does not restart the clock.
const cveCurrent = `WITH prev AS (
  SELECT m.cluster_id, m.dims->>'cve_id' AS cve_id, m.value
  FROM metrics_daily m
  WHERE m.metric = 'cve.critical_open'
    AND m.day = (SELECT max(day) FROM metrics_rollups WHERE source = 'cves' AND day < $1::date)),
cur AS (
  SELECT u.cluster_id, v.cve_id, extract(epoch FROM min(v.first_seen_at)) AS first, bool_or(v.fixed_in <> '') AS fixable
  FROM image_vulns v JOIN (SELECT DISTINCT digest, cluster_id FROM image_usage) u ON u.digest = v.digest
  WHERE v.severity = 'critical'
  GROUP BY u.cluster_id, v.cve_id)
`

// cveOpenSQL writes the snapshot; cveResolvedSQL the CVEs of the previous
// snapshot that no running image of the cluster has now, resolved at the
// time of this snapshot ($2).
const (
	cveOpenSQL = cveCurrent + insert + `
SELECT $1::date, cur.cluster_id, 'cve.critical_open', LEAST(cur.first, prev.value),
       jsonb_build_object('cve_id', cur.cve_id, 'fixable', cur.fixable::text)
FROM cur LEFT JOIN prev ON prev.cluster_id = cur.cluster_id AND prev.cve_id = cur.cve_id`
	cveResolvedSQL = cveCurrent + insert + `
SELECT $1::date, prev.cluster_id, 'cve.critical_resolved', GREATEST(extract(epoch FROM $2::timestamptz) - prev.value, 0),
       jsonb_build_object('cve_id', prev.cve_id)
FROM prev LEFT JOIN cur ON cur.cluster_id = prev.cluster_id AND cur.cve_id = prev.cve_id
WHERE cur.cve_id IS NULL`
)

const scenariosSQL = insert + `
SELECT $1::date, NULL::uuid, 'synthetic.scenario', slo_target, jsonb_build_object('scenario_id', id::text, 'tier', tier)
FROM scenarios`

// accessSQL: stale grants not revoked, and guests (as server/access.go tells
// them) holding a role that approves (vault-approver, admin).
const accessSQL = insert + `
SELECT $1::date, NULL::uuid, 'access.grants_stale', count(*), '{}'::jsonb
FROM grants WHERE revoked_at IS NULL AND stale
UNION ALL
SELECT $1::date, NULL::uuid, 'access.guest_approvers', count(DISTINCT g.principal_id), '{}'::jsonb
FROM grants g JOIN principals p ON p.id = g.principal_id
WHERE g.revoked_at IS NULL AND g.role IN ('vault-approver', 'admin')
  AND (lower(p.user_type) = 'guest' OR upper(p.upn_snapshot) LIKE '%#EXT#%')`

// rollPlatform writes each cluster's API server minor version (parsed as the
// inventory does). Revoked clusters and unknown versions are left out.
func rollPlatform(ctx context.Context, tx pgx.Tx, _ *Service, from, _ time.Time) error {
	rows, err := tx.Query(ctx, `SELECT id, api_version FROM clusters WHERE status <> 'revoked'`)
	if err != nil {
		return err
	}
	var ids []uuid.UUID
	var minors []int64
	for rows.Next() {
		var id uuid.UUID
		var v string
		if err := rows.Scan(&id, &v); err != nil {
			rows.Close()
			return err
		}
		if m := inventory.Minor(v); m > 0 {
			ids, minors = append(ids, id), append(minors, int64(m))
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, insert+`SELECT $1::date, c, 'platform.k8s_minor', m, '{}'::jsonb
		FROM unnest($2::uuid[], $3::bigint[]) AS x(c, m)`, from, ids, minors)
	return err
}

// sources lists every source, in the order they roll.
var sources = []source{
	{
		name:    SourceBackupRuns,
		metrics: []string{MetricBackupRuns, MetricPointFirst, MetricPointLast, MetricPointMaxGap, MetricTargetRPO},
		// A scheduled activation is retried until half the interval to the
		// next one (a monthly job: about two weeks), and counts once its
		// last attempt ends.
		reroll:   35,
		earliest: minTime(`SELECT min(COALESCE(scheduled_for, started_at, created_at)) FROM backup_runs`),
		roll: func(ctx context.Context, tx pgx.Tx, s *Service, from, to time.Time) error {
			if err := exec(backupRunsSQL, recoveryPointsSQL)(ctx, tx, s, from, to); err != nil {
				return err
			}
			return rollTargetRPO(ctx, tx, s, from, to)
		},
	},
	{
		name: SourceRestores, metrics: []string{MetricRestores}, reroll: 1,
		// No restore can come before the first backup.
		earliest: minTime(`SELECT min(COALESCE(scheduled_for, started_at, created_at)) FROM backup_runs`),
		roll:     exec(restoresSQL),
	},
	{
		name: SourceSynthetic, metrics: []string{MetricSyntheticRuns}, reroll: 1,
		earliest: func(ctx context.Context, tx pgx.Tx, s *Service) (*time.Time, error) {
			var t *time.Time
			if err := tx.QueryRow(ctx, `SELECT min(hour) FROM synthetic_hourly`).Scan(&t); err != nil || t == nil {
				return t, err
			}
			// The day the aggregate retention cuts into is no longer whole.
			cut := Day(s.now().Add(-s.syntheticRetention())).Add(day)
			if t.Before(cut) {
				t = &cut
			}
			return t, nil
		},
		roll: exec(syntheticSQL),
	},
	{
		name: SourceKubeBench, metrics: []string{MetricCISScore}, reroll: 1,
		earliest: minTime(`SELECT min(finished_at) FROM audit_runs WHERE tool = 'kube-bench'`),
		roll:     exec(kubeBenchSQL),
	},
	{
		name: SourceKyverno, metrics: []string{MetricPolicyViolations}, reroll: 1,
		earliest: minTime(`SELECT min(first_seen_at) FROM findings WHERE source = 'kyverno'`),
		roll:     exec(kyvernoSQL),
	},
	{
		name: SourceSecretChanges, metrics: []string{MetricSecretChanges}, reroll: 1,
		// Changes start with the first vault Olympos knows.
		earliest: minTime(`SELECT min(created_at) FROM vaults`),
		roll:     exec(secretChangesSQL),
	},
	{
		name: SourceGrants, metrics: []string{MetricGrantsAdded, MetricGrantsRemoved, MetricPrincipalsActive}, reroll: 1,
		earliest: minTime(`SELECT min(granted_at) FROM grants`),
		roll:     exec(grantsSQL),
	},
	{
		name: SourceRuntime, metrics: []string{MetricIncidentsOpened, MetricAckSeconds}, reroll: 1,
		earliest: func(ctx context.Context, tx pgx.Tx, s *Service) (*time.Time, error) {
			var t *time.Time
			if err := tx.QueryRow(ctx, `SELECT min(created_at) FROM runtime_incidents`).Scan(&t); err != nil || t == nil {
				return t, err
			}
			// Resolved incidents are deleted after IncidentRetain.
			cut := Day(s.now().Add(-runtimesec.IncidentRetain)).Add(day)
			if t.Before(cut) {
				t = &cut
			}
			return t, nil
		},
		roll: exec(runtimeSQL),
	},
	{name: SourceBackupTargets, metrics: []string{MetricTarget}, state: true, roll: snapshot(backupTargetsSQL)},
	{
		name: SourceCVEs, metrics: []string{MetricCVEOpen, MetricCVEResolved}, state: true,
		roll: func(ctx context.Context, tx pgx.Tx, s *Service, from, _ time.Time) error {
			// Resolutions first: they compare the previous snapshot with the
			// current state, not with the rows about to be written.
			if _, err := tx.Exec(ctx, cveResolvedSQL, from, s.now()); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, cveOpenSQL, from)
			return err
		},
	},
	{name: SourceScenarios, metrics: []string{MetricScenario}, state: true, roll: snapshot(scenariosSQL)},
	{name: SourceAccess, metrics: []string{MetricGrantsStale, MetricGuestApprovers}, state: true, roll: snapshot(accessSQL)},
	{name: SourcePlatform, metrics: []string{MetricK8sMinor}, state: true, roll: rollPlatform},
}
