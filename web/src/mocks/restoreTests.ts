// DEV-ONLY fixtures and handlers for restore tests (docs/design/restore-tests.md, docs/design/restore-tests.html): the
// mockup's jobs with their option and last test, their runs, and the routes of internal/restore/test_api.go.
import type { BackupJob, BackupJobInput, RestoreItem, RestoreTestOption, RestoreTestOptionInput, RestoreTestRun, RestoreTestRunSummary, TableResult, Target } from '../api/types';
import { validateCron } from '../lib/cron';
import * as db from './db';
import type { MockReq, MockRes } from './handlers';
import { images, runners } from './restoreRunners';

type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;
const ok = (body: unknown, status = 200): MockRes => ({ status, body });
const notFound = (): MockRes => ({ status: 404, body: { error: 'not found' } });
const conflict = (error: string): MockRes => ({ status: 409, body: { error } });
const forbidden = (): MockRes => ({ status: 403, body: { error: 'your role does not allow this action' } });
const { H, D, MIN, iso } = db;
const GiB = 1024 ** 3;
const DIGEST_RE = /^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$/;

/** The defaults of a job's restore_test (docs/design/restore-tests.md). */
export const restoreTestDefaults = (timezone: string): RestoreTestOption => ({ cron: '0 4 * * 0', timezone, databases: [], max_duration_seconds: 21600, image: null, as_superuser: false });

// ------------------------------------------------------------------ the jobs

const tgt = (service: string, namespace: string, engine: Target['engine'], clusterName: string, p: Partial<Target> = {}): Target => {
  const have = db.targets.find((t) => t.service === service && t.namespace === namespace);
  if (have) return Object.assign(have, { status: 'configured' as const }, p);
  const c = db.byName(clusterName);
  const t: Target = {
    id: db.stableId('target-' + service),
    cluster_id: c.id,
    cluster_name: c.name,
    namespace,
    service,
    engine,
    port: 5432,
    port_name: 'postgres',
    vault_provider: '',
    tls_server_name: `${service}.${namespace}.svc`,
    detected_version: '16.4',
    tls_ok: true,
    status: 'configured',
    first_seen_at: iso(30 * D),
    last_seen_at: iso(30_000),
    ...p,
  };
  db.targets.push(t);
  return t;
};

const byJob = (service: string) => db.jobs.find((j) => j.target.service === service)!;
const oneRun = (j: BackupJob, p: Partial<Parameters<typeof db.run>[0]>) =>
  db.run({ job_id: j.id, target_service: j.target.service, cluster_name: j.target.cluster_name, engine: j.engine, ...p });

const jEvents = db.job(tgt('events-ch', 'analytics', 'clickhouse', 'eks-fra-data', { port: 9000, port_name: 'native' }), { engine_options: { method: 'native' }, cron: '30 3 * * *' });
const jOrders = db.job(tgt('orders-pg', 'orders', 'postgresql', 'prod-aks-weu-01'), { cron: '30 2 * * *' });
const jLedger = db.job(tgt('ledger-pg', 'ledger', 'postgresql', 'prod-aks-weu-01'), { cron: '0 3 * * *' });
const jQueue = db.job(tgt('queue-pg', 'queue', 'postgresql', 'prod-aks-weu-01'), { cron: '15 1 * * *' });
db.jobs.push(jEvents, jOrders, jLedger, jQueue);

// each job's latest successful backup (a test restores it, and Run test now needs one)
function backupOf(j: BackupJob, startedAgo: number, bytes: number, method: 'logical' | 'native' = 'logical') {
  const r = oneRun(j, { started_at: iso(startedAgo), finished_at: iso(startedAgo - 4 * MIN), bytes, wire_bytes: bytes, method });
  db.runs.push(r);
  return r;
}
const bEvents = backupOf(jEvents, 36 * H + 30 * MIN, 2.4 * db.GB, 'native');
const bOrders = backupOf(jOrders, 3 * D, 8.2 * db.GB);
const bLedger = backupOf(jLedger, 22 * D, 1.1 * db.GB);
const bQueue = backupOf(jQueue, 40 * MIN, 0.6 * db.GB);
jEvents.last_run = bEvents;
jOrders.last_run = bOrders;
jLedger.last_run = bLedger;
jQueue.last_run = bQueue;
const bBilling = db.runs.find((r) => r.job_id === byJob('billing-pg').id && r.status === 'succeeded')!;
const bMetrics = db.runs.find((r) => r.job_id === byJob('metrics-ch').id && r.status === 'succeeded');

// ------------------------------------------------------------------ runs

const pgImage = images.find((i) => i.engine === 'postgresql' && i.line === '16' && i.source === 'olympos')!.image;
const chImage = images.find((i) => i.engine === 'clickhouse' && i.line === '25.8')!.image;

function testRun(j: BackupJob, p: Partial<RestoreTestRun>): RestoreTestRun {
  const created = p.created_at ?? iso(D);
  return {
    id: db.uuid(),
    job_id: j.id,
    cluster_id: j.target.cluster_id,
    cluster_name: j.target.cluster_name,
    target_namespace: j.target.namespace,
    target_service: j.target.service,
    engine: j.engine,
    trigger: 'schedule',
    triggered_by: null,
    triggered_by_name: '',
    scheduled_for: created,
    status: 'succeeded',
    partly_tested: false,
    backup_run_id: null,
    copy_run_id: null,
    destination_id: j.destination?.id ?? null,
    destination_name: j.destination?.name ?? j.destination_group?.name ?? '',
    backup_started_at: null,
    runner_name: 'runner-weu-1',
    image: j.engine === 'clickhouse' ? chImage : pgImage,
    server_version: j.engine === 'clickhouse' ? '25.8' : '16',
    line: j.engine === 'clickhouse' ? '25.8' : '16',
    estimate_bytes: 0,
    started_at: created,
    finished_at: null,
    progress: null,
    result: null,
    error: '',
    cleanup: null,
    cleanup_state: 'none',
    created_at: created,
    ...p,
  };
}
const ended = (started: string, ms: number) => new Date(Date.parse(started) + ms).toISOString();
const fromBackup = (b: { id: string; started_at: string | null }) => ({ backup_run_id: b.id, copy_run_id: b.id, backup_started_at: b.started_at });
const cleaned = (at: string) => ({ cleanup_state: 'done' as const, cleanup: { removed_at: at } });

const tr = (name: string, kind: string, status: string, rowsBackup?: number, rowsRestored?: number, reason?: string): TableResult => ({
  name,
  kind,
  status,
  ...(rowsBackup !== undefined ? { rows_backup: rowsBackup } : {}),
  ...(rowsRestored !== undefined ? { rows_restored: rowsRestored } : {}),
  ...(reason ? { reason } : {}),
});

const chItem = (name: string, tables: TableResult[], skipped: string[] = []): RestoreItem => ({
  name,
  status: 'succeeded',
  bytes: 1.2 * db.GB,
  duration_seconds: 410,
  tables: tables.length,
  rows: tables.reduce((n, t) => n + (t.rows_restored ?? 0), 0),
  ...(skipped.length ? { skipped } : {}),
  table_results: tables,
});

const tEventsOk = testRun(jEvents, {
  ...fromBackup(bEvents),
  started_at: iso(36 * H),
  created_at: iso(36 * H + 5_000),
  finished_at: ended(iso(36 * H), 842_000),
  estimate_bytes: Math.round(2.4 * db.GB * 1.5),
  progress: { phase: 'remove', bytes: 0 },
  result: {
    items: [
      chItem('analytics', [
        tr('events', 'table', 'match', 48_001_224, 48_001_224),
        tr('daily_totals', 'table', 'match', 209_311, 209_311),
        tr('events_by_day', 'materialized_view', 'created'),
        tr('top_pages', 'view', 'created'),
        tr('events_all', 'table', 'left_out', undefined, undefined, 'The Distributed engine is not on the restore allowlist'),
        tr('live_events', 'view', 'left_out', undefined, undefined, 'A live view is not restored'),
      ], ['events_all: the Distributed engine is not on the restore allowlist', 'live_events: a live view is not restored']),
      chItem('dicts', [tr('countries', 'dictionary', 'created'), tr('country_codes', 'table', 'match', 249, 249)]),
    ],
    notes: [],
    created: ['analytics', 'dicts'],
  },
  ...cleaned(ended(iso(36 * H), 850_000)),
});
const tEventsOld = testRun(jEvents, {
  started_at: iso(36 * H + 7 * D),
  created_at: iso(36 * H + 7 * D + 5_000),
  finished_at: ended(iso(36 * H + 7 * D), 801_000),
  result: { items: [chItem('analytics', [tr('events', 'table', 'match', 45_900_100, 45_900_100)])], notes: [], created: ['analytics'] },
  ...cleaned(ended(iso(36 * H + 7 * D), 810_000)),
});

const invoiceLines = 'Table public.invoice_lines could not be read: SELECT count(*) failed: XX001 data_corrupted: could not read block 18822 in file "base/16401/16817"';
const readTables = Array.from({ length: 34 }, (_, i) => tr(`public.billing_part_${String(i + 1).padStart(2, '0')}`, 'table', 'read', undefined, 1_000 + i * 37));
const billingStart = iso(5 * H);
const tBillingFailed = testRun(byJob('billing-pg'), {
  id: 'c1b2f6a0-6f0e-4c55-9d2a-7a3e1c0f9b11',
  ...(bBilling ? fromBackup(bBilling) : {}),
  destination_name: 'blob-neu-dr',
  runner_name: 'runner-weu-2',
  status: 'failed',
  started_at: billingStart,
  created_at: iso(5 * H + 5_000),
  finished_at: ended(billingStart, 22 * MIN + 41_000),
  estimate_bytes: Math.round(3.1 * db.GB * 4),
  progress: { phase: 'remove', bytes: 0, failed_phase: 'checks' },
  error: invoiceLines,
  result: {
    items: [
      {
        name: 'billing',
        status: 'failed',
        bytes: 3.1 * db.GB,
        duration_seconds: 1_080,
        tables: 38,
        rows: 1_292_887,
        error: invoiceLines,
        table_results: [
          tr('public.invoice_lines', 'table', 'unreadable', undefined, undefined, 'SELECT count(*) failed: XX001 data_corrupted'),
          tr('public.invoices', 'table', 'read', undefined, 1_204_577),
          tr('public.customers', 'table', 'read', undefined, 88_310),
          tr('public.fx_rates', 'foreign', 'not_read', undefined, undefined, 'a foreign table is not read: the test server has no network'),
          ...readTables,
        ],
      },
    ],
    notes: ['Restored as a non-superuser test user: roles, owners and privileges not tested.'],
    created: ['billing'],
  },
  cleanup_state: 'pending',
  cleanup: { error_code: 'runner_offline', reported_at: ended(billingStart, 23 * MIN) },
});
const tBillingOk = testRun(byJob('billing-pg'), {
  started_at: iso(5 * H + 7 * D),
  created_at: iso(5 * H + 7 * D + 5_000),
  finished_at: ended(iso(5 * H + 7 * D), 19 * MIN),
  result: { items: [{ name: 'billing', status: 'succeeded', bytes: 3.0 * db.GB, duration_seconds: 1_010, tables: 38, rows: 1_290_000, table_results: [tr('public.invoices', 'table', 'read', undefined, 1_198_004)] }], notes: [], created: ['billing'] },
  ...cleaned(ended(iso(5 * H + 7 * D), 20 * MIN)),
});

const tMetricsFailed = testRun(byJob('metrics-ch'), {
  ...(bMetrics ? fromBackup(bMetrics) : {}),
  runner_name: '',
  image: '',
  server_version: '',
  line: '',
  status: 'failed',
  started_at: null,
  created_at: iso(2 * D),
  finished_at: iso(2 * D - 3_000),
  estimate_bytes: 555 * GiB,
  error: 'did not start: no runner has room (needs 610 GiB, largest free 412 GiB)',
});

const tOrdersPartly = testRun(jOrders, {
  ...fromBackup(bOrders),
  started_at: iso(2 * D),
  created_at: iso(2 * D + 5_000),
  finished_at: ended(iso(2 * D), 31 * MIN),
  estimate_bytes: Math.round(8.2 * db.GB * 4),
  status: 'succeeded',
  partly_tested: true,
  error: 'partly tested: extension postgis is not on the image',
  progress: { phase: 'remove', bytes: 0 },
  result: {
    items: [{ name: 'orders', status: 'succeeded', bytes: 8.2 * db.GB, duration_seconds: 1_700, tables: 61, rows: 9_410_221, skipped: ['extension postgis: not on the image'], table_results: [tr('public.orders', 'table', 'read', undefined, 4_201_877), tr('public.order_geo', 'table', 'not_read', undefined, undefined, 'its column type belongs to the extension postgis, which the image lacks')] }],
    notes: ['Restored as a non-superuser test user: roles, owners and privileges not tested.', 'Partly tested: extension postgis is not on the image.'],
    created: ['orders'],
  },
  ...cleaned(ended(iso(2 * D), 32 * MIN)),
});
// a database with more tables than a result keeps: 500 listed (failures first), the rest counted
const manyTables = Array.from({ length: 500 }, (_, i) => tr(`tenant_${String(1 + Math.floor(i / 25)).padStart(2, '0')}.table_${String(i + 1).padStart(3, '0')}`, 'table', 'read', undefined, 100 + i));
const tOrdersBig = testRun(jOrders, {
  started_at: iso(9 * D),
  created_at: iso(9 * D + 5_000),
  finished_at: ended(iso(9 * D), 52 * MIN),
  result: { items: [{ name: 'orders', status: 'succeeded', bytes: 8.0 * db.GB, duration_seconds: 3_000, tables: 2_220, rows: 70_000_000, table_results: manyTables, table_results_truncated: 1_720 }], notes: [], created: ['orders'] },
  ...cleaned(ended(iso(9 * D), 53 * MIN)),
});

const tLedgerOld = testRun(jLedger, {
  ...fromBackup(bLedger),
  started_at: iso(20 * D),
  created_at: iso(20 * D + 5_000),
  finished_at: ended(iso(20 * D), 9 * MIN),
  result: { items: [{ name: 'ledger', status: 'succeeded', bytes: 1.1 * db.GB, duration_seconds: 480, tables: 12, rows: 310_000, table_results: [tr('public.entries', 'table', 'read', undefined, 301_228)] }], notes: [], created: ['ledger'] },
  ...cleaned(ended(iso(20 * D), 10 * MIN)),
});

const tQueueRunning = testRun(jQueue, {
  ...fromBackup(bQueue),
  trigger: 'manual',
  triggered_by: db.people.selin.object_id,
  triggered_by_name: db.people.selin.display_name,
  started_at: iso(6 * MIN),
  created_at: iso(7 * MIN),
  scheduled_for: null,
  status: 'running',
  estimate_bytes: Math.round(0.6 * db.GB * 4),
  progress: { phase: 'restore', database: 'queue', bytes: 210e6, total: 600e6 },
});

/** The runs, newest first by created_at as the server lists them. */
export const testRuns: RestoreTestRun[] = [tEventsOk, tBillingFailed, tMetricsFailed, tOrdersPartly, tQueueRunning, tOrdersBig, tBillingOk, tEventsOld, tLedgerOld].sort((a, b) => b.created_at.localeCompare(a.created_at));

// a runner's pending cleanup is the billing test above (docs/design/restore-tests.html)
const weu2 = runners.find((r) => r.name === 'runner-weu-2');
if (weu2) weu2.pending_cleanups = [{ run_id: tBillingFailed.id, job_id: tBillingFailed.job_id, target_service: 'billing-pg', scheduled_for: tBillingFailed.scheduled_for, created_at: tBillingFailed.created_at }];

function summary(r: RestoreTestRun): RestoreTestRunSummary {
  return {
    id: r.id,
    status: r.status,
    partly_tested: r.partly_tested,
    trigger: r.trigger,
    scheduled_for: r.scheduled_for,
    started_at: r.started_at,
    finished_at: r.finished_at,
    error: r.error,
    cleanup_state: r.cleanup_state,
    cleanup_pending: testRuns.some((x) => x.job_id === r.job_id && x.cleanup_state === 'pending'),
    backup_run_id: r.backup_run_id,
    backup_started_at: r.backup_started_at,
    created_at: r.created_at,
  };
}
const latest = (jobId: string) => testRuns.find((r) => r.job_id === jobId);

const tz = 'Europe/Istanbul';
const on = (p: RestoreTestOptionInput = {}): RestoreTestOption => ({ ...restoreTestDefaults(tz), ...p });
jEvents.restore_test = on();
byJob('billing-pg').restore_test = on({ databases: ['billing'] });
byJob('metrics-ch').restore_test = on();
jOrders.restore_test = on({ databases: ['orders'] });
jQueue.restore_test = on();
// ledger-pg turned its tests off after they ran; openbao is a Vault job: never
for (const j of db.jobs) j.last_restore_test = latest(j.id) ? summary(latest(j.id)!) : null;

// ------------------------------------------------------------------ the option

/** The server's checks of a restore_test (internal/backup/restoretest.go), the cron's at-most-daily rule simplified: a single minute and hour. */
export function restoreTestFields(engine: string, o: RestoreTestOption): Record<string, string> {
  const f: Record<string, string> = {};
  if (engine !== 'postgresql' && engine !== 'clickhouse') {
    f.restore_test = 'restore tests are for PostgreSQL and ClickHouse jobs';
    return f;
  }
  try {
    new Intl.DateTimeFormat('en', { timeZone: o.timezone });
  } catch {
    f['restore_test.timezone'] = `unknown time zone ${o.timezone}`;
  }
  const bad = validateCron(o.cron);
  if (bad) f['restore_test.cron'] = bad;
  else {
    const [minute, hour] = o.cron.trim().split(/\s+/);
    if (!/^\d+$/.test(minute) || !/^\d+$/.test(hour)) f['restore_test.cron'] = 'a restore test runs at most once a day';
  }
  const seen = new Set<string>();
  for (const d of o.databases) {
    if (!d) f['restore_test.databases'] = 'a database name is empty';
    else if (seen.has(d)) f['restore_test.databases'] = `"${d}" is listed twice`;
    seen.add(d);
  }
  if (o.databases.length > 1000) f['restore_test.databases'] = 'at most 1000 databases; an empty list tests them all';
  if (!Number.isInteger(o.max_duration_seconds) || o.max_duration_seconds < 1800 || o.max_duration_seconds > 86400) f['restore_test.max_duration_seconds'] = 'between 1800 (30 minutes) and 86400 (24 hours)';
  if (o.image !== null && !DIGEST_RE.test(o.image)) f['restore_test.image'] = "an approved image by digest (repo@sha256:<64 hex>), or null for the Olympos image of the backup's version line";
  return f;
}

/**
 * What POST and PATCH /backup/jobs do with the body's restore_test: absent keeps the option, null turns it off, an object
 * sets the keys it names over the job's option (or the defaults). Returns the field errors, or the new option.
 */
export function applyRestoreTest(engine: string, current: RestoreTestOption | null, timezone: string, input: BackupJobInput['restore_test']): { fields: Record<string, string> } | { option: RestoreTestOption | null } {
  if (input === undefined) return { option: current };
  if (input === null) return { option: null };
  const next: RestoreTestOption = { ...(current ?? restoreTestDefaults(timezone)), ...input };
  const fields = restoreTestFields(engine, next);
  return Object.keys(fields).length ? { fields } : { option: next };
}

// ------------------------------------------------------------------ the routes

const jobOf = (id: string) => db.jobs.find((j) => j.id === id);
const latestBackup = (j: BackupJob) =>
  db.runs.filter((r) => r.job_id === j.id && r.status === 'succeeded').sort((x, y) => (y.started_at ?? '').localeCompare(x.started_at ?? ''))[0];
const hasBackup = (j: BackupJob) => !!latestBackup(j);
const FACTOR: Record<string, number> = { postgresql: 4, clickhouse: 3 };

function fitOf(j: BackupJob) {
  const b = latestBackup(j);
  if (!b) return { fits: false, estimate_bytes: 0, hint: '', reason: 'no backup to test: a test restores the job\'s latest successful backup' };
  const factor = j.engine_options?.method === 'native' ? 1.5 : (FACTOR[j.engine] ?? 3);
  const last = latest(j.id);
  // orders-pg holds far more on disk than its dump: it may not fit, and its test runs anyway.
  const source = j.id === jOrders.id ? 420 * GiB : 0;
  const guess = last?.estimate_bytes || Math.round(b.bytes * factor);
  const estimate = source ? source + 2 * GiB : guess;
  const expected = Math.ceil(estimate * 1.1);
  const need = Math.ceil(Math.min(estimate, guess) * 1.1);
  const largest = Math.max(0, ...runners.filter((r) => r.status !== 'revoked' && r.quota_ok && r.docker_userns).map((r) => r.free_disk_bytes ?? 0));
  const human = (n: number) => `${(n / GiB).toFixed(n >= 10 * GiB ? 0 : 1)} GiB`;
  const hint =
    source && largest < expected
      ? `the latest backup may not fit: a test may need ${human(expected)} of disk (its database held ${human(source)} when it was backed up), and the largest runner can give ${human(largest)}. The test runs anyway`
      : '';
  return largest >= need
    ? { fits: true, estimate_bytes: estimate, reason: '', hint }
    : { fits: false, estimate_bytes: estimate, hint: '', reason: `the latest backup needs about ${human(need)} of disk on a runner; the largest can give ${human(largest)}` };
}

/** The version line of a job's latest backup: the line its latest test ran, else the target's detected version's. */
function lineOf(j: BackupJob): string {
  const t = latest(j.id);
  if (t?.line) return t.line;
  const v = t?.server_version || j.target.detected_version;
  if (!v) return '';
  const parts = v.split('.');
  return j.engine === 'clickhouse' ? parts.slice(0, 2).join('.') : parts[0];
}

export const restoreTestRoutes: [string, string, Handler][] = [
  [
    'GET',
    '/restore-test-runs',
    (r) => {
      const status = r.query.get('status') ?? '';
      const job = r.query.get('job_id') ?? '';
      let limit = Number(r.query.get('limit') ?? 50);
      if (!(limit > 0 && limit <= 500)) limit = 50;
      const list = testRuns.filter((x) => (!job || x.job_id === job) && (!status || x.status === status)).sort((a, b) => b.created_at.localeCompare(a.created_at));
      return ok({ items: list.slice(0, limit) });
    },
  ],
  [
    'GET',
    '/restore-test-runs/:id',
    (_r, p) => {
      const x = testRuns.find((y) => y.id === p.id);
      return x ? ok(x) : notFound();
    },
  ],
  [
    'POST',
    '/backup/jobs/:id/restore-test/run',
    (_r, p) => {
      const j = jobOf(p.id);
      if (!j) return notFound();
      if (!db.me().permissions.operate) return forbidden();
      if (!j.restore_test) return conflict('restore tests are off for this job: turn on Test restores in the job first');
      const gone = !j.enabled ? 'the job is disabled' : j.paused_reason ? `the job is paused (${j.paused_reason})` : '';
      if (gone) return conflict('a restore test of this job would not run: ' + gone);
      if (testRuns.some((x) => x.job_id === j.id && ['queued', 'starting', 'running'].includes(x.status))) return conflict('a restore test of this job is already queued or running');
      const b = latestBackup(j);
      if (!b) return conflict('no backup to test');
      const me = db.me();
      const now = new Date().toISOString();
      const run = testRun(j, {
        ...fromBackup(b),
        trigger: 'manual',
        triggered_by: me.principal.object_id ?? null,
        triggered_by_name: me.principal.display_name ?? '',
        scheduled_for: null,
        status: 'queued',
        runner_name: '',
        image: '',
        server_version: '',
        line: '',
        started_at: null,
        created_at: now,
      });
      testRuns.unshift(run);
      j.last_restore_test = summary(run);
      db.record('restore_test.run_now', 'restore_test_run', run.id, `restore test of ${j.target.service} queued`);
      return ok(run, 202);
    },
  ],
  [
    'GET',
    '/backup/jobs/:id/restore-test/fit',
    (_r, p) => {
      const j = jobOf(p.id);
      return j ? ok(fitOf(j)) : notFound();
    },
  ],
  [
    'GET',
    '/backup/jobs/:id/restore-test/images',
    (_r, p) => {
      const j = jobOf(p.id);
      if (!j) return notFound();
      const line = hasBackup(j) ? lineOf(j) : '';
      const list = line ? images.filter((i) => i.engine === j.engine && i.line === line) : [];
      return ok({ line, images: list.map((i, n) => ({ image: i.image, label: i.label, default: n === 0 })) });
    },
  ],
];
