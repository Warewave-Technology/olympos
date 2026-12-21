// DEV-ONLY request handlers for the VITE_MOCK fixture layer.
import type { BackupJob, BackupJobInput, BackupRun, BackupRunCopy, DestinationGroup, DestinationGroupInput, RestoreCheck, RestoreGuide, RestoreInput, RestoreRequest, RestoreTargetReport, SelfBackup, ChangeRequestInput, ChangeRequest, ChangeRequestRefusal, Cluster, Dashboard, Destination, DestinationInput, DestinationTest, Grant, Preflight, PreflightCheck, RegistryInput, Role, SecretDetail, SecretRow, SecretsPage, Vault, Writer } from '../api/types';
import { describeCron, nextRuns, runsPerMonth } from '../lib/cron';
import { parseSas } from '../lib/sas';
import * as db from './db';
import { fleetRoutes } from './fleet';
import { credentialAttention, syntheticRoutes } from './synthetic';
import { runtimeRoutes } from './runtime';
import { localUserRoutes } from './localUsers';
import { reportRoutes } from './reports';
import { restoreRunnerRoutes } from './restoreRunners';
import { applyRestoreTest, restoreTestRoutes } from './restoreTests';
import { queueAlertRoutes, queueRoutes } from './queues';
import { metricsRoutes } from './metrics';
import { displayRoutes } from './displays';
import { cloudRoutes } from './clouds';

export interface MockReq {
  method: string;
  path: string; // below /api/v1, without query
  query: URLSearchParams;
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any
}
/** html: a page (the report views), sent as text/html with headers instead of JSON. */
export type MockRes = { status: number; body?: unknown; html?: string; headers?: Record<string, string> };
type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;

const ok = (body: unknown, status = 200): MockRes => ({ status, body });
const items = (list: unknown[]) => ok({ items: list });
const notFound = (): MockRes => ({ status: 404, body: { error: 'not found' } });
const invalid = (error: string, fields: Record<string, string>): MockRes => ({ status: 422, body: { error, fields } });
const forbidden = (): MockRes => ({ status: 403, body: { error: 'your role does not allow this action' } });
const reportsForbidden: MockRes = { status: 403, body: { error: 'which channels carry reports, and their Slack IDs, need admin with scope all' } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const perms = () => db.me().permissions;

const fingerprint = db.fingerprint;

function minor(v: string) {
  const m = /^v?1\.(\d+)/.exec(v);
  return m ? Number(m[1]) : 0;
}

/** Clusters whose probe got an "Install probe" token, and when: the probe connects 9 s later. */
const probeEnrolling = new Map<string, number>();
/** The server's OLYMPOS_AGENT_INSTALL_SETS in this mock (an image mirror). */
const AGENT_SETS = ['probe.image.repository=registry.contoso.internal/mirror/olympos-probe'];

function liveClusters(): Cluster[] {
  const now = Date.now();
  for (const c of db.clusters) {
    // a probe token: the agent enrolls the probe after 3 s (pending), and it connects after 9 s
    const pt = probeEnrolling.get(c.id);
    if (pt && c.status !== 'revoked' && now - pt > 9000) {
      probeEnrolling.delete(c.id);
      Object.assign(c, { probe_status: 'online', probe_version: '0.3.1', probe_last_seen_at: new Date().toISOString() });
    } else if (pt && c.status !== 'revoked' && now - pt > 3000) c.probe_status = 'pending';
    const t = db.enrolling.get(c.id);
    if (t && c.status === 'pending' && now - t > 9000) {
      Object.assign(c, {
        status: 'online',
        last_seen_at: new Date().toISOString(),
        api_version: 'v1.32.2',
        min_kubelet: 'v1.32.2',
        nodes: 4,
        nodes_ready: 4,
        provider: 'oracle',
        provider_label: 'Oracle Cloud',
        region: 'eu-frankfurt-1',
        agent_version: '0.4.2',
        inventory_at: new Date().toISOString(),
        probe_status: 'online',
        probe_version: '0.3.0',
        probe_last_seen_at: new Date().toISOString(),
      });
    }
  }
  return db.clusters;
}

function dashboard(): Dashboard {
  const cs = liveClusters().filter((c) => c.status !== 'revoked');
  const minors = new Map<number, number>();
  for (const c of cs) if (minor(c.api_version)) minors.set(minor(c.api_version), (minors.get(minor(c.api_version)) ?? 0) + 1);
  const keys = [...minors.keys()].sort((a, b) => a - b);
  const provs = new Map<string, { provider: string; label: string; clusters: number; nodes: number }>();
  for (const c of cs) {
    const p = provs.get(c.provider) ?? { provider: c.provider, label: c.provider_label, clusters: 0, nodes: 0 };
    p.clusters++;
    p.nodes += c.nodes;
    provs.set(c.provider, p);
  }
  const offline = cs.filter((c) => c.status === 'offline');
  const waiting = db.changeRequests.filter((r) => r.status === 'pending' && r.maker.object_id !== db.people.yigit.object_id);
  const attention: Dashboard['attention'] = [
    ...offline.map((c) => ({ kind: 'agent_offline' as const, severity: 'crit' as const, label: 'Agent offline', detail: `${c.name} · 2 h`, link: `/settings/clusters?cluster=${c.id}` })),
    { kind: 'backup_failed', severity: 'crit', label: 'Backup failed', detail: 'metrics-ch · SAS expired', link: '/backups?tab=runs' },
  ];
  for (const t of db.targets.filter((x) => x.tls_server_name_pending != null))
    attention.push({
      kind: 'target_tls_changed',
      severity: 'crit',
      label: 'TLS name changed',
      detail: `${t.namespace}/${t.service} asks for ${t.tls_server_name_pending || 'the default name'}; still verifying ${t.tls_server_name || `${t.service}.${t.namespace}.svc`}`,
      link: '/backups?tls=1',
    });
  // partial runs no repair has completed since (latest original run per job)
  for (const j of db.jobs) {
    const last = db.runs.find((r) => r.job_id === j.id && r.trigger !== 'test' && !r.repair_of);
    if (last?.status !== 'partial' || db.runs.some((r) => r.repair_of === last.id && r.status === 'succeeded')) continue;
    const missing = (last.copies ?? []).filter((c) => c.status === 'failed').map((c) => c.destination_name);
    attention.push({ kind: 'backup_partial', severity: 'warn', label: 'Backup incomplete', detail: `${j.target.service} · missing ${missing.join(', ')}`, link: '/backups?tab=runs' });
  }
  const selfLast = selfBackup.runs.find((r) => !r.repair_of);
  if (selfLast?.status === 'partial')
    attention.push({ kind: 'self_backup_partial', severity: 'warn', label: 'Olympos backup incomplete', detail: `missing ${(selfLast.copies ?? []).filter((c) => c.status === 'failed').map((c) => c.destination_name).join(', ')}`, link: '/backups?self=1' });
  if (!selfBackup.configured) attention.push({ kind: 'self_backup_unset', severity: 'warn', label: 'Olympos backup', detail: 'choose where the Olympos database is backed up', link: '/backups?self=1' });
  attention.push(...credentialAttention());
  if (perms().vault_approve && waiting.length) attention.push({ kind: 'approvals', severity: 'warn', label: `${waiting.length} approvals`, detail: 'waiting for you · oldest 51 h left', link: '/approvals' });
  const eol = cs.filter((c) => c.eol);
  if (eol.length) attention.push({ kind: 'eol', severity: 'warn', label: 'End of life', detail: `${eol.length} cluster${eol.length > 1 ? 's' : ''} on v1.29`, link: '/?filter=eol' });
  return {
    attention,
    totals: {
      clusters: cs.length,
      agents_online: cs.filter((c) => c.status === 'online').length,
      nodes: cs.reduce((s, c) => s + c.nodes, 0),
      cpu_milli: cs.reduce((s, c) => s + c.cpu_milli, 0),
      mem_bytes: cs.reduce((s, c) => s + c.mem_bytes, 0),
      versions: keys.length,
      version_min: keys.length ? `1.${keys[0]}` : '',
      version_max: keys.length ? `1.${keys[keys.length - 1]}` : '',
      skew_clusters: cs.filter((c) => c.version_skew).length,
      offline_agents: offline.length,
      offline_detail: offline[0] ? `${offline[0].name} · 2 h ago` : '',
    },
    version_matrix: keys.map((k) => ({ minor: `1.${k}`, clusters: minors.get(k)!, eol: k <= 29 })),
    providers: [...provs.values()],
    clusters: cs,
    refreshed_at: new Date(Date.now() - 40_000).toISOString(),
  };
}

function runFor(id: string): BackupRun | undefined {
  const r = db.runs.find((x) => x.id === id);
  if (!r || r.trigger !== 'test') return r;
  const started = new Date(r.started_at ?? r.scheduled_for ?? Date.now()).getTime();
  const el = Date.now() - started;
  const steps = [
    { name: 'tunnel', ok: true, detail: 'Tunnel opened through agent (target allowlisted)' },
    { name: 'tls', ok: true, detail: 'TLS verified end to end' },
    { name: 'dump', ok: true, detail: 'pg_dump 16 schema-only: 2.1 MB, 0.4 MB on the wire' },
    { name: 'blob', ok: true, detail: 'Written to Blob with manifest and olympos-tier=daily' },
    { name: 'notify', ok: true, detail: 'Slack test message delivered to #infra-backups' },
  ];
  if (el < 1500) Object.assign(r, { status: 'queued', steps: [] });
  else if (el < 6000) Object.assign(r, { status: 'running', steps: steps.slice(0, Math.min(4, Math.floor((el - 1500) / 1000) + 1)) });
  else {
    // A group job writes one copy per member. localStorage olympos.mock.failCopy = <destination name> fails that copy.
    const g = groupOf(db.jobs.find((j) => j.id === r.job_id));
    const fail = localStorage.getItem('olympos.mock.failCopy') ?? '';
    const copies = g ? db.groupCopies(g, 2.1e6, fail ? { [fail]: 'dial tcp: i/o timeout' } : {}, 'test') : undefined;
    const bad = copies?.filter((c) => c.status === 'failed') ?? [];
    const status = !copies || bad.length === 0 ? 'succeeded' : bad.length === copies.length ? 'failed' : 'partial';
    // A group run: an upload step per copy, a manifest step per uploaded copy (as the server's checklist).
    const groupSteps = copies && [
      ...steps.slice(0, 3),
      ...copies.map((c) => (c.status === 'succeeded' ? { name: 'upload', ok: true, detail: `Wrote 2.0 MiB to ${c.destination_name} (390.6 KiB on the wire)` } : { name: 'upload', ok: false, detail: `${c.destination_name}: ${c.error}` })),
      ...copies.filter((c) => c.status === 'succeeded').map((c) => ({ name: 'manifest', ok: true, detail: `Manifest with checksum written to ${c.destination_name}` })),
    ];
    Object.assign(r, { status, finished_at: new Date(started + 6000).toISOString(), bytes: 2.1e6, wire_bytes: 0.4e6, steps: groupSteps ?? steps, copies, error: bad.map((c) => `${c.destination_name}: ${c.error}`).join('; ') });
  }
  return r;
}

function groupOf(j: Pick<BackupJob, 'destination_group'> | undefined): DestinationGroup | undefined {
  return j?.destination_group ? db.destinationGroups.find((g) => g.id === j.destination_group!.id) : undefined;
}

/** Each destination's groups count follows the group list. */
function syncGroupCounts() {
  for (const d of db.destinations) d.groups = db.destinationGroups.filter((g) => g.members.some((m) => m.id === d.id)).length;
}

function validateGroup(b: DestinationGroupInput, self?: DestinationGroup): MockRes | null {
  const fields: Record<string, string> = {};
  const name = (b.name ?? self?.name ?? '').trim();
  if (!name) fields.name = 'Enter a name.';
  else if (db.destinationGroups.some((g) => g.name === name && g.id !== self?.id) || db.destinations.some((d) => d.name === name)) fields.name = `the name ${name} is already used by a destination or group`;
  const ids = b.member_ids ?? self?.members.map((m) => m.id) ?? [];
  if (ids.length < 2 || ids.length > 4) fields.member_ids = 'a group needs 2 to 4 destinations';
  else if (new Set(ids).size !== ids.length) fields.member_ids = 'a destination can be in a group only once';
  else if (ids.some((id) => !db.destinations.some((d) => d.id === id))) fields.member_ids = 'unknown destination';
  return Object.keys(fields).length ? invalid('invalid destination group', fields) : null;
}

/** Restore guide of a run: built from the selected succeeded copy (its own, then those its repairs completed). */
function runRestore(x: BackupRun, doc: string, copyId: string | null): RestoreGuide | null | MockRes {
  type C = BackupRunCopy & { run_id: string; taken_at: string | null };
  const own: C[] = (x.copies ?? []).filter((c) => c.status === 'succeeded').map((c) => ({ ...c, run_id: x.id, taken_at: x.started_at }));
  const later: C[] = x.repair_of ? [] : db.runs.filter((r) => r.repair_of === x.id).flatMap((r) => (r.copies ?? []).filter((c) => c.status === 'succeeded').map((c) => ({ ...c, run_id: r.id, taken_at: r.started_at })));
  const all = [...own, ...later];
  const fallback = x.blob_path || `olympos/${x.cluster_name}/${x.target_service}/${x.engine}/${x.id}.zip`;
  if (!all.length) return restoreGuide(fallback, doc);
  const sel = copyId ? (own.find((c) => c.destination_id === copyId) ?? [...later].reverse().find((c) => c.destination_id === copyId)) : all[0];
  if (!sel) return invalid('no successful copy of this run in that destination', { copy: 'no successful copy of this run in that destination' });
  const d = db.destinations.find((v) => v.id === sel.destination_id);
  return {
    ...restoreGuide(`${x.cluster_name}/${x.target_service}/${sel.run_id.slice(0, 8)}/${x.engine}.zip`, doc, d),
    copies: all.map((c) => ({ destination_id: c.destination_id, name: c.destination_name, kind: c.destination_kind, selected: c === sel, run_id: c.run_id, taken_at: c.taken_at })),
  };
}

function restoreGuide(blob: string, doc: string, d?: Pick<Destination, 'kind' | 'account' | 'container' | 'bucket' | 'endpoint_override' | 'path' | 'prefix'>) {
  const download =
    d?.kind === 's3'
      ? `aws s3 cp${d.endpoint_override ? ` --endpoint-url '${d.endpoint_override}'` : ''} 's3://${d.bucket}/${d.prefix}${blob}' backup.zip`
      : d?.kind === 'nfs'
        ? `cp '${d.path}/${blob}' backup.zip`
        : `az storage blob download --auth-mode login --account-name '${d?.account || 'stolympos'}' --container-name '${d?.container || 'backups'}' \\\n  --name '${d ? d.prefix + blob : blob}' --file backup.zip`;
  return {
    doc,
    steps: [
      {
        title: 'Download the backup and its manifest',
        commands: download,
        note: 'Human access to backup storage is break-glass (PIM).',
      },
      { title: 'Verify it', commands: "echo '<sha256>  backup.zip' | sha256sum -c -" },
      {
        title: 'Restore into a new PostgreSQL',
        commands:
          'unzip backup.zip -d restore/\nfor f in restore/*.dump; do\n  db=$(basename "$f" .dump)\n  createdb -h <new-host> -U postgres "$db"\n  pg_restore -h <new-host> -U postgres -d "$db" --no-owner -j 4 "$f"\ndone',
      },
    ],
  };
}

/** The ingest endpoint of native ClickHouse backups is off: localStorage.setItem('olympos.mock.ingestOff', '1'). */
function ingestOff() {
  return localStorage.getItem('olympos.mock.ingestOff') === '1';
}

/** ClickHouse engine_options as the server checks them (docs/openapi.yaml POST /backup/jobs 422). */
function clickHouseOptionErrors(o: Record<string, unknown> | undefined): MockRes | null {
  const method = (o?.method as string | undefined) ?? '';
  const incremental = (o?.incremental as string | undefined) ?? '';
  const tables = (o?.tables as string[] | undefined) ?? [];
  if (!['', 'native', 'logical'].includes(method)) return invalid('invalid job', { method: 'must be "native" or "logical"' });
  if (incremental && incremental !== 'weekly_full_daily') return invalid('invalid job', { incremental: 'must be "weekly_full_daily" or empty' });
  if (incremental && method !== 'native') return invalid('invalid job', { incremental: 'needs method "native"' });
  if (method === 'native' && tables.length) return invalid('invalid job', { tables: 'cannot be used with method "native", which backs up whole databases' });
  if (method === 'native' && ingestOff()) return invalid('invalid job', { method: 'native backups need the ingest endpoint, which is off (set ingest.url)' });
  return null;
}

// The built-in olympos-self job starts unconfigured (Dashboard: Needs attention).
const selfBackup: SelfBackup = { configured: false, job: null, runs: [] };

/** GET /backup/self destinations_last_success: per current destination, the newest succeeded copy of a non-test run. */
function selfLastSuccess(): NonNullable<SelfBackup['destinations_last_success']> {
  const j = selfBackup.job;
  if (!j) return [];
  const g = j.destination_group_id ? db.destinationGroups.find((x) => x.id === j.destination_group_id) : undefined;
  const dests = g ? g.members.map((m) => ({ id: m.id, name: m.name })) : [{ id: j.destination_id!, name: j.destination_name }];
  return dests.map((d) => {
    const run = selfBackup.runs.find((r) => r.trigger !== 'test' && r.finished_at && (r.copies?.length ? r.copies.some((c) => c.destination_id === d.id && c.status === 'succeeded') : !g && r.status === 'succeeded'));
    return { destination_id: d.id, name: d.name, last_success_at: run?.finished_at ?? null };
  });
}


// -------------------------------------------------------- restores (docs/design/ui-restore.md)
const ENGINE_NAME: Record<string, string> = { postgresql: 'PostgreSQL', clickhouse: 'ClickHouse', vault: 'Vault/OpenBao' };

/** What the signed-in user may do with a restore request (the server's CheckDecide / CheckCancel). */
function restoreView(rq: RestoreRequest): RestoreRequest {
  const mine = rq.maker.object_id === db.people.yigit.object_id;
  let reason = '';
  if (rq.status !== 'pending') reason = 'This restore request is no longer pending';
  else if (mine) reason = 'You opened this request';
  else if (!perms().operate) reason = 'Your role does not allow approving restore requests';
  return { ...rq, can_approve: reason === '', approve_disabled_reason: reason, can_cancel: mine && (rq.status === 'pending' || rq.status === 'approved') };
}

/** Ends a request: the credential and the Vault token are wiped (never kept by the mock anyway). */
function endRestore(rq: RestoreRequest, status: RestoreRequest['status']) {
  rq.status = status;
  rq.finished_at = new Date().toISOString();
  rq.credential = null;
  rq.has_vault_token = false;
}

type Evaluated = { res: RestoreCheck } | { err: MockRes };

/**
 * The open-time checks of the mock (internal/restore evaluate + CheckReport). Mock behaviour is keyed
 * on harmless inputs: username "nobody" fails the target check, "app" is not a superuser; a Vault token
 * starting with "deny" cannot read its capabilities, one starting with "nosudo" lacks sudo.
 */
function evaluateRestore(b: RestoreInput, opening: boolean): Evaluated {
  const run = db.runs.find((x) => x.id === b?.run_id);
  if (!run) return { err: invalid('invalid restore request', { run_id: 'unknown run' }) };
  const target = db.targets.find((t) => t.id === b.target_id);
  if (!target) return { err: invalid('invalid restore request', { target_id: 'unknown target' }) };
  if (!perms().operate) return { err: { status: 403, body: { error: "Your role does not allow restoring this backup into this target: you need read on the backup's cluster and operate on the target's cluster" } } };
  if (b.break_glass && !perms().admin) return { err: { status: 403, body: { error: "Break-glass needs the admin role on both the backup's and the target's cluster" } } };
  const engine = run.engine as RestoreCheck['engine'];
  const source = db.tByService(run.target_service);
  const fields: Record<string, string> = {};
  if (run.trigger === 'test') fields.run_id = 'a dry run holds no data to restore';
  else if (run.status !== 'succeeded' && run.status !== 'partial') fields.run_id = `only a succeeded or partial run can be restored (this run is ${run.status})`;
  let copyDest: string | null = run.copies?.find((c) => c.status === 'succeeded')?.destination_id ?? db.destinations[0].id;
  let copyRun = run.id;
  if (b.copy_destination_id) {
    const own = run.copies?.find((c) => c.destination_id === b.copy_destination_id);
    const repair = db.runs.find((r) => r.repair_of === run.id && r.copies?.some((c) => c.destination_id === b.copy_destination_id && c.status === 'succeeded'));
    if (own?.status === 'succeeded' || (!run.copies?.length && b.copy_destination_id)) copyDest = b.copy_destination_id;
    else if (repair) {
      copyDest = b.copy_destination_id;
      copyRun = repair.id;
    } else {
      copyDest = null;
      fields.copy_destination_id = 'the run has no succeeded copy in this destination';
    }
  }
  if (target.id === source.id) fields.target_id = "a restore never writes to the backup's own target; choose a new target";
  else if (target.engine !== engine) fields.target_id = `the target is ${ENGINE_NAME[target.engine] ?? 'an unknown engine'}, the backup is ${ENGINE_NAME[engine]}`;
  else if (target.status === 'gone') fields.target_id = 'the target is gone';
  else if (engine === 'vault' && db.vaults.some((v) => v.target.id === target.id && v.status === 'configured'))
    fields.target_id = 'this Vault is configured in Olympos; a snapshot is restored into a new Vault only';
  const c = b.credential;
  if (engine === 'vault') {
    if (c) fields.credential = 'not used for a Vault restore; give a token of the new Vault';
    if (!b.vault_token?.trim()) fields.vault_token = 'required';
  } else {
    if (b.vault_token) fields.vault_token = 'only for a Vault restore';
    if (!c) fields.credential = "required: the target's admin login";
    else {
      if (!c.username?.trim()) fields['credential.username'] = 'required';
      if (c.source === 'keyvault_ref' && !/^kv:\/\/[a-zA-Z0-9-]{3,24}\/[a-zA-Z0-9-]{1,127}$/.test(c.ref ?? '')) fields['credential.ref'] = 'use kv://<vault>/<secret>';
      if (c.source === 'stored' && !c.password) fields['credential.password'] = 'required';
    }
  }
  if (b.globals != null && engine !== 'postgresql') fields.globals = 'only for PostgreSQL';
  if (b.tls_ca_pem && !b.tls_ca_pem.includes('-----BEGIN CERTIFICATE-----')) fields.tls_ca_pem = 'contains no PEM certificate';
  const inBackup = engine === 'vault' ? [] : (db.restoreBackupDatabases[run.target_service] ?? []);
  let dbs: string[] = [];
  const selected = b.databases ?? [];
  if (engine === 'vault') {
    if (selected.length) fields.databases = 'a vault restore loads the whole snapshot; no databases are selected';
  } else if (selected.length === 0) dbs = [...inBackup];
  else {
    const missing = selected.filter((d) => !inBackup.includes(d));
    if (missing.length) fields.databases = `not in the backup: ${missing.join(', ')}`;
    else dbs = [...selected];
  }
  if (opening) {
    const n = (b.justification ?? '').trim().length;
    if (n < 10) fields.justification = 'at least 10 characters';
    else if (n > 2000) fields.justification = 'at most 2000 characters';
  }
  const base: RestoreCheck = { ok: false, engine, copy_destination_id: copyDest, copy_run_id: copyDest ? copyRun : null, databases_in_backup: engine === 'vault' ? [] : inBackup, databases: dbs, options: b.tls_ca_pem ? { tls_ca_pem: b.tls_ca_pem } : {}, report: null, native: null };
  // A native copy: every object of the selected databases with the allowlist's decision; what reads a database left
  // unselected is not restored. A native run whose sha256 is 'unverified' stands for a copy whose manifest does not verify.
  if (run.method === 'native') {
    if (run.sha256 === 'unverified') {
      const objects = (db.restoreNativeObjects[run.target_service] ?? []).filter((o) => !selected.length || selected.includes(o.database)).map(({ reads: _, ...o }) => ({ ...o, allowed: false, reason: "the backup's manifest does not verify" }));
      fields.copy_destination_id = "the backup's manifest does not verify";
      return { res: { ...base, databases_in_backup: null, databases: null, native: { objects }, error: 'invalid restore request', fields } };
    }
    const chosen = new Set(dbs);
    const form = b.native_form ?? 'as_in_backup';
    base.native = {
      form,
      objects: (db.restoreNativeObjects[run.target_service] ?? [])
        .filter((o) => chosen.has(o.database))
        .map(({ reads, ...o }) => {
          const gone = (reads ?? []).find((r) => !chosen.has(r.split('.')[0]));
          return gone && o.allowed ? { ...o, allowed: false, reason: `it reads ${gone}, which is not restored` } : o;
        }),
    };
    // The request records what it leaves out, as checked: the checker approves that list.
    base.options = { ...base.options, native: { databases: dbs, excluded: base.native.objects.filter((o) => !o.allowed), form } };
  }
  if (Object.keys(fields).length) return { res: { ...base, error: 'invalid restore request', fields } };

  // the target check (reads only, with the given credential)
  if (engine !== 'vault' && c?.username === 'nobody') {
    const msg = 'the target check failed: password authentication failed for user "nobody"';
    return { res: { ...base, error: msg, fields: { target_id: msg } } };
  }
  const tok = b.vault_token?.trim() ?? '';
  const report: RestoreTargetReport = {
    existing: {},
    superuser: engine === 'postgresql' && c?.username !== 'app',
    initialized: engine === 'vault',
    sealed: false,
    can_snapshot_force: engine === 'vault' && !tok.startsWith('nosudo') && !tok.startsWith('deny'),
    standby: false,
    capabilities_denied: engine === 'vault' && tok.startsWith('deny'),
    server_version: engine === 'vault' ? target.detected_version + '.0' : engine === 'clickhouse' ? '24.8.4.13' : target.detected_version,
  };
  const state = db.restoreTargetState[target.service] ?? {};
  for (const d of dbs) if (d in state) report.existing[d] = state[d];
  const notes: string[] = [];
  if (engine === 'vault') {
    if (report.capabilities_denied)
      fields.vault_token =
        'the target refused to show this token\'s capabilities (sys/capabilities-self refused it, HTTP 401/403): the token needs the default policy (or access to sys/capabilities-self) plus update and sudo on sys/storage/raft/snapshot-force';
    else if (!report.can_snapshot_force) fields.vault_token = 'this token needs both update and sudo on sys/storage/raft/snapshot-force on the target';
  } else {
    const full = dbs.filter((d) => report.existing[d] === true).sort();
    const empty = dbs.filter((d) => report.existing[d] === false);
    if (full.length) fields.databases = `already exist on the target with data in them (nothing is overwritten): ${full.join(', ')}`;
    if (empty.length) notes.push(`Exist on the target without user objects and are restored into: ${empty.join(', ')}`);
    if (engine === 'postgresql' && !report.superuser) notes.push('The credential is not a superuser: owners, privileges and globals (roles) are not restored (pg_restore --no-owner --no-privileges)');
  }
  const options: RestoreCheck['options'] = { ...base.options, server_version: report.server_version, ...(notes.length ? { notes } : {}) };
  if (engine === 'postgresql') Object.assign(options, { superuser: report.superuser, globals: report.superuser && (b.globals ?? true) });
  const res: RestoreCheck = { ...base, options, report, ok: Object.keys(fields).length === 0 };
  if (!res.ok) Object.assign(res, { error: 'the target cannot take this restore', fields });
  return { res };
}

// The GitOps variant of an install response (#59), as the server builds it.
function gitopsOf(token: string, cluster?: { name: string; bench_enabled?: boolean }) {
  const secret = (name: string) => `kubectl -n olympos-system create secret generic ${name} \\\n  --from-literal=bootstrap-token=${token} --dry-run=client -o yaml | kubectl apply -f -`;
  if (!cluster) {
    return { secrets: secret('olympos-probe-identity'), values: '# add to the values of the olympos-agent application\nprobe:\n  enabled: true\n' };
  }
  return {
    secrets: ['kubectl create namespace olympos-system --dry-run=client -o yaml | kubectl apply -f -', secret('olympos-agent-identity'), secret('olympos-probe-identity')].join('\n'),
    values: `# oci://olympos.contoso.internal/charts/olympos-agent, namespace olympos-system\n${cluster.bench_enabled ? 'bench:\n  enabled: true\n' : ''}clusterName: ${cluster.name}\nidentity:\n  manageSecrets: false\nserver: olympos-gw.contoso.internal:8443\nserverCA: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t\n`,
  };
}

const routes: [string, string, Handler][] = [
  ...fleetRoutes,
  ...syntheticRoutes,
  ...runtimeRoutes,
  ...localUserRoutes,
  ...restoreRunnerRoutes,
  ...restoreTestRoutes,
  ...reportRoutes,
  ...queueRoutes,
  ...queueAlertRoutes,
  ...metricsRoutes,
  ...displayRoutes,
  ...cloudRoutes,
  ['GET', '/me', () => ok(db.me())],
  ['GET', '/dashboard', () => ok(dashboard())],
  ['GET', '/clusters', () => items(liveClusters())],
  [
    'POST',
    '/clusters',
    (r) => {
      if (!perms().admin_global) return forbidden();
      const name = String(r.body?.name ?? '');
      if (!/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/.test(name)) return invalid('invalid cluster', { name: 'Use lowercase letters, digits and dashes.' });
      if (db.clusters.some((c) => c.name === name)) return invalid('invalid cluster', { name: 'A cluster with this name already exists.' });
      const c: Cluster = {
        ...db.clusters[0],
        id: db.uuid(),
        name,
        labels: { ...(r.body.labels ?? {}), 'olympos.io/cluster': name },
        bench_enabled: !!r.body.bench_enabled,
        status: 'pending',
        last_seen_at: null,
        api_version: '',
        min_kubelet: '',
        nodes: 0,
        nodes_ready: 0,
        cpu_milli: 0,
        mem_bytes: 0,
        provider: '',
        provider_label: '',
        region: '',
        zones: [],
        instance_types: [],
        agent_version: '',
        inventory_at: null,
        created_at: new Date().toISOString(),
        eol: false,
        version_skew: false,
        // as the server: the probe enrolls with the agent, from the same token
        probe_status: 'not_installed',
        probe_version: '',
        probe_last_seen_at: null,
      };
      db.clusters.push(c);
      db.enrolling.set(c.id, Date.now());
      db.record('cluster.created', 'cluster', name, 'install command issued');
      const token = `obt_6Qv${Math.random().toString(36).slice(2, 10)}h2Kx`;
      return ok(
        {
          cluster: c,
          command: `helm install olympos-agent oci://olympos.contoso.internal/charts/olympos-agent \\\n  --namespace olympos-system --create-namespace \\\n  --set server=olympos-gw.contoso.internal:8443 \\\n  --set clusterName=${name} \\\n  --set bootstrapToken=${token}${c.bench_enabled ? ' \\\n  --set bench.enabled=true' : ''}`,
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
          gitops: gitopsOf(token, c),
        },
        201,
      );
    },
  ],
  [
    'GET',
    '/clusters/:id',
    (_r, p) => {
      const c = liveClusters().find((x) => x.id === p.id);
      return c ? ok(c) : notFound();
    },
  ],
  [
    'PATCH',
    '/clusters/:id',
    (r, p) => {
      if (!perms().admin_global) return forbidden();
      const c = db.clusters.find((x) => x.id === p.id);
      if (!c) return notFound();
      const b = r.body ?? {};
      if (b.labels) c.labels = { ...b.labels, 'olympos.io/cluster': c.name };
      if (b.provider_override !== undefined) {
        c.provider_override = b.provider_override;
        if (b.provider_override) {
          c.provider = b.provider_override;
          c.provider_label = { azure: 'Azure', aws: 'AWS', gcp: 'GCP', oracle: 'Oracle Cloud', huawei: 'Huawei Cloud', onprem: 'On-prem' }[b.provider_override as string] ?? b.provider_override;
        }
      }
      if (b.transfer_mode) {
        c.transfer_mode = b.transfer_mode;
        const has = db.findings.find((f) => f.control_id === 'transfer.compressed_mode' && f.cluster_id === c.id);
        if (b.transfer_mode === 'compressed' && !has)
          db.findings.push({ ...db.findings[3], id: db.uuid(), cluster_id: c.id, cluster_name: c.name, resource_ref: `cluster/${c.name}`, first_seen_at: new Date().toISOString() });
        if (b.transfer_mode === 'e2e-tls' && has) has.status = 'resolved';
      }
      if (b.clear_egress_rate) c.egress_rate_per_gb = null;
      else if (typeof b.egress_rate_per_gb === 'number') c.egress_rate_per_gb = b.egress_rate_per_gb;
      db.record('cluster.updated', 'cluster', c.name, 'settings saved');
      return ok(c);
    },
  ],
  [
    'DELETE',
    '/clusters/:id',
    (_r, p) => {
      if (!perms().admin_global) return forbidden();
      const c = db.clusters.find((x) => x.id === p.id);
      if (!c) return notFound();
      c.status = 'revoked';
      db.record('cluster.revoked', 'cluster', c.name, 'certificate denied, streams dropped');
      return { status: 204 };
    },
  ],
  [
    'POST',
    '/clusters/:id/token',
    (_r, p) => {
      const c = db.clusters.find((x) => x.id === p.id);
      if (!c) return notFound();
      db.enrolling.set(c.id, Date.now());
      const token = `obt_${Math.random().toString(36).slice(2, 12)}`;
      return ok({
        cluster: c,
        command: `helm upgrade --install olympos-agent oci://olympos.contoso.internal/charts/olympos-agent \\\n  --namespace olympos-system --create-namespace \\\n  --set server=olympos-gw.contoso.internal:8443 \\\n  --set clusterName=${c.name} \\\n  --set bootstrapToken=${token}`,
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
        gitops: gitopsOf(token, c),
      });
    },
  ],
  [
    'POST',
    '/clusters/:id/probe-token',
    (_r, p) => {
      const c = db.clusters.find((x) => x.id === p.id);
      if (!c) return notFound();
      if (!perms().admin_global) return forbidden();
      if (c.status === 'revoked') return { status: 409, body: { error: 'cluster is revoked; add it again as a new cluster' } };
      // ruling P24: the add cluster command of a pending cluster already installs the probe
      if (c.status === 'pending') return { status: 409, body: { error: 'the agent has not enrolled yet; its install command already installs the probe' } };
      probeEnrolling.set(c.id, Date.now());
      db.record('cluster.probe_token_issued', 'cluster', c.name, 'probe install command issued');
      const sets = AGENT_SETS.map((kv) => ` --set ${kv}`).join('');
      const token = `olyb_${Math.random().toString(36).slice(2, 12)}`;
      return ok({
        cluster: c,
        command: `helm upgrade olympos-agent oci://olympos.contoso.internal/charts/olympos-agent -n olympos-system --reuse-values${sets} --set probe.enabled=true --set probe.bootstrapToken=${token}`,
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
        gitops: gitopsOf(token),
      });
    },
  ],
  [
    'DELETE',
    '/clusters/:id/probe',
    (_r, p) => {
      const c = db.clusters.find((x) => x.id === p.id);
      if (!c) return notFound();
      if (!perms().admin) return forbidden();
      if (c.status === 'revoked') return { status: 409, body: { error: 'cluster is revoked' } };
      if (c.probe_status === 'not_installed') return { status: 409, body: { error: 'no probe installed' } };
      probeEnrolling.delete(c.id);
      db.record('cluster.probe_revoked', 'cluster', c.name, `probe was ${c.probe_status}`);
      c.probe_status = 'revoked';
      return { status: 204 };
    },
  ],
  ['GET', '/clusters/:id/nodes', () => items([])],
  [
    'GET',
    '/targets',
    (r) => {
      const st = r.query.get('status');
      const en = r.query.get('engine');
      const tls = r.query.get('tls_pending') === '1';
      return items(db.targets.filter((t) => (!st || t.status === st) && (!en || t.engine === en) && (!tls || t.tls_server_name_pending != null) && t.engine !== ''));
    },
  ],
  [
    'POST',
    '/targets/:id/accept-tls-name',
    (r, p) => {
      const t = db.targets.find((x) => x.id === p.id);
      if (!t) return notFound();
      const b = r.body as { name?: string };
      if (t.tls_server_name_pending == null || t.tls_server_name_pending !== b.name) return { status: 409, body: { error: 'the TLS name changed again; reload and review it' } };
      t.tls_server_name = t.tls_server_name_pending;
      t.tls_server_name_pending = null;
      t.tls_server_name_changed_at = null;
      return { status: 204 };
    },
  ],

  // -------------------------------------------------------- access
  ['GET', '/grants', () => items(db.grants)],
  [
    'POST',
    '/grants',
    (r) => {
      if (!perms().admin_global) return forbidden();
      const u = db.directory.find((d) => d.object_id === r.body?.object_id);
      if (!u) return invalid('invalid grant', { object_id: 'Pick a person from the directory search.' });
      const roles = (r.body.roles ?? []) as Role[];
      if (!roles.length) return invalid('invalid grant', { roles: 'Select at least one role.' });
      if (u.is_guest && roles.some((x) => x === 'vault-approver' || x === 'admin')) return invalid('invalid grant', { roles: 'vault-approver and admin cannot be granted to guest accounts' });
      if (u.is_guest && roles.includes('synthetic-editor')) return invalid('invalid grant', { roles: 'synthetic-editor cannot be granted to guest accounts' });
      const p = { id: db.uuid(), issuer: db.people.yigit.issuer, subject: u.object_id, tenant_id: db.people.yigit.tenant_id, object_id: u.object_id, upn: u.upn, display_name: u.display_name, user_type: u.user_type, account_enabled: true };
      const ids: string[] = [];
      for (const role of roles) {
        const g: Grant = {
          id: db.uuid(),
          principal: p,
          is_guest: u.is_guest,
          role,
          scope: r.body.scope || 'all',
          granted_by: db.people.yigit.id,
          granted_by_name: 'yigit@contoso.com',
          granted_at: new Date().toISOString(),
          stale: false,
          inactive: false,
        };
        db.grants.push(g);
        ids.push(g.id);
      }
      db.record('grant.created', 'grant', u.upn, `+ ${roles.join(', ')} · scope ${r.body.scope || 'all'}`);
      return ok({ ids }, 201);
    },
  ],
  [
    'DELETE',
    '/grants/:id',
    (_r, p) => {
      const i = db.grants.findIndex((g) => g.id === p.id);
      if (i < 0) return notFound();
      const g = db.grants[i];
      if (g.role === 'admin' && db.grants.filter((x) => x.role === 'admin' && x.scope === 'all' && !x.stale).length <= 1)
        return { status: 409, body: { error: 'this is the last admin grant with scope all; grant admin to someone else first' } };
      db.grants.splice(i, 1);
      db.record('grant.revoked', 'grant', g.principal.upn, `− ${g.role}`);
      return { status: 204 };
    },
  ],
  [
    'GET',
    '/principals/search',
    async (r) => {
      await sleep(250);
      const q = (r.query.get('q') ?? '').toLowerCase();
      if (q.length < 2) return items([]);
      return items(db.directory.filter((d) => d.display_name.toLowerCase().includes(q) || d.upn.toLowerCase().includes(q)));
    },
  ],
  [
    'GET',
    '/activity',
    (r) => {
      const before = r.query.get('before');
      const action = r.query.get('action');
      const q = (r.query.get('q') ?? '').toLowerCase();
      const objectType = r.query.get('object_type');
      const limit = Number(r.query.get('limit') ?? 100);
      const list = db.activity.filter(
        (e) =>
          (!before || e.at < before) &&
          (!action || action.split(',').some((a) => e.action.startsWith(a))) &&
          (!objectType || e.object_type === objectType) &&
          (!q || `${e.actor_name} ${e.action} ${e.object_id} ${JSON.stringify(e.details)}`.toLowerCase().includes(q)),
      );
      return items(list.slice(0, limit));
    },
  ],

  // -------------------------------------------------------- notifications
  ['GET', '/notifications/channels', () => ok({ items: [...db.channels], slack_configured: db.slack.configured })],
  [
    'POST',
    '/notifications/channels',
    (r) => {
      const name = String(r.body?.name ?? '').trim();
      const sid = String(r.body?.slack_channel_id ?? '').trim();
      const fields: Record<string, string> = {};
      if (!name.startsWith('#')) fields.name = 'Use the Slack channel name, starting with #.';
      if (!/^[CG][A-Z0-9]{6,}$/.test(sid)) fields.slack_channel_id = 'Slack channel IDs look like C0123ABCD (channel details › About).';
      if (Object.keys(fields).length) return invalid('invalid channel', fields);
      const reports = r.body?.reports === true;
      if (reports && !db.me().permissions.admin_global) return reportsForbidden;
      const c = { id: db.uuid(), kind: 'slack' as const, name, slack_channel_id: sid, routes: [], reports, created_at: new Date().toISOString() };
      db.channels.push(c);
      return ok(c, 201);
    },
  ],
  [
    'PATCH',
    '/notifications/channels/:id',
    (r, p) => {
      const c = db.channels.find((x) => x.id === p.id);
      if (!c) return { status: 404, body: { error: 'not found' } };
      const reports = typeof r.body?.reports === 'boolean' ? r.body.reports : c.reports;
      const sid = typeof r.body?.slack_channel_id === 'string' ? r.body.slack_channel_id.trim() : c.slack_channel_id;
      if ((reports !== c.reports || (c.reports && sid !== c.slack_channel_id)) && !db.me().permissions.admin_global)
        return reportsForbidden;
      Object.assign(c, { reports, slack_channel_id: sid, name: typeof r.body?.name === 'string' ? r.body.name.trim() : c.name });
      return ok(c);
    },
  ],
  [
    'DELETE',
    '/notifications/channels/:id',
    (_r, p) => {
      const i = db.channels.findIndex((c) => c.id === p.id);
      if (i >= 0) db.channels.splice(i, 1);
      return { status: 204 };
    },
  ],
  ['POST', '/notifications/channels/:id/test', async () => (await sleep(600), ok({ ok: true }))],
  [
    'GET',
    '/notifications/routes',
    () => ok({ catalog: db.catalog, routes: db.catalog.map((e) => ({ event_type: e.event_type, channel_ids: db.channels.filter((c) => c.routes.includes(e.event_type)).map((c) => c.id) })) }),
  ],
  [
    'PUT',
    '/notifications/routes',
    (r) => {
      for (const c of db.channels) c.routes = [];
      for (const rt of r.body?.routes ?? []) for (const id of rt.channel_ids) db.channels.find((c) => c.id === id)?.routes.push(rt.event_type);
      db.record('notifications.routes_updated', 'notification_routes', '', 'routing saved');
      return ok({ catalog: db.catalog, routes: r.body.routes });
    },
  ],

  // -------------------------------------------------------- destinations
  ['GET', '/destinations', () => items(db.destinations)],
  ['GET', '/destinations/mounts', () => items(localStorage.getItem('olympos.mock.noMounts') === '1' ? [] : db.destinationMounts)],
  [
    'POST',
    '/destinations/test',
    async (r) => {
      await sleep(900);
      return ok(destTest(r.body));
    },
  ],
  [
    'POST',
    '/destinations/:id/test',
    async (_r, p) => {
      await sleep(900);
      const d = db.destinations.find((x) => x.id === p.id);
      if (!d) return notFound();
      const t = destTest({
        ...d,
        sas:
          d.auth === 'sas_token'
            ? d.sas_source === 'keyvault_ref'
              ? { source: 'keyvault_ref', ref: d.sas_ref }
              : { source: 'stored', value: `sv=2025-01-05&sr=c&sp=${d.sas_permissions}&se=${d.sas_expires_at}&sig=x` }
            : undefined,
        secret_key: d.kind === 's3' ? { source: d.secret_key_source === 'stored' ? 'stored' : 'keyvault_ref', ref: d.secret_key_ref, value: d.secret_key_source === 'stored' ? 'stored-secret' : undefined } : undefined,
      });
      d.last_test = t;
      d.last_test_at = new Date().toISOString();
      d.last_test_ok = t.ok;
      return ok(t);
    },
  ],
  [
    'POST',
    '/destinations',
    async (r) => {
      if (!perms().admin_global) return forbidden();
      const b: DestinationInput = { kind: 'azure_blob', ...r.body };
      const v = validateDest(b);
      if (v) return v;
      if (db.destinations.some((x) => x.name === b.name)) return { status: 409, body: { error: `a destination named ${b.name} already exists` } };
      await sleep(700);
      const t = destTest(b);
      if (!t.ok) return { status: 422, body: { error: `destination test failed: ${t.error}`, fields: {}, test: t } };
      const d = { id: db.uuid(), jobs: 0, created_at: new Date().toISOString(), ...storeDest(b, emptyDest(b.kind!)), last_test_at: new Date().toISOString(), last_test_ok: true, last_test: t } as Destination;
      db.destinations.push(d);
      db.record('destination.created', 'destination', d.name, t.can_delete ? 'saved with warning: credential can delete' : 'test passed');
      return ok({ ...d, warnings: destWarnings(d, t) }, 201);
    },
  ],
  [
    'PATCH',
    '/destinations/:id',
    async (r, p) => {
      if (!perms().admin_global) return forbidden();
      const d = db.destinations.find((x) => x.id === p.id);
      if (!d) return notFound();
      if (r.body.kind && r.body.kind !== d.kind) return invalid('invalid destination', { kind: 'The kind of a destination cannot change.' });
      // Partial: absent fields keep their value; an absent secret keeps the stored one.
      const merged: DestinationInput = {
        ...d,
        ...r.body,
        kind: d.kind,
        sas:
          r.body.sas ??
          (d.auth === 'sas_token'
            ? d.sas_source === 'keyvault_ref'
              ? { source: 'keyvault_ref', ref: d.sas_ref }
              : { source: 'stored', value: `sv=2025-01-05&sr=c&sp=${d.sas_permissions}&se=${d.sas_expires_at}&sig=x` }
            : undefined),
        secret_key:
          r.body.secret_key ??
          (d.kind === 's3' ? { source: d.secret_key_source === 'stored' ? 'stored' : 'keyvault_ref', ref: d.secret_key_ref, value: d.secret_key_source === 'stored' ? 'stored-secret' : undefined } : undefined),
      };
      const v = validateDest(merged);
      if (v) return v;
      await sleep(700);
      const t = destTest(merged);
      if (!t.ok) return { status: 422, body: { error: `destination test failed: ${t.error}`, fields: {}, test: t } };
      Object.assign(d, storeDest(merged, d), { last_test: t, last_test_at: new Date().toISOString(), last_test_ok: true });
      db.record('destination.updated', 'destination', d.name, 'saved');
      return ok({ ...d, warnings: destWarnings(d, t) });
    },
  ],
  [
    'DELETE',
    '/destinations/:id',
    (_r, p) => {
      const d = db.destinations.find((x) => x.id === p.id);
      if (d && d.jobs > 0) return { status: 409, body: { error: `used by ${d.jobs} backup jobs; move them to another destination first` } };
      if (d && d.groups) return { status: 409, body: { error: `member of ${d.groups} destination group${d.groups === 1 ? '' : 's'}; remove it from the group first` } };
      if (d) db.destinations.splice(db.destinations.indexOf(d), 1);
      return { status: 204 };
    },
  ],

  // -------------------------------------------------------- destination groups
  ['GET', '/destination-groups', () => items(db.destinationGroups)],
  [
    'GET',
    '/destination-groups/:id',
    (_r, p) => {
      const g = db.destinationGroups.find((x) => x.id === p.id);
      return g ? ok(g) : notFound();
    },
  ],
  [
    'POST',
    '/destination-groups',
    (r) => {
      if (!perms().admin_global) return forbidden();
      const b = (r.body ?? {}) as DestinationGroupInput;
      const v = validateGroup(b);
      if (v) return v;
      const now = new Date().toISOString();
      const g: DestinationGroup = {
        id: db.uuid(),
        name: b.name!.trim(),
        description: (b.description ?? '').trim(),
        members: b.member_ids!.map((id) => db.destinations.find((d) => d.id === id)!).map((d) => ({ id: d.id, name: d.name, kind: d.kind })),
        jobs: 0,
        created_at: now,
        updated_at: now,
      };
      db.destinationGroups.push(g);
      syncGroupCounts();
      db.record('destination_group.created', 'destination_group', g.name, g.members.map((m) => m.name).join(' → '));
      return ok(g, 201);
    },
  ],
  [
    'PATCH',
    '/destination-groups/:id',
    (r, p) => {
      if (!perms().admin_global) return forbidden();
      const g = db.destinationGroups.find((x) => x.id === p.id);
      if (!g) return notFound();
      const b = (r.body ?? {}) as DestinationGroupInput;
      const v = validateGroup(b, g);
      if (v) return v;
      if (b.name !== undefined) g.name = b.name.trim();
      if (b.description !== undefined) g.description = b.description.trim();
      if (b.member_ids) g.members = b.member_ids.map((id) => db.destinations.find((d) => d.id === id)!).map((d) => ({ id: d.id, name: d.name, kind: d.kind }));
      g.updated_at = new Date().toISOString();
      for (const j of db.jobs) if (j.destination_group?.id === g.id) j.destination_group = { id: g.id, name: g.name, members: g.members.map((m) => m.name) };
      syncGroupCounts();
      db.record('destination_group.updated', 'destination_group', g.name, g.members.map((m) => m.name).join(' → '));
      return ok(g);
    },
  ],
  [
    'DELETE',
    '/destination-groups/:id',
    (_r, p) => {
      if (!perms().admin_global) return forbidden();
      const g = db.destinationGroups.find((x) => x.id === p.id);
      if (g && g.jobs > 0) return { status: 409, body: { error: `used by ${g.jobs} backup job${g.jobs === 1 ? '' : 's'}; move ${g.jobs === 1 ? 'it' : 'them'} to another destination or group first` } };
      if (g) {
        db.destinationGroups.splice(db.destinationGroups.indexOf(g), 1);
        syncGroupCounts();
        db.record('destination_group.deleted', 'destination_group', g.name, '');
      }
      return { status: 204 };
    },
  ],

  // -------------------------------------------------------- backups
  ['GET', '/backup/settings', () => ok({ ingest_enabled: !ingestOff() })],
  ['GET', '/backup/jobs', () => items(db.jobs)],
  [
    'GET',
    '/backup/jobs/:id',
    (_r, p) => {
      const j = db.jobs.find((x) => x.id === p.id);
      return j ? ok(j) : notFound();
    },
  ],
  [
    'POST',
    '/backup/jobs',
    (r) => {
      if (!perms().operate) return forbidden();
      const b = r.body as BackupJobInput;
      const t = db.targets.find((x) => x.id === b.target_id);
      if (!t) return invalid('invalid job', { target_id: 'Target not found.' });
      const refused = t.engine === 'clickhouse' ? clickHouseOptionErrors(b.engine_options) : null;
      if (refused) return refused;
      if (t.engine === 'vault') {
        const v = db.vaults.find((x) => x.target.id === t.id);
        if (!v || v.status !== 'configured') return invalid('vault not configured', { target_id: 'Configure this vault in Olympos first (Vaults > Configure): backups use its Olympos AppRole.' });
      } else if (!b.credential?.username) return invalid('invalid job', { username: 'Username is required.' });
      if (!!b.destination_id === !!b.destination_group_id) return invalid('invalid job', { destination_id: 'Pick a destination or a destination group (exactly one).' });
      const dest = db.destinations.find((d) => d.id === b.destination_id);
      const group = db.destinationGroups.find((g) => g.id === b.destination_group_id);
      if (b.destination_id && !dest) return invalid('invalid job', { destination_id: 'Pick a destination.' });
      if (b.destination_group_id && !group) return invalid('invalid job', { destination_group_id: 'Unknown destination group.' });
      const rt = applyRestoreTest(t.engine, null, b.timezone ?? 'UTC', b.restore_test);
      if ('fields' in rt) return invalid('invalid job', rt.fields);
      if (group) group.jobs++;
      const job: BackupJob = {
        id: db.uuid(),
        target: t,
        engine: t.engine,
        credential: b.credential ? { id: db.uuid(), source: b.credential.source, ref: b.credential.ref ?? '', username: b.credential.username } : null,
        destination: dest ? { id: dest.id, name: dest.name } : null,
        destination_group: group ? { id: group.id, name: group.name, members: group.members.map((m) => m.name) } : null,
        engine_options: b.engine_options ?? {},
        cron: b.cron ?? '0 2 * * *',
        timezone: b.timezone ?? 'UTC',
        retention: b.retention ?? { daily: 7, weekly: 4, monthly: 12 },
        enabled: !!b.enabled,
        paused_reason: '',
        notify_channel_id: b.notify_channel_id ?? null,
        notify_on_success: !!b.notify_on_success,
        target_rpo_seconds: b.target_rpo_seconds ?? null,
        effective_target_rpo_seconds: b.target_rpo_seconds ?? 36 * 3600,
        next_run_at: null,
        last_run: null,
        estimated_monthly_bytes: 3.1e9 * runsPerMonth(b.cron ?? '0 2 * * *'),
        estimated_monthly_cost: null,
        restore_test: rt.option,
        last_restore_test: null,
        created_at: new Date().toISOString(),
      };
      db.jobs.push(job);
      t.status = 'configured';
      db.record('backup.job_created', 'backup_job', t.service, 'created disabled');
      return ok(job, 201);
    },
  ],
  [
    'PATCH',
    '/backup/jobs/:id',
    (r, p) => {
      const j = db.jobs.find((x) => x.id === p.id);
      if (!j) return notFound();
      const b = r.body as BackupJobInput;
      // As the server: a stored credential that is sent needs its password
      // (the wizard leaves the credential out to keep the stored one).
      if (b.credential?.source === 'stored' && !b.credential.password) return invalid('invalid job', { 'credential.password': 'required' });
      const refused = j.engine === 'clickhouse' && b.engine_options ? clickHouseOptionErrors(b.engine_options) : null;
      if (refused) return refused;
      const rt = applyRestoreTest(j.engine, j.restore_test, b.timezone ?? j.timezone, b.restore_test);
      if ('fields' in rt) return invalid('invalid job', rt.fields);
      j.restore_test = rt.option;
      if (b.enabled !== undefined) {
        j.enabled = b.enabled;
        j.next_run_at = b.enabled ? (nextRuns(j.cron, 1, new Date(), j.timezone)[0] ?? null) : null;
      }
      if (b.cron) j.cron = b.cron;
      if (b.timezone) j.timezone = b.timezone;
      if (b.retention) j.retention = b.retention;
      if (b.destination_id && b.destination_group_id) return invalid('invalid job', { destination_id: 'Pick a destination or a destination group (exactly one).' });
      if (b.destination_id) {
        const d = db.destinations.find((x) => x.id === b.destination_id);
        if (!d) return invalid('invalid job', { destination_id: 'Pick a destination.' });
        const old = groupOf(j);
        if (old) old.jobs--;
        j.destination = { id: d.id, name: d.name };
        j.destination_group = null;
      }
      if (b.destination_group_id) {
        const g = db.destinationGroups.find((x) => x.id === b.destination_group_id);
        if (!g) return invalid('invalid job', { destination_group_id: 'Unknown destination group.' });
        const old = groupOf(j);
        if (old !== g) {
          if (old) old.jobs--;
          g.jobs++;
        }
        j.destination = null;
        j.destination_group = { id: g.id, name: g.name, members: g.members.map((m) => m.name) };
      }
      if (b.notify_channel_id !== undefined) j.notify_channel_id = b.notify_channel_id;
      if (b.notify_on_success !== undefined) j.notify_on_success = b.notify_on_success;
      if (b.target_rpo_seconds !== undefined) Object.assign(j, { target_rpo_seconds: b.target_rpo_seconds, effective_target_rpo_seconds: b.target_rpo_seconds ?? 36 * 3600 });
      if (b.engine_options) j.engine_options = b.engine_options;
      if (b.credential) j.credential = { id: j.credential?.id ?? db.uuid(), source: b.credential.source, ref: b.credential.ref ?? '', username: b.credential.username };
      db.record(b.enabled ? 'backup.job_enabled' : 'backup.job_updated', 'backup_job', j.target.service, '');
      return ok(j);
    },
  ],
  [
    'POST',
    '/backup/jobs/:id/run',
    (r, p) => {
      const j = db.jobs.find((x) => x.id === p.id);
      if (!j) return notFound();
      const trigger = r.body?.trigger === 'test' ? 'test' : 'manual';
      const run: BackupRun = {
        id: db.uuid(),
        job_id: j.id,
        target_service: j.target.service,
        cluster_name: j.target.cluster_name,
        engine: j.engine,
        trigger,
        status: 'queued',
        scheduled_for: null,
        tier: trigger === 'test' ? '' : 'daily',
        started_at: new Date().toISOString(),
        finished_at: null,
        bytes: 0,
        wire_bytes: 0,
        blob_path: '',
        sha256: '',
        error: '',
        destination_name: j.destination_group?.name ?? j.destination?.name,
        steps: [],
        method: j.engine_options?.method === 'native' ? 'native' : 'logical',
        objects: null,
      };
      db.runs.unshift(run);
      return ok(run, 202);
    },
  ],
  ['GET', '/audit/settings', () => ok(db.auditSettings)],
  [
    'PUT',
    '/audit/settings',
    (r) => {
      const id = r.body?.raw_destination_id ?? null;
      if (id === null) {
        db.auditSettings.raw_destination = null;
        return ok(db.auditSettings);
      }
      const d = db.destinations.find((x) => x.id === id);
      if (!d) return invalid('unknown destination', { raw_destination_id: 'no destination with this id' });
      db.auditSettings.raw_destination = { id: d.id, name: d.name, kind: d.kind };
      return ok(db.auditSettings);
    },
  ],
  [
    'GET',
    '/backup/self',
    (r) => {
      const copy = r.query.get('copy');
      selfBackup.destinations_last_success = selfLastSuccess();
      const last = selfBackup.runs.find((x) => !x.repair_of && (x.status === 'succeeded' || x.status === 'partial'));
      if (!copy || !last) return ok(selfBackup);
      const g = runRestore(last, 'docs/restore-olympos.md', copy);
      if (g && 'status' in g) return g;
      return ok({ ...selfBackup, restore: g });
    },
  ],
  [
    'PUT',
    '/backup/self',
    (r) => {
      if (r.body?.destination_id && r.body?.destination_group_id) return invalid('invalid self-backup', { destination_id: 'Choose a destination or a destination group, not both.' });
      const groupId = r.body?.destination_group_id ?? (r.body?.destination_id ? null : selfBackup.job?.destination_group_id);
      const g = groupId ? db.destinationGroups.find((x) => x.id === groupId) : undefined;
      if (groupId && !g) return invalid('invalid self-backup', { destination_group_id: 'Unknown destination group.' });
      const d = g ? undefined : db.destinations.find((x) => x.id === (r.body?.destination_id ?? selfBackup.job?.destination_id));
      if (!g && !d) return invalid('invalid self-backup', { destination_id: 'Choose where the Olympos database is backed up.' });
      selfBackup.configured = true;
      selfBackup.job = {
        id: selfBackup.job?.id ?? db.uuid(),
        destination_id: d?.id ?? null,
        destination_group_id: g?.id ?? null,
        destination_name: (g ?? d)!.name,
        cron: r.body?.cron ?? selfBackup.job?.cron ?? '30 2 * * *',
        timezone: r.body?.timezone ?? selfBackup.job?.timezone ?? 'UTC',
        retention: r.body?.retention ?? selfBackup.job?.retention ?? { daily: 7, weekly: 4, monthly: 12 },
        enabled: r.body?.enabled ?? true,
        notify_channel_id: null,
        created_at: selfBackup.job?.created_at ?? new Date().toISOString(),
      };
      selfBackup.destinations_last_success = selfLastSuccess();
      return ok(selfBackup);
    },
  ],
  [
    'POST',
    '/backup/self/run',
    () => {
      if (!selfBackup.job) return { status: 409, body: { error: 'choose a destination for the Olympos self-backup first' } };
      const now = new Date().toISOString();
      const g = selfBackup.job.destination_group_id ? db.destinationGroups.find((x) => x.id === selfBackup.job!.destination_group_id) : undefined;
      selfBackup.runs.unshift({
        id: db.uuid(),
        job_id: selfBackup.job.id,
        target_service: 'olympos-db',
        cluster_name: 'olympos',
        engine: 'postgresql',
        trigger: 'manual',
        status: 'succeeded',
        scheduled_for: null,
        tier: 'daily',
        started_at: now,
        finished_at: now,
        bytes: 4_812_331,
        wire_bytes: 4_812_331,
        blob_path: 'olympos/olympos/olympos/olympos-db/postgresql/x.zip',
        sha256: '',
        error: '',
        destination_name: selfBackup.job.destination_name,
        copies: g ? db.groupCopies(g, 4_812_331) : undefined,
        repair_of: null,
      });
      const guide = runRestore(selfBackup.runs[0], 'docs/restore-olympos.md', null);
      selfBackup.restore = guide && !('status' in guide) ? guide : null;
      return ok({ run_id: selfBackup.runs[0].id }, 202);
    },
  ],
  [
    'GET',
    '/backup/runs',
    (r) => {
      const job = r.query.get('job_id');
      const st = r.query.get('status');
      return items(
        db.runs
          .filter((x) => (!job || x.job_id === job) && (!st || x.status === st))
          .map((x) => runFor(x.id)!)
          .slice(0, Number(r.query.get('limit') ?? 50)),
      );
    },
  ],
  [
    'GET',
    '/backup/runs/:id',
    (r, p) => {
      const x = runFor(p.id);
      if (!x) return notFound();
      const restorable = (x.status === 'succeeded' || x.status === 'partial') && x.trigger !== 'test';
      const restore = restorable ? runRestore(x, 'docs/restore.md#postgresql', r.query.get('copy')) : null;
      if (restore && 'status' in restore) return restore;
      // a native copy is the run's directory: no commands to restore it by hand
      if (restore && x.method === 'native') restore.steps = [];
      // a partial run with a repair queued: when it starts
      const waiting = x.status === 'partial' ? db.runs.filter((y) => y.repair_of === x.id && y.status === 'queued' && y.not_before).map((y) => y.not_before!) : [];
      return ok({ ...x, restore, next_repair_at: waiting.sort()[0] ?? null });
    },
  ],
  [
    'POST',
    '/backup/test-connection',
    async (r) => {
      await sleep(1100);
      const c = r.body?.credential ?? {};
      if (!c.username) return invalid('invalid credential', { username: 'Username is required.' });
      if (c.source === 'keyvault_ref' && !/^kv:\/\/[^/]+\/[^/]+$/.test(c.ref ?? '')) return invalid('invalid credential', { ref: 'Use kv://<vault>/<secret>.' });
      if (c.source === 'stored' && !c.password) return invalid('invalid credential', { password: 'Enter the password.' });
      const t = db.targets.find((x) => x.id === r.body?.target_id);
      if (c.username === 'nobody') return ok({ ok: false, server_version: '', tls: !!t?.tls_ok, privileges: [], databases: [], error: 'password authentication failed for user "nobody"', error_kind: 'auth' });
      if (c.username === 'untrusted')
        return ok({ ok: false, server_version: '', tls: true, privileges: [], databases: [], error: "connect: tls: failed to verify certificate: x509: certificate signed by unknown authority", error_kind: 'tls' });
      return ok({
        ok: true,
        server_version: t?.detected_version ?? '16.4',
        tls: !!t?.tls_ok,
        privileges: [
          { name: 'connect', ok: true, detail: 'SELECT 1 ok in 84 ms' },
          { name: 'pg_read_all_data', ok: true, detail: 'role has pg_read_all_data' },
          { name: 'globals', ok: true, detail: 'can read pg_roles for pg_dumpall --globals-only' },
        ],
        databases: ['orders', 'orders_archive', 'postgres'],
        error: '',
      });
    },
  ],
  [
    'GET',
    '/backup/schedule-preview',
    (r) => {
      const cron = r.query.get('cron') ?? '';
      try {
        return ok({ next: nextRuns(cron, Number(r.query.get('count') ?? 5), new Date(), r.query.get('timezone') ?? 'UTC'), description: describeCron(cron) });
      } catch (e) {
        return invalid('invalid cron', { cron: (e as Error).message });
      }
    },
  ],

  // -------------------------------------------------------- vaults
  ['GET', '/vaults', () => items(db.vaults.map(vaultView))],
  [
    'GET',
    '/vaults/search',
    async (r) => {
      await sleep(150);
      const q = (r.query.get('q') ?? '').trim().toLowerCase();
      if (q.length < 2) return invalid('invalid query', { q: 'Type at least 2 characters.' });
      const hits: unknown[] = [];
      const base = (v: Vault) => ({ vault_id: v.id, vault_name: v.target.service, provider: v.provider, cluster_id: v.target.cluster_id, cluster_name: v.target.cluster_name, namespace: v.target.namespace, environment: v.environment });
      for (const v of db.vaults) {
        const labels = Object.entries(v.cluster_labels ?? {})
          .map(([k, x]) => `${k}=${x}`)
          .join(' ');
        const hay = `${v.target.service} ${v.target.cluster_name} ${v.target.namespace} ${v.provider === 'openbao' ? 'openbao' : 'hashicorp vault'} ${labels}`.toLowerCase();
        if (hay.includes(q)) hits.push({ match: 'vault', ...base(v) });
      }
      for (const v of db.vaults) {
        for (const sm of db.summaries(v.id)) {
          if (`${sm.mount}${sm.path}`.toLowerCase().includes(q)) hits.push({ match: 'path', ...base(v), mount: sm.mount, path: sm.path, keys: sm.keys });
        }
      }
      return items(hits.slice(0, 50));
    },
  ],
  [
    'GET',
    '/vaults/:id',
    (_r, p) => {
      const v = db.vaults.find((x) => x.id === p.id);
      return v ? ok(vaultView(v)) : notFound();
    },
  ],
  [
    'POST',
    '/vaults/:id/inspect',
    async (r, p) => {
      await sleep(800);
      const tok = String(r.body?.root_token ?? '');
      const vi = db.vaults.find((x) => x.id === p.id);
      if (vi && vi.target.tls_ok === false) {
        const c = db.clusters.find((x) => x.id === vi.target.cluster_id);
        return {
          status: 502,
          body: {
            error: `could not reach ${vi.provider === 'openbao' ? 'OpenBao' : 'Vault'} at ${vi.target.service}.${vi.target.namespace}.svc:${vi.target.port}: the listener answered plain HTTP to an HTTPS request.\nTLS is required for vaults: the root token and secret values would otherwise cross the agent in clear.\nTo fix it, either:\n  - enable TLS on the listener (listener "tcp" { tls_cert_file / tls_key_file }) and set olympos.io/tls-server-name on the Service, or\n  - switch the transfer mode of cluster ${c?.name ?? vi.target.cluster_name} to compressed (Settings > Clusters).`,
          },
        };
      }
      if (!/^(hvs\.|s\.)/.test(tok) || tok.length < 10) return invalid('token rejected', { root_token: 'Vault rejected this token (permission denied). Paste a root token or one with sys and auth admin rights.' });
      return ok({
        version: '1.17.6',
        sealed: false,
        mounts: [
          { path: 'kv/', version: 2, managed: false, description: 'apps' },
          { path: 'apps/', version: 2, managed: false, description: '' },
          { path: 'legacy/', version: 1, managed: false, description: 'old integrations' },
        ],
      });
    },
  ],
  [
    'POST',
    '/vaults/:id/configure',
    async (r, p) => {
      await sleep(1200);
      if (!perms().admin) return forbidden();
      const v = db.vaults.find((x) => x.id === p.id);
      if (!v) return notFound();
      if (!r.body?.mounts?.length) return invalid('invalid configure', { mounts: 'Select at least one KV v2 mount.' });
      Object.assign(v, {
        status: 'configured',
        configured_at: new Date().toISOString(),
        configured_by_name: 'yigit@contoso.com',
        last_index_at: new Date().toISOString(),
        kv_mounts: [...(r.body.mounts as string[]).map((m) => ({ path: m, version: 2, managed: true, description: '' })), { path: 'legacy/', version: 1, managed: false, description: '' }],
      });
      db.secrets[v.id] = [];
      db.record('vault.configured', 'vault', v.target.service, `AppRole olympos created · mounts ${(r.body.mounts as string[]).join(', ')}`);
      return ok(v);
    },
  ],
  ['POST', '/vaults/:id/refresh', () => ({ status: 202 })],
  [
    'GET',
    '/vaults/:id/tree',
    (r, p) => {
      const m = r.query.get('mount');
      return items(db.summaries(p.id).filter((s) => !m || s.mount === m));
    },
  ],
  ['GET', '/vaults/:id/secrets', (r, p) => secretsPage(p.id, r.query)],
  [
    'GET',
    '/vaults/:id/secrets/*',
    (r, p) => {
      const s = (db.secrets[p.id] ?? []).find((x) => x.path === p['*'] && x.mount === r.query.get('mount'));
      return s ? ok(secretView(p.id, s)) : notFound();
    },
  ],
  [
    'GET',
    '/change-requests',
    (r) => {
      const meOid = db.people.yigit.object_id;
      const status = r.query.get('status');
      let list = db.changeRequests;
      if (r.query.get('mine') === 'true') list = list.filter((c) => c.maker.object_id === meOid);
      if (r.query.get('waiting_for_me') === 'true') list = perms().vault_approve ? list.filter((c) => c.maker.object_id !== meOid && c.status === 'pending') : [];
      if (status) list = list.filter((c) => c.status === status);
      const vid = r.query.get('vault_id');
      if (vid) list = list.filter((c) => c.vault.id === vid);
      return items(list.map((c) => withPerms(c)));
    },
  ],
  [
    'GET',
    '/change-requests/:id',
    (_r, p) => {
      const c = db.changeRequests.find((x) => x.id === p.id);
      return c ? ok(withPerms(c, true)) : notFound();
    },
  ],
  [
    'POST',
    '/change-requests/preflight',
    (r) => {
      const d = draftOf(r.body as ChangeRequestInput, false);
      if ('res' in d) return d.res;
      return ok(d.pre);
    },
  ],
  [
    'POST',
    '/change-requests',
    (r) => {
      const b = r.body as ChangeRequestInput;
      const d = draftOf(b, true);
      if ('res' in d) return d.res;
      const { v, pre } = d;
      // the refusals of the server, in its order
      const open = pre.checks.find((c) => c.id === 'open_request')!;
      if (!open.ok) return refusal(409, 'path_locked', 'Another change request is open on this secret', { open_request_id: open.open_request_id });
      const base = pre.checks.find((c) => c.id === 'base_version')!;
      if (!base.ok) return refusal(409, 'base_version_moved', base.message, { current_version: base.current_version, changed_by: base.changed_by });
      const approvers = pre.checks.find((c) => c.id === 'eligible_approvers')!;
      if (!approvers.ok) return refusal(422, 'no_eligible_approvers', approvers.message);
      if (pre.environment.treated_as_production && b.production_confirmed !== true) return refusal(422, 'production_confirmation_required', 'Confirm that you are changing a production secret');
      const reuse = pre.checks.find((c) => c.id === 'reuse')!;
      if (!reuse.ok && b.reuse_acknowledged !== true) return refusal(422, 'reuse_not_acknowledged', reuse.message, { keys: pre.items.filter((i) => i.reused).map((i) => i.key) });
      const first = b.items[0];
      const c: ChangeRequest = {
        id: db.uuid(),
        number: db.nextCrNumber(),
        vault: { id: v.id, name: `${v.target.namespace}/${v.target.service}`, cluster_name: v.target.cluster_name, provider: v.provider, version: v.version },
        maker: db.people.yigit,
        checker: null,
        justification: b.justification,
        status: 'pending',
        created_at: new Date().toISOString(),
        expires_at: pre.expires_at,
        decided_at: null,
        decision_comment: '',
        applied_at: null,
        failure: '',
        can_approve: false,
        approve_disabled_reason: 'You opened this request. Another approver must decide.',
        can_cancel: true,
        mount: first.mount,
        path: first.path,
        environment: pre.environment,
        production_confirmed: pre.environment.treated_as_production,
        // for the deciders: new values equal to a value applied on the same key before
        reuse_warnings: pre.items.filter((i) => i.reused).map((i) => ({ key: i.key, version: d.reuseVersions[i.key] ?? 0 })),
        // Values are reduced to a fingerprint immediately and never stored by the mock.
        items: b.items.map((it) => ({
          id: db.uuid(),
          mount: it.mount,
          path: it.path,
          key: it.key ?? null,
          op: it.op,
          base_version: it.base_version ?? 0,
          versions: it.versions ?? [],
          fingerprint: it.value ? fingerprint(it.value) : '',
        })),
        events: [{ at: new Date().toISOString(), kind: 'opened', actor_name: 'yigit@contoso.com', details: {} }],
        eligible_approvers: pre.eligible_approvers.length,
      };
      db.changeRequests.unshift(c);
      db.record('cr.opened', 'change_request', c.number ?? c.id, b.items.map((i) => `${i.op} ${i.key ?? i.path}`).join(', '));
      return ok(withPerms(c), 201);
    },
  ],
  ['POST', '/change-requests/:id/approve', (r, p) => decide(p.id, 'approve', r.body?.comment ?? '')],
  ['POST', '/change-requests/:id/reject', (r, p) => decide(p.id, 'reject', r.body?.comment ?? '')],
  [
    'POST',
    '/change-requests/:id/cancel',
    (_r, p) => {
      const c = db.changeRequests.find((x) => x.id === p.id);
      if (!c) return notFound();
      c.status = 'cancelled';
      c.events.push({ at: new Date().toISOString(), kind: 'cancelled', actor_name: 'yigit@contoso.com', details: {} });
      return ok(withPerms(c));
    },
  ],

  // -------------------------------------------------------- restores
  [
    'GET',
    '/restores',
    (r) => {
      const meOid = db.people.yigit.object_id;
      let list = db.restoreRequests.map(restoreView);
      if (r.query.get('mine') === 'true') list = list.filter((x) => x.maker.object_id === meOid);
      if (r.query.get('waiting_for_me') === 'true') list = list.filter((x) => x.status === 'pending' && x.can_approve);
      const st = r.query.get('status');
      if (st) list = list.filter((x) => x.status === st);
      const run = r.query.get('run_id');
      if (run) list = list.filter((x) => x.source.run_id === run);
      return items(list.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)));
    },
  ],
  [
    'GET',
    '/restores/:id',
    (_r, p) => {
      const x = db.restoreRequests.find((y) => y.id === p.id);
      return x ? ok(restoreView(x)) : notFound();
    },
  ],
  [
    'POST',
    '/restores/check',
    async (r) => {
      await sleep(600);
      const e = evaluateRestore(r.body as RestoreInput, false);
      return 'err' in e ? e.err : ok(e.res);
    },
  ],
  [
    'POST',
    '/restores',
    async (r) => {
      await sleep(500);
      const b = r.body as RestoreInput;
      const e = evaluateRestore(b, true);
      if ('err' in e) return e.err;
      if (!e.res.ok) return invalid(e.res.error ?? 'invalid restore request', e.res.fields ?? {});
      const t = db.targets.find((x) => x.id === b.target_id)!;
      if (db.restoreRequests.some((x) => x.target.id === t.id && (x.status === 'approved' || x.status === 'running')) && b.break_glass)
        return { status: 409, body: { error: 'another restore into this target is approved or running; try again when it has ended' } };
      const now = new Date().toISOString();
      const run = db.runs.find((x) => x.id === b.run_id)!;
      const rq: RestoreRequest = {
        id: db.uuid(),
        status: b.break_glass ? 'approved' : 'pending',
        engine: e.res.engine,
        source: db.restoreSource(run.id, e.res.copy_destination_id ?? db.destinations[0].id, e.res.copy_run_id ?? run.id),
        target: db.restoreTargetRef(t),
        databases: e.res.databases ?? [],
        options: e.res.options,
        // only the public part: the mock never keeps a password or a token
        credential: b.credential ? { source: b.credential.source, ref: b.credential.source === 'keyvault_ref' ? b.credential.ref : undefined, username: b.credential.username } : null,
        has_vault_token: !!b.vault_token,
        maker: db.people.yigit,
        checker: null,
        justification: b.justification.trim(),
        break_glass: !!b.break_glass,
        created_at: now,
        expires_at: new Date(Date.now() + 72 * 3600_000).toISOString(),
        decided_at: b.break_glass ? now : null,
        decision_comment: '',
        approved_expires_at: b.break_glass ? new Date(Date.now() + 24 * 3600_000).toISOString() : null,
        started_at: null,
        finished_at: null,
        progress: {},
        result: {},
        error: '',
        can_approve: false,
        approve_disabled_reason: '',
        can_cancel: false,
      };
      db.restoreRequests.unshift(rq);
      db.record(b.break_glass ? 'restore.break_glass' : 'restore.requested', 'restore_request', rq.id, `${run.target_service} → ${t.service}`);
      return ok(restoreView(rq), 201);
    },
  ],
  [
    'POST',
    '/restores/:id/approve',
    (r, p) => {
      const x = db.restoreRequests.find((y) => y.id === p.id);
      if (!x) return notFound();
      const v = restoreView(x);
      if (!v.can_approve) return { status: x.status === 'pending' ? 403 : 409, body: { error: v.approve_disabled_reason } };
      Object.assign(x, { status: 'approved', checker: db.people.yigit, decided_at: new Date().toISOString(), decision_comment: String(r.body?.comment ?? '').trim(), approved_expires_at: new Date(Date.now() + 24 * 3600_000).toISOString() });
      db.record('restore.approved', 'restore_request', x.id, `${x.source.service} → ${x.target.service}`);
      return ok(restoreView(x));
    },
  ],
  [
    'POST',
    '/restores/:id/reject',
    (r, p) => {
      const x = db.restoreRequests.find((y) => y.id === p.id);
      if (!x) return notFound();
      const v = restoreView(x);
      if (!v.can_approve) return { status: x.status === 'pending' ? 403 : 409, body: { error: v.approve_disabled_reason } };
      const comment = String(r.body?.comment ?? '').trim();
      if (!comment) return invalid('a comment is required to reject', { comment: 'required' });
      Object.assign(x, { checker: db.people.yigit, decided_at: new Date().toISOString(), decision_comment: comment });
      endRestore(x, 'rejected');
      db.record('restore.rejected', 'restore_request', x.id, comment);
      return ok(restoreView(x));
    },
  ],
  [
    'POST',
    '/restores/:id/cancel',
    (_r, p) => {
      const x = db.restoreRequests.find((y) => y.id === p.id);
      if (!x) return notFound();
      if (!restoreView(x).can_cancel) return { status: 409, body: { error: `This restore request is ${x.status}` } };
      x.decided_at = x.decided_at ?? new Date().toISOString();
      endRestore(x, 'cancelled');
      db.record('restore.cancelled', 'restore_request', x.id, `${x.source.service} → ${x.target.service}`);
      return ok(restoreView(x));
    },
  ],

  // -------------------------------------------------------- audit
  ['GET', '/audit/schedules', () => items(db.auditSchedules)],
  [
    'POST',
    '/audit/schedules',
    (r) => {
      if (!perms().operate) return forbidden();
      const s = {
        id: db.uuid(),
        tool: r.body.tool,
        frameworks: r.body.frameworks ?? [],
        scope_selector: r.body.scope_selector || 'all',
        cron: r.body.cron,
        timezone: r.body.timezone ?? 'UTC',
        enabled: r.body.enabled ?? true,
        notify_channel_id: r.body.notify_channel_id ?? null,
        next_run_at: nextRuns(r.body.cron, 1)[0] ?? null,
        clusters: 7,
        last_run: null,
      };
      db.auditSchedules.push(s);
      return ok(s, 201);
    },
  ],
  [
    'PATCH',
    '/audit/schedules/:id',
    (r, p) => {
      const s = db.auditSchedules.find((x) => x.id === p.id);
      if (!s) return notFound();
      Object.assign(s, r.body);
      return ok(s);
    },
  ],
  [
    'DELETE',
    '/audit/schedules/:id',
    (_r, p) => {
      if (!perms().operate) return forbidden();
      const i = db.auditSchedules.findIndex((x) => x.id === p.id);
      if (i < 0) return notFound();
      db.auditSchedules.splice(i, 1);
      return { status: 204 };
    },
  ],
  [
    'POST',
    '/audit/schedules/:id/run',
    (_r, p) => {
      const s = db.auditSchedules.find((x) => x.id === p.id);
      if (!s) return notFound();
      const run = {
        id: db.uuid(),
        schedule_id: s.id,
        tool: s.tool,
        cluster_id: '',
        cluster_name: 'all clusters',
        status: 'queued' as const,
        started_at: null,
        finished_at: null,
        score: null,
        new_findings: 0,
        resolved_findings: 0,
        error: '',
      };
      db.auditRuns.unshift(run);
      return ok({ items: [run] }, 202);
    },
  ],
  [
    'GET',
    '/audit/runs/:id',
    (_r, p) => {
      const x = db.auditRuns.find((y) => y.id === p.id);
      return x ? ok(x) : notFound();
    },
  ],
  // -------------------------------------------------------- security
  ['POST', '/images/scan', () => (noImages() ? { status: 409, body: { error: 'No running images to scan yet. Add a cluster first; its agent reports running images within a minute.' } } : { status: 202 })],
  [
    'POST',
    '/images/:digest/scan',
    (_r, p) => {
      if (!perms().operate) return forbidden();
      const i = db.images.find((x) => x.digest === decodeURIComponent(p.digest));
      if (!i) return notFound();
      const before = i.scan_status;
      Object.assign(i, { scan_status: 'scanning', next_retry_at: null });
      setTimeout(() => {
        if (before === 'unavailable') Object.assign(i, { scan_status: 'unavailable', scan_attempts: (i.scan_attempts ?? 0) + 1 });
        else if (before === 'missing_credential') Object.assign(i, { scan_status: 'missing_credential' });
        else Object.assign(i, { scan_status: 'scanned', scan_error: '', scan_attempts: 0, next_retry_at: null, last_scanned_at: new Date().toISOString() });
      }, 2500);
      return { status: 202 };
    },
  ],
  ['GET', '/registries', () => ok({ items: db.registries, unmatched: db.unmatched })],
  [
    'POST',
    '/registries',
    (r) => {
      if (!perms().admin_global) return forbidden();
      const b = r.body as RegistryInput;
      if (!b.host_pattern) return invalid('invalid registry', { host_pattern: 'Enter a host or host/path pattern, e.g. harbor.example.com/team/*' });
      if (b.password?.source === 'keyvault_ref' && !/^kv:\/\/[^/]+\/[^/]+$/.test(b.password.ref ?? '')) return invalid('invalid registry', { ref: 'Use kv://<vault>/<secret>.' });
      const reg = {
        id: db.uuid(),
        host_pattern: b.host_pattern,
        username: b.username ?? '',
        credential_source: (b.password?.source ?? '') as never,
        credential_ref: b.password?.ref ?? '',
        images: 4,
        created_at: new Date().toISOString(),
      };
      db.registries.push(reg);
      db.unmatched.splice(0, db.unmatched.length, ...db.unmatched.filter((u) => !b.host_pattern.startsWith(u.host)));
      db.record('registry.created', 'registry', reg.host_pattern, '');
      return ok(reg, 201);
    },
  ],
  [
    'DELETE',
    '/registries/:id',
    (_r, p) => {
      const i = db.registries.findIndex((x) => x.id === p.id);
      if (i >= 0) db.registries.splice(i, 1);
      return { status: 204 };
    },
  ],
  [
    'POST',
    '/registries/test',
    async (r) => {
      await sleep(700);
      return ok(r.body?.username ? { ok: true, error: '' } : { ok: false, error: 'registry answered 401 Unauthorized for anonymous pull' });
    },
  ],
];

// ------------------------------------------------------------ Vaults v2 helpers
/** The vault with its open requests counted (pending, approved or applying). */
function vaultView(v: Vault): Vault {
  return { ...v, waiting: db.changeRequests.filter((c) => c.vault.id === v.id && isOpen(c)).length };
}
const isOpen = (c: ChangeRequest) => c.status === 'pending' || c.status === 'approved' || c.status === 'applying';
const openRequestOn = (vaultId: string, mount: string, path: string) => db.changeRequests.find((c) => c.vault.id === vaultId && c.mount === mount && c.path === path && isOpen(c));

/** The secret detail with the open request of its path. */
function secretView(vaultId: string, s: SecretDetail): SecretDetail {
  const open = openRequestOn(vaultId, s.mount, s.path);
  return { ...s, pending_change_requests: open ? 1 : 0, open_request_id: open?.id ?? null };
}

const SECRET_STATUSES = ['waiting', 'drift', 'never_changed'];
const WRITER_KINDS: Writer['kind'][] = ['imported', 'olympos', 'outside'];
const STATUS_RANK = ['waiting', 'drift', 'never_changed', ''];
const rfc3339 = /^\d{4}-\d{2}-\d{2}([T ].*)?$/;

/** GET /vaults/{id}/secrets: filter, sort and page the vault's secrets as the server does (docs/openapi.yaml). */
function secretsPage(vaultId: string, q: URLSearchParams): MockRes {
  const v = db.vaults.find((x) => x.id === vaultId);
  if (!v) return notFound();
  const f: Record<string, string> = {};
  const num = (name: string, dflt: number) => (q.has(name) ? Number(q.get(name)) : dflt);
  const mountParam = q.get('mount')?.trim() ?? '';
  if (mountParam && !/^[A-Za-z0-9_.\-/]+$/.test(mountParam)) f.mount = 'not a valid mount name';
  const status = q.get('status') ?? '';
  if (status && !SECRET_STATUSES.includes(status)) f.status = 'must be one of waiting, drift, never_changed';
  const sort = q.get('sort') || 'changed';
  if (!['path', 'keys', 'version', 'changed', 'written_by', 'status'].includes(sort)) f.sort = 'must be one of path, keys, version, changed, written_by, status';
  const order = q.get('order') || 'desc';
  if (order !== 'asc' && order !== 'desc') f.order = 'must be asc or desc';
  const page = num('page', 1);
  if (!Number.isInteger(page) || page < 1 || page > 100000) f.page = 'must be a whole number from 1 to 100000';
  const perPage = num('per_page', 25);
  if (![10, 25, 50, 100].includes(perPage)) f.per_page = 'must be 10, 25, 50 or 100';
  const time = (name: string) => {
    const raw = q.get(name);
    if (!raw) return null;
    const t = rfc3339.test(raw) ? Date.parse(raw) : NaN;
    if (Number.isNaN(t)) f[name] = 'must be an RFC 3339 time or YYYY-MM-DD';
    return t;
  };
  const after = time('changed_after');
  const before = time('changed_before');
  if (Object.keys(f).length) return invalid('invalid parameters', f);

  type Row = { row: SecretRow; keyNames: string[]; waiting: boolean; drift: boolean; never: boolean; at: number | null };
  const all: Row[] = (db.secrets[vaultId] ?? []).map((s) => {
    const open = openRequestOn(vaultId, s.mount, s.path);
    const waiting = !!open;
    const drift = !s.managed;
    const never = s.current_version <= s.baseline_version;
    const row: SecretRow = {
      mount: s.mount,
      path: s.path,
      keys: s.keys.length,
      version: s.current_version,
      changed_at: s.updated_time,
      written_by: s.written_by,
      status: waiting ? 'waiting' : drift ? 'drift' : never ? 'never_changed' : '',
      open_request_id: open?.id ?? null,
    };
    return { row, keyNames: s.keys, waiting, drift, never, at: s.updated_time ? Date.parse(s.updated_time) : null };
  });

  // counts and folders: the whole vault, or the chosen mount; no other filter
  const mount = mountParam ? (mountParam.endsWith('/') ? mountParam : mountParam + '/') : '';
  const scope = mount ? all.filter((x) => x.row.mount === mount) : all;
  const cutoff = Date.now() - 180 * 86400_000;
  const counts = { waiting: scope.filter((x) => x.waiting).length, drift: scope.filter((x) => x.drift).length, not_changed_180d: scope.filter((x) => x.at !== null && x.at < cutoff).length };
  const folderSet = new Set<string>();
  for (const x of scope) {
    const parts = x.row.path.split('/');
    for (let i = 1; i < parts.length; i++) folderSet.add(parts.slice(0, i).join('/') + '/');
  }
  const allFolders = [...folderSet].sort();

  const needle = (q.get('q') ?? '').trim().toLowerCase();
  const folder = (q.get('folder') ?? '').replace(/^\/+|\/+$/g, '');
  let list = scope.filter((x) => {
    if (needle && !`${x.row.mount}${x.row.path}`.toLowerCase().includes(needle) && !x.keyNames.some((k) => k.toLowerCase().includes(needle))) return false;
    if (folder && !x.row.path.startsWith(folder + '/')) return false;
    if (status === 'waiting' && !x.waiting) return false;
    if (status === 'drift' && !x.drift) return false;
    if (status === 'never_changed' && !x.never) return false;
    if (after !== null && (x.at === null || x.at < after)) return false;
    if (before !== null && (x.at === null || x.at >= before)) return false;
    return true;
  });

  const dir = order === 'asc' ? 1 : -1;
  const tie = (a: Row, b: Row) => (a.row.mount < b.row.mount ? -1 : a.row.mount > b.row.mount ? 1 : a.row.path < b.row.path ? -1 : a.row.path > b.row.path ? 1 : 0);
  const cmp = (a: Row, b: Row): number => {
    switch (sort) {
      case 'keys':
        return (a.row.keys - b.row.keys) * dir;
      case 'version':
        return (a.row.version - b.row.version) * dir;
      case 'changed':
        // secrets without an updated time are last in both orders
        if (a.at === null || b.at === null) return a.at === b.at ? 0 : a.at === null ? 1 : -1;
        return (a.at - b.at) * dir;
      case 'written_by': {
        const k = WRITER_KINDS.indexOf(a.row.written_by.kind) - WRITER_KINDS.indexOf(b.row.written_by.kind);
        if (k) return k * dir;
        const an = (a.row.written_by.maker ?? '').toLowerCase();
        const bn = (b.row.written_by.maker ?? '').toLowerCase();
        return (an < bn ? -1 : an > bn ? 1 : 0) * dir;
      }
      case 'status':
        return (STATUS_RANK.indexOf(a.row.status) - STATUS_RANK.indexOf(b.row.status)) * dir;
      default:
        return (tie(a, b)) * dir;
    }
  };
  list = [...list].sort((a, b) => cmp(a, b) || tie(a, b));

  const body: SecretsPage = {
    items: list.slice((page - 1) * perPage, page * perPage).map((x) => x.row),
    total: list.length,
    page,
    per_page: perPage,
    counts,
    folders: allFolders.slice(0, 500),
    folders_truncated: allFolders.length > 500,
  };
  return ok(body);
}

const APPROVER_PEOPLE = [db.people.mert, db.people.selin];
/** Who could approve a request on this vault: two people, nobody on db.noApproversVault (to try no_eligible_approvers). */
function eligibleApprovers(v: Vault) {
  if (v.id === db.noApproversVault.id) return [];
  return APPROVER_PEOPLE.map((p) => ({ id: p.id, name: p.display_name })).sort((a, b) => a.name.localeCompare(b.name));
}
const refusal = (status: number, code: ChangeRequestRefusal['code'], error: string, extra: Partial<ChangeRequestRefusal> = {}): MockRes => ({
  status,
  body: { error, code, ...Object.fromEntries(Object.entries(extra).filter(([, x]) => x !== undefined)) },
});

/** Validates a create or preflight body, then runs the checks (the same ones, nothing stored). */
function draftOf(b: ChangeRequestInput, create: boolean): { res: MockRes } | { v: Vault; pre: Preflight; reuseVersions: Record<string, number> } {
  if (!perms().vault_make) return { res: forbidden() };
  const v = db.vaults.find((x) => x.id === b?.vault_id);
  if (!v) return { res: notFound() };
  if (create && (!b.justification || b.justification.trim().length < 10)) return { res: invalid('invalid change request', { justification: 'Explain why in at least 10 characters (ticket numbers help the approver).' }) };
  const its = b.items ?? [];
  if (!its.length) return { res: invalid('invalid change request', { items: 'Add at least one change.' }) };
  if (its.some((i) => i.mount !== its[0].mount || i.path !== its[0].path)) return { res: invalid('invalid change request', { items: 'a change request changes one secret path' }) };
  if (its.some((i) => i.op === 'destroy_history') && its.length > 1) return { res: invalid('invalid change request', { items: 'destroy_history must be the only item of its request' }) };
  const missing = its.findIndex((i) => (i.op === 'create' || i.op === 'replace') && !i.value);
  if (missing >= 0) return { res: invalid('invalid change request', { [`items.${missing}.value`]: 'required for create and replace' }) };
  if (v.status !== 'configured') return { res: { status: 409, body: { error: 'vault not configured' } } };

  const { mount, path } = its[0];
  const s = (db.secrets[v.id] ?? []).find((x) => x.mount === mount && x.path === path);
  const current = s?.current_version ?? 0;
  const base = its[0].base_version ?? 0;
  const destroy = its[0].op === 'destroy_history';

  const checks: PreflightCheck[] = [];
  const changedBy = (() => {
    const w = s?.versions[current - 1]?.written_by;
    return w?.kind === 'olympos' && w.maker ? (w.approver ? `${w.maker} → ${w.approver}` : w.maker) : 'outside Olympos';
  })();
  if (destroy) checks.push({ id: 'base_version', ok: true, blocking: true, message: 'Destroying old versions does not depend on the current version' });
  else if (current === base) checks.push({ id: 'base_version', ok: true, blocking: true, current_version: current, message: `Secret is still at v${current}` });
  else if (current === 0) checks.push({ id: 'base_version', ok: false, blocking: true, current_version: 0, message: 'The secret no longer exists; review your draft again' });
  else checks.push({ id: 'base_version', ok: false, blocking: true, current_version: current, changed_by: changedBy, message: `Changed to v${current} by ${changedBy}, review your draft again` });

  const open = openRequestOn(v.id, mount, path);
  checks.push(open ? { id: 'open_request', ok: false, blocking: true, open_request_id: open.id, message: `CR-${open.id.slice(0, 8)} is open on this secret` } : { id: 'open_request', ok: true, blocking: true, message: 'No other open request on this secret' });

  const approvers = eligibleApprovers(v);
  checks.push({
    id: 'eligible_approvers',
    ok: approvers.length > 0,
    blocking: true,
    message: approvers.length === 0 ? "Nobody else can approve this request. An admin can grant vault-approver on this vault's cluster." : approvers.length === 1 ? '1 person can approve' : `${approvers.length} people can approve`,
  });

  const reuseVersions: Record<string, number> = {};
  const items = its.map((i) => {
    const fp = i.value && (i.op === 'create' || i.op === 'replace') ? fingerprint(i.value) : '';
    const hit = fp ? (db.ownFingerprints[`${v.id}|${mount}|${path}|${i.key}`] ?? []).find((o) => o.fingerprint === fp) : undefined;
    const reused = !!hit;
    if (hit) reuseVersions[i.key ?? ''] = hit.version;
    return { key: i.key ?? '', op: i.op, fingerprint: fp, reused };
  });
  const reusedKeys = items.filter((i) => i.reused).map((i) => i.key);
  checks.push(reusedKeys.length ? { id: 'reuse', ok: false, blocking: false, message: `The new value of ${reusedKeys.join(', ')} is a value you wrote here before` } : { id: 'reuse', ok: true, blocking: false, message: 'Not values you wrote before' });

  const expiresAt = new Date(Date.now() + 72 * 3600_000);
  checks.push({ id: 'expiry', ok: true, blocking: false, message: `Expires at ${expiresAt.toISOString().slice(0, 16).replace('T', ' ')} UTC if nobody decides` });

  const pre: Preflight = { ok: checks.every((c) => !c.blocking || c.ok), environment: v.environment, expires_at: expiresAt.toISOString(), checks, items, eligible_approvers: approvers };
  return { v, pre, reuseVersions };
}

/** detail: GET /change-requests/:id, which alone carries reuse_warnings, and only for someone who may decide the request. */
function withPerms(c: (typeof db.changeRequests)[number], detail = false) {
  const mine = c.maker.object_id === db.people.yigit.object_id;
  const p = perms();
  const canApprove = c.status === 'pending' && !mine && p.vault_approve;
  // Fingerprints go only to the maker and to whoever may decide, while the request is open.
  const open = c.status === 'pending' || c.status === 'approved' || c.status === 'applying';
  const show = open && (mine || canApprove);
  const { reuse_warnings, ...rest } = c;
  return {
    ...rest,
    ...(detail && canApprove && reuse_warnings?.length ? { reuse_warnings } : {}),
    items: show ? c.items : c.items.map((it) => ({ ...it, fingerprint: '' })),
    can_approve: canApprove,
    // the server's reasons, in its order: the state, then the maker, then the role
    approve_disabled_reason: canApprove ? '' : c.status !== 'pending' ? `This request is ${c.status}` : mine ? 'You opened this request. Another approver must decide.' : 'Your role does not allow approving change requests on this vault',
    can_cancel: mine && c.status === 'pending',
  };
}

function decide(id: string, kind: 'approve' | 'reject', comment: string): MockRes {
  const c = db.changeRequests.find((x) => x.id === id);
  if (!c) return notFound();
  if (c.maker.object_id === db.people.yigit.object_id) return { status: 403, body: { error: 'You opened this request. Maker and checker must be different people.' } };
  if (!perms().vault_approve) return forbidden();
  if (kind === 'reject' && !comment.trim()) return invalid('comment required', { comment: 'Explain why you reject the request.' });
  const at = new Date().toISOString();
  c.checker = db.people.yigit;
  c.decided_at = at;
  c.decision_comment = comment;
  if (kind === 'approve') {
    c.status = 'applied';
    c.applied_at = at;
    c.events.push({ at, kind: 'approved', actor_name: 'yigit@contoso.com', details: { comment } }, { at, kind: 'applied', actor_name: 'system', details: { version: (c.items[0]?.base_version ?? 0) + 1 } });
  } else {
    c.status = 'rejected';
    c.events.push({ at, kind: 'rejected', actor_name: 'yigit@contoso.com', details: { comment } });
  }
  db.record(kind === 'approve' ? 'cr.applied' : 'cr.rejected', 'change_request', c.number ?? c.id, comment);
  return ok(withPerms(c));
}

/** Empty images list + 409 on Scan now: localStorage.setItem('olympos.mock.noImages', '1'). */
function noImages() {
  return localStorage.getItem('olympos.mock.noImages') === '1';
}

function validUrl(u: string | undefined): boolean {
  if (!u) return true;
  try {
    const x = new URL(u);
    return x.protocol === 'http:' || x.protocol === 'https:';
  } catch {
    return false;
  }
}

function validateDest(b: DestinationInput): MockRes | null {
  const f: Record<string, string> = {};
  if (!b.name?.trim()) f.name = 'Name is required.';
  if (!validUrl(b.endpoint_override)) f.endpoint_override = 'Use an http:// or https:// URL.';
  if (b.kind === 's3') {
    if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(b.bucket ?? '')) f.bucket = 'Bucket names are 3–63 lowercase letters, digits, dots and dashes.';
    if (!b.access_key_id?.trim()) f.access_key_id = 'Access key ID is required.';
    if (!b.secret_key || (b.secret_key.source === 'keyvault_ref' ? !b.secret_key.ref : !b.secret_key.value))
      f.secret_key = b.secret_key?.source === 'keyvault_ref' ? 'Enter the Key Vault reference (kv://vault/secret).' : 'Paste the secret key.';
  } else if (b.kind === 'nfs') {
    const m = db.destinationMounts.find((x) => b.path === x.path || (b.path ?? '').startsWith(x.path + '/'));
    if (!m) f.path = 'The path must be below one of the server mounts.';
    else if (!m.writable) f.path = `Mount ${m.name} is read-only.`;
    else if ((b.path ?? '').split('/').includes('..')) f.path = 'The path must stay below the mount.';
  } else {
    if (!/^[a-z0-9]{3,24}$/.test(b.account ?? '')) f.account = 'Storage account names are 3–24 lowercase letters and digits.';
    if (!b.container) f.container = 'Container is required.';
    if (b.auth === 'sas_token' && (!b.sas || (b.sas.source === 'keyvault_ref' ? !b.sas.ref : !b.sas.value)))
      f.sas = b.sas?.source === 'keyvault_ref' ? 'Enter the Key Vault reference (kv://vault/secret).' : 'Paste the SAS token.';
  }
  return Object.keys(f).length ? invalid('invalid destination', f) : null;
}

function emptyDest(kind: Destination['kind']): Destination {
  return {
    id: '',
    name: '',
    kind,
    prefix: '',
    endpoint_override: '',
    auth: 'none',
    account: '',
    container: '',
    sas_source: '',
    sas_ref: '',
    sas_expires_at: null,
    sas_permissions: '',
    last_test_at: null,
    last_test_ok: null,
    jobs: 0,
  };
}

/** What the server would persist: non-secret fields plus secret metadata, never the secret. */
function storeDest(b: DestinationInput, base: Destination): Omit<Destination, 'id' | 'jobs' | 'last_test_at' | 'last_test_ok'> {
  const out = { ...base, name: b.name ?? base.name, prefix: b.prefix ?? base.prefix, endpoint_override: b.endpoint_override ?? base.endpoint_override };
  if (base.kind === 's3') {
    return {
      ...out,
      auth: 'access_key',
      bucket: b.bucket,
      region: b.region || 'us-east-1',
      path_style: !!b.path_style,
      access_key_id: b.access_key_id,
      secret_key_source: b.secret_key?.source ?? base.secret_key_source ?? '',
      secret_key_ref: b.secret_key?.source === 'keyvault_ref' ? b.secret_key.ref : '',
    };
  }
  if (base.kind === 'nfs') return { ...out, auth: 'none', path: b.path };
  const sas = b.auth === 'sas_token' && b.sas?.source === 'stored' && b.sas.value ? parseSas(b.sas.value) : null;
  return {
    ...out,
    account: b.account ?? base.account,
    container: b.container ?? base.container,
    auth: b.auth === 'sas_token' ? 'sas_token' : 'managed_identity',
    sas_source: b.auth === 'sas_token' ? (b.sas?.source ?? 'stored') : '',
    sas_ref: b.auth === 'sas_token' && b.sas?.source === 'keyvault_ref' ? (b.sas.ref ?? '') : '',
    sas_expires_at: b.auth !== 'sas_token' ? null : sas ? sas.expiresAt : b.sas?.source === 'keyvault_ref' ? new Date(Date.now() + 120 * 86400_000).toISOString() : base.sas_expires_at,
    sas_permissions: b.auth !== 'sas_token' ? '' : sas ? sas.permissions.join('') : b.sas?.source === 'keyvault_ref' ? 'rcwt' : base.sas_permissions,
  };
}

function destWarnings(d: Destination, t: DestinationTest): string[] {
  const w: string[] = [];
  if (d.kind === 'nfs') w.push('Olympos can delete files on this NFS path. Protect backups with storage-side snapshots or WORM; retention cannot be enforced by Olympos.');
  else if (t.can_delete) w.push('This credential can delete backups. Remove the delete permission; the destination stays flagged until then.');
  if (t.sas?.scope === 'account') w.push('This is an account SAS: it needs shared key access on the storage account.');
  const days = d.sas_expires_at ? Math.floor((new Date(d.sas_expires_at).getTime() - Date.now()) / 86400_000) : null;
  if (d.kind === 'azure_blob' && d.auth === 'sas_token' && days !== null && days < 14) w.push(`The SAS token expires in ${days} days.`);
  return w;
}

function destTest(b: DestinationInput): DestinationTest {
  const probe = `${b.prefix ?? ''}.olympos-probe/${db.uuid()}`;
  if (b.kind === 's3') {
    const host = b.endpoint_override ? new URL(b.endpoint_override).host : `s3.${b.region || 'us-east-1'}.amazonaws.com`;
    if (/unreachable|invalid/.test(host)) {
      return { ok: false, can_delete: false, error: `could not reach ${host}: connection refused`, steps: [{ name: 'endpoint', ok: false, detail: `dial tcp ${host}: connection refused` }], sas: null, probe_path: probe };
    }
    const canDelete = /admin|root/i.test(b.access_key_id ?? '');
    return {
      ok: true,
      can_delete: canDelete,
      probe_path: probe,
      steps: [
        { name: 'endpoint', ok: true, detail: `${host}${b.path_style ? ' · path-style' : ''}` },
        { name: 'write', ok: true, detail: 'PutObject ok' },
        { name: 'read', ok: true, detail: 'GetObject ok, sha256 matches' },
        { name: 'tag', ok: true, detail: 'PutObjectTagging ok' },
        { name: 'delete_refused', ok: !canDelete, detail: canDelete ? 'DeleteObject SUCCEEDED: this key can delete backups' : 'DeleteObject returned 403 AccessDenied' },
      ],
      sas: null,
    };
  }
  if (b.kind === 'nfs') {
    return {
      ok: true,
      can_delete: true,
      probe_path: `${b.path}/${probe}`,
      steps: [
        { name: 'path', ok: true, detail: `${b.path} exists, writable` },
        { name: 'write', ok: true, detail: 'probe file written' },
        { name: 'read', ok: true, detail: 'read back, sha256 matches' },
        { name: 'delete_refused', ok: false, detail: 'the server process can delete files here' },
      ],
      sas: null,
    };
  }
  const endpointStep = b.endpoint_override ? [{ name: 'endpoint' as const, ok: true, detail: new URL(b.endpoint_override).host }] : [];
  if (b.auth !== 'sas_token') {
    return {
      ok: true,
      can_delete: false,
      probe_path: probe,
      steps: [
        ...endpointStep,
        { name: 'write', ok: true, detail: 'probe blob written' },
        { name: 'read', ok: true, detail: 'read back, sha256 matches' },
        { name: 'tag', ok: true, detail: 'olympos-tier tag set' },
        { name: 'delete_refused', ok: true, detail: 'delete returned 403 AuthorizationPermissionMismatch' },
      ],
      sas: null,
    };
  }
  if (b.sas?.source === 'keyvault_ref') {
    return {
      ok: true,
      can_delete: false,
      steps: [
        { name: 'sas_permissions', ok: true, detail: 'r c w t' },
        { name: 'sas_expiry', ok: true, detail: 'expires in 120 days' },
        { name: 'write', ok: true, detail: '' },
        { name: 'read', ok: true, detail: '' },
        { name: 'tag', ok: true, detail: '' },
        { name: 'delete_refused', ok: true, detail: '' },
      ],
      sas: { permissions: 'rcwt', expires_at: new Date(Date.now() + 120 * 86400_000).toISOString(), missing: [], extra: [], scope: 'container' },
    };
  }
  const s = parseSas(b.sas?.value ?? '');
  const canDelete = s.extra.includes('d');
  const okAll = s.missing.length === 0 && !s.expired;
  return {
    ok: okAll,
    can_delete: canDelete,
    error: okAll ? '' : s.expired ? 'The SAS token has expired.' : `The SAS token lacks required permissions: ${s.missing.join(', ')}`,
    steps: [
      { name: 'sas_permissions', ok: s.missing.length === 0, detail: s.permissions.join(' ') },
      { name: 'sas_expiry', ok: !s.expired, detail: s.expiresAt ?? 'no expiry' },
      { name: 'write', ok: okAll, detail: '' },
      { name: 'read', ok: okAll, detail: '' },
      { name: 'tag', ok: okAll && s.permissions.includes('t'), detail: '' },
      { name: 'delete_refused', ok: !canDelete, detail: canDelete ? 'delete SUCCEEDED: this credential can delete backups' : 'delete returned 403' },
    ],
    sas: { permissions: s.permissions.join(''), expires_at: s.expiresAt, missing: s.missing, extra: s.extra, scope: s.scope },
  };
}

export function match(method: string, path: string): { h: Handler; params: Record<string, string> } | null {
  for (const [m, pattern, h] of routes) {
    if (m !== method) continue;
    const pp = pattern.split('/');
    const sp = path.split('/');
    const params: Record<string, string> = {};
    let okm = true;
    for (let i = 0; i < pp.length; i++) {
      if (pp[i] === '*') {
        params['*'] = sp.slice(i).map(decodeURIComponent).join('/');
        okm = sp.length > i;
        break;
      }
      if (i >= sp.length) {
        okm = false;
        break;
      }
      if (pp[i].startsWith(':')) params[pp[i].slice(1)] = decodeURIComponent(sp[i]);
      else if (pp[i] !== sp[i]) {
        okm = false;
        break;
      }
      if (i === pp.length - 1 && sp.length !== pp.length) okm = false;
    }
    if (okm) return { h, params };
  }
  return null;
}
