// DEV-ONLY fixtures and handlers for scheduled reports (Reports, docs/design/scheduled-reports.md): four definitions
// and their runs, one archive failed and one run refused because its owner's scope shrank. The "reports" mock role is
// report-admin on team=billing only (REPORT_SCOPE), so it sees and saves only what lies inside it.
import type { ReportDefinition, ReportDefinitionInput, ReportRun, ReportThresholds } from '../api/types';
import { matchesSelector } from '../lib/labels';
import * as db from './db';
import type { MockReq, MockRes } from './handlers';

type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;
const ok = (body: unknown, status = 200): MockRes => ({ status, body });
const notFound = (): MockRes => ({ status: 404, body: { error: 'not found' } });
const forbidden = (error = 'your role does not allow this action'): MockRes => ({ status: 403, body: { error } });
const DAY = 86_400_000;

export const DEFAULT_THRESHOLDS: ReportThresholds = {
  backup_success_watch: 99,
  backup_success_act: 97,
  untested_watch: 0,
  untested_act_percent: 20,
  availability_watch: 99.95,
  cve_mttr_watch_days: 5,
  cve_mttr_act_days: 7,
  runtime_unacked_act: 1,
  runtime_sensors_watch: 1,
  runtime_tta_watch_hours: 4,
  runtime_tta_act_hours: 24,
  eol_soon_watch: 1,
  past_eol_act: 1,
  outside_changes_watch: 1,
  unapproved_act: 1,
};

const sha = (seed: string) => [...Array(64)].map((_, i) => ((seed.charCodeAt(i % seed.length) * (i + 7)) % 16).toString(16)).join('');
const archive = () => db.destinations[0];

function definition(name: string, type: ReportDefinition['type'], scope: string, cadence: ReportDefinition['cadence'], send_day: number, owner: string, extra: Partial<ReportDefinition> = {}): ReportDefinition {
  return {
    id: db.stableId(`report-${name}`),
    name,
    type,
    scope_selector: scope,
    clusters: 0,
    cadence,
    send_day,
    send_time: '08:00',
    timezone: 'Europe/Istanbul',
    thresholds: { ...DEFAULT_THRESHOLDS },
    process_owner: 'Platform team',
    archive_destination_id: archive().id,
    archive_destination_name: archive().name,
    enabled: true,
    owner,
    created_at: new Date(Date.now() - 90 * DAY).toISOString(),
    updated_at: new Date(Date.now() - 20 * DAY).toISOString(),
    covers: '',
    next_send_at: null,
    next_period: '',
    last_run: null,
    ...extra,
  };
}

const definitions: ReportDefinition[] = [
  definition('Monthly executive summary', 'executive', 'all', 'monthly', 1, 'yigit@contoso.com'),
  definition('Weekly backup health', 'backups', 'env=prod', 'weekly', 1, 'yigit@contoso.com'),
  definition('Quarterly security & compliance', 'security', 'all', 'quarterly', 1, 'selin@contoso.com'),
  definition('Billing team monthly', 'executive', 'team=billing', 'monthly', 1, 'mert@contoso.com', { thresholds: { ...DEFAULT_THRESHOLDS, backup_success_watch: 99.5 } }),
];

function run(d: ReportDefinition, start: string, end: string, extra: Partial<ReportRun> = {}): ReportRun {
  const sendAt = new Date(new Date(`${end}T05:00:00Z`).getTime() + DAY).toISOString();
  return {
    id: db.stableId(`run-${d.name}-${start}`),
    definition_id: d.id,
    definition_name: d.name,
    type: d.type,
    period_start: start,
    period_end: end,
    send_at: sendAt,
    late: false,
    status: 'generated',
    error: '',
    generated_at: new Date(new Date(sendAt).getTime() + 2 * 60_000).toISOString(),
    data_sha256: sha(d.name + start),
    template_version: '1',
    archive_status: 'archived',
    archive_error: '',
    archive_attempts: 1,
    archived_at: new Date(new Date(sendAt).getTime() + 4 * 60_000).toISOString(),
    archive_locked: false,
    archive_lock_until: new Date(new Date(sendAt).getTime() + 7 * 365 * DAY).toISOString(),
    archive_destination_name: archive().name,
    signature_key_id: 'olympos-report-signing/3f9ac21e',
    pdf: true,
    ...extra,
  };
}

const [exec, weekly, security, billing] = definitions;
const runs: ReportRun[] = [
  run(exec, '2026-11-01', '2026-11-30'),
  run(exec, '2026-10-01', '2026-10-31', { late: true }),
  run(weekly, '2026-11-23', '2026-11-29'),
  run(weekly, '2026-11-16', '2026-11-22', { archive_status: 'failed', archive_attempts: 10, archived_at: null, archive_error: 'upload report.pdf: 403 This request is not authorized to perform this operation' }),
  run(security, '2026-07-01', '2026-09-30'),
  run(billing, '2026-11-01', '2026-11-30', {
    status: 'failed',
    generated_at: null,
    data_sha256: '',
    archive_status: 'pending',
    archive_attempts: 0,
    archived_at: null,
    signature_key_id: '',
    pdf: false,
    error: 'mert@contoso.com, who saved the definition last, no longer holds report-admin over its scope (team=billing)',
  }),
  run(billing, '2026-10-01', '2026-10-31'),
];

/** The report-admin scope of the "reports" mock role. */
export const REPORT_SCOPE = 'team=billing';

/** Whether the mock user may have a report over selector: a narrow stand-in for the server's Within. */
function allowed(selector: string): boolean {
  const p = db.me().permissions;
  if (p.report_edit_global) return true;
  if (!p.report_edit) return false;
  const terms = selector.split(',').map((t) => t.replace(/\s+/g, ''));
  return selector !== 'all' && selector !== '' && terms.includes(REPORT_SCOPE);
}

function refusal(selector: string): string {
  if (selector === 'all' || selector === '') return 'A report for all clusters needs the report-admin role with scope all. Choose clusters matching labels in your scope.';
  return `The scope must lie inside your report-admin scope (${REPORT_SCOPE}): add its labels to the scope.`;
}

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

function view(d: ReportDefinition): ReportDefinition {
  const clusters = db.clusters.filter((c) => c.status !== 'revoked' && (d.scope_selector === 'all' || matchesSelector(d.scope_selector, c.labels ?? {}))).length;
  const now = new Date();
  const covers = d.cadence === 'weekly' ? 'Previous week, Monday to Sunday' : d.cadence === 'quarterly' ? 'Previous calendar quarter' : 'Previous calendar month';
  const next = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, d.send_day, 5));
  const last = runs.filter((r) => r.definition_id === d.id).sort((a, b) => b.period_start.localeCompare(a.period_start))[0] ?? null;
  return {
    ...d,
    clusters,
    covers,
    next_send_at: d.enabled ? next.toISOString() : null,
    next_period: d.enabled ? `${MONTHS[now.getUTCMonth()]} ${now.getUTCFullYear()}` : '',
    last_run: last,
  };
}

function check(b: ReportDefinitionInput, existing?: ReportDefinition): MockRes | null {
  const fields: Record<string, string> = {};
  if (!b.name?.trim()) fields.name = 'required';
  if (/[\r\n]/.test(b.name ?? '')) fields.name = 'no line breaks or control characters';
  if (!b.archive_destination_id) fields.archive_destination_id = 'required: a report is viewed from its archive only';
  const t = { ...DEFAULT_THRESHOLDS, ...(b.thresholds ?? {}) };
  for (const [k, v] of Object.entries(t)) if (typeof v !== 'number' || Number.isNaN(v) || v < 0) fields[`thresholds.${k}`] = 'a number, 0 or more';
  if (t.backup_success_act > t.backup_success_watch) fields['thresholds.backup_success_act'] = 'at most the Watch value: Act is below Watch';
  if (Object.keys(fields).length) return { status: 422, body: { error: 'invalid report definition', fields } };
  const scope = b.scope_selector?.trim() || 'all';
  if (existing && !allowed(existing.scope_selector)) return notFound();
  if (!allowed(scope)) return forbidden(refusal(scope));
  return null;
}

function save(b: ReportDefinitionInput, d: ReportDefinition): ReportDefinition {
  const dest = db.destinations.find((x) => x.id === b.archive_destination_id);
  return Object.assign(d, {
    name: b.name.trim(),
    type: b.type,
    scope_selector: b.scope_selector?.trim() || 'all',
    cadence: b.cadence,
    send_day: b.send_day,
    send_time: b.send_time,
    timezone: b.timezone,
    thresholds: { ...DEFAULT_THRESHOLDS, ...(b.thresholds ?? {}) },
    process_owner: b.process_owner?.trim() || 'Platform team',
    archive_destination_id: b.archive_destination_id,
    archive_destination_name: dest?.name ?? '',
    enabled: b.enabled ?? d.enabled,
    owner: db.me().principal.upn,
    updated_at: new Date().toISOString(),
  });
}

const visibleRun = (r: ReportRun) => {
  const d = definitions.find((x) => x.id === r.definition_id);
  return !!d && allowed(d.scope_selector);
};

/** A stand-in for the server's rendered report (mock mode frames it as srcdoc). */
function reportHtml(title: string, period: string, note: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title><style>body{margin:0;background:#fbf1c7;color:#3c3836;font:14px Inter,system-ui,sans-serif}main{max-width:794px;margin:0 auto;padding:40px}h1{font:700 26px 'Space Grotesk',Inter,sans-serif;margin:4px 0 18px}.k{color:#7c6f64;font-size:12px;text-transform:uppercase;letter-spacing:.06em}.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:18px 0}.tile{background:#f2e5bc;border-radius:8px;padding:12px}.tile b{display:block;font-size:22px}.ok{background:#e3e3a6;color:#5f5c0a}.w{background:#f5dba0;color:#7a5410}.a{background:#f3c1b3;color:#7c0e0e}table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #d5c4a1;text-align:left}span.s{padding:2px 8px;border-radius:99px;font-size:12px}</style></head><body><main><div class="k">${period} · mock</div><h1>${title}</h1><p><b>Backups and Platform are on track.</b> 2 things need leadership attention: 11 backups were not restore-tested in 90 days; critical fixes take 8.2 days.</p><div class="tiles"><div class="tile">Backup success<b>98.7 %</b></div><div class="tile">RPO met<b>96 %</b></div><div class="tile">Restore-tested · 90 d<b>64 %</b></div><div class="tile">Critical CVE MTTR<b>8.2 d</b></div></div><table><tr><th>Area</th><th>Status</th></tr><tr><td>Backups</td><td><span class="s w">Watch</span></td></tr><tr><td>Recoverability</td><td><span class="s a">Act</span></td></tr><tr><td>Security</td><td><span class="s a">Act</span></td></tr><tr><td>Runtime</td><td><span class="s ok">On track</span></td></tr><tr><td>Platform</td><td><span class="s ok">On track</span></td></tr></table><p class="k" style="margin-top:28px">${note}</p></main></body></html>`;
}

export const reportRoutes: [string, string, Handler][] = [
  [
    'GET',
    '/reports/definitions',
    () => {
      if (!db.me().permissions.report_edit) return forbidden();
      return ok({ items: definitions.filter((d) => allowed(d.scope_selector)).map(view), default_thresholds: DEFAULT_THRESHOLDS });
    },
  ],
  [
    'POST',
    '/reports/definitions',
    (r) => {
      if (!db.me().permissions.report_edit) return forbidden();
      const bad = check(r.body);
      if (bad) return bad;
      const d = save(r.body, definition(r.body.name, r.body.type, 'all', r.body.cadence, r.body.send_day, ''));
      d.id = db.uuid();
      d.created_at = new Date().toISOString();
      definitions.push(d);
      return ok(view(d), 201);
    },
  ],
  [
    'GET',
    '/reports/definitions/:id',
    (_r, p) => {
      const d = definitions.find((x) => x.id === p.id);
      return d && allowed(d.scope_selector) ? ok(view(d)) : notFound();
    },
  ],
  [
    'PUT',
    '/reports/definitions/:id',
    (r, p) => {
      const d = definitions.find((x) => x.id === p.id);
      if (!d) return notFound();
      const bad = check(r.body, d);
      if (bad) return bad;
      return ok(view(save(r.body, d)));
    },
  ],
  [
    'GET',
    '/reports/preview',
    (r) => {
      if (!db.me().permissions.report_edit) return forbidden();
      let d: ReportDefinitionInput;
      try {
        d = JSON.parse(r.query.get('definition') ?? '');
      } catch {
        return { status: 400, body: { error: 'definition: the editor’s definition as JSON' } };
      }
      if (!allowed(d.scope_selector || 'all')) return forbidden(refusal(d.scope_selector || 'all'));
      return { status: 200, html: reportHtml(d.name || 'Untitled report', 'Preview from live data', 'Preview · not signed or archived'), headers: { 'X-Olympos-Report-Preview': 'live data, not signed or archived' } };
    },
  ],
  [
    'GET',
    '/reports/runs',
    (r) => {
      if (!db.me().permissions.report_edit) return forbidden();
      const def = r.query.get('definition');
      return ok({ items: runs.filter((x) => visibleRun(x) && (!def || x.definition_id === def)).sort((a, b) => b.send_at.localeCompare(a.send_at)) });
    },
  ],
  [
    'GET',
    '/reports/runs/:id',
    (_r, p) => {
      const x = runs.find((y) => y.id === p.id);
      return x && visibleRun(x) ? ok(x) : notFound();
    },
  ],
  [
    'POST',
    '/reports/runs/:id/retry-archive',
    (_r, p) => {
      const x = runs.find((y) => y.id === p.id);
      if (!x || !visibleRun(x)) return notFound();
      if (x.archive_status !== 'failed') return { status: 409, body: { error: `only a failed archive can be retried; this one is ${x.archive_status}` } };
      Object.assign(x, { archive_status: 'pending', archive_attempts: 0, archive_error: '' });
      // the mock archives it 3 s later
      setTimeout(() => Object.assign(x, { archive_status: 'archived', archive_attempts: 1, archived_at: new Date().toISOString() }), 3000);
      return ok(x);
    },
  ],
  [
    'GET',
    '/reports/runs/:id/view',
    (_r, p) => {
      const x = runs.find((y) => y.id === p.id);
      if (!x || !visibleRun(x)) return notFound();
      if (x.archive_status !== 'archived') return { status: 409, body: { error: 'the report is not archived (yet): it is viewed from its archive only' } };
      return {
        status: 200,
        html: reportHtml(x.definition_name, `${x.period_start} – ${x.period_end}`, `Signed by ${x.signature_key_id}`),
        headers: { 'X-Olympos-Report-Signed-By': x.signature_key_id, 'X-Olympos-Report-Data-Sha256': x.data_sha256 },
      };
    },
  ],
];
