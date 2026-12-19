// DEV-ONLY fixtures and handlers for scheduled reports (Reports, docs/design/scheduled-reports.md): four definitions
// and their runs, one archive failed, one run refused because its owner's scope shrank and one delivered to all but
// one address; Settings › Email (SMTP) and Send test to me. The "reports" mock role is report-admin on team=billing
// only (REPORT_SCOPE), so it sees and saves only what lies inside it.
import type { EmailSettings, EmailSettingsInput, EmailTestResult, ReportDefinition, ReportDefinitionInput, ReportDelivery, ReportRun, ReportThresholds } from '../api/types';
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
  cve_fixable_watch: 1,
  configmap_credentials_watch: 1,
  no_default_deny_watch: 1,
  stale_access_watch: 1,
  runtime_unacked_act: 1,
  runtime_sensors_watch: 1,
  runtime_unattended_critical_act: 1,
  runtime_unattended_high_watch: 1,
  runtime_tta_watch_hours: 4,
  runtime_tta_act_hours: 24,
  eol_soon_watch: 1,
  past_eol_act: 1,
  outside_changes_watch: 1,
  unapproved_act: 1,
  cloud_forecast_watch_pct: 90,
  cloud_forecast_act_pct: 100,
  cloud_exposed_prod_watch: 1,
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
    recipients: [],
    email: false,
    attach_pdf: true,
    slack_channel_id: null,
    slack_channel_name: '',
    ...extra,
  };
}

const definitions: ReportDefinition[] = [
  definition('Monthly executive summary', 'executive', 'all', 'monthly', 1, 'yigit@contoso.com', { recipients: ['cto@contoso.com', 'it-leadership@contoso.com'], email: true }),
  definition('Weekly backup health', 'backups', 'env=prod', 'weekly', 1, 'yigit@contoso.com', {
    recipients: ['platform@contoso.com'],
    email: true,
    slack_channel_id: db.channels[0].id,
    slack_channel_name: db.channels[0].name,
  }),
  definition('Quarterly security & compliance', 'security', 'all', 'quarterly', 1, 'selin@contoso.com', { recipients: ['ciso@contoso.com', 'audit@contoso.com.tr'], email: true }),
  definition('Billing team monthly', 'executive', 'team=billing', 'monthly', 1, 'mert@contoso.com', {
    thresholds: { ...DEFAULT_THRESHOLDS, backup_success_watch: 99.5 },
    recipients: ['billing-leads@contoso.com', 'cfo@contoso.com'],
    email: true,
  }),
];

/** Deliveries of a run, every address accepted unless failed names it. */
function delivered(d: ReportDefinition, failed: Record<string, [number, string]> = {}): Pick<ReportRun, 'delivery' | 'delivery_counts' | 'deliveries' | 'status'> {
  const deliveries: ReportDelivery[] = [
    ...(d.email ? d.recipients : []).map((r): ReportDelivery => {
      const f = failed[r];
      return { channel: 'email', recipient: r, status: f ? 'failed' : 'accepted', code: f ? f[0] : 250, detail: f ? f[1] : '2.0.0 Ok: queued as 4QK2T1', attempts: f && f[0] < 500 ? 4 : 1, at: new Date().toISOString() };
    }),
    ...(d.slack_channel_name ? [{ channel: 'slack' as const, recipient: d.slack_channel_name, status: 'accepted' as const, code: 0, detail: 'posted with the PDF', attempts: 1, at: new Date().toISOString() }] : []),
  ];
  const counts: ReportRun['delivery_counts'] = {};
  for (const x of deliveries) {
    const c = (counts[x.channel] ??= {});
    c[x.status] = (c[x.status] ?? 0) + 1;
  }
  const bad = deliveries.filter((x) => x.status === 'failed').length;
  return { delivery: 'done', delivery_counts: counts, deliveries, status: bad === 0 ? 'sent' : bad === deliveries.length ? 'failed' : 'partial' };
}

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
    // not archived: no delivery decided yet
    delivery: extra.archive_status && extra.archive_status !== 'archived' ? '' : 'none',
    delivery_counts: {},
    ...extra,
  };
}

const [exec, weekly, security, billing] = definitions;
const runs: ReportRun[] = [
  run(exec, '2026-11-01', '2026-11-30', delivered(exec)),
  run(exec, '2026-10-01', '2026-10-31', { late: true, delivery: 'skipped' }),
  run(weekly, '2026-11-23', '2026-11-29', delivered(weekly)),
  run(weekly, '2026-11-16', '2026-11-22', { archive_status: 'failed', archive_attempts: 10, archived_at: null, archive_error: 'upload report.pdf: 403 This request is not authorized to perform this operation' }),
  run(security, '2026-07-01', '2026-09-30', delivered(security)),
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
  run(billing, '2026-10-01', '2026-10-31', delivered(billing, { 'cfo@contoso.com': [550, '5.1.1 <cfo@contoso.com>: Recipient address rejected: User unknown'] })),
];

// ------------------------------------------------------------ Settings › Email

let email: EmailSettings = {
  configured: true,
  source: 'ui',
  host: 'smtp.contoso.com',
  port: 587,
  encryption: 'starttls',
  auth: 'password',
  username: 'olympos@contoso.com',
  password_set: true,
  password_set_at: new Date(Date.now() - 10 * DAY).toISOString(),
  from_name: 'Olympos',
  from_address: 'olympos@contoso.com',
  reply_to: 'platform@contoso.com',
  allowed_domains: ['contoso.com', 'contoso.com.tr'],
  ca_pem: '',
  ca: [],
  max_attachment_bytes: 10 << 20,
  updated_at: new Date(Date.now() - 10 * DAY).toISOString(),
  last_test: { at: new Date(Date.now() - DAY).toISOString(), to: 'yigit@contoso.com', ok: true, code: 250, reply: '2.0.0 Ok: queued as 9F1C2' },
};

const ADDRESS = /^[^\s@<>",;]+@[a-z0-9.-]+\.[a-z][a-z0-9-]*$/i;
const domainOf = (a: string) => a.slice(a.lastIndexOf('@') + 1).toLowerCase();

function emailFields(b: EmailSettingsInput): Record<string, string> {
  const f: Record<string, string> = {};
  if (!b.host?.trim()) f.host = 'required';
  if (b.encryption !== 'starttls' && b.encryption !== 'tls') f.encryption = 'starttls or tls: plain SMTP is not offered';
  if (b.auth === 'password' && !b.username?.trim()) f.username = 'required for password sign-in';
  if (b.auth === 'password' && !b.password && !email.password_set) f.password = 'required for password sign-in';
  else if (b.auth === 'password' && !b.password && (b.host !== email.host || (b.port || 0) !== email.port || b.encryption !== email.encryption || b.username !== email.username || (b.ca_pem ?? '') !== email.ca_pem))
    f.password = 'enter the password again: the server, port, encryption, username or private CA changed';
  if (!ADDRESS.test(b.from_address ?? '')) f.from_address = 'an address such as name@example.com';
  if (b.reply_to && !ADDRESS.test(b.reply_to)) f.reply_to = 'an address such as name@example.com';
  for (const d of b.allowed_domains ?? []) if (!/^([a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(d)) f.allowed_domains = `"${d}": a domain such as contoso.com`;
  if (b.ca_pem && !b.ca_pem.includes('BEGIN CERTIFICATE')) f.ca_pem = 'PEM certificates (-----BEGIN CERTIFICATE-----)';
  return f;
}

function testSend(to: string): EmailTestResult {
  const r: EmailTestResult = { at: new Date().toISOString(), to, ok: true, code: 250, reply: '2.0.0 Ok: queued as 7A3D9' };
  if (to.startsWith('nobody@')) Object.assign(r, { ok: false, code: 550, reply: '5.1.1 User unknown', error: 'the mail server refused the recipient' });
  return r;
}

function recipientFields(b: ReportDefinitionInput): Record<string, string> {
  const f: Record<string, string> = {};
  for (const r of b.recipients ?? []) {
    if (/[\r\n]/.test(r) || !ADDRESS.test(r)) f.recipients = `"${r}": an address such as name@example.com`;
    else if (!email.allowed_domains.includes(domainOf(r))) f.recipients = `${domainOf(r)} is not an allowed recipient domain (Settings › Email)`;
  }
  if (b.email && !(b.recipients ?? []).length) f.recipients = 'add at least one address, or turn email off';
  const ch = db.channels.find((c) => c.id === b.slack_channel_id);
  if (b.slack_channel_id && !ch) f.slack_channel_id = 'no such notification channel';
  else if (ch && !ch.reports) f.slack_channel_id = 'this channel may not carry reports: an admin allows it in Settings › Notifications';
  return f;
}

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

// check is the server's: a save needs the archive destination, a preview not (check(false) there).
function check(b: ReportDefinitionInput, existing?: ReportDefinition, archive = true): MockRes | null {
  const fields: Record<string, string> = {};
  if (!b.name?.trim()) fields.name = 'required';
  if (/[\r\n]/.test(b.name ?? '')) fields.name = 'no line breaks or control characters';
  if (archive && !b.archive_destination_id) fields.archive_destination_id = 'required: a report is viewed from its archive only';
  const t = { ...DEFAULT_THRESHOLDS, ...(b.thresholds ?? {}) };
  for (const [k, v] of Object.entries(t)) if (typeof v !== 'number' || Number.isNaN(v) || v < 0) fields[`thresholds.${k}`] = 'a number, 0 or more';
  if (t.backup_success_act > t.backup_success_watch) fields['thresholds.backup_success_act'] = 'at most the Watch value: Act is below Watch';
  if (t.cloud_forecast_act_pct < t.cloud_forecast_watch_pct) fields['thresholds.cloud_forecast_act_pct'] = 'at least the Watch value: Act is above Watch';
  Object.assign(fields, recipientFields(b));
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
    recipients: (b.recipients ?? []).map((r) => r.toLowerCase()),
    email: !!b.email,
    attach_pdf: b.attach_pdf ?? true,
    slack_channel_id: b.slack_channel_id ?? null,
    slack_channel_name: db.channels.find((c) => c.id === b.slack_channel_id)?.name ?? '',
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
      const refused = check(d, undefined, false);
      if (refused) return refused;
      return { status: 200, html: reportHtml(d.name || 'Untitled report', 'Preview from live data', 'Preview · not signed or archived'), headers: { 'X-Olympos-Report-Preview': 'live data, not signed or archived' } };
    },
  ],
  [
    'GET',
    '/reports/delivery-options',
    () => {
      if (!db.me().permissions.report_edit) return forbidden();
      return ok({
        email: { configured: email.configured, from: `"${email.from_name}" <${email.from_address}>`, allowed_domains: email.allowed_domains, max_attachment_bytes: email.max_attachment_bytes },
        local_users: db.me().auth_mode === 'local' && db.me().permissions.report_edit_global ? [{ name: 'Ayşe Yılmaz', email: 'ayse@contoso.com' }] : [],
        slack_channels: db.channels.filter((c) => c.reports).map((c) => ({ id: c.id, name: c.name, slack_channel_id: c.slack_channel_id })),
        me: db.me().principal.upn,
      });
    },
  ],
  [
    'POST',
    '/reports/send-test',
    (r) => {
      if (!db.me().permissions.report_edit) return forbidden();
      const b = r.body as ReportDefinitionInput;
      if (!allowed(b.scope_selector || 'all')) return forbidden(refusal(b.scope_selector || 'all'));
      if (!email.configured) return { status: 409, body: { error: 'email is not configured (Settings › Email)' } };
      const res = testSend(db.me().principal.upn);
      // The mail server's own text is an admin's; anyone else gets the code and a generic text.
      if (!db.me().permissions.admin_global) Object.assign(res, res.ok ? { reply: 'accepted by the mail server' } : { reply: 'refused by the mail server', error: 'the mail server refused the test: an admin sees why in Settings › Email (Send test)' });
      return ok({ to: res.to, ok: res.ok, code: res.code, reply: res.reply, error: res.error });
    },
  ],
  [
    'GET',
    '/settings/email',
    () => (db.me().permissions.admin_global ? ok(email) : forbidden('Settings › Email needs admin with scope all')),
  ],
  [
    'PUT',
    '/settings/email',
    (r) => {
      if (!db.me().permissions.admin_global) return forbidden('Settings › Email needs admin with scope all');
      const b = r.body as EmailSettingsInput;
      const fields = emailFields(b);
      if (Object.keys(fields).length) return { status: 422, body: { error: 'invalid email settings', fields } };
      const { password, ...rest } = b;
      email = {
        ...email,
        ...rest,
        configured: true,
        source: 'ui',
        port: b.port || (b.encryption === 'tls' ? 465 : 587),
        password_set: b.auth === 'password' && (email.password_set || !!password),
        password_set_at: password ? new Date().toISOString() : email.password_set_at,
        ca: b.ca_pem ? [{ subject: 'CN=Contoso Internal CA', not_after: new Date(Date.now() + 400 * DAY).toISOString() }] : [],
        max_attachment_bytes: b.max_attachment_bytes || 10 << 20,
        updated_at: new Date().toISOString(),
      };
      return ok(email);
    },
  ],
  [
    'POST',
    '/settings/email/test',
    (r) => {
      if (!db.me().permissions.admin_global) return forbidden('Settings › Email needs admin with scope all');
      const to = String(r.body?.to ?? '').trim().toLowerCase();
      if (!ADDRESS.test(to)) return { status: 422, body: { error: 'invalid test', fields: { to: 'an address such as name@example.com' } } };
      if (!email.allowed_domains.includes(domainOf(to))) return { status: 422, body: { error: 'invalid test', fields: { to: `${domainOf(to)} is not an allowed recipient domain (Settings › Email)` } } };
      email.last_test = testSend(to);
      return ok(email.last_test);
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
