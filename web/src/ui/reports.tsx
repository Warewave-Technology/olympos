// Scheduled reports (docs/design/scheduled-reports.md): labels, schedule and period text, the next send time as the
// server computes it, a run's delivery in words, and the frame an archived report or a preview is shown in.
import type { ReportCadence, ReportRun, ReportThresholds, ReportType } from '../api/types';
import { plural } from '../lib/format';
import { IconCheck } from './icons';
import { Badge, type Tone } from './kit';

export const REPORT_TYPE_LABEL: Record<ReportType, string> = {
  executive: 'Executive summary',
  backups: 'Backups & recoverability',
  security: 'Security & compliance',
  cloud: 'Cloud cost & posture',
};

export const REPORT_TYPE_DESC: Record<ReportType, string> = {
  executive: 'One page: status per area, change vs last period, top actions',
  backups: 'Coverage, success, RPO, restore tests',
  security: 'CVEs and MTTR, policies, CIS, change and access evidence',
  cloud: 'Cost and trend per subscription, budgets, idle resources, findings, Defender',
};

/** The report types that cover cloud subscriptions as well as clusters. */
export const CLOUD_TYPES: ReportType[] = ['executive', 'cloud'];

/** Spec §2's later types: shown as cards that cannot be picked yet. */
export const LATER_TYPES = [
  { id: 'availability', label: 'Availability', desc: 'Later · synthetic SLOs and incidents' },
  { id: 'platform', label: 'Platform lifecycle', desc: 'Later · versions, EOL, capacity' },
] as const;

export const CADENCE_LABEL: Record<ReportCadence, string> = { weekly: 'Weekly', monthly: 'Monthly', quarterly: 'Quarterly' };

export const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

export function ordinal(n: number): string {
  const s = n % 100 >= 11 && n % 100 <= 13 ? 'th' : ({ 1: 'st', 2: 'nd', 3: 'rd' } as Record<number, string>)[n % 10] ?? 'th';
  return `${n}${s}`;
}

/** "1st of month · 08:00", "Mondays · 08:00", "Quarterly · 1st · 08:00". */
export function scheduleText(d: { cadence: ReportCadence; send_day: number; send_time: string }): string {
  switch (d.cadence) {
    case 'weekly':
      return `${WEEKDAYS[d.send_day - 1] ?? '?'}s · ${d.send_time}`;
    case 'quarterly':
      return `Quarterly · ${ordinal(d.send_day)} · ${d.send_time}`;
  }
  return `${ordinal(d.send_day)} of month · ${d.send_time}`;
}

/** "Previous calendar month" and the like, as the server's Schedule.Covers says. */
export function coversText(c: ReportCadence): string {
  return c === 'weekly' ? 'Previous week, Monday to Sunday' : c === 'quarterly' ? 'Previous calendar quarter' : 'Previous calendar month';
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const MONTHS_LONG = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

/** A calendar date (no zone) as [year, month 1–12, day], from YYYY-MM-DD. */
function ymd(s: string): [number, number, number] {
  const [y, m, d] = s.split('-').map(Number);
  return [y, m, d];
}
const utc = (y: number, m: number, d: number) => new Date(Date.UTC(y, m - 1, d));
const iso = (t: Date) => t.toISOString().slice(0, 10);

/** A run's period: "Nov 2026", "Q3 2026", or "Nov 17–23" / "Nov 30 – Dec 6". */
export function periodText(r: Pick<ReportRun, 'period_start' | 'period_end'>): string {
  const [y, m, d] = ymd(r.period_start);
  const [y2, m2, d2] = ymd(r.period_end);
  const lastOfMonth = (yy: number, mm: number) => utc(yy, mm + 1, 0).getUTCDate();
  if (d === 1 && y === y2 && d2 === lastOfMonth(y2, m2)) {
    if (m === m2) return `${MONTHS[m - 1]} ${y}`;
    if (m2 === m + 2 && (m - 1) % 3 === 0) return `Q${(m - 1) / 3 + 1} ${y}`;
  }
  if (m === m2 && y === y2) return `${MONTHS[m - 1]} ${d}–${d2}`;
  return `${MONTHS[m - 1]} ${d} – ${MONTHS[m2 - 1]} ${d2}`;
}

/** Now as a calendar date and clock in a time zone. */
function zonedNow(timeZone: string, now: Date): { y: number; m: number; d: number; hm: string } | null {
  try {
    const parts = Object.fromEntries(
      new Intl.DateTimeFormat('en-US', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
        .formatToParts(now)
        .map((p) => [p.type, p.value]),
    );
    return { y: Number(parts.year), m: Number(parts.month), d: Number(parts.day), hm: `${parts.hour}:${parts.minute}` };
  } catch {
    return null;
  }
}

/**
 * The next report after now, as the server's Schedule.NextSend makes it: the first period whose send day and time
 * (in the report's time zone) are after now. Calendar arithmetic only, so it is exact in every zone. Null for an
 * unknown time zone or a malformed time.
 */
export function nextReport(cadence: ReportCadence, sendDay: number, sendTime: string, timeZone: string, now: Date = new Date()): { at: string; covers: string } | null {
  const z = zonedNow(timeZone, now);
  if (!z || !/^([01]\d|2[0-3]):[0-5]\d$/.test(sendTime)) return null;
  const nowKey = `${iso(utc(z.y, z.m, z.d))}T${z.hm}`;
  const passed = (t: Date) => `${iso(t)}T${sendTime}` <= nowKey;
  let at: Date;
  let covers: string;
  if (cadence === 'weekly') {
    const today = utc(z.y, z.m, z.d);
    const monday = utc(z.y, z.m, z.d - ((today.getUTCDay() + 6) % 7));
    at = utc(monday.getUTCFullYear(), monday.getUTCMonth() + 1, monday.getUTCDate() + sendDay - 1);
    let start = utc(monday.getUTCFullYear(), monday.getUTCMonth() + 1, monday.getUTCDate() - 7);
    if (passed(at)) {
      at = utc(at.getUTCFullYear(), at.getUTCMonth() + 1, at.getUTCDate() + 7);
      start = monday;
    }
    covers = `Week of ${start.getUTCDate()} ${MONTHS[start.getUTCMonth()]} ${start.getUTCFullYear()}`;
  } else {
    const step = cadence === 'quarterly' ? 3 : 1;
    const first = cadence === 'quarterly' ? z.m - ((z.m - 1) % 3) : z.m;
    at = utc(z.y, first, sendDay);
    let start = utc(z.y, first - step, 1);
    if (passed(at)) {
      at = utc(z.y, first + step, sendDay);
      start = utc(z.y, first, 1);
    }
    covers =
      cadence === 'quarterly'
        ? `Q${Math.floor(start.getUTCMonth() / 3) + 1} ${start.getUTCFullYear()}`
        : `${MONTHS_LONG[start.getUTCMonth()]} ${start.getUTCFullYear()}`;
  }
  const day = `${WEEKDAYS[(at.getUTCDay() + 6) % 7].slice(0, 3)} ${at.getUTCDate()} ${MONTHS[at.getUTCMonth()]} ${at.getUTCFullYear()}`;
  return { at: `${day}, ${sendTime}`, covers };
}

/** The editor's thresholds table: per area, what Watch and Act compare, and which keys hold them. */
export interface ThresholdRow {
  area: string;
  metric: string;
  /** Areas a report type shows (spec §2 / decision 13). */
  types: ReportType[];
  watch: { key: keyof ReportThresholds; prefix: string; unit: string; step: number } | { text: string };
  act: { key: keyof ReportThresholds; prefix: string; unit: string; step: number } | { text: string };
}

export const THRESHOLD_ROWS: ThresholdRow[] = [
  { area: 'Backups', metric: 'Backup run success', types: ['executive', 'backups'], watch: { key: 'backup_success_watch', prefix: '<', unit: '%', step: 0.1 }, act: { key: 'backup_success_act', prefix: '<', unit: '%', step: 0.1 } },
  {
    area: 'Recoverability',
    metric: 'Covered backups not restore-tested in 90 days',
    types: ['executive', 'backups'],
    watch: { key: 'untested_watch', prefix: '>', unit: '', step: 1 },
    act: { key: 'untested_act_percent', prefix: '>', unit: '% of backups', step: 1 },
  },
  {
    area: 'Availability',
    metric: 'Customer-facing scenarios',
    types: ['executive'],
    watch: { key: 'availability_watch', prefix: '<', unit: '%', step: 0.01 },
    act: { text: 'a scenario below its own SLO' },
  },
  { area: 'Security', metric: 'Critical CVE MTTR (or the oldest open one, when none was fixed)', types: ['executive', 'security'], watch: { key: 'cve_mttr_watch_days', prefix: '>', unit: 'days', step: 0.5 }, act: { key: 'cve_mttr_act_days', prefix: '>', unit: 'days', step: 0.5 } },
  { area: 'Security', metric: 'Open critical CVEs with a fix not deployed', types: ['executive', 'security'], watch: { key: 'cve_fixable_watch', prefix: '≥', unit: 'CVEs', step: 1 }, act: { text: '—' } },
  { area: 'Security', metric: 'Credentials in ConfigMaps', types: ['executive', 'security'], watch: { key: 'configmap_credentials_watch', prefix: '≥', unit: 'credentials', step: 1 }, act: { text: '—' } },
  { area: 'Security', metric: 'Production namespaces without default-deny', types: ['executive', 'security'], watch: { key: 'no_default_deny_watch', prefix: '≥', unit: 'namespaces', step: 1 }, act: { text: '—' } },
  { area: 'Security', metric: 'Stale grants and guest approvers (all-cluster reports)', types: ['executive', 'security'], watch: { key: 'stale_access_watch', prefix: '≥', unit: '', step: 1 }, act: { text: '—' } },
  {
    area: 'Runtime',
    metric: 'Median time to acknowledge',
    types: ['executive', 'security'],
    watch: { key: 'runtime_tta_watch_hours', prefix: '>', unit: 'h', step: 1 },
    act: { key: 'runtime_tta_act_hours', prefix: '>', unit: 'h', step: 1 },
  },
  {
    area: 'Runtime',
    metric: 'Sensors down over 1 h · critical or high open over 4 h and not acknowledged at period end',
    types: ['executive', 'security'],
    watch: { key: 'runtime_sensors_watch', prefix: '≥', unit: 'sensors', step: 1 },
    act: { key: 'runtime_unacked_act', prefix: '≥', unit: 'incidents', step: 1 },
  },
  {
    area: 'Runtime',
    metric: 'Incidents that went quiet without being acknowledged',
    types: ['executive', 'security'],
    watch: { key: 'runtime_unattended_high_watch', prefix: '≥', unit: 'critical or high', step: 1 },
    act: { key: 'runtime_unattended_critical_act', prefix: '≥', unit: 'critical', step: 1 },
  },
  { area: 'Platform', metric: 'Clusters near or past end of life', types: ['executive'], watch: { key: 'eol_soon_watch', prefix: '≥', unit: 'within 90 days', step: 1 }, act: { key: 'past_eol_act', prefix: '≥', unit: 'past EOL', step: 1 } },
  {
    area: 'Change control',
    metric: 'Changes outside Olympos · unapproved or break-glass',
    types: ['executive', 'security'],
    watch: { key: 'outside_changes_watch', prefix: '≥', unit: 'outside', step: 1 },
    act: { key: 'unapproved_act', prefix: '≥', unit: 'unapproved', step: 1 },
  },
  {
    area: 'Cloud',
    metric: 'A subscription’s forecast against its budget',
    types: ['executive', 'cloud'],
    watch: { key: 'cloud_forecast_watch_pct', prefix: '>', unit: '% of budget', step: 1 },
    act: { key: 'cloud_forecast_act_pct', prefix: '>', unit: '% of budget', step: 1 },
  },
  {
    area: 'Cloud',
    metric: 'Exposed resources in production subscriptions',
    types: ['executive', 'cloud'],
    watch: { key: 'cloud_exposed_prod_watch', prefix: '≥', unit: 'resources', step: 1 },
    act: { text: '—' },
  },
  { area: 'Cloud', metric: 'High findings open over 30 days', types: ['executive', 'cloud'], watch: { text: 'at least 1' }, act: { text: '—' } },
];

/** The archive state of a run, as a badge. */
/** A run that failed before its snapshot was made (failed with no generated_at); a delivery that failed is not that. */
export function notMade(r: Pick<ReportRun, 'status' | 'generated_at'>): boolean {
  return r.status === 'failed' && !r.generated_at;
}

/**
 * A run's delivery in words: "sent", "1 failed", "sending", "not sent (late)". Accepted means accepted by the mail
 * server (or Slack), never "delivered". Null while there is no delivery to show (not archived yet, or none).
 */
export function deliveryState(r: Pick<ReportRun, 'delivery' | 'delivery_counts'>): { text: string; tone: Tone; title: string } | null {
  const counts = Object.values(r.delivery_counts ?? {});
  const sum = (k: 'accepted' | 'failed' | 'pending') => counts.reduce((n, c) => n + (c?.[k] ?? 0), 0);
  const failed = sum('failed');
  const accepted = sum('accepted');
  switch (r.delivery) {
    case 'skipped':
      return { text: 'not sent (late)', tone: 'mute', title: 'Made late after an outage: only the latest report of the definition is sent. This one is in the archive.' };
    case 'pending':
      return { text: 'sending', tone: 'info', title: `${sum('pending')} waiting; ${accepted} accepted so far` };
    case 'done':
      if (failed === 0) return { text: 'sent', tone: 'ok', title: `${plural(accepted, 'recipient')} accepted (by the mail server, or Slack)` };
      if (accepted === 0) return { text: `${failed} failed`, tone: 'crit', title: 'No recipient accepted it' };
      return { text: `${failed} failed`, tone: 'crit', title: `${accepted} accepted, ${failed} failed` };
  }
  return null;
}

/** The archive table's delivery cell: "Email 2 · Slack", "Email 1 · 1 failed". */
export function deliverySummary(r: Pick<ReportRun, 'delivery' | 'delivery_counts'>): string {
  if (r.delivery === 'none') return 'Not delivered (no recipients)';
  if (r.delivery === 'skipped') return 'Not sent: a newer report was';
  if (r.delivery === '') return '—';
  const parts: string[] = [];
  const e = r.delivery_counts.email;
  const s = r.delivery_counts.slack;
  if (e?.accepted) parts.push(`Email ${e.accepted}`);
  if (s?.accepted) parts.push('Slack');
  const failed = (e?.failed ?? 0) + (s?.failed ?? 0);
  const pending = (e?.pending ?? 0) + (s?.pending ?? 0);
  if (pending) parts.push(`${pending} waiting`);
  if (failed) parts.push(`${failed} failed`);
  return parts.join(' · ') || '—';
}

export function ArchiveBadge({ r }: { r: Pick<ReportRun, 'status' | 'generated_at' | 'archive_status' | 'signature_key_id' | 'archive_attempts'> }) {
  if (notMade(r)) return <Badge tone="crit">Not made</Badge>;
  if (r.status === 'queued') return <Badge tone="mute">Waiting for data</Badge>;
  switch (r.archive_status) {
    case 'archived':
      return (
        <Badge tone="ok" title={`Signed by ${r.signature_key_id}`}>
          <IconCheck className="ico" /> Signed
        </Badge>
      );
    case 'failed':
      return <Badge tone="crit">Archive failed</Badge>;
  }
  return <Badge tone="info">{r.archive_attempts > 0 ? `Archiving · attempt ${r.archive_attempts + 1}` : 'Archiving'}</Badge>;
}

/**
 * The frame an archived report or a preview is shown in. The server's page is framed by URL, so its own sandboxing
 * Content-Security-Policy applies (the SPA's policy would block its inline styles in a srcdoc). The mock API answers
 * fetch only, so in mock mode the fetched page goes in as srcdoc.
 */
export function ReportFrame({ src, html, title }: { src: string; html?: string; title: string }) {
  if (import.meta.env.VITE_MOCK && html !== undefined) return <iframe className="report-frame" title={title} sandbox="" srcDoc={html} />;
  return <iframe className="report-frame" title={title} sandbox="" src={src} />;
}
