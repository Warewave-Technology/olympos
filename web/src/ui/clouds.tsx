// Shared parts of the Clouds pages (SPEC §22, docs/design/clouds-*.html): the query keys, the provider tabs, the
// write-access banner of the self-check, the attention and role cells. Every Azure-provided string (names, tags,
// roles, scopes, types) is rendered as React text: never as HTML and never as a link target.
import type { ReactNode } from 'react';
import { Link } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import type {
  CloudAttention,
  CloudCostBudget,
  CloudFinding,
  CloudPostureSource,
  CloudRoles,
  CloudSeverities,
  CloudSourceState,
  CloudSubscriptionList,
  CloudSubscriptionRow,
  CloudWriteRole,
  Environment,
} from '../api/types';
import { plural, shortId } from '../lib/format';
import { envTone } from './EnvBadge';
import { IconCheck } from './icons';
import { Badge, type Tone } from './kit';
import type { RefreshKeys } from './RefreshControl';

export const cloudsKey = ['clouds'] as const;
export const cloudStatusKey = ['clouds', 'status'] as const;
export const cloudSubscriptionsKey = ['clouds', 'azure', 'subscriptions'] as const;
export const cloudSubscriptionKey = (id: string) => ['clouds', 'azure', 'subscription', id] as const;
/** Below the subscription's key, so Refresh and an acceptance re-read them with it. */
export const cloudFindingsKey = (id: string) => [...cloudSubscriptionKey(id), 'findings'] as const;
export const cloudChangesKey = (id: string) => [...cloudSubscriptionKey(id), 'changes'] as const;
export const cloudCostKey = (id: string) => [...cloudSubscriptionKey(id), 'cost'] as const;
export const cloudCostAlertsKey = (id: string) => [...cloudSubscriptionKey(id), 'cost-alerts'] as const;
export const cloudConnectionKey = ['clouds', 'azure', 'connection'] as const;
export const cloudSettingsKey = ['clouds', 'settings'] as const;

/** What Refresh re-reads on the Clouds overview. */
export const CLOUDS_REFRESH_KEYS = [cloudSubscriptionsKey, cloudStatusKey] as const satisfies RefreshKeys;
/** What Refresh re-reads on a subscription's pages: the subscription (with its inventory), then the list (the banner). */
export const cloudSubscriptionRefreshKeys = (id: string) => [cloudSubscriptionKey(id), cloudSubscriptionsKey] as const satisfies RefreshKeys;

export function useCloudSubscriptions() {
  return useQuery({ queryKey: cloudSubscriptionsKey, queryFn: ({ signal }) => api.get<CloudSubscriptionList>('/clouds/azure/subscriptions', undefined, signal) });
}

/** An env value written one way, as the server's environment.Value: trimmed, lower case, production as prod, stg as staging. */
export function envValue(v: string | undefined): string {
  const s = (v ?? '').trim().toLowerCase();
  return s === 'production' ? 'prod' : s === 'stg' ? 'staging' : s;
}

/**
 * The labels a scope selector is matched against for a subscription, as the server's authz.SubscriptionLabels: its ID
 * (lower case) and env from its env tag (the tag name without case; the value as envValue writes it), when set.
 */
export function subscriptionLabels(s: Pick<CloudSubscriptionRow, 'subscription_id' | 'tags'>): Record<string, string> {
  const labels: Record<string, string> = { 'olympos.io/subscription': s.subscription_id.toLowerCase() };
  const tags = s.tags ?? {};
  const env =
    envValue(tags.env) ||
    Object.keys(tags)
      .filter((k) => k.toLowerCase() === 'env')
      .sort()
      .map((k) => envValue(tags[k]))
      .find((v) => v);
  if (env) labels.env = env;
  return labels;
}

/** "8f21…c04a": the first and last four characters of a subscription ID. */
export function shortSubscription(id: string): string {
  return shortId(id, 4, 4);
}

/** The provider tabs: Azure now; AWS and GCP later. */
export function ProviderTabs({ azure }: { azure: number | undefined }) {
  return (
    <nav className="tabs" aria-label="Cloud providers">
      <Link to="/clouds" className="on" aria-current="page">
        Azure{azure !== undefined ? ` · ${plural(azure, 'subscription')}` : ''}
      </Link>
      <button type="button" disabled title="Not supported yet">
        AWS · later
      </button>
      <button type="button" disabled title="Not supported yet">
        GCP · later
      </button>
    </nav>
  );
}

/** The environment of a subscription (its env tag); No env is treated as production. */
export function CloudEnvBadge({ environment }: { environment: Environment }) {
  const noEnv = environment.label === 'No env';
  return (
    <Badge tone={envTone(environment)} title={noEnv ? 'No env tag: treated as production' : undefined}>
      {environment.label}
    </Badge>
  );
}

/**
 * The self-check's banner (SPEC §22.4): the identity Olympos uses holds a role that can write. Collection goes on and
 * Clouds still never writes; the admin should remove the assignment.
 */
export function WriteAccessBanner({ roles }: { roles: CloudWriteRole[] | undefined }) {
  if (!roles || roles.length === 0) return null;
  const [first, ...rest] = roles;
  return (
    <div className="note warn" role="note" aria-label="Write access">
      <b>Olympos&rsquo;s Azure identity can write.</b> It holds <b>{first.role}</b> on <span className="mono wrap">{first.scope}</span>
      {rest.length > 0 && <> (+{rest.length} more)</>}
      {first.actions.length > 0 && (
        <>
          , which allows <span className="mono">{first.actions.join(', ')}</span>
        </>
      )}
      . Clouds still never writes: every call goes through a read-only allowlist. Remove the assignment and keep Reader, Security Reader and Cost Management Reader only.
    </div>
  );
}

export const ATTENTION_LABEL: Record<CloudAttention, string> = {
  aks_not_in_olympos: 'AKS not in Olympos',
  missing_role: 'Reader missing',
  partly_collected: 'Partly collected',
  collection_failed: 'Collection failed',
  forecast_over_budget: 'Forecast over budget',
};
const ATTENTION_TONE: Record<CloudAttention, Tone> = { aks_not_in_olympos: 'warn', missing_role: 'crit', partly_collected: 'warn', collection_failed: 'crit', forecast_over_budget: 'crit' };

/** The attention badges of a subscription, in the order the server gives them. */
export function CloudAttentionBadges({ s }: { s: Pick<CloudSubscriptionRow, 'attention' | 'aks_not_in_olympos'> }) {
  if (s.attention.length === 0) return null;
  return (
    <span className="inline-sm wrap-gap">
      {s.attention.map((a) => (
        <Badge key={a} tone={ATTENTION_TONE[a] ?? 'mute'}>
          {a === 'aks_not_in_olympos' ? `${s.aks_not_in_olympos} ${ATTENTION_LABEL[a]}` : (ATTENTION_LABEL[a] ?? a)}
        </Badge>
      ))}
    </span>
  );
}

/** The three roles Clouds asks for, as the role matrix names them. */
export const ROLE_NAMES: [keyof CloudRoles, string][] = [
  ['reader', 'Reader'],
  ['security_reader', 'Security Reader'],
  ['cost_management_reader', 'Cost Management Reader'],
];

/** A tick when the role is assigned, a dash when not; both with a text alternative. */
export function RoleTick({ ok, role }: { ok: boolean; role: string }) {
  return ok ? (
    <IconCheck className="ico ico-ok" label={`${role}: assigned`} />
  ) : (
    <span className="muted" role="img" aria-label={`${role}: not assigned`}>
      —
    </span>
  );
}

/** The roles of a subscription, compact: three ticks when all are assigned, else what is missing. */
export function RolesCell({ roles }: { roles: CloudRoles }) {
  if (!roles.reader) return <Badge tone="crit">No Reader</Badge>;
  if (!roles.security_reader && !roles.cost_management_reader) return <Badge tone="warn">Reader only</Badge>;
  return (
    <span className="inline-sm" style={{ gap: 2 }}>
      {ROLE_NAMES.map(([k, name]) => (
        <RoleTick key={k} ok={roles[k]} role={name} />
      ))}
    </span>
  );
}

// ------------------------------------------------------------ posture (C2)

/** An ARM type that may break after each "/" (microsoft.network/<wbr>networksecuritygroups). */
export function ArmType({ type }: { type: string }) {
  const parts = type.split('/');
  return (
    <>
      {parts.map((p, i) => (
        <span key={i}>
          {p}
          {i < parts.length - 1 && (
            <>
              /<wbr />
            </>
          )}
        </span>
      ))}
    </>
  );
}

export const SOURCE_LABEL: Record<CloudPostureSource, string> = { olympos: 'Olympos', defender: 'Defender', policy: 'Policy', advisor: 'Advisor' };
export const SOURCE_ORDER: CloudPostureSource[] = ['olympos', 'defender', 'policy', 'advisor'];
/** The role whose absence makes a source's reads forbidden. */
const SOURCE_ROLE: Record<CloudPostureSource, string> = { olympos: 'Reader', defender: 'Security Reader', policy: 'Reader', advisor: 'Reader' };

/** A source label: Olympos, Defender, Policy, Advisor. */
export function SourceLabel({ source, children }: { source: CloudPostureSource; children?: ReactNode }) {
  return <span className={`src-label ${source}`}>{children ?? SOURCE_LABEL[source] ?? source}</span>;
}

/** The labels of a finding: the same issue from two sources is one finding with both labels. */
export function SourceLabels({ sources }: { sources: CloudPostureSource[] }) {
  return (
    <span className="src-labels">
      {sources.map((s) => (
        <SourceLabel key={s} source={s} />
      ))}
    </span>
  );
}

export const SEVERITY_LABEL: Record<CloudFinding['severity'], [string, Tone]> = { high: ['High', 'crit'], medium: ['Medium', 'warn'], low: ['Low', 'info'] };

export function SeverityBadge({ severity }: { severity: CloudFinding['severity'] }) {
  const [label, tone] = SEVERITY_LABEL[severity] ?? [severity, 'mute'];
  return <Badge tone={tone}>{label}</Badge>;
}

/** Open findings as three counts, high · medium · low, with a text alternative. */
export function SeverityCounts({ f }: { f: CloudSeverities }) {
  const text = `${f.high} high, ${f.medium} medium, ${f.low} low`;
  return (
    <span className="sev-hml" role="img" aria-label={text} title={text}>
      <span className={f.high ? 'h' : 'zero'}>{f.high}</span>
      <span className={f.medium ? 'm' : 'zero'}>{f.medium}</span>
      <span className={f.low ? 'l' : 'zero'}>{f.low}</span>
    </span>
  );
}

/** The secure score in percent, or undefined without Defender. */
export function secureScorePct(s: Pick<CloudSubscriptionRow, 'secure_score' | 'secure_score_max'>): number | undefined {
  if (s.secure_score === undefined || s.secure_score === null || !s.secure_score_max) return undefined;
  return Math.round((s.secure_score / s.secure_score_max) * 100);
}

/** Defender's reads succeeded on the last posture run. */
export const defenderRead = (s: Pick<CloudSubscriptionRow, 'posture_sources'>) => s.posture_sources?.defender === 'ok' || s.posture_sources?.defender === 'partial';

/** Why the secure score is "—". */
export function noScoreReason(s: Pick<CloudSubscriptionRow, 'posture_sources' | 'posture_at'>): string {
  const d = s.posture_sources?.defender;
  if (!s.posture_at && !d) return 'after the first posture run';
  if (d === 'forbidden') return 'Defender not read: assign Security Reader';
  if (d === 'failed') return 'the Defender read failed';
  return 'no secure score from Defender';
}

export interface SourceProblem {
  source: CloudPostureSource;
  state: CloudSourceState;
  text: string;
}

/** The sources of the last posture run that are not ok, each with what to do. */
export function sourceProblems(s: Pick<CloudSubscriptionRow, 'posture_sources' | 'posture_error'>): SourceProblem[] {
  const out: SourceProblem[] = [];
  for (const src of SOURCE_ORDER) {
    const st = s.posture_sources?.[src];
    if (!st || st === 'ok') continue;
    const label = SOURCE_LABEL[src];
    const text =
      st === 'forbidden'
        ? `${label}: not read. The identity’s roles do not allow it: assign ${SOURCE_ROLE[src]} to Olympos’s Azure identity on this subscription.${src === 'defender' ? ' Olympos’s own rules still run.' : ''}`
        : st === 'failed'
          ? `${label}: the last read failed${s.posture_error ? `. ${s.posture_error}` : '.'}`
          : `${label}: partly read; the read stopped at a limit.`;
    out.push({ source: src, state: st, text });
  }
  return out;
}

/** The posture source states that are not ok, with the reason; nothing when all are. */
export function PostureSourceNotes({ s }: { s: Pick<CloudSubscriptionRow, 'posture_sources' | 'posture_error' | 'posture_status'> }) {
  const problems = sourceProblems(s);
  if (problems.length === 0) {
    if (s.posture_status === 'failed' && s.posture_error)
      return (
        <div className="note crit" role="note" aria-label="Posture sources">
          <b>The last posture run failed.</b> {s.posture_error}
        </div>
      );
    return null;
  }
  const crit = problems.some((p) => p.state === 'failed');
  return (
    <div className={`note ${crit ? 'crit' : 'warn'}`} role="note" aria-label="Posture sources">
      <b>Not every posture source was read.</b>
      <ul className="note-list">
        {problems.map((p) => (
          <li key={p.source}>{p.text}</li>
        ))}
      </ul>
    </div>
  );
}

// ------------------------------------------------------------ cost (C3)

const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const MONTH_LONG = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

/**
 * An amount in the subscription's cost currency: "€13,880" (whole units by default; `cents` for small amounts and
 * the budget). An unknown currency code falls back to "13,880 XYZ".
 */
export function costMoney(n: number | null | undefined, currency: string | undefined, cents = false): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '—';
  const digits = cents ? 2 : 0;
  try {
    if (currency) return new Intl.NumberFormat('en-US', { style: 'currency', currency, minimumFractionDigits: digits, maximumFractionDigits: digits }).format(n);
  } catch {
    /* an unknown currency code */
  }
  const num = n.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits });
  return currency ? `${num} ${currency}` : num;
}

/** A YYYY-MM-DD day, read as a calendar day (no time zone shift). */
export function parseDay(day: string): { y: number; m: number; d: number } {
  const [y, m, d] = day.split('-').map(Number);
  return { y, m: m - 1, d };
}

/** "Dec 10" of a YYYY-MM-DD day. */
export function dayLabel(day: string | undefined): string {
  if (!day) return '—';
  const { m, d } = parseDay(day);
  return `${MONTH_NAMES[m] ?? ''} ${d}`;
}

/** "December" of a YYYY-MM month (or of a YYYY-MM-DD day). */
export function monthName(month: string | undefined): string {
  if (!month) return '';
  return MONTH_LONG[Number(month.split('-')[1]) - 1] ?? month;
}

/** "Nov 1–10": the same days of the month before up_to's month, as the API sums them. */
export function lastMonthSameDays(upTo: string): string {
  const { y, m, d } = parseDay(upTo);
  const prev = m === 0 ? 11 : m - 1;
  const days = new Date(Date.UTC(m === 0 ? y - 1 : y, prev + 1, 0)).getUTCDate();
  const end = Math.min(d, days);
  return end === 1 ? `${MONTH_NAMES[prev]} 1` : `${MONTH_NAMES[prev]} 1–${end}`;
}

/** The change from last to now in percent (one decimal), or undefined without a base. */
export function costChangePct(now: number, last: number | undefined): number | undefined {
  if (last === undefined || last === null || !(last > 0)) return undefined;
  return Math.round(((now - last) / last) * 1000) / 10;
}

/** "▲ 12.6 %" (up, in the alert colour: cost grew) or "▼ 2.3 %"; "new" without a base. */
export function CostChange({ now, last, arrow = true }: { now: number; last: number | undefined; arrow?: boolean }) {
  const p = costChangePct(now, last);
  if (p === undefined) return now > 0 ? <span className="muted">new</span> : <span className="muted">—</span>;
  if (p === 0) return <span className="muted">±0 %</span>;
  const up = p > 0;
  const text = arrow ? `${up ? '▲' : '▼'} ${Math.abs(p).toFixed(1)} %` : `${up ? '+' : '−'}${Math.abs(p).toFixed(1)} %`;
  return (
    <span className={up ? 'up' : 'down'} title={`${up ? 'Up' : 'Down'} ${Math.abs(p).toFixed(1)} % vs the same days last month`}>
      {text}
    </span>
  );
}

/** The part of the budget used, in percent (rounded), or undefined without a budget. */
export function budgetPct(value: number, budget: number | undefined): number | undefined {
  if (!budget || budget <= 0) return undefined;
  return Math.round((value / budget) * 100);
}

/** A small budget bar with its percentage: green, amber from 80 %, red from 100 %. */
export function BudgetMeter({ pct, label }: { pct: number | undefined; label?: string }) {
  if (pct === undefined) return <span className="muted">no budget</span>;
  const tone = pct >= 100 ? 'crit' : pct >= 80 ? 'warn' : 'ok';
  return (
    <span className="usage" title={label}>
      <span className="bar" role="img" aria-label={label ?? `${pct} % of the budget`}>
        <span className={tone} style={{ width: `${Math.min(100, Math.max(2, pct))}%` }} />
      </span>
      <span className="mono">{pct} %</span>
    </span>
  );
}

/** "Azure budget bdg-prod" or "Olympos budget": where the budget comes from. */
export function budgetSource(b: CloudCostBudget): string {
  return b.source === 'azure' ? `Azure budget${b.name ? ` ${b.name}` : ''}` : 'Olympos budget';
}

/** The short form of noCostReason, for a table cell's title or a stat card. */
export function costShortReason(c: { status: string; up_to?: string } | undefined): string | undefined {
  if (!c || c.status === '') return 'not read yet';
  if (c.status === 'forbidden') return 'not read: assign Cost Management Reader';
  if (!c.up_to) return c.status === 'failed' ? 'the last cost read failed' : 'no cost data yet';
  return undefined;
}

/** Why a subscription shows no cost numbers, or undefined when it has some. */
export function noCostReason(c: { status: string; up_to?: string; error?: string } | undefined): string | undefined {
  if (!c || c.status === '') return 'Cost is read every 6 hours once the subscription is monitored; not read yet.';
  if (c.status === 'forbidden') return 'Not read: the identity’s roles do not allow it. Assign Cost Management Reader to Olympos’s Azure identity on this subscription.';
  if (!c.up_to) return c.status === 'failed' ? `The last cost read failed${c.error ? `: ${c.error}` : '.'}` : 'Azure returned no cost for this month yet.';
  return undefined;
}
