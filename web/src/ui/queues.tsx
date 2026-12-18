// Shared pieces of the Queues pages (docs/design/queues-*.html, SPEC §21).
import { useSyncExternalStore } from 'react';
import { Link } from '@tanstack/react-router';
import { serverBusy } from '../api/client';
import type { QueueAttention, QueueClusterRow, QueueConsumer, QueueConsumerState, QueueHealth, QueuePodRef, QueueRule, QueueStream } from '../api/types';
import { age, duration, ibytes } from '../lib/format';
import type { QueueTab } from '../router';
import { CheckIcon, IconInfo } from './icons';
import { Badge, type Tone } from './kit';

const HEALTH: Record<QueueHealth, { label: string; tone: Tone; title: string }> = {
  healthy: { label: 'Healthy', tone: 'ok', title: 'Every expected server answered and says it is healthy.' },
  degraded: { label: 'Degraded', tone: 'warn', title: 'A server did not answer, says it is not healthy, or fewer servers run than the workload asks for.' },
  down: { label: 'Down', tone: 'crit', title: 'No server answered the last collection.' },
  unknown: { label: 'Unknown', tone: 'mute', title: 'Not collected yet, not read, or the agent is offline.' },
};

export function QueueHealthBadge({ health }: { health: QueueHealth }) {
  const h = HEALTH[health] ?? HEALTH.unknown;
  return (
    <Badge tone={h.tone} title={h.title}>
      {h.label}
    </Badge>
  );
}

export const healthLabel = (h: QueueHealth) => (HEALTH[h] ?? HEALTH.unknown).label;

/** "48,210" up to 100,000, then "412k", "8.4M". */
export function count(n: number | null | undefined): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—';
  const a = Math.abs(n);
  if (a < 100_000) return Math.round(n).toLocaleString('en-US');
  if (a < 1_000_000) return `${Math.round(n / 1000)}k`;
  if (a < 1_000_000_000) return `${(n / 1_000_000).toFixed(n < 10_000_000 ? 2 : 1).replace(/\.?0+$/, '')}M`;
  return `${(n / 1_000_000_000).toFixed(1).replace(/\.0$/, '')}B`;
}

/** A rate per second: "18.2k", "310", "0.4"; "—" before there are two samples. */
export function rate(n: number | null | undefined): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—';
  if (n < 10) return n === 0 ? '0' : n.toFixed(1).replace(/\.0$/, '');
  if (n < 1000) return String(Math.round(n));
  if (n < 1_000_000) return `${(n / 1000).toFixed(1).replace(/\.0$/, '')}k`;
  return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, '')}M`;
}

export const pct = (n: number | null | undefined) => (n === null || n === undefined ? '—' : `${Math.round(n)} %`);

/** Seconds as "7 d", "30 d", "6 h", "2 m"; "∞" for none. */
export function maxAge(s: number): string {
  if (!s) return '∞';
  if (s % 86400 === 0) return `${s / 86400} d`;
  if (s % 3600 === 0) return `${s / 3600} h`;
  if (s % 60 === 0) return `${s / 60} m`;
  return duration(s);
}

/** A usage bar with its percentage. */
export function UsageBar({ pct: p, label }: { pct: number | null; label: string }) {
  if (p === null) return <span className="muted">—</span>;
  const tone = p >= 90 ? 'crit' : p >= 80 ? 'warn' : '';
  return (
    <span className="usage" title={label}>
      <span className="bar" aria-hidden="true">
        <span className={tone} style={{ width: `${Math.min(100, Math.max(2, p))}%` }} />
      </span>
      <span className="mono">{pct(p)}</span>
    </span>
  );
}

export const KIND_LABEL: Record<QueueStream['kind'], string> = { stream: 'Stream', kv: 'KV bucket', object: 'Object store' };

/** "pull · durable" and "ack explicit · 30 s". */
export function consumerType(c: QueueConsumer): { kind: string; ack: string } {
  const ack = [`ack ${c.ack_policy || '—'}`];
  if (c.ack_policy !== 'none' && c.ack_wait_seconds) ack.push(maxAge(c.ack_wait_seconds).replace(' ', ' '));
  return { kind: `${c.kind} · ${c.durable ? 'durable' : 'ephemeral'}`, ack: ack.join(' · ') };
}

/** Clients · waiting: bound clients of a push consumer, waiting pull requests of a pull consumer (design Changes 2). */
export function clientsOrWaiting(c: QueueConsumer): string {
  if (c.kind === 'push') {
    const n = c.bound_clients ?? 0;
    return n === 1 ? '1 client' : `${n} clients`;
  }
  return `${c.waiting ?? 0} waiting`;
}

/** "3 s", "42 min" since the time; "—" for never. */
export function since(iso: string | null, now: number): string {
  return iso ? age(iso, now) : '—';
}

/** The pod of a client IP, or the explanation that it is none. */
export function PodCell({ pod }: { pod: QueuePodRef | null }) {
  if (!pod) return <span className="muted">— (not a pod in this cluster)</span>;
  return (
    <span className="mono" title={`${pod.workload_kind} ${pod.namespace}/${pod.workload_name}`}>
      {pod.name}
    </span>
  );
}

export const storeText = (used: number, max: number) => (max ? `${ibytes(used)} / ${ibytes(max)}` : used ? ibytes(used) : '—');

/** The cluster's place: "prod-aks-weu-01 › messaging". */
export const placeText = (c: Pick<QueueClusterRow, 'cluster_name' | 'namespace'>) => `${c.cluster_name} › ${c.namespace}`;

/** Why the last collection failed, in words. */
export function collectionProblem(c: QueueClusterRow): string | null {
  switch (c.collection_error) {
    case '':
      return c.collected_at ? null : 'Not collected yet: the first collection runs within one interval (30 s by default).';
    case 'agent_offline':
      return "The cluster's agent is not connected, so nothing new is read.";
    case 'not_read':
      return c.collection_detail ?? 'The monitor port is not read.';
    case 'late':
      return c.collection_detail ?? 'No collection has started for two intervals: the collector is behind, or not running.';
    case 'no_server':
      return `No server answered the last ${c.collection_failures > 1 ? `${c.collection_failures} collections` : 'collection'}${c.collection_detail ? `: ${c.collection_detail}` : '.'}`;
    default:
      return `The last collection failed${c.collection_detail ? `: ${c.collection_detail}` : '.'}`;
  }
}

/** Time ranges of the charts, kept in the URL (range). */
export const QUEUE_RANGES = ['1h', '6h', '24h', '7d', '14d', '30d', '90d'] as const;
export type QueueRange = (typeof QUEUE_RANGES)[number];
export const RANGE_LABEL: Record<QueueRange, string> = { '1h': '1 h', '6h': '6 h', '24h': '24 h', '7d': '7 d', '14d': '14 d', '30d': '30 d', '90d': '90 d' };
export const RANGE_MS: Record<QueueRange, number> = {
  '1h': 3600_000,
  '6h': 6 * 3600_000,
  '24h': 24 * 3600_000,
  '7d': 7 * 86400_000,
  '14d': 14 * 86400_000,
  '30d': 30 * 86400_000,
  '90d': 90 * 86400_000,
};

// ---------------------------------------------------------------- diagnoses (SPEC §21.5)

const SEV_RANK = { crit: 0, warn: 1, info: 2 } as const;
const SEV_TONE: Record<QueueAttention['severity'], Tone> = { crit: 'crit', warn: 'warn', info: 'info' };

/** A rule's findings in a few words, for a badge: "2 stuck on acks", "R1". */
const SHORT: Record<QueueRule, (n: number) => string> = {
  consumer_stuck: (n) => `${n} stuck on acks`,
  consumer_lag: (n) => `${n} growing lag`,
  consumer_inactive: (n) => `${n} inactive`,
  redelivery_storm: (n) => `${n} redelivery storm${n === 1 ? '' : 's'}`,
  stream_limit: (n) => `${n} near a limit`,
  replica_behind: (n) => `${n} lagging replica${n === 1 ? '' : 's'}`,
  stream_r1: () => 'R1 streams',
  slow_consumer: (n) => `slow consumers on ${n} server${n === 1 ? '' : 's'}`,
  server_down: () => 'servers down',
  route_down: () => 'routes down',
  server_restart: (n) => `${n} restarted`,
  storage_high: (n) => `storage high on ${n}`,
  version_skew: () => 'version skew',
  collection_failed: () => 'not collected',
  collection_truncated: () => 'partly collected',
};

/** The findings grouped by rule, worst first: one badge each. */
export function attentionGroups(items: QueueAttention[], withInfo = true): { rule: QueueRule; severity: QueueAttention['severity']; n: number; text: string; titles: string }[] {
  const by = new Map<QueueRule, { severity: QueueAttention['severity']; n: number; titles: string[] }>();
  for (const a of items) {
    if (!withInfo && a.severity === 'info') continue;
    const g = by.get(a.rule) ?? { severity: a.severity, n: 0, titles: [] };
    g.n++;
    if (SEV_RANK[a.severity] < SEV_RANK[g.severity]) g.severity = a.severity;
    if (g.titles.length < 5) g.titles.push(a.title);
    by.set(a.rule, g);
  }
  return [...by.entries()]
    .map(([rule, g]) => ({ rule, severity: g.severity, n: g.n, text: (SHORT[rule] ?? ((x: number) => `${x} ${rule}`))(g.n), titles: g.titles.join('\n') }))
    .sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.n - a.n);
}

/** The Attention column: a badge per rule, worst first; "—" when there is none. */
export function AttentionBadges({ items, max = 2, withInfo = false }: { items: QueueAttention[]; max?: number; withInfo?: boolean }) {
  const groups = attentionGroups(items, withInfo);
  if (groups.length === 0) return <span className="muted">—</span>;
  const shown = groups.slice(0, max);
  const more = groups.slice(max);
  return (
    <span className="inline wrap-gap">
      {shown.map((g) => (
        <Badge key={g.rule} tone={SEV_TONE[g.severity]} title={g.titles}>
          {g.text}
        </Badge>
      ))}
      {more.length > 0 && (
        <span className="muted small" title={more.map((g) => g.text).join(', ')}>
          +{more.length}
        </span>
      )}
    </span>
  );
}

/** Where a finding is about, as the cluster page's search (none for the cluster as a whole). */
export function attentionSearch(a: QueueAttention): { tab: QueueTab; stream?: string; account?: string; consumer?: string; state?: string } | null {
  if (a.consumer) return { tab: 'streams', stream: a.stream, account: a.account, consumer: a.consumer };
  if (a.stream) return { tab: 'streams', stream: a.stream, account: a.account };
  if (a.rule === 'slow_consumer') return { tab: 'connections', state: 'slow' };
  return null;
}

/** Needs attention: one line per finding with its detail and a link to what it is about. */
export function AttentionList({ clusterId, items, range }: { clusterId: string; items: QueueAttention[]; range?: string }) {
  const sorted = [...items].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  return (
    <div>
      {sorted.map((a, i) => {
        const to = attentionSearch(a);
        return (
          <div className="ck" key={`${a.rule}/${a.account}/${a.stream}/${a.consumer}/${a.server}/${i}`}>
            {a.severity === 'crit' ? (
              <Badge tone="crit" className="ico" title="Critical">
                !
              </Badge>
            ) : a.severity === 'warn' || a.rule === 'server_restart' ? (
              <CheckIcon ok={a.severity !== 'warn'} warn={a.severity === 'warn'} label={a.severity === 'warn' ? 'Warning' : 'Recovered'} />
            ) : (
              <IconInfo className="ico ico-muted" label="For information" />
            )}
            <div>
              <div>
                {to ? (
                  <Link to="/queues/$id" params={{ id: clusterId }} search={{ ...to, range: range as never }}>
                    {a.title}
                  </Link>
                ) : (
                  a.title
                )}
                {a.alert && a.severity !== 'info' && <span className="muted small"> · alert</span>}
              </div>
              {a.detail && <div className="d">{a.detail}</div>}
            </div>
          </div>
        );
      })}
    </div>
  );
}

const CONSUMER_STATE: Record<QueueConsumerState, { label: string; tone: Tone; title: string }> = {
  ok: { label: 'OK', tone: 'ok', title: 'No diagnosis.' },
  stuck: { label: 'Stuck on acks', tone: 'crit', title: 'Ack pending at its max, and no ack for as long.' },
  redelivery: { label: 'Redelivery storm', tone: 'warn', title: 'Redelivered grows by more than 10 % of the deliveries.' },
  lag: { label: 'Lag growing', tone: 'warn', title: 'Pending grows and is above the lag alert’s threshold.' },
  inactive: { label: 'Inactive', tone: 'mute', title: 'Pending messages and no delivery for longer than its inactive threshold, or a day.' },
  unknown: { label: 'Unknown', tone: 'mute', title: 'Its leader did not answer: its numbers come from a follower and are not judged.' },
};

export const CONSUMER_STATES = ['ok', 'stuck', 'redelivery', 'lag', 'inactive', 'unknown'] as const satisfies readonly QueueConsumerState[];
export const consumerStateLabel = (s: QueueConsumerState) => (CONSUMER_STATE[s] ?? CONSUMER_STATE.ok).label;

/** A consumer's state: OK, Stuck on acks, Redelivery storm, Lag growing, Inactive · 2 d. */
export function ConsumerStateBadge({ c, now }: { c: QueueConsumer; now: number }) {
  const st = CONSUMER_STATE[c.state] ?? CONSUMER_STATE.ok;
  const finding = c.attention.find((a) => a.rule !== 'consumer_lag' || c.state === 'lag');
  let label = st.label;
  if (c.state === 'inactive') {
    const last = c.last_delivery ?? c.created;
    if (last) label += ` · ${age(last, now)}`;
  }
  return (
    <Badge tone={st.tone} title={finding?.detail ?? st.title}>
      {label}
    </Badge>
  );
}

/**
 * While a page's read waits because the server answered "busy" (it reads as many large NATS snapshots as it may at
 * once, docs/security-model.md): says so, plainly, instead of an error. The read is tried again on its own.
 */
export function BusyNote() {
  const busy = useSyncExternalStore(serverBusy.subscribe, serverBusy.get);
  if (!busy) return null;
  return (
    <div className="note warn" role="status">
      Olympos is busy reading other large NATS snapshots. Retrying in a few seconds…
    </div>
  );
}
