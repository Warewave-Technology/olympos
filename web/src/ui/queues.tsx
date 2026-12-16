// Shared pieces of the Queues pages (docs/design/queues-*.html, SPEC §21).
import type { QueueClusterRow, QueueConsumer, QueueHealth, QueuePodRef, QueueStream } from '../api/types';
import { age, duration, ibytes } from '../lib/format';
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
