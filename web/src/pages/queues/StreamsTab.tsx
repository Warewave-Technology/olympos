// Streams of a NATS cluster (docs/design/queues-streams.html): filters, quick filters and the streams table. KV buckets
// and object stores are streams with a kind.
import { useMemo } from 'react';
import { useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ItemList, QueueCluster, QueueStream } from '../../api/types';
import { ibytes } from '../../lib/format';
import { QUEUE_QUICK, queueClusterRoute } from '../../router';
import { DataTable, type Column } from '../../ui/DataTable';
import { Badge, EmptyState } from '../../ui/kit';
import { AttentionBadges, count, KIND_LABEL, maxAge, pct } from '../../ui/queues';
import { Select } from '../../ui/Select';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';
import { queueClusterKey } from './QueueClusterPage';

/** A stream counts as near a limit at 90 % of messages, bytes or age (the design's stream_limit rule). */
export const NEAR_LIMIT = 90;

export function useStreams(id: string) {
  return useQuery({ queryKey: [...queueClusterKey(id), 'streams'], queryFn: () => api.get<ItemList<QueueStream>>(`/queues/clusters/${id}/streams`) });
}

type Quick = (typeof QUEUE_QUICK)[number];

const QUICK: { id: Quick; label: string; test: (s: QueueStream, c: QueueCluster) => boolean }[] = [
  { id: 'near_limit', label: `Near a limit (≥ ${NEAR_LIMIT} %)`, test: (s) => (s.limit_pct ?? 0) >= NEAR_LIMIT },
  { id: 'behind', label: 'Replicas behind', test: (s) => s.replicas_current !== null && s.replicas_current < s.replicas },
  { id: 'r1', label: 'R1', test: (s, c) => s.replicas === 1 && c.servers_expected > 1 },
  { id: 'follower', label: 'Not from the leader', test: (s) => !s.from_leader },
];

export function limitText(s: QueueStream): string {
  return s.limit_by ? `${pct(s.limit_pct)} of max ${s.limit_by}` : 'no limit';
}

export function retentionText(s: QueueStream): string {
  const parts = [s.retention === 'workqueue' ? 'work queue' : s.retention || '—'];
  if (s.discard === 'old' && s.retention === 'limits') parts.push('discard old');
  if (s.kind !== 'stream') parts.push(KIND_LABEL[s.kind]);
  parts.push(maxAge(s.max_age_seconds));
  return parts.join(' · ');
}

/** Notes from the data, not diagnoses: R1, replicas behind, numbers from a follower, oldest messages dropped. */
export function StreamNotes({ s, c, kind }: { s: QueueStream; c: QueueCluster; kind?: boolean }) {
  return (
    <span className="inline-sm wrap-gap">
      {kind && s.kind !== 'stream' && <Badge tone="info">{KIND_LABEL[s.kind]}</Badge>}
      {!s.from_leader && (
        <Badge tone="warn" title="The leader did not answer the last collection: these numbers come from a follower and may be behind.">
          Not from the leader
        </Badge>
      )}
      {s.replicas_current !== null && s.replicas_current < s.replicas && <Badge tone="warn">{`${s.replicas_current} of ${s.replicas} current`}</Badge>}
      {s.replicas === 1 && c.servers_expected > 1 && <Badge tone="mute">R1 · no replica</Badge>}
      {(s.dropped_1h ?? 0) > 0 && s.discard === 'old' && <Badge tone="warn">{`Dropping oldest · ${count(s.dropped_1h)} in 1 h`}</Badge>}
    </span>
  );
}

const DEFAULTS = { sort: 'name', dir: 'asc' as const, size: 25 };

export function StreamsTab({ c }: { c: QueueCluster }) {
  const search = queueClusterRoute.useSearch();
  const set = useSetSearch();
  const navigate = useNavigate({ from: '/queues/$id' });
  const t = useTableUrlState('', DEFAULTS);
  const q = useStreams(c.id);
  const rows = q.data?.items;
  const accounts = useMemo(() => [...new Set((rows ?? []).map((s) => s.account))].sort(), [rows]);
  const kind = search.kind as QueueStream['kind'] | undefined;
  const storage = search.storage;
  const quick = QUICK.find((x) => x.id === search.quick);
  const filtering = !!(search.account || kind || storage || quick);
  const rowFilter = useMemo(
    () =>
      filtering
        ? (s: QueueStream) => (!search.account || s.account === search.account) && (!kind || s.kind === kind) && (!storage || s.storage === storage) && (!quick || quick.test(s, c))
        : undefined,
    [filtering, search.account, kind, storage, quick, c],
  );

  const columns: Column<QueueStream>[] = [
    {
      id: 'name',
      header: 'Stream',
      sortValue: (s) => s.name,
      searchText: (s) => `${s.name} ${s.subjects.join(' ')} ${s.account}`,
      cell: (s) => (
        <>
          <div className="mono strong">{s.name}</div>
          <div className="mono muted small">
            {accounts.length > 1 && `${s.account} · `}
            {s.subjects.slice(0, 3).join(', ')}
            {s.subjects_total > 3 && ` +${s.subjects_total - 3}`}
          </div>
          <StreamNotes s={s} c={c} />
        </>
      ),
    },
    { id: 'replicas', header: 'Replicas · storage', className: 'mono', sortValue: (s) => s.replicas, defaultDir: 'desc', cell: (s) => <span title={s.leader ? `leader ${s.leader}` : undefined}>{`R${s.replicas} · ${s.storage || '—'}`}</span> },
    { id: 'messages', header: 'Messages', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (s) => s.messages, cell: (s) => count(s.messages) },
    { id: 'bytes', header: 'Size', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (s) => s.bytes, cell: (s) => ibytes(s.bytes) },
    {
      id: 'limit',
      header: 'Limit',
      align: 'num',
      className: 'mono',
      defaultDir: 'desc',
      sortValue: (s) => s.limit_pct,
      cell: (s) => <span title={limitText(s)} className={(s.limit_pct ?? 0) >= NEAR_LIMIT ? 'crit-text' : (s.limit_pct ?? 0) >= 80 ? 'warn-text' : undefined}>{s.limit_pct === null ? '—' : pct(s.limit_pct)}</span>,
    },
    { id: 'retention', header: 'Retention · max age', className: 'muted', sortValue: (s) => s.max_age_seconds, cell: retentionText },
    { id: 'consumers', header: 'Consumers', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (s) => s.consumers, cell: (s) => s.consumers },
    {
      id: 'attention',
      header: 'Attention',
      defaultDir: 'desc',
      sortValue: (s) => s.attention.filter((a) => a.severity !== 'info').length,
      searchText: (s) => s.attention.map((a) => a.title).join(' '),
      cell: (s) => <AttentionBadges items={s.attention} />,
    },
  ];

  const open = (s: QueueStream) => void navigate({ search: (p) => ({ tab: 'streams', range: p.range, stream: s.name, account: s.account }) });
  return (
    <section className="card">
      <div className="dt-bar">
        <UrlFilterInput value={search.q ?? ''} onChange={(v) => set({ q: v || undefined, page: undefined })} placeholder="Filter streams or subjects" label="Filter streams" width={260} />
        {accounts.length > 1 && (
          <Select size="sm" inline prefix="Account" aria-label="Account" className={search.account ? 'act' : undefined} value={search.account ?? ''} options={[{ value: '', label: 'any' }, ...accounts.map((a) => ({ value: a, label: a }))]} onChange={(v) => set({ account: v || undefined, page: undefined })} />
        )}
        <Select
          size="sm"
          inline
          prefix="Type"
          aria-label="Type"
          className={kind ? 'act' : undefined}
          value={kind ?? ''}
          options={[
            { value: '', label: 'streams, KV, object' },
            { value: 'stream', label: 'streams' },
            { value: 'kv', label: 'KV buckets' },
            { value: 'object', label: 'object stores' },
          ]}
          onChange={(v) => set({ kind: v || undefined, page: undefined })}
        />
        <Select
          size="sm"
          inline
          prefix="Storage"
          aria-label="Storage"
          className={storage ? 'act' : undefined}
          value={storage ?? ''}
          options={[
            { value: '', label: 'any' },
            { value: 'file', label: 'file' },
            { value: 'memory', label: 'memory' },
          ]}
          onChange={(v) => set({ storage: v || undefined, page: undefined })}
        />
      </div>
      {rows && rows.length > 0 && (
        <div className="pills dt-quick" role="group" aria-label="Quick filters">
          <span className="muted" style={{ fontSize: 12 }}>
            Quick:
          </span>
          {QUICK.map((x) => (
            <button key={x.id} type="button" className="pill" aria-pressed={search.quick === x.id} onClick={() => set({ quick: search.quick === x.id ? undefined : x.id, page: undefined })}>
              {x.label} · {rows.filter((s) => x.test(s, c)).length}
            </button>
          ))}
        </div>
      )}
      <DataTable
        label="Streams"
        what="streams"
        rows={rows}
        loading={q.isPending}
        error={q.isError && !rows ? q.error : undefined}
        onRetry={() => void q.refetch()}
        columns={columns}
        rowKey={(s) => `${s.account}/${s.name}`}
        filterText={search.q ?? ''}
        rowFilter={rowFilter}
        sort={{ id: t.sort, dir: t.dir }}
        onSortChange={t.setSort}
        page={t.page}
        onPageChange={t.setPage}
        size={t.size}
        onSizeChange={t.setSize}
        resetKey={`${search.account}|${kind}|${storage}|${search.quick}`}
        onRowClick={open}
        rowLabel={(s) => `Open stream ${s.name}`}
        empty={<EmptyState title="No streams">{c.jetstream ? 'JetStream is on, but no stream exists on these servers yet.' : 'JetStream is not enabled on these servers.'}</EmptyState>}
        noMatch={<EmptyState title="No stream matches">Clear the filter or the quick filter.</EmptyState>}
        footNote="Limit: the highest of messages, bytes and age against the stream's max"
      />
    </section>
  );
}
