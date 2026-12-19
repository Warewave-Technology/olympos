// Consumers of every stream of a NATS cluster (no mockup: the data-table pattern, as on the stream page). A pull
// consumer shows its waiting pull requests, a push consumer its bound clients (docs/design/queues-nats.md, Changes 2).
import { useMemo } from 'react';
import { useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ItemList, QueueCluster, QueueConsumer } from '../../api/types';
import { queueClusterRoute } from '../../router';
import { DataTable, type Column } from '../../ui/DataTable';
import { Badge, EmptyState, useNow } from '../../ui/kit';
import { clientsOrWaiting, CONSUMER_STATES, ConsumerStateBadge, consumerStateLabel, consumerType, count, since } from '../../ui/queues';
import { Select } from '../../ui/Select';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';
import { queueClusterKey } from './QueueClusterPage';

/** Worst first when sorted down: stuck, redelivery storm, lag, inactive, unknown, OK. */
const STATE_RANK: Record<QueueConsumer['state'], number> = { stuck: 5, redelivery: 4, lag: 3, inactive: 2, unknown: 1, ok: 0 };

/** The consumer columns of the stream page and of the Consumers tab. */
/** How many filter subjects the consumer has: more than it lists when the collector kept only the first 16. */
export function filterTotal(c: QueueConsumer): number {
  return Math.max(c.filter_subjects_total ?? 0, c.filter_subjects?.length ?? 0);
}

/** The consumer's filter subjects, saying how many were not read when the list was cut. */
export function filterSubjectsText(c: QueueConsumer): string {
  const shown = c.filter_subjects ?? [];
  if (shown.length === 0) return 'None: it reads every subject of the stream';
  const more = filterTotal(c) - shown.length;
  return `${shown.join(', ')}${more > 0 ? ` (${more} more not read)` : ''}`;
}

export function consumerColumns(now: number, withStream: boolean): Column<QueueConsumer>[] {
  return [
    {
      id: 'name',
      header: 'Consumer',
      sortValue: (c) => c.name,
      searchText: (c) => `${c.name} ${c.stream} ${(c.filter_subjects ?? []).join(' ')}`,
      cell: (c) => (
        <>
          <span className="mono">{c.name}</span>
          {c.filter_subjects && c.filter_subjects.length > 0 && (
            <div className="mono muted small" title={filterSubjectsText(c)}>
              {c.filter_subjects.slice(0, 3).join(', ')}
              {filterTotal(c) > 3 && ` +${filterTotal(c) - 3}`}
            </div>
          )}
          {!c.from_leader && (
            <div>
              <Badge tone="warn" title="The consumer's leader did not answer the last collection: these numbers come from a follower and may be behind.">
                Not from the leader
              </Badge>
            </div>
          )}
        </>
      ),
    },
    {
      id: 'state',
      header: 'State',
      defaultDir: 'desc',
      sortValue: (c) => STATE_RANK[c.state] ?? 0,
      searchText: (c) => consumerStateLabel(c.state),
      cell: (c) => <ConsumerStateBadge c={c} now={now} />,
    },
    { id: 'stream', header: 'Stream', className: 'mono', sortValue: (c) => c.stream, cell: (c) => c.stream, hidden: !withStream },
    {
      id: 'type',
      header: 'Type',
      sortValue: (c) => `${c.kind} ${c.durable}`,
      cell: (c) => {
        const t = consumerType(c);
        return (
          <>
            <div>{t.kind}</div>
            <div className="muted small">{t.ack}</div>
          </>
        );
      },
    },
    {
      id: 'ack',
      header: 'Ack pending / max',
      className: 'mono',
      defaultDir: 'desc',
      sortValue: (c) => (c.max_ack_pending ? c.ack_pending / c.max_ack_pending : c.ack_pending ? 0 : -1),
      cell: (c) => <span className={c.max_ack_pending && c.ack_pending >= c.max_ack_pending ? 'crit-text' : undefined}>{`${count(c.ack_pending)} / ${c.max_ack_pending ? count(c.max_ack_pending) : '—'}`}</span>,
    },
    { id: 'pending', header: 'Pending', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (c) => c.pending, cell: (c) => count(c.pending) },
    { id: 'redelivered', header: 'Redelivered', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (c) => c.redelivered, cell: (c) => count(c.redelivered) },
    { id: 'delivery', header: 'Last delivery', className: 'mono', defaultDir: 'desc', sortValue: (c) => c.last_delivery, cell: (c) => since(c.last_delivery, now) },
    { id: 'lastack', header: 'Last ack', className: 'mono', defaultDir: 'desc', sortValue: (c) => c.last_ack, cell: (c) => <span title={c.last_ack ? undefined : 'Never acked'}>{since(c.last_ack, now)}</span> },
    {
      id: 'clients',
      header: 'Clients · waiting',
      sortValue: (c) => (c.kind === 'push' ? (c.bound_clients ?? 0) : (c.waiting ?? 0)),
      cell: (c) => (
        <span title={c.kind === 'push' ? c.clients.map((x) => `${x.name || 'unnamed'} (${x.pod ? x.pod.name : x.ip})`).join(', ') || 'No subscriber on the deliver subject' : 'Pull requests waiting on the consumer leader'}>
          {clientsOrWaiting(c)}
        </span>
      ),
    },
  ];
}

const DEFAULTS = { sort: 'pending', dir: 'desc' as const, size: 25 };

export function ConsumersTab({ c }: { c: QueueCluster }) {
  const search = queueClusterRoute.useSearch();
  const set = useSetSearch();
  const navigate = useNavigate({ from: '/queues/$id' });
  const now = useNow(10_000);
  const t = useTableUrlState('', DEFAULTS);
  const q = useQuery({ queryKey: [...queueClusterKey(c.id), 'consumers'], queryFn: () => api.get<ItemList<QueueConsumer>>(`/queues/clusters/${c.id}/consumers`) });
  const rows = q.data?.items;
  const streams = useMemo(() => [...new Set((rows ?? []).map((x) => x.stream))].sort(), [rows]);
  const accounts = useMemo(() => [...new Set((rows ?? []).map((x) => x.account))].sort(), [rows]);
  const kind = search.kind === 'pull' || search.kind === 'push' ? search.kind : undefined;
  const state = CONSUMER_STATES.find((s) => s === search.state);
  const filtering = !!(search.account || search.stream || kind || state);
  const rowFilter = useMemo(
    () =>
      filtering
        ? (x: QueueConsumer) => (!search.account || x.account === search.account) && (!search.stream || x.stream === search.stream) && (!kind || x.kind === kind) && (!state || x.state === state)
        : undefined,
    [filtering, search.account, search.stream, kind, state],
  );
  return (
    <section className="card">
      <div className="dt-bar">
        <UrlFilterInput value={search.q ?? ''} onChange={(v) => set({ q: v || undefined, page: undefined })} placeholder="Filter consumers or streams" label="Filter consumers" width={260} />
        {accounts.length > 1 && (
          <Select size="sm" inline prefix="Account" aria-label="Account" className={search.account ? 'act' : undefined} value={search.account ?? ''} options={[{ value: '', label: 'any' }, ...accounts.map((a) => ({ value: a, label: a }))]} onChange={(v) => set({ account: v || undefined, page: undefined })} />
        )}
        <Select size="sm" inline prefix="Stream" aria-label="Stream" className={search.stream ? 'act' : undefined} searchable={streams.length > 12} searchLabel="Find a stream" value={search.stream ?? ''} options={[{ value: '', label: 'any' }, ...streams.map((s) => ({ value: s, label: s }))]} onChange={(v) => set({ stream: v || undefined, page: undefined })} />
        <Select
          size="sm"
          inline
          prefix="Type"
          aria-label="Type"
          className={kind ? 'act' : undefined}
          value={kind ?? ''}
          options={[
            { value: '', label: 'pull and push' },
            { value: 'pull', label: 'pull' },
            { value: 'push', label: 'push' },
          ]}
          onChange={(v) => set({ kind: v || undefined, page: undefined })}
        />
        <Select
          size="sm"
          inline
          prefix="State"
          aria-label="State"
          className={state ? 'act' : undefined}
          value={state ?? ''}
          options={[{ value: '', label: 'any' }, ...CONSUMER_STATES.map((s) => ({ value: s, label: consumerStateLabel(s) }))]}
          onChange={(v) => set({ state: v || undefined, page: undefined })}
        />
      </div>
      <DataTable
        label="Consumers"
        what="consumers"
        rows={rows}
        loading={q.isPending}
        error={q.isError && !rows ? q.error : undefined}
        onRetry={() => void q.refetch()}
        columns={consumerColumns(now, true)}
        rowKey={(x) => `${x.account}/${x.stream}/${x.name}`}
        filterText={search.q ?? ''}
        rowFilter={rowFilter}
        sort={{ id: t.sort, dir: t.dir }}
        onSortChange={t.setSort}
        page={t.page}
        onPageChange={t.setPage}
        size={t.size}
        onSizeChange={t.setSize}
        resetKey={`${search.account}|${search.stream}|${kind}|${state}`}
        onRowClick={(x) => void navigate({ search: (p) => ({ tab: 'streams', range: p.range, stream: x.stream, account: x.account, consumer: x.name }) })}
        rowLabel={(x) => `Open ${x.name} on stream ${x.stream}`}
        empty={<EmptyState title="No consumers">No stream of this cluster has a consumer.</EmptyState>}
        noMatch={<EmptyState title="No consumer matches">Clear the filter or choose any.</EmptyState>}
        footNote="Clients · waiting: bound clients of a push consumer, waiting pull requests of a pull consumer"
      />
    </section>
  );
}
