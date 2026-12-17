// Queues (docs/design/queues-overview.html, SPEC §21): broker tabs, KPIs and the NATS clusters of the clusters the
// user reads. Everything comes from what the collector stored; this page asks NATS nothing.
import { useMemo } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { QueueClusterList, QueueClusterRow } from '../../api/types';
import { plural } from '../../lib/format';
import { QUEUE_HEALTHS, queuesRoute } from '../../router';
import { DataTable, type Column } from '../../ui/DataTable';
import { EnvBadge } from '../../ui/EnvBadge';
import { EmptyState, ErrorState, Loading } from '../../ui/kit';
import { AttentionBadges, BusyNote, count, collectionProblem, healthLabel, placeText, QueueHealthBadge, rate, UsageBar } from '../../ui/queues';
import type { RefreshKeys } from '../../ui/RefreshControl';
import { Select } from '../../ui/Select';
import { PageHead } from '../../ui/status';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';

export const queueClustersKey = ['queues', 'clusters'] as const;
/** What Refresh re-reads on Queues: the clusters, then everything else of Queues. */
export const QUEUES_REFRESH_KEYS = [queueClustersKey, ['queues']] as const satisfies RefreshKeys;
/** Auto refresh of every Queues page (SPEC §15: 30 s on Queues). */
export const QUEUES_AUTO = 30_000;

export function useQueueClusters() {
  return useQuery({ queryKey: queueClustersKey, queryFn: () => api.get<QueueClusterList>('/queues/clusters') });
}

/** The broker tabs: NATS now; Kafka and RabbitMQ later (docs/design/queues-nats.md, decision 4). */
export function BrokerTabs({ nats }: { nats: number | undefined }) {
  return (
    <nav className="tabs" aria-label="Brokers">
      <Link to="/queues" className="on" aria-current="page">
        NATS{nats !== undefined ? ` · ${plural(nats, 'cluster')}` : ''}
      </Link>
      <button type="button" disabled title="Not supported yet">
        Kafka · later
      </button>
      <button type="button" disabled title="Not supported yet">
        RabbitMQ · later
      </button>
    </nav>
  );
}

const DEFAULTS = { sort: 'name', dir: 'asc' as const, size: 25 };

export function QueuesOverviewPage() {
  const search = queuesRoute.useSearch();
  const set = useSetSearch();
  const navigate = useNavigate();
  const t = useTableUrlState('', DEFAULTS);
  const q = useQueueClusters();
  const items = q.data?.items;
  // The text filter also matches stream and consumer names, which only the server holds: it asks the server.
  const text = (search.q ?? '').trim();
  const searchQ = useQuery({
    queryKey: [...queueClustersKey, { q: text }],
    queryFn: ({ signal }) => api.get<QueueClusterList>('/queues/clusters', { q: text }, signal),
    enabled: text !== '',
    placeholderData: keepPreviousData,
  });
  const rows = text ? searchQ.data?.items : items;
  const envs = useMemo(() => [...new Set((items ?? []).map((c) => c.environment.label))].sort(), [items]);
  const filtered = !!(search.env || search.health);
  const rowFilter = useMemo(
    () => (filtered ? (c: QueueClusterRow) => (!search.env || c.environment.label === search.env) && (!search.health || c.health === search.health) : undefined),
    [filtered, search.env, search.health],
  );

  const columns: Column<QueueClusterRow>[] = [
    {
      id: 'name',
      header: 'Cluster · version',
      sortValue: (c) => `${c.name} ${c.cluster_name}`,
      searchText: (c) => `${c.name} ${c.workload_name} ${c.cluster_name} ${c.namespace}`,
      cell: (c) => (
        <>
          <div>
            <Link to="/queues/$id" params={{ id: c.id }} className="strong" style={{ textDecoration: 'none' }}>
              {c.name}
            </Link>{' '}
            <span className="muted mono small">{c.versions.join(', ')}</span>
          </div>
          <div className="mono muted small">{placeText(c)}</div>
        </>
      ),
    },
    { id: 'env', header: 'Env', sortValue: (c) => c.environment.label, cell: (c) => <EnvBadge environment={c.environment} /> },
    { id: 'servers', header: 'Servers', className: 'mono', defaultDir: 'desc', sortValue: (c) => c.servers_expected - c.servers_up, cell: (c) => (c.collected_at ? `${c.servers_up} / ${c.servers_expected}` : `— / ${c.servers_expected}`) },
    {
      id: 'health',
      header: 'Health',
      sortValue: (c) => QUEUE_HEALTHS.indexOf(c.health),
      searchText: (c) => healthLabel(c.health),
      cell: (c) => {
        const p = collectionProblem(c);
        return (
          <>
            <QueueHealthBadge health={c.health} />
            {p && <div className="muted small wrap">{p}</div>}
          </>
        );
      },
      className: 'wrap',
    },
    { id: 'streams', header: 'Streams', className: 'mono', defaultDir: 'desc', sortValue: (c) => c.streams, cell: (c) => (c.collected_at ? `${c.streams} · ${c.streams_r3} R3` : '—') },
    { id: 'consumers', header: 'Consumers', className: 'mono', defaultDir: 'desc', sortValue: (c) => c.consumers, cell: (c) => (c.collected_at ? count(c.consumers) : '—') },
    {
      id: 'storage',
      header: 'JetStream storage',
      defaultDir: 'desc',
      sortValue: (c) => c.js_storage_max_pct,
      cell: (c) => <UsageBar pct={c.js_storage_max_pct} label={c.js_storage_max_server ? `Highest: ${c.js_storage_max_server}` : 'Highest server'} />,
    },
    {
      id: 'attention',
      header: 'Attention',
      defaultDir: 'desc',
      sortValue: (c) => c.attention.filter((a) => a.severity === 'crit').length * 1000 + c.attention.filter((a) => a.severity === 'warn').length,
      searchText: (c) => c.attention.map((a) => a.title).join(' '),
      cell: (c) => <AttentionBadges items={c.attention} />,
    },
    { id: 'slow', header: 'Slow · 1 h', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (c) => c.slow_consumers_1h, cell: (c) => (c.collected_at ? c.slow_consumers_1h : '—') },
  ];

  return (
    <>
      <PageHead title="Queues" sub="Read-only view of message brokers in your clusters, through the agent. No credentials, no message contents." refresh={{ queryKeys: QUEUES_REFRESH_KEYS, pageId: 'queues', autoDefault: QUEUES_AUTO }} />
      <BrokerTabs nats={items?.length} />
      <BusyNote />
      {q.isPending ? (
        <Loading label="Loading NATS clusters…" />
      ) : q.isError && !q.data ? (
        <ErrorState what="NATS clusters" error={q.error} onRetry={() => void q.refetch()} />
      ) : items!.length === 0 ? (
        <section className="card">
          <EmptyState title="No NATS clusters yet">
            Olympos reads a NATS StatefulSet or Deployment once it carries the annotation <span className="mono">olympos.io/queue: nats</span>. <Link to="/settings/queues">Settings › Queues</Link> lists the NATS
            workloads the agents found and the annotation to add.
          </EmptyState>
        </section>
      ) : (
        <>
          <Kpis d={q.data!} />
          <section className="card">
            <div className="dt-bar">
              <UrlFilterInput value={search.q ?? ''} onChange={(v) => set({ q: v || undefined, page: undefined })} placeholder="Filter clusters, streams or consumers" label="Filter NATS clusters" width={280} />
              <Select size="sm" inline prefix="Environment" aria-label="Environment" className={search.env ? 'act' : undefined} value={search.env ?? ''} options={[{ value: '', label: 'any' }, ...envs.map((e) => ({ value: e, label: e }))]} onChange={(v) => set({ env: v || undefined, page: undefined })} />
              <Select size="sm" inline prefix="Health" aria-label="Health" className={search.health ? 'act' : undefined} value={search.health ?? ''} options={[{ value: '', label: 'any' }, ...QUEUE_HEALTHS.map((h) => ({ value: h, label: healthLabel(h) }))]} onChange={(v) => set({ health: v || undefined, page: undefined })} />
            </div>
            <DataTable
              label="NATS clusters"
              what="NATS clusters"
              rows={rows}
              loading={!!text && searchQ.isPending}
              error={text ? searchQ.error : undefined}
              onRetry={() => void searchQ.refetch()}
              columns={columns}
              rowKey={(c) => c.id}
              rowFilter={filtered || text ? (rowFilter ?? (() => true)) : undefined}
              sort={{ id: t.sort, dir: t.dir }}
              onSortChange={t.setSort}
              page={t.page}
              onPageChange={t.setPage}
              size={t.size}
              onSizeChange={t.setSize}
              resetKey={`${search.env}|${search.health}|${text}`}
              onRowClick={(c) => void navigate({ to: '/queues/$id', params: { id: c.id } })}
              rowLabel={(c) => `Open ${c.name} on ${c.cluster_name}`}
              noMatch={<EmptyState title="No NATS cluster matches">Clear the filter or choose any.</EmptyState>}
            />
          </section>
          <p className="muted small">Servers: up / expected (the workload's replicas). JetStream storage: the highest server. Attention: what the diagnoses found, worst first. The filter also matches stream and consumer names.</p>
        </>
      )}
    </>
  );
}

function Kpis({ d }: { d: QueueClusterList }) {
  const s = d.summary;
  const down = s.servers_expected - s.servers_up;
  return (
    <section className="stats six" aria-label="NATS totals">
      <div className="card stat">
        <div className="k">Clusters</div>
        <div className="v">{s.clusters}</div>
        <div className="d">
          {plural(s.servers_expected, 'server')}
          {down > 0 ? ` · ${down} down` : ''}
        </div>
      </div>
      <div className="card stat">
        <div className="k">Streams</div>
        <div className="v">{count(s.streams)}</div>
        <div className="d">{s.streams_near_limit ? `${s.streams_near_limit} near a limit (≥ 90 %)` : 'none near a limit'}</div>
      </div>
      <div className="card stat">
        <div className="k">Consumers</div>
        <div className="v">{count(s.consumers)}</div>
        <div className={`d${s.consumers_lag_growing ? ' warn-text' : ''}`}>{s.consumers_lag_growing ? `${s.consumers_lag_growing} with growing lag` : `${count(s.consumers_pending)} pending`}</div>
      </div>
      <div className="card stat">
        <div className="k">Slow consumers · 1 h</div>
        <div className={`v${s.slow_consumers_1h ? ' warn' : ''}`}>{s.slow_consumers_1h}</div>
        <div className="d">server events in the last hour</div>
      </div>
      <div className="card stat">
        <div className="k">Msgs / s in · out</div>
        <div className="v">{rate(s.msgs_in_per_s)}</div>
        <div className="d">out {rate(s.msgs_out_per_s)}</div>
      </div>
      <div className="card stat">
        <div className="k">Open alerts</div>
        <div className={`v${s.open_alerts ? ' warn' : ''}`}>{s.open_alerts}</div>
        <div className="d wrap" title={s.open_alert_first}>
          {s.open_alert_first ? `${s.open_alert_first.split(' · ')[0]}${s.open_alerts > 1 ? ` +${s.open_alerts - 1}` : ''}` : 'none'}
        </div>
      </div>
    </section>
  );
}
