// A NATS cluster (docs/design/queues-cluster.html): the header with the refresh control and the time range, the tabs,
// and the Overview tab (KPIs, servers per pod, Needs attention, JetStream). The other tabs are in their own files.
import { MetricsView, useClusterHasPrometheus } from '../../ui/metrics/MetricsView';
import { Link, useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { QueueCluster, QueueServer } from '../../api/types';
import { age, bytes, ibytes, plural, shortDate } from '../../lib/format';
import { queueClusterRoute, type QueueTab } from '../../router';
import { DataTable, type Column } from '../../ui/DataTable';
import { EnvBadge } from '../../ui/EnvBadge';
import { Badge, EmptyState, ErrorState, Loading, useNow } from '../../ui/kit';
import { AttentionList, BusyNote, collectionProblem, count, pct, placeText, QUEUE_RANGES, QueueHealthBadge, RANGE_LABEL, rate, storeText, type QueueRange } from '../../ui/queues';
import { RefreshControl, type RefreshKeys } from '../../ui/RefreshControl';
import { Select } from '../../ui/Select';
import { QUEUES_AUTO } from './QueuesOverview';
import { AccountsTab, SubjectsTab } from './AccountsSubjects';
import { AlertsTab } from './AlertsTab';
import { ConnectionsTab } from './ConnectionsTab';
import { ConsumersTab } from './ConsumersTab';
import { StreamDetail } from './StreamDetail';
import { StreamsTab } from './StreamsTab';

export const queueClusterKey = (id: string) => ['queues', 'cluster', id] as const;
/** What Refresh re-reads on a NATS cluster's pages: the cluster, then everything it shows. */
export const queueClusterRefreshKeys = (id: string) => [queueClusterKey(id), ['queues']] as const satisfies RefreshKeys;

export function useQueueCluster(id: string) {
  return useQuery({ queryKey: queueClusterKey(id), queryFn: () => api.get<QueueCluster>(`/queues/clusters/${id}`) });
}

export function QueueClusterPage() {
  const { id } = queueClusterRoute.useParams();
  const search = queueClusterRoute.useSearch();
  const navigate = useNavigate({ from: '/queues/$id' });
  const q = useQueueCluster(id);
  const tab: QueueTab = search.tab ?? 'overview';
  const range: QueueRange = search.range ?? '1h';
  const c = q.data;
  return (
    <>
      <header className="page-head">
        <div>
          <div className="crumbs">
            <Link to="/queues" activeOptions={{ exact: true }}>
              Queues
            </Link>{' '}
            / NATS {c && <>/ <span className="mono">{placeText(c)} › {c.workload_name}</span></>}
          </div>
          <h1 style={{ marginTop: 6 }} className="inline wrap-gap">
            <span>{c?.name ?? 'NATS cluster'}</span>
            {c && (
              <>
                <EnvBadge environment={c.environment} />
                {c.versions.length > 0 && <Badge tone="mute">NATS {c.versions.join(', ')}</Badge>}
                <QueueHealthBadge health={c.health} />
                {c.jetstream && <Badge tone="info">JetStream</Badge>}
              </>
            )}
          </h1>
        </div>
        <div className="actions">
          <RefreshControl queryKeys={queueClusterRefreshKeys(id)} pageId="queues-cluster" autoDefault={QUEUES_AUTO} />
          <Select<QueueRange>
            size="sm"
            inline
            prefix="Last"
            aria-label="Time range"
            value={range}
            options={QUEUE_RANGES.map((r) => ({ value: r, label: RANGE_LABEL[r] }))}
            onChange={(r) => void navigate({ search: (s) => ({ ...s, range: r === '1h' ? undefined : r }), replace: true })}
          />
        </div>
      </header>
      <BusyNote />
      {q.isPending ? (
        <Loading label="Loading the NATS cluster…" />
      ) : q.isError && !c ? (
        <ErrorState what="the NATS cluster" error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <>
          <ClusterTabs c={c!} active={tab} range={search.range} />
          <CollectionNote c={c!} />
          {tab === 'overview' && <OverviewTab c={c!} range={search.range} />}
          {tab === 'streams' && (search.stream !== undefined ? <StreamDetail c={c!} account={search.account ?? ''} name={search.stream} range={range} /> : <StreamsTab c={c!} />)}
          {tab === 'consumers' && <ConsumersTab c={c!} />}
          {tab === 'connections' && <ConnectionsTab c={c!} />}
          {tab === 'subjects' && <SubjectsTab c={c!} />}
          {tab === 'accounts' && <AccountsTab c={c!} />}
          {tab === 'alerts' && <AlertsTab c={c!} />}
          {tab === 'metrics' && <MetricsView dashboard="nats" cluster={c!.cluster_id} vars={{ namespace: c!.namespace }} from="now-7d" />}
        </>
      )}
    </>
  );
}

function ClusterTabs({ c, active, range }: { c: QueueCluster; active: QueueTab; range: QueueRange | undefined }) {
  // Metrics (v0.11): the NATS dashboard over 7 days, where the cluster has a Prometheus Olympos reads.
  const hasProm = useClusterHasPrometheus(c.cluster_id);
  const tabs: { id: QueueTab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'streams', label: `Streams · ${c.streams}` },
    { id: 'consumers', label: `Consumers · ${c.consumers}` },
    { id: 'connections', label: `Connections · ${count(c.connections)}` },
    { id: 'subjects', label: 'Subjects' },
    { id: 'accounts', label: `Accounts · ${c.accounts}` },
    { id: 'alerts', label: c.open_alerts ? `Alerts · ${c.open_alerts}` : 'Alerts' },
    ...(hasProm || active === 'metrics' ? [{ id: 'metrics' as const, label: 'Metrics' }] : []),
  ];
  return (
    <nav className="tabs" aria-label="NATS cluster sections">
      {tabs.map((t) => (
        <Link
          key={t.id}
          to="/queues/$id"
          params={{ id: c.id }}
          search={{ tab: t.id === 'overview' ? undefined : t.id, range }}
          // the router's own match ignores tab (every tab is the same path): this one is exact, ours decides
          activeOptions={{ exact: true, includeSearch: true }}
          className={t.id === active ? 'on' : undefined} aria-current={t.id === active ? 'page' : undefined}>
          {t.label}
        </Link>
      ))}
    </nav>
  );
}

/** When the last collection failed, the page says so: what it shows is from the last one that worked. */
function CollectionNote({ c }: { c: QueueCluster }) {
  const now = useNow(60_000);
  const p = collectionProblem(c);
  if (!p) return null;
  return (
    <div className={`note ${c.collection_error === 'not_read' || c.collection_error === 'no_server' ? 'crit' : 'warn'}`} role="status">
      {p} {c.collected_at && <>What is shown was collected {age(c.collected_at, now)} ago.</>}
    </div>
  );
}

function roleBadge(s: QueueServer) {
  if (!s.reachable) return <Badge tone="crit">Not answering</Badge>;
  if (!s.healthy) return <Badge tone="warn">Not healthy</Badge>;
  if (s.role === 'meta_leader') return <Badge tone="info">Meta leader</Badge>;
  return <Badge tone="ok">{s.role === 'standalone' ? 'Standalone' : 'OK'}</Badge>;
}

function OverviewTab({ c, range }: { c: QueueCluster; range: QueueRange | undefined }) {
  const now = useNow(60_000);
  const bytesPerS = c.bytes_in_per_s !== null && c.bytes_out_per_s !== null ? `${bytes(c.bytes_in_per_s + c.bytes_out_per_s)}/s` : null;
  const columns: Column<QueueServer>[] = [
    {
      id: 'name',
      header: 'Server',
      sortValue: (s) => s.name,
      cell: (s) => (
        <>
          <span className="mono">{s.name}</span>
          {s.name !== s.pod && <div className="muted mono small">{s.pod}</div>}
          {s.error && <div className="muted small wrap">{s.error}</div>}
        </>
      ),
      className: 'wrap',
    },
    { id: 'role', header: 'Role', sortValue: (s) => s.role, cell: roleBadge },
    { id: 'started', header: 'Started', className: 'mono', sortValue: (s) => s.started, cell: (s) => (s.started ? `${shortDate(s.started)} · ${age(s.started, now)}` : '—') },
    { id: 'cpu', header: 'CPU', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (s) => s.cpu_pct, cell: (s) => (s.reachable ? pct(s.cpu_pct) : '—') },
    { id: 'mem', header: 'Memory', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (s) => s.mem_bytes, cell: (s) => (s.reachable ? ibytes(s.mem_bytes) : '—') },
    { id: 'conns', header: 'Conns', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (s) => s.connections, cell: (s) => (s.reachable ? count(s.connections) : '—') },
    { id: 'rate', header: 'Msgs/s in / out', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (s) => s.msgs_in_per_s, cell: (s) => (s.msgs_in_per_s !== null ? `${rate(s.msgs_in_per_s)} / ${rate(s.msgs_out_per_s)}` : '—') },
    {
      id: 'slow',
      header: 'Slow cons.',
      align: 'num',
      className: 'mono',
      defaultDir: 'desc',
      sortValue: (s) => s.slow_consumers_1h,
      cell: (s) => <span title={`${s.slow_consumers} since the server started`}>{s.reachable ? s.slow_consumers_1h : '—'}</span>,
    },
    { id: 'store', header: 'JetStream store', className: 'mono', defaultDir: 'desc', sortValue: (s) => (s.js_store_max_bytes ? s.js_store_used_bytes / s.js_store_max_bytes : null), cell: (s) => (s.reachable ? storeText(s.js_store_used_bytes, s.js_store_max_bytes) : '—') },
    {
      id: 'routes',
      header: 'Routes',
      className: 'mono',
      sortValue: (s) => s.route_peers_expected - s.route_peers,
      cell: (s) => (!s.reachable ? '—' : s.route_peers_expected ? <span className={s.route_peers < s.route_peers_expected ? 'warn-text' : undefined}>{`${s.route_peers} / ${s.route_peers_expected}`}</span> : '—'),
    },
  ];
  const meta = c.js;
  return (
    <>
      <section className="stats six" aria-label="Cluster totals">
        <div className="card stat">
          <div className="k">Servers</div>
          <div className={`v${c.servers_up < c.servers_expected ? ' warn' : ''}`}>
            {c.servers_up} / {c.servers_expected}
          </div>
          <div className="d">
            {c.routes_expected ? `routes ${c.routes_up} / ${c.routes_expected}` : 'not clustered'} · {c.gateways ? plural(c.gateways, 'gateway') : 'no gateways'}
          </div>
        </div>
        <div className="card stat">
          <div className="k">Connections</div>
          <div className="v">{count(c.connections)}</div>
          <div className="d">{plural(c.accounts, 'account')}</div>
        </div>
        <div className="card stat">
          <div className="k">Msgs / s in</div>
          <div className="v">{rate(c.msgs_in_per_s)}</div>
          <div className="d">
            out {rate(c.msgs_out_per_s)}
            {bytesPerS && ` · ${bytesPerS}`}
          </div>
        </div>
        <div className="card stat">
          <div className="k">Slow consumers · 1 h</div>
          <div className={`v${c.slow_consumers_1h ? ' warn' : ''}`}>{c.slow_consumers_1h}</div>
          <div className="d">server events</div>
        </div>
        <div className="card stat">
          <div className="k">JetStream storage</div>
          <div className={`v${(c.js_storage_max_pct ?? 0) >= 85 ? ' warn' : ''}`}>{pct(c.js_storage_max_pct)}</div>
          <div className="d">{c.js_storage_max_server ? `${c.js_storage_max_server} · highest server` : c.jetstream ? 'no limit set' : 'JetStream off'}</div>
        </div>
        <div className="card stat">
          <div className="k">Consumer pending</div>
          <div className="v">{count(c.consumers_pending)}</div>
          <div className="d">{plural(c.consumers, 'consumer')}</div>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2 className="section-title">Servers</h2>
          <span className="desc">
            pods of {c.workload_kind} <span className="mono">{c.namespace}/{c.workload_name}</span>, read from each pod's monitoring port
          </span>
        </div>
        <DataTable label="Servers" what="servers" rows={c.servers} columns={columns} rowKey={(s) => s.pod} pageSize={false} initialSort={{ id: 'name', dir: 'asc' }} empty={<EmptyState title="No servers read yet">The first collection lists one server per pod.</EmptyState>} />
      </section>

      <section className="card pad" aria-labelledby="qa-attention">
        <h2 className="section-title" id="qa-attention">
          Needs attention
        </h2>
        {c.attention.length > 0 ? (
          <AttentionList clusterId={c.id} items={c.attention} range={range} />
        ) : (
          <p className="muted" style={{ margin: 0 }}>
            {c.collected_at
              ? 'Nothing: no consumer is stuck or lagging, no stream is near a limit, every server and route is up. The rules run after each collection.'
              : 'The rules run after the first collection.'}
          </p>
        )}
      </section>

      <section className="card pad">
        <h2 className="section-title">JetStream</h2>
        {c.jetstream ? (
          <dl className="dl">
            <dt>Meta leader</dt>
            <dd className="mono">{meta.meta_leader || (c.routes_expected ? 'none: no server says it leads' : 'not clustered')}</dd>
            <dt>Meta cluster</dt>
            <dd>{!meta.meta_leader ? '—' : !meta.meta_from_leader ? 'unknown: the meta leader did not answer' : meta.meta_peers_current === meta.meta_peers ? `${meta.meta_peers} peers, all current` : `${meta.meta_peers_current} of ${meta.meta_peers} peers current`}</dd>
            <dt>Streams</dt>
            <dd>
              {meta.streams} ({c.streams_r3} with R3)
            </dd>
            <dt>Consumers</dt>
            <dd>{meta.consumers}</dd>
            <dt>API errors · 1 h</dt>
            <dd>{meta.api_errors_1h}</dd>
            <dt>Domain</dt>
            <dd className="mono">{meta.domain || 'none'}</dd>
          </dl>
        ) : (
          <p className="muted" style={{ margin: 0 }}>
            JetStream is not enabled on these servers: there are no streams or consumers to show.
          </p>
        )}
        <p className="note" style={{ marginBottom: 0 }}>
          From <span className="mono">/jsz</span> on every server: each stream and consumer from its leader, the meta cluster from the meta leader. Olympos does not connect to NATS as a client.
        </p>
      </section>
    </>
  );
}
