// DEV-ONLY fixtures and handlers for Queues (docs/design/queues-*.html) and Settings › Queues (settings-queues.html).
import type { QueueAccount, QueueCluster, QueueClusterRow, QueueConnection, QueueConsumer, QueueHistory, QueueServer, QueueStream, QueueStreamDetail, QueueSubject, QueueSubjectLookup, QueueWorkload } from '../api/types';
import * as db from './db';
import type { MockReq, MockRes } from './handlers';

type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;
const at = (ms: number) => new Date(Date.now() - ms).toISOString();
const GiB = 2 ** 30;
const MiB = 2 ** 20;

function workload(clusterName: string, o: Partial<QueueWorkload> & Pick<QueueWorkload, 'namespace' | 'name'>): QueueWorkload {
  const c = db.byName(clusterName);
  const monitored = (o.status ?? 'monitored') === 'monitored';
  return {
    cluster_id: c.id,
    cluster_name: c.name,
    kind: 'StatefulSet',
    status: 'monitored',
    image: 'nats:2.11.4',
    replicas: 3,
    monitor_port: 8222,
    display_name: o.name,
    queue_cluster_id: monitored ? db.stableId(`queue-${clusterName}-${o.namespace}-${o.name}`) : null,
    pods: monitored ? 3 : 0,
    pods_ready: monitored ? 3 : 0,
    annotation: monitored ? undefined : 'metadata:\n  annotations:\n    olympos.io/queue: nats\n',
    updated_at: at(40_000),
    ...o,
  };
}

/** The discovered NATS workloads (scoped by cluster like the clusters list). */
export const queueWorkloads: QueueWorkload[] = [
  workload('prod-aks-weu-01', { namespace: 'messaging', name: 'nats', image: 'nats:2.11.4-alpine' }),
  workload('prod-aks-weu-02', { namespace: 'payments', name: 'nats', display_name: 'payments-bus', pods_ready: 2 }),
  workload('aks-weu-staging', { namespace: 'messaging', name: 'nats', image: 'nats:2.10.22' }),
  workload('onprem-ist-lab', { namespace: 'messaging', name: 'nats-edge', image: 'nats:2.11.1', replicas: 1, pods: 1, pods_ready: 1 }),
  workload('onprem-ist-lab', {
    namespace: 'legacy',
    name: 'nats-old',
    image: 'nats:2.9.25',
    replicas: 1,
    pods: 1,
    pods_ready: 1,
    monitor_port: 4222,
    problem: 'Port 4222 is a NATS client, route or leafnode port, which Olympos never reads. Annotate the monitoring port (8222 by default).',
  }),
  workload('onprem-ist-lab', { namespace: 'sandbox', name: 'nats-test', kind: 'Deployment', status: 'not_monitored', image: 'nats:2.11.0', replicas: 1 }),
];

// ---------------------------------------------------------------- the NATS clusters

function server(name: string, o: Partial<QueueServer> = {}): QueueServer {
  return {
    name,
    pod: name,
    role: 'member',
    reachable: true,
    healthy: true,
    version: '2.11.4',
    started: at(289 * db.D),
    cpu_pct: 11,
    mem_bytes: 412 * MiB,
    connections: 104,
    msgs_in_per_s: 6100,
    msgs_out_per_s: 6000,
    slow_consumers: 0,
    slow_consumers_1h: 0,
    js_store_used_bytes: 21.4 * GiB,
    js_store_max_bytes: 40 * GiB,
    route_peers: 2,
    route_peers_expected: 2,
    ...o,
  };
}

function stream(o: Partial<QueueStream> & Pick<QueueStream, 'name' | 'subjects'>): QueueStream {
  return {
    account: 'APP',
    kind: 'stream',
    subjects_total: o.subjects.length,
    replicas: 3,
    replicas_current: 3,
    leader: 'nats-1',
    from_leader: true,
    storage: 'file',
    retention: 'limits',
    discard: 'old',
    messages: 0,
    bytes: 0,
    max_msgs: 0,
    max_bytes: 0,
    max_age_seconds: 7 * 86400,
    limit_pct: null,
    first_seq: 1,
    last_seq: 1,
    dropped_1h: null,
    consumers: 0,
    attention: [],
    ...o,
  };
}

function consumer(o: Partial<QueueConsumer> & Pick<QueueConsumer, 'name' | 'stream'>): QueueConsumer {
  return {
    account: 'APP',
    kind: 'pull',
    durable: true,
    ack_policy: 'explicit',
    ack_wait_seconds: 30,
    deliver_policy: 'all',
    max_ack_pending: 500,
    max_deliver: 0,
    filter_subjects: [],
    ack_pending: 0,
    pending: 0,
    redelivered: 0,
    delivered: 1000,
    waiting: 0,
    bound_clients: null,
    clients: [],
    last_delivery: at(1000),
    last_ack: at(1000),
    leader: 'nats-1',
    from_leader: true,
    replicas: 3,
    created: at(120 * db.D),
    inactive_threshold_seconds: 0,
    ...o,
  };
}

const pod = (name: string, workload: string) => ({ namespace: 'shop', name, workload_kind: 'Deployment', workload_name: workload });

interface Fixture {
  row: QueueClusterRow;
  detail: QueueCluster;
  streams: QueueStreamDetail[];
  connections: QueueConnection[];
  accounts: QueueAccount[];
}

function fixture(w: QueueWorkload, servers: QueueServer[], streams: QueueStream[], consumers: QueueConsumer[], connections: QueueConnection[], over: Partial<QueueClusterRow> = {}): Fixture {
  const c = db.clusters.find((x) => x.id === w.cluster_id)!;
  const up = servers.filter((s) => s.reachable);
  const store = up.filter((s) => s.js_store_max_bytes).map((s) => ({ s, p: (s.js_store_used_bytes / s.js_store_max_bytes) * 100 }));
  const top = store.sort((a, b) => b.p - a.p)[0];
  const accountNames = [...new Set(['$SYS', ...streams.map((s) => s.account), ...connections.map((x) => x.account)])].sort();
  const accounts: QueueAccount[] = accountNames.map((name) => ({
    name,
    system: name === '$SYS',
    connections: connections.filter((x) => x.account === name).length,
    leafnodes: 0,
    subscriptions: connections.filter((x) => x.account === name).reduce((n, x) => n + x.subscriptions, 0),
    slow_consumers: 0,
    sent_msgs: connections.filter((x) => x.account === name).reduce((n, x) => n + x.out_msgs, 0),
    received_msgs: connections.filter((x) => x.account === name).reduce((n, x) => n + x.in_msgs, 0),
    streams: streams.filter((s) => s.account === name).length,
    consumers: consumers.filter((x) => x.account === name).length,
    file_bytes: streams.filter((s) => s.account === name && s.storage === 'file').reduce((n, s) => n + s.bytes, 0),
    memory_bytes: streams.filter((s) => s.account === name && s.storage === 'memory').reduce((n, s) => n + s.bytes, 0),
  }));
  const row: QueueClusterRow = {
    id: w.queue_cluster_id!,
    broker: 'nats',
    name: w.display_name,
    versions: [...new Set(up.map((s) => s.version))],
    cluster_id: c.id,
    cluster_name: c.name,
    namespace: w.namespace,
    workload_kind: w.kind,
    workload_name: w.name,
    environment: db.classifyEnv(c.labels),
    health: up.length === 0 ? 'down' : up.length < w.replicas || up.some((s) => !s.healthy) ? 'degraded' : 'healthy',
    servers_up: up.length,
    servers_expected: w.replicas,
    jetstream: true,
    streams: streams.length,
    streams_r3: streams.filter((s) => s.replicas >= 3).length,
    streams_near_limit: streams.filter((s) => (s.limit_pct ?? 0) >= 90).length,
    consumers: consumers.length,
    consumers_pending: consumers.reduce((n, x) => n + x.pending, 0),
    connections: connections.length,
    accounts: accounts.length,
    js_storage_max_pct: top ? Math.round(top.p * 10) / 10 : null,
    js_storage_max_server: top?.s.name,
    attention: [],
    slow_consumers_1h: up.reduce((n, s) => n + s.slow_consumers_1h, 0),
    msgs_in_per_s: up.reduce((n, s) => n + (s.msgs_in_per_s ?? 0), 0),
    msgs_out_per_s: up.reduce((n, s) => n + (s.msgs_out_per_s ?? 0), 0),
    bytes_in_per_s: 21e6,
    bytes_out_per_s: 20e6,
    collected_at: at(12_000),
    collection_error: '',
    collection_failures: 0,
    last_attempt_at: at(12_000),
    ...over,
  };
  const detail: QueueCluster = {
    ...row,
    servers,
    js: {
      meta_leader: servers.find((s) => s.role === 'meta_leader')?.name ?? '',
      meta_from_leader: true,
      meta_peers: servers.length,
      meta_peers_current: up.length,
      streams: streams.length,
      consumers: consumers.length,
      api_errors_1h: 0,
      domain: '',
    },
    routes_up: up.reduce((n, s) => n + s.route_peers, 0),
    routes_expected: up.reduce((n, s) => n + s.route_peers_expected, 0),
    gateways: 0,
    system_account: '$SYS',
    clients_truncated: false,
  };
  const details: QueueStreamDetail[] = streams.map((s) => ({
    ...s,
    dedup_window_seconds: 120,
    leader_since: at(21 * db.H),
    created: at(400 * db.D),
    first_ts: at(6 * db.D),
    last_ts: at(1000),
    num_subjects: 12,
    num_deleted: 0,
    sealed: false,
    sources: [],
    max_msgs_per_subject: 0,
    max_msg_size: 0,
    max_consumers: 0,
    peers: s.replicas > 1 ? [{ name: 'nats-0', current: true, offline: false, active_ms: 120, lag: 0 }, { name: 'nats-2', current: (s.replicas_current ?? 3) >= 3, offline: false, active_ms: 300, lag: 0 }] : [],
    consumer_list: consumers.filter((x) => x.account === s.account && x.stream === s.name),
  }));
  return { row, detail, streams: details, connections, accounts };
}

function connection(o: Partial<QueueConnection> & Pick<QueueConnection, 'cid' | 'ip'>): QueueConnection {
  return {
    server: 'nats-0',
    server_pod: 'nats-0',
    name: '',
    pod: null,
    account: 'APP',
    subscriptions: 1,
    pending_bytes: 0,
    in_msgs: 0,
    out_msgs: 0,
    in_bytes: 0,
    out_bytes: 0,
    lang: 'go',
    version: '1.37.0',
    start: at(3 * db.D),
    last_activity: at(2000),
    rtt: '412µs',
    ...o,
  };
}

function build(): Fixture[] {
  const [prod1, prod2, stg, edge, old] = queueWorkloads;
  const ordersConsumers = [
    consumer({ name: 'orders-worker', stream: 'ORDERS', max_ack_pending: 1000, ack_pending: 1000, pending: 48_210, redelivered: 6104, delivered: 412_000, waiting: 12, last_delivery: at(3000), last_ack: at(42 * db.MIN) }),
    consumer({ name: 'orders-projector', stream: 'ORDERS', ack_pending: 4, pending: 12, waiting: 4 }),
    consumer({
      name: 'orders-archiver',
      stream: 'ORDERS',
      kind: 'push',
      ack_wait_seconds: 120,
      max_ack_pending: 2000,
      waiting: null,
      bound_clients: 1,
      clients: [{ server: 'nats-1', cid: 88, name: 'orders-archiver', ip: '10.20.5.40', pod: pod('orders-archiver-5c7d9-qq2lx', 'orders-archiver') }],
    }),
    consumer({ name: 'orders-debug-7f3a', stream: 'ORDERS', durable: false, ack_policy: 'none', max_ack_pending: 0, pending: 8_390_000, last_delivery: at(2 * db.D), last_ack: null, inactive_threshold_seconds: 3600 }),
  ];
  const prodStreams = [
    stream({ name: 'ORDERS', subjects: ['orders.>'], messages: 8_400_000, bytes: 11.2 * GiB, max_msgs: 20_000_000, max_bytes: 20 * GiB, limit_pct: 56, limit_by: 'bytes', first_seq: 412_880_101, last_seq: 421_284_330, consumers: 4, dropped_1h: 0 }),
    stream({ name: 'AUDIT_LOG', subjects: ['audit.>'], messages: 41_000_000, bytes: 18.2 * GiB, max_bytes: 20 * GiB, max_age_seconds: 30 * 86400, limit_pct: 91, limit_by: 'bytes', consumers: 2, dropped_1h: 2310 }),
    stream({ name: 'PAYMENTS_EVENTS', subjects: ['payments.events.>'], messages: 2_100_000, bytes: 3.3 * GiB, max_bytes: 10 * GiB, max_age_seconds: 14 * 86400, limit_pct: 33, limit_by: 'bytes', consumers: 6 }),
    stream({ name: 'NOTIFY_WORK', subjects: ['notify.send.*'], retention: 'workqueue', discard: 'new', messages: 1204, bytes: 2.1 * MiB, max_age_seconds: 86400, limit_pct: 1, limit_by: 'age', consumers: 1 }),
    stream({ name: 'KV_feature-flags', kind: 'kv', bucket: 'feature-flags', subjects: ['$KV.feature-flags.>'], messages: 312, bytes: 48 * 1024, max_age_seconds: 0 }),
    stream({ name: 'SEARCH_INDEX', subjects: ['search.index.*'], replicas: 1, replicas_current: 1, storage: 'memory', retention: 'interest', messages: 220_000, bytes: 410 * MiB, max_bytes: 512 * MiB, max_age_seconds: 6 * 3600, limit_pct: 80, limit_by: 'bytes', consumers: 2 }),
    stream({ name: 'OBJ_reports', kind: 'object', bucket: 'reports', subjects: ['$O.reports.C.>', '$O.reports.M.>'], messages: 1880, bytes: 6 * GiB, max_age_seconds: 90 * 86400, limit_pct: 30, limit_by: 'age' }),
  ];
  const prodConns = [
    connection({ cid: 41, name: 'orders-worker', ip: '10.20.5.17', pod: pod('orders-worker-6d9f8-xk2lp', 'orders-worker'), subscriptions: 18, in_msgs: 412_000, out_msgs: 1_900_000 }),
    connection({ cid: 42, server: 'nats-1', server_pod: 'nats-1', name: 'orders-worker', ip: '10.20.5.18', pod: pod('orders-worker-6d9f8-p8qz7', 'orders-worker'), subscriptions: 18, in_msgs: 408_000, out_msgs: 1_900_000 }),
    connection({ cid: 88, server: 'nats-1', server_pod: 'nats-1', name: 'orders-archiver', ip: '10.20.5.40', pod: pod('orders-archiver-5c7d9-qq2lx', 'orders-archiver'), subscriptions: 2, in_msgs: 12, out_msgs: 900_000 }),
    connection({ cid: 77, server: 'nats-2', server_pod: 'nats-2', name: 'reporting-api', ip: '10.20.4.33', pod: pod('reporting-api-77c5b-2mwhd', 'reporting-api'), subscriptions: 4, pending_bytes: 61.4 * MiB, in_msgs: 310, out_msgs: 8_200_000 }),
    connection({ cid: 12, name: 'payments-gw', ip: '10.20.6.9', pod: pod('payments-gw-5b44f-ttz8c', 'payments-gw'), account: 'PAYMENTS', subscriptions: 9, in_msgs: 88_000, out_msgs: 87_000 }),
    connection({ cid: 99, name: '', ip: '10.20.9.120', subscriptions: 1, in_msgs: 0, out_msgs: 1204 }),
  ];
  const prodServers = [
    server('nats-0', { slow_consumers_1h: 0 }),
    server('nats-1', { role: 'meta_leader', cpu_pct: 17, mem_bytes: 530 * MiB, connections: 121, msgs_in_per_s: 6300, msgs_out_per_s: 6200, slow_consumers: 1, slow_consumers_1h: 1, js_store_used_bytes: 24.8 * GiB }),
    server('nats-2', { started: at(21 * db.H), cpu_pct: 9, mem_bytes: 398 * MiB, connections: 93, msgs_in_per_s: 5800, msgs_out_per_s: 5700, slow_consumers: 1, slow_consumers_1h: 1, js_store_used_bytes: 21.1 * GiB }),
  ];
  const out = [
    fixture(prod1, prodServers, prodStreams, ordersConsumers, prodConns),
    fixture(
      prod2,
      [server('nats-0', { role: 'meta_leader' }), server('nats-1'), server('nats-2', { reachable: false, healthy: false, error: 'the monitor tunnel did not open: timed out', started: null, route_peers: 0 })],
      [stream({ name: 'PAYMENTS', account: 'PAYMENTS', subjects: ['payments.>'], messages: 120_000, bytes: 800 * MiB, consumers: 1 })],
      [consumer({ name: 'ledger', stream: 'PAYMENTS', account: 'PAYMENTS', pending: 3 })],
      [connection({ cid: 5, name: 'ledger', ip: '10.30.1.4', account: 'PAYMENTS' })],
    ),
    fixture(
      stg,
      [server('nats-0', { version: '2.10.22', role: 'meta_leader' }), server('nats-1', { version: '2.10.22' }), server('nats-2', { version: '2.10.22' })],
      [stream({ name: 'ORDERS', subjects: ['orders.>'], messages: 1200, bytes: 2 * MiB, replicas_current: 2 })],
      [],
      [],
    ),
    fixture(edge, [server('nats-edge-0', { role: 'standalone', route_peers: 0, route_peers_expected: 0, slow_consumers_1h: 5 })], [stream({ name: 'EDGE', subjects: ['edge.>'], replicas: 1, replicas_current: 1, messages: 50 })], [], []),
  ];
  const c = db.clusters.find((x) => x.id === old.cluster_id)!;
  const notRead: QueueClusterRow = {
    ...out[3].row,
    id: old.queue_cluster_id!,
    name: old.display_name,
    namespace: old.namespace,
    workload_name: old.name,
    cluster_id: c.id,
    cluster_name: c.name,
    versions: [],
    health: 'unknown',
    servers_up: 0,
    servers_expected: 1,
    streams: 0,
    streams_r3: 0,
    consumers: 0,
    consumers_pending: 0,
    connections: 0,
    accounts: 0,
    js_storage_max_pct: null,
    slow_consumers_1h: 0,
    msgs_in_per_s: null,
    msgs_out_per_s: null,
    collected_at: null,
    collection_error: 'not_read',
    collection_detail: old.problem,
    last_attempt_at: null,
  };
  out.push({ row: notRead, detail: { ...out[3].detail, ...notRead, servers: [] }, streams: [], connections: [], accounts: [] });
  return out;
}

/** The NATS clusters; tests empty it for the empty state. */
export const queueFixtures: Fixture[] = build();

const visible = () => {
  const ids = new Set(db.clusters.map((c) => c.id));
  return queueFixtures.filter((f) => ids.has(f.row.cluster_id));
};
const find = (id: string) => visible().find((f) => f.row.id === id);
const notFound: MockRes = { status: 404, body: { error: 'not found' } };

/** Subject lookups made in the last minute (the server's 10 a minute per user). */
const lookups: number[] = [];

function subjectMatches(pattern: string, subject: string): boolean {
  const p = pattern.split('.');
  const s = subject.split('.');
  for (let i = 0; i < p.length; i++) {
    if (p[i] === '>') return s.length > i;
    if (i >= s.length || (p[i] !== '*' && p[i] !== s[i])) return false;
  }
  return p.length === s.length;
}

function history(f: Fixture, req: MockReq): QueueHistory {
  const from = new Date(req.query.get('from') ?? Date.now() - 3600_000).getTime();
  const to = Date.now();
  const n = 120;
  const step = (to - from) / n;
  const kind = req.query.get('kind');
  const c = f.streams.flatMap((s) => s.consumer_list).find((x) => x.name === req.query.get('consumer'));
  const stuck = c?.name === 'orders-worker';
  const points = Array.from({ length: n }, (_, i): { at: string; values: Record<string, number> } => {
    const t = from + i * step;
    const x = i / n;
    if (kind === 'stream') return { at: new Date(t).toISOString(), values: { messages: 8_000_000 + i * 3000 } };
    const pending = stuck ? (x < 0.3 ? 200 : Math.round(48_210 * Math.min(1, (x - 0.3) / 0.7) ** 0.8)) : Math.round(10 + 8 * Math.sin(i / 6));
    const ack = stuck ? (x < 0.2 ? 120 : x < 0.3 ? 400 + (x - 0.2) * 6000 : 1000) : Math.round(3 + 2 * Math.sin(i / 4));
    return { at: new Date(t).toISOString(), values: { pending, ack_pending: ack, redelivered: 0, waiting: c?.waiting ?? 0 } };
  });
  const markers: QueueHistory['markers'] = stuck ? [{ at: new Date(from + 0.3 * (to - from)).toISOString(), kind: 'ack_pending_max', text: 'ack pending hits max (1000)' }] : [];
  if (f.row.id === queueFixtures[0].row.id && to - from > 22 * db.H) markers.push({ at: at(21 * db.H), kind: 'server_restart', text: 'nats-2 restarted' });
  return { resolution: to - from > 14 * db.D ? 'hourly' : 'sample', step_seconds: Math.round(step / 1000), from: new Date(from).toISOString(), to: new Date(to).toISOString(), points, markers };
}

export const queueRoutes: [string, string, Handler][] = [
  [
    'GET',
    '/queues/workloads',
    () => {
      const ids = new Set(db.clusters.map((c) => c.id));
      return { status: 200, body: { items: queueWorkloads.filter((w) => ids.has(w.cluster_id)) } };
    },
  ],
  [
    'GET',
    '/queues/clusters',
    (req) => {
      const q = (req.query.get('q') ?? '').toLowerCase();
      const items = visible()
        .filter((f) => !q || [f.row.name, f.row.cluster_name, f.row.namespace, ...f.streams.map((s) => s.name), ...f.streams.flatMap((s) => s.consumer_list.map((x) => x.name))].some((s) => s.toLowerCase().includes(q)))
        .map((f) => f.row);
      const sum = (k: keyof QueueClusterRow) => items.reduce((n, r) => n + ((r[k] as number) ?? 0), 0);
      return {
        status: 200,
        body: {
          summary: {
            clusters: items.length,
            servers_up: sum('servers_up'),
            servers_expected: sum('servers_expected'),
            streams: sum('streams'),
            streams_near_limit: sum('streams_near_limit'),
            consumers: sum('consumers'),
            consumers_pending: sum('consumers_pending'),
            slow_consumers_1h: sum('slow_consumers_1h'),
            msgs_in_per_s: sum('msgs_in_per_s'),
            msgs_out_per_s: sum('msgs_out_per_s'),
          },
          items,
        },
      };
    },
  ],
  ['GET', '/queues/clusters/:id', (_req, p) => (find(p.id) ? { status: 200, body: find(p.id)!.detail } : notFound)],
  [
    'GET',
    '/queues/clusters/:id/streams',
    (_req, p) => {
      const f = find(p.id);
      if (!f) return notFound;
      return { status: 200, body: { items: f.streams.map(({ consumer_list: _c, ...s }) => s), collected_at: f.row.collected_at } };
    },
  ],
  [
    'GET',
    '/queues/clusters/:id/stream',
    (req, p) => {
      const s = find(p.id)?.streams.find((x) => x.account === req.query.get('account') && x.name === req.query.get('name'));
      return s ? { status: 200, body: s } : notFound;
    },
  ],
  ['GET', '/queues/clusters/:id/consumers', (_req, p) => (find(p.id) ? { status: 200, body: { items: find(p.id)!.streams.flatMap((s) => s.consumer_list) } } : notFound)],
  ['GET', '/queues/clusters/:id/accounts', (_req, p) => (find(p.id) ? { status: 200, body: { items: find(p.id)!.accounts } } : notFound)],
  [
    'GET',
    '/queues/clusters/:id/subjects',
    (_req, p) => {
      const f = find(p.id);
      if (!f) return notFound;
      const items: QueueSubject[] = f.streams.flatMap((s) => s.subjects.map((sub) => ({ account: s.account, subject: sub, kind: 'stream' as const, stream: s.name, connections: 0, clients: [] })));
      items.push({ account: 'APP', subject: 'orders.created.*', kind: 'subscription', queue_group: 'audit', connections: 2, clients: ['audit-sink', 'audit-sink'] });
      items.push({ account: 'APP', subject: 'orders.*.eu', kind: 'subscription', connections: 1, clients: ['reporting-api'] });
      items.push({ account: 'APP', subject: '_INBOX.k3Jx9TQ2Lw.*', kind: 'subscription', connections: 1, clients: ['orders-worker'] });
      return { status: 200, body: { items, collected_at: f.row.collected_at, per_connection: 32 } };
    },
  ],
  [
    'GET',
    '/queues/clusters/:id/connections',
    (req, p) => {
      const f = find(p.id);
      if (!f) return notFound;
      const q = (req.query.get('q') ?? '').toLowerCase();
      const acc = req.query.get('account');
      const srv = req.query.get('server');
      const state = req.query.get('state');
      const sort = (req.query.get('sort') ?? 'pending_bytes') as keyof QueueConnection;
      const dir = req.query.get('order') === 'asc' ? 1 : -1;
      const page = Number(req.query.get('page') ?? 1);
      const per = Number(req.query.get('per_page') ?? 25);
      const all = f.connections
        .filter((x) => (!q || `${x.name} ${x.ip} ${x.pod?.name ?? ''}`.toLowerCase().includes(q)) && (!acc || x.account === acc) && (!srv || x.server === srv))
        .filter((x) => (state === 'pending' ? x.pending_bytes > 0 : state === 'unnamed' ? !x.name : true))
        .sort((a, b) => {
          const va = sort === 'pod' ? (a.pod?.name ?? '') : a[sort];
          const vb = sort === 'pod' ? (b.pod?.name ?? '') : b[sort];
          return (typeof va === 'number' && typeof vb === 'number' ? va - vb : String(va).localeCompare(String(vb))) * dir;
        });
      return { status: 200, body: { items: all.slice((page - 1) * per, page * per), total: all.length, clients_total: f.connections.length, collected_at: f.row.collected_at } };
    },
  ],
  ['GET', '/queues/clusters/:id/history', (req, p) => (find(p.id) ? { status: 200, body: history(find(p.id)!, req) } : notFound)],
  [
    'POST',
    '/queues/clusters/:id/subject-lookup',
    (req, p) => {
      const f = find(p.id);
      if (!f) return notFound;
      const { subject, account } = req.body as { subject: string; account: string };
      if (!subject || /[*>]/.test(subject)) return { status: 422, body: { error: 'Check the subject and the account.', fields: { subject: 'A literal subject only: no * or > wildcards.' } } };
      const now = Date.now();
      while (lookups.length && now - lookups[0] >= 60_000) lookups.shift();
      if (lookups.length >= 10) return { status: 429, body: { error: `At most 10 subject lookups a minute; try again in ${Math.ceil((lookups[0] + 60_000 - now) / 1000)} s.` }, headers: { 'Retry-After': '30' } };
      lookups.push(now);
      const res: QueueSubjectLookup = {
        subject,
        account,
        streams: f.streams.filter((s) => s.account === account && s.subjects.some((x) => subjectMatches(x, subject))).map((s) => ({ name: s.name, kind: s.kind, matched_by: s.subjects.find((x) => subjectMatches(x, subject))!, consumers: s.consumers })),
        subscriptions: [],
        servers_asked: f.detail.servers.length,
        servers_answered: f.detail.servers.filter((s) => s.reachable).length,
      };
      if (subjectMatches('orders.created.*', subject))
        res.subscriptions.push(
          { matched_by: 'orders.created.*', queue_group: 'audit', server: 'nats-0', cid: 51, client_name: 'audit-sink', ip: '10.20.7.11', pod: pod('audit-sink-66b7-1', 'audit-sink'), msgs: 9120, known: true },
          { matched_by: 'orders.created.*', queue_group: 'audit', server: 'nats-1', cid: 52, client_name: 'audit-sink', ip: '10.20.7.12', pod: pod('audit-sink-66b7-2', 'audit-sink'), msgs: 9087, known: true },
        );
      if (subjectMatches('orders.*.eu', subject)) res.subscriptions.push({ matched_by: 'orders.*.eu', queue_group: '', server: 'nats-2', cid: 77, client_name: 'reporting-api', ip: '10.20.4.33', pod: pod('reporting-api-77c5b-2mwhd', 'reporting-api'), msgs: 310, known: true });
      return { status: 200, body: res };
    },
  ],
];

/** Tests: forget the lookups made so far. */
export function resetLookups() {
  lookups.splice(0);
}

/** Tests: use up the lookups of the minute. */
export function fillLookups() {
  lookups.splice(0, lookups.length, ...Array<number>(10).fill(Date.now()));
}
