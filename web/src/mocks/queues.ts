// DEV-ONLY fixtures and handler for Settings › Queues (docs/design/settings-queues.html).
import type { QueueWorkload } from '../api/types';
import * as db from './db';
import type { MockReq, MockRes } from './handlers';

type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;
const at = (ms: number) => new Date(Date.now() - ms).toISOString();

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

export const queueRoutes: [string, string, Handler][] = [
  [
    'GET',
    '/queues/workloads',
    () => {
      const visible = new Set(db.clusters.map((c) => c.id));
      return { status: 200, body: { items: queueWorkloads.filter((w) => visible.has(w.cluster_id)) } };
    },
  ],
];
