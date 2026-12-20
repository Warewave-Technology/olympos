// DEV-ONLY fixtures and handlers for Metrics (docs/design/metrics-*.html, SPEC §23).
import type { MetricsClusterInstances, MetricsInstance } from '../api/types';
import * as db from './db';
import type { MockReq, MockRes } from './handlers';

type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;
const at = (ms: number) => new Date(Date.now() - ms).toISOString();

function instance(clusterName: string, o: Partial<MetricsInstance> & Pick<MetricsInstance, 'namespace' | 'name'>): MetricsInstance {
  return {
    instance_id: db.stableId(`prom-${clusterName}-${o.kind ?? 'operator'}-${o.namespace}-${o.name}`).replace(/-/g, ''),
    kind: 'operator',
    service: 'prometheus-operated',
    port: 9090,
    route_prefix: '',
    version: 'v3.5.0',
    retention: '15d',
    kube_prometheus_stack: true,
    tls: false,
    ready_endpoints: 1,
    seen_at: at(40_000),
    ...o,
  };
}

/** What each agent found; the edge cluster has none. */
export const promInstances: Record<string, MetricsInstance[]> = {
  'prod-aks-weu-01': [instance('prod-aks-weu-01', { namespace: 'monitoring', name: 'kube-prometheus-stack-prometheus' })],
  'prod-aks-weu-02': [
    instance('prod-aks-weu-02', { namespace: 'monitoring', name: 'kube-prometheus-stack-prometheus' }),
    instance('prod-aks-weu-02', { namespace: 'payments', name: 'payments', kube_prometheus_stack: false, retention: '2d' }),
  ],
  'aks-weu-staging': [instance('aks-weu-staging', { namespace: 'monitoring', name: 'kube-prometheus-stack-prometheus', version: 'v3.4.2', retention: '7d' })],
  'onprem-ist-lab': [
    instance('onprem-ist-lab', { kind: 'annotation', namespace: 'obs', name: 'victoria-metrics', service: 'victoria-metrics', port: 8428, version: '', retention: '', kube_prometheus_stack: false }),
    instance('onprem-ist-lab', { namespace: 'secure', name: 'tls-only', kube_prometheus_stack: false, tls: true, ready_endpoints: 0 }),
  ],
};

/** An admin's choice per cluster ID: an instance ID, or null for none. */
const choices = new Map<string, string | null>();
const chosenBy = new Map<string, string>();

function view(clusterId: string): MetricsClusterInstances | null {
  const c = db.clusters.find((x) => x.id === clusterId);
  if (!c || c.status === 'revoked') return null;
  const insts = promInstances[c.name] ?? [];
  const online = c.status === 'online';
  let use: MetricsInstance | undefined;
  let choice: MetricsClusterInstances['choice'] = 'automatic';
  let problem: MetricsClusterInstances['problem'] = null;
  if (choices.has(c.id)) {
    const id = choices.get(c.id);
    choice = id == null ? 'none' : 'admin';
    use = id == null ? undefined : insts.find((i) => i.instance_id === id);
    if (id != null && !use) problem = 'chosen_gone';
  } else {
    const ops = insts.filter((i) => i.kind === 'operator');
    const kps = ops.filter((i) => i.kube_prometheus_stack);
    if (ops.length === 1) use = ops[0];
    else if (kps.length === 1) use = kps[0];
    else problem = ops.length > 1 ? 'several_instances' : insts.length ? 'annotation_only' : 'no_instance';
  }
  if (use) {
    if (use.tls) problem = 'tls';
    else if (use.ready_endpoints === 0) problem = 'no_ready_endpoint';
    else if (!online) problem = 'agent_offline';
  }
  return {
    cluster_id: c.id,
    cluster_name: c.name,
    agent_supports: online,
    instances: insts,
    in_use: use?.instance_id ?? null,
    choice,
    chosen_by: choice === 'automatic' ? null : (chosenBy.get(c.id) ?? null),
    usable: !!use && problem === null,
    problem: choice === 'none' ? null : problem,
  };
}

export const metricsRoutes: [string, string, Handler][] = [
  [
    'GET',
    '/metrics/instances',
    (req) => {
      const only = req.query.get('cluster');
      const list = db.clusters.filter((c) => !only || c.id === only).map((c) => view(c.id)).filter((v): v is MetricsClusterInstances => v !== null);
      return { status: 200, body: { items: list } };
    },
  ],
  [
    'PUT',
    '/metrics/clusters/:id/instance',
    (req, p) => {
      if (!db.me().permissions.admin_global) return { status: 403, body: { error: "choosing a cluster's Prometheus needs admin with scope all" } };
      const c = db.clusters.find((x) => x.id === p.id);
      if (!c) return { status: 404, body: { error: 'not found' } };
      const body = (req.body ?? {}) as { instance_id?: string | null; automatic?: boolean };
      if (body.automatic) {
        choices.delete(c.id);
        chosenBy.delete(c.id);
      } else {
        const id = body.instance_id ?? null;
        const inst = id == null ? null : (promInstances[c.name] ?? []).find((i) => i.instance_id === id);
        if (id != null && !inst) return { status: 422, body: { error: 'Unknown instance.', fields: { instance_id: 'Not an instance this cluster’s agent found.' } } };
        if (inst?.tls) return { status: 422, body: { error: 'Not supported.', fields: { instance_id: 'A Prometheus that serves only HTTPS is not supported in this version.' } } };
        choices.set(c.id, id);
        chosenBy.set(c.id, db.me().principal.display_name);
      }
      return { status: 200, body: view(c.id) };
    },
  ],
];
