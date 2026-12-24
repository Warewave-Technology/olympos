// DEV-ONLY fixtures and handlers for Metrics (docs/design/metrics-*.html, SPEC §23).
import type { ExploreLimits, FiringItem, FiringList, MetricsAlert, MetricsClusterInstances, MetricsDashboard, MetricsFanPanelData, MetricsInstance, MetricsOverview, MetricsPanelData } from '../api/types';
import * as db from './db';
import fixtures from './metricsFixtures.json';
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
  'oke-fra-erp': [instance('oke-fra-erp', { namespace: 'monitoring', name: 'kube-prometheus-stack-prometheus', version: 'v3.5.0', retention: '10d' })],
  'aks-weu-staging': [instance('aks-weu-staging', { namespace: 'monitoring', name: 'kube-prometheus-stack-prometheus', version: 'v3.4.2', retention: '7d' })],
  'onprem-ist-lab': [
    instance('onprem-ist-lab', { kind: 'annotation', namespace: 'obs', name: 'victoria-metrics', service: 'victoria-metrics', port: 8428, version: '', retention: '', kube_prometheus_stack: false }),
    instance('onprem-ist-lab', { namespace: 'secure', name: 'tls-only', kube_prometheus_stack: false, tls: true, ready_endpoints: 0 }),
  ],
};

/** An admin's choice per cluster ID: an instance ID, or null for none. */
/** Admins' choices per cluster ID: an instance, or null for None (tests may set them). */
export const metricsChoices = new Map<string, string | null>();
const choices = metricsChoices;
const chosenBy = new Map<string, string>();
/**
 * The pinned automatic choice per cluster name: the first operator instance Olympos found, kept until an admin chooses.
 * prod-aks-weu-02's payments instance appeared after kube-prometheus-stack's was pinned.
 */
const pinned = new Map<string, string>(
  Object.entries(promInstances).flatMap(([name, insts]) => {
    const first = insts.filter((i) => i.kind === 'operator' && i.namespace === 'monitoring');
    const ops = insts.filter((i) => i.kind === 'operator');
    const pick = ops.length === 1 ? ops[0] : first[0];
    return pick ? [[name, pick.instance_id] as [string, string]] : [];
  }),
);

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
  } else if (pinned.has(c.name)) {
    use = insts.find((i) => i.instance_id === pinned.get(c.name));
    if (!use) problem = 'chosen_gone';
  } else {
    const ops = insts.filter((i) => i.kind === 'operator');
    if (ops.length === 1) use = ops[0];
    else problem = ops.length > 1 ? 'several_instances' : insts.length ? 'annotation_only' : 'no_instance';
  }
  const others = choice === 'automatic' && use ? insts.filter((i) => i.kind === 'operator' && i.instance_id !== use.instance_id).length : 0;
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
    problem: choice === 'none' ? 'none_chosen' : problem,
    others,
    dropped: c.name === 'onprem-ist-lab' ? 4 : 0,
  };
}

// The recorded kind cluster (internal/dashboards/testdata/kps-96): definitions, panel answers and alerts, written by
// TestWebFixtures. Times are moved to now.
const FIX = fixtures as unknown as {
  dashboards: MetricsDashboard[];
  panels: Record<string, Record<string, MetricsPanelData>>;
  alerts: { data: { alerts: { labels: Record<string, string>; annotations?: Record<string, string>; state: string; activeAt?: string }[] } };
};

const UNIT_S: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };

/** A recorded panel answer, its times moved so that it ends now, cut to the range asked (from=now-1h). */
function shifted(p: MetricsPanelData, from: string | null): MetricsPanelData {
  const shift = Math.round((Date.now() - Date.parse(p.to)) / 1000);
  const move = (iso: string) => new Date(Date.parse(iso) + shift * 1000).toISOString();
  const m = /^now-(\d+)([smhdw])$/.exec(from ?? '');
  const start = m ? Date.now() / 1000 - Number(m[1]) * UNIT_S[m[2]] : Date.parse(move(p.from)) / 1000;
  return {
    ...p,
    from: new Date(Math.max(start, Date.parse(move(p.from)) / 1000) * 1000).toISOString(),
    to: move(p.to),
    series: p.series.map((s) => ({ ...s, values: s.values.map(([t, v]) => [t + shift, v] as [number, number | null]).filter(([t], i, all) => t >= start || i === all.length - 1) })),
  };
}

const VARIABLE_VALUES: Record<string, string[]> = {
  namespace: ['ingress-nginx', 'kube-system', 'local-path-storage', 'monitoring', 'payments', 'search'],
  pod: ['api-6d9f7b5c4d-2xk8p', 'refund-worker-768ff44d55-r5hhv', 'traffic-5b7c9d8f6-q4wzt'],
  node: ['metrics-goldens-control-plane'],
  service: ['payments-api-80@kubernetes', 'search-query-80@kubernetes'],
};

function firing(): MetricsAlert[] {
  const prod = db.byName('prod-aks-weu-01');
  return FIX.alerts.data.alerts
    .filter((a) => a.state === 'firing' && a.labels.alertname !== 'Watchdog' && a.labels.alertname !== 'InfoInhibitor')
    .map((a) => {
      const keep: Record<string, string> = {};
      for (const k of ['namespace', 'pod', 'container', 'job', 'node', 'persistentvolumeclaim', 'service', 'instance']) if (a.labels[k]) keep[k] = a.labels[k];
      return {
        cluster_id: prod.id,
        cluster_name: prod.name,
        name: a.labels.alertname,
        severity: a.labels.severity ?? '',
        state: a.state,
        active_at: a.activeAt ? new Date(Date.now() - 18 * 60_000).toISOString() : null,
        labels: keep,
        summary: a.annotations?.summary ?? '',
      };
    })
    .sort((x, y) => (x.severity === 'critical' ? 0 : 1) - (y.severity === 'critical' ? 0 : 1));
}

/** A tv panel (the war room): the recorded answer for each usable cluster, scaled a little per cluster. */
export function fanPanel(dash: string, panel: string, from: string | null): MetricsFanPanelData | { status: 'no_data'; series: []; clusters: [] } {
  const data = FIX.panels[dash]?.[panel];
  const views = db.clusters.map((c) => view(c.id)).filter((v): v is MetricsClusterInstances => v !== null);
  const clusters = views.map((v) => ({
    cluster_id: v.cluster_id,
    cluster_name: v.cluster_name,
    env: db.clusters.find((c) => c.id === v.cluster_id)?.labels?.env ?? '',
    status: (v.usable ? 'ok' : v.problem === 'agent_offline' ? 'unavailable' : 'no_prometheus') as 'ok' | 'unavailable' | 'no_prometheus',
    reason: v.usable ? undefined : (v.problem ?? undefined),
  }));
  if (!data) return { status: 'no_data', series: [], clusters: [] };
  const base = shifted(data, from);
  const unit = FIX.dashboards.find((d) => d.id === dash)?.panels.find((x) => x.id === panel)?.unit;
  const series = views
    .filter((v) => v.usable)
    .flatMap((v, i) =>
      base.series.map((s) => {
        const k = unit === 'count' ? 1 : 1 + ((i * 37) % 60) / 100;
        const labels = { ...s.labels, olympos_cluster: v.cluster_name, olympos_cluster_id: v.cluster_id };
        return { ...s, labels, legend: s.legend.replace(/^[^ ]*/, v.cluster_name) || v.cluster_name, values: s.values.map(([t, y]) => [t, y == null ? null : y * k] as [number, number | null]) };
      }),
    );
  return { ...base, series, clusters };
}

const exploreHistory: { query: string; cluster_id: string; cluster_name: string; at: string }[] = [];
const dedupe = <T extends { query: string; cluster_id: string }>(xs: T[]) => xs.filter((x, i) => xs.findIndex((y) => y.query === x.query && y.cluster_id === x.cluster_id) === i);

/** The server's sentence for a cluster that cannot be read (promread.UnavailableText), for the problems the mock makes. */
function unavailableText(p: MetricsClusterInstances['problem']): string {
  if (p === 'none_chosen') return 'An admin turned Metrics off for this cluster: Prometheus None in Settings › Clusters & agents.';
  if (p === 'agent_offline') return 'This cluster’s agent is offline.';
  return 'No Prometheus was found in this cluster.';
}

/** Panels of events ("<dashboard>/<panel>") whose query selects nothing while their metric exists (tests). */
export const quietPanels: string[] = [];

/** Dashboards whose variables have no values: their component is not scraped (tests). */
export const emptyVariables: string[] = [];

/** Clusters whose Prometheus alerts were late for Firing now (tests). */
export const firingLate: string[] = [];

/** Firing now: the recorded Prometheus alerts and a few of Olympos's own. */
export function firingNow(): FiringList {
  const prod = db.byName('prod-aks-weu-01');
  const items: FiringItem[] = [
    ...firing().map((a) => ({
      source: 'prometheus' as const,
      olympos: false,
      name: a.name,
      severity: (a.severity === 'critical' ? 'critical' : a.severity === 'warning' ? 'warning' : 'info') as FiringItem['severity'],
      cluster_id: a.cluster_id,
      cluster_name: a.cluster_name,
      object: a.labels.namespace && a.labels.pod ? `${a.labels.namespace}/${a.labels.pod}` : a.labels.job || a.labels.namespace || '',
      since: a.active_at ?? at(0),
      link: null,
    })),
    { source: 'queues', olympos: true, name: 'Consumer stuck on acks', severity: 'critical', cluster_id: prod.id, cluster_name: prod.name, object: 'ORDERS › orders-worker', since: at(42 * 60_000), link: null },
    { source: 'backups', olympos: true, name: 'Backup failed', severity: 'warning', cluster_id: prod.id, cluster_name: prod.name, object: 'data/pg-main', since: at(3 * 3_600_000), link: '/backups?tab=runs' },
  ];
  items.sort((x, y) => (x.severity === 'critical' ? 0 : x.severity === 'warning' ? 1 : 2) - (y.severity === 'critical' ? 0 : y.severity === 'warning' ? 1 : 2));
  const unavailable = firingLate.map((name) => ({ cluster_id: db.byName(name).id, cluster_name: name, reason: 'Prometheus did not answer within 10 s.', late: true }));
  return { items: items.filter((x) => !firingLate.includes(x.cluster_name ?? '') || x.olympos), unavailable, sources_failed: [] };
}

/** A panel's answer as the server gives it: a tv panel fans out; a grid panel reads one cluster. */
export function panelAnswer(id: string, panel: string, cluster: string, from: string | null): MockRes {
  if (FIX.dashboards.find((d) => d.id === id)?.layout === 'tv') return { status: 200, body: fanPanel(id, panel, from) };
  const c = view(cluster);
  const data = FIX.panels[id]?.[panel];
  if (!c) return { status: 404, body: { error: 'not found' } };
  if (!c.usable) return { status: 503, body: { error: unavailableText(c.problem), unavailable: { reason: c.problem ?? 'no_instance' } } };
  if (!data) return { status: 404, body: { error: 'not found' } };
  const def = FIX.dashboards.find((d) => d.id === id)?.panels.find((x) => x.id === panel);
  if (quietPanels.includes(`${id}/${panel}`) && def?.none) return { status: 200, body: { ...data, status: 'none', none: def.none, series: [], rows: [], expects: undefined, hint: undefined } };
  if ((from ?? '').endsWith('-7d') && panel === 'cpu-by-namespace') {
    return { status: 422, body: { error: 'Refused: more than 500 series; narrow the variables or the query', refused: { limit: 'series', max: 500, got: 501 } } };
  }
  const body = shifted(data, from);
  // Row links name the recorded cluster: point them at the one asked for.
  if (body.rows) body.rows = body.rows.map((r) => (r.link ? { ...r, link: r.link.replace(/cluster=[0-9a-f-]+/, `cluster=${c.cluster_id}`) } : r));
  return { status: 200, body };
}

/** A recorded dashboard definition. */
export function mockDashboard(id: string): MetricsDashboard | undefined {
  return FIX.dashboards.find((d) => d.id === id);
}

/** Explore's limits as metrics.* configures them: the defaults, or olympos.mock.exploreLimits (tests). */
function exploreLimits(): ExploreLimits {
  const set = localStorage.getItem('olympos.mock.exploreLimits');
  return set ? (JSON.parse(set) as ExploreLimits) : { max_range_seconds: 7 * 86400, max_points: 11_000, max_series: 2_000, max_samples: 2_000_000, timeout_seconds: 30, max_response_bytes: 16 << 20, queries_per_minute: 30 };
}

export const metricsRoutes: [string, string, Handler][] = [
  ['GET', '/metrics/dashboards', () => ({ status: 200, body: { items: FIX.dashboards.map(({ id, version, title, group, description, layout }) => ({ id, version, title, group, description, layout })) } })],
  [
    'GET',
    '/metrics/dashboards/:id',
    (_req, p) => {
      const d = FIX.dashboards.find((x) => x.id === p.id);
      return d ? { status: 200, body: d } : { status: 404, body: { error: 'not found' } };
    },
  ],
  ['GET', '/metrics/dashboards/:id/panels/:panel', (req, p) => panelAnswer(p.id, p.panel, req.query.get('cluster') ?? '', req.query.get('from'))],
  ['GET', '/metrics/dashboards/:id/variables/:name', (_req, p) => ({ status: 200, body: { values: emptyVariables.includes(p.id) ? [] : (VARIABLE_VALUES[p.name] ?? []) } })],
  [
    'GET',
    '/metrics/overview',
    () => {
      const views = db.clusters.map((c) => view(c.id)).filter((v): v is MetricsClusterInstances => v !== null);
      const alerts = firing();
      const body: MetricsOverview = {
        dashboards: FIX.dashboards
          .filter((d) => d.layout === 'grid')
          .map(({ id, version, title, group, description, layout }) => ({
            id,
            version,
            title,
            group,
            description,
            layout,
            data_in: views
              .filter((v) => v.usable)
              .map((v) => ({ cluster_id: v.cluster_id, cluster_name: v.cluster_name, state: id === 'k8s-volumes' ? ('none' as const) : ('all' as const), missing: id === 'k8s-volumes' ? ['kubelet_volume_stats_capacity_bytes'] : null, checked_at: at(3_600_000) })),
          })),
        clusters: views.map((v) => {
          const inst = v.instances.find((i) => i.instance_id === v.in_use) ?? null;
          const first = v.cluster_name === 'prod-aks-weu-01';
          return {
            cluster_id: v.cluster_id,
            cluster_name: v.cluster_name,
            env: db.clusters.find((c) => c.id === v.cluster_id)?.labels?.env ?? '',
            instance: inst,
            targets_up: v.usable ? (first ? 12 : 54) : null,
            targets: v.usable ? 16 + (first ? 0 : 38) : null,
            alerts_firing: v.usable ? (first ? alerts.length : 0) : null,
            health: !v.usable ? (v.problem === 'agent_offline' ? 'agent_offline' : 'no_prometheus') : first ? 'targets_down' : 'ok',
            reason: v.usable ? undefined : unavailableText(v.problem),
          };
        }),
      };
      return { status: 200, body };
    },
  ],
  ['GET', '/metrics/alerts', () => ({ status: 200, body: { items: firing(), unavailable: [] } })],
  ['GET', '/metrics/firing', () => ({ status: 200, body: firingNow() })],
  [
    'POST',
    '/metrics/explore/query',
    (req) => {
      const body = (req.body ?? {}) as { cluster?: string; query?: string; from?: string; step_seconds?: number; instant?: boolean };
      const c = view(body.cluster ?? '');
      if (!c) return { status: 404, body: { error: 'not found' } };
      if (!c.usable) return { status: 503, body: { error: unavailableText(c.problem), unavailable: { reason: c.problem ?? 'no_instance' } } };
      const q = (body.query ?? '').trim();
      if (!q) return { status: 400, body: { error: 'no query' } };
      if ((body.from ?? '').endsWith('-8d')) return { status: 422, body: { error: 'Refused: a range of 8 days, more than 7 days', refused: { limit: 'range', max: 604800, got: 691200 } } };
      if ((q.match(/\(/g) ?? []).length !== (q.match(/\)/g) ?? []).length) return { status: 400, body: { error: 'Prometheus: 1:14: parse error: unclosed left parenthesis', prometheus: { type: 'bad_data', message: '1:14: parse error: unclosed left parenthesis' } } };
      exploreHistory.unshift({ query: q, cluster_id: c.cluster_id, cluster_name: c.cluster_name, at: new Date().toISOString() });
      const src = shifted(FIX.panels['k8s-cluster']['cpu-by-namespace'], body.from ?? 'now-1h');
      const series = src.series.map((x) => ({ labels: x.labels, legend: `{namespace="${x.labels.namespace}"}`, values: x.values }));
      const stats = series.map((x) => {
        const v = x.values.map(([, y]) => y).filter((y): y is number => y != null);
        return { last: v.at(-1) ?? null, min: v.length ? Math.min(...v) : null, max: v.length ? Math.max(...v) : null, mean: v.length ? v.reduce((a, b) => a + b, 0) / v.length : null };
      });
      return { status: 200, body: { status: 'ok', result_type: 'matrix', step_seconds: 20, from: src.from, to: src.to, cached: false, series, stats, points: series.reduce((n, x) => n + x.values.length, 0), bytes: 18_432, duration_ms: 184 } };
    },
  ],
  ['GET', '/metrics/explore/history', () => ({ status: 200, body: { items: dedupe(exploreHistory).slice(0, 50), limits: exploreLimits() } })],
  [
    'GET',
    '/metrics/explore/label-values',
    () => {
      const names = new Set<string>();
      for (const d of FIX.dashboards) for (const p of d.panels) for (const e of p.expects ?? []) names.add(e);
      return { status: 200, body: { values: [...names].sort() } };
    },
  ],
  ['GET', '/metrics/explore/labels', () => ({ status: 200, body: { values: ['container', 'job', 'namespace', 'node', 'pod'] } })],
  ['GET', '/metrics/explore/series', () => ({ status: 200, body: { items: [] } })],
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
        // Pinned again only when there is exactly one operator instance.
        const ops = (promInstances[c.name] ?? []).filter((i) => i.kind === 'operator');
        if (ops.length === 1) pinned.set(c.name, ops[0].instance_id);
        else pinned.delete(c.name);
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
