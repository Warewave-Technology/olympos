// A built-in dashboard embedded in another page (SPEC §23.5, context links): a vault's and a NATS cluster's Metrics
// tab. The variables are fixed by the page; the tab only appears where the cluster has a Prometheus Olympos reads.
import { Link } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ItemList, MetricsClusterInstances, MetricsDashboard } from '../../api/types';
import { EmptyState } from '../kit';
import { PanelCard, type PanelScope } from './Panel';
import { CrosshairProvider } from './TimeSeries';

/** Whether a cluster has a Prometheus Olympos can read (undefined while loading). */
export function useClusterHasPrometheus(clusterId: string | undefined): boolean | undefined {
  const q = useQuery({
    queryKey: ['metrics', 'instances', clusterId],
    queryFn: () => api.get<ItemList<MetricsClusterInstances>>(`/metrics/instances?cluster=${encodeURIComponent(clusterId ?? '')}`),
    enabled: !!clusterId,
    staleTime: 60_000,
  });
  if (!q.data) return undefined;
  return q.data.items.some((c) => c.cluster_id === clusterId && c.usable);
}

/** The search of a dashboard's page with these variables. */
export function dashboardSearch(cluster: string, vars: Record<string, string>, from?: string): Record<string, string> {
  const s: Record<string, string> = { cluster };
  for (const [k, v] of Object.entries(vars)) s[`var-${k}`] = v;
  if (from) s.from = from;
  return s;
}

export function MetricsView({ dashboard, cluster, vars, from = 'now-6h' }: { dashboard: string; cluster: string; vars: Record<string, string>; from?: string }) {
  const def = useQuery({ queryKey: ['metrics', 'dashboard', dashboard], queryFn: () => api.get<MetricsDashboard>(`/metrics/dashboards/${dashboard}`) });
  const d = def.data;
  if (def.isError) return <EmptyState title="This dashboard could not be read">{(def.error as Error).message}</EmptyState>;
  if (!d) return null;
  const scope: PanelScope = { cluster, from, to: 'now', vars: Object.fromEntries(Object.entries(vars).map(([k, v]) => [k, [v]])) };
  for (const v of d.variables ?? []) if (!scope.vars[v.name] && v.all) scope.vars[v.name] = ['$__all'];
  return (
    <div className="stack" style={{ gap: 12 }}>
      <p className="muted small" style={{ margin: 0 }}>
        The built-in <b>{d.title}</b> dashboard (v{d.version}), from this cluster’s Prometheus.{' '}
        <Link to="/monitoring/metrics/$id" params={{ id: d.id }} search={dashboardSearch(cluster, vars, from) as never}>
          Open the dashboard
        </Link>
      </p>
      <CrosshairProvider>
        <div className="mgrid">
          {d.panels.map((p) => (
            <PanelCard key={p.id} d={d} p={p} scope={scope} />
          ))}
        </div>
      </CrosshairProvider>
    </div>
  );
}

const ENGINE_DASHBOARD: Record<string, string> = { postgresql: 'postgresql', clickhouse: 'clickhouse', vault: 'vault' };

/** A Backups target's link to its component dashboard (v0.11), where its cluster has a Prometheus Olympos reads. */
export function TargetMetricsLink({ t }: { t: { cluster_id: string; namespace: string; service: string; engine: string } }) {
  const has = useClusterHasPrometheus(ENGINE_DASHBOARD[t.engine] ? t.cluster_id : undefined);
  const id = ENGINE_DASHBOARD[t.engine];
  if (!id || !has) return null;
  return (
    <Link className="small" style={{ marginLeft: 8 }} to="/monitoring/metrics/$id" params={{ id }} search={dashboardSearch(t.cluster_id, { namespace: t.namespace }) as never} aria-label={`Metrics of ${t.service}`}>
      Metrics
    </Link>
  );
}
