// A built-in Metrics dashboard (SPEC §23.5, docs/design/metrics-dashboard-cluster.html): the cluster, the variables
// and the range live in the URL; each panel reads its own data through the server, which builds every query.
import { useMemo } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api, request } from '../../../api/client';
import type { ItemList, MetricsClusterInstances, MetricsDashboard } from '../../../api/types';
import { metricsDashboardRoute } from '../../../router';
import { Badge, EmptyState } from '../../../ui/kit';
import { CrosshairProvider } from '../../../ui/metrics/TimeSeries';
import { METRICS_PANEL_KEY, PanelCard, type PanelScope } from '../../../ui/metrics/Panel';
import { Select } from '../../../ui/Select';
import { PageHead } from '../../../ui/status';

/** The ranges a dashboard offers. */
export const METRICS_RANGES = [
  { value: 'now-1h', label: 'Last 1 h' },
  { value: 'now-3h', label: 'Last 3 h' },
  { value: 'now-6h', label: 'Last 6 h' },
  { value: 'now-12h', label: 'Last 12 h' },
  { value: 'now-24h', label: 'Last 24 h' },
  { value: 'now-2d', label: 'Last 2 days' },
  { value: 'now-7d', label: 'Last 7 days' },
] as const;

/** A variable's All, as the API takes it. */
export const ALL = '$__all';

export const GROUP_LABEL: Record<string, string> = { kubernetes: 'Kubernetes', components: 'Components', 'war-room': 'War room' };

/** The clusters Metrics can read, for the cluster pickers. */
export function useMetricsClusters() {
  return useQuery({ queryKey: ['metrics', 'instances'], queryFn: () => api.get<ItemList<MetricsClusterInstances>>('/metrics/instances') });
}

/** A variable's values on scope.cluster, given the other variables (the pickers and the page share the query). */
export function useVariableValues(d: MetricsDashboard | undefined, name: string | undefined, scope: PanelScope) {
  const q = new URLSearchParams({ cluster: scope.cluster });
  for (const [k, vs] of Object.entries(scope.vars)) if (k !== name) for (const v of vs) q.append(`var-${k}`, v);
  return useQuery({
    queryKey: ['metrics', 'variable', d?.id, name, q.toString()],
    queryFn: ({ signal }) => request<{ values: string[] }>(`/metrics/dashboards/${d?.id}/variables/${name}?${q}`, { signal, noBusyRetry: true }),
    enabled: !!scope.cluster && !!d && !!name,
    retry: false,
  });
}

/** A variable's value picker, its values read on scope.cluster; idPrefix keeps ids apart when a page has several. */
export function VariablePicker({ d, name, label, all, scope, value, onChange, idPrefix = 'var' }: { d: MetricsDashboard; name: string; label: string; all: boolean; scope: PanelScope; value: string; onChange: (v: string) => void; idPrefix?: string }) {
  const values = useVariableValues(d, name, scope);
  const opts = [...(all ? [{ value: ALL, label: 'All' }] : []), ...(values.data?.values ?? []).map((v) => ({ value: v, label: v }))];
  if (value && !opts.some((o) => o.value === value)) opts.push({ value, label: value });
  return (
    <div>
      <label className="lbl" htmlFor={`${idPrefix}-${name}`}>
        {label || name}
      </label>
      <Select id={`${idPrefix}-${name}`} inline mono value={value} onChange={onChange} options={opts} placeholder={values.isPending ? 'Loading…' : 'Choose'} searchable={opts.length > 12} />
    </div>
  );
}

export function DashboardPage() {
  const { id } = metricsDashboardRoute.useParams();
  const search = metricsDashboardRoute.useSearch() as Record<string, string | string[] | undefined>;
  const navigate = useNavigate({ from: '/monitoring/metrics/$id' });
  const def = useQuery({ queryKey: ['metrics', 'dashboard', id], queryFn: () => api.get<MetricsDashboard>(`/metrics/dashboards/${id}`) });
  const clusters = useMetricsClusters();
  const usable = (clusters.data?.items ?? []).filter((c) => c.usable);
  const cluster = (search.cluster as string | undefined) ?? usable[0]?.cluster_id ?? '';
  const from = (search.from as string | undefined) ?? 'now-6h';
  const to = (search.to as string | undefined) ?? 'now';
  const d = def.data;

  const vars = useMemo(() => {
    const out: Record<string, string[]> = {};
    for (const v of d?.variables ?? []) {
      const raw = search[`var-${v.name}`];
      const vals = raw === undefined ? [] : Array.isArray(raw) ? raw : [raw];
      if (vals.length) out[v.name] = vals;
      else if (v.all) out[v.name] = [ALL];
    }
    return out;
  }, [d, search]);
  const scope: PanelScope = { cluster, from, to, vars };
  const missing = (d?.variables ?? []).filter((v) => !vars[v.name]?.length);
  // The first variable without a value has no values at all: the component is not scraped in this cluster, so the
  // page says No data with the metrics it expects instead of asking for a choice there is none of.
  const firstValues = useVariableValues(d, missing[0]?.name, scope);
  const noneToChoose = missing.length > 0 && firstValues.data?.values.length === 0;
  const expected = [...new Set((d?.requires ?? []).flatMap((r) => r.any))];
  const setSearch = (patch: Record<string, string | undefined>) => void navigate({ search: (s: Record<string, unknown>) => ({ ...s, ...patch }) as never, replace: true });

  const crumbs = (
    <>
      <Link to="/monitoring">Monitoring</Link> / {GROUP_LABEL[d?.group ?? 'kubernetes']} / <b>{d?.title ?? id}</b>
    </>
  );
  return (
    <>
      <PageHead
        crumbs={crumbs}
        title={
          <>
            {d?.title ?? ' '} {d && <Badge tone="mute">built-in · v{d.version}</Badge>}
          </>
        }
        refresh={{ queryKeys: [[...METRICS_PANEL_KEY, id], ['metrics', 'variable', id], ['metrics', 'instances']], pageId: `metrics-${id}` }}
        actions={
          <Select
            inline
            aria-label="Range"
            value={from}
            onChange={(v) => setSearch({ from: v, to: undefined })}
            options={METRICS_RANGES.some((r) => r.value === from) ? [...METRICS_RANGES] : [...METRICS_RANGES, { value: from, label: 'Custom' }]}
          />
        }
      />
      {def.isError ? (
        <EmptyState title="This dashboard could not be read">{(def.error as Error).message}</EmptyState>
      ) : !d ? null : clusters.data && usable.length === 0 ? (
        <EmptyState title="No cluster has a Prometheus Olympos can read">
          Metrics read each cluster’s own Prometheus through its agent. Install kube-prometheus-stack in a cluster, or annotate a Prometheus Service with olympos.io/prometheus, and see which one each cluster uses in Settings › Clusters &amp; agents.
        </EmptyState>
      ) : (
        <>
          <div className="mvars">
            <div>
              <label className="lbl" htmlFor="var-cluster">
                Cluster
              </label>
              <Select
                id="var-cluster"
                inline
                mono
                value={cluster}
                onChange={(v) => setSearch({ cluster: v })}
                options={(clusters.data?.items ?? []).map((c) => ({ value: c.cluster_id, label: c.cluster_name, hint: c.usable ? undefined : 'no Prometheus Olympos can read' }))}
              />
            </div>
            {(d.variables ?? []).map((v) => (
              <VariablePicker key={v.name} d={d} name={v.name} label={v.label} all={v.all} scope={scope} value={vars[v.name]?.[0] ?? ''} onChange={(x) => setSearch({ [`var-${v.name}`]: x })} />
            ))}
            {d.sources && <span className="muted small">Data: {d.sources}</span>}
          </div>
          {noneToChoose ? (
            <div className="state" role="status" aria-label="No data">
              <div className="state-title">No data</div>
              <div className="state-body">
                This cluster’s Prometheus has none of this dashboard’s metrics, so there is no {(missing[0].label || missing[0].name).toLowerCase()} to choose. It expects:{' '}
                {expected.map((m, i) => (
                  <span key={m}>
                    {i > 0 && ', '}
                    <span className="mono">{m}</span>
                  </span>
                ))}
                .
              </div>
            </div>
          ) : missing.length > 0 ? (
            <EmptyState title={`Choose ${missing.map((v) => (v.label || v.name).toLowerCase()).join(' and ')}`}>This dashboard shows one {missing[0].label?.toLowerCase() || missing[0].name} at a time.</EmptyState>
          ) : (
            <CrosshairProvider>
              <div className="mgrid">
                {d.panels.map((p) => (
                  <PanelCard key={p.id} d={d} p={p} scope={scope} />
                ))}
              </div>
            </CrosshairProvider>
          )}
        </>
      )}
    </>
  );
}
