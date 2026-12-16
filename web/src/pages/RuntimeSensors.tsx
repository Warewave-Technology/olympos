// Security › Runtime › Sensors (docs/design/runtime-security.md › Sensors):
// which clusters run runtime detection, the nodes without a working sensor,
// and the rule layers Falco loaded.
import { Link } from '@tanstack/react-router';
import type { RuntimeClusterSummary, RuntimeSensor } from '../api/types';
import { age, plural, relDateTime } from '../lib/format';
import { runtimeSensorsRoute } from '../router';
import { DataTable, type Column } from '../ui/DataTable';
import { Badge, CopyButton, EmptyState } from '../ui/kit';
import { BaselineBadge, ENABLE_RUNTIME_COMMAND, SensorBadge, sensorHelp, useRuntimeClusters, useRuntimeSensors } from '../ui/runtime';
import { BaselinesCard } from '../ui/RuntimeBaselines';
import type { RefreshKeys } from '../ui/RefreshControl';
import { PageHead } from '../ui/status';
import { ExceptionsCard } from '../ui/runtimeExceptions';

/** What Refresh re-reads on Sensors and exceptions: the sensors, then the rest of runtime security (exceptions, clusters). */
export const RUNTIME_SENSORS_REFRESH_KEYS = [['runtime', 'sensors'], ['runtime']] as const satisfies RefreshKeys;

export function RuntimeSensorsPage() {
  const { cluster } = runtimeSensorsRoute.useSearch();
  const clustersQ = useRuntimeClusters(cluster);
  const sensorsQ = useRuntimeSensors(cluster);
  const sensors = sensorsQ.data?.sensors ?? [];
  const byCluster = new Map<string, RuntimeSensor[]>();
  for (const s of sensors) byCluster.set(s.cluster_id, [...(byCluster.get(s.cluster_id) ?? []), s]);
  const gaps = sensors.filter((s) => s.state !== 'running');
  const notEnabled = (clustersQ.data?.clusters ?? []).filter((c) => !c.enabled);

  const clusterCols: Column<RuntimeClusterSummary>[] = [
    { id: 'name', header: 'Cluster', sortValue: (c) => c.cluster_name, className: 'mono', cell: (c) => c.cluster_name },
    { id: 'enabled', header: 'Runtime', sortValue: (c) => (c.enabled ? 1 : 0), cell: (c) => (c.enabled ? <Badge tone="ok">Enabled</Badge> : <Badge tone="mute">Not enabled</Badge>) },
    {
      id: 'sensors',
      header: 'Sensors',
      sortValue: (c) => c.sensors - c.sensors_running,
      defaultDir: 'desc',
      cell: (c) =>
        !c.enabled ? (
          <span className="muted">—</span>
        ) : c.sensors_running < c.sensors ? (
          <Badge tone="warn">
            {c.sensors_running} / {c.sensors} running
          </Badge>
        ) : (
          `${c.sensors_running} / ${c.sensors} running`
        ),
    },
    {
      id: 'falco',
      header: 'Falco',
      className: 'mono',
      cell: (c) => {
        const s = byCluster.get(c.cluster_id)?.find((x) => x.falco_version);
        return s ? `${s.falco_version}${s.engine ? ` · ${s.engine}` : ''}` : <span className="muted">—</span>;
      },
    },
    {
      id: 'layers',
      header: 'Rule layers',
      className: 'wrap',
      cell: (c) => {
        const s = byCluster.get(c.cluster_id)?.find((x) => x.rule_layers.length > 0);
        return s ? (
          s.rule_layers.map((l) => (
            <span key={l.file} className="chip" title={`sha256 ${l.sha256}`}>
              {l.file.replace(/_yaml$/, '').replace(/_/g, ' ')}
            </span>
          ))
        ) : (
          <span className="muted">—</span>
        );
      },
    },
    {
      id: 'baseline',
      header: 'Baseline',
      sortValue: (c) => (c.baseline ? 1 + (c.baseline_active ?? 0) : 0),
      cell: (c) => <BaselineBadge c={c} />,
    },
    {
      id: 'counts',
      header: 'Events, 24 h',
      align: 'num',
      sortValue: (c) => c.sent_24h,
      defaultDir: 'desc',
      cell: (c) =>
        c.enabled ? (
          <>
            {c.sent_24h}
            <div className="muted small">
              {c.collapsed_24h} collapsed{c.dropped_24h ? ` · ${c.dropped_24h} dropped` : ''}
            </div>
          </>
        ) : (
          <span className="muted">—</span>
        ),
    },
  ];
  const gapCols: Column<RuntimeSensor>[] = [
    { id: 'cluster', header: 'Cluster', sortValue: (s) => s.cluster_name, className: 'mono', cell: (s) => s.cluster_name },
    { id: 'node', header: 'Node', sortValue: (s) => s.node, className: 'mono', cell: (s) => s.node },
    { id: 'state', header: 'State', sortValue: (s) => s.state, cell: (s) => <SensorBadge state={s.state} /> },
    { id: 'kernel', header: 'Kernel', className: 'mono', sortValue: (s) => s.kernel_version, cell: (s) => s.kernel_version || '—' },
    { id: 'since', header: 'Since', sortValue: (s) => s.state_since, cell: (s) => <span title={relDateTime(s.state_since)}>{age(s.state_since)}</span> },
    {
      id: 'what',
      header: 'What to do',
      className: 'wrap',
      cell: (s) => (
        <>
          {sensorHelp(s.state)}
          {s.reason && <div className="mono small muted">{s.reason}</div>}
        </>
      ),
    },
  ];
  return (
    <>
      <PageHead
        crumbs={
          <>
            <Link to="/security">Security</Link> › <Link to="/security" search={{ cluster: cluster ?? 'all', tab: 'runtime' }}>Runtime</Link> › Sensors and exceptions
          </>
        }
        title="Sensors and exceptions"
        refresh={{ queryKeys: RUNTIME_SENSORS_REFRESH_KEYS, pageId: 'runtime-sensors' }}
        sub={
          <>
            Falco runs per node in <span className="mono">olympos-runtime</span>, an opt-in like kube-bench. The cluster’s Helm values turn it on, and Olympos shows its state.
          </>
        }
      />
      <section className="card" aria-labelledby="sc-t">
        <div className="card-head">
          <h2 id="sc-t">Clusters</h2>
        </div>
        <DataTable
          label="Clusters"
          what="clusters"
          rows={clustersQ.data?.clusters}
          loading={clustersQ.isPending}
          error={clustersQ.isError ? clustersQ.error : undefined}
          onRetry={() => clustersQ.refetch()}
          columns={clusterCols}
          rowKey={(c) => c.cluster_id}
          initialSort={{ id: 'sensors', dir: 'desc' }}
          empty={<EmptyState title="No clusters in your scope" />}
        />
        {notEnabled.length > 0 && (
          <div className="card-body stack-sm">
            <div className="small">
              To enable runtime detection on <span className="mono">{notEnabled.map((c) => c.cluster_name).join(', ')}</span>, upgrade the agent:
            </div>
            <pre className="code">{ENABLE_RUNTIME_COMMAND}</pre>
            <div className="inline">
              <CopyButton text={ENABLE_RUNTIME_COMMAND} label="Copy command" className="btn sm" />
            </div>
            <div className="muted small">
              This adds the <span className="mono">olympos-runtime</span> namespace (Pod Security privileged), the Falco DaemonSet and one Role that lets the agent read the Falco pods’ logs. If Kyverno blocks the DaemonSet, see
              the PolicyException example in the install guide.
            </div>
          </div>
        )}
      </section>
      <section className="card" aria-labelledby="sg-t">
        <div className="card-head">
          <div>
            <h2 id="sg-t">Nodes without a working sensor</h2>
            <div className="desc">{gaps.length ? `${plural(gaps.length, 'node')}: nothing that runs there is fully detected.` : 'Every node with runtime detection has a running sensor.'}</div>
          </div>
        </div>
        <DataTable
          label="Nodes without a working sensor"
          what="nodes"
          rows={sensorsQ.data ? gaps : undefined}
          loading={sensorsQ.isPending}
          error={sensorsQ.isError ? sensorsQ.error : undefined}
          onRetry={() => sensorsQ.refetch()}
          columns={gapCols}
          rowKey={(s) => s.cluster_id + s.node}
          initialSort={{ id: 'since', dir: 'asc' }}
          empty={<EmptyState title="No sensor gap" />}
        />
      </section>
      <BaselinesCard cluster={cluster} show={(clustersQ.data?.clusters ?? []).some((c) => c.baseline)} />
      <ExceptionsCard />
    </>
  );
}
