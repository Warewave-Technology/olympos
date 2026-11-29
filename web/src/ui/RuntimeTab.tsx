// Security › Runtime (docs/design/runtime-security.md › UI): incidents from
// Falco on the clusters in scope, with the sensor gap next to them. A node
// without a working sensor is never shown as "no incidents".
import { useState } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import type { RuntimeIncident, RuntimeSeverity } from '../api/types';
import { age, plural, relDateTime } from '../lib/format';
import { DataTable, type Column } from './DataTable';
import { CopyButton, EmptyState } from './kit';
import { ENABLE_RUNTIME_COMMAND, IncidentStateBadge, RedactedCommand, SeverityBadge, severityRank, useRuntimeClusters, useRuntimeIncidents, useRuntimeSensors, workloadLabel, type IncidentFilter } from './runtime';

const FILTERS: { id: IncidentFilter; label: string }[] = [
  { id: 'active', label: 'Active' },
  { id: 'open', label: 'Open' },
  { id: 'acknowledged', label: 'Acknowledged' },
  { id: 'resolved', label: 'Resolved, 7 days' },
  { id: 'all', label: 'All' },
];

export function RuntimeTab({ cluster, oneCluster }: { cluster?: string; oneCluster: boolean }) {
  const [filter, setFilter] = useState<IncidentFilter>('active');
  const [text, setText] = useState('');
  const [sev, setSev] = useState<RuntimeSeverity | ''>('');
  const navigate = useNavigate();
  const incQ = useRuntimeIncidents(filter, cluster);
  const clustersQ = useRuntimeClusters(cluster);
  const sensorsQ = useRuntimeSensors(cluster);
  const summaries = clustersQ.data?.clusters ?? [];
  const enabled = summaries.filter((c) => c.enabled);
  const gaps = (sensorsQ.data?.sensors ?? []).filter((s) => s.state !== 'running');
  const gapClusters = [...new Set(gaps.map((s) => s.cluster_name))];
  const rows = (incQ.data?.incidents ?? []).filter((i) => !sev || i.severity === sev);
  const columns: Column<RuntimeIncident>[] = [
    { id: 'sev', header: 'Severity', sortValue: (i) => severityRank[i.severity], defaultDir: 'desc', cell: (i) => <SeverityBadge severity={i.severity} /> },
    {
      id: 'rule',
      header: 'Rule',
      className: 'wrap',
      sortValue: (i) => i.rule,
      searchText: (i) => `${i.rule} ${i.cluster_name} ${i.namespace} ${i.workload_kind} ${i.workload_name} ${i.last_command}`,
      cell: (i) => (
        <Link to="/security/runtime/incidents/$id" params={{ id: i.id }} className="strong" style={{ display: 'inline-block', minWidth: 200 }}>
          {i.rule}
        </Link>
      ),
    },
    {
      id: 'workload',
      header: 'Workload',
      sortValue: (i) => workloadLabel(i),
      cell: (i) => (
        <>
          <div className="mono">{oneCluster ? i.namespace || '—' : `${i.cluster_name}${i.namespace ? ` · ${i.namespace}` : ''}`}</div>
          <div className="muted small">
            {i.workload_kind} {i.workload_name}
          </div>
        </>
      ),
    },
    { id: 'cmd', header: 'Command (redacted)', cell: (i) => <RedactedCommand text={i.last_command} /> },
    { id: 'events', header: 'Events', align: 'num', sortValue: (i) => i.event_count, defaultDir: 'desc', cell: (i) => i.event_count },
    {
      id: 'last',
      header: 'Last seen',
      sortValue: (i) => i.last_seen_at,
      defaultDir: 'desc',
      cell: (i) => (
        <>
          <span title={relDateTime(i.last_seen_at)}>{age(i.last_seen_at)} ago</span>
          {i.first_seen_at !== i.last_seen_at && <div className="muted small">since {age(i.first_seen_at)}</div>}
        </>
      ),
    },
    { id: 'state', header: 'State', sortValue: (i) => i.state, cell: (i) => <IncidentStateBadge incident={i} /> },
  ];

  const notEnabled = clustersQ.data && enabled.length === 0;
  return (
    <>
      {gaps.length > 0 && (
        <div className="note warn spread" role="status">
          <span>
            <b>Sensor gap.</b> {plural(gaps.length, 'node')} on <span className="mono">{gapClusters.join(', ')}</span> {gaps.length === 1 ? 'has' : 'have'} no working sensor: nothing that runs there is fully
            detected.
          </span>
          <Link to="/security/runtime/sensors" search={{ cluster }} className="btn sm">
            See the nodes
          </Link>
        </div>
      )}
      <section className="card" aria-labelledby="rt-t">
        <div className="card-head">
          <div>
            <h2 id="rt-t">Runtime incidents</h2>
            <div className="desc">
              One incident per cluster, rule and workload, from Falco on {plural(enabled.length, 'cluster')}
              {summaries.length > enabled.length ? ` of ${summaries.length}` : ''}. Highest severity first.
            </div>
          </div>
          <div className="inline">
            <div className="pills" role="group" aria-label="Incident state">
              {FILTERS.map((f) => (
                <button key={f.id} type="button" className="pill" aria-pressed={filter === f.id} onClick={() => setFilter(f.id)}>
                  {f.label}
                  {filter === f.id && incQ.data ? ` · ${incQ.data.incidents.length}` : ''}
                </button>
              ))}
            </div>
            <label className="sr-only" htmlFor="rt-sev">
              Severity
            </label>
            <select id="rt-sev" className="in" style={{ width: 150 }} value={sev} onChange={(e) => setSev(e.target.value as RuntimeSeverity | '')}>
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <label className="sr-only" htmlFor="rt-q">
              Search incidents
            </label>
            <input id="rt-q" type="search" className="in search-sm" placeholder="Rule, workload, namespace…" value={text} onChange={(e) => setText(e.target.value)} />
            <Link to="/security/runtime/sensors" search={{ cluster }} className="btn sm">
              Sensors
            </Link>
          </div>
        </div>
        <DataTable
          label="Runtime incidents"
          what="runtime incidents"
          rows={incQ.data ? rows : undefined}
          loading={incQ.isPending}
          error={incQ.isError ? incQ.error : undefined}
          onRetry={() => incQ.refetch()}
          columns={columns}
          rowKey={(i) => i.id}
          onRowClick={(i) => navigate({ to: '/security/runtime/incidents/$id', params: { id: i.id } })}
          rowLabel={(i) => `Open incident ${i.rule} on ${workloadLabel(i)}`}
          filterText={text}
          resetKey={`${filter}${sev}`}
          initialSort={{ id: 'sev', dir: 'desc' }}
          empty={
            notEnabled ? (
              <EmptyState title="Runtime detection is not enabled">
                <p>The agents in your scope do not run Falco. Turn it on per cluster with the agent chart:</p>
                <pre className="code">{ENABLE_RUNTIME_COMMAND}</pre>
                <CopyButton text={ENABLE_RUNTIME_COMMAND} label="Copy command" />
              </EmptyState>
            ) : (
              <EmptyState title={filter === 'active' ? 'No active incidents' : 'No incidents'}>
                {gaps.length > 0 ? 'Nothing was detected where a sensor runs. Nodes with a sensor gap are not covered.' : 'Nothing was detected on the clusters with runtime detection.'}
              </EmptyState>
            )
          }
        />
        <div className="card-foot">
          Commands are redacted inside the cluster, before they leave it (<span className="redacted">•••</span> marks a removed value). Olympos detects and reports. It never stops or changes a workload.
        </div>
      </section>
    </>
  );
}
