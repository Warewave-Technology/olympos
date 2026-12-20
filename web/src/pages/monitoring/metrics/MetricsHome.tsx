// Monitoring › Metrics (SPEC §23.5, docs/design/metrics-home.html): the built-in dashboards with the clusters where
// their metrics were found today, the alerts firing in each cluster's Prometheus (read-only: Alertmanager keeps
// sending them) and the Prometheus per cluster.
import { Link } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { request } from '../../../api/client';
import { useCan } from '../../../auth/me';
import type { MetricsAlert, MetricsOverview } from '../../../api/types';
import { age } from '../../../lib/format';
import type { RefreshKeys } from '../../../ui/RefreshControl';
import { Badge, Chip, EmptyState, useNow } from '../../../ui/kit';
import { GROUP_LABEL } from './DashboardPage';

/** The Metrics tab's header actions: Explore for its role (metrics.exploreRole), and the war room. */
export function MetricsActions() {
  const canExplore = useCan('metrics_explore');
  return (
    <>
      {canExplore && (
        <Link to="/monitoring/metrics/explore" className="btn">
          Explore
        </Link>
      )}
      <Link to="/war-room" className="btn">
        War room
      </Link>
    </>
  );
}

/** What Refresh re-reads on Monitoring › Metrics. */
export const METRICS_HOME_REFRESH_KEYS = [['metrics', 'overview'], ['metrics', 'alerts']] as const satisfies RefreshKeys;

const HEALTH: Record<MetricsOverview['clusters'][number]['health'], { tone: 'ok' | 'warn' | 'crit' | 'mute'; text: string }> = {
  ok: { tone: 'ok', text: 'OK' },
  targets_down: { tone: 'warn', text: 'Targets down' },
  not_answering: { tone: 'crit', text: 'Not answering' },
  no_prometheus: { tone: 'mute', text: 'No Prometheus found' },
  agent_offline: { tone: 'crit', text: 'Agent offline' },
  update_agent: { tone: 'warn', text: 'Update the agent' },
};

function keyLabels(a: MetricsAlert): string {
  const l = a.labels;
  const obj = l.namespace && l.pod ? `${l.namespace}/${l.pod}` : l.namespace && l.persistentvolumeclaim ? `${l.namespace}/${l.persistentvolumeclaim}` : l.namespace ? `${l.namespace}${l.job ? `/${l.job}` : ''}` : l.job || l.node || l.instance || '';
  return obj;
}

export function MetricsHome() {
  const now = useNow(30_000);
  const ov = useQuery({ queryKey: ['metrics', 'overview'], queryFn: ({ signal }) => request<MetricsOverview>('/metrics/overview', { signal, noBusyRetry: true }) });
  const alerts = useQuery({ queryKey: ['metrics', 'alerts'], queryFn: ({ signal }) => request<{ items: MetricsAlert[]; unavailable: { cluster_name: string; reason: string }[] }>('/metrics/alerts', { signal, noBusyRetry: true }) });
  const groups = ['kubernetes', 'components'] as const;
  const clusters = ov.data?.clusters ?? [];
  const readable = clusters.filter((c) => c.health !== 'no_prometheus' && c.health !== 'update_agent').length;
  return (
    <div className="stack" style={{ gap: 18 }}>
      {ov.data && clusters.length > 0 && readable === 0 && (
        <div className="note">
          No cluster has a Prometheus Olympos can read yet. Metrics read each cluster’s own Prometheus (kube-prometheus-stack, or a Service annotated <span className="mono">olympos.io/prometheus</span>); see each cluster in Settings › Clusters &amp; agents.
        </div>
      )}
      {groups.map((g) => {
        const list = (ov.data?.dashboards ?? []).filter((d) => d.group === g);
        if (!list.length) return null;
        return (
          <section key={g} className="card" aria-labelledby={`mh-${g}`}>
            <div className="card-head">
              <h2 id={`mh-${g}`}>{GROUP_LABEL[g]}</h2>
              <span className="desc">Clusters where the dashboard’s metrics were found today</span>
            </div>
            <table className="t">
              <tbody>
                {list.map((d) => {
                  const withData = d.data_in.filter((x) => x.state !== 'none');
                  return (
                    <tr key={d.id}>
                      <td>
                        <Link to="/monitoring/metrics/$id" params={{ id: d.id }} className="strong-link">
                          {d.title}
                        </Link>
                        <div className="muted small">{d.description}</div>
                      </td>
                      <td style={{ width: '42%' }}>
                        <span className="mdata-chips" aria-label={`Data in for ${d.title}`}>
                          {d.data_in.length === 0 ? (
                            <span className="muted small">not checked yet</span>
                          ) : withData.length === 0 ? (
                            <span className="muted small" title={`Missing: ${(d.data_in[0].missing ?? []).join(', ')}`}>
                              no data in any cluster
                            </span>
                          ) : (
                            <>
                              <span className="muted small">data in</span>
                              {withData.slice(0, 6).map((x) => (
                                <span key={x.cluster_id} title={x.state === 'all' ? 'All metrics found' : `Missing: ${(x.missing ?? []).join(', ')}`}>
                                  <Chip>
                                    {x.cluster_name}
                                    {x.state === 'some' ? ' · some' : ''}
                                  </Chip>
                                </span>
                              ))}
                              {withData.length > 6 && <span className="muted small">+{withData.length - 6} more</span>}
                            </>
                          )}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </section>
        );
      })}
      <section className="card" aria-labelledby="mh-firing">
        <div className="card-head">
          <h2 id="mh-firing">Firing in Prometheus</h2>
          <span className="desc">From each cluster’s /api/v1/alerts · Alertmanager still sends them</span>
        </div>
        {alerts.data && alerts.data.items.length === 0 ? (
          <EmptyState title="Nothing firing">No alert fires in the Prometheus of the clusters you can see.{alerts.data.unavailable.length > 0 && ` ${alerts.data.unavailable.length} cluster(s) did not answer.`}</EmptyState>
        ) : (
          <table className="t" aria-label="Alerts firing in Prometheus">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Alert</th>
                <th>Cluster</th>
                <th>Labels</th>
                <th>For</th>
              </tr>
            </thead>
            <tbody>
              {(alerts.data?.items ?? []).map((a, i) => (
                <tr key={i}>
                  <td>
                    <Badge tone={a.severity === 'critical' ? 'crit' : a.severity === 'warning' ? 'warn' : 'info'}>{a.severity || 'none'}</Badge>
                  </td>
                  <td className="mono" title={a.summary}>
                    {a.name}
                  </td>
                  <td className="mono">{a.cluster_name}</td>
                  <td className="mono muted">{keyLabels(a)}</td>
                  <td>{a.active_at ? age(a.active_at, now) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {alerts.data && alerts.data.unavailable.length > 0 && alerts.data.items.length > 0 && (
          <p className="muted small" style={{ padding: '0 20px 14px' }}>
            Not answering: {alerts.data.unavailable.map((u) => u.cluster_name).join(', ')}.
          </p>
        )}
      </section>
      <section className="card" aria-labelledby="mh-prom">
        <div className="card-head">
          <h2 id="mh-prom">Prometheus per cluster</h2>
        </div>
        {ov.data && clusters.length === 0 ? (
          <EmptyState title="No clusters in your scope">Clusters appear here once their agent is enrolled.</EmptyState>
        ) : (
          <table className="t" aria-label="Prometheus per cluster">
            <thead>
              <tr>
                <th>Cluster</th>
                <th>Instance</th>
                <th>Version</th>
                <th>Retention</th>
                <th className="num">Targets up</th>
                <th>Health</th>
                <th className="num">Alerts</th>
              </tr>
            </thead>
            <tbody>
              {clusters.map((c) => (
                <tr key={c.cluster_id}>
                  <td className="mono">{c.cluster_name}</td>
                  <td className="mono">{c.instance ? `${c.instance.namespace}/${c.instance.name}` : '—'}</td>
                  <td className="mono">{c.instance?.version || '—'}</td>
                  <td>{c.instance?.retention || '—'}</td>
                  <td className="num">{c.targets_up != null && c.targets != null ? `${c.targets_up.toLocaleString('en')} / ${c.targets.toLocaleString('en')}` : '—'}</td>
                  <td>
                    <Badge tone={HEALTH[c.health].tone} title={c.reason}>
                      {c.health === 'targets_down' && c.targets != null && c.targets_up != null ? `${c.targets - c.targets_up} targets down` : HEALTH[c.health].text}
                    </Badge>
                  </td>
                  <td className="num">{c.alerts_firing ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
