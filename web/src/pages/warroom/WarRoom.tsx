// The war room (SPEC §23.7, docs/design/war-room.html): a full-screen layout made for 1920×1080 and readable from a
// distance. One tile per cluster (status from Olympos's health and the alerts, CPU, memory, pods not ready, restarts
// in 1 h, alerts, environment), large charts across clusters and Firing now. The same view serves a signed-in user
// at /war-room and a paired display (M6): only where its data comes from differs.
import { useEffect, useState, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ApiError, request } from '../../api/client';
import type { FiringItem, FiringList, MetricsDashboard, MetricsFanPanelData } from '../../api/types';
import { age } from '../../lib/format';
import { envTone } from '../../ui/EnvBadge';
import { Badge } from '../../ui/kit';
import { CrosshairProvider, lastValue, TimeSeriesChart } from '../../ui/metrics/TimeSeries';
import { formatValue, thresholdState } from '../../ui/metrics/units';

/** Where a war room reads: a person's session, or a display's token. */
export interface WarRoomSource {
  key: string;
  panel: (panelId: string) => string;
  firing: string;
  /** Read again every this many ms (a display); a person's page uses the refresh control instead. */
  poll?: number;
  /** A display: a 401 is not a session that ended (no sign-in redirect); this is called instead. */
  onUnauthorized?: () => void;
}

/** Reads one of the source's URLs. */
async function read<T>(src: WarRoomSource, path: string, signal: AbortSignal): Promise<T> {
  try {
    return await request<T>(path, { signal, noBusyRetry: true, noRedirect: !!src.onUnauthorized });
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) src.onUnauthorized?.();
    throw e;
  }
}

/** The tile panels, in the order of a tile's lines. */
const TILE_PANELS = ['cpu', 'memory', 'not-ready', 'restarts-1h'] as const;
/** How often the war room reads again: a live screen. */
export const WAR_ROOM_REFRESH_MS = 30_000;

/**
 * How stale a polling screen's data is (SPEC §23.8): amber after 2 missed refreshes, red after 5 minutes. The last
 * data stays on screen through short outages.
 */
export function staleTone(updatedAt: number, now: number, pollMs: number): '' | 'warn' | 'crit' {
  if (!updatedAt) return '';
  const age = now - updatedAt;
  if (age > 5 * 60_000) return 'crit';
  if (age > 2 * pollMs + 5_000) return 'warn';
  return '';
}

/** "updated 12 s ago", coloured by staleTone. */
export function UpdatedAgo({ updatedAt, now, pollMs }: { updatedAt: number; now: number; pollMs: number }) {
  const tone = staleTone(updatedAt, now, pollMs);
  return (
    <span className={`wr-updated${tone ? ' ' + tone : ''}`} role="status">
      {updatedAt ? `updated ${age(new Date(updatedAt).toISOString(), now)} ago` : 'loading…'}
      {tone && <span className="sr-only">{tone === 'crit' ? ' (not updated for more than 5 minutes)' : ' (missed refreshes)'}</span>}
    </span>
  );
}

function usePanel(src: WarRoomSource, id: string, enabled: boolean) {
  return useQuery({
    queryKey: ['warroom', src.key, 'panel', id],
    queryFn: ({ signal }) => read<MetricsFanPanelData>(src, src.panel(id), signal),
    enabled,
    refetchInterval: src.poll,
    retry: false,
  });
}

function useClock(): Date {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(t);
  }, []);
  return now;
}

/** A cluster's env label as the badges elsewhere name it (no env counts as production). */
function envLabel(env: string): string {
  const e = env.toLowerCase();
  if (!e) return 'No env';
  if (e === 'prod' || e === 'production') return 'Production';
  if (e === 'staging' || e === 'stg') return 'Staging';
  return env.charAt(0).toUpperCase() + env.slice(1);
}

function EnvTag({ env }: { env: string }) {
  const label = envLabel(env);
  return <Badge tone={envTone({ label } as never)}>{label}</Badge>;
}

/** Whether a cluster's Prometheus alerts were read: not when its Prometheus was late or did not answer, or before the first read. */
type AlertsRead = 'read' | 'late' | 'unread';

type TileStatus = { text: string; tone: 'ok' | 'warn' | 'crit' | 'mute' };

function tileStatus(fan: MetricsFanPanelData['clusters'][number] | undefined, alerts: FiringItem[], readState: AlertsRead): TileStatus {
  if (!fan) return { text: 'Unknown', tone: 'mute' };
  if (fan.status === 'no_prometheus') return { text: 'No Prometheus', tone: 'mute' };
  if (fan.status === 'unavailable') return { text: fan.reason === 'agent_offline' ? 'Agent offline' : 'Not answering', tone: 'crit' };
  if (fan.status === 'late') return { text: 'Late', tone: 'warn' };
  if (alerts.some((a) => a.severity === 'critical')) return { text: 'Degraded', tone: 'crit' };
  if (alerts.some((a) => a.severity === 'warning')) return { text: 'Warning', tone: 'warn' };
  // Healthy is said only of a cluster whose alerts were read.
  if (readState === 'late') return { text: 'Late', tone: 'warn' };
  if (readState === 'unread') return { text: 'Unknown', tone: 'mute' };
  return { text: 'Healthy', tone: 'ok' };
}

function alertsText(alerts: FiringItem[], readState: AlertsRead): string {
  if (!alerts.length) return readState === 'read' ? 'No alerts firing' : 'Alerts not read';
  const crit = alerts.filter((a) => a.severity === 'critical').length;
  const warn = alerts.filter((a) => a.severity === 'warning').length;
  if (alerts.length === 1) return `${alerts[0].name}${alerts[0].object ? ` · ${alerts[0].object}` : ''}`;
  return [crit ? `${crit} critical` : '', warn ? `${warn} warning` : ''].filter(Boolean).join(' · ') || `${alerts.length} alerts`;
}

export function WarRoom({ src, def, title, extra, onUpdated }: { src: WarRoomSource; def: MetricsDashboard; title: string; extra?: ReactNode; onUpdated?: (at: number) => void }) {
  const now = useClock();
  const tiles = TILE_PANELS.map((id) => ({ id, p: def.panels.find((p) => p.id === id) }));
  const tileQ = {
    cpu: usePanel(src, 'cpu', true),
    memory: usePanel(src, 'memory', true),
    'not-ready': usePanel(src, 'not-ready', true),
    'restarts-1h': usePanel(src, 'restarts-1h', true),
  };
  const charts = def.panels.filter((p) => p.type === 'timeseries');
  const firing = useQuery({
    queryKey: ['warroom', src.key, 'firing'],
    queryFn: ({ signal }) => read<FiringList>(src, src.firing, signal),
    refetchInterval: src.poll,
    retry: false,
  });
  const updated = Math.max(firing.dataUpdatedAt, ...Object.values(tileQ).map((q) => q.dataUpdatedAt));
  useEffect(() => {
    if (updated) onUpdated?.(updated);
  }, [updated, onUpdated]);
  const clusters = tileQ.cpu.data?.clusters ?? [];
  const valueOf = (id: (typeof TILE_PANELS)[number], cluster: string) => {
    const s = tileQ[id].data?.series.find((x) => x.labels.olympos_cluster_id === cluster);
    return s ? lastValue(s.values) : null;
  };
  const items = firing.data?.items ?? [];
  const late = (firing.data?.unavailable ?? []).filter((u) => u.late);
  const notAnswering = (firing.data?.unavailable ?? []).filter((u) => !u.late);
  // The panels and the alerts are read apart: a cluster whose panels were just not read has no newer alerts either.
  const alertsRead = (c: MetricsFanPanelData['clusters'][number]): AlertsRead => {
    if (c.status === 'late') return 'late';
    if (!firing.data || c.status === 'unavailable' || c.status === 'no_prometheus') return 'unread';
    const u = firing.data.unavailable.find((x) => x.cluster_id === c.cluster_id);
    return !u ? 'read' : u.late ? 'late' : 'unread';
  };
  const pad2 = (n: number) => String(n).padStart(2, '0');
  return (
    <div className="warroom">
      <header className="wr-head">
        <div className="wr-title">
          <span className="wordmark">olympos</span> · {title}
        </div>
        <div className="wr-meta">
          {extra}
          {src.poll !== undefined && <UpdatedAgo updatedAt={updated} now={now.getTime()} pollMs={src.poll} />}
          <span className="wr-clock" aria-label="Time">
            {pad2(now.getHours())}:{pad2(now.getMinutes())}
          </span>
        </div>
      </header>
      {tileQ.cpu.isError && (
        <div className="pstate error" role="alert">
          {(tileQ.cpu.error as ApiError).message}
        </div>
      )}
      <section className="wr-tiles" aria-label="Clusters">
        {clusters.map((c) => {
          const alerts = items.filter((a) => a.cluster_id === c.cluster_id);
          const readState = alertsRead(c);
          const st = tileStatus(c, alerts, readState);
          return (
            <article key={c.cluster_id} className={`wr-tile ${st.tone}`} aria-label={c.cluster_name}>
              <div className="wr-tile-head">
                <span className="mono">{c.cluster_name}</span> <EnvTag env={c.env} />
              </div>
              <div className={`wr-status ${st.tone}`}>{st.text}</div>
              {tiles.map(({ id, p }) =>
                p ? (
                  <div key={id} className="wr-line">
                    <span>{p.title}</span>
                    <b className={thresholdState(valueOf(id, c.cluster_id), p.thresholds)}>{formatValue(valueOf(id, c.cluster_id), p.unit)}</b>
                  </div>
                ) : null,
              )}
              <div className={`wr-alerts ${st.tone}`}>{alertsText(alerts, readState)}</div>
            </article>
          );
        })}
      </section>
      <CrosshairProvider>
        <section className="wr-charts">
          {charts.map((p) => (
            <WarChart key={p.id} src={src} p={p} />
          ))}
        </section>
      </CrosshairProvider>
      <section className="wr-firing" aria-label="Firing now">
        <h2>Firing now</h2>
        {items.length === 0 ? (
          <p className="muted">Nothing fires in the clusters this screen shows.</p>
        ) : (
          <ul>
            {items.slice(0, 12).map((a, i) => (
              <li key={i} className={a.severity}>
                <b>{a.name}</b>
                {a.olympos && <span className="wr-tag">Olympos</span>}{' '}
                <span className="muted">
                  {[a.cluster_name, a.object, a.since && !a.since.startsWith('0001') ? age(a.since, now.getTime()) : ''].filter(Boolean).join(' · ')}
                </span>
              </li>
            ))}
          </ul>
        )}
        {late.length > 0 && <p className="muted small">Late: {late.map((u) => u.cluster_name).join(', ')}</p>}
        {notAnswering.length > 0 && <p className="muted small">Not answering: {notAnswering.map((u) => u.cluster_name).join(', ')}</p>}
        <p className="muted small">From Prometheus alerts and Olympos alerts (Queues, Backups, Synthetic, Runtime). Read-only.</p>
      </section>
    </div>
  );
}

function WarChart({ src, p }: { src: WarRoomSource; p: MetricsDashboard['panels'][number] }) {
  const q = usePanel(src, p.id, true);
  const d = q.data;
  return (
    <div className="wr-chart" aria-label={p.title}>
      <h3>{p.title}</h3>
      {!d ? (
        <div className="pstate loading" />
      ) : d.status === 'no_data' ? (
        <div className="pstate nodata">
          <b>No data</b>
          {(d.expects ?? []).map((m) => (
            <span key={m} className="mono">
              {m}
            </span>
          ))}
        </div>
      ) : (
        <TimeSeriesChart label={p.title} unit={p.unit} thresholds={p.thresholds} height={240} from={Date.parse(d.from) / 1000} to={Date.parse(d.to) / 1000} lines={d.series.map((s, i) => ({ id: String(i), label: s.legend, values: s.values }))} />
      )}
      {d && d.clusters.some((c) => c.status === 'late') && <div className="muted small">Late: {d.clusters.filter((c) => c.status === 'late').map((c) => c.cluster_name).join(', ')}</div>}
    </div>
  );
}
