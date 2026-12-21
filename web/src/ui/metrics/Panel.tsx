// One panel of a Metrics dashboard (SPEC §23.5): it reads its own data, shows "No data" with the metric it expected
// in the normal style (never as an error), a refusal of the guard in grey with its reason, and a cluster that cannot
// be read with why. The panel menu copies the query or the panel as JSON and opens the panel full screen.
import { useEffect, useRef, useState } from 'react';
import { Link } from '@tanstack/react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useCan } from '../../auth/me';
import { ApiError, request } from '../../api/client';
import type { MetricsDashboard, MetricsPanel, MetricsPanelData, MetricsRefusal } from '../../api/types';
import { Modal, useToast } from '../kit';
import { SpaLink } from '../SpaLink';
import { lastValue, SERIES_COLORS, Sparkline, TimeSeriesChart } from './TimeSeries';
import { formatValue, thresholdState } from './units';

export interface PanelScope {
  cluster: string;
  from: string;
  to: string;
  /** var-<name> → values */
  vars: Record<string, string[]>;
}

/** The query string of a panel request. */
export function panelQuery(s: PanelScope): string {
  const q = new URLSearchParams({ cluster: s.cluster, from: s.from, to: s.to });
  for (const [k, vs] of Object.entries(s.vars)) for (const v of vs) q.append(`var-${k}`, v);
  return q.toString();
}

export const METRICS_PANEL_KEY = ['metrics', 'panel'] as const;

export function usePanelData(d: MetricsDashboard, p: MetricsPanel, s: PanelScope) {
  const qs = panelQuery(s);
  return useQuery({
    queryKey: [...METRICS_PANEL_KEY, d.id, p.id, qs],
    queryFn: ({ signal }) => request<MetricsPanelData>(`/metrics/dashboards/${d.id}/panels/${p.id}?${qs}`, { signal, noBusyRetry: true }),
    enabled: p.type !== 'text' && !!s.cluster,
    placeholderData: keepPreviousData,
    retry: false,
  });
}

/** What a panel's error says: a refusal (grey), a cluster that cannot be read, or a failure. */
function errorView(e: unknown): { tone: 'refused' | 'unavailable' | 'error'; text: string } {
  if (e instanceof ApiError) {
    const b = (e.body ?? {}) as MetricsRefusal;
    if (e.status === 422 && b.refused) return { tone: 'refused', text: b.error };
    if (e.status === 503) {
      const wait = e.retryAfter ? ` Try again in ${e.retryAfter} s.` : '';
      return { tone: 'unavailable', text: `${b.error || 'Prometheus cannot be read now.'}${wait}` };
    }
    if (e.status === 429) return { tone: 'unavailable', text: e.message };
    return { tone: 'error', text: e.message };
  }
  return { tone: 'error', text: 'This panel could not be read.' };
}

/** A panel's definition as JSON, the schema of internal/dashboards/schema.json (Copy as panel JSON). */
export function panelJSON(p: MetricsPanel): string {
  const out: Record<string, unknown> = { id: p.id, type: p.type, title: p.title };
  if (p.subtitle) out.subtitle = p.subtitle;
  out.span = p.span;
  if (p.unit) out.unit = p.unit;
  if (p.thresholds?.length) out.thresholds = p.thresholds;
  if (p.queries?.length) out.queries = p.queries.map((q) => (q.legend ? q : { expr: q.expr }));
  if (p.sparkline) out.sparkline = true;
  if (p.stack) out.stack = true;
  if (p.area) out.area = true;
  if (p.row_labels?.length) out.rowLabels = p.row_labels;
  if (p.columns?.length) out.columns = p.columns;
  if (p.expects?.length) out.expects = p.expects;
  if (p.hint) out.hint = p.hint;
  if (p.text) out.text = p.text;
  return JSON.stringify(out, null, 2);
}

function PanelMenu({ p, data, scope, onFull }: { p: MetricsPanel; data?: MetricsPanelData; scope: PanelScope; onFull: () => void }) {
  const canExplore = useCan('metrics_explore');
  const [open, setOpen] = useState(false);
  const toast = useToast();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [open]);
  const copy = async (text: string, what: string) => {
    setOpen(false);
    try {
      await navigator.clipboard.writeText(text);
      toast(`Copied the ${what}.`);
    } catch {
      toast(`Could not copy the ${what}.`, 'warn');
    }
  };
  const queries = data?.queries?.length ? data.queries : (p.queries ?? []).map((q) => q.expr);
  return (
    <div className="pmenu" ref={ref}>
      <button type="button" className="icon-btn" aria-label={`Panel menu of ${p.title}`} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(!open)}>
        ⋯
      </button>
      {open && (
        <div className="pmenu-list" role="menu">
          {p.type !== 'text' && canExplore && (
            <Link role="menuitem" className="pmenu-link" to="/monitoring/metrics/explore" search={{ cluster: scope.cluster, q: queries[0], from: scope.from }} onClick={() => setOpen(false)}>
              Explore this query
            </Link>
          )}
          {p.type !== 'text' && (
            <button type="button" role="menuitem" onClick={() => copy(queries.join('\n\n'), queries.length > 1 ? 'queries' : 'query')}>
              Copy query
            </button>
          )}
          <button type="button" role="menuitem" onClick={() => copy(panelJSON(p), 'panel JSON')}>
            Copy as panel JSON
          </button>
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              setOpen(false);
              onFull();
            }}
          >
            Full screen
          </button>
        </div>
      )}
    </div>
  );
}

/** A panel in the dashboard grid. */
export function PanelCard({ d, p, scope }: { d: MetricsDashboard; p: MetricsPanel; scope: PanelScope }) {
  const q = usePanelData(d, p, scope);
  const [full, setFull] = useState(false);
  return (
    <section className={`mpanel t-${p.type}`} style={{ gridColumn: `span ${p.span || 12}` }} aria-labelledby={`p-${p.id}`}>
      <h3>
        <span id={`p-${p.id}`}>
          {p.title}
          {p.subtitle && <span className="muted psub"> {p.subtitle}</span>}
        </span>
        <PanelMenu p={p} data={q.data} scope={scope} onFull={() => setFull(true)} />
      </h3>
      <PanelBody p={p} q={q} />
      {full && (
        <Modal open onClose={() => setFull(false)} title={p.title} description={p.subtitle || undefined} size="xl">
          <PanelBody p={p} q={q} height={420} />
        </Modal>
      )}
    </section>
  );
}

export function PanelBody({ p, q, height }: { p: MetricsPanel; q: ReturnType<typeof usePanelData>; height?: number }) {
  if (p.type === 'text') return <p className="ptext">{p.text}</p>;
  if (q.isError && !q.data) {
    const v = errorView(q.error);
    return (
      <div className={`pstate ${v.tone}`} role={v.tone === 'error' ? 'alert' : undefined}>
        {v.text}
      </div>
    );
  }
  if (!q.data) return <div className="pstate loading" aria-busy="true" />;
  const data = q.data;
  if (data.status === 'none') {
    return (
      <div className="pstate none">
        <span>{data.none}</span>
      </div>
    );
  }
  if (data.status === 'no_data') {
    return (
      <div className="pstate nodata">
        <b>No data</b>
        {(data.expects ?? []).map((m) => (
          <span key={m} className="mono">
            {m}
          </span>
        ))}
        {data.hint && <span className="muted">{data.hint}</span>}
      </div>
    );
  }
  switch (p.type) {
    case 'stat':
      return <StatBody p={p} data={data} />;
    case 'gauge':
      return <GaugeBody p={p} data={data} />;
    case 'bar':
      return <BarBody p={p} data={data} />;
    case 'table':
      return <TableBody p={p} data={data} />;
    default:
      return (
        <TimeSeriesChart
          label={p.title}
          unit={p.unit}
          stack={p.stack}
          area={p.area}
          thresholds={p.thresholds}
          height={height ?? 160 * (p.rows || 1)}
          from={Date.parse(data.from) / 1000}
          to={Date.parse(data.to) / 1000}
          lines={data.series.map((s, i) => ({ id: `${s.query}:${s.legend}:${i}`, label: s.legend || p.title, values: s.values }))}
        />
      );
  }
}

const TONE: Record<string, string> = { ok: '#ebdbb2', warn: '#fabd2f', crit: '#fc7f6f' };

function StatBody({ p, data }: { p: MetricsPanel; data: MetricsPanelData }) {
  const main = data.series.find((s) => s.query === 0);
  const v = main ? lastValue(main.values) : null;
  const state = thresholdState(v, p.thresholds);
  const extras = data.series.filter((s) => s.query > 0);
  return (
    <div className="mstat">
      <div className={`mstat-v ${state}`} style={{ color: TONE[state] }}>
        {formatValue(v, p.unit)}
      </div>
      {extras.length > 0 && (
        <div className="mstat-x muted">
          {extras.map((s, i) => (
            <span key={i}>
              {i > 0 && ' · '}
              {formatValue(lastValue(s.values), p.unit)} {s.legend}
            </span>
          ))}
        </div>
      )}
      {p.sparkline && main && <Sparkline values={main.values} tone={TONE[state] === TONE.ok ? SERIES_COLORS[0] : TONE[state]} />}
    </div>
  );
}

function GaugeBody({ p, data }: { p: MetricsPanel; data: MetricsPanelData }) {
  const v = data.series[0] ? lastValue(data.series[0].values) : null;
  const max = p.max ?? (p.unit === 'percentunit' ? 1 : p.unit === 'percent' ? 100 : Math.max(1, v ?? 1));
  const f = v == null ? 0 : Math.max(0, Math.min(1, v / max));
  const state = thresholdState(v, p.thresholds);
  const a = Math.PI * (1 - f);
  return (
    <div className="mgauge">
      <svg viewBox="0 0 120 70" role="img" aria-label={`${p.title}: ${formatValue(v, p.unit)}`}>
        <path d="M10,60 A50,50 0 0 1 110,60" fill="none" stroke="#3c3836" strokeWidth={10} />
        <path d={`M10,60 A50,50 0 0 1 ${(60 + 50 * Math.cos(a)).toFixed(1)},${(60 - 50 * Math.sin(a)).toFixed(1)}`} fill="none" stroke={TONE[state] === TONE.ok ? SERIES_COLORS[2] : TONE[state]} strokeWidth={10} />
      </svg>
      <div className="mstat-v">{formatValue(v, p.unit)}</div>
    </div>
  );
}

function BarBody({ p, data }: { p: MetricsPanel; data: MetricsPanelData }) {
  const bars = data.series.map((s, i) => ({ label: s.legend || p.title, v: lastValue(s.values), i }));
  const max = Math.max(1e-12, ...bars.map((b) => b.v ?? 0));
  return (
    <ul className="mbars" aria-label={p.title}>
      {bars.map((b) => (
        <li key={b.i}>
          <span className="mbars-l">{b.label}</span>
          <span className="mbars-b">
            <i style={{ width: `${((b.v ?? 0) / max) * 100}%`, background: SERIES_COLORS[b.i % SERIES_COLORS.length] }} />
          </span>
          <b>{formatValue(b.v, p.unit)}</b>
        </li>
      ))}
    </ul>
  );
}

function TableBody({ p, data }: { p: MetricsPanel; data: MetricsPanelData }) {
  const labels = p.row_labels ?? [];
  const cols = p.columns ?? [];
  const head = (n: string) => n.replace(/^exported_/, '').replace(/_/g, ' ');
  return (
    <div className="mtable">
      <table className="t">
        <thead>
          <tr>
            {labels.map((l) => (
              <th key={l}>{head(l)}</th>
            ))}
            {cols.map((c) => (
              <th key={c.label} className="num">
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {(data.rows ?? []).map((r, i) => (
            <tr key={i}>
              {labels.map((l, li) => (
                <td key={l} className="mono">
                  {li === labels.length - 1 && r.link ? <SpaLink href={r.link}>{r.labels[l]}</SpaLink> : r.labels[l]}
                </td>
              ))}
              {cols.map((c, ci) => (
                <td key={c.label} className="num">
                  {formatValue(r.values[ci], c.unit)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
