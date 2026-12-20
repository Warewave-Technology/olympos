// The time series chart of Metrics panels (SPEC §23.5, docs/design/metrics-dashboard-cluster.html): hand-written
// SVG, no chart library. The crosshair is synced across every chart of a dashboard (CrosshairProvider), and a
// click on a legend entry isolates its series (another click shows all again).
import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { MetricsSample, MetricsUnit } from '../../api/types';
import { formatTick, formatValue, niceTicks } from './units';

/** Gruvbox colours for series, in order. */
export const SERIES_COLORS = ['#83a598', '#fabd2f', '#b8bb26', '#fe8019', '#d3869b', '#8ec07c', '#fb4934', '#bdae93', '#458588', '#d79921'];

interface Crosshair {
  t: number | null;
  set: (t: number | null) => void;
}
const CrosshairCtx = createContext<Crosshair>({ t: null, set: () => {} });

/** Shares the hovered time between the charts inside it. */
export function CrosshairProvider({ children }: { children: ReactNode }) {
  const [t, set] = useState<number | null>(null);
  const value = useMemo(() => ({ t, set }), [t]);
  return <CrosshairCtx.Provider value={value}>{children}</CrosshairCtx.Provider>;
}

export interface ChartLine {
  id: string;
  label: string;
  values: MetricsSample[];
}

/** The width of an element in CSS pixels, followed as it changes (600 where it cannot be measured). */
function useWidth(ref: React.RefObject<HTMLElement | null>): number {
  const [w, setW] = useState(600);
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(([e]) => {
      const cw = Math.round(e.contentRect.width);
      if (cw > 0) setW(cw);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);
  return w;
}

const PAD = { l: 52, r: 10, t: 10, b: 22 };

const pad2 = (n: number) => String(n).padStart(2, '0');
function timeTick(t: number, span: number): string {
  const d = new Date(t * 1000);
  if (span <= 2 * 86400) return `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  return `${d.toLocaleString('en', { month: 'short' })} ${d.getDate()}`;
}

/** The last finite value of a series. */
export function lastValue(values: MetricsSample[]): number | null {
  for (let i = values.length - 1; i >= 0; i--) {
    const v = values[i][1];
    if (v != null && Number.isFinite(v)) return v;
  }
  return null;
}

export function TimeSeriesChart({
  lines,
  unit,
  from,
  to,
  height = 180,
  stack = false,
  area = false,
  thresholds,
  label,
}: {
  lines: ChartLine[];
  unit: MetricsUnit;
  from: number;
  to: number;
  height?: number;
  stack?: boolean;
  area?: boolean;
  thresholds?: { value: number; state: 'warn' | 'crit' }[] | null;
  label: string;
}) {
  const cross = useContext(CrosshairCtx);
  const [only, setOnly] = useState<string | null>(null);
  const svg = useRef<SVGSVGElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const W = useWidth(box);
  const shown = only ? lines.filter((l) => l.id === only) : lines;
  const H = height;
  const span = Math.max(1, to - from);

  // Stacked: each series on top of the ones before it, by timestamp.
  const drawn = useMemo(() => {
    if (!stack) return shown.map((l) => ({ ...l, base: null as Map<number, number> | null, pts: l.values }));
    const acc = new Map<number, number>();
    return shown.map((l) => {
      const base = new Map(acc);
      const pts: MetricsSample[] = l.values.map(([t, v]) => {
        const b = acc.get(t) ?? 0;
        const top = v == null ? null : b + v;
        if (top != null) acc.set(t, top);
        return [t, top];
      });
      return { ...l, base, pts };
    });
  }, [shown, stack]);

  let max = 0;
  for (const l of drawn) for (const [, v] of l.pts) if (v != null && Number.isFinite(v) && v > max) max = v;
  for (const th of thresholds ?? []) if (th.value > max * 0.6 && th.value < max * 4) max = Math.max(max, th.value);
  if (unit === 'percentunit' && max > 0.8 && max <= 1) max = 1;
  const ticks = niceTicks(max || 1);
  const top = ticks[ticks.length - 1] || 1;
  const x = (t: number) => PAD.l + ((t - from) / span) * (W - PAD.l - PAD.r);
  const y = (v: number) => PAD.t + (1 - v / top) * (H - PAD.t - PAD.b);

  const path = (pts: MetricsSample[]) => {
    let d = '';
    let pen = false;
    for (const [t, v] of pts) {
      if (v == null || !Number.isFinite(v)) {
        pen = false;
        continue;
      }
      d += `${pen ? 'L' : 'M'}${x(t).toFixed(1)},${y(v).toFixed(1)}`;
      pen = true;
    }
    return d;
  };
  const areaPath = (pts: MetricsSample[], base: Map<number, number> | null) => {
    const ok = pts.filter(([, v]) => v != null && Number.isFinite(v)) as [number, number][];
    if (ok.length < 2) return '';
    const upper = ok.map(([t, v]) => `${x(t).toFixed(1)},${y(v).toFixed(1)}`).join('L');
    const lower = [...ok]
      .reverse()
      .map(([t]) => `${x(t).toFixed(1)},${y(base?.get(t) ?? 0).toFixed(1)}`)
      .join('L');
    return `M${upper}L${lower}Z`;
  };

  const onMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = svg.current?.getBoundingClientRect();
    if (!r) return;
    const px = ((e.clientX - r.left) / r.width) * W;
    if (px < PAD.l || px > W - PAD.r) return cross.set(null);
    cross.set(from + ((px - PAD.l) / (W - PAD.l - PAD.r)) * span);
  };
  const ct = cross.t != null && cross.t >= from && cross.t <= to ? cross.t : null;
  // The values nearest the crosshair, for the tooltip.
  const at =
    ct == null
      ? []
      : shown.map((l) => {
          let best: MetricsSample | null = null;
          for (const p of l.values) if (!best || Math.abs(p[0] - ct) < Math.abs(best[0] - ct)) best = p;
          return { l, v: best?.[1] ?? null };
        });
  const color = (id: string) => SERIES_COLORS[lines.findIndex((l) => l.id === id) % SERIES_COLORS.length];
  const xticks = [0, 0.25, 0.5, 0.75, 1].map((f) => from + f * span);

  return (
    <div className="mchart" ref={box}>
      <svg
        ref={svg}
        viewBox={`0 0 ${W} ${H}`}
        height={H}
        role="img"
        aria-label={`${label}: ${shown.map((l) => `${l.label} ${formatValue(lastValue(l.values), unit)}`).join(', ')}`}
        onMouseMove={onMove}
        onMouseLeave={() => cross.set(null)}
      >
        {ticks.map((v) => (
          <g key={v}>
            <line x1={PAD.l} x2={W - PAD.r} y1={y(v)} y2={y(v)} className="mchart-grid" />
            <text x={PAD.l - 6} y={y(v) + 3} textAnchor="end" className="mchart-tick">
              {formatTick(v, unit)}
            </text>
          </g>
        ))}
        {xticks.map((t, i) => (
          <text key={t} x={x(t)} y={H - 6} textAnchor={i === 0 ? 'start' : i === 4 ? 'end' : 'middle'} className="mchart-tick">
            {timeTick(t, span)}
          </text>
        ))}
        {(thresholds ?? []).map((th) => (th.value <= top ? <line key={th.value} x1={PAD.l} x2={W - PAD.r} y1={y(th.value)} y2={y(th.value)} className={`mchart-th ${th.state}`} /> : null))}
        {(area || stack) && drawn.map((l) => <path key={`a-${l.id}`} d={areaPath(l.pts, l.base)} fill={color(l.id)} fillOpacity={0.14} stroke="none" />)}
        {drawn.map((l) => (
          <path key={l.id} d={path(l.pts)} fill="none" stroke={color(l.id)} strokeWidth={1.6} vectorEffect="non-scaling-stroke" />
        ))}
        {ct != null && <line x1={x(ct)} x2={x(ct)} y1={PAD.t} y2={H - PAD.b} className="mchart-cross" />}
      </svg>
      {ct != null && at.length > 0 && (
        <div className="mchart-tip" role="status">
          <div className="muted">{new Date(ct * 1000).toLocaleTimeString()}</div>
          {at.slice(0, 8).map(({ l, v }) => (
            <div key={l.id}>
              <i style={{ background: color(l.id) }} /> {l.label} <b>{formatValue(v, unit)}</b>
            </div>
          ))}
          {at.length > 8 && <div className="muted">and {at.length - 8} more</div>}
        </div>
      )}
      <ul className="mchart-legend" aria-label={`${label} legend`}>
        {lines.map((l) => (
          <li key={l.id}>
            <button
              type="button"
              className={only === l.id ? 'on' : only ? 'off' : undefined}
              aria-pressed={only === l.id}
              title={only === l.id ? 'Show every series' : 'Show only this series'}
              onClick={() => setOnly(only === l.id ? null : l.id)}
            >
              <i style={{ background: color(l.id) }} />
              {l.label} <b>{formatValue(lastValue(l.values), unit)}</b>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** A small line without axes (a stat's sparkline). */
export function Sparkline({ values, tone }: { values: MetricsSample[]; tone: string }) {
  const pts = values.filter(([, v]) => v != null && Number.isFinite(v)) as [number, number][];
  if (pts.length < 2) return null;
  const t0 = pts[0][0];
  const t1 = pts[pts.length - 1][0];
  let lo = Infinity;
  let hi = -Infinity;
  for (const [, v] of pts) {
    lo = Math.min(lo, v);
    hi = Math.max(hi, v);
  }
  const sx = (t: number) => ((t - t0) / Math.max(1, t1 - t0)) * 100;
  const sy = (v: number) => 28 - ((v - lo) / Math.max(1e-12, hi - lo)) * 24;
  return (
    <svg className="mspark" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
      <path d={pts.map(([t, v], i) => `${i ? 'L' : 'M'}${sx(t).toFixed(1)},${sy(v).toFixed(1)}`).join('')} fill="none" stroke={tone} strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
    </svg>
  );
}
