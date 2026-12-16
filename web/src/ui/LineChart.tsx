// A small hand-written SVG line chart (docs/design/queues-stream.html): a few series over a time range, with
// vertical markers. No chart library: lines, three y ticks, five x ticks, and the markers' labels.
import { useId } from 'react';
import { count } from './queues';

export interface ChartSeries {
  id: string;
  label: string;
  points: { t: number; v: number }[];
  /** CSS colour of the line (a token). */
  color: string;
  dashed?: boolean;
  /** Values are multiplied by this before drawing (a small series next to a large one); the legend says "×n". */
  scale?: number;
}

export interface ChartMarker {
  t: number;
  text: string;
  /** crit draws the marker in the alert colour. */
  tone?: 'crit' | 'info';
}

const W = 1000;
const H = 220;
const PAD = { l: 44, r: 12, t: 32, b: 24 };

/** A y tick: "0", "25k", "1.5M". */
function tick(v: number): string {
  if (v >= 1_000_000) return `${+(v / 1_000_000).toFixed(1)}M`;
  if (v >= 1000) return `${+(v / 1000).toFixed(1)}k`;
  return String(+v.toFixed(1));
}

/** The smallest "nice" number (1, 2, 2.5, 5 × 10^n) at or above v. */
export function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

/** A scale for a small series drawn next to a large one: 1, 2, 5, 10, 20… so that it reaches about half the large one. */
export function scaleFor(small: number, large: number): number {
  if (small <= 0 || large <= 0 || small * 10 > large) return 1;
  let s = 1;
  for (const m of [2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000]) {
    if (small * m <= large * 0.6) s = m;
  }
  return s;
}

const pad2 = (n: number) => String(n).padStart(2, '0');
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function tickLabel(t: number, span: number): string {
  const d = new Date(t);
  return span <= 2 * 86400_000 ? `${pad2(d.getHours())}:${pad2(d.getMinutes())}` : `${MONTHS[d.getMonth()]} ${pad2(d.getDate())}`;
}

/**
 * The chart. `gap` is the longest time between two points that are joined; a longer one breaks the line (a pod
 * that did not answer, a collection that failed).
 */
export function LineChart({ from, to, series, markers = [], gap, label }: { from: number; to: number; series: ChartSeries[]; markers?: ChartMarker[]; gap: number; label: string }) {
  const id = useId();
  const span = Math.max(1, to - from);
  const top = niceMax(Math.max(0, ...series.flatMap((s) => s.points.map((p) => p.v * (s.scale ?? 1)))));
  const x = (t: number) => PAD.l + ((t - from) / span) * (W - PAD.l - PAD.r);
  const y = (v: number) => H - PAD.b - (v / top) * (H - PAD.t - PAD.b);
  const path = (s: ChartSeries) => {
    let d = '';
    let prev: number | null = null;
    for (const p of s.points) {
      const cmd = prev === null || p.t - prev > gap ? 'M' : 'L';
      d += `${cmd}${x(p.t).toFixed(1)},${y(p.v * (s.scale ?? 1)).toFixed(1)}`;
      prev = p.t;
    }
    return d;
  };
  const xTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => from + f * span);
  // Labels for the first two markers, one line each; the rest have a tooltip only.
  const labelled = markers.slice(0, 2);
  return (
    <figure className="chart" aria-labelledby={`${id}-cap`}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={label} preserveAspectRatio="xMidYMid meet">
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line x1={PAD.l} x2={W - PAD.r} y1={y(top * f)} y2={y(top * f)} className="chart-grid" />
            <text x={PAD.l - 6} y={y(top * f) + 4} textAnchor="end" className="chart-tick">
              {tick(top * f)}
            </text>
          </g>
        ))}
        {xTicks.map((t, i) => (
          <text key={t} x={x(t)} y={H - 6} textAnchor={i === 0 ? 'start' : i === xTicks.length - 1 ? 'end' : 'middle'} className="chart-tick">
            {tickLabel(t, span)}
          </text>
        ))}
        {markers.map((m, i) => (
          <g key={`${m.t}-${i}`} className={`chart-marker${m.tone === 'crit' ? ' crit' : ''}`}>
            <title>{`${tickLabel(m.t, 0)} · ${m.text}`}</title>
            <line x1={x(m.t)} x2={x(m.t)} y1={4 + 12 * Math.min(i, 1)} y2={H - PAD.b} />
            {labelled.includes(m) && (
              <text x={x(m.t) > W * 0.7 ? x(m.t) - 4 : x(m.t) + 4} y={11 + 12 * i} textAnchor={x(m.t) > W * 0.7 ? 'end' : 'start'} className="chart-marker-text">
                {`${tickLabel(m.t, 0)} · ${m.text}`}
              </text>
            )}
          </g>
        ))}
        {series.map((s) => (
          <path key={s.id} d={path(s)} fill="none" stroke={s.color} strokeWidth={2} strokeDasharray={s.dashed ? '5 4' : undefined} strokeLinejoin="round" />
        ))}
      </svg>
      <figcaption id={`${id}-cap`} className="sr-only">
        {label}. {series.map((s) => `${s.label}: ${s.points.length ? `latest ${count(s.points[s.points.length - 1].v)}, highest ${count(Math.max(...s.points.map((p) => p.v)))}` : 'no values'}`).join('; ')}.
        {markers.length > 0 && ` Markers: ${markers.map((m) => `${tickLabel(m.t, 0)} ${m.text}`).join('; ')}.`}
      </figcaption>
    </figure>
  );
}

/** The legend: a swatch per series, "(×20)" for a scaled one. */
export function ChartLegend({ series }: { series: ChartSeries[] }) {
  return (
    <span className="chart-legend" aria-hidden="true">
      {series.map((s) => (
        <span key={s.id}>
          <i style={{ background: s.color }} className={s.dashed ? 'dashed' : undefined} />
          {s.label}
          {s.scale && s.scale !== 1 ? ` (×${s.scale})` : ''}
        </span>
      ))}
    </span>
  );
}
