// A small hand-written SVG bar chart (docs/design/clouds-cost.html): one bar per day, actual bars filled, forecast
// bars hollow and dashed, highlighted bars (a spike) in the alert colour, and an optional dashed reference line (the
// daily budget pace). No chart library. The values are also in a visually hidden table for screen readers.
import { useId } from 'react';
import { niceMax } from './LineChart';

export interface ChartBar {
  key: string;
  /** The x tick text ("10"); only some are drawn. */
  tick: string;
  /** The bar's full label ("Dec 10"), in its tooltip and the hidden table. */
  label: string;
  /** null: an empty slot (a day without data or forecast). */
  value: number | null;
  kind: 'actual' | 'forecast';
  /** Drawn in the alert colour, with `note` in its tooltip. */
  highlight?: boolean;
  note?: string;
}

const W = 900;
const H = 240;
const PAD = { l: 52, r: 10, t: 30, b: 26 };

/**
 * The chart. `format` writes a value ("€760"); `line` is the reference line; `annotation` is a short text over the
 * first highlighted bar.
 */
export function BarChart({
  bars,
  label,
  format,
  line,
  annotation,
}: {
  bars: ChartBar[];
  label: string;
  format: (v: number) => string;
  line?: { value: number; text: string };
  annotation?: string;
}) {
  const id = useId();
  const top = niceMax(Math.max(0, line?.value ?? 0, ...bars.map((b) => b.value ?? 0)) * 1.05);
  const n = Math.max(1, bars.length);
  const step = (W - PAD.l - PAD.r) / n;
  const bw = Math.max(2, Math.min(24, step * 0.78));
  const x = (i: number) => PAD.l + i * step + (step - bw) / 2;
  const y = (v: number) => H - PAD.b - (Math.max(0, v) / top) * (H - PAD.t - PAD.b);
  const ticks = [0, 1 / 3, 2 / 3, 1];
  const showTick = (i: number) => i === 0 || i === n - 1 || i % 5 === 0;
  const hi = bars.findIndex((b) => b.highlight);
  return (
    <figure className="chart bar-chart" aria-labelledby={`${id}-cap`}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={label} preserveAspectRatio="xMidYMid meet">
        {ticks.map((f) => (
          <g key={f}>
            <line x1={PAD.l} x2={W - PAD.r} y1={y(top * f)} y2={y(top * f)} className="chart-grid" />
            <text x={PAD.l - 6} y={y(top * f) + 4} textAnchor="end" className="chart-tick">
              {format(top * f)}
            </text>
          </g>
        ))}
        {bars.map((b, i) => {
          const v = b.value;
          const h = v === null ? 0 : Math.max(v > 0 ? 1 : 0, H - PAD.b - y(v));
          const cls = `chart-bar ${b.kind}${b.highlight ? ' spike' : ''}`;
          return (
            <g key={b.key}>
              {v !== null && (
                <rect x={x(i)} y={H - PAD.b - h} width={bw} height={h} rx={3} className={cls} data-day={b.key}>
                  <title>{`${b.label}: ${format(v)}${b.kind === 'forecast' ? ' (forecast)' : ''}${b.note ? ` · ${b.note}` : ''}`}</title>
                </rect>
              )}
              {showTick(i) && (
                <text x={x(i) + bw / 2} y={H - 8} textAnchor="middle" className="chart-tick">
                  {b.tick}
                </text>
              )}
            </g>
          );
        })}
        {line && line.value > 0 && (
          <g className="chart-line">
            <line x1={PAD.l} x2={W - PAD.r} y1={y(line.value)} y2={y(line.value)} />
            <text x={W - PAD.r - 2} y={y(line.value) - 5} textAnchor="end">
              {line.text}
            </text>
          </g>
        )}
        {annotation && hi >= 0 && (
          <text x={x(hi) + bw / 2 > W * 0.6 ? x(hi) + bw : x(hi)} y={Math.max(12, y(bars[hi].value ?? 0) - 8)} textAnchor={x(hi) + bw / 2 > W * 0.6 ? 'end' : 'start'} className="chart-annotation">
            {annotation}
          </text>
        )}
      </svg>
      <figcaption id={`${id}-cap`} className="sr-only">
        {label}.
      </figcaption>
      <table className="sr-only" aria-label={`${label}: values`}>
        <thead>
          <tr>
            <th scope="col">Day</th>
            <th scope="col">Actual</th>
            <th scope="col">Forecast</th>
          </tr>
        </thead>
        <tbody>
          {bars.map((b) => (
            <tr key={b.key}>
              <th scope="row">{b.label}</th>
              <td>{b.kind === 'actual' && b.value !== null ? `${format(b.value)}${b.note ? ` (${b.note})` : ''}` : '—'}</td>
              <td>{b.kind === 'forecast' && b.value !== null ? format(b.value) : '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  );
}
