// Values of Metrics panels (SPEC §23.5), formatted by unit: "41 %", "1.2 GiB", "184 ms", "3.4 cores".
import type { MetricsUnit } from '../../api/types';

const trim = (n: number, digits: number) => {
  const s = n.toFixed(digits);
  return s.includes('.') ? s.replace(/\.?0+$/, '') : s;
};

/** A number with 2–3 significant digits: 0.0042, 0.42, 4.2, 42, 420. */
function sig(n: number): string {
  const a = Math.abs(n);
  if (a === 0) return '0';
  if (a >= 100) return trim(n, 0);
  if (a >= 10) return trim(n, 1);
  if (a >= 1) return trim(n, 2);
  return trim(n, Math.min(6, 2 - Math.floor(Math.log10(a))));
}

/** 1.5k, 2.3M, 1.1G */
function si(n: number): string {
  const a = Math.abs(n);
  for (const [d, s] of [
    [1e12, 'T'],
    [1e9, 'G'],
    [1e6, 'M'],
    [1e3, 'k'],
  ] as const)
    if (a >= d) return sig(n / d) + s;
  return sig(n);
}

const BYTES = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
function bytes(n: number): string {
  let a = Math.abs(n);
  let i = 0;
  while (a >= 1024 && i < BYTES.length - 1) {
    a /= 1024;
    i++;
  }
  return `${sig(Math.sign(n) * a)} ${BYTES[i]}`;
}

function duration(seconds: number): string {
  const a = Math.abs(seconds);
  if (a === 0) return '0 s';
  if (a < 1e-3) return `${sig(seconds * 1e6)} µs`;
  if (a < 1) return `${sig(seconds * 1e3)} ms`;
  if (a < 60) return `${sig(seconds)} s`;
  if (a < 3600) return `${sig(seconds / 60)} min`;
  if (a < 86400) return `${sig(seconds / 3600)} h`;
  return `${sig(seconds / 86400)} d`;
}

/** A value in its unit; null (no value, NaN or ±Inf) is "—". */
export function formatValue(v: number | null | undefined, unit: MetricsUnit): string {
  if (v == null || !Number.isFinite(v)) return '—';
  switch (unit) {
    case 'percent':
      return `${sig(v)} %`;
    case 'percentunit':
      return `${sig(v * 100)} %`;
    case 'bytes':
      return bytes(v);
    case 'Bps':
      return `${bytes(v)}/s`;
    case 'bitsps':
      return `${si(v)}b/s`;
    case 'seconds':
      return duration(v);
    case 'ms':
      return duration(v / 1000);
    case 'cores':
      return `${sig(v)} ${Math.abs(v) === 1 ? 'core' : 'cores'}`;
    case 'ops':
      return `${si(v)}/s`;
    case 'reqps':
      return `${si(v)} req/s`;
    case 'days':
      return `${sig(v)} ${Math.abs(v) === 1 ? 'day' : 'days'}`;
    case 'count':
      return Math.abs(v) >= 1000 ? si(v) : Number.isInteger(v) ? String(v) : sig(v);
    default:
      return si(v);
  }
}

/** A short axis tick of a value: like formatValue, without the unit's word when it is long. */
export function formatTick(v: number, unit: MetricsUnit): string {
  if (unit === 'cores') return sig(v);
  if (unit === 'count' || unit === 'none' || unit === '') return si(v);
  return formatValue(v, unit);
}

/** The nicest step for about `ticks` ticks up to max. */
export function niceTicks(max: number, ticks = 4): number[] {
  if (!(max > 0)) return [0, 1];
  const raw = max / ticks;
  const p = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * p).find((s) => s >= raw) ?? raw;
  const out: number[] = [];
  for (let v = 0; v <= max + step * 1e-9; v += step) out.push(+v.toPrecision(12));
  if (out[out.length - 1] < max) out.push(+(out[out.length - 1] + step).toPrecision(12));
  return out;
}

/** Threshold state of a value. */
export function thresholdState(v: number | null | undefined, th: { value: number; state: 'warn' | 'crit' }[] | null): 'ok' | 'warn' | 'crit' {
  if (v == null || !th) return 'ok';
  let out: 'ok' | 'warn' | 'crit' = 'ok';
  for (const t of [...th].sort((a, b) => a.value - b.value)) if (v >= t.value) out = t.state;
  return out;
}
