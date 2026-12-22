// Explore (SPEC §23.6, docs/design/metrics-explore.html): free PromQL on one cluster's Prometheus, through the server's
// guard, isolation and cache with Explore's own limits. operator and up by default (metrics.exploreRole); every run,
// refreshes included, is written to the activity log, so auto refresh offers only 1 and 5 minutes.
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { ApiError, request } from '../../../api/client';
import type { ExploreHistory, ExploreLimits, MetricsRefusal } from '../../../api/types';
import { useCan } from '../../../auth/me';
import { metricsExploreRoute } from '../../../router';
import { EmptyState, useToast } from '../../../ui/kit';
import { plural } from '../../../lib/format';
import { formatValue } from '../../../ui/metrics/units';
import { tokenize } from '../../../ui/metrics/promql';
import { CrosshairProvider, TimeSeriesChart } from '../../../ui/metrics/TimeSeries';
import { Select } from '../../../ui/Select';
import { PageHead } from '../../../ui/status';
import { METRICS_RANGES, useMetricsClusters } from './DashboardPage';

interface ExploreResult {
  status: 'ok' | 'no_data';
  result_type: string;
  step_seconds?: number;
  from: string;
  to: string;
  cached: boolean;
  series: { labels: Record<string, string>; legend: string; values: [number, number | null][] }[];
  stats: { last: number | null; min: number | null; max: number | null; mean: number | null }[];
  points: number;
  bytes: number;
  duration_ms: number;
  warnings?: string[];
}

export const EXPLORE_KEY = ['metrics', 'explore'] as const;
const HISTORY_KEY = [...EXPLORE_KEY, 'history'] as const;

function useHistory(opts: { staleTime?: number; enabled?: boolean } = {}) {
  return useQuery({ queryKey: HISTORY_KEY, queryFn: () => request<ExploreHistory>('/metrics/explore/history'), ...opts });
}

/** "range up to 7 days, at most 11,000 points per series and 2,000 series, 2,000,000 samples in Prometheus, answers up to 16 MiB, 30 s timeout; 30 queries a minute": metrics.*'s, from the server. */
export function limitsText(l: ExploreLimits): string {
  const range = l.max_range_seconds % 86400 === 0 ? plural(l.max_range_seconds / 86400, 'day') : `${Math.round(l.max_range_seconds / 3600).toLocaleString('en-US')} h`;
  const mib = Math.round(l.max_response_bytes / (1 << 20)).toLocaleString('en-US');
  return `range up to ${range}, at most ${l.max_points.toLocaleString('en-US')} points per series and ${l.max_series.toLocaleString('en-US')} series, ${l.max_samples.toLocaleString('en-US')} samples in Prometheus, answers up to ${mib} MiB, ${l.timeout_seconds} s timeout; ${l.queries_per_minute.toLocaleString('en-US')} queries a minute`;
}

function Highlight({ text }: { text: string }) {
  return (
    <>
      {tokenize(text).map((t, i) => (
        <span key={i} className={`pq-${t.kind}`}>
          {t.text}
        </span>
      ))}
      {'\n'}
    </>
  );
}

function stepText(s?: number): string {
  if (!s) return '';
  if (s % 3600 === 0) return `${s / 3600}h`;
  if (s % 60 === 0) return `${s / 60}m`;
  return `${s}s`;
}

/** A query as panel JSON (internal/dashboards/schema.json), for Copy as panel JSON. */
export function explorePanelJSON(q: string): string {
  return JSON.stringify({ id: 'explore', type: 'timeseries', title: 'Explore', span: 12, queries: [{ expr: q }], expects: [] }, null, 2);
}

function Popover({ label, children }: { label: string; children: (close: () => void) => React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [open]);
  return (
    <div className="pmenu" ref={ref}>
      <button type="button" className="btn sm" aria-haspopup="dialog" aria-expanded={open} onClick={() => setOpen(!open)}>
        {label} ▾
      </button>
      {open && (
        <div className="pmenu-list xpop" role="dialog" aria-label={label}>
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}

function MetricBrowser({ cluster, onPick }: { cluster: string; onPick: (name: string) => void }) {
  const [filter, setFilter] = useState('');
  const names = useQuery({
    queryKey: [...EXPLORE_KEY, 'names', cluster],
    queryFn: ({ signal }) => request<{ values: string[] }>(`/metrics/explore/label-values?name=__name__&cluster=${encodeURIComponent(cluster)}`, { signal, noBusyRetry: true }),
    enabled: !!cluster,
    staleTime: 60_000,
    retry: false,
  });
  const shown = (names.data?.values ?? []).filter((n) => n.toLowerCase().includes(filter.toLowerCase())).slice(0, 200);
  return (
    <Popover label="Metric browser">
      {(close) => (
        <div className="stack-sm" style={{ width: 360 }}>
          <input className="in" aria-label="Filter metrics" placeholder="Filter metric names…" value={filter} onChange={(e) => setFilter(e.target.value)} autoFocus />
          {names.isError && <div className="muted small">{(names.error as Error).message}</div>}
          <ul className="xlist" aria-label="Metric names">
            {shown.map((n) => (
              <li key={n}>
                <button
                  type="button"
                  className="mono"
                  onClick={() => {
                    onPick(n);
                    close();
                  }}
                >
                  {n}
                </button>
              </li>
            ))}
          </ul>
          {names.data && <div className="muted small">{names.data.values.length.toLocaleString('en')} metrics{shown.length === 200 ? ', the first 200 shown' : ''}</div>}
        </div>
      )}
    </Popover>
  );
}

function History({ onPick }: { onPick: (q: string, cluster: string) => void }) {
  return <Popover label="History">{(close) => <HistoryList onPick={onPick} close={close} />}</Popover>;
}

/** Read when the list opens, so that it shows the query just run. */
function HistoryList({ onPick, close }: { onPick: (q: string, cluster: string) => void; close: () => void }) {
  const h = useHistory({ staleTime: 0 });
  return (
        <ul className="xlist" aria-label="Your last queries" style={{ width: 460 }}>
          {(h.data?.items ?? []).length === 0 && <li className="muted small">Your queries appear here, the last 50.</li>}
          {(h.data?.items ?? []).map((x, i) => (
            <li key={i}>
              <button
                type="button"
                onClick={() => {
                  onPick(x.query, x.cluster_id);
                  close();
                }}
              >
                <span className="mono">{x.query}</span> <span className="muted small">{x.cluster_name}</span>
              </button>
            </li>
          ))}
        </ul>
  );
}

export function ExplorePage() {
  const search = metricsExploreRoute.useSearch();
  const navigate = useNavigate({ from: '/monitoring/metrics/explore' });
  const canExplore = useCan('metrics_explore');
  const toast = useToast();
  const clusters = useMetricsClusters();
  const usable = (clusters.data?.items ?? []).filter((c) => c.usable);
  const cluster = search.cluster ?? usable[0]?.cluster_id ?? '';
  const from = search.from ?? 'now-1h';
  const view = search.view ?? 'graph';
  const [draft, setDraft] = useState(search.q ?? '');
  useEffect(() => setDraft(search.q ?? ''), [search.q]);
  const setSearch = (patch: Record<string, string | undefined>) => void navigate({ search: (s: Record<string, unknown>) => ({ ...s, ...patch }) as never, replace: true });
  const run = () => setSearch({ q: draft.trim() || undefined, run: String(Date.now()) });

  const q = useQuery({
    queryKey: [...EXPLORE_KEY, 'query', cluster, search.q, from, search.step, search.run],
    queryFn: ({ signal }) =>
      request<ExploreResult>('/metrics/explore/query', { method: 'POST', body: { cluster, query: search.q, from, to: 'now', step_seconds: search.step ? Number(search.step) : 0 }, signal, noBusyRetry: true }),
    enabled: !!cluster && !!search.q && canExplore,
    placeholderData: keepPreviousData,
    retry: false,
    staleTime: Infinity,
  });
  const res = q.data;
  const err = q.error instanceof ApiError ? q.error : null;
  const errBody = (err?.body ?? {}) as MetricsRefusal;
  const lines = useMemo(() => (res?.series ?? []).map((s, i) => ({ id: String(i), label: s.legend || '{}', values: s.values })), [res]);
  // The footnote's limits come with the history: metrics.* may differ from the defaults.
  const limits = useHistory({ enabled: canExplore }).data?.limits;

  const head = (
    <PageHead
      crumbs={
        <>
          <Link to="/monitoring">Monitoring</Link> / <b>Explore</b>
        </>
      }
      title="Explore"
      refresh={{ queryKeys: [[...EXPLORE_KEY, 'query']], pageId: 'metrics-explore', autoChoices: [0, 60_000, 300_000] }}
      actions={<Select inline aria-label="Range" value={from} onChange={(v) => setSearch({ from: v })} options={METRICS_RANGES.map((r) => ({ ...r }))} />}
    />
  );
  if (!canExplore) {
    return (
      <>
        {head}
        <EmptyState title="Explore needs a higher role">Explore runs free PromQL; this install allows it from the role set in metrics.exploreRole (operator by default). Dashboards are open to every reader.</EmptyState>
      </>
    );
  }
  return (
    <>
      {head}
      <section className="card pad-lg stack" aria-label="Query" style={{ gap: 12 }}>
        <div className="inline" style={{ flexWrap: 'wrap', gap: 8 }}>
          <div>
            <label className="sr-only" htmlFor="x-cluster">
              Cluster
            </label>
            <Select id="x-cluster" inline mono prefix="Cluster" value={cluster} onChange={(v) => setSearch({ cluster: v })} options={(clusters.data?.items ?? []).map((c) => ({ value: c.cluster_id, label: c.cluster_name, hint: c.usable ? undefined : 'no Prometheus Olympos can read' }))} />
          </div>
          <MetricBrowser cluster={cluster} onPick={(n) => setDraft((d) => (d ? `${d}${/\s$/.test(d) ? '' : ' '}${n}` : n))} />
          <History
            onPick={(x, c) => {
              setDraft(x);
              setSearch({ q: x, cluster: c, run: String(Date.now()) });
            }}
          />
          <span className="muted small">Every query is written to the activity log.</span>
        </div>
        <div className="xeditor">
          <pre aria-hidden="true" className="mono">
            <Highlight text={draft} />
          </pre>
          <textarea
            className="mono"
            aria-label="PromQL query"
            spellCheck={false}
            value={draft}
            placeholder="sum by (namespace) (rate(container_cpu_usage_seconds_total[5m]))"
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
                e.preventDefault();
                run();
              }
            }}
          />
        </div>
        <div className="inline" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
          <span className="muted small" aria-live="polite">
            {res && `${res.series.length.toLocaleString('en')} series · ${res.points.toLocaleString('en')} points · ${res.duration_ms} ms${res.step_seconds ? ` · step ${stepText(res.step_seconds)}` : ''}${res.cached ? ' · from the cache' : ''}`}
          </span>
          <span className="inline" style={{ gap: 8 }}>
            <span className="seg" role="group" aria-label="View">
              <button type="button" className={view === 'graph' ? 'on' : undefined} aria-pressed={view === 'graph'} onClick={() => setSearch({ view: undefined })}>
                Graph
              </button>
              <button type="button" className={view === 'table' ? 'on' : undefined} aria-pressed={view === 'table'} onClick={() => setSearch({ view: 'table' })}>
                Table
              </button>
            </span>
            <button
              type="button"
              className="btn sm"
              disabled={!draft.trim()}
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(explorePanelJSON(draft.trim()));
                  toast('Copied the panel JSON.');
                } catch {
                  toast('Could not copy the panel JSON.', 'warn');
                }
              }}
            >
              Copy as panel JSON
            </button>
            <button type="button" className="btn pri" disabled={!draft.trim() || !cluster} onClick={run}>
              Run · Ctrl+Enter
            </button>
          </span>
        </div>
      </section>
      {err && (
        <div className={`pstate ${err.status === 422 && errBody.refused ? 'refused' : err.status === 503 || err.status === 429 ? 'unavailable' : 'error'}`} role={err.status >= 500 && err.status !== 503 ? 'alert' : undefined} style={{ marginTop: 14 }}>
          {err.message}
          {err.retryAfter ? ` Try again in ${err.retryAfter} s.` : ''}
        </div>
      )}
      {res && !err && (
        <section className="mpanel" style={{ marginTop: 14 }} aria-label="Result">
          {res.status === 'no_data' ? (
            <div className="pstate nodata">
              <b>No data</b>
              <span className="muted">The query selects no series in this range.</span>
            </div>
          ) : view === 'graph' && res.result_type === 'matrix' ? (
            <CrosshairProvider>
              <TimeSeriesChart label="Result" unit="" lines={lines} from={Date.parse(res.from) / 1000} to={Date.parse(res.to) / 1000} height={280} />
            </CrosshairProvider>
          ) : null}
          <table className="t" aria-label="Series">
            <thead>
              <tr>
                <th>Series</th>
                <th className="num">Last</th>
                <th className="num">Min</th>
                <th className="num">Max</th>
                <th className="num">Mean</th>
              </tr>
            </thead>
            <tbody>
              {res.series.map((s, i) => (
                <tr key={i}>
                  <td className="mono">{s.legend || '{}'}</td>
                  {(['last', 'min', 'max', 'mean'] as const).map((k) => (
                    <td key={k} className="num">
                      {formatValue(res.stats[i]?.[k], '')}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          {(res.warnings ?? []).map((w) => (
            <div key={w} className="muted small">
              Prometheus: {w}
            </div>
          ))}
        </section>
      )}
      <p className="muted small" style={{ marginTop: 14 }}>
        {limits ? `Limits: ${limitsText(limits)}. ` : ''}Larger queries and results are refused with the reason, not cut silently, and so is a selector that names no metric. Read-only: Olympos’s tunnel to Prometheus allows nine read paths of its API only.
      </p>
    </>
  );
}
