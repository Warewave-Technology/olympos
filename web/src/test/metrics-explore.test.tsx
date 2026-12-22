// Explore (v0.11, SPEC §23.6): free PromQL for metrics.exploreRole, every run logged, auto refresh at 1 or 5 min only.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import { tokenize } from '../ui/metrics/promql';
import { renderApp } from './renderApp';
import '../mocks/handlers';

const T = { timeout: 4000 };
const id = (name: string) => db.clusters.find((c) => c.name === name)!.id;

afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.role');
  localStorage.removeItem('olympos.mock.exploreLimits');
});

describe('Explore', () => {
  it('runs a query with Ctrl+Enter, shows the graph, stats and meta, and remembers it in History', async () => {
    const user = userEvent.setup();
    await renderApp(`/monitoring/metrics/explore?cluster=${id('prod-aks-weu-01')}`);
    const editor = await screen.findByRole('textbox', { name: 'PromQL query' }, T);
    await user.click(editor);
    await user.keyboard('sum by (namespace) (rate(container_cpu_usage_seconds_total[[5m]))');
    await user.keyboard('{Control>}{Enter}{/Control}');
    const table = await screen.findByRole('table', { name: 'Series' }, T);
    expect(within(table).getAllByRole('row').length).toBeGreaterThan(2);
    expect(screen.getByText(/series · .* points · 184 ms · step 20s/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /^History/ }));
    const hist = await screen.findByRole('list', { name: 'Your last queries' }, T);
    expect(await within(hist).findByText('sum by (namespace) (rate(container_cpu_usage_seconds_total[5m]))', {}, T)).toBeTruthy();
  });

  it('offers auto refresh at 1 and 5 minutes only, and shows a refusal in grey', async () => {
    const user = userEvent.setup();
    await renderApp(`/monitoring/metrics/explore?cluster=${id('prod-aks-weu-01')}&q=up&from=now-8d&run=1`);
    const refused = await screen.findByText(/Refused: a range of 8 days/, {}, T);
    expect(refused.className).toContain('refused');
    await user.click(screen.getByRole('combobox', { name: 'Auto refresh' }));
    const opts = screen.getAllByRole('option').map((o) => o.textContent);
    expect(opts).toEqual(['off', '1 min', '5 min']);
  });

  it('says the limits metrics.* configures, not the defaults', async () => {
    await renderApp(`/monitoring/metrics/explore?cluster=${id('prod-aks-weu-01')}`);
    expect(await screen.findByText(/range up to 7 days, at most 11,000 points per series and 2,000 series, 2,000,000 samples in Prometheus, answers up to 16 MiB, 30 s timeout; 30 queries a minute/, {}, T)).toBeTruthy();
    cleanup();
    localStorage.setItem('olympos.mock.exploreLimits', JSON.stringify({ max_range_seconds: 2 * 86400, max_points: 5000, max_series: 300, max_samples: 500_000, timeout_seconds: 30, max_response_bytes: 8 << 20, queries_per_minute: 12 }));
    await renderApp(`/monitoring/metrics/explore?cluster=${id('prod-aks-weu-01')}`);
    expect(await screen.findByText(/range up to 2 days, at most 5,000 points per series and 300 series, 500,000 samples in Prometheus, answers up to 8 MiB, 30 s timeout; 12 queries a minute/, {}, T)).toBeTruthy();
  });

  it('is closed below metrics.exploreRole', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    await renderApp('/monitoring/metrics/explore');
    expect(await screen.findByText('Explore needs a higher role', {}, T)).toBeTruthy();
    expect(screen.queryByRole('textbox', { name: 'PromQL query' })).toBeNull();
  });

  it('opens a panel’s query in Explore for its role', async () => {
    const user = userEvent.setup();
    await renderApp(`/monitoring/metrics/k8s-cluster?cluster=${id('prod-aks-weu-01')}`);
    const panel = await screen.findByRole('region', { name: 'CPU by namespace' }, T);
    await user.click(within(panel).getByRole('button', { name: 'Panel menu of CPU by namespace' }));
    const link = within(screen.getByRole('menu')).getByRole('menuitem', { name: 'Explore this query' });
    expect(link.getAttribute('href')).toContain('/monitoring/metrics/explore?');
    expect(decodeURIComponent((link.getAttribute('href') ?? '').replace(/\+/g, ' '))).toContain('container_cpu_usage_seconds_total');
  });

  it('tokenizes PromQL for the highlighter', () => {
    const q = 'histogram_quantile(0.95, sum by (le, service) (rate(x_bucket{namespace=~"a|b"}[5m]))) # p95';
    const toks = tokenize(q);
    expect(toks.map((t) => t.text).join('')).toBe(q);
    const kind = (text: string) => toks.find((t) => t.text === text)?.kind;
    expect(kind('histogram_quantile')).toBe('function');
    expect(kind('by')).toBe('keyword');
    expect(kind('le')).toBe('label');
    expect(kind('namespace')).toBe('label');
    expect(kind('"a|b"')).toBe('string');
    expect(kind('5m')).toBe('duration');
    expect(kind('0.95')).toBe('number');
    expect(kind('x_bucket')).toBe('metric');
    expect(kind('# p95')).toBe('comment');
  });
});
