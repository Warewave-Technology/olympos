// Monitoring › Metrics (v0.11, SPEC §23.5): Metrics home and the built-in dashboards, on the recorded kind cluster.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import { panelJSON } from '../ui/metrics/Panel';
import { formatValue } from '../ui/metrics/units';
import { renderApp } from './renderApp';
import '../mocks/handlers';
import { emptyVariables, metricsChoices, quietPanels } from '../mocks/metrics';

const T = { timeout: 4000 };
const id = (name: string) => db.clusters.find((c) => c.name === name)!.id;

afterEach(() => {
  cleanup();
  emptyVariables.length = 0;
  quietPanels.length = 0;
});

describe('Monitoring › Metrics', () => {
  it('is the first tab, with its own header, the dashboards, the alerts firing in Prometheus and Prometheus per cluster', async () => {
    await renderApp('/monitoring');
    const tabs = await screen.findByRole('navigation', { name: 'Monitoring sections' }, T);
    expect(within(tabs).getAllByRole('link').map((l) => l.textContent)).toEqual(['Metrics', 'Synthetic', 'Displays']);
    expect(within(tabs).getByRole('link', { name: 'Metrics' }).getAttribute('aria-current')).toBe('page');
    expect(screen.getByText(/Ready dashboards on each cluster’s own Prometheus/)).toBeTruthy();
    expect(await screen.findByRole('link', { name: 'Cluster' }, T)).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Ingress NGINX' })).toBeTruthy();
    const firing = await screen.findByRole('table', { name: 'Alerts firing in Prometheus' }, T);
    expect((await within(firing).findAllByText('KubePodCrashLooping', {}, T)).length).toBeGreaterThan(0);
    expect(within(firing).queryByText('Watchdog')).toBeNull();
    const prom = screen.getByRole('table', { name: 'Prometheus per cluster' });
    expect(within(prom).getByText('prod-aks-weu-01')).toBeTruthy();
    expect(within(prom).getAllByText('No Prometheus found').length).toBeGreaterThan(0);
    // One refresh control, no other action in the header.
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
  });

  it('keeps Synthetic on its tab, with its header and New scenario', async () => {
    await renderApp('/monitoring?tab=synthetic');
    expect(await screen.findByText(/Synthetic scenarios run from inside every cluster/, {}, T)).toBeTruthy();
    expect(screen.getByRole('link', { name: 'New scenario' })).toBeTruthy();
  });

  it('marks only the current tab active', async () => {
    for (const [tab, name] of [
      ['', 'Metrics'],
      ['?tab=synthetic', 'Synthetic'],
      ['?tab=displays', 'Displays'],
    ]) {
      await renderApp(`/monitoring${tab}`);
      const tabs = await screen.findByRole('navigation', { name: 'Monitoring sections' }, T);
      const current = within(tabs)
        .getAllByRole('link')
        .filter((l) => l.getAttribute('aria-current') === 'page' || l.classList.contains('on') || l.classList.contains('active'))
        .map((l) => l.textContent);
      expect(current).toEqual([name]);
      cleanup();
    }
  });

  it('shows a dashboard with its version, panels from the recorded cluster and No data with the expected metric', async () => {
    await renderApp(`/monitoring/metrics/k8s-cluster?cluster=${id('prod-aks-weu-01')}`);
    expect(await screen.findByText('built-in · v1', {}, T)).toBeTruthy();
    const nodes = await screen.findByRole('region', { name: 'Nodes' }, T);
    expect(await within(nodes).findByText('1', {}, T)).toBeTruthy();
    expect(within(nodes).getByText(/1 ready/)).toBeTruthy();
    const volumes = screen.getByRole('region', { name: /Volumes filling up/ });
    expect(await within(volumes).findByText('No data', {}, T)).toBeTruthy();
    expect(within(volumes).getByText('kubelet_volume_stats_used_bytes')).toBeTruthy();
    expect(within(volumes).queryByRole('alert')).toBeNull();
    const throttled = screen.getByRole('region', { name: 'Top pods by CPU throttling' });
    const links = await within(throttled).findAllByRole('link', { name: /^indexer-/ }, T);
    expect(links[0].getAttribute('href')).toContain(`cluster=${id('prod-aks-weu-01')}`);
    expect(links[0].getAttribute('href')).toContain('var-namespace=search');
  });

  it('says No data with the expected metrics when no namespace has a component’s metrics', async () => {
    emptyVariables.push('vault');
    await renderApp(`/monitoring/metrics/vault?cluster=${id('prod-aks-weu-01')}`);
    const nodata = await screen.findByRole('status', { name: 'No data' }, T);
    expect(within(nodata).getByText('vault_core_unsealed')).toBeTruthy();
    expect(within(nodata).getByText(/no namespace to choose/)).toBeTruthy();
    expect(screen.queryByText('Choose namespace')).toBeNull();
    cleanup();
    emptyVariables.length = 0;
    await renderApp(`/monitoring/metrics/vault?cluster=${id('prod-aks-weu-01')}`);
    expect(await screen.findByText('Choose namespace', {}, T)).toBeTruthy();
  });

  it('says what did not happen on a panel of events whose metric exists, not No data', async () => {
    quietPanels.push('k8s-cluster/restarts');
    await renderApp(`/monitoring/metrics/k8s-cluster?cluster=${id('prod-aks-weu-01')}`);
    const restarts = await screen.findByRole('region', { name: /Container restarts/ }, T);
    expect(await within(restarts).findByText('No restarts in this range', {}, T)).toBeTruthy();
    expect(within(restarts).queryByText('No data')).toBeNull();
  });

  it('isolates a series from the legend and copies a panel as JSON', async () => {
    const user = userEvent.setup();
    await renderApp(`/monitoring/metrics/k8s-cluster?cluster=${id('prod-aks-weu-01')}`);
    const panel = await screen.findByRole('region', { name: 'CPU by namespace' }, T);
    const legend = await within(panel).findByRole('list', { name: 'CPU by namespace legend' }, T);
    const first = within(legend).getAllByRole('button')[0];
    await user.click(first);
    expect(first.getAttribute('aria-pressed')).toBe('true');
    await user.click(first);
    expect(first.getAttribute('aria-pressed')).toBe('false');
    await user.click(within(panel).getByRole('button', { name: 'Panel menu of CPU by namespace' }));
    const menu = screen.getByRole('menu');
    expect(within(menu).getAllByRole('menuitem').map((m) => m.textContent)).toEqual(['Explore this query', 'Copy query', 'Copy as panel JSON', 'Full screen']);
  });

  it('shows a refusal in grey with its reason, and a cluster without Prometheus with why', async () => {
    await renderApp(`/monitoring/metrics/k8s-cluster?cluster=${id('prod-aks-weu-01')}&from=now-7d`);
    const panel = await screen.findByRole('region', { name: 'CPU by namespace' }, T);
    const refused = await within(panel).findByText(/Refused: more than 500 series/, {}, T);
    expect(refused.className).toContain('refused');
    cleanup();
    await renderApp(`/monitoring/metrics/k8s-cluster?cluster=${id('eks-use1-ml')}`);
    const nodes = await screen.findByRole('region', { name: 'Nodes' }, T);
    expect(await within(nodes).findByText(/No Prometheus was found/, {}, T)).toBeTruthy();
  });

  it('says an admin turned Metrics off for a cluster whose Prometheus is None', async () => {
    metricsChoices.set(id('prod-aks-weu-01'), null);
    try {
      await renderApp(`/monitoring/metrics/k8s-cluster?cluster=${id('prod-aks-weu-01')}`);
      const nodes = await screen.findByRole('region', { name: 'Nodes' }, T);
      expect(await within(nodes).findByText(/An admin turned Metrics off for this cluster/, {}, T)).toBeTruthy();
      expect(within(nodes).queryByText(/No Prometheus was found/)).toBeNull();
    } finally {
      metricsChoices.delete(id('prod-aks-weu-01'));
    }
  });

  it('formats values by unit and exports a panel in the schema', () => {
    expect(formatValue(0.4123, 'percentunit')).toBe('41.2 %');
    expect(formatValue(1536, 'bytes')).toBe('1.5 KiB');
    expect(formatValue(0.184, 'seconds')).toBe('184 ms');
    expect(formatValue(3.4, 'cores')).toBe('3.4 cores');
    expect(formatValue(null, 'count')).toBe('—');
    const json = JSON.parse(panelJSON({ id: 'p', type: 'stat', title: 'P', subtitle: '', span: 2, rows: 1, unit: 'count', thresholds: null, queries: [{ expr: 'up', legend: '' }], sparkline: false, stack: false, area: false, row_labels: null, columns: null, sort: '', limit: 0, expects: ['up'], hint: '', text: '', links: null }));
    expect(json).toEqual({ id: 'p', type: 'stat', title: 'P', span: 2, unit: 'count', queries: [{ expr: 'up' }], expects: ['up'] });
  });
});
