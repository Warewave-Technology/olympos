// Clouds (v0.10, SPEC §22, docs/design/clouds-*.html, C1): the overview, a subscription's Overview and Inventory tabs,
// and the navigation entry that shows only once Azure is connected (or to an admin with scope all). Posture (C2) is in
// clouds-posture.test.tsx.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { disconnectClouds, emptyClouds, resetClouds, SUB_LEGACY, SUB_PROD, SUB_STAGING } from '../mocks/clouds';
import * as db from '../mocks/db';
import { renderApp } from './renderApp';
import { subscriptionLabels } from '../ui/clouds';
import '../mocks/handlers';

const T = { timeout: 4000 };

beforeEach(() => {
  resetClouds();
  localStorage.removeItem('olympos.mock.role');
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  localStorage.removeItem('olympos.mock.role');
});

const navLabels = async () =>
  within(await screen.findByRole('navigation', { name: 'Main' }, T))
    .getAllByRole('link')
    .map((a) => a.textContent);

describe('Clouds overview', () => {
  it('comes after Queues, with Azure now and AWS and GCP later, the KPIs and the write-access banner', async () => {
    await renderApp('/clouds');
    const table = await screen.findByRole('table', { name: 'Azure subscriptions' }, T);
    const labels = await navLabels();
    expect(labels.indexOf('Clouds')).toBe(labels.indexOf('Queues') + 1);
    const providers = screen.getByRole('navigation', { name: 'Cloud providers' });
    expect(within(providers).getByRole('link', { name: 'Azure · 3 subscriptions' })).toBeTruthy();
    for (const p of ['AWS · later', 'GCP · later']) expect((within(providers).getByRole('button', { name: p }) as HTMLButtonElement).disabled).toBe(true);

    const kpis = screen.getByRole('region', { name: 'Azure totals' });
    expect(within(kpis).getAllByText(/^(Subscriptions|Resources|AKS not in Olympos)$/)).toHaveLength(3);
    expect(kpis.textContent).toContain('Subscriptions3');
    expect(kpis.textContent).toContain('Resources173');
    expect(kpis.textContent).toContain('AKS not in Olympos1');

    const banner = screen.getByRole('note', { name: 'Write access' });
    expect(banner.textContent).toMatch(/Olympos’s Azure identity can write/);
    expect(banner.textContent).toContain('Contributor');
    expect(banner.textContent).toContain(`/subscriptions/${SUB_LEGACY}/resourceGroups/rg-legacy-ops`);
    expect(banner.textContent).toMatch(/Clouds still never writes/);

    expect(within(table).getAllByRole('row')).toHaveLength(4);
    expect(within(table).getByRole('link', { name: 'contoso-prod-weu' }).getAttribute('href')).toBe(`/clouds/azure/${SUB_PROD}`);
    expect(within(table).getByText('8f21…c04a')).toBeTruthy();
    expect(within(table).getByText('1 AKS not in Olympos')).toBeTruthy();
    expect(within(table).getByText('Partly collected')).toBeTruthy();
    expect(within(table).getByText('Reader only')).toBeTruthy();
    // no env tag: treated as production, and the badge says why
    expect(within(table).getByText('No env').getAttribute('title')).toBe('No env tag: treated as production');
    // the freshness line and one refresh control, auto off by default
    expect(screen.getByText(/^Inventory \d+ min ago · security \d+ min ago · cost data up to \w+ \d+$/)).toBeTruthy();
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
    expect(screen.getByRole('combobox', { name: 'Auto refresh' }).textContent).toContain('off');
  });

  it('filters by attention and environment from the URL', async () => {
    await renderApp('/clouds?attention=partly_collected');
    const table = await screen.findByRole('table', { name: 'Azure subscriptions' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2));
    expect(within(table).getByText('contoso-legacy')).toBeTruthy();
    cleanup();
    await renderApp('/clouds?attention=aks_not_in_olympos');
    const t2 = await screen.findByRole('table', { name: 'Azure subscriptions' }, T);
    await waitFor(() => expect(within(t2).getAllByRole('row')).toHaveLength(2));
    expect(within(t2).getByText('contoso-staging')).toBeTruthy();
    cleanup();
    await renderApp('/clouds?env=Production');
    const t3 = await screen.findByRole('table', { name: 'Azure subscriptions' }, T);
    await waitFor(() => expect(within(t3).getAllByRole('row')).toHaveLength(2));
    expect(within(t3).getByText('contoso-prod-weu')).toBeTruthy();
  });

  it('explains how to connect when Azure is not connected; only an admin gets the link', async () => {
    disconnectClouds();
    await renderApp('/clouds');
    expect(await screen.findByText('Azure is not connected', {}, T)).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Settings › Clouds' }).getAttribute('href')).toBe('/settings/clouds');
    // the admin still reaches the page: the entry stays
    expect(await navLabels()).toContain('Clouds');
    // the empty state never repeats a button
    expect(screen.queryByRole('button', { name: /connect/i })).toBeNull();
    expect(screen.queryByRole('table')).toBeNull();
    cleanup();

    localStorage.setItem('olympos.mock.role', 'viewer');
    await renderApp('/clouds');
    expect(await screen.findByText('Azure is not connected', {}, T)).toBeTruthy();
    expect(screen.queryByRole('link', { name: 'Settings › Clouds' })).toBeNull();
    expect(screen.getByText(/An admin connects Azure in/).textContent).toContain('Settings › Clouds');
  });

  it('hides the navigation entry from a non-admin until Azure is connected', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    disconnectClouds();
    await renderApp('/');
    await screen.findByRole('navigation', { name: 'Main' }, T);
    // the status query answers after the layout; give it the time to
    await new Promise((r) => setTimeout(r, 600));
    expect(await navLabels()).not.toContain('Clouds');
    cleanup();
    resetClouds();
    await renderApp('/');
    await waitFor(async () => expect(await navLabels()).toContain('Clouds'), T);
  });

  it('says when no subscription is readable', async () => {
    emptyClouds();
    await renderApp('/clouds');
    expect(await screen.findByText('No subscriptions to show', {}, T)).toBeTruthy();
    expect(screen.getByText(/None of the subscriptions Olympos’s Azure identity reads is in your scope/)).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Azure totals' })).toBeNull();
  });
});

describe('A subscription', () => {
  it('shows the AKS clusters matched to Olympos, the top lists and the runs', async () => {
    await renderApp(`/clouds/azure/${SUB_PROD}`);
    const tabs = await screen.findByRole('navigation', { name: 'Subscription sections' }, T);
    expect(within(tabs).getAllByRole('link').map((a) => a.textContent!.split(' ·')[0])).toEqual(['Overview', 'Security', 'Cost', 'Inventory', 'Changes']);
    expect(screen.getByRole('heading', { level: 1 }).textContent).toContain('contoso-prod-weu');
    expect(screen.getByText(SUB_PROD)).toBeTruthy();
    const table = await screen.findByRole('table', { name: 'AKS clusters' }, T);
    const prod = db.clusters.find((c) => c.name === 'prod-aks-weu-01')!;
    const link = within(table).getByRole('link', { name: /In Olympos · prod-aks-weu-01/ });
    expect(link.getAttribute('href')).toBe(`/settings/clusters?cluster=${prod.id}`);
    expect(within(table).getByText('3 pools · 14 nodes')).toBeTruthy();
    expect(within(table).getByText('Private')).toBeTruthy();
    expect(within(table).getByText(/Azure RBAC/).textContent).toContain('local accounts off');
    expect(screen.getByRole('list', { name: 'Resources by type' })).toBeTruthy();
    expect(screen.getByRole('list', { name: 'By region' }).textContent).toContain('westeurope');
    expect(within(screen.getByRole('table', { name: 'Recent inventory runs' })).getAllByRole('row').length).toBeGreaterThan(1);
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
  });

  it('marks an AKS cluster past its end of support, and offers Add cluster when it is not in Olympos', async () => {
    await renderApp(`/clouds/azure/${SUB_STAGING}`);
    const table = await screen.findByRole('table', { name: 'AKS clusters' }, T);
    expect(within(table).getByText('past end of support')).toBeTruthy();
    expect(within(table).getByText('Not in Olympos')).toBeTruthy();
    expect(within(table).getByText('no authorized IP ranges')).toBeTruthy();
    expect(within(table).getByText('local accounts on')).toBeTruthy();
    const add = within(table).getByRole('link', { name: 'Add cluster aks-batch-neu to Olympos' });
    expect(add.getAttribute('href')).toBe('/?add=true');
  });

  it('a viewer sees Not in Olympos without Add cluster', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    await renderApp(`/clouds/azure/${SUB_STAGING}`);
    const table = await screen.findByRole('table', { name: 'AKS clusters' }, T);
    expect(within(table).getByText('Not in Olympos')).toBeTruthy();
    expect(within(table).queryByRole('link', { name: /Add cluster/ })).toBeNull();
  });

  it('an unknown subscription says it cannot be loaded', async () => {
    await renderApp('/clouds/azure/00000000-0000-4000-8000-000000000000');
    expect(await screen.findByText('Could not load the subscription', {}, T)).toBeTruthy();
  });

  it('pages, sorts and filters the inventory on the server, with the state in the URL', async () => {
    const fetchSpy = vi.spyOn(window, 'fetch');
    const user = userEvent.setup();
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=inventory&per_page=25`);
    const table = await screen.findByRole('table', { name: 'Resources' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(26), T);
    const urls = () => fetchSpy.mock.calls.map((c) => String(c[0])).filter((u) => u.includes('/resources'));
    expect(urls()[0]).toMatch(/per_page=25/);
    expect(urls()[0]).toMatch(/page=1/);
    expect(urls()[0]).toMatch(/sort=name/);
    expect(urls()[0]).toMatch(/dir=asc/);
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(urls().some((u) => /[?&]page=2/.test(u))).toBe(true), T);
    expect(window.location.search).toContain('page=2');
    await user.click(within(table).getByRole('button', { name: /^Type/ }));
    await waitFor(() => expect(urls().some((u) => /sort=type/.test(u) && /page=1/.test(u))).toBe(true), T);
    expect(window.location.search).toContain('sort=type');
    // tags are text chips
    expect(within(table).getAllByText('owner: platform').length).toBeGreaterThan(0);
  });

  it('shows deleted resources, and an Azure tag stays text', async () => {
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=inventory&deleted=true`);
    const table = await screen.findByRole('table', { name: 'Deleted resources' }, T);
    expect(await within(table).findByText('stoldexports', {}, T)).toBeTruthy();
    expect(fetchSpy.mock.calls.some((c) => /\/resources\?.*deleted=true/.test(String(c[0])))).toBe(true);
    expect(within(table).getByText('owner: <b>not html</b>')).toBeTruthy();
    expect(table.querySelector('b')).toBeNull();
    expect(screen.getByRole('button', { name: 'Deleted · last 90 days' }).getAttribute('aria-pressed')).toBe('true');
  });
});

describe('subscriptionLabels', () => {
  it('writes the env tag as the server does: trimmed, lower case, prod for production; no tag, no env label', () => {
    const id = '8F21A3D4-0000-4C1E-9A02-00000000C04A';
    const env = (tags: Record<string, string> | null) => subscriptionLabels({ subscription_id: id, tags: tags as Record<string, string> }).env;
    expect(subscriptionLabels({ subscription_id: id, tags: { Env: 'Prod' } })).toEqual({ 'olympos.io/subscription': id.toLowerCase(), env: 'prod' });
    expect(env({ env: ' prod ' })).toBe('prod');
    expect(env({ ENV: 'PRODUCTION' })).toBe('prod');
    expect(env({ env: 'Stg' })).toBe('staging');
    expect(env({ env: 'Dev' })).toBe('dev');
    expect(env({ env: '  ' })).toBeUndefined();
    expect(env({ team: 'payments' })).toBeUndefined();
    expect(env(null)).toBeUndefined();
  });
});
