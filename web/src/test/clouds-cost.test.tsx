// Clouds cost (v0.10, SPEC §22.7, docs/design/clouds-cost.html, dialog-cloud-cost-alerts.html, C3): the Cost tab's
// KPIs, the daily bar chart (actual, forecast, a spike, the daily budget pace), Actual/Amortized and the grouping in
// the URL, the breakdown and the idle resources; the states before the first read and without Cost Management Reader;
// the Olympos budget and the cost alert rules for operators, read-only for a viewer; the overview's cost columns,
// KPIs and attention filter; the cost card of the Overview tab; and the cost interval in Settings › Clouds.
// The clock is fixed at Dec 11, 2026, 09:00 UTC, so the cost data runs up to Dec 10.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { costReadFails, noCostYet, noForecastYet, resetClouds, SUB_LEGACY, SUB_PROD, SUB_STAGING } from '../mocks/clouds';
import { renderApp } from './renderApp';
import '../mocks/handlers';

const T = { timeout: 4000 };

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-12-11T09:00:00Z') });
  resetClouds();
  localStorage.removeItem('olympos.mock.role');
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  localStorage.removeItem('olympos.mock.role');
});

const urls = (spy: { mock: { calls: unknown[][] } }, part: string): string[] => spy.mock.calls.map((c) => String(c[0])).filter((u) => u.includes(part));
const method = (c: unknown[]) => (c[1] as RequestInit | undefined)?.method ?? 'GET';
const bodyOf = (c: unknown[]) => JSON.parse(String((c[1] as RequestInit).body));

describe('A subscription: Cost tab', () => {
  it('shows the KPIs, the daily chart with actual and forecast bars, a spike and the budget pace, the breakdown and the idle resources', async () => {
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=cost`);
    const tabs = await screen.findByRole('navigation', { name: 'Subscription sections' }, T);
    expect(within(tabs).getByRole('link', { name: 'Cost' }).getAttribute('aria-current')).toBe('page');
    const kpis = await screen.findByRole('region', { name: 'Cost' }, T);
    expect(kpis.textContent).toContain('Month to date€4,964');
    expect(kpis.textContent).toContain('▲ 12.6 % vs Nov 1–10');
    expect(kpis.textContent).toContain('Forecast · December€14,817');
    expect(kpis.textContent).toContain('budget €16,000 (Azure budget bdg-prod-weu)');
    expect(kpis.textContent).toContain('Budget used31 %');
    expect(kpis.textContent).toContain('Idle and orphaned€45/mo2 resources');

    // the chart: Dec 1–10 actual, Dec 11–31 forecast (today, Dec 11, is never actual), the spike on Dec 10
    expect(screen.getByText(/^Cost data up to Dec 10/)).toBeTruthy();
    const chart = screen.getByRole('img', { name: 'Daily cost in December, actual' });
    expect(chart.querySelectorAll('rect.chart-bar.actual')).toHaveLength(10);
    expect(chart.querySelectorAll('rect.chart-bar.forecast')).toHaveLength(21);
    const spikes = chart.querySelectorAll('rect.chart-bar.spike');
    expect(spikes).toHaveLength(1);
    expect(spikes[0].getAttribute('data-day')).toBe('2026-12-10');
    expect(chart.querySelector('rect[data-day="2026-12-11"]')!.getAttribute('class')).toContain('forecast');
    expect(chart.textContent).toContain('daily budget pace €516');
    expect(chart.textContent).toContain('Dec 10: €828, a service above its 14-day median');
    // the same values for screen readers
    const values = screen.getByRole('table', { name: 'Daily cost in December, actual: values' });
    expect(within(values).getByRole('row', { name: /^Dec 10 / }).textContent).toBe('Dec 10€828 (daily spike)—');
    expect(within(values).getByRole('row', { name: /^Dec 11 / }).textContent).toMatch(/^Dec 11—€\d/);

    const by = screen.getByRole('table', { name: 'Cost by service' });
    expect(within(by).getAllByRole('row')).toHaveLength(8);
    const pg = within(by).getByText('Azure Database for PostgreSQL').closest('tr')!;
    expect(pg.textContent).toContain('+38.0 %');
    expect(within(by).getByText('Storage').closest('tr')!.textContent).toContain('−2.3 %');

    const idle = screen.getByRole('table', { name: 'Idle and orphaned' });
    const rows = within(idle).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0].textContent).toContain('disk-shared-004');
    expect(rows[0].textContent).toContain('€41 / mo');
    expect(screen.getByText('Olympos only lists them. Deleting is up to you, in Azure.')).toBeTruthy();

    // one button per action: the cost alerts once, the budget once
    expect(await screen.findByRole('button', { name: 'Cost alerts · 5' }, T)).toBeTruthy();
    expect(screen.getAllByRole('button', { name: /^Cost alerts/ })).toHaveLength(1);
    expect(screen.getAllByRole('button', { name: /Olympos budget$/ })).toHaveLength(1);
  });

  it('switches Actual/Amortized and the grouping, with both in the URL', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=cost`);
    const kpis = await screen.findByRole('region', { name: 'Cost' }, T);
    expect(urls(fetchSpy, '/cost?')[0]).toMatch(/view=actual&group=service|group=service&view=actual/);

    await user.click(screen.getByRole('button', { name: 'Amortized' }));
    await waitFor(() => expect(window.location.search).toContain('view=amortized'), T);
    await waitFor(() => expect(kpis.textContent).toContain('Month to date€4,567'), T);
    expect(urls(fetchSpy, '/cost?').some((u) => /view=amortized/.test(u))).toBe(true);
    expect(screen.getByRole('button', { name: 'Amortized' }).getAttribute('aria-pressed')).toBe('true');
    // Azure forecasts actual cost only: no forecast bars, no spike
    const chart = screen.getByRole('img', { name: 'Daily cost in December, amortized' });
    expect(chart.querySelectorAll('rect.chart-bar.forecast')).toHaveLength(0);
    expect(chart.querySelectorAll('rect.chart-bar.spike')).toHaveLength(0);
    expect(kpis.textContent).toContain('Azure forecasts the actual view only');

    await user.click(screen.getByRole('combobox', { name: 'Group by' }));
    await user.click(screen.getByRole('option', { name: 'resource group' }));
    await waitFor(() => expect(window.location.search).toContain('group=resource_group'), T);
    const rg = await screen.findByRole('table', { name: 'Cost by resource group' }, T);
    await waitFor(() => expect(within(rg).getAllByRole('row')).toHaveLength(5), T);
    expect(within(rg).getByRole('columnheader', { name: /Resource group/ })).toBeTruthy();

    // the URL alone restores both; by AKS cluster there is no change against last month
    cleanup();
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=cost&group=aks`);
    const aks = await screen.findByRole('table', { name: 'Cost by AKS cluster' }, T);
    await waitFor(() => expect(within(aks).getAllByRole('row')).toHaveLength(2), T);
    expect(within(aks).getByText('aks-prod-weu-01').closest('tr')!.textContent).toContain('€2,978');
    expect(within(aks).queryByRole('columnheader', { name: /last month/ })).toBeNull();
    expect(screen.getByText(/its own resource and every resource in its node resource group/)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Actual' }).getAttribute('aria-pressed')).toBe('true');
  });

  it('without Cost Management Reader says which role to assign, and shows no numbers', async () => {
    await renderApp(`/clouds/azure/${SUB_LEGACY}?tab=cost`);
    expect(await screen.findByText('Cost Management Reader missing', {}, T)).toBeTruthy();
    expect(screen.getByText(/Assign Cost Management Reader to Olympos’s Azure identity on this subscription/)).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Cost' })).toBeNull();
    expect(screen.queryByRole('img', { name: /Daily cost/ })).toBeNull();
    expect(screen.queryByText(/€/)).toBeNull();
  });

  it('before the first cost read explains when it runs; a failed read says why and keeps the earlier numbers', async () => {
    noCostYet(SUB_PROD);
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=cost`);
    expect(await screen.findByText('No cost yet', {}, T)).toBeTruthy();
    expect(screen.getByText(/Cost is read every 6 hours once the subscription is monitored/)).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Cost' })).toBeNull();
    // the empty state explains; the actions stay in the card heads, once
    expect(screen.getAllByRole('button', { name: /^Cost alerts/ })).toHaveLength(1);
    cleanup();
    resetClouds();
    costReadFails(SUB_PROD, 'Cost Management answered 429 Too Many Requests.');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=cost`);
    const note = await screen.findByRole('note', { name: 'Cost read' }, T);
    expect(note.textContent).toContain('The last cost read failed. Cost Management answered 429 Too Many Requests.');
    expect(screen.getByRole('region', { name: 'Cost' }).textContent).toContain('€4,964');
  });

  it('says why there is no forecast yet when Azure has too little cost history, and draws no forecast bars', async () => {
    noForecastYet(SUB_PROD);
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=cost`);
    const kpis = await screen.findByRole('region', { name: 'Cost' }, T);
    expect(kpis.textContent).toContain('Forecast · December—');
    expect(kpis.textContent).toContain('no forecast yet: Azure needs more days of cost ·');
    expect(screen.queryByRole('note', { name: 'Cost read' })).toBeNull();
    const chart = screen.getByRole('img', { name: 'Daily cost in December, actual' });
    expect(chart.querySelectorAll('rect.chart-bar.forecast')).toHaveLength(0);
    expect(screen.getByText(/Azure forecasts a subscription once it has enough days of cost/)).toBeTruthy();
  });

  it('sets an Olympos budget (a field error first), and says the Azure budget wins', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=cost`);
    const card = await screen.findByRole('region', { name: 'Budget' }, T);
    expect(card.textContent).toContain('Azure budget bdg-prod-weu: €16,000.00 a month, read from Azure (read-only)');
    expect(card.textContent).toContain('The monthly budget that Budget used, the daily budget pace and the budget alerts measure against.');
    await user.click(within(card).getByRole('button', { name: 'Set Olympos budget' }));
    const dialog = await screen.findByRole('dialog', { name: 'Set Olympos budget' });
    expect(dialog.textContent).toContain('The Azure budget bdg-prod-weu wins while it exists');
    const amount = within(dialog).getByLabelText('Monthly budget') as HTMLInputElement;
    expect((within(dialog).getByLabelText('Currency') as HTMLInputElement).value).toBe('EUR');
    await user.type(amount, '0');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('More than 0 and at most 1,000,000,000.', {}, T)).toBeTruthy();
    expect(amount.getAttribute('aria-invalid')).toBe('true');
    await user.clear(amount);
    await user.type(amount, '12000');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Set Olympos budget' })).toBeNull(), T);
    const put = fetchSpy.mock.calls.filter((c) => method(c) === 'PUT' && String(c[0]).includes('/budget')).pop()!;
    expect(bodyOf(put)).toEqual({ amount: 12000, currency: 'EUR' });
    expect(await screen.findByText('Olympos budget set to €12,000.00 a month', {}, T)).toBeTruthy();
    await waitFor(() => expect(screen.getByRole('region', { name: 'Budget' }).textContent).toContain('The Olympos budget of €12,000.00 is kept and applies when the Azure budget is gone.'), T);
    expect(within(screen.getByRole('region', { name: 'Budget' })).getByRole('button', { name: 'Change Olympos budget' })).toBeTruthy();
  });

  it('removes the Olympos budget', async () => {
    const user = userEvent.setup();
    await renderApp(`/clouds/azure/${SUB_STAGING}?tab=cost`);
    const kpis = await screen.findByRole('region', { name: 'Cost' }, T);
    expect(kpis.textContent).toContain('budget €8,000 (Olympos budget)');
    const card = screen.getByRole('region', { name: 'Budget' });
    expect(card.textContent).toContain('Olympos budget: €8,000.00 a month');
    await user.click(within(card).getByRole('button', { name: 'Change Olympos budget' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change Olympos budget' });
    expect((within(dialog).getByLabelText('Monthly budget') as HTMLInputElement).value).toBe('8000');
    await user.click(within(dialog).getByRole('button', { name: 'Remove budget' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    expect(await screen.findByText('Olympos budget removed', {}, T)).toBeTruthy();
    await waitFor(() => expect(screen.getByRole('region', { name: 'Budget' }).textContent).toContain('No budget.'), T);
    await waitFor(() => expect(screen.getByRole('region', { name: 'Cost' }).textContent).toContain('no budget'), T);
    expect(within(screen.getByRole('region', { name: 'Budget' })).getByRole('button', { name: 'Set Olympos budget' })).toBeTruthy();
  });

  it('saves the cost alert rules, and shows a field error under its rule', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=cost`);
    await user.click(await screen.findByRole('button', { name: 'Cost alerts · 5' }, T));
    const dialog = await screen.findByRole('dialog', { name: 'Cost alerts' });
    expect(within(dialog).getByRole('link', { name: 'Settings › Notifications' }).getAttribute('href')).toBe('/settings/notifications');
    expect(dialog.textContent).toContain('Each rule sends at most one event a day; a budget threshold at most once a month.');
    expect((within(dialog).getByLabelText('Budget thresholds (%)') as HTMLInputElement).value).toBe('80, 100');
    const factor = within(dialog).getByLabelText('Spike factor') as HTMLInputElement;
    expect(factor.value).toBe('1.5');
    await user.clear(factor);
    await user.type(factor, '1');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    const err = await within(dialog).findByText('A factor from 1.1 to 100 and an increase from 0.', {}, T);
    expect(err.closest('tr')!.querySelector('th')!.textContent).toBe('Daily spike');
    expect(factor.getAttribute('aria-invalid')).toBe('true');

    await user.clear(factor);
    await user.type(factor, '2');
    const thresholds = within(dialog).getByLabelText('Budget thresholds (%)');
    await user.clear(thresholds);
    await user.type(thresholds, '50, 90, 110');
    await user.click(within(dialog).getByRole('checkbox', { name: 'Idle resource alert on' }));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Cost alerts' })).toBeNull(), T);
    const put = fetchSpy.mock.calls.filter((c) => method(c) === 'PUT' && String(c[0]).includes('/cost-alerts')).pop()!;
    const rules = bodyOf(put).rules as { rule: string; enabled: boolean; params: Record<string, unknown> }[];
    expect(rules.find((r) => r.rule === 'budget')).toEqual({ rule: 'budget', enabled: true, params: { thresholds: [50, 90, 110] } });
    expect(rules.find((r) => r.rule === 'daily_spike')).toEqual({ rule: 'daily_spike', enabled: true, params: { factor: 2, min_increase: 100 } });
    expect(rules.find((r) => r.rule === 'idle_resource')!.enabled).toBe(false);
    expect(await screen.findByRole('button', { name: 'Cost alerts · 4' }, T)).toBeTruthy();
  });

  it('is read-only for a viewer: no budget button, the rules without inputs', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    const user = userEvent.setup();
    await renderApp(`/clouds/azure/${SUB_STAGING}?tab=cost`);
    const card = await screen.findByRole('region', { name: 'Budget' }, T);
    expect(within(card).queryByRole('button')).toBeNull();
    expect(card.textContent).toContain('Olympos budget: €8,000.00 a month');
    await user.click(await screen.findByRole('button', { name: 'Cost alerts · 4' }, T));
    const dialog = await screen.findByRole('dialog', { name: 'Cost alerts' });
    expect(within(dialog).queryByRole('checkbox')).toBeNull();
    expect(within(dialog).queryByRole('textbox')).toBeNull();
    expect(within(dialog).queryByRole('button', { name: 'Save' })).toBeNull();
    const table = within(dialog).getByRole('table', { name: 'Cost alert rules' });
    expect(within(table).getByText('Actual reaches 80 %, 100 % of the monthly budget')).toBeTruthy();
    expect(within(table).getByText('New costly resource').closest('tr')!.textContent).toContain('Off');
    expect(dialog.textContent).toContain('Operators on the subscription change these rules.');
    // the API refuses a viewer too
    const res = await fetch(`/api/v1/clouds/azure/subscriptions/${SUB_STAGING}/budget`, { method: 'DELETE', headers: { 'X-CSRF-Token': 'mock-csrf' } });
    expect(res.status).toBe(403);
  });
});

describe('Clouds overview: cost', () => {
  it('shows cost MTD against last month, the forecast and the budget bar, and the two cost KPIs', async () => {
    await renderApp('/clouds');
    const table = await screen.findByRole('table', { name: 'Azure subscriptions' }, T);
    const kpis = screen.getByRole('region', { name: 'Azure totals' });
    expect(kpis.textContent).toContain('Cost this month€8,069▲ 5.0 % vs same days last month');
    expect(kpis.textContent).toContain('Forecast · December€24,562');
    expect(kpis.textContent).toContain('budget €24,000 · 1 over');
    expect(within(kpis).getByRole('link', { name: '1 over' }).getAttribute('href')).toBe('/clouds?attention=forecast_over_budget');

    const row = (name: string) => within(table).getByRole('link', { name }).closest('tr')!;
    const prod = row('contoso-prod-weu');
    expect(prod.textContent).toContain('€4,964+12.6 %');
    expect(prod.textContent).toContain('€14,817');
    expect(within(prod).getByRole('img', { name: 'Forecast 93 % of the Azure budget (€16,000)' })).toBeTruthy();
    const staging = row('contoso-staging');
    expect(within(staging).getByText('Forecast over budget')).toBeTruthy();
    expect(staging.textContent).toContain('122 %');
    expect(staging.textContent).toContain('−5.2 %');
    // no Cost Management Reader: a dash, and why
    expect(within(row('contoso-legacy')).getAllByTitle('No cost: not read: assign Cost Management Reader')).toHaveLength(3);
  });

  it('filters on Forecast over budget from the URL and the attention filter', async () => {
    const user = userEvent.setup();
    await renderApp('/clouds?attention=forecast_over_budget');
    const table = await screen.findByRole('table', { name: 'Azure subscriptions' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2), T);
    expect(within(table).getByText('contoso-staging')).toBeTruthy();
    cleanup();
    await renderApp('/clouds');
    const t2 = await screen.findByRole('table', { name: 'Azure subscriptions' }, T);
    await user.click(screen.getByRole('combobox', { name: 'Attention' }));
    await user.click(screen.getByRole('option', { name: 'Forecast over budget' }));
    await waitFor(() => expect(window.location.search).toContain('attention=forecast_over_budget'), T);
    await waitFor(() => expect(within(t2).getAllByRole('row')).toHaveLength(2), T);
  });
});

describe('A subscription: the cost card of the Overview tab', () => {
  it('shows MTD, the forecast and the budget, and links to ?tab=cost', async () => {
    const user = userEvent.setup();
    await renderApp(`/clouds/azure/${SUB_PROD}`);
    const card = await screen.findByRole('group', { name: 'Cost this month' }, T);
    expect(card.textContent).toContain('Cost MTD€4,964');
    expect(card.textContent).toContain('forecast €14,817 · budget 93 %');
    const link = within(card).getByRole('link', { name: 'view' });
    expect(link.getAttribute('href')).toBe(`/clouds/azure/${SUB_PROD}?tab=cost`);
    await user.click(link);
    expect(await screen.findByRole('region', { name: 'Cost' }, T)).toBeTruthy();
    cleanup();
    await renderApp(`/clouds/azure/${SUB_LEGACY}`);
    const legacy = await screen.findByRole('group', { name: 'Cost this month' }, T);
    expect(legacy.textContent).toContain('Cost MTD—not read: assign Cost Management Reader');
  });
});

describe('Settings › Clouds: cost interval', () => {
  it('saves the cost interval with the collection, and shows its field error', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp('/settings/clouds');
    expect(await screen.findByText(/Cost from Cost Management every 360 minutes/, {}, T)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Change collection' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change collection' });
    const cost = within(dialog).getByLabelText('Cost interval (minutes)') as HTMLInputElement;
    expect(cost.value).toBe('360');
    await user.clear(cost);
    await user.type(cost, '30');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('From 60 to 1440 minutes.', {}, T)).toBeTruthy();
    expect(cost.getAttribute('aria-invalid')).toBe('true');
    await user.clear(cost);
    await user.type(cost, '720');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Change collection' })).toBeNull(), T);
    const put = fetchSpy.mock.calls.filter((c) => method(c) === 'PUT' && String(c[0]).includes('/clouds/settings')).pop()!;
    expect(bodyOf(put).cost_interval_minutes).toBe(720);
    expect(await screen.findByText(/Cost from Cost Management every 720 minutes/, {}, T)).toBeTruthy();
  });
});
