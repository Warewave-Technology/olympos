// Clouds posture (v0.10, SPEC §22.7, docs/design/clouds-security.html, clouds-subscription.html, C2): the Security tab's
// findings with filters in the URL, acceptance for security-admin only, the Changes tab, the posture cards of the
// Overview tab (secure score "—" without Defender, the reason of a forbidden source) and the overview's posture
// columns and KPIs. The events link to ?tab=security and ?tab=changes.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { changesReadPartly, noPostureYet, resetClouds, SUB_LEGACY, SUB_PROD, SUB_STAGING } from '../mocks/clouds';
import { renderApp } from './renderApp';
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

const urls = (spy: { mock: { calls: unknown[][] } }, part: string): string[] => spy.mock.calls.map((c) => String(c[0])).filter((u) => u.includes(part));
const method = (c: unknown[]) => (c[1] as RequestInit | undefined)?.method ?? 'GET';

describe('Clouds overview posture', () => {
  it('shows the secure score or "—", findings high · medium · low, exposed, and the two KPIs', async () => {
    await renderApp('/clouds');
    const table = await screen.findByRole('table', { name: 'Azure subscriptions' }, T);
    const kpis = screen.getByRole('region', { name: 'Azure totals' });
    // exposed: prod 3 (not the resolved one), staging 1, legacy 1; high: prod 2 (not the accepted one), staging 2, legacy 1
    expect(kpis.textContent).toContain('Exposed to the internet5');
    expect(kpis.textContent).toContain('High findings5');

    const row = (name: string) => within(table).getByRole('link', { name }).closest('tr')!;
    // prod reads Defender: 31.5 of 58 points
    expect(within(row('contoso-prod-weu')).getByText('Defender')).toBeTruthy();
    expect(within(row('contoso-prod-weu')).getByText('54 %')).toBeTruthy();
    expect(within(row('contoso-prod-weu')).getByRole('img', { name: '2 high, 5 medium, 3 low' })).toBeTruthy();
    // legacy has no Security Reader: Olympos rules only, no secure score, and why
    const legacy = row('contoso-legacy');
    expect(within(legacy).getByText('Olympos rules only')).toBeTruthy();
    expect(within(legacy).getByTitle('No secure score: Defender not read: assign Security Reader').textContent).toBe('—');
    expect(within(legacy).getByRole('img', { name: '1 high, 1 medium, 1 low' })).toBeTruthy();
    expect(screen.getByText(/^Inventory \d+ min ago · security \d+ min ago · cost data up to \w+ \d+$/)).toBeTruthy();
  });

  it('filters by posture source from the URL', async () => {
    await renderApp('/clouds?posture=olympos');
    const table = await screen.findByRole('table', { name: 'Azure subscriptions' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2));
    expect(within(table).getByText('contoso-legacy')).toBeTruthy();
  });
});

describe('A subscription: posture on the Overview tab', () => {
  it('shows the secure score, open findings, exposed resources, risky changes in 7 days and the Defender plans', async () => {
    await renderApp(`/clouds/azure/${SUB_PROD}`);
    const stats = await screen.findByRole('region', { name: 'Posture' }, T);
    expect(stats.textContent).toContain('Secure score54 %');
    expect(stats.textContent).toContain('31.5 of 58 points · Defender');
    expect(stats.textContent).toContain('Open findings10');
    expect(within(stats).getByRole('img', { name: '2 high, 5 medium, 3 low' })).toBeTruthy();
    expect(stats.textContent).toContain('Exposed resources3');
    expect(stats.textContent).toContain('Risky changes · 7 d3');
    expect(within(stats).getAllByRole('link', { name: 'view' }).map((a) => a.getAttribute('href'))).toEqual([
      `/clouds/azure/${SUB_PROD}?tab=security`,
      `/clouds/azure/${SUB_PROD}?tab=cost`,
      `/clouds/azure/${SUB_PROD}?tab=changes&days=7`,
    ]);
    // every source read: no note
    expect(screen.queryByRole('note', { name: 'Posture sources' })).toBeNull();
    // the header says how many paid Defender plans are on
    expect(screen.getByRole('heading', { level: 1 }).textContent).toContain('Defender · 2 plans');
    const plans = screen.getByRole('list', { name: 'Defender plans' });
    expect(within(plans).getAllByRole('img', { name: 'On' })).toHaveLength(2);
    expect(within(plans).getByText(/Servers/).closest('li')!.querySelector('[aria-label="On"]')).toBeTruthy();
    expect(within(plans).getByText(/Key Vault/).closest('li')!.querySelector('[aria-label="Off"]')).toBeTruthy();
    // Azure's legacy plan names read like the others
    expect(within(plans).getByText(/Container registries \(deprecated\)/)).toBeTruthy();
    expect(within(plans).queryByText(/ContainerRegistry/)).toBeNull();
    // exposed to the internet: the open exposure findings
    const exposed = await screen.findByRole('table', { name: 'Exposed to the internet' }, T);
    await waitFor(() => expect(within(exposed).getAllByRole('row')).toHaveLength(4), T);
    expect(within(exposed).getByText('stdataexportsweu')).toBeTruthy();
    expect(within(exposed).queryByText('kv-shared-007')).toBeNull();
  });

  it('without Defender: secure score "—" with the reason, and which role to assign', async () => {
    await renderApp(`/clouds/azure/${SUB_LEGACY}`);
    const stats = await screen.findByRole('region', { name: 'Posture' }, T);
    expect(stats.textContent).toContain('Secure score—');
    expect(stats.textContent).toContain('Defender not read: assign Security Reader');
    const note = screen.getByRole('note', { name: 'Posture sources' });
    expect(note.textContent).toMatch(/Defender: not read\. .*assign Security Reader to Olympos’s Azure identity on this subscription/);
    expect(note.textContent).toContain('Olympos’s own rules still run');
    expect(screen.getByRole('heading', { level: 1 }).textContent).not.toContain('Defender');
    expect(screen.getByText(/Not read: the identity’s roles do not allow it\. Assign Security Reader/)).toBeTruthy();
  });

  it('a failed source shows the posture error', async () => {
    await renderApp(`/clouds/azure/${SUB_STAGING}`);
    const note = await screen.findByRole('note', { name: 'Posture sources' }, T);
    expect(note.textContent).toContain('Policy: the last read failed. Policy: the Resource Graph query failed (429 Too Many Requests)');
  });

  it('before the first posture run, the cards say so', async () => {
    noPostureYet(SUB_PROD);
    await renderApp(`/clouds/azure/${SUB_PROD}`);
    const stats = await screen.findByRole('region', { name: 'Posture' }, T);
    expect(stats.textContent).toContain('Secure score—after the first posture run');
    expect(stats.textContent).toContain('Risky changes · 7 d—not read yet');
    expect(await screen.findByText('Not checked yet', {}, T)).toBeTruthy();
  });
});

describe('A subscription: Security tab', () => {
  it('is linked as ?tab=security and lists the findings with sources, state and quick counts', async () => {
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security`);
    const tabs = await screen.findByRole('navigation', { name: 'Subscription sections' }, T);
    expect(within(tabs).getByRole('link', { name: 'Security' }).getAttribute('aria-current')).toBe('page');
    const table = await screen.findByRole('table', { name: 'Findings' }, T);
    // every unresolved finding, the accepted one included; high first
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(12), T);
    const rows = within(table).getAllByRole('row').slice(1);
    expect(within(rows[0]).getByText('High')).toBeTruthy();
    // the merged findings: three labels, and two
    const blob = within(table).getByText('stdataexportsweu').closest('tr')!;
    expect(within(blob).getAllByText(/^(Defender|Olympos|Policy)$/)).toHaveLength(3);
    expect(within(blob).getByText('azure.storage.public_blob_access')).toBeTruthy();
    expect(within(blob).getByText('New')).toBeTruthy();
    const nsg = within(table).getByText('nsg-network-002').closest('tr')!;
    expect(within(nsg).getAllByText(/^(Defender|Olympos)$/)).toHaveLength(2);
    // Advisor and Policy-only findings, with the source item as secondary text
    expect(within(table).getByText('advisor:7a6b1f2e-3c4d-4e5f-8a9b-0c1d2e3f4a5b')).toBeTruthy();
    expect(within(table).getByText('policy:key-vaults-should-have-deletion-protection-enabled')).toBeTruthy();
    // the accepted finding says until when
    expect(within(table).getByText(/^Accepted until /)).toBeTruthy();
    const quick = screen.getByRole('group', { name: 'Quick filters' });
    expect(within(quick).getAllByRole('button').map((b) => b.textContent)).toEqual(['Exposed to the internet · 3', 'New this week · 3', 'RBAC · 1', 'Accepted · 1']);
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
  });

  it('filters on the server with the state in the URL', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security`);
    const table = await screen.findByRole('table', { name: 'Findings' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(12), T);
    expect(urls(fetchSpy, '/findings')[0]).toMatch(/sort=severity/);
    expect(urls(fetchSpy, '/findings')[0]).toMatch(/per_page=50/);

    await user.click(screen.getByRole('button', { name: /^Exposed to the internet/ }));
    await waitFor(() => expect(window.location.search).toContain('quick=exposed'), T);
    await waitFor(() => expect(urls(fetchSpy, '/findings').some((u) => /quick=exposed/.test(u))).toBe(true), T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(4), T);
    expect(screen.getByRole('button', { name: /^Exposed to the internet/ }).getAttribute('aria-pressed')).toBe('true');

    await user.click(screen.getByRole('combobox', { name: 'Severity' }));
    await user.click(screen.getByRole('option', { name: 'High' }));
    await waitFor(() => expect(window.location.search).toContain('severity=high'), T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(3), T);

    // the URL alone restores the filter
    cleanup();
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security&source=advisor`);
    const t2 = await screen.findByRole('table', { name: 'Findings' }, T);
    await waitFor(() => expect(within(t2).getAllByRole('row')).toHaveLength(2), T);
    expect(within(t2).getByText('vm-jump-01')).toBeTruthy();
    cleanup();
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security&state=resolved`);
    const t3 = await screen.findByRole('table', { name: 'Findings' }, T);
    await waitFor(() => expect(within(t3).getAllByRole('row')).toHaveLength(3), T);
    expect(within(t3).getAllByText(/^Resolved /)).toHaveLength(2);
    cleanup();
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security&type=microsoft.resources/subscriptions`);
    const t4 = await screen.findByRole('table', { name: 'Findings' }, T);
    await waitFor(() => expect(within(t4).getAllByRole('row')).toHaveLength(3), T);
  });

  it('explains an empty filter without repeating a button', async () => {
    await renderApp(`/clouds/azure/${SUB_LEGACY}?tab=security&state=accepted`);
    expect(await screen.findByText('No accepted findings', {}, T)).toBeTruthy();
    expect(screen.getByText(/stays listed with its reason until its end date/)).toBeTruthy();
    cleanup();
    noPostureYet(SUB_PROD);
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security`);
    expect(await screen.findByText('No findings yet', {}, T)).toBeTruthy();
    expect(screen.getByText(/Posture runs every hour once the subscription is monitored/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^Accept .* on / })).toBeNull();
  });

  it('opens a finding with its remediation and acceptance', async () => {
    const user = userEvent.setup();
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security&state=accepted`);
    const table = await screen.findByRole('table', { name: 'Findings' }, T);
    await user.click(await within(table).findByRole('row', { name: /^Open Service principal is Owner or Contributor/ }, T));
    const dialog = await screen.findByRole('dialog', { name: 'Service principal is Owner or Contributor at subscription scope' });
    expect(dialog.textContent).toContain('Give the service principal a narrower role or a narrower scope.');
    expect(dialog.textContent).toContain('The CI deployer needs Contributor');
    expect(dialog.textContent).toContain('secops@contoso.com');
  });

  it('accepts a finding: the dialog, a field error from the server, then the row is accepted', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security&severity=low`);
    const table = await screen.findByRole('table', { name: 'Findings' }, T);
    await user.click(await within(table).findByRole('button', { name: 'Accept Managed disk is not attached on disk-shared-004' }, T));
    const dialog = await screen.findByRole('dialog', { name: 'Accept finding' });
    // 30 days by default
    const until = within(dialog).getByLabelText('Accepted until') as HTMLInputElement;
    const in30 = new Date(Date.now() + 30 * 864e5);
    expect(until.value).toBe(`${in30.getFullYear()}-${String(in30.getMonth() + 1).padStart(2, '0')}-${String(in30.getDate()).padStart(2, '0')}`);
    // too short: the server's field error shows under the reason
    await user.type(within(dialog).getByLabelText('Reason'), 'ok');
    await user.click(within(dialog).getByRole('button', { name: 'Accept' }));
    expect(await within(dialog).findByText('From 3 to 500 characters.', {}, T)).toBeTruthy();
    expect(within(dialog).getByLabelText('Reason').getAttribute('aria-invalid')).toBe('true');

    await user.type(within(dialog).getByLabelText('Reason'), ' — kept for the restore drill until it moves.');
    await user.click(within(dialog).getByRole('button', { name: 'Accept' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Accept finding' })).toBeNull(), T);
    const put = fetchSpy.mock.calls.filter((c) => method(c) === 'PUT' && String(c[0]).includes('/acceptance')).pop()!;
    const body = JSON.parse(String((put[1] as RequestInit).body));
    expect(body.reason).toBe('ok — kept for the restore drill until it moves.');
    expect(Date.parse(body.until) - Date.now()).toBeGreaterThan(29 * 864e5);
    const row = within(table).getByText('disk-shared-004').closest('tr')!;
    await waitFor(() => expect(within(row).getByText(/^Accepted until /)).toBeTruthy(), T);
    expect(within(row).getByRole('button', { name: /^Remove acceptance/ })).toBeTruthy();

    // and back
    await user.click(within(row).getByRole('button', { name: /^Remove acceptance/ }));
    await waitFor(() => expect(within(within(table).getByText('disk-shared-004').closest('tr')!).getByText('Open')).toBeTruthy(), T);
    expect(fetchSpy.mock.calls.some((c) => method(c) === 'DELETE' && String(c[0]).includes('/acceptance'))).toBe(true);
  });

  it('a viewer sees the findings without Accept or Remove acceptance', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security`);
    const table = await screen.findByRole('table', { name: 'Findings' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(12), T);
    expect(within(table).queryByRole('button', { name: /^Accept .* on / })).toBeNull();
    expect(within(table).queryByRole('button', { name: /^Remove acceptance/ })).toBeNull();
    expect(within(table).getByText(/^Accepted until /)).toBeTruthy();
  });

  it('security-admin may accept', async () => {
    localStorage.setItem('olympos.mock.role', 'security');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=security`);
    const table = await screen.findByRole('table', { name: 'Findings' }, T);
    expect(await within(table).findByRole('button', { name: 'Accept Managed disk is not attached on disk-shared-004' }, T)).toBeTruthy();
  });
});

describe('A subscription: Changes tab', () => {
  it('is linked as ?tab=changes and lists the risky changes, newest first', async () => {
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=changes`);
    const tabs = await screen.findByRole('navigation', { name: 'Subscription sections' }, T);
    expect(within(tabs).getByRole('link', { name: 'Changes' }).getAttribute('aria-current')).toBe('page');
    const table = await screen.findByRole('table', { name: 'Risky changes' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(8), T);
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['When', 'Change', 'Resource', 'By', 'Detail']);
    const rows = within(table).getAllByRole('row').slice(1);
    expect(within(rows[0]).getByText('NSG rule created or changed')).toBeTruthy();
    expect(within(rows[0]).getByText('ops-oncall@contoso.com')).toBeTruthy();
    expect(within(rows[1]).getByText('Public access opened')).toBeTruthy();
    expect(within(rows[1]).getByText('public network access enabled, anonymous blob access allowed')).toBeTruthy();
    // an app ID as Azure records it
    expect(within(rows[1]).getByText('1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e')).toBeTruthy();
  });

  it('filters by kind and days on the server, with the state in the URL', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=changes`);
    const table = await screen.findByRole('table', { name: 'Risky changes' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(8), T);
    await user.click(screen.getByRole('combobox', { name: 'Change' }));
    await user.click(screen.getByRole('option', { name: 'NSG rules' }));
    await waitFor(() => expect(window.location.search).toContain('kind=nsg_rule'), T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(3), T);
    await user.click(screen.getByRole('combobox', { name: 'When' }));
    await user.click(screen.getByRole('option', { name: 'last 7 days' }));
    await waitFor(() => expect(window.location.search).toContain('days=7'), T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2), T);
    expect(urls(fetchSpy, '/changes').some((u) => /kind=nsg_rule/.test(u) && /days=7/.test(u))).toBe(true);
    cleanup();
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=changes&kind=lock_deleted&days=7`);
    expect(await screen.findByText('No change matches', {}, T)).toBeTruthy();
  });

  it('explains when nothing has been read yet', async () => {
    noPostureYet(SUB_PROD);
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=changes`);
    expect(await screen.findByText('No risky changes read yet', {}, T)).toBeTruthy();
  });

  it('says which part of the window the last read did not reach', async () => {
    const msg = 'More changes than one run reads: not read yet: the Activity Log from 2026-12-20 10:02 UTC to 2026-12-20 10:15 UTC.';
    changesReadPartly(SUB_PROD, msg);
    await renderApp(`/clouds/azure/${SUB_PROD}?tab=changes`);
    const note = await screen.findByRole('note', { name: 'Risky changes read' }, T);
    expect(note.textContent).toContain('Some risky changes are not read yet.');
    expect(note.textContent).toContain(msg);
    expect(await screen.findByRole('table', { name: 'Risky changes' }, T)).toBeTruthy();
  });
});
