// Settings › Clouds (v0.10, SPEC §22.2–22.5, docs/design/settings-clouds.html): the Azure connection without any
// client secret, the write-only certificate, field errors, the Monitored box that asks before deleting a
// subscription's data, and the tab that only admins with scope all see.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { resetClouds, SUB_STAGING, TENANT_ID, tenantWithoutDomain } from '../mocks/clouds';
import { lastQueryClient, renderApp } from './renderApp';
import '../mocks/handlers';

const T = { timeout: 4000 };
const PEM = '-----BEGIN CERTIFICATE-----\nMIIBszCCARygAwIBAgIUZm9vYmFy\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYMATERIAL\n-----END PRIVATE KEY-----';

beforeEach(() => {
  resetClouds();
  localStorage.removeItem('olympos.mock.role');
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  localStorage.removeItem('olympos.mock.role');
});

describe('Settings › Clouds', () => {
  it('shows the connection, the roles to assign, the self-check and Graph not used; there is no client secret', async () => {
    await renderApp('/settings/clouds');
    const card = await screen.findByRole('region', { name: /Azure · tenant/ }, T);
    expect(within(card).getByText('contoso.onmicrosoft.com')).toBeTruthy();
    expect(within(card).getByText(/Connected · last check/)).toBeTruthy();
    // three identities, never a secret
    const radios = within(card).getAllByRole('radio');
    expect(radios.map((r) => r.closest('label')!.textContent!.trim())).toEqual(['Managed identity (recommended)', 'Service principal · certificate', 'Workload identity federation']);
    expect((within(card).getByRole('radio', { name: /Managed identity/ }) as HTMLInputElement).checked).toBe(true);
    expect(screen.queryByLabelText(/secret/i)).toBeNull();
    expect(screen.queryByText(/client secret/i)).toBeNull();
    expect(document.querySelector('input[type="password"]')).toBeNull();
    expect(within(card).getByText(/on each subscription, or once on a management group/)).toBeTruthy();
    expect(within(card).getByText('Not used. Role assignments show object IDs and principal type.')).toBeTruthy();
    // the write-capable role, in the card and in the banner
    expect(within(card).getByText('Contributor')).toBeTruthy();
    expect(screen.getByRole('note', { name: 'Write access' })).toBeTruthy();
    // one button per action, in the page header
    for (const name of ['Save', 'Check again', 'Disconnect']) expect(screen.getAllByRole('button', { name })).toHaveLength(1);
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
    // the subscriptions with the role matrix, and the notes
    const subs = screen.getByRole('table', { name: 'Subscriptions the identity reads' });
    expect(within(subs).getByText('Reader only')).toBeTruthy();
    expect(within(subs).getByText('Not monitored')).toBeTruthy();
    expect(within(subs).getAllByRole('img', { name: 'Security Reader: not assigned' }).length).toBe(2);
    // what the roles do, as Azure decides it: a part goes off only when Azure refuses its reads
    const foot = screen.getByText(/Olympos switches a part off for a subscription only when Azure refuses its reads \(403\)/);
    expect(foot.textContent).toContain('Security Reader for Defender, Cost Management Reader for cost');
    expect(foot.textContent).toContain('some tenants and offers allow those reads only with them');
    expect(screen.queryByText(/Defender data is skipped/)).toBeNull();
    expect(screen.getByText(/never calls/).textContent).toMatch(/listKeys.*listSecrets/);
    expect(await screen.findByText(/Inventory every 15 minutes, at most 50,000 resources per subscription/, {}, T)).toBeTruthy();
  });

  it('sends the certificate once, never shows it back, and shows the stored thumbprint', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp('/settings/clouds');
    const card = await screen.findByRole('region', { name: /Azure · tenant/ }, T);
    await user.click(within(card).getByRole('radio', { name: /Service principal · certificate/ }));
    const pem = within(card).getByLabelText('Certificate and private key (PEM)') as HTMLTextAreaElement;
    await user.click(pem);
    await user.paste(PEM);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    // another identity type: Olympos asks first, since the old identity's data goes
    const sw = await screen.findByRole('dialog', { name: 'Switch to another identity?' });
    await user.click(within(sw).getByRole('button', { name: 'Switch and delete the data' }));
    await waitFor(() => expect(fetchSpy.mock.calls.some((c) => (c[1] as RequestInit | undefined)?.method === 'PUT')).toBe(true), T);
    const put = fetchSpy.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === 'PUT')!;
    const body = JSON.parse(String((put[1] as RequestInit).body));
    expect(body).toEqual({ tenant_id: TENANT_ID, kind: 'certificate', client_id: '6c1e2d3f-4a5b-4c6d-8e7f-0a1b2c3d9a02', certificate_pem: PEM });
    // saved: the thumbprint and expiry, an empty box, and the key material nowhere on the page or in the caches
    const field = await screen.findByText(/Stored sealed · thumbprint/, {}, T);
    expect(field.textContent).toContain('3F2A9C0D7E61B4A85C2D19E07F3B6A4D9C8E1F20');
    expect((screen.getByLabelText('Certificate and private key (PEM)') as HTMLTextAreaElement).value).toBe('');
    expect(document.body.innerHTML).not.toContain('TOPSECRETKEYMATERIAL');
    expect(JSON.stringify(lastQueryClient!.getQueryCache().getAll().map((q) => q.state.data))).not.toContain('PRIVATE KEY');
    expect(JSON.stringify(lastQueryClient!.getMutationCache().getAll().map((m) => m.state.variables))).not.toContain('PRIVATE KEY');

    // saved again with the box left empty: the sealed certificate stays, nothing is sent for it, and the same
    // identity needs no confirmation
    fetchSpy.mockClear();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(screen.queryByRole('dialog', { name: 'Switch to another identity?' })).toBeNull();
    await waitFor(() => expect(fetchSpy.mock.calls.some((c) => (c[1] as RequestInit | undefined)?.method === 'PUT')).toBe(true), T);
    const again = JSON.parse(String((fetchSpy.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === 'PUT')![1] as RequestInit).body));
    expect(again.certificate_pem).toBeUndefined();
  });

  it('shows the field errors of a 422', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/clouds');
    const tenant = (await screen.findByLabelText('Tenant ID', {}, T)) as HTMLInputElement;
    await user.clear(tenant);
    await user.type(tenant, 'contoso');
    const client = screen.getByLabelText('Client ID') as HTMLInputElement;
    await user.clear(client);
    await user.type(client, '5d0c7a11-2f4e-4b8a-9c3d-0e6f1a2b3c4d');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await user.click(within(await screen.findByRole('dialog', { name: 'Switch to another identity?' })).getByRole('button', { name: 'Switch and delete the data' }));
    expect(await screen.findByText(/A tenant ID is a GUID/, {}, T)).toBeTruthy();
    expect(screen.getByText(/one of the server’s own identities/)).toBeTruthy();
    expect(tenant.getAttribute('aria-invalid')).toBe('true');
    expect(screen.getByText('Invalid connection.')).toBeTruthy();
  });

  it('warns before saving another client ID: every Clouds record of the old identity goes, acceptances included', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    const puts = () => fetchSpy.mock.calls.filter((c) => (c[1] as RequestInit | undefined)?.method === 'PUT');
    await renderApp('/settings/clouds');
    const client = (await screen.findByLabelText('Client ID', {}, T)) as HTMLInputElement;
    await user.clear(client);
    await user.type(client, '7e1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    const dialog = await screen.findByRole('dialog', { name: 'Switch to another identity?' });
    expect(dialog.textContent).toContain('deletes every Clouds record the current identity read');
    expect(dialog.textContent).toContain('accepted findings with their reasons');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(puts()).toHaveLength(0);
    expect(client.value).toBe('7e1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await user.click(within(await screen.findByRole('dialog', { name: 'Switch to another identity?' })).getByRole('button', { name: 'Switch and delete the data' }));
    await waitFor(() => expect(puts()).toHaveLength(1), T);
    expect(JSON.parse(String((puts()[0][1] as RequestInit).body)).client_id).toBe('7e1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b');
  });

  it('asks before unticking a subscription, and sends nothing when cancelled', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp('/settings/clouds');
    const box = (await screen.findByRole('checkbox', { name: 'Monitor contoso-staging' }, T)) as HTMLInputElement;
    expect(box.checked).toBe(true);
    const patched = () => fetchSpy.mock.calls.filter((c) => (c[1] as RequestInit | undefined)?.method === 'PATCH');
    await user.click(box);
    let dialog = await screen.findByRole('dialog', { name: 'Stop monitoring contoso-staging?' });
    expect(dialog.textContent).toMatch(/deletes its resources, AKS clusters, inventory runs, findings \(accepted ones too\), risky changes and cost now/);
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(patched()).toHaveLength(0);
    expect((screen.getByRole('checkbox', { name: 'Monitor contoso-staging' }) as HTMLInputElement).checked).toBe(true);

    await user.click(screen.getByRole('checkbox', { name: 'Monitor contoso-staging' }));
    dialog = await screen.findByRole('dialog', { name: 'Stop monitoring contoso-staging?' });
    await user.click(within(dialog).getByRole('button', { name: 'Stop monitoring' }));
    await waitFor(() => expect(patched()).toHaveLength(1), T);
    expect(String(patched()[0][0])).toContain(`/clouds/azure/subscriptions/${SUB_STAGING}`);
    expect(JSON.parse(String((patched()[0][1] as RequestInit).body))).toEqual({ monitored: false });
    await waitFor(() => expect((screen.getByRole('checkbox', { name: 'Monitor contoso-staging' }) as HTMLInputElement).checked).toBe(false), T);

    // ticking needs no confirmation
    await user.click(screen.getByRole('checkbox', { name: 'Monitor contoso-sandbox-ali' }));
    await waitFor(() => expect(patched()).toHaveLength(2), T);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('names the tenant by its display name when Azure returns no domain, else by its ID', async () => {
    tenantWithoutDomain('Contoso Ltd');
    await renderApp('/settings/clouds');
    let card = await screen.findByRole('region', { name: 'Azure · tenant Contoso Ltd' }, T);
    expect(within(card).queryByText('contoso.onmicrosoft.com')).toBeNull();
    cleanup();
    resetClouds();
    tenantWithoutDomain('');
    await renderApp('/settings/clouds');
    card = await screen.findByRole('region', { name: `Azure · tenant ${TENANT_ID}` }, T);
    expect(card).toBeTruthy();
  });

  it('disconnects only once the tenant ID is typed', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/clouds');
    await user.click(await screen.findByRole('button', { name: 'Disconnect' }, T));
    const dialog = await screen.findByRole('dialog', { name: 'Disconnect contoso.onmicrosoft.com?' });
    const confirm = within(dialog).getByRole('button', { name: 'Disconnect' }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    await user.type(within(dialog).getByLabelText(/Type the tenant ID/), TENANT_ID);
    expect(confirm.disabled).toBe(false);
    await user.click(confirm);
    expect(await screen.findByText('Not connected', {}, T)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Connect' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Check again' })).toBeNull();
    expect(screen.queryByRole('table', { name: 'Subscriptions the identity reads' })).toBeNull();
  });

  it('saves the posture and risky changes intervals with the collection, and shows their field errors', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp('/settings/clouds');
    expect(await screen.findByText(/Posture \(Olympos rules, Defender, Policy and Advisor\) every 60 minutes; risky changes from the Activity Log every 15 minutes/, {}, T)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Change collection' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change collection' });
    const posture = within(dialog).getByLabelText('Posture interval (minutes)') as HTMLInputElement;
    const changes = within(dialog).getByLabelText('Risky changes interval (minutes)') as HTMLInputElement;
    expect(posture.value).toBe('60');
    expect(changes.value).toBe('15');
    await user.clear(posture);
    await user.type(posture, '10');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('From 15 to 1440 minutes.', {}, T)).toBeTruthy();
    expect(posture.getAttribute('aria-invalid')).toBe('true');
    await user.clear(posture);
    await user.type(posture, '120');
    await user.clear(changes);
    await user.type(changes, '30');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Change collection' })).toBeNull(), T);
    const put = fetchSpy.mock.calls.filter((c) => (c[1] as RequestInit | undefined)?.method === 'PUT' && String(c[0]).includes('/clouds/settings')).pop()!;
    expect(JSON.parse(String((put[1] as RequestInit).body))).toEqual({ inventory_interval_minutes: 15, max_resources: 50000, posture_interval_minutes: 120, changes_interval_minutes: 30, cost_interval_minutes: 360 });
    expect(await screen.findByText(/every 120 minutes; risky changes from the Activity Log every 30 minutes/, {}, T)).toBeTruthy();
  });

  it('is not in the settings of a non-admin, and the page says so', async () => {
    localStorage.setItem('olympos.mock.role', 'operator');
    await renderApp('/settings/clouds');
    const side = await screen.findByRole('navigation', { name: 'Settings sections' }, T);
    expect(within(side).queryByRole('link', { name: 'Clouds' })).toBeNull();
    expect(within(side).getByRole('link', { name: 'Queues' })).toBeTruthy();
    expect(await screen.findByText(/Settings › Clouds \(admin with scope all\)/, {}, T)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
    cleanup();
    localStorage.removeItem('olympos.mock.role');
    await renderApp('/settings/queues');
    const adminSide = await screen.findByRole('navigation', { name: 'Settings sections' }, T);
    expect(within(adminSide).getByRole('link', { name: 'Clouds' }).getAttribute('href')).toBe('/settings/clouds');
  });
});
