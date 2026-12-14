// One secret (docs/design/vaults-v2-secret.html): the header with the environment, who wrote the current version and
// the one edit button; the keys and the versions as client-paged data tables whose state lives in the URL under the
// prefixes k_ and v_; a path the API does not know is explained, without an edit button.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import { renderApp } from './renderApp';

afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.role');
  vi.restoreAllMocks();
});
const T = { timeout: 5000 };

const prod = db.vaults[0];
const where = `${prod.target.cluster_name} › ${prod.target.namespace} › ${prod.target.service}`;
/** kv/erp/payments: CR-0142 is open on it. */
const payments = db.secrets[prod.id].find((s) => s.path === 'erp/payments')!;
/** kv/platform/ci of the first vault: no open request (until the destroy test opens one). */
const ci = db.secrets[prod.id].find((s) => s.path === 'platform/ci')!;
/** kv/shared/smtp of the first vault: no open request; the refusal tests answer its create with a refusal. */
const smtp = db.secrets[prod.id].find((s) => s.path === 'shared/smtp')!;
const url = (s: { mount: string; path: string }, extra = '') => `/vaults/${prod.id}/secret?mount=${encodeURIComponent(s.mount)}&path=${encodeURIComponent(s.path)}${extra}`;
const rowOf = (table: HTMLElement, text: string) => within(table).getByText(text, { selector: 'td, td *' }).closest('tr')!;
const cells = (tr: HTMLElement) => within(tr).getAllByRole('cell');
/** The element whose whole text matches, not one of its ancestors (text split over links and <b>). */
const wholeText = (re: RegExp) => (_: string, el: Element | null) => !!el && re.test(el.textContent ?? '') && ![...el.children].some((c) => re.test(c.textContent ?? ''));

describe('a secret · keys and versions', () => {
  it('renders the header, the keys and the versions from the mock with the right labels', async () => {
    // a key Olympos never wrote that came with the imported version, one of unknown origin, and two closed versions
    Object.assign(payments.key_info[4], { version: null, changed_at: null, request_id: null, source: 'imported' });
    Object.assign(payments.key_info[5], { version: null, changed_at: null, request_id: null, source: 'unknown' });
    Object.assign(payments.versions[0], { state: 'destroyed', destroyed: true, deletion_time: '2026-03-01T00:00:00Z' });
    Object.assign(payments.versions[1], { state: 'soft_deleted', deletion_time: '2026-04-01T00:00:00Z' });
    await renderApp(url(payments));

    const keys = await screen.findByRole('table', { name: 'Keys' }, T);
    expect(screen.getByRole('heading', { level: 1, name: 'kv/erp/payments' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: where })).toHaveAttribute('href', `/vaults/${prod.id}`);
    expect(screen.getByText('Production')).toBeInTheDocument();
    expect(screen.getByText(/^HashiCorp Vault/)).toBeInTheDocument();
    expect(await screen.findByText(wholeText(/^6 keys · version v7 · written \w{3} \d{2} by CR-0139 \(Selin A\. → .+\)$/), {}, T)).toBeInTheDocument();

    for (const h of ['Key', 'Value', 'Version', 'Last changed', 'Request']) expect(within(keys).getByRole('columnheader', { name: new RegExp(`^${h}`) })).toBeInTheDocument();
    expect(within(keys).getAllByRole('row')).toHaveLength(payments.keys.length + 1);
    // values are dots, always
    expect(within(keys).getAllByRole('img', { name: 'Value hidden' })).toHaveLength(payments.keys.length);
    const pw = rowOf(keys, 'DB_PASSWORD');
    expect(cells(pw)[2]).toHaveTextContent(/^v7$/);
    expect(within(pw).getByRole('link', { name: 'CR-0139' })).toHaveAttribute('href', `/approvals/${db.changeRequests[3].id}`);
    const imported = cells(rowOf(keys, payments.keys[4]));
    expect(imported[2]).toHaveTextContent(/^—$/);
    expect(imported[3]).toHaveTextContent(/^—$/);
    expect(imported[4]).toHaveTextContent(/^imported$/);
    expect(cells(rowOf(keys, payments.keys[5]))[4]).toHaveTextContent(/^unknown$/);
    expect(document.body).not.toHaveTextContent('vnull');
    expect(screen.getByText(/values are never shown, not even to admins/)).toBeInTheDocument();
    for (const f of ['Changed', 'Version', 'Written by']) expect(within(keys.closest('section')!).getByRole('combobox', { name: f })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Changed in last request · 1$/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Not changed in 180 days · \d+$/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Imported, never changed · 1$/ })).toBeInTheDocument();

    const versions = screen.getByRole('table', { name: 'Versions' });
    for (const h of ['Version', 'Written', 'Request', 'Maker → approver', 'Keys changed', 'State']) expect(within(versions).getByRole('columnheader', { name: new RegExp(`^${h}`) })).toBeInTheDocument();
    expect(within(versions).getAllByRole('row')).toHaveLength(payments.versions.length + 1);
    const rows = within(versions).getAllByRole('row').slice(1);
    // newest first; the current one is tagged
    const v7 = cells(rows[0]);
    expect(v7[0]).toHaveTextContent(/^v7\s*current$/);
    expect(v7[2]).toHaveTextContent('CR-0139');
    expect(v7[3]).toHaveTextContent(/^Selin A\. → /);
    expect(v7[4]).toHaveTextContent(/^~ DB_PASSWORD$/);
    expect(v7[5]).toHaveTextContent(/^Kept$/);
    const v1 = cells(rows[rows.length - 1]);
    expect(v1[0]).toHaveTextContent(/^v1$/);
    expect(v1[3]).toHaveTextContent(/^imported$/);
    // keys_changed: null
    expect(v1[4]).toHaveTextContent(/^unknown$/);
    expect(v1[5]).toHaveTextContent(/^Destroyed$/);
    expect(cells(rows[rows.length - 2])[5]).toHaveTextContent(/^Soft-deleted$/);
    for (const f of ['Written by', 'State']) expect(within(versions.closest('section')!).getByRole('combobox', { name: f })).toBeInTheDocument();
  });

  it('shows the key operations of a version as ~ key, + key and − key', async () => {
    payments.versions[5].keys_changed = [
      { op: 'create', key: 'WEBHOOK_URL' },
      { op: 'delete', key: 'LEGACY_TOKEN' },
    ];
    await renderApp(url(payments));
    const versions = await screen.findByRole('table', { name: 'Versions' }, T);
    expect(cells(rowOf(versions, 'v6'))[4]).toHaveTextContent('+ WEBHOOK_URL − LEGACY_TOKEN');
  });

  it('an open request disables Change this secret and links to the request', async () => {
    await renderApp(url(payments));
    const btn = await screen.findByRole('button', { name: 'Change this secret' }, T);
    expect(btn).toBeDisabled();
    const open = db.changeRequests.find((c) => c.number === 'CR-0142')!;
    const link = await screen.findByRole('link', { name: 'CR-0142 is waiting for approval' }, T);
    expect(link).toHaveAttribute('href', `/approvals/${open.id}`);
  });

  it('without an open request, Change this secret opens the draft', async () => {
    const user = userEvent.setup();
    await renderApp(url(ci));
    const btn = await screen.findByRole('button', { name: 'Change this secret' }, T);
    expect(btn).toBeEnabled();
    expect(screen.queryByText(/is waiting for approval/)).not.toBeInTheDocument();
    await user.click(btn);
    expect(screen.getByRole('heading', { name: 'Change kv/platform/ci' })).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'Keys' })).not.toBeInTheDocument();
    // the step is React state only
    expect(window.location.search).not.toMatch(/step|edit/);
  });

  it('a mount without its trailing slash opens the same secret', async () => {
    await renderApp(`/vaults/${prod.id}/secret?mount=kv&path=${encodeURIComponent(ci.path)}`);
    expect(await screen.findByRole('heading', { level: 1, name: `kv/${ci.path}` }, T)).toBeInTheDocument();
    expect(await screen.findByRole('table', { name: 'Keys' }, T)).toBeInTheDocument();
  });

  it('a path the API answers 404 for is explained, with a link back to the vault and no edit button', async () => {
    await renderApp(url({ mount: 'kv/', path: 'erp/gone' }));
    expect(await screen.findByText(`This secret is not in the index of ${where}. It may have been deleted, or the index is older than it.`, { exact: false }, T)).toBeInTheDocument();
    const back = screen.getAllByRole('link').find((a) => a.getAttribute('href') === `/vaults/${prod.id}` && /back/i.test(a.textContent ?? ''));
    expect(back).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Change this secret' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Destroy old versions…' })).not.toBeInTheDocument();
  });

  it('a viewer sees no edit or destroy button', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    await renderApp(url(ci));
    await screen.findByRole('table', { name: 'Keys' }, T);
    expect(screen.getByRole('table', { name: 'Versions' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Change this secret' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Destroy old versions…' })).not.toBeInTheDocument();
  });

  it('keeps the k_ and v_ URL params separately', async () => {
    const user = userEvent.setup();
    await renderApp(url(payments));
    const keys = await screen.findByRole('table', { name: 'Keys' }, T);
    const versions = screen.getByRole('table', { name: 'Versions' });
    const firstVersion = () => cells(within(screen.getByRole('table', { name: 'Versions' })).getAllByRole('row')[1])[0].textContent;
    expect(firstVersion()).toMatch(/^v7/);

    // keys: sorted by key, ascending; a click turns it around and writes k_order only
    await user.click(within(keys).getByRole('button', { name: /^Key/ }));
    await waitFor(() => expect(window.location.search).toContain('k_order=desc'));
    expect(window.location.search).not.toMatch(/(^|&|\?)v_/);
    expect(firstVersion()).toMatch(/^v7/);
    const keyNames = () => within(screen.getByRole('table', { name: 'Keys' })).getAllByRole('row').slice(1).map((r) => cells(r)[0].textContent);
    expect(keyNames()).toEqual([...payments.keys].sort().reverse());

    // versions: newest first; a click on Version sorts ascending under v_
    await user.click(within(versions).getByRole('button', { name: /^Version/ }));
    await waitFor(() => expect(window.location.search).toContain('v_order=asc'));
    expect(window.location.search).toContain('k_order=desc');
    expect(firstVersion()).toMatch(/^v1/);
    expect(keyNames()).toEqual([...payments.keys].sort().reverse());

    // a key filter goes to k_q, the versions filter to v_q
    await user.type(screen.getByRole('searchbox', { name: 'Filter keys' }), 'DB_');
    await waitFor(() => expect(new URLSearchParams(window.location.search).get('k_q')).toBe('DB_'), T);
    expect(keyNames()).toEqual(['DB_PASSWORD', 'DB_HOST']);
    expect(new URLSearchParams(window.location.search).get('v_q')).toBeNull();
    expect(within(screen.getByRole('table', { name: 'Versions' })).getAllByRole('row')).toHaveLength(payments.versions.length + 1);
  });

  it('reads the k_ and v_ params from a shared link', async () => {
    await renderApp(url(payments, '&k_by=imported&v_state=kept&v_sort=version&v_order=asc'));
    const keys = await screen.findByRole('table', { name: 'Keys' }, T);
    const imported = payments.key_info.filter((k) => k.source === 'imported').map((k) => k.key);
    expect(within(keys).getAllByRole('row')).toHaveLength(imported.length + 1);
    expect(screen.getByRole('button', { name: /^Imported, never changed/ })).toHaveAttribute('aria-pressed', 'true');
    const versions = screen.getByRole('table', { name: 'Versions' });
    const states = within(versions).getAllByRole('row').slice(1).map((r) => cells(r)[5].textContent);
    expect(states.every((s) => s === 'Kept')).toBe(true);
    expect(cells(within(versions).getAllByRole('row')[1])[0].textContent).not.toMatch(/^v7/);
  });

  it('the Destroy old versions… dialog types the path to confirm and sends production_confirmed', async () => {
    const user = userEvent.setup();
    const spy = vi.spyOn(window, 'fetch');
    await renderApp(url(ci));
    await user.click(await screen.findByRole('button', { name: 'Destroy old versions…' }, T));
    const dialog = await screen.findByRole('dialog');
    const send = within(dialog).getByRole('button', { name: /^Request destroy/ });
    expect(send).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /Justification/ }), 'Old CI tokens leaked in a log (SEC-118).');
    await user.type(within(dialog).getByRole('textbox', { name: /Type the path to confirm/ }), 'kv/platform/ci');
    // production: the confirmation checkbox is required too
    expect(send).toBeDisabled();
    await user.click(within(dialog).getByRole('checkbox', { name: 'I am changing a production secret' }));
    expect(send).toBeEnabled();
    await user.click(send);
    // the dialog turns into the submitted note
    expect(await screen.findByText(/waits for a second person/, {}, T)).toBeInTheDocument();
    const call = (spy.mock.calls as [RequestInfo | URL, RequestInit?][]).find(([u, init]) => new URL(String(u), window.location.origin).pathname === '/api/v1/change-requests' && init?.method === 'POST')!;
    const body = JSON.parse(String(call[1]!.body));
    expect(body).toMatchObject({ vault_id: prod.id, production_confirmed: true, items: [{ mount: 'kv/', path: 'platform/ci', op: 'destroy_history' }] });
    expect(body.items).toHaveLength(1);
  });

  it('new=1 shows the new-secret header and the draft of a new secret only', async () => {
    await renderApp(`/vaults/${prod.id}/secret?mount=kv%2F&new=1`);
    expect(await screen.findByRole('heading', { level: 1, name: /New secret/ }, T)).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: 'Path' })).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'Keys' })).not.toBeInTheDocument();
  });

  it('Destroy old versions… is disabled while a request is open on the secret', async () => {
    await renderApp(url(payments));
    expect(await screen.findByRole('button', { name: 'Destroy old versions…' }, T)).toBeDisabled();
  });

  it('a destroy outside production sends no production_confirmed and asks for no checkbox', async () => {
    const user = userEvent.setup();
    const spy = vi.spyOn(window, 'fetch');
    const stg = db.vaults.find((v) => v.environment.label === 'Staging' && (db.secrets[v.id] ?? []).some((s) => s.path === 'shop/db'))!;
    const s = db.secrets[stg.id].find((x) => x.path === 'shop/db')!;
    await renderApp(`/vaults/${stg.id}/secret?mount=${encodeURIComponent(s.mount)}&path=${encodeURIComponent(s.path)}`);
    await user.click(await screen.findByRole('button', { name: 'Destroy old versions…' }, T));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).queryByRole('checkbox', { name: 'I am changing a production secret' })).not.toBeInTheDocument();
    await fillDestroy(user, dialog, `${s.mount}${s.path}`);
    await user.click(within(dialog).getByRole('button', { name: /^Request destroy/ }));
    expect(await screen.findByText(/waits for a second person/, {}, T)).toBeInTheDocument();
    const body = createBody(spy)!;
    expect(body.items).toEqual([expect.objectContaining({ op: 'destroy_history', path: 'shop/db' })]);
    expect(body).not.toHaveProperty('production_confirmed');
  });

  it('a 409 path_locked names the open request, links to it and refetches the secret', async () => {
    const user = userEvent.setup();
    const open = db.changeRequests.find((c) => c.number === 'CR-0142')!;
    const spy = refuseCreate(409, { error: 'Another change request is open on this secret', code: 'path_locked', open_request_id: open.id });
    await renderApp(url(smtp));
    await user.click(await screen.findByRole('button', { name: 'Destroy old versions…' }, T));
    const dialog = await screen.findByRole('dialog');
    await fillDestroy(user, dialog, 'kv/shared/smtp', true);
    const before = secretGets(spy);
    await user.click(within(dialog).getByRole('button', { name: /^Request destroy/ }));
    const alert = await within(dialog).findByRole('alert', {}, T);
    expect(alert).toHaveTextContent(`CR-${open.id.slice(0, 8)} is open on this secret.`);
    expect(within(alert).getByRole('link', { name: 'Open request' })).toHaveAttribute('href', `/approvals/${open.id}`);
    expect(alert).not.toHaveTextContent('Another change request is open on this secret');
    await waitFor(() => expect(secretGets(spy)).toBeGreaterThan(before), T);
  });

  it('a 409 base_version_moved says who changed it to which version and refetches the secret', async () => {
    const user = userEvent.setup();
    const spy = refuseCreate(409, { error: 'base version moved', code: 'base_version_moved', current_version: 4, changed_by: 'Selin A. → Mert K.' });
    await renderApp(url(smtp));
    await user.click(await screen.findByRole('button', { name: 'Destroy old versions…' }, T));
    const dialog = await screen.findByRole('dialog');
    await fillDestroy(user, dialog, 'kv/shared/smtp', true);
    const before = secretGets(spy);
    await user.click(within(dialog).getByRole('button', { name: /^Request destroy/ }));
    expect(await within(dialog).findByRole('alert', {}, T)).toHaveTextContent('Changed to v4 by Selin A. → Mert K., review your draft again');
    await waitFor(() => expect(secretGets(spy)).toBeGreaterThan(before), T);
  });
});

type User = ReturnType<typeof userEvent.setup>;
async function fillDestroy(user: User, dialog: HTMLElement, path: string, production = false) {
  // at least v1 (a two-version secret keeps v1 for rollback by default)
  const v1 = within(dialog).getByRole('checkbox', { name: 'Destroy v1' }) as HTMLInputElement;
  if (!v1.checked) await user.click(v1);
  await user.type(within(dialog).getByRole('textbox', { name: /Justification/ }), 'Old tokens leaked in a log (SEC-118).');
  await user.type(within(dialog).getByRole('textbox', { name: /Type the path to confirm/ }), path);
  if (production) await user.click(within(dialog).getByRole('checkbox', { name: 'I am changing a production secret' }));
}
type Calls = [RequestInfo | URL, RequestInit?][];
const pathOf = (u: RequestInfo | URL) => new URL(String(u), window.location.origin).pathname;
/** The body of the POST /change-requests the page sent. */
function createBody(spy: ReturnType<typeof vi.spyOn>) {
  const call = (spy.mock.calls as Calls).find(([u, init]) => pathOf(u) === '/api/v1/change-requests' && init?.method === 'POST');
  return call ? JSON.parse(String(call[1]!.body)) : undefined;
}
/** POST /change-requests answers with this refusal; every other call goes to the mock. */
function refuseCreate(status: number, body: unknown) {
  const mock = window.fetch.bind(window);
  return vi.spyOn(window, 'fetch').mockImplementation(async (input, init) => {
    if (pathOf(input as RequestInfo) === '/api/v1/change-requests' && init?.method === 'POST') return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    return mock(input, init);
  });
}
/** GET calls of the shared/smtp secret so far. */
const secretGets = (spy: ReturnType<typeof vi.spyOn>) => (spy.mock.calls as Calls).filter(([u, init]) => pathOf(u) === `/api/v1/vaults/${prod.id}/secrets/shared/smtp` && (init?.method ?? 'GET') === 'GET').length;
