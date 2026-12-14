// The approve page (docs/design/vaults-v2-approve.html): one change request at /approvals/$crId, with the target strip,
// who asked and why, what will be written, the comment, Reject and Approve and write to <environment>, and the side
// panel Checked now. A request the viewer cannot decide shows its state and the reason instead of the buttons.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ChangeRequest } from '../api/types';
import * as db from '../mocks/db';
import { lastQueryClient, renderApp } from './renderApp';

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});
afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.restoreAllMocks();
});
const T = { timeout: 5000 };

const asRole = (role: string) => localStorage.setItem('olympos.mock.role', role);
const byNumber = (n: string) => db.changeRequests.find((c) => c.number === n)!;
/** CR-0142: Selin replaces PSP_API_KEY of kv/erp/payments (production, v7); its new value equals the one of v4. */
const psp = byNumber('CR-0142');
/** CR-0141: Mert adds two keys and removes RUNNER_TOKEN of kv/platform/ci (production, v12). */
const ci = byNumber('CR-0141');
/** CR-0140: opened by the signed-in user. */
const own = byNumber('CR-0140');
/** CR-0139: applied three days ago. */
const applied = byNumber('CR-0139');

const noEnv = db.vaults.find((v) => v.target.cluster_name === 'onprem-factory-01' && v.target.service === 'vault' && v.status === 'configured')!;
const stg = db.vaults.find((v) => v.target.cluster_name === 'aks-weu-staging' && v.target.service === 'vault')!;

/** A pending request of Selin on the first secret of `vault`, replacing its first key; removed again after the test. */
const temps: string[] = [];
function tempRequest(vault: (typeof db.vaults)[number], extra: Partial<ChangeRequest> = {}): ChangeRequest {
  const s = db.secrets[vault.id][0];
  const c: ChangeRequest = {
    ...psp,
    id: db.uuid(),
    number: `CR-09${temps.length}${Math.floor(Math.random() * 10)}`,
    vault: { id: vault.id, name: `${vault.target.namespace}/${vault.target.service}`, cluster_name: vault.target.cluster_name, provider: vault.provider, version: vault.version },
    environment: vault.environment,
    mount: s.mount,
    path: s.path,
    reuse_warnings: undefined,
    items: [{ id: db.uuid(), mount: s.mount, path: s.path, key: s.keys[0], op: 'replace', base_version: s.current_version, versions: [], fingerprint: 'hm:aaaa·bbbb·cccc' }],
    events: [],
    ...extra,
  };
  db.changeRequests.push(c);
  temps.push(c.id);
  return c;
}
afterEach(() => {
  for (const id of temps.splice(0)) db.changeRequests.splice(db.changeRequests.findIndex((c) => c.id === id), 1);
});

const checked = () => screen.getByRole('complementary', { name: 'Checked now' });
const approveButton = () => screen.queryByRole('button', { name: /^Approve and write to/ });

type Calls = [RequestInfo | URL, RequestInit?][];
const pathOf = (u: RequestInfo | URL) => new URL(String(u), window.location.origin).pathname;
/** The bodies of the POSTs to `path` so far. */
function posts(spy: ReturnType<typeof vi.spyOn>, path: string) {
  return (spy.mock.calls as Calls).filter(([u, init]) => pathOf(u) === `/api/v1${path}` && init?.method === 'POST').map(([, init]) => (init?.body ? JSON.parse(String(init.body)) : undefined));
}
/** POSTs to `path` answer with `body`; every other call goes to the mock. */
function answer(path: string, status: number, body: unknown) {
  const mock = window.fetch.bind(window);
  return vi.spyOn(window, 'fetch').mockImplementation(async (input, init) => {
    if (pathOf(input as RequestInfo) === `/api/v1${path}` && init?.method === 'POST') return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    return mock(input, init);
  });
}

describe('the approve page', () => {
  it('shows an approver the request, the checks and the two buttons', async () => {
    asRole('approver');
    await renderApp(`/approvals/${psp.id}`);
    const h1 = await screen.findByRole('heading', { level: 1, name: 'Change 1 key in kv/erp/payments' }, T);
    const crumbs = screen.getByRole('navigation', { name: 'Breadcrumb' });
    expect(within(crumbs).getByRole('link', { name: 'Approvals' })).toHaveAttribute('href', '/approvals');
    expect(crumbs).toHaveTextContent('Approvals / CR-0142');
    const head = h1.closest('header')!;
    expect(within(head).getByText('Waiting for you')).toBeInTheDocument();
    expect(head).toHaveTextContent(/expires in \d+ h \d+ min/);
    // the target strip
    expect(screen.getByText('Production')).toBeInTheDocument();
    expect(screen.getByText(/oke-fra-erp › .+ › vault/)).toBeInTheDocument();
    expect(screen.getByText('based on', { exact: false })).toHaveTextContent('based on v7');
    // who and why
    expect(screen.getByText('Requested by')).toBeInTheDocument();
    expect(screen.getByText(/selin@contoso\.com/)).toBeInTheDocument();
    expect(screen.getByText(psp.justification)).toBeInTheDocument();
    // what will be written: the fingerprint, then the keys the request leaves alone (6 keys, 1 replaced)
    expect(screen.getByRole('heading', { name: 'What will be written' })).toBeInTheDocument();
    const diff = screen.getByRole('table', { name: 'What will be written' });
    const row = within(diff).getByText('PSP_API_KEY').closest('tr')!;
    expect(row).toHaveTextContent('Replace');
    expect(row).toHaveTextContent('hm:51d0·8a2e·c7f9');
    expect(await within(diff).findByText('5 other keys', {}, T)).toBeInTheDocument();
    expect(screen.getByText('Approving writes it as one new version (v8), only if the secret is still at v7. If it changed, nothing is written and the request closes.')).toBeInTheDocument();
    // the comment and the buttons
    expect(screen.getByLabelText(/^Comment/)).toHaveAttribute('placeholder', 'Optional note for the audit trail');
    expect(screen.getByText('· required to reject')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reject' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Approve and write to production' })).toBeEnabled();
    // checked now
    const side = checked();
    expect(await within(side).findByText('Secret is still at v7', {}, T)).toBeInTheDocument();
    expect(within(side).getByText('You did not open this request')).toBeInTheDocument();
    expect(within(side).getByText('You are vault-approver on oke-fra-erp')).toBeInTheDocument();
    expect(within(side).getByText('The new value of PSP_API_KEY equals a value written in v4')).toBeInTheDocument();
    expect(within(side).getByText('Do not quote the version to the maker.')).toBeInTheDocument();
    expect(within(side).queryByText(/^Removing/)).toBeNull();
  });

  it('names the environment on the primary button: production for Production and No env, staging for Staging', async () => {
    asRole('approver');
    const a = tempRequest(noEnv);
    await renderApp(`/approvals/${a.id}`);
    expect(await screen.findByRole('button', { name: 'Approve and write to production' }, T)).toBeEnabled();
    expect(screen.getByText('No env')).toHaveAttribute('title', 'No env label: treated as production');
    cleanup();

    const b = tempRequest(stg);
    await renderApp(`/approvals/${b.id}`);
    expect(await screen.findByRole('button', { name: 'Approve and write to staging' }, T)).toBeEnabled();
  });

  it('warns about every removed key', async () => {
    asRole('approver');
    await renderApp(`/approvals/${ci.id}`);
    await screen.findByRole('heading', { level: 1, name: 'Change 3 keys in kv/platform/ci' }, T);
    const side = checked();
    expect(within(side).getByText('Removing')).toHaveTextContent('Removing RUNNER_TOKEN');
    expect(within(side).getByText('Apps that still read this key will break. v12 keeps it, so rolling back is one more request.')).toBeInTheDocument();
    expect(within(side).queryByText(/equals a value written/)).toBeNull();
    expect(await within(side).findByText('Secret is still at v12', {}, T)).toBeInTheDocument();
    expect(screen.getByText('Approving writes all three as one new version (v13), only if the secret is still at v12. If it changed, nothing is written and the request closes.')).toBeInTheDocument();
    const diff = screen.getByRole('table', { name: 'What will be written' });
    expect(within(diff).getByText('RUNNER_TOKEN').closest('tr')).toHaveTextContent('Remove');
    expect(await within(diff).findByText('1 other key', {}, T)).toBeInTheDocument();
  });

  it('flags a secret that moved past the base version', async () => {
    asRole('approver');
    const s = db.secrets[noEnv.id][0];
    const moved = tempRequest(noEnv, { items: [{ id: db.uuid(), mount: s.mount, path: s.path, key: s.keys[0], op: 'replace', base_version: s.current_version - 1, versions: [], fingerprint: 'hm:aaaa·bbbb·cccc' }] });
    await renderApp(`/approvals/${moved.id}`);
    const side = await screen.findByRole('complementary', { name: 'Checked now' }, T);
    expect(await within(side).findByText(`Secret is now at v${s.current_version}`, {}, T)).toBeInTheDocument();
    expect(within(side).getByText(`It was at v${s.current_version - 1} when the request was opened. Approving writes nothing and the request closes.`)).toBeInTheDocument();
    expect(within(side).queryByText(/^Secret is still at/)).toBeNull();
  });

  it('shows the maker of a request the reason, not the buttons', async () => {
    await renderApp(`/approvals/${own.id}`);
    await screen.findByRole('heading', { level: 1, name: 'Change 1 key in kv/erp/integrations' }, T);
    // the reason once: the side panel says it while the request is pending
    expect(screen.queryByText('You opened this request. Another approver must decide.')).toBeNull();
    expect(approveButton()).toBeNull();
    expect(screen.queryByRole('button', { name: 'Reject' })).toBeNull();
    expect(screen.queryByLabelText(/^Comment/)).toBeNull();
    expect(screen.queryByText('Waiting for you')).toBeNull();
    expect(within(checked()).getByText('You opened this request')).toBeInTheDocument();
  });

  it('tells a viewer who cannot decide why once, and why the fingerprints are blank', async () => {
    asRole('viewer');
    await renderApp(`/approvals/${psp.id}`);
    await screen.findByRole('heading', { level: 1, name: 'Change 1 key in kv/erp/payments' }, T);
    expect(approveButton()).toBeNull();
    const reason = 'Your role does not allow approving change requests on this vault';
    expect(screen.getAllByText(reason)).toHaveLength(1);
    expect(within(checked()).getByText(reason)).toBeInTheDocument();
    const row = within(screen.getByRole('table', { name: 'What will be written' })).getByText('PSP_API_KEY').closest('tr')!;
    expect(row).toHaveTextContent('—');
    expect(screen.getByText('Fingerprints are shown to the maker and the approvers while the request is open.')).toBeInTheDocument();
  });

  it('says both for a request that writes two keys', async () => {
    asRole('approver');
    const s = db.secrets[stg.id][0];
    const two = tempRequest(stg, {
      items: s.keys.slice(0, 2).map((key) => ({ id: db.uuid(), mount: s.mount, path: s.path, key, op: 'replace' as const, base_version: s.current_version, versions: [], fingerprint: 'hm:aaaa·bbbb·cccc' })),
    });
    await renderApp(`/approvals/${two.id}`);
    expect(
      await screen.findByText(`Approving writes both as one new version (v${s.current_version + 1}), only if the secret is still at v${s.current_version}. If it changed, nothing is written and the request closes.`, {}, T),
    ).toBeInTheDocument();
    expect(screen.queryByText(/all two/)).toBeNull();
    expect(screen.queryByText(/Fingerprints are shown to the maker/)).toBeNull();
  });

  it('shows an applied request with its state and no buttons', async () => {
    asRole('approver');
    await renderApp(`/approvals/${applied.id}`);
    const h1 = await screen.findByRole('heading', { level: 1, name: 'Change 1 key in kv/erp/payments' }, T);
    expect(within(h1.closest('header')!).getByText('Applied')).toBeInTheDocument();
    expect(screen.getByText('This request is applied')).toBeInTheDocument();
    expect(approveButton()).toBeNull();
    expect(screen.queryByRole('button', { name: 'Reject' })).toBeNull();
    expect(screen.queryByRole('complementary', { name: 'Checked now' })).toBeNull();
    expect(screen.queryByText(/expires in/)).toBeNull();
    expect(screen.getByText(applied.decision_comment)).toBeInTheDocument();
  });

  it('blocks Reject without a comment, then rejects with one', async () => {
    asRole('approver');
    const c = tempRequest(stg);
    const user = userEvent.setup();
    await renderApp(`/approvals/${c.id}`);
    const reject = await screen.findByRole('button', { name: 'Reject' }, T);
    const spy = vi.spyOn(window, 'fetch');
    await user.click(reject);
    expect(screen.getByText('Explain why you reject the request.')).toBeInTheDocument();
    expect(screen.getByLabelText(/^Comment/)).toHaveAttribute('aria-invalid', 'true');
    expect(posts(spy, `/change-requests/${c.id}/reject`)).toHaveLength(0);

    await user.type(screen.getByLabelText(/^Comment/), 'Wrong key, see OPS-1300');
    await user.click(screen.getByRole('button', { name: 'Reject' }));
    const h1 = screen.getByRole('heading', { level: 1 });
    await waitFor(() => expect(within(h1.closest('header')!).getByText('Rejected')).toBeInTheDocument(), T);
    expect(posts(spy, `/change-requests/${c.id}/reject`)).toEqual([{ comment: 'Wrong key, see OPS-1300' }]);
    expect(screen.queryByRole('button', { name: 'Reject' })).toBeNull();
  });

  it('keeps a typed comment when a refetch of the request fails', async () => {
    asRole('approver');
    const c = tempRequest(stg);
    const user = userEvent.setup();
    await renderApp(`/approvals/${c.id}`);
    await user.type(await screen.findByLabelText(/^Comment/, {}, T), 'Checked with the maker');
    const mock = window.fetch.bind(window);
    vi.spyOn(window, 'fetch').mockImplementation(async (input, init) =>
      pathOf(input as RequestInfo) === `/api/v1/change-requests/${c.id}` ? new Response('{"error":"down"}', { status: 500, headers: { 'Content-Type': 'application/json' } }) : mock(input, init),
    );
    await lastQueryClient!.invalidateQueries({ queryKey: ['change-requests', c.id] });
    await waitFor(() => expect(lastQueryClient!.getQueryState(['change-requests', c.id])?.status).toBe('error'));
    expect(screen.getByLabelText(/^Comment/)).toHaveValue('Checked with the maker');
    expect(screen.getByRole('button', { name: 'Approve and write to staging' })).toBeEnabled();
  });

  it('approves and shows the applied state', async () => {
    asRole('approver');
    const c = tempRequest(stg);
    const user = userEvent.setup();
    await renderApp(`/approvals/${c.id}`);
    const approve = await screen.findByRole('button', { name: 'Approve and write to staging' }, T);
    const spy = vi.spyOn(window, 'fetch');
    await user.click(approve);
    const h1 = screen.getByRole('heading', { level: 1 });
    await waitFor(() => expect(within(h1.closest('header')!).getByText('Applied')).toBeInTheDocument(), T);
    expect(posts(spy, `/change-requests/${c.id}/approve`)).toEqual([{ comment: '' }]);
    expect(approveButton()).toBeNull();
  });

  it('shows the failure text of a conflict', async () => {
    asRole('approver');
    const c = tempRequest(stg);
    const user = userEvent.setup();
    await renderApp(`/approvals/${c.id}`);
    const approve = await screen.findByRole('button', { name: 'Approve and write to staging' }, T);
    const failure = 'The secret changed to v5 since this request was opened; nothing was written';
    answer(`/change-requests/${c.id}/approve`, 200, { ...c, status: 'failed', failure_code: 'conflict', failure, can_approve: false, approve_disabled_reason: 'This request is failed', can_cancel: false });
    await user.click(approve);
    expect(await screen.findByText(failure, {}, T)).toBeInTheDocument();
    expect(within(screen.getByRole('heading', { level: 1 }).closest('header')!).getByText('Apply failed')).toBeInTheDocument();
    expect(approveButton()).toBeNull();
  });

  it('says nothing was decided when the vault cannot be reached', async () => {
    asRole('approver');
    const c = tempRequest(stg);
    const user = userEvent.setup();
    await renderApp(`/approvals/${c.id}`);
    const approve = await screen.findByRole('button', { name: 'Approve and write to staging' }, T);
    answer(`/change-requests/${c.id}/approve`, 503, { code: 'vault_unreachable', error: 'vault unreachable' });
    await user.click(approve);
    expect(await screen.findByText('Olympos cannot reach this vault right now. Nothing was decided or written; try again in a moment.', {}, T)).toBeInTheDocument();
    expect(approveButton()).toBeEnabled();
  });
});

describe('Approvals list', () => {
  it('links a change request to its page', async () => {
    asRole('approver');
    await renderApp('/approvals?view=all');
    const list = await screen.findByRole('complementary', { name: 'Requests' }, T);
    const link = await within(list).findByRole('link', { name: /CR-0142/ }, T);
    expect(link).toHaveAttribute('href', `/approvals/${psp.id}`);
  });

  it('opens an old ?cr= link on the request page', async () => {
    asRole('approver');
    await renderApp(`/approvals?view=all&cr=${psp.id}`);
    await screen.findByRole('heading', { level: 1, name: 'Change 1 key in kv/erp/payments' }, T);
    expect(window.location.pathname).toBe(`/approvals/${psp.id}`);
  });
});
