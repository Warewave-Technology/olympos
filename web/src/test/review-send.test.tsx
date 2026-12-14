// Review, send and submitted (docs/design/vaults-v2-review.html, vaults-v2-submitted.html): the review runs the
// server's checks on the draft (POST /change-requests/preflight), shows the fingerprints and the five checks, asks
// why and, for production, the confirmation; Send for approval opens the one request; a coded refusal keeps the
// draft or returns to it; after 201 the values are gone and the secret is shown locked, with Withdraw.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import { dateTime } from '../lib/format';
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
const SECRET = 'correct-horse-battery';
const WHY = 'Quarterly rotation, OPS-1234';

const prod = db.vaults[0];
/** kv/platform/ci of the first (production) vault: GHCR_TOKEN and COSIGN_KEY at v3, no open request. */
const ci = db.secrets[prod.id].find((s) => s.path === 'platform/ci')!;
/** kv/shared/smtp of the first vault, no open request. */
const smtp = db.secrets[prod.id].find((s) => s.path === 'shared/smtp')!;
/** A second production vault; the refusal tests answer its create with a refusal. */
const fra = db.vaults.find((v) => v.target.cluster_name === 'eks-fra-data' && v.target.service === 'vault')!;
const registry = db.secrets[fra.id].find((s) => s.path === 'platform/registry')!;
const billing = db.secrets[fra.id].find((s) => s.path === 'apps/billing/db')!;
/** A staging vault: no production confirmation. */
const stg = db.vaults.find((v) => v.target.cluster_name === 'aks-weu-staging' && v.target.service === 'vault')!;
const shopApi = db.secrets[stg.id].find((s) => s.path === 'shop/api')!;
const shopDb = db.secrets[stg.id].find((s) => s.path === 'shop/db')!;
const nobody = db.noApproversVault;
const lonely = db.secrets[nobody.id][0];

type Secret = { mount: string; path: string; keys: string[] };
const url = (vaultId: string, s: Secret) => `/vaults/${vaultId}/secret?mount=${encodeURIComponent(s.mount)}&path=${encodeURIComponent(s.path)}`;
const unchanged = () => screen.getByRole('list', { name: 'Unchanged keys' });

type Spy = ReturnType<typeof vi.spyOn>;
/**
 * Opens the draft of `s`, replaces `key` with `value` and goes to the review. `arm` spies on fetch once the page is
 * rendered (the first render installs the mock API over window.fetch).
 */
async function review(vaultId: string, s: Secret, { key = s.keys[0], value = SECRET, arm = spyFetch }: { key?: string; value?: string; arm?: () => Spy } = {}) {
  const user = userEvent.setup();
  await renderApp(url(vaultId, s));
  const spy = arm();
  await user.click(await screen.findByRole('button', { name: 'Change this secret' }, T));
  await user.click(within(unchanged()).getByRole('button', { name: `Replace ${key}` }));
  await user.type(screen.getByLabelText(`New value of ${key}`), value);
  await user.type(screen.getByLabelText(`Confirm ${key}`), value);
  await user.click(screen.getByRole('button', { name: 'Review 1 change' }));
  await screen.findByRole('heading', { name: 'Review: 1 change in one request' }, T);
  return { user, spy };
}
const checks = () => screen.getByRole('complementary', { name: 'Checked before sending' });
const send = () => screen.getByRole('button', { name: 'Send for approval' });
const why = () => screen.getByRole('textbox', { name: /^Why/ });

type Calls = [RequestInfo | URL, RequestInit?][];
const pathOf = (u: RequestInfo | URL) => new URL(String(u), window.location.origin).pathname;
const spyFetch = () => vi.spyOn(window, 'fetch');
/** The bodies of the POSTs to `path` so far. */
function bodies(spy: Spy, path: string) {
  return (spy.mock.calls as Calls).filter(([u, init]) => pathOf(u) === `/api/v1${path}` && init?.method === 'POST').map(([, init]) => (init?.body ? JSON.parse(String(init.body)) : undefined));
}
/** POSTs to `path` answer with this refusal; every other call goes to the mock. */
function refuse(path: string, status: number, body: unknown) {
  const mock = window.fetch.bind(window);
  return vi.spyOn(window, 'fetch').mockImplementation(async (input, init) => {
    if (pathOf(input as RequestInfo) === `/api/v1${path}` && init?.method === 'POST') return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    return mock(input, init);
  });
}

describe('the review of a draft', () => {
  it('shows the preflight fingerprints and the five checks', async () => {
    const { spy } = await review(prod.id, ci, { key: 'GHCR_TOKEN' });
    // the checks ran on the items, without a justification
    const pre = bodies(spy, '/change-requests/preflight');
    expect(pre).toHaveLength(1);
    expect(pre[0]).toEqual({ vault_id: prod.id, items: [{ mount: 'kv/', path: 'platform/ci', key: 'GHCR_TOKEN', op: 'replace', value: SECRET, base_version: 3 }] });
    expect(bodies(spy, '/change-requests')).toHaveLength(0);

    // the target strip says where, on which version
    expect(screen.getByText(/based on/)).toHaveTextContent('based on v3');
    const table = screen.getByRole('table', { name: 'Changes' });
    const rows = within(table).getAllByRole('row');
    expect(rows.map((r) => within(r).queryAllByRole('columnheader').map((c) => c.textContent))[0]).toEqual(['', 'Key', 'Change', 'New value fingerprint']);
    await waitFor(() => expect(rows[1]).toHaveTextContent(db.fingerprint(SECRET)));
    expect(rows[1]).toHaveTextContent('~');
    expect(rows[1]).toHaveTextContent('GHCR_TOKEN');
    expect(rows[1]).toHaveTextContent('Replace');
    expect(rows[2]).toHaveTextContent('1 other key');
    expect(rows[2]).toHaveTextContent('Unchanged');
    expect(screen.getByText('A fingerprint is a keyed hash of the value. Only it is kept after you send; the approver compares it with you over a separate channel if needed.')).toBeInTheDocument();

    const side = checks();
    expect(within(side).getByRole('heading', { name: 'Checked before sending' })).toBeInTheDocument();
    expect(within(side).getByText('Secret is still at v3')).toBeInTheDocument();
    expect(within(side).getByText('Nobody changed it since you opened the draft.')).toBeInTheDocument();
    expect(within(side).getByText('No other open request on this secret')).toBeInTheDocument();
    expect(within(side).getByText('One request per secret at a time, so approvals never collide.')).toBeInTheDocument();
    expect(within(side).getByText('2 people can approve')).toBeInTheDocument();
    expect(within(side).getByText(`Mert K., Selin A. · vault-approver on ${prod.target.cluster_name}. You cannot approve your own request.`)).toBeInTheDocument();
    expect(within(side).getByText('New values are not old ones')).toBeInTheDocument();
    expect(within(side).getByText('No fingerprint matches a value Olympos wrote on these keys before.')).toBeInTheDocument();
    expect(within(side).getByText(/^Expires at .* if nobody decides$/)).toBeInTheDocument();
    expect(within(side).getByText('You and the approvers are notified 12 h before.')).toBeInTheDocument();
    expect(within(side).queryByRole('checkbox', { name: 'I know, use it anyway' })).not.toBeInTheDocument();
    // why is required: Send stays disabled
    expect(send()).toBeDisabled();
    // the value is not in the page, the URL or the query cache
    expect(document.documentElement.outerHTML).not.toContain(SECRET);
    expect(decodeURIComponent(window.location.href)).not.toContain(SECRET);
    expect(JSON.stringify(lastQueryClient!.getQueryCache().getAll().map((q) => q.state.data))).not.toContain(SECRET);
    expect(JSON.stringify(lastQueryClient!.getMutationCache().getAll().map((m) => m.state.variables))).not.toContain(SECRET);
  });

  it('a prod secret disables Send until the checkbox is ticked, and the body carries production_confirmed: true', async () => {
    const { user, spy } = await review(prod.id, smtp);
    const box = screen.getByRole('checkbox', { name: 'I am changing a production secret' });
    await user.type(why(), WHY);
    await waitFor(() => expect(within(checks()).getByText('Secret is still at v2')).toBeInTheDocument());
    expect(send()).toBeDisabled();
    await user.click(box);
    expect(send()).toBeEnabled();
    // a short why disables it again
    await user.clear(why());
    await user.type(why(), 'too short');
    expect(send()).toBeDisabled();
    await user.clear(why());
    await user.type(why(), WHY);
    await user.click(send());
    await screen.findByText(/is waiting for approval · sent just now by you/, {}, T);
    const [body] = bodies(spy, '/change-requests');
    expect(body).toEqual({
      vault_id: prod.id,
      justification: WHY,
      items: [{ mount: 'kv/', path: 'shared/smtp', key: smtp.keys[0], op: 'replace', value: SECRET, base_version: 2 }],
      production_confirmed: true,
    });
  });

  it('a reuse check needs the acknowledgement', async () => {
    const { user, spy } = await review(prod.id, ci, { key: 'GHCR_TOKEN', value: db.REUSED_VALUE });
    const ack = await within(checks()).findByRole('checkbox', { name: 'I know, use it anyway' }, T);
    expect(within(checks()).getByText('The new value of GHCR_TOKEN is a value you wrote here before')).toBeInTheDocument();
    await user.type(why(), WHY);
    await user.click(screen.getByRole('checkbox', { name: 'I am changing a production secret' }));
    expect(send()).toBeDisabled();
    await user.click(ack);
    expect(send()).toBeEnabled();
    await user.click(send());
    await screen.findByText(/is waiting for approval · sent just now by you/, {}, T);
    expect(bodies(spy, '/change-requests')[0]).toMatchObject({ production_confirmed: true, reuse_acknowledged: true });
  });

  it('nobody to approve: the check carries the server text and Send stays disabled', async () => {
    const { user } = await review(nobody.id, lonely);
    expect(await within(checks()).findByText("Nobody else can approve this request. An admin can grant vault-approver on this vault's cluster.", {}, T)).toBeInTheDocument();
    await user.type(why(), WHY);
    await user.click(screen.getByRole('checkbox', { name: 'I am changing a production secret' }));
    expect(send()).toBeDisabled();
  });

  it('a 429 from the checks says so, keeps Send disabled and can check again', async () => {
    const { user } = await review(fra.id, registry, { arm: () => refuse('/change-requests/preflight', 429, { error: 'rate limited', code: 'rate_limited' }) });
    expect(await screen.findByText('Too many checks in a minute; try again in a few seconds.', {}, T)).toBeInTheDocument();
    await user.type(why(), WHY);
    await user.click(screen.getByRole('checkbox', { name: 'I am changing a production secret' }));
    expect(send()).toBeDisabled();
    vi.restoreAllMocks();
    await user.click(screen.getByRole('button', { name: 'Check again' }));
    await waitFor(() => expect(within(checks()).getByText(`Secret is still at v${registry.current_version}`)).toBeInTheDocument(), T);
    expect(send()).toBeEnabled();
  });

  it('a 409 path_locked from create shows CR-… is open on this secret with a link and keeps the draft', async () => {
    const open = db.changeRequests.find((c) => c.number === 'CR-0142')!;
    const { user } = await review(fra.id, registry, { arm: () => refuse('/change-requests', 409, { error: 'Another change request is open on this secret', code: 'path_locked', open_request_id: open.id }) });
    await user.type(why(), WHY);
    await user.click(screen.getByRole('checkbox', { name: 'I am changing a production secret' }));
    await waitFor(() => expect(send()).toBeEnabled(), T);
    await user.click(send());
    const alert = await screen.findByRole('alert', {}, T);
    expect(alert).toHaveTextContent(`CR-${open.id.slice(0, 8)} is open on this secret.`);
    expect(within(alert).getByRole('link', { name: 'Open request' })).toHaveAttribute('href', `/approvals/${open.id}`);
    // still the review, with the draft behind it
    expect(screen.getByRole('heading', { name: 'Review: 1 change in one request' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '← Back to the draft' }));
    expect(screen.getByLabelText(`New value of ${registry.keys[0]}`)).toHaveValue(SECRET);
    expect(screen.getByLabelText(`Confirm ${registry.keys[0]}`)).toHaveValue(SECRET);
  });

  it('a 409 base_version_moved returns to the draft with the message', async () => {
    const moved = { error: 'base version moved', code: 'base_version_moved', current_version: billing.current_version + 1, changed_by: 'Selin A. → Mert K.' };
    const { user } = await review(fra.id, billing, { arm: () => refuse('/change-requests', 409, moved) });
    await user.type(why(), WHY);
    await user.click(screen.getByRole('checkbox', { name: 'I am changing a production secret' }));
    await waitFor(() => expect(send()).toBeEnabled(), T);
    await user.click(send());
    await screen.findByRole('heading', { name: 'Change kv/apps/billing/db' }, T);
    expect(screen.getByRole('alert')).toHaveTextContent(`Changed to v${billing.current_version + 1} by Selin A. → Mert K., review your draft again`);
    expect(screen.getByLabelText(`New value of ${billing.keys[0]}`)).toHaveValue(SECRET);
  });
});

describe('the review keeps up with the server', () => {
  it('a failed base_version check reads the secret again, so the draft says it moved', async () => {
    const user = userEvent.setup();
    await renderApp(url(fra.id, registry));
    await user.click(await screen.findByRole('button', { name: 'Change this secret' }, T));
    const from = registry.current_version;
    const key = registry.keys[0];
    registry.current_version = from + 1;
    try {
      await user.click(within(unchanged()).getByRole('button', { name: `Replace ${key}` }));
      await user.type(screen.getByLabelText(`New value of ${key}`), SECRET);
      await user.type(screen.getByLabelText(`Confirm ${key}`), SECRET);
      await user.click(screen.getByRole('button', { name: 'Review 1 change' }));
      expect(await within(checks()).findByText(new RegExp(`^Changed to v${from + 1} by `), {}, T)).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: '← Back to the draft' }));
      expect(await screen.findByText(new RegExp(`^This secret is now at v${from + 1}\\.`), {}, T)).toBeInTheDocument();
      expect(screen.getByLabelText(`New value of ${key}`)).toHaveValue(SECRET);
    } finally {
      registry.current_version = from;
    }
  });

  it('a failed base_version check starts an index refresh, then reads the vault and the secret again', async () => {
    const user = userEvent.setup();
    await renderApp(url(fra.id, registry));
    const spy = spyFetch();
    await user.click(await screen.findByRole('button', { name: 'Change this secret' }, T));
    const from = registry.current_version;
    const key = registry.keys[0];
    registry.current_version = from + 1;
    try {
      await user.click(within(unchanged()).getByRole('button', { name: `Replace ${key}` }));
      await user.type(screen.getByLabelText(`New value of ${key}`), SECRET);
      await user.type(screen.getByLabelText(`Confirm ${key}`), SECRET);
      await user.click(screen.getByRole('button', { name: 'Review 1 change' }));
      await within(checks()).findByText(new RegExp(`^Changed to v${from + 1} by `), {}, T);
      await waitFor(() => expect(bodies(spy, `/vaults/${fra.id}/refresh`)).toHaveLength(1), T);
      // the secret is read again after the refresh was asked for, so a new draft starts from the index it refreshes
      const calls = spy.mock.calls as Calls;
      const refreshAt = calls.findIndex(([u, init]) => pathOf(u) === `/api/v1/vaults/${fra.id}/refresh` && init?.method === 'POST');
      const secretPath = `/api/v1/vaults/${fra.id}/secrets/${registry.path}`;
      await waitFor(() => expect((spy.mock.calls as Calls).slice(refreshAt + 1).some(([u]) => pathOf(u) === secretPath)).toBe(true), T);
    } finally {
      registry.current_version = from;
    }
  });

  it('a refused index refresh is ignored: no message, and the secret is still read again', async () => {
    const user = userEvent.setup();
    await renderApp(url(fra.id, registry));
    const spy = refuse(`/vaults/${fra.id}/refresh`, 403, { error: 'forbidden' });
    await user.click(await screen.findByRole('button', { name: 'Change this secret' }, T));
    const from = registry.current_version;
    const key = registry.keys[0];
    registry.current_version = from + 1;
    try {
      await user.click(within(unchanged()).getByRole('button', { name: `Replace ${key}` }));
      await user.type(screen.getByLabelText(`New value of ${key}`), SECRET);
      await user.type(screen.getByLabelText(`Confirm ${key}`), SECRET);
      await user.click(screen.getByRole('button', { name: 'Review 1 change' }));
      await within(checks()).findByText(new RegExp(`^Changed to v${from + 1} by `), {}, T);
      await waitFor(() => expect(bodies(spy, `/vaults/${fra.id}/refresh`)).toHaveLength(1), T);
      await user.click(screen.getByRole('button', { name: '← Back to the draft' }));
      expect(await screen.findByText(new RegExp(`^This secret is now at v${from + 1}\\.`), {}, T)).toBeInTheDocument();
      expect(screen.queryByText(/index refresh/i)).toBeNull();
      expect(screen.queryByText(/forbidden/i)).toBeNull();
    } finally {
      registry.current_version = from;
    }
  });

  it('a passing base_version check starts no index refresh', async () => {
    const { spy } = await review(fra.id, registry);
    await waitFor(() => expect(bodies(spy, '/change-requests/preflight')).toHaveLength(1), T);
    await within(checks()).findByText(`Secret is still at v${registry.current_version}`, {}, T);
    expect(bodies(spy, `/vaults/${fra.id}/refresh`)).toHaveLength(0);
  });

  it('after a path_locked refusal the checks run again and show the open request', async () => {
    const { user, spy } = await review(fra.id, registry);
    await user.type(why(), WHY);
    await user.click(screen.getByRole('checkbox', { name: 'I am changing a production secret' }));
    await waitFor(() => expect(send()).toBeEnabled(), T);
    // someone opens a request on the secret meanwhile
    const other = { ...db.changeRequests.find((c) => c.number === 'CR-0142')!, id: db.uuid(), number: 'CR-0990', status: 'pending' as const, vault: { ...db.changeRequests[0].vault, id: fra.id }, mount: registry.mount, path: registry.path };
    db.changeRequests.push(other);
    try {
      await user.click(send());
      expect(await screen.findByRole('alert', {}, T)).toHaveTextContent(`CR-${other.id.slice(0, 8)} is open on this secret.`);
      await waitFor(() => expect(bodies(spy, '/change-requests/preflight')).toHaveLength(2), T);
      expect(await within(checks()).findByText(`CR-${other.id.slice(0, 8)} is open on this secret`, {}, T)).toBeInTheDocument();
      expect(send()).toBeDisabled();
    } finally {
      db.changeRequests.splice(db.changeRequests.indexOf(other), 1);
    }
  });

  it('after a reuse_not_acknowledged refusal the checks run again and ask for the acknowledgement', async () => {
    const { user, spy } = await review(fra.id, registry);
    await user.type(why(), WHY);
    await user.click(screen.getByRole('checkbox', { name: 'I am changing a production secret' }));
    await waitFor(() => expect(send()).toBeEnabled(), T);
    expect(within(checks()).queryByRole('checkbox', { name: 'I know, use it anyway' })).not.toBeInTheDocument();
    // the server now knows the value as one this maker wrote before
    const at = `${fra.id}|${registry.mount}|${registry.path}|${registry.keys[0]}`;
    db.ownFingerprints[at] = [{ fingerprint: db.fingerprint(SECRET), version: 1 }];
    try {
      await user.click(send());
      expect(await screen.findByRole('alert', {}, T)).toHaveTextContent(`The new value of ${registry.keys[0]} is a value you wrote here before`);
      await waitFor(() => expect(bodies(spy, '/change-requests/preflight')).toHaveLength(2), T);
      const ack = await within(checks()).findByRole('checkbox', { name: 'I know, use it anyway' }, T);
      expect(send()).toBeDisabled();
      await user.click(ack);
      expect(send()).toBeEnabled();
    } finally {
      delete db.ownFingerprints[at];
    }
  });

  it('asks for the production confirmation when the checks say the environment is treated as production', async () => {
    const { user } = await review(stg.id, shopApi, {
      arm: () => {
        const mock = window.fetch.bind(window);
        return vi.spyOn(window, 'fetch').mockImplementation(async (input, init) => {
          const res = await mock(input, init);
          if (pathOf(input as RequestInfo) !== '/api/v1/change-requests/preflight') return res;
          const pre = await res.json();
          return new Response(JSON.stringify({ ...pre, environment: { ...pre.environment, treated_as_production: true } }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        });
      },
    });
    const box = await screen.findByRole('checkbox', { name: 'I am changing a production secret' }, T);
    await user.type(why(), WHY);
    await waitFor(() => expect(within(checks()).getByText(`Secret is still at v${shopApi.current_version}`)).toBeInTheDocument(), T);
    expect(send()).toBeDisabled();
    await user.click(box);
    expect(send()).toBeEnabled();
  });

  it('disables Back to the draft while sending', async () => {
    let release: () => void = () => {};
    const held = new Promise<void>((r) => (release = r));
    const { user } = await review(stg.id, shopApi, {
      arm: () => {
        const mock = window.fetch.bind(window);
        return vi.spyOn(window, 'fetch').mockImplementation(async (input, init) => {
          if (pathOf(input as RequestInfo) === '/api/v1/change-requests' && init?.method === 'POST') {
            await held;
            return new Response(JSON.stringify({ error: 'vault unreachable', code: 'vault_unreachable' }), { status: 503, headers: { 'Content-Type': 'application/json' } });
          }
          return mock(input, init);
        });
      },
    });
    await user.type(why(), WHY);
    await waitFor(() => expect(send()).toBeEnabled(), T);
    await user.click(send());
    expect(await screen.findByRole('button', { name: 'Sending…' }, T)).toBeDisabled();
    expect(screen.getByRole('button', { name: '← Back to the draft' })).toBeDisabled();
    release();
    expect(await screen.findByText('Olympos cannot reach this vault right now. Nothing was sent.', {}, T)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '← Back to the draft' })).toBeEnabled();
  });
});

describe('after sending', () => {
  it('on 201 the submitted banner shows and the draft holds no value', async () => {
    const { user, spy } = await review(stg.id, shopApi);
    // staging: no production confirmation
    expect(screen.queryByRole('checkbox', { name: 'I am changing a production secret' })).not.toBeInTheDocument();
    await user.type(why(), WHY);
    await waitFor(() => expect(send()).toBeEnabled(), T);
    await user.click(send());
    const banner = await screen.findByRole('status', { name: /is waiting for approval/ }, T);
    const cr = db.changeRequests[0];
    const label = cr.number ?? `CR-${cr.id.slice(0, 8)}`;
    expect(bodies(spy, '/change-requests')[0]).not.toHaveProperty('production_confirmed');
    expect(banner).toHaveTextContent(`${label} is waiting for approval · sent just now by you`);
    expect(banner).toHaveTextContent(`This secret is locked for other changes until the request is approved, rejected, withdrawn or expires (${dateTime(cr.expires_at)}).`);
    expect(banner).toHaveTextContent('Mert K. and Selin A. can approve it.');
    expect(banner).toHaveTextContent('Sent——Approval——Written to Vault');
    expect(within(banner).getByRole('link', { name: 'Open request' })).toHaveAttribute('href', `/approvals/${cr.id}`);
    expect(within(banner).getByRole('button', { name: 'Withdraw' })).toBeEnabled();

    const fps = screen.getByRole('region', { name: 'Fingerprints to share if asked' });
    expect(within(fps).getByRole('button', { name: 'Copy' })).toBeInTheDocument();
    expect(fps).toHaveTextContent('Anyone who can change this secret can test guesses against a shared fingerprint while the value is current.');
    expect(within(fps).getByRole('table')).toHaveTextContent(db.fingerprint(SECRET));
    expect(within(fps).getByRole('table')).toHaveTextContent(`${shopApi.keys.length - 1} other key`);
    expect(fps).toHaveTextContent('The values themselves were sealed with the Olympos key and are deleted after they are written. They cannot be shown again, to you or anyone.');
    // the secret below, dimmed and locked
    expect(screen.getByRole('heading', { name: `secret/shop/api · v${shopApi.current_version}` })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Change this secret' })).toBeDisabled();

    // the values are gone: no field, nothing in the page, the caches or storage, and no leave prompt
    expect(document.querySelectorAll('textarea.vin-textarea, .vin textarea')).toHaveLength(0);
    expect(document.documentElement.outerHTML).not.toContain(SECRET);
    expect(JSON.stringify(lastQueryClient!.getQueryCache().getAll().map((q) => q.state.data))).not.toContain(SECRET);
    expect(JSON.stringify(lastQueryClient!.getMutationCache().getAll().map((m) => m.state.variables))).not.toContain(SECRET);
    expect(localStorage.length + sessionStorage.length).toBe(0);
    const leave = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(leave);
    expect(leave.defaultPrevented).toBe(false);
  });

  it('Withdraw calls cancel and unlocks', async () => {
    const { user, spy } = await review(stg.id, shopDb);
    await user.type(why(), WHY);
    await waitFor(() => expect(send()).toBeEnabled(), T);
    await user.click(send());
    await screen.findByRole('status', { name: /is waiting for approval/ }, T);
    const cr = db.changeRequests[0];
    await user.click(screen.getByRole('button', { name: 'Withdraw' }));
    // back to the secret, unlocked
    await waitFor(() => expect(screen.queryByRole('status', { name: /is waiting for approval/ })).not.toBeInTheDocument(), T);
    const change = screen.getByRole('button', { name: 'Change this secret' });
    expect(change).toBeEnabled();
    expect(bodies(spy, `/change-requests/${cr.id}/cancel`)).toHaveLength(1);
    expect(db.changeRequests[0].status).toBe('cancelled');
    expect(screen.queryByText(/is waiting for approval/)).not.toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'Keys' })).toBeInTheDocument();
    // the draft starts empty again: the sent values were not kept
    await user.click(change);
    expect(await screen.findByRole('button', { name: 'Review 0 changes' }, T)).toBeDisabled();
  });
});
