// One vault (docs/design/vaults-v2-browse.html): the Secrets tab is a server-paged data table whose filters, sort and
// page live in the URL with the API's own names; Requests lists the vault's change requests; Connection explains a
// vault that is not configured, and only admins get Configure.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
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
const unconfigured = db.vaults.find((v) => v.status === 'discovered')!;
const secretsCalls = (spy: ReturnType<typeof vi.spyOn>, id: string) =>
  (spy.mock.calls as [RequestInfo | URL, RequestInit?][]).map(([u]) => new URL(String(u), window.location.origin)).filter((u) => u.pathname === `/api/v1/vaults/${id}/secrets`);

describe('a vault · Secrets', () => {
  it('shows the header, the tabs, the total and the rows from the mock', async () => {
    await renderApp(`/vaults/${prod.id}`);
    const table = await screen.findByRole('table', { name: 'Secrets' }, T);
    const paths = db.secrets[prod.id].map((s) => `${s.mount}${s.path}`);
    for (const p of paths) expect(await within(table).findByRole('link', { name: p }, T)).toBeInTheDocument();
    expect(within(table).getAllByRole('row')).toHaveLength(paths.length + 1);
    for (const h of ['Path', 'Keys', 'Version', 'Last changed', 'Last written by', 'Status']) {
      expect(within(table).getByRole('columnheader', { name: new RegExp(`^${h}`) })).toBeInTheDocument();
    }
    expect(screen.getByRole('link', { name: `Secrets · ${paths.length}` })).toHaveAttribute('aria-current', 'page');
    expect(screen.getByRole('link', { name: /^Requests · \d+$/ })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Connection' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1, name: prod.target.service })).toBeInTheDocument();
    expect(screen.getByText(`${prod.target.cluster_name} › ${prod.target.namespace} › ${prod.target.service}`)).toBeInTheDocument();
    expect(screen.getByText(/^indexed \d+ min ago ·/)).toBeInTheDocument();
    // the folder part of a path is dimmed, the name is not
    const first = within(table).getByRole('link', { name: paths[0] });
    expect(first.querySelector('.path-dir')?.textContent).toBe(paths[0].slice(0, paths[0].lastIndexOf('/') + 1));
    // waiting rows link to their request
    expect(within(table).getAllByRole('link', { name: /^Waiting · CR-/ }).length).toBeGreaterThan(0);
    expect(screen.getByText(/Filters and sort live in the URL, so a filtered list can be shared\./)).toBeInTheDocument();
    expect(screen.getByText(/KV v1 mounts are read-only and not listed\./)).toBeInTheDocument();
  });

  it('pages with the total of the server', async () => {
    const v = db.vaults.find((x) => x.status === 'configured' && x.id !== prod.id && (db.secrets[x.id] ?? []).length > 0)!;
    const list = db.secrets[v.id];
    const m = list[0].mount;
    for (let i = 0; i < 12; i++) list.push({ ...list[0], path: `bulk/s${String(i).padStart(2, '0')}`, mount: m });
    await renderApp(`/vaults/${v.id}?per_page=10`);
    const table = await screen.findByRole('table', { name: 'Secrets' }, T);
    expect(within(table).getAllByRole('row')).toHaveLength(11);
    expect(screen.getByText(`1–10 of ${list.length}`)).toBeInTheDocument();
    // page numbers go to the URL as numbers: page=2, never page="2"
    await userEvent.setup().click(screen.getByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(window.location.search).toContain('page=2'));
    expect(window.location.search).toContain('per_page=10');
    expect(window.location.search).not.toMatch(/%22|"/);
  });

  it('a sort click writes sort and order to the URL and refetches with them', async () => {
    const user = userEvent.setup();
    const spy = vi.spyOn(window, 'fetch');
    await renderApp(`/vaults/${prod.id}`);
    const table = await screen.findByRole('table', { name: 'Secrets' }, T);
    await within(table).findAllByRole('link', { name: /^kv\// }, T);
    await user.click(within(table).getByRole('button', { name: /^Path/ }));
    await waitFor(() => expect(window.location.search).toContain('sort=path'));
    expect(window.location.search).toContain('order=asc');
    await waitFor(() => expect(secretsCalls(spy, prod.id).some((u) => u.searchParams.get('sort') === 'path' && u.searchParams.get('order') === 'asc')).toBe(true), T);
    const rows = await waitFor(() => {
      const links = within(screen.getByRole('table', { name: 'Secrets' })).getAllByRole('link', { name: /^kv\// });
      const names = links.map((l) => l.textContent);
      expect(names).toEqual([...names].sort());
      return names;
    }, T);
    expect(rows[0]).toBe('kv/erp/integrations');
  });

  it('the Waiting quick filter sets status=waiting', async () => {
    const user = userEvent.setup();
    const spy = vi.spyOn(window, 'fetch');
    await renderApp(`/vaults/${prod.id}`);
    const pill = await screen.findByRole('button', { name: /^Waiting · 2$/ }, T);
    expect(screen.getByRole('button', { name: /^Drift · \d+$/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Not changed in 180 days · \d+$/ })).toBeInTheDocument();
    await user.click(pill);
    await waitFor(() => expect(window.location.search).toContain('status=waiting'));
    expect(pill).toHaveAttribute('aria-pressed', 'true');
    await waitFor(() => expect(secretsCalls(spy, prod.id).some((u) => u.searchParams.get('status') === 'waiting')).toBe(true), T);
    const table = screen.getByRole('table', { name: 'Secrets' });
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(3), T);
  });

  it('Not changed in 180 days sets changed_before to now − 180 days as RFC 3339', async () => {
    const user = userEvent.setup();
    await renderApp(`/vaults/${prod.id}`);
    await user.click(await screen.findByRole('button', { name: /^Not changed in 180 days · / }, T));
    await waitFor(() => expect(window.location.search).toContain('changed_before='));
    const v = new URLSearchParams(window.location.search).get('changed_before')!;
    expect(v).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/);
    expect(Math.abs(Date.parse(v) - (Date.now() - 180 * 86400_000))).toBeLessThan(60_000);
  });

  it('the text filter follows q when the URL changes from outside', async () => {
    window.history.pushState({}, '', `/vaults/${prod.id}?q=erp`);
    await renderApp(`/vaults/${prod.id}?q=ci`);
    const box = await screen.findByRole('searchbox', { name: 'Filter secrets' }, T);
    expect(box).toHaveValue('ci');
    act(() => window.history.back());
    await waitFor(() => expect(new URLSearchParams(window.location.search).get('q')).toBe('erp'), T);
    await waitFor(() => expect(box).toHaveValue('erp'), T);
  });

  it('a mount without its trailing slash selects that mount, and New secret uses it', async () => {
    localStorage.setItem('olympos.mock.role', 'maker');
    await renderApp(`/vaults/${prod.id}?mount=kv`);
    await screen.findByRole('table', { name: 'Secrets' }, T);
    expect(screen.getByRole('combobox', { name: 'Mount' })).toHaveTextContent('kv/');
    expect((await screen.findByRole('link', { name: 'New secret' }, T)).getAttribute('href')).toBe(`/vaults/${prod.id}/secret?mount=kv%2F&new=1`);
  });

  it('New secret is for vault-makers only', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    await renderApp(`/vaults/${prod.id}`);
    await screen.findByRole('table', { name: 'Secrets' }, T);
    expect(screen.queryByRole('link', { name: 'New secret' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'New secret' })).toBeNull();
    cleanup();

    localStorage.setItem('olympos.mock.role', 'maker');
    await renderApp(`/vaults/${prod.id}`);
    const link = await screen.findByRole('link', { name: 'New secret' }, T);
    expect(link.getAttribute('href')).toBe(`/vaults/${prod.id}/secret?mount=kv%2F&new=1`);
  });
});

describe('a vault · Requests', () => {
  it('lists the vault’s change requests, linking to each', async () => {
    await renderApp(`/vaults/${prod.id}?tab=requests`);
    const table = await screen.findByRole('table', { name: 'Change requests' }, T);
    const mine = db.changeRequests.filter((c) => c.vault.id === prod.id);
    const links = await within(table).findAllByRole('link', { name: /^CR-/ }, T);
    expect(links).toHaveLength(mine.length);
    const one = mine.find((c) => c.number === 'CR-0140')!;
    expect(within(table).getByRole('link', { name: 'CR-0140' })).toHaveAttribute('href', `/approvals/${one.id}`);
    expect(screen.getByRole('link', { name: /^Requests · / })).toHaveAttribute('aria-current', 'page');
    // only the open tab is marked, though every tab link shares the path
    expect(screen.getByRole('link', { name: /^Secrets · / })).not.toHaveAttribute('aria-current');
    expect(screen.getByRole('link', { name: 'Connection' })).not.toHaveAttribute('aria-current');
  });
});

describe('a vault · Connection', () => {
  it('an unconfigured vault opens on Connection; a non-admin sees the explanation only', async () => {
    localStorage.setItem('olympos.mock.role', 'maker');
    await renderApp(`/vaults/${unconfigured.id}`);
    expect(await screen.findByRole('link', { name: 'Connection' }, T)).toHaveAttribute('aria-current', 'page');
    expect(await screen.findByRole('heading', { name: 'Not configured yet' }, T)).toBeInTheDocument();
    expect(screen.getByText('An Olympos admin must configure this vault.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Configure' })).toBeNull();
    expect(screen.queryByRole('link', { name: 'New secret' })).toBeNull();
  });

  it('an admin gets Configure, which opens the configure dialog', async () => {
    const user = userEvent.setup();
    await renderApp(`/vaults/${unconfigured.id}`);
    const btn = await screen.findByRole('button', { name: 'Configure' }, T);
    expect(screen.queryByText('An Olympos admin must configure this vault.')).toBeNull();
    await user.click(btn);
    expect(await screen.findByRole('dialog', {}, T)).toBeInTheDocument();
  });

  it('opened without ?tab=, the configure dialog stays open on Configured until the admin closes it', async () => {
    // configuring flips the vault's default tab from Connection to Secrets: the dialog must not go with the tab
    const before = structuredClone(unconfigured);
    const secretsBefore = db.secrets[unconfigured.id];
    try {
      const user = userEvent.setup();
      await renderApp(`/vaults/${unconfigured.id}`);
      expect(window.location.search).not.toContain('tab=');
      await user.click(await screen.findByRole('button', { name: 'Configure' }, T));
      const dlg = await screen.findByRole('dialog', {}, T);
      await user.type(within(dlg).getByLabelText(/^Root token/), 'hvs.lab-test-token');
      await user.click(within(dlg).getByRole('button', { name: 'List KV mounts' }));
      await within(dlg).findByText('kv/', {}, T);
      await user.click(within(dlg).getByRole('button', { name: 'Configure' }));
      expect(await within(dlg).findByText('Configured', {}, T)).toBeInTheDocument();
      // the vault is configured now and the page shows its Secrets tab behind the dialog
      await waitFor(() => expect(screen.getByRole('link', { name: /^Secrets · / })).toHaveAttribute('aria-current', 'page'), T);
      expect(screen.getByRole('dialog')).toBe(dlg);
      expect(within(dlg).getByText('Configured')).toBeInTheDocument();
      await user.click(within(dlg).getByRole('button', { name: 'Done' }));
      await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
      // Configure went with the Connection tab: focus lands on the tab now shown, not on the page body
      await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('link', { name: /^Secrets · / })), T);
    } finally {
      for (const k of Object.keys(unconfigured) as (keyof typeof unconfigured)[]) delete unconfigured[k];
      Object.assign(unconfigured, before);
      db.secrets[unconfigured.id] = secretsBefore;
    }
  });

  it('closing the configure dialog focuses the current tab', async () => {
    const user = userEvent.setup();
    await renderApp(`/vaults/${unconfigured.id}`);
    await user.click(await screen.findByRole('button', { name: 'Configure' }, T));
    const dlg = await screen.findByRole('dialog', {}, T);
    await user.click(within(dlg).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('link', { name: 'Connection' })), T);
  });

  it('the configure dialog belongs to its vault: going to another vault and back does not show it', async () => {
    const other = db.vaults.find((v) => v.status === 'discovered' && v.id !== unconfigured.id)!;
    const user = userEvent.setup();
    window.history.pushState({}, '', `/vaults/${other.id}`);
    await renderApp(`/vaults/${unconfigured.id}`);
    await user.click(await screen.findByRole('button', { name: 'Configure' }, T));
    expect(await screen.findByRole('dialog', {}, T)).toHaveTextContent(unconfigured.target.service);
    // the browser's Back goes to the other vault, whose page is the same component
    act(() => window.history.back());
    await waitFor(() => expect(window.location.pathname).toBe(`/vaults/${other.id}`), T);
    expect(await screen.findByRole('heading', { level: 1, name: other.target.service }, T)).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).toBeNull();
    act(() => window.history.forward());
    await waitFor(() => expect(window.location.pathname).toBe(`/vaults/${unconfigured.id}`), T);
    expect(await screen.findByRole('button', { name: 'Configure' }, T)).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});
