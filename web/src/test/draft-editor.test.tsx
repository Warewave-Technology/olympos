// The draft of a secret (docs/design/vaults-v2-edit.html): changed rows pinned above the paged unchanged keys, value
// inputs browsers do not save, live checks, Discard, and values that never leave memory.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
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

const prod = db.vaults[0];
/** kv/platform/ci of the first vault, no open request; given 14 more keys so the unchanged keys need a second page. */
const ci = db.secrets[prod.id].find((s) => s.path === 'platform/ci')!;
for (let i = 1; i <= 14; i++) {
  const key = `KEY_${String(i).padStart(2, '0')}`;
  ci.keys.push(key);
  ci.key_info.push({ key, version: null, changed_at: null, request_id: null, source: 'imported' });
}
const url = (extra = '') => `/vaults/${prod.id}/secret?mount=kv%2F&path=platform%2Fci${extra}`;
const SECRET = 'correct-horse-battery';

async function openDraft(extra = '') {
  const user = userEvent.setup();
  await renderApp(url(extra));
  await user.click(await screen.findByRole('button', { name: 'Change this secret' }, T));
  await screen.findByRole('heading', { name: 'Change kv/platform/ci' }, T);
  return user;
}
const pinned = () => screen.getByRole('list', { name: 'Your changes' });
const unchanged = () => screen.getByRole('list', { name: 'Unchanged keys' });

describe('the draft of a secret', () => {
  it('shows the target strip, the title, the toolbar and the sticky bar of the mockup', async () => {
    await openDraft();
    expect(screen.getByText('Every change below goes into one request and is written as one version (all or nothing).')).toBeInTheDocument();
    expect(screen.getByText('Draft · not sent')).toBeInTheDocument();
    expect(screen.getByText(/based on/)).toHaveTextContent(`based on v${ci.current_version}`);
    expect(screen.getByRole('button', { name: `All · ${ci.keys.length}` })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('button', { name: 'Changed · 0' })).toHaveAttribute('aria-pressed', 'false');
    expect(screen.getByRole('searchbox', { name: 'Filter keys' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '+ Add key' })).toBeInTheDocument();
    expect(screen.getByText(/values stay in this browser until you send/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Discard' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Review 0 changes' })).toBeDisabled();
  });

  it('keeps the changed rows pinned on page 2 of the unchanged keys', async () => {
    const user = await openDraft('&k_per_page=10');
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace COSIGN_KEY' }));
    await user.click(within(unchanged()).getByRole('button', { name: 'Remove GHCR_TOKEN' }));
    await user.type(screen.getByLabelText('New value of COSIGN_KEY'), SECRET);
    expect(screen.getByText('Your 2 changes, pinned to the top of every page')).toBeInTheDocument();
    expect(within(unchanged()).getAllByRole('listitem')).toHaveLength(10);
    expect(screen.getByText(/^1–10 of 14 unchanged keys/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(screen.getByText(/^11–14 of 14 unchanged keys/)).toBeInTheDocument());
    expect(within(unchanged()).getAllByRole('listitem')).toHaveLength(4);
    const rows = within(pinned()).getAllByRole('listitem');
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('COSIGN_KEY');
    expect(rows[1]).toHaveTextContent('Removed in the new version. Older versions keep it until destroyed.');
    // the value typed on page 1 is still there
    expect(screen.getByLabelText('New value of COSIGN_KEY')).toHaveValue(SECRET);
    // paging the draft is a URL change on the same secret: no leave prompt
    expect(window.location.search).toMatch(/k_page=(%22)?2\b/);
  });

  it('value fields are masked, uncontrolled textareas browsers do not save, with a show/hide toggle', async () => {
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.click(screen.getByRole('button', { name: '+ Add key' }));
    const fields = [...document.querySelectorAll<HTMLTextAreaElement>('.krow textarea')];
    expect(fields).toHaveLength(4);
    for (const f of fields) {
      expect(f).toHaveAttribute('autocomplete', 'off');
      expect(f).toHaveAttribute('data-1p-ignore');
      expect(f).toHaveAttribute('data-lpignore', 'true');
      expect(f).toHaveAttribute('data-gramm', 'false');
      expect(f).toHaveAttribute('data-gramm_editor', 'false');
      expect(f).toHaveAttribute('data-enable-grammarly', 'false');
      expect(f).toHaveAttribute('spellcheck', 'false');
      expect(f).toHaveAttribute('autocorrect', 'off');
      expect(f).toHaveAttribute('autocapitalize', 'off');
      expect(f).toHaveAttribute('wrap', 'off');
      expect(f).toHaveAttribute('rows', '1');
      expect(f).not.toHaveAttribute('name');
      expect(f).toHaveClass('masked');
      expect(f.closest('form')).toBeNull();
    }
    const value = screen.getByLabelText('New value of GHCR_TOKEN');
    await user.type(value, SECRET);
    expect(value).toHaveValue(SECRET);
    // the value is only in the field's value property: no attribute, no text node
    expect(document.documentElement.outerHTML).not.toContain(SECRET);
    // jsdom has no -webkit-text-security: a summary covers the transparent text
    expect(within(value.parentElement!).getByText(`1 line · ${SECRET.length} characters`)).toBeInTheDocument();
    await user.click(within(value.closest('.vin')!).getByRole('button', { name: 'Show value' }));
    expect(value).not.toHaveClass('masked');
    expect(within(value.parentElement!).queryByText(/characters$/)).not.toBeInTheDocument();
    await user.click(within(value.closest('.vin')!).getByRole('button', { name: 'Hide value' }));
    expect(value).toHaveClass('masked');
    expect(document.documentElement.outerHTML).not.toContain(SECRET);
  });

  it('keeps the line breaks of a multi-line value and warns about the trailing one', async () => {
    const PEM = '-----BEGIN X-----\nabc\n-----END X-----\n';
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace COSIGN_KEY' }));
    const value = screen.getByLabelText('New value of COSIGN_KEY');
    const confirm = screen.getByLabelText('Confirm COSIGN_KEY');
    await user.click(value);
    await user.paste(PEM);
    await user.click(confirm);
    await user.paste(PEM);
    expect(value).toHaveValue(PEM);
    expect(value).toHaveAttribute('rows', '4');
    const row = within(pinned()).getAllByRole('listitem')[0];
    expect(within(row).getByText('Both entries match')).toBeInTheDocument();
    expect(within(row).getByText(/^Ends with a line break, which will be removed/)).toBeInTheDocument();
    expect(within(row).getByText(`${PEM.length - 1} characters`)).toBeInTheDocument();
    expect(document.documentElement.outerHTML).not.toContain('BEGIN X');
    await user.click(within(row).getByRole('button', { name: 'keep it' }));
    expect(within(row).getByText(/^Ends with a line break, which will be kept/)).toBeInTheDocument();
    expect(within(row).getByText(`${PEM.length} characters`)).toBeInTheDocument();
    // the masked summary counts what will be sent, as the row check does
    expect(within(value.parentElement!).getByText(`4 lines · ${PEM.length} characters`)).toBeInTheDocument();
    await user.click(within(row).getByRole('button', { name: 'remove it' }));
    expect(within(value.parentElement!).getByText(`3 lines · ${PEM.length - 1} characters`)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Review 1 change' })).toBeEnabled();
  });

  it('stays on the version it started from when the secret moves, and says so', async () => {
    const user = await openDraft();
    const from = ci.current_version;
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), SECRET);
    ci.current_version = from + 4;
    try {
      await lastQueryClient!.invalidateQueries();
      expect(await screen.findByText(new RegExp(`^This secret is now at v${from + 4}\\.`), {}, T)).toBeInTheDocument();
      expect(screen.getByText(/based on/)).toHaveTextContent(`based on v${from}`);
      expect(screen.getByLabelText('New value of GHCR_TOKEN')).toHaveValue(SECRET);

      // a failed refetch keeps the draft on the data it has
      const mock = window.fetch.bind(window);
      vi.spyOn(window, 'fetch').mockImplementation(async (input, init) =>
        String(input instanceof Request ? input.url : input).includes('/secrets/platform/ci') ? new Response('{"error":"down"}', { status: 500, headers: { 'Content-Type': 'application/json' } }) : mock(input, init),
      );
      await lastQueryClient!.invalidateQueries();
      await waitFor(() => expect(lastQueryClient!.getQueryState(['vaults', prod.id, 'secret', 'kv/', 'platform/ci'])?.status).toBe('error'));
      expect(screen.getByRole('heading', { name: 'Change kv/platform/ci' })).toBeInTheDocument();
      expect(screen.getByLabelText('New value of GHCR_TOKEN')).toHaveValue(SECRET);
    } finally {
      ci.current_version = from;
    }
  });

  it('keeps the editor and its values when a refetch of the vault fails', async () => {
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), SECRET);
    const mock = window.fetch.bind(window);
    vi.spyOn(window, 'fetch').mockImplementation(async (input, init) =>
      new URL(String(input instanceof Request ? input.url : input), window.location.origin).pathname === `/api/v1/vaults/${prod.id}`
        ? new Response('{"error":"down"}', { status: 500, headers: { 'Content-Type': 'application/json' } })
        : mock(input, init),
    );
    await lastQueryClient!.invalidateQueries({ queryKey: ['vaults', prod.id], exact: true });
    await waitFor(() => expect(lastQueryClient!.getQueryState(['vaults', prod.id])?.status).toBe('error'));
    expect(screen.getByRole('heading', { name: 'Change kv/platform/ci' })).toBeInTheDocument();
    expect(screen.getByLabelText('New value of GHCR_TOKEN')).toHaveValue(SECRET);
  });

  it('runs the live checks and enables Review only when no check blocks', async () => {
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    const review = screen.getByRole('button', { name: 'Review 1 change' });
    expect(review).toBeDisabled();
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), SECRET);
    await user.type(screen.getByLabelText('Confirm GHCR_TOKEN'), 'wrong');
    expect(review).toBeDisabled();
    await user.clear(screen.getByLabelText('Confirm GHCR_TOKEN'));
    await user.type(screen.getByLabelText('Confirm GHCR_TOKEN'), SECRET);
    const row = within(pinned()).getAllByRole('listitem')[0];
    expect(within(row).getByText('Both entries match')).toBeInTheDocument();
    expect(within(row).getByText(`${SECRET.length} characters`)).toBeInTheDocument();
    expect(within(row).getByText('No spaces or line breaks at the ends')).toBeInTheDocument();
    expect(review).toBeEnabled();

    // a new key: a bad name blocks, a near-duplicate warns
    await user.click(screen.getByRole('button', { name: '+ Add key' }));
    const name = screen.getByRole('textbox', { name: 'New key name' });
    await user.type(name, 'bad key!');
    expect(screen.getByRole('button', { name: 'Review 2 changes' })).toBeDisabled();
    await user.clear(name);
    await user.type(name, 'ghcr-token');
    expect(screen.getByText(/Similar to GHCR_TOKEN/)).toBeInTheDocument();
    expect(screen.getByText(/^2 changes$/)).toBeInTheDocument();
    expect(screen.getByText(/1 added · 1 replaced · 0 removed/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Changed · 2' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: `All · ${ci.keys.length + 1}` })).toBeInTheDocument();
  });

  it('Undo drops a change and its values; Changed shows the changed rows only', async () => {
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), SECRET);
    await user.click(screen.getByRole('button', { name: 'Changed · 1' }));
    expect(screen.queryByRole('list', { name: 'Unchanged keys' })).not.toBeInTheDocument();
    await user.click(within(pinned()).getByRole('button', { name: 'Undo GHCR_TOKEN' }));
    expect(screen.queryByLabelText('New value of GHCR_TOKEN')).not.toBeInTheDocument();
    expect(screen.getByText('No changes yet')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: `All · ${ci.keys.length}` }));
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    expect(screen.getByLabelText('New value of GHCR_TOKEN')).toHaveValue('');
  });

  it('Discard clears every value', async () => {
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), SECRET);
    await user.type(screen.getByLabelText('Confirm GHCR_TOKEN'), SECRET);
    await user.click(screen.getByRole('button', { name: 'Discard' }));
    // back to the secret, nothing left of the draft
    expect(await screen.findByRole('table', { name: 'Keys' }, T)).toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain(SECRET);
    await user.click(screen.getByRole('button', { name: 'Change this secret' }));
    expect(screen.getByRole('button', { name: 'Changed · 0' })).toBeInTheDocument();
    expect(screen.queryByRole('list', { name: 'Your changes' })).not.toBeInTheDocument();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    expect(screen.getByLabelText('New value of GHCR_TOKEN')).toHaveValue('');
    expect(screen.getByLabelText('Confirm GHCR_TOKEN')).toHaveValue('');
  });

  it('keeps values out of localStorage, sessionStorage and the URL', async () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), SECRET);
    await user.type(screen.getByLabelText('Confirm GHCR_TOKEN'), SECRET);
    await user.type(screen.getByRole('searchbox', { name: 'Filter keys' }), 'KEY');
    await waitFor(() => expect(window.location.search).toMatch(/k_q=(%22)?KEY/));
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    expect(setItem).not.toHaveBeenCalled();
    expect(decodeURIComponent(window.location.href)).not.toContain(SECRET);
    expect(window.history.state ? JSON.stringify(window.history.state) : '').not.toContain(SECRET);
  });

  it('Review hands the rows to the next step, and going back keeps them', async () => {
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), SECRET);
    await user.type(screen.getByLabelText('Confirm GHCR_TOKEN'), SECRET);
    await user.click(screen.getByRole('button', { name: 'Review 1 change' }));
    await screen.findByRole('heading', { name: 'Review: 1 change in one request' }, T);
    await user.click(screen.getByRole('button', { name: '← Back to the draft' }));
    expect(screen.getByLabelText('New value of GHCR_TOKEN')).toHaveValue(SECRET);
    expect(screen.getByLabelText('Confirm GHCR_TOKEN')).toHaveValue(SECRET);
    // restored through the value property only
    expect(document.documentElement.outerHTML).not.toContain(SECRET);
  });

  it('Undo of one row leaves the value of another row alone', async () => {
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace COSIGN_KEY' }));
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), 'first-value');
    await user.type(screen.getByLabelText('New value of COSIGN_KEY'), SECRET);
    await user.type(screen.getByLabelText('Confirm COSIGN_KEY'), SECRET);
    await user.click(within(pinned()).getByRole('button', { name: 'Undo GHCR_TOKEN' }));
    expect(screen.queryByLabelText('New value of GHCR_TOKEN')).not.toBeInTheDocument();
    expect(screen.getByLabelText('New value of COSIGN_KEY')).toHaveValue(SECRET);
    expect(screen.getByLabelText('Confirm COSIGN_KEY')).toHaveValue(SECRET);
    expect(within(pinned()).getByText('Both entries match')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Review 1 change' })).toBeEnabled();
  });

  it('empties the value fields on pagehide and fills them again on a back/forward-cache restore', async () => {
    const user = await openDraft();
    await user.click(within(unchanged()).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), SECRET);
    await user.type(screen.getByLabelText('Confirm GHCR_TOKEN'), SECRET);
    const fields = () => [...document.querySelectorAll<HTMLTextAreaElement>('.krow textarea')].map((f) => f.value);
    window.dispatchEvent(new Event('pagehide'));
    expect(fields()).toEqual(['', '']);
    // a page that is not restored from the cache gets nothing back
    window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: false }));
    expect(fields()).toEqual(['', '']);
    window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: true }));
    expect(fields()).toEqual([SECRET, SECRET]);
    expect(document.documentElement.outerHTML).not.toContain(SECRET);
  });
});

describe('the draft of a new secret', () => {
  it('starts with no keys, takes a valid path and a first key', async () => {
    const user = userEvent.setup();
    await renderApp(`/vaults/${prod.id}/secret?mount=kv%2F&new=1`);
    const path = await screen.findByRole('textbox', { name: 'Path' }, T);
    expect(screen.getByText('A new secret starts empty. Add its first key above.')).toBeInTheDocument();
    expect(screen.queryByText(/based on/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '+ Add key' }));
    await user.type(screen.getByRole('textbox', { name: 'New key name' }), 'API_TOKEN');
    await user.type(screen.getByLabelText('New value of API_TOKEN'), SECRET);
    await user.type(screen.getByLabelText('Confirm API_TOKEN'), SECRET);
    // no path yet, then a bad one: Review stays disabled
    const review = screen.getByRole('button', { name: 'Review 1 change' });
    expect(review).toBeDisabled();
    await user.type(path, 'app/../x');
    expect(screen.getByText(/Letters, digits, \. _ and - between slashes/)).toBeInTheDocument();
    expect(review).toBeDisabled();
    await user.clear(path);
    await user.type(path, 'apps/new-api');
    expect(screen.getByRole('heading', { name: 'Change kv/apps/new-api' })).toBeInTheDocument();
    expect(review).toBeEnabled();
  });

  it('Discard on a new secret asks nothing and goes back to the vault', async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, 'confirm');
    await renderApp(`/vaults/${prod.id}/secret?mount=kv%2F&new=1`);
    await user.click(await screen.findByRole('button', { name: '+ Add key' }, T));
    await user.type(screen.getByRole('textbox', { name: 'New key name' }), 'API_TOKEN');
    await user.type(screen.getByLabelText('New value of API_TOKEN'), SECRET);
    await user.click(screen.getByRole('button', { name: 'Discard' }));
    await waitFor(() => expect(window.location.pathname).toBe(`/vaults/${prod.id}`));
    expect(confirm).not.toHaveBeenCalled();
  });

  it('only vault-makers get the draft of a new secret', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    await renderApp(`/vaults/${prod.id}/secret?mount=kv%2F&new=1`);
    expect(await screen.findByText('Only vault-makers can add secrets', {}, T)).toBeInTheDocument();
    expect(screen.queryByRole('textbox', { name: 'Path' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ Add key' })).not.toBeInTheDocument();
  });
});
