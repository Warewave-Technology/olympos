// The refresh control of data pages (docs/design/ui-refresh.md). Real timers only: the clock is passed in where the
// text depends on it, and auto refresh is exercised through its hook with a short interval.
import { useState } from 'react';
import { afterEach, describe, expect, it } from 'vitest';
import { act, cleanup, render, renderHook, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query';
import * as db from '../mocks/db';
import { holdDraft } from '../lib/openDrafts';
import { Modal } from '../ui/kit';
import { RefreshControl, autoStorageKey, useAutoRefresh, type RefreshKeys } from '../ui/RefreshControl';
import { lastQueryClient, renderApp } from './renderApp';

const T = { timeout: 5000 };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let visibility: DocumentVisibilityState = 'visible';
Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => visibility });
function setVisibility(v: DocumentVisibilityState) {
  visibility = v;
  document.dispatchEvent(new Event('visibilitychange'));
}

afterEach(() => {
  cleanup();
  setVisibility('visible');
  localStorage.clear();
});

/** How many times the queries under `key` have received data in the app's client. */
function updates(key: readonly unknown[]): number {
  return lastQueryClient!
    .getQueryCache()
    .findAll({ queryKey: key })
    .reduce((n, q) => n + q.state.dataUpdateCount, 0);
}

describe('Refresh on a page', () => {
  it('re-reads the page and keeps the URL state and the open request pane', async () => {
    const user = userEvent.setup();
    const rq = db.restoreRequests.find((r) => r.status === 'running')!;
    const path = `/approvals?view=all&restore=${rq.id}`;
    await renderApp(path);
    await screen.findByRole('progressbar', { name: 'Backup read' }, T);
    const before = updates(['restores']);
    const head = screen.getByRole('group', { name: 'Refresh' });
    await user.click(within(head).getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(updates(['restores'])).toBeGreaterThan(before), T);
    // the same view and the same request, still open: nothing was reloaded or reset
    expect(window.location.pathname + window.location.search).toBe(path);
    expect(screen.getByRole('progressbar', { name: 'Backup read' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^All/, pressed: true })).toBeInTheDocument();
    // the main query may still be on its way: another of the page's queries can answer first
    expect(await within(head).findByText(/^updated \d+ s ago$/, {}, T)).toBeInTheDocument();
  });

  it('keeps what was typed in the page and shows each page its own control once', async () => {
    const user = userEvent.setup();
    await renderApp('/');
    const search = await screen.findByRole('searchbox', { name: 'Search clusters' }, T);
    await user.type(search, 'prod');
    await waitFor(() => expect(window.location.search).toContain('q=prod'), T);
    const before = updates(['dashboard']);
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(updates(['dashboard'])).toBeGreaterThan(before), T);
    expect(search).toHaveValue('prod');
    expect(window.location.search).toContain('q=prod');
    expect(screen.getAllByRole('group', { name: 'Refresh' })).toHaveLength(1);
  });

  it('R refreshes outside a field and is ignored inside one', async () => {
    const user = userEvent.setup();
    await renderApp('/');
    const search = await screen.findByRole('searchbox', { name: 'Search clusters' }, T);
    await waitFor(() => expect(updates(['dashboard'])).toBe(1), T);
    await user.click(search);
    await user.keyboard('r');
    expect(search).toHaveValue('r');
    await sleep(600);
    expect(updates(['dashboard'])).toBe(1);
    // a modifier is someone else's shortcut
    search.blur();
    await user.keyboard('{Control>}r{/Control}');
    await sleep(600);
    expect(updates(['dashboard'])).toBe(1);
    await user.keyboard('r');
    await waitFor(() => expect(updates(['dashboard'])).toBe(2), T);
  });

  it('writes the auto refresh choice only when the user picks one, per page', async () => {
    const user = userEvent.setup();
    await renderApp('/');
    await screen.findByRole('group', { name: 'Refresh' }, T);
    await waitFor(() => expect(updates(['dashboard'])).toBe(1), T);
    expect(Object.keys(localStorage).filter((k) => k.startsWith('olympos.refresh.'))).toEqual([]);
    const auto = screen.getByRole('combobox', { name: 'Auto refresh' });
    expect(auto).toHaveTextContent('off');
    await user.click(auto);
    await user.click(screen.getByRole('option', { name: '30 s' }));
    expect(localStorage.getItem(autoStorageKey('dashboard'))).toBe('30000');
    expect(auto).toHaveTextContent('30 s');
    // another page keeps its own choice
    cleanup();
    await renderApp('/approvals');
    expect(await screen.findByRole('combobox', { name: 'Auto refresh' }, T)).toHaveTextContent('off');
  });

  it('is off on a secret while its draft holds a change, and back after Discard', async () => {
    const user = userEvent.setup();
    const v = db.vaults[0];
    await renderApp(`/vaults/${v.id}/secret?mount=kv%2F&path=platform%2Fci`);
    const refresh = await screen.findByRole('button', { name: 'Refresh' }, T);
    expect(refresh).toBeEnabled();
    await user.click(await screen.findByRole('button', { name: 'Change this secret' }, T));
    await screen.findByRole('heading', { name: 'Change kv/platform/ci' }, T);
    // an empty draft holds nothing yet
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled();
    const unchanged = screen.getByRole('list', { name: 'Unchanged keys' });
    await user.click(within(unchanged).getAllByRole('button', { name: /^Remove / })[0]);
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Discard' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled(), T);
  });

  it('names the vault index action Refresh index, so the header has one Refresh', async () => {
    const v = db.vaults.find((x) => x.status === 'configured')!;
    await renderApp(`/vaults/${v.id}`);
    await screen.findByRole('button', { name: 'Refresh index' }, T);
    expect(screen.getAllByRole('button', { name: 'Refresh' })).toHaveLength(1);
  });
});

/** A page with one query: it answers `answers` in turn (an Error is thrown) and shows what it holds. */
function harness(answers: (string | Error)[], opts: { now?: number } = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  let i = 0;
  const fetch = async () => {
    const a = answers[Math.min(i++, answers.length - 1)];
    if (a instanceof Error) throw a;
    return a;
  };
  const keys: RefreshKeys = [['thing']];
  function Page() {
    const q = useQuery({ queryKey: ['thing'], queryFn: fetch, staleTime: Infinity });
    return (
      <>
        <RefreshControl queryKeys={keys} pageId="test" now={opts.now} />
        <p>data: {q.data ?? 'none'}</p>
      </>
    );
  }
  render(
    <QueryClientProvider client={qc}>
      <Page />
    </QueryClientProvider>,
  );
  return qc;
}

describe('RefreshControl', () => {
  it('keeps the old data when a refresh fails, says so, and Retry reads again', async () => {
    const user = userEvent.setup();
    harness(['old', new Error('down'), 'new']);
    await screen.findByText('data: old');
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByRole('status')).toHaveTextContent('update failed');
    expect(screen.getByText('data: old')).toBeInTheDocument();
    // one button: Refresh becomes Retry, never a second control for the same action
    expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    await screen.findByText('data: new');
    expect(screen.queryByText('update failed')).toBeNull();
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument();
  });

  it('shows the age of the last successful read from the clock it is given', async () => {
    const qc = new QueryClient();
    qc.setQueryData(['thing'], 'cached', { updatedAt: 1_000 });
    function Page() {
      useQuery({ queryKey: ['thing'], queryFn: async () => 'x', staleTime: Infinity });
      return <RefreshControl queryKeys={[['thing']]} pageId="test" now={13_000} />;
    }
    render(
      <QueryClientProvider client={qc}>
        <Page />
      </QueryClientProvider>,
    );
    expect(screen.getByText('updated 12 s ago')).toBeInTheDocument();
  });

  it('is off while a draft is open, R included', async () => {
    const user = userEvent.setup();
    const qc = harness(['one', 'two']);
    await screen.findByText('data: one');
    let release = () => {};
    act(() => {
      release = holdDraft();
    });
    const btn = screen.getByRole('button', { name: 'Refresh' });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute('title', 'Refresh waits while a draft is open');
    await user.keyboard('r');
    await sleep(200);
    expect(qc.getQueryState(['thing'])!.dataUpdateCount).toBe(1);
    act(() => release());
    expect(btn).toBeEnabled();
    await user.keyboard('r');
    await screen.findByText('data: two');
  });

  it('ignores R while a dialog is open over the page', async () => {
    const user = userEvent.setup();
    function WithDialog() {
      const [open, setOpen] = useState(true);
      return (
        <Modal open={open} onClose={() => setOpen(false)} title="A dialog">
          <button type="button">OK</button>
        </Modal>
      );
    }
    const qc = harness(['one', 'two']);
    await screen.findByText('data: one');
    render(<WithDialog />);
    await screen.findByRole('dialog');
    await user.keyboard('r');
    await sleep(200);
    expect(qc.getQueryState(['thing'])!.dataUpdateCount).toBe(1);
  });
});

describe('auto refresh', () => {
  const ticks = () => {
    let n = 0;
    return { tick: () => void n++, count: () => n };
  };

  it('runs every interval and never when off', async () => {
    const on = ticks();
    const off = ticks();
    renderHook(() => {
      useAutoRefresh(20, on.tick);
      useAutoRefresh(0, off.tick);
    });
    await waitFor(() => expect(on.count()).toBeGreaterThanOrEqual(2));
    expect(off.count()).toBe(0);
  });

  it('pauses while the tab is hidden', async () => {
    const t = ticks();
    setVisibility('hidden');
    renderHook(() => useAutoRefresh(20, t.tick));
    await sleep(150);
    expect(t.count()).toBe(0);
    act(() => setVisibility('visible'));
    await waitFor(() => expect(t.count()).toBeGreaterThan(0));
  });

  it('pauses while a dialog is open', async () => {
    const t = ticks();
    function Page({ dialog }: { dialog: boolean }) {
      useAutoRefresh(20, t.tick);
      return (
        <Modal open={dialog} onClose={() => {}} title="A dialog">
          <button type="button">OK</button>
        </Modal>
      );
    }
    const { rerender } = render(<Page dialog />);
    await screen.findByRole('dialog');
    await sleep(150);
    expect(t.count()).toBe(0);
    rerender(<Page dialog={false} />);
    await waitFor(() => expect(t.count()).toBeGreaterThan(0));
  });

  it('pauses while a draft is open', async () => {
    const t = ticks();
    const release = holdDraft();
    renderHook(() => useAutoRefresh(20, t.tick));
    await sleep(150);
    expect(t.count()).toBe(0);
    act(() => release());
    await waitFor(() => expect(t.count()).toBeGreaterThan(0));
  });

  it('says when it is paused', async () => {
    localStorage.setItem(autoStorageKey('test'), '15000');
    harness(['one']);
    await screen.findByText('data: one');
    expect(screen.getByRole('combobox', { name: 'Auto refresh' })).toHaveTextContent('15 s');
    expect(screen.queryByText('paused')).toBeNull();
    act(() => setVisibility('hidden'));
    expect(screen.getByText('paused')).toHaveAttribute('title', 'Auto refresh waits while the tab is hidden');
  });
});
