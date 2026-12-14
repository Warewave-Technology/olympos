import { afterEach, describe, expect, it } from 'vitest';
import { act, cleanup, render, screen } from '@testing-library/react';
import { Outlet, RouterProvider, createBrowserHistory, createRootRoute, createRoute, createRouter } from '@tanstack/react-router';
import { useTableUrlState, useUrlParam } from '../ui/tableState';

afterEach(cleanup);

let api: ReturnType<typeof useTableUrlState>;
let param: ReturnType<typeof useUrlParam>;

function Probe() {
  api = useTableUrlState('k_', { sort: 'name', dir: 'asc', size: 25 });
  param = useUrlParam('q');
  return (
    <div>
      <span data-testid="state">{JSON.stringify({ sort: api.sort, dir: api.dir, page: api.page, size: api.size, q: param[0] })}</span>
    </div>
  );
}

async function mount(path: string) {
  window.history.pushState({}, '', path);
  const root = createRootRoute({ component: Outlet });
  const route = createRoute({ getParentRoute: () => root, path: '/t', component: Probe, validateSearch: (s: Record<string, unknown>) => ({ ...s }) });
  const router = createRouter({ routeTree: root.addChildren([route]), history: createBrowserHistory() });
  render(<RouterProvider router={router} />);
  await screen.findByTestId('state');
}
const state = () => JSON.parse(screen.getByTestId('state').textContent!);

describe('useTableUrlState', () => {
  it('falls back to the defaults and writes sort, order, page and per_page under the prefix', async () => {
    await mount('/t');
    expect(state()).toEqual({ sort: 'name', dir: 'asc', page: 0, size: 25, q: '' });
    await act(async () => api.setSort({ id: 'path', dir: 'asc' }));
    expect(window.location.search).toContain('k_sort=path');
    expect(window.location.search).toContain('k_order=asc');
    await act(async () => api.setPage(2));
    expect(window.location.search).toContain('k_page=3');
    expect(state().page).toBe(2);
    await act(async () => api.setSize(50));
    expect(window.location.search).toContain('k_per_page=50');
    expect(window.location.search).not.toContain('k_page');
    expect(state().size).toBe(50);
  });

  it('restores the state from the URL on load', async () => {
    await mount('/t?k_sort=path&k_order=desc&k_page=4&k_per_page=10');
    expect(state()).toMatchObject({ sort: 'path', dir: 'desc', page: 3, size: 10 });
  });

  it('keeps unrelated params, ignores invalid sizes and drops a param set back to its default', async () => {
    await mount('/t?other=1&k_per_page=7');
    expect(state().size).toBe(25);
    await act(async () => api.setSort({ id: 'path', dir: 'desc' }));
    expect(window.location.search).toContain('other=1');
    await act(async () => api.setSort({ id: 'name', dir: 'asc' }));
    expect(window.location.search).not.toContain('k_sort');
    expect(window.location.search).not.toContain('k_order');
  });

  it('useUrlParam reads and writes a filter and clears it when empty', async () => {
    await mount('/t');
    await act(async () => param[1]('abc'));
    expect(window.location.search).toContain('q=abc');
    expect(state().q).toBe('abc');
    await act(async () => param[1](''));
    expect(window.location.search).not.toContain('q=');
    expect(state().q).toBe('');
  });
});
