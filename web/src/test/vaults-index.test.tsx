import { afterEach, describe, expect, it } from 'vitest';
import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderApp } from './renderApp';

afterEach(cleanup);
const T = { timeout: 5000 };

describe('the vaults index', () => {
  it('lists the vaults with environment badges and the mockup columns', async () => {
    await renderApp('/vaults');
    const table = await screen.findByRole('table', { name: 'Vaults' }, T);
    for (const h of ['Vault', 'Cluster › namespace', 'Environment', 'Status', 'Secrets', 'Requests', 'Drift', 'Indexed']) {
      expect(within(table).getByRole('columnheader', { name: new RegExp(`^${h}`) })).toBeInTheDocument();
    }
    expect(await within(table).findAllByText('Production', {}, T)).not.toHaveLength(0);
    expect(within(table).getAllByText('Staging').length).toBeGreaterThan(0);
    expect(within(table).getAllByText('No env').length).toBeGreaterThan(0);
    expect(screen.getByRole('button', { name: /^All · \d+$/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Production · \d+$/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Needs attention · \d+$/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Has waiting requests · \d+$/ })).toBeInTheDocument();
    expect(within(table).getAllByText(/^\d+ waiting$/).length).toBeGreaterThan(0);
    expect(within(table).getAllByText(/^\d+ outside Olympos$/).length).toBeGreaterThan(0);
    expect(within(table).getAllByText('Cannot index').length).toBeGreaterThan(0);
    expect(within(table).getAllByText('Not configured').length).toBeGreaterThan(0);
    expect(screen.getByText('/')).toBeInTheDocument();
    expect(screen.getByText(/A cluster without the label shows/)).toBeInTheDocument();
  });

  it('?env=production keeps only production and no-env vaults', async () => {
    await renderApp('/vaults?env=production');
    const table = await screen.findByRole('table', { name: 'Vaults' }, T);
    await within(table).findAllByText('Production', {}, T);
    expect(within(table).queryByText('Staging')).toBeNull();
    expect(within(table).queryByText('Dev')).toBeNull();
    expect(within(table).getAllByText('No env').length).toBeGreaterThan(0);
    expect(screen.getByRole('button', { name: /^Production · / })).toHaveAttribute('aria-pressed', 'true');
  });

  it('the pills write the URL filters', async () => {
    const user = userEvent.setup();
    await renderApp('/vaults');
    await screen.findByRole('table', { name: 'Vaults' }, T);
    await user.click(screen.getByRole('button', { name: /^Needs attention · / }));
    await waitFor(() => expect(window.location.search).toContain('attention=needs'));
    await user.click(screen.getByRole('button', { name: /^All · / }));
    await waitFor(() => expect(window.location.search).not.toContain('attention'));
  });

  it('searching pay shows a production and a staging result, never merged', async () => {
    const user = userEvent.setup();
    await renderApp('/vaults');
    const box = await screen.findByPlaceholderText('Find a secret path or key in all vaults…', {}, T);
    await user.type(box, 'pay');
    const list = await screen.findByRole('list', { name: 'Search results' }, T);
    const items = await within(list).findAllByRole('link', {}, T);
    expect(items).toHaveLength(2);
    expect(within(items[0]).getByText('Production')).toBeInTheDocument();
    expect(within(items[1]).getByText('Staging')).toBeInTheDocument();
    expect(items[0]).toHaveTextContent(/payments/);
    const mark = items[0].querySelector('mark.hl');
    expect(mark?.textContent).toBe('pay');
    expect(items[0].querySelector('.path')?.textContent).toMatch(/payments$/);
    expect(items[0]).toHaveTextContent(/ › .* · \d+ keys/);
  });

  it('the search box follows q when the URL changes from outside', async () => {
    window.history.pushState({}, '', '/vaults?q=billing');
    await renderApp('/vaults?q=pay');
    const box = await screen.findByRole('searchbox', { name: 'Find a secret path or key in all vaults' }, T);
    expect(box).toHaveValue('pay');
    act(() => window.history.back());
    await waitFor(() => expect(new URLSearchParams(window.location.search).get('q')).toBe('billing'), T);
    await waitFor(() => expect(box).toHaveValue('billing'), T);
  });

  it('/ focuses the search', async () => {
    const user = userEvent.setup();
    await renderApp('/vaults');
    const box = await screen.findByPlaceholderText('Find a secret path or key in all vaults…', {}, T);
    expect(box).not.toHaveFocus();
    await user.keyboard('/');
    expect(box).toHaveFocus();
    expect((box as HTMLInputElement).value).toBe('');
  });

  it('picking a result opens the secret route of that vault', async () => {
    const user = userEvent.setup();
    await renderApp('/vaults');
    const box = await screen.findByPlaceholderText('Find a secret path or key in all vaults…', {}, T);
    await user.type(box, 'pay');
    const list = await screen.findByRole('list', { name: 'Search results' }, T);
    const items = await within(list).findAllByRole('link', {}, T);
    await user.click(items[1]);
    await waitFor(() => expect(window.location.pathname).toMatch(/^\/vaults\/[^/]+\/secret$/));
    expect(window.location.search).toContain('mount=');
    expect(window.location.search).toContain('path=shop%2Fpayments');
  });

  it('a row click opens the vault', async () => {
    const user = userEvent.setup();
    await renderApp('/vaults');
    const table = await screen.findByRole('table', { name: 'Vaults' }, T);
    const rows = await within(table).findAllByRole('row', {}, T);
    await user.click(rows[1]);
    await waitFor(() => expect(window.location.pathname).toMatch(/^\/vaults\/[^/]+$/));
  });
});
