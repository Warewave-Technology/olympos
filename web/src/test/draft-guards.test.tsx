// Leaving a draft that holds a value (docs/design/vaults-v2.md, decision 3 after approval): closing the tab asks
// (beforeunload) and an in-app route change asks with a confirmation; a draft without values lets both go.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import { renderApp } from './renderApp';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});
const T = { timeout: 5000 };

const prod = db.vaults[0];
const LEAVE = 'You have unsent changes to kv/platform/ci. Leave and discard them?';

async function openDraft() {
  const user = userEvent.setup();
  await renderApp(`/vaults/${prod.id}/secret?mount=kv%2F&path=platform%2Fci`);
  await user.click(await screen.findByRole('button', { name: 'Change this secret' }, T));
  await screen.findByRole('heading', { name: 'Change kv/platform/ci' }, T);
  return user;
}
const unload = () => {
  const e = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(e);
  return e.defaultPrevented;
};
const vaultsLink = () => screen.getAllByRole('link', { name: 'Vaults' }).find((a) => a.closest('.crumbs'))!;

describe('leaving the draft', () => {
  it('with a value: closing the tab is prevented and an in-app navigation asks first', async () => {
    const user = await openDraft();
    await user.click(within(screen.getByRole('list', { name: 'Unchanged keys' })).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    await user.type(screen.getByLabelText('New value of GHCR_TOKEN'), 'x');
    expect(unload()).toBe(true);

    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    await user.click(vaultsLink());
    await waitFor(() => expect(confirm).toHaveBeenCalledWith(LEAVE));
    expect(window.location.pathname).toBe(`/vaults/${prod.id}/secret`);
    expect(screen.getByLabelText('New value of GHCR_TOKEN')).toHaveValue('x');

    confirm.mockReturnValue(true);
    await user.click(vaultsLink());
    await waitFor(() => expect(window.location.pathname).toBe('/vaults'));
    // the draft is gone with the page
    expect(unload()).toBe(false);
  });

  it('without values: neither the tab nor an in-app navigation asks', async () => {
    const user = await openDraft();
    // a removal holds no value
    await user.click(within(screen.getByRole('list', { name: 'Unchanged keys' })).getByRole('button', { name: 'Remove GHCR_TOKEN' }));
    await user.click(within(screen.getByRole('list', { name: 'Unchanged keys' })).getByRole('button', { name: 'Replace COSIGN_KEY' }));
    expect(unload()).toBe(false);
    const confirm = vi.spyOn(window, 'confirm');
    await user.click(vaultsLink());
    await waitFor(() => expect(window.location.pathname).toBe('/vaults'));
    expect(confirm).not.toHaveBeenCalled();
  });

  it('a value typed and then cleared stops the guards', async () => {
    const user = await openDraft();
    await user.click(within(screen.getByRole('list', { name: 'Unchanged keys' })).getByRole('button', { name: 'Replace GHCR_TOKEN' }));
    const input = screen.getByLabelText('Confirm GHCR_TOKEN');
    await user.type(input, 'x');
    expect(unload()).toBe(true);
    await user.clear(input);
    expect(unload()).toBe(false);
  });
});
