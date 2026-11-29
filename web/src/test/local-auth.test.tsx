import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { passwordChecks, tokenFromHash } from '../api/localAuth';
import { deviceOf } from '../pages/Account';
import { renderApp } from './renderApp';

const T = { timeout: 5000 };
afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.authMode');
});

describe('local accounts helpers', () => {
  it('reads the setup token from the fragment only', () => {
    expect(tokenFromHash('#k=abc_DEF-123')).toBe('abc_DEF-123');
    expect(tokenFromHash('#x=1&k=tok')).toBe('tok');
    expect(tokenFromHash('')).toBe('');
    expect(tokenFromHash('#k=')).toBe('');
  });

  it('checks password length in characters and the username or name in it', () => {
    const [len, name] = passwordChecks('correct horse battery', 'selin', 'Selin Aksoy');
    expect(len.ok).toBe(true);
    expect(name.ok).toBe(true);
    expect(passwordChecks('ş'.repeat(13), 'a', 'b')[0].ok).toBe(false);
    expect(passwordChecks('my name is aksoy, okay', 'selin', 'Selin Aksoy')[1].ok).toBe(false);
    expect(passwordChecks('SELIN-is-here-1234', 'selin', '')[1].ok).toBe(false);
  });

  it('names devices from user agents', () => {
    expect(deviceOf('Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0')).toBe('Firefox · Linux');
    expect(deviceOf('')).toBe('Unknown device');
  });
});

describe('Settings › Users (local mode)', () => {
  beforeEach(() => localStorage.setItem('olympos.mock.authMode', 'local'));

  it('lists users with their states and the policy', async () => {
    renderApp('/settings/users');
    const card = await screen.findByRole('region', { name: 'Local users' }, T);
    const table = await within(card).findByRole('table', {}, T);
    for (const s of [/^Active$/, /^Invited · link \d+ h left/, /^Locked/, /^Stale · no sign-in for/, /^Disabled · by yigit/]) {
      expect(within(table).getAllByText(s).length).toBeGreaterThan(0);
    }
    // One's own row has no Manage button.
    expect(within(table).queryByRole('button', { name: 'Manage yigit' })).toBeNull();
    expect(screen.getByRole('region', { name: 'Sign-in policy' }).textContent).toMatch(/At least 14 characters/);
    expect(screen.getByRole('navigation', { name: 'Settings sections' }).textContent).toContain('Users');
  });

  it('invites a user and shows the link once', async () => {
    const user = userEvent.setup();
    renderApp('/settings/users');
    await user.click(await screen.findByRole('button', { name: 'Invite user' }, T));
    const dlg = await screen.findByRole('dialog', { name: 'Invite user' }, T);
    await user.type(within(dlg).getByLabelText('Username'), 'Bad Name');
    await user.click(within(dlg).getByRole('button', { name: 'Create user' }));
    await within(dlg).findByText(/lowercase letters, digits/, {}, T);
    await user.clear(within(dlg).getByLabelText('Username'));
    await user.type(within(dlg).getByLabelText('Username'), 'zeynep');
    await user.type(within(dlg).getByLabelText('Display name'), 'Zeynep Ak');
    await user.click(within(dlg).getByRole('button', { name: 'Create user' }));
    const done = await screen.findByRole('dialog', { name: 'User created' }, T);
    expect(within(done).getByTestId('setup-link').textContent).toMatch(/\/setup#k=/);
    expect(within(done).getByText(/not emailed/)).toBeTruthy();
  });

  it('resets a password after a confirmation and shows the new link', async () => {
    const user = userEvent.setup();
    renderApp('/settings/users');
    await user.click(await screen.findByRole('button', { name: 'Manage selin' }, T));
    const dlg = await screen.findByRole('dialog', {}, T);
    await user.click(within(dlg).getByRole('button', { name: 'Reset password' }));
    expect(within(dlg).getByText(/password stops working now/)).toBeTruthy();
    await user.click(within(dlg).getByRole('button', { name: 'Reset password' }));
    await within(dlg).findByTestId('setup-link', {}, T);
    expect(within(dlg).getByText(/chooses a new password; their authenticator stays/)).toBeTruthy();
  });

  it('shows the account page with sessions', async () => {
    renderApp('/account');
    const ses = await screen.findByRole('region', { name: 'Sessions' }, T);
    expect(within(ses).getByText('This session')).toBeTruthy();
    expect(within(ses).getByText('Safari · macOS')).toBeTruthy();
    expect(screen.getByRole('region', { name: 'Two-step verification' }).textContent).toMatch(/9 of 10 left/);
    await waitFor(() => expect(screen.getByRole('link', { name: 'Yiğit B.' })).toBeTruthy(), T);
  });
});

describe('entra mode', () => {
  it('hides Users from the Settings navigation', async () => {
    renderApp('/settings');
    const nav = await screen.findByRole('navigation', { name: 'Settings sections' }, T);
    expect(nav.textContent).not.toContain('Users');
  });
});
