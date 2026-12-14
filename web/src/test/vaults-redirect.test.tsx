// The old two-pane page took /vaults?vault=<id>&mount=&path=. Those links (notifications, bookmarks) still land on the
// new screens: the secret when a path is given, else the vault.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen } from '@testing-library/react';
import * as db from '../mocks/db';
import { renderApp } from './renderApp';

afterEach(cleanup);
const T = { timeout: 5000 };

const vault = db.vaults[0];
const secret = db.secrets[vault.id][0];

describe('old /vaults?vault= links', () => {
  it('open the secret page when mount and path are given', async () => {
    await renderApp(`/vaults?vault=${vault.id}&mount=${encodeURIComponent(secret.mount)}&path=${encodeURIComponent(secret.path)}`);
    expect(await screen.findByRole('heading', { level: 1, name: new RegExp(secret.path.split('/').pop()!) }, T)).toBeInTheDocument();
    expect(window.location.pathname).toBe(`/vaults/${vault.id}/secret`);
    const q = new URLSearchParams(window.location.search);
    expect(q.get('mount')).toBe(secret.mount);
    expect(q.get('path')).toBe(secret.path);
    expect(q.get('vault')).toBeNull();
  });

  it('open the vault page when only the vault is given', async () => {
    await renderApp(`/vaults?vault=${vault.id}`);
    expect(await screen.findByRole('heading', { level: 1, name: vault.target.service }, T)).toBeInTheDocument();
    expect(window.location.pathname).toBe(`/vaults/${vault.id}`);
    expect(window.location.search).toBe('');
  });

  it('leave the index alone without a vault', async () => {
    await renderApp('/vaults?q=billing');
    expect(await screen.findByRole('heading', { level: 1, name: 'Vaults' }, T)).toBeInTheDocument();
    expect(window.location.pathname).toBe('/vaults');
  });
});
