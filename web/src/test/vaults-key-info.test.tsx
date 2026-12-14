import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import * as db from '../mocks/db';
import { renderApp } from './renderApp';

afterEach(cleanup);
const T = { timeout: 5000 };

describe('Vaults page · keys table', () => {
  it('shows the version Olympos last wrote a key in, else the current version, never "vnull"', async () => {
    const vault = db.vaults[0];
    const s = db.secrets[vault.id][0];
    const ki = s.key_info!;
    // A key Olympos never wrote: the server sends version and changed_at null.
    Object.assign(ki[4], { version: null, changed_at: null, request_id: null, source: 'unknown' });
    Object.assign(ki[0], { version: 5, changed_at: '2026-10-28T09:00:00Z', source: 'olympos' });
    await renderApp(`/vaults-legacy?vault=${vault.id}&mount=${encodeURIComponent(s.mount)}&path=${encodeURIComponent(s.path)}`);

    const row = async (key: string) => (await screen.findByText(key, { selector: 'td' }, T)).closest('tr')!;
    const unknown = await row(s.keys[4]);
    expect(unknown).not.toHaveTextContent('vnull');
    expect(within(unknown).getAllByRole('cell')[2]).toHaveTextContent(new RegExp(`^v${s.current_version}$`));
    const written = await row(s.keys[0]);
    expect(within(written).getAllByRole('cell')[2]).toHaveTextContent(/^v5 · /);
    expect(document.body).not.toHaveTextContent('vnull');
  });
});
