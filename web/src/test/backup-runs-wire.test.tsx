// The runs table says what its two sizes are: under the table, and on hover of the column.
import { cleanup, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { renderApp } from './renderApp';
import '../mocks/handlers';

const T = { timeout: 4000 };

afterEach(cleanup);

describe('Backups · Runs', () => {
  it('explains Size and On the wire', async () => {
    await renderApp('/backups?tab=runs');
    const runs = await screen.findByRole('region', { name: 'Runs' }, T);
    const col = await within(runs).findByRole('button', { name: 'On the wire' }, T);
    const note = within(runs).getByText(/^Size is the backup as stored\. On the wire is what crossed the cluster’s network/);
    expect(note.textContent).toMatch(/what ClickHouse sent directly for a native backup/);
    expect(within(col).getByTitle(note.textContent!)).toHaveTextContent('On the wire');
  });
});
