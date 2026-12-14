import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import * as db from '../mocks/db';
import { renderApp } from './renderApp';

afterEach(cleanup);
const T = { timeout: 5000 };

describe('approvals fingerprints', () => {
  // The API sends a change item's fingerprint only to the request's maker and
  // approvers while it is open; everyone else, and everyone afterwards, gets "".
  it('shows a dash for a fingerprint the API withholds', async () => {
    const cr = db.changeRequests.find((c) => c.status === 'applied')!;
    const saved = cr.items[0].fingerprint;
    cr.items[0].fingerprint = '';
    try {
      await renderApp(`/approvals/${cr.id}`);
      const table = await screen.findByRole('table', { name: 'Requested changes' }, T);
      const row = within(table).getByText(cr.items[0].key!).closest('tr')!;
      expect(within(row).getByText('—')).toBeInTheDocument();
      expect(row.querySelector('.fp')).toBeNull();
      expect(screen.queryByText(saved)).toBeNull();
      expect(screen.getByText('Fingerprints are shown to the maker and the approvers while the request is open.')).toBeInTheDocument();
    } finally {
      cr.items[0].fingerprint = saved;
    }
  });
});
