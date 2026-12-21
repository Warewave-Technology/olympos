// Metrics displays (v0.11, SPEC §23.8): Monitoring › Displays for operators, and /display on a screen: a pairing
// code, then the playlist without anyone signed in; "updated … ago" amber after 2 missed refreshes, red after 5 min.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderApp } from './renderApp';
import '../mocks/handlers';
import { resetDisplays } from '../mocks/displays';
import { staleTone } from '../pages/warroom/WarRoom';

const T = { timeout: 4000 };

beforeEach(() => {
  resetDisplays();
  localStorage.removeItem('olympos.mock.role');
});
afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.role');
});

describe('Monitoring › Displays', () => {
  it('lists the displays with their status, and New display is the header’s one action', async () => {
    await renderApp('/monitoring?tab=displays');
    const table = await screen.findByRole('table', { name: 'Displays' }, T);
    const noc = (await within(table).findByText('NOC wall', {}, T)).closest('tr')!;
    expect(within(noc).getByText('Online')).toBeTruthy();
    // The dashboards' titles come with their own read.
    expect(await within(noc).findByText(/War room → Cluster \(prod-aks-weu-01\)/, {}, T)).toBeTruthy();
    const tv = within(table).getByText('Payments team TV').closest('tr')!;
    expect(within(tv).getByText(/expires in 10 days/)).toBeTruthy();
    const lobby = within(table).getByText('Office lobby').closest('tr')!;
    expect(within(lobby).getByText(/Offline · 16 days/)).toBeTruthy();
    expect(screen.getAllByRole('button', { name: 'New display' })).toHaveLength(1);
    const safe = screen.getByRole('region', { name: 'How displays are kept safe' });
    // Display events follow grant.changed's routes, not Slack by name.
    expect(within(safe).getByText(/the activity log and the channels that get access changes/)).toBeTruthy();
  });

  it('explains an empty list without repeating the header’s button', async () => {
    localStorage.setItem('olympos.mock.displays', '[]');
    await renderApp('/monitoring?tab=displays');
    expect(await screen.findByText('No displays yet', {}, T)).toBeTruthy();
    expect(screen.getAllByRole('button', { name: 'New display' })).toHaveLength(1);
  });

  it('is for operators: a viewer reads why and has no New display', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    await renderApp('/monitoring?tab=displays');
    expect(await screen.findByText('Displays are for operators', {}, T)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'New display' })).toBeNull();
  });

  it('creates a display, then pairs it with the code its screen shows', async () => {
    await renderApp('/monitoring?tab=displays&display=new');
    const dialog = await screen.findByRole('dialog', { name: 'New display' }, T);
    fireEvent.change(within(dialog).getByLabelText('Name'), { target: { value: 'Lobby TV' } });
    fireEvent.change(within(dialog).getByLabelText('Clusters it may show'), { target: { value: 'env=prod' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create display' }));
    const edit = await screen.findByRole('dialog', { name: 'Lobby TV' }, T);
    expect(await screen.findByText(/Created Lobby TV/, {}, T)).toBeTruthy();

    // A wrong code says only that no screen waits with it.
    const code = within(edit).getByLabelText('Code shown on the screen');
    fireEvent.change(code, { target: { value: 'AAA-AAA' } });
    fireEvent.click(within(edit).getByRole('button', { name: 'Pair display' }));
    expect(await within(edit).findByText(/No screen is waiting with this code/, {}, T)).toBeTruthy();

    // The screen asks for a code; typed here, the screen's next poll takes its token.
    const asked = await fetch('/display/api/v1/pair', { method: 'POST' }).then((r) => r.json());
    fireEvent.change(code, { target: { value: asked.code.toLowerCase() } });
    fireEvent.click(within(edit).getByRole('button', { name: 'Pair display' }));
    expect(await screen.findByText(/Paired Lobby TV/, {}, T)).toBeTruthy();
    const poll = await fetch('/display/api/v1/pair').then((r) => r.json());
    expect(poll.state).toBe('paired');
    const me = await fetch('/display/api/v1/me').then((r) => r.json());
    expect(me.name).toBe('Lobby TV');
  });

  it('sets a playlist item’s variables, and asks for those without All before saving', async () => {
    const user = userEvent.setup();
    await renderApp('/monitoring?tab=displays&display=new');
    const dialog = await screen.findByRole('dialog', { name: 'New display' }, T);
    fireEvent.change(within(dialog).getByLabelText('Name'), { target: { value: 'Pod wall' } });
    fireEvent.change(within(dialog).getByLabelText('Clusters it may show'), { target: { value: 'all' } });
    const item = within(dialog).getByRole('group', { name: 'Playlist item 1' });
    await user.click(within(item).getByRole('combobox', { name: 'Dashboard 1' }));
    await user.click(await screen.findByRole('option', { name: 'Pod' }, T));
    await user.click(within(item).getByRole('combobox', { name: 'Cluster 1' }));
    await user.click(await screen.findByRole('option', { name: 'prod-aks-weu-01' }, T));
    // The dashboard page's pickers, with the values of the item's cluster.
    const ns = await within(item).findByRole('combobox', { name: 'Namespace' }, T);
    expect(within(item).getByRole('combobox', { name: 'Pod' })).toBeTruthy();

    // Namespace and Pod have no All: the display would show nothing without them.
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create display' }));
    expect(await within(item).findByText('Choose namespace and pod.', {}, T)).toBeTruthy();
    expect(JSON.parse(localStorage.getItem('olympos.mock.displays') ?? '[]').some((d: { name: string }) => d.name === 'Pod wall')).toBe(false);

    await user.click(ns);
    await user.click(await screen.findByRole('option', { name: 'payments' }, T));
    await user.click(within(item).getByRole('combobox', { name: 'Pod' }));
    await user.click(await screen.findByRole('option', { name: 'refund-worker-768ff44d55-r5hhv' }, T));
    expect(within(item).queryByText('Choose namespace and pod.')).toBeNull();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create display' }));
    expect(await screen.findByText(/Created Pod wall/, {}, T)).toBeTruthy();
    await waitFor(() => {
      const saved = (JSON.parse(localStorage.getItem('olympos.mock.displays') ?? '[]') as { name: string; playlist: { variables?: Record<string, string[]> }[] }[]).find((d) => d.name === 'Pod wall');
      expect(saved?.playlist[0].variables).toEqual({ namespace: ['payments'], pod: ['refund-worker-768ff44d55-r5hhv'] });
    }, T);
  }, 12000);

  it('revokes from the row, after a confirmation', async () => {
    await renderApp('/monitoring?tab=displays');
    fireEvent.click(await screen.findByRole('button', { name: 'Revoke NOC wall' }, T));
    const dialog = await screen.findByRole('dialog', { name: 'Revoke NOC wall?' }, T);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Revoke' }));
    const table = screen.getByRole('table', { name: 'Displays' });
    const noc = within(table).getByText('NOC wall').closest('tr')!;
    expect(await within(noc).findByText('Revoked', {}, T)).toBeTruthy();
    expect(within(noc).queryByRole('button', { name: 'Revoke NOC wall' })).toBeNull();
  });
});

describe('/display', () => {
  it('shows a pairing code, then plays the playlist once the code was entered', async () => {
    await renderApp('/display');
    const shown = await screen.findByLabelText('Pairing code', {}, T);
    await screen.findByText(/^[A-Z2-9]{3}-[A-Z2-9]{3}$/, {}, T);
    expect(screen.queryByRole('navigation')).toBeNull();
    const code = shown.textContent!;
    const pair = await fetch('/api/v1/metrics/displays/d-noc-wall/pair', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': 'mock-csrf' },
      body: JSON.stringify({ code }),
    });
    expect(pair.status).toBe(200);
    // The screen polls every 3 s, then reads what it shows.
    expect(await screen.findByText(/NOC wall/, {}, { timeout: 8000 })).toBeTruthy();
    expect(await screen.findByRole('region', { name: 'Clusters' }, T)).toBeTruthy();
    expect(screen.getByLabelText('Screen 1 of 2')).toBeTruthy();
  }, 12000);

  it('says when its pairing expires, from 14 days before, as the list does', async () => {
    // A screen paired with Payments team TV, whose token expires in 10 days.
    localStorage.setItem('olympos.mock.displayToken', 'd-payments-tv');
    await renderApp('/display');
    expect(await screen.findByText(/Payments team TV/, {}, T)).toBeTruthy();
    expect(await screen.findByText(/expires in 10 days/, {}, T)).toBeTruthy();
    cleanup();
    // NOC wall has 89 days left: nothing to say yet.
    localStorage.setItem('olympos.mock.displayToken', 'd-noc-wall');
    await renderApp('/display');
    expect(await screen.findByText(/NOC wall/, {}, T)).toBeTruthy();
    expect(screen.queryByText(/expires in/)).toBeNull();
  });

  it('colours "updated … ago": amber after 2 missed refreshes, red after 5 minutes', () => {
    const now = 1_000_000_000;
    expect(staleTone(now - 20_000, now, 30_000)).toBe('');
    expect(staleTone(now - 64_000, now, 30_000)).toBe('');
    expect(staleTone(now - 66_000, now, 30_000)).toBe('warn');
    expect(staleTone(now - 299_000, now, 30_000)).toBe('warn');
    expect(staleTone(now - 301_000, now, 30_000)).toBe('crit');
    expect(staleTone(0, now, 30_000)).toBe('');
  });
});
