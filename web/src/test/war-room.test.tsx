// The war room (v0.11, SPEC §23.7): full screen, a tile per cluster, charts across clusters and Firing now.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import { renderApp } from './renderApp';
import '../mocks/handlers';
import { firingLate } from '../mocks/metrics';

const T = { timeout: 4000 };

afterEach(() => {
  cleanup();
  firingLate.length = 0;
});

describe('War room', () => {
  it('shows a tile per cluster, the charts and Firing now, with no navigation', async () => {
    await renderApp('/war-room');
    const tiles = await screen.findByRole('region', { name: 'Clusters' }, T);
    const prod = await within(tiles).findByRole('article', { name: 'prod-aks-weu-01' }, T);
    expect(await within(prod).findByText('Degraded', {}, T)).toBeTruthy();
    expect(within(prod).getByText('CPU')).toBeTruthy();
    expect(within(tiles).getAllByText('No Prometheus').length).toBeGreaterThan(0);
    const firing = screen.getByRole('region', { name: 'Firing now' });
    expect(await within(firing).findByText('Consumer stuck on acks', {}, T)).toBeTruthy();
    expect(within(firing).getAllByText('Olympos').length).toBeGreaterThan(0);
    expect(screen.getByLabelText('Ingress 5xx rate')).toBeTruthy();
    expect(screen.queryByRole('navigation')).toBeNull();
    expect(screen.getByRole('link', { name: 'Exit' }).getAttribute('href')).toBe('/monitoring');
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
  });

  it('names a cluster whose alerts were late under Firing now', async () => {
    firingLate.push('prod-aks-weu-01');
    await renderApp('/war-room');
    const firing = await screen.findByRole('region', { name: 'Firing now' }, T);
    expect(await within(firing).findByText('Late: prod-aks-weu-01', {}, T)).toBeTruthy();
  });

  // The v0.11.0-rc.2 lab test: a late cluster's tile said "No alerts firing".
  it('does not say that no alerts fire where they could not be read', async () => {
    const quiet = 'prod-aks-weu-02';
    await renderApp('/war-room');
    let tiles = await screen.findByRole('region', { name: 'Clusters' }, T);
    let tile = await within(tiles).findByRole('article', { name: quiet }, T);
    expect(await within(tile).findByText('No alerts firing', {}, T)).toBeTruthy();
    expect(within(tile).getByText('Healthy')).toBeTruthy();
    cleanup();
    firingLate.push(quiet);
    await renderApp('/war-room');
    tiles = await screen.findByRole('region', { name: 'Clusters' }, T);
    tile = await within(tiles).findByRole('article', { name: quiet }, T);
    expect(await within(tile).findByText('Late', {}, T)).toBeTruthy();
    expect(within(tile).getByText('Alerts not read')).toBeTruthy();
    expect(within(tile).queryByText('No alerts firing')).toBeNull();
  });

  // The v0.11.0-rc.3 lab test: so did the tiles of a cluster without a Prometheus and of one whose agent was offline.
  it('does not say it of a cluster that has no Prometheus either', async () => {
    await renderApp('/war-room');
    const tiles = await screen.findByRole('region', { name: 'Clusters' }, T);
    expect(await within(tiles).findAllByText('No alerts firing', {}, T)).toBeTruthy();
    for (const tile of within(tiles).getAllByRole('article')) {
      if (within(tile).queryByText('No Prometheus') || within(tile).queryByText('Agent offline')) {
        expect(within(tile).getByText('Alerts not read')).toBeTruthy();
      }
    }
    expect(within(tiles).getAllByText('Alerts not read').length).toBeGreaterThan(0);
  });

  it('is linked from the Metrics tab’s header', async () => {
    await renderApp('/monitoring');
    expect((await screen.findByRole('link', { name: 'War room' }, T)).getAttribute('href')).toBe('/war-room');
  });
});
