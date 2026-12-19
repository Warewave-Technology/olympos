// Context links of Metrics (v0.11, SPEC §23.5): a vault's and a NATS cluster's Metrics tab, and a Backups target's
// Metrics link, only where the cluster has a Prometheus Olympos reads.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import * as db from '../mocks/db';
import { queueFixtures } from '../mocks/queues';
import { renderApp } from './renderApp';
import '../mocks/handlers';

const T = { timeout: 4000 };

afterEach(() => cleanup());

describe('Metrics context links', () => {
  it('gives a vault a Metrics tab with the Vault · OpenBao dashboard on its cluster and namespace', async () => {
    const v = db.vaults[0];
    await renderApp(`/vaults/${v.id}?tab=metrics`);
    const tabs = await screen.findByRole('navigation', { name: 'Vault sections' }, T);
    expect(await within(tabs).findByRole('link', { name: 'Metrics' }, T)).toBeTruthy();
    const open = await screen.findByRole('link', { name: 'Open the dashboard' }, T);
    expect(open.getAttribute('href')).toContain('/monitoring/metrics/vault');
    expect(open.getAttribute('href')).toContain(`var-namespace=${v.target.namespace}`);
    expect(await screen.findByRole('region', { name: 'Unsealed' }, T)).toBeTruthy();
  });

  it('gives a NATS cluster a Metrics tab over 7 days', async () => {
    const c = queueFixtures[0].row;
    await renderApp(`/queues/${c.id}?tab=metrics`);
    const tabs = await screen.findByRole('navigation', { name: 'NATS cluster sections' }, T);
    expect(within(tabs).getByRole('link', { name: 'Metrics' })).toBeTruthy();
    const open = await screen.findByRole('link', { name: 'Open the dashboard' }, T);
    expect(open.getAttribute('href')).toContain('/monitoring/metrics/nats');
    expect(open.getAttribute('href')).toContain('from=now-7d');
    expect(await screen.findByRole('region', { name: /Consumer pending/ }, T)).toBeTruthy();
  });

  it('links a Backups target to its dashboard, only where the cluster has a Prometheus', async () => {
    await renderApp('/backups?tab=candidates');
    const links = await screen.findAllByRole('link', { name: /^Metrics of / }, T);
    expect(links.length).toBeGreaterThan(0);
    for (const l of links) expect(l.getAttribute('href')).toMatch(/\/monitoring\/metrics\/(postgresql|clickhouse|vault)\?/);
  });
});
