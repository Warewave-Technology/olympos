import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderApp } from './renderApp';

afterEach(cleanup);
const T = { timeout: 5000 };

describe('Security › Runtime', () => {
  it('lists incidents highest severity first, with the sensor gap and redacted commands', async () => {
    renderApp('/security?cluster=all&tab=runtime');
    const card = await screen.findByRole('region', { name: 'Runtime incidents' }, T);
    const table = await within(card).findByRole('table', {}, T);
    const rows = within(table).getAllByRole('row').slice(1);
    expect(within(rows[0]).getByText('Critical')).toBeTruthy();
    expect(within(table).getByText('Drop and execute new binary in container')).toBeTruthy();
    // "•••" marks the value removed in the cluster.
    expect(within(table).getAllByLabelText('removed value').length).toBeGreaterThan(0);
    const gap = (await screen.findByText('Sensor gap.', {}, T)).closest('.note');
    expect(gap?.textContent).toMatch(/Sensor gap\. 2 nodes on onprem-factory-01 have no working sensor/);
    await waitFor(() => expect(screen.getAllByRole('tab').some((t) => /Runtime.*critical/.test(t.textContent ?? ''))).toBe(true), T);
  });

  it('acknowledges and resolves an incident; resolving needs a note', async () => {
    const user = userEvent.setup();
    renderApp('/security?cluster=all&tab=runtime');
    const card = await screen.findByRole('region', { name: 'Runtime incidents' }, T);
    await user.click(await within(card).findByRole('link', { name: 'Outbound connection to mining pool port' }, T));
    await screen.findByRole('heading', { name: /Outbound connection to mining pool port/ }, T);
    expect(screen.getByLabelText('Process tree of the latest event').textContent).toContain('curl -s http://203.0.113.50:3333/');
    expect(screen.getByText(/Run these yourself with your own cluster access/)).toBeTruthy();

    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    const ack = await screen.findByRole('dialog', { name: 'Acknowledge incident' }, T);
    await user.click(within(ack).getByRole('button', { name: 'Acknowledge' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    await screen.findByText('Acknowledged', {}, T);
    expect(screen.queryByRole('button', { name: 'Acknowledge' })).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Resolve with note' }));
    const res = await screen.findByRole('dialog', { name: 'Resolve with note' }, T);
    const go = within(res).getByRole('button', { name: 'Resolve' }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
    await user.type(within(res).getByLabelText('Note'), 'Blocked egress; image rebuilt.');
    await user.click(go);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    await screen.findByText('Resolved', {}, T);
    expect(screen.getByText('Blocked egress; image rebuilt.')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Resolve with note' })).toBeNull();
  });

  it('shows the sensors, the gap and how to enable a cluster', async () => {
    renderApp('/security/runtime/sensors');
    const gaps = await screen.findByRole('region', { name: 'Nodes without a working sensor' }, T);
    const table = await within(gaps).findByRole('table', {}, T);
    expect(within(table).getAllByText('Kernel too old').length).toBe(2);
    expect(within(table).getAllByText(/Linux 5\.8 or later/).length).toBe(2);
    const clusters = screen.getByRole('region', { name: 'Clusters' });
    await within(clusters).findAllByText('Not enabled', {}, T);
    expect(within(clusters).getByText(/--set runtime\.enabled=true/)).toBeTruthy();
  });

  it('adds a Runtime column to the security overview', async () => {
    renderApp('/security');
    const table = await screen.findByRole('table', { name: /Security by cluster/ }, T);
    await within(table).findByRole('columnheader', { name: /Runtime/ }, T);
    expect((await within(table).findAllByText('Off', {}, T)).length).toBeGreaterThan(0);
    await waitFor(() => expect(within(table).getByText('onprem-factory-01').closest('tr')?.textContent).toMatch(/gap 2/), T);
  });
});
