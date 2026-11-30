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
    // Pod and node share a column, so Count stays inside the card.
    const events = screen.getByRole('table', { name: 'Events' });
    expect(within(events).getAllByRole('columnheader').map((h) => h.textContent?.trim())).toEqual(['Time', 'Pod · node', 'Command (redacted)', 'Count']);
    expect(within(events).getAllByRole('row')[1].textContent).toMatch(/etl-runner-.*ip-10-2-\d+-17/);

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

describe('Security › Runtime › Exceptions', () => {
  afterEach(() => localStorage.removeItem('olympos.mock.role'));

  it('lists exceptions with scope, reason, expiry and hits; expired ones as history', async () => {
    renderApp('/security/runtime/sensors');
    const card = await screen.findByRole('region', { name: 'Exceptions' }, T);
    const table = await within(card).findByRole('table', {}, T);
    expect(within(table).getByText('Argo CD talks to the API by design.')).toBeTruthy();
    expect(within(table).getByText(/Expired 4 days ago/)).toBeTruthy();
    expect(within(table).queryByText('Never')).toBeNull();
    expect(within(card).getByRole('button', { name: 'Add exception' })).toBeTruthy();
  });

  it('offers no exception without an expiry', async () => {
    const user = userEvent.setup();
    renderApp('/security/runtime/sensors');
    const card = await screen.findByRole('region', { name: 'Exceptions' }, T);
    await user.click(await within(card).findByRole('button', { name: 'Add exception' }, T));
    const dlg = await screen.findByRole('dialog', { name: 'Add exception' }, T);
    const exp = within(dlg).getByLabelText('Expires') as HTMLSelectElement;
    expect(exp.value).toBe('90');
    expect([...exp.options].map((o) => o.textContent)).toEqual(['30 days', '90 days (suggested)', '180 days', '365 days (the longest)']);
  });

  it('creates an exception from an incident and resolves the incidents it covers', async () => {
    const user = userEvent.setup();
    renderApp('/security?cluster=all&tab=runtime');
    const card = await screen.findByRole('region', { name: 'Runtime incidents' }, T);
    await user.click(await within(card).findByRole('link', { name: 'Launch Package Management Process in Container' }, T));
    await user.click(await screen.findByRole('button', { name: 'Create exception' }, T));
    const dlg = await screen.findByRole('dialog', { name: 'Add exception' }, T);
    expect((within(dlg).getByLabelText('Falco rule') as HTMLInputElement).value).toBe('Launch Package Management Process in Container');
    expect((within(dlg).getByLabelText('Clusters') as HTMLInputElement).value).toBe('olympos.io/cluster=onprem-factory-01');
    expect((within(dlg).getByLabelText('Workload name') as HTMLInputElement).value).toBe('line-agent');
    const add = within(dlg).getByRole('button', { name: 'Add exception' }) as HTMLButtonElement;
    expect(add.disabled).toBe(true);
    await user.type(within(dlg).getByLabelText('Reason'), 'The line agent installs curl at start.');
    await user.click(add);
    const done = await screen.findByRole('dialog', { name: 'Exception added' }, T);
    expect(done.textContent).toMatch(/1 open incident it covers stays open/);
    await user.click(within(done).getByRole('button', { name: 'Resolve the 1 open incident' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    await screen.findByText('Resolved', {}, T);
    expect(screen.getByText('Covered by the runtime exception: The line agent installs curl at start.')).toBeTruthy();
  });

  it('hides exception controls from an operator', async () => {
    localStorage.setItem('olympos.mock.role', 'operator');
    renderApp('/security/runtime/sensors');
    const card = await screen.findByRole('region', { name: 'Exceptions' }, T);
    await within(card).findByRole('table', {}, T);
    expect(within(card).queryByRole('button', { name: 'Add exception' })).toBeNull();
    expect(within(card).queryByRole('button', { name: 'Edit' })).toBeNull();
  });
});

describe('Security › Runtime › Process baseline', () => {
  it('shows the baseline per cluster and per workload, with days left while learning', async () => {
    renderApp('/security/runtime/sensors');
    const card = await screen.findByRole('region', { name: 'Process baseline' }, T);
    const table = await within(card).findByRole('table', {}, T);
    expect(within(table).getByText('invoice-worker', { exact: false })).toBeTruthy();
    expect(within(table).getAllByText(/Learning · 5 days left/).length).toBe(2);
    expect(within(table).getAllByText('Active').length).toBe(3);
    const clusters = screen.getByRole('region', { name: 'Clusters' });
    expect(await within(clusters).findByText('Active · 3', {}, T)).toBeTruthy();
    expect(within(clusters).getByText('Learning · 2')).toBeTruthy();
  });
});
