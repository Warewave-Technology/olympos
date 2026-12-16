// Queues diagnoses and alerts (v0.9 Q4, SPEC §21.5): the Attention column and the Open alerts KPI, consumer states, the
// slow-consumer connections, the cluster's Alerts tab with overrides, and Settings › Queues' default alerts and collection.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import { queueFixtures, resetQueueSettings } from '../mocks/queues';
import { attentionGroups } from '../ui/queues';
import { renderApp } from './renderApp';
import '../mocks/handlers';

const T = { timeout: 4000 };
const prod = () => queueFixtures[0].row;
const asRole = (role: string) => localStorage.setItem('olympos.mock.role', role);

beforeEach(() => resetQueueSettings());
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  localStorage.removeItem('olympos.mock.role');
});

const bodyOf = (spy: { mock: { calls: unknown[][] } }, path: string, method: string) => {
  const call = spy.mock.calls.find((c) => String(c[0]).includes(path) && (c[1] as RequestInit | undefined)?.method === method);
  return call ? JSON.parse(String((call[1] as RequestInit).body)) : undefined;
};

describe('Diagnoses on the screens', () => {
  it('the overview has an Attention column, worst first, and the Open alerts KPI', async () => {
    await renderApp('/queues');
    const table = await screen.findByRole('table', { name: 'NATS clusters' }, T);
    const row = within(table).getByRole('row', { name: /Open nats on prod-aks-weu-01/ });
    const badges = within(row)
      .getAllByText(/stuck on acks|growing lag|near a limit|slow consumers/)
      .map((b) => b.textContent);
    expect(badges[0]).toBe('1 stuck on acks');
    expect(within(row).getByText('+2')).toBeTruthy();
    // Info findings (a restart, R1 streams) are not badges on the overview.
    expect(within(row).queryByText(/restarted|R1 streams/)).toBeNull();
    const kpis = screen.getByRole('region', { name: 'NATS totals' });
    expect(within(kpis).getByText('Open alerts')).toBeTruthy();
    expect(within(kpis).getByText('1 with growing lag')).toBeTruthy();
    expect(within(kpis).getByText(/^ORDERS › orders-worker is stuck on acks \+5$/)).toBeTruthy();
  });

  it('consumers have a state, filtered from the URL', async () => {
    await renderApp(`/queues/${prod().id}?tab=consumers&state=stuck`);
    const table = await screen.findByRole('table', { name: 'Consumers' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2));
    expect(within(table).getByText('Stuck on acks')).toBeTruthy();
    cleanup();
    await renderApp(`/queues/${prod().id}?tab=consumers`);
    const all = await screen.findByRole('table', { name: 'Consumers' }, T);
    expect(within(all).getByText('Inactive · 2 days')).toBeTruthy();
    expect(within(all).getAllByText('OK').length).toBe(2);
  });

  it('the stream page states the diagnosis under the chart', async () => {
    await renderApp(`/queues/${prod().id}?tab=streams&stream=ORDERS&account=APP&consumer=orders-worker`);
    await screen.findByRole('table', { name: 'Consumers of the stream' }, T);
    const notes = screen.getAllByRole('status').map((n) => n.textContent);
    expect(notes.some((t) => t!.startsWith('ORDERS › orders-worker is stuck on acks.') && t!.includes('Looks stuck on acks'))).toBe(true);
    cleanup();
    await renderApp(`/queues/${prod().id}?tab=streams&stream=AUDIT_LOG&account=APP`);
    expect((await screen.findByText(/^Stream AUDIT_LOG at 91 % of max bytes/, {}, T)).closest('.note')!.className).toContain('warn');
  });

  it('the streams table has an Attention column', async () => {
    await renderApp(`/queues/${prod().id}?tab=streams`);
    const table = await screen.findByRole('table', { name: 'Streams' }, T);
    const audit = within(table).getByRole('row', { name: 'Open stream AUDIT_LOG' });
    expect(within(audit).getByText('1 near a limit')).toBeTruthy();
  });

  it('the slow consumer filter lists the connections the servers closed as slow consumers', async () => {
    await renderApp(`/queues/${prod().id}?tab=connections&state=slow`);
    const table = await screen.findByRole('table', { name: 'Connections' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2));
    expect(within(table).getByText('Slow consumer')).toBeTruthy();
    expect(within(table).getByText(/^closed 9 min ago/)).toBeTruthy();
    cleanup();
    await renderApp(`/queues/${prod().id}?tab=connections`);
    const open = await screen.findByRole('table', { name: 'Connections' }, T);
    expect(within(open).queryByText('Slow consumer')).toBeNull();
  });

  it('groups findings by rule, worst first', () => {
    const g = attentionGroups([
      { rule: 'stream_r1', severity: 'info', title: 'a' },
      { rule: 'consumer_lag', severity: 'warn', title: 'b' },
      { rule: 'consumer_lag', severity: 'warn', title: 'c' },
      { rule: 'server_down', severity: 'crit', title: 'd' },
    ]);
    expect(g.map((x) => x.text)).toEqual(['servers down', '2 growing lag', 'R1 streams']);
    expect(attentionGroups([{ rule: 'stream_r1', severity: 'info', title: 'a' }], false)).toEqual([]);
  });
});

describe("A cluster's Alerts tab", () => {
  it('lists the open alerts, the settings on the cluster and the resolved ones; an operator overrides one', async () => {
    const user = userEvent.setup();
    const spy = vi.spyOn(window, 'fetch');
    await renderApp(`/queues/${prod().id}?tab=alerts`);
    const open = await screen.findByRole('table', { name: 'Open alerts' }, T);
    expect(within(open).getByText('ORDERS › orders-worker is stuck on acks')).toBeTruthy();
    expect(within(open).getAllByRole('row')).toHaveLength(5);
    const resolved = screen.getByRole('table', { name: 'Resolved alerts' });
    expect(within(resolved).getByText('cleared')).toBeTruthy();
    const rules = screen.getByRole('table', { name: 'Alert settings' });
    expect(within(rules).getAllByRole('row')).toHaveLength(10);

    await user.click(within(rules).getByRole('button', { name: 'Override Consumer lag growing on this cluster' }));
    const dialog = await screen.findByRole('dialog', { name: /Override on nats/ });
    const minutes = within(dialog).getByLabelText(/Grows for/);
    await user.clear(minutes);
    await user.type(minutes, '30');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    expect(bodyOf(spy, `/queues/clusters/${prod().id}/alerts/consumer_lag`, 'PUT')).toEqual({ enabled: true, params: { minutes: 30, pending: 1000 }, channel_id: null });
    expect(await within(rules).findByText('This cluster', {}, T)).toBeTruthy();
    expect(within(rules).getByText('Pending grows for 30 min and is above 1,000')).toBeTruthy();
    expect(within(rules).getByText('Default: Pending grows for 15 min and is above 1,000')).toBeTruthy();

    // Out of bounds: the server's field error shows on the field.
    await user.click(within(rules).getByRole('button', { name: 'Edit the override of Consumer lag growing on this cluster' }));
    const again = await screen.findByRole('dialog', { name: /Edit the override on nats/ });
    const m2 = within(again).getByLabelText(/Grows for/);
    await user.clear(m2);
    await user.type(m2, '2');
    await user.click(within(again).getByRole('button', { name: 'Save' }));
    expect((await within(again).findByText('From 5 to 120.', {}, T)).getAttribute('role')).toBe('alert');
    await user.click(within(again).getByRole('button', { name: 'Cancel' }));

    await user.click(within(rules).getByRole('button', { name: 'Use the default for Consumer lag growing' }));
    await waitFor(() => expect(within(rules).queryByText('This cluster')).toBeNull(), T);
  });

  it('a viewer sees the alerts without the override buttons', async () => {
    asRole('viewer');
    await renderApp(`/queues/${prod().id}?tab=alerts`);
    const rules = await screen.findByRole('table', { name: 'Alert settings' }, T);
    expect(within(rules).queryByRole('button', { name: /^(Override|Edit|Use the default)/ })).toBeNull();
    expect(screen.getByText('Overrides need the operator role on this cluster.')).toBeTruthy();
  });

  it('an empty table explains, without a button', async () => {
    await renderApp(`/queues/${queueFixtures[3].row.id}?tab=alerts`);
    const empty = await screen.findByText('No open alert', {}, T);
    expect(within(empty.closest('.state')!).queryAllByRole('button')).toHaveLength(0);
  });
});

describe('Settings › Queues: default alerts and collection', () => {
  it('lists the default alerts; picking channels routes the alert and its resolved event both', async () => {
    const user = userEvent.setup();
    const spy = vi.spyOn(window, 'fetch');
    await renderApp('/settings/queues');
    const table = await screen.findByRole('table', { name: 'Default alerts' }, T);
    expect(within(table).getAllByRole('row')).toHaveLength(10);
    expect(within(table).getByText('Ack pending at max for 5 min, and no ack for as long')).toBeTruthy();
    // No route by default.
    expect(within(table).getAllByText('no channel: shown in Olympos only')).toHaveLength(9);

    await user.click(within(table).getByRole('button', { name: 'Edit the default alert Consumer stuck on acks' }));
    const dialog = await screen.findByRole('dialog', { name: 'Default alert' }, T);
    expect(within(dialog).getByText('queue.consumer_stuck_resolved')).toBeTruthy();
    await user.click(await within(dialog).findByRole('checkbox', { name: '#infra-backups' }, T));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    const ch = db.channels.find((c) => c.name === '#infra-backups')!;
    expect(bodyOf(spy, '/queues/alert-settings/consumer_stuck', 'PUT')).toEqual({ enabled: true, params: { minutes: 5 }, channel_ids: [ch.id] });
    expect(ch.routes).toEqual(expect.arrayContaining(['queue.consumer_stuck', 'queue.consumer_stuck_resolved']));
    expect(await within(table).findByText('#infra-backups', {}, T)).toBeTruthy();
  });

  it('a scoped operator reads the defaults without Edit; only an admin changes collection', async () => {
    asRole('viewer');
    await renderApp('/settings/queues');
    const table = await screen.findByRole('table', { name: 'Default alerts' }, T);
    expect(within(table).queryByRole('button', { name: /^Edit/ })).toBeNull();
    expect(await screen.findByText(/Collected every 30 s; history kept 14 days at full detail, then hourly for 90 days/, {}, T)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Change collection' })).toBeNull();
    expect(screen.getByText('Changing them needs the admin role with scope all.')).toBeTruthy();
  });

  it('an admin changes the collection interval and the retentions', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/queues');
    await user.click(await screen.findByRole('button', { name: 'Change collection' }, T));
    const dialog = await screen.findByRole('dialog', { name: 'Change collection' });
    const iv = within(dialog).getByLabelText('Interval (seconds)');
    await user.clear(iv);
    await user.type(iv, '10');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('From 15 to 300 seconds.', {}, T)).toBeTruthy();
    await user.clear(iv);
    await user.type(iv, '60');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    expect(screen.getByText(/Collected every minute; history kept 14 days/)).toBeTruthy();
  });
});
