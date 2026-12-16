// Settings › Queues (v0.9, SPEC §21): the NATS workloads the agents found, read-only.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { queueWorkloads } from '../mocks/queues';
import { annotateCommand, MONITOR_PATHS } from '../pages/settings/Queues';
import { renderApp } from './renderApp';
import '../mocks/handlers';

const T = { timeout: 4000 };

afterEach(() => cleanup());

describe('Settings › Queues', () => {
  it('lists monitored and not monitored workloads, with the annotation to add', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/queues');
    const table = await screen.findByRole('table', { name: 'NATS workloads' }, T);
    expect(within(table).getAllByText('Monitored').length).toBeGreaterThan(0);
    expect(within(table).getByText('Not monitored')).toBeTruthy();
    // A refused port says why nothing is read.
    expect(within(table).getByText('Not read')).toBeTruthy();
    expect(within(table).getByText(/Port 4222 is a NATS client/)).toBeTruthy();
    // Only a workload that is not monitored has Show annotation.
    const show = within(table).getAllByRole('button', { name: /^Show annotation for/ });
    expect(show).toHaveLength(queueWorkloads.filter((w) => w.status === 'not_monitored').length);
    await user.click(show[0]);
    const dialog = await screen.findByRole('dialog', { name: 'Monitor Deployment nats-test' });
    expect(within(dialog).getByLabelText('Annotation').textContent).toContain('olympos.io/queue: nats');
    expect(within(dialog).getByLabelText('kubectl command').textContent).toBe('kubectl -n sandbox annotate deployment nats-test olympos.io/queue=nats');
    // The page is read-only: no other action button but the header's refresh.
    expect(screen.queryByRole('button', { name: /^(Add|New|Save|Delete|Remove)/ })).toBeNull();
  });

  it('names the ten allowlisted paths and has one refresh control', async () => {
    await renderApp('/settings/queues');
    await screen.findByRole('table', { name: 'NATS workloads' }, T);
    const note = screen.getByRole('note');
    for (const p of MONITOR_PATHS) expect(note.textContent).toContain(p);
    expect(MONITOR_PATHS).toHaveLength(10);
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
  });

  it('adds the monitor port to the command only when it is not 8222', () => {
    const w = { ...queueWorkloads[queueWorkloads.length - 1], monitor_port: 9222 };
    expect(annotateCommand(w)).toBe('kubectl -n sandbox annotate deployment nats-test olympos.io/queue=nats olympos.io/queue-monitor-port=9222');
  });
});
