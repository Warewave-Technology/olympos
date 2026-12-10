// Backups › Jobs: the Restore test column and Run test now (docs/design/restore-tests.html, "Backups › Jobs: a Restore
// test column"), against the mock jobs of web/src/mocks/restoreTests.ts.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import { describeCron } from '../lib/cron';
import { testRuns } from '../mocks/restoreTests';
import { renderApp } from './renderApp';

const T = { timeout: 5000 };
afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.role');
});

async function jobsTable() {
  await renderApp('/backups?tab=jobs&cluster=all');
  const table = await screen.findByRole('table', { name: 'Backup jobs' }, T);
  await within(table).findByText('events-ch', { exact: true }, T);
  return table;
}
const rowOf = (table: HTMLElement, service: string) => within(table).getAllByRole('row').find((r) => within(r).queryByText(service, { exact: true }))!;
const cellOf = (table: HTMLElement, service: string) => {
  const col = within(table).getAllByRole('columnheader').findIndex((h) => h.textContent === 'Restore test');
  return within(rowOf(table, service)).getAllByRole('cell')[col];
};

describe('Backups › Jobs: Restore test column', () => {
  it('shows the mockup rows: badge, link and sub-line', async () => {
    const table = await jobsTable();
    const headers = within(table).getAllByRole('columnheader').map((h) => h.textContent);
    expect(headers.indexOf('Restore test')).toBe(headers.indexOf('Last run') + 1);

    const events = cellOf(table, 'events-ch');
    expect(within(events).getByText('Passed')).toHaveClass('ok');
    expect(within(events).getByRole('link', { name: /Passed/ })).toHaveAttribute('href', expect.stringMatching(/^\/backups\/restore-tests\?job=/));
    expect(events).toHaveTextContent(/ · backup .+ old/);

    const billing = cellOf(table, 'billing-pg');
    expect(within(billing).getByText('Failed')).toHaveClass('crit');
    expect(within(billing).getByText('Cleanup pending')).toHaveClass('crit');

    const metrics = cellOf(table, 'metrics-ch');
    expect(within(metrics).getByText('Failed')).toHaveClass('crit');
    expect(metrics).toHaveTextContent('did not start: no runner has room');

    const orders = cellOf(table, 'orders-pg');
    expect(within(orders).getByText('Partly tested')).toHaveClass('warn');
    expect(orders).toHaveTextContent('extension postgis is not on the image');
    expect(orders).not.toHaveTextContent('partly tested:');

    expect(cellOf(table, 'openbao')).toHaveTextContent('Not available for Vault');
    expect(within(cellOf(table, 'openbao')).queryByRole('link')).toBeNull();
    expect(within(rowOf(table, 'openbao')).queryByRole('button', { name: /restore test/ })).toBeNull();
  });

  it('caps a long sub-line to one line, the whole line in its title', async () => {
    const table = await jobsTable();
    const billing = cellOf(table, 'billing-pg');
    const sub = billing.querySelector('.line-trunc')!;
    expect(sub).not.toBeNull();
    const first = testRuns.find((r) => r.target_service === 'billing-pg' && r.status === 'failed')!.error.split('\n')[0];
    expect(sub).toHaveAttribute('title', first);
    expect(sub).toHaveTextContent(first);
  });

  it('a missed test says why, as the history does', async () => {
    const j = db.jobs.find((x) => x.target.service === 'events-ch')!;
    const saved = j.last_restore_test;
    j.last_restore_test = { ...saved!, status: 'missed', started_at: null, error: 'no runner was free before the slot ended' };
    try {
      const table = await jobsTable();
      const events = cellOf(table, 'events-ch');
      expect(within(events).getByText('Missed')).toHaveClass('crit');
      expect(events).toHaveTextContent('no runner was free before the slot ended');
    } finally {
      j.last_restore_test = saved;
    }
  });

  it('keeps Cleanup pending when a newer test of the job is queued', async () => {
    const user = userEvent.setup();
    const j = db.jobs.find((x) => x.target.service === 'billing-pg')!;
    const saved = j.last_restore_test;
    const table = await jobsTable();
    expect(within(cellOf(table, 'billing-pg')).getByText('Cleanup pending')).toBeInTheDocument();
    await user.click(within(rowOf(table, 'billing-pg')).getByRole('button', { name: 'Run a restore test of billing-pg now' }));
    try {
      await within(cellOf(table, 'billing-pg')).findByText('Queued', {}, T);
      expect(within(cellOf(table, 'billing-pg')).getByText('Cleanup pending')).toHaveClass('crit');
    } finally {
      const queued = testRuns.findIndex((r) => r.target_service === 'billing-pg' && r.status === 'queued');
      if (queued >= 0) testRuns.splice(queued, 1);
      j.last_restore_test = saved;
    }
  });

  it('disables Run test now on a paused or disabled job, and says why', async () => {
    const j = db.jobs.find((x) => x.target.service === 'events-ch')!;
    try {
      j.enabled = false;
      let table = await jobsTable();
      let btn = within(rowOf(table, 'events-ch')).getByRole('button', { name: 'Run a restore test of events-ch now' });
      expect(btn).toBeDisabled();
      expect(btn).toHaveAttribute('title', 'This job is disabled');
      cleanup();
      j.enabled = true;
      j.paused_reason = 'target_gone';
      table = await jobsTable();
      btn = within(rowOf(table, 'events-ch')).getByRole('button', { name: 'Run a restore test of events-ch now' });
      expect(btn).toBeDisabled();
      expect(btn).toHaveAttribute('title', 'This job is paused');
    } finally {
      j.enabled = true;
      j.paused_reason = '';
    }
  });

  it('Off with a past test keeps a History link and no Run test now', async () => {
    const table = await jobsTable();
    const ledger = cellOf(table, 'ledger-pg');
    expect(ledger).toHaveTextContent('Off');
    expect(within(ledger).getByRole('link', { name: 'History' })).toHaveAttribute('href', expect.stringMatching(/^\/backups\/restore-tests\?job=/));
    expect(within(rowOf(table, 'ledger-pg')).queryByRole('button', { name: /restore test/ })).toBeNull();
  });

  it('disables Run test now while a test is running', async () => {
    const table = await jobsTable();
    const btn = within(rowOf(table, 'queue-pg')).getByRole('button', { name: 'Run a restore test of queue-pg now' });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute('title', 'A restore test of this job is already queued or running');
  });

  it('answers a 409 with the server wording when another test was queued meanwhile', async () => {
    const user = userEvent.setup();
    const table = await jobsTable();
    // the list below is stale: someone queued a test of metrics-ch after it loaded
    const stale = { ...testRuns.find((r) => r.target_service === 'metrics-ch')!, id: 'stale-run', status: 'queued' as const };
    testRuns.unshift(stale);
    try {
      await user.click(within(rowOf(table, 'metrics-ch')).getByRole('button', { name: 'Run a restore test of metrics-ch now' }));
      expect(await screen.findByText(/Could not queue the restore test: .*already queued or running/, {}, T)).toBeInTheDocument();
    } finally {
      testRuns.splice(testRuns.indexOf(stale), 1);
    }
  });

  it('Run test now queues a test', async () => {
    const user = userEvent.setup();
    const table = await jobsTable();
    const before = testRuns.length;
    await user.click(within(rowOf(table, 'events-ch')).getByRole('button', { name: 'Run a restore test of events-ch now' }));
    expect(await screen.findByText('Restore test queued.', {}, T)).toBeInTheDocument();
    expect(testRuns.length).toBe(before + 1);
    expect(testRuns[0]).toMatchObject({ trigger: 'manual', status: 'queued', target_service: 'events-ch' });
    // the list reloads: the job's last test is now queued, so the button is disabled
    await waitFor(() => expect(within(rowOf(table, 'events-ch')).getByRole('button', { name: 'Run a restore test of events-ch now' })).toBeDisabled(), T);
  });

  it('a viewer has no Run test now, but the badges still link to the history', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    const table = await jobsTable();
    expect(within(table).queryByRole('button', { name: /restore test/ })).toBeNull();
    expect(within(cellOf(table, 'billing-pg')).getByRole('link', { name: /Failed/ })).toHaveAttribute('href', expect.stringMatching(/^\/backups\/restore-tests\?job=/));
  });
});

describe('Backups › Jobs: a table that fits a laptop', () => {
  const cell = (table: HTMLElement, service: string, header: string) => {
    const col = within(table).getAllByRole('columnheader').findIndex((h) => h.textContent === header);
    return within(rowOf(table, service)).getAllByRole('cell')[col];
  };

  it('has no Status column: a paused or disabled job says so in Next run', async () => {
    const j = db.jobs.find((x) => x.target.service === 'events-ch')!;
    try {
      let table = await jobsTable();
      expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Target', 'Schedule', 'Destination', 'Next run', 'Last run', 'Restore test', 'Est. monthly', 'Actions']);
      expect(cell(table, 'events-ch', 'Next run').textContent).not.toMatch(/Paused|Disabled/);
      cleanup();
      j.enabled = false;
      table = await jobsTable();
      expect(within(cell(table, 'events-ch', 'Next run')).getByText('Disabled')).toHaveClass('badge');
      cleanup();
      j.enabled = true;
      j.paused_reason = 'target_gone';
      table = await jobsTable();
      expect(within(cell(table, 'events-ch', 'Next run')).getByText('Paused · target gone')).toHaveClass('warn');
    } finally {
      j.enabled = true;
      j.paused_reason = '';
    }
  });

  it('puts what the cron means and the zone under the cron, the cost under the transfer, and the runs over the settings', async () => {
    const table = await jobsTable();
    const j = db.jobs.find((x) => x.target.service === 'events-ch')!;
    const schedule = cell(table, 'events-ch', 'Schedule');
    expect([...schedule.children].map((c) => c.textContent)).toEqual([j.cron, describeCron(j.cron), j.timezone]);
    expect(describeCron(j.cron)).toMatch(/^Daily \d\d:\d\d$/);
    // every job's transfer and cost, on every width (no class that hides the column)
    const est = cell(table, 'events-ch', 'Est. monthly');
    expect(est.className).not.toMatch(/col-wide/);
    expect(est.children[0]).toHaveTextContent(/^\d[\d.]* [KMGT]?B$/);
    expect(est.children[1]).toHaveTextContent(j.estimated_monthly_cost != null ? /^≈ / : /^no rate$/);
    const rows = rowOf(table, 'events-ch').querySelector('.actions-rows')!.children;
    expect([...rows].map((r) => [...r.children].map((b) => b.textContent))).toEqual([
      ['Run now', 'Run test now'],
      ['Pause', 'Edit'],
    ]);
  });
});
