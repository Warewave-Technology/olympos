// Backups › Restore tests: a job's history with the result of one run in a dialog, the legacy event link, and the
// runner's pending cleanups (docs/design/restore-tests.md), against the mock runs of web/src/mocks/restoreTests.ts.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import { testRuns } from '../mocks/restoreTests';
import { renderApp } from './renderApp';

const T = { timeout: 5000 };
afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.role');
});

const job = (service: string) => db.jobs.find((j) => j.target.service === service)!;
/** One button (or link styled as one) per action: the header's. */
function once(name: string) {
  expect([...screen.queryAllByRole('button', { name }), ...screen.queryAllByRole('link', { name })]).toHaveLength(1);
}

describe('Backups › Restore tests', () => {
  it('lists a job’s runs newest first, names the job, and opens a run in a dialog', async () => {
    const user = userEvent.setup();
    const events = job('events-ch');
    await renderApp(`/backups/restore-tests?job=${events.id}`);
    const table = await screen.findByRole('table', { name: 'Restore tests' }, T);
    const heading = await screen.findByRole('heading', { level: 1 }, T);
    await waitFor(() => expect(heading).toHaveTextContent('events-ch'), T);
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['When', 'Trigger', 'Result', 'Backup', 'Runner', 'Duration']);
    const want = testRuns.filter((r) => r.job_id === events.id).sort((a, b) => b.created_at.localeCompare(a.created_at));
    expect(want.length).toBeGreaterThan(1);
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(want.length);
    expect(rows[0]).toHaveTextContent('Passed');
    expect(rows[0]).toHaveTextContent(/old/);
    await user.click(rows[0]);
    const dialog = await screen.findByRole('dialog', {}, T);
    await within(dialog).findByText('Restore test · events-ch', {}, T);
    expect(window.location.search).toContain(`run=${want[0].id}`);
    await user.click(within(dialog).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    expect(window.location.search).not.toContain('run=');
  });

  it('opens the run of a deep link in the wide result dialog', async () => {
    const billing = job('billing-pg');
    const failed = testRuns.find((r) => r.job_id === billing.id && r.status === 'failed')!;
    await renderApp(`/backups/restore-tests?job=${billing.id}&run=${failed.id}`);
    const dialog = await screen.findByRole('dialog', {}, T);
    await within(dialog).findByText('Restore test · billing-pg', {}, T);
    expect(dialog).toHaveTextContent('Failed');
    // the run dialog's size, as a backup run's: a ClickHouse table's Result column fits without scrolling
    expect(dialog).toHaveClass('xl');
  });

  it('a test that never started has no backup age', async () => {
    const metrics = job('metrics-ch');
    const unstarted = testRuns.find((r) => r.job_id === metrics.id && !r.started_at)!;
    await renderApp(`/backups/restore-tests?job=${metrics.id}&run=${unstarted.id}`);
    const table = await screen.findByRole('table', { name: 'Restore tests' }, T);
    await within(table).findAllByText('Failed', {}, T);
    const col = within(table).getAllByRole('columnheader').findIndex((h) => h.textContent === 'Backup');
    const row = within(table).getAllByRole('row').find((r) => within(r).queryByText(/did not start/))!;
    expect(within(row).getAllByRole('cell')[col]).toHaveTextContent(/^—$/);
    const dialog = await screen.findByRole('dialog', {}, T);
    await within(dialog).findByText('Restore test · metrics-ch', {}, T);
    expect(dialog).toHaveTextContent(/backup of /);
    expect(dialog).not.toHaveTextContent(/backup of [^·]*\(/);
    expect(dialog).not.toHaveTextContent(/ old\b/);
  });

  it('says so when the job does not exist, not that no test has run', async () => {
    await renderApp('/backups/restore-tests?job=00000000-0000-4000-8000-000000000000');
    await screen.findByText('This job does not exist or you cannot see it.', {}, T);
    expect(screen.queryByText(/No restore test of this job has run yet/)).toBeNull();
  });

  it('disables Run test now on a paused or disabled job, and says why', async () => {
    const events = job('events-ch');
    try {
      events.enabled = false;
      await renderApp(`/backups/restore-tests?job=${events.id}`);
      let btn = await screen.findByRole('button', { name: 'Run test now' }, T);
      await waitFor(() => expect(btn).toHaveAttribute('title', 'This job is disabled'), T);
      expect(btn).toBeDisabled();
      cleanup();
      events.enabled = true;
      events.paused_reason = 'target_gone';
      await renderApp(`/backups/restore-tests?job=${events.id}`);
      btn = await screen.findByRole('button', { name: 'Run test now' }, T);
      await waitFor(() => expect(btn).toHaveAttribute('title', 'This job is paused'), T);
      expect(btn).toBeDisabled();
    } finally {
      events.enabled = true;
      events.paused_reason = '';
    }
  });

  it('shows a partly tested reason without the server prefix', async () => {
    const orders = job('orders-pg');
    await renderApp(`/backups/restore-tests?job=${orders.id}`);
    const table = await screen.findByRole('table', { name: 'Restore tests' }, T);
    await within(table).findAllByText('Partly tested', {}, T);
    expect(table).toHaveTextContent('extension postgis is not on the image');
    expect(table).not.toHaveTextContent(/partly tested:/i);
  });

  it('says so when the run does not exist', async () => {
    await renderApp('/backups/restore-tests?run=00000000-0000-4000-8000-000000000000');
    const dialog = await screen.findByRole('dialog', {}, T);
    await within(dialog).findByText('This restore test does not exist or you cannot see it.', {}, T);
  });

  it('leaves /backups?job (the link of backup events) on Backups', async () => {
    const events = job('events-ch');
    await renderApp(`/backups?tab=jobs&cluster=all&job=${events.id}`);
    await screen.findByRole('table', { name: 'Backup jobs' }, T);
    expect(window.location.pathname).toBe('/backups');
    expect(screen.queryByRole('table', { name: 'Restore tests' })).toBeNull();
  });

  it('a job without runs: the empty state and one Run test now', async () => {
    const events = job('events-ch');
    const saved = testRuns.splice(0);
    try {
      await renderApp(`/backups/restore-tests?job=${events.id}`);
      await screen.findByText("No restore test of this job has run yet. Tests run on the job's schedule, or when someone with operate runs one.", {}, T);
      await screen.findByRole('button', { name: 'Run test now' }, T);
      once('Run test now');
    } finally {
      testRuns.push(...saved);
    }
  });

  it('the role without operate has no Run test now', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    const events = job('events-ch');
    await renderApp(`/backups/restore-tests?job=${events.id}`);
    await screen.findByRole('table', { name: 'Restore tests' }, T);
    await waitFor(() => expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('events-ch'), T);
    expect(screen.queryByRole('button', { name: 'Run test now' })).toBeNull();
  });

  it('Settings › Restore runners: a pending cleanup is named and linked to its run', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/restore-runners');
    const table = await screen.findByRole('table', { name: 'Restore runners' }, T);
    const row = within(table).getAllByRole('row').find((r) => within(r).queryByText('runner-weu-2', { exact: true }))!;
    expect(within(row).getByRole('link', { name: /billing-pg, test of/ })).toHaveAttribute('href', expect.stringMatching(/^\/backups\/restore-tests\?job=.+&run=c1b2f6a0/));
    await user.click(within(row).getByRole('button', { name: 'Revoke runner-weu-2' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('link', { name: /billing-pg, test of/ })).toHaveAttribute('href', expect.stringMatching(/&run=c1b2f6a0/));
  });
});
