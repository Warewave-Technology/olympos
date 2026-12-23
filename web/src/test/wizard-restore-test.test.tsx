// The backup wizard's Test restores section (docs/design/restore-tests.md › UI, docs/design/restore-tests.html):
// the option on a new job and on a saved one, its checks, its request body and its review row.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import '../mocks/restoreTests'; // adds the restore test jobs (events-ch, orders-pg, …) to db.jobs
import { renderApp } from './renderApp';
import { MIN_TEST_DISK, testDiskBytes } from '../ui/RestoreTestSection';
import { ibytes } from '../lib/format';
import { api } from '../api/client';
import type { RestoreTestFit } from '../api/types';

afterEach(cleanup);

const T = { timeout: 5000 };
const browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
type User = ReturnType<typeof userEvent.setup>;
type Sent = { method: string; path: string; body: Record<string, unknown> };

/** Records the PATCH and POST bodies the page sends; `answer` may replace the server's response. */
function spy(answer?: (s: Sent) => Response | undefined) {
  const sent: Sent[] = [];
  const orig = window.fetch;
  window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method && init.method !== 'GET') {
      const s = { method: init.method, path: String(input), body: init.body ? JSON.parse(String(init.body)) : {} };
      sent.push(s);
      const r = answer?.(s);
      if (r) return Promise.resolve(r);
    }
    return orig(input, init);
  };
  return { sent, restore: () => (window.fetch = orig) };
}

/** A new PostgreSQL job for orders-pg, on its Destination & schedule step. */
async function newPgJob(user: User) {
  await renderApp(`/backups/new?target=${db.tByService('orders-pg').id}`);
  await user.click(await screen.findByRole('button', { name: 'Next: credentials' }, T));
  await screen.findByRole('heading', { name: 'Credentials' }, T);
  await user.type(screen.getByLabelText('Key Vault'), 'kv-platform-weu');
  await user.type(screen.getByLabelText('Secret name (holds the password)'), 'orders-backup');
  await user.type(screen.getByLabelText('Username'), 'backup_ro');
  await user.click(screen.getByRole('button', { name: 'Next: destination' }));
  await screen.findByRole('heading', { name: 'Destination & schedule' }, T);
  await waitFor(() => expect(document.querySelector('input[name="dst"]:checked')).not.toBeNull(), T);
}

/** A saved job's wizard, on its Destination & schedule step. */
async function editJob(user: User, service: string) {
  const j = db.jobs.find((x) => x.target.service === service)!;
  await renderApp(`/backups/new?job=${j.id}`);
  await user.click(await screen.findByRole('button', { name: /^Destination & schedule/ }, T));
  await screen.findByRole('heading', { name: 'Destination & schedule' }, T);
  return j;
}

const section = () => screen.getByRole('group', { name: 'Test restores' });
const reviewRow = async () => (await screen.findByText('Restore tests', { selector: 'dt' }, T)).nextElementSibling;

describe('Backup wizard · Test restores', () => {
  it('turns tests on for a new PostgreSQL job with the defaults, shows them on the review and sends them', async () => {
    const user = userEvent.setup();
    await newPgJob(user);
    const s = section();
    expect(s).toHaveTextContent("Restore the latest backup on a restore runner, check it, remove it. A fresh PostgreSQL of the backup's version line runs on a restore runner for each test. Nothing it restores can reach out.");
    const on = within(s).getByRole('checkbox', { name: 'Test restores of this job' });
    expect(on).not.toBeChecked();
    // off: none of the option's fields
    expect(within(s).queryByLabelText('Maximum duration')).toBeNull();
    await user.click(on);
    expect(within(s).getByRole('button', { name: 'Weekly, Sunday 04:00' })).toHaveAttribute('aria-pressed', 'true');
    expect(within(s).getByText('At most once a day.')).toBeInTheDocument();
    expect(within(s).getByText('A test that takes longer is stopped and fails.')).toBeInTheDocument();
    expect(within(s).getByRole('radio', { name: "All of the backup's databases" })).toBeChecked();
    expect(within(s).getByText("The default image for the backup's version line.")).toBeInTheDocument();
    expect(within(s).getByRole('checkbox', { name: /Restore as a superuser/ })).not.toBeChecked();
    expect(within(s).getByText('Whether it fits on a restore runner is checked after the first backup.')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Next: review' }));
    expect(await reviewRow()).toHaveTextContent(`Weekly, Sunday 04:00 (${browserTz}) · all databases · at most 6 h`);

    const { sent, restore } = spy();
    try {
      await user.click(screen.getByRole('button', { name: 'Create job and run dry run' }));
      await waitFor(() => expect(sent.some((c) => c.method === 'POST' && c.path.endsWith('/backup/jobs'))).toBe(true), T);
      const create = sent.find((c) => c.method === 'POST' && c.path.endsWith('/backup/jobs'))!;
      expect(create.body.restore_test).toEqual({ cron: '0 4 * * 0', timezone: browserTz, databases: [], max_duration_seconds: 21600, image: null, as_superuser: false });
    } finally {
      restore();
    }
  }, 15_000);

  it('says when the latest backup may not fit, although its test runs', async () => {
    const user = userEvent.setup();
    const j = await editJob(user, 'orders-pg');
    const s = section();
    const fit = await api.get<RestoreTestFit>(`/backup/jobs/${j.id}/restore-test/fit`);
    expect(fit.fits).toBe(true);
    const hint = await within(s).findByText(/^The latest backup may not fit: a test may need 464 GiB of disk/, {}, T);
    expect(hint).toHaveTextContent('its database held 420 GiB when it was backed up');
    expect(hint).toHaveTextContent('the largest runner can give 412 GiB. The test runs anyway.');
    expect(within(s).queryByText(/fits on a restore runner/)).toBeNull();
  });

  it('shows a saved ClickHouse job’s option and whether it fits, and turning it off sends null', async () => {
    const user = userEvent.setup();
    const j = await editJob(user, 'events-ch');
    const saved = j.restore_test;
    const s = section();
    expect(s).toHaveTextContent('Nothing it restores can reach out; a native test reaches only the Olympos ingest endpoint.');
    const on = within(s).getByRole('checkbox', { name: 'Test restores of this job' });
    expect(on).toBeChecked();
    expect(within(s).getByRole('button', { name: 'Weekly, Sunday 04:00' })).toHaveAttribute('aria-pressed', 'true');
    expect(within(s).getByLabelText('Time zone')).toHaveTextContent('Europe/Istanbul');
    expect(within(s).getByLabelText('Maximum duration')).toHaveTextContent('6 hours');
    // ClickHouse: no superuser switch
    expect(within(s).queryByRole('checkbox', { name: /Restore as a superuser/ })).toBeNull();
    // the disk a test gets (the estimate + 10%, at least 1 GiB), not the backup's size (R11), as a fit that does not fit says it
    const fit = await api.get<RestoreTestFit>(`/backup/jobs/${j.id}/restore-test/fit`);
    expect(fit.fits).toBe(true);
    expect(await within(s).findByText(`The latest backup fits on a restore runner: a test needs about ${ibytes(testDiskBytes(fit.estimate_bytes))} of disk.`, {}, T)).toBeInTheDocument();

    await user.click(on);
    expect(within(s).queryByLabelText('Maximum duration')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Next: review' }));
    expect(await reviewRow()).toHaveTextContent('Off');
    const { sent, restore } = spy();
    try {
      await user.click(screen.getByRole('button', { name: 'Save changes' }));
      await waitFor(() => expect(sent.some((c) => c.method === 'PATCH')).toBe(true), T);
      const patch = sent.find((c) => c.method === 'PATCH')!;
      expect(patch.body).toHaveProperty('restore_test', null);
      await screen.findByText('Backup job saved.', {}, T);
    } finally {
      restore();
      j.restore_test = saved;
    }
  }, 15_000);

  it('Only these with no database is a field error, and Next waits', async () => {
    const user = userEvent.setup();
    await newPgJob(user);
    await user.click(within(section()).getByRole('checkbox', { name: 'Test restores of this job' }));
    await user.click(within(section()).getByRole('radio', { name: 'Only these' }));
    expect(within(section()).getByText('Leave out a large database to keep a test short. Its backup is then not proven.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Next: review' }));
    expect(screen.getByRole('heading', { name: 'Destination & schedule' })).toBeInTheDocument();
    const dbs = within(section()).getByLabelText('Databases to test');
    expect(dbs).toHaveAttribute('aria-invalid', 'true');
    expect(within(section()).getByText("Name at least one database, or test all of the backup's databases.")).toBeInTheDocument();
    // one name is enough
    await user.type(dbs, 'orders{Enter}');
    await user.click(screen.getByRole('button', { name: 'Next: review' }));
    expect(await reviewRow()).toHaveTextContent(`Weekly, Sunday 04:00 (${browserTz}) · orders · at most 6 h`);
  }, 15_000);

  it('turning tests off drops an unfinished database name, so Next does not wait on it after turning them on', async () => {
    const user = userEvent.setup();
    await newPgJob(user);
    const on = within(section()).getByRole('checkbox', { name: 'Test restores of this job' });
    await user.click(on);
    await user.click(within(section()).getByRole('radio', { name: 'Only these' }));
    const dbs = within(section()).getByLabelText('Databases to test');
    await user.type(dbs, 'orders{Enter}');
    await user.type(dbs, 'bad"name{Enter}');
    expect(within(section()).getByText(/contains a quote or backslash/)).toBeInTheDocument();
    await user.click(on);
    await user.click(on);
    expect(within(section()).getByRole('radio', { name: 'Only these' })).toBeChecked();
    await user.click(screen.getByRole('button', { name: 'Next: review' }));
    expect(await reviewRow()).toHaveTextContent(`Weekly, Sunday 04:00 (${browserTz}) · orders · at most 6 h`);
  }, 15_000);

  it('an untouched edit keeps a saved maximum duration that is not a whole number of hours', async () => {
    const user = userEvent.setup();
    const j = db.jobs.find((x) => x.target.service === 'orders-pg')!;
    const saved = j.restore_test!;
    j.restore_test = { ...saved, max_duration_seconds: 4_000 };
    const { sent, restore } = spy();
    try {
      await editJob(user, 'orders-pg');
      await user.click(screen.getByRole('button', { name: 'Next: review' }));
      await reviewRow();
      await user.click(screen.getByRole('button', { name: 'Save changes' }));
      await waitFor(() => expect(sent.some((c) => c.method === 'PATCH')).toBe(true), T);
      expect(sent.find((c) => c.method === 'PATCH')!.body.restore_test).toMatchObject({ max_duration_seconds: 4_000 });
      await screen.findByText('Backup job saved.', {}, T);
    } finally {
      restore();
      j.restore_test = saved;
    }
  }, 15_000);

  it('a custom cron the server refuses comes back to its field on the destination step', async () => {
    const user = userEvent.setup();
    await newPgJob(user);
    await user.click(within(section()).getByRole('checkbox', { name: 'Test restores of this job' }));
    await user.click(within(section()).getByRole('button', { name: 'Custom' }));
    const cron = within(section()).getByLabelText('Cron');
    await user.clear(cron);
    await user.type(cron, '*/5 * * * *');
    await user.click(screen.getByRole('button', { name: 'Next: review' }));
    await screen.findByRole('heading', { name: 'Review & test run' }, T);
    const { sent, restore } = spy();
    try {
      await user.click(screen.getByRole('button', { name: 'Create job and run dry run' }));
      await screen.findByRole('heading', { name: 'Destination & schedule' }, T);
      expect(sent.find((c) => c.method === 'POST')!.body.restore_test).toMatchObject({ cron: '*/5 * * * *' });
      const field = within(section()).getByLabelText('Cron');
      expect(field).toHaveAttribute('aria-invalid', 'true');
      expect(field).toHaveAccessibleDescription('a restore test runs at most once a day');
    } finally {
      restore();
    }
  }, 15_000);

  it('offers an image only when the line has more than one, the default first', async () => {
    const user = userEvent.setup();
    const j = await editJob(user, 'orders-pg');
    const saved = j.restore_test;
    const s = section();
    const img = await within(s).findByLabelText('Image', {}, T);
    expect(img).toHaveTextContent('official · default');
    expect(within(s).getByText('Approved by an admin for PostgreSQL 16.')).toBeInTheDocument();
    // a saved job with databases is on Only these
    expect(within(s).getByRole('radio', { name: 'Only these' })).toBeChecked();
    await user.click(img);
    const options = screen.getAllByRole('option');
    expect(options.map((o) => o.textContent)).toEqual([expect.stringContaining('official · default'), expect.stringContaining('PostGIS 3.5')]);
    await user.click(options[1]);
    await user.click(within(s).getByRole('checkbox', { name: /Restore as a superuser/ }));
    await user.click(screen.getByRole('button', { name: 'Next: review' }));
    await reviewRow();
    const { sent, restore } = spy();
    try {
      await user.click(screen.getByRole('button', { name: 'Save changes' }));
      await waitFor(() => expect(sent.some((c) => c.method === 'PATCH')).toBe(true), T);
      expect(sent.find((c) => c.method === 'PATCH')!.body.restore_test).toMatchObject({ databases: ['orders'], image: expect.stringContaining('pg16-postgis@sha256:'), as_superuser: true });
      await screen.findByText('Backup job saved.', {}, T);
    } finally {
      restore();
      j.restore_test = saved;
    }
  }, 15_000);

  it('shows the default image as text when the line has one image', async () => {
    const user = userEvent.setup();
    await editJob(user, 'events-ch');
    const s = section();
    expect(await within(s).findByText("The default image for the backup's version line.", {}, T)).toBeInTheDocument();
    expect(s).toHaveTextContent("A fresh ClickHouse of the backup's version line (25.8) runs");
    expect(within(s).queryByLabelText('Image')).toBeNull();
  }, 15_000);

  it('keeps an image the line no longer approves visible and lets it go back to the default', async () => {
    const user = userEvent.setup();
    const j = db.jobs.find((x) => x.target.service === 'events-ch')!;
    const saved = j.restore_test;
    const gone = 'clickhouse/clickhouse-server@sha256:' + 'dead'.repeat(16);
    j.restore_test = { ...saved!, image: gone };
    const { sent, restore } = spy();
    try {
      await editJob(user, 'events-ch');
      const s = section();
      // the line (25.8) has one approved image, but the job is pinned to another
      const img = await within(s).findByLabelText('Image', {}, T);
      expect(img).toHaveTextContent('not approved for this line');
      expect(within(s).queryByText("The default image for the backup's version line.")).toBeNull();
      await user.click(img);
      const options = screen.getAllByRole('option');
      expect(options.map((o) => o.textContent)).toEqual([expect.stringContaining('official · default'), expect.stringContaining('not approved for this line')]);
      await user.click(options[0]);
      await user.click(screen.getByRole('button', { name: 'Next: review' }));
      await reviewRow();
      await user.click(screen.getByRole('button', { name: 'Save changes' }));
      await waitFor(() => expect(sent.some((c) => c.method === 'PATCH')).toBe(true), T);
      expect(sent.find((c) => c.method === 'PATCH')!.body.restore_test).toMatchObject({ image: null });
      await screen.findByText('Backup job saved.', {}, T);
    } finally {
      restore();
      j.restore_test = saved;
    }
  }, 15_000);

  it('has no section for an OpenBao job', async () => {
    const user = userEvent.setup();
    const j = db.jobs.find((x) => x.target.service === 'openbao')!;
    await renderApp(`/backups/new?job=${j.id}`);
    // the vault's AppRole is checked first
    await user.click(await screen.findByRole('button', { name: /^Credentials/ }, T));
    await screen.findByText('No credentials needed', {}, T);
    await user.click(screen.getByRole('button', { name: 'Next: destination' }));
    await screen.findByRole('heading', { name: 'Destination & schedule' }, T);
    expect(screen.queryByRole('group', { name: 'Test restores' })).toBeNull();
    expect(screen.queryByText('Test restores of this job')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Next: review' }));
    await screen.findByRole('heading', { name: 'Review & test run' }, T);
    expect(screen.queryByText('Restore tests', { selector: 'dt' })).toBeNull();
  }, 15_000);
});

describe('Test restores · the disk a test needs', () => {
  it('is the estimate plus 10%, at least 1 GiB, as the server books it', () => {
    // a small backup's test still gets a gibibyte: the lab's 36.9 KB estimate is not what a runner must have free
    expect(testDiskBytes(36_900)).toBe(MIN_TEST_DISK);
    expect(ibytes(testDiskBytes(36_900))).toBe('1 GiB');
    expect(testDiskBytes(0)).toBe(MIN_TEST_DISK);
    expect(testDiskBytes(10 * 2 ** 30)).toBe(11 * 2 ** 30);
    expect(ibytes(testDiskBytes(10 * 2 ** 30))).toBe('11 GiB');
    // integer division, as Go's estimate/10
    expect(testDiskBytes(2 ** 30 + 9)).toBe(2 ** 30 + 9 + Math.floor((2 ** 30 + 9) / 10));
  });
});
