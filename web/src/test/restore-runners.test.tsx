// Settings › Restore runners (docs/design/restore-tests.html): the runners table with its one Add runner button, the
// empty state, the one-time install command, revoking with a pending cleanup, and the approved images.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { images, runners } from '../mocks/restoreRunners';
import { lastQueryClient, renderApp } from './renderApp';

const T = { timeout: 5000 };
const seedRunners = runners.slice();
const seedImages = images.slice();

afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.role');
  runners.splice(0, runners.length, ...seedRunners.map((r) => ({ ...r, status: r.status === 'revoked' ? 'offline' : r.status })));
  images.splice(0, images.length, ...seedImages);
});

const rowOf = (table: HTMLElement, text: string) => within(table).getAllByRole('row').find((r) => within(r).queryByText(text, { exact: true }))!;

describe('Settings › Restore runners', () => {
  it('shows runners and one Add runner button', async () => {
    await renderApp('/settings/restore-runners');
    const nav = await screen.findByRole('navigation', { name: 'Settings sections' }, T);
    expect(within(nav).getByRole('link', { name: 'Restore runners' })).toHaveAttribute('aria-current', 'page');
    const table = await screen.findByRole('table', { name: 'Restore runners' }, T);
    await within(table).findByText('runner-weu-1', { exact: true }, T);
    expect(screen.getAllByRole('button', { name: 'Add runner' })).toHaveLength(1);
    const online = rowOf(table, 'runner-weu-1');
    expect(online).toHaveTextContent('Online');
    expect(online).toHaveTextContent('0.7.0');
    // Version with Docker, and one Resources cell, so the row fits a 1440 px window.
    expect(online).toHaveTextContent('Docker 28.3');
    expect(online).toHaveTextContent('8 CPUs · 32 GiB');
    expect(online).toHaveTextContent('412 GiB free disk');
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Runner', 'Status', 'Version', 'Resources', 'Running', 'Actions']);
    expect(rowOf(table, 'runner-weu-2')).toHaveTextContent('Cleanup pending');
    const pending = rowOf(table, 'runner-weu-3');
    expect(pending).toHaveTextContent('Pending');
    expect(within(pending).getByRole('button', { name: 'New install command for runner-weu-3' })).toBeInTheDocument();
    // each row's buttons name their runner
    expect(within(online).getByRole('button', { name: 'Revoke runner-weu-1' })).toBeInTheDocument();
    expect(within(pending).getByRole('button', { name: 'Revoke runner-weu-3' })).toBeInTheDocument();
    // both isolation prerequisites hold: no warning
    expect(online).not.toHaveTextContent('userns-remap');
    expect(online).not.toHaveTextContent('disk quota');
    // images: Olympos's own and the admin's, pinned by digest
    const imgs = await screen.findByRole('table', { name: 'Images' }, T);
    expect(within(imgs).getAllByRole('row').length).toBeGreaterThan(5);
    expect(imgs).toHaveTextContent('PostGIS 3.5, tr_TR.UTF-8');
  });

  it('empty state explains without a button', async () => {
    runners.splice(0, runners.length);
    await renderApp('/settings/restore-runners');
    const title = await screen.findByText('No restore runners yet', {}, T);
    const state = title.closest('.state') as HTMLElement;
    expect(state).toHaveTextContent('Linux VM with Docker');
    expect(within(state).queryByRole('button')).toBeNull();
    expect(screen.getAllByRole('button', { name: 'Add runner' })).toHaveLength(1);
  });

  it('add shows the install command once', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/restore-runners');
    await user.click(await screen.findByRole('button', { name: 'Add runner' }, T));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText('Name'), 'runner-weu-9');
    await user.click(within(dialog).getByRole('button', { name: 'Get install command' }));
    const cmd = await within(dialog).findByLabelText('Install command', {}, T);
    expect(cmd).toHaveTextContent('olympos-runner enroll');
    expect(cmd).toHaveTextContent('<<< \'olyr_');
    await user.click(within(dialog).getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // the row exists, pending; the command is gone
    const table = await screen.findByRole('table', { name: 'Restore runners' }, T);
    await within(table).findByText('runner-weu-9', {}, T);
    expect(screen.queryByText(/olyr_/)).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Add runner' }));
    expect(screen.queryByLabelText('Install command')).toBeNull();
  });

  it('keeps no install command or token in the mutation cache once the dialog is closed', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/restore-runners');
    await user.click(await screen.findByRole('button', { name: 'Add runner' }, T));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText('Name'), 'runner-weu-8');
    await user.click(within(dialog).getByRole('button', { name: 'Get install command' }));
    await within(dialog).findByLabelText('Install command', {}, T);
    await user.click(within(dialog).getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const held = lastQueryClient!.getMutationCache().getAll().map((m) => JSON.stringify(m.state.data ?? null));
    expect(held.some((d) => d.includes('olyr_') || d.includes('olympos-runner enroll'))).toBe(false);
  });

  it('revoke requires typing the name and lists the pending cleanup', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/restore-runners');
    const table = await screen.findByRole('table', { name: 'Restore runners' }, T);
    await within(table).findByText('runner-weu-2', {}, T);
    await user.click(within(rowOf(table, 'runner-weu-2')).getByRole('button', { name: 'Revoke runner-weu-2' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('stays on the VM');
    expect(dialog).toHaveTextContent('billing-pg, test of');
    expect(within(dialog).getByRole('link', { name: /billing-pg, test of/ })).toHaveAttribute('href', expect.stringContaining('&run=c1b2f6a0-6f0e-4c55-9d2a-7a3e1c0f9b11'));
    const go = within(dialog).getByRole('button', { name: 'Revoke runner' });
    expect(go).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/to confirm/), 'runner-weu-2');
    expect(go).toBeEnabled();
    await user.click(go);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T);
    await waitFor(() => expect(rowOf(table, 'runner-weu-2')).toHaveTextContent('Revoked'), T);
    expect(within(rowOf(table, 'runner-weu-2')).getByRole('button', { name: 'Delete runner-weu-2' })).toBeInTheDocument();
  });

  it('warns when an online runner lacks an isolation prerequisite', async () => {
    runners[0] = { ...runners[0], docker_userns: false, quota_ok: false };
    runners.push({ ...runners[0], id: 'r-quota', name: 'runner-weu-4', docker_userns: true, quota_ok: false });
    // offline: what it last reported says nothing about now
    runners[1] = { ...runners[1], docker_userns: false };
    await renderApp('/settings/restore-runners');
    const table = await screen.findByRole('table', { name: 'Restore runners' }, T);
    await within(table).findByText('runner-weu-1', { exact: true }, T);
    const both = rowOf(table, 'runner-weu-1');
    expect(both).toHaveTextContent('Docker without userns-remap');
    expect(both).toHaveTextContent('disk quota not working');
    expect(within(both).getByRole('link', { name: /userns-remap/ })).toHaveAttribute('href', expect.stringContaining('docs/install-runner.md#user-namespace-remapping'));
    const quota = rowOf(table, 'runner-weu-4');
    expect(quota).toHaveTextContent('disk quota not working');
    expect(quota).not.toHaveTextContent('userns-remap');
    expect(within(quota).getByRole('link', { name: /disk quota/ })).toHaveAttribute('href', expect.stringContaining('docs/install-runner.md#the-docker-data-root-on-xfs-with-pquota'));
    expect(rowOf(table, 'runner-weu-2')).not.toHaveTextContent('userns-remap');
    expect(rowOf(table, 'runner-weu-3')).not.toHaveTextContent('disk quota');
  });

  it('images approve validates the digest', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/restore-runners');
    await user.click(await screen.findByRole('button', { name: 'Approve image' }, T));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText('Line'), '16');
    await user.type(within(dialog).getByLabelText('Image'), 'postgres:16');
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    expect(await within(dialog).findByText('Pin the image by digest: <repository>@sha256:<64 hex digits>.', {}, T)).toBeInTheDocument();
    expect(images.some((i) => i.image === 'postgres:16')).toBe(false);
  });

  it('is hidden for non-admins', async () => {
    localStorage.setItem('olympos.mock.role', 'operator');
    await renderApp('/settings/restore-runners');
    expect(await screen.findByText(/You do not have access to Settings › Restore runners/, {}, T)).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'Settings sections' });
    expect(within(nav).queryByRole('link', { name: 'Restore runners' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Add runner' })).toBeNull();
  });
});
