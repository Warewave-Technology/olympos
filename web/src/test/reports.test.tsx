// Reports (docs/design/reports-list.html, reports-editor.html): the sidebar entry, the schedules, the archive with a
// retry, the editor and its scope rule, the archived view with "signature verified", and B's fields in the backup
// wizard and the scenario editor; against the mock API.
import '@testing-library/jest-dom/vitest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { nextReport, periodText, scheduleText } from '../ui/reports';
import * as syn from '../mocks/synthetic';
import { renderApp } from './renderApp';

afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.role');
  vi.restoreAllMocks();
});
const T = { timeout: 5000 };

describe('report schedule text', () => {
  it('finds the next report as the server does, in the report’s time zone', () => {
    const at = new Date('2026-11-30T21:30:00Z'); // 1 Dec 00:30 in Istanbul (UTC+3)
    expect(nextReport('monthly', 1, '08:00', 'Europe/Istanbul', at)).toEqual({ at: 'Tue 1 Dec 2026, 08:00', covers: 'November 2026' });
    expect(nextReport('monthly', 1, '08:00', 'UTC', at)).toEqual({ at: 'Tue 1 Dec 2026, 08:00', covers: 'November 2026' });
    // after the send time it is the month after
    expect(nextReport('monthly', 1, '08:00', 'UTC', new Date('2026-12-01T08:00:00Z'))).toEqual({ at: 'Fri 1 Jan 2027, 08:00', covers: 'December 2026' });
    // weekly on Mondays: Monday 30 Nov 2026 before 08:00 sends the week of 23 Nov
    expect(nextReport('weekly', 1, '08:00', 'UTC', new Date('2026-11-30T07:00:00Z'))).toEqual({ at: 'Mon 30 Nov 2026, 08:00', covers: 'Week of 23 Nov 2026' });
    expect(nextReport('weekly', 3, '09:30', 'UTC', new Date('2026-11-30T07:00:00Z'))).toEqual({ at: 'Wed 2 Dec 2026, 09:30', covers: 'Week of 23 Nov 2026' });
    expect(nextReport('weekly', 1, '08:00', 'UTC', new Date('2026-11-30T09:00:00Z'))).toEqual({ at: 'Mon 7 Dec 2026, 08:00', covers: 'Week of 30 Nov 2026' });
    // quarterly, sent in the quarter's first month
    expect(nextReport('quarterly', 5, '08:00', 'UTC', new Date('2026-11-30T09:00:00Z'))).toEqual({ at: 'Tue 5 Jan 2027, 08:00', covers: 'Q4 2026' });
    expect(nextReport('quarterly', 5, '08:00', 'UTC', new Date('2026-10-02T09:00:00Z'))).toEqual({ at: 'Mon 5 Oct 2026, 08:00', covers: 'Q3 2026' });
    expect(nextReport('monthly', 1, '8:00', 'UTC', at)).toBeNull();
    expect(nextReport('monthly', 1, '08:00', 'Mars/Olympus', at)).toBeNull();
  });

  it('names periods and schedules', () => {
    expect(periodText({ period_start: '2026-11-01', period_end: '2026-11-30' })).toBe('Nov 2026');
    expect(periodText({ period_start: '2026-07-01', period_end: '2026-09-30' })).toBe('Q3 2026');
    expect(periodText({ period_start: '2026-11-16', period_end: '2026-11-22' })).toBe('Nov 16–22');
    expect(periodText({ period_start: '2026-11-30', period_end: '2026-12-06' })).toBe('Nov 30 – Dec 6');
    expect(scheduleText({ cadence: 'monthly', send_day: 1, send_time: '08:00' })).toBe('1st of month · 08:00');
    expect(scheduleText({ cadence: 'weekly', send_day: 1, send_time: '08:00' })).toBe('Mondays · 08:00');
    expect(scheduleText({ cadence: 'quarterly', send_day: 2, send_time: '09:00' })).toBe('Quarterly · 2nd · 09:00');
  });
});

describe('Reports', () => {
  it('sits after Monitoring, Queues and Clouds in the sidebar, for report-admin and admin only', async () => {
    await renderApp('/');
    const nav = await screen.findByRole('navigation', { name: 'Main' }, T);
    const labels = within(nav)
      .getAllByRole('link')
      .map((l) => l.textContent?.trim());
    // Clouds (v0.10) shows to an admin with scope all even before Azure is connected
    expect(labels.indexOf('Reports')).toBe(labels.indexOf('Clouds') + 1);
    expect(labels.indexOf('Clouds')).toBe(labels.indexOf('Queues') + 1);
    expect(labels.indexOf('Queues')).toBe(labels.indexOf('Monitoring') + 1);
    cleanup();
    localStorage.setItem('olympos.mock.role', 'viewer');
    await renderApp('/');
    const nav2 = await screen.findByRole('navigation', { name: 'Main' }, T);
    expect(within(nav2).queryByRole('link', { name: 'Reports' })).toBeNull();
    cleanup();
    await renderApp('/reports');
    expect(await screen.findByText(/needs the report-admin role/, {}, T)).toBeInTheDocument();
  });

  it('lists the schedules with scope, schedule, last report and next', async () => {
    await renderApp('/reports');
    const table = await screen.findByRole('table', { name: 'Report schedules' }, T);
    const row = (name: string) => within(table).getByRole('link', { name }).closest('tr')!;
    await within(table).findByRole('link', { name: 'Weekly backup health' }, T);
    expect(row('Weekly backup health')).toHaveTextContent(/env=prod.*clusters/);
    expect(row('Weekly backup health')).toHaveTextContent('Mondays · 08:00');
    expect(row('Monthly executive summary')).toHaveTextContent(/All clusters \(\d+\)/);
    expect(row('Billing team monthly')).toHaveTextContent('not made');
    // the recipients, and the last report's delivery
    expect(within(table).getByRole('columnheader', { name: /Recipients/ })).toBeInTheDocument();
    expect(row('Monthly executive summary')).toHaveTextContent(/cto@contoso\.com.*it-leadership@contoso\.com/);
    expect(row('Monthly executive summary')).toHaveTextContent(/· sent/);
    expect(row('Weekly backup health')).toHaveTextContent('#infra-backups · Slack');
  });

  it('shows the archive: signed reports with View and PDF, a refused run, and a failed archive to retry', async () => {
    const user = userEvent.setup();
    await renderApp('/reports?tab=archive');
    const table = await screen.findByRole('table', { name: 'Archived reports' }, T);
    await within(table).findAllByText('Signed', {}, T);
    const view = within(table).getAllByRole('link', { name: /^View Monthly executive summary · Nov 2026/ })[0];
    expect(view).toHaveAttribute('href', expect.stringMatching(/^\/reports\/runs\/[0-9a-f-]+$/));
    expect(within(table).getAllByRole('link', { name: /^PDF of Monthly executive summary · Nov 2026/ })[0]).toHaveAttribute('href', expect.stringMatching(/^\/api\/v1\/reports\/runs\/.+\/pdf$/));
    expect(within(table).getByText(/no longer holds report-admin over its scope/)).toBeInTheDocument();
    // the delivery: accepted by the mail server, or what failed; a late run with a newer one is not sent
    expect(within(table).getAllByText('Email 2')[0]).toBeInTheDocument();
    expect(within(table).getByText('Email 1 · 1 failed')).toBeInTheDocument();
    expect(within(table).getByText('Not sent: a newer report was')).toBeInTheDocument();
    const failed = within(table).getByText('Archive failed').closest('tr')!;
    expect(failed).toHaveTextContent('403 This request is not authorized');
    await user.click(within(failed).getByRole('button', { name: 'Retry archive' }));
    expect(await screen.findByText(/Archiving Weekly backup health · Nov 16–22 again/, {}, T)).toBeInTheDocument();
    await waitFor(() => expect(within(table).queryByText('Archive failed')).toBeNull(), T);
  });

  it('views an archived report from its verified archive, framed and sandboxed, with the PDF', async () => {
    const user = userEvent.setup();
    await renderApp('/reports?tab=archive');
    const table = await screen.findByRole('table', { name: 'Archived reports' }, T);
    await user.click((await within(table).findAllByRole('link', { name: /^View Monthly executive summary · Nov 2026/ }, T))[0]);
    expect(await screen.findByRole('heading', { name: 'Monthly executive summary · Nov 2026' }, T)).toBeInTheDocument();
    expect(await screen.findByText('Signature verified', {}, T)).toBeInTheDocument();
    expect(screen.getByLabelText('Archive')).toHaveTextContent(/signed by olympos-report-signing\/3f9ac21e/);
    const frame = screen.getByTitle('Monthly executive summary · Nov 2026');
    expect(frame.tagName).toBe('IFRAME');
    expect(frame).toHaveAttribute('sandbox', '');
    expect(screen.getByRole('link', { name: 'Download PDF' })).toHaveAttribute('href', expect.stringMatching(/\/pdf$/));
  });

  it('does not show a report whose archive is not there', async () => {
    await renderApp('/reports?tab=archive');
    const table = await screen.findByRole('table', { name: 'Archived reports' }, T);
    await within(table).findAllByText('Signed', {}, T);
    const refused = within(table).getByText(/no longer holds report-admin/).closest('tr')!;
    expect(within(refused).queryByRole('link', { name: /^View/ })).toBeNull();
    expect(within(refused).queryByRole('button', { name: 'Retry archive' })).toBeNull();
  });
});

describe('report editor', () => {
  it('offers the four types, with Availability and Platform as Later, and counts the scope’s clusters and subscriptions live', async () => {
    const user = userEvent.setup();
    await renderApp('/reports/editor');
    expect(await screen.findByRole('heading', { name: 'New report' }, T)).toBeInTheDocument();
    const types = screen.getByRole('group', { name: 'Report type' });
    expect(within(types).getByRole('radio', { name: /Executive summary/ })).toBeChecked();
    expect(within(types).getByRole('radio', { name: /Availability.*Later/ })).toBeDisabled();
    expect(within(types).getByRole('radio', { name: /Platform lifecycle.*Later/ })).toBeDisabled();
    expect(within(types).getByRole('radio', { name: /Cloud cost & posture/ })).not.toBeChecked();
    // the executive summary covers the cloud subscriptions too (three monitored in the mock tenant)
    await waitFor(() => expect(screen.getByText(/All clusters and subscriptions · \d+ clusters and 3 subscriptions today/)).toBeInTheDocument(), T);
    await user.type(screen.getByLabelText('Scope'), 'team=billing{Enter}');
    // a team label covers no subscription
    await waitFor(() => expect(screen.getByText('Matches 1 cluster and 0 subscriptions today')).toBeInTheDocument(), T);
    // the thresholds follow the type
    expect(within(screen.getByRole('table', { name: 'Thresholds' })).getByText('Availability')).toBeInTheDocument();
    // the Security and Runtime conditions decided on 2026-12-01, editable, no longer provisional
    const all = screen.getByRole('table', { name: 'Thresholds' });
    expect(within(all).getByLabelText('Security Watch: Open critical CVEs with a fix not deployed')).toHaveValue(1);
    expect(within(all).getByLabelText('Runtime Act: Incidents that went quiet without being acknowledged')).toHaveValue(1);
    expect(within(all).queryByText('provisional rules')).toBeNull();
    expect(within(all).getByLabelText('Cloud Act: A subscription’s forecast against its budget')).toHaveValue(100);
    await user.click(within(types).getByRole('radio', { name: /Backups & recoverability/ }));
    const thresholds = screen.getByRole('table', { name: 'Thresholds' });
    expect(within(thresholds).queryByText('Availability')).toBeNull();
    expect(within(thresholds).queryByText('Cloud')).toBeNull();
    expect(within(thresholds).getByText('Recoverability')).toBeInTheDocument();
    // a backups report covers clusters only
    expect(screen.getByText('Matches 1 cluster today')).toBeInTheDocument();
    // the schedule says what it covers and when it is next sent
    await user.click(screen.getByRole('button', { name: 'Weekly' }));
    expect(screen.getByLabelText('Covers')).toHaveValue('Previous week, Monday to Sunday');
    expect(screen.getByText(/^Next: \w{3} \d+ \w{3} \d{4}, 08:00 · covers Week of/)).toBeInTheDocument();
    expect(await screen.findByText(/Sent over SMTP from "Olympos" <olympos@contoso\.com>/, {}, T)).toBeInTheDocument();
  });

  it('offers Cloud cost & posture: monthly when chosen, its own thresholds, the subscriptions the scope covers', async () => {
    const user = userEvent.setup();
    await renderApp('/reports/editor');
    await screen.findByRole('heading', { name: 'New report' }, T);
    await user.click(screen.getByRole('button', { name: 'Weekly' }));
    const types = screen.getByRole('group', { name: 'Report type' });
    await user.click(within(types).getByRole('radio', { name: /Cloud cost & posture/ }));
    expect(screen.getByRole('button', { name: 'Monthly' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByLabelText('Covers')).toHaveValue('Previous calendar month');
    const thresholds = screen.getByRole('table', { name: 'Thresholds' });
    expect(within(thresholds).getAllByText('Cloud')).toHaveLength(3);
    expect(within(thresholds).queryByText('Backups')).toBeNull();
    expect(within(thresholds).getByLabelText('Cloud Watch: A subscription’s forecast against its budget')).toHaveValue(90);
    expect(within(thresholds).getByLabelText('Cloud Watch: Exposed resources in production subscriptions')).toHaveValue(1);
    expect(screen.getByText(/env=prod covers the subscriptions tagged env=prod, team labels none/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Scope'), 'env=prod{Enter}');
    await waitFor(() => expect(screen.getByText(/^Matches \d+ clusters? and 1 subscription today$/)).toBeInTheDocument(), T);
    // Act below Watch is refused, as the server refuses it
    const act = within(thresholds).getByLabelText('Cloud Act: A subscription’s forecast against its budget');
    await user.clear(act);
    await user.type(act, '80');
    await user.type(screen.getByLabelText('Name'), 'Cloud monthly');
    await user.click(screen.getByRole('combobox', { name: 'Destination' }));
    await user.click((await screen.findAllByRole('option', {}, T))[0]);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('at least the Watch value: Act is above Watch', {}, T)).toBeInTheDocument();
    await user.clear(act);
    await user.type(act, '110');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved Cloud monthly.', {}, T)).toBeInTheDocument();
  });

  it('needs an archive destination, then saves', async () => {
    const user = userEvent.setup();
    await renderApp('/reports/editor');
    await screen.findByRole('heading', { name: 'New report' }, T);
    await user.type(screen.getByLabelText('Name'), 'CTO monthly');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('required: a report is viewed from its archive only', {}, T)).toBeInTheDocument();
    const picker = screen.getByRole('combobox', { name: 'Destination' });
    await user.click(picker);
    await user.click((await screen.findAllByRole('option', {}, T))[0]);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved CTO monthly.', {}, T)).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Report schedules' }, T);
    expect(await within(table).findByRole('link', { name: 'CTO monthly' }, T)).toBeInTheDocument();
  });

  it('keeps a scoped report-admin inside its scope', async () => {
    localStorage.setItem('olympos.mock.role', 'reports');
    const user = userEvent.setup();
    await renderApp('/reports');
    const table = await screen.findByRole('table', { name: 'Report schedules' }, T);
    await within(table).findByRole('link', { name: 'Billing team monthly' }, T);
    // only the report inside team=billing is listed
    expect(within(table).queryByRole('link', { name: 'Monthly executive summary' })).toBeNull();
    cleanup();
    await renderApp('/reports/editor');
    await screen.findByRole('heading', { name: 'New report' }, T);
    expect(screen.getByText(/Must lie inside your report-admin scope: team=billing/)).toBeInTheDocument();
    // the scope starts as the user's own: team=billing, which covers no cloud subscription
    expect(await screen.findByText('Matches 1 cluster and 0 subscriptions today', {}, T)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Remove team=billing' }));
    await user.type(screen.getByLabelText('Name'), 'Everything');
    await user.click(screen.getByRole('combobox', { name: 'Destination' }));
    await user.click((await screen.findAllByRole('option', {}, T))[0]);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/A report for all clusters needs the report-admin role with scope all/, {}, T)).toBeInTheDocument();
  });

  it('previews from live data in a sandboxed frame', async () => {
    const user = userEvent.setup();
    await renderApp('/reports/editor');
    await screen.findByRole('heading', { name: 'New report' }, T);
    await user.type(screen.getByLabelText('Name'), 'Draft');
    await user.click(screen.getByRole('button', { name: 'Preview' }));
    const dialog = await screen.findByRole('dialog', { name: 'Report preview' }, T);
    expect(within(dialog).getByText(/Not signed or archived/)).toBeInTheDocument();
    const frame = await within(dialog).findByTitle('Report preview', {}, T);
    expect(frame).toHaveAttribute('sandbox', '');
  });

  it('a preview refused for a field names it over the form and highlights it in the form', async () => {
    const user = userEvent.setup();
    await renderApp('/reports/editor');
    await screen.findByRole('heading', { name: 'New report' }, T);
    // No name: the server refuses the preview with fields.name.
    await user.click(screen.getByRole('button', { name: 'Preview' }));
    const dialog = await screen.findByRole('dialog', { name: 'Report preview' }, T);
    const alert = await within(dialog).findByRole('alert', {}, T);
    expect(alert).toHaveTextContent('The report cannot be previewed yet');
    expect(alert).toHaveTextContent('Name: required');
    expect(alert).not.toHaveTextContent('Check the highlighted fields');
    await user.click(within(dialog).getByRole('button', { name: /close/i }));
    expect(screen.getByLabelText('Name')).toHaveAttribute('aria-invalid', 'true');
    // A preview that works clears it.
    await user.type(screen.getByLabelText('Name'), 'Draft');
    await user.click(screen.getByRole('button', { name: 'Preview' }));
    await within(await screen.findByRole('dialog', { name: 'Report preview' }, T)).findByTitle('Report preview', {}, T);
    expect(screen.getByLabelText('Name')).not.toHaveAttribute('aria-invalid', 'true');
  });
});

describe('fields scheduled reports read', () => {
  it('sends the tier and SLO target of a scenario', async () => {
    const user = userEvent.setup();
    const checkout = syn.scenarios.find((s) => s.name === 'Checkout API flow')!;
    await renderApp(`/monitoring/editor?scenario=${checkout.id}`);
    await screen.findByRole('heading', { name: 'Edit scenario' }, T);
    const tier = screen.getByRole('group', { name: 'Tier' });
    expect(within(tier).getByRole('button', { name: 'Customer-facing' })).toHaveAttribute('aria-pressed', 'true');
    await user.click(within(tier).getByRole('button', { name: 'Internal' }));
    const slo = screen.getByLabelText('SLO target (%)');
    await user.clear(slo);
    await user.type(slo, '99.5');
    const spy = vi.spyOn(window, 'fetch');
    await user.click(screen.getByRole('button', { name: 'Save scenario' }));
    await waitFor(() => expect(spy.mock.calls.some(([u, init]) => String(u).includes(`/synthetic/scenarios/${checkout.id}`) && init?.method === 'PUT')).toBe(true), T);
    const [, init] = spy.mock.calls.find(([u, i]) => String(u).includes(`/synthetic/scenarios/${checkout.id}`) && i?.method === 'PUT')!;
    const body = JSON.parse(String(init?.body));
    expect(body.tier).toBe('internal');
    expect(body.slo_target).toBe(99.5);
  });
});
