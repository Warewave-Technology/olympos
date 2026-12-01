// Report delivery (milestone G; docs/design/reports-editor.html, settings-email.html): the editor's Delivery card
// (recipients in the allowed domains, email + PDF, Slack, the sender note, Send test to me) and Settings › Email
// (STARTTLS or TLS only, the password write-only, Send test with the reply code), against the mock API.
import '@testing-library/jest-dom/vitest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { deliveryState, deliverySummary } from '../ui/reports';
import { renderApp } from './renderApp';

afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.role');
  vi.restoreAllMocks();
});
const T = { timeout: 5000 };

describe('delivery text', () => {
  it('says accepted, failed, waiting or not sent, never "delivered"', () => {
    const done = (email: object, slack?: object) => ({ delivery: 'done' as const, delivery_counts: { email, ...(slack ? { slack } : {}) } });
    expect(deliverySummary(done({ accepted: 2 }, { accepted: 1 }))).toBe('Email 2 · Slack');
    expect(deliverySummary(done({ accepted: 1, failed: 1 }))).toBe('Email 1 · 1 failed');
    expect(deliverySummary({ delivery: 'pending', delivery_counts: { email: { pending: 2 } } })).toBe('2 waiting');
    expect(deliverySummary({ delivery: 'none', delivery_counts: {} })).toBe('Not delivered (no recipients)');
    expect(deliveryState(done({ accepted: 2 }))).toMatchObject({ text: 'sent', tone: 'ok' });
    expect(deliveryState(done({ accepted: 1, failed: 1 }))).toMatchObject({ text: '1 failed', tone: 'crit' });
    expect(deliveryState({ delivery: 'skipped', delivery_counts: {} })).toMatchObject({ text: 'not sent (late)' });
    expect(deliveryState({ delivery: '', delivery_counts: {} })).toBeNull();
    for (const s of [deliveryState(done({ accepted: 3 }))?.title ?? '', deliverySummary(done({ accepted: 3 }))]) expect(s).not.toMatch(/delivered/i);
  });
});

describe('the editor’s Delivery card', () => {
  it('takes addresses in the allowed domains only, with email, PDF and Slack, and saves them', async () => {
    const user = userEvent.setup();
    await renderApp('/reports/editor');
    await screen.findByRole('heading', { name: 'New report' }, T);
    const card = screen.getByRole('region', { name: 'Recipients' });
    expect(await within(card).findByText(/Only addresses in contoso\.com, contoso\.com\.tr can be added/, {}, T)).toBeInTheDocument();
    expect(within(card).getByText(/“Sent” means accepted by the mail server/)).toBeInTheDocument();
    const input = within(card).getByLabelText('Email addresses');
    await user.type(input, 'cto@evil.example{Enter}');
    expect(await within(card).findByText(/evil\.example is not an allowed recipient domain/, {}, T)).toBeInTheDocument();
    await user.clear(input);
    await user.type(input, 'CTO@contoso.com{Enter}');
    expect(within(card).getByRole('list', { name: 'Recipients' })).toHaveTextContent('cto@contoso.com');
    await user.click(within(card).getByRole('checkbox', { name: 'Email' }));
    expect(within(card).getByRole('checkbox', { name: 'Attach the PDF' })).toBeChecked();
    await user.click(within(card).getByRole('combobox', { name: /Slack/ }));
    await user.click(await screen.findByRole('option', { name: '#infra-backups' }, T));
    await user.type(screen.getByLabelText('Name'), 'CTO monthly');
    await user.click(screen.getByRole('combobox', { name: 'Destination' }));
    await user.click((await screen.findAllByRole('option', {}, T))[0]);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved CTO monthly.', {}, T)).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Report schedules' }, T);
    const row = (await within(table).findByRole('link', { name: 'CTO monthly' }, T)).closest('tr')!;
    expect(row).toHaveTextContent('cto@contoso.com');
    expect(row).toHaveTextContent('#infra-backups · Slack');
  });

  it('offers only the Slack channels an admin allowed to carry reports', async () => {
    const user = userEvent.setup();
    await renderApp('/reports/editor');
    await screen.findByRole('heading', { name: 'New report' }, T);
    const card = screen.getByRole('region', { name: 'Recipients' });
    await within(card).findByText(/Sent over SMTP/, {}, T);
    expect(within(card).getByText(/A channel an admin allowed to carry reports/)).toBeInTheDocument();
    await user.click(within(card).getByRole('combobox', { name: /Slack/ }));
    expect(await screen.findByRole('option', { name: '#infra-backups' }, T)).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: '#vault-approvals' })).toBeNull();
  });

  it('refuses email on with no address, from the server', async () => {
    const user = userEvent.setup();
    await renderApp('/reports/editor');
    await screen.findByRole('heading', { name: 'New report' }, T);
    const card = screen.getByRole('region', { name: 'Recipients' });
    await within(card).findByText(/Sent over SMTP/, {}, T);
    await user.click(within(card).getByRole('checkbox', { name: 'Email' }));
    await user.type(screen.getByLabelText('Name'), 'No one');
    await user.click(screen.getByRole('combobox', { name: 'Destination' }));
    await user.click((await screen.findAllByRole('option', {}, T))[0]);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await within(card).findByText('add at least one address, or turn email off', {}, T)).toBeInTheDocument();
  });

  it('sends a test to the user only and shows the reply code', async () => {
    const user = userEvent.setup();
    await renderApp('/reports/editor');
    await screen.findByRole('heading', { name: 'New report' }, T);
    const card = screen.getByRole('region', { name: 'Recipients' });
    expect(await within(card).findByText(/Goes only to yigit@contoso\.com, from live data, and is in the activity log/, {}, T)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Name'), 'Draft');
    await user.click(within(card).getByRole('button', { name: 'Send test to me' }));
    expect(await within(card).findByText(/Accepted by the mail server for yigit@contoso\.com \(250\)/, {}, T)).toBeInTheDocument();
  });
});

describe('Settings › Email', () => {
  it('is a section for global admins only', async () => {
    await renderApp('/settings/email');
    const nav = await screen.findByRole('navigation', { name: 'Settings sections' }, T);
    expect(within(nav).getByRole('link', { name: 'Email' })).toHaveAttribute('aria-current', 'page');
    expect(await screen.findByRole('heading', { name: 'Email (SMTP)' }, T)).toBeInTheDocument();
    cleanup();
    localStorage.setItem('olympos.mock.role', 'reports');
    await renderApp('/settings/email');
    const nav2 = await screen.findByRole('navigation', { name: 'Settings sections' }, T);
    expect(within(nav2).queryByRole('link', { name: 'Email' })).toBeNull();
    expect(await screen.findByText(/admin with scope all/, {}, T)).toBeInTheDocument();
  });

  it('offers STARTTLS or TLS only, keeps the password write-only and saves', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/email');
    await screen.findByRole('heading', { name: 'Email (SMTP)' }, T);
    const enc = screen.getByRole('group', { name: 'Encryption' });
    expect(within(enc).getAllByRole('radio').map((r) => r.parentElement?.textContent?.trim())).toEqual(['STARTTLS (required)', 'TLS (implicit, 465)']);
    expect(screen.getByText(/Plain, unencrypted SMTP is not offered/)).toBeInTheDocument();
    expect(screen.getByText(/Stored encrypted · set/)).toBeInTheDocument();
    await user.click(within(enc).getByRole('radio', { name: /TLS \(implicit/ }));
    expect(screen.getByLabelText('Port')).toHaveValue(465);
    // Another encryption and port: the stored password is not kept for them.
    expect(screen.queryByRole('button', { name: 'Replace' })).toBeNull();
    expect(screen.getByText(/Enter the password again: the server, port, encryption, username or private CA changed/)).toBeInTheDocument();
    const pw = screen.getByLabelText('Password');
    await user.type(pw, 'n3w-s3cret');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved the email settings.', {}, T)).toBeInTheDocument();
    // the password is never shown again
    await waitFor(() => expect(document.body.innerHTML).not.toContain('n3w-s3cret'), T);
    expect(screen.getByText(/Stored encrypted · set/)).toBeInTheDocument();
  });

  it('asks for the password again for another server, and keeps it for the same one', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/email');
    await screen.findByRole('heading', { name: 'Email (SMTP)' }, T);
    expect(screen.getByRole('button', { name: 'Replace' })).toBeInTheDocument();
    const host = screen.getByLabelText('Server');
    await user.clear(host);
    await user.type(host, 'smtp.elsewhere.example');
    expect(screen.queryByRole('button', { name: 'Replace' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/enter the password again/, {}, T)).toBeInTheDocument();
    await user.clear(host);
    await user.type(host, 'smtp.contoso.com');
    expect(screen.getByRole('button', { name: 'Replace' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Saved the email settings.', {}, T)).toBeInTheDocument();
  });

  it('sends a test to an allowed address and shows the reply code', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/email');
    await screen.findByRole('heading', { name: 'Email (SMTP)' }, T);
    await user.click(screen.getByRole('button', { name: 'Send test' }));
    const dialog = await screen.findByRole('dialog', { name: 'Send a test email' }, T);
    await user.type(within(dialog).getByLabelText('To'), 'it@example.com');
    await user.click(within(dialog).getByRole('button', { name: 'Send test' }));
    expect(await within(dialog).findByText(/example\.com is not an allowed recipient domain/, {}, T)).toBeInTheDocument();
    await user.clear(within(dialog).getByLabelText('To'));
    await user.type(within(dialog).getByLabelText('To'), 'it@contoso.com');
    await user.click(within(dialog).getByRole('button', { name: 'Send test' }));
    expect(await within(dialog).findByText(/Accepted by the mail server/, {}, T)).toBeInTheDocument();
    expect(within(dialog).getByText(/250 2\.0\.0/)).toBeInTheDocument();
  });
});

describe('Settings › Notifications', () => {
  it('lets an admin mark the channels that may carry reports', async () => {
    const user = userEvent.setup();
    await renderApp('/settings/notifications');
    const box = await screen.findByRole('checkbox', { name: '#vault-approvals may carry reports' }, T);
    expect(box).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: '#infra-backups may carry reports' })).toBeChecked();
    await user.click(box);
    expect(await screen.findByText('#vault-approvals may carry reports.', {}, T)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('checkbox', { name: '#vault-approvals may carry reports' })).toBeChecked(), T);
  });
});
