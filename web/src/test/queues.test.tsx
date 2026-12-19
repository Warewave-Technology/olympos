// Queues (v0.9, SPEC §21, docs/design/queues-*.html): overview, a NATS cluster's tabs, the stream page with its chart,
// connections with "Who receives a subject?".
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fillLookups, queueFixtures, resetLookups } from '../mocks/queues';
import { subjectProblem } from '../pages/queues/ConnectionsTab';
import { niceMax, scaleFor } from '../ui/LineChart';
import { collectionProblem, count, rate } from '../ui/queues';
import { renderApp } from './renderApp';
import '../mocks/handlers';

const T = { timeout: 4000 };
const prod = () => queueFixtures[0].row;

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('Queues overview', () => {
  it('comes after Monitoring in the navigation, with NATS now and Kafka and RabbitMQ later', async () => {
    await renderApp('/queues');
    const nav = await screen.findByRole('navigation', { name: 'Main' }, T);
    const labels = within(nav)
      .getAllByRole('link')
      .map((a) => a.textContent);
    expect(labels.indexOf('Queues')).toBe(labels.indexOf('Monitoring') + 1);
    const brokers = await screen.findByRole('navigation', { name: 'Brokers' }, T);
    expect(within(brokers).getByRole('link', { name: /^NATS/ })).toBeTruthy();
    for (const b of ['Kafka · later', 'RabbitMQ · later']) expect((within(brokers).getByRole('button', { name: b }) as HTMLButtonElement).disabled).toBe(true);
    const table = await screen.findByRole('table', { name: 'NATS clusters' }, T);
    expect(within(table).getByText('payments-bus')).toBeTruthy();
    // The workload whose port is refused says why it is not read.
    expect(within(table).getByText(/Port 4222 is a NATS client/)).toBeTruthy();
    // One refresh control, Auto 30 s by default (SPEC §15).
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
    expect(screen.getByRole('combobox', { name: 'Auto refresh' }).textContent).toContain('30 s');
  });

  it('filters by health from the URL', async () => {
    await renderApp('/queues?health=degraded');
    const table = await screen.findByRole('table', { name: 'NATS clusters' }, T);
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2));
    expect(within(table).getByText('payments-bus')).toBeTruthy();
  });
});

describe('A busy server', () => {
  it('shows "busy, retrying" while the server reads other large snapshots, then the page', async () => {
    // The server answers the streams page 503 with Retry-After once (docs/security-model.md, Queues).
    const mocked = window.fetch;
    let busy = 1;
    vi.spyOn(window, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/streams') && busy > 0) {
        busy--;
        return new Response(JSON.stringify({ error: 'Olympos is reading other large NATS snapshots; try again in a few seconds.' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json', 'Retry-After': '1' },
        });
      }
      return mocked(input, init);
    });
    await renderApp(`/queues/${prod().id}?tab=streams`);
    const note = await screen.findByText(/Olympos is busy reading other large NATS snapshots/, {}, T);
    expect(note.getAttribute('role')).toBe('status');
    expect(note.textContent).toMatch(/Retrying in a few seconds/);
    expect(screen.queryByRole('alert')).toBeNull();
    const table = await screen.findByRole('table', { name: 'Streams' }, T);
    expect(within(table).getByText('ORDERS')).toBeTruthy();
    await waitFor(() => expect(screen.queryByText(/Olympos is busy/)).toBeNull());
  });
});

describe('A NATS cluster', () => {
  it('has the seven tabs, the servers, Needs attention and the JetStream card', async () => {
    await renderApp(`/queues/${prod().id}`);
    const tabs = await screen.findByRole('navigation', { name: 'NATS cluster sections' }, T);
    expect(within(tabs).getAllByRole('link').map((a) => a.textContent!.split(' ·')[0])).toEqual(['Overview', 'Streams', 'Consumers', 'Connections', 'Subjects', 'Accounts', 'Alerts']);
    expect(within(tabs).getByRole('link', { name: 'Alerts · 4' })).toBeTruthy();
    const servers = await screen.findByRole('table', { name: 'Servers' }, T);
    expect(within(servers).getByText('Meta leader')).toBeTruthy();
    // Needs attention: the mockup's findings, worst first, each linking to what it is about.
    const attention = screen.getByRole('region', { name: 'Needs attention' });
    const links = within(attention).getAllByRole('link');
    expect(links[0].textContent).toBe('ORDERS › orders-worker is stuck on acks');
    expect(links[0].getAttribute('href')).toContain('consumer=orders-worker');
    expect(within(attention).getByText(/Looks stuck on acks, not slow on delivery/)).toBeTruthy();
    expect(within(attention).getByRole('link', { name: '2 slow consumer events for reporting-api (10.20.4.33)' }).getAttribute('href')).toContain('state=slow');
    expect(within(attention).getByText('nats-2 restarted 21 h ago')).toBeTruthy();
    expect(screen.getByText('3 peers, all current')).toBeTruthy();
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
    expect(screen.getByRole('combobox', { name: 'Auto refresh' }).textContent).toContain('30 s');
  });

  it('a cluster with nothing to say says so in Needs attention', async () => {
    await renderApp(`/queues/${queueFixtures[3].row.id}`);
    const attention = await screen.findByRole('region', { name: 'Needs attention' }, T);
    expect(within(attention).getByText(/^Nothing: no consumer is stuck/)).toBeTruthy();
  });

  it('a degraded cluster names the server that does not answer', async () => {
    await renderApp(`/queues/${queueFixtures[1].row.id}`);
    const servers = await screen.findByRole('table', { name: 'Servers' }, T);
    expect(within(servers).getByText('Not answering')).toBeTruthy();
    expect(within(servers).getByText(/did not open/)).toBeTruthy();
  });

  it('an unknown or out-of-scope cluster says it cannot be loaded', async () => {
    await renderApp('/queues/00000000-0000-4000-8000-000000000000');
    expect(await screen.findByText('Could not load the NATS cluster', {}, T)).toBeTruthy();
  });
});

describe('Streams and the stream page', () => {
  it('lists streams with quick filters and opens a stream', async () => {
    const user = userEvent.setup();
    await renderApp(`/queues/${prod().id}?tab=streams`);
    const table = await screen.findByRole('table', { name: 'Streams' }, T);
    expect(within(table).getByText('KV_feature-flags')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /^Near a limit/ }));
    await waitFor(() => expect(within(table).queryByText('ORDERS')).toBeNull());
    expect(within(table).getByText('AUDIT_LOG')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: /^Near a limit/ }));
    await user.click(await within(table).findByRole('row', { name: 'Open stream ORDERS' }));
    expect(await screen.findByRole('table', { name: 'Consumers of the stream' }, T)).toBeTruthy();
  });

  it('charts the chosen consumer with its markers; pull consumers show waiting, push consumers clients', async () => {
    await renderApp(`/queues/${prod().id}?tab=streams&stream=ORDERS&account=APP&consumer=orders-worker&range=24h`);
    const chart = await screen.findByRole('img', { name: /Pending and ack pending of orders-worker, last 24 h/ }, T);
    expect(chart.querySelectorAll('path').length).toBe(2);
    const cap = chart.closest('figure')!.querySelector('figcaption')!.textContent!;
    expect(cap).toContain('ack pending hits max (1000)');
    expect(cap).toContain('nats-2 restarted');
    // ack pending is scaled to show next to pending
    expect(screen.getByText(/ack pending \(×\d+\)/)).toBeTruthy();
    const table = screen.getByRole('table', { name: 'Consumers of the stream' });
    expect(within(table).getByText('12 waiting')).toBeTruthy();
    expect(within(table).getByText('1 client')).toBeTruthy();
    expect(within(table).getByRole('row', { name: 'Chart orders-worker' }).getAttribute('aria-current')).toBe('true');
    // The facts under the chart, without a diagnosis.
    expect(screen.getByText(/at the max: NATS sends nothing new/)).toBeTruthy();
  });

  it("shows a consumer's filter subjects, and how many were not read when the list was cut (#284)", async () => {
    const user = userEvent.setup();
    await renderApp(`/queues/${prod().id}?tab=streams&stream=ORDERS&account=APP&consumer=orders-worker&range=24h`);
    await screen.findByRole('img', { name: /Pending and ack pending of orders-worker/ }, T);
    // The panel: all 16 kept, and the one more not read.
    const panel = screen.getByText('Filter subjects:').closest('p')!;
    expect(panel.textContent).toContain('orders.region-a, orders.region-b');
    expect(panel.textContent).toContain('orders.region-p');
    expect(panel.textContent).toContain('(1 more not read: the collector keeps the first 16)');
    // The table: the first three and how many more, by the total.
    const table = screen.getByRole('table', { name: 'Consumers of the stream' });
    const worker = within(table).getByRole('row', { name: 'Chart orders-worker' });
    expect(within(worker).getByText(/orders\.region-a, orders\.region-b, orders\.region-c/).textContent).toBe('orders.region-a, orders.region-b, orders.region-c +14');
    const projector = within(table).getByRole('row', { name: 'Chart orders-projector' });
    expect(within(projector).getByText('orders.created, orders.paid')).toBeTruthy();
    // A consumer without filter subjects reads the whole stream.
    await user.click(within(table).getByRole('row', { name: 'Chart orders-debug-7f3a' }));
    await screen.findByRole('img', { name: /Pending and ack pending of orders-debug-7f3a/ }, T);
    expect(screen.getByText('None: it reads every subject of the stream')).toBeTruthy();
    // A filter subject finds its consumer.
    await user.type(screen.getByLabelText('Filter consumers'), 'orders.paid');
    await waitFor(() => expect(within(table).queryByRole('row', { name: 'Chart orders-worker' })).toBeNull());
    expect(within(table).getByRole('row', { name: 'Chart orders-projector' })).toBeTruthy();
  });
});

describe('Consumers, Subjects and Accounts', () => {
  it('lists every consumer with its stream', async () => {
    await renderApp(`/queues/${prod().id}?tab=consumers`);
    const table = await screen.findByRole('table', { name: 'Consumers' }, T);
    expect(within(table).getAllByRole('row')).toHaveLength(5);
    expect(within(table).getAllByText('ORDERS').length).toBe(4);
  });

  it('lists stream subjects and subscriptions', async () => {
    await renderApp(`/queues/${prod().id}?tab=subjects&kind=subscription`);
    const table = await screen.findByRole('table', { name: 'Subjects' }, T);
    expect(within(table).getByText('orders.created.*')).toBeTruthy();
    expect(within(table).queryByText('orders.>')).toBeNull();
    // reply inboxes only when asked for
    expect(within(table).queryByText(/^_INBOX\./)).toBeNull();
    await userEvent.setup().click(screen.getByRole('button', { name: /^Show reply inboxes · 1/ }));
    expect(await within(table).findByText(/^_INBOX\./, {}, T)).toBeTruthy();
  });

  it('filters, sorts and pages subjects on the server', async () => {
    const fetchSpy = vi.spyOn(window, 'fetch');
    await renderApp(`/queues/${prod().id}?tab=subjects`);
    const table = await screen.findByRole('table', { name: 'Subjects' }, T);
    await userEvent.setup().click(within(table).getByRole('button', { name: /^Connections/ }));
    await waitFor(() => expect(fetchSpy.mock.calls.some((c) => /\/subjects\?.*sort=connections/.test(String(c[0])))).toBe(true), T);
    // The subscriptions first, most connections first; the streams' subjects last.
    await waitFor(() => expect(within(table).getAllByRole('row')[1].textContent).toMatch(/^orders\.created\.\*/), T);
    const urls = fetchSpy.mock.calls.map((c) => String(c[0])).filter((u) => u.includes('/subjects?'));
    expect(urls.every((u) => /per_page=25/.test(u) && /page=1/.test(u))).toBe(true);
    fetchSpy.mockRestore();
  });

  it('lists accounts with the system account marked', async () => {
    await renderApp(`/queues/${prod().id}?tab=accounts`);
    const table = await screen.findByRole('table', { name: 'Accounts' }, T);
    expect(within(table).getByText('System')).toBeTruthy();
    expect(within(table).getByText('PAYMENTS')).toBeTruthy();
  });
});

describe('Connections and Who receives a subject?', () => {
  it('maps client IPs to pods, has no ack-pending column, and looks up a literal subject', async () => {
    resetLookups();
    const user = userEvent.setup();
    await renderApp(`/queues/${prod().id}?tab=connections`);
    const table = await screen.findByRole('table', { name: 'Connections' }, T);
    expect(within(table).getByText('— (not a pod in this cluster)')).toBeTruthy();
    expect(within(table).getByText('orders-worker-6d9f8-xk2lp')).toBeTruthy();
    expect(within(table).queryByRole('columnheader', { name: /ack pending/i })).toBeNull();

    // A wildcard is refused before the server is asked.
    await waitFor(() => expect((screen.getByRole('button', { name: 'Look up' }) as HTMLButtonElement).disabled).toBe(false), T);
    const fetchSpy = vi.spyOn(window, 'fetch');
    await user.type(screen.getByRole('textbox', { name: 'Subject' }), 'orders.*');
    await user.click(screen.getByRole('button', { name: 'Look up' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/no \* or > wildcards/);
    expect(fetchSpy.mock.calls.filter((c) => String(c[0]).includes('subject-lookup'))).toHaveLength(0);

    await user.clear(screen.getByRole('textbox', { name: 'Subject' }));
    await user.type(screen.getByRole('textbox', { name: 'Subject' }), 'orders.created.eu');
    await user.click(screen.getByRole('button', { name: 'Look up' }));
    const result = await screen.findByRole('table', { name: 'Who receives the subject' }, T);
    expect(within(result).getByText('orders.>')).toBeTruthy();
    expect(within(result).getAllByText('orders.created.*')).toHaveLength(2);
    expect(within(result).getByText('reporting-api')).toBeTruthy();
    expect(screen.getByText(/Asked 3 servers, all answered/)).toBeTruthy();
  });

  it('says when the lookups of the minute are used up', async () => {
    fillLookups();
    const user = userEvent.setup();
    await renderApp(`/queues/${prod().id}?tab=connections`);
    const box = await screen.findByRole('textbox', { name: 'Subject' }, T);
    await user.type(box, 'orders.created.eu');
    // the account comes with the accounts list
    await waitFor(() => expect((screen.getByRole('button', { name: 'Look up' }) as HTMLButtonElement).disabled).toBe(false), T);
    await user.click(screen.getByRole('button', { name: 'Look up' }));
    expect((await screen.findByRole('alert', {}, T)).textContent).toMatch(/At most 10 subject lookups a minute/);
    resetLookups();
  });
});

describe('Queues helpers', () => {
  it('checks a subject like the server', () => {
    expect(subjectProblem('orders.created')).toBeNull();
    for (const bad of ['', 'orders.*', 'orders.>', '.orders', 'orders..x', 'orders x', 'ordérs']) expect(subjectProblem(bad)).not.toBeNull();
  });
  it('formats numbers and scales', () => {
    expect(count(48_210)).toBe('48,210');
    expect(count(8_390_000)).toBe('8.39M');
    expect(rate(18_200)).toBe('18.2k');
    expect(niceMax(48_210)).toBe(50_000);
    expect(scaleFor(1000, 48_210)).toBe(20);
    expect(scaleFor(1000, 2000)).toBe(1);
  });
  it('says when the collection is late (docs/security-review-v0.9.md finding 31)', () => {
    const detail = 'No collection has started for 4 minutes; they run every 30 s. The collector is behind, or not running.';
    expect(collectionProblem({ ...prod(), health: 'unknown', collection_error: 'late', collection_detail: detail })).toBe(detail);
    expect(collectionProblem({ ...prod(), collection_error: 'late', collection_detail: undefined })).toMatch(/collector is behind/);
  });
});
