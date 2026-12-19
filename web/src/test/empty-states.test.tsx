import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import * as db from '../mocks/db';
import * as synthetic from '../mocks/synthetic';
import { queueFixtures, queueWorkloads } from '../mocks/queues';
import { renderApp } from './renderApp';
// The mock server's modules read the full lists when they load: load them before a test empties any.
import '../mocks/handlers';

const T = { timeout: 4000 };

afterEach(() => cleanup());

/** Empties the lists for one test and puts them back after it. */
async function emptied<T>(lists: unknown[][], f: () => Promise<T>): Promise<T> {
  const saved = lists.map((l) => l.splice(0));
  try {
    return await f();
  } finally {
    lists.forEach((l, i) => l.push(...saved[i]));
  }
}

/** One button (or link styled as one) per action: the header's. An empty state explains; it does not repeat it. */
function once(name: string) {
  expect([...screen.queryAllByRole('button', { name }), ...screen.queryAllByRole('link', { name })]).toHaveLength(1);
}

describe('empty states have no second action button', () => {
  it('Settings › Destinations: one New destination and one New group', async () => {
    await emptied([db.destinations, db.destinationGroups], async () => {
      await renderApp('/settings/destinations');
      await screen.findByText('No destinations yet', {}, T);
      await screen.findByText('No groups yet', {}, T);
      once('New destination');
      once('New group');
    });
  });

  it('Settings › Clusters & agents and the dashboard: one Add cluster', async () => {
    await emptied([db.clusters], async () => {
      await renderApp('/settings/clusters');
      await screen.findByText('No clusters yet', {}, T);
      once('Add cluster');
    });
    cleanup();
    await emptied([db.clusters], async () => {
      await renderApp('/');
      await screen.findByText('No clusters yet', {}, T);
      once('Add cluster');
    });
  });

  it('Settings › Queues: an empty list explains and has no button', async () => {
    await emptied([queueWorkloads], async () => {
      await renderApp('/settings/queues');
      const empty = await screen.findByText('No NATS found yet', {}, T);
      expect(within(empty.closest('.empty') ?? empty.parentElement!).queryAllByRole('button')).toHaveLength(0);
    });
  });

  it('Queues: no NATS clusters explains how to add one and has no button but the refresh', async () => {
    await emptied([queueFixtures], async () => {
      await renderApp('/queues');
      const empty = await screen.findByText('No NATS clusters yet', {}, T);
      expect(within(empty.closest('.state')!).queryAllByRole('button')).toHaveLength(0);
      expect(within(empty.closest('.state')!).getByRole('link', { name: 'Settings › Queues' })).toBeTruthy();
      expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
    });
  });

  it('Settings › Synthetic monitoring: one Add rule and one New credential', async () => {
    await emptied([synthetic.allowlist, synthetic.credentials], async () => {
      await renderApp('/settings/synthetic');
      await screen.findByText('No rules yet', {}, T);
      await screen.findByText('No credentials yet', {}, T);
      once('Add rule');
      once('New credential');
    });
  });

  it('Monitoring: one New scenario', async () => {
    await emptied([synthetic.scenarios], async () => {
      await renderApp('/monitoring?tab=synthetic');
      await screen.findByText('No scenarios yet', {}, T);
      once('New scenario');
    });
  });
});

describe('Settings › Notifications says what to set up first', () => {
  it('without channels: the steps, one Add channel, and the events Routing will offer', async () => {
    await emptied([db.channels], async () => {
      await renderApp('/settings/notifications');
      await screen.findByText('No channels yet', {}, T);
      once('Add channel');
      expect(screen.getByText(/Invite the app to the Slack channel/)).toBeInTheDocument();
      const routing = await screen.findByRole('table', { name: 'Routing' }, T);
      expect(within(routing).getByText('backup.failed')).toBeInTheDocument();
      expect(screen.queryByText(/Slack is not set up on this server/)).toBeNull();
    });
  });

  it('without a bot token: a notice that nothing reaches a channel, with the install guide', async () => {
    db.slack.configured = false;
    try {
      await renderApp('/settings/notifications');
      const note = await screen.findByText(/Slack is not set up on this server/, {}, T);
      const link = within(note.closest('[role="note"]') as HTMLElement).getByRole('link', { name: 'install › Slack' });
      expect(link).toHaveAttribute('href', expect.stringContaining('docs/install.md#slack'));
    } finally {
      db.slack.configured = true;
    }
  });
});
