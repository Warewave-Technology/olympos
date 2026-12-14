// The result of one restore test run (docs/design/restore-tests.html, "A test run that passed" and "…that failed").
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { testRuns } from '../mocks/restoreTests';
import type { RestoreTestRun } from '../api/types';
import { RestoreTestResult, testedVersion } from '../ui/RestoreTestResult';

afterEach(cleanup);

const run = (pick: (r: RestoreTestRun) => boolean): RestoreTestRun => testRuns.find(pick)!;
const passed = () => run((r) => r.target_service === 'events-ch' && r.status === 'succeeded' && (r.result?.items?.length ?? 0) === 2);
const failed = () => run((r) => r.target_service === 'billing-pg' && r.status === 'failed');
const notStarted = () => run((r) => r.status === 'failed' && r.result === null);
const big = () => run((r) => (r.result?.items?.[0]?.table_results_truncated ?? 0) > 0);
const partly = () => run((r) => r.partly_tested);

const stepStates = () => within(screen.getByRole('list', { name: 'Steps' })).getAllByRole('listitem').map((li) => `${li.textContent}:${within(li).getByRole('img').getAttribute('aria-label')}`);

describe('RestoreTestResult', () => {
  it('shows a passed native ClickHouse run', () => {
    render(<RestoreTestResult run={passed()} />);
    expect(screen.getByText('Restore test · events-ch')).toBeInTheDocument();
    expect(screen.getByText('Passed')).toBeInTheDocument();
    expect(stepStates()).toEqual(['Server started:Done', 'Backup verified:Done', 'Restored:Done', 'Rows match:Done', 'Server removed:Done']);
    expect(screen.getByText(/backup of .* \(30 min old\)/)).toBeInTheDocument();
    expect(screen.getByText(/Restored 4 of 6 objects/)).toBeInTheDocument();
    const table = screen.getAllByRole('table')[0];
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Table', 'Rows in the backup', 'Rows restored', 'Result']);
    const events = within(table).getByText('events', { exact: true }).closest('tr')!;
    expect(within(events).getAllByText('48,001,224')).toHaveLength(2);
    expect(within(events).getByText('Match')).toBeInTheDocument();
    const left = within(table).getByText('events_all').closest('tr')!;
    expect(left).toHaveTextContent('The Distributed engine is not on the restore allowlist');
    expect(left).toHaveTextContent('Left out');
    expect(screen.getByText('Left out, as a real restore would')).toBeInTheDocument();
    expect(screen.getByText(/The test server and its data were removed from/)).toHaveTextContent('runner-weu-1');
  });

  it('shows a failed PostgreSQL run whose cleanup is pending', () => {
    render(<RestoreTestResult run={failed()} />);
    expect(screen.getByText('Failed')).toBeInTheDocument();
    expect(screen.getByText('Cleanup pending')).toBeInTheDocument();
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('SELECT count(*) failed: XX001');
    expect(alert.querySelector('.clamp')).not.toBeNull();
    const table = screen.getAllByRole('table')[0];
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Table', 'Rows', 'Result']);
    const rows = within(table).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('public.invoice_lines');
    expect(rows[1]).toHaveTextContent('Not readable');
    expect(screen.getByText(/Foreign tables are not read: the test server has no network\./)).toBeInTheDocument();
    expect(screen.getByText(/PostgreSQL dumps do not record row counts: rows are reported, not compared with the backup\./)).toBeInTheDocument();
    expect(screen.getByText(/Restored as a non-superuser test user: roles, owners and privileges not tested/)).toBeInTheDocument();
    expect(screen.getByText(/has not confirmed the removal\. Its data is still on the runner's disk; the runner removes it when it connects again, and takes no new test until then\./)).toHaveTextContent('runner-weu-2');
  });

  it('shows a run that did not start without a database section', () => {
    const r = notStarted();
    render(<RestoreTestResult run={r} />);
    expect(stepStates()).toEqual(['Server started:Failed', 'Backup verified:Skipped', 'Restored:Skipped', 'Rows match:Skipped', 'Server removed:Skipped']);
    expect(screen.getByRole('alert')).toHaveTextContent(r.error);
    expect(screen.queryByRole('table')).toBeNull();
    expect(screen.getByText('No server was started.')).toBeInTheDocument();
  });

  it('collapses a long list of tables that were all read', async () => {
    render(<RestoreTestResult run={big()} />);
    const table = screen.getAllByRole('table')[0];
    expect(within(table).getAllByRole('row')).toHaveLength(1 + 10 + 1);
    expect(screen.getByText(/Only the first 500 tables are listed; the counts cover them all/)).toBeInTheDocument();
    const more = screen.getByRole('button', { name: '… 490 more tables, all read' });
    await userEvent.click(more);
    expect(within(table).getAllByRole('row')).toHaveLength(1 + 500);
    expect(screen.queryByRole('button', { name: /more tables/ })).toBeNull();
  });

  it('keeps failures and left-out tables visible when the rest collapses', () => {
    const r = big();
    const item = r.result!.items![0];
    const tables = [{ name: 'public.bad_1', kind: 'table', status: 'unreadable' }, { name: 'public.bad_2', kind: 'table', status: 'unreadable' }, { name: 'public.bad_3', kind: 'table', status: 'unreadable' }, ...item.table_results!.slice(3)];
    render(<RestoreTestResult run={{ ...r, result: { ...r.result, items: [{ ...item, table_results: tables.slice().reverse() }] } }} />);
    const rows = within(screen.getAllByRole('table')[0]).getAllByRole('row');
    expect(rows.slice(1, 4).map((x) => x.textContent)).toEqual([expect.stringContaining('public.bad_'), expect.stringContaining('public.bad_'), expect.stringContaining('public.bad_')]);
    expect(rows).toHaveLength(1 + 3 + 10 + 1);
    expect(screen.getByRole('button', { name: '… 487 more tables, all read' })).toBeInTheDocument();
  });

  it('wraps long table names, and the steps keep their list semantics', () => {
    render(<RestoreTestResult run={passed()} />);
    const table = screen.getAllByRole('table')[0];
    expect(within(table).getByText('events', { exact: true }).closest('td')).toHaveClass('wrap', 'break');
    expect(screen.getByRole('list', { name: 'Steps' })).toHaveAttribute('role', 'list');
  });

  it('folds a ClickHouse tail of matching tables and created objects as "all restored"', () => {
    const r = passed();
    const item = r.result!.items![0];
    // native restore appends views and dictionaries after the tables, marked created
    const tables = [
      ...Array.from({ length: 9 }, (_, i) => ({ name: `t_${i}`, kind: 'table', status: 'match', rows_backup: i, rows_restored: i })),
      ...['v_daily', 'mv_hourly', 'dict_regions', 'empty_t'].map((name) => ({ name, kind: name.startsWith('dict') ? 'dictionary' : 'view', status: 'created' })),
    ];
    render(<RestoreTestResult run={{ ...r, result: { ...r.result!, items: [{ ...item, table_results: tables }] } }} />);
    expect(screen.getByRole('button', { name: '… 3 more objects, all restored' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /all match/ })).toBeNull();
  });

  it('says no server was started when the run failed starting it', () => {
    const r = failed();
    render(<RestoreTestResult run={{ ...r, status: 'failed', progress: { phase: 'start', bytes: 0 }, result: null, cleanup_state: 'none', cleanup: null, error: 'the runner could not start the server' }} />);
    expect(stepStates()).toEqual(['Server started:Failed', 'Backup verified:Skipped', 'Restored:Skipped', 'Tables readable:Skipped', 'Server removed:Skipped']);
    expect(screen.getByText('No server was started.')).toBeInTheDocument();
    expect(screen.queryByText(/were removed from/)).toBeNull();
  });

  it('shows why a run was only partly tested', () => {
    render(<RestoreTestResult run={partly()} />);
    expect(screen.getByText('Partly tested', { selector: '.badge' })).toBeInTheDocument();
    expect(screen.getByText('Partly tested: extension postgis is not on the image')).toBeInTheDocument();
    // the server also records the reason as a result note: it is shown once
    expect(screen.getAllByText(/extension postgis is not on the image/)).toHaveLength(1);

    expect(screen.queryByRole('alert')).toBeNull();
  });
});

describe('testedVersion', () => {
  it("shows the backup's server, or the newer line a PostgreSQL dump of a newer pg_dump ran", () => {
    expect(testedVersion({ server_version: '16.4', line: '16' })).toBe('16.4');
    expect(testedVersion({ server_version: '25.8.33.6', line: '25.8' })).toBe('25.8.33.6');
    expect(testedVersion({ server_version: '16', line: '16' })).toBe('16');
    expect(testedVersion({ server_version: '16.4', line: '' })).toBe('16.4');
    expect(testedVersion({ server_version: '15.4', line: '16' })).toBe('16');
  });
});
