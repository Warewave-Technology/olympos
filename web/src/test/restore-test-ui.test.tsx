// Restore tests, the shared pieces (docs/design/restore-tests.md): types, badges, steps, the backup's age, and the mock API.
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { cleanup } from '@testing-library/react';
import { api, type ApiError } from '../api/client';
import type { BackupJob, RestoreTestImages, RestoreTestRun, RestoreTestStatus } from '../api/types';
import { backupAge, restoreTestBadge, restoreTestsPath, testSteps } from '../ui/restoreTest';
import { installMocks } from '../mocks/install';
import { testRuns } from '../mocks/restoreTests';
import * as db from '../mocks/db';

afterEach(cleanup);
beforeAll(() => installMocks('1'));

describe('restoreTestBadge', () => {
  const badge = (status: RestoreTestStatus, partly_tested = false) => restoreTestBadge({ status, partly_tested });
  it('maps status and partly_tested to the label and tone', () => {
    expect(badge('succeeded')).toEqual({ label: 'Passed', tone: 'ok' });
    expect(badge('succeeded', true)).toEqual({ label: 'Partly tested', tone: 'warn' });
    expect(badge('failed')).toEqual({ label: 'Failed', tone: 'crit' });
    expect(badge('missed')).toEqual({ label: 'Missed', tone: 'crit' });
    expect(badge('cancelled')).toEqual({ label: 'Cancelled', tone: 'mute' });
    expect(badge('queued')).toEqual({ label: 'Queued', tone: 'mute' });
    expect(badge('starting')).toEqual({ label: 'Running', tone: 'info' });
    expect(badge('running')).toEqual({ label: 'Running', tone: 'info' });
  });
});

function run(p: Partial<RestoreTestRun>): RestoreTestRun {
  return { ...testRuns[0], status: 'succeeded', partly_tested: false, started_at: '2026-11-29T04:00:00Z', progress: null, result: { items: [] }, error: '', cleanup: null, cleanup_state: 'none', ...p };
}
const states = (r: RestoreTestRun) => testSteps(r).map((s) => s.state);

describe('testSteps', () => {
  it('names the five steps, by engine', () => {
    expect(testSteps(run({ engine: 'clickhouse' })).map((s) => s.label)).toEqual(['Server started', 'Backup verified', 'Restored', 'Rows match', 'Server removed']);
    expect(testSteps(run({ engine: 'postgresql' }))[3].label).toBe('Tables readable');
    expect(testSteps(run({})).map((s) => s.key)).toEqual(['start', 'verify', 'restore', 'checks', 'remove']);
  });
  it('a passed run is done everywhere', () => {
    expect(states(run({ cleanup_state: 'done' }))).toEqual(['done', 'done', 'done', 'done', 'done']);
  });
  it('a run failed in the checks, its server not confirmed removed', () => {
    const r = run({ status: 'failed', progress: { phase: 'checks', bytes: 0 }, cleanup_state: 'pending', error: '2 tables could not be read' });
    expect(states(r)).toEqual(['done', 'done', 'done', 'failed', 'failed']);
  });
  it('the worker records "checks" for the checks; "check" is before the restore (the test user, the server inspection)', () => {
    const r = run({ status: 'failed', progress: { phase: 'check', bytes: 0 }, cleanup_state: 'pending', error: 'create the test user on the test server: boom' });
    expect(states(r)).toEqual(['done', 'done', 'failed', 'skipped', 'failed']);
  });
  it('a failed run whose server was removed shows where it stopped from its result when the last phase is "remove"', () => {
    const r = run({ status: 'failed', progress: { phase: 'remove', bytes: 0 }, cleanup_state: 'done', result: { items: [{ name: 'a', status: 'succeeded', bytes: 1, duration_seconds: 1, tables: 1, rows: 1 }] }, error: 'x' });
    expect(states(r)).toEqual(['done', 'done', 'done', 'failed', 'done']);
  });
  it('a failed run shows the step of failed_phase, though the removal replaced the phase (the rc.1 lab: a damaged copy)', () => {
    const failed = (failed_phase: string, cleanup_state: RestoreTestRun['cleanup_state'] = 'done') =>
      states(run({ status: 'failed', progress: { phase: 'remove', bytes: 0, failed_phase }, cleanup_state, result: { items: [] }, error: 'x' }));
    expect(failed('start', 'none')).toEqual(['failed', 'skipped', 'skipped', 'skipped', 'skipped']);
    expect(failed('start')).toEqual(['failed', 'skipped', 'skipped', 'skipped', 'done']);
    expect(failed('verify')).toEqual(['done', 'failed', 'skipped', 'skipped', 'done']);
    expect(failed('check')).toEqual(['done', 'done', 'failed', 'skipped', 'done']);
    expect(failed('restore', 'pending')).toEqual(['done', 'done', 'failed', 'skipped', 'failed']);
    expect(failed('checks')).toEqual(['done', 'done', 'done', 'failed', 'done']);
  });
  it('failed_phase wins over the guess from the result', () => {
    const items = [{ name: 'a', status: 'failed', bytes: 1, duration_seconds: 1, tables: 1, rows: 0 }];
    const r = run({ status: 'failed', progress: { phase: 'remove', bytes: 0, failed_phase: 'restore' }, cleanup_state: 'done', result: { items }, error: 'x' });
    expect(states(r)).toEqual(['done', 'done', 'failed', 'skipped', 'done']);
  });
  it('a failed run without failed_phase (before v0.7.0-rc.2) keeps the guess', () => {
    const r = run({ status: 'failed', progress: { phase: 'remove', bytes: 0 }, cleanup_state: 'done', result: { items: [] }, error: 'x' });
    expect(states(r)).toEqual(['done', 'done', 'failed', 'skipped', 'done']);
  });
  it('a running run that failed shows the failed step while its server is removed', () => {
    const r = run({ status: 'running', progress: { phase: 'remove', bytes: 0, failed_phase: 'verify' }, result: null });
    expect(states(r)).toEqual(['done', 'failed', 'skipped', 'skipped', 'active']);
  });
  it('the mock failed runs record failed_phase', () => {
    for (const r of testRuns.filter((x) => x.status === 'failed' && x.started_at)) expect(r.progress?.failed_phase).toBeTruthy();
  });
  it('a run that did not start fails the first step and skips the rest', () => {
    const r = run({ status: 'failed', started_at: null, result: null, error: 'did not start: no runner has room' });
    expect(states(r)).toEqual(['failed', 'skipped', 'skipped', 'skipped', 'skipped']);
  });
  it('a run that stopped while its server started fails the first step; the removal follows the cleanup', () => {
    const r = run({ status: 'failed', progress: { phase: 'start', bytes: 0 }, result: null, cleanup_state: 'abandoned' });
    expect(states(r)).toEqual(['failed', 'skipped', 'skipped', 'skipped', 'failed']);
  });
  it('a running run: the steps before the phase are done, its step active, the rest pending', () => {
    expect(states(run({ status: 'running', result: null, progress: { phase: 'restore', bytes: 1 } }))).toEqual(['done', 'done', 'active', 'pending', 'pending']);
    expect(states(run({ status: 'running', result: null, progress: { phase: 'verify', bytes: 1 } }))).toEqual(['done', 'active', 'pending', 'pending', 'pending']);
    expect(states(run({ status: 'starting', result: null, progress: null }))).toEqual(['active', 'pending', 'pending', 'pending', 'pending']);
    expect(states(run({ status: 'running', result: null, progress: { phase: 'remove', bytes: 0 } }))).toEqual(['done', 'done', 'done', 'done', 'active']);
  });
  it('a queued run is pending everywhere', () => {
    expect(states(run({ status: 'queued', started_at: null, result: null }))).toEqual(['pending', 'pending', 'pending', 'pending', 'pending']);
  });
  it('a passed run whose removal is not confirmed fails the last step', () => {
    expect(states(run({ cleanup_state: 'pending' }))).toEqual(['done', 'done', 'done', 'done', 'failed']);
  });
  it('a missed run skips everything', () => {
    expect(states(run({ status: 'missed', started_at: null, result: null }))).toEqual(['skipped', 'skipped', 'skipped', 'skipped', 'skipped']);
  });
});

describe('backupAge and restoreTestsPath', () => {
  it('is the backup\'s age when the test started', () => {
    expect(backupAge({ started_at: '2026-11-29T04:00:00Z', backup_started_at: '2026-11-29T03:30:00Z' })).toBe('30 min old');
  });
  it('is nothing for a run that never started, or has no backup', () => {
    expect(backupAge({ started_at: null, backup_started_at: '2026-11-29T02:00:00Z' })).toBe('');
    expect(backupAge({ started_at: '2026-11-29T05:00:00Z', backup_started_at: null })).toBe('');
  });
  it('links to the history of a job, and one run', () => {
    expect(restoreTestsPath('j1')).toBe('/backups/restore-tests?job=j1');
    expect(restoreTestsPath('j1', 'r1')).toBe('/backups/restore-tests?job=j1&run=r1');
  });
});

const jobNamed = async (service: string) => (await api.get<{ items: BackupJob[] }>('/backup/jobs')).items.find((j) => j.target.service === service)!;
const fail = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e as ApiError;
  }
  throw new Error('expected an error');
};
const post = (path: string) => api.post<RestoreTestRun>(path);
const patch = (id: string, body: unknown) => api.patch<BackupJob>(`/backup/jobs/${id}`, body);

describe('mock API', () => {
  it('carries the mockup jobs with their restore_test and last_restore_test', async () => {
    const by = async (s: string) => jobNamed(s);
    expect((await by('events-ch')).last_restore_test).toMatchObject({ status: 'succeeded', partly_tested: false });
    expect((await by('events-ch')).restore_test).toMatchObject({ cron: '0 4 * * 0', max_duration_seconds: 21600, databases: [], image: null });
    expect((await by('billing-pg')).last_restore_test).toMatchObject({ status: 'failed', cleanup_state: 'pending' });
    expect((await by('metrics-ch')).last_restore_test?.error).toMatch(/^did not start: /);
    expect((await by('orders-pg')).last_restore_test).toMatchObject({ status: 'succeeded', partly_tested: true });
    const ledger = await by('ledger-pg');
    expect(ledger.restore_test).toBeNull();
    expect(ledger.last_restore_test).toMatchObject({ status: 'succeeded' });
    expect((await by('queue-pg')).last_restore_test?.status).toBe('running');
    expect((await by('openbao')).restore_test).toBeNull();
  });
  it('lists runs, filtered by job and status, newest first, and reads one', async () => {
    const j = await jobNamed('billing-pg');
    const all = (await api.get<{ items: RestoreTestRun[] }>('/restore-test-runs')).items;
    expect(all.length).toBeGreaterThan(5);
    const mine = (await api.get<{ items: RestoreTestRun[] }>('/restore-test-runs', { job_id: j.id })).items;
    expect(mine.length).toBeGreaterThan(0);
    expect(mine.every((r) => r.job_id === j.id)).toBe(true);
    expect(mine.map((r) => r.created_at)).toEqual(mine.map((r) => r.created_at).sort().reverse());
    const failed = (await api.get<{ items: RestoreTestRun[] }>('/restore-test-runs', { status: 'failed', limit: 1 })).items;
    expect(failed).toHaveLength(1);
    expect(failed[0].status).toBe('failed');
    const one = await api.get<RestoreTestRun>(`/restore-test-runs/${mine[0].id}`);
    expect(one.id).toBe(mine[0].id);
    expect((await fail(api.get('/restore-test-runs/nope'))).status).toBe(404);
  });
  it('has full results for the passed and failed runs, and a run of 500 truncated tables', async () => {
    const withTables = testRuns.filter((r) => r.result?.items?.some((i) => i.table_results?.length));
    expect(withTables.length).toBeGreaterThanOrEqual(3);
    const big = testRuns.flatMap((r) => r.result?.items ?? []).find((i) => (i.table_results_truncated ?? 0) > 0)!;
    expect(big.table_results).toHaveLength(500);
  });
  it('runs a test now: 202 with a queued run, then 409 while it is active', async () => {
    const j = await jobNamed('orders-pg');
    const r = await post(`/backup/jobs/${j.id}/restore-test/run`);
    expect(r).toMatchObject({ status: 'queued', job_id: j.id, trigger: 'manual', cleanup_state: 'none' });
    expect((await jobNamed('orders-pg')).last_restore_test).toMatchObject({ id: r.id, status: 'queued' });
    expect((await fail(post(`/backup/jobs/${j.id}/restore-test/run`))).message).toBe('a restore test of this job is already queued or running');
  });
  it('refuses a run for a job with tests off, disabled, paused, or without a backup', async () => {
    const off = await jobNamed('ledger-pg');
    const e = await fail(post(`/backup/jobs/${off.id}/restore-test/run`));
    expect(e.status).toBe(409);
    expect(e.message).toBe('restore tests are off for this job: turn on Test restores in the job first');
    const ch = await jobNamed('events-ch');
    await patch(ch.id, { enabled: false });
    expect((await fail(post(`/backup/jobs/${ch.id}/restore-test/run`))).message).toBe('a restore test of this job would not run: the job is disabled');
    await patch(ch.id, { enabled: true });
    const fresh = await api.post<BackupJob>('/backup/jobs', { target_id: db.tByService('billing-pg-dr').id, credential: { source: 'stored', username: 'u', password: 'p' }, destination_id: db.destinations[0].id, enabled: true, restore_test: {} });
    expect(fresh.restore_test).toMatchObject({ cron: '0 4 * * 0' });
    expect((await fail(post(`/backup/jobs/${fresh.id}/restore-test/run`))).message).toBe('no backup to test');
  });
  it('answers the fit and the images of a job', async () => {
    const j = await jobNamed('events-ch');
    expect(await api.get(`/backup/jobs/${j.id}/restore-test/fit`)).toMatchObject({ fits: true, reason: '' });
    const m = await jobNamed('metrics-ch');
    const fit = await api.get<{ fits: boolean; reason: string }>(`/backup/jobs/${m.id}/restore-test/fit`);
    expect(fit.fits).toBe(false);
    expect(fit.reason).not.toBe('');
    const im = await api.get<RestoreTestImages>(`/backup/jobs/${j.id}/restore-test/images`);
    expect(im.line).toBe('25.8');
    expect(im.images.filter((i) => i.default)).toHaveLength(1);
    const pg = await api.get<RestoreTestImages>(`/backup/jobs/${(await jobNamed('orders-pg')).id}/restore-test/images`);
    expect(pg.images.length).toBeGreaterThan(1);
  });
  it('PATCH keeps restore_test when absent, turns it off with null, and checks the cron is at most daily', async () => {
    const j = await jobNamed('events-ch');
    const kept = await patch(j.id, { enabled: true });
    expect(kept.restore_test).not.toBeNull();
    const changed = await patch(j.id, { restore_test: { max_duration_seconds: 7200 } });
    expect(changed.restore_test).toMatchObject({ cron: '0 4 * * 0', max_duration_seconds: 7200 });
    for (const cron of ['*/30 * * * *', '0 */6 * * *', '0 4,16 * * *']) {
      const e = await fail(patch(j.id, { restore_test: { cron } }));
      expect(e.status).toBe(422);
      expect(e.fields).toEqual({ 'restore_test.cron': 'a restore test runs at most once a day' });
    }
    expect((await fail(patch(j.id, { restore_test: { max_duration_seconds: 10 } }))).fields).toHaveProperty('restore_test.max_duration_seconds');
    const off = await patch(j.id, { restore_test: null });
    expect(off.restore_test).toBeNull();
  });
});
