// Restore tests (docs/design/restore-tests.md): the badge, the steps of a run, the backup's age and the history link.
import type { CleanupState, RestoreTestRun, RestoreTestRunSummary } from '../api/types';
import { age } from '../lib/format';
import { Badge, type Tone } from './kit';

/** Badge labels and tones: a partly tested run is a success with a reason, never ok and never crit. */
export function restoreTestBadge(run: Pick<RestoreTestRunSummary, 'status' | 'partly_tested'>): { label: string; tone: Tone } {
  switch (run.status) {
    case 'succeeded':
      return run.partly_tested ? { label: 'Partly tested', tone: 'warn' } : { label: 'Passed', tone: 'ok' };
    case 'failed':
      return { label: 'Failed', tone: 'crit' };
    case 'missed':
      return { label: 'Missed', tone: 'crit' };
    case 'cancelled':
      return { label: 'Cancelled', tone: 'mute' };
    case 'queued':
      return { label: 'Queued', tone: 'mute' };
    case 'starting':
    case 'running':
      return { label: 'Running', tone: 'info' };
    default:
      return { label: String(run.status), tone: 'mute' };
  }
}

/**
 * The badge, with Cleanup pending / Cleanup abandoned next to it when the test server may still run on its runner. A
 * job's summary also carries cleanup_pending, the job's: an older test's data still on a runner under a newer test.
 */
export function RestoreTestBadge({ run }: { run: Pick<RestoreTestRunSummary, 'status' | 'partly_tested'> & { cleanup_state?: CleanupState; cleanup_pending?: boolean } }) {
  const b = restoreTestBadge(run);
  return (
    <>
      <Badge tone={b.tone}>{b.label}</Badge>
      {(run.cleanup_state === 'pending' || run.cleanup_pending) && <> <Badge tone="crit">Cleanup pending</Badge></>}
      {run.cleanup_state === 'abandoned' && <> <Badge tone="crit">Cleanup abandoned</Badge></>}
    </>
  );
}

export type TestStep = {
  key: 'start' | 'verify' | 'restore' | 'checks' | 'remove';
  label: string;
  state: 'done' | 'failed' | 'active' | 'pending' | 'skipped';
};

const KEYS = ['start', 'verify', 'restore', 'checks', 'remove'] as const;

/**
 * The step a progress.phase belongs to. The worker (internal/restore/test_worker.go, perform and Execute) writes, in
 * order: "start" (the runner starts the server), "verify" (the checksum pass; a native ClickHouse test has none),
 * "check" (before the restore: the PostgreSQL test user is created and the empty server inspected), "restore" (the
 * restorer adds "globals"), "checks" (what the restore wrote is checked: rows match / tables readable) and "remove"
 * (the server is removed). "check" and "globals" are therefore part of the Restored step, not of the checks.
 */
const PHASE_STEP: Record<string, number> = { start: 0, verify: 1, check: 2, globals: 2, restore: 2, checks: 3, remove: 4 };

/**
 * testSteps derives the five steps of a run from what the worker records:
 *   - queued: every step is pending. A run that never started (started_at null) and ended (failed by the queue's
 *     time limit, cancelled, missed) fails its first step when it failed and skips every step otherwise.
 *   - starting / running: the step of progress.phase is active, the steps before it done, the ones after pending
 *     (starting without a phase is the first step). A run that failed and is removing its server
 *     (progress.failed_phase) shows its failed step as below, and the removal active.
 *   - succeeded: every step is done, except that the last one fails when the server's removal is not confirmed
 *     (cleanup_state pending or abandoned: a passed run can still leave its server behind).
 *   - failed / cancelled after the start: the step the run stopped in fails, the ones before are done and the ones
 *     between it and the removal are skipped. The stopping step is progress.failed_phase, which the worker records
 *     when the test fails and keeps when the server's removal replaces progress.phase with "remove" (a restore that
 *     failed before any database is recorded as "restore", though the worker reports it in the checks). A run
 *     without it (recorded before v0.7.0-rc.2, or failed by another server's reaper) stops in progress.phase; when
 *     that is "remove", a result that lists restored items means the checks failed, and no result means the restore
 *     did (a failure before that is shown there too).
 *   - The last step follows cleanup_state: done (or none: confirmed at once) is done, pending and abandoned are
 *     failed. When the run failed in the first step and no server was ever recorded (none), it is skipped.
 */
export function testSteps(run: RestoreTestRun): TestStep[] {
  const labels = ['Server started', 'Backup verified', 'Restored', run.engine === 'clickhouse' ? 'Rows match' : 'Tables readable', 'Server removed'];
  const make = (states: TestStep['state'][]): TestStep[] => KEYS.map((key, i) => ({ key, label: labels[i], state: states[i] }));
  const all = (s: TestStep['state']) => make(KEYS.map(() => s));
  const left = run.cleanup_state === 'pending' || run.cleanup_state === 'abandoned';
  const phase = run.progress?.phase ?? '';
  const at = phase in PHASE_STEP ? PHASE_STEP[phase] : -1;
  const failedPhase = run.progress?.failed_phase ?? '';
  const failedAt = failedPhase in PHASE_STEP && PHASE_STEP[failedPhase] < 4 ? PHASE_STEP[failedPhase] : -1;

  switch (run.status) {
    case 'queued':
      return all('pending');
    case 'starting':
    case 'running': {
      if (failedAt >= 0) return make(KEYS.map((_, i) => (i === 4 ? 'active' : i < failedAt ? 'done' : i === failedAt ? 'failed' : 'skipped')));
      const cur = Math.max(at, 0);
      return make(KEYS.map((_, i) => (i < cur ? 'done' : i === cur ? 'active' : 'pending')));
    }
    case 'succeeded':
      return make(KEYS.map((_, i) => (i === 4 && left ? 'failed' : 'done')));
    case 'failed':
    case 'cancelled': {
      if (!run.started_at) return run.status === 'failed' ? make(['failed', 'skipped', 'skipped', 'skipped', 'skipped']) : all('skipped');
      let stop = failedAt >= 0 ? failedAt : at;
      if (stop === 4 || stop < 0) stop = run.result?.items?.length ? 3 : stop < 0 ? 0 : 2;
      const removal = left ? 'failed' : stop === 0 && run.cleanup_state === 'none' ? 'skipped' : 'done';
      return make(KEYS.map((_, i) => (i === 4 ? removal : i < stop ? 'done' : i === stop ? 'failed' : 'skipped')));
    }
    default:
      return all('skipped');
  }
}

/**
 * How old the backup was when its test started: "30 min old"; empty when the run has no backup, or never started (a
 * missed, cancelled or queued run restored nothing, so when it was queued says nothing about the backup).
 */
export function backupAge(run: Pick<RestoreTestRunSummary, 'started_at' | 'backup_started_at'>): string {
  if (!run.backup_started_at || !run.started_at) return '';
  return `${age(run.backup_started_at, Date.parse(run.started_at))} old`;
}

/** The history of a job's restore tests, a run selected when given. */
export function restoreTestsPath(jobId: string, runId?: string): string {
  return `/backups/restore-tests?job=${jobId}${runId ? `&run=${runId}` : ''}`;
}
