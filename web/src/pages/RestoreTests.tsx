// Backups › Restore tests (docs/design/restore-tests.md): the history of a job's restore tests, and the result of one
// run in a dialog. The Backups › Jobs column and the events of a run link here; `run` in the search opens its result.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { api, ApiError, errorMessage } from '../api/client';
import type { BackupJob, ItemList, RestoreTestRun } from '../api/types';
import { useCan } from '../auth/me';
import { between, dateTime, duration, shortText } from '../lib/format';
import { restoreTestsRoute } from '../router';
import { DataTable, type Column } from '../ui/DataTable';
import { EmptyState, ErrorState, Loading, Modal, useToast } from '../ui/kit';
import type { RefreshKeys } from '../ui/RefreshControl';
import { PageHead } from '../ui/status';
import { RestoreTestBadge, backupAge } from '../ui/restoreTest';
import { RestoreTestResult } from '../ui/RestoreTestResult';

const PARTLY = /^partly tested: /i;
const ACTIVE = ['queued', 'starting', 'running'];
const when = (r: RestoreTestRun) => r.scheduled_for ?? r.created_at;

/** Why a run failed or is only partly tested, in one line; nothing for any other run (R8: the prefix is stripped). */
function reason(r: RestoreTestRun): string {
  if (r.status === 'failed' || r.status === 'missed' || r.partly_tested) return shortText(r.error.replace(PARTLY, ''));
  return '';
}

/** What Refresh re-reads on Restore tests: the runs, and the job when one is chosen. */
export const RESTORE_TESTS_REFRESH_KEYS = [['restore-test-runs'], ['backup-jobs']] as const satisfies RefreshKeys;

export function RestoreTestsPage() {
  const { job: jobId, run: runId, status } = restoreTestsRoute.useSearch();
  const navigate = useNavigate();
  const canOperate = useCan('operate');
  const qc = useQueryClient();
  const toast = useToast();
  const jobQ = useQuery({
    queryKey: ['backup-jobs', jobId],
    queryFn: () => api.get<BackupJob>(`/backup/jobs/${jobId}`),
    enabled: !!jobId,
    retry: (n, e) => !(e instanceof ApiError && e.status === 404) && n < 2,
  });
  const runsQ = useQuery({
    queryKey: ['restore-test-runs', jobId ?? 'all', status ?? 'any'],
    queryFn: () => api.get<ItemList<RestoreTestRun>>(`/restore-test-runs?limit=100${jobId ? `&job_id=${encodeURIComponent(jobId)}` : ''}${status ? `&status=${status}` : ''}`),
    refetchInterval: (q) => (q.state.data?.items.some((r) => ACTIVE.includes(r.status)) ? 10_000 : false),
  });
  const runTest = useMutation({
    mutationFn: (id: string) => api.post<RestoreTestRun>(`/backup/jobs/${id}/restore-test/run`, {}),
    onSuccess: () => {
      toast('Restore test queued.');
      void qc.invalidateQueries({ queryKey: ['backup-jobs'] });
      void qc.invalidateQueries({ queryKey: ['restore-test-runs'] });
    },
    onError: (e) => toast(`Could not queue the restore test: ${errorMessage(e)}`, 'crit'),
  });

  const job = jobQ.data;
  const jobGone = jobQ.error instanceof ApiError && jobQ.error.status === 404;
  const active = !!runsQ.data?.items.some((r) => ACTIVE.includes(r.status));
  // a paused or disabled job's test would not run (the server answers 409); one test at a time
  const blocked = job?.paused_reason ? 'This job is paused' : job && !job.enabled ? 'This job is disabled' : active ? 'A restore test of this job is already queued or running' : undefined;
  const open = (id: string | undefined) => void navigate({ to: '/backups/restore-tests', search: { job: jobId, status, run: id } });

  const columns: Column<RestoreTestRun>[] = [
    { id: 'when', header: 'When', sortValue: (r) => when(r), defaultDir: 'desc', cell: (r) => dateTime(when(r)) },
    { id: 'job', header: 'Job', hidden: !!jobId, sortValue: (r) => r.target_service, cell: (r) => <span className="mono">{r.target_service}</span> },
    {
      id: 'trigger',
      header: 'Trigger',
      sortValue: (r) => r.trigger,
      cell: (r) => (r.trigger === 'manual' ? <>Manual{r.triggered_by_name && <div className="muted small">{r.triggered_by_name}</div>}</> : 'Scheduled'),
    },
    {
      id: 'result',
      header: 'Result',
      sortValue: (r) => r.status,
      cell: (r) => {
        const why = reason(r);
        return (
          <>
            <RestoreTestBadge run={r} />
            {why && <div className="muted small wrap">{why}</div>}
          </>
        );
      },
    },
    { id: 'backup', header: 'Backup', cell: (r) => backupAge(r) || <span className="muted">—</span> },
    { id: 'runner', header: 'Runner', sortValue: (r) => r.runner_name, cell: (r) => (r.runner_name ? <span className="mono">{r.runner_name}</span> : <span className="muted">—</span> ) },
    {
      id: 'duration',
      header: 'Duration',
      align: 'num',
      sortValue: (r) => between(r.started_at, r.finished_at),
      cell: (r) => {
        const s = between(r.started_at, r.finished_at);
        return s === null ? <span className="muted">—</span> : duration(s);
      },
    },
  ];

  return (
    <>
      <PageHead
        crumbs={<Link to="/backups">Backups</Link>}
        title={
          <>
            Restore tests
            {job && (
              <span className="muted">
                {' '}
                · <span className="mono">{job.target.service}</span>
              </span>
            )}
          </>
        }
        sub={job ? <span className="mono">{`${job.target.cluster_name} / ${job.target.namespace}`}</span> : undefined}
        refresh={{ queryKeys: RESTORE_TESTS_REFRESH_KEYS, pageId: 'restore-tests' }}
        actions={
          canOperate && job?.restore_test ? (
            <button type="button" className="btn" onClick={() => runTest.mutate(job.id)} disabled={runTest.isPending || !!blocked} title={blocked}>
              Run test now
            </button>
          ) : undefined
        }
      />
      <section className="card" aria-label="Restore test history">
        <DataTable
          label="Restore tests"
          what="restore tests"
          rows={runsQ.data?.items}
          columns={columns}
          loading={runsQ.isPending}
          error={runsQ.isError ? runsQ.error : undefined}
          onRetry={() => runsQ.refetch()}
          rowKey={(r) => r.id}
          pageSize={false}
          initialSort={{ id: 'when', dir: 'desc' }}
          onRowClick={(r) => open(r.id)}
          rowLabel={(r) => `Open the restore test of ${dateTime(when(r))}`}
          rowCurrent={(r) => r.id === runId}
          empty={
            jobGone ? (
              <EmptyState title="No such backup job">This job does not exist or you cannot see it.</EmptyState>
            ) : (
              <EmptyState title="No restore tests yet">
                {jobId ? "No restore test of this job has run yet. Tests run on the job's schedule, or when someone with operate runs one." : 'No restore test has run yet. Turn on Test restores in a backup job, and its tests show here.'}
              </EmptyState>
            )
          }
        />
      </section>
      {runId && <RunDialog id={runId} onClose={() => open(undefined)} />}
    </>
  );
}

function RunDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useQuery({
    queryKey: ['restore-test-runs', 'run', id],
    queryFn: () => api.get<RestoreTestRun>(`/restore-test-runs/${encodeURIComponent(id)}`),
    retry: (n, e) => !(e instanceof ApiError && e.status === 404) && n < 2,
    refetchInterval: (query) => (query.state.data && ACTIVE.includes(query.state.data.status) ? 5_000 : false),
  });
  const gone = q.error instanceof ApiError && q.error.status === 404;
  return (
    <Modal open onClose={onClose} size="xl" title="Restore test result">
      {q.isPending ? (
        <Loading label="Loading the restore test…" />
      ) : gone ? (
        <p>This restore test does not exist or you cannot see it.</p>
      ) : q.isError ? (
        <ErrorState what="the restore test" error={q.error} onRetry={() => q.refetch()} />
      ) : (
        <RestoreTestResult run={q.data} />
      )}
    </Modal>
  );
}
