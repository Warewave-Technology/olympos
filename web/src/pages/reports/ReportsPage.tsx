// Reports (docs/design/reports-list.html): the schedules (report definitions, with their recipients and the last
// report's delivery) and the archive of their runs (with each run's delivery: "Email 2 · Slack", "1 failed"), for
// report-admin and admin within their scope. "Accepted" is accepted by the mail server, never "delivered".
import { Link, useNavigate } from '@tanstack/react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ItemList, ReportDefinition, ReportDefinitionList, ReportRun } from '../../api/types';
import { useCan } from '../../auth/me';
import { date, dateTime, plural, shortDate, shortId } from '../../lib/format';
import { REPORT_TABS, reportsRoute } from '../../router';
import { DataTable, type Column } from '../../ui/DataTable';
import { ArchiveBadge, REPORT_TYPE_LABEL, deliveryState, deliverySummary, notMade, periodText, scheduleText } from '../../ui/reports';
import { Badge, Chip, ClampedError, EmptyState, ForbiddenState, useAction, useToast } from '../../ui/kit';
import type { RefreshKeys } from '../../ui/RefreshControl';
import { PageHead } from '../../ui/status';

export const reportKeys = {
  definitions: ['reports', 'definitions'] as const,
  definition: (id: string) => ['reports', 'definitions', id] as const,
  runs: (definition?: string) => ['reports', 'runs', definition ?? 'all'] as const,
  run: (id: string) => ['reports', 'run', id] as const,
};

export function useReportDefinitions() {
  return useQuery({ queryKey: reportKeys.definitions, queryFn: () => api.get<ReportDefinitionList>('/reports/definitions') });
}

/** "All clusters (14)" or the selector as a chip with its count. */
export function ScopeCell({ d }: { d: Pick<ReportDefinition, 'scope_selector' | 'clusters'> }) {
  if (d.scope_selector === 'all') return <>All clusters ({d.clusters})</>;
  return (
    <span className="inline-sm">
      <Chip>{d.scope_selector}</Chip>
      <span className="muted small">{plural(d.clusters, 'cluster')}</span>
    </span>
  );
}

export function ReportsTabs({ active }: { active: (typeof REPORT_TABS)[number] }) {
  return (
    <nav className="tabs" aria-label="Report sections">
      {REPORT_TABS.map((t) => (
        <Link key={t} to="/reports" search={{ tab: t === 'schedules' ? undefined : t }} className={t === active ? 'on' : undefined} aria-current={t === active ? 'page' : undefined}>
          {t === 'schedules' ? 'Schedules' : 'Archive'}
        </Link>
      ))}
    </nav>
  );
}

/** What Refresh re-reads on Reports: the tab's list first (schedules or the archive), then the rest of Reports. */
export const REPORTS_REFRESH_KEYS = [['reports', 'definitions'], ['reports']] as const satisfies RefreshKeys;
export const REPORTS_ARCHIVE_REFRESH_KEYS = [['reports', 'runs'], ['reports']] as const satisfies RefreshKeys;

export function ReportsPage() {
  const search = reportsRoute.useSearch();
  const canEdit = useCan('report_edit');
  if (!canEdit) return <ForbiddenState what="Reports (it needs the report-admin role)" />;
  const tab = search.tab ?? (search.definition || search.run ? 'archive' : 'schedules');
  return (
    <>
      <PageHead
        title="Reports"
        sub="Scheduled summaries for leadership. Each report is a frozen, signed snapshot of its period, viewed from its archive."
        refresh={{ queryKeys: tab === 'archive' ? REPORTS_ARCHIVE_REFRESH_KEYS : REPORTS_REFRESH_KEYS, pageId: `reports-${tab}` }}
        actions={
          <Link to="/reports/editor" className="btn pri">
            New report
          </Link>
        }
      />
      <ReportsTabs active={tab} />
      {tab === 'schedules' ? <Schedules /> : <Archive definition={search.definition} run={search.run} />}
    </>
  );
}

function LastRunCell({ r }: { r: ReportRun | null }) {
  if (!r) return <span className="muted">Not yet</span>;
  if (notMade(r))
    return (
      <Badge tone="crit" title={r.error}>
        {shortDate(r.send_at)} · not made
      </Badge>
    );
  if (r.status === 'queued') return <Badge tone="mute">{shortDate(r.send_at)} · waiting for data</Badge>;
  const sent = r.archive_status === 'archived' ? deliveryState(r) : null;
  if (sent)
    return (
      <Badge tone={sent.tone} title={sent.title}>
        {shortDate(r.generated_at ?? r.send_at)} · {sent.text}
        {r.late ? ' · late' : ''}
      </Badge>
    );
  const tone = r.archive_status === 'failed' ? 'crit' : r.archive_status === 'archived' ? 'ok' : 'info';
  const what = r.archive_status === 'failed' ? 'archive failed' : r.archive_status === 'archived' ? 'archived' : 'archiving';
  return (
    <Badge tone={tone}>
      {shortDate(r.generated_at ?? r.send_at)} · {what}
      {r.late ? ' · late' : ''}
    </Badge>
  );
}

/** The recipients: the addresses (email on), then the Slack channel. */
function RecipientsCell({ d }: { d: ReportDefinition }) {
  const shown = d.email ? d.recipients.slice(0, 2) : [];
  const more = d.email ? d.recipients.length - shown.length : 0;
  if (!shown.length && !d.slack_channel_name) return <span className="muted">Archive only</span>;
  return (
    <>
      {shown.map((r) => (
        <div key={r} className="mono small">
          {r}
        </div>
      ))}
      {more > 0 && <div className="muted small">and {more} more</div>}
      {d.slack_channel_name && <div className="small">{d.slack_channel_name} · Slack</div>}
    </>
  );
}

function Schedules() {
  const q = useReportDefinitions();
  const columns: Column<ReportDefinition>[] = [
    {
      id: 'name',
      header: 'Name',
      sortValue: (d) => d.name.toLowerCase(),
      searchText: (d) => `${d.name} ${d.scope_selector} ${d.owner}`,
      cell: (d) => (
        <>
          <Link to="/reports/editor" search={{ definition: d.id }} className="strong">
            {d.name}
          </Link>
          <div className="muted small">Saved by {d.owner || 'unknown'}</div>
        </>
      ),
    },
    { id: 'type', header: 'Report', sortValue: (d) => d.type, cell: (d) => REPORT_TYPE_LABEL[d.type] },
    { id: 'scope', header: 'Scope', sortValue: (d) => d.scope_selector, cell: (d) => <ScopeCell d={d} /> },
    {
      id: 'schedule',
      header: 'Schedule',
      cell: (d) => (
        <>
          <span className="mono">{scheduleText(d)}</span>
          <div className="muted small">{d.timezone}</div>
        </>
      ),
    },
    {
      id: 'recipients',
      header: 'Recipients',
      searchText: (d) => d.recipients.join(' ') + ' ' + d.slack_channel_name,
      cell: (d) => <RecipientsCell d={d} />,
    },
    { id: 'last', header: 'Last report', sortValue: (d) => d.last_run?.send_at, cell: (d) => <LastRunCell r={d.last_run} /> },
    {
      id: 'next',
      header: 'Next',
      sortValue: (d) => d.next_send_at,
      cell: (d) =>
        d.enabled ? (
          <>
            <span className="mono" title={dateTime(d.next_send_at)}>
              {shortDate(d.next_send_at)}
            </span>
            <div className="muted small">{d.next_period}</div>
          </>
        ) : (
          <Badge tone="mute">Disabled</Badge>
        ),
    },
    {
      id: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'actions',
      cell: (d) => (
        <span className="inline" style={{ flexWrap: 'nowrap' }}>
          <Link to="/reports/editor" search={{ definition: d.id }} className="btn sm" aria-label={`Edit ${d.name}`}>
            Edit
          </Link>
          <Link to="/reports" search={{ tab: 'archive', definition: d.id }} className="btn sm" aria-label={`Reports of ${d.name}`}>
            Reports
          </Link>
        </span>
      ),
    },
  ];
  return (
    <section className="card" aria-labelledby="sched-t">
      <div className="card-head">
        <div>
          <h2 id="sched-t">Schedules</h2>
          <div className="desc">Reports in your report-admin scope. Each report is archived, then emailed and posted to Slack from its archive; “sent” means accepted by the mail server.</div>
        </div>
      </div>
      <DataTable
        label="Report schedules"
        what="report schedules"
        rows={q.data?.items}
        loading={q.isPending}
        error={q.isError ? q.error : undefined}
        onRetry={() => q.refetch()}
        columns={columns}
        rowKey={(d) => d.id}
        initialSort={{ id: 'name', dir: 'asc' }}
        pageSize={false}
        empty={
          <EmptyState
            title="No reports yet"
          >
            A report sums up a period for leadership: status per area, what changed and what to do next.
          </EmptyState>
        }
      />
    </section>
  );
}

function Archive({ definition, run }: { definition?: string; run?: string }) {
  const navigate = useNavigate({ from: '/reports' });
  const q = useQuery({ queryKey: reportKeys.runs(definition), queryFn: () => api.get<ItemList<ReportRun>>('/reports/runs', { definition }) });
  const defs = useReportDefinitions();
  const filtered = definition ? defs.data?.items.find((d) => d.id === definition) : undefined;
  const qc = useQueryClient();
  const toast = useToast();
  const retry = useAction<ReportRun>();
  const onRetry = async (r: ReportRun) => {
    const res = await retry.run(() => api.post<ReportRun>(`/reports/runs/${r.id}/retry-archive`));
    if (!res) return;
    void qc.invalidateQueries({ queryKey: ['reports'] });
    toast(`Archiving ${r.definition_name} · ${periodText(r)} again.`);
  };
  const columns: Column<ReportRun>[] = [
    {
      id: 'generated',
      header: 'Generated',
      sortValue: (r) => r.generated_at ?? r.send_at,
      defaultDir: 'desc',
      cell: (r) => (
        <>
          <span className="mono">{dateTime(r.generated_at ?? r.send_at)}</span>
          {r.late && <div className="muted small">made late (server was down)</div>}
        </>
      ),
    },
    { id: 'report', header: 'Report', sortValue: (r) => r.definition_name.toLowerCase(), searchText: (r) => r.definition_name, cell: (r) => r.definition_name },
    { id: 'period', header: 'Period', sortValue: (r) => r.period_start, cell: (r) => <span className="mono">{periodText(r)}</span> },
    {
      id: 'signature',
      header: 'Signature',
      cell: (r) => (
        <>
          <ArchiveBadge r={r} />{' '}
          {r.archive_status === 'archived' && (
            <span className="mono muted small" title={`SHA-256 of report.json: ${r.data_sha256}`}>
              {shortId(r.data_sha256)}
            </span>
          )}
          {notMade(r) && <ClampedError text={r.error} />}
          {!notMade(r) && r.archive_status !== 'archived' && r.archive_error && <ClampedError text={r.archive_error} />}
        </>
      ),
    },
    {
      id: 'archive',
      header: 'Archive',
      cell: (r) =>
        r.archive_status === 'archived' ? (
          <>
            <span className="mono">{r.archive_destination_name}</span>
            <div className="muted small">{r.archive_locked ? `Locked until ${date(r.archive_lock_until)}` : 'Kept by the destination’s lifecycle rule'}</div>
          </>
        ) : (
          <span className="mono muted">{r.archive_destination_name || '—'}</span>
        ),
    },
    {
      id: 'delivery',
      header: 'Delivery',
      cell: (r) => {
        const st = deliveryState(r);
        return (
          <span style={st?.tone === 'crit' ? { color: 'var(--crit-fg)' } : undefined} title={st?.title}>
            {deliverySummary(r)}
          </span>
        );
      },
    },
    {
      id: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'actions',
      cell: (r) => (
        <span className="inline" style={{ flexWrap: 'nowrap' }}>
          {r.archive_status === 'archived' && (
            <>
              <Link to="/reports/runs/$id" params={{ id: r.id }} className="btn sm" aria-label={`View ${r.definition_name} · ${periodText(r)}`}>
                View
              </Link>
              {r.pdf && (
                <a href={`/api/v1/reports/runs/${r.id}/pdf`} className="btn sm" download aria-label={`PDF of ${r.definition_name} · ${periodText(r)}`}>
                  PDF
                </a>
              )}
            </>
          )}
          {r.archive_status === 'failed' && !notMade(r) && (
            <button type="button" className="btn sm" onClick={() => void onRetry(r)} disabled={retry.pending}>
              Retry archive
            </button>
          )}
        </span>
      ),
    },
  ];
  return (
    <section className="card" aria-labelledby="arch-t">
      <div className="card-head">
        <div>
          <h2 id="arch-t">{filtered ? `Reports of ${filtered.name}` : 'Recent reports'}</h2>
          <div className="desc">
            Viewing an archived report shows it exactly as it was made, even if the underlying data changed later: it is read from the archive and shown only when its signature and
            hashes verify.
          </div>
        </div>
        {definition && (
          <button type="button" className="btn sm" onClick={() => void navigate({ search: { tab: 'archive' } })}>
            All reports
          </button>
        )}
      </div>
      <DataTable
        label="Archived reports"
        what="reports"
        rows={q.data?.items}
        loading={q.isPending}
        error={q.isError ? q.error : undefined}
        onRetry={() => q.refetch()}
        columns={columns}
        rowKey={(r) => r.id}
        rowCurrent={(r) => r.id === run}
        initialSort={{ id: 'generated', dir: 'desc' }}
        empty={<EmptyState title="No reports made yet">A report is made on its send day, for the period before.</EmptyState>}
      />
    </section>
  );
}
