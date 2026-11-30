// An archived report (spec §4 step 6): rendered by the server from the archived report.json only, and shown only
// when the signature and the hashes verify. The page asks the view endpoint first, so that "signature verified" is
// what the server said about this very request (its X-Olympos-Report-* headers), then frames the same endpoint.
import { Link } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { ApiError, api, requestText } from '../../api/client';
import type { ReportRun } from '../../api/types';
import { useCan } from '../../auth/me';
import { dateTime, shortDate, shortId } from '../../lib/format';
import { reportViewRoute } from '../../router';
import { IconCheck } from '../../ui/icons';
import { Badge, ErrorState, ForbiddenState, Loading } from '../../ui/kit';
import { REPORT_TYPE_LABEL, ReportFrame, periodText } from '../../ui/reports';
import { PageHead } from '../../ui/status';
import { reportKeys } from './ReportsPage';

export function ReportViewPage() {
  const { id } = reportViewRoute.useParams();
  const canEdit = useCan('report_edit');
  const runQ = useQuery({ queryKey: reportKeys.run(id), queryFn: () => api.get<ReportRun>(`/reports/runs/${id}`), enabled: canEdit });
  const viewQ = useQuery({
    queryKey: ['reports', 'view', id],
    queryFn: () => requestText(`/reports/runs/${id}/view`),
    enabled: canEdit && runQ.data?.archive_status === 'archived',
    retry: false,
    gcTime: 0,
  });
  if (!canEdit) return <ForbiddenState what="archived reports (they need the report-admin role)" />;
  if (runQ.isPending) return <Loading label="Loading the report…" />;
  if (runQ.isError) return <ErrorState what="this report" error={runQ.error} onRetry={() => runQ.refetch()} />;
  const r = runQ.data;
  const src = `/api/v1/reports/runs/${r.id}/view`;
  const crumbs = (
    <>
      <Link to="/reports" search={{ tab: 'archive' }}>
        Reports
      </Link>{' '}
      / {r.definition_name}
    </>
  );
  const head = (
    <PageHead
      crumbs={crumbs}
      title={`${r.definition_name} · ${periodText(r)}`}
      sub={`${REPORT_TYPE_LABEL[r.type]} · ${r.period_start} to ${r.period_end} · generated ${dateTime(r.generated_at)}${r.late ? ' (late: the server was down at the send time)' : ''}`}
      actions={
        r.pdf &&
        viewQ.isSuccess && (
          <a href={`/api/v1/reports/runs/${r.id}/pdf`} className="btn pri" download>
            Download PDF
          </a>
        )
      }
    />
  );
  if (r.archive_status !== 'archived')
    return (
      <>
        {head}
        <div className="note warn" role="note">
          {r.status === 'failed'
            ? `This report was not made: ${r.error}`
            : r.archive_status === 'failed'
              ? `This report could not be archived, so it cannot be viewed: ${r.archive_error}. Retry it in Reports › Archive.`
              : 'This report is not archived yet. A report is viewed from its archive only; it appears here once it is signed, written and read back.'}
        </div>
      </>
    );
  if (viewQ.isPending) return (
    <>
      {head}
      <Loading label="Reading the archive and verifying the signature…" />
    </>
  );
  if (viewQ.isError) {
    const e = viewQ.error;
    const refused = e instanceof ApiError && e.status === 409;
    return (
      <>
        {head}
        {refused ? (
          <div className="note crit" role="alert">
            <b>The archived report does not verify.</b> Its report.json, PDF or manifest changed, or its signature is not the report key’s, so nothing of it is shown. The refusal is logged and
            report.verification_failed was sent.
          </div>
        ) : (
          <ErrorState what="the archived report" error={e} onRetry={() => viewQ.refetch()} />
        )}
      </>
    );
  }
  const h = viewQ.data.headers;
  const keyId = h.get('X-Olympos-Report-Signed-By') ?? r.signature_key_id;
  const data = h.get('X-Olympos-Report-Data-Sha256') ?? r.data_sha256;
  return (
    <>
      {head}
      <div className="report-proof" aria-label="Archive">
        <Badge tone="ok">
          <IconCheck className="ico" /> Signature verified
        </Badge>
        <span className="muted small">
          signed by <span className="mono">{keyId}</span> · report.json <span className="mono" title={data}>{shortId(data, 6, 6)}</span> · archived to{' '}
          <span className="mono">{r.archive_destination_name}</span>
          {r.archive_locked ? `, locked until ${shortDate(r.archive_lock_until)}` : ', kept by the destination’s lifecycle rule'}
        </span>
      </div>
      <p className="muted small" style={{ margin: 0 }}>
        Shown exactly as it was made: read from the archive, never from live data.
      </p>
      <ReportFrame src={src} html={viewQ.data.text} title={`${r.definition_name} · ${periodText(r)}`} />
    </>
  );
}
