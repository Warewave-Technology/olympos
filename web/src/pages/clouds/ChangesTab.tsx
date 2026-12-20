// A subscription's Changes tab (docs/design/clouds-security.html › Risky changes, SPEC §22.7, C2): the risky changes
// read from the Activity Log and Resource Graph resource changes, newest first, filtered and paged on the server with
// the state in the URL. The caller is shown as Azure records it, here only. Every Azure string is plain text.
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { CloudChange, CloudChangeKind, CloudChangePage, CloudSubscription } from '../../api/types';
import { ago, dateTime } from '../../lib/format';
import { CLOUD_CHANGE_KINDS, cloudSubscriptionRoute } from '../../router';
import { ArmType, cloudChangesKey } from '../../ui/clouds';
import { DataTable, type Column } from '../../ui/DataTable';
import { EmptyState, useNow } from '../../ui/kit';
import { Select } from '../../ui/Select';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';

const SIZES = [25, 50, 100];
const DEFAULTS = { sort: 'at', dir: 'desc' as const, size: 50 };

export const CHANGE_KIND_LABEL: Record<CloudChangeKind, string> = {
  nsg_rule: 'NSG rules',
  role_assignment: 'Role assignments',
  public_access: 'Public access',
  key_vault_access: 'Key Vault access',
  lock_deleted: 'Locks deleted',
  diagnostic_deleted: 'Diagnostic settings deleted',
};
const DAYS = [1, 7, 30];
const SOURCE_TEXT: Record<CloudChange['source'], string> = { activity_log: 'Activity Log', resource_changes: 'Resource changes' };

export function ChangesTab({ s }: { s: CloudSubscription }) {
  const search = cloudSubscriptionRoute.useSearch();
  const set = useSetSearch();
  const t = useTableUrlState('', DEFAULTS);
  const now = useNow(60_000);
  const size = SIZES.includes(t.size) ? t.size : DEFAULTS.size;
  const params = { kind: search.kind, days: search.days, q: search.q, page: t.page + 1, per_page: size };
  const q = useQuery({
    queryKey: [...cloudChangesKey(s.subscription_id), params],
    queryFn: ({ signal }) => api.get<CloudChangePage>(`/clouds/azure/subscriptions/${encodeURIComponent(s.subscription_id)}/changes`, params, signal),
    placeholderData: keepPreviousData,
  });
  const d = q.data;
  const filtered = !!(search.kind || search.days || search.q);
  const columns: Column<CloudChange>[] = [
    {
      id: 'at',
      header: 'When',
      className: 'mono',
      cell: (c) => <span title={SOURCE_TEXT[c.source] ?? c.source}>{dateTime(c.at)}</span>,
    },
    { id: 'change', header: 'Change', className: 'wrap', cell: (c) => c.operation },
    {
      id: 'resource',
      header: 'Resource',
      className: 'wrap',
      cell: (c) => (
        <>
          <span className="mono" title={c.resource_id}>
            {c.resource_type === 'microsoft.resources/subscriptions' ? 'Subscription' : c.resource_name}
          </span>
          <div className="muted small mono">
            <ArmType type={c.resource_type} />
          </div>
        </>
      ),
    },
    { id: 'caller', header: 'By', className: 'mono wrap', cell: (c) => c.caller || <span className="muted">—</span> },
    { id: 'detail', header: 'Detail', className: 'wrap', cell: (c) => c.detail || <span className="muted">—</span> },
  ];
  return (
    <>
      {s.changes_status === 'failed' && (
        <div className="note crit" role="note" aria-label="Risky changes read">
          <b>The last read of the risky changes failed.</b> {s.changes_error}
        </div>
      )}
      {s.changes_status === 'partial' && (
        <div className="note warn" role="note" aria-label="Risky changes read">
          <b>Some risky changes are not read yet.</b> {s.changes_error || 'The last read stopped at the limit of events in one run; the next run reads on.'}
        </div>
      )}
      <section className="card">
        <div className="dt-bar">
          <UrlFilterInput value={search.q ?? ''} onChange={(v) => set({ q: v || undefined, page: undefined })} placeholder="Filter by resource or caller" label="Filter changes" width={260} />
          <Select
            size="sm"
            inline
            prefix="Change"
            aria-label="Change"
            className={search.kind ? 'act' : undefined}
            value={search.kind ?? ''}
            options={[{ value: '', label: 'any' }, ...CLOUD_CHANGE_KINDS.map((k) => ({ value: k, label: CHANGE_KIND_LABEL[k] }))]}
            onChange={(v) => set({ kind: v || undefined, page: undefined })}
          />
          <Select
            size="sm"
            inline
            prefix="When"
            aria-label="When"
            className={search.days ? 'act' : undefined}
            value={search.days ? String(search.days) : ''}
            options={[{ value: '', label: 'last 90 days' }, ...DAYS.map((n) => ({ value: String(n), label: n === 1 ? 'last 24 hours' : `last ${n} days` }))]}
            onChange={(v) => set({ days: v ? Number(v) : undefined, page: undefined })}
          />
          {s.changes_at && <span className="dt-bar-end muted small">Read {ago(s.changes_at, now)}</span>}
        </div>
        <DataTable
          label="Risky changes"
          what="risky changes"
          rows={d?.items}
          total={d?.total}
          filtered={filtered}
          loading={q.isPending}
          error={q.isError && !d ? q.error : undefined}
          onRetry={() => void q.refetch()}
          columns={columns}
          rowKey={(c) => c.id}
          page={t.page}
          onPageChange={t.setPage}
          size={size}
          onSizeChange={t.setSize}
          pageSizes={SIZES}
          empty={
            s.changes_at ? (
              <EmptyState title="No risky changes">
                Nothing risky in the last 90 days: no NSG rule, role assignment, public access, Key Vault access policy, resource lock or diagnostic setting changed.
              </EmptyState>
            ) : (
              <EmptyState title="No risky changes read yet">The Activity Log is read every 15 minutes by default once the subscription is monitored. The first read&rsquo;s changes show here.</EmptyState>
            )
          }
          noMatch={<EmptyState title="No change matches">Clear the filter or choose any.</EmptyState>}
        />
        <div className="card-foot">
          From the Activity Log (succeeded operations only) and Resource Graph resource changes that opened public access; kept 90 days. The caller is shown as Azure records it, an e-mail address or an app ID, and is never sent
          in a notification.
        </div>
      </section>
    </>
  );
}
