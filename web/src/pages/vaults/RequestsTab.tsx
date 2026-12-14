// The Requests tab of a vault: its change requests (GET /change-requests?vault_id=), newest first, each linking to
// /approvals/$id. useVaultRequests is shared with the Secrets tab, which names a waiting secret's request by its number.
import type { CSSProperties, ReactNode } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ChangeRequest, ItemList, Vault } from '../../api/types';
import { dateTime, personName } from '../../lib/format';
import { DataTable, type Column } from '../../ui/DataTable';
import { EmptyState } from '../../ui/kit';
import { CrStatusBadge, crLabel } from '../../ui/status';

/** A link to the page of a change request (/approvals/$crId), where it is reviewed. */
export function RequestLink({ id, className, style, children }: { id: string; className?: string; style?: CSSProperties; children: ReactNode }) {
  return (
    <Link to="/approvals/$crId" params={{ crId: id }} className={className} style={style}>
      {children}
    </Link>
  );
}

export function useVaultRequests(vaultId: string) {
  return useQuery({
    queryKey: ['change-requests', { vault_id: vaultId }],
    queryFn: () => api.get<ItemList<ChangeRequest>>('/change-requests', { vault_id: vaultId }),
  });
}

/** The request's one secret path; requests from before v0.8 may span several. */
export function secretOf(cr: ChangeRequest): string {
  if (cr.path) return `${cr.mount}${cr.path}`;
  const paths = [...new Set(cr.items.map((i) => `${i.mount}${i.path}`))];
  return paths.length === 1 ? paths[0] : `${paths.length} paths`;
}

export function RequestsTab({ vault }: { vault: Vault }) {
  const navigate = useNavigate();
  const q = useVaultRequests(vault.id);
  const columns: Column<ChangeRequest>[] = [
    {
      id: 'request',
      header: 'Request',
      sortValue: (cr) => crLabel(cr),
      cell: (cr) => (
        <RequestLink id={cr.id} className="mono">
          {crLabel(cr)}
        </RequestLink>
      ),
    },
    { id: 'secret', header: 'Secret', className: 'mono', sortValue: secretOf, cell: secretOf },
    { id: 'status', header: 'Status', sortValue: (cr) => cr.status, cell: (cr) => <CrStatusBadge cr={cr} /> },
    { id: 'maker', header: 'Requested by', sortValue: (cr) => personName(cr.maker), cell: (cr) => personName(cr.maker) },
    { id: 'opened', header: 'Opened', className: 'mono', defaultDir: 'desc', sortValue: (cr) => cr.created_at, cell: (cr) => dateTime(cr.created_at) },
  ];
  return (
    <section className="card">
      <DataTable
        label="Change requests"
        what="change requests"
        rows={q.data?.items}
        loading={q.isPending}
        error={q.error}
        onRetry={() => void q.refetch()}
        columns={columns}
        rowKey={(cr) => cr.id}
        initialSort={{ id: 'opened', dir: 'desc' }}
        onRowClick={(cr) => void navigate({ to: '/approvals/$crId', params: { crId: cr.id } })}
        rowLabel={(cr) => `Open ${crLabel(cr)}`}
        empty={<EmptyState title="No change requests yet">A request appears here when someone changes a secret of this vault. It waits for a second person to approve it.</EmptyState>}
      />
    </section>
  );
}
