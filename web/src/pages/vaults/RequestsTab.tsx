// The Requests tab of a vault: its change requests (GET /change-requests?vault_id=), newest first, each linking to
// /approvals/$id. useVaultRequests is shared with the Secrets tab, which names a waiting secret's request by its number.
import { useRouter } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ChangeRequest, ItemList, Vault } from '../../api/types';
import { dateTime, personName } from '../../lib/format';
import { DataTable, type Column } from '../../ui/DataTable';
import { EmptyState } from '../../ui/kit';
import { SpaLink } from '../../ui/SpaLink';
import { CrStatusBadge, crLabel } from '../../ui/status';

/** Where a change request is reviewed. */
export const requestHref = (id: string) => `/approvals/${encodeURIComponent(id)}`;

export function useVaultRequests(vaultId: string) {
  return useQuery({
    queryKey: ['change-requests', { vault_id: vaultId }],
    queryFn: () => api.get<ItemList<ChangeRequest>>('/change-requests', { vault_id: vaultId }),
  });
}

/** The request's one secret path; requests from before v0.8 may span several. */
function secretOf(cr: ChangeRequest): string {
  if (cr.path) return `${cr.mount}${cr.path}`;
  const paths = [...new Set(cr.items.map((i) => `${i.mount}${i.path}`))];
  return paths.length === 1 ? paths[0] : `${paths.length} paths`;
}

export function RequestsTab({ vault }: { vault: Vault }) {
  const router = useRouter();
  const q = useVaultRequests(vault.id);
  const columns: Column<ChangeRequest>[] = [
    {
      id: 'request',
      header: 'Request',
      sortValue: (cr) => crLabel(cr),
      cell: (cr) => (
        <SpaLink href={requestHref(cr.id)} className="mono">
          {crLabel(cr)}
        </SpaLink>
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
        onRowClick={(cr) => router.history.push(requestHref(cr.id))}
        rowLabel={(cr) => `Open ${crLabel(cr)}`}
        empty={<EmptyState title="No change requests yet">A request appears here when someone changes a secret of this vault. It waits for a second person to approve it.</EmptyState>}
      />
    </section>
  );
}
