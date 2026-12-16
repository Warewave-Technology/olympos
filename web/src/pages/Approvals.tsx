// Approvals: the change requests and restore requests that wait for a second person, in one list (waiting for me,
// opened by me, all). A change request opens on its own page (/approvals/$crId); a restore request opens in the pane
// beside the list.
import { Link, Navigate, useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import type { ChangeRequest, ItemList, RestoreRequest, Vault } from '../api/types';
import { useMe } from '../auth/me';
import { can, isSelf } from '../auth/permissions';
import { personName, timeLeft } from '../lib/format';
import { approvalsRoute } from '../router';
import { Badge, DetailPlaceholder, EmptyState, ErrorState, Loading, useNow } from '../ui/kit';
import type { RefreshKeys } from '../ui/RefreshControl';
import { RestoreStatusBadge, restoreEngineName } from '../ui/restore';
import { RestoreDetail } from './RestoreDetail';
import { CrStatusBadge, PageHead, crLabel, opLabel } from '../ui/status';
import { vaultPath } from '../ui/vault';

/** The API names a change request's vault "namespace/service". */
function serviceOf(cr: ChangeRequest): string {
  return cr.vault.name.split('/').pop() ?? cr.vault.name;
}

type View = 'waiting' | 'mine' | 'all';

function summary(cr: ChangeRequest): string {
  if (cr.items.length === 1) {
    const i = cr.items[0];
    return i.op === 'destroy_history' ? `Destroy history of ${i.mount}${i.path}` : `${opLabel(i.op)} ${i.key}`;
  }
  const counts = new Map<string, number>();
  for (const i of cr.items) counts.set(i.op, (counts.get(i.op) ?? 0) + 1);
  const words: Record<string, string> = { create: 'add', replace: 'replace', delete: 'delete', destroy_history: 'destroy history' };
  const parts = [...counts.entries()].map(([op, n]) => `${words[op] ?? op} ${n}${op === 'destroy_history' ? '' : n === 1 ? ' key' : ' keys'}`);
  const s = parts.join(', ');
  return s[0].toUpperCase() + s.slice(1);
}

/** Namespace of the CR's vault: from the CR when the server sends it, else from GET /vaults. */
function useVaultNamespaces(): (cr: ChangeRequest) => string | undefined {
  const q = useQuery({ queryKey: ['vaults'], queryFn: () => api.get<ItemList<Vault>>('/vaults'), staleTime: 60_000 });
  return (cr) => cr.vault.namespace || q.data?.items.find((v) => v.id === cr.vault.id)?.target.namespace;
}

export function crVaultPath(cr: ChangeRequest, ns?: string): string {
  return vaultPath({ cluster: cr.vault.cluster_name, namespace: ns, service: serviceOf(cr) });
}

function pathOf(cr: ChangeRequest): string {
  const paths = Array.from(new Set(cr.items.map((i) => `${i.mount}${i.path.split('/')[0]}`)));
  return paths.join(', ');
}

type Entry = { kind: 'vault'; id: string; created_at: string; cr: ChangeRequest } | { kind: 'restore'; id: string; created_at: string; rq: RestoreRequest };

/** "billing, billing_audit" or "3 databases"; the snapshot for Vault. */
function restoreScope(rq: RestoreRequest): string {
  if (rq.engine === 'vault') return 'whole snapshot';
  return rq.databases.length <= 2 ? rq.databases.join(', ') : `${rq.databases.length} databases`;
}

/** What Refresh re-reads on Approvals: change requests, restore requests (the open one in the pane too) and vault names. */
export const APPROVALS_REFRESH_KEYS = [['change-requests'], ['restores'], ['vaults']] as const satisfies RefreshKeys;

export function ApprovalsPage() {
  const me = useMe();
  const search = approvalsRoute.useSearch();
  const navigate = useNavigate({ from: '/approvals' });
  // Vault changes need vault-approver; a restore checker needs operate on both clusters.
  const canApprove = can(me, 'vault_approve') || can(me, 'operate');
  const view: View = search.view ?? (canApprove ? 'waiting' : 'mine');
  const now = useNow(30_000);
  const params = view === 'waiting' ? { waiting_for_me: true, status: 'pending' } : view === 'mine' ? { mine: true } : {};
  const listQ = useQuery({ queryKey: ['change-requests', params], queryFn: () => api.get<ItemList<ChangeRequest>>('/change-requests', params) });
  const restoresQ = useQuery({ queryKey: ['restores', params], queryFn: () => api.get<ItemList<RestoreRequest>>('/restores', params) });
  const entries: Entry[] = [
    ...(listQ.data?.items ?? []).map((cr) => ({ kind: 'vault' as const, id: cr.id, created_at: cr.created_at, cr })),
    ...(restoresQ.data?.items ?? []).map((rq) => ({ kind: 'restore' as const, id: rq.id, created_at: rq.created_at, rq })),
  ].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  // the pane shows a restore request: the one in the URL, else the newest
  const selected = search.restore ?? entries.find((e) => e.kind === 'restore')?.id;
  const nsOf = useVaultNamespaces();
  const loading = listQ.isPending || restoresQ.isPending;
  const loaded = !loading && !listQ.isError && !restoresQ.isError;

  const views: { id: View; label: string }[] = [...(canApprove ? [{ id: 'waiting' as const, label: 'Waiting for me' }] : []), { id: 'mine', label: 'Opened by me' }, { id: 'all', label: 'All' }];
  const pick = (id: string) => navigate({ search: (s) => ({ ...s, cr: undefined, restore: id }), replace: true });
  // an old link to a change request (?cr=) opens its page
  if (search.cr) return <Navigate to="/approvals/$crId" params={{ crId: search.cr }} replace />;

  return (
    <>
      <PageHead
        title="Approvals"
        sub="Vault changes and restores wait here for a second person. You cannot approve a request you opened."
        refresh={{ queryKeys: APPROVALS_REFRESH_KEYS, pageId: 'approvals' }}
      />
      <div className="split">
        <aside className="card split-list" aria-label="Requests">
          <div className="pills" role="group" aria-label="Show" style={{ padding: '4px 4px 10px' }}>
            {views.map((v) => (
              <button key={v.id} type="button" className="pill" aria-pressed={view === v.id} onClick={() => navigate({ search: { view: v.id }, replace: true })}>
                {v.label}
                {v.id === 'waiting' && view === 'waiting' && loaded ? ` · ${entries.length}` : ''}
              </button>
            ))}
          </div>
          {listQ.isError && <ErrorState what="change requests" error={listQ.error} onRetry={() => listQ.refetch()} />}
          {restoresQ.isError && <ErrorState what="restore requests" error={restoresQ.error} onRetry={() => restoresQ.refetch()} />}
          {loading && entries.length === 0 ? (
            <Loading label="Loading requests…" />
          ) : entries.length === 0 && loaded ? (
            <EmptyState title={view === 'waiting' ? 'Nothing waits for you' : view === 'mine' ? 'You have not opened any requests' : 'No requests yet'}>
              {view === 'waiting'
                ? 'When someone else opens a vault change or a restore in your scope, it shows up here. You also get the Slack link.'
                : "Changes to a secret start from Change this secret on the secret's page. A restore starts from a backup run (Restore…)."}
            </EmptyState>
          ) : (
            entries.map((e) => {
              if (e.kind === 'restore') {
                const rq = e.rq;
                const mine = isSelf(me, rq.maker);
                return (
                  <button key={`r-${rq.id}`} type="button" className="li" aria-current={selected === rq.id} onClick={() => pick(rq.id)}>
                    <div className="l1">
                      <span className="inline-sm">
                        <Badge tone="info">Restore</Badge>
                        <span className="mono">{restoreEngineName(rq.engine, rq.target.vault_provider)}</span>
                      </span>
                      {rq.status === 'pending' ? mine ? <Badge tone="mute">Awaiting other</Badge> : <span className="muted small">{timeLeft(rq.expires_at, now)}</span> : <RestoreStatusBadge status={rq.status} />}
                    </div>
                    <div className="l2">
                      <span className="mono">{rq.source.service}</span> → <span className="mono">{rq.target.service}</span>
                    </div>
                    <div className="l3 mono">
                      {rq.source.cluster_name} → {rq.target.cluster_name}
                    </div>
                    <div className="l3">
                      {mine && rq.status === 'pending' ? 'Approve disabled: you are the maker' : personName(rq.maker)} · {restoreScope(rq)}
                      {rq.break_glass && <span className="ico-crit"> · break-glass</span>}
                    </div>
                  </button>
                );
              }
              const cr = e.cr;
              const mine = isSelf(me, cr.maker);
              return (
                <Link key={`v-${cr.id}`} to="/approvals/$crId" params={{ crId: cr.id }} className="li">
                  <div className="l1">
                    <span className="inline-sm">
                      <Badge tone="mute">Vault</Badge>
                      <span className="mono">{crLabel(cr)}</span>
                    </span>
                    {cr.status === 'pending' ? mine ? <Badge tone="mute">Awaiting other</Badge> : <span className="muted small">{timeLeft(cr.expires_at, now)}</span> : <CrStatusBadge cr={cr} />}
                  </div>
                  <div className="l2">{summary(cr)}</div>
                  <div className="l3 mono">{crVaultPath(cr, nsOf(cr))}</div>
                  <div className="l3">{mine && cr.status === 'pending' ? `Approve disabled: you are the maker · ${pathOf(cr)}` : `${personName(cr.maker)} · ${pathOf(cr)}`}</div>
                </Link>
              );
            })
          )}
        </aside>
        <div className="split-detail">
          {selected ? (
            <RestoreDetail id={selected} key={`r-${selected}`} />
          ) : (
            <DetailPlaceholder title={loading ? 'Loading requests…' : view === 'waiting' && entries.length === 0 ? 'Nothing to review right now' : 'No restore request to show'}>
              A vault change opens on its own page from the list, with its keys and value fingerprints. A restore request opens here, with its backup, target and databases.
            </DetailPlaceholder>
          )}
        </div>
      </div>
    </>
  );
}
