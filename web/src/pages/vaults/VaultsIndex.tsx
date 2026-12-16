import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ItemList, Vault, VaultSearchHit } from '../../api/types';
import { age, plural } from '../../lib/format';
import { DataTable, useDebounced, type Column } from '../../ui/DataTable';
import { EnvBadge } from '../../ui/EnvBadge';
import { Highlight } from '../../ui/Highlight';
import { IconSearch } from '../../ui/icons';
import { Badge, EmptyState, Loading } from '../../ui/kit';
import { PageHead } from '../../ui/status';
import type { RefreshKeys } from '../../ui/RefreshControl';
import { SpaLink } from '../../ui/SpaLink';
import { useUrlParam } from '../../ui/tableState';
import { VaultStatusBadge } from '../../ui/vault';

type Filter = 'all' | 'production' | 'attention' | 'waiting';

/** Not configured, cannot index, or secrets outside Olympos. */
export const needsAttention = (v: Vault) => v.status !== 'configured' || v.drift > 0;
const FILTERS: { id: Filter; label: string; test: (v: Vault) => boolean }[] = [
  { id: 'all', label: 'All', test: () => true },
  { id: 'production', label: 'Production', test: (v) => v.environment.treated_as_production },
  { id: 'attention', label: 'Needs attention', test: needsAttention },
  { id: 'waiting', label: 'Has waiting requests', test: (v) => v.waiting > 0 },
];

const providerLabel = (p: Vault['provider']) => (p === 'openbao' ? 'OpenBao' : 'Vault');
const dash = <span className="muted">—</span>;

function secretLink(h: VaultSearchHit): string {
  const q = new URLSearchParams({ mount: h.mount ?? '', path: h.path ?? '' });
  return `/vaults/${encodeURIComponent(h.vault_id)}/secret?${q.toString()}`;
}

/** What Refresh re-reads on the vaults index: the vaults and the cross-vault search. */
export const VAULTS_REFRESH_KEYS = [['vaults'], ['vault-search']] as const satisfies RefreshKeys;

export function VaultsIndex() {
  const navigate = useNavigate();
  const [env] = useUrlParam('env');
  const [attention] = useUrlParam('attention');
  const [q, setQ] = useUrlParam('q');
  const active: Filter = env === 'production' ? 'production' : attention === 'needs' ? 'attention' : attention === 'waiting' ? 'waiting' : 'all';
  const setFilter = (f: Filter) =>
    void navigate({
      to: '.',
      search: ((s: Record<string, unknown>) => {
        const next = { ...s };
        delete next.env;
        delete next.attention;
        if (f === 'production') next.env = 'production';
        if (f === 'attention') next.attention = 'needs';
        if (f === 'waiting') next.attention = 'waiting';
        return next;
      }) as never,
      replace: true,
    });

  const vaultsQ = useQuery({ queryKey: ['vaults'], queryFn: () => api.get<ItemList<Vault>>('/vaults') });
  const all = vaultsQ.data?.items;
  const rows = useMemo(() => (all ?? []).filter(FILTERS.find((f) => f.id === active)!.test), [all, active]);

  // Cross-vault search: its own input, its own results; the URL keeps the term.
  const [term, setTerm] = useState(q);
  const dq = useDebounced(term.trim(), 250);
  useEffect(() => {
    if (dq !== q) setQ(dq);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dq]);
  // q changed from outside (back, a shared link): the box shows it
  useEffect(() => {
    if (q !== dq) setTerm(q);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);
  const searchRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target as HTMLElement | null;
      if (t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable)) return;
      e.preventDefault();
      searchRef.current?.focus();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);
  const searchQ = useQuery({
    queryKey: ['vault-search', dq],
    queryFn: ({ signal }) => api.get<ItemList<VaultSearchHit>>('/vaults/search', { q: dq }, signal),
    enabled: dq.length >= 2,
    staleTime: 30_000,
  });
  const hits = (searchQ.data?.items ?? []).filter((h) => h.match === 'path');

  const columns: Column<Vault>[] = [
    {
      id: 'vault',
      header: 'Vault',
      sortValue: (v) => v.target.service,
      cell: (v) => (
        <>
          <Link to="/vaults/$vaultId" params={{ vaultId: v.id }} className="mono" style={{ textDecoration: 'none' }}>
            {v.target.service}
          </Link>{' '}
          <Badge tone="mute">{providerLabel(v.provider)}</Badge>
        </>
      ),
      searchText: (v) => `${v.target.service} ${providerLabel(v.provider)}`,
    },
    {
      id: 'cluster',
      header: 'Cluster › namespace',
      className: 'mono',
      sortValue: (v) => `${v.target.cluster_name} ${v.target.namespace}`,
      cell: (v) => `${v.target.cluster_name} › ${v.target.namespace}`,
    },
    { id: 'environment', header: 'Environment', sortValue: (v) => v.environment.label, cell: (v) => <EnvBadge environment={v.environment} /> },
    { id: 'status', header: 'Status', sortValue: (v) => v.status, cell: (v) => (v.status === 'error' ? <Badge tone="crit">Cannot index</Badge> : v.status === 'discovered' ? <Badge tone="info">Not configured</Badge> : <VaultStatusBadge v={v} />) },
    { id: 'secrets', header: 'Secrets', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (v) => (v.status === 'configured' ? v.secrets : null), cell: (v) => (v.status === 'configured' ? v.secrets : '—') },
    {
      id: 'requests',
      header: 'Requests',
      defaultDir: 'desc',
      sortValue: (v) => v.waiting,
      cell: (v) => (v.waiting > 0 ? <Badge tone={v.environment.treated_as_production ? 'warn' : 'info'}>{v.waiting} waiting</Badge> : dash),
    },
    { id: 'drift', header: 'Drift', defaultDir: 'desc', sortValue: (v) => v.drift, cell: (v) => (v.drift > 0 ? <Badge tone="warn">{v.drift} outside Olympos</Badge> : dash) },
    { id: 'indexed', header: 'Indexed', className: 'mono muted', sortValue: (v) => v.last_index_at, defaultDir: 'desc', cell: (v) => (v.last_index_at ? `${age(v.last_index_at)} ago` : '—') },
  ];

  return (
    <>
      <PageHead
        title="Vaults"
        sub="Keys are visible, values never. Every change is one request on one secret, approved by a second person."
        refresh={{ queryKeys: VAULTS_REFRESH_KEYS, pageId: 'vaults' }}
        actions={
          <div style={{ position: 'relative', width: 420, maxWidth: '100%' }}>
            <input
              ref={searchRef}
              type="search"
              className="in"
              aria-label="Find a secret path or key in all vaults"
              placeholder="Find a secret path or key in all vaults…"
              value={term}
              onChange={(e) => setTerm(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Escape' && term) {
                  e.preventDefault();
                  setTerm('');
                }
              }}
              autoComplete="off"
              spellCheck={false}
              style={{ paddingLeft: 32, paddingRight: 40 }}
            />
            <span className="kbd-hint" aria-hidden="true">
              /
            </span>
            <IconSearch className="ico-muted" style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', pointerEvents: 'none' }} />
          </div>
        }
      />

      <div className="pills" role="group" aria-label="Filter vaults">
        {FILTERS.map((f) => (
          <button key={f.id} type="button" className="pill" aria-pressed={active === f.id} onClick={() => setFilter(f.id)}>
            {f.label} · {all ? all.filter(f.test).length : 0}
          </button>
        ))}
      </div>

      {dq.length >= 2 && (
        <section className="card" aria-labelledby="vs-t" style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 10 }}>
          <h2 id="vs-t" style={{ margin: 0, fontSize: 15 }}>
            Search · <span className="mono">{dq}</span>
          </h2>
          {searchQ.isLoading && <Loading label="Searching…" />}
          {searchQ.isError && <p className="muted">The search failed. Try again.</p>}
          {searchQ.data && hits.length === 0 && <p className="muted">No secret path matches {dq}.</p>}
          {hits.length > 0 && (
            <ul className="stack-xs hit-list" aria-label="Search results" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
              {hits.map((h) => (
                <li key={`${h.vault_id}${h.mount}${h.path}`}>
                  <SpaLink href={secretLink(h)}>
                    <span className="mono path">
                      <Highlight text={`${h.mount ?? ''}${h.path ?? ''}`} q={dq} />
                    </span>
                    <span style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                      <EnvBadge environment={h.environment} />
                      <span className="mono muted">
                        {h.cluster_name} › {h.vault_name} · {plural(h.keys ?? 0, 'key')}
                      </span>
                    </span>
                  </SpaLink>
                </li>
              ))}
            </ul>
          )}
          <div className="muted" style={{ fontSize: 12 }}>
            Search is its own step: picking a result opens that vault at that path. Same-named paths in different environments are never merged.
          </div>
        </section>
      )}

      <section className="card">
        <DataTable
          label="Vaults"
          what="vaults"
          rows={vaultsQ.isSuccess ? rows : undefined}
          loading={vaultsQ.isLoading}
          error={vaultsQ.error}
          onRetry={() => void vaultsQ.refetch()}
          columns={columns}
          rowKey={(v) => v.id}
          initialSort={{ id: 'vault', dir: 'asc' }}
          onRowClick={(v) => void navigate({ to: '/vaults/$vaultId', params: { vaultId: v.id } })}
          rowLabel={(v) => `Open ${v.target.service} on ${v.target.cluster_name}`}
          empty={<EmptyState title="No vaults yet">Olympos finds Vault and OpenBao services in your clusters. They appear here once an agent has seen one.</EmptyState>}
          noMatch={<EmptyState title="No vault matches this filter">Choose All to see every vault.</EmptyState>}
        />
        <div className="muted" style={{ padding: '12px 20px', fontSize: 12 }}>
          Environment comes from the cluster label <span className="mono">env</span> (Settings › Clusters). It is shown on every screen that changes a secret. A cluster without the label shows <b>No env</b> and is treated as production.
        </div>
      </section>
    </>
  );
}
