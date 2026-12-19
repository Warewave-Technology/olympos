// One vault (docs/design/vaults-v2-browse.html): Vaults / cluster › ns › vault, the name with its environment and
// provider, when it was indexed, and three tabs: Secrets · N, Requests · N and Connection.
import { useEffect, useRef, useState } from 'react';
import { Link } from '@tanstack/react-router';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, api } from '../../api/client';
import type { Vault } from '../../api/types';
import { useCan } from '../../auth/me';
import { age } from '../../lib/format';
import { VAULT_TABS, vaultRoute } from '../../router';
import { MetricsView, useClusterHasPrometheus } from '../../ui/metrics/MetricsView';
import { EnvBadge } from '../../ui/EnvBadge';
import { Badge, EmptyState, ErrorState, Loading, useToast } from '../../ui/kit';
import { RefreshControl, type RefreshKeys } from '../../ui/RefreshControl';
import { providerName } from '../../ui/vault';
import { VaultConfigureDialog } from '../VaultDialogs';
import { ConnectionTab } from './ConnectionTab';
import { RequestsTab } from './RequestsTab';
import { SecretsTab } from './SecretsTab';

type Tab = (typeof VAULT_TABS)[number];

export const vaultKey = (id: string) => ['vaults', id] as const;
/** What Refresh re-reads on a vault and on its secrets: the vault (its secrets list and secrets under it) and its requests. */
export const vaultRefreshKeys = (id: string) => [vaultKey(id), ['change-requests']] as const satisfies RefreshKeys;

export function VaultPage() {
  const { vaultId } = vaultRoute.useParams();
  const search = vaultRoute.useSearch();
  const vaultQ = useQuery({ queryKey: vaultKey(vaultId), queryFn: () => api.get<Vault>(`/vaults/${encodeURIComponent(vaultId)}`) });
  const hasProm = useClusterHasPrometheus(vaultQ.data?.target.cluster_id);
  // Here, not in the Connection tab: a successful Configure makes Secrets the default tab, and the dialog stays open
  // on its Configured note until the admin closes it. It holds the id of the vault being configured: the page stays
  // mounted when the URL names another vault, and the dialog must not follow it there or come back with it.
  const [configuring, setConfiguring] = useState<string | null>(null);
  useEffect(() => setConfiguring(null), [vaultId]);
  // Closing it focuses the tab now shown: Configure may have gone with the Connection tab.
  const nav = useRef<HTMLElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const refocus = useRef(false);
  useEffect(() => {
    if (configuring !== null || !refocus.current) return;
    refocus.current = false;
    (nav.current?.querySelector<HTMLElement>('a[aria-current="page"]') ?? heading.current)?.focus();
  }, [configuring]);

  if (vaultQ.isPending) return <Loading label="Loading the vault…" />;
  // a failed background refetch keeps the page on the data it has
  if (vaultQ.isError && !vaultQ.data) {
    const missing = vaultQ.error instanceof ApiError && vaultQ.error.status === 404;
    return (
      <section className="card">
        {missing ? (
          <EmptyState title="This vault is not in Olympos">
            It may have been removed, or it is outside your access. <Link to="/vaults">Back to Vaults</Link>
          </EmptyState>
        ) : (
          <ErrorState what="the vault" error={vaultQ.error} onRetry={() => void vaultQ.refetch()} />
        )}
      </section>
    );
  }
  const v = vaultQ.data!;
  const defaultTab: Tab = v.status === 'configured' ? 'secrets' : 'connection';
  const tab: Tab = search.tab ?? defaultTab;
  const label: Record<Tab, string> = { secrets: `Secrets · ${v.secrets}`, requests: `Requests · ${v.waiting}`, connection: 'Connection', metrics: 'Metrics' };

  return (
    <>
      <VaultHead vault={v} heading={heading} />
      <nav className="tabs" aria-label="Vault sections" ref={nav}>
        {VAULT_TABS.filter((t) => t !== 'metrics' || hasProm).map((t) => (
          <Link
            key={t}
            to="/vaults/$vaultId"
            params={{ vaultId }}
            search={{ ...search, tab: t === defaultTab ? undefined : t }}
            // every tab shares the path: only the one whose tab matches exactly (undefined included) is current
            activeOptions={{ explicitUndefined: true }}
            className={t === tab ? 'on' : undefined}
            aria-current={t === tab ? 'page' : undefined}
          >
            {label[t]}
          </Link>
        ))}
      </nav>
      {tab === 'secrets' &&
        (v.status === 'configured' ? (
          <SecretsTab vault={v} />
        ) : (
          <section className="card">
            <EmptyState title="No secrets to show">Olympos indexes the secrets of a vault once it is configured. Connection says what this vault needs.</EmptyState>
          </section>
        ))}
      {tab === 'requests' && <RequestsTab vault={v} />}
      {tab === 'connection' && <ConnectionTab vault={v} onConfigure={() => setConfiguring(v.id)} />}
      {tab === 'metrics' && (hasProm ? <MetricsView dashboard="vault" cluster={v.target.cluster_id} vars={{ namespace: v.target.namespace }} /> : hasProm === false && <section className="card"><EmptyState title="No Prometheus for this cluster">Metrics need a Prometheus that Olympos reads in this vault’s cluster; see Settings › Clusters &amp; agents.</EmptyState></section>)}
      {configuring === v.id && (
        <VaultConfigureDialog
          key={v.id}
          open
          onClose={() => {
            refocus.current = true;
            setConfiguring(null);
          }}
          vault={v}
        />
      )}
    </>
  );
}

function VaultHead({ vault: v, heading }: { vault: Vault; heading: React.RefObject<HTMLHeadingElement | null> }) {
  return (
    <div className="vault-head">
      <div className="crumbs">
        <Link to="/vaults">Vaults</Link> /{' '}
        <Link to="/vaults/$vaultId" params={{ vaultId: v.id }} className="mono">
          {vaultWhere(v)}
        </Link>
      </div>
      <header className="spread">
        <div className="inline">
          <h1 ref={heading} tabIndex={-1} className="mono" style={{ fontSize: 24, fontWeight: 600 }}>
            {v.target.service}
          </h1>
          <EnvBadge environment={v.environment} />
          <ProviderBadge vault={v} />
        </div>
        <VaultHeadActions vault={v} pageId="vault" />
      </header>
    </div>
  );
}

/** cluster › namespace › vault */
export const vaultWhere = (v: Vault) => `${v.target.cluster_name} › ${v.target.namespace} › ${v.target.service}`;

export function ProviderBadge({ vault: v }: { vault: Vault }) {
  return (
    <Badge tone="mute">
      {providerName(v.provider)}
      {v.version ? ` ${v.version}` : ''}
    </Badge>
  );
}

/** The refresh control, then when the vault was indexed: re-reading what Olympos has comes before a new index. */
export function VaultHeadActions({ vault: v, pageId }: { vault: Vault; pageId: string }) {
  return (
    <div className="inline">
      <RefreshControl queryKeys={vaultRefreshKeys(v.id)} pageId={pageId} />
      <IndexedNote vault={v} />
    </div>
  );
}

/**
 * "indexed 4 min ago · Refresh index" of a configured vault; Refresh index for operator, vault-maker or vault-approver.
 * It starts a new index of the vault (POST /vaults/{id}/refresh), unlike the refresh control, which re-reads.
 */
export function IndexedNote({ vault: v }: { vault: Vault }) {
  // POST /vaults/{id}/refresh: operator, vault-maker or vault-approver in scope
  const canOperate = useCan('operate');
  const canMake = useCan('vault_make');
  const canApprove = useCan('vault_approve');
  const canRefresh = canOperate || canMake || canApprove;
  const qc = useQueryClient();
  const toast = useToast();
  const refresh = useMutation({
    mutationFn: () => api.post(`/vaults/${encodeURIComponent(v.id)}/refresh`),
    onSuccess: () => {
      toast('Index refresh started.');
      setTimeout(() => void qc.invalidateQueries({ queryKey: vaultKey(v.id) }), 1500);
    },
    onError: () => toast('Could not start an index refresh.', 'crit'),
  });
  if (v.status !== 'configured') return null;
  return (
    <span className="muted" style={{ fontSize: 12.5 }}>
      {v.last_index_at ? `indexed ${age(v.last_index_at)} ago` : 'not indexed yet'}
      {canRefresh && (
        <>
          {' · '}
          <button type="button" className="link-btn" onClick={() => refresh.mutate()} disabled={refresh.isPending}>
            Refresh index
          </button>
        </>
      )}
    </span>
  );
}
