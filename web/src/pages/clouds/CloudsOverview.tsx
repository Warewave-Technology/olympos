// Clouds (docs/design/clouds-overview.html, SPEC §22.7, C1): the provider tabs, the write-access banner, the KPIs and
// the Azure subscriptions the user reads. Everything comes from what the collector stored; this page asks Azure
// nothing. C2 adds posture: secure score, open findings H/M/L and exposed resources; cost comes with C3.
import { useMemo } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import type { CloudSubscriptionList, CloudSubscriptionRow } from '../../api/types';
import { useCan } from '../../auth/me';
import { ago, plural } from '../../lib/format';
import { CLOUD_ATTENTION, CLOUD_POSTURE_FILTERS, cloudsRoute } from '../../router';
import {
  ATTENTION_LABEL,
  CloudAttentionBadges,
  CloudEnvBadge,
  CLOUDS_REFRESH_KEYS,
  defenderRead,
  noScoreReason,
  ProviderTabs,
  RolesCell,
  secureScorePct,
  SeverityCounts,
  shortSubscription,
  SourceLabel,
  sourceProblems,
  useCloudSubscriptions,
  WriteAccessBanner,
} from '../../ui/clouds';
import { DataTable, type Column } from '../../ui/DataTable';
import { EmptyState, ErrorState, Loading, useNow } from '../../ui/kit';
import { Select } from '../../ui/Select';
import { PageHead } from '../../ui/status';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';

const DEFAULTS = { sort: 'name', dir: 'asc' as const, size: 25 };

const POSTURE_FILTER_LABEL: Record<(typeof CLOUD_POSTURE_FILTERS)[number], string> = { defender: 'Defender', olympos: 'Olympos rules only' };

/** The posture source and secure score of a row: Defender with its score, or Olympos rules only (with why). */
function PostureCell({ s }: { s: CloudSubscriptionRow }) {
  if (!s.posture_at && Object.keys(s.posture_sources ?? {}).length === 0) return <span className="muted">not yet</span>;
  const pct = secureScorePct(s);
  const problems = sourceProblems(s);
  return (
    <span className="inline-sm wrap-gap" title={problems.map((p) => p.text).join('\n') || undefined}>
      {defenderRead(s) ? <SourceLabel source="defender" /> : <SourceLabel source="olympos">Olympos rules only</SourceLabel>}
      {pct !== undefined ? (
        <span className="mono">{pct} %</span>
      ) : (
        <span className="mono muted" title={`No secure score: ${noScoreReason(s)}`}>
          —
        </span>
      )}
    </span>
  );
}

export function CloudsOverviewPage() {
  const search = cloudsRoute.useSearch();
  const set = useSetSearch();
  const navigate = useNavigate();
  const t = useTableUrlState('', DEFAULTS);
  const admin = useCan('admin_global');
  const now = useNow(60_000);
  const q = useCloudSubscriptions();
  const d = q.data;
  const items = d?.items;
  const envs = useMemo(() => [...new Set((items ?? []).map((s) => s.environment.label))].sort(), [items]);
  const filtered = !!(search.env || search.attention || search.posture);
  const rowFilter = useMemo(
    () =>
      filtered
        ? (s: CloudSubscriptionRow) =>
            (!search.env || s.environment.label === search.env) &&
            (!search.attention || s.attention.includes(search.attention)) &&
            (!search.posture || (search.posture === 'defender') === defenderRead(s))
        : undefined,
    [filtered, search.env, search.attention, search.posture],
  );
  // the oldest posture run of the listed subscriptions, like inventory_at
  const postureAt = useMemo(() => (items ?? []).map((s) => s.posture_at).filter((x): x is string => !!x).sort()[0], [items]);

  const columns: Column<CloudSubscriptionRow>[] = [
    {
      id: 'name',
      header: 'Subscription',
      sortValue: (s) => s.name,
      searchText: (s) => `${s.name} ${s.subscription_id}`,
      className: 'wrap',
      cell: (s) => (
        <>
          <div>
            <Link to="/clouds/azure/$subscriptionId" params={{ subscriptionId: s.subscription_id }} className="strong" style={{ textDecoration: 'none' }}>
              {s.name}
            </Link>{' '}
            <span className="mono muted small" title={s.subscription_id} style={{ whiteSpace: 'nowrap' }}>
              {shortSubscription(s.subscription_id)}
            </span>
          </div>
          {s.attention.length > 0 && (
            <div style={{ marginTop: 4 }}>
              <CloudAttentionBadges s={s} />
            </div>
          )}
        </>
      ),
    },
    { id: 'env', header: 'Env', sortValue: (s) => s.environment.label, cell: (s) => <CloudEnvBadge environment={s.environment} /> },
    {
      id: 'aks',
      header: 'AKS',
      className: 'mono',
      defaultDir: 'desc',
      sortValue: (s) => s.aks_not_in_olympos * 1000 + s.aks_in_olympos,
      cell: (s) => (
        <span title={`${s.aks_in_olympos} in Olympos, ${s.aks_not_in_olympos} not in Olympos`}>
          {s.aks_in_olympos} / {s.aks_not_in_olympos}
        </span>
      ),
    },
    {
      id: 'posture',
      header: 'Posture · secure score',
      defaultDir: 'desc',
      sortValue: (s) => secureScorePct(s) ?? null,
      cell: (s) => <PostureCell s={s} />,
    },
    {
      id: 'findings',
      header: 'Findings',
      headerText: 'Findings: high, medium, low',
      defaultDir: 'desc',
      sortValue: (s) => s.findings.high * 1e6 + s.findings.medium * 1e3 + s.findings.low,
      cell: (s) => (s.posture_at ? <SeverityCounts f={s.findings} /> : <span className="muted">—</span>),
    },
    { id: 'exposed', header: 'Exposed', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (s) => s.exposed, cell: (s) => (s.posture_at ? s.exposed : '—') },
    { id: 'resources', header: 'Resources', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (s) => s.resources, cell: (s) => s.resources.toLocaleString('en-US') },
    {
      id: 'roles',
      header: 'Roles',
      sortValue: (s) => Number(s.roles.reader) * 4 + Number(s.roles.security_reader) * 2 + Number(s.roles.cost_management_reader),
      cell: (s) => <RolesCell roles={s.roles} />,
    },
    {
      id: 'last',
      header: 'Last inventory',
      defaultDir: 'desc',
      sortValue: (s) => s.last_inventory_at ?? null,
      className: 'wrap',
      cell: (s) => (
        <>
          {s.last_inventory_at ? <span>{ago(s.last_inventory_at, now)}</span> : <span className="muted">not yet</span>}
          {s.last_inventory_error && <div className="muted small wrap">{s.last_inventory_error}</div>}
        </>
      ),
    },
  ];

  return (
    <>
      <PageHead
        title="Clouds"
        sub="Read-only view of your Azure subscriptions. Olympos never writes to Azure."
        refresh={{ queryKeys: CLOUDS_REFRESH_KEYS, pageId: 'clouds' }}
        actions={
          <>
            {d?.inventory_at && (
              <span className="muted small">
                Inventory {ago(d.inventory_at, now)}
                {postureAt && <> · security {ago(postureAt, now)}</>}
              </span>
            )}
            {admin && (
              <Link to="/settings/clouds" className="btn">
                Connections
              </Link>
            )}
          </>
        }
      />
      <ProviderTabs azure={d?.connected ? d.kpis.subscriptions : undefined} />
      {q.isPending ? (
        <Loading label="Loading the Azure subscriptions…" />
      ) : q.isError && !d ? (
        <ErrorState what="the Azure subscriptions" error={q.error} onRetry={() => void q.refetch()} />
      ) : !d!.connected ? (
        <section className="card">
          <EmptyState title="Azure is not connected">
            Clouds shows the Azure subscriptions Olympos&rsquo;s own read-only identity can read. An admin connects Azure in{' '}
            {admin ? <Link to="/settings/clouds">Settings › Clouds</Link> : 'Settings › Clouds'}: a managed identity, a certificate or workload identity federation, with Reader on each subscription.
          </EmptyState>
        </section>
      ) : (
        <>
          <WriteAccessBanner roles={d!.write_roles} />
          {items!.length === 0 ? (
            <section className="card">
              <EmptyState title="No subscriptions to show">
                None of the subscriptions Olympos&rsquo;s Azure identity reads is in your scope, or the identity reads none yet. A grant scoped <span className="mono">env=prod</span> or{' '}
                <span className="mono">olympos.io/subscription=&lt;id&gt;</span> covers subscriptions; the identity needs Reader on each subscription
                {admin ? (
                  <>
                    {' '}
                    (<Link to="/settings/clouds">Settings › Clouds</Link> lists what it reads)
                  </>
                ) : null}
                .
              </EmptyState>
            </section>
          ) : (
            <>
              <Kpis d={d!} />
              <section className="card">
                <div className="dt-bar">
                  <UrlFilterInput value={search.q ?? ''} onChange={(v) => set({ q: v || undefined, page: undefined })} placeholder="Filter subscriptions by name or ID" label="Filter subscriptions" width={280} />
                  <Select size="sm" inline prefix="Environment" aria-label="Environment" className={search.env ? 'act' : undefined} value={search.env ?? ''} options={[{ value: '', label: 'any' }, ...envs.map((e) => ({ value: e, label: e }))]} onChange={(v) => set({ env: v || undefined, page: undefined })} />
                  <Select
                    size="sm"
                    inline
                    prefix="Attention"
                    aria-label="Attention"
                    className={search.attention ? 'act' : undefined}
                    value={search.attention ?? ''}
                    options={[{ value: '', label: 'any' }, ...CLOUD_ATTENTION.map((a) => ({ value: a, label: ATTENTION_LABEL[a] }))]}
                    onChange={(v) => set({ attention: v || undefined, page: undefined })}
                  />
                  <Select
                    size="sm"
                    inline
                    prefix="Posture source"
                    aria-label="Posture source"
                    className={search.posture ? 'act' : undefined}
                    value={search.posture ?? ''}
                    options={[{ value: '', label: 'any' }, ...CLOUD_POSTURE_FILTERS.map((p) => ({ value: p, label: POSTURE_FILTER_LABEL[p] }))]}
                    onChange={(v) => set({ posture: v || undefined, page: undefined })}
                  />
                </div>
                <DataTable
                  label="Azure subscriptions"
                  what="subscriptions"
                  rows={items}
                  columns={columns}
                  rowKey={(s) => s.subscription_id}
                  filterText={search.q ?? ''}
                  rowFilter={rowFilter}
                  sort={{ id: t.sort, dir: t.dir }}
                  onSortChange={t.setSort}
                  page={t.page}
                  onPageChange={t.setPage}
                  size={t.size}
                  onSizeChange={t.setSize}
                  resetKey={`${search.env}|${search.attention}|${search.posture}|${search.q}`}
                  onRowClick={(s) => void navigate({ to: '/clouds/azure/$subscriptionId', params: { subscriptionId: s.subscription_id } })}
                  rowLabel={(s) => `Open ${s.name}`}
                  noMatch={<EmptyState title="No subscription matches">Clear the filter or choose any.</EmptyState>}
                />
              </section>
              <p className="muted small">
                AKS: in Olympos / not in Olympos. Findings: high · medium · low, open and not accepted, from Olympos&rsquo;s own rules on every subscription plus Defender for Cloud, Azure Policy and Azure Advisor where the
                identity can read them. Exposed: resources with an open exposure finding. Roles: Reader, Security Reader and Cost Management Reader of Olympos&rsquo;s identity. Environment comes from the subscription tag{' '}
                <span className="mono">env</span>; no tag is treated as production. The inventory is read every 15 minutes and the posture every hour by default.
              </p>
            </>
          )}
        </>
      )}
    </>
  );
}

function Kpis({ d }: { d: CloudSubscriptionList }) {
  const k = d.kpis;
  const aks = d.items.reduce((n, s) => n + s.aks_in_olympos + s.aks_not_in_olympos, 0);
  return (
    <section className="stats" aria-label="Azure totals">
      <div className="card stat">
        <div className="k">Subscriptions</div>
        <div className="v">{k.subscriptions.toLocaleString('en-US')}</div>
        <div className="d">in your scope</div>
      </div>
      <div className="card stat">
        <div className="k">Resources</div>
        <div className="v">{k.resources.toLocaleString('en-US')}</div>
        <div className="d">from the last inventory</div>
      </div>
      <div className="card stat">
        <div className="k">AKS not in Olympos</div>
        <div className={`v${k.aks_not_in_olympos ? ' warn' : ''}`}>{k.aks_not_in_olympos}</div>
        <div className="d">of {plural(aks, 'AKS cluster')}</div>
      </div>
      <div className="card stat">
        <div className="k">Exposed to the internet</div>
        <div className={`v${k.exposed ? ' crit' : ''}`}>{k.exposed.toLocaleString('en-US')}</div>
        <div className="d">resources with an open exposure finding</div>
      </div>
      <div className="card stat">
        <div className="k">High findings</div>
        <div className={`v${k.high_findings ? ' crit' : ''}`}>{k.high_findings.toLocaleString('en-US')}</div>
        <div className="d">open, not accepted</div>
      </div>
    </section>
  );
}
