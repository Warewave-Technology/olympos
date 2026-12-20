// An Azure subscription (docs/design/clouds-subscription.html, SPEC §22.7): the header, the Overview tab (posture
// cards, AKS clusters matched to Olympos, exposed resources, Defender plans, resources by type and region, recent
// inventory runs, the month's cost), the Security and Changes tabs (C2), the Cost tab (C3) and the Inventory tab,
// filtered, sorted and paged on the server. Every Azure string is plain text.
import { Link } from '@tanstack/react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { CloudAKS, CloudFinding, CloudFindingPage, CloudInventoryRun, CloudResource, CloudResourcePage, CloudSubscription } from '../../api/types';
import { useCan } from '../../auth/me';
import { ago, between, date, duration, plural, relDateTime } from '../../lib/format';
import { cloudSubscriptionRoute, type CloudSubscriptionTab } from '../../router';
import {
  ArmType,
  budgetPct,
  CloudAttentionBadges,
  CloudEnvBadge,
  cloudFindingsKey,
  cloudSubscriptionKey,
  cloudSubscriptionRefreshKeys,
  costMoney,
  costShortReason,
  noScoreReason,
  PostureSourceNotes,
  secureScorePct,
  SeverityCounts,
  SourceLabel,
  useCloudSubscriptions,
  WriteAccessBanner,
} from '../../ui/clouds';
import { DataTable, type Column } from '../../ui/DataTable';
import { IconCheck, IconCross } from '../../ui/icons';
import { Badge, Chip, EmptyState, ErrorState, Loading, useNow, type Tone } from '../../ui/kit';
import { RefreshControl } from '../../ui/RefreshControl';
import { Select } from '../../ui/Select';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';
import { ChangesTab } from './ChangesTab';
import { CostTab } from './CostTab';
import { SecurityTab } from './SecurityTab';

export function useCloudSubscription(id: string) {
  return useQuery({ queryKey: cloudSubscriptionKey(id), queryFn: ({ signal }) => api.get<CloudSubscription>(`/clouds/azure/subscriptions/${encodeURIComponent(id)}`, undefined, signal) });
}

/** "westeurope, northeurope +2": the regions with the most resources first. */
function regionsText(s: CloudSubscription): string {
  const keys = [...s.locations].sort((a, b) => b.resources - a.resources).map((l) => l.key);
  return keys.length > 3 ? `${keys.slice(0, 3).join(', ')} +${keys.length - 3}` : keys.join(', ');
}

export function CloudSubscriptionPage() {
  const { subscriptionId } = cloudSubscriptionRoute.useParams();
  const search = cloudSubscriptionRoute.useSearch();
  const q = useCloudSubscription(subscriptionId);
  // the banner of the self-check is on every Clouds page; the list holds it
  const list = useCloudSubscriptions();
  const tab: CloudSubscriptionTab = search.tab ?? 'overview';
  const s = q.data;
  const regions = s ? regionsText(s) : '';
  return (
    <>
      <header className="page-head">
        <div>
          <div className="crumbs">
            <Link to="/clouds" activeOptions={{ exact: true }}>
              Clouds
            </Link>{' '}
            / Azure {s && <>/ {s.name}</>}
          </div>
          <h1 style={{ marginTop: 6 }} className="inline wrap-gap">
            <span>{s?.name ?? 'Azure subscription'}</span>
            {s && (
              <>
                <CloudEnvBadge environment={s.environment} />
                {s.state && s.state !== 'Enabled' && <Badge tone={s.state === 'Warned' ? 'warn' : 'crit'}>{s.state}</Badge>}
                <DefenderLabel s={s} />
              </>
            )}
          </h1>
          <p className="sub">
            <span className="mono">{subscriptionId}</span>
            {s && (
              <>
                {' '}
                · {plural(s.resources, 'resource')}
                {regions && <> · {regions}</>}
              </>
            )}
          </p>
        </div>
        <div className="actions">
          <RefreshControl queryKeys={cloudSubscriptionRefreshKeys(subscriptionId)} pageId="clouds-subscription" />
        </div>
      </header>
      {q.isPending ? (
        <Loading label="Loading the subscription…" />
      ) : q.isError && !s ? (
        <ErrorState what="the subscription" error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <>
          <WriteAccessBanner roles={list.data?.write_roles} />
          <SubscriptionTabs id={subscriptionId} active={tab} resources={s!.resources} />
          {s!.attention.length > 0 && (
            <div className="inline-sm wrap-gap" aria-label="Needs attention">
              <CloudAttentionBadges s={s!} />
              {s!.last_inventory_error && <span className="muted small">{s!.last_inventory_error}</span>}
            </div>
          )}
          {tab === 'overview' ? (
            <OverviewTab s={s!} />
          ) : tab === 'security' ? (
            <SecurityTab s={s!} />
          ) : tab === 'cost' ? (
            <CostTab s={s!} />
          ) : tab === 'changes' ? (
            <ChangesTab s={s!} />
          ) : (
            <InventoryTab s={s!} />
          )}
        </>
      )}
    </>
  );
}

function SubscriptionTabs({ id, active, resources }: { id: string; active: CloudSubscriptionTab; resources: number }) {
  const tabs: { id: CloudSubscriptionTab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'security', label: 'Security' },
    { id: 'cost', label: 'Cost' },
    { id: 'inventory', label: `Inventory · ${resources.toLocaleString('en-US')}` },
    { id: 'changes', label: 'Changes' },
  ];
  return (
    <nav className="tabs" aria-label="Subscription sections">
      {tabs.map((t) => (
        <Link
          key={t.id}
          to="/clouds/azure/$subscriptionId"
          params={{ subscriptionId: id }}
          search={{ tab: t.id === 'overview' ? undefined : t.id }}
          activeOptions={{ exact: true, includeSearch: true }}
          className={t.id === active ? 'on' : undefined}
          aria-current={t.id === active ? 'page' : undefined}
        >
          {t.label}
        </Link>
      ))}
    </nav>
  );
}

/** "Defender · 2 plans" next to the name: how many paid Defender plans are on; nothing when Defender is not read. */
function DefenderLabel({ s }: { s: CloudSubscription }) {
  if (!s.defender_plans) return null;
  const on = Object.values(s.defender_plans).filter((t) => t === 'Standard').length;
  return (
    <SourceLabel source="defender">
      Defender · {on > 0 ? plural(on, 'plan') : 'free CSPM'}
    </SourceLabel>
  );
}

// ------------------------------------------------------------ Overview

/** Readable names of the Defender for Cloud plans (Microsoft.Security/pricings); others show as Azure names them. */
const PLAN_LABEL: Record<string, string> = {
  CloudPosture: 'Defender CSPM',
  VirtualMachines: 'Servers',
  Containers: 'Containers',
  StorageAccounts: 'Storage',
  SqlServers: 'Azure SQL databases',
  SqlServerVirtualMachines: 'SQL servers on machines',
  OpenSourceRelationalDatabases: 'Open-source relational databases',
  CosmosDbs: 'Azure Cosmos DB',
  KeyVaults: 'Key Vault',
  Arm: 'Resource Manager',
  AppServices: 'App Service',
  Dns: 'DNS',
  Api: 'APIs',
  AI: 'AI services',
  FoundationalCspm: 'Foundational CSPM',
  ContainerRegistry: 'Container registries (deprecated)',
  KubernetesService: 'Kubernetes Service (deprecated)',
};

/** The month's cost (C3): month to date, the forecast and the forecast's part of the budget; or why there is none. */
function CostStat({ s }: { s: CloudSubscription }) {
  const c = s.cost;
  const none = costShortReason(c);
  const pct = c && !none ? budgetPct(c.forecast ?? c.mtd, c.budget?.amount) : undefined;
  return (
    <div className="card stat" role="group" aria-label="Cost this month">
      <div className="k">Cost MTD</div>
      <div className="v">{none ? '—' : costMoney(c!.mtd, c!.currency)}</div>
      <div className="d inline-sm wrap-gap">
        {none ? (
          <span>{none}</span>
        ) : (
          <span>
            {c!.forecast !== undefined ? `forecast ${costMoney(c!.forecast, c!.currency)}` : 'no forecast'} · {pct !== undefined ? <span className={pct >= 100 ? 'crit-text' : pct >= 80 ? 'warn-text' : undefined} title={`The forecast is ${pct} % of the ${c!.budget!.source === 'azure' ? 'Azure' : 'Olympos'} budget`}>
                budget {pct} %
              </span> : 'no budget'}
          </span>
        )}
        <Link to="/clouds/azure/$subscriptionId" params={{ subscriptionId: s.subscription_id }} search={{ tab: 'cost' }}>
          view
        </Link>
      </div>
    </div>
  );
}

/** The posture cards (C2): secure score, open findings, exposed resources and risky changes in 7 days; and the
 * month's cost (C3). */
function PostureStats({ s }: { s: CloudSubscription }) {
  const now = useNow(60_000);
  const pct = secureScorePct(s);
  const open = s.findings.high + s.findings.medium + s.findings.low;
  const ran = !!s.posture_at;
  return (
    <section className="stats" aria-label="Posture">
      <div className="card stat">
        <div className="k">Secure score</div>
        <div className="v">{pct !== undefined ? `${pct} %` : '—'}</div>
        <div className="d">{pct !== undefined ? `${s.secure_score} of ${s.secure_score_max} points · Defender` : noScoreReason(s)}</div>
      </div>
      <div className="card stat">
        <div className="k">Open findings</div>
        <div className={`v${s.findings.high ? ' crit' : ''}`}>{ran ? open.toLocaleString('en-US') : '—'}</div>
        <div className="d inline-sm wrap-gap">
          {ran ? (
            <>
              <SeverityCounts f={s.findings} />
              <Link to="/clouds/azure/$subscriptionId" params={{ subscriptionId: s.subscription_id }} search={{ tab: 'security' }}>
                view
              </Link>
            </>
          ) : (
            'after the first posture run'
          )}
        </div>
      </div>
      <div className="card stat">
        <div className="k">Exposed resources</div>
        <div className={`v${s.exposed ? ' crit' : ''}`}>{ran ? s.exposed : '—'}</div>
        <div className="d">{s.posture_at ? `reachable from the internet · posture ${ago(s.posture_at, now)}` : 'after the first posture run'}</div>
      </div>
      <CostStat s={s} />
      <div className="card stat">
        <div className="k">Risky changes · 7 d</div>
        <div className={`v${s.risky_changes_7d ? ' warn' : ''}`}>{s.changes_at ? s.risky_changes_7d : '—'}</div>
        <div className="d">
          {s.changes_status === 'failed' ? (
            <span className="crit-text">{s.changes_error || 'the last read failed'}</span>
          ) : s.changes_at ? (
            <>
              read {ago(s.changes_at, now)} ·{' '}
              <Link to="/clouds/azure/$subscriptionId" params={{ subscriptionId: s.subscription_id }} search={{ tab: 'changes', days: 7 }}>
                view
              </Link>
            </>
          ) : (
            'not read yet'
          )}
        </div>
      </div>
    </section>
  );
}

/** Exposed to the internet: the open exposure findings, one per resource and reason. */
function ExposedCard({ s }: { s: CloudSubscription }) {
  const params = { quick: 'exposed', state: 'open', sort: 'severity', dir: 'asc', page: 1, per_page: 25 };
  const q = useQuery({
    queryKey: [...cloudFindingsKey(s.subscription_id), params],
    queryFn: ({ signal }) => api.get<CloudFindingPage>(`/clouds/azure/subscriptions/${encodeURIComponent(s.subscription_id)}/findings`, params, signal),
    enabled: !!s.posture_at,
  });
  const columns: Column<CloudFinding>[] = [
    {
      id: 'resource',
      header: 'Resource',
      className: 'wrap',
      cell: (f) => (
        <>
          <span className="mono" title={f.resource_id}>
            {f.resource_name}
          </span>
          <div className="muted small mono">
            <ArmType type={f.resource_type} />
          </div>
        </>
      ),
    },
    { id: 'why', header: 'Why it is exposed', className: 'wrap', cell: (f) => f.title },
    { id: 'since', header: 'Since', className: 'mono', cell: (f) => date(f.first_seen) },
  ];
  return (
    <section className="card" aria-labelledby="exposed-t">
      <div className="card-head">
        <div>
          <h2 id="exposed-t">Exposed to the internet</h2>
          <div className="desc">Open findings that make a resource reachable from the internet.</div>
        </div>
        <Link to="/clouds/azure/$subscriptionId" params={{ subscriptionId: s.subscription_id }} search={{ tab: 'security', quick: 'exposed' }} className="small">
          All findings →
        </Link>
      </div>
      <DataTable
        label="Exposed to the internet"
        what="exposed resources"
        rows={s.posture_at ? q.data?.items : []}
        loading={!!s.posture_at && q.isPending}
        error={q.isError && !q.data ? q.error : undefined}
        onRetry={() => void q.refetch()}
        columns={columns}
        rowKey={(f) => f.id}
        pageSize={false}
        footNote={q.data && q.data.total > q.data.items.length ? `${q.data.total} in all` : undefined}
        empty={
          s.posture_at ? (
            <EmptyState title="Nothing exposed">The last posture run found no resource reachable from the internet.</EmptyState>
          ) : (
            <EmptyState title="Not checked yet">Posture runs every hour once the subscription is monitored.</EmptyState>
          )
        }
      />
    </section>
  );
}

/** Defender for Cloud plans, on (Standard) or off (Free); or why they cannot be shown. */
function DefenderPlansCard({ s }: { s: CloudSubscription }) {
  const plans = Object.entries(s.defender_plans ?? {}).sort(([a, ta], [b, tb]) => Number(tb === 'Standard') - Number(ta === 'Standard') || (PLAN_LABEL[a] ?? a).localeCompare(PLAN_LABEL[b] ?? b));
  const d = s.posture_sources?.defender;
  return (
    <section className="card" aria-labelledby="plans-t">
      <div className="card-head">
        <h2 id="plans-t">Defender for Cloud plans</h2>
      </div>
      <div className="card-body stack-sm">
        {s.defender_plans ? (
          plans.length === 0 ? (
            <span className="muted">Defender returned no plans for this subscription.</span>
          ) : (
            <ul className="plan-list" aria-label="Defender plans">
              {plans.map(([name, tier]) =>
                tier === 'Standard' ? (
                  <li key={name}>
                    <IconCheck className="ico ico-ok" label="On" /> {PLAN_LABEL[name] ?? name}
                  </li>
                ) : (
                  <li key={name}>
                    <IconCross className="ico ico-crit" label="Off" /> {PLAN_LABEL[name] ?? name} <span className="muted small">{tier}</span>
                  </li>
                ),
              )}
            </ul>
          )
        ) : (
          <span className="muted">
            {d === 'forbidden'
              ? 'Not read: the identity’s roles do not allow it. Assign Security Reader to Olympos’s Azure identity on this subscription.'
              : d === 'failed'
                ? 'Not read: the last Defender read failed.'
                : s.posture_at
                  ? 'Not read on the last posture run.'
                  : 'Read on the first posture run.'}
          </span>
        )}
        <div className="note" role="note">
          Without a paid plan, Olympos&rsquo;s own rules still cover exposure, storage, Key Vault, AKS, databases and RBAC.
        </div>
      </div>
    </section>
  );
}

function apiServer(k: CloudAKS) {
  if (k.private_cluster) return <span>Private</span>;
  return (
    <>
      <Badge tone="warn">Public</Badge>
      {k.authorized_ip_ranges === 0 ? <div className="muted small">no authorized IP ranges</div> : <div className="muted small">{plural(k.authorized_ip_ranges, 'authorized IP range')}</div>}
    </>
  );
}

function access(k: CloudAKS) {
  const rbac = k.azure_rbac ? 'Azure RBAC' : k.rbac ? 'Kubernetes RBAC' : 'No RBAC';
  return (
    <>
      {rbac} ·{' '}
      {k.local_accounts ? <Badge tone="warn">local accounts on</Badge> : <span>local accounts off</span>}
    </>
  );
}

function OlymposCell({ k, canAdd }: { k: CloudAKS; canAdd: boolean }) {
  if (k.in_olympos) {
    return k.olympos_cluster ? (
      <Link to="/settings/clusters" search={{ cluster: k.olympos_cluster.id }} title={`Open ${k.olympos_cluster.name} in Settings › Clusters & agents`}>
        In Olympos · <span className="mono">{k.olympos_cluster.name}</span>
      </Link>
    ) : (
      <Badge tone="ok">In Olympos</Badge>
    );
  }
  return (
    <span className="inline-sm wrap-gap">
      <Badge tone="warn">Not in Olympos</Badge>
      {canAdd && (
        <Link to="/" search={{ add: true }} aria-label={`Add cluster ${k.name} to Olympos`}>
          Add cluster
        </Link>
      )}
    </span>
  );
}

const RUN_LABEL: Record<CloudInventoryRun['status'], [string, Tone]> = {
  running: ['Running', 'info'],
  ok: ['OK', 'ok'],
  partial: ['Partly collected', 'warn'],
  failed: ['Failed', 'crit'],
};

function OverviewTab({ s }: { s: CloudSubscription }) {
  const canAdd = useCan('admin_global');
  const aksColumns: Column<CloudAKS>[] = [
    {
      id: 'name',
      header: 'Cluster',
      sortValue: (k) => k.name,
      cell: (k) => (
        <>
          <span className="mono" title={k.resource_id}>
            {k.name}
          </span>
          <div className="muted small mono">{k.resource_group}</div>
        </>
      ),
    },
    {
      id: 'version',
      header: 'Version',
      sortValue: (k) => k.version,
      cell: (k) => (
        <span className="inline-sm wrap-gap">
          <span className="mono">{k.version}</span>
          {k.past_end_of_support && <Badge tone="crit">past end of support</Badge>}
        </span>
      ),
    },
    {
      id: 'pools',
      header: 'Node pools',
      sortValue: (k) => k.nodes,
      defaultDir: 'desc',
      cell: (k) => (
        <span title={k.pools.map((p) => `${p.name}: ${p.count} × ${p.vm_size} (${p.mode}, ${p.os_type})`).join('\n')}>
          {plural(k.pools.length, 'pool')} · {plural(k.nodes, 'node')}
        </span>
      ),
    },
    { id: 'api', header: 'API server', sortValue: (k) => (k.private_cluster ? 1 : k.authorized_ip_ranges > 0 ? 0.5 : 0), cell: apiServer },
    { id: 'access', header: 'Access', className: 'wrap', cell: access },
    { id: 'olympos', header: 'Olympos', sortValue: (k) => (k.in_olympos ? 1 : 0), cell: (k) => <OlymposCell k={k} canAdd={canAdd} /> },
  ];
  const runColumns: Column<CloudInventoryRun>[] = [
    { id: 'started', header: 'Started', cell: (r) => relDateTime(r.started_at) },
    { id: 'took', header: 'Took', className: 'mono', cell: (r) => (r.finished_at ? duration(between(r.started_at, r.finished_at)) : '—') },
    {
      id: 'status',
      header: 'Status',
      className: 'wrap',
      cell: (r) => {
        const [label, tone] = RUN_LABEL[r.status] ?? [r.status, 'mute'];
        return (
          <>
            <Badge tone={tone}>{label}</Badge>
            {r.error && <div className="muted small wrap">{r.error}</div>}
          </>
        );
      },
    },
    { id: 'resources', header: 'Resources', align: 'num', className: 'mono', cell: (r) => r.resources.toLocaleString('en-US') },
    {
      id: 'changes',
      header: 'Added · changed · removed',
      align: 'num',
      className: 'mono',
      cell: (r) => (
        <span title={`${r.added} added, ${r.changed} changed, ${r.removed} removed`}>
          +{r.added} · ~{r.changed} · −{r.removed}
        </span>
      ),
    },
  ];
  return (
    <>
      <PostureStats s={s} />
      <PostureSourceNotes s={s} />
      <section className="card" aria-labelledby="aks-t">
        <div className="card-head">
          <div>
            <h2 id="aks-t">AKS clusters</h2>
            <div className="desc">In Olympos when an enrolled cluster&rsquo;s nodes are in the AKS cluster&rsquo;s node resource group in this subscription.</div>
          </div>
        </div>
        <DataTable
          label="AKS clusters"
          what="AKS clusters"
          rows={s.aks}
          columns={aksColumns}
          rowKey={(k) => k.resource_id}
          initialSort={{ id: 'name', dir: 'asc' }}
          pageSize={false}
          empty={<EmptyState title="No AKS clusters">The last inventory found no AKS cluster in this subscription.</EmptyState>}
        />
      </section>
      <div className="cols-2">
        <ExposedCard s={s} />
        <DefenderPlansCard s={s} />
      </div>
      <div className="cols-2">
        <TopList title="Resources by type" id="types-t" items={s.types} empty="No resources in the last inventory." />
        <TopList title="By region" id="regions-t" items={s.locations} empty="No resources in the last inventory." />
      </div>
      <section className="card" aria-labelledby="runs-t">
        <div className="card-head">
          <div>
            <h2 id="runs-t">Recent inventory runs</h2>
            <div className="desc">Each run reads the whole subscription through Azure Resource Graph and stores what changed. Runs are kept 90 days.</div>
          </div>
        </div>
        <DataTable
          label="Recent inventory runs"
          what="inventory runs"
          rows={s.runs}
          columns={runColumns}
          rowKey={(r) => r.started_at}
          pageSize={false}
          empty={<EmptyState title="No inventory yet">The first inventory runs within minutes of the subscription being monitored.</EmptyState>}
        />
      </section>
    </>
  );
}

function TopList({ title, id, items, empty }: { title: string; id: string; items: { key: string; resources: number }[]; empty: string }) {
  const sorted = [...items].sort((a, b) => b.resources - a.resources || a.key.localeCompare(b.key));
  const top = sorted.slice(0, 10);
  const rest = sorted.slice(10).reduce((n, x) => n + x.resources, 0);
  return (
    <section className="card" aria-labelledby={id}>
      <div className="card-head">
        <h2 id={id}>{title}</h2>
      </div>
      <div className="card-body">
        {top.length === 0 ? (
          <span className="muted">{empty}</span>
        ) : (
          <ul className="top-list" aria-label={title}>
            {top.map((x) => (
              <li key={x.key}>
                <span className="mono">{x.key}</span>
                <span className="mono muted">{x.resources.toLocaleString('en-US')}</span>
              </li>
            ))}
            {rest > 0 && (
              <li>
                <span className="muted">{plural(sorted.length - top.length, 'other')}</span>
                <span className="mono muted">{rest.toLocaleString('en-US')}</span>
              </li>
            )}
          </ul>
        )}
      </div>
    </section>
  );
}

// ------------------------------------------------------------ Inventory

/** The page sizes the resources endpoint accepts. */
const INVENTORY_SIZES = [25, 50, 100];
const INVENTORY_SORTS = ['name', 'type', 'resource_group', 'location', 'first_seen'];
const DEFAULTS = { sort: 'name', dir: 'asc' as const, size: 50 };

/** Tags as text chips: the first four, then "+N" with the rest in the tooltip. */
function TagChips({ tags }: { tags: Record<string, string> }) {
  const all = Object.entries(tags ?? {}).sort(([a], [b]) => a.localeCompare(b));
  if (all.length === 0) return <span className="muted">—</span>;
  const shown = all.slice(0, 4);
  const more = all.slice(4);
  return (
    <span className="tag-chips">
      {shown.map(([k, v]) => (
        <Chip key={k}>{v ? `${k}: ${v}` : k}</Chip>
      ))}
      {more.length > 0 && (
        <span className="muted small" title={more.map(([k, v]) => (v ? `${k}: ${v}` : k)).join('\n')}>
          +{more.length}
        </span>
      )}
    </span>
  );
}

function InventoryTab({ s }: { s: CloudSubscription }) {
  const search = cloudSubscriptionRoute.useSearch();
  const set = useSetSearch();
  const t = useTableUrlState('', DEFAULTS);
  const size = INVENTORY_SIZES.includes(t.size) ? t.size : DEFAULTS.size;
  const sort = INVENTORY_SORTS.includes(t.sort) ? t.sort : DEFAULTS.sort;
  const deleted = !!search.deleted;
  const params = {
    q: search.q,
    type: search.type,
    resource_group: search.resource_group,
    location: search.location,
    deleted: deleted ? true : undefined,
    sort,
    dir: t.dir,
    page: t.page + 1,
    per_page: size,
  };
  const q = useQuery({
    queryKey: [...cloudSubscriptionKey(s.subscription_id), 'resources', params],
    queryFn: ({ signal }) => api.get<CloudResourcePage>(`/clouds/azure/subscriptions/${encodeURIComponent(s.subscription_id)}/resources`, params, signal),
    placeholderData: keepPreviousData,
  });
  const filtered = !!(search.q || search.type || search.resource_group || search.location);
  const columns: Column<CloudResource>[] = [
    {
      id: 'name',
      header: 'Name',
      sortValue: (r) => r.name,
      className: 'wrap',
      cell: (r) => (
        <>
          <span className="mono" title={r.id}>
            {r.name}
          </span>
          {(r.kind || r.sku) && <div className="muted small">{[r.kind, r.sku].filter(Boolean).join(' · ')}</div>}
        </>
      ),
    },
    { id: 'type', header: 'Type', sortValue: (r) => r.type, className: 'mono wrap', cell: (r) => r.type },
    { id: 'resource_group', header: 'Resource group', sortValue: (r) => r.resource_group, className: 'mono', cell: (r) => r.resource_group },
    { id: 'location', header: 'Location', sortValue: (r) => r.location, className: 'mono', cell: (r) => r.location || '—' },
    { id: 'tags', header: 'Tags', className: 'wrap', cell: (r) => <TagChips tags={r.tags} /> },
    { id: 'first_seen', header: 'First seen', sortValue: (r) => r.first_seen, defaultDir: 'desc', className: 'mono', cell: (r) => date(r.first_seen) },
    { id: 'deleted_at', header: 'Deleted', hidden: !deleted, className: 'mono', cell: (r) => date(r.deleted_at) },
  ];
  const d = q.data;
  return (
    <section className="card">
      <div className="dt-bar">
        <UrlFilterInput value={search.q ?? ''} onChange={(v) => set({ q: v || undefined, page: undefined })} placeholder="Filter by name, resource group or ID" label="Filter resources" width={260} />
        <Select
          size="sm"
          inline
          prefix="Type"
          aria-label="Type"
          className={search.type ? 'act' : undefined}
          value={search.type ?? ''}
          options={[{ value: '', label: 'any' }, ...[...s.types].sort((a, b) => a.key.localeCompare(b.key)).map((x) => ({ value: x.key, label: x.key }))]}
          onChange={(v) => set({ type: v || undefined, page: undefined })}
        />
        <UrlFilterInput value={search.resource_group ?? ''} onChange={(v) => set({ resource_group: v || undefined, page: undefined })} placeholder="Resource group" label="Resource group" width={180} />
        <Select
          size="sm"
          inline
          prefix="Location"
          aria-label="Location"
          className={search.location ? 'act' : undefined}
          value={search.location ?? ''}
          options={[{ value: '', label: 'any' }, ...[...s.locations].sort((a, b) => a.key.localeCompare(b.key)).map((x) => ({ value: x.key, label: x.key }))]}
          onChange={(v) => set({ location: v || undefined, page: undefined })}
        />
        <button type="button" className="pill" aria-pressed={deleted} onClick={() => set({ deleted: deleted ? undefined : true, page: undefined })}>
          Deleted · last 90 days
        </button>
      </div>
      <DataTable
        label={deleted ? 'Deleted resources' : 'Resources'}
        what={deleted ? 'deleted resources' : 'resources'}
        rows={d?.items}
        total={d?.total}
        filtered={filtered}
        loading={q.isPending}
        error={q.isError && !d ? q.error : undefined}
        onRetry={() => void q.refetch()}
        columns={columns}
        rowKey={(r) => r.id}
        sort={{ id: sort, dir: t.dir }}
        onSortChange={t.setSort}
        page={t.page}
        onPageChange={t.setPage}
        size={size}
        onSizeChange={t.setSize}
        pageSizes={INVENTORY_SIZES}
        empty={
          deleted ? (
            <EmptyState title="No deleted resources">No resource of this subscription was deleted in the last 90 days.</EmptyState>
          ) : (
            <EmptyState title="No resources yet">The inventory has not read this subscription yet, or it holds no resources.</EmptyState>
          )
        }
        noMatch={<EmptyState title="No resource matches">Clear the filter or choose any.</EmptyState>}
      />
      <div className="card-foot">
        From the last inventory through Azure Resource Graph: ID, type, name, resource group, location, kind, SKU and tags. Nothing else is read or stored. A resource is marked deleted only by a run that read the whole subscription.
      </div>
    </section>
  );
}
