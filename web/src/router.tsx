import { createRootRoute, createRoute, createRouter, Outlet, redirect } from '@tanstack/react-router';
import { AppLayout } from './shell/AppLayout';
import { NotFoundPage } from './shell/NotFound';
import { LoginPage } from './pages/Login';
import { SetupPage } from './pages/Setup';
import { AccountPage } from './pages/Account';
import { UsersPage } from './pages/settings/Users';
import { DashboardPage } from './pages/Dashboard';
import { BackupsPage } from './pages/Backups';
import { RestoreTestsPage } from './pages/RestoreTests';
import type { RestoreTestStatus } from './api/types';
import { BackupWizardPage } from './pages/BackupWizard';
import { VaultsIndex } from './pages/vaults/VaultsIndex';
import { VaultPage } from './pages/vaults/VaultPage';
import { SecretPage } from './pages/vaults/SecretPage';
import { ApprovalsPage } from './pages/Approvals';
import { ApproveRequestPage } from './pages/ApproveRequest';
import { AuditPage } from './pages/Audit';
import { ActivityPage } from './pages/Activity';
import { SecurityPage } from './pages/Security';
import { KyvernoPolicyPage } from './pages/KyvernoPolicy';
import { NetpolNamespacePage } from './pages/NetpolNamespace';
import { RuntimeIncidentPage } from './pages/RuntimeIncident';
import { RuntimeSensorsPage } from './pages/RuntimeSensors';
import { MonitoringPage } from './pages/monitoring/MonitoringPage';
import { DashboardPage as MetricsDashboardPage } from './pages/monitoring/metrics/DashboardPage';
import { ExplorePage } from './pages/monitoring/metrics/ExplorePage';
import { WarRoomPage } from './pages/warroom/WarRoomPage';
import { DisplayPage } from './pages/display/DisplayPage';
import { ScenarioEditorPage } from './pages/monitoring/ScenarioEditor';
import { ReportsPage } from './pages/reports/ReportsPage';
import { ReportEditorPage } from './pages/reports/ReportEditor';
import { ReportViewPage } from './pages/reports/ReportView';
import { SettingsAccessPage } from './pages/settings/Access';
import { SettingsNotificationsPage } from './pages/settings/Notifications';
import { DestinationsPage } from './pages/settings/Destinations';
import { RegistriesPage } from './pages/settings/Registries';
import { ClustersSettingsPage } from './pages/settings/Clusters';
import { SyntheticSettingsPage } from './pages/settings/Synthetic';
import { EmailSettingsPage } from './pages/settings/Email';
import { RestoreRunnersPage } from './pages/settings/RestoreRunners';
import { QueuesSettingsPage } from './pages/settings/Queues';
import { QueuesOverviewPage } from './pages/queues/QueuesOverview';
import { QueueClusterPage } from './pages/queues/QueueClusterPage';
import { CloudsOverviewPage } from './pages/clouds/CloudsOverview';
import { CloudSubscriptionPage } from './pages/clouds/SubscriptionPage';
import { CloudsSettingsPage } from './pages/settings/Clouds';
import { QUEUE_RANGES } from './ui/queues';

const str = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : typeof v === 'number' ? String(v) : undefined);
/** A positive integer, kept a number: as a string the router writes it to the URL quoted (page="2"). */
const int = (v: unknown): number | undefined => {
  const n = typeof v === 'number' ? v : typeof v === 'string' && v !== '' ? Number(v) : NaN;
  return Number.isInteger(n) && n > 0 ? n : undefined;
};
/** Search params are always optional, so links never need to pass them. */
function opt<T extends Record<string, unknown>>(fn: (s: Record<string, unknown>) => T): (s: Record<string, unknown>) => Partial<T> {
  return fn;
}
function pick<T extends string>(v: unknown, allowed: readonly T[]): T | undefined {
  return allowed.includes(v as T) ? (v as T) : undefined;
}

const rootRoute = createRootRoute({ component: () => <Outlet />, notFoundComponent: NotFoundPage });

export const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  validateSearch: opt((s) => ({ error: str(s.error), return_to: str(s.return_to) })),
  component: LoginPage,
});

/** The page behind a one-time setup or reset link of local accounts (the token is in the fragment). */
export const setupRoute = createRoute({ getParentRoute: () => rootRoute, path: '/setup', component: SetupPage });

const appRoute = createRoute({ getParentRoute: () => rootRoute, id: 'app', component: AppLayout });

/** The war room (v0.11, SPEC §23.7): full screen, without the navigation; a signed-in user's session and scope. */
export const warRoomRoute = createRoute({ getParentRoute: () => rootRoute, path: '/war-room', component: WarRoomPage });
/** A paired screen (SPEC §23.8): no session, no shell; its own token in a cookie the page never sees. */
export const displayRoute = createRoute({ getParentRoute: () => rootRoute, path: '/display', component: DisplayPage });

export const dashboardRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/',
  validateSearch: opt((s) => ({
    q: str(s.q),
    filter: pick(s.filter, ['eol', 'skew', 'offline'] as const),
    provider: str(s.provider),
    version: str(s.version),
    add: s.add === true || s.add === '1' || s.add === 1 ? true : undefined,
  })),
  component: DashboardPage,
});

export const BACKUP_TABS = ['candidates', 'jobs', 'runs'] as const;
export const backupsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/backups',
  validateSearch: opt((s) => ({ tab: pick(s.tab, BACKUP_TABS), cluster: str(s.cluster), self: s.self === true || s.self === 1 || s.self === '1' ? true : undefined, tls: s.tls === true || s.tls === 1 || s.tls === '1' ? true : undefined })),
  component: BackupsPage,
});

export const RESTORE_TEST_STATUSES = ['queued', 'starting', 'running', 'succeeded', 'failed', 'missed', 'cancelled'] as const satisfies readonly RestoreTestStatus[];
export const restoreTestsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/backups/restore-tests',
  validateSearch: opt((s) => ({ job: str(s.job), run: str(s.run), status: pick(s.status, RESTORE_TEST_STATUSES) })),
  component: RestoreTestsPage,
});

export const backupWizardRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/backups/new',
  validateSearch: opt((s) => ({ target: str(s.target), job: str(s.job) })),
  component: BackupWizardPage,
});

/** Quick filters of the vaults index: needs attention, has waiting requests (env=production is the third). */
export const VAULT_ATTENTION = ['needs', 'waiting'] as const;
export const vaultsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/vaults',
  validateSearch: opt((s) => ({ vault: str(s.vault), mount: str(s.mount), path: str(s.path), cluster: str(s.cluster), q: str(s.q), env: pick(s.env, ['production'] as const), attention: pick(s.attention, VAULT_ATTENTION) })),
  // vault, mount and path (cluster is ignored) belong to the old two-pane page: those links open the new screens.
  beforeLoad: ({ search }) => {
    const { vault, mount, path } = search as { vault?: string; mount?: string; path?: string }; // beforeLoad types search as {}
    if (!vault) return;
    if (mount && path) throw redirect({ to: '/vaults/$vaultId/secret', params: { vaultId: vault }, search: { mount, path }, replace: true });
    throw redirect({ to: '/vaults/$vaultId', params: { vaultId: vault }, replace: true });
  },
  component: VaultsIndex,
});

/** The sections of one vault; without tab a configured vault opens on secrets, any other on connection. */
/** A vault's tabs; metrics shows only where its cluster has a Prometheus Olympos reads (v0.11). */
export const VAULT_TABS = ['secrets', 'requests', 'connection', 'metrics'] as const;
/** GET /vaults/{id}/secrets: status filter and sort columns (docs/openapi.yaml). */
export const SECRET_STATUSES = ['waiting', 'drift', 'never_changed'] as const;
export const SECRET_SORTS = ['path', 'keys', 'version', 'changed', 'written_by', 'status'] as const;
/** One vault (docs/design/vaults-v2-browse.html): tab, plus the secrets list params, named as the API names them. */
export const vaultRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/vaults/$vaultId',
  validateSearch: opt((s) => ({
    tab: pick(s.tab, VAULT_TABS),
    q: str(s.q),
    mount: str(s.mount),
    folder: str(s.folder),
    status: pick(s.status, SECRET_STATUSES),
    changed_after: str(s.changed_after),
    changed_before: str(s.changed_before),
    sort: pick(s.sort, SECRET_SORTS),
    order: pick(s.order, ['asc', 'desc'] as const),
    page: int(s.page),
    per_page: int(s.per_page),
  })),
  component: VaultPage,
});

/** The keys table of a secret: Changed presets and the Written by values that are not a person. */
export const KEY_CHANGED = ['last', '7d', '30d', '90d', '180d'] as const;
export const VERSION_STATES = ['kept', 'soft_deleted', 'destroyed'] as const;
/**
 * One secret (docs/design/vaults-v2-secret.html): mount and path, or mount and new=1 for the draft of a new secret.
 * The keys table keeps its state under k_, the versions table under v_ (filters, sort, page and per_page).
 */
export const secretRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/vaults/$vaultId/secret',
  validateSearch: opt((s) => ({
    mount: str(s.mount),
    path: str(s.path),
    new: s.new === true || s.new === 1 || s.new === '1' ? ('1' as const) : undefined,
    k_q: str(s.k_q),
    k_changed: pick(s.k_changed, KEY_CHANGED),
    k_version: str(s.k_version),
    k_by: str(s.k_by),
    k_sort: pick(s.k_sort, ['key', 'version', 'changed', 'request'] as const),
    k_order: pick(s.k_order, ['asc', 'desc'] as const),
    k_page: int(s.k_page),
    k_per_page: int(s.k_per_page),
    v_q: str(s.v_q),
    v_by: str(s.v_by),
    v_state: pick(s.v_state, VERSION_STATES),
    v_sort: pick(s.v_sort, ['version', 'written', 'request', 'writer', 'keys_changed', 'state'] as const),
    v_order: pick(s.v_order, ['asc', 'desc'] as const),
    v_page: int(s.v_page),
    v_per_page: int(s.v_per_page),
  })),
  component: SecretPage,
});

export const APPROVAL_VIEWS = ['waiting', 'mine', 'all'] as const;
export const approvalsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/approvals',
  // cr: an old link to a change request, which opens /approvals/$crId instead; restore: the restore request shown
  validateSearch: opt((s) => ({ view: pick(s.view, APPROVAL_VIEWS), cr: str(s.cr), restore: str(s.restore) })),
  component: ApprovalsPage,
});

/** One change request (docs/design/vaults-v2-approve.html), the page notifications link to. */
export const approveRoute = createRoute({ getParentRoute: () => appRoute, path: '/approvals/$crId', component: ApproveRequestPage });

export const auditRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/audit',
  validateSearch: opt((s) => ({ cluster: str(s.cluster), run: str(s.run) })),
  component: AuditPage,
});

export const activityRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/activity',
  validateSearch: opt((s) => ({ q: str(s.q), group: str(s.group) })),
  component: ActivityPage,
});

export const SECURITY_TABS = ['images', 'kyverno', 'netpol', 'sensitive', 'secrets', 'runtime'] as const;
export const securityRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/security',
  validateSearch: opt((s) => ({ tab: pick(s.tab, SECURITY_TABS), digest: str(s.digest), cluster: str(s.cluster) })),
  component: SecurityPage,
});

export const kyvernoPolicyRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/security/kyverno',
  validateSearch: opt((s) => ({ cluster: str(s.cluster), kind: str(s.kind), namespace: str(s.namespace), name: str(s.name), from: str(s.from) })),
  component: KyvernoPolicyPage,
});

export const runtimeIncidentRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/security/runtime/incidents/$id',
  component: RuntimeIncidentPage,
});

export const runtimeSensorsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/security/runtime/sensors',
  validateSearch: opt((s) => ({ cluster: str(s.cluster) })),
  component: RuntimeSensorsPage,
});

export const netpolNamespaceRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/security/netpol',
  validateSearch: opt((s) => ({ cluster: str(s.cluster), namespace: str(s.namespace), policy: str(s.policy), from: str(s.from) })),
  component: NetpolNamespacePage,
});

/** Matrix filter pills of Monitoring › Synthetic. */
export const MONITORING_STATUS = ['failing', 'degraded', 'paused'] as const;
export const monitoringRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/monitoring',
  // tab: one of MONITORING_TABS (pages/monitoring/tabs.ts); scenario: its detail; run: the run dialog; display: a
  // display's editor (Displays tab; "new" for a new one)
  validateSearch: opt((s) => ({ tab: str(s.tab), status: pick(s.status, MONITORING_STATUS), q: str(s.q), scenario: str(s.scenario), run: str(s.run), display: str(s.display) })),
  component: MonitoringPage,
});

/**
 * A built-in Metrics dashboard (v0.11, SPEC §23.5): cluster, from, to, and each variable as var-<name> (repeated
 * for several values). Unknown keys are dropped.
 */
export const metricsDashboardRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/monitoring/metrics/$id',
  validateSearch: (s: Record<string, unknown>) => {
    const out: Record<string, string | string[] | undefined> = { cluster: str(s.cluster), from: str(s.from), to: str(s.to) };
    for (const [k, v] of Object.entries(s)) {
      if (!/^var-[a-z][a-z0-9_]{0,31}$/.test(k)) continue;
      if (Array.isArray(v)) out[k] = v.filter((x): x is string => typeof x === 'string' && x !== '').slice(0, 100);
      else out[k] = str(v);
    }
    return out as { cluster?: string; from?: string; to?: string } & Record<string, string | string[] | undefined>;
  },
  component: MetricsDashboardPage,
});

/** Explore (v0.11, SPEC §23.6): cluster, the query (q), range, step, view; run re-runs the same query. */
export const metricsExploreRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/monitoring/metrics/explore',
  validateSearch: opt((s) => ({ cluster: str(s.cluster), q: str(s.q), from: str(s.from), step: str(s.step), view: pick(s.view, ['table'] as const), run: str(s.run) })),
  component: ExplorePage,
});

export const monitoringEditorRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/monitoring/editor',
  // scenario: the one being edited (none: a new scenario); cluster: the test-run cluster
  validateSearch: opt((s) => ({ scenario: str(s.scenario), cluster: str(s.cluster) })),
  component: ScenarioEditorPage,
});

/** Queues (v0.9, SPEC §21, docs/design/queues-overview.html): the NATS clusters, filters and table state in the URL. */
export const QUEUE_HEALTHS = ['healthy', 'degraded', 'down', 'unknown'] as const;
const tableSearch = (s: Record<string, unknown>, prefix = '') => ({
  [`${prefix}sort`]: str(s[`${prefix}sort`]),
  [`${prefix}order`]: pick(s[`${prefix}order`], ['asc', 'desc'] as const),
  [`${prefix}page`]: int(s[`${prefix}page`]),
  [`${prefix}per_page`]: int(s[`${prefix}per_page`]),
});
export const queuesRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/queues',
  validateSearch: opt((s) => ({ q: str(s.q), env: str(s.env), health: pick(s.health, QUEUE_HEALTHS), ...tableSearch(s) }) as { q?: string; env?: string; health?: (typeof QUEUE_HEALTHS)[number]; sort?: string; order?: 'asc' | 'desc'; page?: number; per_page?: number }),
  component: QueuesOverviewPage,
});

/** The tabs of a NATS cluster (docs/design/queues-cluster.html). */
export const QUEUE_TABS = ['overview', 'streams', 'consumers', 'connections', 'subjects', 'accounts', 'alerts', 'metrics'] as const;
export type QueueTab = (typeof QUEUE_TABS)[number];
export const QUEUE_QUICK = ['near_limit', 'behind', 'r1', 'follower'] as const;
/**
 * One NATS cluster. tab and range; the tables' filters (q, account, kind, storage, quick, server, state, stream) and
 * state (sort, order, page, per_page); on the stream page (tab streams with stream and account) the consumers table
 * keeps its own under c_ and consumer names the consumer on the chart.
 */
export const queueClusterRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/queues/$id',
  validateSearch: opt(
    (s) =>
      ({
        tab: pick(s.tab, QUEUE_TABS),
        range: pick(s.range, QUEUE_RANGES),
        q: str(s.q),
        account: str(s.account),
        kind: str(s.kind),
        storage: str(s.storage),
        quick: pick(s.quick, QUEUE_QUICK),
        server: str(s.server),
        state: str(s.state),
        stream: str(s.stream),
        consumer: str(s.consumer),
        c_q: str(s.c_q),
        c_kind: str(s.c_kind),
        ...tableSearch(s),
        ...tableSearch(s, 'c_'),
      }) as {
        tab?: QueueTab;
        range?: (typeof QUEUE_RANGES)[number];
        q?: string;
        account?: string;
        kind?: string;
        storage?: string;
        quick?: (typeof QUEUE_QUICK)[number];
        server?: string;
        state?: string;
        stream?: string;
        consumer?: string;
        c_q?: string;
        c_kind?: string;
        sort?: string;
        order?: 'asc' | 'desc';
        page?: number;
        per_page?: number;
        c_sort?: string;
        c_order?: 'asc' | 'desc';
        c_page?: number;
        c_per_page?: number;
      },
  ),
  component: QueueClusterPage,
});

/** Clouds (v0.10, SPEC §22.7, docs/design/clouds-overview.html): the Azure subscriptions, filters and table state in the URL. */
export const CLOUD_ATTENTION = ['aks_not_in_olympos', 'missing_role', 'partly_collected', 'collection_failed', 'forecast_over_budget'] as const;
/** The overview's posture source filter: Defender read, or Olympos rules only (C2). */
export const CLOUD_POSTURE_FILTERS = ['defender', 'olympos'] as const;
export const cloudsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/clouds',
  validateSearch: opt(
    (s) =>
      ({ q: str(s.q), env: str(s.env), attention: pick(s.attention, CLOUD_ATTENTION), posture: pick(s.posture, CLOUD_POSTURE_FILTERS), ...tableSearch(s) }) as {
        q?: string;
        env?: string;
        attention?: (typeof CLOUD_ATTENTION)[number];
        posture?: (typeof CLOUD_POSTURE_FILTERS)[number];
        sort?: string;
        order?: 'asc' | 'desc';
        page?: number;
        per_page?: number;
      },
  ),
  component: CloudsOverviewPage,
});

/** The tabs of a subscription. The events cloud.finding_new and cloud.risky_change link to ?tab=security and
 * ?tab=changes; the cost events to ?tab=cost. */
export const CLOUD_SUBSCRIPTION_TABS = ['overview', 'security', 'cost', 'inventory', 'changes'] as const;
export type CloudSubscriptionTab = (typeof CLOUD_SUBSCRIPTION_TABS)[number];
/** The Security tab's filters (GET …/findings). */
export const CLOUD_FINDING_SEVERITIES = ['high', 'medium', 'low'] as const;
export const CLOUD_FINDING_SOURCES = ['olympos', 'defender', 'policy', 'advisor'] as const;
export const CLOUD_FINDING_STATES = ['new', 'open', 'accepted', 'resolved'] as const;
export const CLOUD_FINDING_QUICK = ['exposed', 'rbac'] as const;
/** The Changes tab's filters (GET …/changes). */
export const CLOUD_CHANGE_KINDS = ['nsg_rule', 'role_assignment', 'public_access', 'key_vault_access', 'lock_deleted', 'diagnostic_deleted'] as const;
/** The Cost tab's view and grouping (GET …/cost); actual and service are the defaults and stay out of the URL. */
export const CLOUD_COST_VIEWS = ['actual', 'amortized'] as const;
export const CLOUD_COST_GROUPS = ['service', 'resource_group', 'aks'] as const;
/** One Azure subscription (docs/design/clouds-subscription.html, clouds-security.html, clouds-cost.html): tab; the
 * filters, sort and page of the Security, Cost, Inventory and Changes tabs (a tab link drops the others' params). */
export const cloudSubscriptionRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/clouds/azure/$subscriptionId',
  validateSearch: opt(
    (s) =>
      ({
        tab: pick(s.tab, CLOUD_SUBSCRIPTION_TABS),
        q: str(s.q),
        type: str(s.type),
        resource_group: str(s.resource_group),
        location: str(s.location),
        deleted: s.deleted === true || s.deleted === 'true' || s.deleted === 1 || s.deleted === '1' ? true : undefined,
        severity: pick(s.severity, CLOUD_FINDING_SEVERITIES),
        source: pick(s.source, CLOUD_FINDING_SOURCES),
        state: pick(s.state, CLOUD_FINDING_STATES),
        quick: pick(s.quick, CLOUD_FINDING_QUICK),
        kind: pick(s.kind, CLOUD_CHANGE_KINDS),
        days: ((d) => (d !== undefined && d <= 90 ? d : undefined))(int(s.days)),
        view: pick(s.view, CLOUD_COST_VIEWS),
        group: pick(s.group, CLOUD_COST_GROUPS),
        ...tableSearch(s),
      }) as {
        tab?: CloudSubscriptionTab;
        q?: string;
        type?: string;
        resource_group?: string;
        location?: string;
        deleted?: true;
        severity?: (typeof CLOUD_FINDING_SEVERITIES)[number];
        source?: (typeof CLOUD_FINDING_SOURCES)[number];
        state?: (typeof CLOUD_FINDING_STATES)[number];
        quick?: (typeof CLOUD_FINDING_QUICK)[number];
        kind?: (typeof CLOUD_CHANGE_KINDS)[number];
        days?: number;
        view?: (typeof CLOUD_COST_VIEWS)[number];
        group?: (typeof CLOUD_COST_GROUPS)[number];
        sort?: string;
        order?: 'asc' | 'desc';
        page?: number;
        per_page?: number;
      },
  ),
  component: CloudSubscriptionPage,
});

/** Reports (docs/design/reports-list.html): Schedules and Archive. definition filters the archive to one definition's runs
 * (the link of report.scope_refused); run marks one run in it (the link of report.archive_failed). */
export const REPORT_TABS = ['schedules', 'archive'] as const;
export const reportsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/reports',
  validateSearch: opt((s) => ({ tab: pick(s.tab, REPORT_TABS), definition: str(s.definition), run: str(s.run) })),
  component: ReportsPage,
});

export const reportEditorRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/reports/editor',
  // definition: the one being edited (none: a new report)
  validateSearch: opt((s) => ({ definition: str(s.definition) })),
  component: ReportEditorPage,
});

/** An archived report, rendered from its verified archive only. */
export const reportViewRoute = createRoute({ getParentRoute: () => appRoute, path: '/reports/runs/$id', component: ReportViewPage });

export const settingsRoute = createRoute({ getParentRoute: () => appRoute, path: '/settings', component: SettingsAccessPage });
export const usersRoute = createRoute({ getParentRoute: () => appRoute, path: '/settings/users', component: UsersPage });
export const accountRoute = createRoute({ getParentRoute: () => appRoute, path: '/account', component: AccountPage });
export const notificationsRoute = createRoute({ getParentRoute: () => appRoute, path: '/settings/notifications', component: SettingsNotificationsPage });
export const restoreRunnersRoute = createRoute({ getParentRoute: () => appRoute, path: '/settings/restore-runners', component: RestoreRunnersPage });
export const emailSettingsRoute = createRoute({ getParentRoute: () => appRoute, path: '/settings/email', component: EmailSettingsPage });
export const destinationsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/settings/destinations',
  validateSearch: opt((s) => ({ id: str(s.id) })),
  component: DestinationsPage,
});
export const registriesRoute = createRoute({ getParentRoute: () => appRoute, path: '/settings/registries', component: RegistriesPage });
export const clustersSettingsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/settings/clusters',
  validateSearch: opt((s) => ({ cluster: str(s.cluster) })),
  component: ClustersSettingsPage,
});
export const queuesSettingsRoute = createRoute({ getParentRoute: () => appRoute, path: '/settings/queues', component: QueuesSettingsPage });
export const cloudsSettingsRoute = createRoute({ getParentRoute: () => appRoute, path: '/settings/clouds', component: CloudsSettingsPage });

export const syntheticSettingsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/settings/synthetic',
  validateSearch: opt((s) => ({ credential: str(s.credential) })),
  component: SyntheticSettingsPage,
});

export const routeTree = rootRoute.addChildren([
  loginRoute,
  setupRoute,
  warRoomRoute,
  displayRoute,
  appRoute.addChildren([
    dashboardRoute,
    backupsRoute,
    restoreTestsRoute,
    backupWizardRoute,
    vaultsRoute,
    vaultRoute,
    secretRoute,
    approvalsRoute,
    approveRoute,
    auditRoute,
    activityRoute,
    securityRoute,
    kyvernoPolicyRoute,
    netpolNamespaceRoute,
    runtimeIncidentRoute,
    runtimeSensorsRoute,
    monitoringRoute,
    metricsExploreRoute,
    metricsDashboardRoute,
    monitoringEditorRoute,
    queuesRoute,
    queueClusterRoute,
    cloudsRoute,
    cloudSubscriptionRoute,
    reportsRoute,
    reportEditorRoute,
    reportViewRoute,
    settingsRoute,
    usersRoute,
    accountRoute,
    notificationsRoute,
    emailSettingsRoute,
    destinationsRoute,
    registriesRoute,
    clustersSettingsRoute,
    queuesSettingsRoute,
    cloudsSettingsRoute,
    syntheticSettingsRoute,
    restoreRunnersRoute,
  ]),
]);

export const router = createRouter({ routeTree, defaultPreload: false, scrollRestoration: true });

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router;
  }
}
