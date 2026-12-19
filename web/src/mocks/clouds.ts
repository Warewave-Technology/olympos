// DEV-ONLY fixtures and handlers for Clouds (docs/design/clouds-*.html, settings-clouds.html, SPEC §22): a connected
// tenant with three monitored subscriptions and one that is not, one AKS cluster in Olympos and one not (past its
// end of support, public API server), and a write-capable role so the banner shows.
// Start disconnected: localStorage.setItem('olympos.mock.cloudsOff', '1').
import type {
  CloudAKS,
  CloudConnection,
  CloudConnectionSubscription,
  CloudIdentityKind,
  CloudInventoryRun,
  CloudResource,
  CloudRoles,
  CloudSettings,
  CloudSubscription,
  CloudSubscriptionRow,
  CloudWriteRole,
  Environment,
} from '../api/types';
import * as db from './db';
import type { MockReq, MockRes } from './handlers';

type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;
const at = (ms: number) => new Date(Date.now() - ms).toISOString();
const MIN = 60_000;
const notFound: MockRes = { status: 404, body: { error: 'not found' } };
const forbidden: MockRes = { status: 403, body: { error: 'Settings › Clouds needs admin with scope all' } };
const invalid = (error: string, fields: Record<string, string>): MockRes => ({ status: 422, body: { error, fields } });
const isGUID = (s: unknown) => typeof s === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);

/** The server's own client IDs (Key Vault, Blob, sign-in): refused for Clouds (SPEC §22.2). */
export const SERVER_CLIENT_ID = '5d0c7a11-2f4e-4b8a-9c3d-0e6f1a2b3c4d';
export const TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47';

export const SUB_PROD = '8f21a3b0-5c7e-4d19-9a62-1e7b3d40c04a';
export const SUB_STAGING = 'c3d5e7f9-0a1b-4c2d-8e3f-5a6b7c8d1b9f';
export const SUB_LEGACY = 'e8a2f4c6-1d3e-4f5a-b6c7-d8e9f0a109cc';
export const SUB_SANDBOX = '4b6d8f0a-2c4e-4a6b-8d0f-1a3c5e7a9b2d';

function env(tags: Record<string, string>): Environment {
  const v = Object.entries(tags).find(([k]) => k.toLowerCase() === 'env')?.[1]?.toLowerCase() ?? '';
  if (!v) return { label: 'No env', tone: 'production', treated_as_production: true };
  if (v === 'prod' || v === 'production') return { label: 'Production', tone: 'production', treated_as_production: true };
  if (v === 'staging' || v === 'stg') return { label: 'Staging', tone: 'staging', treated_as_production: false };
  return { label: v[0].toUpperCase() + v.slice(1), tone: 'other', treated_as_production: false };
}

const ALL: CloudRoles = { reader: true, security_reader: true, cost_management_reader: true };
const READER_ONLY: CloudRoles = { reader: true, security_reader: false, cost_management_reader: false };

const CONTRIBUTOR: CloudWriteRole = {
  role: 'Contributor',
  role_definition_id: '/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c',
  scope: `/subscriptions/${SUB_LEGACY}/resourceGroups/rg-legacy-ops`,
  actions: ['*'],
};

function pool(name: string, count: number, mode: string, vm: string, version: string) {
  return { name, count, mode, vm_size: vm, os_type: 'Linux', version };
}

function aks(sub: string, o: Partial<CloudAKS> & Pick<CloudAKS, 'name' | 'resource_group' | 'version'>): CloudAKS {
  const pools = o.pools ?? [pool('system', 3, 'System', 'Standard_D4s_v5', o.version)];
  return {
    resource_id: `/subscriptions/${sub}/resourceGroups/${o.resource_group}/providers/Microsoft.ContainerService/managedClusters/${o.name}`,
    location: 'westeurope',
    support_plan: 'KubernetesOfficial',
    node_resource_group: `MC_${o.resource_group}_${o.name}_westeurope`,
    nodes: pools.reduce((n, p) => n + p.count, 0),
    private_cluster: true,
    public_network_access: 'Disabled',
    authorized_ip_ranges: 0,
    rbac: true,
    azure_rbac: true,
    local_accounts: false,
    network_policy: 'calico',
    network_plugin: 'azure',
    upgrade_channel: 'patch',
    in_olympos: false,
    past_end_of_support: false,
    ...o,
    pools,
  };
}

const TYPES: [string, string][] = [
  ['microsoft.storage/storageaccounts', 'st'],
  ['microsoft.network/virtualnetworks', 'vnet-'],
  ['microsoft.network/networksecuritygroups', 'nsg-'],
  ['microsoft.network/publicipaddresses', 'pip-'],
  ['microsoft.compute/disks', 'disk-'],
  ['microsoft.keyvault/vaults', 'kv-'],
  ['microsoft.dbforpostgresql/flexibleservers', 'psql-'],
  ['microsoft.insights/components', 'appi-'],
];

function resources(sub: string, count: number, locations: string[], rgs: string[], extra: CloudResource[] = []): CloudResource[] {
  const out: CloudResource[] = [];
  for (let i = 0; i < count; i++) {
    const [type, prefix] = TYPES[i % TYPES.length];
    const rg = rgs[i % rgs.length];
    const name = `${prefix}${rg.replace(/^rg-/, '')}-${String(i).padStart(3, '0')}`;
    out.push({
      id: `/subscriptions/${sub}/resourceGroups/${rg}/providers/${type}/${name}`,
      name,
      type,
      resource_group: rg,
      location: locations[i % locations.length],
      kind: type.endsWith('storageaccounts') ? 'StorageV2' : '',
      sku: type.endsWith('storageaccounts') ? 'Standard_LRS' : type.endsWith('disks') ? 'Premium_LRS' : '',
      tags: i % 3 === 0 ? { env: 'prod', owner: 'platform', 'cost-center': '4711', team: 'core', app: `app-${i % 5}` } : i % 3 === 1 ? { owner: 'data' } : {},
      first_seen: at((count - i) * 6 * 60 * MIN),
    });
  }
  return [...out, ...extra];
}

interface Fixture {
  sub: CloudConnectionSubscription;
  tags: Record<string, string>;
  status: 'ok' | 'partial' | 'failed' | '';
  error?: string;
  aks: CloudAKS[];
  resources: CloudResource[];
  runs: CloudInventoryRun[];
}

function runs(n: number, last: CloudInventoryRun['status'], error?: string): CloudInventoryRun[] {
  return Array.from({ length: 5 }, (_, i) => {
    const started = (i * 15 + 6) * MIN;
    const status = i === 0 ? last : 'ok';
    return {
      started_at: at(started),
      finished_at: status === 'running' ? undefined : at(started - 42_000),
      status,
      error: i === 0 ? error : undefined,
      resources: n,
      added: i === 2 ? 3 : 0,
      changed: i % 2,
      removed: i === 3 ? 1 : 0,
    };
  });
}

function build(): Fixture[] {
  const prodCluster = db.clusters.find((c) => c.name === 'prod-aks-weu-01');
  const prodAks = aks(SUB_PROD, {
    name: 'aks-prod-weu-01',
    resource_group: 'rg-aks-prod',
    version: '1.31.4',
    pools: [pool('system', 3, 'System', 'Standard_D4s_v5', '1.31.4'), pool('apps', 8, 'User', 'Standard_D8s_v5', '1.31.4'), pool('spot', 3, 'User', 'Standard_D8s_v5', '1.31.4')],
    in_olympos: true,
    olympos_cluster: prodCluster ? { id: prodCluster.id, name: prodCluster.name } : undefined,
  });
  const batch = aks(SUB_STAGING, {
    name: 'aks-batch-neu',
    resource_group: 'rg-batch',
    location: 'northeurope',
    version: '1.29.9',
    past_end_of_support: true,
    pools: [pool('system', 2, 'System', 'Standard_D2s_v5', '1.29.9'), pool('batch', 4, 'User', 'Standard_F8s_v2', '1.29.9')],
    private_cluster: false,
    public_network_access: 'Enabled',
    authorized_ip_ranges: 0,
    azure_rbac: false,
    local_accounts: true,
    network_policy: '',
    upgrade_channel: 'none',
  });
  const deleted: CloudResource = {
    id: `/subscriptions/${SUB_PROD}/resourceGroups/rg-old/providers/microsoft.storage/storageaccounts/stoldexports`,
    name: 'stoldexports',
    type: 'microsoft.storage/storageaccounts',
    resource_group: 'rg-old',
    location: 'westeurope',
    kind: 'StorageV2',
    sku: 'Standard_GRS',
    tags: { owner: '<b>not html</b>' },
    first_seen: at(200 * 24 * 60 * MIN),
    deleted_at: at(3 * 24 * 60 * MIN),
  };
  const prodRes = resources(SUB_PROD, 118, ['westeurope', 'westeurope', 'northeurope'], ['rg-aks-prod', 'rg-network', 'rg-data', 'rg-shared'], [deleted]);
  const stagingRes = resources(SUB_STAGING, 34, ['northeurope'], ['rg-batch', 'rg-staging']);
  const legacyRes = resources(SUB_LEGACY, 21, ['westeurope', 'francecentral'], ['rg-legacy-ops', 'rg-legacy-app']);
  const sub = (id: string, name: string, roles: CloudRoles, monitored = true, extra: Partial<CloudConnectionSubscription> = {}): CloudConnectionSubscription => ({
    subscription_id: id,
    name,
    state: 'Enabled',
    monitored,
    gone: false,
    roles,
    write_roles: [],
    status: '',
    ...extra,
  });
  return [
    { sub: sub(SUB_PROD, 'contoso-prod-weu', ALL), tags: { env: 'prod', owner: 'platform' }, status: 'ok', aks: [prodAks], resources: prodRes, runs: runs(118, 'ok') },
    { sub: sub(SUB_STAGING, 'contoso-staging', ALL), tags: { Env: 'staging' }, status: 'ok', aks: [batch], resources: stagingRes, runs: runs(34, 'ok') },
    {
      sub: sub(SUB_LEGACY, 'contoso-legacy', READER_ONLY, true, { write_roles: [CONTRIBUTOR] }),
      tags: {},
      status: 'partial',
      error: 'Partly collected: the run stopped after 10 minutes',
      aks: [],
      resources: legacyRes,
      runs: runs(21, 'partial', 'Partly collected: the run stopped after 10 minutes'),
    },
    { sub: sub(SUB_SANDBOX, 'contoso-sandbox-ali', { reader: true, security_reader: false, cost_management_reader: false }, false), tags: { env: 'dev' }, status: '', aks: [], resources: [], runs: [] },
  ];
}

function statusOf(s: CloudConnectionSubscription): string {
  if (s.gone) return 'No longer listed';
  if (!s.monitored) return 'Not monitored';
  const r = s.roles;
  if (!r.reader) return 'No Reader';
  if (!r.security_reader && !r.cost_management_reader) return 'Reader only';
  if (!r.security_reader) return 'No Security Reader';
  if (!r.cost_management_reader) return 'No Cost Management Reader';
  return 'OK';
}

interface State {
  connected: boolean;
  tenant_id: string;
  tenant_domain: string;
  kind: CloudIdentityKind;
  client_id: string;
  object_id: string;
  thumbprint?: string;
  cert_expires_at?: string;
  token_file?: string;
  last_check_at: string;
  last_check_error?: string;
  settings: CloudSettings;
  fixtures: Fixture[];
}

function fresh(): State {
  return {
    connected: true,
    tenant_id: TENANT_ID,
    tenant_domain: 'contoso.onmicrosoft.com',
    kind: 'managed_identity',
    client_id: '6c1e2d3f-4a5b-4c6d-8e7f-0a1b2c3d9a02',
    object_id: 'b7e3c1d2-9f8a-4e6b-a5c4-d3e2f1a0b9c8',
    last_check_at: at(6 * MIN),
    settings: { inventory_interval_minutes: 15, max_resources: 50_000 },
    fixtures: build(),
  };
}

function initial(): State {
  const s = fresh();
  try {
    if (localStorage.getItem('olympos.mock.cloudsOff') === '1') disconnect(s);
  } catch {
    /* ignore */
  }
  return s;
}

function disconnect(s: State) {
  s.connected = false;
  s.tenant_id = '';
  s.tenant_domain = '';
  s.client_id = '';
  s.object_id = '';
  s.thumbprint = undefined;
  s.cert_expires_at = undefined;
  s.token_file = undefined;
  s.last_check_error = undefined;
  s.fixtures = [];
}

let state = initial();

/** Back to the connected tenant (tests). */
export function resetClouds() {
  state = fresh();
}
/** No Azure connection (tests). */
export function disconnectClouds() {
  disconnect(state);
}
/** A connected tenant whose identity reads no subscription (tests). */
export function emptyClouds() {
  state.fixtures = [];
}

const monitored = () => state.fixtures.filter((f) => f.sub.monitored);
const find = (id: string) => monitored().find((f) => f.sub.subscription_id === id.toLowerCase());

function row(f: Fixture): CloudSubscriptionRow {
  const inO = f.aks.filter((k) => k.in_olympos).length;
  const notIn = f.aks.length - inO;
  const attention: CloudSubscriptionRow['attention'] = [];
  if (notIn > 0) attention.push('aks_not_in_olympos');
  if (!f.sub.roles.reader) attention.push('missing_role');
  if (f.status === 'partial') attention.push('partly_collected');
  if (f.status === 'failed') attention.push('collection_failed');
  const last = f.runs.find((r) => r.status !== 'running');
  return {
    subscription_id: f.sub.subscription_id,
    name: f.sub.name,
    environment: env(f.tags),
    tags: f.tags,
    resources: f.resources.filter((r) => !r.deleted_at).length,
    aks_in_olympos: inO,
    aks_not_in_olympos: notIn,
    roles: f.sub.roles,
    attention,
    last_inventory_at: last?.finished_at,
    last_inventory_error: f.error,
  };
}

function countBy(list: CloudResource[], key: 'type' | 'location') {
  const m = new Map<string, number>();
  for (const r of list) m.set(r[key], (m.get(r[key]) ?? 0) + 1);
  return [...m].map(([k, n]) => ({ key: k, resources: n })).sort((a, b) => b.resources - a.resources);
}

function connectionView(): CloudConnection {
  if (!state.connected) return { connected: false, graph: 'not_used', write_roles: [], subscriptions: [] };
  const subs = state.fixtures.map((f) => ({ ...f.sub, status: statusOf(f.sub) }));
  return {
    connected: true,
    tenant_id: state.tenant_id,
    tenant_domain: state.tenant_domain,
    identity: {
      kind: state.kind,
      client_id: state.client_id,
      object_id: state.object_id,
      certificate_thumbprint: state.kind === 'certificate' ? state.thumbprint : undefined,
      certificate_expires_at: state.kind === 'certificate' ? state.cert_expires_at : undefined,
      token_file: state.kind === 'workload_identity' ? state.token_file : undefined,
    },
    graph: 'not_used',
    last_check_at: state.last_check_at,
    last_check_error: state.last_check_error,
    write_roles: subs.filter((s) => s.monitored).flatMap((s) => s.write_roles),
    subscriptions: subs,
  };
}

const RESOURCE_SORTS = ['name', 'type', 'resource_group', 'location', 'first_seen'] as const;

export const cloudRoutes: [string, string, Handler][] = [
  ['GET', '/clouds/status', () => ({ status: 200, body: { azure: { connected: state.connected } } })],
  [
    'GET',
    '/clouds/azure/subscriptions',
    (req) => {
      if (!state.connected) return { status: 200, body: { connected: false, write_roles: [], kpis: { subscriptions: 0, resources: 0, aks_not_in_olympos: 0 }, items: [] } };
      const q = (req.query.get('q') ?? '').trim().toLowerCase();
      const e = (req.query.get('env') ?? '').trim().toLowerCase();
      const attn = req.query.get('attention') ?? '';
      const items = monitored()
        .map(row)
        .filter((r) => (!q || r.name.toLowerCase().includes(q) || r.subscription_id.includes(q)) && (!e || r.environment.label.toLowerCase() === e) && (!attn || r.attention.includes(attn as never)));
      const inventory = items.map((r) => r.last_inventory_at).filter(Boolean).sort()[0];
      return {
        status: 200,
        body: {
          connected: true,
          write_roles: monitored().flatMap((f) => f.sub.write_roles),
          kpis: { subscriptions: items.length, resources: items.reduce((n, r) => n + r.resources, 0), aks_not_in_olympos: items.reduce((n, r) => n + r.aks_not_in_olympos, 0) },
          inventory_at: inventory,
          items,
        },
      };
    },
  ],
  [
    'GET',
    '/clouds/azure/subscriptions/:id',
    (_req, p) => {
      const f = find(p.id);
      if (!f) return notFound;
      const live = f.resources.filter((r) => !r.deleted_at);
      const body: CloudSubscription = { ...row(f), state: f.sub.state, locations: countBy(live, 'location'), types: countBy(live, 'type'), aks: f.aks, runs: f.runs };
      return { status: 200, body };
    },
  ],
  [
    'PATCH',
    '/clouds/azure/subscriptions/:id',
    (req, p) => {
      if (!db.me().permissions.admin_global) return forbidden;
      const f = state.fixtures.find((x) => x.sub.subscription_id === p.id.toLowerCase());
      if (!f) return notFound;
      if (typeof req.body?.monitored !== 'boolean') return invalid('invalid subscription', { monitored: 'Tick or untick the subscription.' });
      f.sub.monitored = req.body.monitored;
      // unticking deletes the subscription's data at once (SPEC §22.4)
      if (!f.sub.monitored) {
        f.resources = [];
        f.runs = [];
        f.aks = [];
        f.status = '';
        f.error = undefined;
      }
      db.record('cloud.subscription.updated', 'cloud_subscription', f.sub.name, f.sub.monitored ? 'monitored' : 'not monitored');
      return { status: 200, body: { ...f.sub, status: statusOf(f.sub) } };
    },
  ],
  [
    'GET',
    '/clouds/azure/subscriptions/:id/resources',
    (req, p) => {
      const f = find(p.id);
      if (!f) return notFound;
      const sort = req.query.get('sort') ?? 'name';
      const dir = req.query.get('dir') ?? 'asc';
      const page = Number(req.query.get('page') ?? 1);
      const per = Number(req.query.get('per_page') ?? 50);
      const fields: Record<string, string> = {};
      if (!(RESOURCE_SORTS as readonly string[]).includes(sort)) fields.sort = 'Sort by name, type, resource_group, location or first_seen.';
      if (dir !== 'asc' && dir !== 'desc') fields.dir = 'asc or desc.';
      if (![25, 50, 100].includes(per)) fields.per_page = '25, 50 or 100.';
      if (!Number.isInteger(page) || page < 1) fields.page = 'A page from 1.';
      if (Object.keys(fields).length) return invalid('invalid filter or page', fields);
      const q = (req.query.get('q') ?? '').toLowerCase();
      const type = (req.query.get('type') ?? '').toLowerCase();
      const rg = (req.query.get('resource_group') ?? '').toLowerCase();
      const loc = (req.query.get('location') ?? '').toLowerCase();
      const deleted = req.query.get('deleted') === 'true';
      const list = f.resources
        .filter((r) => !!r.deleted_at === deleted)
        .filter((r) => (!q || [r.name, r.resource_group, r.id].some((x) => x.toLowerCase().includes(q))) && (!type || r.type === type) && (!rg || r.resource_group.toLowerCase() === rg) && (!loc || r.location === loc))
        .sort((a, b) => String(a[sort as keyof CloudResource]).localeCompare(String(b[sort as keyof CloudResource])) * (dir === 'desc' ? -1 : 1) || a.name.localeCompare(b.name));
      return { status: 200, body: { items: list.slice((page - 1) * per, page * per), total: list.length, page, per_page: per } };
    },
  ],
  ['GET', '/clouds/azure/connection', () => (db.me().permissions.admin_global ? { status: 200, body: connectionView() } : forbidden)],
  [
    'PUT',
    '/clouds/azure/connection',
    (req) => {
      if (!db.me().permissions.admin_global) return forbidden;
      const b = req.body ?? {};
      const fields: Record<string, string> = {};
      if (!isGUID(b.tenant_id)) fields.tenant_id = 'A tenant ID is a GUID, such as 72f988bf-86f1-41af-91ab-2d7cd011db47.';
      if (!['managed_identity', 'certificate', 'workload_identity'].includes(b.kind)) fields.kind = 'Choose a managed identity, a certificate or workload identity federation.';
      if (!isGUID(b.client_id)) fields.client_id = 'A client ID is a GUID.';
      else if (b.client_id.toLowerCase() === SERVER_CLIENT_ID) fields.client_id = 'This is one of the server’s own identities (Key Vault, Blob or sign-in). Clouds needs its own.';
      if ('client_secret' in b) fields.client_secret = 'There is no client secret: use a managed identity, a certificate or workload identity federation.';
      if (b.kind === 'certificate') {
        const pem = typeof b.certificate_pem === 'string' ? b.certificate_pem : '';
        const stored = state.connected && state.kind === 'certificate' && !!state.thumbprint;
        if (!pem && !stored) fields.certificate_pem = 'Paste the certificate and its private key.';
        else if (pem && !(pem.includes('BEGIN CERTIFICATE') && /BEGIN (RSA )?PRIVATE KEY/.test(pem))) fields.certificate_pem = 'The PEM needs the certificate and its unencrypted RSA private key.';
      }
      if (b.kind === 'workload_identity' && b.token_file && !String(b.token_file).startsWith('/var/run/secrets/')) fields.token_file = 'An absolute path under /var/run/secrets/.';
      if (Object.keys(fields).length) return invalid('invalid connection', fields);
      const wasConnected = state.connected;
      state.connected = true;
      state.tenant_id = b.tenant_id.toLowerCase();
      state.tenant_domain = state.tenant_id === TENANT_ID ? 'contoso.onmicrosoft.com' : '';
      state.kind = b.kind;
      state.client_id = b.client_id.toLowerCase();
      state.object_id = 'b7e3c1d2-9f8a-4e6b-a5c4-d3e2f1a0b9c8';
      if (b.kind === 'certificate' && b.certificate_pem) {
        state.thumbprint = '3F2A9C0D7E61B4A85C2D19E07F3B6A4D9C8E1F20';
        state.cert_expires_at = new Date(Date.now() + 300 * 24 * 60 * MIN).toISOString();
      }
      state.token_file = b.kind === 'workload_identity' ? b.token_file || '/var/run/secrets/azure/tokens/azure-identity-token' : undefined;
      state.last_check_at = new Date().toISOString();
      state.last_check_error = state.tenant_id === TENANT_ID ? undefined : 'AADSTS90002: Tenant not found. Check the tenant ID.';
      if (!wasConnected && state.tenant_id === TENANT_ID) state.fixtures = build();
      db.record('cloud.connection.updated', 'cloud_connection', state.tenant_id, `${b.kind} · client ${state.client_id}`);
      return { status: 200, body: connectionView() };
    },
  ],
  [
    'DELETE',
    '/clouds/azure/connection',
    (req) => {
      if (!db.me().permissions.admin_global) return forbidden;
      if (!state.connected) return notFound;
      if (req.body?.confirm_tenant_id !== state.tenant_id) return invalid('the tenant ID does not match', { confirm_tenant_id: 'Type the tenant ID.' });
      db.record('cloud.connection.removed', 'cloud_connection', state.tenant_id, 'every Clouds record deleted');
      disconnect(state);
      return { status: 204 };
    },
  ],
  [
    'POST',
    '/clouds/azure/connection/check',
    () => {
      if (!db.me().permissions.admin_global) return forbidden;
      if (!state.connected) return notFound;
      state.last_check_at = new Date().toISOString();
      return { status: 200, body: connectionView() };
    },
  ],
  ['GET', '/clouds/settings', () => (db.me().permissions.admin_global ? { status: 200, body: state.settings } : forbidden)],
  [
    'PUT',
    '/clouds/settings',
    (req) => {
      if (!db.me().permissions.admin_global) return forbidden;
      const iv = Number(req.body?.inventory_interval_minutes);
      const max = Number(req.body?.max_resources);
      const fields: Record<string, string> = {};
      if (!Number.isInteger(iv) || iv < 5 || iv > 1440) fields.inventory_interval_minutes = 'From 5 to 1440 minutes.';
      if (!Number.isInteger(max) || max < 1000 || max > 200_000) fields.max_resources = 'From 1,000 to 200,000.';
      if (Object.keys(fields).length) return invalid('out of bounds', fields);
      state.settings = { inventory_interval_minutes: iv, max_resources: max };
      db.record('cloud.settings.updated', 'settings', 'clouds_collection', `inventory every ${iv} min, at most ${max} resources`);
      return { status: 200, body: state.settings };
    },
  ],
];
