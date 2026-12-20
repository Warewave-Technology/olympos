// DEV-ONLY fixtures and handlers for Clouds (docs/design/clouds-*.html, settings-clouds.html, SPEC §22): a connected
// tenant with three monitored subscriptions and one that is not, one AKS cluster in Olympos and one not (past its
// end of support, public API server), and a write-capable role so the banner shows. Posture (C2): prod reads every
// source (with merged findings, an accepted and resolved ones), staging's Policy read failed, legacy has no Security
// Reader so Defender is forbidden and there is no secure score; risky changes of every kind. Cost (C3): prod has an
// Azure budget and a spike on its last day, staging an Olympos budget only (its forecast is over it), legacy has no
// Cost Management Reader (forbidden) and the sandbox, once monitored, has no cost yet; amortized differs from actual.
// Start disconnected: localStorage.setItem('olympos.mock.cloudsOff', '1').
import type {
  CloudAKS,
  CloudBudget,
  CloudCost,
  CloudCostRow,
  CloudCostRule,
  CloudCostRuleId,
  CloudCostStatus,
  CloudIdleResource,
  CloudChange,
  CloudChangeKind,
  CloudFinding,
  CloudPostureSource,
  CloudSourceState,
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
  posture: Posture;
  findings: StoredFinding[];
  changes: CloudChange[];
  cost: CostFixture;
  /** The Olympos budget. */
  budget?: CloudBudget;
  rules: CloudCostRule[];
}

/** How a subscription's cost is made up (C3). */
interface CostFixture {
  status: CloudCostStatus;
  error?: string;
  currency: string;
  /** A day's actual cost, about. */
  daily: number;
  /** This month against the same days of the month before: 0.126 is +12.6 %. */
  growth: number;
  /** The last day with data is this many times a usual day. */
  spike?: number;
  azureBudget?: { name: string; amount: number };
  /** Azure cannot forecast yet: too little cost history (its 424). */
  forecastNote?: 'not_enough_data';
  /** Name, share of the month, growth. */
  services: [string, number, number][];
  resourceGroups: [string, number, number][];
  /** AKS cluster, share of the month. */
  aks: [string, number][];
  /** The monthly cost of the open hygiene findings, by resource name. */
  idle: Record<string, number>;
  at?: string;
}

interface Posture {
  sources: Partial<Record<CloudPostureSource, CloudSourceState>>;
  at?: string;
  status: '' | 'ok' | 'partial' | 'failed';
  error?: string;
  score?: number;
  max?: number;
  plans?: Record<string, string>;
  changes_at?: string;
  changes_status?: string;
  changes_error?: string;
}

/** A finding as the mock keeps it: its state is worked out when it is read. */
type StoredFinding = Omit<CloudFinding, 'state'>;

const DAY = 24 * 60 * MIN;
const NEW_WINDOW = 7 * DAY;
const MAX_ACCEPTANCE = 365 * DAY;

function stateOf(f: StoredFinding): CloudFinding['state'] {
  if (f.resolved_at) return 'resolved';
  if (f.accepted && Date.parse(f.accepted.until) > Date.now()) return 'accepted';
  return Date.now() - Date.parse(f.first_seen) < NEW_WINDOW ? 'new' : 'open';
}
const view = (f: StoredFinding): CloudFinding => ({ ...f, state: stateOf(f) });
const isOpen = (f: StoredFinding) => !f.resolved_at;
const isAccepted = (f: StoredFinding) => stateOf(f) === 'accepted';
const isRBAC = (f: StoredFinding) => f.rule_id.startsWith('azure.rbac.') || f.rule_id === 'azure.clouds.identity_can_write';

let fid = 0;
/** A finding of a subscription; ids are stable across a reset so links in tests stay valid. */
function finding(sub: string, o: Partial<StoredFinding> & Pick<StoredFinding, 'resource_type' | 'resource_name' | 'rule_id' | 'severity' | 'title' | 'remediation'> & { rg?: string; ageDays: number }): StoredFinding {
  fid++;
  const { rg = 'rg-shared', ageDays, ...rest } = o;
  const subScope = o.resource_type === 'microsoft.resources/subscriptions';
  return {
    id: `0f1c2d3e-${String(fid).padStart(4, '0')}-4a5b-8c6d-${sub.slice(-12)}`,
    resource_id: subScope ? `/subscriptions/${sub}` : `/subscriptions/${sub}/resourceGroups/${rg}/providers/${o.resource_type}/${o.resource_name}`,
    sources: ['olympos'],
    exposed: false,
    first_seen: at(ageDays * DAY),
    last_seen: at(38 * MIN),
    ...rest,
  };
}

function change(sub: string, minutesAgo: number, kind: CloudChangeKind, operation: string, type: string, name: string, caller: string, o: { rg?: string; detail?: string; source?: CloudChange['source'] } = {}): CloudChange {
  const subScope = type === 'microsoft.resources/subscriptions';
  return {
    id: `7c6b5a49-${String(minutesAgo).padStart(4, '0').slice(-4)}-4d3e-9f2a-${sub.slice(-12)}`,
    source: o.source ?? 'activity_log',
    at: at(minutesAgo * MIN),
    kind,
    operation,
    resource_id: subScope ? `/subscriptions/${sub}` : `/subscriptions/${sub}/resourceGroups/${o.rg ?? 'rg-shared'}/providers/${type}/${name}`,
    resource_type: type,
    resource_name: name,
    caller,
    detail: o.detail,
  };
}

function prodPosture(): Pick<Fixture, 'posture' | 'findings' | 'changes'> {
  const S = SUB_PROD;
  const findings: StoredFinding[] = [
    finding(S, {
      resource_type: 'microsoft.storage/storageaccounts',
      resource_name: 'stdataexportsweu',
      rg: 'rg-data',
      rule_id: 'azure.storage.public_blob_access',
      severity: 'high',
      title: 'Storage account allows anonymous blob access and is reachable from the internet',
      remediation: "Set allowBlobPublicAccess to false, or restrict the account's network access.",
      sources: ['defender', 'olympos', 'policy'],
      exposed: true,
      ageDays: 2,
    }),
    finding(S, {
      resource_type: 'microsoft.network/networksecuritygroups',
      resource_name: 'nsg-network-002',
      rg: 'rg-network',
      rule_id: 'azure.network.nsg_open_admin_port',
      severity: 'high',
      title: 'NSG opens an administration or database port to the internet',
      remediation: 'Remove the inbound rule, or restrict its source to known addresses.',
      sources: ['defender', 'olympos'],
      exposed: true,
      ageDays: 1,
    }),
    finding(S, {
      resource_type: 'microsoft.dbforpostgresql/flexibleservers',
      resource_name: 'psql-data-006',
      rg: 'rg-data',
      rule_id: 'azure.postgresql.public_network',
      severity: 'medium',
      title: 'PostgreSQL flexible server allows public network access',
      remediation: 'Use private access (VNet integration or private endpoints).',
      exposed: true,
      ageDays: 21,
    }),
    finding(S, {
      resource_type: 'microsoft.resources/subscriptions',
      resource_name: S,
      rule_id: 'azure.rbac.privileged_service_principal',
      severity: 'high',
      title: 'Service principal is Owner or Contributor at subscription scope',
      remediation: 'Give the service principal a narrower role or a narrower scope.',
      ageDays: 90,
      accepted: { reason: 'The CI deployer needs Contributor until the pipelines move to per-resource-group roles.', until: new Date(Date.now() + 80 * DAY).toISOString(), by: 'secops@contoso.com', at: at(10 * DAY) },
    }),
    finding(S, {
      resource_type: 'microsoft.resources/subscriptions',
      resource_name: S,
      rule_id: 'azure.rbac.too_many_owners',
      severity: 'medium',
      title: 'More than 2 Owners at subscription scope',
      remediation: 'Keep at most 2 Owners at subscription scope; use narrower roles for the rest.',
      ageDays: 63,
    }),
    finding(S, {
      resource_type: 'microsoft.keyvault/vaults',
      resource_name: 'kv-data-005',
      rg: 'rg-data',
      rule_id: 'policy:key-vaults-should-have-deletion-protection-enabled',
      severity: 'medium',
      title: 'Key vaults should have deletion protection enabled',
      remediation: 'Enable purge protection on the vault.',
      sources: ['policy'],
      ageDays: 140,
    }),
    finding(S, {
      resource_type: 'microsoft.compute/virtualmachines',
      resource_name: 'vm-jump-01',
      rg: 'rg-shared',
      rule_id: 'defender:c0f5316d-5ac5-4b6e-b4b8-9f1b9b3e2d4a',
      severity: 'medium',
      title: 'Machines should have vulnerability findings resolved',
      remediation: 'Install the latest security updates on the machine, as Defender for Cloud lists them.',
      sources: ['defender'],
      ageDays: 33,
    }),
    finding(S, {
      resource_type: 'microsoft.storage/storageaccounts',
      resource_name: 'staks-prod-000',
      rg: 'rg-aks-prod',
      rule_id: 'azure.storage.min_tls',
      severity: 'medium',
      title: 'Storage account accepts TLS older than 1.2',
      remediation: 'Set the minimum TLS version to 1.2.',
      sources: ['olympos', 'policy'],
      ageDays: 200,
    }),
    finding(S, {
      resource_type: 'microsoft.compute/virtualmachines',
      resource_name: 'vm-jump-01',
      rg: 'rg-shared',
      rule_id: 'advisor:7a6b1f2e-3c4d-4e5f-8a9b-0c1d2e3f4a5b',
      severity: 'low',
      title: 'Use availability zones for better resiliency and availability',
      remediation: 'Deploy the virtual machine across availability zones.',
      sources: ['advisor'],
      ageDays: 45,
    }),
    finding(S, {
      resource_type: 'microsoft.compute/disks',
      resource_name: 'disk-shared-004',
      rg: 'rg-shared',
      rule_id: 'azure.hygiene.unattached_disk',
      severity: 'low',
      title: 'Managed disk is not attached',
      remediation: 'Delete the disk, or snapshot it first if it is needed.',
      ageDays: 12,
    }),
    finding(S, {
      resource_type: 'microsoft.network/publicipaddresses',
      resource_name: 'pip-network-003',
      rg: 'rg-network',
      rule_id: 'azure.hygiene.unassociated_public_ip',
      severity: 'low',
      title: 'Public IP address is not associated',
      remediation: 'Delete the public IP address.',
      ageDays: 5,
    }),
    finding(S, {
      resource_type: 'microsoft.keyvault/vaults',
      resource_name: 'kv-shared-007',
      rg: 'rg-shared',
      rule_id: 'azure.keyvault.public_network',
      severity: 'high',
      title: 'Key Vault is reachable from the internet with no firewall',
      remediation: "Disable public network access, or set the firewall's default action to Deny.",
      exposed: true,
      ageDays: 30,
      resolved_at: at(4 * DAY),
    }),
    finding(S, {
      resource_type: 'microsoft.compute/snapshots',
      resource_name: 'snap-data-2025-11',
      rg: 'rg-data',
      rule_id: 'azure.hygiene.old_snapshot',
      severity: 'low',
      title: 'Snapshot is older than 180 days',
      remediation: 'Delete the snapshot if it is no longer needed.',
      ageDays: 60,
      resolved_at: at(9 * DAY),
    }),
  ];
  const changes: CloudChange[] = [
    change(S, 95, 'nsg_rule', 'NSG rule created or changed', 'microsoft.network/networksecuritygroups/securityrules', 'allow-ssh-any', 'ops-oncall@contoso.com', { rg: 'rg-network' }),
    change(S, 26 * 60, 'public_access', 'Public access opened', 'microsoft.storage/storageaccounts', 'stdataexportsweu', '1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e', {
      rg: 'rg-data',
      source: 'resource_changes',
      detail: 'public network access enabled, anonymous blob access allowed',
    }),
    change(S, 3 * 24 * 60, 'role_assignment', 'Role assignment created', 'microsoft.authorization/roleassignments', '4c1e7d2a-9b3f-4e5a-8c6d-2f1e0d9ca07f', 'platform-lead@contoso.com', { rg: 'rg-shared' }),
    change(S, 9 * 24 * 60, 'key_vault_access', 'Key Vault access policies changed', 'microsoft.keyvault/vaults', 'kv-data-005', 'data-team@contoso.com', { rg: 'rg-data' }),
    change(S, 15 * 24 * 60, 'lock_deleted', 'Resource lock deleted', 'microsoft.authorization/locks', 'lock-do-not-delete', 'platform-lead@contoso.com', { rg: 'rg-aks-prod' }),
    change(S, 40 * 24 * 60, 'diagnostic_deleted', 'Diagnostic setting deleted', 'microsoft.insights/diagnosticsettings', 'send-to-law', '1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e', { rg: 'rg-shared' }),
    change(S, 60 * 24 * 60, 'nsg_rule', 'NSG rule deleted', 'microsoft.network/networksecuritygroups/securityrules', 'deny-all-inbound', 'ops-oncall@contoso.com', { rg: 'rg-network' }),
  ];
  return {
    posture: {
      sources: { olympos: 'ok', defender: 'ok', policy: 'ok', advisor: 'ok' },
      at: at(38 * MIN),
      status: 'ok',
      score: 31.5,
      max: 58,
      plans: { CloudPosture: 'Free', VirtualMachines: 'Standard', Containers: 'Standard', StorageAccounts: 'Free', KeyVaults: 'Free', OpenSourceRelationalDatabases: 'Free', Arm: 'Free', ContainerRegistry: 'Free' },
      changes_at: at(7 * MIN),
      changes_status: 'ok',
    },
    findings,
    changes,
  };
}

function stagingPosture(): Pick<Fixture, 'posture' | 'findings' | 'changes'> {
  const S = SUB_STAGING;
  const aksF = (rule: string, severity: StoredFinding['severity'], title: string, remediation: string, ageDays: number, exposed = false, sources: CloudPostureSource[] = ['olympos']) =>
    finding(S, { resource_type: 'microsoft.containerservice/managedclusters', resource_name: 'aks-batch-neu', rg: 'rg-batch', rule_id: rule, severity, title, remediation, ageDays, exposed, sources });
  return {
    posture: {
      sources: { olympos: 'ok', defender: 'ok', policy: 'failed', advisor: 'ok' },
      at: at(41 * MIN),
      status: 'partial',
      error: 'Policy: the Resource Graph query failed (429 Too Many Requests)',
      score: 19,
      max: 52,
      plans: { CloudPosture: 'Free', VirtualMachines: 'Free', Containers: 'Free', StorageAccounts: 'Free' },
      changes_at: at(9 * MIN),
      changes_status: 'ok',
    },
    findings: [
      aksF('azure.aks.public_api_server', 'high', 'AKS API server is public with no authorized IP ranges', 'Make the cluster private, or set authorized IP ranges on the API server.', 40, true, ['defender', 'olympos']),
      aksF('azure.aks.past_end_of_support', 'high', 'AKS cluster runs a Kubernetes version past its end of support', 'Upgrade the cluster to a supported minor version.', 25),
      aksF('azure.aks.local_accounts', 'medium', 'AKS cluster has local accounts enabled', 'Disable local accounts and sign in with Microsoft Entra ID.', 40),
      aksF('azure.aks.azure_rbac_off', 'medium', 'AKS cluster does not use Azure RBAC for Kubernetes authorization', 'Enable Azure RBAC for Kubernetes authorization.', 40),
      aksF('azure.aks.no_network_policy', 'medium', 'AKS cluster has no network policy engine', 'Enable a network policy engine (Azure, Calico or Cilium).', 40),
      aksF('azure.aks.not_in_olympos', 'medium', 'AKS cluster is not in Olympos', 'Add the cluster to Olympos.', 40),
      aksF('azure.aks.no_auto_upgrade', 'low', 'AKS cluster has no automatic upgrade channel', 'Set an automatic upgrade channel such as patch or stable.', 40),
    ],
    changes: [
      change(S, 5 * 60, 'role_assignment', 'Role assignment deleted', 'microsoft.authorization/roleassignments', '9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a', 'platform-lead@contoso.com', { rg: 'rg-batch' }),
      change(S, 4 * 24 * 60, 'nsg_rule', 'NSG created or changed', 'microsoft.network/networksecuritygroups', 'nsg-batch-004', 'ops-oncall@contoso.com', { rg: 'rg-batch' }),
    ],
  };
}

function legacyPosture(): Pick<Fixture, 'posture' | 'findings' | 'changes'> {
  const S = SUB_LEGACY;
  return {
    posture: {
      sources: { olympos: 'ok', defender: 'forbidden', policy: 'ok', advisor: 'ok' },
      at: at(44 * MIN),
      status: 'partial',
      changes_at: at(11 * MIN),
      changes_status: 'ok',
    },
    findings: [
      finding(S, {
        resource_type: 'microsoft.resources/subscriptions',
        resource_name: S,
        rule_id: 'azure.clouds.identity_can_write',
        severity: 'high',
        title: 'The Clouds identity can change this subscription',
        remediation: 'Assign the Clouds identity Reader, Security Reader and Cost Management Reader only.',
        ageDays: 3,
      }),
      finding(S, {
        resource_type: 'microsoft.compute/virtualmachines',
        resource_name: 'vm-legacy-app-01',
        rg: 'rg-legacy-app',
        rule_id: 'azure.network.vm_public_ip',
        severity: 'medium',
        title: 'Virtual machine has a public IP address',
        remediation: 'Remove the public IP and reach the VM through Bastion or a private network.',
        exposed: true,
        ageDays: 300,
      }),
      finding(S, {
        resource_type: 'microsoft.compute/virtualmachines',
        resource_name: 'vm-legacy-app-01',
        rg: 'rg-legacy-app',
        rule_id: 'azure.hygiene.stopped_allocated_vm',
        severity: 'low',
        title: 'Virtual machine is stopped but still allocated (and billed)',
        remediation: 'Deallocate the VM, or delete it.',
        ageDays: 18,
      }),
    ],
    changes: [change(S, 2 * 24 * 60, 'role_assignment', 'Role assignment created', 'microsoft.authorization/roleassignments', '2e3f4a5b-6c7d-4e8f-9a0b-1c2d3e4f5a6b', 'legacy-admin@contoso.com', { rg: 'rg-legacy-ops' })],
  };
}

const NO_POSTURE = (): Pick<Fixture, 'posture' | 'findings' | 'changes'> => ({ posture: { sources: {}, status: '' }, findings: [], changes: [] });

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
  fid = 0;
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
    { sub: sub(SUB_PROD, 'contoso-prod-weu', ALL), tags: { env: 'prod', owner: 'platform' }, status: 'ok', aks: [prodAks], resources: prodRes, runs: runs(118, 'ok'), ...prodPosture(), ...prodCost() },
    { sub: sub(SUB_STAGING, 'contoso-staging', ALL), tags: { Env: 'staging' }, status: 'ok', aks: [batch], resources: stagingRes, runs: runs(34, 'ok'), ...stagingPosture(), ...stagingCost() },
    {
      sub: sub(SUB_LEGACY, 'contoso-legacy', READER_ONLY, true, { write_roles: [CONTRIBUTOR] }),
      tags: {},
      status: 'partial',
      error: 'Partly collected: the run stopped after 10 minutes',
      aks: [],
      resources: legacyRes,
      runs: runs(21, 'partial', 'Partly collected: the run stopped after 10 minutes'),
      ...legacyPosture(),
      ...noCost('forbidden'),
    },
    {
      sub: sub(SUB_SANDBOX, 'contoso-sandbox-ali', { reader: true, security_reader: false, cost_management_reader: false }, false),
      tags: { env: 'dev' },
      status: '',
      aks: [],
      resources: [],
      runs: [],
      ...NO_POSTURE(),
      ...noCost(''),
    },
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
  tenant_name: string;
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
    tenant_name: 'Contoso',
    kind: 'managed_identity',
    client_id: '6c1e2d3f-4a5b-4c6d-8e7f-0a1b2c3d9a02',
    object_id: 'b7e3c1d2-9f8a-4e6b-a5c4-d3e2f1a0b9c8',
    last_check_at: at(6 * MIN),
    settings: { inventory_interval_minutes: 15, max_resources: 50_000, posture_interval_minutes: 60, changes_interval_minutes: 15, cost_interval_minutes: 360 },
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
  s.tenant_name = '';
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
/** A subscription before its first posture and changes runs (tests). */
export function noPostureYet(id: string) {
  const f = state.fixtures.find((x) => x.sub.subscription_id === id);
  if (f) Object.assign(f, NO_POSTURE());
}
/** A subscription whose last risky changes read stopped at the limit (tests). */
export function changesReadPartly(id: string, error: string) {
  const f = state.fixtures.find((x) => x.sub.subscription_id === id);
  if (f) Object.assign(f.posture, { changes_status: 'partial', changes_error: error });
}
/** A subscription before its first cost run (tests). */
export function noCostYet(id: string) {
  const f = state.fixtures.find((x) => x.sub.subscription_id === id);
  if (f) Object.assign(f, noCost(''));
}
/** Azure's /tenants answer without a default domain, with this display name or none (tests). */
export function tenantWithoutDomain(name: string) {
  state.tenant_domain = '';
  state.tenant_name = name;
}
/** A subscription Azure cannot forecast yet: too little cost history (tests). */
export function noForecastYet(id: string) {
  const f = state.fixtures.find((x) => x.sub.subscription_id === id);
  if (f) f.cost.forecastNote = 'not_enough_data';
}
/** A subscription whose last cost read failed; its earlier data stays (tests). */
export function costReadFails(id: string, error: string) {
  const f = state.fixtures.find((x) => x.sub.subscription_id === id);
  if (f) Object.assign(f.cost, { status: 'failed', error });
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
  const cost = costRow(f);
  if (cost?.forecast !== undefined && cost.budget && cost.forecast > cost.budget.amount) attention.push('forecast_over_budget');
  const last = f.runs.find((r) => r.status !== 'running');
  const open = f.findings.filter((x) => isOpen(x) && !isAccepted(x));
  const p = f.posture;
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
    findings: { high: open.filter((x) => x.severity === 'high').length, medium: open.filter((x) => x.severity === 'medium').length, low: open.filter((x) => x.severity === 'low').length },
    exposed: new Set(open.filter((x) => x.exposed).map((x) => x.resource_id)).size,
    secure_score: p.score,
    secure_score_max: p.max,
    posture_sources: p.sources,
    posture_at: p.at,
    posture_status: p.status,
    posture_error: p.error,
    cost,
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
    tenant_domain: state.tenant_domain || undefined,
    tenant_name: state.tenant_name || undefined,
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
      if (!state.connected) return { status: 200, body: { connected: false, write_roles: [], kpis: { subscriptions: 0, resources: 0, aks_not_in_olympos: 0, exposed: 0, high_findings: 0 }, items: [] } };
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
          kpis: {
            subscriptions: items.length,
            resources: items.reduce((n, r) => n + r.resources, 0),
            aks_not_in_olympos: items.reduce((n, r) => n + r.aks_not_in_olympos, 0),
            exposed: items.reduce((n, r) => n + r.exposed, 0),
            high_findings: items.reduce((n, r) => n + r.findings.high, 0),
            cost: costKPI(items),
          },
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
      const week = Date.now() - 7 * DAY;
      const body: CloudSubscription = {
        ...row(f),
        state: f.sub.state,
        locations: countBy(live, 'location'),
        types: countBy(live, 'type'),
        aks: f.aks,
        runs: f.runs,
        defender_plans: f.posture.plans,
        risky_changes_7d: f.changes.filter((c) => Date.parse(c.at) > week).length,
        changes_at: f.posture.changes_at,
        changes_status: f.posture.changes_status,
        changes_error: f.posture.changes_error,
      };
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
        Object.assign(f, NO_POSTURE(), noCost(''));
        f.budget = undefined;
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
  ['GET', '/clouds/azure/subscriptions/:id/findings', (req, p) => listFindings(req, p.id)],
  ['PUT', '/clouds/azure/subscriptions/:id/findings/:fid/acceptance', (req, p) => accept(req, p.id, p.fid)],
  ['DELETE', '/clouds/azure/subscriptions/:id/findings/:fid/acceptance', (_req, p) => unaccept(p.id, p.fid)],
  ['GET', '/clouds/azure/subscriptions/:id/changes', (req, p) => listChanges(req, p.id)],
  ['GET', '/clouds/azure/subscriptions/:id/cost', (req, p) => getCost(req, p.id)],
  ['PUT', '/clouds/azure/subscriptions/:id/budget', (req, p) => putBudget(req, p.id)],
  ['DELETE', '/clouds/azure/subscriptions/:id/budget', (_req, p) => deleteBudget(p.id)],
  ['GET', '/clouds/azure/subscriptions/:id/cost-alerts', (_req, p) => getCostRules(p.id)],
  ['PUT', '/clouds/azure/subscriptions/:id/cost-alerts', (req, p) => putCostRules(req, p.id)],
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
      state.tenant_name = state.tenant_id === TENANT_ID ? 'Contoso' : '';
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
      // the posture and changes intervals may be left out: they are kept
      const piv = req.body?.posture_interval_minutes === undefined ? state.settings.posture_interval_minutes : Number(req.body.posture_interval_minutes);
      const civ = req.body?.changes_interval_minutes === undefined ? state.settings.changes_interval_minutes : Number(req.body.changes_interval_minutes);
      const cost = req.body?.cost_interval_minutes === undefined ? state.settings.cost_interval_minutes : Number(req.body.cost_interval_minutes);
      const fields: Record<string, string> = {};
      if (!Number.isInteger(iv) || iv < 5 || iv > 1440) fields.inventory_interval_minutes = 'From 5 to 1440 minutes.';
      if (!Number.isInteger(max) || max < 1000 || max > 200_000) fields.max_resources = 'From 1,000 to 200,000.';
      if (!Number.isInteger(piv) || piv < 15 || piv > 1440) fields.posture_interval_minutes = 'From 15 to 1440 minutes.';
      if (!Number.isInteger(civ) || civ < 5 || civ > 1440) fields.changes_interval_minutes = 'From 5 to 1440 minutes.';
      if (!Number.isInteger(cost) || cost < 60 || cost > 1440) fields.cost_interval_minutes = 'From 60 to 1440 minutes.';
      if (Object.keys(fields).length) return invalid('Invalid collection settings.', fields);
      state.settings = { inventory_interval_minutes: iv, max_resources: max, posture_interval_minutes: piv, changes_interval_minutes: civ, cost_interval_minutes: cost };
      db.record('cloud.settings.updated', 'settings', 'clouds_collection', `inventory every ${iv} min, at most ${max} resources, posture every ${piv} min, changes every ${civ} min, cost every ${cost} min`);
      return { status: 200, body: state.settings };
    },
  ],
];

// ------------------------------------------------------------ posture (C2): findings, acceptance, risky changes

/** security-admin on the subscription (admin holds it): may accept findings. */
const canAccept = () => db.me().roles.some((r) => r === 'admin' || r === 'security-admin');

/** page and per_page as the API reads them, into fields. */
function paging(q: URLSearchParams, fields: Record<string, string>): [number, number] {
  const page = q.has('page') ? Number(q.get('page')) : 1;
  const per = q.has('per_page') ? Number(q.get('per_page')) : 50;
  if (!Number.isInteger(page) || page < 1 || page > 1_000_000) fields.page = 'From 1 to 1,000,000.';
  if (![25, 50, 100].includes(per)) fields.per_page = '25, 50 or 100.';
  return [page, per];
}

const SEV_RANK: Record<string, number> = { high: 0, medium: 1, low: 2 };

function listFindings(req: MockReq, id: string): MockRes {
  const f = find(id);
  if (!f) return notFound;
  const q = req.query;
  const fields: Record<string, string> = {};
  const [page, per] = paging(q, fields);
  const sort = q.get('sort') || 'severity';
  if (!['severity', 'first_seen', 'resource', 'title'].includes(sort)) fields.sort = 'severity, first_seen, resource or title.';
  const dir = (q.get('dir') || (sort === 'first_seen' ? 'desc' : 'asc')).toLowerCase();
  if (dir !== 'asc' && dir !== 'desc') fields.dir = 'asc or desc.';
  const st = q.get('state') ?? '';
  if (!['', 'new', 'open', 'accepted', 'resolved'].includes(st)) fields.state = 'new, open, accepted or resolved.';
  const sev = q.get('severity') ?? '';
  if (sev && !['high', 'medium', 'low'].includes(sev)) fields.severity = 'high, medium or low.';
  const src = q.get('source') ?? '';
  if (src && !['olympos', 'defender', 'policy', 'advisor'].includes(src)) fields.source = 'olympos, defender, policy or advisor.';
  const quick = q.get('quick') ?? '';
  if (quick && quick !== 'exposed' && quick !== 'rbac') fields.quick = 'exposed or rbac.';
  for (const k of ['q', 'type']) if ((q.get(k) ?? '').length > 200) fields[k] = 'Too long.';
  if (Object.keys(fields).length) return invalid('Invalid filter or page.', fields);
  const type = (q.get('type') ?? '').toLowerCase();
  const text = (q.get('q') ?? '').trim().toLowerCase();
  const list = f.findings
    .filter((x) => {
      const s = stateOf(x);
      if (st === '' && s === 'resolved') return false;
      if (st === 'open' && (s === 'resolved' || s === 'accepted')) return false;
      if (st && st !== 'open' && s !== st) return false;
      return true;
    })
    .filter((x) => (!sev || x.severity === sev) && (!src || x.sources.includes(src as CloudPostureSource)) && (!type || x.resource_type === type))
    .filter((x) => quick !== 'exposed' || x.exposed)
    .filter((x) => quick !== 'rbac' || isRBAC(x))
    .filter((x) => !text || x.resource_name.toLowerCase().includes(text) || x.title.toLowerCase().includes(text) || x.rule_id.includes(text) || x.resource_id.includes(text))
    .sort((a, b) => {
      const k = (x: StoredFinding) => (sort === 'severity' ? SEV_RANK[x.severity] : sort === 'first_seen' ? Date.parse(x.first_seen) : sort === 'resource' ? x.resource_name.toLowerCase() : x.title.toLowerCase());
      const ka = k(a);
      const kb = k(b);
      const c = typeof ka === 'number' && typeof kb === 'number' ? ka - kb : String(ka).localeCompare(String(kb));
      return (dir === 'desc' ? -c : c) || Date.parse(b.first_seen) - Date.parse(a.first_seen) || a.id.localeCompare(b.id);
    });
  const open = f.findings.filter(isOpen);
  const notAcc = open.filter((x) => !isAccepted(x));
  const counts = {
    high: notAcc.filter((x) => x.severity === 'high').length,
    medium: notAcc.filter((x) => x.severity === 'medium').length,
    low: notAcc.filter((x) => x.severity === 'low').length,
    exposed: notAcc.filter((x) => x.exposed).length,
    new: notAcc.filter((x) => Date.now() - Date.parse(x.first_seen) < NEW_WINDOW).length,
    rbac: notAcc.filter(isRBAC).length,
    accepted: open.filter(isAccepted).length,
  };
  return { status: 200, body: { items: list.slice((page - 1) * per, page * per).map(view), total: list.length, page, per_page: per, counts, can_accept: canAccept() } };
}

function acceptable(id: string, findingId: string): [Fixture, StoredFinding] | MockRes {
  const f = find(id);
  if (!f) return notFound;
  if (!canAccept()) return { status: 403, body: { error: 'Accepting a cloud finding needs security-admin on the subscription.' } };
  const x = f.findings.find((y) => y.id === findingId);
  if (!x) return notFound;
  return [f, x];
}

function accept(req: MockReq, id: string, findingId: string): MockRes {
  const found = acceptable(id, findingId);
  if (!Array.isArray(found)) return found;
  const [f, x] = found;
  if (!isOpen(x)) return notFound;
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';
  const until = typeof req.body?.until === 'string' ? Date.parse(req.body.until) : NaN;
  const fields: Record<string, string> = {};
  if ([...reason].length < 3 || [...reason].length > 500) fields.reason = 'From 3 to 500 characters.';
  if (!Number.isFinite(until) || until <= Date.now() || until - Date.now() > MAX_ACCEPTANCE) fields.until = 'A date after now and at most 365 days ahead.';
  if (Object.keys(fields).length) return invalid('Invalid acceptance.', fields);
  x.accepted = { reason, until: new Date(until).toISOString(), by: db.me().principal.upn ?? '', at: new Date().toISOString() };
  db.record('cloud.finding.accepted', 'cloud_finding', x.id, `${f.sub.name} · ${x.rule_id} · until ${x.accepted.until.slice(0, 10)}`);
  return { status: 200, body: view(x) };
}

function unaccept(id: string, findingId: string): MockRes {
  const found = acceptable(id, findingId);
  if (!Array.isArray(found)) return found;
  const [f, x] = found;
  if (!x.accepted) return notFound;
  x.accepted = undefined;
  db.record('cloud.finding.acceptance_removed', 'cloud_finding', x.id, `${f.sub.name} · ${x.rule_id}`);
  return { status: 200, body: view(x) };
}

const CHANGE_KINDS: CloudChangeKind[] = ['nsg_rule', 'role_assignment', 'public_access', 'key_vault_access', 'lock_deleted', 'diagnostic_deleted'];

function listChanges(req: MockReq, id: string): MockRes {
  const f = find(id);
  if (!f) return notFound;
  const q = req.query;
  const fields: Record<string, string> = {};
  const [page, per] = paging(q, fields);
  const kind = q.get('kind') ?? '';
  if (kind && !CHANGE_KINDS.includes(kind as CloudChangeKind)) fields.kind = 'nsg_rule, role_assignment, public_access, key_vault_access, lock_deleted or diagnostic_deleted.';
  const days = q.has('days') ? Number(q.get('days')) : 0;
  if (q.has('days') && (!Number.isInteger(days) || days < 1 || days > 90)) fields.days = 'From 1 to 90.';
  if ((q.get('q') ?? '').length > 200) fields.q = 'Too long.';
  if (Object.keys(fields).length) return invalid('Invalid filter or page.', fields);
  const text = (q.get('q') ?? '').trim().toLowerCase();
  const list = f.changes
    .filter((c) => (!kind || c.kind === kind) && (!days || Date.parse(c.at) > Date.now() - days * DAY))
    .filter((c) => !text || c.resource_name.toLowerCase().includes(text) || c.resource_id.includes(text) || c.caller.toLowerCase().includes(text))
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at) || a.id.localeCompare(b.id));
  return { status: 200, body: { items: list.slice((page - 1) * per, page * per), total: list.length, page, per_page: per } };
}

// ------------------------------------------------------------ cost (C3): the Cost tab, the Olympos budget, the rules

/** The rules of a subscription without rows (DefaultCostRules). */
function defaultRules(): CloudCostRule[] {
  return [
    { rule: 'budget', enabled: true, params: { thresholds: [80, 100] } },
    { rule: 'forecast', enabled: true, params: {} },
    { rule: 'daily_spike', enabled: true, params: { factor: 1.5, min_increase: 100 } },
    { rule: 'new_costly_resource', enabled: true, params: { monthly_cost: 500, within_days: 7 } },
    { rule: 'idle_resource', enabled: true, params: { monthly_cost: 50 } },
  ];
}

function noCost(status: CloudCostStatus): Pick<Fixture, 'cost' | 'rules'> {
  return { cost: { status, currency: '', daily: 0, growth: 0, services: [], resourceGroups: [], aks: [], idle: {} }, rules: defaultRules() };
}

function prodCost(): Pick<Fixture, 'cost' | 'rules'> {
  return {
    cost: {
      status: 'ok',
      currency: 'EUR',
      daily: 460,
      growth: 0.126,
      spike: 1.8,
      azureBudget: { name: 'bdg-prod-weu', amount: 16_000 },
      services: [
        ['Virtual Machines', 0.52, 0.041],
        ['Azure Database for PostgreSQL', 0.17, 0.38],
        ['Storage', 0.11, -0.023],
        ['Bandwidth', 0.07, 0.615],
        ['Log Analytics', 0.05, 0.012],
        ['Azure Kubernetes Service', 0.04, 0],
        ['Key Vault', 0.04, -0.05],
      ],
      resourceGroups: [
        ['mc_rg-aks-prod_aks-prod-weu-01_westeurope', 0.55, 0.05],
        ['rg-data', 0.24, 0.31],
        ['rg-network', 0.12, 0.4],
        ['rg-shared', 0.09, -0.02],
      ],
      aks: [['aks-prod-weu-01', 0.6]],
      idle: { 'disk-shared-004': 41.2, 'pip-network-003': 3.65 },
      at: at(2 * 60 * MIN),
    },
    rules: defaultRules(),
  };
}

function stagingCost(): Pick<Fixture, 'cost' | 'rules' | 'budget'> {
  const rules = defaultRules();
  rules[3].enabled = false;
  return {
    cost: {
      status: 'ok',
      currency: 'EUR',
      daily: 310,
      growth: -0.052,
      services: [
        ['Virtual Machines', 0.64, -0.08],
        ['Storage', 0.2, 0.03],
        ['Bandwidth', 0.16, 0.1],
      ],
      resourceGroups: [
        ['mc_rg-batch_aks-batch-neu_northeurope', 0.7, -0.06],
        ['rg-batch', 0.18, -0.04],
        ['rg-staging', 0.12, 0.02],
      ],
      aks: [['aks-batch-neu', 0.72]],
      idle: {},
      at: at(3 * 60 * MIN),
    },
    budget: { amount: 8000, currency: 'EUR' },
    rules,
  };
}

const r2 = (v: number) => Math.round(v * 100) / 100;
const pad2 = (n: number) => String(n).padStart(2, '0');
const isoDay = (y: number, m: number, d: number) => `${y}-${pad2(m + 1)}-${pad2(d)}`;

/** The month of the last day with data: yesterday (UTC); today is never in the data. */
function costMonth() {
  const now = new Date(Date.now());
  const up = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - 1));
  const y = up.getUTCFullYear();
  const m = up.getUTCMonth();
  return { y, m, upDay: up.getUTCDate(), days: new Date(Date.UTC(y, m + 1, 0)).getUTCDate() };
}

/** A day's actual cost: the usual day with a small wave; the spike on the last day with data. */
function actualOn(c: CostFixture, d: number, upDay: number): number {
  if (c.spike && d === upDay) return r2(c.daily * c.spike);
  return r2(c.daily * (1 + 0.06 * Math.sin(d * 1.3)));
}

/** Amortized spreads the reservations: a little lower each day. */
const AMORTIZED = 0.92;

interface Summary {
  currency: string;
  month: string;
  upTo: string;
  days: number;
  mtd: number;
  last: number;
  forecast?: number;
  byDay: { day: string; actual?: number; forecast?: number; spike?: boolean }[];
  budget?: { source: 'azure' | 'olympos'; name?: string; amount: number };
}

function summary(f: Fixture, amortized: boolean): Summary | undefined {
  const c = f.cost;
  if (c.status === '' || c.status === 'forbidden' || !c.currency) return undefined;
  const { y, m, upDay, days } = costMonth();
  const k = amortized ? AMORTIZED : 1;
  const byDay: Summary['byDay'] = [];
  let mtd = 0;
  let rest = 0;
  for (let d = 1; d <= days; d++) {
    if (d <= upDay) {
      const v = r2(actualOn(c, d, upDay) * k);
      mtd += v;
      byDay.push({ day: isoDay(y, m, d), actual: v, spike: !amortized && !!c.spike && d === upDay ? true : undefined });
    } else if (!amortized && !c.forecastNote) {
      const v = r2(c.daily * 1.02);
      rest += v;
      byDay.push({ day: isoDay(y, m, d), forecast: v });
    } else {
      byDay.push({ day: isoDay(y, m, d) });
    }
  }
  mtd = r2(mtd);
  const budget = c.azureBudget ? { source: 'azure' as const, name: c.azureBudget.name, amount: c.azureBudget.amount } : f.budget ? { source: 'olympos' as const, amount: f.budget.amount } : undefined;
  return { currency: c.currency, month: `${y}-${pad2(m + 1)}`, upTo: isoDay(y, m, upDay), days, mtd, last: r2(mtd / (1 + c.growth)), forecast: c.forecastNote ? undefined : r2(mtd + rest), byDay, budget };
}

/** A subscription's cost on the overview; undefined before its first cost run. */
function costRow(f: Fixture): CloudCostRow | undefined {
  const c = f.cost;
  if (c.status === '') return undefined;
  const s = summary(f, false);
  if (!s) return { status: c.status, mtd: 0, last_month_same_days: 0 };
  return { status: c.status, currency: s.currency, up_to: s.upTo, mtd: s.mtd, last_month_same_days: s.last, forecast: s.forecast, budget: s.budget };
}

/** The overview's cost KPIs: absent when the currencies differ or none has cost. */
function costKPI(items: CloudSubscriptionRow[]) {
  const withCost = items.map((r) => r.cost).filter((c): c is CloudCostRow => !!c?.currency);
  if (withCost.length === 0 || new Set(withCost.map((c) => c.currency)).size > 1) return undefined;
  return {
    currency: withCost[0].currency!,
    mtd: r2(withCost.reduce((n, c) => n + c.mtd, 0)),
    last_month_same_days: r2(withCost.reduce((n, c) => n + c.last_month_same_days, 0)),
    forecast: r2(withCost.reduce((n, c) => n + (c.forecast ?? 0), 0)),
    budget: r2(withCost.reduce((n, c) => n + (c.budget?.amount ?? 0), 0)),
  };
}

/** Operator on the subscription (admin holds it): may set the budget and the rules. */
const canOperate = () => !!db.me().permissions.operate;
const costForbidden: MockRes = { status: 403, body: { error: 'Budgets and cost alert rules need operator on the subscription.' } };

function getCost(req: MockReq, id: string): MockRes {
  const f = find(id);
  if (!f) return notFound;
  const view = req.query.get('view') || 'actual';
  const group = req.query.get('group') || 'service';
  const fields: Record<string, string> = {};
  if (view !== 'actual' && view !== 'amortized') fields.view = 'actual or amortized.';
  if (!['service', 'resource_group', 'aks'].includes(group)) fields.group = 'service, resource_group or aks.';
  if (Object.keys(fields).length) return invalid('Invalid view.', fields);
  const c = f.cost;
  const body: CloudCost = {
    status: c.status,
    error: c.error,
    cost_at: c.status ? c.at : undefined,
    view: view as CloudCost['view'],
    group: group as CloudCost['group'],
    mtd: 0,
    last_month_same_days: 0,
    days: [],
    groups: [],
    idle: [],
    idle_total: 0,
    olympos_budget: f.budget,
    can_edit: canOperate(),
  };
  const s = summary(f, view === 'amortized');
  if (!s) return { status: 200, body };
  body.currency = s.currency;
  body.month = s.month;
  body.up_to = s.upTo;
  body.mtd = s.mtd;
  body.last_month_same_days = s.last;
  if (view === 'actual') {
    body.forecast = s.forecast;
    body.forecast_note = c.forecastNote;
  }
  if (s.budget) {
    body.budget = s.budget;
    body.daily_budget_pace = r2(s.budget.amount / s.days);
  }
  body.days = s.byDay;
  if (group === 'aks') {
    body.groups = c.aks.map(([key, share]) => ({ key, mtd: r2(s.mtd * share) })).sort((a, b) => b.mtd - a.mtd || a.key.localeCompare(b.key));
  } else {
    const list = group === 'service' ? c.services : c.resourceGroups;
    body.groups = list
      .map(([key, share, g]) => {
        const mtd = r2(s.mtd * share);
        return { key, mtd, last_month_same_days: r2(mtd / (1 + g)) };
      })
      .sort((a, b) => b.mtd - a.mtd || a.key.localeCompare(b.key))
      .slice(0, 100);
  }
  const idle: CloudIdleResource[] = f.findings
    .filter((x) => x.rule_id.startsWith('azure.hygiene.') && isOpen(x) && !isAccepted(x))
    .map((x) => ({ resource_id: x.resource_id, resource_name: x.resource_name, resource_type: x.resource_type, rule_id: x.rule_id, title: x.title, monthly_cost: c.idle[x.resource_name] ?? 0, first_seen: x.first_seen }))
    .sort((a, b) => b.monthly_cost - a.monthly_cost);
  body.idle = idle;
  body.idle_total = r2(idle.reduce((n, x) => n + x.monthly_cost, 0));
  return { status: 200, body };
}

/** A JSON number, or 0 as Go decodes null. */
const numOr0 = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);

function putBudget(req: MockReq, id: string): MockRes {
  const f = find(id);
  if (!f) return notFound;
  if (!canOperate()) return costForbidden;
  const amount = numOr0(req.body?.amount);
  const currency = String(req.body?.currency ?? '')
    .trim()
    .toUpperCase();
  const fields: Record<string, string> = {};
  if (amount <= 0 || amount > 1e9) fields.amount = 'More than 0 and at most 1,000,000,000.';
  if (!/^[A-Z]{3}$/.test(currency) || currency === 'XXX') fields.currency = 'A three-letter currency code.';
  else if (f.cost.currency && currency !== f.cost.currency) fields.currency = `The subscription's cost is in ${f.cost.currency}.`;
  if (Object.keys(fields).length) return invalid('Invalid budget.', fields);
  f.budget = { amount: r2(amount), currency };
  db.record('cloud.budget.updated', 'cloud_subscription', f.sub.subscription_id, `${f.budget.amount} ${currency}`);
  return { status: 200, body: f.budget };
}

function deleteBudget(id: string): MockRes {
  const f = find(id);
  if (!f) return notFound;
  if (!canOperate()) return costForbidden;
  if (!f.budget) return notFound;
  f.budget = undefined;
  db.record('cloud.budget.removed', 'cloud_subscription', f.sub.subscription_id, '');
  return { status: 204 };
}

function getCostRules(id: string): MockRes {
  const f = find(id);
  if (!f) return notFound;
  return { status: 200, body: { rules: f.rules, can_edit: canOperate() } };
}

const RULES: CloudCostRuleId[] = ['budget', 'forecast', 'daily_spike', 'new_costly_resource', 'idle_resource'];

function putCostRules(req: MockReq, id: string): MockRes {
  const f = find(id);
  if (!f) return notFound;
  if (!canOperate()) return costForbidden;
  const list: CloudCostRule[] = Array.isArray(req.body?.rules) ? req.body.rules : [];
  const fields: Record<string, string> = {};
  const seen = new Set<string>();
  const clean: CloudCostRule[] = [];
  for (const r of list) {
    if (seen.has(r.rule)) fields.rules = 'A rule is given twice.';
    seen.add(r.rule);
    const p = r.params ?? {};
    const k = `rules.${r.rule}`;
    const thresholds = Array.isArray(p.thresholds) ? p.thresholds.map(numOr0) : [];
    const factor = numOr0(p.factor);
    const minIncrease = numOr0(p.min_increase);
    const monthly = numOr0(p.monthly_cost);
    const within = numOr0(p.within_days);
    switch (r.rule) {
      case 'budget':
        if (thresholds.length === 0 || thresholds.length > 5) fields[k] = 'From 1 to 5 thresholds.';
        if (thresholds.some((t) => t < 1 || t > 200 || !Number.isInteger(t))) fields[k] = 'Thresholds from 1 to 200 %.';
        clean.push({ rule: r.rule, enabled: !!r.enabled, params: { thresholds: [...thresholds].sort((a, b) => a - b) } });
        break;
      case 'forecast':
        clean.push({ rule: r.rule, enabled: !!r.enabled, params: {} });
        break;
      case 'daily_spike':
        if (factor < 1.1 || factor > 100 || minIncrease < 0 || minIncrease > 1e9) fields[k] = 'A factor from 1.1 to 100 and an increase from 0.';
        clean.push({ rule: r.rule, enabled: !!r.enabled, params: { factor, min_increase: minIncrease } });
        break;
      case 'new_costly_resource':
        if (monthly <= 0 || monthly > 1e9 || within < 1 || within > 30 || !Number.isInteger(within)) fields[k] = 'A monthly cost above 0 and 1 to 30 days.';
        clean.push({ rule: r.rule, enabled: !!r.enabled, params: { monthly_cost: monthly, within_days: within } });
        break;
      case 'idle_resource':
        if (monthly < 0 || monthly > 1e9) fields[k] = 'A monthly cost from 0.';
        clean.push({ rule: r.rule, enabled: !!r.enabled, params: { monthly_cost: monthly } });
        break;
      default:
        fields.rules = `Unknown rule ${String(r.rule)}.`;
    }
  }
  if (Object.keys(fields).length) return invalid('Invalid cost alert rules.', fields);
  for (const r of clean) f.rules = f.rules.map((x) => (x.rule === r.rule ? r : x));
  f.rules.sort((a, b) => RULES.indexOf(a.rule) - RULES.indexOf(b.rule));
  db.record('cloud.cost_alerts.updated', 'cloud_subscription', f.sub.subscription_id, clean.map((r) => `${r.rule} ${r.enabled ? 'on' : 'off'}`).join(', '));
  return { status: 200, body: { rules: f.rules, can_edit: true } };
}
