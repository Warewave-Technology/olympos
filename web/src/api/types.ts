// Types mirror docs/openapi.yaml (components.schemas). Keep them in sync.

export type Role = 'viewer' | 'operator' | 'vault-maker' | 'vault-approver' | 'synthetic-editor' | 'security-admin' | 'report-admin' | 'admin';
export const ROLES: Role[] = ['viewer', 'operator', 'vault-maker', 'vault-approver', 'synthetic-editor', 'security-admin', 'report-admin', 'admin'];

export interface ItemList<T> {
  items: T[];
}

export interface Principal {
  id: string;
  /** `entra:<tenant id>` or `local`. */
  issuer: string;
  /** Entra object ID, or the local user's ID. */
  subject: string;
  /** Entra principals only (removed in v0.6). */
  tenant_id: string;
  object_id: string;
  upn: string;
  display_name: string;
  user_type: string;
  account_enabled: boolean;
}

export interface Permissions {
  read: boolean;
  operate: boolean;
  operate_global: boolean;
  vault_make: boolean;
  vault_approve: boolean;
  admin: boolean;
  admin_global: boolean;
  /** synthetic-editor (or admin) on at least one cluster: create and edit scenarios in scope. */
  synthetic_edit: boolean;
  /** synthetic-editor (or admin) with scope all: scenarios that run on all clusters. */
  synthetic_edit_global: boolean;
  /** Acknowledge and resolve runtime incidents, add notes (operator, security-admin, admin) somewhere in scope. */
  runtime_triage?: boolean;
  /** Create, edit and delete runtime exceptions (security-admin, admin) somewhere in scope. */
  runtime_exceptions?: boolean;
  /** The same with scope all: exceptions for all clusters. */
  runtime_exceptions_global?: boolean;
  /** report-admin (or admin) somewhere in scope: Reports, the editor and the archive of reports in scope. */
  report_edit?: boolean;
  /** The same with scope all: reports over all clusters. */
  report_edit_global?: boolean;
  /** Metrics' Explore (metrics.exploreRole on some cluster, v0.11). */
  metrics_explore?: boolean;
}
export type Permission = keyof Permissions;

export interface Me {
  principal: Principal;
  is_guest: boolean;
  roles: Role[];
  grants: { role: Role; scope: string }[];
  permissions: Permissions;
  csrf_token?: string;
  dev_mode: boolean;
  /** The install's sign-in mode (docs/design/local-auth.md). */
  auth_mode: AuthMode;
  /** Entra mode without the Graph permission: the grant dialog takes a typed object ID. */
  directory_unavailable?: boolean;
}

export type AuthMode = 'local' | 'entra';

export interface Grant {
  id: string;
  principal: Principal;
  is_guest: boolean;
  role: Role;
  scope: string;
  granted_by: string | null;
  granted_by_name: string;
  granted_at: string;
  stale: boolean;
  /** The person belongs to the other sign-in mode: the grant does not authorize. */
  inactive: boolean;
}

/** A local account as Settings › Users shows it. */
export type LocalUserStatus = 'invited' | 'active' | 'stale' | 'disabled';
export interface LocalUser {
  id: string;
  principal_id: string;
  username: string;
  display_name: string;
  email: string;
  status: LocalUserStatus;
  locked: boolean;
  locked_until: string | null;
  failed_count: number;
  mfa_enrolled: boolean;
  password_set: boolean;
  password_changed_at: string | null;
  last_login_at: string | null;
  created_at: string;
  created_by_name: string;
  disabled_at: string | null;
  disabled_by_name: string;
  link_expires_at: string | null;
  link_purpose: '' | 'invite' | 'password_reset' | 'mfa_reset';
  recovery_codes_left: number;
  /** Settings › Users only. */
  roles?: Role[];
  sessions?: number;
}

export interface AccountSession {
  id: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  user_agent: string;
  ip: string;
  current: boolean;
}

export interface Account {
  user: LocalUser;
  sessions: AccountSession[];
  policy: SignInPolicy;
}

export interface SignInPolicy {
  min_password: number;
  max_password: number;
  session_absolute: string;
  session_idle: string;
  inactivity_stale_days: number;
  invite_ttl: string;
}

export interface DirectoryUser {
  /** Local mode: the local user's principal (the grant names it). */
  principal_id?: string;
  /** Local mode: the username. */
  username?: string;
  object_id: string;
  display_name: string;
  upn: string;
  mail: string;
  user_type: string;
  account_enabled: boolean;
  is_guest: boolean;
}

export type Provider = '' | 'azure' | 'aws' | 'gcp' | 'oracle' | 'huawei' | 'onprem';
export type ClusterStatus = 'pending' | 'online' | 'offline' | 'revoked';
export type TransferMode = 'e2e-tls' | 'compressed';
export type ProbeStatus = 'not_installed' | 'pending' | 'online' | 'offline' | 'revoked';

export interface Cluster {
  id: string;
  name: string;
  labels: Record<string, string>;
  provider: Provider;
  provider_label: string;
  provider_override: string;
  region: string;
  api_version: string;
  status: ClusterStatus;
  last_seen_at: string | null;
  agent_version: string;
  bench_enabled: boolean;
  transfer_mode: TransferMode;
  egress_rate_per_gb: number | null;
  cert_expires_at: string | null;
  nodes: number;
  nodes_ready: number;
  cpu_milli: number;
  mem_bytes: number;
  min_kubelet: string;
  version_skew: boolean;
  eol: boolean;
  inventory_at: string | null;
  created_at: string;
  /** The synthetic probe next to the agent (docs/design/synthetic-monitoring.md §2). */
  probe_status: ProbeStatus;
  probe_version: string;
  probe_last_seen_at: string | null;
  /** Optional (openapi extension): distinct node zones. */
  zones?: string[];
  /** Optional (openapi extension): node count per instance type. */
  instance_types?: { instance_type: string; count: number }[];
  /** Optional (openapi extension): wire bytes of backup runs, last 30 days. */
  backup_wire_bytes_30d?: number;
  /** Optional (openapi extension): uncompressed bytes of backup runs, last 30 days. */
  backup_bytes_30d?: number;
}

export interface InstallResponse {
  cluster: Cluster;
  command: string;
  expires_at: string;
  /** The same install for Argo CD, Flux (#59): Secrets with the token once on the cluster, values for Git. */
  gitops?: { secrets: string; values: string };
}

export interface Node {
  name: string;
  provider_id: string;
  kubelet_version: string;
  region: string;
  zone: string;
  instance_type: string;
  cpu_milli: number;
  mem_bytes: number;
  roles: string[];
  ready: boolean;
  seen_at: string;
}

export type Engine = '' | 'postgresql' | 'clickhouse' | 'vault';

export interface Target {
  id: string;
  cluster_id: string;
  cluster_name: string;
  namespace: string;
  service: string;
  port: number;
  port_name: string;
  engine: Engine;
  vault_provider: '' | 'hashicorp' | 'openbao';
  tls_server_name: string;
  /** A changed olympos.io/tls-server-name waiting for an admin; null when none. */
  tls_server_name_pending?: string | null;
  tls_server_name_changed_at?: string | null;
  detected_version: string;
  tls_ok: boolean | null;
  status: 'candidate' | 'configured' | 'gone';
  first_seen_at: string;
  last_seen_at: string;
}

export interface AttentionItem {
  kind: 'agent_offline' | 'backup_failed' | 'backup_missed' | 'approvals' | 'eol' | 'critical_cves' | 'backup_partial' | 'self_backup_unset' | 'self_backup_failed' | 'self_backup_partial' | 'kek_purgeable' | 'kek_recovery_unknown' | 'target_tls_changed' | 'synthetic_credential_broken';
  severity: 'crit' | 'warn';
  label: string;
  detail: string;
  link: string;
}

export interface Dashboard {
  attention: AttentionItem[];
  totals: {
    clusters: number;
    agents_online: number;
    nodes: number;
    cpu_milli: number;
    mem_bytes: number;
    versions: number;
    version_min: string;
    version_max: string;
    skew_clusters: number;
    offline_agents: number;
    offline_detail: string;
  };
  version_matrix: { minor: string; clusters: number; eol: boolean }[];
  providers: { provider: string; label: string; clusters: number; nodes: number }[];
  clusters: Cluster[];
  refreshed_at: string | null;
}

// ---------------------------------------------------- notifications
export interface Channel {
  id: string;
  kind: 'slack';
  name: string;
  slack_channel_id: string;
  routes: string[];
  /** May carry scheduled reports (their summary and PDF): an admin's decision. */
  reports: boolean;
  created_at: string;
  /** Last delivery attempt (null = not yet). */
  last_delivery_at?: string | null;
  last_delivery_ok?: boolean | null;
  last_delivery_error?: string;
}
export interface Route {
  event_type: string;
  channel_ids: string[];
}
export interface Routes {
  catalog: { event_type: string; description: string; opt_in: boolean }[];
  routes: Route[];
}

// ---------------------------------------------------- destinations
export type SecretSource = 'keyvault_ref' | 'stored';
export interface SecretSourceInput {
  source: SecretSource;
  ref?: string;
  value?: string;
}
export type DestinationKind = 'azure_blob' | 's3' | 'nfs';
export type DestinationAuth = 'managed_identity' | 'sas_token' | 'access_key' | 'none';
/**
 * docs/openapi.yaml DestinationInput. Fields by kind:
 * azure_blob: account, container, auth managed_identity|sas_token (+ sas), endpoint_override;
 * s3: bucket, region, endpoint_override, path_style, auth access_key + access_key_id + secret_key;
 * nfs: path (below a GET /destinations/mounts mount). PATCH is partial; kind cannot change.
 */
export interface DestinationInput {
  name?: string;
  kind?: DestinationKind;
  prefix?: string;
  endpoint_override?: string;
  account?: string;
  container?: string;
  auth?: DestinationAuth;
  sas?: SecretSourceInput;
  bucket?: string;
  region?: string;
  path_style?: boolean;
  access_key_id?: string;
  secret_key?: SecretSourceInput;
  path?: string;
}
export interface DestinationMount {
  name: string;
  path: string;
  writable: boolean;
}
export interface DestinationTestStep {
  name: 'write' | 'read' | 'tag' | 'delete_refused' | 'sas_permissions' | 'sas_expiry' | 'endpoint' | 'path' | 'object_lock';
  ok: boolean;
  detail: string;
}
export interface DestinationTest {
  ok: boolean;
  can_delete: boolean;
  steps: DestinationTestStep[];
  sas: {
    permissions: string;
    expires_at: string | null;
    missing: string[];
    extra: string[];
    scope: 'container' | 'account' | 'service' | 'unknown';
  } | null;
  error?: string;
  probe_path?: string;
}
export interface DestinationTestFailed {
  error: string;
  fields?: Record<string, string>;
  test?: DestinationTest;
}
export interface Destination {
  id: string;
  name: string;
  kind: DestinationKind;
  prefix: string;
  endpoint_override: string;
  auth: DestinationAuth;
  // azure_blob
  account: string;
  container: string;
  sas_source: '' | SecretSource;
  sas_ref: string;
  sas_expires_at: string | null;
  sas_permissions: string;
  // s3
  bucket?: string;
  region?: string;
  path_style?: boolean;
  access_key_id?: string;
  secret_key_source?: '' | SecretSource;
  secret_key_ref?: string;
  // nfs
  path?: string;
  last_test_at: string | null;
  last_test_ok: boolean | null;
  last_test?: DestinationTest | null;
  jobs: number;
  /** Number of destination groups this destination is a member of. */
  groups?: number;
  /** Backup runs with a copy record on this destination; such a destination cannot be deleted. */
  copies?: number;
  created_at?: string;
  /** Only on create/patch responses. */
  warnings?: string[];
}
/** docs/openapi.yaml DestinationGroupInput: create needs name and member_ids; PATCH takes any. */
export interface DestinationGroupInput {
  name?: string;
  description?: string;
  /** 2 to 4 distinct destination ids in order; the first is the default restore copy. */
  member_ids?: string[];
}
export interface DestinationGroupMember {
  id: string;
  name: string;
  kind: DestinationKind;
}
/** A set of destinations a backup job writes one dump to (docs/design/destination-groups.md). */
export interface DestinationGroup {
  id: string;
  name: string;
  description: string;
  /** In position order. */
  members: DestinationGroupMember[];
  /** Jobs using the group (a count only, deleted jobs included). */
  jobs: number;
  created_at: string;
  updated_at: string;
}

// ---------------------------------------------------- backups
export interface CredentialInput {
  source: SecretSource;
  ref?: string;
  username: string;
  password?: string;
}
export interface Retention {
  daily: number;
  weekly: number;
  monthly: number;
}
export interface BackupJobInput {
  target_id?: string;
  credential?: CredentialInput;
  /** Exactly one of destination_id and destination_group_id; on PATCH, setting one clears the other. */
  destination_id?: string;
  destination_group_id?: string;
  engine_options?: Record<string, unknown>;
  cron?: string;
  timezone?: string;
  retention?: Retention;
  enabled?: boolean;
  notify_channel_id?: string | null;
  /** Also send backup.succeeded for this job. */
  notify_on_success?: boolean;
  /** The job's recovery point objective in seconds; null: 1.5 × the longest interval of the schedule. */
  target_rpo_seconds?: number | null;
  /** An object turns restore tests on (absent keys take their defaults), null turns them off, absent keeps the option. */
  restore_test?: RestoreTestOptionInput | null;
}
/** partial = a destination group run that wrote some but not all of its copies. */
export type RunStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'missed' | 'partial';
/** One destination's result of a run. */
export interface BackupRunCopy {
  destination_id: string;
  destination_name: string;
  destination_kind: DestinationKind;
  status: 'succeeded' | 'failed';
  /** May be set on a failed copy; it is not a restore source then. */
  blob_path: string;
  bytes: number;
  sha256: string;
  tier: string;
  error: string;
}
export interface BackupRun {
  id: string;
  job_id: string;
  target_service: string;
  cluster_name: string;
  engine: string;
  trigger: 'schedule' | 'manual' | 'test';
  status: RunStatus;
  scheduled_for: string | null;
  tier: '' | 'daily' | 'weekly' | 'monthly';
  started_at: string | null;
  finished_at: string | null;
  bytes: number;
  wire_bytes: number;
  blob_path: string;
  sha256: string;
  error: string;
  /** Counts every run queued for one activation: 1 = the first, +1 per retry after an agent disconnect and per repair (repair_of set). */
  attempt?: number;
  /** The destination the run wrote to when it wrote to exactly one, else the job's destination or group name. */
  destination_name?: string;
  /** One result per destination in write order; empty for runs from before destination groups. */
  copies?: BackupRunCopy[];
  /** The run whose missing copies this run completes. */
  repair_of?: string | null;
  /** A queued run is not started before then (repairs wait 5 min, 30 min, 2 h); null = as soon as a worker is free. */
  not_before?: string | null;
  created_at?: string;
  /** Optional (openapi extension): dry-run checklist steps. */
  steps?: { name: string; ok: boolean; detail: string }[];
  /** native: a ClickHouse native run (no repairs, no restore commands by hand); logical: every other run. */
  method?: 'native' | 'logical';
  /** How many objects a native run stored; null for logical runs and for a native run that has not finished. */
  objects?: number | null;
  /** What the databases held on disk when the run read them; null when it is not known. */
  source_bytes?: number | null;
  /** GET /backup/runs/{id}: "weekly" when a daily native run is kept as long as weekly, since an incremental based on it succeeded (R45). */
  kept_as?: string;
}
/** GET /backup/settings: what the backup wizard needs to know about the server. */
export interface BackupSettings {
  /** The ingest endpoint of native ClickHouse backups is on (ingest.url is set). */
  ingest_enabled: boolean;
}
/** Ready-to-copy restore commands of one successful run (F19). */
export interface RestoreCopy {
  destination_id: string;
  name: string;
  kind: DestinationKind;
  /** The copy the steps are built from. */
  selected: boolean;
  /** The run that wrote this copy: the guide's run, or a repair of it. */
  run_id: string;
  taken_at: string | null;
}
export interface RestoreGuide {
  doc: string;
  steps: { title: string; commands: string; note?: string }[];
  /** Succeeded copies in member order, then copies repairs completed later. */
  copies?: RestoreCopy[];
}
export interface BackupRunDetail extends BackupRun {
  restore: RestoreGuide | null;
  /** Partial run with a repair queued: when the repair starts (its not_before). */
  next_repair_at?: string | null;
}
/** GET /backup/self: the built-in olympos-self job (Olympos' own database). */
export interface SelfBackup {
  configured: boolean;
  job: {
    id: string;
    /** Set when the job writes to one destination. */
    destination_id: string | null;
    /** Set when the job writes to every destination of a group. */
    destination_group_id?: string | null;
    /** Name of the destination or the group. */
    destination_name: string;
    cron: string;
    timezone: string;
    retention: Retention;
    enabled: boolean;
    notify_channel_id: string | null;
    created_at: string;
  } | null;
  runs: BackupRun[];
  /** Restore commands for the latest succeeded or partial original run. */
  restore?: RestoreGuide | null;
  /** Per current destination (member order): when the self-backup last wrote a successful copy there. */
  destinations_last_success?: DestinationLastSuccess[];
}
/** GET/PUT /audit/settings: where raw audit reports are kept. */
export interface AuditSettings {
  raw_destination: { id: string; name: string; kind: string } | null;
}
export interface AuditSettingsInput {
  raw_destination_id: string | null;
}

export interface SelfBackupInput {
  destination_id?: string;
  destination_group_id?: string;
  cron?: string;
  timezone?: string;
  retention?: Retention;
  enabled?: boolean;
}
export interface BackupJob {
  id: string;
  target: Target;
  engine: string;
  /** Null for a vault target: its backups use the vault's Olympos AppRole, not a credential of the job. */
  credential: { id: string; source: string; ref: string; username: string } | null;
  /** Set for a job that writes to one destination, else null. */
  destination: { id: string; name: string } | null;
  /** Set for a job that writes to a destination group, else null. */
  destination_group: { id: string; name: string; members: string[] } | null;
  engine_options: Record<string, unknown>;
  cron: string;
  timezone: string;
  retention: Retention;
  enabled: boolean;
  paused_reason: string;
  notify_channel_id: string | null;
  notify_on_success?: boolean;
  /** The job's own recovery point objective in seconds, null for the default. */
  target_rpo_seconds?: number | null;
  /** What scheduled reports measure RPO met against. */
  effective_target_rpo_seconds?: number;
  next_run_at: string | null;
  last_run: BackupRun | null;
  /** Per current destination (member order): when the job last wrote a successful copy there. */
  destinations_last_success?: DestinationLastSuccess[];
  estimated_monthly_bytes: number;
  estimated_monthly_cost: number | null;
  /** Test restores (docs/design/restore-tests.md): null when off, and always for Vault and Olympos's own backup. */
  restore_test: RestoreTestOption | null;
  /** The job's latest restore test, kept after the option is turned off; null when it never ran. */
  last_restore_test: RestoreTestRunSummary | null;
  created_at: string;
}
/** docs/openapi.yaml DestinationLastSuccess. */
export interface DestinationLastSuccess {
  destination_id: string;
  name: string;
  /** When the latest successful copy there finished; null when there is none. */
  last_success_at: string | null;
}
export interface ConnectionTest {
  ok: boolean;
  server_version: string;
  tls: boolean;
  privileges: { name: string; ok: boolean; detail: string }[];
  databases: string[];
  error: string;
  /** What failed, when the server can tell: the target's certificate (CAs), the credential, or the agent. */
  error_kind?: 'tls' | 'auth' | 'offline';
}
export interface SchedulePreview {
  next: string[];
  description: string;
}

// ---------------------------------------------------- vaults
export interface KVMount {
  path: string;
  version: 1 | 2;
  managed: boolean;
  description: string;
}
export interface Vault {
  id: string;
  target: Target;
  /** Olympos labels of the vault's cluster (filtering). */
  cluster_labels?: Record<string, string>;
  provider: 'hashicorp' | 'openbao';
  version: string;
  status: 'discovered' | 'configured' | 'error' | 'gone';
  kv_mounts: KVMount[];
  configured_by_name: string;
  configured_at: string | null;
  secret_id_rotated_at: string | null;
  last_index_at: string | null;
  secrets: number;
  drift: number;
  /** Open change requests (pending, approved or applying) on the vault. */
  waiting: number;
  /** From the cluster label env; Production and No env are treated as production. */
  environment: Environment;
  last_error: string;
}
/** GET /vaults/search?q= result: a vault, or a secret path inside one. */
export interface VaultSearchHit {
  match: 'vault' | 'path';
  vault_id: string;
  vault_name: string;
  provider: string;
  cluster_id: string;
  cluster_name: string;
  namespace: string;
  /** path matches only */
  mount?: string;
  path?: string;
  keys?: number;
  environment: Environment;
}
export interface VaultInspect {
  version: string;
  sealed: boolean;
  mounts: KVMount[];
}
export interface SecretSummary {
  mount: string;
  path: string;
  keys: number;
  current_version: number;
  updated_time: string | null;
  managed: boolean;
}
/** From the cluster label env (case-insensitive): prod/production, staging/stg, any other value, or missing = No env. */
export interface Environment {
  /** Production, Staging, the label with its first letter upper-cased, or No env. */
  label: string;
  tone: 'production' | 'staging' | 'other';
  /** Production and No env are treated as production: changing a secret needs the confirmation. */
  treated_as_production: boolean;
}
/** Who wrote a version of a secret. */
export interface Writer {
  /** olympos: through a change request; imported: it existed when the mount was first indexed; outside: written without Olympos. */
  kind: 'olympos' | 'imported' | 'outside';
  /** olympos only */
  request_id?: string;
  /** olympos only: the request's maker (absent when unknown) */
  maker?: string;
  /** olympos only: the request's approver (absent when unknown) */
  approver?: string;
}
/** One secret of GET /vaults/{id}/secrets. */
export interface SecretRow {
  mount: string;
  path: string;
  /** Number of keys; their names are not listed. */
  keys: number;
  /** The current version. */
  version: number;
  changed_at: string | null;
  written_by: Writer;
  /** The first that applies: a request is open (waiting), an open drift finding, no change since the first index; else empty. */
  status: 'waiting' | 'drift' | 'never_changed' | '';
  open_request_id: string | null;
}
export interface SecretsCounts {
  waiting: number;
  drift: number;
  not_changed_180d: number;
}
export interface SecretsPage {
  items: SecretRow[];
  /** Secrets that match every filter. */
  total: number;
  page: number;
  per_page: number;
  /** Over the vault, or the chosen mount; no other filter applies. */
  counts: SecretsCounts;
  /** Every folder that holds a secret, at any depth, with a trailing slash, without the mount; at most 500. */
  folders: string[];
  folders_truncated: boolean;
}
export interface KeyChange {
  op: 'create' | 'replace' | 'delete';
  key: string;
}
export interface SecretVersion {
  version: number;
  created_time: string;
  deletion_time: string;
  destroyed: boolean;
  by_olympos: boolean;
  state: 'kept' | 'soft_deleted' | 'destroyed';
  written_by: Writer;
  /** The key operations of the request that wrote the version, ordered by key; null when they are unknown. */
  keys_changed: KeyChange[] | null;
}
export interface KeyInfo {
  key: string;
  version: number | null;
  changed_at: string | null;
  request_id: string | null;
  source: 'olympos' | 'imported' | 'unknown';
}
export interface SecretDetail {
  mount: string;
  path: string;
  keys: string[];
  current_version: number;
  /** Recorded at the mount's first index: the versions up to it were imported. */
  baseline_version: number;
  updated_time: string | null;
  managed: boolean;
  environment: Environment;
  /** Who wrote current_version. */
  written_by: Writer;
  versions: SecretVersion[];
  /** Open change requests on this mount and path: 0 or 1. */
  pending_change_requests: number;
  /** The open change request on the secret. */
  open_request_id: string | null;
  /** One entry per key, in the order of keys. Never a value. */
  key_info: KeyInfo[];
}
export type ChangeOp = 'create' | 'replace' | 'delete' | 'destroy_history';
export interface ChangeItemInput {
  mount: string;
  path: string;
  key?: string;
  op: ChangeOp;
  value?: string;
  base_version?: number;
  versions?: number[];
}
export interface ChangeRequestInput {
  vault_id: string;
  justification: string;
  items: ChangeItemInput[];
  /** The maker confirms changing a production secret; required (true) when the environment is treated as production. */
  production_confirmed?: boolean;
  /** The maker acknowledges that a new value equals one they wrote on the same key before. */
  reuse_acknowledged?: boolean;
}
export type CRStatus = 'pending' | 'approved' | 'applying' | 'applied' | 'rejected' | 'expired' | 'failed' | 'cancelled';
export interface ChangeRequest {
  id: string;
  /** Optional (openapi extension): short display number, e.g. CR-0142. */
  number?: string;
  /** namespace is an optional extension; the SPA falls back to GET /vaults. */
  vault: { id: string; name: string; cluster_name: string; provider: string; version?: string; namespace?: string };
  maker: Principal;
  checker: Principal | null;
  justification: string;
  status: CRStatus;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  decision_comment: string;
  applied_at: string | null;
  failure: string;
  /** apply_error | apply_unknown | conflict | unverified ('' unless failed). */
  failure_code?: string;
  can_approve: boolean;
  approve_disabled_reason: string;
  can_cancel: boolean;
  items: {
    id: string;
    mount: string;
    path: string;
    key: string | null;
    op: ChangeOp;
    base_version: number;
    versions: number[];
    fingerprint: string;
  }[];
  events: {
    at: string;
    kind: 'opened' | 'approved' | 'applying' | 'rejected' | 'applied' | 'failed' | 'expired' | 'cancelled' | string;
    actor_name: string;
    details: Record<string, unknown>;
  }[];
  /** Optional (openapi extension): eligible approvers excluding the maker. */
  eligible_approvers?: number;
  /** The request's one secret path. Empty for requests opened before v0.8 on several paths. */
  mount: string;
  path: string;
  environment: Environment;
  /** The maker confirmed changing a production secret (stored only when the environment is treated as production). */
  production_confirmed: boolean;
  /** GET /change-requests/{id} only, and only for a viewer who may decide the request: new values equal to one Olympos applied on the same key before. Never a fingerprint. */
  reuse_warnings?: { key: string; version: number }[];
}
export type PreflightCheckId = 'base_version' | 'open_request' | 'eligible_approvers' | 'reuse' | 'expiry';
export interface PreflightCheck {
  id: PreflightCheckId;
  ok: boolean;
  /** base_version, open_request and eligible_approvers block; reuse is acknowledged instead; expiry is information. */
  blocking?: boolean;
  message: string;
  /** base_version only */
  current_version?: number;
  /** base_version only, when the version moved: "maker → approver" or "outside Olympos". */
  changed_by?: string;
  /** open_request only, when another request is open. */
  open_request_id?: string;
}
export interface PreflightItem {
  key: string;
  op: ChangeOp;
  /** Fingerprint of the new value; empty for delete and destroy_history. */
  fingerprint: string;
  /** The caller wrote this value on this key before, through a request Olympos applied. */
  reused: boolean;
}
/** POST /change-requests/preflight: the checks of a draft, nothing stored. */
export interface Preflight {
  /** Every blocking check passed. */
  ok: boolean;
  environment: Environment;
  /** When the request would expire if nobody decides. */
  expires_at: string;
  /** In this order: base_version, open_request, eligible_approvers, reuse, expiry. */
  checks: PreflightCheck[];
  items: PreflightItem[];
  /** Who could approve the request now, the maker excluded, sorted by name. */
  eligible_approvers: { id: string; name: string }[];
}
export type ChangeRequestRefusalCode = 'path_locked' | 'base_version_moved' | 'no_eligible_approvers' | 'production_confirmation_required' | 'reuse_not_acknowledged' | 'rate_limited' | 'vault_unreachable';
/** A coded refusal of a change request or of its checks (409, 422, 429, 503). */
export interface ChangeRequestRefusal {
  error: string;
  code: ChangeRequestRefusalCode;
  /** path_locked: the open request on this secret */
  open_request_id?: string;
  /** base_version_moved: the secret's current version (0 when it no longer exists) */
  current_version?: number;
  /** base_version_moved: who wrote current_version: "maker → approver" or "outside Olympos". */
  changed_by?: string;
  /** reuse_not_acknowledged: the keys whose new value is a reused one */
  keys?: string[];
}

// ---------------------------------------------------- restores (docs/design/ui-restore.md)
export type RestoreStatus = 'pending' | 'approved' | 'running' | 'succeeded' | 'failed' | 'rejected' | 'expired' | 'cancelled';
export type RestoreEngine = 'postgresql' | 'clickhouse' | 'vault';
/** POST /restores and /restores/check. credential.password and vault_token are write-only. */
export interface RestoreInput {
  run_id: string;
  /** The copy to read (group runs); null = the copy the run's restore guide selects. */
  copy_destination_id?: string | null;
  target_id: string;
  /** PostgreSQL, ClickHouse: databases in the backup; empty = all. Vault: none. */
  databases?: string[];
  /** PostgreSQL only: restore roles from globals.sql (default on; off without a superuser). */
  globals?: boolean | null;
  tls_ca_pem?: string;
  /** PostgreSQL, ClickHouse: the target's admin login. */
  credential?: CredentialInput;
  /** Vault/OpenBao: a token of the new Vault that may call sys/storage/raft/snapshot-force. */
  vault_token?: string;
  /** 10–2000 characters; not checked by /restores/check. */
  justification: string;
  /** Admins on both clusters start the request without a checker. */
  break_glass?: boolean;
  /** A native ClickHouse backup: as in the backup (the default: the rebuild of a system) or next to the source. */
  native_form?: RestoreNativeForm;
}
/** How a native ClickHouse restore lays out what it restores (docs/design/clickhouse-replicated-databases.md). */
export type RestoreNativeForm = 'as_in_backup' | 'next_to_source';
export interface RestoreOptions {
  globals?: boolean;
  /** PostgreSQL: the credential is a superuser (owners and privileges are kept). */
  superuser?: boolean;
  tls_ca_pem?: string;
  /** Open-time findings: existing empty databases restored into, no superuser. */
  notes?: string[];
  server_version?: string;
  /** A native ClickHouse request: what the check decided when it was opened; the checker approves this list, and the restore does not start when the check at start decides otherwise. */
  native?: RestoreNativeOptions;
}
/** The databases a native restore restores and every object of them it leaves out, with the reason. */
export interface RestoreNativeOptions {
  databases: string[];
  excluded: RestoreNativeObject[];
  /** Absent for a request opened before forms: next to the source. */
  form?: RestoreNativeForm;
  /** The restored databases that are Replicated in the backup. */
  replicated_databases?: string[];
}
export interface RestoreTargetReport {
  /** Selected databases that exist on the target: true when they hold user objects. */
  existing: Record<string, boolean>;
  superuser: boolean;
  /** Vault/OpenBao */
  initialized: boolean;
  sealed: boolean;
  /** The token holds update and sudo (or root) on sys/storage/raft/snapshot-force. */
  can_snapshot_force: boolean;
  /** An HA node that is not the active node. */
  standby: boolean;
  /** sys/capabilities-self refused the token (HTTP 401/403). */
  capabilities_denied: boolean;
  server_version: string;
}
/** POST /restores/check: 200 with ok=false, error and fields when a check failed. */
export interface RestoreCheck {
  ok: boolean;
  error?: string;
  fields?: Record<string, string>;
  engine: RestoreEngine;
  copy_destination_id: string | null;
  /** The run that wrote the copy (the run or one of its repairs). */
  copy_run_id: string | null;
  databases_in_backup: string[] | null;
  /** What would be restored. */
  databases: string[] | null;
  options: RestoreOptions;
  report: RestoreTargetReport | null;
  /** A native ClickHouse copy: every object of the selected databases and what the restore does with it; null for other copies. */
  native?: RestoreNativeCheck | null;
}
/** One object of a native backup: allowed objects are created by the restore; the others are left out, with the reason. */
export interface RestoreNativeObject {
  database: string;
  name: string;
  /** table | view | materialized_view | dictionary | other */
  kind: string;
  allowed: boolean;
  reason?: string;
}
export interface RestoreNativeCheck {
  /** When the copy's chain does not verify: the objects its own signed manifest lists, every one left out (or none). */
  objects: RestoreNativeObject[];
  form?: RestoreNativeForm;
  replicated_databases?: string[];
}
/** restore_requests.progress: the latest progress of a running restore ({} before it starts). */
export interface RestoreProgress {
  /** verify (the checksum pass) | check (the target re-check) | globals (PostgreSQL roles) | restore. A restore test also writes start, checks and remove. */
  phase?: string;
  database?: string;
  table?: string;
  /** Bytes of the backup read in the current phase, of total. */
  bytes?: number;
  total?: number;
  done?: string[];
  /** Databases created on the target so far: they stay after a failure. */
  created?: string[];
  /** A restore test that failed: the phase it failed in (start, verify, check, restore or checks), kept when the server's removal replaces phase. Since v0.7.0-rc.2. */
  failed_phase?: string;
}
/** One database (or the Vault snapshot) of a restore result. */
export interface RestoreItem {
  name: string;
  status: 'succeeded' | 'failed' | 'skipped' | string;
  bytes: number;
  duration_seconds: number;
  tables: number;
  /** Rows written (ClickHouse). */
  rows: number;
  /** What was not restored, with the reason. */
  skipped?: string[];
  error?: string;
  /** Restore tests: the item's tables one by one, at most 500, failures first. */
  table_results?: TableResult[];
  /** How many tables the list leaves out. */
  table_results_truncated?: number;
}
/** One table of a restore test's item (internal/backup TableResult). */
export interface TableResult {
  /** schema.table (PostgreSQL) or the table (ClickHouse). */
  name: string;
  kind: string;
  rows_backup?: number;
  rows_restored?: number;
  /** match | mismatch | read | not_read | unreadable | left_out | created */
  status: string;
  reason?: string;
}
/** restore_requests.result ({} until the restore ends). */
export interface RestoreResult {
  items?: RestoreItem[];
  notes?: string[];
  created?: string[];
}
/** A restore request. Never carries a password or a token. */
export interface RestoreRequest {
  id: string;
  status: RestoreStatus;
  engine: RestoreEngine;
  source: {
    run_id: string;
    copy_run_id: string;
    target_id: string;
    cluster_id: string;
    cluster_name: string;
    namespace: string;
    service: string;
    destination_id: string;
    destination_name: string;
    destination_kind: DestinationKind | string;
  };
  target: { id: string; cluster_id: string; cluster_name: string; namespace: string; service: string; port: number; vault_provider?: string };
  databases: string[];
  options: RestoreOptions;
  /** The target login's public part; null once the request has ended. */
  credential: { source: SecretSource; ref?: string; username: string } | null;
  has_vault_token: boolean;
  maker: Principal;
  checker: Principal | null;
  justification: string;
  /** Started by the maker without a checker; the maker is the decider. */
  break_glass: boolean;
  created_at: string;
  /** When a pending request expires. */
  expires_at: string;
  decided_at: string | null;
  decision_comment: string;
  /** When an approved request that has not started expires (approval + 24 h). */
  approved_expires_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  progress: RestoreProgress | null;
  result: RestoreResult | null;
  error: string;
  can_approve: boolean;
  approve_disabled_reason: string;
  can_cancel: boolean;
}

// ---------------------------------------------------- audit
export type AuditTool = 'kubescape' | 'polaris' | 'kube-bench';
export interface AuditScheduleInput {
  tool?: AuditTool;
  frameworks?: ('nsa' | 'cis' | 'mitre')[];
  scope_selector?: string;
  cron?: string;
  timezone?: string;
  enabled?: boolean;
  notify_channel_id?: string | null;
}
/** One kube-bench result on a node. */
export interface BenchCheck {
  id: string;
  section: string;
  section_text: string;
  node_type: string;
  description: string;
  status: 'PASS' | 'FAIL' | 'WARN' | 'INFO';
  scored: boolean;
  remediation: string;
  actual_value?: string;
  expected_result?: string;
  reason?: string;
}
export interface BenchNode {
  node_name: string;
  benchmark: string;
  state: string;
  pass: number;
  fail: number;
  warn: number;
  control_plane_na: boolean;
  message: string;
  /** Optional: cluster name, when runs are listed across clusters. */
  cluster_name?: string;
  duration_s?: number;
  /** Every result (run detail only; empty for runs stored before checks were kept). */
  checks?: BenchCheck[];
}
export interface AuditRun {
  id: string;
  schedule_id: string | null;
  tool: AuditTool | string;
  cluster_id: string;
  cluster_name: string;
  status: 'queued' | 'running' | 'succeeded' | 'failed' | 'missed';
  started_at: string | null;
  finished_at: string | null;
  score: number | null;
  new_findings: number;
  resolved_findings: number;
  /** Short reason, e.g. "agent_offline" or "framework 'cis-v1.23-t1.0.1' not found". */
  error: string;
  /** Full tool output (stderr/stdout), run detail only (GET /audit/runs/{id}). */
  log?: string;
  details?: Record<string, unknown>;
  bench_nodes?: BenchNode[];
}
export interface AuditSchedule extends AuditScheduleInput {
  id: string;
  tool: AuditTool;
  next_run_at: string | null;
  clusters: number;
  last_run: AuditRun | null;
}
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export interface Finding {
  id: string;
  source: string;
  cluster_id: string;
  cluster_name: string;
  control_id: string;
  severity: Severity;
  resource_ref: string;
  title: string;
  details: Record<string, unknown>;
  status: 'open' | 'resolved';
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
}

// ---------------------------------------------------- security
export type ScanStatus = 'pending' | 'scanning' | 'scanned' | 'missing_credential' | 'unavailable' | 'failed';
export interface Image {
  digest: string;
  repo: string;
  tags: string[];
  clusters: number;
  workloads: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  /**
   * unavailable = the digest is not in the registry (locally built or retagged, e.g. kind
   * node images); failed = transient error, retried automatically (scan_attempts, next_retry_at).
   */
  scan_status: ScanStatus;
  /** Why the last scan did not succeed (also on list items). */
  scan_error?: string;
  scan_attempts?: number;
  next_retry_at?: string | null;
  /**
   * tag = the running digest is not in the registry; the registry's image with the same tag
   * was scanned instead (results may differ from what runs). '' / digest = scanned by digest.
   */
  scanned_by?: '' | 'digest' | 'tag';
  last_scanned_at: string | null;
  /** Vulnerabilities (any severity) that have a fixed version. */
  fixable?: number;
  /** Optional (openapi extension): matched registry credential host pattern. */
  registry?: string;
}
export interface ImageDetail extends Image {
  usage: { cluster_id: string; cluster_name: string; namespace: string; workload_kind: string; workload_name: string; container: string }[];
  vulns: { cve_id: string; severity: string; package: string; installed: string; fixed_in: string; title: string }[];
}
export interface KyvernoPolicy {
  cluster_id: string;
  cluster_name: string;
  /** ClusterPolicy | Policy (legacy kyverno.io) or a policies.kyverno.io CEL kind. */
  kind?: string;
  namespace: string;
  name: string;
  mode: 'Enforce' | 'Audit';
  rules: number;
  rule_names?: string[];
  fail_count: number;
  ready: boolean;
}
export interface KyvernoViolation {
  rule: string;
  result: string;
  severity: string;
  message: string;
  resource_kind: string;
  resource_namespace: string;
  resource_name: string;
}
/** GET /security/kyverno/policy */
export interface KyvernoPolicyDetail extends KyvernoPolicy {
  /** The policy spec as stored in the cluster (metadata trimmed). */
  spec: Record<string, unknown>;
  /** The whole object as YAML (apiVersion, kind, name, spec). */
  yaml: string;
  violations: KyvernoViolation[];
}
export interface NetpolNamespace {
  cluster_id: string;
  cluster_name: string;
  namespace: string;
  policy_count: number;
  default_deny: boolean;
  excluded: boolean;
}
export interface NetpolWorkload {
  kind: string;
  name: string;
  /** Pod template labels. */
  labels: Record<string, string>;
  ports: number[];
  /** Optional extension: container port names → numbers (named ports in policies). */
  named_ports?: Record<string, number>;
}
/** GET /security/netpol/namespace */
export interface NetpolNamespaceDetail {
  cluster_id: string;
  cluster_name: string;
  namespace: string;
  namespace_labels: Record<string, string>;
  default_deny: boolean;
  excluded: boolean;
  /** spec: networking.k8s.io/v1 NetworkPolicySpec as in the cluster. */
  policies: { name: string; spec: Record<string, unknown>; yaml: string }[];
  workloads: NetpolWorkload[];
  other_namespaces: { name: string; labels: Record<string, string> }[];
}

// ---------------------------------------------------- per-cluster summaries (cluster overview level)
/** GET /security/clusters */
export interface SecurityClusterSummary {
  cluster_id: string;
  cluster_name: string;
  provider: string;
  status: string;
  images: number;
  workloads: number;
  critical: number;
  high: number;
  images_with_critical: number;
  not_scanned: number;
  kyverno_installed: boolean;
  kyverno_policies: number;
  kyverno_failures: number;
  namespaces: number;
  namespaces_without_default_deny: number;
  /** Open sensitive-data findings (credential-like values in ConfigMaps). */
  sensitive_data?: number;
  sensitive_data_high?: number;
}
/** GET /security/secrets: one Kubernetes Secret of the opt-in inventory (names and key names only). Not the Vault secret row, see SecretRow. */
export interface K8sSecretRow {
  cluster_id: string;
  cluster_name: string;
  namespace: string;
  name: string;
  type: string;
  keys: string[];
  keys_unknown: boolean;
  referenced_by: string[];
  managed_by: string;
  created_at: string | null;
  first_seen_at: string;
  last_referenced_at: string | null;
  findings: string[];
}
export interface SecretInventory {
  clusters: { cluster_id: string; cluster_name: string; enabled: boolean }[];
  items: K8sSecretRow[];
  fix: string;
}
export interface AuditClusterRun {
  tool: AuditTool | string;
  run_id: string;
  status: string;
  score: number | null;
  finished_at: string | null;
  new_findings: number;
}
/** GET /audit/clusters */
export interface AuditClusterSummary {
  cluster_id: string;
  cluster_name: string;
  provider: string;
  bench_enabled: boolean;
  last_runs: AuditClusterRun[];
  open_findings: { critical: number; high: number; medium: number; low: number };
}
/** GET /backup/clusters */
export interface BackupClusterSummary {
  cluster_id: string;
  cluster_name: string;
  targets: number;
  candidates: number;
  jobs: number;
  jobs_enabled: number;
  /** Original runs; partial = wrote some copies and its repairs did not complete them. */
  last_24h: { succeeded: number; failed: number; missed: number; partial?: number };
  last_success_at: string | null;
  bytes_30d: number;
}
export interface RegistryInput {
  host_pattern: string;
  username?: string;
  password?: SecretSourceInput;
}
export interface Registry {
  id: string;
  host_pattern: string;
  username: string;
  /** '' = anonymous; managed_identity is an openapi extension (ACR only). */
  credential_source: '' | SecretSource | 'managed_identity';
  credential_ref: string;
  images: number;
  created_at: string;
  /** Last pull through this entry (null = not yet). */
  last_pull_at?: string | null;
  last_pull_ok?: boolean | null;
  last_pull_error?: string;
}
export interface UnmatchedRegistry {
  host: string;
  images: number;
  example_repo: string;
}

export interface ActivityEntry {
  id: string;
  at: string;
  actor_id: string | null;
  actor_name: string;
  actor_kind: 'user' | 'system' | 'agent';
  action: string;
  object_type: string;
  object_id: string;
  cluster_id: string | null;
  details: Record<string, unknown> | null;
}

// ------------------------------------------------------------ synthetic monitoring (docs/design/synthetic-monitoring.md)

export type ScenarioType = 'http_flow' | 'http' | 'dns' | 'tcp' | 'tls';
export type StepKind = 'dns' | 'http' | 'tcp' | 'tls';
export type HttpMethod = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS';
export type AssertionOperator = 'equals' | 'not_equals' | 'contains' | 'matches' | 'less_than' | 'greater_than' | 'exists' | 'length_greater_than';
export type SyntheticCellState = 'failing' | 'degraded' | 'passing' | 'probe_offline' | 'not_installed' | 'excluded' | 'paused' | 'credential_error' | 'credential_unavailable' | 'no_data';
export type ScenarioStatus = 'failing' | 'degraded' | 'passing' | 'paused' | 'no_data';
export type SyntheticRunStatus = 'scheduled' | 'running' | 'passed' | 'failed' | 'error' | 'skipped';
export type CredentialKind = 'bearer' | 'basic' | 'header' | 'oauth2_client_credentials';
export type AllowKind = 'exact' | 'wildcard' | 'suffix';

export interface ScenarioAssertion {
  /** status_code, latency_ms, header:<Name>, body, json:<path>, tls_days_left, record_count, record, connects, chain_valid, hostname_matches, tls_version */
  subject: string;
  operator: AssertionOperator;
  value: string;
}
export interface ScenarioExtract {
  name: string;
  source: 'json_path' | 'header' | 'regex';
  expr: string;
}
export interface HttpStepSpec {
  method: HttpMethod;
  url: string;
  /** null when hidden (the caller may not see a credentialed step's headers). */
  headers: Record<string, string> | null;
  /** null when hidden. */
  body: string | null;
  body_type?: 'text' | 'json';
  follow_redirects?: boolean;
}
/** The credential of a step: its name and kind, never its value. */
export interface SyntheticCredentialRef {
  id: string;
  name: string;
  kind: CredentialKind | string;
  header_name?: string;
}
/** A step (openapi SyntheticStep). Exactly one of dns, http, tcp, tls: the one `kind` names. */
export interface ScenarioStep {
  /** Ignored on input; the server numbers steps in order. */
  position?: number;
  kind: StepKind;
  dns?: { name: string; record_type: 'A' | 'AAAA' | 'CNAME' | 'TXT' } | null;
  http?: HttpStepSpec | null;
  tcp?: { host: string; port: number } | null;
  tls?: { host: string; port: number; sni?: string } | null;
  credential_id?: string | null;
  /** Read-only. */
  credential?: SyntheticCredentialRef | null;
  assertions: ScenarioAssertion[];
  extracts: ScenarioExtract[];
  /** Read-only: headers and body are hidden from the caller (the step uses a credential). */
  hidden?: boolean;
}
export type SyntheticStep = ScenarioStep;

export interface ScenarioAlertRule {
  cluster_fail_after: number;
  fleet_critical_clusters: number;
  recovery_after: number;
  send_recovery: boolean;
  /** null: the routes of the synthetic.* events decide. */
  channel_id: string | null;
  /** null: channel_id. */
  critical_channel_id: string | null;
  channel_name?: string;
  critical_channel_name?: string;
}

export interface ScenarioInput {
  name: string;
  type: ScenarioType;
  owner_selector: string;
  interval_seconds: number;
  timeout_seconds: number;
  step_retries: number;
  enabled?: boolean;
  store_responses?: boolean;
  /** Scheduled reports count customer-facing scenarios in Availability. Default customer_facing. */
  tier?: ScenarioTier;
  /** Percent; SLO met compares availability with it. Default 99.9. */
  slo_target?: number;
  run_on: 'all' | 'selector';
  run_on_selector: string;
  exclude_selectors: string[];
  steps: ScenarioStep[];
  alerts?: ScenarioAlertRule;
}

export type ScenarioTier = 'customer_facing' | 'internal';

export interface ScenarioTargets {
  runs_on: number;
  of: number;
  clusters: string[];
  excluded: string[];
}

/** What the last dispatch found for a credential: ok, broken (cannot be resolved for good) or unavailable (Key Vault did not answer). */
export type CredentialResolveState = 'ok' | 'broken' | 'unavailable';
export type CredentialResolveCause = 'not_found' | 'forbidden' | 'decrypt' | 'empty' | 'expired' | 'unavailable' | null;

/** A credential a scenario uses, by name, with its state (view only: never part of a PUT body). */
export interface ScenarioCredential {
  id: string;
  name: string;
  resolve_state: CredentialResolveState;
  resolve_cause: CredentialResolveCause;
  resolve_failing_since: string | null;
}

export interface Scenario extends ScenarioInput {
  id: string;
  /** Read-only: the credentials the steps use, in order of first use. */
  credentials: ScenarioCredential[];
  enabled: boolean;
  store_responses: boolean;
  alerts: ScenarioAlertRule;
  targets: ScenarioTargets;
  requests_per_minute: number;
  can_edit: boolean;
  created_by: string | null;
  created_by_name: string;
  created_at: string;
  updated_at: string;
}

export interface ScenarioSummary {
  id: string;
  name: string;
  type: ScenarioType;
  owner_selector: string;
  interval_seconds: number;
  timeout_seconds: number;
  enabled: boolean;
  tier?: ScenarioTier;
  slo_target?: number;
  run_on: 'all' | 'selector';
  run_on_selector: string;
  exclude_selectors: string[];
  steps: number;
  targets: ScenarioTargets;
  can_edit: boolean;
  created_at: string;
  updated_at: string;
}

export interface ScenarioPreview extends ScenarioTargets {
  requests_per_minute: number;
  scenario_cap: number;
  cluster_cap: number;
  over_scenario_cap: boolean;
  over_limit: { cluster: string; requests_per_minute: number }[];
}

export interface SyntheticCell {
  cluster_id: string;
  state: SyntheticCellState;
  last_run_id: string | null;
  last_status: 'passed' | 'failed' | 'error' | null;
  last_finished_at: string | null;
  failed_step: number | null;
  failure_reason: string;
  consecutive_failures: number;
  /** rate_limit: a request cap keeps the scheduler from running it there. */
  blocked_reason: string;
}

export interface SyntheticOverviewCluster {
  id: string;
  name: string;
  probe_status: ProbeStatus;
  probe_version: string;
  probe_last_seen_at: string | null;
}

export interface SyntheticOverviewScenario {
  id: string;
  name: string;
  type: ScenarioType;
  owner_selector: string;
  interval_seconds: number;
  enabled: boolean;
  steps: number;
  status: ScenarioStatus;
  failing_clusters: number;
  degraded_clusters: number;
  /** One per column of `clusters`, same order. */
  cells: SyntheticCell[];
  runs_24h: number;
  availability_24h: number | null;
  p95_ms_24h: number | null;
  can_edit: boolean;
}

export interface SyntheticOverview {
  kpis: {
    scenarios: number;
    active: number;
    paused: number;
    failing_scenarios: number;
    failing_clusters: number;
    degraded_scenarios: number;
    degraded_clusters: number;
    probes_online: number;
    probes_total: number;
    probes_offline: string[];
    probes_not_installed: string[];
  };
  clusters: SyntheticOverviewCluster[];
  scenarios: SyntheticOverviewScenario[];
}

export interface TimelineBucket {
  start: string;
  runs: number;
  passed: number;
  failed: number;
  state: 'passed' | 'failed' | 'no_data';
}

export interface ScenarioClusterRow {
  cluster_id: string;
  cluster_name: string;
  probe_status: ProbeStatus | string;
  state: SyntheticCellState;
  last_run: { id: string; status: string; finished_at: string | null; failed_step: number | null; failure_reason: string } | null;
  consecutive_failures: number;
  consecutive_passes: number;
  blocked_reason: string;
  runs_24h: number;
  availability_24h: number | null;
  p50_ms: number | null;
  p95_ms: number | null;
  timeline: TimelineBucket[];
}

export interface ScenarioClusters {
  window_start: string;
  bucket_minutes: number;
  buckets: number;
  items: ScenarioClusterRow[];
}

export interface SyntheticAlert {
  id: string;
  fleet: boolean;
  cluster_id: string | null;
  cluster_name: string;
  state: 'firing' | 'resolved';
  /** The failure reason of the run that opened it; no_longer_monitored when it resolved without a run. */
  reason: string;
  opened_at: string;
  resolved_at: string | null;
  duration_seconds: number | null;
  last_run_id: string | null;
  failed_step: number | null;
  clusters: string[];
  clusters_total: number;
  still_failing: number | null;
  notified: boolean;
}

export interface SyntheticRun {
  id: string;
  /** null for a test run of an unsaved draft. */
  scenario_id: string | null;
  scenario_name: string;
  cluster_id: string;
  cluster_name: string;
  scheduled_for: string;
  started_at: string | null;
  finished_at: string | null;
  status: SyntheticRunStatus;
  failed_step: number | null;
  failure_reason: string;
  total_ms: number | null;
  test: boolean;
  manual: boolean;
  probe_version: string;
}

export interface StepTimings {
  dns_us: number;
  connect_us: number;
  tls_us: number;
  /** From the start of the step to the first response byte, over every redirect hop: includes DNS, connect and TLS. */
  ttfb_us: number;
  download_us: number;
  total_us: number;
}

export interface AssertionResult {
  subject: string;
  operator: AssertionOperator | string;
  expected: string;
  actual: string;
  passed: boolean;
}

export interface SyntheticStepResult {
  position: number;
  /** Empty when the probe reported nothing for the step. */
  status: 'passed' | 'failed' | 'error' | 'skipped' | '';
  status_code: number | null;
  timings: StepTimings | null;
  assertions: AssertionResult[];
  /** First 2 KiB of the response, redacted on the probe and the server. */
  excerpt: string | null;
  extracted_names: string[];
  error: string;
  request: ScenarioStep | null;
}

export interface SyntheticRunDetail extends SyntheticRun {
  scenario_type: ScenarioType | string;
  remote_ip: string;
  probe_ip: string;
  allowlist_version: number;
  requested_by_name: string;
  consecutive_failures: number;
  alert: { id: string; state: string; opened_at: string; resolved_at: string | null } | null;
  /** Where the requests come from: the test run's draft, the scenario as saved now, or none (deleted). */
  definition: 'test' | 'saved' | 'none';
  steps: SyntheticStepResult[];
}

export interface AllowRule {
  id: string;
  pattern: string;
  kind: AllowKind;
  note: string;
  scenarios: number;
  created_by: string | null;
  created_by_name: string;
  created_at: string;
}

export interface HostCheck {
  host: string;
  allowed: boolean;
  rule: AllowRule | null;
  also: AllowRule[];
  denied_reason: '' | 'ip_literal' | 'always_denied' | 'invalid_host' | 'no_rule';
  message: string;
}

export interface SyntheticCredential {
  id: string;
  name: string;
  kind: CredentialKind;
  bound_hosts: { pattern: string; kind: AllowKind }[];
  header_name: string;
  oauth_token_url: string;
  oauth_scopes: string;
  source: 'stored' | 'keyvault_ref';
  expires_at: string | null;
  expired: boolean;
  rotated_at: string | null;
  scenarios: { id: string; name: string }[];
  resolve_state: CredentialResolveState;
  resolve_cause: CredentialResolveCause;
  /** First failure of the current episode; null when ok. */
  resolve_failing_since: string | null;
  resolve_failures_24h: number;
  last_resolve_failed_at: string | null;
  created_by: string | null;
  created_by_name: string;
  created_at: string;
  updated_at: string;
}

/** POST /synthetic/allowlist. */
export interface AllowRuleInput {
  pattern: string;
  kind: AllowKind;
  note: string;
}

/**
 * POST and PUT /synthetic/credentials. `secret` is write-only: required on create, on update it rotates the
 * secret. password is the token, password, header value or client secret; username is the login (basic) or the
 * client id (oauth2_client_credentials), none for bearer and header.
 */
export interface SyntheticCredentialInput {
  name: string;
  kind: CredentialKind;
  bound_hosts: { pattern: string; kind: AllowKind }[];
  secret?: { source: SecretSource; ref?: string; username?: string; password?: string };
  header_name: string;
  oauth_token_url: string;
  oauth_scopes: string;
  expires_at: string | null;
}

/** A 409 that names what still needs the object. */
export interface InUse {
  error: string;
  scenarios: string[];
  credentials: string[];
}

// ---------------------------------------------------------------- runtime detection (docs/design/runtime-security.md)

export type RuntimeSeverity = 'critical' | 'high' | 'medium' | 'low';
export type RuntimeIncidentState = 'open' | 'acknowledged' | 'resolved';

export interface RuntimeIncident {
  id: string;
  cluster_id: string;
  cluster_name: string;
  rule: string;
  namespace: string;
  workload_kind: string;
  workload_name: string;
  severity: RuntimeSeverity;
  state: RuntimeIncidentState;
  resolution?: 'manual' | 'quiet';
  first_seen_at: string;
  last_seen_at: string;
  event_count: number;
  acknowledged_at?: string;
  acknowledged_by?: string;
  resolved_at?: string;
  resolved_by?: string;
  /** The latest event's command line, redacted in the cluster. */
  last_command: string;
}

export interface RuntimeProcess {
  exe_path?: string;
  name?: string;
  pid?: number;
  ppid?: number;
  user?: string;
  uid?: number;
  redacted_cmdline?: string;
  cmdline_truncated?: boolean;
}

export interface RuntimeAncestor {
  name: string;
  redacted_cmdline?: string;
  cmdline_truncated?: boolean;
}

export interface RuntimeEvent {
  event_id: string;
  time: string;
  priority: string;
  severity: RuntimeSeverity;
  node: string;
  pod: string;
  container: string;
  image_digest: string;
  process: RuntimeProcess;
  ancestors: RuntimeAncestor[];
  fields: Record<string, string>;
  tags: string[];
  count: number;
}

export interface RuntimeNote {
  id: string;
  author: string;
  body: string;
  created_at: string;
}

export interface RuntimeIncidentDetail {
  incident: RuntimeIncident;
  events: RuntimeEvent[];
  notes: RuntimeNote[];
  can_operate: boolean;
}

export type SensorState = 'running' | 'starting' | 'driver_failed' | 'kernel_too_old' | 'not_scheduled' | 'dropping';

export interface RuntimeSensor {
  cluster_id: string;
  cluster_name: string;
  node: string;
  state: SensorState;
  reason: string;
  falco_version: string;
  engine: string;
  rule_layers: { file: string; sha256: string }[];
  kernel_version: string;
  state_since: string;
  updated_at: string;
}

export interface RuntimeClusterSummary {
  cluster_id: string;
  cluster_name: string;
  enabled: boolean;
  sensors: number;
  sensors_running: number;
  active_incidents: number;
  active_critical: number;
  sent_24h: number;
  collapsed_24h: number;
  dropped_24h: number;
  unmatched_24h: number;
  dropped_by_rule_24h: Record<string, number>;
  /** The process baseline (runtime.baseline.enabled) and its workloads. */
  baseline?: boolean;
  baseline_learn_days?: number;
  baseline_learning?: number;
  baseline_active?: number;
}

export interface RuntimeBaseline {
  cluster_id: string;
  cluster_name: string;
  namespace: string;
  workload_kind: string;
  workload_name: string;
  image_digest: string;
  state: 'learning' | 'relearning' | 'active';
  learn_until: string;
  started_at: string;
  last_seen_at: string;
  /** (program, parent program) pairs learned. */
  pairs: number;
  /** New pairs after learning, each in a "New process (baseline)" incident. */
  detected: number;
}

export interface RuntimeException {
  id: string;
  rule: string;
  /** "all" or a label selector over cluster labels. */
  cluster_selector: string;
  /** "*" for any. */
  namespace: string;
  workload_kind: string;
  workload_name: string;
  /** "" for any process. */
  exe_path: string;
  reason: string;
  /** Every exception expires within 365 days. */
  expires_at: string;
  hits: number;
  last_hit_at: string | null;
  created_by: string;
  created_at: string;
  updated_by: string;
  updated_at: string;
  expired: boolean;
}

export interface RuntimeExceptionInput {
  rule: string;
  cluster_selector: string;
  namespace: string;
  workload_kind: string;
  workload_name: string;
  exe_path: string;
  reason: string;
  expires_at: string | null;
}

export interface RuntimeExceptionResult {
  exception: RuntimeException;
  covered_open: number;
}

// ------------------------------------------------------------ scheduled reports (docs/design/scheduled-reports.md)

export type ReportType = 'executive' | 'backups' | 'security' | 'cloud';
export type ReportCadence = 'weekly' | 'monthly' | 'quarterly';

/** The status thresholds of spec §6: percentages in percent, durations in the unit of their name; a count of 0 turns its condition off. */
export interface ReportThresholds {
  backup_success_watch: number;
  backup_success_act: number;
  untested_watch: number;
  untested_act_percent: number;
  availability_watch: number;
  cve_mttr_watch_days: number;
  cve_mttr_act_days: number;
  cve_fixable_watch: number;
  configmap_credentials_watch: number;
  no_default_deny_watch: number;
  stale_access_watch: number;
  runtime_unacked_act: number;
  runtime_sensors_watch: number;
  runtime_unattended_critical_act: number;
  runtime_unattended_high_watch: number;
  runtime_tta_watch_hours: number;
  runtime_tta_act_hours: number;
  eol_soon_watch: number;
  past_eol_act: number;
  outside_changes_watch: number;
  unapproved_act: number;
  /** Cloud (executive summary and cloud report): a subscription's forecast in percent of its budget, above these. */
  cloud_forecast_watch_pct: number;
  cloud_forecast_act_pct: number;
  /** Cloud: Watch at this many exposed resources in production subscriptions (0 turns it off). */
  cloud_exposed_prod_watch: number;
}

export interface ReportDefinitionInput {
  name: string;
  type: ReportType;
  scope_selector: string;
  cadence: ReportCadence;
  send_day: number;
  send_time: string;
  timezone: string;
  thresholds: Partial<ReportThresholds>;
  process_owner: string;
  /** Required to save: a report is viewed from its archive only. */
  archive_destination_id: string | null;
  enabled?: boolean;
  /** Email addresses in the allowed recipient domains (Settings › Email), checked at save and at send. */
  recipients: string[];
  /** Email the report to the recipients. */
  email: boolean;
  /** Attach the archived PDF, up to the attachment limit (default true). */
  attach_pdf: boolean;
  /** A Slack notification channel (Settings › Notifications): the summary and the PDF are posted there. */
  slack_channel_id: string | null;
}

export type ReportDeliveryStatus = 'pending' | 'accepted' | 'failed';

/** One recipient of a run: accepted means accepted by the mail server (or by Slack), not delivered to a mailbox. */
export interface ReportDelivery {
  channel: 'email' | 'slack';
  /** An address, or the Slack notification channel's name. */
  recipient: string;
  status: ReportDeliveryStatus;
  /** The SMTP reply code of the last answer (0 when none). */
  code: number;
  detail: string;
  attempts: number;
  at: string | null;
}

/** What the editor's Delivery card offers (GET /reports/delivery-options). */
export interface ReportDeliveryOptions {
  email: { configured: boolean; from: string; allowed_domains: string[]; max_attachment_bytes: number };
  /**
   * Local users with an email in an allowed domain, stored as addresses: in local mode, and only for a report-admin
   * with scope all (anyone else types an exact address).
   */
  local_users: { name: string; email: string }[];
  /** The notification channels an admin allowed to carry reports. */
  slack_channels: { id: string; name: string; slack_channel_id: string }[];
  /** The caller's own address, where Send test to me goes ("" when none). */
  me: string;
}

/** Send test to me: ok means accepted by the mail server, with its reply code. */
export interface ReportSendTestResult {
  to: string;
  ok: boolean;
  code: number;
  reply: string;
  error?: string;
}

export interface ReportRun {
  id: string;
  definition_id: string;
  definition_name: string;
  type: ReportType;
  period_start: string;
  period_end: string;
  send_at: string;
  late: boolean;
  status: 'queued' | 'generated' | 'sent' | 'partial' | 'failed';
  error: string;
  generated_at: string | null;
  data_sha256: string;
  template_version: string;
  archive_status: 'pending' | 'archived' | 'failed';
  archive_error: string;
  archive_attempts: number;
  archived_at: string | null;
  archive_locked: boolean;
  archive_lock_until: string | null;
  archive_destination_name: string;
  /** `<key name>/<version>` that signed the manifest. */
  signature_key_id: string;
  /** The signed manifest names a report.pdf. */
  pdf: boolean;
  /** "" until archived; none, skipped (a late run with a newer one: not delivered), pending or done. */
  delivery: '' | 'none' | 'skipped' | 'pending' | 'done';
  /** Recipients by channel and status: {email: {accepted: 2, failed: 1}}. */
  delivery_counts: Partial<Record<'email' | 'slack', Partial<Record<ReportDeliveryStatus, number>>>>;
  /** GET /reports/runs/{id} only. */
  deliveries?: ReportDelivery[];
}

export interface ReportDefinition {
  id: string;
  name: string;
  type: ReportType;
  scope_selector: string;
  /** Clusters the scope matches now. */
  clusters: number;
  cadence: ReportCadence;
  send_day: number;
  send_time: string;
  timezone: string;
  /** Effective values: the defaults with the definition's own. */
  thresholds: ReportThresholds;
  process_owner: string;
  archive_destination_id: string | null;
  archive_destination_name: string;
  enabled: boolean;
  recipients: string[];
  email: boolean;
  attach_pdf: boolean;
  slack_channel_id: string | null;
  slack_channel_name: string;
  /** Who saved it last: its runs are made while they hold report-admin over the scope. */
  owner: string;
  created_at: string;
  updated_at: string;
  covers: string;
  next_send_at: string | null;
  next_period: string;
  last_run: ReportRun | null;
}

/** Settings › Email (GET /settings/email): never the password. */
export interface EmailSettings {
  configured: boolean;
  /** config: the config file's email.smtp sets it (read-only here); ui; "" when not configured. */
  source: 'config' | 'ui' | '';
  host: string;
  port: number;
  encryption: 'starttls' | 'tls';
  auth: 'password' | 'none';
  username: string;
  password_set: boolean;
  password_set_at: string | null;
  from_name: string;
  from_address: string;
  reply_to: string;
  allowed_domains: string[];
  ca_pem: string;
  ca: { subject: string; not_after: string }[];
  max_attachment_bytes: number;
  updated_at: string | null;
  last_test: EmailTestResult | null;
}

export type EmailSettingsInput = Omit<EmailSettings, 'configured' | 'source' | 'password_set' | 'password_set_at' | 'ca' | 'updated_at' | 'last_test'> & {
  /** Write-only: empty keeps the stored one. */
  password?: string;
};

/** A test send: ok means accepted by the mail server (not delivered), with its reply code. */
export interface EmailTestResult {
  at: string;
  to: string;
  ok: boolean;
  code: number;
  reply: string;
  error?: string;
}

export interface ReportDefinitionList {
  items: ReportDefinition[];
  default_thresholds: ReportThresholds;
}

// Restore runners (internal/restorerunner/api.go; docs/design/restore-tests.md): VMs with Docker next to the server.
export type RunnerStatus = 'pending' | 'online' | 'offline' | 'revoked';

export interface RestoreRunner {
  id: string;
  name: string;
  status: RunnerStatus;
  source_cidr: string | null;
  cap_disk_bytes: number | null;
  cap_memory_bytes: number | null;
  version: string;
  docker_version: string;
  arch: string;
  docker_userns: boolean;
  quota_ok: boolean;
  cpus: number | null;
  memory_bytes: number | null;
  free_disk_bytes: number | null;
  last_seen_at: string | null;
  last_peer: string;
  cert_expires_at: string | null;
  token_expires_at: string | null;
  created_at: string;
  running: number;
  pending_cleanups: PendingCleanup[];
}

/** A test server a runner may still hold: its removal was not confirmed. */
export interface PendingCleanup {
  run_id: string;
  job_id: string;
  target_service: string;
  scheduled_for: string | null;
  created_at: string;
}

/** An image a restore test may run for an engine version line, pinned by digest. */
export interface RunnerImage {
  /** Empty for Olympos's own images. */
  id?: string;
  engine: 'postgresql' | 'clickhouse';
  line: string;
  image: string;
  label: string;
  source: 'olympos' | 'admin';
}

export interface RunnerImageInput {
  engine: string;
  line: string;
  image: string;
  label: string;
}

/** Answer of POST /restore-runners and /restore-runners/{id}/token: the one-time install command. */
export interface RunnerInstall {
  runner: RestoreRunner;
  command: string;
  expires_at: string;
}

// ---------------------------------------------------- restore tests (docs/design/restore-tests.md)
/** A job's restore_test option. The defaults: cron 0 4 * * 0, 21600 s (range 1800–86400), all databases, the line's image. */
export interface RestoreTestOption {
  cron: string;
  timezone: string;
  /** Empty: every database of the backup. At most 1000. */
  databases: string[];
  max_duration_seconds: number;
  /** An approved image by digest; null: the Olympos image of the backup's version line. */
  image: string | null;
  /** PostgreSQL: restore as the superuser, which also tests roles, owners and privileges. */
  as_superuser: boolean;
}
export type RestoreTestOptionInput = Partial<RestoreTestOption>;
export type RestoreTestStatus = 'queued' | 'starting' | 'running' | 'succeeded' | 'failed' | 'missed' | 'cancelled';
/** none | pending (the server may still run on the runner) | done | abandoned (given up). */
export type CleanupState = 'none' | 'pending' | 'done' | 'abandoned';
/** A job's latest restore test (BackupJob.last_restore_test). */
export interface RestoreTestRunSummary {
  id: string;
  status: RestoreTestStatus;
  partly_tested: boolean;
  trigger: 'schedule' | 'manual';
  scheduled_for: string | null;
  started_at: string | null;
  finished_at: string | null;
  /** Why it failed or is only partly tested; empty otherwise. */
  error: string;
  cleanup_state: CleanupState;
  /** The job's: a test of the job, this one or an older one, whose data may still be on a runner. */
  cleanup_pending: boolean;
  backup_run_id: string | null;
  /** When the run that wrote the tested copy started. */
  backup_started_at: string | null;
  created_at: string;
}
/** A restore test run (GET /restore-test-runs). */
export interface RestoreTestRun {
  id: string;
  job_id: string;
  cluster_id: string;
  cluster_name: string;
  target_namespace: string;
  target_service: string;
  engine: string;
  trigger: 'schedule' | 'manual';
  triggered_by: string | null;
  triggered_by_name: string;
  scheduled_for: string | null;
  status: RestoreTestStatus;
  partly_tested: boolean;
  backup_run_id: string | null;
  copy_run_id: string | null;
  destination_id: string | null;
  destination_name: string;
  backup_started_at: string | null;
  /** Kept when the runner is removed. */
  runner_name: string;
  /** By digest; set when the run starts. */
  image: string;
  /** The version of the server the backup was taken from. */
  server_version: string;
  /** The version line the test ran: server_version's, or a PostgreSQL dump's newer pg_dump major. */
  line: string;
  estimate_bytes: number;
  started_at: string | null;
  finished_at: string | null;
  progress: RestoreProgress | null;
  result: RestoreResult | null;
  error: string;
  cleanup: { removed_at?: string; error_code?: string; reported_at?: string } | null;
  cleanup_state: CleanupState;
  created_at: string;
}
/** GET /backup/jobs/{id}/restore-test/fit: names no runner. */
export interface RestoreTestFit {
  fits: boolean;
  estimate_bytes: number;
  reason: string;
  /** It fits, but may need more than the largest runner has: the test runs anyway. Absent from an older server. */
  hint?: string;
}
/** GET /backup/jobs/{id}/restore-test/images: the version line of the latest backup and the images a test may run. */
export interface RestoreTestImages {
  line: string;
  images: { image: string; label: string; default: boolean }[];
}

/** Settings › Queues (v0.9, SPEC §21): a NATS workload an agent found. */
export interface QueueWorkload {
  cluster_id: string;
  cluster_name: string;
  namespace: string;
  kind: 'StatefulSet' | 'Deployment';
  name: string;
  /** monitored: annotated olympos.io/queue: nats; not_monitored: a candidate (image nats and a monitor port), never read. */
  status: 'monitored' | 'not_monitored';
  image: string;
  replicas: number;
  monitor_port: number;
  display_name: string;
  queue_cluster_id: string | null;
  pods: number;
  pods_ready: number;
  /** Why nothing is read from a monitored workload (a refused or invalid port). */
  problem?: string;
  /** The annotation to add, for a workload that is not monitored. */
  annotation?: string;
  updated_at: string;
}

// ---------------------------------------------------------------- Queues (v0.9, SPEC §21, docs/openapi.yaml › Queue*)
export type QueueHealth = 'healthy' | 'degraded' | 'down' | 'unknown';

/** An active finding of the diagnoses (SPEC §21.5): one line with names and numbers. */
export type QueueRule =
  | 'consumer_stuck'
  | 'consumer_lag'
  | 'consumer_inactive'
  | 'redelivery_storm'
  | 'stream_limit'
  | 'replica_behind'
  | 'stream_r1'
  | 'slow_consumer'
  | 'server_down'
  | 'route_down'
  | 'server_restart'
  | 'storage_high'
  | 'version_skew'
  | 'collection_failed'
  | 'collection_truncated';

export interface QueueAttention {
  rule: QueueRule;
  severity: 'crit' | 'warn' | 'info';
  /** The alert the finding raises when the alert is on; absent for none. */
  alert?: QueueAlertName;
  title: string;
  detail?: string;
  account?: string;
  stream?: string;
  consumer?: string;
  server?: string;
  since?: string;
}

export type QueueAlertName =
  | 'consumer_lag'
  | 'consumer_stuck'
  | 'stream_limit'
  | 'slow_consumer'
  | 'server_down'
  | 'route_down'
  | 'replica_behind'
  | 'storage_high'
  | 'collection_failed';

export interface QueueAlertParamSpec {
  key: 'minutes' | 'pending' | 'percent' | 'attempts';
  label: string;
  unit: string;
  min: number;
  max: number;
  default: number;
}

export interface QueueAlertDef {
  alert: QueueAlertName;
  label: string;
  when: string;
  params: QueueAlertParamSpec[];
  rule: QueueRule;
}

/** Settings › Queues: a default alert. */
export interface QueueAlertSetting extends QueueAlertDef {
  event: string;
  resolved_event: string;
  enabled: boolean;
  values: Record<string, number>;
  defaults: Record<string, number>;
  when_text: string;
  channel_ids: string[];
  resolved_channel_ids: string[];
}

/** A cluster's Alerts tab: an alert's setting on the cluster. */
export interface QueueClusterAlertRule extends QueueAlertDef {
  event: string;
  enabled: boolean;
  values: Record<string, number>;
  when_text: string;
  overridden: boolean;
  channel_id: string | null;
  default: { enabled: boolean; values: Record<string, number>; when_text: string };
}

export interface QueueAlert {
  id: string;
  alert: QueueAlertName;
  label: string;
  key: string;
  state: 'firing' | 'resolved';
  severity: 'crit' | 'warn' | 'info';
  title: string;
  detail: string;
  object: string;
  account: string;
  stream: string;
  consumer: string;
  server: string;
  resolution: '' | 'cleared' | 'turned_off' | 'not_monitored';
  opened_at: string;
  resolved_at: string | null;
}

export interface QueueClusterAlerts {
  open: QueueAlert[];
  recent: QueueAlert[];
  rules: QueueClusterAlertRule[];
  can_edit: boolean;
}

export interface QueueCollection {
  interval_seconds: number;
  sample_retention_days: number;
  hourly_retention_days: number;
  set: boolean;
  defaults: { interval_seconds: number; sample_retention_days: number; hourly_retention_days: number };
  can_edit: boolean;
}

export interface QueueClusterRow {
  id: string;
  broker: 'nats';
  name: string;
  versions: string[];
  cluster_id: string;
  cluster_name: string;
  namespace: string;
  workload_kind: 'StatefulSet' | 'Deployment';
  workload_name: string;
  environment: Environment;
  health: QueueHealth;
  servers_up: number;
  servers_expected: number;
  jetstream: boolean;
  streams: number;
  streams_r3: number;
  streams_near_limit: number;
  consumers: number;
  consumers_pending: number;
  connections: number;
  accounts: number;
  js_storage_max_pct: number | null;
  js_storage_max_server?: string;
  attention: QueueAttention[];
  open_alerts: number;
  slow_consumers_1h: number;
  msgs_in_per_s: number | null;
  msgs_out_per_s: number | null;
  bytes_in_per_s: number | null;
  bytes_out_per_s: number | null;
  collected_at: string | null;
  /** Why the last collection failed, or why the workload is not read; '' when it worked. */
  collection_error: '' | 'agent_offline' | 'no_server' | 'error' | 'not_read' | 'late';
  collection_detail?: string;
  collection_failures: number;
  last_attempt_at: string | null;
}

export interface QueueSummary {
  clusters: number;
  servers_up: number;
  servers_expected: number;
  streams: number;
  streams_near_limit: number;
  consumers: number;
  consumers_pending: number;
  slow_consumers_1h: number;
  msgs_in_per_s: number | null;
  msgs_out_per_s: number | null;
  consumers_lag_growing: number;
  open_alerts: number;
  open_alert_first?: string;
}

export interface QueueClusterList {
  summary: QueueSummary;
  items: QueueClusterRow[];
}

export interface QueueServer {
  name: string;
  pod: string;
  role: 'meta_leader' | 'member' | 'standalone';
  reachable: boolean;
  healthy: boolean;
  error?: string;
  version: string;
  started: string | null;
  cpu_pct: number;
  mem_bytes: number;
  connections: number;
  msgs_in_per_s: number | null;
  msgs_out_per_s: number | null;
  slow_consumers: number;
  slow_consumers_1h: number;
  js_store_used_bytes: number;
  js_store_max_bytes: number;
  route_peers: number;
  route_peers_expected: number;
}

export interface QueueCluster extends QueueClusterRow {
  servers: QueueServer[];
  js: {
    meta_leader: string;
    meta_from_leader: boolean;
    meta_peers: number;
    meta_peers_current: number;
    streams: number;
    consumers: number;
    api_errors_1h: number;
    domain: string;
  };
  routes_up: number;
  routes_expected: number;
  gateways: number;
  system_account?: string;
  clients_truncated: boolean;
}

export interface QueueStream {
  account: string;
  name: string;
  kind: 'stream' | 'kv' | 'object';
  bucket?: string;
  subjects: string[];
  subjects_total: number;
  replicas: number;
  replicas_current: number | null;
  leader: string;
  from_leader: boolean;
  storage: string;
  retention: string;
  discard: string;
  messages: number;
  bytes: number;
  max_msgs: number;
  max_bytes: number;
  max_age_seconds: number;
  limit_pct: number | null;
  limit_by?: 'messages' | 'bytes' | 'age';
  first_seq: number;
  last_seq: number;
  dropped_1h: number | null;
  consumers: number;
  attention: QueueAttention[];
}

export interface QueuePodRef {
  namespace: string;
  name: string;
  workload_kind: string;
  workload_name: string;
}

export interface QueueConsumer {
  account: string;
  stream: string;
  name: string;
  kind: 'pull' | 'push';
  durable: boolean;
  ack_policy: string;
  ack_wait_seconds: number;
  deliver_policy: string;
  max_ack_pending: number;
  max_deliver: number;
  /** On a stream's page; the Consumers tab's list leaves them out (they can be most of a consumer's weight). */
  filter_subjects?: string[];
  /** With filter_subjects: how many the consumer has, more than filter_subjects when the collector kept only the first 16. */
  filter_subjects_total?: number;
  ack_pending: number;
  pending: number;
  redelivered: number;
  delivered: number;
  /** Pull consumers: waiting pull requests; null for push consumers. */
  waiting: number | null;
  /** Push consumers: subscribers of the deliver subject; null for pull consumers. */
  bound_clients: number | null;
  clients: { server: string; cid: number; name: string; ip: string; pod: QueuePodRef | null }[];
  last_delivery: string | null;
  last_ack: string | null;
  leader: string;
  from_leader: boolean;
  replicas: number;
  created: string | null;
  inactive_threshold_seconds: number;
  state: QueueConsumerState;
  attention: QueueAttention[];
}

/** A consumer's state from the diagnoses; unknown when its numbers are not from its leader. */
export type QueueConsumerState = 'ok' | 'stuck' | 'redelivery' | 'lag' | 'inactive' | 'unknown';

export interface QueuePeer {
  name: string;
  current: boolean;
  offline: boolean;
  active_ms: number;
  lag: number;
}

export interface QueueStreamDetail extends QueueStream {
  dedup_window_seconds: number;
  leader_since: string | null;
  created: string | null;
  first_ts: string | null;
  last_ts: string | null;
  num_subjects: number;
  num_deleted: number;
  sealed: boolean;
  mirror?: string;
  sources: string[];
  max_msgs_per_subject: number;
  max_msg_size: number;
  max_consumers: number;
  peers: QueuePeer[];
  consumer_list: QueueConsumer[];
}

export interface QueueConnection {
  server: string;
  server_pod: string;
  cid: number;
  name: string;
  ip: string;
  pod: QueuePodRef | null;
  account: string;
  subscriptions: number;
  pending_bytes: number;
  in_msgs: number;
  out_msgs: number;
  in_bytes: number;
  out_bytes: number;
  lang: string;
  version: string;
  start: string | null;
  last_activity: string | null;
  rtt: string;
  /** closed: a connection the server closed as a slow consumer (the slow filter). */
  state: 'open' | 'closed';
  reason?: string;
  closed_at?: string | null;
}

export interface QueueConnectionPage {
  items: QueueConnection[];
  total: number;
  clients_total: number;
  collected_at: string | null;
}

export interface QueueAccount {
  name: string;
  system: boolean;
  connections: number;
  leafnodes: number;
  subscriptions: number;
  slow_consumers: number;
  sent_msgs: number;
  received_msgs: number;
  streams: number;
  consumers: number;
  file_bytes: number;
  memory_bytes: number;
}

export interface QueueSubject {
  account: string;
  subject: string;
  kind: 'stream' | 'subscription';
  stream?: string;
  queue_group?: string;
  connections: number;
  clients: string[];
}

/** A page of the Subjects tab, filtered, sorted and paged on the server. */
export interface QueueSubjectPage {
  items: QueueSubject[];
  /** Rows that match the filters. */
  total: number;
  /** Every account with a subject, for the account filter. */
  accounts: string[];
  /** Rows that are reply inboxes (_INBOX.…) among those matching the other filters, listed or not. */
  inboxes: number;
  collected_at: string | null;
  per_connection: number;
}

export interface QueueHistoryMarker {
  at: string;
  kind: 'ack_pending_max' | 'leader_change' | 'server_restart';
  text: string;
}

export interface QueueHistory {
  resolution: 'sample' | 'hourly';
  step_seconds: number;
  from: string;
  to: string;
  points: { at: string; values: Record<string, number> }[];
  markers: QueueHistoryMarker[];
}

export interface QueueSubjectLookup {
  subject: string;
  account: string;
  streams: { name: string; kind: 'stream' | 'kv' | 'object'; matched_by: string; consumers: number }[];
  subscriptions: {
    matched_by: string;
    queue_group: string;
    server: string;
    cid: number;
    client_name: string;
    ip: string;
    pod: QueuePodRef | null;
    msgs: number;
    known: boolean;
  }[];
  servers_asked: number;
  servers_answered: number;
}

/** Metrics (v0.11, SPEC §23.2): a Prometheus instance an agent found. */
export interface MetricsInstance {
  instance_id: string;
  kind: 'operator' | 'annotation';
  namespace: string;
  name: string;
  service: string;
  port: number;
  route_prefix: string;
  version: string;
  retention: string;
  kube_prometheus_stack: boolean;
  /** true: serves only HTTPS, not supported in v1, never used */
  tls: boolean;
  ready_endpoints: number;
  seen_at: string;
}

export type MetricsProblem =
  | 'no_instance'
  | 'several_instances'
  | 'annotation_only'
  | 'chosen_gone'
  | 'tls'
  | 'no_ready_endpoint'
  | 'agent_too_old'
  | 'agent_offline'
  /** an admin chose None: Metrics off for the cluster */
  | 'none_chosen';

/** Settings › Clusters & agents: a cluster's Prometheus instances and the one in use. */
export interface MetricsClusterInstances {
  cluster_id: string;
  cluster_name: string;
  agent_supports: boolean;
  instances: MetricsInstance[];
  in_use: string | null;
  choice: 'admin' | 'automatic' | 'none';
  chosen_by: string | null;
  usable: boolean;
  problem: MetricsProblem | null;
  /** Operator instances found besides the pinned automatic one in use: Olympos never switches to them, an admin may. */
  others: number;
  /** Instances the agent's last report left out (at most 3 annotated Services per namespace, 50 in all); never the one in use. */
  dropped: number;
}

/** Metrics (v0.11, SPEC §23.5): a built-in dashboard without its panels. */
export interface MetricsDashboardSummary {
  id: string;
  version: number;
  title: string;
  group: 'kubernetes' | 'components' | 'war-room';
  description: string;
  layout: 'grid' | 'tv';
}

export type MetricsUnit = '' | 'none' | 'percent' | 'percentunit' | 'bytes' | 'Bps' | 'bitsps' | 'seconds' | 'ms' | 'cores' | 'ops' | 'reqps' | 'count' | 'days';

export interface MetricsPanel {
  id: string;
  type: 'stat' | 'timeseries' | 'bar' | 'gauge' | 'table' | 'text';
  title: string;
  subtitle: string;
  span: number;
  rows: number;
  unit: MetricsUnit;
  max?: number;
  thresholds: { value: number; state: 'warn' | 'crit' }[] | null;
  queries: { expr: string; legend: string }[] | null;
  sparkline: boolean;
  /** What a panel of events says when nothing happened while its metric exists (No restarts in this range). */
  none?: string;
  stack: boolean;
  area: boolean;
  row_labels: string[] | null;
  columns: { label: string; query: number; unit: MetricsUnit }[] | null;
  sort: '' | 'asc' | 'desc';
  limit: number;
  expects: string[] | null;
  hint: string;
  text: string;
  links: { title: string; to: string }[] | null;
  row_link?: { title: string; to: string };
}

export interface MetricsDashboard extends MetricsDashboardSummary {
  sources: string;
  requires: { any: string[] }[] | null;
  variables: { name: string; label: string; query: string; all: boolean; multi: boolean }[] | null;
  panels: MetricsPanel[];
}

/** [unix seconds, value or null (NaN, ±Inf)] */
export type MetricsSample = [number, number | null];

export interface MetricsPanelData {
  /** none: a panel of events selected nothing while its metric exists; `none` says what did not happen. */
  status: 'ok' | 'no_data' | 'none';
  step_seconds?: number;
  from: string;
  to: string;
  cached: boolean;
  series: { query: number; labels: Record<string, string>; legend: string; values: MetricsSample[] }[];
  rows?: { labels: Record<string, string>; values: (number | null)[]; link?: string }[];
  expects?: string[];
  hint?: string;
  none?: string;
  queries: string[];
}

/** A refusal of the guard (422) or an unavailable cluster (503). */
/** Explore's limits per query as metrics.* configures them (GET /metrics/explore/history). */
export interface ExploreLimits {
  max_range_seconds: number;
  max_points: number;
  max_series: number;
  max_samples: number;
  timeout_seconds: number;
  max_response_bytes: number;
  queries_per_minute: number;
}
export interface ExploreHistory {
  items: { query: string; cluster_id: string; cluster_name: string; at: string }[];
  limits: ExploreLimits;
}

export interface MetricsRefusal {
  error: string;
  refused?: { limit: 'range' | 'points' | 'series' | 'bytes' | 'query'; max: number; got: number };
  unavailable?: { reason: string };
}

export interface MetricsAlert {
  cluster_id: string;
  cluster_name: string;
  name: string;
  severity: string;
  state: string;
  active_at: string | null;
  labels: Record<string, string>;
  summary: string;
}

export interface MetricsOverview {
  dashboards: (MetricsDashboardSummary & {
    data_in: { cluster_id: string; cluster_name: string; state: 'all' | 'some' | 'none'; missing: string[] | null; checked_at: string }[];
  })[];
  clusters: {
    cluster_id: string;
    cluster_name: string;
    env: string;
    instance: MetricsInstance | null;
    targets_up: number | null;
    targets: number | null;
    alerts_firing: number | null;
    health: 'ok' | 'targets_down' | 'not_answering' | 'no_prometheus' | 'agent_offline' | 'update_agent';
    reason?: string;
  }[];
}

/** A tv panel's answer (the war room): every cluster's series, labelled olympos_cluster, and each cluster's status. */
export interface MetricsFanPanelData extends MetricsPanelData {
  clusters: { cluster_id: string; cluster_name: string; env: string; status: 'ok' | 'no_data' | 'refused' | 'late' | 'unavailable' | 'no_prometheus'; reason?: string }[];
}

/** Firing now (SPEC §23.7): Prometheus alerts and Olympos's own. */
export interface FiringItem {
  source: 'prometheus' | 'queues' | 'backups' | 'synthetic' | 'runtime';
  olympos: boolean;
  name: string;
  severity: 'critical' | 'warning' | 'info';
  cluster_id: string | null;
  cluster_name: string | null;
  object: string;
  since: string;
  link: string | null;
}
export interface FiringList {
  items: FiringItem[];
  /** Clusters whose Prometheus did not answer or whose agent is offline; late: not within 10 s, as a late war room panel. */
  unavailable: { cluster_id: string; cluster_name: string; reason: string; late?: boolean }[];
  sources_failed?: string[];
}

/** A display's playlist item (SPEC §23.8): the dashboard, its cluster (none for the war room), variables and range, fixed when saved. */
export interface MetricsPlaylistItem {
  dashboard: string;
  cluster?: string | null;
  variables?: Record<string, string[]>;
  range?: '1h' | '3h' | '6h' | '12h' | '24h' | '7d';
}
export interface MetricsDisplayInput {
  name: string;
  playlist: MetricsPlaylistItem[];
  rotation_seconds: number;
  /** A cluster label selector, as a grant's: all, env=prod. */
  scope: string;
  ip_allowlist: string[];
}
export type MetricsDisplayStatus = 'not_paired' | 'pairing' | 'online' | 'offline' | 'expired' | 'revoked';
/** A display as Monitoring › Displays lists it. Never a token. */
export interface MetricsDisplay extends MetricsDisplayInput {
  id: string;
  created_by: string;
  owner_id: string;
  owner_name: string;
  can_manage: boolean;
  status: MetricsDisplayStatus;
  paired_at: string | null;
  paired_by: string | null;
  paired_by_name: string | null;
  token_expires_at: string | null;
  last_seen_at: string | null;
  last_seen_ip: string | null;
  offline_since: string | null;
  revoked_at: string | null;
  revoked_reason: 'operator' | 'admin' | 'owner_access' | null;
  cluster_names: Record<string, string>;
  created_at: string;
  updated_at: string;
}
/** What a paired screen reads about itself (GET /display/api/v1/me). */
export interface MetricsDisplayMe {
  id: string;
  name: string;
  rotation_seconds: number;
  expires_at: string;
  playlist: (MetricsPlaylistItem & { cluster_name?: string })[];
  dashboards: Record<string, MetricsDashboard>;
}

// ------------------------------------------------------------ Clouds: Azure (v0.10, SPEC §22, docs/openapi.yaml › clouds)

/** GET /clouds/status: the navigation shows Clouds only when a cloud is connected. */
export interface CloudStatus {
  azure: { connected: boolean };
}

/** A write-capable role the self-check found (SPEC §22.4). Names come from the role definition, never from Graph. */
export interface CloudWriteRole {
  role: string;
  role_definition_id: string;
  /** A management group, subscription or resource group ID. */
  scope: string;
  /** Its first non-read actions (at most 5). */
  actions: string[];
}

export interface CloudRoles {
  reader: boolean;
  security_reader: boolean;
  cost_management_reader: boolean;
}

export type CloudAttention = 'aks_not_in_olympos' | 'missing_role' | 'partly_collected' | 'collection_failed' | 'forecast_over_budget';

/** A row of the Clouds overview. */
export interface CloudSubscriptionRow {
  subscription_id: string;
  name: string;
  environment: Environment;
  /** As Azure returns them; shown as text only. */
  tags: Record<string, string>;
  resources: number;
  aks_in_olympos: number;
  aks_not_in_olympos: number;
  roles: CloudRoles;
  attention: CloudAttention[];
  last_inventory_at?: string;
  last_inventory_error?: string;
  /** Open findings that are not accepted, by severity (C2). */
  findings: CloudSeverities;
  /** Resources with an open exposure finding. */
  exposed: number;
  /** Defender's secure score: current points of secure_score_max. Both absent without Defender. */
  secure_score?: number;
  secure_score_max?: number;
  /** How each posture source's last read went; empty before the first posture run. */
  posture_sources: Partial<Record<CloudPostureSource, CloudSourceState>>;
  posture_at?: string;
  posture_status?: '' | 'ok' | 'partial' | 'failed';
  posture_error?: string;
  /** Cost (C3); absent before the subscription's first cost run. */
  cost?: CloudCostRow;
}

export interface CloudSeverities {
  high: number;
  medium: number;
  low: number;
}

/** Where a finding comes from: Olympos's own rules, Defender for Cloud, Azure Policy, Azure Advisor. */
export type CloudPostureSource = 'olympos' | 'defender' | 'policy' | 'advisor';
/** forbidden: the identity's roles do not allow the read; partial: cut at a limit. */
export type CloudSourceState = 'ok' | 'forbidden' | 'failed' | 'partial';

export interface CloudSubscriptionList {
  /** False, with no items, until an admin connects Azure. */
  connected: boolean;
  /** The self-check's banner; empty when none. */
  write_roles: CloudWriteRole[];
  kpis: {
    subscriptions: number;
    resources: number;
    aks_not_in_olympos: number;
    exposed: number;
    high_findings: number;
    /** The listed subscriptions' cost summed; absent when their currencies differ or none has cost. */
    cost?: CloudCostKPI;
  };
  /** The oldest last inventory run of the listed subscriptions. */
  inventory_at?: string;
  items: CloudSubscriptionRow[];
}

export interface CloudAKSPool {
  name: string;
  count: number;
  mode: string;
  vm_size: string;
  os_type: string;
  version: string;
}

/** An AKS cluster and the positive list of its properties (SPEC §22.5). */
export interface CloudAKS {
  resource_id: string;
  name: string;
  resource_group: string;
  location: string;
  version: string;
  /** Absent when the location's supported versions could not be read. */
  past_end_of_support?: boolean;
  support_plan: string;
  node_resource_group: string;
  pools: CloudAKSPool[];
  nodes: number;
  private_cluster: boolean;
  public_network_access: string;
  /** How many; the ranges are not stored. */
  authorized_ip_ranges: number;
  rbac: boolean;
  azure_rbac: boolean;
  local_accounts: boolean;
  network_policy: string;
  network_plugin: string;
  upgrade_channel: string;
  in_olympos: boolean;
  /** The enrolled cluster whose nodes are in its node resource group; only when the caller reads that cluster. */
  olympos_cluster?: { id: string; name: string };
}

export interface CloudInventoryRun {
  started_at: string;
  finished_at?: string;
  status: 'running' | 'ok' | 'partial' | 'failed';
  error?: string;
  resources: number;
  added: number;
  changed: number;
  removed: number;
}

/** A subscription's Overview tab (C1: the inventory parts). */
export interface CloudSubscription extends CloudSubscriptionRow {
  /** Azure's state: Enabled, Warned, PastDue, Disabled, Deleted. */
  state: string;
  locations: { key: string; resources: number }[];
  types: { key: string; resources: number }[];
  aks: CloudAKS[];
  runs: CloudInventoryRun[];
  /** Defender plan name → Free or Standard; absent when Defender cannot be read. */
  defender_plans?: Record<string, string>;
  /** Risky changes in the last 7 days. */
  risky_changes_7d: number;
  changes_at?: string;
  changes_status?: string;
  changes_error?: string;
}

export type CloudFindingState = 'new' | 'open' | 'accepted' | 'resolved';

export interface CloudAcceptance {
  reason: string;
  until: string;
  /** Who accepted it (their UPN). */
  by: string;
  at: string;
}

/** A finding of a subscription (C2): one per resource and rule, merged across sources. */
export interface CloudFinding {
  id: string;
  resource_id: string;
  /** The ARM type, lower-case. */
  resource_type: string;
  resource_name: string;
  /** azure.<area>.<name> for Olympos rules, else defender:<key>, policy:<name>, advisor:<id>. */
  rule_id: string;
  severity: 'high' | 'medium' | 'low';
  title: string;
  remediation: string;
  /** Sorted, e.g. ["defender", "olympos", "policy"]. */
  sources: CloudPostureSource[];
  exposed: boolean;
  state: CloudFindingState;
  first_seen: string;
  last_seen: string;
  resolved_at?: string;
  accepted?: CloudAcceptance;
}

export interface CloudFindingPage {
  items: CloudFinding[];
  total: number;
  page: number;
  per_page: number;
  /** Over every open finding of the subscription, whatever the filter; all but accepted leave accepted ones out. */
  counts: { high: number; medium: number; low: number; exposed: number; new: number; rbac: number; accepted: number };
  /** security-admin on the subscription: may accept findings and remove acceptances. */
  can_accept: boolean;
}

/** PUT …/findings/{id}/acceptance. */
export interface CloudAcceptanceInput {
  /** 3–500 characters. */
  reason: string;
  /** After now and at most 365 days ahead. */
  until: string;
}

export type CloudChangeKind = 'nsg_rule' | 'role_assignment' | 'public_access' | 'key_vault_access' | 'lock_deleted' | 'diagnostic_deleted';

/** A risky change (C2), from the Activity Log or Resource Graph resource changes. */
export interface CloudChange {
  id: string;
  source: 'activity_log' | 'resource_changes';
  at: string;
  kind: CloudChangeKind;
  /** "NSG rule created or changed", "Role assignment created", "Public access opened". */
  operation: string;
  resource_id: string;
  resource_type: string;
  resource_name: string;
  /** As Azure records it: an e-mail address or an app ID. Shown here only. */
  caller: string;
  detail?: string;
}

export interface CloudChangePage {
  items: CloudChange[];
  total: number;
  page: number;
  per_page: number;
}

export interface CloudResource {
  /** The ARM resource ID. */
  id: string;
  name: string;
  type: string;
  resource_group: string;
  location: string;
  kind: string;
  sku: string;
  /** As Azure returns them; shown as text only. */
  tags: Record<string, string>;
  first_seen: string;
  deleted_at?: string;
}

export interface CloudResourcePage {
  items: CloudResource[];
  total: number;
  page: number;
  per_page: number;
}

export type CloudIdentityKind = 'managed_identity' | 'certificate' | 'workload_identity';

/** A subscription as Settings › Clouds lists it, with its role matrix. */
export interface CloudConnectionSubscription {
  subscription_id: string;
  name: string;
  state: string;
  monitored: boolean;
  /** No longer listed for the identity; its data is deleted after 90 days. */
  gone: boolean;
  roles: CloudRoles;
  write_roles: CloudWriteRole[];
  /** Why the role assignments could not be read (the last matrix stays). */
  roles_error?: string;
  /** OK, Reader only, No Security Reader, No Cost Management Reader, No Reader, Not monitored, No longer listed. */
  status: string;
}

/** GET /clouds/azure/connection (admin with scope all). The certificate is never returned. */
export interface CloudConnection {
  connected: boolean;
  tenant_id?: string;
  /** The tenant's default domain, when Azure returns it (it may not, to a service principal). */
  tenant_domain?: string;
  /** The tenant's display name, when Azure returns it. The page names the tenant by its domain, else this, else its ID. */
  tenant_name?: string;
  identity?: {
    kind: CloudIdentityKind;
    client_id: string;
    /** From the token's oid claim; empty until the first token. */
    object_id: string;
    certificate_thumbprint?: string;
    certificate_expires_at?: string;
    token_file?: string;
  };
  graph: 'not_used';
  last_check_at?: string;
  last_check_error?: string;
  write_roles: CloudWriteRole[];
  subscriptions: CloudConnectionSubscription[];
}

/** PUT /clouds/azure/connection. There is no client secret: managed identity, a certificate or workload identity only. */
export interface CloudConnectionInput {
  tenant_id: string;
  kind: CloudIdentityKind;
  client_id: string;
  /** Write-only; omitted, the sealed one stays. */
  certificate_pem?: string;
  token_file?: string;
}

// ------------------------------------------------------------ Clouds: cost (C3, SPEC §22)

/** '' before the first cost read; forbidden: the identity lacks Cost Management Reader. */
export type CloudCostStatus = '' | 'ok' | 'partial' | 'failed' | 'forbidden';

/** The month's budget: the Azure budget when there is one, else the Olympos budget. */
export interface CloudCostBudget {
  source: 'azure' | 'olympos';
  /** The Azure budget's name. */
  name?: string;
  amount: number;
}

/** A subscription's cost on the overview and its Overview tab. Amounts are in currency. */
export interface CloudCostRow {
  status: CloudCostStatus;
  currency?: string;
  /** The last day with data (YYYY-MM-DD); never today. Absent: no data. */
  up_to?: string;
  mtd: number;
  last_month_same_days: number;
  /** The month's total: month to date and the forecast of the remaining days. */
  forecast?: number;
  budget?: CloudCostBudget;
}

export interface CloudCostKPI {
  currency: string;
  mtd: number;
  last_month_same_days: number;
  forecast: number;
  budget: number;
}

export type CloudCostViewKind = 'actual' | 'amortized';
export type CloudCostGroupBy = 'service' | 'resource_group' | 'aks';

/** A day of the month: actual up to up_to, forecast after. */
export interface CloudCostDay {
  day: string;
  actual?: number;
  forecast?: number;
  spike?: boolean;
}

export interface CloudCostGroup {
  /** A service, a resource group or an AKS cluster's name. */
  key: string;
  mtd: number;
  /** Absent when grouped by AKS cluster. */
  last_month_same_days?: number;
}

/** An idle or orphaned resource: an open hygiene finding with its monthly cost. */
export interface CloudIdleResource {
  resource_id: string;
  resource_name: string;
  resource_type: string;
  rule_id: string;
  title: string;
  monthly_cost: number;
  first_seen: string;
}

/** GET /clouds/azure/subscriptions/{id}/cost. */
export interface CloudCost {
  status: CloudCostStatus;
  error?: string;
  cost_at?: string;
  view: CloudCostViewKind;
  group: CloudCostGroupBy;
  currency?: string;
  /** YYYY-MM. */
  month?: string;
  /** The last day with data (YYYY-MM-DD); never today. Absent: no data. */
  up_to?: string;
  mtd: number;
  last_month_same_days: number;
  /** The month's total (actual view only). */
  forecast?: number;
  /** Why there is no forecast: Azure has too little cost history of the subscription yet (actual view only). */
  forecast_note?: 'not_enough_data';
  budget?: CloudCostBudget;
  /** The budget divided by the days of the month. */
  daily_budget_pace?: number;
  days: CloudCostDay[];
  /** The top 100. */
  groups: CloudCostGroup[];
  idle: CloudIdleResource[];
  idle_total: number;
  olympos_budget?: CloudBudget;
  can_edit: boolean;
}

/** PUT /clouds/azure/subscriptions/{id}/budget. */
export interface CloudBudget {
  amount: number;
  currency: string;
}

export type CloudCostRuleId = 'budget' | 'forecast' | 'daily_spike' | 'new_costly_resource' | 'idle_resource';

export interface CloudCostRuleParams {
  /** budget: percentages of the budget, 1–200, 1 to 5 of them. */
  thresholds?: number[];
  /** daily_spike: × the 14-day median, 1.1–100. */
  factor?: number;
  /** daily_spike: and at least this much more. */
  min_increase?: number;
  /** new_costly_resource and idle_resource: per month. */
  monthly_cost?: number;
  /** new_costly_resource: of its first days, 1–30. */
  within_days?: number;
}

export interface CloudCostRule {
  rule: CloudCostRuleId;
  enabled: boolean;
  params: CloudCostRuleParams;
}

/** GET and PUT /clouds/azure/subscriptions/{id}/cost-alerts. */
export interface CloudCostRules {
  rules: CloudCostRule[];
  can_edit: boolean;
}

export interface CloudSettings {
  /** 5–1440; default 15. */
  inventory_interval_minutes: number;
  /** 1,000–200,000 per subscription; default 50,000. */
  max_resources: number;
  /** Defender, Policy, Advisor and the Olympos rules: 15–1440; default 60. */
  posture_interval_minutes: number;
  /** Risky changes: 5–1440; default 15. */
  changes_interval_minutes: number;
  /** Cost Management: 60–1440; default 360. */
  cost_interval_minutes: number;
}
