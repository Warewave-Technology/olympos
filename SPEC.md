# Olympos — Product & Implementation Spec (v0.1)

> Central, self-hosted management platform for a fleet of Kubernetes clusters.
> Server–agent architecture. One installation per customer (not SaaS).
> UI pilot: https://claude.ai/artifact/3fWjB7fn6vFcEwoqR4XKP7 (Gruvbox dark, 9 screens + logo).

This document is the source of truth for the implementation. Where it says **MUST**, do not deviate without asking. Where it says *suggested*, a better choice is welcome if explained in the PR.

---

## 0. Principles (read first)

1. **Credentials never enter the cluster.** All work that needs a credential (backups, Vault operations, image scans) runs on the **server**. The agent is discovery + a constrained tunnel. **Documented exception (v0.3):** synthetic monitoring sends the credentials a scenario uses to that cluster's probe, sealed per run to the probe's connection, used in memory and only toward the credential's bound hosts (§4.6, `docs/security-model.md`, `docs/spec-changes.md` #21). **Second documented exception (v0.4):** a native ClickHouse backup or restore gives ClickHouse a credential of its own for that run: minted per run, held in the server's memory only, scoped to the run's prefix of the server's ingest endpoint (write for a backup, plus reading its base chain; read for a restore), revoked when the run ends; it is never a storage credential (§10.2, §10.4, `docs/spec-changes.md` #27). The agent never receives one. **Third documented exception (v0.7):** a restore runner (§4.7), a VM with Docker that Olympos starts throwaway database servers on, receives the admin password of each server, sealed per run to the runner's stream and used only as a file inside that run's container; for a native ClickHouse restore, that container also holds the run's ingest credential as the second exception defines it. A runner never receives a storage, Vault, cluster or job credential (`docs/security-model.md`, `docs/spec-changes.md` #44).
2. **The agent is a narrow, boring component.** Distroless, no shell, read-only RBAC, no Secret access except its own identity Secret and the opt-in Secret inventory (metadata only, F3; off by default; `list` on `secrets` would let a stolen agent token read values), no listening port. It only dials out. With opt-in runtime detection (v0.5, §13.7) its only addition is a Role in the runtime namespace to read the Falco pods' logs; nothing cluster-wide and no write.
3. **The agent only tunnels to targets it discovered itself.** The server can never ask for an arbitrary `host:port`.
4. **Secret values are never shown in the UI.** Users see keys, never values; values can only be replaced, through maker/checker approval.
5. **Every sensitive action is auditable.** Append-only logs for grants, change requests, backup runs, logins.
6. **The server is the only writer to backup storage.** Nothing in a cluster ever gets a Blob credential; the server cannot delete backups (retention is done by Blob lifecycle rules; on NFS a file system cannot enforce this, so the destination shows a permanent warning, see `docs/spec-changes.md` #13). It can re-tag and overwrite them, and a lifecycle rule then deletes what it re-tagged or replaced; only storage immutability, the storage owner's choice, stops that (§10.3.1, `docs/spec-changes.md` #29). On an S3 bucket with Object Lock, the server locks each object for its own tier at write time and only ever extends a lock (§10.3, `docs/spec-changes.md` #30).
7. **Simple to install and operate.** One Helm chart for the server, one for the agent. Sensible defaults; dangerous features opt-in (kube-bench, the Secret inventory, runtime detection).
8. **Tech terms and UI copy in English.**

---

## 1. Architecture

```
            Azure (customer subscription)
 ┌──────────────────────────────────────────────────────┐
 │  Olympos Server (Go)                                 │
 │   ├─ web (React SPA, served by server)               │
 │   ├─ REST API /api/v1  (BFF session, Entra OIDC)     │
 │   ├─ Agent Gateway (gRPC, mTLS, :8443)               │
 │   ├─ Scheduler + Workers (backups, audits, scans)    │
 │   ├─ Notifier (Slack)                                │
 │   └─ Internal CA (agent client certs)                │
 │  PostgreSQL  · Azure Key Vault · Azure Blob Storage  │
 │  Managed Identity                                    │
 └───────────────▲──────────────────────────────────────┘
                 │ gRPC bidi over mTLS (agent dials out)
   ┌─────────────┴───────────┬─────────────────────────┐
   │ cluster A               │ cluster B (on-prem) ... │
   │  olympos-agent          │  olympos-agent          │
   │   ├─ informers          │                         │
   │   ├─ tunnel (L4)        │                         │
   │   ├─ read-only API proxy│                         │
   │   └─ kube-bench runner  │  (opt-in)               │
   └─────────────────────────┴─────────────────────────┘

   restore runner VM (v0.7, §4.7)  ── dials the same gateway, mTLS
    └─ olympos-runner + Docker: throwaway database servers, no network
```

### 1.1 Stack (suggested unless marked MUST)

| Area | Choice |
|---|---|
| Language | **Go 1.23+ (MUST)** for server and agent |
| HTTP router | `go-chi/chi/v5` |
| DB | PostgreSQL 16 (Azure Database for PostgreSQL Flexible Server or in-cluster), `jackc/pgx/v5`, `sqlc` for queries, `pressly/goose` migrations |
| Agent ↔ server | `grpc-go` + protobuf, mTLS |
| k8s | `client-go` informers (`sigs.k8s.io/controller-runtime` acceptable) |
| Azure | `azidentity` (Managed Identity), `azkeys`, `azsecrets`, `azblob` |
| OIDC | `coreos/go-oidc/v3` + `golang.org/x/oauth2` |
| Vault / OpenBao | `hashicorp/vault/api` (OpenBao is API-compatible) |
| Slack | `slack-go/slack` |
| Cron parsing | `robfig/cron/v3` (parser only; scheduling loop is ours, see §10.5) |
| Web | React 18 + TypeScript + Vite, TanStack Query + TanStack Router, plain CSS with CSS variables (Gruvbox tokens, §15) |
| External tools in server image | `pg_dump`/`pg_dumpall` 13–17, `trivy`, `kubescape`, `polaris`, `clickhouse` (restores), `typst` (report PDFs) (pinned versions) |
| Packaging | Distroless images, Helm charts, SBOM + cosign signatures in CI |

### 1.2 Repository layout

```
olympos/
  cmd/
    olympos-server/
    olympos-agent/
  internal/
    server/        # http api, bff session, rbac middleware
    gateway/       # grpc agent gateway, enrollment, tunnel broker
    agent/         # discovery, tunnel endpoint, api proxy, bench runner
    inventory/
    backup/        # engines: postgres, clickhouse, vault
    vaults/        # vault/openbao mgmt, change requests
    approvals/     # maker/checker state machine
    audit/         # kubescape, polaris, kube-bench ingest, diff
    security/      # image inventory, trivy, kyverno, netpol
    notify/        # event bus, outbox, slack sink
    secrets/       # envelope encryption, key vault refs, hmac
    authz/         # principals, grants, scopes
    store/         # sqlc generated + migrations
    pki/           # internal CA
  proto/olympos/v1/*.proto
  web/
  deploy/helm/olympos-server/
  deploy/helm/olympos-agent/
  docs/
```

---

## 2. Deployment & configuration

### 2.1 Server
- Two deployment modes (owner decision): **Kubernetes** (Helm chart) and a plain **systemd service** on a Linux VM (`.deb`/`.rpm`/tarball, `docs/install-systemd.md`). v0.1 runs as a **single instance** in both (§17, F5).
- **Olympos' own database** runs next to the server by default: a bundled single-instance PostgreSQL 16 StatefulSet in the same namespace (Helm, `postgresql.bundled: true`), or the local PostgreSQL on the same host over the Unix socket with peer auth (systemd, `database.dsn: postgres:///olympos?host=/var/run/postgresql`). An external PostgreSQL (e.g. Azure Database for PostgreSQL) stays supported (`postgresql.bundled: false` + `database.dsnRef`).
- The built-in, non-deletable backup job **`olympos-self`** dumps that database (`pg_dump -Fc`, daily by default) to a destination the admin chooses at setup (Dashboard *Needs attention* until set); same manifest, tags and retention as every job. Restore: `docs/restore-olympos.md`. The dump is useless without the Key Vault KEK: soft delete + purge protection MUST be on (the server warns otherwise).
- Uses a **User-Assigned Managed Identity** for Key Vault (required in both sign-in modes), Blob and (optionally, entra mode) Graph.
- Needs network reachability to every agent? **No** — agents dial in. The server only needs one inbound endpoint for agents (`:8443`, mTLS) and one for users (`:443`), and, only with native ClickHouse backups (`ingest.url`, §10.2), the ingest endpoint ClickHouse writes to (`:9444`, HTTPS, signed per run).
- Config via env/Helm values. Key settings:

```yaml
olympos:
  publicURL: https://olympos.contoso.internal
  agentGatewayURL: olympos-gw.contoso.internal:8443
  auth:
    mode: local               # local (default since v0.5) | entra; exactly one per install (§3)
    local: {sessionAbsolute: 8h, sessionIdle: 30m, inactivityStale: 90d, inviteTTL: 24h, maxConcurrentHashes: 4}
  entra:                      # read only with auth.mode: entra
    tenantID: <guid>          # MUST be validated on every token (tid + iss)
    clientID: <guid>
    clientSecretRef: kv://kv-platform-weu/olympos-oidc-client-secret
  bootstrapAdmins:            # entra mode: object IDs; only used while no person of the tenant ever had a grant
    - 9a2f...41bd
  keyVault:
    name: kv-platform-weu
    kekName: olympos-kek       # RSA/EC key used to wrap DEKs
    hmacSecretName: olympos-hmac
  database:                   # default: local/bundled PostgreSQL (see above)
    dsnRef: kv://kv-platform-weu/olympos-db-dsn   # external database only
  deadMansSwitch:
    url: https://heartbeat.example/olympos   # optional, see §10.6
  email:                      # optional (v0.6): else Settings › Email; see docs/configuration.md
    smtp: {host: smtp.contoso.com, encryption: starttls, username: olympos, passwordRef: kv://kv-platform-weu/olympos-smtp, from: "Olympos <olympos@contoso.com>"}
    allowedDomains: [contoso.com]
  restoreRunners:             # v0.7 (§4.7)
    offlineAlertAfter: 5m     # restore_runner.offline after this long, one restore_runner.online after it
  restoreTests:               # v0.7 (§10.4); `docs/configuration.md`
    startWindow: 2h           # a queued test not started by then fails as "did not start: <reason>"
    perRunner: 1              # the most tests one runner runs at once; within the restore slots (one today)
```

### 2.2 Agent
- Helm chart `olympos-agent`, namespace `olympos-system`.
- Install command is generated by the UI ("Add cluster") and contains a **one-time bootstrap token** (TTL 1 h).
- Values:

```yaml
server: olympos-gw.contoso.internal:8443
bootstrapToken: <one-time>
clusterName: prod-aks-weu-01
providerOverride: ""        # set for on-prem: "onprem", region text optional
bench:
  enabled: false            # kube-bench exception, see §12.3
  maxParallel: 3
probe:
  enabled: true             # olympos-probe for synthetic monitoring, §4.6
  bootstrapToken: ""        # probe-only token from "Install probe" (clusters added before v0.3)
runtime:
  enabled: false            # runtime detection with Falco, §13.7
  hostEvents: false
  maxEventsPerMinute: 600
  baseline: {enabled: false, learnDays: 7}
```
- The chart installs **`olympos-probe`** (synthetic monitoring, §4.6) next to the agent by default; the install command's token enrolls both. `probe.enabled: false` opts out (*Probe: not installed*). A `helm upgrade` without a probe token succeeds; the probe waits until *Settings › Clusters & agents › Install probe* gives it one.

---

## 3. Authentication & authorization

### 3.0 Sign-in modes (v0.5, `docs/design/local-auth.md`)
- `auth.mode` is `local` (default) or `entra`. One install runs exactly one; the other mode's routes answer 404 (`/auth/login`, `/auth/callback` and the dev login in local mode; `/auth/local/*` and `/setup` in entra mode). The mode is not changeable from the UI or API: `olympos-server auth set-mode` on the host (it refuses a mode without an admin who can sign in), or the Helm value. The server records `auth.mode_changed` at the first start in another mode, and warns while Entra settings are set in local mode.
- **Local accounts**: admins create users (no self-registration); a one-time setup link (32 random bytes in the URL fragment, HMAC-stored, single use, 24 h, claimed by the first browser) is shown once and never emailed. Passwords: 14–128 characters (NFKC), not among 100,000 common ones, not containing the username or name, not the previous one; argon2id `m=64 MiB, t=3, p=2`, at most 4 hashes at once. Mandatory TOTP (RFC 6238, ±1 step, replay refused), the secret envelope-encrypted; 10 single-use recovery codes, HMAC-stored. Sign-in in two steps with a pending cookie (5 min); one generic error; dummy hash for unknown users; 5 failures lock for 15 min doubling to 24 h; 20/min and 200/h per address. Users idle for 90 days become stale. CLI on the host: `olympos-server user create|reset|unlock|list`.

### 3.1 Login (entra mode)
- Entra ID OIDC, Authorization Code + PKCE, handled by the server (**BFF pattern**). The SPA never sees tokens; it gets an `HttpOnly; Secure; SameSite=Strict` session cookie.
- Token validation MUST check: signature (JWKS), `iss` = `https://login.microsoftonline.com/<tenantID>/v2.0`, `tid` = configured tenant, `aud` = clientID, `exp`/`nbf`.
- Entra Enterprise App **"Assignment required = Yes"** is a documented install prerequisite (second gate).
- Session (both modes): server-side session row in Postgres, 8 h absolute, 30 min idle. CSRF token on state-changing requests. Local mode also needs a pre-session double-submit CSRF token on `/auth/local/*`.

### 3.2 Principals & grants (by object ID, not groups)
- A principal is `(issuer, subject)`: `entra:<tenant_id>` + object ID, or `local` + the local user's ID. Only the issuer of the install's mode authorizes; grants of the other issuer stay, shown as *inactive · other sign-in mode*. Entra UPN and display name are **snapshots** refreshed daily via Graph (`User.ReadBasic.All`, app permission, optional: without it the grant dialog takes a typed object ID and the sync is skipped).
- Grants are stored in Olympos, not in Entra groups. Group claims are ignored.
- Roles:

| Role | Can |
|---|---|
| `viewer` | Read everything except secrets (keys visible, values never) |
| `operator` | viewer + run/configure backups, audits, scans, notification routing |
| `vault-maker` | Open change requests on vaults in scope |
| `vault-approver` | Approve/reject change requests **opened by someone else** |
| `report-admin` (v0.6) | viewer + create, edit, enable/disable and preview report definitions, view their archived reports, retry a failed archive, all within scope (`docs/design/scheduled-reports.md`) |
| `admin` | Everything incl. grants, clusters, destinations, vault configure. Does **not** bypass maker/checker. |

- **Scope**: `all` or a cluster label selector (e.g. `env=prod`). Cluster labels are set in Olympos (Settings › Clusters).
- Rules:
  - `vault-approver` MUST NOT be granted to guest accounts (`userType=Guest` / UPN contains `#EXT#`). Nor `report-admin`: its reports reach people without an Olympos login.
  - A report's scope never exceeds its owner's (v0.6): `all` needs `report-admin` or `admin` with scope `all`; a selector must lie inside the scope of one of the owner's `report-admin` or `admin` grants (`env=prod,team=a` inside `team=a`), checked at save, preview and view. The owner is whoever saved the definition last; each run checks the owner's grants again and fails with `report.scope_refused` when they no longer cover the scope.
  - Every grant change emits `grant.changed` (Slack) and an audit row.
  - Daily job: principals with `accountEnabled=false` or deleted in Entra → grant marked **stale**, `grant.stale` event. Stale grants do not authorize.
  - Bootstrap admins from config (entra mode) are only applied while no person of the tenant has ever held a grant. Local mode: the first admin comes from `olympos-server user create --admin`.
  - Local users: `disabled` and `stale` users' grants stop authorizing; the last active admin cannot be disabled; nobody resets their own account from the UI.

---

## 4. Agent

### 4.1 Responsibilities
1. **Inventory**: cluster version, nodes (see §6), namespaces.
2. **Discovery**: annotated Services (§5), annotated NATS workloads and their candidates (§5, §21, v0.9), Kyverno policies + PolicyReports, NetworkPolicies, workload images (from Pod `status.containerStatuses[].imageID`).
3. **Tunnel endpoint**: L4 byte pipe to **discovered targets only**.
4. **Read-only API proxy**: lets server-side tools (kubescape, polaris) talk to the kube-apiserver with the agent's identity, `GET/LIST/WATCH` only.
5. **kube-bench runner** (opt-in, §12.3).
6. **Runtime detection** (opt-in, §13.7): follows the logs of the Falco DaemonSet in `olympos-runtime`, maps each event to a pod on the emitting node, keeps an allowlist of fields, redacts command lines, collapses and caps, and sends batches; reports each node's sensor.
7. **Queue monitor** (v0.9, §21): a read-only HTTP filter per `OpenQueueMonitor` tunnel to the NATS monitoring port of an annotated workload's pod (`GET`, 10 paths, known parameters), and the pod address index for those clusters.
8. **Prometheus tunnel** (v0.11, §23): discovery of `Prometheus` objects and annotated Services, and a read-only HTTP/2 filter per `OpenPrometheus` tunnel to that instance's pods (`GET` or form `POST`, 9 API paths, known parameters).

### 4.2 RBAC (MUST be exactly this, plus bench extras when enabled, plus `secrets: [list, watch]` — never `get` — only with the opt-in Secret inventory, metadata-only, F3)

```yaml
kind: ClusterRole
rules:
- apiGroups: [""]
  resources: [nodes, namespaces, services, endpoints, pods]
  verbs: [get, list, watch]
- apiGroups: ["discovery.k8s.io"]
  resources: [endpointslices]
  verbs: [get, list, watch]
- apiGroups: ["apps"]
  resources: [deployments, statefulsets, daemonsets, replicasets]
  verbs: [get, list, watch]
- apiGroups: ["networking.k8s.io"]
  resources: [networkpolicies]
  verbs: [get, list, watch]
- apiGroups: ["kyverno.io"]
  resources: [clusterpolicies, policies]
  verbs: [get, list, watch]
- apiGroups: ["policies.kyverno.io"]   # Kyverno ≥ 1.17 CEL policies (1.20 runs only these)
  resources: [validatingpolicies, namespacedvalidatingpolicies, imagevalidatingpolicies, namespacedimagevalidatingpolicies]
  verbs: [get, list, watch]
- apiGroups: ["wgpolicyk8s.io"]
  resources: [policyreports, clusterpolicyreports]
  verbs: [get, list, watch]
- apiGroups: ["rbac.authorization.k8s.io"]
  resources: [roles, rolebindings, clusterroles, clusterrolebindings]
  verbs: [get, list, watch]      # needed by kubescape
- apiGroups: ["monitoring.coreos.com"]   # v0.11, §23: Prometheus Operator instances, read-only
  resources: [prometheuses]
  verbs: [list, watch]
```
- **No `secrets`, no `configmaps` write, no `pods/exec`, no `create` anywhere** (except bench namespace, §12.3).
- Queues (v0.9, §21) need no new rule: pods, Deployments, ReplicaSets and StatefulSets are already read.
- Metrics (v0.11, §23) adds only `list` and `watch` on `prometheuses.monitoring.coreos.com`, never `get` and nothing else of the operator's (no `servicemonitors`, `alertmanagers` or `prometheusrules`); Services, endpoints and pods are already read. The informer starts only when the CRD exists.
- With `runtime.enabled=true` only: a **Role in `olympos-runtime`** with `pods: [get, list, watch]` and `pods/log: [get]` (golden file in `deploy/helm/testdata/agent-runtime-role.golden.yaml`). The Falco ServiceAccount has no bindings and no token.
- Kubescape and Polaris need a few more read-only resources (e.g. `serviceaccounts`, `configmaps` (read), `podsecuritypolicies` legacy, `mutating/validatingwebhookconfigurations`). Add read-only verbs for these; never Secrets.

### 4.3 Runtime
- Distroless static image, `runAsNonRoot`, `readOnlyRootFilesystem`, all capabilities dropped, seccomp `RuntimeDefault`.
- No listening ports except an optional localhost-only health endpoint.

### 4.5 Reconnect semantics (owner decision: reliability and consistency first)
- **State, not event replay.** On every (re)connect the agent sends a full snapshot (inventory, targets, reports) carrying a monotonically increasing `generation`; the server applies it per cluster in one transaction (mark-and-sweep). Diffs and target messages carry the next generation; anything out of order is dropped and the server sends `RequestResync`.
- **No false resolutions.** While a cluster is offline nothing from it is marked resolved or gone; pages show "as of <last seen>". Findings resolve only from a fresh snapshot or a scan after the reconnect.
- **Result-bearing work** (kube-bench status and result chunks) is kept in a bounded agent buffer (16 MiB, oldest dropped with a warning) and re-sent after the reconnect; the server ingests idempotently by `run_id` + node + `seq` and fails a node whose chunks have a gap.
- **Runtime detection** batches and baseline pairs have their own buffer (8 MiB, oldest dropped and counted as `buffer_dropped`), re-sent after the reconnect; the server ingests events idempotently by `(cluster, event_id)`.
- **Tunnels** close on disconnect. Backup and audit runs that fail because the agent is gone end `agent_disconnected` and are retried after the reconnect while inside the job's window (half the interval to the next activation, at most 3 attempts), else `missed`. A retried attempt does not notify.
- **Alert debounce.** `agent.offline` fires after 5 min offline (`agents.offlineAlertAfter`); `agent.flapping` when an agent disconnects more than 5 times in 30 min; exactly one `agent.online` when it comes back after an alert.

### 4.4 Enrollment & identity
1. UI "Add cluster" → server creates cluster row (`pending`) + one-time bootstrap token (hashed in DB, TTL 1 h).
2. Agent starts, generates an ECDSA P-256 key pair **in memory**, sends CSR + bootstrap token to `Enroll` RPC (server-TLS only).
3. Server validates token, signs a client cert (CN = cluster UUID, 30-day validity), invalidates token.
4. Agent stores key + cert in a Kubernetes Secret **in its own namespace** (this is the one Secret it may read/write — namespaced Role, resourceNames-restricted).
5. Agent renews at 2/3 of lifetime via `RenewCert` over the authenticated channel.
6. Server can **revoke** a cluster: cert serial added to deny list, open streams dropped.

### 4.6 Probe (synthetic monitoring, v0.3)

The design and its decisions are in `docs/design/synthetic-monitoring.md`; the user documentation in `docs/synthetic-monitoring.md`.
- **The agent does not change** (its RBAC gains only the Secret name below). Scenarios run in a separate Deployment, `olympos-probe`, in the agent's namespace: distroless, non-root, read-only root FS, all capabilities dropped, a ServiceAccount with **no RBAC bindings** and `automountServiceAccountToken: false`, one projected read-only volume (its identity and the CA). It never talks to the Kubernetes API.
- **Identity.** Client certificate CN = `<cluster-uuid>/probe`, 30 days, its serial apart from the agent's (`clusters.probe_cert_serial`). The agent enrolls the probe after its own identity exists (with the same bootstrap token, role `probe`, or a probe-only token), keeps its certificate and key in the Secret `olympos-probe-identity` (the one extra `resourceNames` entry of the agent's Role) and renews it. Only the current probe certificate may connect; the previous one may only retry a renewal. A probe identity may only use `ProbeGateway`; an agent identity never may. Revoking the cluster revokes both; the probe can be revoked alone.
- **Egress.** Only hosts on the global allowlist (admin-only, `exact` / `wildcard` / `suffix` by whole labels). Always denied: IP literals, the names `localhost`, `*.localhost`, `kubernetes`, `kubernetes.default` and `kubernetes.default.svc*`, and resolved addresses in loopback, link-local, cloud metadata, unspecified, multicast, broadcast and the Kubernetes API service IP. Names are resolved once (no search list, no `/etc/hosts`), every answer checked, and the checked address dialled; every redirect hop is checked again. A run carries the allowlist version; a stale one is refused.
- **Credentials** (the §0 exception): stored like backup credentials; sealed per run with HPKE (RFC 9180, DHKEM(X25519)) to a key pair the probe makes for each connection, with the run and cluster ids as AAD; attached only to the credential's bound hosts and removed on a redirect elsewhere; zeroed after the run. Values extracted from a credentialed exchange may only go to the bound hosts. The probe redacts headers, sensitive JSON fields, gitleaks matches and every form of the credentials before anything leaves it.
- **Scheduling, results and alerts** live on the server: runs per scenario × cluster at the interval with a stable jitter of ±10 %, no new run for an offline probe and the ones already scheduled end skipped (*probe offline*, never failed), cluster alert after N failures in a row, fleet alert at N failing clusters, recovery after N passes, one message per open and resolve.

### 4.7 Restore runner (v0.7)

The design and its decisions are in `docs/design/restore-tests.md`; the user documentation in `docs/install-runner.md`. A restore runner is a VM with Docker next to the server, where a throwaway PostgreSQL or ClickHouse server receives a restore. Restore tests (§10.4) run on runners: a test asks a runner for a server like any other restore.
- **Added by an admin** (scope all), in *Settings › Restore runners*; a one-time install token (`olyr_` and 32 random bytes, hash stored, 1 h, read from standard input) and the internal CA, whole, in the install command. The package `olympos-runner` (`.deb`, `.rpm`, tarball; opt-in in `scripts/package.sh` until the release workflow ships it) runs a hardened systemd unit as the user `olympos-runner`.
- **Identity.** Client certificate CN = `runner/<runner-uuid>`, O `olympos-runner`, ECDSA P-256, 30 days, renewed at 2/3 of its life through `RenewCert`. Only the current serial connects; the previous one may only retry the renewal. An optional source CIDR per runner. Revoking adds the serials to the deny list and drops the stream.
- **One stream per runner** (`RunnerGateway.Connect`), also across server instances (a claim on the runner's row in the database, refreshed by the stream's traffic). A second one is refused, the first kept, and `restore_runner.duplicate_connection` is sent (once per 30 min per runner, only for a refusal from another host). A stream's end releases its claim. While a stream holds the claim, `RenewCert` is refused from every host (the runner closes its stream before it renews and connects again afterwards); such a renewal, and any use of a superseded certificate (neither the current one nor the previous one), are recorded and send the same event. Heartbeat as for agents (15 s, offline after 60 s); `restore_runner.offline` after `restoreRunners.offlineAlertAfter` (default 5 min), `restore_runner.online` after it.
- **A run.** The runner starts the database in a container with `--network none`, all capabilities dropped but five, `no-new-privileges`, the default seccomp profile, a pids limit (512 PostgreSQL, 4096 ClickHouse), memory and CPU limits, and its disk bounded by **XFS project quotas** on Docker's data root: the volume (a name per start that the runner picks, `olympos-test-<run id>-<16 random hex digits>`, recorded in the run's directory, never one Docker already has) by the run's disk limit, the writable layer by `limits.rootfsBytes` of `runner.yaml` (2 GiB by default), and both containers' logs by Docker's `local` driver (3 files of 10 MB; ClickHouse logs to the console only); and a **relay** container in its network namespace, the only way in (a Unix socket `db.sock`). It refuses a start unless Docker remaps users (`docker_not_isolated`) and its quota self-test passed (`docker_no_quota`), and refuses an image that declares a volume other than exactly the run's volume's path, or a database container that mounts any other volume (`image_unsupported`); PostgreSQL's `PGDATA` is the volume. Every container has a core limit of 0, and ClickHouse's `core_dump.size_limit` is 0. Images only by digest: Olympos's list (`deploy/runner-images.env`: PostgreSQL 16 and 17, ClickHouse 24.8 and 25.8) and what an admin approves. The admin password is sealed with HPKE to the stream's key (§7) and enforced inside the container (PostgreSQL `scram-sha-256`; ClickHouse's `default` user removed). Removal is confirmed (`ServerRemoved`) and reconciled against the server's list (`ReconcileList`) after any restart, removing nothing before the list arrives.
- **The runner holds restored production data and Docker access is root on its VM** (§0, `docs/security-model.md`): a VM of its own, an encrypted data disk, outbound traffic to the gateway, the ingest endpoint and the registry only. Results and cleanup are only as trustworthy as the runner.

---

## 5. Discovery annotations

Backup, vault and Prometheus annotations go on the **Service** that fronts the workload. Queue annotations (v0.9, §21) go on the **workload** itself, a StatefulSet or a Deployment, never on a Service: NATS is read per pod.

| Annotation | On | Values | Meaning |
|---|---|---|---|
| `olympos.io/backup` | Service | `postgresql` \| `clickhouse` \| `vault` | Backup candidate |
| `olympos.io/vault` | Service | `hashicorp` \| `openbao` | Vault provider (Vaults page) |
| `olympos.io/port` | Service | port name or number | Which Service port to target (default: engine's well-known port) |
| `olympos.io/tls-server-name` | Service | hostname | SNI / cert name the server should verify (pinned at first sight; changes need admin acceptance) |
| `olympos.io/queue` | StatefulSet, Deployment | `nats` | A NATS cluster that Queues reads (§21); one server per pod |
| `olympos.io/queue-monitor-port` | StatefulSet, Deployment | port number (default `8222`) | The pods' NATS monitoring port; `4222`, `6222`, `7422`, `7222`, `1883` and `8883` are refused |
| `olympos.io/queue-name` | StatefulSet, Deployment | text | Name shown in Olympos (default: the workload's name) |
| `olympos.io/prometheus` | Service | `"true"` | A Prometheus without the operator (§23.2); never picked automatically, an admin chooses it |
| `olympos.io/prometheus-port` | Service | port name or number | Its HTTP port (default: the port named `web` or `http-web`, else 9090) |

- A Vault Service can carry both `olympos.io/vault` and `olympos.io/backup: vault`.
- **Target ID** = `sha256(cluster_uuid | namespace | service_name | port)` truncated to 16 bytes, hex. Stable across restarts.
- Agent sends `TargetUpsert` / `TargetDelete` on changes. Server marks new targets as **candidates** (Backups › Candidates, Vaults › Discovered).
- Targets that disappear → status `gone`; jobs referencing them pause and emit an event.
- A workload that runs an image named `nats` (any registry, any tag) and declares a container port named `monitor` or numbered 8222, but has no `olympos.io/queue` annotation, is reported as a **queue candidate**: listed as *Not monitored* in *Settings › Queues* with the annotation to add, never read.

---

## 6. Inventory & dashboard

Per node the agent reports:
- `name`, `providerID`, `kubeletVersion`, labels `topology.kubernetes.io/region`, `topology.kubernetes.io/zone`, `node.kubernetes.io/instance-type`, capacity/allocatable CPU+memory, roles (from `node-role.kubernetes.io/*`), Ready condition.
- Cluster: API server `gitVersion`.

Provider detection from `providerID` prefix: `azure://` → Azure, `aws://` → AWS, `gce://` → GCP, `oci://` → Oracle Cloud, `huaweicloud://` → Huawei Cloud, empty/other → **On-prem** (unless `providerOverride`).

Derived:
- **Version matrix**: count of clusters per API minor version; versions past upstream EOL flagged (maintain a small EOL table in code, updatable).
- **Version skew**: any node `kubeletVersion` minor < API minor.
- **Needs attention strip** (Dashboard top, hidden when empty): agent offline > 5 min, backup failed/missed/incomplete, pending approvals for the current user, EOL versions, new critical CVEs. Each item links to the relevant page.

Snapshots every 60 s (agent pushes diffs; full snapshot every 10 min).

---

## 7. Agent ↔ Server protocol

`proto/olympos/v1/gateway.proto` (sketch — refine as needed):

```proto
service AgentGateway {
  rpc Enroll(EnrollRequest) returns (EnrollResponse);          // bootstrap token, server-TLS only
  rpc Control(stream AgentMessage) returns (stream ServerMessage); // mTLS, one per agent
  rpc Tunnel(stream TunnelFrame) returns (stream TunnelFrame);    // mTLS, one per open tunnel
}

message AgentMessage {
  oneof msg {
    Hello hello = 1;                 // agent version, cluster uuid, capabilities (bench enabled?)
    InventorySnapshot inventory = 2;
    InventoryDiff inventory_diff = 3;
    TargetUpsert target_upsert = 4;
    TargetDelete target_delete = 5;
    ResourceReport report = 6;       // kyverno policies/reports, netpols, images
    TunnelAccepted tunnel_accepted = 7;
    TunnelRejected tunnel_rejected = 8;
    BenchStatus bench_status = 9;
    BenchResultChunk bench_result = 10;
    Pong pong = 11;
    RuntimeEventBatch runtime_events = 20;  // §13.7: redacted events + counters, generation, seq
    SensorStatusReport sensor_status = 21;  // every node's sensor, full replacement
    BaselineDelta baseline_delta = 22;      // new (program, parent program) pairs per workload
    QueueWorkloads queue_workloads = 30;    // §21: annotated NATS workloads and candidates, full replacement
    PodAddresses pod_addresses = 31;        // §21: pod IP → namespace, pod, owner workload; only with an annotated NATS workload
    PrometheusInstances prometheus_instances = 32; // §23: discovered Prometheus instances, full replacement
  }
}

message ServerMessage {
  oneof msg {
    OpenTunnel open_tunnel = 1;      // { tunnel_id, target_id }  — never host:port
    OpenAPIProxy open_api_proxy = 2; // { tunnel_id }  read-only kube-apiserver proxy
    RunBench run_bench = 3;          // { run_id, node_name, benchmark }
    RequestResync resync = 4;
    Ping ping = 5;
    OpenQueueMonitor open_queue_monitor = 6; // §21 { tunnel_id, queue_id, pod } — never host:port; read-only HTTP filter
    OpenPrometheus open_prometheus = 7;      // §23 { tunnel_id, instance_id, max_response_bytes } — never host:port; read-only HTTP/2 filter
  }
}

message TunnelFrame {
  string tunnel_id = 1;   // first frame only on agent→server
  bytes data = 2;
  bool close = 3;
}
```

The probe uses its own service on the same listener (`proto/olympos/v1/probe.proto`, §4.6):

```proto
service ProbeGateway {                    // probe identity only (CN = <cluster-uuid>/probe)
  rpc Connect(stream ProbeMessage) returns (stream ServerProbeMessage); // ProbeHello first: version, HPKE public key
  rpc RenewCert(RenewCertRequest) returns (RenewCertResponse);          // the agent renews the probe's certificate
}
// Server → probe: RunScenario { run_id, scenario_json (names credentials, never holds them),
//                               allowlist snapshot + version, SealedCredentials (per run), test }
// Probe → server: RunResult { run_id, status, failed step, reason, per-step timings, assertion results,
//                             extracted variable names, redacted excerpt ≤ 2 KiB } | RunRejected | Pong
```
The restore runner uses its own service on the same listener (`proto/olympos/v1/runner.proto`, §4.7):

```proto
service RunnerGateway {                   // runner identity only (CN = runner/<runner-uuid>); Enroll: token, no certificate
  rpc Enroll(RunnerEnrollRequest) returns (RunnerEnrollResponse);     // bootstrap token + CSR -> certificate and CA
  rpc RenewCert(RenewCertRequest) returns (RenewCertResponse);        // mTLS, the current or the previous certificate
  rpc Connect(stream RunnerMessage) returns (stream ServerRunnerMessage); // mTLS, one per runner; RunnerHello first
  rpc Tunnel(stream TunnelFrame) returns (stream TunnelFrame);        // mTLS, one per open tunnel
}
// Runner -> server: RunnerHello { version, docker_version, arch, cpus, memory_bytes, free_disk_bytes,
//                                 hpke_public_key, run_ids, docker_userns, quota_ok } | RunnerCapacity |
//                   ServerReady | ServerFailed { run_id, code } | ServerRemoved { run_id, error_code, free_disk_bytes } |
//                   TunnelAccepted | TunnelRejected | Pong
// Server -> runner: ReconcileList { seq, run_ids } (after the hello, then every 15 min) |
//                   StartServer { run_id, seq, engine, image (by digest), limits, SealedCredentials, ingest_ca_pem } |
//                   StopServer | RunnerOpenTunnel { tunnel_id, run_id } | Ping
```
`ServerFailed` and `ServerRemoved` carry a code from a fixed list, never a container log line (`ServerFailed`: `docker_not_isolated`, `docker_no_quota`, `image_pull`, `no_space`, `container_exited`, `disk_full`, `oom_killed`, `not_ready`, `invalid_request`, `internal`, `image_unsupported`; the runner names a server that stopped under a test `disk_full` when less than 1 % of its volume's quota or 64 MiB, whichever is more, is left, else `oom_killed` when Docker says the kernel killed it for memory, else `container_exited`; `ServerRemoved`: `remove_failed`). The server records a code outside the list as `internal` (`ServerRemoved`: `remove_failed`) and logs what was sent, clipped, and drops a stream that sends, in a minute, more than 30 unexpected run messages (about runs or tunnels it does not hold for that runner, or repeats; a successful `Removed` of a run it does not attribute to the runner is not one) or more than 300 in all (`restore_runner.stream_dropped`, one activity row per runner, limit and 30 min). The only secret on the wire is the admin password, in `SealedCredentials` (HPKE, `info` `olympos-restore-runner-v1`, AAD = run id and runner id).

`AgentGateway.Enroll` takes a role (`agent` or `probe`); a bootstrap token enrolls each role it lists at most once. Heartbeat and the offline rule are the agent's (15 s, 60 s).

Rules:
- Server → `OpenTunnel{target_id}`. Agent looks up `target_id` in **its own** discovered set; unknown → `TunnelRejected`. Agent resolves Service → endpoint, opens TCP, then calls `Tunnel` RPC with `tunnel_id` and pipes bytes.
- The agent never inspects or terminates TLS. The server speaks TLS **end-to-end** with the target. If the target has no TLS, the target gets a `tls.missing` security finding (shown as "TLS: No" badge) and, in `e2e-tls` mode, **no password crosses a non-TLS connection**: PostgreSQL is allowed only when the server asks for SCRAM-SHA-256 (checked before the password is sent; cleartext/MD5 are refused), ClickHouse and Vault/OpenBao are refused. The error names both ways out: enable TLS on the target, or switch the cluster to `compressed`. Target certificates are verified against the configured target CA bundle (and per-target CAs); public CAs only with `targetTLS.systemRoots`. The TLS name (`olympos.io/tls-server-name`) is pinned when the target is first seen; a later change is held until an admin of the cluster accepts it (security review v0.1 #1).
- **Transfer mode** (per cluster, set in Settings › Clusters & agents):
  - `e2e-tls` (**default**): server ↔ target TLS end-to-end, tunnel carries ciphertext. No tunnel compression (ciphertext does not compress).
  - `compressed` (opt-in): server connects to the target **without TLS**; agent ↔ target is plaintext inside the cluster; `TunnelFrame` payloads are zstd-compressed on the mTLS gRPC stream. Intended for clusters where egress is billed (e.g. AWS). Enabling it creates a `transfer.compressed_mode` finding on that cluster (agent can see backup data in this mode). UI shows the trade-off before enabling.
  - ClickHouse native protocol compression (zstd/LZ4) is used in both modes.
- Each backup run records `wire_bytes`: the bytes that crossed the tunnel and, for a native ClickHouse run, the bytes ClickHouse exchanged with the ingest endpoint. The UI shows an **estimated monthly transfer** per job (the average of the last week's runs, at least 5, × frequency) and, where a per-GB rate is configured for the cluster's provider, an estimated cost.
- **Queue monitor** (v0.9, §21): `OpenQueueMonitor{tunnel_id, queue_id, pod}`. The agent looks up `queue_id` in its own annotated NATS workloads and the pod among that workload's pods, refuses anything else, terminates HTTP/1.1 per tunnel and forwards only `GET` on the 10 allowlisted paths with known parameters to the pod's monitoring port (never 4222, 6222 or 7422, never `auth`). A response over 8 MiB fails; each request has 10 s. The allowlist is in `docs/security-model.md`.
- **Prometheus tunnel** (v0.11, §23.3): `OpenPrometheus{tunnel_id, instance_id, max_response_bytes}`. The agent looks `instance_id` up in its own discovered Prometheus instances, refuses anything else, resolves a ready endpoint of that instance itself, serves cleartext HTTP/2 (at most 8 streams) on the tunnel and forwards only the allowlisted reads, rebuilt from the checked values. `Hello` carries the capability `prometheus`; the server never opens the tunnel to an agent without it.
- **API proxy**: agent terminates a local HTTP/1.1+2 proxy per tunnel, injects its own ServiceAccount token, forwards to the in-cluster apiserver, and rejects any verb other than `GET` (incl. `watch`). Paths under `/api/v1/namespaces/*/secrets` are rejected even for GET.
- Limits: max concurrent tunnels per agent (default 16), idle timeout 5 min, max tunnel lifetime 6 h (long backups). The gateway reserves each kind's share apart: at most 2 queue monitor tunnels (§21.3) and 2 Prometheus tunnels (§23.3) per cluster, never one kind's slots for the other.
- Heartbeat: Ping every 15 s; agent considered **offline** after 60 s without traffic.
- Server side, tunnels are exposed to workers as a `net.Conn` (`gateway.Dial(ctx, clusterID, targetID)`), so engines use normal drivers/clients.

---

## 8. Data model (PostgreSQL)

All tables have `id uuid pk`, `created_at`, `updated_at` unless noted. Append-only tables are kept by triggers, which bind the server's code; the server's role owns the tables, so they do not bind a compromised server, unless the optional hardening runs the migrations as an owner role and the server as a role with row privileges only (`docs/install.md`, *A server role that owns no table*; `docs/security-model.md`, *What the triggers do not bind*). The `Down` of a migration is refused while it would drop audit data (`report-admin` grants, report runs, deliveries, failed outbox events).

```
clusters(id, name, labels jsonb, provider, provider_override, region, api_version,
         status[pending|online|offline|revoked], last_seen_at, agent_version,
         bench_enabled bool, cert_serial, transfer_mode[e2e-tls|compressed] default 'e2e-tls',
         egress_rate_per_gb numeric null,
         probe_status[not_installed|pending|online|offline|revoked], probe_version, probe_cert_serial,
         probe_prev_cert_serial, probe_cert_expires_at, probe_last_seen_at, probe_offline_since,
         probe_offline_alerted bool)                                       -- probe columns: §4.6
enroll_tokens(id, cluster_id, token_hash, expires_at, roles text[] /*agent, probe*/, agent_used_at, probe_used_at)
nodes(cluster_id, name, provider_id, kubelet_version, region, zone, instance_type,
      cpu_capacity, mem_capacity, roles text[], ready bool, seen_at)   -- pk(cluster_id,name)

targets(id text pk /*target id*/, cluster_id, namespace, service, port, engine
        [postgresql|clickhouse|vault|openbao], vault_provider, tls_server_name,
        detected_version, tls_ok bool, status[candidate|configured|gone], first_seen_at, last_seen_at)

credentials(id, kind[stored|keyvault_ref], keyvault_name, secret_name,
            ciphertext bytea, wrapped_dek bytea, kek_version, username)   -- stored never returned by API

destinations(id, name, kind[azure_blob], account, container, prefix,
             auth[managed_identity|sas_token], sas_credential_id null, sas_expires_at null)

destination_groups(id, name, description)                          -- §10.3.2
destination_group_members(group_id, destination_id, position)      -- 2 to 4 per group

backup_jobs(id, target_id, credential_id, destination_id null, destination_group_id null, engine_options jsonb,
            cron, timezone, retention jsonb, enabled, notify_channel_id, created_by,
            target_rpo interval null, restore_test jsonb null)  -- exactly one destination target; target_rpo null = 1.5 × the longest schedule interval;
            -- restore_test (v0.7, §10.4): null = off, else {cron, timezone, databases[], max_duration_seconds, image, as_superuser}
backup_runs(id, job_id, trigger[schedule|manual|test], status[queued|running|succeeded|partial|failed|missed],
            started_at, finished_at, bytes, wire_bytes, source_sizes, blob_path, sha256, error,
            repair_of null, destination_ids uuid[], not_before null)  -- append-only after finish
backup_run_copies(run_id, destination_id, status[succeeded|failed], blob_path, bytes, sha256, tier, error,
                  started_at, finished_at)  -- one per destination written; append-only
restore_test_runs(id, job_id, backup_run_id, copy_run_id, destination_id, scheduled_for, trigger[schedule|manual],
                  triggered_by, runner_id, runner_name, image, server_version, estimate_bytes,
                  least_bytes null, source_bytes null, disk_bytes,
                  status[queued|starting|running|succeeded|failed|missed|cancelled], partly_tested, started_at, finished_at,
                  heartbeat_at, progress jsonb, result jsonb /* items[].table_results, notes */, error,
                  cleanup jsonb, cleanup_state[none|pending|done|abandoned])
                  -- v0.7, §10.4; one active run per job, one run per scheduled slot; a job's runs go with the job

vaults(id, target_id, provider, version, kv_mounts jsonb, auth_method[approle],
       role_id, secret_id_ref /*key vault*/, configured_by, configured_at, status)
vault_secret_index(vault_id, mount, path, keys text[], current_version, updated_time, managed bool)

change_requests(id, vault_id, maker_principal_id, justification, status
                [pending|approved|applied|rejected|expired|failed], expires_at,
                checker_principal_id, decided_at, decision_comment, applied_at, failure,
                mount null, path null, base_version null, production_confirmed bool,
                expiring_notified_at null)
                -- v0.8, §11.3: the request's one secret path; unique (vault_id, mount, path)
                -- while pending, approved or applying (change_requests_path_open)
change_items(id, cr_id, mount, path, key null, op[create|replace|delete|destroy_history], base_version int,
             sealed_value bytea, wrapped_dek bytea, hmac_fingerprint text,
             fingerprint_version smallint)   -- sealed_value nulled after apply/expire
                -- v0.8, §11.3: fingerprint_version 2 is bound to vault, mount, path and key; 1 is older
change_events(id, cr_id, at, actor_principal_id, kind, details jsonb)       -- append-only

audit_schedules(id, tool[kubescape|polaris|kube-bench], frameworks text[], scope_selector,
                cron, enabled, notify_channel_id)
audit_runs(id, schedule_id, cluster_id, status, started_at, finished_at, score, raw_blob_path)
findings(id, source[kubescape|polaris|kube-bench|kyverno|netpol|tls|vault-drift],
         cluster_id, control_id, severity, resource_ref, title, first_seen_run_id,
         last_seen_run_id, resolved_run_id, status[open|resolved])

images(digest pk, repo, tags text[], last_scanned_at, critical, high, medium, low, scan_status)
image_usage(digest, cluster_id, namespace, workload_kind, workload_name, container, seen_at)
image_vulns(digest, cve_id, severity, package, installed, fixed_in)
registries(id, host_pattern, credential_id)

principals(id, issuer, subject, tenant_id, object_id, upn_snapshot, display_name_snapshot, user_type,
           account_enabled, synced_at)      -- unique(issuer, subject); tenant_id/object_id: Entra only, dropped in v0.6
local_users(id, principal_id unique, username unique, display_name, email unique null, password_hash,
            previous_password_hash, password_changed_at, totp_secret/totp_dek (envelope), totp_last_step,
            status[invited|active|stale|disabled], failed_count, lock_count, locked_until, last_login_at,
            created_by, disabled_by, disabled_at)             -- never deleted; username immutable
local_recovery_codes(id, user_id, code_hmac, used_at)
local_setup_tokens(token_hmac pk, user_id, purpose[invite|password_reset|mfa_reset], expires_at, claim_hmac,
                   used_at, voided_at, created_by)
local_pending_auth(cookie_hmac pk, user_id, attempts, expires_at)
grants(id, principal_id, role, scope_selector, granted_by, granted_at, revoked_at, stale bool)

notification_channels(id, kind[slack], slack_channel_id, name, reports)  -- reports (v0.6): may carry scheduled reports, an admin's mark
notification_routes(id, event_type, channel_id)
outbox(id, event_type, payload jsonb, created_at, attempts, next_attempt_at, delivered_at)

activity_log(id, at, actor_principal_id, action, object_type, object_id, details jsonb)  -- append-only
sessions(id, principal_id, created_at, last_seen_at, expires_at, csrf_token, user_agent, ip)

-- synthetic monitoring (§4.6, docs/design/synthetic-monitoring.md §3)
synthetic_allowlist(id, pattern, kind[exact|wildcard|suffix], note, created_by)   -- unique(lower(pattern), kind)
synthetic_allowlist_version(id = 1, version)                                       -- bumped by trigger on every change
synthetic_credentials(id, name, kind[bearer|basic|header|oauth2_client_credentials], bound_hosts text[],
                      credential_id /*credentials row*/, header_name, oauth_token_url, oauth_scopes,
                      expires_at, rotated_at, created_by)
scenarios(id, name, type[http_flow|http|dns|tcp|tls], owner_selector, interval_seconds ≥ 30, timeout_seconds ≤ 60,
          step_retries ≤ 2, enabled, run_on[all|selector], run_on_selector, exclude_selectors text[],
          store_responses bool, tier[customer_facing|internal], slo_target numeric /*percent, default 99.9*/, created_by)
scenario_steps(id, scenario_id, position, kind[dns|http|tcp|tls], spec jsonb, credential_id null)
scenario_assertions(id, step_id, position, subject, operator, value)
scenario_extracts(id, step_id, name, source[json_path|header|regex], expr)        -- names only, never values
scenario_alerts(scenario_id pk, cluster_fail_after, fleet_critical_clusters, channel_id, critical_channel_id,
                recovery_after, send_recovery)
synthetic_runs(id, scenario_id, cluster_id, scheduled_for, started_at, finished_at,
               status[scheduled|running|passed|failed|error|skipped], failed_step, failure_reason, total_ms,
               probe_version, test bool, manual bool, test_spec, requested_by, allowlist_version, remote_ip, probe_ip)
                                                       -- append-only once finished; one per slot, one open, one manual
synthetic_step_results(run_id, position, status, status_code, timings jsonb, assertions jsonb,
                       excerpt bytea ≤ 2 KiB, extracted_names text[], error)
synthetic_alerts(id, scenario_id, cluster_id null /*fleet*/, state[firing|resolved], reason, clusters text[],
                 still_failing, opened_at, resolved_at, last_run_id, notified_at, resolved_notified_at)
synthetic_state(scenario_id, cluster_id, consecutive_failures, consecutive_passes, last_run_id, last_status,
                last_finished_at, blocked_reason)
synthetic_hourly(scenario_id, cluster_id, hour, runs, passed, failed, p50_ms, p95_ms)   -- kept 400 days
runtime_incidents(id, cluster_id, rule, namespace, workload_kind, workload_name, severity, state[open|acknowledged|resolved],
                  resolution[manual|quiet], first_seen_at, last_seen_at, event_count, acknowledged_*, resolved_*)
                                                       -- §13.7; one active per (cluster, rule, workload); kept 400 days
runtime_events(cluster_id, event_id pk, incident_id, rule, priority, severity, event_time, node, pod, container,
               image_digest, process jsonb, ancestors jsonb, fields jsonb, tags, count)   -- redacted; kept 30 days
runtime_incident_notes(id, incident_id, author_id, body ≤ 4 KiB)                            -- append-only
runtime_sensors(cluster_id, node pk, state, reason, falco_version, engine, rule_layers, kernel_version, state_since)
runtime_counters(cluster_id, hour pk, sent, collapsed, unmatched, host, malformed, buffer_dropped, dropped_by_rule)
runtime_exceptions(id, rule, cluster_selector, namespace, workload_kind, workload_name, exe_path, reason, expires_at,
                   hits, last_hit_at, created_by, deleted_at)               -- history kept; expiry ≤ 365 days
runtime_baselines(cluster_id, namespace, workload_kind, workload_name pk, image_digest, state[learning|relearning|active],
                  learn_until, last_seen_at)                                -- dropped 30 days after the workload is gone
runtime_baseline_pairs(... workload pk, exe_path, parent_exe_path, learned bool)

-- scheduled reports (docs/design/scheduled-reports.md, v0.6)
metrics_daily(day date, cluster_id null /*whole install*/, metric, value numeric, dims jsonb)
                                                       -- nightly rollup (leader); unique per key; kept 25 months
metrics_rollups(source, day pk, rolled_at)             -- the days each source rolled up; a missing day is "no data"
report_definitions(id, name, type[executive|backups|security|cloud /*v0.10*/], scope_selector, cadence[weekly|monthly|quarterly],
                   send_day, send_time, timezone, thresholds jsonb, process_owner, owner_principal_id, enabled,
                   schedule_from, deleted_at, archive_destination_id null, recipients text[], email, attach_pdf,
                   slack_channel_id null /*a notification channel*/)
                                                       -- never deleted; owner_principal_id = who saved it last
                                                       -- (the scope rule, §3.2); recipients in the allowed domains;
                                                       -- at most reports.maxDefinitions (200), 25 per owner
report_runs(id, definition_id, period_start, period_end, send_at, late, status[queued|generated|sent|partial|failed],
            attempts, error, snapshot bytea, data_sha256, template_version, generated_at,
            archive_status[pending|archived|failed], archive_destination_id, archive_path, manifest bytea,
            signature, signature_key_id, archive_locked, archive_lock_until, archived_at,
            archive_attempts, archive_error, archive_retry_at, delivery['' |none|skipped|pending|done])
                                                       -- one per period; append-only (period, snapshot, signed
                                                       -- manifest and archive written once); an attempt is
                                                       -- counted before its collection, 5 at most
report_deliveries(id, run_id, channel[email|slack], recipient, status[pending|accepted|failed], code /*SMTP reply*/,
                  detail, attempts, at)                -- one per recipient; an ended row never changes
email_settings(host, port, encryption[starttls|tls], auth[password|none], username, password_credential_id null,
               from_name, from_address, reply_to, allowed_domains text[], ca_pem, max_attachment_bytes)
                                                       -- one row (Settings › Email); the config file's email block wins

-- Queues (§21, v0.9); Q1: what the agents discover. Full replacements per cluster.
queue_clusters(id, cluster_id, queue_id /*the agent's id: sha256(cluster|ns|kind|name)[:16]*/, broker[nats], namespace,
               kind[StatefulSet|Deployment], name, display_name, image, replicas, monitor_port /*0: not a number*/,
               pods jsonb /*[{name, ready, started_at}]*/, status[present|gone], first_seen_at, updated_at, gone_at)
                                                       -- unique (cluster_id, queue_id); a workload whose annotation goes
                                                       -- is kept gone and keeps its id when it comes back
queue_candidates(cluster_id, namespace, kind, name pk, image, replicas, monitor_port, first_seen_at, updated_at)
                                                       -- never read; listed with the annotation to add
queue_pod_addresses(cluster_id, ip inet pk, namespace, pod, owner_kind, owner_name)
                                                       -- only while the cluster has an annotated workload
-- Q2: what the collector reads (§21.4). Everything goes with its queue_clusters row.
queue_snapshots(queue_cluster_id pk, collected_at, health[healthy|degraded|down], servers_up, servers_expected, version,
                duration_ms, cluster json, nodes json, destinations json, readers json, slow_clients json, clients json,
                clients_total)
                                                       -- the latest collection in which a server answered, each part
                                                       -- as the server wrote it (json, not parsed by PostgreSQL);
                                                       -- connections are kept here only
queue_collection_state(queue_cluster_id pk, last_attempt_at, last_success_at, health, failures, unanswered,
                       failing_since, error_kind[agent_offline|no_server|error], last_error)
                                                       -- failures: attempts in a row in which no server answered;
                                                       -- unanswered (Q4): only those that reached the agent
queue_destinations(id bigint pk, queue_cluster_id, account, name, kind, first_seen_at, last_seen_at)
queue_readers(id bigint pk, destination_id, name, first_seen_at, last_seen_at)
                                                       -- numbers for the samples; unique by name; last_seen_at moves
                                                       -- at most hourly; deleted after the hourly retention unseen
queue_server_samples(queue_cluster_id, server /*pod*/, ts, up, healthy, started_at, cpu, mem_bytes, connections, in_msgs,
                     out_msgs, in_bytes, out_bytes, slow_consumers, storage_used, storage_max, js_api_errors)
queue_stream_samples(destination_id, ts, messages, bytes, first_seq, last_seq, leader)
queue_consumer_samples(reader_id, ts, pending, ack_pending, waiting, redelivered, delivered, last_delivery, last_ack)
                                                       -- one row per collection, 14 days; partitioned by range on ts,
                                                       -- one partition per UTC day, dropped whole (the first
                                                       -- partitioned tables: DELETE of ~3 million rows a day would
                                                       -- rewrite and vacuum them); no default partition
queue_server_hourly(queue_cluster_id, server, hour pk, samples, up_samples, restarts, cpu_avg, cpu_max, mem_max,
                    connections_max, in_msgs, out_msgs, in_bytes, out_bytes, slow_consumers, js_api_errors,
                    storage_used_max, storage_max)
queue_stream_hourly(destination_id, hour pk, samples, messages_avg, messages_max, bytes_max, first_seq, last_seq, stored)
queue_consumer_hourly(reader_id, hour pk, samples, pending_avg, pending_max, ack_pending_max, waiting_max,
                      redelivered_max, delivered, last_delivery, last_ack)
                                                       -- 90 days; counters as their increase in the hour
-- Q4: diagnoses and alerts (§21.5).
queue_findings(queue_cluster_id, rule, key pk, severity[crit|warn|info], active, title, detail, slack, object, account,
               stream, consumer, server, first_seen_at, evaluated_at)
                                                       -- the latest evaluation's findings, replaced after each
                                                       -- collection; first_seen_at carried while the condition holds
queue_alerts(id, queue_cluster_id, alert, key, state[firing|resolved], severity, title, detail, object, account, stream,
             consumer, server, resolution[cleared|turned_off|not_monitored], opened_at, resolved_at, notified_at,
             resolved_notified_at)                     -- one firing row per (queue_cluster_id, alert, key);
                                                       -- resolved rows kept for the hourly retention
queue_alert_rules(id, queue_cluster_id /*null: the default*/, alert, enabled, params jsonb, channel_id /*overrides only*/,
                  updated_by)                          -- unique per (cluster or default, alert); no row: built-in defaults

-- Clouds (§22, v0.10); C1: the connection, subscriptions and inventory; C2: cloud_findings (with their
-- acceptance) and cloud_changes; C3: cloud_budgets, cloud_cost_alert_rules and cloud_resource_costs (the daily
-- cost in metrics_daily: cluster_id NULL, metric cloud.cost.actual|cloud.cost.amortized, dims subscription,
-- service, resource_group; 25 months).
cloud_connections(id, provider[azure] unique, tenant_id, tenant_domain, tenant_name, identity_kind[managed_identity|certificate|
                  workload_identity], client_id, object_id /*the token's oid*/, certificate_sealed /*envelope*/,
                  certificate_thumbprint, certificate_expires_at, token_file, write_roles jsonb, last_check_at,
                  last_check_error, updated_by, updated_at)
                                                       -- one Azure connection per install; never a client secret
cloud_subscriptions(id, connection_id, subscription_id, name, state, tags jsonb, monitored, gone_at, roles jsonb,
                    write_roles jsonb, last_inventory_at, last_inventory_status, last_inventory_error, failures,
                    secure_score, secure_score_max, defender_plans jsonb, posture_at, posture_status, posture_error,
                    posture_sources jsonb /*olympos|defender|policy|advisor: ok|forbidden|failed|partial*/,
                    posture_failures, changes_until, changes_at, changes_status, changes_error,
                    cost_at, cost_status[ok|partial|failed|forbidden], cost_error, cost_failures, cost_currency,
                    cost_up_to /*last day with data*/, cost_backfilled, cost_backfill_from /*oldest month stored*/,
                    forecast jsonb, azure_budget jsonb)
                                                       -- unique (connection_id, subscription_id)
cloud_resources(subscription_id pk, resource_id pk /*lower-case ARM id*/, type, name, resource_group, location, kind,
                sku, tags jsonb, props jsonb /*positive list, AKS only in C1*/, first_seen_at, last_seen_at,
                changed_at, deleted_at)                -- deleted rows kept 90 days
cloud_inventory_runs(id, subscription_id, started_at, finished_at, status[ok|partial|failed], error, resources,
                     added, changed, removed, counts jsonb /*by type*/)
                                                       -- 90 days
cloud_findings(id, subscription_id, resource_id, resource_type, resource_name, rule_id /*azure.<area>.<name>, or
               defender:|policy:|advisor:<id>*/, severity[high|medium|low], title, remediation, sources text[], exposed,
               state[open|resolved], first_seen_at, last_seen_at, resolved_at, accepted_reason, accepted_until,
               accepted_by, accepted_at)               -- unique (subscription_id, resource_id, rule_id); C2
cloud_changes(id, subscription_id, source[activity_log|resource_changes], event_id, at, kind, operation, resource_id,
              resource_type, resource_name, caller /*UI only*/, detail)
                                                       -- unique (subscription_id, source, event_id); 90 days; C2
cloud_budgets(subscription_id pk, amount, currency, updated_by, updated_at)
                                                       -- the Olympos budget, monthly; C3
cloud_cost_alert_rules(subscription_id pk, rule pk [budget|forecast|daily_spike|new_costly_resource|idle_resource],
                       enabled, params jsonb, updated_by, updated_at)
                                                       -- no row: the rule's default; C3
cloud_resource_costs(subscription_id pk, month pk, resource_id pk, cost)
                                                       -- the current month and the one before; C3

-- Metrics (§23, v0.11): no metric is stored; only what was discovered, the choice, the daily data-in check and displays
prometheus_instances(cluster_id pk, instance_id pk, kind[operator|annotation], namespace, name, service, port,
                     route_prefix, version, retention, kube_prometheus_stack, tls, ready_endpoints, seen_at)
                                                       -- the agent's full replacement (§23.2)
metrics_cluster_settings(cluster_id pk, instance_id /*null: none*/, chosen_by, chosen_at, automatic)
                                                       -- an admin's choice, or the pinned automatic one
prometheus_reports(cluster_id pk, dropped, several, reported_at)
                                                       -- what the last report left out; several: an admin chooses (§23.2)
metrics_dashboard_data(cluster_id pk, dashboard_id pk, checked_at, found text[], missing text[])
                                                       -- once a day per cluster and dashboard (§23.5)
displays(id, name, playlist jsonb /*[{dashboard, cluster, variables, range}]*/, rotation_seconds,
         scope /*a cluster label selector, as a grant's*/, ip_allowlist cidr[], created_by,
         owner_id /*its creator, or who paired it last*/, token_hash /*sha256, unique*/, token_expires_at, paired_at,
         paired_by, revoked_at, revoked_reason[operator|admin|owner_access], last_seen_at, last_seen_ip,
         offline_since, created_at, updated_at)        -- §23.8; never a user session
display_pairings(id, code_hash unique, claim_hash unique, created_ip, created_at, expires_at /*10 min*/,
                 display_id, token_ready)              -- single use: both hashes cleared when used; rows
                                                       -- deleted after an hour (the limit per address)
```

---

## 9. Secret handling (MUST)

- **Envelope encryption** for anything stored: random 256-bit DEK per record, AES-256-GCM; DEK wrapped with Key Vault key `kekName` (`wrapKey`/`unwrapKey`). Store `wrapped_dek` + `kek_version`.
- **Key Vault references** (`kv://<vault>/<secret>`) are resolved at use time with Managed Identity and never persisted. Because Olympos' identity can read the whole vault, references users enter are limited (security review v0.1 #2): Olympos' own secrets (HMAC key, DSN, OIDC client secret, Slack token, AppRole `secret_id`s) are never resolved for a user; global admins may reference any other secret; everyone else only what a `keyVault.references` rule (glob on `<vault>/<secret>` + cluster label scope) allows for the target's cluster.
- Plaintext secrets live only in memory, for the shortest time; zero byte slices after use where practical.
- **Logging**: a redaction layer; credentials, tokens, SAS, Vault tokens and change values MUST never be logged or returned by the API. Add a test that greps logs in integration tests for known fake secrets.
- **HMAC fingerprints** (for change requests): `HMAC-SHA256(hmac_key, value)` → display first 12 hex chars as `hm:xxxx·xxxx·xxxx`. `hmac_key` from Key Vault. Never a plain hash.
- Vault **root tokens are never stored** (§11.1).

---

## 10. Backups

### 10.1 Flow
Candidates (auto-discovered) → **Configure wizard** (4 steps: Target · Credentials · Destination & schedule · Review & test run) → job enabled.
- Step 1 shows target, detected version, TLS status.
- Step 2: credential source = Key Vault reference (default, recommended) or Stored in Olympos; username; DB list. "Test connection" runs a real check through the tunnel and shows privileges.
- Step 3: destination **or destination group** (§10.3.2), cron + timezone, retention, notification channel; shows next run times.
- Step 4: summary + **dry run** (small test backup, e.g. schema-only for Postgres) before "Enable".

### 10.2 Engines

| Engine | How | Data path |
|---|---|---|
| PostgreSQL | Server worker runs `pg_dump -Fc` (per DB) and `pg_dumpall --globals-only` against `tunnel` (local listener → `gateway.Dial`). pg_dump major version chosen from `SHOW server_version_num` (must be ≥ server major). Note: the PostgreSQL wire protocol is uncompressed; `-Fc` compresses on the server side. Use transfer mode `compressed` to reduce egress. | target → agent → server → Blob (streamed, no temp file) |
| ClickHouse (logical, the default for existing jobs) | Server connects over the **native protocol** (9440 TLS / 9000) via tunnel with network compression `zstd`. Backup = schema (`SHOW CREATE` for databases/tables) + data per table/partition (`SELECT * … FORMAT Native`), streamed into a tar-like archive in Blob with a manifest. Large tables are split by partition. ClickHouse **never** gets a Blob credential. | target → agent → server → Blob |
| ClickHouse (native, `engine_options.method: native`, 24.8+) | The server sends `BACKUP DATABASE … TO S3('<ingest.url>/olympos/<run-id>/', …)` over the tunnel; ClickHouse writes to the server's **ingest endpoint** (a minimal S3, SigV4 with the run's own credential, §0 principle 1), which streams every object to the job's destinations (`olympos-state=incomplete`), then signs the run's manifest with the Key Vault key `keyVault.manifestKeyName` (ES256) and tags the objects complete. Whole databases; optional weekly fulls with daily incrementals; refused for sharded targets. ClickHouse **never** gets a storage credential. | target → server ingest endpoint → Blob |
| Vault / OpenBao (raft) | `GET /v1/sys/storage/raft/snapshot` via tunnel with the Olympos AppRole token (policy below). Streamed to Blob. Snapshot data is encrypted by Vault's barrier. | target → agent → server → Blob |

> ClickHouse logical backup is slower than native `BACKUP` for very large datasets. Native backups (v0.4, `docs/design/clickhouse-native.md`, `docs/spec-changes.md` #27) let ClickHouse `BACKUP TO S3(...)` target Olympos itself, still keeping the server as the only Blob writer.

Snapshot policy (part of the Olympos Vault policy):
```hcl
path "sys/storage/raft/snapshot" { capabilities = ["read"] }
```

### 10.3 Destination (Azure Blob)
**Exactly two auth options** in the UI (Settings › Destinations), nothing else:

| Option | How | Notes |
|---|---|---|
| **Managed Identity** (recommended, preselected) | Server's user-assigned MI with a custom data-plane role on the container | Allows `allowSharedKeyAccess=false` on the storage account |
| **SAS token** | Customer pastes a container-scoped SAS; stored as a credential (envelope-encrypted or Key Vault ref) | Required permissions: `r` `c` `w` `t` (read, create, write, tag). **No `d` (delete), no `l` needed.** Expiry parsed from `se` and stored; `sas.expiring` event 14 and 3 days before expiry; runs fail fast with a clear error after expiry. Account/service SAS needs shared key enabled on the account; documented. |

Both options are used **only by the server**. No SAS or Blob credential is ever sent to a cluster.

- Layout: `{prefix}/{cluster}/{namespace}/{service}/{engine}/{YYYY}/{MM}/{DD}/{run_id}.{ext}` + `{run_id}.manifest.json` (sha256, size, wire_bytes, engine, versions, started/finished, job id).
- **The source's size.** A PostgreSQL or ClickHouse run records what each database held on disk just before it was read (`backup_runs.source_sizes`, `details.source_sizes` in the manifest, `source_bytes` in the API, *Database size* in the run's details): `pg_database_size`, or the active parts of the tables in the backup and `total_bytes` of the tables without parts. It is unknown (`NULL`), never 0, for a dry run, an older run, or a target that does not say it, and reading it never fails a run (`docs/design/restore-test-source-size.md`).
- **Retention is done by Blob Lifecycle Management, not by the server.** The server writes blob index tag `olympos-tier=daily|weekly|monthly` on each backup (GFS promotion decided at write time). Lifecycle rules (rendered by the install docs / optional Bicep module) delete by tag + age; previous versions by age alone, since Azure cannot filter versions by tag (`docs/spec-changes.md` #31). The server has **no delete permission**. It does have tag and write permissions, so without storage immutability a compromised server can have the lifecycle rules delete a backup (§10.3.1 step 4).
- **Per-object locks on S3** (v0.5, [#79](https://github.com/Warewave-Technology/olympos/issues/79), `docs/spec-changes.md` #30): on a bucket with Object Lock, every object is written with a compliance-mode retention until upload + its tier's retention from the job (daily days, weekly weeks, monthly calendar months; at least 1 day; `test`, probes and audit raw reports 1 day). A native run's objects are locked for 1 day until the run completes, then extended to the copy's tier from the copy's start; chain members kept `weekly` (R45) are extended to the weekly retention from their own start. The server only ever extends a lock. A run whose lock cannot be set or extended fails. The server learns whether the bucket has Object Lock from the bucket (`s3:GetBucketObjectLockConfiguration`); a credential that may not read it locks nothing itself (as in v0.4) and gets a warning.
- Validation on save: "Test destination" writes and reads a small probe blob, sets a tag, and verifies that **delete is refused** (warns if the credential can delete). On an S3 bucket with Object Lock it also reads the probe's lock, extends it by a day and reads it again (step `object_lock`): it fails without `s3:PutObjectRetention` / `s3:GetObjectRetention`, and warns when the configuration cannot be read.

### 10.3.1 Storage account hardening (install guide + optional Bicep module)
1. Public network access **disabled**; access only via **Private Endpoint** in the server's VNet.
2. MI option: `allowSharedKeyAccess = false`.
3. Data-plane RBAC only for the server MI, custom role: `blobs/read`, `blobs/write`, `blobs/add/action`, `blobs/tags/read`, `blobs/tags/write` — **no `blobs/delete`**. No human data-plane roles; break-glass via PIM time-bound assignment.
4. Blob **versioning + soft delete**. A time-based immutability policy, with the version-level immutability support it needs on the container, is the **storage owner's choice**, off by default; the Bicep module turns support on for the container only with a policy, and on the account only for accounts deployed before v0.4.0 (`accountVersionLevelSupport`) (`docs/spec-changes.md` #29):
   - **With a container default policy** of N days, no version can be deleted or overwritten during its first N days, so within them a compromised server cannot destroy a backup by re-tagging it to a shorter tier or by overwriting it. The default applies to every version of every tier, so every backup, dry run and probe is kept, and billed, for at least N days; only N ≥ the longest tier protects each backup for its whole retention.
   - **Without one**, the server still cannot delete, but a re-tag or an overwrite leads to a deletion by the lifecycle rules at their next runs, usually within a day or two for a backup re-tagged `test`; on Azure the deleted version stays soft-deleted for the soft-delete period. A new install without a policy has a plain container. An account deployed before v0.4.0 keeps version-level support on the account and the container (it cannot be turned off); that lifecycle deletes work there once no policy covers a version is expected, and still to be verified on a real account ([#79](https://github.com/Warewave-Technology/olympos/issues/79)).
   - **Per-tier locks** that the server sets on each object at write time: on S3, a compliance-mode retention per object on a bucket with Object Lock, for the object's own tier (§10.3, v0.5), so a re-tag or an overwrite destroys nothing before the tier's date and nothing is kept longer than its tier (at least 1 day). On Azure, a per-version policy on a short locked container default is planned; it waits for checks on a real account ([#79](https://github.com/Warewave-Technology/olympos/issues/79)).
5. Resource lock `CanNotDelete` on the storage account.
6. Azure Policy: deny public network access and shared key re-enablement (MI option).
7. Diagnostic logs → Log Analytics; alert on any data-plane operation by a principal other than the server MI.

### 10.3.2 Destination groups
A **destination group** is a named, ordered list of **2 to 4 destinations** of any kinds (Azure Blob, S3, NFS mixed freely), managed in Settings › Destinations › Groups with the same permissions as destinations. A backup job, and the built-in `olympos-self` job, writes to exactly one destination **or** one group.

- **One dump per run, written to every member.** The engine runs once; the server streams its output to all members at the same time (still no temp file, §10.2). The sha256 and size are computed once, so every copy of a run has the same bytes, and each copy is verified against them.
- **Same location refused.** Two members that would write to the same place (same kind and endpoint, account and container, bucket, or NFS path, and the same prefix) are refused when a group is saved and when a member destination is edited.
- **Per-copy results.** Each destination's result is stored (`backup_run_copies`: blob path, bytes, sha256, tier, error, times) and shown on the run. Every copy has its own `{run_id}.manifest.json` next to its blob, with `destination` (name, kind) and `group` (name, members in order).
- **Retention is unchanged:** lifecycle rules in each storage, by the `olympos-tier` tag (§10.3). The GFS tier is decided **per destination** (it counts that destination's successful scheduled copies of the job), so copies of one run can carry different tiers and a destination that missed copies still gets its weekly and monthly ones.
- A destination in a group, or a group used by a job, cannot be deleted. A member added later receives only new runs; existing backups are not copied to it.
- The restore guide is built per copy: the reader picks the copy, the commands use that copy's destination (§10.4).

### 10.4 Restore
Manifests MUST contain everything needed to restore. Document manual restore commands per engine in `docs/restore.md`; every successful run shows them, filled in for that run (a native ClickHouse run has none: it is restored from the UI, through the ingest endpoint). For a destination group run, every successful copy is a full backup; the restore guide offers each one, including copies completed later by a repair run (§10.5), which come from a later dump and have their own run id and sha256.

**Restore from the UI** (v0.2, `docs/design/ui-restore.md`): a succeeded or partial run's copy is restored into a **new** target that Olympos discovered (same engine, any cluster, never the run's own target; for Vault, never a Vault configured in Olympos) as a restore request:
- **Maker/checker.** The maker needs `read` on the run's cluster and `operate` on the target's cluster; the checker MUST be another person (tenant + object id), not a guest, with `operate` on both clusters. Break-glass: an admin on both clusters (not a guest) starts the request at once with a justification of 10–2000 characters; the maker is recorded as the decider and `restore.break_glass` is sent. Pending requests expire after `changeRequests.ttl`; approved requests that have not started expire 24 h after approval.
- **Visibility.** Requests are visible with `read` on the run's cluster; their audit rows and events carry that cluster.
- **Secrets.** The target credential (stored, envelope-encrypted, or a Key Vault reference) and the Vault token (sealed, AAD `restore_requests:<id>`) MUST be deleted in every terminal state and are never returned by the API.
- **Before any write** the target is checked again and the copy's SHA-256 is verified in a full pass against the copy row and manifest; zip entry CRCs are checked while restoring (a native ClickHouse copy: its signed manifests, and every object while it is read, below).
- **No overwrite.** A selected database that exists on the target with user objects refuses the request; an existing empty one is restored into; nothing on the target is dropped. One approved or running request per target; running restores count against the target cluster's per-cluster backup limit.
- **PostgreSQL:** `pg_restore` of the target's major version; the dump's major MUST be ≤ the target's. Globals (roles) only with a superuser credential, roles that exist on the target are left untouched; without a superuser, `--no-owner --no-privileges`, said in the request and the result.
- **ClickHouse (logical backups):** no SQL text from the backup runs on the target. Olympos generates `CREATE DATABASE` and `CREATE TABLE` from the manifest for MergeTree-family, Replicated (Keeper path `/olympos-restore/<request id>/<db>/<table>`), Log and Memory tables and loads their data with `clickhouse client`; views, materialized views, dictionaries, other engines and secondary table features (defaults, MATERIALIZED/ALIAS columns, TTL, indexes, projections, constraints, codecs, settings) are not restored and are listed in the result; materialized-view inner data goes into `<view>__restored_data`; server errors are reported as code and name only.
- **ClickHouse (native backups,** `docs/spec-changes.md` #27**):** the target runs `RESTORE` on the backup's own `metadata/*.sql`, so SQL text from the backup runs on the target, limited by an **allowlist on the parsed definitions** (owner decision, option 1): Olympos reads every object's definition from the copy's verified chain (every manifest's signature and links checked, at most 32 runs) with a strict lexer and allows only what a rule matches: MergeTree-family (not Graphite), Replicated, Log and Memory tables on the `default` disk and storage policy, without encryption codecs; views and materialized views (not refreshable, no Replicated inner table) whose query reads only restored objects and no table function; dictionaries with a local ClickHouse source (no host or port) on a restored object; nothing that calls a function known to read outside the server. Everything else goes into `EXCEPT TABLES` and is listed with its reason; the request records that list when it is opened, the checker approves it, and the executor refuses to start when a check at start leaves out anything else. A mistake can only leave something out. `Atomic` and `Replicated` databases are restored (`docs/design/clickhouse-replicated-databases.md`, `docs/spec-changes.md` #50), in one of two **forms** (`native_form`): **as in the backup** (the default of a request, and every restore test) creates every database and table as the backup has it, Keeper paths included, only when every selected database is new on the target and no Keeper path the restore will use (expanded with the target's macros; `{uuid}` paths are new) exists on the target's Keeper, checked at the check and again before the `RESTORE`, and read again after it; **next to the source** creates every database as `Atomic` (a `Replicated` one of the backup with `allow_different_database_def`), and Replicated tables are created by Olympos first from the backup's own `CREATE TABLE`, with only the engine's Keeper path and replica changed to `/olympos-restore/<request id>/<db>/<table>` and `{replica}` (put in front of the engine's own arguments when it names none) and the backup's UUID removed; a table whose path cannot be found exactly is left out. The `RESTORE` reads through the ingest endpoint with a read-only credential of the request, which serves only the verified manifests' objects, whole, each checked against its SHA-256 while it streams (`allow_s3_native_copy = 0`). Afterwards the restored objects must be exactly the allowed ones and every table's row count the manifest's. Server errors are kept as code, name and the start of the first line.
- **Vault/OpenBao:** `snapshot-force` with a token of the new Vault that holds the default policy plus `update` and `sudo` on `sys/storage/raft/snapshot-force`; the target MUST be initialized, unsealed and the active node. The result says to unseal with the source's keys.
- Events `restore.requested`, `restore.approved`, `restore.rejected`, `restore.started`, `restore.succeeded`, `restore.failed`, `restore.break_glass`. `olympos-self` is not restored from the UI (`docs/restore-olympos.md`).

**Restore tests** (v0.7, `docs/design/restore-tests.md`, `docs/restore.md#restore-tests`, issue #182): a PostgreSQL or ClickHouse job (logical or native; not Vault, OpenBao or `olympos-self`) with `backup_jobs.restore_test` set restores its latest backup into a throwaway server on a restore runner (§4.7) on a schedule, checks what was restored, and has the server and its data removed. A test is no restore request: it has no maker or checker, writes to no target, and sends no `restore.*` event.
- **The option** `{cron, timezone, databases, max_duration_seconds, image, as_superuser}` is set with the job (`restore_test` on `POST` and `PATCH /backup/jobs`; `null` is off and cancels a queued test) by someone with `operate` on the job's cluster. Defaults: `0 4 * * 0` (Sunday 04:00) in the job's time zone, every database (at most 1000 names), 21600 s (6 h; 1800 to 86400, and for a native ClickHouse job at most `ingest.maxRunDuration`), the line's image, the test user. The schedule runs **at most once a day**, measured on the wall clock of its time zone (a cron that runs more often is refused with `422` on `restore_test.cron`: *a restore test runs at most once a day*). Turning tests on, or changing the cron or time zone, starts the schedule from now; there is no catch-up. An activation that comes due while a test of the job is active, that a later one replaced, or that fell while the server was down is recorded `missed` and sends nothing.
- **Queue and claim.** The scheduler (or `POST /backup/jobs/{id}/restore-test/run`, *Run test now*, `409` when it cannot be queued) queues a test of the job's latest original run that has a succeeded copy. A worker claims queued tests with `SELECT … FOR UPDATE SKIP LOCKED`; a test is **placed** on a runner connected to this server that has no pending cleanup, fewer than `restoreTests.perRunner` tests, and free disk (within its cap) for the test's disk; of those, the one with the fewest tests starting or running, then the one this server placed a test on least recently (a runner's reported free disk only rules it out). A test queued longer than `restoreTests.startWindow` fails as *did not start: <reason>*.
- **The shared restore limit.** A test takes one of the server's restore slots (default 2, the same limit as restore requests) only while **at least two are free**, so it never holds the last slot and a restore request that arrives while tests run starts at once; a native test also never takes the last ingest session and needs the native check slot.
- **The disk quota.** A test is *expected* to need what the databases it restores held on disk when they were backed up (§10.3): that + 2 GiB (PostgreSQL), × 2 (logical ClickHouse), × 1 (native ClickHouse); and it certainly needs the *least*: the smaller of that and the copy's size × 4 (PostgreSQL, whose size counts bloat), or the databases' size (ClickHouse). When the backup did not record the size, both are the copy's size × 4, × 3 or × 1.5 (native: an incremental's whole chain). Each gets + 10 %, **at least 1 GiB**. A runner with room for *expected* comes first (its free disk less the 1 GiB it keeps for itself, within `cap_disk_bytes`, less what its running tests got); when no connected runner could hold it even with nothing else on it, the roomiest with room for *least* takes the test; when one could but is busy, the test waits for it for half of `restoreTests.startWindow`, then takes one with room for *least*. No runner without room for *least* takes it. The server then gets **what the runner can give**, not the estimate: its free disk less a reserve (a tenth, at least 5 GiB), within `cap_disk_bytes`, less what its running tests got, shared by the tests that can still start there (`restoreTests.perRunner`, and no more than the restore slots let run at once: one today), and never less than the test needs. `disk_bytes` records it, and placement books it. The free disk is the runner's last report: every minute, and with each `ServerRemoved`, whose value (read once it stood still for a second, or after 10 seconds) is stored before the cleanup is recorded, so that a test does not get its disk from a report made while the removed test's volume was full. A runner whose Docker does not answer, or older than v0.11.1, does not say it: the last report stays. A size a runner reports is held to 0 to 1 EiB. Memory is half the runner's divided by the same number of tests, at most 8 GiB, within `cap_memory_bytes`, and half its CPUs divided the same way; it is bounded, not booked.
- **The image** is chosen when the test starts, by the backup's version line: the line of the server that took the backup (the manifest's `server_version`), or for PostgreSQL the major of the `pg_dump` that wrote it (`details.pg_dump_major`) when that is newer, since a dump restores only into its `pg_dump`'s major or newer; such a test's result has a note that says so (`restore_test_runs.line`, `line` in the API, is the line it ran; `server_version` stays the backup's server). Then the job's own `image` when it is approved for the line, else the line's Olympos image, else the oldest image an admin approved for it, never an unapproved one. A line with none fails the test with *<engine> <line> has no approved image (Settings › Restore runners)*, and a chosen image the line no longer approves with *<image> is not approved for <engine> <line>*; neither starts a server.
- **What each engine checks.** The copy is verified first (SHA-256 and manifest; for a native copy, the chain's signatures). *ClickHouse:* every table's rows are compared with the manifest's; a native test restores as in the backup (a rebuild, on the test server's own Keeper), the structure first, stops merges (`SYSTEM STOP MERGES`), then the data, so that merging engines are counted before any merge. *PostgreSQL:* every table of the dump's table of contents must exist, and every table, partitioned table and materialized view is counted with `count(*)`; foreign tables and unpopulated materialized views are listed as not read.
- **Outcomes.** `succeeded` (*Passed*); `succeeded` with `partly_tested` (a warning: an extension or locale the image lacks, an extension the test user may not create, relations or same-named tables not checked), only while a table of **every database** was read; `failed`; `missed`; `cancelled` (turned off, or the job deleted, disabled or paused, or its cluster revoked, while queued). **Two rules fail a test whatever stopped the restore:** a database of which no table was read (*nothing in <database> could be tested*), and a restore that left out every table. A table that is missing, unreadable, mismatched, or not read before the maximum duration also fails it. What a restore leaves out otherwise (views of a logical ClickHouse backup, objects outside the native allowlist) is listed and does not fail it.
- **The test user.** A PostgreSQL test restores as `olympos_test` (`CREATEDB`, no superuser) with `--no-owner --no-privileges --no-publications --no-subscriptions` and without roles, and says so in the result's notes, unless the job sets `as_superuser`, which restores as the server's superuser and also tests roles, owners, privileges and publications.
- **Ran out of disk.** A test whose server ran out of disk (the runner reports `disk_full`, or the restore's error is PostgreSQL's 53100 or *No space left on device*, ClickHouse's `NOT_ENOUGH_SPACE`, or the volume's *Disk quota exceeded*) fails with *The test server ran out of disk: it had <size>, what the runner could give this test (its free disk, within cap_disk_bytes). Give the runner a larger Docker data disk.* as the first line of its error, without the *as_superuser* hint; one that ran out of memory (`oom_killed`) with *The test server ran out of memory: it had <size>, half the runner's memory (at most 8 GiB, within cap_memory_bytes).* The restore's own error is then in `result.notes` or on the next line.
- **Removal and cleanup.** The runner confirms the removal within 10 minutes. `cleanup_state` is `none` until a server starts, `done` when removal is confirmed, `pending` when it is not (the runner took no new test until it is done; `restore_test.cleanup_failed` once; asked again every 3 minutes while connected; `restore_test.cleaned_up` after it), and `abandoned` when the runner is revoked first (`restore_test.cleanup_abandoned`, also written to the activity log by the revoking admin): the data stays on the VM until it is wiped or destroyed (`docs/install-runner.md`). The last test of a job shows a pending cleanup of any of its tests (`last_restore_test.cleanup_pending`).
- Events `restore_test.succeeded` (opt-in, with `notify_on_success`), `restore_test.failed`, `restore_test.cleanup_failed`, `restore_test.cleanup_abandoned`, `restore_test.cleaned_up` (§14). A test, a change of the option and a removal that failed are in the activity log (`restore_test.run_now`, `backup.job.updated`, `restore_test.cleanup_failed`, `restore_test.cleanup_abandoned`). The reason in these events, in the backups report and in the server log is the error's **safe reason** (`restore.SafeReason`): Olympos's own sentences, and of another system's error only pg_restore's own words before the server's message, a ClickHouse client's code and the SQLSTATE when there is one, never quoted text; a partly tested reason is Olympos's own sentence, such as *shop: an extension or locale the image lacks; approve an image that has it (Settings › Restore runners)* (else *the restore failed; the full error is in the test's result*); a test server's message can quote a row of the backup. The full error stays in the test's result.

### 10.5 Scheduler
- Single active scheduler via Postgres advisory lock (multiple server replicas allowed).
- Loop every 30 s: compute due runs from cron + timezone, insert `backup_runs(queued)` idempotently (unique on job_id + scheduled_for).
- Workers pull queued runs with `SELECT … FOR UPDATE SKIP LOCKED`. Concurrency limits: global and per cluster.
- **Missed runs**: on startup and each loop, any scheduled_for in the past with no run → `missed` + `backup.missed` event.
- Cluster offline at run time → run `failed` with reason `agent_offline`.
- **Run status from copies** (§10.3.2): every copy written → `succeeded`; at least one written and at least one not → `partial`; none written, or the engine failed → `failed`. `partial` is never shown or counted as a success: it has its own badge, its own event (`backup.partial`, warning) and its own count in the 24-hour summaries, which count original runs only (a partial run counts as succeeded once a repair has written its missing copies). It does count as a restorable backup for "last backup".
- **Repair runs.** After a `partial` run, up to three repair runs are queued one after the other, spaced out: the first starts 5 minutes after the partial run, the second 30 minutes after the first, the third 2 hours after the second (`backup_runs.not_before`; workers leave a queued run alone until then). Each must start inside the job's retry window (half the interval to the next activation, as for agent disconnects); a repair that would start later is not queued. A repair dumps again and writes **only** to the destinations without a copy that the job still writes to. It keeps the original run's `trigger` and `scheduled_for` (so each copy gets the tier it would have had) and points at the original run with `repair_of`. A repair that ends `partial`, `failed` or `missed` queues the next one while the delays and the window allow. An agent disconnect during a repair follows the disconnect rule: a repair whose attempt is below 3 is retried after a disconnect (that retry is the same repair); later ones end `missed` without `backup.missed` and continue the repair chain as after a `failed` repair (next repair, or `backup.failed` when none is left). A repair waiting for its start does not block a manual or test run of the job. A repair that comes due while its job is disabled or paused does not run: it ends `failed` (`skipped: the job is disabled` / `skipped: the job is paused`), sends nothing and queues no further repair. The partial run stays `partial` as the record of what happened. A repair that writes every missing copy emits `backup.succeeded` (opt-in) with `repair_of`; one that gives up emits `backup.failed` with `repair_of` and the missing destinations. Test runs are never repaired; a run that fails entirely is not retried (unchanged).
- **Stall detection.** A member that accepts no data for 10 minutes, or does not finish within 10 minutes after the end of the stream, is detached as `stalled` and its copy fails; the other members go on (the slowest live member sets the pace, nothing is buffered without bound). An upload that does not return within 30 seconds of being detached (a write blocked in the kernel on a hard NFS mount) is abandoned: the run finishes without it and the stuck upload stays in the server process until the kernel returns or the server restarts. When every member has failed, the engine is stopped and the run fails.

### 10.6 Dead man's switch
After every scheduler loop, if `deadMansSwitch.url` set, `GET` it. If Olympos itself is down, the external monitor alerts (e.g. Heimdall/UptimeRobot-style). Documented as strongly recommended.

---

## 11. Vaults (HashiCorp Vault & OpenBao)

### 11.1 Configure (root token used once, never stored)
1. Admin opens a discovered vault → "Configure" → pastes root token (or a token with equivalent sys privileges).
2. Server, over the tunnel, creates:
   - policy `olympos` (below),
   - AppRole `olympos` bound to that policy, `secret_id_ttl=720h`, `token_ttl=1h`, `token_max_ttl=24h`,
   - reads `role_id`, generates `secret_id`; stores `secret_id` in **Key Vault** (`secret_id_ref`).
3. Server verifies the AppRole login works, then **discards the root token from memory**. Root token never touches DB, logs or Key Vault.
4. Server rotates `secret_id` monthly (generate new → store → destroy old accessor).
5. UI text: "Root token is used once to set up access and is not stored."

```hcl
# olympos policy — <mount> repeated per managed KV v2 mount
path "<mount>/metadata/*" { capabilities = ["list", "read"] }   # path tree, versions
path "<mount>/subkeys/*"  { capabilities = ["read"] }           # key names, values returned as null
path "<mount>/data/*"     { capabilities = ["create", "patch"] } # NO read, NO update
path "<mount>/destroy/*"  { capabilities = ["update"] }         # destroy_history op only
path "sys/mounts"         { capabilities = ["read"] }
path "sys/storage/raft/snapshot" { capabilities = ["read"] }
```

> **Values are unreadable at the Vault level.** Key names come from the KV v2 `subkeys` endpoint (values are `null`); all changes are JSON merge `PATCH` (no read needed). The Olympos token **cannot read any secret value**, even if the server is compromised. Requires Vault ≥ 1.10; OpenBao support to be verified by an e2e test in M3.
>
> KV v1 mounts: no `subkeys`/`patch`. KV v1 is shown as **read-only, keys not listed** with a notice "Upgrade to KV v2 to manage this mount". (No `read` capability on KV v1 data is ever requested.)

### 11.2 Browsing
- **Index.** Every 10 min and on demand, each managed KV v2 mount is walked (metadata list) into `vault_secret_index`: per secret its key names (subkeys), versions and updated time (metadata). Values are never read; the UI renders them as `••••••••`. The first index of a mount records each secret's `baseline_version`: the versions up to it existed before Olympos managed the mount.
- **The list of secrets** (v0.8, `docs/design/vaults-v2.md`). `GET /api/v1/vaults/{id}/secrets` returns one page of the index, filtered and sorted on the server; it replaces the path tree. Each row has the mount, path, number of keys (names are not listed), current version, `changed_at`, `written_by`, `status` and `open_request_id`.
  - Filters: `q` (case-insensitive substring of `mount` + `path` or of any key name), `mount`, `folder` (a path prefix below the mount, case-sensitive like Vault paths, normalized to end with `/`), `status` (`waiting`, `drift` or `never_changed`; it matches the condition, not the displayed status), `changed_after` (inclusive) and `changed_before` (exclusive), each an RFC 3339 time or a `YYYY-MM-DD` date (UTC midnight). A secret without an updated time matches neither time filter.
  - `sort` is `path`, `keys`, `version`, `changed`, `written_by` or `status`, `order` is `asc` or `desc`; the default is `changed` `desc` (secrets without an updated time last in both orders). Every sort breaks ties by mount, then path, ascending, in byte order. `page` is 1 to 100000 (default 1) and `per_page` 10, 25, 50 or 100 (default 25). Each invalid parameter is a 422 with its reason under its own name in `fields`; an unknown vault, or one outside the caller's read scope, is 404.
  - The answer carries `items`, `total` (the secrets that match every filter, also for a page past the end), `page`, `per_page`, `counts` (`waiting`, `drift`, and `not_changed_180d`: an updated time more than 180 days ago) and `folders`: every folder that holds a secret, at any depth (`shop/` and `shop/payments/` for `shop/payments/stripe`), without the mount, sorted in byte order, at most 500 (`folders_truncated` is true when there are more). `counts` and `folders` cover the vault, or the chosen `mount`, and ignore every other filter.
- **Status.** A secret can be in several at once: `waiting`, a change request is open on its `(mount, path)` (`pending`, `approved` or `applying`); `drift`, an open `vault-drift` finding on it (§11.5); `never_changed`, its current version is at or below its `baseline_version`. The displayed `status` is the first that applies in that order, or empty. Requests opened before v0.8 that span several paths have no path (§11.3) and do not make a secret `waiting`; they are decided or expire within the TTL (72 h by default).
- **Who wrote a version** (`written_by`: `kind`, and for `olympos` also `request_id`, `maker` and `approver`): `olympos` when Olympos wrote the version through a change request (`vault_managed_versions`); else `imported` when the version is at or below the baseline; else `outside`. A person is named by their display name, else their UPN, else their subject.
- **A secret** (`GET /api/v1/vaults/{id}/secrets/{path}?mount=`) carries, besides its keys and versions, its `baseline_version`, `written_by` of the current version, the vault's `environment` (§11.3), `pending_change_requests` (open requests on its mount and path, pathless ones not counted) and the `open_request_id`. Each version has a `state` (`kept`, `soft_deleted` or `destroyed`), its `written_by`, and `keys_changed`: for a version Olympos wrote, the key operations of its request ordered by key (without `destroy_history`), otherwise, or when the request or its items on the secret are gone, `null` (unknown). `key_info` has one entry per key, in the order of `keys`: the last version in which Olympos created or replaced the key, with its time (the version's created time from Vault, else the request's applied time) and request, and the `source` `olympos`; a key whose last Olympos operation was a delete counts as not written by Olympos. A key Olympos did not write is `imported` when the secret has not changed since the baseline or Olympos wrote every version after it, else `unknown`. Keys and versions are not paged on the server: a secret has at most a few hundred keys, and Vault's `max_versions` bounds its versions.
- Vaults also carry their `environment` and `waiting` (open change requests on the vault, pathless ones included); vault search (`GET /api/v1/vaults/search?q=`) finds a secret by its mount + path or by any key name, in the vaults the caller can read, and its hits carry the `environment`.
- `GET /api/v1/vaults/{id}/tree` is deprecated in v0.8 and removed in the release after it; use the list of secrets.

### 11.3 Changes → maker/checker (§11.4)
A KV v2 secret is one JSON map at a path; every write creates a new **version** of the whole map. All operations are applied with `PATCH <mount>/data/<path>`, `Content-Type: application/merge-patch+json`, and `options.cas = base_version` (fails if someone changed the secret after the request was opened).

| Op | Payload `data` | Result |
|---|---|---|
| `create` (key) | `{"KEY": "<value>"}` | New version with the key added |
| `replace` | `{"KEY": "<value>"}` | New version with the key's value replaced |
| `delete` (key) | `{"KEY": null}` | New version **without** the key (merge patch removes nulls) |
| `create` (new secret path) | `POST <mount>/data/<path>` with `options.cas = 0` | Version 1 |
| `destroy_history` | `POST <mount>/destroy/<path>` `{"versions":[…]}` | Permanently destroys the listed **whole versions** (all keys in them). Irreversible. |

- **One request changes one secret path** (v0.8, `docs/design/vaults-v2.md`). A request holds any number of `create`, `replace` and `delete` items on one `(mount, path)` with one `base_version`; they are merged into **one** PATCH → one new version, all or nothing. Items on several paths are refused (422, `fields.items`: "a change request changes one secret path"). `destroy_history` MUST be the only item of its request (422, "destroy_history must be the only item of its request").
- **Path lock.** At most one request is open (`pending`, `approved` or `applying`) per `(vault, mount, path)`, enforced by the partial unique index `change_requests_path_open` (§8). Opening a second one is refused with 409 `path_locked` and the open request's `open_request_id`; when two creates race, the loser gets `path_locked` too, without `open_request_id` when the winner has already closed (or could not be read). The maker frees the path by withdrawing the request (`cancel`). Requests opened before v0.8 that span several paths, or that collided on one path during the upgrade (the oldest open one keeps the path), have no `mount`/`path`: they stay outside the lock and finish under the rules they were opened with.
- **Environment** comes from the cluster label `env`, matched case-insensitively (surrounding spaces ignored), and is returned on change requests and preflight as `environment: {label, tone, treated_as_production}`:

  | `env` value | `label` | `tone` | Treated as production |
  |---|---|---|---|
  | `prod`, `production` | `Production` | `production` | yes |
  | `staging`, `stg` | `Staging` | `staging` | no |
  | any other value | the value with its first letter upper-cased | `other` | no |
  | missing or empty | `No env` | `production` | yes |

  Production clusters MUST be labelled exactly `env=prod` or `env=production` (any case). Any other value, such as `prd`, `live` or `prod-eu`, is **not** treated as production and needs no confirmation; a missing label is.

- **Preflight.** `POST /api/v1/change-requests/preflight` takes the body of `POST /change-requests`, decoded, authorized and validated the same way except for the justification, which preflight neither requires nor checks (the review screen runs it before *Why* is written), and runs the checks below **without sealing or storing anything**. New values are read only to compute their HMAC fingerprints in memory and are zeroed afterwards (best effort: the copies the JSON decoder makes stay in memory until they are collected). The answer lists, in this order, the checks `base_version`, `open_request`, `eligible_approvers`, `reuse` and `expiry`, each with `ok`, `blocking` and a message; `ok` is true when every blocking check passed (`reuse` and `expiry` are not blocking). It also carries the `environment`, the `expires_at` the request would get, the draft's items (key, op, fingerprint of a new value, `reused`) and the eligible approvers (id and name).
  - **Fingerprint.** The fingerprint of a new value, in preflight and on the stored change item, is `hm:` and the first 12 hex digits, grouped by four, of HMAC-SHA256 under the server's HMAC key over `change-item ‖ 0x00 ‖ vault id ‖ 0x00 ‖ mount ‖ 0x00 ‖ path ‖ 0x00 ‖ key ‖ 0x00 ‖ value` (`change_items.fingerprint_version` 2): the same value on another vault, mount, path or key has another fingerprint. Items stored before v0.8 keep the fingerprint of the value alone (`fingerprint_version` 1); the reuse checks compare a new value with them in that form, computed in memory and never returned, logged or stored, and submit gives a version-1 item of an applied request whose value equals a new one the new item's fingerprint.
  - `base_version`: the secret is still at the draft's base ("Secret is still at vN"); otherwise "Changed to vN by *maker → approver*, review your draft again" (or `outside Olympos` when Olympos did not write vN), or "The secret no longer exists; review your draft again" when the path is gone. A `destroy_history` request writes no version and always passes.
  - `open_request`: no other open request on the path; otherwise the open request's id.
  - `eligible_approvers`: at least one person can approve (§11.4). With none, the message says that an admin can grant `vault-approver` on the vault's cluster.
  - `reuse`: no new value equals a value **the caller** wrote on the same vault, mount, path and key through a request Olympos applied (the maker side of the reuse check, §11.4).
  - `expiry`: when the request would expire if nobody decides (`changeRequests.ttl`).
  - Preflight is limited by the values it fingerprints: a token bucket of 50 per principal (one full request, `MaxItems`) with one token back every 2 s, so 30 values a minute after a first 50. A call spends one token per `create` and `replace` item, at least one. The limit is in memory and **per server process**, and is checked after the body is decoded and before the vault is loaded; over it preflight answers 429 `rate_limited` with `Retry-After` (the seconds until the draft's values fit). When the KV metadata cannot be read it answers 503 `vault_unreachable` before any value is fingerprinted; a `destroy_history` draft reads no KV metadata and never gets it. Every call that passes validation writes an activity row `cr.preflight` (the vault, mount, path, key names and operations, the outcome `ok` or `blocked`, and the ids of the failed checks), never a value or a fingerprint; a call refused before that (400, 403, 404, 409, 422) or failing (503, 500) writes none. Calls refused by the limit write at most one `cr.preflight` row per principal a minute, on the draft's vault when the caller may open requests on it, with the outcome `rate_limited`, `failed` empty and `refused`, the number of calls refused since the previous such row (this one included); it carries no mount, path or key.
- **Submit** (`POST /change-requests`) runs the same checks again before anything is sealed and refuses, in this order: 409 `path_locked` (with `open_request_id`); 409 `base_version_moved` (with `current_version`, and `changed_by` when the version exists); 422 `no_eligible_approvers`; 422 `production_confirmation_required` when the environment is treated as production and `production_confirmed` is not true; 422 `reuse_not_acknowledged` (with the `keys`) when a new value is a reused one and `reuse_acknowledged` is not true. 503 `vault_unreachable` as for preflight (never for `destroy_history`). Unlike preflight, submit requires the justification (10 to 2000 characters, 422 `fields.justification`) and is not rate-limited. `production_confirmed` is stored on the request only when its environment is treated as production, and is recorded with the environment's `label` in the details of the `cr.opened` activity row and of the `opened` change event (`production_confirmed`, `environment`).
- **Deleting a key does not erase its old value:** previous versions still contain it. The UI says so in the delete dialog and offers `destroy_history` as a separate, explicit operation (red warning, lists affected versions and that every key in those versions is destroyed; still maker/checker).

### 11.4 Approvals (maker/checker) — MUST
State machine:
```
pending ──approve──▶ approved ──▶ applying ──apply ok──▶ applied
   │                                  └──apply err──▶ failed (e.g. cas conflict, or base moved before approval)
   ├──reject──▶ rejected
   └──ttl──▶ expired
```
- Vault write and DB commit are not atomic, so the apply is two transactions around the Vault call: (1) `approved → applying` committed with `change_events`, (2) `applying → applied` with the resulting versions, or `failed`. The vault lock is held across both. A **reconciler** (every minute, leader only) settles requests left in `applying` for more than 2 minutes from the KV metadata: version `base+1` created after `applying` → `applied` (`cr.applied_reconciled`); version still `base` → `failed` (`apply_unknown`, retry with a new request); anything else → `failed` (`conflict`). Drift detection skips paths of requests in `applying`.
- Maker ≠ checker, compared by principal ID (one principal per `(issuer, subject)`, see `docs/design/local-auth.md`). **No role bypasses this, including admin.**
- Checker needs `vault-approver` in scope of the vault's cluster; maker needs `vault-maker`.
- **Eligible approvers** (preflight and submit, §11.3) are counted with the rule approve itself runs (`CheckDecide`): every principal holding an active grant counts if that rule accepts them for a pending request of this maker on this vault. The maker, guests, principals of the other sign-in issuer, stale grants and disabled accounts therefore drop out exactly as they do on approve. With nobody eligible the request is not opened (422 `no_eligible_approvers`).
- **Base check on approve.** For a request with a path (§11.3) that writes a version (not `destroy_history`), approve reads the current version of the path under the vault lock, before any write. If it is no longer the request's `base_version`, the request goes `approved → applying → failed` in one transaction with `failure_code = conflict` and the failure "The secret changed to vN since this request was opened; nothing was written" (or "The secret no longer exists since this request was opened; nothing was written"). Nothing is sent to Vault and the values are scrubbed. The trail reads `opened`, `approved`, `applying`, `failed`; the activity log has `cr.approved` and `cr.failed`, and only `cr.failed` is notified (no `cr.approved` message). The answer is 200 with the failed request. Requests opened before v0.8 without a path skip this check; the `cas` of the write still guards them. When the KV metadata cannot be read, approve answers 503 `vault_unreachable` and decides nothing. A check-and-set refusal from Vault at apply time is `failure_code = conflict` too.
- **Reuse check, two sides** (`docs/design/vaults-v2.md`, decision 1 after approval). The maker side (preflight and submit) compares the HMAC of each new value only with the fingerprints of values **the same maker** wrote through applied requests on the same vault, mount, path and key; a match must be acknowledged (`reuse_acknowledged`). The approver side compares the new values with every value Olympos applied on that key, by anyone, and is computed only on `GET /change-requests/{id}` for a viewer who may decide the request (never its maker, never the list): `reuse_warnings` names the key and the version vN that held the value, never a fingerprint.
- New values sealed with envelope encryption at submit; **sealed_value set to NULL** on applied/rejected/expired/failed (kept while `applying`).
- TTL default 72 h (configurable).
- Checker sees: vault, path, key, op, HMAC fingerprint, base version, justification, maker. Never the value. Change item fingerprints are returned only to the request's maker and to whoever may decide it (in practice, approvers while it is `pending`), and only while it is open (`pending`, `approved` or `applying`); to everyone else, and after that, they are empty. The `cr.opened` activity entry records no fingerprints. Entries written before v0.8 keep theirs in the database (the log is append-only), but `GET /activity` never returns them (it drops `items[].fingerprint` from `cr.opened` rows) and its search does not match them.
- UI (`docs/design/vaults-v2.md`, `vaults-v2-edit.html`, `vaults-v2-review.html`, `vaults-v2-submitted.html`): a change starts on the secret's page with *Change this secret* (a new secret with *New secret* on the vault's Secrets tab). The **draft** replaces, adds or removes keys; a new value has a masked value field and a confirmation field, live checks run in the browser, and the values stay in the page's memory only (never in the URL, browser storage or a query cache). The **review** runs preflight and shows the fingerprint of each new value, the checks, *Why* and, for production, the confirmation. ***Send for approval*** opens the one request; the values are cleared and the page shows the request with *Withdraw*, the secret locked behind it.
- Slack `cr.opened` notification carries **key names and operations, never values or fingerprints**, and no approve/reject buttons: the fields Vault, Cluster, Environment, Secret (`mount` + `path`) and Changes, one line per item (`~ key` replace, `+ key` create, `− key` delete, `destroy versions 1, 2`), and the link. `cr.expiring` (§14) carries the same fields without Changes.
- Every transition → `change_events` + `activity_log`.

### 11.5 Drift detection
- Every 10 min: compare `current_version` per secret in `vault_secret_index` with versions produced by applied change requests. A new version not produced by Olympos → finding `vault-drift` ("Unmanaged change") + event `vault.unmanaged_write`.
- Break-glass is outside Olympos (direct Vault access via `generate-root`), documented in `docs/runbooks/vault-break-glass.md`; drift detection makes it visible.

---

## 12. Audit

### 12.1 Kubescape & Polaris (remote)
- Server runs `kubescape scan framework <nsa,cis,mitre> --format json` / `polaris audit --format json` with a generated kubeconfig whose server URL is a local listener bound to `gateway.OpenAPIProxy(cluster)` (read-only proxy, §7). No cluster token ever reaches the server.
- Raw JSON → Blob (`audit/{cluster}/{tool}/{run_id}.json`, retention 400 days). Normalized → `findings`.

### 12.2 Diff
- A finding key = `(source, cluster, control_id, resource_ref)`. New = not open in previous run; resolved = open previously, absent now.
- Event `audit.new_findings` only when new > 0 (summary + link).

### 12.3 kube-bench (opt-in exception)
kube-bench must read node files, so it runs as a **Job per node**. Constraints (MUST):
1. **Job spec is compiled into the agent.** Server can only send `RunBench{run_id, node_name, benchmark}`. Agent validates `node_name` exists and `benchmark` is in an allowlist.
2. Image `aquasec/kube-bench` **pinned by digest** in the agent build. Upstream images are unsigned: each release copies the pinned index to `ghcr.io/warewave-technology/kube-bench` and signs it with the release identity; `bench.imageRepository` pulls the same digest from that or another mirror (§18; `docs/install.md` › The kube-bench image).
3. Pod: `hostPID: true`, host paths mounted **read-only** (`/etc/kubernetes`, `/var/lib/kubelet`, `/var/lib/etcd` if present, `/etc/systemd`, `/usr/bin` for binaries), no added capabilities, `nodeName` set, tolerations for control-plane taints, `ttlSecondsAfterFinished: 300`, `activeDeadlineSeconds: 600`.
4. Namespace `olympos-bench` with PSA label `pod-security.kubernetes.io/enforce: privileged`; `olympos-system` stays `restricted`. If Kyverno policies would block the bench pods, the chart renders a `PolicyException` limited to that namespace (+ image) — opt-in, see §13.1.
5. RBAC for this (Role in `olympos-bench`: `jobs` create/get/list/delete, `pods` get/list, `pods/log` get) is **rendered only when `bench.enabled=true`**. Agent advertises the capability in `Hello`.
6. Parallelism ≤ `bench.maxParallel`.
7. Result: agent reads pod log (kube-bench `--json`), streams via `BenchResultChunk`, deletes Job.
8. Benchmark auto-selection by provider: AKS → `aks-*`, EKS → `eks-*`, GKE → `gke-*`, on-prem → `cis-*` (master on control-plane nodes, node elsewhere), OKE/others → generic `cis-*` node.
9. Managed clusters: control plane checks are shown as **"Control plane N/A · managed"**, never as missing/failed.

---

## 13. Security

### 13.1 Kyverno
- Agent watches `ClusterPolicy`/`Policy` (legacy `kyverno.io/v1`, Kyverno ≤ 1.19) and the CEL policies of `policies.kyverno.io/v1` — `ValidatingPolicy`, `NamespacedValidatingPolicy`, `ImageValidatingPolicy`, `NamespacedImageValidatingPolicy` (Kyverno ≥ 1.17; 1.20 no longer runs the legacy kinds) — with kind, name, mode `Enforce|Audit` (CEL: `validationActions` containing `Deny` → Enforce) and rules, plus `PolicyReport`/`ClusterPolicyReport` results. Failures → findings (`source=kyverno`). Discovery decides which APIs are watched; either set alone counts as "Kyverno installed".
- The kube-bench Kyverno exception (§12.3.4) is opt-in per API: `kyverno.io/v2` for legacy policies, `policies.kyverno.io/v1` (requires explicit policy refs) for CEL policies.

### 13.2 NetworkPolicy
- Finding `netpol.no_default_deny` for each namespace without a policy that selects all pods (`podSelector: {}`) with `policyTypes` including Ingress and no ingress rules. System namespaces excluded by configurable list.

### 13.3 Images
- Inventory from `status.containerStatuses[].imageID` (digest) + image string; dedupe by digest.
- Scanner: `trivy image --format json` on the server, pulling via **registry credentials stored in Olympos** (`registries`, matched by host pattern). Agent never reads `imagePullSecrets` (the opt-in Secret inventory records their *names* only).
- Digest without matching credential → status "Missing credential" in UI.
- Rescan: new digests immediately; all digests daily after trivy DB update. Trivy DB mirrored by the server (supports restricted networks).
- Event `vuln.critical` for new critical CVEs in running images.

### 13.4 TLS findings
- Target without TLS → `tls.missing` finding.

### 13.6 Kubernetes Secret inventory (opt-in, key names only)
- Helm `secretsInventory.enabled: false` by default. Only when true the ClusterRole gets `secrets: [list, watch]` (no `get`) and the agent advertises `secrets_inventory` in `Hello`. Kubernetes RBAC has no "metadata only" permission: that token could read values with a normal request, hence opt-in (`docs/security-model.md`).
- The agent lists/watches Secrets **only** through the metadata client (PartialObjectMetadata); key names come from `managedFields` (`f:data` / `f:stringData`), else `keys_unknown` — never a full read. Annotations are dropped (kubectl's last-applied-configuration contains the data). A test fails if any other client touches Secrets (the agent's own identity Secret excepted).
- Reported per Secret: namespace, name, inferred type, key names, labels, owners, creation time and the workloads/ServiceAccounts that reference it — by **name** from pod specs (`env[].valueFrom.secretKeyRef.name`, `envFrom[].secretRef.name`, secret and projected volumes, `imagePullSecrets`); extends deviation #16.
- Findings `source=k8s-secrets`: `secret.unused` (low, no reference for 7 days), `secret.unmanaged` (info, configurable: not owned by External Secrets / Vault Secrets Operator / sealed-secrets / cert-manager), `secret.legacy_sa_token` (medium). Security › *Kubernetes secrets*. Olympos does not delete Secrets.

### 13.5 Sensitive data in ConfigMaps
- The **agent** scans ConfigMap values (informer transform on add/update, full re-scan every 6 h) with the gitleaks rules (library, embedded and versioned in the agent build) plus key-name heuristics (`password`, `passwd`, `secret`, `token`, `apikey`, `private_key`, `connection_string`, `dsn`, …). System namespaces (same list as NetworkPolicy, `sensitiveData.excludeNamespaces`) and `kube-root-ca.crt` are skipped. Values never leave the cluster and never enter the informer cache.
- `SensitiveDataReport` carries namespace, ConfigMap, key, rule id/description, confidence (`high` = credential pattern, `medium` = key name only) and value length (rounded up to a power of two) — **never the value, a prefix/suffix or a hash** (proto test).
- Findings `source=sensitive-data`, `control_id=<rule id>`, severity high/medium; resolved when the key disappears or no longer matches. Event `sensitive_data.found` (new findings only, one per cluster per scan). UI: Security › *Sensitive data*. Olympos never edits or deletes ConfigMaps.

### 13.7 Runtime detection (opt-in, v0.5)
Design and decisions: `docs/design/runtime-security.md`. Constraints (MUST):
1. **Opt-in per cluster** (`runtime.enabled`). With it false the agent chart renders no runtime object and no runtime RBAC (golden-file test).
2. **Falco** with its modern eBPF probe, rendered by the agent chart as one DaemonSet in `olympos-runtime` (PSA `privileged`): image pinned by digest, its upstream signature verified and the index mirrored to `ghcr.io/warewave-technology/falco` and signed by each release (`scripts/falco-pin.sh`, `release.yml`). Capabilities `BPF`, `PERFMON`, `SYS_RESOURCE`, `SYS_PTRACE` only (`runtime.privileged` is the documented exception), read-only root filesystem, host `/proc`, `/etc` and `/sys/kernel/tracing` read-only, **no container-runtime socket**, **no Kubernetes API token**, no listening port, no init container.
3. Falco emits JSON without its rendered message; the agent builds events from a **fixed allowlist** of fields and **redacts every command line in the cluster** (`sensitive.RedactCmdline`: credential options, MySQL `-p`, `user:password`, sensitive pairs and headers, URL userinfo, query values, gitleaks), cut at 1 KiB after redaction. No wire field may carry a raw command line, an environment or Falco's output (proto test).
4. An event is mapped to a pod **on the emitting node only** (container ID, 12-character prefix within the node); others are counted as unmatched. Host events are off by default. Identical events within 60 s collapse (the first is sent at once); at most 600 events per minute per cluster, the rest counted per rule.
5. The server keeps one incident per (cluster, rule, workload), mirrored as a `source=runtime` finding; Falco priorities map to severities (Critical, High for Error/Warning, Medium for Notice, Low). Incidents resolve by a person with a note, or after 24 h without events.
6. **Exceptions** are evaluated on the server: a matching event opens no incident, is not stored and alerts nothing; only the exception counts it. Exceptions need `security-admin` (or `admin`) on every cluster they match; `all` needs scope all; never a guest; expiry at most 365 days; every change audited.
7. **Process baseline** (`runtime.baseline.enabled`, off by default): per workload and image, learned for `learnDays` (7), relearned 24 h after an image change; a new program after that opens a Medium *New process (baseline)* incident once.
8. Olympos **detects and reports only**: it never stops, changes or execs into a workload. Messages carry no command line at all.

---

## 14. Notifications

- Slack app (bot token in Key Vault, `chat:write` scope, and `files:write` since v0.6 for the report PDFs). Channel objects defined once, reused by any module. A global admin marks the channels that may carry scheduled reports (v0.6), as the allowed recipient domains do for email; only such an admin changes the mark, or the Slack ID of a marked channel.
- **Event catalog** (v1): `backup.failed`, `backup.partial`, `backup.missed`, `backup.succeeded` (opt-in), `cr.opened`, `cr.expiring` (v0.8: once per pending change request, 12 h before its `expires_at`, titled *Change request expires in N hours* with the hours left rounded up; none when the vault's cluster was revoked; routed like `cr.opened` on upgrade), `cr.approved`, `cr.rejected`, `cr.expired`, `cr.failed`, `restore.requested`, `restore.approved`, `restore.rejected`, `restore.started`, `restore.succeeded`, `restore.failed`, `restore.break_glass` (v0.2, §10.4), `vault.unmanaged_write`, `audit.new_findings`, `vuln.critical`, `agent.offline`, `agent.online`, `grant.changed`, `grant.stale`, `sas.expiring`, and for synthetic monitoring (v0.3, §4.6) `synthetic.failing`, `synthetic.critical`, `synthetic.recovered`, `probe.offline`, `probe.online`, `synthetic.credential_expiring` (14 and 3 days), `synthetic.credential_broken` and `synthetic.credential_restored` (one per credential that cannot be resolved, and when it resolves again; routed like `synthetic.credential_expiring` on upgrade), `synthetic.allowlist_changed` (routed like `grant.changed` on upgrade), for local accounts (v0.5, §3.0) `auth.login`, `auth.login_failed` (summed per username and 10 minutes), `auth.locked`, `auth.mode_changed`, `user.created`, `user.invite_reissued`, `user.password_reset`, `user.mfa_reset`, `user.disabled`, `user.enabled`, `user.unlocked`, `user.stale`, `user.recovery_codes_regenerated`, `user.recovery_code_used` (all routed like `grant.changed` on upgrade), and for runtime detection (v0.5, §13.7) `runtime.incident_opened` and `runtime.incident_escalated` (Critical and High only, one per incident and severity; routed like `vuln.critical` on upgrade), `runtime.sensor_degraded` and `runtime.sensor_recovered` (a node not running for 10 min or dropping; routed like `agent.offline`), `runtime.exception_changed` (routed like `grant.changed`), `runtime.baseline_ready` (one per cluster and day, not routed by default), and for scheduled reports (v0.6) `report.archive_failed` (a report not signed or archived after 10 attempts) and `report.verification_failed` (an archived report refused: changed, deleted or another run's; one per report and day), both routed like `backup.failed` on upgrade, `report.scope_refused` (a run not made because its owner no longer holds `report-admin` over its scope; routed like `backup.failed`), `report.failed` (a report not accepted for some or all of its recipients: a 5xx, a 4xx after 3 retries, or a Slack post that failed; with the count and reply codes, never an address; routed like `backup.failed`) and `report.sent` (every recipient accepted; no default route), and `smtp.config_changed` (Settings › Email changed; routed like `grant.changed`), for restore runners (v0.7, §4.7) `restore_runner.offline` and `restore_runner.duplicate_connection` (failure; routed like `backup.failed` on upgrade) and `restore_runner.online` (success), and for restore tests (v0.7, §10.4) `restore_test.succeeded` (success tone, also for a test that passed partly tested; opt-in: sent only for a job with `notify_on_success` and a route), `restore_test.failed`, `restore_test.cleanup_failed` and `restore_test.cleanup_abandoned` (all three failure tone, routed like `backup.failed` on upgrade) and `restore_test.cleaned_up` (success tone; no default route, only after a `restore_test.cleanup_failed` of the same test). Each links to the test's result in the job's history. For Queues (v0.9, §21) `queue.consumer_lag`, `queue.consumer_stuck`, `queue.stream_limit`, `queue.slow_consumer`, `queue.server_down`, `queue.route_down`, `queue.replica_behind`, `queue.storage_high` and `queue.collection_failed` (failure or warning tone; one alert per cluster, alert and object (a consumer, a stream, a server or the cluster) when its condition holds for its time, and one message per alert and evaluation for the objects that open together), each paired with its own resolved event, `queue.consumer_lag_resolved`, `queue.consumer_stuck_resolved`, `queue.stream_limit_resolved`, `queue.slow_consumer_resolved`, `queue.server_down_resolved`, `queue.route_down_resolved`, `queue.replica_behind_resolved`, `queue.storage_high_resolved` and `queue.collection_failed_resolved` (success tone; only after its alert for the same condition). No default route: when an operator picks channels for a queue alert in *Settings › Queues*, Olympos writes routes for the alert and its resolved event both; a cluster's override may name one channel of its own instead, for both. `queue.collection_failed` is not sent while the cluster's agent is offline (`agent.offline` covers it). Messages carry names and numbers only (never a client IP). Clouds (v0.10, §22): `cloud.self_write_access` (at most once a day per connection) and `cloud.collection_failed` (three failed inventory runs of a subscription in a row from C1, posture runs from C2, cost runs from C3) from C1; `cloud.finding_new`, `cloud.exposure_new`, `cloud.risky_change` and `cloud.aks_unmanaged` from C2; `cost.budget_threshold`, `cost.forecast_over_budget`, `cost.daily_spike`, `cost.new_costly_resource` and `cost.idle_resource` from C3 (at most one per rule a day). No default route. Messages name the subscription, the resource and the link, never a tag, a caller or a property value. Metrics (v0.11, §23.8): `display.paired`, `display.revoked` (with its reason), `display.renewed` and `display.offline` (after 24 h unseen, once per spell), routed where `grant.changed` goes on upgrade; Prometheus alerts are never sent by Olympos in v1.
- Synthetic alerts send one message when an alert opens and one when it resolves, grouped per scenario in one pass; a scenario can name its own channel and critical channel. Messages never carry a credential or a response body.
- Routing: `notification_routes(event_type → channel)`; jobs/schedules can override with their own channel.
- **Transactional outbox**: events written in the same DB transaction as the state change; a dispatcher delivers with retries + backoff. At-least-once; messages carry an idempotency key. An event type can have a handler instead of routes (v0.6, report deliveries): such events are not in the message batches; a loop of their own claims one at a time in a short transaction (the attempt counted, the event leased past the handler's timeout), calls the handler outside any transaction of the dispatcher, then records its result. The handler's own retry delays apply, and after 10 attempts the event fails.
- **Email** (v0.6, `docs/design/scheduled-reports.md` decision 15): SMTP only, STARTTLS (default, 587) or implicit TLS (465), never plain; the certificate always verified (system CAs plus an optional private CA); sign-in with a password (envelope-encrypted, write-only, and kept only while the host, port, encryption, username and private CA stay the same: a change needs it again) or none; recipients only in the allowed recipient domains (exact match), checked at save and at send, never with `%`, `!` or a source route; CR or LF in a recipient or a subject refused, addresses parsed with `net/mail`. Per recipient the state is *accepted* (by the mail server: a 2xx on `RCPT` and `DATA`) or *failed* with the reply code; a 4xx is retried after 1, 5 and 15 minutes, a 5xx fails at once. Bounces are not tracked. DKIM, SPF and DMARC are the mail server's.
- Messages: Block Kit, short, with a link to the object. **No interactive buttons.** Never include secret values, fingerprints are fine.
- Internal `Sink` interface so Teams can be added later.

---

## 15. UI

- **Mockups are in `docs/design/`** — open the `.html` files in a browser; they link to each other through the sidebar:

**v1 screen set is complete: build every screen below.** Start from `login.html` or `dashboard.html`; the sidebar and buttons link the screens together.

| File | Screen | Spec |
|---|---|---|
| `login.html` | Sign in with Microsoft (entra mode) | §3.1 |
| `login-local.html`, `login-mfa.html` | Local sign-in: username and password, then the 6-digit or a recovery code | §3.0 |
| `account-setup.html`, `account-recovery-codes.html` | The page behind a one-time link: password, authenticator (QR and key), recovery codes | §3.0 |
| `settings-users.html`, `dialog-invite-user.html` | Settings › Users (local mode): states, invite with the link shown once, resets, unlock, disable, policy | §3.0 |
| `account-security.html` | Your account: password change, recovery codes, sessions | §3.0 |
| `dashboard.html` | Fleet overview, Needs-attention strip, version matrix, providers, clusters | §6 |
| `dialog-add-cluster.html` | Add cluster: name, labels, bench opt-in, Helm command with one-time token, waiting state | §2.2, §4.4 |
| `backups.html` | Candidates, recent runs | §10 |
| `backup-wizard-1-target.html` | Wizard 1: discovered target, TLS, annotation | §5, §10.1 |
| `backup-wizard-2-credentials.html` | Wizard 2: Key Vault ref / stored, connection test | §10.1 |
| `backup-wizard-3-schedule.html` | Wizard 3: destination, cron presets, timezone, GFS retention, notify | §10.1, §10.3 |
| `backup-wizard-4-review.html` | Wizard 4: summary, dry run checklist, enable | §10.1 |
| `vaults-v2-index.html`, `vaults-v2-browse.html`, `vaults-v2-secret.html`, `vaults-v2-edit.html`, `vaults-v2-review.html`, `vaults-v2-submitted.html` | Vaults: index, one vault, one secret, edit draft, review, submitted (replaces `vaults.html`) | §11 |
| `dialog-vault-configure.html` | Root token used once, what gets created, KV mounts (v1 read-only) | §11.1 |
| `dialog-vault-delete-destroy.html` | *Destroy old versions…* of a secret (irreversible, type the path to confirm); removing a key is a draft operation on the secret's page | §11.3 |
| `vaults-v2-approve.html` | Approvals: the checker's page of one change request, trail (replaces `approvals.html`) | §11.4 |
| `audit.html` | Schedules, kube-bench per node (control plane N/A on managed), run history, new findings | §12 |
| `activity-log.html` | Append-only activity log with filters | §17 |
| `security.html` | Images by digest, Kyverno, NetworkPolicy | §13 |
| `security-runtime.html` | Security › Runtime: incidents, sensor gap | §13.7 |
| `security-runtime-incident.html` | Runtime incident: process tree, events, Investigate, notes, acknowledge/resolve, create exception | §13.7 |
| `security-runtime-settings.html` | Runtime sensors, process baseline and exceptions | §13.7 |
| `settings.html` | Access grants (by person; the other mode's grants inactive), notification channels & routing | §3.2, §14 |
| `dialog-grant-access.html` | Person search (Entra, guest flagged; or local users; a typed object ID without Graph), roles, scope by labels | §3.2 |
| `settings-destinations.html` | Managed Identity / SAS token, parsed SAS checks, destination test | §10.3 |
| `settings-registries.html` | Registry credentials for scanning, unmatched images | §13.3 |
| `restore-tests.html` | Restore tests (v0.7): the wizard's *Test restores* section, *Backups › Jobs* with the *Restore test* column, a job's test history, a test's result, *Settings › Restore runners* with pending cleanups, the report's *Restore tests* section | `docs/design/restore-tests.md` |
| `settings-clusters.html` | Labels, provider override, transfer mode trade-off, egress estimate, bench state, probe state, Install probe, revoke | §6, §7, §12.3, §4.6 |
| `monitoring-overview.html` | Monitoring › Synthetic: KPIs, filter pills, scenario × cluster matrix (text and symbol), 24 h availability, p95 | §4.6 |
| `monitoring-scenario.html` | Scenario: steps, per-cluster table with 48 × 30 min timeline, alert rule and history, Run now, Delete | §4.6 |
| `monitoring-editor.html` | Scenario editor: steps, assertions, extracts, credentials, allowlist hints, store response excerpts, schedule, runs on + exclude, alerting, test run | §4.6 |
| `monitoring-run.html` | Run detail: per-step waterfall, assertions, redacted excerpt, Copy as curl | §4.6 |
| `settings-synthetic.html` | Host allowlist with *check a host*, always-denied note, credentials with bound hosts and expiry | §4.6 |
| `reports-list.html` | Reports (v0.6, after Monitoring, `report-admin` and `admin` only): *Schedules* (name, type, scope with cluster count, schedule, recipients and Slack channel, last report with its delivery, "1 failed", next) and *Archive* (generated, period, signature, archive, delivery: "Email 2 · Slack", "1 failed", View / PDF, retry a failed archive) | `docs/design/scheduled-reports.md` |
| `reports-editor.html` | Report editor: type cards (Availability and Platform "Later"), name, scope chips with the live cluster count, schedule (cadence, day, time, time zone, covered period, next report), thresholds, process owner, recipients (addresses in the allowed domains, local users with an email in local mode for a `report-admin` over `all`), email + PDF and Slack (a notification channel an admin marked for reports), the sender note, archive destination (required), *Preview* and *Send test to me* (to the user only, in the activity log) | `docs/design/scheduled-reports.md` |
| `report-email.html` | The report email: the summary rows (area, status, one line), *Open in Olympos* (sign-in required), the archived PDF or, above the attachment limit, a note that it is in the archive | `docs/design/scheduled-reports.md` |
| `settings-email.html` | Settings › Email (v0.6, global admins): SMTP server, STARTTLS or TLS, sign-in, from and reply-to, allowed recipient domains, private CA, attachment limit, *Send test* with the reply code; read-only when the config file sets it | `docs/design/scheduled-reports.md` decision 15 |
| `report-executive.html`, `report-backups.html`, `report-security.html` | The archived report view: the server's page from the verified archive, in a sandboxed frame, with *Signature verified* and *Download PDF* | `docs/design/scheduled-reports.md` |
| `queues-overview.html` | Queues (v0.9, after Monitoring): broker tabs (Kafka, RabbitMQ "later"), KPIs, clusters with health, servers up/expected, streams, storage, attention | §21 |
| `queues-cluster.html` | A NATS cluster: servers per pod (meta leader, uptime, CPU, memory, conns, slow consumers, JetStream store, routes), Needs attention, JetStream card | §21 |
| `queues-streams.html`, `queues-stream.html` | Streams with limits and attention; a stream's config, its consumers (ack pending, pending, redelivered, last delivery and ack, bound clients or waiting pulls) and the pending chart with markers | §21 |
| `queues-connections.html` | *Who receives a subject?* and connections (client, IP, pod, account, subs, pending bytes, msgs in/out, state) | §21 |
| `settings-queues.html` | Settings › Queues: discovered workloads and candidates, the annotation, the allowlist, default alerts, collection | §21 |
| `clouds-overview.html` | Clouds (v0.10, after Queues): provider tabs (AWS, GCP "later"), KPIs, the subscriptions table with attention badges, environment, AKS in and not in Olympos, posture source, findings, exposure, cost, forecast, budget | §22 |
| `clouds-subscription.html` | A subscription: Overview (secure score, findings, exposed endpoints, cost, risky changes, AKS clusters, exposed to the internet, Defender plans) | §22 |
| `clouds-security.html` | A subscription's Security tab: findings with their sources, state and acceptance; risky changes | §22 |
| `clouds-cost.html`, `dialog-cloud-cost-alerts.html` | A subscription's Cost tab (MTD, forecast, budget, the daily chart, by service, idle and orphaned) and its cost alert rules | §22 |
| `settings-clouds.html` | Settings › Clouds (admins): tenant, identity, roles to assign, the write-access self-check, Graph not used, subscriptions with the role matrix, collection | §22 |
| `metrics-home.html` | Monitoring › Metrics (v0.11; tabs Metrics, Synthetic, Displays): the built-in dashboards with the clusters where their metrics were found, *Firing in Prometheus*, Prometheus per cluster; *Explore* and *War room* in the header | §23 |
| `metrics-dashboard-cluster.html` | A Kubernetes dashboard: *built-in · vN*, variables, range and refresh in the URL, stats, charts with the panel menu, tables | §23.5 |
| `metrics-dashboard-postgresql.html` | A component dashboard with an instance variable and panels without data (*No data*, the expected metric, a hint) | §23.5 |
| `metrics-explore.html` | Explore: cluster, PromQL editor, metric browser, history, graph and table, stats, the limits | §23.6 |
| `war-room.html` | The war room at 1920×1080: playlist position, cluster tiles, charts across clusters, *Firing now* | §23.7 |
| `metrics-displays.html` | Monitoring › Displays: the list, *New display* with the playlist, scope and pairing code, how displays are kept safe | §23.8 |
| `logo.html` + `logo*.svg`, `app-icon.svg` | Brand sheet and logo files | §15 |

- Mockups are **static visual references**: match layout, hierarchy, copy and tokens; sample data is illustrative. Build real components from the tokens below, not by copying mockup markup.
- States not drawn (empty lists, loading, errors, permission-denied) follow the same style: empty states explain what to do next ("No clusters yet — Add cluster"), errors say what failed and how to fix it, and controls a user's role does not allow are hidden, not disabled (except Approve on one's own request, which is disabled with the reason shown).
- **Refresh control** (v0.9, `docs/design/ui-refresh.md`). Every page that shows data collected or changed over time has one refresh control in its header, right side, in the same order everywhere: *updated 12 s ago* · **Refresh** · **Auto: off** · then the page's own controls (search, *Scan now*, *New schedule*…).
  - **Refresh** re-fetches the page's queries (TanStack Query `invalidateQueries` for the keys the page exports, e.g. `DASHBOARD_REFRESH_KEYS`). It never reloads the page: URL filters, sort, paging, open panes and dialogs, the scroll position, form inputs and drafts stay. The old data stays on screen while fetching (no skeleton); the icon spins and the button is disabled. `R` refreshes when the focus is not in a field, no modifier is held and no dialog is open.
  - *updated … ago* is the last successful fetch of the page's main query; it ticks every second for the first minute, then every minute. A fetch that fails over data already shown says *update failed*, the old data stays, and the button reads **Retry** (one button per action). A page with no data yet shows its own error and Retry instead.
  - **Auto refresh**: off, 15 s, 30 s, 1 min or 5 min. Off by default, except Queues (30 s, v0.9) and live run pages. The choice is kept per page in `localStorage` (`olympos.refresh.auto.<page>`), written only when the user picks one and read and written under try/catch; opening a page writes nothing. It waits while the tab is hidden, while a dialog or drawer is open, and while a secret's draft holds a change; during a draft **Refresh** and `R` wait as well (the draft never rebases on a refetch, and its values stay in memory).
  - The fixed 30 s polls of the main queries (Dashboard, Approvals, Backups runs and the Olympos database card, Monitoring overview and scenario, Runtime incidents, Settings › Clusters & agents) are replaced by the control. Polls that stop once something finishes stay: a run or restore test in progress, a restore that is running, a change request that is applying, the install dialogs, the wizard's dry run, Settings › Restore runners, and the 60 s waiting-for-me badges of the navigation.
  - **Refresh is not "collect now"**: it re-reads what Olympos holds. An action that collects new data stays separate, explicit and role-gated; a vault's index refresh is named **Refresh index** so a header never shows two *Refresh* buttons.
  - **Pages**: Dashboard; Backups (overview, a cluster or all, with the Candidates, Jobs and Runs tabs); Restore tests; Vaults (index, a vault, a secret); Approvals (the list with its restore pane, a change request); Audit (overview, a cluster or all); Security (overview, a cluster or all with every tab, Runtime included; a Kyverno policy; a namespace's NetworkPolicies; a runtime incident; Sensors and exceptions); Monitoring (overview, a scenario); Reports (Schedules, Archive); Activity log; Settings › Clusters & agents. Not on settings forms, the editors and wizards, or an archived report, which is a signed snapshot that does not change.
- **Monitoring tabs** (v0.11, §23): *Metrics*, *Synthetic* and *Displays*, each with its own header; *Metrics* is the first and the default, and Synthetic is `/monitoring?tab=synthetic` (a scenario's `?scenario=` link opens it as before). Dashboards, Explore and the war room have the refresh control; Explore's auto refresh offers only off, 1 min and 5 min (§23.6).
- **Restore tests** (v0.7, `docs/design/restore-tests.md`, mockup `restore-tests.html`, §10.4):
  - **Wizard.** The step *Destination & schedule* has a *Test restores* section for PostgreSQL and ClickHouse jobs (not Vault, OpenBao or `olympos-self`): *Test restores of this job*, the schedule as buttons (*Weekly, Sunday 04:00*, the default, *Daily 04:00*, *Custom*), the time zone, the maximum duration, *All of the backup's databases* or *Only these*, the image, and *Restore as a superuser* (PostgreSQL). The image is a choice only when an admin approved more than one image for the backup's version line or the job is pinned to one (`GET …/restore-test/images`); an image the line no longer approves stays listed, marked *not approved for this line*. For a job that has a backup, a fit line says whether the latest backup fits on a runner and the disk a test books, as the server books it: the estimate + 10 %, at least 1 GiB (`GET …/restore-test/fit`); a new job says it is checked after its first backup. The review step shows a *Restore tests* line.
  - ***Backups › Jobs*.** A *Restore test* column: the last test's badge (*Passed*, *Partly tested*, *Failed*, *Missed*, *Cancelled*, *Queued*, *Running*), under it the reason of a failed, missed or partly tested test or when it ran and the backup's age, *Cleanup pending* or *Cleanup abandoned*, *Not tested yet*, *Off*. *Run test now* sits next to *Run now* (disabled with its reason while a test is queued or running or the job is paused or disabled; hidden without `operate`). The table has no *Status* column: a paused or disabled job says so in *Next run*; *Schedule* shows the cron, its readable form and the time zone, and *Est. monthly* the transfer and its cost, at every width.
  - ***Backups › Restore tests*** (`/backups/restore-tests?job=<id>&run=<id>`): a job's tests, newest first, and the result of one in a dialog that a link can open: five steps (*Server started*, *Backup verified*, *Restored*, *Rows match* or *Tables readable*, *Server removed*), the backup and its age, the runner and image, per database its tables, the notes, what was left out and the removal.
  - ***Settings › Restore runners*** (admins) lists each runner's pending cleanups by job and time, linked to the test; *Revoke* lists them before it confirms.
  - **Report.** The backups report (template 4) has a *Restore tests* section: the worst four jobs first (failed, missed, partly tested, not tested yet, cancelled, passed) and the count of the rest; a failed test or a pending cleanup adds a row to *Needs attention*; *Restore-tested (90 d)* counts a passed or partly tested test (`docs/reports.md`).
- **Theme: Gruvbox dark.** Tokens:

```css
:root {
  --bg-page: #1d2021;   --bg-surface: #282828;  --bg-raised: #3c3836;
  --bg-hover: #32302f;  --border: #3c3836;      --border-strong: #504945;
  --fg: #ebdbb2;        --fg-strong: #fbf1c7;   --fg-muted: #a89984;  --fg-nav: #bdae93;
  --accent: #fabd2f;    --accent-strong: #d79921;  /* primary buttons: bg #d79921, text #1d2021 */
  --link: #83a598;      --link-hover: #8ec07c;
  --ok-fg: #b8bb26;  --ok-bg: #2f3317;
  --warn-fg: #fabd2f; --warn-bg: #3d3014;
  --crit-fg: #fc7f6f; --crit-bg: #3c1f1e; --crit-border: #cc241d; /* #fb4934 only for large numbers */
  --info-fg: #83a598; --info-bg: #273436;
  --orange: #fe8019;
}
```
- Fonts: Inter (UI), JetBrains Mono (technical values: names, versions, digests, paths), Space Grotesk 700 (wordmark only).
- Logo: **container summit** — six isometric containers stacked into a mountain (3-2-1), the top container gold, orange horizon line underneath. Files in `docs/design/`: `logo.svg` (dark UI), `logo-light.svg`, `logo-mono.svg` (uses `currentColor`), `app-icon.svg` (rounded square, favicon/PWA). Copy them to `web/src/assets/`. Wordmark: "olympos" in lowercase, Space Grotesk 700, letter-spacing -0.03em.
- Accessibility: WCAG AA contrast, real `<button>`/`<a>`/`<label>`, keyboard navigable drawer with focus trap, `aria-label` on icon buttons.
- Status is never color-only: badges always have text.
- Secret values: rendered as `••••••••` with `aria-label="Value hidden"`; no reveal control exists.

---

## 16. REST API (v1, JSON, OpenAPI 3.1 in `docs/openapi.yaml`)

```
GET    /api/v1/me
GET    /api/v1/dashboard
GET    /api/v1/clusters                 POST /api/v1/clusters (returns install cmd)
GET    /api/v1/clusters/{id}            PATCH (labels, provider override)   DELETE (revoke)
GET    /api/v1/targets?status=candidate&engine=
GET    /api/v1/backup/jobs              POST   PATCH /{id}   DELETE /{id}
POST   /api/v1/backup/jobs/{id}/run     POST /api/v1/backup/test-connection
POST   /api/v1/backup/jobs/{id}/restore-test/run      (Run test now; operate; 202, or 409)
GET    /api/v1/backup/jobs/{id}/restore-test/fit      GET /api/v1/backup/jobs/{id}/restore-test/images
GET    /api/v1/restore-test-runs?job_id=&status=&limit=   GET /{id}
GET    /api/v1/restore-runners          POST   PATCH /{id}   DELETE /{id}   POST /{id}/token   /revoke   (admin; §4.7)
GET    /api/v1/restore-runners/images   POST   DELETE /images/{id}
GET    /api/v1/backup/runs
GET    /api/v1/destinations             POST   PATCH   DELETE
GET    /api/v1/vaults                   POST /api/v1/vaults/{id}/configure  (root token in body, TLS only)
GET    /api/v1/vaults/{id}/secrets?q=&mount=&folder=&status=&changed_after=&changed_before=&sort=&order=&page=&per_page=  (paged, §11.2)
GET    /api/v1/vaults/{id}/secrets/{path}  (keys + versions + who wrote them; never values)   GET /api/v1/vaults/{id}/tree  (deprecated in v0.8)
POST   /api/v1/change-requests          GET  /api/v1/change-requests?mine=&waiting_for_me=
POST   /api/v1/change-requests/preflight  (the create body; checks only, nothing sealed or stored; 50 values, then 30/min per principal: 429, 503)
POST   /api/v1/change-requests/{id}/approve   /reject   /cancel
POST   /api/v1/restores                 GET  /api/v1/restores?mine=&waiting_for_me=&status=&run_id=   GET /{id}
POST   /api/v1/restores/check           POST /api/v1/restores/{id}/approve   /reject   /cancel
GET    /api/v1/audit/schedules          POST PATCH DELETE   POST /{id}/run
GET    /api/v1/audit/runs               GET /api/v1/findings?source=&status=&cluster=
GET    /api/v1/images                   GET /api/v1/images/{digest}
GET    /api/v1/registries               POST PATCH DELETE
GET    /api/v1/principals/search?q=     (Graph lookup)
GET    /api/v1/grants                   POST   DELETE /{id}
GET    /api/v1/notifications/channels   POST PATCH DELETE
GET    /api/v1/notifications/routes     PUT
GET    /api/v1/activity                 (restore_runner* rows: admin of scope all only)
GET    /api/v1/synthetic/overview       GET /api/v1/synthetic/runs   GET /{id}   POST /api/v1/synthetic/test-runs
GET    /api/v1/synthetic/scenarios      POST   GET /{id}   PUT   PATCH   DELETE   POST /{id}/run   POST /preview
GET    /api/v1/synthetic/allowlist      POST   DELETE /{id}   POST /check
GET    /api/v1/synthetic/credentials    POST   PUT /{id}   DELETE /{id}
POST   /api/v1/clusters/{id}/probe-token  (Install probe)   DELETE /api/v1/clusters/{id}/probe  (revoke the probe)
GET    /api/v1/reports/definitions  POST   GET /{id}   PUT /{id}  (report-admin or admin in scope; never deleted)
GET    /api/v1/reports/preview?definition=  (live data, not signed or archived; 2 at once per server, 30 s each: 429, 503)
GET    /api/v1/reports/runs   GET /{id}   POST /{id}/retry-archive
GET    /api/v1/reports/runs/{id}/view  (an archived report as HTML, from its verified archive only)   GET /{id}/pdf
GET    /api/v1/reports/delivery-options   POST /api/v1/reports/send-test  (to the caller only)
GET    /api/v1/settings/email   PUT   POST /test  (global admin; the password write-only)
GET    /api/v1/queues/clusters?q=&env=&health=   GET /{id}   (v0.9, §21: read, scoped; out of scope 404)
GET    /api/v1/queues/clusters/{id}/streams   /stream?account=&name=   /consumers   /connections (paged)   /accounts   /history  (3 snapshot reads at once per server: 503)
POST   /api/v1/queues/clusters/{id}/subject-lookup  {subject, account}  (read; literal subject; 10/min per user: 429)
GET    /api/v1/queues/workloads   (Settings › Queues: discovered NATS workloads and candidates, with the annotation to add)
GET    /api/v1/clouds/status   (v0.10: {azure: {connected}}; the navigation)
GET    /api/v1/clouds/azure/subscriptions?q=&env=&attention=   GET /{subscriptionId}   GET /{subscriptionId}/resources (paged)  (v0.10, §22: read, scoped by subscription labels; out of scope 404)
GET    /api/v1/clouds/azure/subscriptions/{subscriptionId}/findings?state=&severity=&source=&quick=&type=&q=  GET /{subscriptionId}/changes?kind=&days=&q=  (C2: read, paged)
PUT    DELETE   /api/v1/clouds/azure/subscriptions/{subscriptionId}/findings/{findingId}/acceptance  (C2: security-admin on the subscription)
GET    /api/v1/clouds/azure/subscriptions/{subscriptionId}/cost?view=&group=   GET /{subscriptionId}/cost-alerts  (C3: read)
PUT    DELETE   /api/v1/clouds/azure/subscriptions/{subscriptionId}/budget   PUT /{subscriptionId}/cost-alerts  (C3: operator on the subscription)
GET    PUT   DELETE   /api/v1/clouds/azure/connection   POST /check   PATCH /api/v1/clouds/azure/subscriptions/{subscriptionId}   GET PUT /api/v1/clouds/settings  (admin, scope all; the certificate write-only)
GET    /api/v1/metrics/overview   (v0.11, §23: Metrics home; read, scoped)   GET /api/v1/metrics/alerts?cluster=   GET /api/v1/metrics/firing
GET    /api/v1/metrics/dashboards   GET /{id}   GET /{id}/variables/{name}?cluster=&var-…=   GET /{id}/panels/{panel}?cluster=&from=&to=&var-…=
GET    /api/v1/metrics/instances?cluster=   PUT /api/v1/metrics/clusters/{id}/instance  (admin, scope all)
POST   /api/v1/metrics/explore/query   GET /api/v1/metrics/explore/labels   /label-values   /series   /history  (metrics.exploreRole; 30/min per user: 429)
GET    /api/v1/metrics/displays   POST   GET /{id}   PUT /{id}   DELETE /{id}   POST /{id}/pair {code}   /renew   /revoke  (operator: own; admin: all)
POST   /display/api/v1/pair   GET /display/api/v1/pair   GET /display/api/v1/me   /screens/{i}/panels/{p}   /firing  (the display token only, §23.8)
```
- The Queues operations are in `docs/openapi.yaml` under `x-planned-paths` until their routes exist (Q1 and Q3); alert thresholds (operate) and collection settings (admin) follow in Q4.
- The Clouds operations (v0.10) are in `docs/openapi.yaml` under `x-planned-paths` until their routes exist (C1); C2 and C3 add theirs there first.
- The Metrics operations (v0.11) are in `docs/openapi.yaml` under `x-planned-paths` until their routes exist (M1–M6); the display API, outside `/api/v1`, under `x-display-paths`.
- Backup jobs carry `restore_test` (the option, §10.4) and `last_restore_test` (the latest test, also after the option was turned off, with `cleanup_pending`).
- Authorization enforced in middleware + per-handler scope checks (cluster labels). 403 responses never leak object existence outside scope.

---

## 17. Olympos's own operability

- `/metrics` (Prometheus): agents online, tunnel count, backup run durations/results, backup copies per destination and result, scheduler lag, outbox backlog, CR counts; from v0.11 agent reconnects (`olympos_agent_reconnects_total`), probe runs by result (`olympos_probe_runs_total`) and Metrics' queries, refusals, cache hits and Explore rate-limit refusals (§23).
- `/healthz`, `/readyz`. Structured JSON logs (slog) with redaction.
- Every user action → `activity_log`.

---

## 18. Security checklist (CI should enforce where possible)

- [ ] Agent RBAC matches §4.2 exactly (golden-file test on rendered Helm templates).
- [ ] Queue monitor (v0.9, §21): an unknown `queue_id`, a pod of another workload, a candidate, a pod that is not running or whose IP another live pod holds, loopback and link-local addresses and ports 4222, 6222, 7422, 7222, 1883 and 8883 are refused before dialling; only `GET` on the 10 paths with the listed parameters passes, `auth`, `callback`, `user` and `mqtt_client` never do (allowlist tables and `FuzzQueueMonitor`); a response over 8 MiB fails; the proto has no NATS credential field (`TestProtoHasNoCredentialFields`).
- [ ] Queues stores no credential: a canary `/varz` and `/accountz` with user info in URLs and operator JWTs reaches neither the database nor a log (Q2 canary test); the pod address index is sent only while an annotated NATS workload exists.
- [ ] No code path sends a credential to the agent (review + test: agent proto has no credential fields).
- [ ] Tunnel open with unknown target_id is rejected (unit + e2e test).
- [ ] API proxy rejects non-GET and Secret paths (test).
- [ ] Token validation checks `tid`/`iss` (test with foreign-tenant token).
- [ ] Maker cannot approve own CR, admin included (test).
- [ ] Sealed values nulled after terminal state (test).
- [ ] No secret strings in logs (integration test with canaries).
- [ ] Images distroless, non-root, read-only FS; SBOM + cosign signature (signatures and attestations only while the repository is public, see `docs/spec-changes.md` F7).
- [ ] Root token never persisted (code review + grep test).
- [ ] Olympos Vault policy has no `read` on `<mount>/data/*` (e2e: reading a value with the Olympos token returns 403).
- [ ] No Blob credential or SAS appears in any agent message (proto review + test).
- [ ] Destination test refuses to save silently when the credential can delete (warning shown).
- [ ] `compressed` transfer mode always produces a visible finding.
- [ ] Probe isolation: the probe's ServiceAccount has no bindings and token automount is off (golden-file test); a probe identity is refused by `Control`, `Tunnel` and the agent's `RenewCert`, an agent identity by `ProbeGateway`; revoking the probe alone leaves the agent working.
- [ ] One bootstrap token enrolls exactly one agent and one probe; a replay fails.
- [ ] Allowlist matching by whole labels (exact, wildcard, suffix; `wrw.com.evil.io`, case, trailing dot, IDNA) and the always-denied addresses (tests); DNS rebinding: one resolution, the checked address dialled; a redirect to a host or address that is not allowed fails the step.
- [ ] A synthetic credential is never attached outside its bound hosts, after a redirect too; tainted values stay on the bound hosts; a canary credential never appears in the server's database, server, probe or agent logs, messages, excerpts or extracted values (unit tests and e2e `TestM9SyntheticMonitoring`); sealed credentials cannot be opened by another probe connection.
- [ ] An offline probe never yields a failed run; alerts send one message per open and resolve; test runs never alert (tests and e2e).
- [ ] Sign-in modes are exclusive: the other mode's routes answer 404, and grants of the other issuer never authorize (API tests with a seeded foreign-issuer admin).
- [ ] Local accounts: argon2id parameters and rehash, the password rules and the common list, the TOTP window and replay, single-use recovery codes and setup links (expiry, reissue, not in the access log), lockout and per-IP limits, unknown-user timing within 10 %, resets end sessions, last-admin and self-reset guards (`internal/localauth`, `internal/server/local_test.go`, `users_test.go`).
- [ ] No password, TOTP secret or code, recovery code or setup token in logs, activity or events (canary test); e2e `TestM11LocalAccounts`.
- [ ] Runtime detection off by default renders no runtime object; on, the agent gets only the runtime Role (golden files); Falco has no API token, no runtime socket, no port, only its four capabilities and read-only host mounts (`deploy/helm/runtime_test.go`); its image is pinned and its upstream signature verified (`scripts/falco-pin.sh verify` in the release).
- [ ] No agent wire field can carry a raw command line, an environment or Falco's output (`TestRuntimeProtoCarriesNoRawCommandLines`); the redaction table of the design passes (`TestRedactCmdline`); fields off the allowlist never leave the agent (`TestRuntimePipelineAllowlistAndRedaction`).
- [ ] An event maps only to a pod on the emitting node; a re-sent batch changes nothing (event ID); runtime alerts carry no command line (tests).
- [ ] Runtime exceptions need `security-admin` or `admin` on every cluster they match, never a guest; excepted events store nothing (tests).
- [ ] A report snapshot holds names and aggregate numbers only: canary secrets, credentials and command lines in every table the collector reads never reach the snapshot JSON, the HTML, the PDF, the email or the Slack post, nor do the fields no collector reads (`TestSnapshotFromRawTables`); a report's scope holds no other cluster's data: a cluster outside it with a canary in every table reaches none of them, not even after the definition was narrowed from all clusters (its "vs previous" figures included) or through another team's name for the same image (`TestSnapshotScope`, `TestSnapshotOutOfScope`); a scoped collection reads its clusters' metrics only (`TestCollectMemory`).
- [ ] The report PDF is rendered by Typst from the snapshot as data, never as Typst source: names with Typst markup and code print as they are (`TestPDFHostileNames`); the templates call no `eval` and read nothing but their data and logo (`TestPDFTemplatesAreClosed`); Typst reads no file outside its private directory, downloads nothing and is stopped at its time limit (`TestPDFSandbox`); the same snapshot gives the same PDF, and the HTML and the PDF carry the same numbers (`TestPDFDeterministic`, `TestPDFMatchesHTML`).
- [ ] An archived report is signed with `olympos-report-signing` and viewed from its archive only: a changed `report.json`, `report.pdf` or manifest, a wrong signature, another key or another run's archive is refused and shows nothing (`TestVerifyArchiveRefuses`, `TestArchiveAndView`), and so is a missing (deleted) object, whose delivery then fails, while storage or Key Vault that does not answer is a 503 (`TestArchiveMissingObjectNFS`, `TestArchiveMissingObjectS3`, `TestDeliveryArchiveMissingObject`); a view after the data changed shows the archived numbers (`TestArchiveAndView`); on S3 with Object Lock every archived object is locked for the `report` tier (`TestArchiveS3ObjectLock`).
- [ ] A `report-admin` scoped to `team=payments` cannot create, widen, preview or view a report over all clusters or outside `team=payments`, and its report holds no other cluster's data; when the owner's scope shrinks the next run fails with `report.scope_refused` and holds nothing (`TestReportAdminScope`); `report-admin` is never a guest's (`TestReportAdminGuest`); every route refuses a reader without the role and leaks no report outside the scope (`TestAuthzMatrix`).
- [ ] Report email is never sent in plain text: a server without STARTTLS is refused, a certificate that does not verify is refused, there is no skip (`TestSTARTTLSRequired`, `TestBadCertificateRefused`, `TestDeliveryRefusesPlainSMTP`); CR or LF in a recipient or a subject is refused before a connection (`TestHeaderInjectionRefused`); recipients outside the allowed domains are refused at save and at send (`TestDomainAllowlist`, `TestDefinitionDelivery`, `TestDeliveryDomainCheckedAtSend`); a 4xx is retried after 1, 5 and 15 minutes and a 5xx fails at once (`TestDeliveryRetries`, `TestDelivery5xxFailsAtOnce`); a reply the database would refuse is stored, and a recipient whose result cannot be stored is sent to at most four times (`TestOddReplies`, `TestDeliveryOddReplies`, `TestDeliveryResultNotStored`, `TestDeliveryHandlerAttemptLimit`); a slow delivery holds no transaction and delays no alert (`TestSlowHandlerDelaysNoAlert`, `TestDeliveryOutsideTransaction`); the email and the Slack post carry the archived, verified PDF, never a new rendering, and above the limit none (`TestDeliveryEmailAndSlack`, `TestDeliveryAttachmentLimit`).
- [ ] No secret, credential or command line in the report email (HTML, text, headers) or the Slack payload (`TestSnapshotFromRawTables`), and the SMTP password and the Slack token in no email, Slack payload, log, activity entry or outbox row; the SMTP password is stored envelope-encrypted and never shown (`TestDeliveryEmailAndSlack`, `TestEmailSettingsAPI`), and never sent to a host, port or CA it was not typed for (`TestEmailPasswordStaysWithServer`); Send test to me goes to the caller only (`TestDefinitionDelivery`), with the reply text for admins only; local users are listed to a `report-admin` over `all` only, and Slack posts go only to channels an admin marked (`TestDeliveryReviewAPI`).
- [ ] Clouds (§22): every Azure call goes through the one allowlisted transport of `internal/clouds/azure/arm`; a method, host, path, `api-version` or query parameter it does not list, any path segment starting with `list` (any case), an encoded or dotted path and a redirect are refused before anything is sent (`TestAllowlist`); every collector runs against a recording transport that fails on a call outside the allowlist; no other file in `internal/clouds` builds an HTTP client or transport (`TestNoOtherHTTPClient`)
- [ ] Clouds never uses the server's identity or a client secret: a client ID equal to the server's is refused, tokens are asked for the ARM scope only, and the token transport reaches only the Entra authority and the managed identity endpoint (tests); the certificate PEM is sealed and never returned
- [ ] The self-check: a write-capable role on a monitored subscription shows the banner and sends `cloud.self_write_access` once a day; `Reader`, `Security Reader` and `Cost Management Reader` alone do not (tests with recorded role definitions)
- [ ] A subscription outside the caller's scope answers 404 on every Clouds read route, and a grant on other cluster labels covers no subscription (tests)
- [ ] Clouds C4: a report holds no tag, finding title or remediation, acceptance reason, caller, change detail or resource property of any subscription, and nothing of a subscription out of its scope, unmonitored or gone, not even in "vs previous" or the trend (`TestSnapshotFromRawTables`, `TestCloudSnapshotFromRawTables`, `TestCloudSnapshotOutOfScope`); a `report-admin` scoped to cluster labels covers no subscription; the generic metrics load reads no `cloud.*` row (`TestCollectSkipsCloudRows`); template 4 snapshots render byte for byte (`TestRenderVersion4`)
- [ ] Clouds C3: cost is read only by the three allowlisted cost rows, a next page posts the same query (`TestDailyCost`); a budget's notifications are never kept (`TestByResourceForecastBudgets`); nothing for today, six months on the first run and no event then, each rule at most once a day, the Azure budget over the Olympos one, the Olympos budget and the rules need `operator`, unticking deletes the cost (`TestCost`); a 403 marks the cost forbidden and stores nothing (`TestCostForbidden`); Cost Management's own retry-after headers are waited out, a wait over the cap or past the deadline is not started (`TestCostManagementThrottleHeadersAreHonoured`, `TestThrottleAboveTheCapIsNotWaited`, `TestThrottlePastTheDeadlineStopsAtOnce`); a throttled backfill keeps its months and resumes, with no event until it is complete (`TestCostBackfillResumes`); a forecast Azure cannot make yet, or a failed forecast or budgets read, keeps the rest (`TestCostForecastNotEnoughData`, `TestCostForecastAndBudgetsFailureKeepTheCost`)
- [ ] Clouds C2: every Olympos rule fires on its positive fixture and not on its negative one (`TestRules`); the posture queries keep only the subscription's rows and decode only their positive lists, and the Activity Log reader keeps no claim, HTTP request or response body (`TestPostureReads`, `TestActivityLog`); duplicates across sources are one finding with every label, a failed source resolves nothing, a forbidden one is switched off, and the first run sends no event (`TestMerge`, `TestPosture`); accepting needs `security-admin` on the subscription, never a guest, at most 365 days (`TestCloudFindingAccept`, `TestFindingsAPI`); no risky change event names the caller (`TestRiskyChanges`)
- [ ] Prometheus tunnel (§23.3): an unknown `instance_id`, an instance of another cluster, an endpoint on the host network or at a loopback, link-local, unspecified or multicast address are refused before dialling; only `GET` and form `POST` (≤ 64 KiB) on the 9 paths with the listed parameters pass, and every refused path (`admin/*`, `federate`, `read`, `write`, `otlp/*`, `-/reload`, `-/quit`, `targets`, `status/config`, `status/flags`) with its encoded, doubled-slash, case and method-override variants is refused (allowlist tables and `FuzzPrometheusTunnel`); an answer over the cap resets the stream; the proto has no credential field
- [ ] Agent RBAC: the only Metrics rule is `list` and `watch` on `prometheuses` (golden files)
- [ ] The guard (§23.4): range, points, series, size, query length, timeout, per-cluster concurrency and the Explore rate each refuse with their reason, never a cut answer; a slow Prometheus in one cluster does not delay another; N identical panel requests within 15 s make one upstream query; a cached answer reaches no one outside its scope (tests)
- [ ] Dashboards: variable values are escaped and only placed inside quoted matchers (loader test); every built-in dashboard has goldens, with and without its metrics
- [ ] Explore: below `metrics.exploreRole` 403; every query, refused ones included, writes `metrics.explore.query` (tests)
- [ ] Displays (§23.8): a display credential gets 403 from **every** `/api/v1` route (router walk); a display reads only its playlist's panels in its scope (another dashboard, panel, cluster or variable: 403); a pairing code works once and not after 10 min; revoke, expiry, an address outside the allowlist and a creator without `operator` refuse the next request; `display.offline` once per spell (tests)

---

## 19. Milestones

1. **M1 — Skeleton:** repo, CI, Helm charts, Entra login (BFF), principals/grants, agent enrollment + mTLS, inventory, Dashboard incl. attention strip.
2. **M2 — Notifications + Backups:** outbox + Slack, destinations, tunnel, Postgres engine, wizard, scheduler, missed-run detection, dead man's switch.
3. **M3 — Vaults + Approvals:** configure (AppRole), browsing, change requests, maker/checker, drift detection, Vault/OpenBao snapshot backups.
4. **M4 — Audit:** API proxy, kubescape, polaris, diff, kube-bench exception.
5. **M5 — Security:** Kyverno, NetworkPolicy, image inventory, trivy, registries.
6. **M6 — ClickHouse backups, hardening, docs** (install, restore, break-glass, security model).

Each milestone ends with an e2e test on kind (agent + server + Postgres + Vault dev + Azurite for Blob/Key Vault fakes where possible).

---

## 20. Open questions — resolved (owner decisions, v0.1)

1. **Hosting:** Kubernetes (Helm) **and** a systemd service on Linux (§2.1, `docs/install-systemd.md`).
2. **Olympos DB:** PostgreSQL on the same server/namespace by default (bundled), external PostgreSQL optional; backed up by the built-in `olympos-self` job (§2.1).
3. **Restore UI:** v0.1 shows ready-to-copy restore commands per successful run; v0.2 adds a UI restore to a **new** target only, with maker/checker (§10.4).
4. **Intermittent links:** full resync on reconnect (state snapshots with a generation), no diff buffering; a bounded buffer only for result-bearing work (kube-bench results, report chunks).
5. **Approvers:** one approver in v0.1 (maker ≠ checker); TTL 72 h. Multiple approvers per path: later.

---

## 21. Queues (v0.9)

The design, its decisions and the field check of real NATS output are in `docs/design/queues-nats.md` ([#245](https://github.com/Warewave-Technology/olympos/issues/245)); the security contract in `docs/security-model.md` (*Queues: the NATS monitoring port*); golden responses in `internal/queues/nats/testdata/`. Built in milestones Q0–Q4. Nothing is read until a workload carries `olympos.io/queue: nats`.

### 21.1 What it is, and what it never does
- A top-level **Queues** panel (after Monitoring) shows NATS health, streams (KV buckets and object stores included), consumers, connections, subjects and accounts across clusters, with history, diagnoses and alerts. Kafka and RabbitMQ are shown as "later"; the code is written against a broker-neutral `QueueProvider` (`Cluster`, `Node`, `Destination`, `Reader`, `Client`) with NATS as the first implementation.
- **Read-only.** No purge, consumer delete, replay or publish.
- **Never a NATS client.** Olympos speaks only HTTP to the annotated monitoring port, refuses NATS's default client (4222), route (6222), leafnode (7422) and gateway (7222) ports and the default MQTT ports (1883, 8883), and holds no NATS credential. Its one source is each pod's HTTP monitoring port (default 8222), through the agent.
- **Never message contents.** Never usernames, NKEYs, JWTs, `authorized_user`, permissions or TLS peer certificates: `auth` is never requested. Client names and client IPs are shown.

### 21.2 Discovery (agent)
- A StatefulSet or Deployment annotated `olympos.io/queue: nats` is a NATS cluster, one server per pod; the expected server count is its `spec.replicas` (§5).
- **Candidates**: workloads with an image named `nats` (any registry, any tag) and a container port named `monitor` or numbered 8222, without the annotation. They are listed as *Not monitored* with the annotation to add, and never read.
- `QueueWorkloads` (full replacement) carries, per workload: namespace, kind, name, replicas, image name and tag, monitor port, display name, annotated or candidate, and its pods (name, ready, started). No labels, other annotations, environment or addresses.
- `PodAddresses` (full replacement): each pod IP with the pod's namespace, name and owner workload; pods on the host network, pods that ended and loopback or link-local addresses are left out. Sent **only while the cluster has an annotated NATS workload**, empty afterwards (the server then deletes what it held, and drops an index from a cluster where it holds no annotated workload). Used only to show which pod a client connection comes from.
- The server stores them in `queue_clusters`, `queue_candidates` and `queue_pod_addresses` (§8) and checks each annotated workload's `queue_id` against its own computation. *Settings › Queues* (`GET /queues/workloads`, read, scoped) lists the monitored workloads and the candidates, with *Show annotation*.

### 21.3 The monitor tunnel (agent)
- `OpenQueueMonitor{tunnel_id, queue_id, pod}` (§7). The agent refuses an unknown `queue_id`, a candidate, a pod that is not that workload's (its controller chain matched by name and UID), a pod on the host network, a pod that is not in phase `Running`, a pod without an IP or whose IP another pod that has not ended holds, loopback, link-local, unspecified and multicast addresses, and ports 4222, 6222, 7422, 7222, 1883 and 8883 even when the annotation names one. It checks again on every request in the tunnel. The pods it reports for a workload leave out the ones that ended.
- The agent terminates HTTP/1.1 per tunnel and forwards only `GET` on `/varz /connz /routez /gatewayz /leafz /subsz /accountz /accstatz /jsz /healthz` with the query parameters of the allowlist in `docs/security-model.md`, each at most once and of a fixed shape. Never `auth`, `callback`, `user` or `mqtt_client`. A response over **8 MiB** fails, each request has **10 s**, no redirect is followed, and the status and body go back as data, with no header of the pod's (`Content-Type` `application/json`, or `text/plain` for NATS's error text); the agent's own refusals and failures carry `X-Olympos-Queue-Monitor`.
- A monitor tunnel counts against the agent's tunnel limit (§7); at most 2 are open per cluster at once (the agent refuses a third, and so does `Gateway.DialQueueMonitor`).
- Tests: allowlist tables and `FuzzQueueMonitor` (paths, encodings, methods, headers, parameters, ports).

### 21.4 Collection and storage (server)
- A leader job (`schedule.LockQueuesCollector`) collects each NATS cluster every **30 s** with a per-cluster jitter; admins set 15 s – 5 min in *Settings › Queues* (the settings row `queues_collection`, over the config file's `queues.interval`, which stays the default). Each collection reads:
  - `/varz`, `/routez`, `/gatewayz`, `/leafz` and `/healthz` from every pod;
  - `/jsz?accounts=true&streams=true&consumers=true&config=true` from every pod: each stream from its leader, each consumer from its leader, and the meta cluster from the meta leader (`meta_cluster.leader`);
  - `/accountz`, then `/connz?acc=<account>&subs=detail&limit=256&offset=…` per account, paged, from every pod;
  - `/connz?state=closed&sort=stop&limit=64` from a pod whose `/varz` counts slow consumers (Q4); only the connections it closed as a slow consumer are kept, at most 64 per pod.
- An account that `/accstatz` shows without connections on a pod is not paged there. A pod's reads share one monitor tunnel, at most 2 pods of a cluster are read at once, each request has 12 s on the server's side (the agent's 10 s, and 8 MiB), and a collection 90 s. A tunnel refused as one over the limit of 2 is tried again for a few seconds: a tunnel the collection just closed is counted until the agent's end of it has gone. A pod whose first read failed after 5 s or more did not answer: until a first read of it is answered again, it is read on its Kubernetes cluster's stall lane, one such pod at a time, with 5 s for its first answer, and it waits at most 10 s for the lane before it is left unread that time (the one tried longest ago goes first), so such pods hold at most one of the 2 tunnels and cannot delay the other workloads of the Kubernetes cluster (#285). When the agent cannot read a pod's full `/jsz` (an answer over 8 MiB), it is read again one account at a time (`acc=`).
- Each stream and consumer is taken from the server that says it leads it. During a leader change, the leader most servers name wins, then the newest answer; when the leader did not answer, a follower's entry stands in, marked as not from the leader. The meta leader is chosen the same way.
- A pod that does not answer makes the cluster *Degraded*, and so does a server whose `/healthz` is not `ok` or fewer servers than the workload's replicas; what the other pods answered is still stored. No pod answering makes it *Down*.
- **Limits** (security review v0.9, finding 1): one collection keeps at most `queues.maxStreams` (5,000), `queues.maxConsumers` (20,000), `queues.maxAccounts` (500) and `queues.maxConnections` (10,000) of a NATS cluster; it reads at most 64 MiB of answers per pod and 256 MiB per collection (`/varz` and `/healthz` are always read and not counted), and holds at most 112 MiB once decoded per collection and 256 MiB for all the collections under way on one server, of which each collection may always hold 16 MiB whatever the others hold (the other 128 MiB are shared, first come, first served); the snapshot it stores is at most 32 MiB as JSON. A stream or consumer missing from a snapshot whose cut may have left it out keeps its findings (§21.5): each cut says what it may have left out (streams and their consumers, consumers, or connections only; every account or some), so a cut of connections keeps none. The accounts past `queues.maxAccounts` leave out their connections, and their streams and consumers only where a server read `/jsz` one account at a time; a cut for account names the agent does not ask about names them as the snapshot's streams carry them, and is of every account past 100 such names. Streams and consumers are decoded one at a time within the limits, every other list up to a fixed bound. What is over is left out, and the finding *Partly collected* (`collection_truncated`, §21.5, no alert) says what. A read that a server which answers could not deliver (an account's `/jsz` over the agent's 8 MiB cap even per account, a `/connz` or `/accountz` that failed, an account whose name the agent does not ask about) leaves out what it would have listed and cuts the snapshot the same way, naming the server, the account and why; the server's row says *not all read*. The collector applies the limits to every snapshot again before storing it. A panic in one cluster's collection is recorded as a failed collection (`error`), and the leader goes on.
- The parsers keep a positive list of fields per path. The `/varz` and `/accountz` fields that hold or may hold credentials or identity material are never stored (`docs/security-model.md`).
- Kept: the latest snapshot per cluster; samples of servers (CPU, memory, connections, messages and bytes in and out, slow consumers), streams (messages, bytes, first and last sequence) and consumers (pending, ack pending, redelivered, waiting pulls, last delivery, last ack) for **14 days**; hourly values for **90 days** (`queues.sampleRetention`, `queues.hourlyRetention`; admins change them in *Settings › Queues*: full detail 1 – 30 days, hourly values at least as long and at most 400). Connections are kept as the latest snapshot only. The snapshot is stored as `json`, each part in its own column, which PostgreSQL checks but does not parse into a tree as it does `jsonb`; one snapshot is written at a time per server, and a database connection that wrote or read a snapshot of 1 MiB or more is closed after, so that its backend gives its memory back (v0.9.0-rc.6 lab test: the bundled PostgreSQL was OOM-killed). Tables (§8): `queue_clusters`, `queue_candidates` and `queue_pod_addresses` (Q1); `queue_snapshots`, `queue_collection_state`, daily-partitioned sample tables, hourly tables (Q2); `queue_alerts` (Q4).
- A leader job (`schedule.LockQueuesMaintenance`, every 10 min) rolls the finished hours up, creates the partitions of today and the next two days, rolls up and drops each day past the sample retention, and deletes hourly rows, streams and consumers past the hourly retention.
- Every attempt updates `queue_collection_state`: an attempt in which no server answered (the agent offline included, with its own `error_kind`) adds one to `failures`, an attempt in which one did resets it. `unanswered` counts only the attempts that reached the agent (one while the agent is offline neither counts nor resets it); `queue.collection_failed` fires at 3 of these. When every collection slot is busy, the clusters due longest start first; one whose collection has not started for two intervals and the collection's 90 s is *Unknown* on the read API, with `collection_error` `late` (nothing is stored for it). The collector writes when each collection starts (`queue_clusters.collection_started_at`), and lateness counts from the later of that and the last stored attempt, so a collection still running counts (finding 36). While clusters have waited an interval or more for a slot, the server logs one line at most once a minute, with how many wait and the longest wait (finding 38). One snapshot is written at a time per server, but the stream and consumer samples are written after the write slot is given back.
- The collector runs on the leader, and a monitor tunnel opens only on the server replica the agent is connected to: with `experimental.multiReplica`, a cluster whose agent is connected to another replica counts as `agent_offline`.
- The environment of a NATS cluster is its Kubernetes cluster's, from `environment.Classify` (the `env` label), as for Vaults.

### 21.5 Diagnoses and alerts
- Deterministic rules (`internal/queues/diagnose.go`), each with positive and negative fixtures: consumer stuck on acks, consumer lag growing, consumer inactive, redelivery storm, stream near a limit (with the oldest messages dropped in the hour under `discard old`), replica behind or no quorum (and the R1 streams of a cluster of several servers, flagged once), slow consumer (the clients named from the connections the server closed as slow consumers), server or route down (routes counted by distinct peer; a restart within a day as information), JetStream storage high, version skew, collection failed, and partly collected (what a collection left out to stay within its limits, §21.4; no alert). They run after every collection that reached the agent, from what it stored (`queue_findings`), and show in the cluster's *Needs attention*, the overview's *Attention* column, the streams' *Attention* column and the consumers' *State* (OK, Stuck on acks, Redelivery storm, Lag growing, Inactive). Each finding is one line with names and numbers and links to what it is about. What a collection cannot judge (no server answered; a consumer or stream missing from a degraded cluster or from a snapshot whose cut may have left it out, or read from a follower; a consumer whose samples do not cover a rule's window, after a gap; the routes of a server whose `/routez` was not read) keeps its finding; while the agent is offline nothing is evaluated.
- Alerts (`queue_alerts`, on the model of `synthetic_alerts`): an active finding of a rule with an alert opens one firing row per cluster, alert and object, written to the outbox in the same transaction with an idempotency key; the row resolves, with its resolved event, when the finding goes, when the alert is turned off, or when the workload is no longer monitored (checked every 10 minutes). The alerts and their defaults, as in `settings-queues.html`: consumer lag growing (15 min, above 1,000 pending), stuck on acks (5 min at max), stream near a limit (90 %), slow consumer (resolves after 15 min without one), server down (2 min), route down (2 min), replica behind (5 min), JetStream storage high (85 %), collection failed (3 collections). Operators with scope all change the defaults and their channels in *Settings › Queues* (`queue_alert_rules` without a cluster; the channels are the routes of the alert and its resolved event); operators on a cluster override them on its *Alerts* tab, with an optional channel of its own. The *Alerts* tab lists the open alerts, the settings on the cluster and the last 50 resolved. Messages (their title and every field) carry names and numbers only, never a client IP; the slow-consumer finding names a client's IP in its detail, on the page only.

### 21.6 Screens and the read API (Q3)
- **Queues** in the navigation, after Monitoring (`docs/queues.md`). The overview has the broker tabs (NATS; Kafka and RabbitMQ disabled, *later*), KPIs and the NATS clusters (`GET /queues/clusters`, filters `q`, `env`, `health`). A cluster (`/queues/{id}`) has the tabs Overview (KPIs, servers per pod, *Needs attention* (§21.5), the JetStream card), Streams, Consumers, Connections, Subjects, Accounts and Alerts (§21.5); the stream page (`?tab=streams&stream=&account=`) charts a consumer's pending and ack pending (a hand-written SVG chart, no chart library) with markers for ack pending at its maximum, the stream's leader changes and server restarts.
- Every page reads only what the collector stored (`queue_snapshots`, `queue_collection_state`, the sample and hourly tables, `queue_pod_addresses`); none asks NATS but the subject lookup. Each reads only the parts of the snapshot it shows (its columns, sent as stored), decodes its lists one element at a time and holds only what it shows (the consumers without their filter subjects, a stream's consumers kept compactly and written one at a time, the subjects as compact keys of which only the page's rows are built), and at most **3 requests read stored snapshots at once per server process**: a request that waits more than 5 s for one gets 503 with `Retry-After`, and the screens say the server is busy and try again. A request, the subject lookup's included, holds its slot until its answer is written, at most 30 s. Health is `unknown` before the first collection, when the agent is offline and when the monitor port is not read.
- Endpoints (`docs/openapi.yaml` › queues): `GET /queues/clusters`, `/queues/clusters/{id}`, `…/streams`, `…/stream?account=&name=`, `…/consumers`, `…/connections` and `…/subjects` (filtered, sorted and paged on the server; `page` 1 to 1,000,000, else 422), `…/accounts`, `…/history` and `POST …/subject-lookup`. A series (`…/history?kind=server|stream|consumer&from=&to=`) has about 240 buckets with the highest value of each, from the samples when the range starts within `queues.sampleRetention`, else from the hourly values; `from` older than `queues.hourlyRetention` is 422.
- A client IP is matched to `queue_pod_addresses` of the same Kubernetes cluster: no match shows *— (not a pod in this cluster)*. Pull consumers show waiting pull requests, push consumers their bound clients; connections have no ack-pending column (`docs/design/queues-nats.md`, Changes 1–2).
- Every Queues page has the refresh control with *Auto: 30 s* by default (§15); the cluster pages also have the chart's time range (1 h – 90 d) in the URL. Tables keep filters, sort and paging in the URL.

### 21.7 Access
- Read: `viewer` and up, scoped by cluster labels; a NATS cluster outside the caller's scope answers 404.
- *Who receives a subject?*: `viewer` and up; a literal subject (no `*` or `>`) and an account; asks `/subsz?subs=true&test=<subject>&acc=<account>` of every pod; at most **10 lookups a minute per user** (429 with `Retry-After`). Lookups hold at most one of a cluster's two monitor tunnels at once, so a collection always has one.
- Every Queues route needs `read` on some scope (`RequireAny`), as `/notifications/*` does; each handler then checks its own scope and role.
- Default alerts and their channels: `operator` with scope all (the channels are notification routes, which are global). A cluster's overrides: `operator` on the cluster. Collection interval and retentions: `admin` with scope all. Each change is in the activity log (`queue.alert_default.updated`, `queue.alert_override.set`, `queue.alert_override.removed`, `queue.collection.updated`). No change to roles or `internal/authz`.

## 22. Clouds: Azure (v0.10)

The design and its six mockups are in `docs/design/clouds-azure.md` ([#204](https://github.com/Warewave-Technology/olympos/issues/204)), with the owner's decisions of 2026-12-12 and what changed after approval in its *Changes after approval*; the security contract is in `docs/security-model.md` (*Clouds: the outbound Azure identity*). Built in milestones C0–C4: C1 the connection, the collector, the inventory and AKS; C2 posture (Olympos rules, Defender, Policy, Advisor, risky changes); C3 cost; C4 reports. Nothing is collected, stored or sent until an admin connects Azure in *Settings › Clouds*.

### 22.1 What it is, and what it never does
- A top-level **Clouds** panel (after Queues in the navigation; readers see it once an admin has connected Azure, admins with scope `all` always, to connect it) shows, **per Azure subscription**, what exists, what is exposed, how the posture looks and what it costs. Azure first; AWS and GCP are shown as *later*, and the code is written against a provider-neutral `CloudProvider` (inventory, findings, cost).
- **Read-only, always.** Olympos never writes to Azure and offers no remediation. No agent is involved: a collector in the server reads Azure Resource Manager (ARM), Azure Resource Graph (ARG), the Activity Log and Cost Management.
- **One HTTP client, one allowlist** (§22.3). It never calls an action: no `list*` action (`listKeys`, `listSecrets`, `listCredentials`, `listConnectionStrings`, …) and no `POST` but the three read endpoints of ARG and Cost Management. Keys, secrets and connection strings are never read, so none can be stored or sent.
- **Its own identity, never the server's** (owner decision 1). No Microsoft Graph and no admin consent: only Azure RBAC roles on subscriptions or management groups. Role assignments show object IDs and principal types, never names.

### 22.2 The connection (C1)
- One Azure connection per install, to one tenant (`cloud_connections`, §8). An admin chooses one identity:
  - **Managed identity**, user-assigned, by its client ID. A system-assigned identity is not offered, and a client ID equal to one of the server's own (`keyVault.managedIdentityClientID` or `AZURE_CLIENT_ID`, the identity of Key Vault, Blob and Graph, or `entra.clientID`, the sign-in app) is refused (422), for every identity type: Clouds never uses the server's identity.
  - **Service principal with a certificate**: tenant ID, client ID and a PEM holding the certificate and its unencrypted RSA private key (PKCS #8 or PKCS #1; Entra signs client assertions with RSA only). The PEM is write-only, sealed with the envelope (AAD `cloud_connections:<id>:certificate`) and never returned; the API shows its thumbprint and expiry.
  - **Workload identity federation**: tenant ID, client ID and the path of the projected service account token (default `/var/run/secrets/azure/tokens/azure-identity-token`), read at each token request.
  - **No client secret** path exists in the UI, the API or the configuration.
- Tokens are asked for one scope only, `https://management.azure.com/.default`. The connection stores the identity's object ID from the token's `oid` claim (no Graph call); it is shown, and used by the self-check.
- Saving the connection runs the **connection check** at once (§22.4). Removing it stops every Clouds job and deletes every `cloud_*` row and the cost rows of `metrics_daily` (`DELETE`, admin, confirmed by typing the tenant ID).

### 22.3 The ARM client and its allowlist (C1)
- Every Azure call goes through `internal/clouds/azure/arm`: an azcore pipeline whose transport is the **allowlist**, and the client's own retry loop (below). A request that the allowlist does not name returns an error before a byte leaves the process. No other package and no other file in `internal/clouds` builds an HTTP client or transport (a source check enforces it).
- **Host:** `https://management.azure.com` only (port 443, no user info). Azure China and Azure Government are not supported in v0.10.
- **Calls:** a positive list of method, path pattern, the fixed `api-version` of that pattern and the query parameters it may carry (each at most once, with a fixed shape). Paths are matched without case, as ARM does, after a check that the path carries no percent-encoding, no empty, `.` or `..` segment and no trailing slash. Any path segment that starts with `list`, of any case, is refused whatever the method and whatever pattern matches. `POST` is allowed only to `/providers/Microsoft.ResourceGraph/resources` and to `{subscription}/providers/Microsoft.CostManagement/query` and `…/forecast`; the body of a `GET` is empty. The table, per milestone, is in `docs/security-model.md`.
- **Redirects** are never followed (the transport is a round tripper, not a client). `nextLink` and `$skipToken` pages go through the same check.
- **Throttling:** a `408`, `429`, `500`, `502`, `503` or `504` answer, or a transport error, is tried again at most 3 times, after the longest wait the answer asks for: `Retry-After`, `retry-after-ms`, `x-ms-retry-after-ms`, or any `x-ms-ratelimit-…-retry-after` (Cost Management sends `x-ms-ratelimit-microsoft.costmanagement-clienttype-retry-after` and `…-entity-retry-after`, in seconds, and no `Retry-After`); without one, an exponential delay. A wait over **90 s**, or past the run's deadline, is not started: the call fails, and the run keeps what it stored and continues next time. ARG's `x-ms-user-quota-remaining: 0` waits for `x-ms-user-quota-resets-after`. Each try has **60 s**; a response body over **16 MiB** fails.
- **Tokens** go through azidentity only. Its HTTP client has its own allowlist: the Entra authority host `login.microsoftonline.com` (token, instance and OpenID discovery) and, for a managed identity, the endpoint the host provides (IMDS `169.254.169.254`, or `IDENTITY_ENDPOINT`). Nothing else.

### 22.4 Subscriptions, roles and the self-check (C1)
- The **connection check** runs on save, on *Check again*, and every **24 h** (`schedule.LockCloudsCheck`). It lists every subscription the identity can read (`GET /subscriptions`), with its name, state and tags, into `cloud_subscriptions`. A new subscription is monitored by default; an admin unticks one to stop collecting it, and an unticked subscription keeps no data (its resources, runs, findings, changes and cost are deleted at once). A subscription no longer listed is marked *gone* and its data deleted after 90 days.
- **Environment:** the subscription tag `env` (tag names are matched without case, as Azure does), mapped by `environment.Classify` as the cluster label in Vaults v2: no tag counts as production.
- **Role matrix:** the identity's role assignments on each subscription (`roleAssignments?$filter=assignedTo('<object id>')`, at, above and below the subscription) and their definitions. *Settings › Clouds* shows, per subscription, whether `Reader`, `Security Reader` and `Cost Management Reader` are assigned. A part is switched off for a subscription when its reads are refused (403), with the reason and the role to assign; Olympos rules need only `Reader` and always run with it.
- **Self-check:** an assigned role is **write-capable** when it is not one of the three roles above and any of its `actions` or `dataActions` (not removed by its `notActions` or `notDataActions`) is not a read (`*`, `*/write`, `*/delete`, `*/action`, a provider wildcard such as `Microsoft.Support/*`, …), such as `Owner`, `Contributor` or `User Access Administrator`. A write-capable role on any monitored subscription (or above it) shows a banner on every Clouds page and in *Settings › Clouds*, naming the role, its scope and the first actions, and sends `cloud.self_write_access` (at most once a day per connection); from C2 it is also a high cloud finding. Collection goes on: the guarantee of §22.3 does not depend on the roles.

### 22.5 Inventory and AKS (C1)
- A leader job (`schedule.LockCloudsInventory`) reads each monitored subscription every **15 minutes** (admins set 5 min – 24 h in *Settings › Clouds*, the settings row `clouds_collection` over the config file's `clouds.inventoryInterval`), at most **4 subscriptions at once**, through ARG `resources`, 1,000 rows a page. Each resource keeps its ID, type, name, resource group, location, kind, SKU name and tags; AKS clusters also keep a positive list of properties (versions, node resource group, node pools with their count, mode, VM size and OS, private cluster, authorized IP ranges count, Azure RBAC, local accounts, network policy, upgrade channel). Nothing else is decoded or stored.
- **Limits:** at most `clouds.maxResources` (**50,000**, settable up to 200,000) resources per subscription and 10 minutes per run. A run that is cut or fails part-way stores what it read, marks the subscription *Partly collected* and removes nothing: a resource is marked deleted only by a run that read the whole subscription.
- **History** (`cloud_inventory_runs`): each run stores its counts by type and how many resources it added, changed and removed, not a copy of the inventory; `cloud_resources` keeps first seen, last seen and deleted. Runs and deleted resources are kept **90 days** (`clouds.inventoryRetention`), purged by `schedule.LockCloudsMaintenance`.
- Three runs in a row that fail for a subscription send `cloud.collection_failed`; the next good run sends nothing (no resolved event).
- **AKS matching:** an AKS cluster is *in Olympos* when an enrolled cluster has a node whose `providerID` (§4, `azure:///subscriptions/<sub>/resourceGroups/<rg>/…`) names the same subscription and, as its resource group, the AKS cluster's node resource group (matched without case). No agent or protocol change. Shown per AKS cluster: the version and whether its minor version is past the end of support (from `Microsoft.ContainerService/locations/<location>/kubernetesVersions`, read once a day per location), node pools and nodes, API server public or private, Azure RBAC and local accounts, and the Olympos cluster or *Not in Olympos* with *Add cluster* (the existing dialog).

### 22.6 Posture, cost and reports (C2–C4)
- **C2 posture:** a leader job (`schedule.LockCloudsPosture`) reads each monitored subscription every **1 h** (`clouds.postureInterval`, 15 min – 24 h, settable in *Settings › Clouds*), 4 at once, 10 minutes each, from four sources:
  - **Olympos rules** (31, `azure.<area>.<name>`, listed in `docs/clouds.md` with their severity; each with a positive and a negative fixture) on ARG `resources` and `authorizationresources`, whose queries project a positive list of properties per type, on the AKS clusters of the inventory and on the self-check's write-capable roles (`azure.clouds.identity_can_write`, high). Exposure rules mark their findings *exposed*. Checks that need data ARG does not return (SQL and PostgreSQL firewall rules, blob soft delete, diagnostic settings, classic administrators) are not in v0.10.
  - **Defender for Cloud:** ARG `securityresources` (unhealthy assessments with Defender's severity, the secure score) and `GET …/Microsoft.Security/pricings` (plans).
  - **Azure Policy:** ARG `policyresources`, non-compliant states (*medium*).
  - **Advisor:** ARG `advisorresources`, the *Security* category (its impact as the severity).
- **Findings** (`cloud_findings`, §8): one per subscription, resource and rule. A Defender assessment or a policy state whose built-in policy definition an Olympos rule checks too joins that rule's finding (a fixed map of built-in definition IDs); others are `defender:<key>`, `policy:<definition>` or `advisor:<type>`. `sources` lists every source that reported it. A finding no source reports any more is resolved, but only by the sources read whole: a failed or cut source keeps its findings; a source the identity may not read (403) is switched off and its findings are resolved. A resolved finding that comes back is new again. At most 20,000 findings per subscription and run; a run cut there resolves nothing. Each source's state (`ok`, `forbidden`, `failed`, `partial`) is shown on the subscription.
- **Accepting** a finding: a reason (3–500 characters) and an end date at most 365 days ahead, by `security-admin` (or `admin`) on the subscription, never a guest (owner decision 2). While accepted it counts in no total and sends no event; it is open again when the date passes. When the finding resolves its acceptance ends, so a finding that comes back is new and not accepted. In the activity log (the end on a resolve by the system).
- **Risky changes** (`cloud_changes`, §8): a leader job (`schedule.LockCloudsChanges`) reads every **15 min** (`clouds.changesInterval`, 5 min – 24 h) the Activity Log (succeeded NSG and rule writes and deletes, role assignment writes and deletes, resource lock and diagnostic setting deletes, Key Vault access policy writes) and ARG `resourcechanges` (public network access enabled, anonymous blob access allowed, a firewall's default action set to Allow), from the last window's end minus 30 min (the first run: the last 24 h), each once; kept 90 days. The caller is stored for the UI only. A run reads at most 20,000 Activity Log events a pass, and when a pass stops there, reads the part of the window it did not reach in another pass (the events come oldest or newest first), at most 5 passes; and at most 20,000 resource changes. A run that stops at a limit is `partial`, says which interval it did not read, and ends its window where it read every event from the window's start (never earlier than the last window's end), so the next run reads the rest.
- **Events:** the first posture run and the first changes run of a subscription are baselines and send nothing. After that a new finding sends `cloud.aks_unmanaged` (an AKS cluster not in Olympos), else `cloud.exposure_new` (exposed), else `cloud.finding_new` (high); each new risky change sends `cloud.risky_change`; at most 20 events per subscription and run. Three failed posture runs in a row send `cloud.collection_failed`. No event names a caller.
- **C3 cost:** a leader job (`schedule.LockCloudsCost`) reads each monitored subscription every **6 h** (`clouds.costInterval`, 1 h – 24 h), 4 at once, 10 minutes each:
  - Cost Management `query`: the daily cost by service and resource group, actual and amortized, into `metrics_daily` (`cluster_id` NULL, `cloud.cost.actual` and `cloud.cost.amortized`, dims `subscription`, `service`, `resource_group` lower-case; 25 months, the reports rollup's retention). Every run reads the current month, and the month before until the 5th (late corrections); until six months are stored (the **backfill**), it then reads the months before, newest first, from the oldest month stored (`cost_backfill_from`), so a run that Cost Management throttles or that runs out of time keeps what it stored and the next one continues there. Such a run is `partial` and is due again after 15 minutes; `cost_backfilled` is set when the six months are in. Always up to yesterday (UTC): cost data lags Azure by 8–24 h, so the screens say up to which day and never show today. A month's rows are replaced, so a correction is taken. And the month's cost by resource (`cloud_resource_costs`).
  - Cost Management `forecast`: the daily actual-cost forecast of the rest of the month. When Azure cannot forecast yet (`424`, too little cost history), there is no forecast and the Cost tab says why; it is not a failure.
  - Consumption `budgets`: the monthly cost budgets on the subscription that cover today; with several, the smallest. Its notifications are never read. Without one, the **Olympos budget** (`cloud_budgets`) set by an `operator` on the subscription's Cost tab; an Azure budget wins.
  - Only the current month's daily cost decides whether a run fails: a 403 there marks the subscription's cost *forbidden* (Cost Management Reader missing) and stores nothing, and three failed runs in a row send `cloud.collection_failed`. When the cost by resource, the forecast or the budgets cannot be read, the rest is stored, they keep their last values, and the run is `partial` and says what is missing.
- **Cost alert rules** (`cloud_cost_alert_rules`, set by an `operator`; defaults without a row), checked after each run once the backfill is complete: *budget* (thresholds, default 80 and 100 %: `cost.budget_threshold`, once a month per threshold, the highest reached), *forecast* above the budget (`cost.forecast_over_budget`), *daily spike* (a service's last day above *k* × its median of the 14 days before, a missing day counting 0, and at least *n* more; default 1.5 and 100: `cost.daily_spike`), *new costly resource* (first seen in the last *N* days, its cost projected to more than *X* a month; default 7 days and 500: `cost.new_costly_resource`), *idle resource* (an open, unaccepted hygiene finding first seen in the last 24 h whose monthly cost is above *Y*; default 50: `cost.idle_resource`). At most one event per rule and subscription a day; amounts in the subscription's currency.
- **C4 reports** (snapshot schema 5, templates 5, `docs/reports.md` › Cloud cost and posture): a report's scope covers a subscription when its selector matches the subscription's labels (§22.8); containment for `report-admin` is unchanged. Only the executive summary and the new type `cloud` read Clouds, for the subscriptions in scope only, and only names and numbers: never a finding's title or remediation, a change's caller, a tag or a property.
  - **Executive summary:** the *Cloud* area (Act when a subscription's month forecast is above `cloud_forecast_act_pct`, default 100 %, of its budget; Watch above `cloud_forecast_watch_pct`, 90 %, with at least `cloud_exposed_prod_watch`, 1, exposed resource in production subscriptions, or a high finding open more than 30 days) and a *Cloud* page; top actions `CL1`–`CL5` go to the process owner. Neither appears without a subscription in scope.
  - **Cloud cost & posture** (`cloud`, monthly by default): a *Cloud cost* page (the period's cost against the period before and its six-period trend, forecast and budget per subscription, top five services by increase) and a *Cloud posture* page (per subscription the secure score, Defender coverage, high findings open and over 30 days, findings opened and resolved in the period, exposed resources, AKS not in Olympos, risky changes; idle and orphaned resources with their monthly cost). Signed and archived like the others.
  - Amounts need one currency: with several in scope only per-subscription amounts are shown. A period without cost data is *no data*. Cost is the period's actual cost; forecast, budget, secure score, Defender plans and idle cost are as of the day the report is made; findings as at the period's end. A template 4 report keeps its pages; the first schema-5 report works out its previous period's cloud figures again. Migration 00057 adds the type.

### 22.7 Screens and the read API
- **C1:** the overview (provider tabs, KPIs, the subscriptions table: name and short ID, environment, AKS in and not in Olympos, resources, roles, last collection; filters `q`, environment and attention; sort and paging in the URL), a subscription's *Overview* (resources by type and region, the AKS clusters) and *Inventory* (filtered, sorted and paged on the server) tabs, and *Settings › Clouds* (admins). Cost comes with C3.
- **C2:** the overview gains the secure score, findings by severity and exposed resources per subscription, and the KPIs exposed and high findings; a subscription's *Overview* the secure score, findings, exposed resources, risky changes of 7 days, Defender plans and each source's state; the *Security* tab (findings filtered by severity, source, resource type and state, quick filters exposed, new this week, RBAC and accepted; accept and remove acceptance) and the *Changes* tab (risky changes with who made them, filtered by kind and days); *Settings › Clouds* the posture and changes intervals.
- **C3:** the overview gains each subscription's cost this month against the same days of the month before, its forecast and budget, the attention *Forecast over budget*, and cost KPIs when the subscriptions share a currency; a subscription's *Overview* a cost card; the *Cost* tab (KPIs, the month's daily chart with actual, forecast, the daily budget pace and spikes, *Actual*/*Amortized*, the cost by service, resource group or AKS cluster, idle and orphaned resources with their monthly cost, the Olympos budget and the cost alert rules); *Settings › Clouds* the cost interval. Every page has the refresh control (§15); lists are data tables with their state in the URL.
- Endpoints (`docs/openapi.yaml` › clouds; planned operations sit under `x-planned-paths` until their route lands): `GET /clouds/status` (whether Azure is connected: the navigation shows Clouds to readers only then, and to admins with scope all always), `GET /clouds/azure/subscriptions`, `GET /clouds/azure/subscriptions/{subscriptionId}`, `GET …/resources`; admin: `GET`, `PUT` and `DELETE /clouds/azure/connection`, `POST /clouds/azure/connection/check`, `PATCH /clouds/azure/subscriptions/{subscriptionId}` (monitored), `GET` and `PUT /clouds/settings`; C2: `GET …/{subscriptionId}/findings`, `PUT` and `DELETE …/findings/{findingId}/acceptance` (security-admin), `GET …/{subscriptionId}/changes`; C3: `GET …/{subscriptionId}/cost`, `PUT` and `DELETE …/{subscriptionId}/budget`, `GET` and `PUT …/{subscriptionId}/cost-alerts` (writes: operator). Every page reads only what the collector stored; none calls Azure.

### 22.8 Access
- A subscription carries the labels `{olympos.io/subscription: <subscription ID>, env: <its env tag>}` (the `env` label only when the tag is set; the tag's name matched without case, its value trimmed and lower-cased with `production` written `prod` and `stg` written `staging`, as the environment badge reads them, so `Env: Production` gives `env=prod`), and a grant's scope is matched against them as against a cluster's labels: `all`, `env=prod` and `olympos.io/subscription=<id>` work, and a scope of other cluster labels covers no subscription. A grant scoped `env=prod` covers the prod subscriptions after the upgrade (owner decision 3). A subscription outside the caller's scope answers 404.
- Read: `viewer` and up on the subscription. Every Clouds route needs `read` on some scope (`RequireAny`), and each handler checks its own scope and role.
- Connect, disconnect, choose subscriptions and intervals: `admin` with scope all. Accept findings (C2): `security-admin` (or `admin`) on the subscription, never a guest. Olympos budgets and cost alert rules (C3): `operator` on the subscription. Each change is in the activity log (`cloud.connection.updated`, `cloud.connection.removed`, `cloud.subscription.updated`, `cloud.settings.updated`, and from C2 `cloud.finding.accepted`, `cloud.finding.acceptance_removed`).

## 23. Metrics: each cluster's Prometheus, read-only (v0.11)

The design and its six mockups are in `docs/design/metrics-prometheus.md` ([#287](https://github.com/Warewave-Technology/olympos/issues/287)), with the owner's decisions of 2026-12-18 and 2026-12-19 and what changed after approval in its *Changes after approval*; the security contract is in `docs/security-model.md` (*Metrics: the Prometheus tunnel and display tokens*). Built in milestones M0–M6: M1 discovery, the tunnel, the guard and the cache; M2 the dashboard format, the renderer and the Kubernetes dashboards; M3 the component dashboards and the context links; M4 Explore; M5 the war room; M6 displays. Nothing is read until a cluster has a Prometheus that Olympos can use (§23.2).

### 23.1 What it is, and what it never does
- *Monitoring › Metrics* shows **built-in dashboards** for Kubernetes and for the components Olympos already knows (PostgreSQL, Vault and OpenBao, ClickHouse, NATS, Kyverno, Falco, the Olympos agent and probe), **Explore** (free PromQL), a **war room** for a screen in a room, and **displays**: screens paired once that show a playlist without anyone signed in. Every number comes from **each cluster's own Prometheus** (kube-prometheus-stack in the owner's clusters), read through that cluster's agent.
- **Read-only, always.** Olympos never writes to Prometheus, never installs or configures Prometheus or an exporter, and never stores raw metrics: history is whatever the cluster's Prometheus keeps. Prometheus alerts are shown, never routed through Olympos's notifications in v1; Alertmanager keeps sending them.
- **No credential.** The agent reaches Prometheus over plain HTTP inside the cluster, without a token or a client certificate. A Prometheus that serves only HTTPS (`spec.web.tlsConfig`) or needs authentication is not supported in v1: it is listed with *TLS: not supported* and never read.
- A dashboard **fills where its metrics exist** and shows *No data* with the metric it expected where they do not; that is expected, never an error.

### 23.2 Discovery (agent, M1)
- **Prometheus Operator:** every `monitoring.coreos.com/v1` `Prometheus` the agent can list (the one new RBAC rule, §4.2: `list` and `watch` on `prometheuses`). Its informer starts only when the CRD exists, and its transform keeps the name, namespace, `spec.routePrefix`, `spec.version`, `spec.retention`, whether `spec.web.tlsConfig` is set, and of its labels only `app`, `app.kubernetes.io/name`, `app.kubernetes.io/instance`, `app.kubernetes.io/part-of` and `release`. Its pods are found by the operator's labels (`operator.prometheus.io/name: <name>`, or `prometheus: <name>` for older operators), on the port named `web`.
- **Without the operator:** a Service annotated `olympos.io/prometheus: "true"`, with an optional `olympos.io/prometheus-port` (§5); its ready endpoints, as for backup targets.
- **`PrometheusInstances`** (§7, full replacement on every change): per instance its ID, kind (`operator` or `annotation`), namespace, name, Service and port, route prefix, version, retention, TLS, whether it is kube-prometheus-stack's (`app.kubernetes.io/part-of: kube-prometheus-stack` or `app: kube-prometheus-stack-prometheus`) and its count of ready endpoints. Nothing else of the object. Every operator instance comes first (at most 1,000), then annotation-only ones, at most 3 per namespace and 50 in all; the report says how many it left out (`dropped`), which *Settings › Clusters & agents* shows, and the server never drops the instance in use (security review v0.11, finding 3). **Instance ID** = `sha256(cluster_uuid | kind | namespace | name)` truncated to 16 bytes, hex; the server recomputes it and drops an instance whose ID does not match.
- **Choice per cluster** (`metrics_cluster_settings`, §8): an admin picks one instance per cluster, or none, in *Settings › Clusters & agents*. Without an admin's choice the server pins the cluster's first automatic choice, its only operator instance, and keeps it: an instance found later is never used without an admin, and a pinned one that is gone leaves the cluster without Metrics until an admin chooses; with several operator instances at first sight none is chosen until an admin chooses, also when one is left later (`prometheus_reports.several`). Labels (kube-prometheus-stack's) never decide, because whoever creates a `Prometheus` object sets them (security review v0.11, finding 1). An instance found **only through the annotation is never picked automatically** (owner decision 4), because anyone who can annotate a Service could otherwise decide what the dashboards show. An instance with TLS is never used. An admin's *None* gives the cluster the problem `none_chosen` (*An admin turned Metrics off for this cluster*), which its panels and Metrics home say. A cluster has a usable Prometheus when its chosen or automatic instance exists, has a ready endpoint and its agent says it supports the tunnel (`Hello` capability `prometheus`; an older agent shows *update the agent*).

### 23.3 The Prometheus tunnel (agent, M1)
- `OpenPrometheus{tunnel_id, instance_id, max_response_bytes}` (§7). The agent looks the instance up in **its own** discovered set, refuses anything else, and resolves the address itself: a ready endpoint of that instance (never on the host network, never loopback, link-local, unspecified or multicast), on its port, with its `routePrefix` prepended by the agent. The server never sends a host, an address, a port or a path prefix.
- The tunnel carries **cleartext HTTP/2** (prior knowledge, no upgrade): the agent serves at most **8 concurrent streams** on it, so a stalled query holds one stream, not the tunnel. The server opens one tunnel per cluster and reuses it; the agent keeps at most 2 open (one in use, one while the server replaces a broken one) and the server's gateway reserves Prometheus tunnels apart from Queues' monitor tunnels (§21.3), both within the agent's limit of 16.
- **Allowlist**, checked on every request after decoding (the table is in `docs/security-model.md`): `GET`, or `POST` with `Content-Type: application/x-www-form-urlencoded`, a body of at most **64 KiB** and no query string; exactly one of `/api/v1/query`, `/api/v1/query_range`, `/api/v1/series`, `/api/v1/labels`, `/api/v1/label/<name>/values` (`<name>` of the label-name grammar), `/api/v1/alerts`, `/api/v1/rules`, `/api/v1/status/buildinfo` and `/api/v1/status/runtimeinfo`, each with its own parameters, each at most once (`match[]` at most 20 times) and of a fixed shape. Refused: `/api/v1/admin/*`, `/federate`, `/api/v1/read`, `/api/v1/write`, `/api/v1/otlp/*`, `/-/reload`, `/-/quit`, `/api/v1/targets`, `/api/v1/status/config`, `/api/v1/status/flags` and anything else; a trailing slash, `..`, `//`, `;`, `%`-encoding in the path or a fragment; any other method; a method-override header or parameter (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `_method`); an upgrade.
- The request sent to Prometheus is **rebuilt from the checked values**, never copied: no header of the caller's, no cookie, no credential. `timeout` is at most **30 s** and each request has **35 s**. The server sends `max_response_bytes` = `metrics.maxResponseBytes` (16 MiB by default) plus 64 KiB, so that its decoder refuses an answer over its cap with the reason (422) before the agent's cap is reached; the agent never allows more than **64 MiB**. An answer past the agent's cap is never passed on as a whole: the agent's own 413 marked `refused` when Prometheus gave its length (the server reports it as the same bytes refusal), else the stream is reset at the first byte past it. A failed stream is that query's only: the server keeps the cluster's connection unless the connection itself failed. The status and the body go back as data with `X-Content-Type-Options: nosniff` and a `Content-Type` of `application/json` (`text/plain` when Prometheus's is not JSON), and no other header of Prometheus's; the agent's own refusals (403, 413) and failures (502, 504) carry `X-Olympos-Prometheus: refused` or `failed`.
- Tests: allowlist tables for every path and parameter, every refused path with encoded, doubled-slash, case and method-override variants, and `FuzzPrometheusTunnel` (request lines, encodings, methods, headers, bodies, parameters) checking what reaches Prometheus against the table written out in the test.

### 23.4 The guard, the isolation and the cache (server, M1)
- Every query is built and checked by the server (`internal/promread`) **before it leaves the server**. Viewers never send PromQL: a dashboard request names a dashboard, a panel, a cluster, a range and the variables' values. Only Explore (§23.6) sends PromQL.
- **Limits** (config `metrics.*`, each with a hard ceiling; a value over its ceiling is refused at start):

  | Limit | Dashboards | Explore | Ceiling |
  |---|---|---|---|
  | Range (`maxRange`) | 7 days | 7 days | 31 days |
  | Points per series | 1,100: the step is raised to `ceil(range / 1,100)` | 11,000: a smaller step is refused; without a step, `ceil(range / 1,100)` as the dashboards | 11,000 |
  | Series per answer | 500 | 2,000 | 10,000 |
  | Samples in Prometheus, series × steps (`exploreMaxSamples`) | not counted | 2,000,000 per query and per cluster at once: the automatic step is raised to fit (at least 60 points), otherwise refused | 50,000,000 |
  | Answer size (`maxResponseBytes`) | 16 MiB | 16 MiB | 32 MiB |
  | Query text | 16 KiB | 16 KiB | 16 KiB |
  | Prometheus `timeout` | 30 s | 30 s | 30 s |

  Over a limit, a query is **refused with its reason, never cut**: 422 `{error, refused: {limit, max, got}}` (`range`, `points`, `series`, `bytes`, `query`, and Explore's `selector`, `subquery`, `samples` and `label`), checked before sending where it can be (range, points, query, selector, subquery, samples, label) and while reading otherwise: a streaming decoder stops at the first series past the cap and the first byte past the size. Lists (`series`, `labels`, label values) ask Prometheus for one past the cap (`limit`), so that an answer Prometheus would cut is refused instead. A panel shows a refusal in grey, not red (*Refused: more than 500 series; narrow the variables*). No PromQL parser: Explore's PromQL goes through a small lexer that refuses, before it is sent, a selector that names no metric (a metric name, `__name__="…"`, or a `__name__=~` that does not match every name) and a subquery of more than `exploreMaxPoints` steps (v0.11.0-rc.1 lab test: one query reading every metric OOM-killed a cluster's Prometheus). As text rules miss spellings (rc.2: `{__name__=~"..+"}`), the reader then asks Prometheus for the `count()` of the query's selectors, each as often as it is written and with its `offset` and `@`, at up to five moments of its range (instant queries, one after another, one count at a time per cluster) and refuses more than `exploreMaxSamples` (series × steps; a subquery's at its resolution over the whole range); an instant query of one selector is not counted unless it has a subquery, its answer is a range, or a function reads a range of 8 minutes or more (`increase(x[7d])`: 16 samples of a range count as one, as they stay compressed). Only a `__name__=~` of at most 256 bytes of ASCII without `{` or `\` is tried against the common names; any other is taken to name a metric, because compiling a regex costs the server memory and time. `offset` or `@` on a subquery is refused, and so are `label_replace` and `label_join` that could grow a label past 4 KiB. These checks are a guard against accidents, not a security boundary: whoever has Explore's role and means to exhaust a small Prometheus can (rc.3's lab test). Every query and range query carries Prometheus's `timeout` (30 s), which ends before the agent's 35 s and the server's 37 s. The limits on the answer protect the server and the agent, the samples protect Prometheus by an estimate; Prometheus's own `--query.max-samples` and memory limit bound the work a query does, and a query Olympos gave up on may run on in Prometheus for a while.
- **Isolation per cluster** (a slow or broken Prometheus never delays another cluster): at most **8 queries in flight per cluster** (the tunnel's streams), at most **4 of them one person's** (or one display's); a query waits at most **2 s** for a slot, then gets 503 with `Retry-After`. **Three timeouts in a minute** of the fixed queries (dashboards, the war room, displays) stop a cluster's queries for **30 s** (503 with `Retry-After`, *Prometheus on prod-aks-weu-01 is not answering*); Explore's timeouts are counted per person and stop only that person's Explore on the cluster (503 `explore_stopped`, *Your last Explore queries on this cluster timed out*). A caller waits on a shared query no longer than its own deadline; the query goes on for the others. The bytes of answers being decoded at once are at most **128 MiB** server-wide, a cluster's at most a quarter of it, and `metrics.maxResponseBytes` is at most that quarter (32 MiB) (security review v0.11, findings 5 and 7). The UI handles 503 and 429 with `Retry-After`.
- **Cache:** an answer is kept **15 s**, keyed by cluster, instance, endpoint, query, range rounded to the step, and step; identical requests in flight share one upstream query (`singleflight`), and the cache holds at most **64 MiB** (LRU). Scope and role are checked before the lookup, so a cached answer reaches only someone who could have asked for it. A war room, ten viewers and a display on the same dashboard make one query per panel every 15 s.

### 23.5 Dashboards (M2, M3)
- **Built-in, versioned and read-only in v1:** one YAML file per dashboard in `internal/dashboards/builtin/`, embedded, decoded strictly against a JSON Schema (a test decodes every file, so an invalid one never ships) and shown as *built-in · vN*. Each names `id`, `version`, `title`, `layout` (`grid`, or `tv` for the war room), `requires` (the metric names it needs; alternatives allowed, such as postgres_exporter's or CloudNativePG's), `variables` and `panels` (`type` `stat`, `timeseries`, `bar`, `gauge`, `table` or `text`; `title`, `subtitle`, `span` of a 12-column grid, `unit`, `thresholds`, `queries` with a legend template, `expects` (the metrics shown when there is no data), `hint`, `links`). Each query names in a comment the exporter and the version it was checked against, and each dashboard has golden tests against recorded Prometheus answers, plus one with its metrics missing.
- **Variables:** `cluster` always; others are `label_values(<metric>, <label>)`, filled through `/api/v1/series` or `/label/<name>/values`. **The server interpolates the values**, escaped, and only inside quoted label matchers (a test of the loader fails on any other place). The URL holds the variables, the range and the refresh.
- **No data:** a panel without series shows *No data*, the metric it expected and its optional hint (such as *enable pg_stat_statements in the exporter*), in the normal panel style. A panel of events whose query keeps only non-zero values names what it says when nothing happened (`none`: *No restarts in this range*): when it selects nothing, one label-values read of its expected metrics decides between that (status `none`) and *No data*. A count falls back to 0 only where its metric exists (`or on () (0 * count(<metric>))`, never `or vector(0)`). A dashboard that shows one namespace at a time says *No data* with its metrics when its first variable has no values at all.
- **Data in:** once a day per cluster and dashboard, one `GET /api/v1/label/__name__/values?match[]={__name__=~"<its metrics>"}` records which metrics exist (`metrics_dashboard_data`, §8; a leader job, `schedule.LockMetricsDataIn`, every minute for the checks that are due, so that a cluster skipped because it could not be read, its agent still connecting after a restart, is tried again a minute later; each skip is logged with its reason, once per reason); *Metrics home* shows per dashboard the clusters where they were found: all of its requirements, some, or none.
- **Panel menu:** *Explore this query* (only with the Explore role), *Copy query*, *Copy as panel JSON* (the definition's schema) and *Full screen*. A dashboard has a synced crosshair and a legend whose entry isolates a series on click. Charts are hand-written SVG, no chart library.
- **The v1 set:** Kubernetes · Cluster, Nodes, Namespaces & workloads, Pod, Volumes, CoreDNS and Traefik (in place of Ingress NGINX, retired in March 2026; migration 00070 moves displays that showed it), and Prometheus (M2); PostgreSQL (postgres_exporter and CloudNativePG), Vault · OpenBao, ClickHouse, NATS, Kyverno, Falco and Olympos agent & probe (M3). The agent and the probe have no metrics port: *Olympos agent & probe* reads the **server's** own metrics (§17: agents online, tunnels, and the counters `olympos_agent_reconnects_total` and `olympos_probe_runs_total` that M3 adds), where a cluster's Prometheus scrapes the server.
- **Context links (M3):** a **Metrics** tab on a vault (Vault · OpenBao) and on a Queues NATS cluster (NATS, 7 days), and a *Metrics* link on a Backups target row (PostgreSQL, ClickHouse or Vault · OpenBao); each opens the dashboard on the cluster with the target's namespace set, only where the cluster has a usable Prometheus. A component dashboard's instance variable matches the namespace and then `job` (the exporter's Service under a ServiceMonitor, or a PodMonitor) or `pod`, never `instance`: an exporter's `instance` is its scrape address, which a target's Service does not name.
- *Metrics home* (M2) lists the dashboards with their data in, the alerts **firing in each cluster's Prometheus** (`/api/v1/alerts`: severity, name, cluster, key labels, for how long; read-only) and the Prometheus per cluster (instance, version, retention, targets up from `up`, health, alerts). The instance in use shows Prometheus's own version and retention (`/api/v1/status/buildinfo`, `runtimeinfo`), there and in *Settings › Clusters & agents*.

### 23.6 Explore (M4)
- A cluster picker, a PromQL editor with a hand-written highlighter, the metric browser (`labels`, `label/<name>/values`), the caller's **last 50 queries** (from the activity log), graph and table views, per-series stats (last, min, max, mean) and *Copy as panel JSON*. *Explore this query* opens it with a panel's query and variables.
- **Who:** `metrics.exploreRole`: `operator` by default, or `viewer` or `admin` (checked as `read`, `operate` or `admin` on the cluster). Metrics are treated as **not sensitive by owner decision** (`docs/security-model.md`); an install with sensitive labels sets `admin`.
- **At most 30 queries a minute per person** (429 with `Retry-After`; such refusals are only counted in `/metrics`). The guard's Explore column applies.
- **Every query is in the activity log** (`metrics.explore.query`: cluster, query text, range, step, series, points, bytes, duration, the refusal or error if any, from the cache or not), refreshes and queries whose caller left (`caller_left`) included, one row per run with at most 16 KiB of the text, kept as the log is (append-only, never purged; owner decision 2); the metric browser's reads of label names and values are not queries and are not logged. History reads the caller's rows through a partial index (migration 00062). Auto refresh in Explore offers only *off*, 1 min and 5 min.

### 23.7 War room and Firing now (M5)
- The war room is the built-in dashboard `war-room` with `layout: tv`, made for 1920×1080: one tile per cluster in scope (status from Olympos's health and the Prometheus alerts, CPU, memory, pods not ready, restarts in 1 h, alerts, environment badge), large charts across clusters (ingress 5xx rate, NATS consumer pending, PostgreSQL replication lag) and *Firing now*. Its panels fan out to every cluster in scope at once, each within its own limits and 10 s, their series labelled `olympos_cluster`: a cluster that is late or has no Prometheus says so in its tile, and the others render.
- Any signed-in user opens it full screen at `/war-room`, with their own session and scope, from *War room* in the Metrics tab's header; it has the refresh control with *Auto: 30 s* by default (a live screen) and *Exit*.
- ***Firing now*** (`GET /metrics/firing`) merges the alerts firing in each cluster's Prometheus with Olympos's own (`internal/firing`: Queues' firing alerts, a backup job whose last finished run failed or was missed, Synthetic's firing alerts, open critical and high runtime incidents), each source filtered by the caller's or the display's scope; Olympos's are labelled as such, critical first, then the oldest. Each cluster's Prometheus alerts are read within the panels' 10 s; a cluster that did not answer in time is listed `late` (*Prometheus did not answer within 10 s.*), one whose Prometheus in use cannot be read (agent offline or too old, no ready pod, TLS) or is gone with that reason. A tile says *No alerts firing* only of a cluster whose alerts were read, otherwise *Alerts not read*.

### 23.8 Displays (M6)
- A **display** (`displays`, §8) has a name, a **playlist** (1 to 20 dashboards in order, each with its cluster, variables and range, 1 h to 7 days, fixed; an item needs a value for each variable of its dashboard that offers no All, which the API refuses without, as the editor does (*Choose namespace and pod.*); the war room takes no cluster and fans out over the display's scope), a rotation interval (15, 30, 60, 120 or 300 s), an **allowed scope** (a cluster label selector, as a grant's, within one of its owner's `operator` grants) and an optional IP allowlist (up to 20 addresses or CIDR ranges). Its **owner** is its creator, or whoever paired it last. *Monitoring › Displays* lists name, playlist, paired when and by whom, last seen (IP, time), status and *expires in N days* from day 14 on.
- **Pairing:** a screen opens `/display`, which asks `POST /display/api/v1/pair` for a code (6 characters from an alphabet of 31, shown `K7Q-4MX`), stored hashed, single use, valid **10 minutes**, bound to a claim secret in an `HttpOnly` cookie of the screen. An operator types it on the display's page; the screen's next poll then receives the **display token**, once (the claim is used up whatever happens): `olyd1_` and 32 random bytes, stored as SHA-256, in the cookie `olympos_display` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/display`), valid **90 days**. At most 5 codes per address an hour, every code the address asked for counting whatever became of its display (a revoke, a new pairing or a delete clears a pairing's code and claim but keeps its row for the hour), and 100 waiting codes in all; an operator may enter at most 5 codes a minute (429), and a code no screen waits with writes `display.pair_failed` and says only that. Pairing again ends the token of the screen paired before; whoever pairs becomes the owner.
- **A display is its own kind of principal**, never a user and never a session (`internal/displays`): it reads only `GET /display/api/v1/me`, `…/screens/{i}/panels/{p}` and `…/firing`, and the dashboard, its variables, cluster and range come from the playlist item, never from the request (a panel request with a query string is refused; a cluster that left the display's scope is not read: 403). Every `/api/v1` route answers **403** to a request that carries a display credential, which a router-walk test proves for every route. Every request checks that the token is not revoked or expired, that the address is in the allowlist (the client address of `listen.trustedProxyHops`, as the sign-in limits use), and that the owner still holds `operator` over the display's scope; when they no longer do, the display is suspended (`display.revoked`, reason `owner_access`, once however many requests find it) until an admin pairs it again. `last_seen` is written at most once a minute.
- **Renewal** is by hand: an operator renews a display for another 90 days (`display.renewed`); never automatic. **Revoke** takes effect on the next request.
- A leader job sends `display.offline` once a display has not been seen for **24 h**, once per spell. Pairing, revoke, renewal and offline go to the activity log and are sent as events (§14), which the upgrade to v0.11 routes to the channels that get `grant.changed`. Only the owner or an admin reads, edits, renews, revokes or deletes a display; its creator, once someone else owns it, does not.
- The `/display` page keeps the last data through short outages; *updated … ago* turns amber after 2 missed refreshes and red after 5 minutes.

### 23.9 Access
- Dashboards, *Metrics home* and the war room: `viewer` and up, scoped by cluster labels; a cluster outside the caller's scope answers 404. Explore: `metrics.exploreRole` on the cluster. Choosing a cluster's Prometheus: `admin` with scope all (`metrics.instance.chosen` in the activity log).
- Displays: an `operator` creates, pairs, renews, edits and revokes their own, within their grant; an `admin` sees and revokes all. Each change is in the activity log (`display.created`, `display.updated`, `display.paired`, `display.pair_failed`, `display.renewed`, `display.revoked`, `display.deleted`, and `display.offline` from the leader job). Deleting a paired display ends its token and sends `display.revoked` (reason `deleted`).
- Every Metrics route needs `read` on some scope (`RequireAny`), and each handler checks its own scope and role. No change to roles or to `Scope`.
