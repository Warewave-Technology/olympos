# Configuration reference

This page lists every setting of `olympos-server` and of the two Helm charts. For a guided install see
[install.md](install.md) (Kubernetes) or [install-systemd.md](install-systemd.md) (Linux VM).

## Where the configuration lives

- **systemd (packages):** `/etc/olympos/config.yaml`. The unit starts
  `olympos-server -config /etc/olympos/config.yaml`.
- **Helm:** the chart renders the `olympos:` values into a ConfigMap `<release>-config`. The pod mounts it at
  `/etc/olympos/config/config.yaml` and starts the server with `-config /etc/olympos/config/config.yaml`.
  A change of the rendered config changes the pod's `checksum/config` annotation, so `helm upgrade` rolls
  the pod.
- **Without `-config`:** the server reads the path in `OLYMPOS_CONFIG`; if that is empty, it reads
  `/etc/olympos/config.yaml` when that file exists. With no file at all, only defaults and the
  [environment overrides](#environment-variables) apply.

The file is YAML. Keys may sit under a top-level `olympos:` key (as the chart and the packaged file do) or
at the top level. **Unknown keys are ignored without a warning**, so a typo in a key name silently falls
back to the default. Durations use Go syntax: `72h`, `5m`, `30m`.

### Validating

```bash
olympos-server check-config [-config FILE] [-db]
```

On systemd, run it as the service user, `sudo -u olympos olympos-server check-config -db`: the local
database authenticates the operating system user, so as root it fails with `role "root" does not exist`.

`check-config` loads the file, applies defaults and environment overrides, and runs the validation
below. It then checks that these files exist: `listen.tlsCertFile`, `listen.tlsKeyFile`,
`gateway.tlsCertFile`, `gateway.tlsKeyFile`, `ingest.tlsCertFile`, `ingest.tlsKeyFile`,
`database.passwordFile`, `targetTLS.caBundleFile`. It loads
the `listen` key pair, and looks up `audit.kubescapeBin`, `audit.polarisBin` and `security.trivyBin`
on `PATH` (and `backup.clickhouseClient` and `reports.typstBin`, with a warning only), parses the `targetTLS.caBundleFile` and
`backup.storageCABundleFile` certificates and the `keyVault.references` rules. With
`-db` it also builds the Key Vault client, resolves `database.dsnRef`, connects to the database and checks
that the `pgcrypto` extension is available, reads the
HMAC secret and wraps and unwraps a test value with the KEK, as the server does at start. Purge protection
off is printed as a warning. It prints `config ok` on success.

In Kubernetes:

```bash
kubectl -n <namespace> exec deploy/<release> -- \
  /olympos-server check-config -config /etc/olympos/config/config.yaml -db
```

Other commands: `olympos-server migrate [-config FILE]` applies database migrations and exits (the server
also migrates at start), and `olympos-server version` prints the version and whether the binary is a
release or a dev build.

### Reloading

`SIGHUP` reloads **only certificate files**: `listen.tlsCertFile`/`tlsKeyFile`,
`gateway.tlsCertFile`/`tlsKeyFile` and `ingest.tlsCertFile`/`tlsKeyFile`. If a reload fails the server logs an error and keeps the current
certificate. Every other change needs a restart; the server logs `SIGHUP: other configuration changes
need a restart`. On systemd, `systemctl reload olympos-server` sends `SIGHUP`. The Helm chart sends no
signal: restart the pod after a certificate Secret changes.

The gateway and ingest certificates from the internal CA (the default) are not files. Each is valid for 90
days and is re-issued when fewer than 30 days are left, without a reload.

### Key Vault references

Settings ending in `Ref` take a reference of the form `kv://<vault>/<secret>`. The server reads the secret
from Azure Key Vault when it is needed. Vault and secret names may contain only letters, digits and `-`
(1–127 characters). The secrets referenced by `database.dsnRef`, `entra.clientSecretRef` and
`slack.botTokenRef`, plus the KEK and HMAC secret, are reserved: users can never reference them from the
UI or API. See [security-model.md](security-model.md).

## Server `config.yaml`

"Required" means validation fails without it. Keys marked **dev build only** are accepted only by binaries
built with `-tags dev`; release binaries and images reject them.

### Top level

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `publicURL` | string | — | yes | URL users open. Must be absolute and `https` (plain `http` only with `devMode`). The sign-in redirect is `<publicURL>/auth/callback`; notification links use it too. |
| `agentGatewayURL` | string | — | yes | `host:port` agents dial (no scheme). The internal CA issues the gateway certificate for this host, and the generated agent install command uses it as `server`. |
| `devMode` | bool | `false` | no | **Dev build only.** Enables the local Key Vault, the dev login, plain-HTTP `publicURL` and non-secure cookies. |
| `bootstrapAdmins` | list of strings | `[]` | no | Entra mode only. Entra object IDs that get a global admin grant. Applied at sign-in only while no principal of the configured tenant has ever held a grant. |

### `auth`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `auth.mode` | `local` \| `entra` | `local` | no | The sign-in mode. One install runs exactly one: `local` signs in with accounts managed in Olympos (username, password and a mandatory authenticator code), `entra` with Entra ID (fill in [`entra`](#entra)). The other mode's sign-in routes do not exist, and grants of the other mode's people do not authorize (Settings › Access shows them as *inactive · other sign-in mode*). **Before v0.5 there was only Entra ID: an install upgraded from v0.4 must set `auth.mode: entra`.** While `entra` or `bootstrapAdmins` is set in local mode, the server logs a warning at start and every hour, `check-config` prints it, and the dashboard shows it under *Needs attention*. |
| `auth.local.sessionAbsolute` | duration | `8h` | no | Local mode: a session ends this long after sign-in, 5m–24h. |
| `auth.local.sessionIdle` | duration | `30m` | no | Local mode: a session ends after this long without a request; not longer than `sessionAbsolute`. |
| `auth.local.inviteTTL` | duration | `24h` | no | How long a one-time setup or reset link is valid, 10m–7d. Once opened, a link must be completed within 30 minutes. |
| `auth.local.inactivityStale` | duration | `90d` | no | A local user who has not signed in for this long becomes *stale*: their grants stop authorizing until an admin reactivates them. At least `7d`. |
| `auth.local.maxConcurrentHashes` | int | `4` | no | How many password hashes (argon2id, 64 MiB each) may run at once, 1–64. A sign-in that finds every slot taken for 2 s is answered `429` with `Retry-After: 2`. Raise it with the server's memory. |
| `auth.local.breachCheck` | string | — | no | Reserved for a breached-password check; not available yet, and refused when set. |

Durations take Go's form (`90m`, `8h`) or whole days (`90d`).

### `experimental`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `experimental.multiReplica` | bool | `false` | no | Allows more than one server instance on the same database. Unsupported. When `false`, a second live instance reports `/readyz` not ready. Cannot be combined with `ingest.url`. |

### `listen`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `listen.http` | string | `:8080` | no | UI and REST API listener. |
| `listen.gateway` | string | `:8443` | no | Agent gateway listener (gRPC, mTLS). Do not terminate TLS in front of it. |
| `listen.ingest` | string | `:9444` | no | Address of the ingest listener: the S3 endpoint native ClickHouse backups write to and read from (HTTPS; each run signs with its own short-lived credential). Used only when `ingest.url` is set; without it there is no listener. |
| `listen.metrics` | string | `:9090` | no | `/metrics`, `/healthz`, `/readyz`. The ingest endpoint adds `olympos_ingest_requests_total`, `olympos_ingest_bytes_total`, `olympos_ingest_refused_total`, `olympos_ingest_stops_total` (sessions stopped before their run ended, by reason) and `olympos_ingest_runs`. Restore tests add `olympos_restore_test_*` and `olympos_restore_runner_up` ([Restore tests › Metrics](restore.md#metrics)). |
| `listen.tlsCertFile` | path | — | no | Serve the UI over HTTPS directly (no ingress or proxy). Set together with `tlsKeyFile`. Reloaded on `SIGHUP`. |
| `listen.tlsKeyFile` | path | — | no | Key for `tlsCertFile`. |
| `listen.trustedProxyHops` | int | `1`, or `0` with `tlsCertFile` | no | Proxies in front of the UI that append to `X-Forwarded-For`, 0 to 10. The client's address is the entry the outermost one added, counted from the right; `0` uses the TCP peer. Set `0` when nothing is in front, `2` for two layers ([Client addresses behind a proxy](install.md#client-addresses-behind-a-proxy)). |

### `entra`

Read only with `auth.mode: entra`.

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `entra.tenantID` | string | — | with `auth.mode: entra` (not with `devMode`) | Entra tenant ID. |
| `entra.clientID` | string | — | with `auth.mode: entra` (not with `devMode`) | App registration client ID. |
| `entra.clientSecretRef` | `kv://` ref | — | no | Client secret of the app registration. Not checked by validation; when empty the server sends an empty client secret in the token exchange. |
| `entra.authorityHost` | URL | `https://login.microsoftonline.com` | no | Change for sovereign clouds. |
| `entra.graphURL` | URL | `https://graph.microsoft.com` | no | Microsoft Graph endpoint for the person search and the daily principal sync. Called as the server's Azure identity, which needs the Graph app role `User.ReadBasic.All` ([Azure prerequisites](azure.md#microsoft-graph)). Optional: without the role the server still starts, the grant dialog takes a typed object ID instead of a search, the daily sync is skipped, and the dashboard says so under *Needs attention*. The server checks at start and every hour. |

### `keyVault`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `keyVault.provider` | string | `azure` | no | `azure`, or `local` (**dev build only**, and only with `devMode`). Any other value fails at start. |
| `keyVault.name` | string | — | yes (with `azure`) | Vault that holds the KEK and the HMAC secret. |
| `keyVault.kekName` | string | `olympos-kek` | no | Name of the RSA key used for envelope encryption. |
| `keyVault.hmacSecretName` | string | `olympos-hmac` | no | Secret that holds the HMAC key. The server does not start if it cannot read it. |
| `keyVault.manifestKeyName` | string | `olympos-manifest` | no | Name of the Key Vault key that signs the manifests of native ClickHouse backups. |
| `keyVault.reportSigningKeyName` | string | `olympos-report-signing` | no | Name of the Key Vault key (EC P-256) that signs the manifests of archived scheduled reports ([install › The report signing key](install.md#the-report-signing-key)). The server signs and verifies a test value with it at start and in `check-config -db`; a key it cannot use is a warning, and archiving reports fails until it works. |
| `keyVault.managedIdentityClientID` | string | — | no | When set, the server authenticates with the managed identity endpoint (IMDS) for this client ID. When empty, it uses the Azure SDK default credential chain (environment `AZURE_*` variables, Workload Identity, managed identity, Azure CLI). |
| `keyVault.localDir` | path | `/var/lib/olympos/localkv` | no | **Dev build only.** Storage of the local Key Vault. |
| `keyVault.references` | list | `[]` | no | Rules that let users other than global admins enter `kv://` references. Without rules only global admins may. See below. |

Each `keyVault.references` entry:

| Key | Type | Description |
|---|---|---|
| `ref` | string | Glob on `<vault>/<secret>` (a leading `kv://` is stripped; matching is case-insensitive), e.g. `kv-platform-weu/dev-*`. Must contain `/`. |
| `scope` | string | Kubernetes label selector on the cluster's labels, e.g. `env=dev`. Empty or `all` matches every cluster. |

A bad glob or selector stops the server at start (`keyVault.references[<n>].ref ...` /
`keyVault.references[<n>].scope: ...`).

### `database`

Olympos' own PostgreSQL.

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `database.dsn` | string | `postgres:///olympos?host=/var/run/postgresql` (only when `dsnRef` is empty) | no | Connection string. The default is the local server over the Unix socket with peer auth, database and role `olympos`. |
| `database.dsnRef` | `kv://` ref | — | no | Connection string stored in Key Vault, for external databases. Do not set together with `dsn`. |
| `database.passwordFile` | path | — | no | File holding the password for `dsn` (kept out of the DSN). Surrounding whitespace is trimmed. |

At start the server retries the connection for up to two minutes.

### `gateway`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `gateway.tlsCertFile` | path | — | no | Externally issued gateway certificate. Set together with `tlsKeyFile`. Reloaded on `SIGHUP`. Empty: the internal CA issues one. |
| `gateway.tlsKeyFile` | path | — | no | Key for `tlsCertFile`. |
| `gateway.extraSANs` | list of strings | `[]` | no | Extra names for the internal-CA gateway certificate (in addition to the host of `agentGatewayURL`). Ignored when `tlsCertFile` is set. |

### `ingest`

> **Native ClickHouse backups.** With `ingest.url` set, a ClickHouse job can use the native method: ClickHouse
> runs `BACKUP` to this endpoint, and the server stores the backup, with a signed manifest, in the job's
> destinations, as full backups or as weekly fulls with daily incrementals. New ClickHouse jobs on 24.8 or later
> start on the native method. A native backup is restored from its run's **Restore…** (the check verifies the
> signed manifests and lists what is restored); a native restore reads the backup through this endpoint, so it
> needs `ingest.url` too. [ClickHouse backups](clickhouse-backups.md) compares the methods; [Installing ›
> Native ClickHouse backups](install.md#5-native-clickhouse-backups-optional) sets up the endpoint, its
> certificate, egress and the manifest key.

The endpoint native ClickHouse backups use: ClickHouse writes and reads its backup files over S3 to this
listener (`listen.ingest`), and the server stores them in the backup destination. It is served over HTTPS
(HTTP/1.1).
**To turn on native ClickHouse backups, set `ingest.url`.** Without it the server opens no ingest port. The
endpoint needs a single server instance: `ingest.url` is refused while `experimental.multiReplica` is `true`,
because a run's session and its credential live in the one process that opened them.

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `ingest.url` | URL | — | no | **Turns the endpoint on.** How ClickHouse reaches it: `https://host:port`, for example `https://olympos.example.internal:9444`; scheme, host and port only, no path. The internal CA issues the endpoint certificate for its host. An `http` URL serves plain HTTP and is accepted only with `devMode` (lab use only: the credentials and the backup data are not encrypted). Empty: native ClickHouse backups are off, no listener opens and nothing else under `ingest` is used. |
| `ingest.tlsCertFile` | path | — | no | Externally issued certificate for the endpoint (needs an `https` `ingest.url`). Set together with `tlsKeyFile`. Reloaded on `SIGHUP`. Empty: the internal CA issues one for the host of `ingest.url`, and ClickHouse has to trust that CA. |
| `ingest.tlsKeyFile` | path | — | no | Key for `tlsCertFile`. |
| `ingest.maxRuns` | int | `4` | no | Native runs that may hold an ingest session at once. A run that finds none free fails and is retried by its schedule. |
| `ingest.maxRunDuration` | duration | `6h` | no | How long a run's credential and session last. A run still going at that point is ended. A run whose target sends no request to the endpoint within 5 minutes of its `BACKUP` or `RESTORE` statement is ended sooner (not configurable): the target cannot reach the endpoint. What comes before the statement (reading sizes, ending left-over backups, creating the databases and Replicated tables of a restore) does not count. |
| `ingest.maxRunBytes` | int (bytes) | `0` (automatic) | no | How many bytes one native run may write, for every job alike. `0` is the automatic limit below; a positive value replaces it, for example `536870912000` for 500 GiB. |
| `ingest.spillDir` | path | operating system's temporary directory | no | Where parts that arrive out of order wait for their turn: up to 1 GiB per run, so size the volume for `maxRuns` × 1 GiB. When a run's parts fill its 1 GiB, ClickHouse is told to send the next early part again later (`503 SlowDown`); the run goes on. Files a crash left here (`olympos-ingest-*.part`) are removed when the server starts. The Helm chart mounts a volume for it. |

**The byte limit of a native run.** A run may write at most the largest of:

- twice the job's last full native run that succeeded or partly succeeded (not a dry run), but no more than
  twice what the run's databases hold: a run that wrote far more than its databases hold does not raise the
  limit of the next one;
- 1.5 times what the run's databases hold, which the server reads on the target just before the `BACKUP`:
  the `bytes_on_disk` of their active parts in `system.parts`, and the `total_bytes` in `system.tables` of
  the tables `system.parts` does not hold (Log, TinyLog, StripeLog, Memory);
- 1 GiB.

Because the limit follows the databases' size, a large database is backed up the first time, and one that
grew is backed up after its growth, as far as ClickHouse reports their size: a table whose `total_bytes`
ClickHouse does not know counts as empty, so a database made mostly of such tables can go over the limit on its
first run. Reading the size needs `SELECT` on `system.parts` and `system.tables` when the server sets
`select_from_system_db_requires_grant`; without it the run fails with `clickhouse: size of the databases: …`
([ClickHouse backups](clickhouse-backups.md#what-a-native-backup-needs)). When `ingest.maxRunBytes` is set, it
is the limit, and the run goes on without the size: the server still asks for it, to record it with the run, and only logs
a failure. A file that ClickHouse sends again whole (a retry) is not
counted twice.

The limit stops a client that writes far more than the database holds; it is not a retention or cost control.
A run that goes over it is ended with `KILL QUERY` and fails with `native byte limit: the run wrote more than
<limit> (…); set ingest.maxRunBytes to allow more` (the automatic limit) or `native byte limit: the run wrote
more than <limit> (ingest.maxRunBytes); raise ingest.maxRunBytes, or set it to 0 for the automatic limit`. The
way out is `ingest.maxRunBytes`: set it above the largest backup you expect (it applies to every native job), or
back to `0` for the automatic limit.

**Incrementals.** A native job with *Weekly full, daily incrementals* (`engine_options.incremental:
weekly_full_daily`) takes a full backup on the first run of each week (Monday, in the job's time zone), on the
first run of each month, and on every run whose copy is weekly or monthly; the other runs are incrementals. So
a chain, a full and the incrementals on it, spans at most one week. An incremental stores only what changed
since its base: the latest run of the job that succeeded on every destination of the run and whose signed
manifests verify. ClickHouse reads the base chain through the endpoint, which serves it from the run's first
destination, and only the objects the chain's verified manifests list, each checked against its manifest. The
run is a full backup instead when the latest run is partial, when an incremental failed after it, when the
chain is not on every destination of the run, when its manifests do not verify, or when the new run would
make the chain longer than 32 runs. A dry run is always a full, structure only, and never a base.

**Retention of incrementals.** A backup is deleted by the lifecycle rule of its tier, counted from when it was
written, and an incremental needs every run of its chain. So when an incremental is taken, the server re-tags
the runs of its chain that are tagged `daily` to `weekly`, objects and manifests, on every destination: a
week's incrementals are kept as long as the weekly tier, and the newest one, still daily, is never kept longer
than its chain. This holds when the weekly retention is at least the daily retention plus 7 days plus the
job's retry window (half the time to its next scheduled run: a run retried after an agent disconnect keeps its
scheduled time, so it can be written that much later). The Bicep module's defaults, 7 and 28 days, do; see
[install.md](install.md#4-backup-storage-hardening-required) for the lifecycle rules. A copy whose
chain cannot be re-tagged fails, and so does one whose chain holds a tier the server does not know. The
run's manifest and the run page show the tier the run was written with, not the tier its objects are
re-tagged to.

**Dry runs.** The dry run of a native job (*Review & test run* in the backup wizard) is a `BACKUP` with
`structure_only = 1`: ClickHouse writes the databases' definitions and no data, through the endpoint to the
destinations. It checks egress, the endpoint's certificate, the run's credential, the signed manifest and the
tags in seconds, however large the databases are; it does not show how long the data takes to upload.

**Backups left running.** When the server stops in the middle of a native run, or loses the agent, the
`BACKUP` can go on running on the ClickHouse server, retrying uploads the endpoint refuses. Before its own
`BACKUP`, every native run lists the native backups running on that ClickHouse server (`system.processes`,
query ids `olympos-backup-<run-id>`) and ends with `KILL QUERY` those whose runs are over; it never ends the
backup of a run that is still running, such as another job's on the same target, nor one of a run this server
does not know. The failed run's error names the statement to run by hand when you do not want to wait:
`KILL QUERY WHERE query_id = 'olympos-backup-<run-id>' SYNC`. A Service with several ClickHouse pods sends a
run to one of them, so a backup left on another pod waits for a run that lands there.

### `targetTLS`

How the server verifies the TLS certificates of backup and Vault targets, end to end through the tunnel.

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `targetTLS.caBundleFile` | path | — | no | PEM with the CAs that issue your targets' certificates. Read at start; an unreadable file or one without certificates stops the server. |
| `targetTLS.systemRoots` | bool | `false` | no | Also trust the system (public) CAs for targets. |

With neither set and no per-target CA, connections to TLS targets fail with "no CA is trusted for
targets".

### `slack`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `slack.botTokenRef` | `kv://` ref | — | no | Slack bot token (`chat:write`, and `files:write` for the PDFs of scheduled reports) for notifications. |
| `slack.apiURL` | URL | — | no | Test use only. |

### `deadMansSwitch`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `deadMansSwitch.url` | URL | — | no | The backup scheduler sends `GET` to this URL after every successful loop (10 s timeout). Failures are logged as warnings. Empty: no ping. |

### `backup`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `backup.globalConcurrency` | int | `4` | no | Maximum concurrent backup runs on this server instance. `0` or less uses the default. |
| `backup.perClusterConcurrency` | int | `2` | no | Maximum running backups per cluster. Running restores into the cluster's targets count too (a server runs at most two restores at once). `0` or less uses the default. |
| `backup.pgDumpDir` | string | `/usr/lib/postgresql` | no | Where to find `pg_dump`/`pg_dumpall`. A `:`-separated list. Each entry is either a directory holding `<major>/bin/` or a pattern with `{major}` (e.g. `/usr/pgsql-{major}/bin`). The closest major version at or above the target server's is used; `pg_dump` on `PATH` is the fallback. |
| `backup.clickhouseClient` | string | `clickhouse` | no | The `clickhouse` binary restores of ClickHouse backups run as `clickhouse client`. It must be the `clickhouse` binary itself, not `clickhouse-client`, because Olympos adds the `client` argument. Path or name on `PATH`; the image and the packages ship the pinned official binary (`/usr/lib/olympos/bin/clickhouse` on systemd). Missing: the server starts with a warning and ClickHouse restores fail with a clear message. |
| `backup.nfsRoot` | path | `/var/lib/olympos/nfs` | no | Every first-level subdirectory is one volume NFS destinations may write to. |
| `backup.storageCABundleFile` | path | — | no | PEM CAs added to the system roots for S3 endpoints (for example MinIO behind an internal CA). Separate from `targetTLS`. An unreadable file or one without certificates stops the server at start. |
| `backup.s3PartSizeMiB` | int | `32` | no | Multipart part size for S3 uploads, in MiB. Must be 5–5120. Memory per running upload; the largest object is 10 000 parts. |

### `changeRequests`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `changeRequests.ttl` | duration | `72h` | no | Lifetime of a Vault change request and of a restore request. Pending requests past it move to `expired` (an approved restore that has not started expires 24 hours after its approval). |

### `agents`

Alert debounce for agent connectivity. Zero or negative values use the default.

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `agents.offlineAlertAfter` | duration | `5m` | no | `agent.offline` fires after an agent has been offline this long. The Dashboard's *Agent offline* item uses the same delay. |
| `agents.flappingDisconnects` | int | `5` | no | Number of disconnects within `flappingWindow` that fires `agent.flapping`. |
| `agents.flappingWindow` | duration | `30m` | no | Window for `flappingDisconnects`. |

### `audit`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `audit.kubescapeBin` | string | `kubescape` | no | Path or name on `PATH`. |
| `audit.kubescapeArtifacts` | path | `/usr/share/olympos/kubescape-artifacts` | no | Frameworks and controls downloaded at build time, for scans without internet access. If the directory is unreadable, the server logs a warning and kubescape downloads them at scan time. |
| `audit.polarisBin` | string | `polaris` | no | Path or name on `PATH`. |

### `security`

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `security.trivyBin` | string | `trivy` | no | Path or name on `PATH`. |
| `security.trivyCacheDir` | path | `/var/cache/trivy` | no | trivy DB cache (several GiB). |
| `security.trivyDBRepo` | string | — | no | Mirror for the vulnerability DB (`--db-repository`), for restricted networks. |
| `security.systemNamespaces` | list of globs | `[kube-system, kube-public, kube-node-lease, olympos-system, olympos-bench]` | no | Namespaces excluded from the default-deny NetworkPolicy check, sensitive-data findings and Secret inventory findings. An explicit `[]` excludes nothing. |
| `security.secretsInventory.reportUnmanaged` | bool | `true` | no | Raise `secret.unmanaged` (info) for Secrets not owned by External Secrets, Vault Secrets Operator, sealed-secrets or cert-manager. Needs the agent's opt-in Secret inventory. |

### `synthetic`

[Synthetic monitoring](synthetic-monitoring.md). Zero or unset values use the default; negative values are
refused.

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `synthetic.runRetention` | duration | `720h` (30 days) | no | Keeps runs and their step results; older ones remain only as hourly aggregates (availability, p50, p95 per scenario and cluster). |
| `synthetic.aggregateRetention` | duration | `9600h` (400 days) | no | Keeps the hourly aggregates. |
| `synthetic.excerptRetention` | duration | `168h` (7 days) | no | Keeps response excerpts; the runs stay. |
| `synthetic.maxRequestsPerMinutePerCluster` | int | `600` | no | What all scenarios together may make one cluster's probe send. A scenario that would go over is not scheduled there. |
| `synthetic.maxRequestsPerMinutePerScenario` | int | `120` | no | What one scenario may send on one cluster. Counted as the worst case: every step at every retry, 6 requests per attempt for a step that follows redirects, and 1 per run for each distinct credential the scenario uses (an OAuth2 token request). |
| `synthetic.probeOfflineAlertAfter` | duration | `5m` | no | `probe.offline` fires after a probe has been offline this long; one `probe.online` follows when it is back. |

Test runs are kept for 7 days and alerts forever; neither is configurable.

### `queues`

[Queues](design/queues-nats.md) (v0.9): how often Olympos reads each monitored NATS cluster through its agent,
and how long it keeps what it read. Unset or zero uses the default. These are the **defaults**: an admin can change
all three in *Settings › Queues* › Collection (interval 15 s – 5 min, full detail 1 – 30 days, hourly values up to
400 days), which is stored in the database and wins over the file until changed again ([Queues](queues.md#settings--queues)).

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `queues.interval` | duration | `30s` | no | How often each NATS cluster is read, between `15s` and `5m`. Each cluster has its own fixed offset within the interval, so clusters are not all read at once. A cluster still being read when it is due again waits: its next collection starts as soon as that one ends, and keeps its place after. |
| `queues.sampleRetention` | duration | `336h` (14 days) | no | Keeps the samples of servers, streams and consumers (one per collection). Whole days, at least `24h`: the samples are stored in one partition per UTC day, and the oldest day is dropped whole. |
| `queues.hourlyRetention` | duration | `2160h` (90 days) | no | Keeps the hourly values rolled up from the samples. At least `queues.sampleRetention`. Streams and consumers not seen for this long are forgotten. |
| `queues.maxStreams` | int | `5000` | no | The most streams (KV buckets and object stores included) one collection keeps of a NATS cluster, 1 to 50,000. |
| `queues.maxConsumers` | int | `20000` | no | The most consumers one collection keeps of a NATS cluster, 1 to 100,000. |
| `queues.maxAccounts` | int | `500` | no | The most accounts one collection reads and keeps of a NATS cluster, 1 to 1,000. Connections and, when the full `/jsz` is too large, streams are read per account, so this also bounds how many reads a collection makes. The accounts past it leave out their connections, and their streams and consumers only where a server's full `/jsz` was too large; the findings of a stream or consumer deleted meanwhile resolve otherwise. |
| `queues.maxConnections` | int | `10000` | no | The most connections one collection reads and keeps of a NATS cluster, 1 to 50,000. |

The latest snapshot of each cluster (with its connections, which are never kept as history) is one row.

**What one collection may cost.** The agent cuts every monitoring answer at 8 MiB, but a small answer can name
very many objects, so the four limits above bound what a collection keeps and writes: at most `maxStreams` stream
samples and `maxConsumers` consumer samples per collection, whatever a NATS server answers. What is over a limit is
left out (the first ones by account and name are kept), not sampled and not diagnosed, and the cluster shows
*Partly collected* in *Needs attention*, saying what was left out. So is what a server could not give because its
answer is over the agent's 8 MiB cap (a server's `/jsz` for one account, say), which no setting raises. Besides the limits, which are not configurable:

| Bound | Value |
|---|---|
| Answers read from one pod in one collection (every read but `/varz` and `/healthz`) | 64 MiB |
| Answers read in one collection | 256 MiB |
| What one collection holds once decoded (its structs, lists and strings) | 112 MiB |
| The snapshot one collection stores, as JSON (its parts and connections together, `queue_snapshots`) | 32 MiB |
| What all the collections under way on one server hold together: the decoded answers, then each snapshot until it is stored | 256 MiB |
| Of those 256 MiB, what each collection under way may always hold, whatever the others hold | 16 MiB (256 MiB ÷ 2 ÷ 8 collections) |
| What the collections share beyond their 16 MiB, first come, first served | 128 MiB; so one collection alone holds at most 144 MiB: 112 MiB decoded and its 32 MiB snapshot |
| Requests that read stored snapshots at once on one server (the overview and a cluster's pages) | 3; a request waits at most 5 s for one, then gets 503 with `Retry-After: 2`, and the web UI says *busy* and tries again. A request holds its slot until its answer is written, at most 30 s |
| Streams and consumers decoded per collection, every server's copies included | 5 × `maxStreams` and 5 × `maxConsumers` (NATS keeps at most 5 replicas) |
| Elements of any other list in an answer (routes, gateways, peers, subjects, subscriptions, closed connections) | a fixed number each, from 8 to 4,096; the rest are skipped, not decoded |
| Text kept per list in a stream's, consumer's or server's details (subjects, sources, filter subjects, route peers, gateways) | 8 KiB |
| Clients a push consumer names | 32, each connection once; 10,000 for all consumers together |
| Subscriptions per connection matched against the push consumers | 64 |
| Failed reads a server lists | 32 |

A read that would go over a byte bound is not made (or its answer is dropped), and what does not fit in the
snapshot is not built; the collection says so in the same finding. The snapshot is stored without HTML escaping,
so a name or subject costs at most twice its length as JSON, not six times. These hold when a pod answers with
anything at all. Measured with the hostile answers of the review and of its fix verification:

| Hostile answers | Heap of one collection | Stored |
|---|---|---|
| One `/jsz` of 163,454 streams | +17 MiB | 5,000 streams |
| One `/jsz` of 163,453 push consumers on one subject, and 32 connections named with 255 `<` | +36 MiB (was +2,940 MiB to encode) | 9 MiB; 10,000 client names |
| 40 accounts of 8 MiB of streams with subjects and names of `>`, `<` and `&`, from 3 pods, into PostgreSQL | +123 MiB (was +1,951 MiB) | 19 MiB (was 63 MiB) |
| The same with lists that fill their 8 KiB | +127 MiB | 31 MiB: the 32 MiB bound cut it |
| 20,000 push consumers on one subject and 5,120 connections subscribed 64 times to it | +46 MiB, 0.15 s (was 31.5 s of CPU) | 5,120 connections |
| Eight collections of 40 accounts of 8 MiB at once | about +180 MiB together | 5,000 streams each |
| Three collections that stall while holding all they may, and an honest cluster of 3,000 streams collected meanwhile | the three hold 173 MiB (was 255 MiB) | the honest cluster keeps all 3,000 streams (was 0) |

An honest NATS cluster of 3,000 streams with three replicas holds about 13 MiB while it is collected, so it fits in
its 16 MiB whatever other clusters do; one at the default limits (5,000 streams, 20,000 consumers) holds about
47 MiB, and takes the rest from the shared 128 MiB. A NATS cluster near the limits with three replicas, or with
long subjects, can reach the byte bounds before the limits; the finding says which.

**What reading a snapshot may cost.** Each page reads only what it shows of the stored snapshot: PostgreSQL sends
only the columns the page needs (`readers`, for example), as they are stored, and the server decodes its lists one
element at a time from the database driver's buffer and keeps only what the page shows (the streams page leaves out
each stream's sources, the consumers page each consumer's filter subjects, a series every consumer but its own; a
stream's page keeps its consumers compactly and writes them one at a time). The
subjects page, like the connections page, is filtered, sorted and paged on the server: it keeps each
subscription as 12 bytes and its key, and builds only the rows of the page. The alerts pages read no snapshot. At
most 3 requests read snapshots at once on one server; more wait. Measured with rows at the 32 MiB bound, full of
streams (1,896 with 64 subjects and 64 sources of 128 bytes), of consumers (18,800 with 1.4 KB of filter subjects
each, or 95,000 small ones, spread over 2,000 streams or all on one: 18,300 and 92,000, or 88,290 that each carry
17 one-character filter subjects) or of connections (10,000 of 32 subscriptions of 78 bytes, 30,000 of 10 bytes, or
36,000 of 7 bytes: 1,152,000 rows), each request on a database connection of its own (heap growth at `GOGC=10`;
`TestPagesOfStreamsAtTheBound`, `TestPagesOfConsumersAtTheBound`, `TestPagesOfConnectionsAtTheBound`). Each cell
is the most of those rows, one request / three at once; the driver's buffer for the row, about 32 MiB, is in each:

| Page | Before (v0.9.0-rc.6) | Now | The row that costs most |
|---|---|---|---|
| The overview | +44 / +125 MiB | +40 / +118 MiB | 95,000 consumers |
| A cluster | +44 / +125 MiB | +40 / +115 MiB | 95,000 consumers |
| Streams | +41 / +124 MiB | +41 / +124 MiB | streams |
| A stream | +183 / +419 MiB | +76 / +221 MiB | all the consumers on that stream |
| Consumers | +72 / +219 MiB | +69 / +208 MiB | 95,000 consumers |
| A series (*history*) | +38 / +115 MiB | +35 / +105 MiB | consumers |
| Accounts | +39 / +120 MiB | +36 / +111 MiB | 95,000 consumers |
| Connections | +65 / +169 MiB | +58 / +156 MiB | 36,000 connections |
| Subjects | +81 / +218 MiB | +79 / +226 MiB | 36,000 connections, or streams |
| *Who receives a subject?* | +36 / +110 MiB | +35 / +101 MiB | 30,000 or 36,000 connections |
| Alerts | +0 / +0 MiB | +0 / +0 MiB | none: it reads no snapshot |

One request grows the heap by at most about 80 MiB, and the three that may read at once by at most about
230 MiB on every row measured (the tests hold them to 112 and 288 MiB). In v0.9.0 one row cost more, with
`queues.maxConsumers` raised past 88,000: a stream whose 88,000 or more consumers each carry 17 one-character
filter subjects cost its page up to +115 MiB alone and +342 MiB for three, because each subject was kept as a
string ([#271](https://github.com/Warewave-Technology/olympos/issues/271)). Since v0.9.1 a stream's page keeps
each consumer's filter subjects as the JSON they are stored as, and that row costs +75 / +221 MiB. In
v0.9.0-rc.6 a stream's page was the
exception: it kept and built every consumer of the stream, and was measured only on a row of streams, so a stream
that holds most of the cluster's consumers cost +183 MiB alone and +419 MiB for three. More requests wait for a
slot; while many cycle through the slots, the heap also holds what the garbage collector has not freed yet
(64 subjects pages at once on the row of streams: 258 to 321 MiB at `GOGC=10`; `TestParallelPageReadsAtTheBound`
holds them to 352 MiB). With the 256 MiB the collections under way may hold, what is live at once stays under
about 500 MiB. The heap in use is more: the Go runtime collects garbage when the heap has grown by as much as is
live (`GOGC=100`), and harder only as it nears `GOMEMLIMIT` (819 MiB of the chart's 1 GiB). In the v0.9.0-rc.6 lab
test, with a 13 MB snapshot read in rounds of 1 and 3 pages while collections ran, the heap in use peaked at
650 MiB with about 380 MiB live, and the container at 794 MiB with its page cache, never killed. So expect the
heap to approach `GOMEMLIMIT` under load: that is what it is for. Before, the numbers above that were published
(about 85 MiB per request, 250 MiB for the pages together) were measured on a row of streams only; three subjects
pages of 30,000 connections grew the heap by more than 1 GiB.

**What the database holds.** PostgreSQL stores the snapshot as `json`, each part in its own column of
`queue_snapshots`: it checks the JSON on the way in but does not parse it into a tree, as it did `jsonb` until
v0.9.0-rc.6, and a page reads the columns it needs as they are stored. One snapshot is written at a time per
server, and a connection that wrote or read a snapshot of 1 MiB or more is closed after, so that its backend ends
and gives its memory back (glibc's `malloc`, which the chart's PostgreSQL uses, keeps up to about twice the
largest block it freed). Measured on the chart's PostgreSQL 16.11 (`TestDatabaseMemoryOfASnapshot`), the most
private memory one backend held while it wrote a snapshot or read it for a page (3 at once, twice), and kept
after:

| Snapshot | Before (v0.9.0-rc.6, `jsonb`) | Now |
|---|---|---|
| Like the rc.6 lab test's cluster: 9,000 connections of 7 subscriptions, 1,206 streams, 2,405 consumers (11 MiB of JSON) | writing 143 MiB, kept 117 MiB | writing 47 MiB, reading 24 MiB, kept 0–4 MiB |
| 36,000 connections of 32 subscriptions, at the 32 MiB bound | writing 991 MiB, kept 804 MiB | writing 131 MiB, reading 66 MiB, kept 0–4 MiB |
| 95,000 consumers, at the 32 MiB bound | writing 500 MiB, reading 634 MiB, kept 333 MiB | writing 131 MiB, reading 67 MiB, kept 0–4 MiB |

Before, each of the server's 16 pooled connections could keep that much, and up to 8 collections wrote at once:
in the rc.6 lab test the bundled PostgreSQL (1 GiB) went from 331 to 817 MiB in 4 minutes with only the collector
running, and was OOM-killed four times. Now, per server, Queues writes at most one snapshot (about 131 MiB) at a
time, the stream and consumer samples of at most 2 collections at once, and serves three page reads (about 67 MiB
each) at once. With 8 collections of 95,000 consumers at the bound ending together and three page reads in a
loop, PostgreSQL's own memory peaked at about 360 MiB, about 490 MiB with its 128 MB of shared buffers, within the
chart's 1 GiB (`postgresql.resources`); without the page reads, at about 170 MiB. v0.9.1 wrote the samples of up
to 8 collections at once and peaked at about 510 MiB
([#282](https://github.com/Warewave-Technology/olympos/issues/282)). At the default `queues.maxConsumers` the
samples are about a fifth as large. Size an external database for the same.

**Database size.** Almost all of it is consumer samples: about **0.37 MiB per consumer per day** at `30s`
(about 135 bytes per sample, index included), half that at `1m`. Measured with
`OLYMPOS_QUEUES_LOAD=1 go test -run TestLoad14Days ./internal/queues/` (PostgreSQL 16) for **50 streams with 20
consumers each on 3 servers, at 30 s, for 14 days**, plus 90 days of hourly values:

| Table | Rows | Size |
|---|---|---|
| `queue_consumer_samples` (14 days) | 40.3 million | 5,179 MiB |
| `queue_stream_samples` (14 days) | 2.0 million | 228 MiB |
| `queue_server_samples` (14 days) | 121,000 | 25 MiB |
| `queue_consumer_hourly` (90 days) | 2.2 million | 354 MiB |
| `queue_stream_hourly`, `queue_server_hourly` (90 days) | 114,000 | 18 MiB |
| `queue_snapshots` and the rest | 1,050 | 3 MiB |
| **Total** | | **5.7 GiB** |

Writing one collection of that cluster took 25 to 40 ms; the 10-minute maintenance pass, which rolls up the last
hour, under half a second; reading one consumer's 14 days of samples, 5 ms. Plan the database's disk for the
number of consumers you have, and lower `queues.sampleRetention` or raise `queues.interval` for a large one. The
limits bound the worst case: at the defaults and 30 s, one NATS cluster writes at most 5,000 stream and 20,000
consumer samples per collection, about 9 GiB a day, so lower `queues.maxConsumers` if that is more than your
database should take from one workload.

### `metrics`

[Metrics](metrics.md) (v0.11, SPEC §23, [design](design/metrics-prometheus.md)): the limits of every read of a cluster's own
Prometheus. Olympos stores no metric; each query goes through the cluster's agent when a page asks for it, and
is refused with its reason, never cut, when it goes over a limit. Unset or zero uses the default; each key has a
hard ceiling, and a value over it stops the server at start. Which Prometheus a cluster uses is chosen in
*Settings › Clusters & agents* (admins with scope all), not here.

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `metrics.exploreRole` | string | `operator` | no | The role Explore needs on a cluster: `viewer`, `operator` or `admin`. Metrics are treated as not sensitive by owner decision; set `admin` when your labels may carry personal or sensitive data ([security model](security-model.md#metrics-the-prometheus-tunnel-and-display-tokens-v011)). |
| `metrics.maxRange` | duration | `168h` (7 days) | no | The longest range one query may cover, `1h` to `744h` (31 days). |
| `metrics.dashboardMaxPoints` | int | `1100` | no | Points per series on a dashboard, 100 to 11,000. A panel's step is raised to stay under it, and so is Explore's when the person gives none. |
| `metrics.exploreMaxPoints` | int | `11000` | no | Points per series in Explore, 1 to 11,000, with a step the person gives. A smaller step is refused with its reason, and so is a subquery of more steps. |
| `metrics.dashboardMaxSeries` | int | `500` | no | Series per answer on a dashboard, 1 to 10,000. More is refused: the panel says so and asks to narrow the variables. |
| `metrics.exploreMaxSeries` | int | `2000` | no | Series per answer in Explore, 1 to 10,000. |
| `metrics.exploreMaxSamples` | int | `2000000` | no | Samples (series × steps) an Explore query may make a cluster's Prometheus hold, and all of that cluster's Explore queries at once, 1 to 50,000,000. The count Olympos makes before a query is not in it. An estimate, checked before the query is sent: it stops a query that is heavy by mistake, not one written to exhaust Prometheus. The default suits a Prometheus with 1 GiB of memory ([limits](metrics.md#limits-that-protect-prometheus-and-the-server)). |
| `metrics.maxResponseBytes` | int | `16777216` (16 MiB) | no | The largest answer, 1 MiB to 32 MiB: one cluster's share of the server's 128 MiB decoding budget, so that one answer under it fits whenever the cluster decodes nothing else. Over it, the answer is refused with its reason (422). The agent enforces it too, with 64 KiB to spare so that the server refuses first. |
| `metrics.exploreQueriesPerMinute` | int | `30` | no | Explore queries per person a minute, 1 to 120. Refusals over it are only counted, never logged. |

Fixed, not configurable: Prometheus's `timeout` of 30 s per query; a query of at most 16 KiB; per cluster at most
8 queries in flight (the tunnel's HTTP/2 streams), at most 4 of them one person's or one display's, each waiting
at most 2 s for a slot before 503 with `Retry-After`; three timeouts in a minute of dashboard, war room or display
queries stop a cluster's queries for 30 s, and three of one person's Explore queries stop only that person's
Explore on the cluster; the bytes of answers being decoded at once are at most 128 MiB server-wide, a cluster's
at most a quarter (this bounds the answers' bytes, not the memory decoding takes: decoding allocates about ten
times an answer's size while it reads, most of it garbage at once, and a decoded answer of 16 MiB holds about
13 MiB for as long as the cache or the page keeps it); identical queries share one answer for 15 s in a cache of at
most 64 MiB.

### `clouds`

[Clouds](clouds.md) (v0.10): how often Olympos reads the inventory of each monitored Azure subscription, how much one
run keeps, and how long the history stays. Nothing runs until an admin connects Azure in *Settings › Clouds*; the
identity is configured there, never in this file. The intervals and the limit are the **defaults**: an admin can
change them in *Settings › Clouds* › Collection, which is stored in the database and wins over the file until
changed again.

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `clouds.inventoryInterval` | duration | `15m` | no | How often each monitored subscription's inventory is read through Azure Resource Graph, between `5m` and `24h`. At most 4 subscriptions are read at once; the subscriptions due longest go first. |
| `clouds.maxResources` | int | `50000` | no | The most resources one run keeps of a subscription, 1,000 to 200,000. A run that reaches it stops, marks the subscription *Partly collected* and marks nothing deleted. |
| `clouds.inventoryRetention` | duration | `2160h` (90 days) | no | Keeps inventory runs, deleted resources, risky changes and subscriptions the identity no longer lists. At least `24h`. |
| `clouds.postureInterval` | duration | `1h` | no | How often each monitored subscription's posture is read: the Olympos rules, Defender for Cloud, Azure Policy and Advisor, between `15m` and `24h`. Settable in *Settings › Clouds*. |
| `clouds.costInterval` | duration | `6h` | no | How often each monitored subscription's cost, forecast and budgets are read from Cost Management, between `1h` and `24h`. Settable in *Settings › Clouds*. |
| `clouds.changesInterval` | duration | `15m` | no | How often the Activity Log and resource changes are read for risky changes, between `5m` and `24h`. Settable in *Settings › Clouds*. |

### `restoreRunners`

[Restore runners](install-runner.md): VMs that run the throwaway servers of restore tests. Zero or unset uses the
default; a negative value is refused. The runner process has its own file, `/etc/olympos-runner/runner.yaml`
(every key is in [Installing a restore runner](install-runner.md#5-runneryaml)); this table is the server's side.

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `restoreRunners.offlineAlertAfter` | duration | `5m` | no | `restore_runner.offline` fires after a runner has been offline this long; one `restore_runner.online` follows when it is back. A runner counts as offline after 60 seconds without traffic. |

### `restoreTests`

[Restore tests](restore.md#restore-tests): the limits of the scheduled and manual tests of a backup job. Unset or zero uses the
default; a negative value is refused. A job's own test settings (schedule, databases, maximum duration, image) are
part of the job (`restore_test`).

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `restoreTests.startWindow` | duration | `2h` | no | A queued test that has not started within this time fails with `did not start: <reason>` and sends `restore_test.failed`. The reason is what kept it waiting: no runner that can run tests is connected (or those connected to other Olympos servers did not take it), every runner is busy or has a cleanup pending, no runner has the disk, the restore slots were taken by restore requests, or (native ClickHouse) no ingest session to spare. |
| `restoreTests.perRunner` | int | `1` | no | The most tests one restore runner runs at once. **A value above 1 changes nothing today:** an Olympos server runs one restore test at a time (a test starts only while both of the server's restore slots are free), so a test gets all the disk its runner can give to tests, half its memory (at most 8 GiB, within the runner's `cap_memory_bytes`) and half its CPUs. |

### `reports`

[Scheduled reports](design/scheduled-reports.md) (v0.6).

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `reports.typstBin` | string | `typst` | no | The [Typst](https://typst.app) binary that renders the report PDFs. Path or name on `PATH`; the image and the packages ship the pinned binary (`/usr/lib/olympos/bin/typst` on systemd). It runs with no network, none of the server's environment, a one-minute limit, and only the report's templates, its data and the fonts in the server binary, in a private temporary directory. Missing: `check-config` warns, the server starts, and report PDFs fail with a clear message. |
| `reports.archiveRetentionYears` | int | `7` | no | The `report` tier: where an archive destination locks objects (S3 Object Lock), each archived report's objects are locked this many years from the report's generation. Keep the tier's lifecycle rule at least as long ([install › Archived scheduled reports](install.md#archived-scheduled-reports)). Between 1 and 100. A change applies to reports archived after it. |
| `reports.maxDefinitions` | int | `200` | no | How many report definitions the install may hold. Disabled ones count: a definition is never deleted. A create above it answers 409. |
| `reports.maxDefinitionsPerOwner` | int | `25` | no | How many of them one person may own (the owner is whoever saved a definition last), so that one `report-admin` cannot use up the install's limit. At most `reports.maxDefinitions`. |

### `email`

Outgoing email over SMTP (v0.6), for [scheduled reports](reports.md#how-a-report-is-sent). Optional: without
`email.smtp.host` a global admin sets it in **Settings › Email**, and these keys are not read. With it, this block
is the server's email settings and *Settings › Email* shows them read-only. A block that is set but wrong stops the
server from starting (`check-config` names the key). See [install › Email](install.md#email-smtp).

| Key | Type | Default | Required | Description |
|---|---|---|---|---|
| `email.smtp.host` | string | — | no | The mail server, a host name or IP address. Setting it turns the block on. |
| `email.smtp.port` | int | `587` (`starttls`), `465` (`tls`) | no | Its submission port. |
| `email.smtp.encryption` | `starttls` \| `tls` | `starttls` | no | STARTTLS (a server that does not offer it is refused) or implicit TLS. Plain SMTP is not offered. |
| `email.smtp.caFile` | path | — | no | Private CAs (PEM) added to the system CAs for the server's certificate. The certificate is always verified; there is no way to skip it. |
| `email.smtp.auth` | `password` \| `none` | `password` with a username, else `none` | no | `none`: a relay that accepts the server by its address. |
| `email.smtp.username` | string | — | with `password` | The SMTP user. |
| `email.smtp.passwordRef` | `kv://` ref | — | with `password` | Its password, read from Key Vault at each send (reserved: never referable from the UI). |
| `email.smtp.from` | string | — | yes | The sender, `Name <address>` or an address. |
| `email.smtp.replyTo` | address | — | no | Reply-To of the reports. |
| `email.allowedDomains` | list | `[]` | no | The recipient domains, matched exactly (a subdomain is listed on its own). Empty: no report email can go anywhere. |
| `email.maxAttachmentMB` | int | `10` | no | A larger PDF is left in the archive and the email says so. 0 to 100. |

### Validation errors

Validation collects every problem and fails with `invalid config: <problem>; <problem>`. The problems are:

| Message | Fix |
|---|---|
| `publicURL is required` | Set `publicURL`. |
| `publicURL must be an absolute URL` | Include scheme and host, e.g. `https://olympos.example.com`. |
| `publicURL must be https (set devMode for local http)` | Use `https`. `devMode` exists only in dev builds. |
| `agentGatewayURL is required` | Set `agentGatewayURL` (`host:port`). |
| `auth.mode must be local or entra, not "…"` | Use one of the two, lower case. |
| `entra.tenantID and entra.clientID are required with auth.mode: entra` | Set both, or use `auth.mode: local`. |
| `keyVault.name is required` | Set `keyVault.name` (provider `azure`). |
| `keyVault.provider=local is only allowed with devMode` | Use `azure`. |
| `devMode is only available in development builds (go build -tags dev); ...` | Remove `devMode` and `OLYMPOS_DEV_MODE`. |
| `listen.tlsCertFile and listen.tlsKeyFile must be set together` | Set both or neither. |
| `gateway.tlsCertFile and gateway.tlsKeyFile must be set together` | Set both or neither. |
| `ingest.tlsCertFile and ingest.tlsKeyFile must be set together` | Set both or neither. |
| `ingest.url must be an absolute https (or http) URL with a host` / `ingest.url must be only scheme, host and port, with no path or query` | Fix the URL, or leave `ingest.url` out to keep the endpoint off. |
| `ingest.url must be https unless devMode is on` | Use an `https` URL. Plain HTTP is for a lab on a dev build (`devMode`). |
| `ingest.tlsCertFile needs an https ingest.url` / `listen.ingest must not be empty while ingest.url is set` | Use an `https` URL with certificate files; set `listen.ingest` to an address or leave it out for `:9444`. |
| `ingest.maxRuns must be positive` / `ingest.maxRunDuration must be positive` | Use a positive value, or leave the key out for the default. |
| `restoreTests.startWindow must be positive` / `restoreTests.perRunner must be positive` | Use a positive value, or leave the key out for the default. |
| `ingest.maxRunBytes must be 0 (automatic) or positive` | Use a byte count, or `0` (or leave the key out) for the automatic limit. |
| `ingest.url cannot be set while experimental.multiReplica is true: ingest sessions live in one server process` | Run one server instance for native ClickHouse backups, or leave `ingest.url` unset. |
| `backup.s3PartSizeMiB must be between 5 and 5120` | Fix the value. |
| `set database.dsn or database.dsnRef, not both` | Remove one. `OLYMPOS_DATABASE_DSN` counts as `dsn`. |
| `synthetic.<key> must not be negative` | Use a positive value, or leave the key out for the default. |
| `queues.interval must be between 15s and 5m` | Fix the value, or leave the key out for 30 s. |
| `queues.sampleRetention must be whole days (24h, 48h, ...), at least 24h` | Use a multiple of `24h`, or leave the key out for 14 days. |
| `queues.hourlyRetention must be at least queues.sampleRetention` | Raise it, or leave the key out for 90 days. |
| `queues.maxStreams must be between 1 and 50000` (and `maxConsumers`, `maxAccounts`, `maxConnections` with their ceilings) | Fix the value, or leave the key out for the default. |
| `reports.archiveRetentionYears must be between 1 and 100` | Fix the value, or leave the key out for 7 years. |
| `reports.maxDefinitions and reports.maxDefinitionsPerOwner must be positive, the second at most the first` | Fix the values, or leave the keys out for 200 and 25. |
| `email.<key>: …` (for example `email.smtp.encryption: starttls or tls: plain SMTP is not offered`) | Fix the key named. The block needs `email.smtp.host` and `email.smtp.from`; `auth: password` needs `username` and `passwordRef`. |
| `email: set email.smtp.host too, or leave the email block out and use Settings › Email` | Set the host, or remove the block. |

YAML errors appear as `parse <file>: ...`. Errors the server reports only at start include
`unknown keyVault.provider`, `azure credential: ...`, `resolve database dsn: ...`,
`read database.passwordFile: ...`, `load hmac key: ...`, `read target CA bundle: ...` and
`backup.storageCABundleFile: ...`. See [troubleshooting.md](troubleshooting.md).

## Server Helm values (`deploy/helm/olympos-server`)

| Value | Default | What it sets |
|---|---|---|
| `image.repository` | `ghcr.io/warewave-technology/olympos-server` | Server image. |
| `image.tag` | `""` (chart `appVersion`) | Image tag. |
| `image.digest` | `""` | When set, used instead of the tag (`repository@digest`). Pin by digest in production. |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | Pod `imagePullSecrets`. |
| `replicas` | `1` | Deployment replicas. Values above 1 fail the render unless `experimental.multiReplica` is `true`. |
| `experimental.multiReplica` | `false` | Renders `experimental.multiReplica` into the config. When `false` the Deployment uses the `Recreate` strategy. |
| `olympos.*` | see below | Rendered into `config.yaml` under `olympos:`. |
| `postgresql.bundled` | `true` | Deploy a single-instance PostgreSQL (StatefulSet, Service, NetworkPolicy that admits only the server pods, and a Secret `<release>-postgresql` with a generated password kept across upgrades and uninstall). |
| `postgresql.existingSecret` | `""` | A Secret with the key `password` for the bundled PostgreSQL. Set, the chart renders no password Secret and generates nothing: required with Argo CD, Flux and other tools that render with `helm template`, where the generated password would change on every sync ([install.md](install.md#install-with-argo-cd-or-flux)). |
| `postgresql.image` | `docker.io/library/postgres:16.11-bookworm@sha256:…` | Bundled PostgreSQL image. |
| `postgresql.size` | `8Gi` | PVC size. |
| `postgresql.storageClass` | `""` | PVC storage class (cluster default when empty). |
| `postgresql.resources` | requests `100m`/`256Mi`, limit `1Gi` memory | Enough for Queues at its bounds: see [what the database holds](#queues). |
| `postgresql.nodeSelector` | `{}` | |
| `workloadIdentity.enabled` | `true` | Adds the pod label `azure.workload.identity/use: "true"` and mounts the service account token. |
| `workloadIdentity.clientID` | `""` | ServiceAccount annotation `azure.workload.identity/client-id` (only when set and `enabled`). |
| `service.type` / `service.port` / `service.nodePort` | `ClusterIP` / `80` / `null` | UI Service `<release>` (targets container port 8080). |
| `gatewayService.type` / `port` / `nodePort` | `LoadBalancer` / `8443` / `null` | Gateway Service `<release>-gateway` (targets container port 8443). |
| `gatewayService.annotations` | `service.beta.kubernetes.io/azure-load-balancer-internal: "true"` | Gateway Service annotations. |
| `gatewayService.externalTrafficPolicy` | `Cluster` | `Cluster` or `Local`, rendered for a `LoadBalancer` or `NodePort` type only (`Local` with another type fails the render). With `Cluster`, Kubernetes usually replaces a client's address with a node's, and the gateway sees that address. A restore runner's `source_cidr` and the alert for its identity used from another host need the runner's own address: set `Local` ([Installing a restore runner › Network](install-runner.md#network)). |
| `ingress.enabled` | `false` | Render an Ingress to the UI Service. |
| `ingress.className` | `""` | `ingressClassName`. |
| `ingress.host` | `olympos.contoso.internal` | Ingress host. |
| `ingress.tlsSecretName` | `""` | TLS Secret for the Ingress; no `tls` block when empty. |
| `ingress.annotations` | `{}` | |
| `ingestService.type` / `port` / `nodePort` | `ClusterIP` / `9444` / `null` | Ingest Service `<release>-ingest` (targets container port 9444), the S3 endpoint of native ClickHouse backups. Rendered only when `olympos.ingest.url` is set. Use an internal `LoadBalancer` for ClickHouse outside the cluster. |
| `ingestService.annotations` | `{}` | Ingest Service annotations. |
| `gatewayTLSSecret` | `""` | A `kubernetes.io/tls` Secret with your own gateway certificate. Mounted at `/etc/olympos/gateway-tls` and rendered as `gateway.tlsCertFile`/`tlsKeyFile`. |
| `ingestTLSSecret` | `""` | A `kubernetes.io/tls` Secret with your own ingest certificate. Mounted at `/etc/olympos/ingest-tls` and rendered as `ingest.tlsCertFile`/`tlsKeyFile`; used only when `olympos.ingest.url` is set. Empty: the internal CA issues one for the host of `olympos.ingest.url`. |
| `localKeyVault.persistence.enabled` / `size` / `storageClass` | `false` / `64Mi` / `""` | **Dev only.** PVC for `keyVault.provider: local`; an `emptyDir` is used when disabled. |
| `trivyCache.persistent` | `true` | PVC `<release>-trivy-cache` at `/var/cache/trivy`. When `false`, an `emptyDir` with `sizeLimit` = `size`. |
| `trivyCache.size` / `storageClass` | `10Gi` / `""` | |
| `resources` | requests `200m`/`256Mi`, limit `1Gi` memory | Server container. |
| `goMemLimitPercent` | `80` | Sets the server's `GOMEMLIMIT` to this percentage of `resources.limits.memory` (`819MiB` of `1Gi`): the Go runtime collects garbage harder as the heap nears it, so that the heap stays under the memory limit instead of growing to about twice what is live (`GOGC=100`). Held to 100 (`150` sets 100 %); a fraction is kept (`80.9` sets `828MiB` of `1Gi`). Nothing is set when there is no memory limit, or when it is `0` or less. A value that is not a number (`true`, `80%`), or that gives under `64MiB`, fails the install. |
| `goMemLimit` | `""` | Sets `GOMEMLIMIT` outright, in place of `goMemLimitPercent`, in Go's units, not Kubernetes': a whole number with `B`, `KiB`, `MiB`, `GiB` or `TiB` (`800MiB`, not `800Mi`), or `off`. Any other value fails the install (`goMemLimit "800Mi" is not a Go memory limit`): the Go runtime refuses it at start and the server would crash-loop, and a bare number would be bytes. So does a value under `64MiB` (the garbage collector would run almost all the time) or over `1024TiB` (the runtime cannot read it). A `GOMEMLIMIT` in `extraEnv` comes later, wins, and is not checked. |
| `nodeSelector` / `tolerations` / `affinity` | `{}` / `[]` / `{}` | Server pod. |
| `podAnnotations` | `{}` | Server pod. |
| `terminationGracePeriodSeconds` | `60` | Server pod. A stop takes up to about 45 seconds (HTTP shutdown, the workers, the runner streams, the gateway); Kubernetes' own default of 30 would kill it first. Do not lower it below 50. |
| `nfsMounts` | `[]` | Volumes for NFS destinations: each entry is `name` plus any Kubernetes volume source, mounted at `/var/lib/olympos/nfs/<name>`. |
| `extraEnv` | `[]` | Extra container environment variables. |
| `extraVolumes` / `extraVolumeMounts` | `[]` / `[]` | Extra volumes and mounts for the server container. |

The `olympos:` defaults in `values.yaml` are: `publicURL: https://olympos.contoso.internal`,
`agentGatewayURL: olympos-gw.contoso.internal:8443`, `devMode: false`, `auth.mode: ""` (see below), empty `entra.*`, `bootstrapAdmins: []`,
`keyVault: {provider: azure, name: "", kekName: olympos-kek, hmacSecretName: olympos-hmac,
managedIdentityClientID: ""}`, `database.dsnRef: ""`, `slack.botTokenRef: ""`, `deadMansSwitch.url: ""`,
`backup: {globalConcurrency: 4, perClusterConcurrency: 2}`, `changeRequests.ttl: 72h`,
`ingest: {url: "", maxRuns: 4, maxRunDuration: 6h, maxRunBytes: 0}`. Native ClickHouse backups are off until you set
`olympos.ingest.url`, for example the in-cluster Service,
`https://<release>-ingest.<namespace>.svc:9444` (see [`ingest`](#ingest)). You must at least
set `publicURL`, `agentGatewayURL` and `keyVault.name`, and for Entra ID sign-in `auth.mode: entra`,
`entra.tenantID` and `entra.clientID`.

### What the chart sets for you

- **`listen`:** always `http: ":8080"`, `gateway: ":8443"`, `metrics: ":9090"` (and `ingest: ":9444"` when `olympos.ingest.url` is set), because the container ports are
  fixed to match. Other `olympos.listen` keys you set are kept, so `listen.tlsCertFile`/`tlsKeyFile` (UI over
  HTTPS without an ingress) work with a mounted Secret.
- **`ingest`:** only when `olympos.ingest.url` is set: the container port 9444, the Service, `spillDir:
  /var/lib/olympos/ingest-spill` with an `emptyDir` volume of `maxRuns` × 1Gi + 1Gi (5Gi with the default 4
  runs; the chart computes it from `olympos.ingest.maxRuns`), and with `ingestTLSSecret` the
  `tlsCertFile`/`tlsKeyFile` and the mount. Other `olympos.ingest` keys are kept.
- **`auth.mode`:** yours when set (`local` or `entra`, anything else fails the render). Left empty, the chart
  renders `local`, unless `olympos.entra.tenantID`, `olympos.entra.clientID` or `olympos.bootstrapAdmins` is
  set: then the render fails and asks for `olympos.auth.mode`, so that an Entra install upgraded to v0.5 never
  switches to local accounts by itself.
- **`experimental.multiReplica`:** from the top-level `experimental.multiReplica` value.
- **`gateway.tlsCertFile`/`tlsKeyFile`:** when `gatewayTLSSecret` is set; other `olympos.gateway` keys such as
  `extraSANs` are kept.
- **`database`:** with `postgresql.bundled: true` the chart replaces the whole `olympos.database` section with
  `dsn: postgres://olympos@<release>-postgresql.<namespace>.svc:5432/olympos?sslmode=disable` and
  `passwordFile: /etc/olympos/db/password`. Setting `olympos.database.dsn` or `dsnRef` together with
  `bundled: true` fails the render. With `bundled: false`, `olympos.database.dsnRef` (or `dsn`) is required;
  the render fails without one.
- **Environment:** `TMPDIR=/tmp` and `HOME=/tmp`.

### Setting a config key that has no Helm value

The `olympos:` block is passed through as is, so any key from the tables above can be set under it, for
example:

```yaml
olympos:
  backup:
    s3PartSizeMiB: 64
  agents:
    offlineAlertAfter: 10m
  security:
    trivyDBRepo: registry.example.internal/trivy-db
```

The sections the chart sets (above) are merged with yours: the listen addresses, `experimental.multiReplica`
with `gatewayTLSSecret` the gateway certificate files, with `ingestTLSSecret` the ingest certificate files,
and `ingest.spillDir` are the chart's; everything else you set in
them is kept. `olympos.database` is replaced when `postgresql.bundled` is `true`.

Keys that point at files (`targetTLS.caBundleFile`, `backup.storageCABundleFile`, `audit.kubescapeArtifacts`,
`database.passwordFile` with an external database) need the file in the pod. Mount it with `extraVolumes`
and `extraVolumeMounts`:

```yaml
olympos:
  targetTLS:
    caBundleFile: /etc/olympos/target-ca/ca.crt
extraVolumes:
  - name: target-ca
    configMap: {name: olympos-target-ca}
extraVolumeMounts:
  - {name: target-ca, mountPath: /etc/olympos/target-ca, readOnly: true}
```

`extraEnv` can set the [environment variables](#environment-variables) the server reads, including the
overrides `OLYMPOS_PUBLIC_URL`, `OLYMPOS_ENTRA_TENANT_ID`, `OLYMPOS_ENTRA_CLIENT_ID` and
`OLYMPOS_DATABASE_DSN`.

## Agent Helm values (`deploy/helm/olympos-agent`)

*Dashboard › Add cluster* generates the install command with `server`, `clusterName`, `bootstrapToken`,
`serverCA` (and `bench.enabled=true` when chosen). The agent is configured only through environment
variables that the chart renders; the chart has no `extraEnv`.

| Value | Default | What it sets |
|---|---|---|
| `server` | `""` | **Required.** Gateway `host:port` (`OLYMPOS_SERVER`). |
| `bootstrapToken` | `""` | **Required on first install.** One-time enrollment token (valid 1 h), stored in the Secret `olympos-agent-identity` (and, while the probe has no certificate, in `olympos-probe-identity`: the same token enrolls the agent and the probe once each). A token issued again for a cluster that already has a probe (*Show install command*) enrolls only the agent; use *Install probe* for the probe. Once the agent has enrolled (the Secret holds `tls.crt`), upgrades keep the Secret and ignore this value. |
| `identity.manageSecrets` | `true` | The chart writes `bootstrapToken` into the identity Secrets and keeps what the agent enrolled, with Helm's `lookup`. `false`: the chart renders neither Secret and needs no `bootstrapToken`; create them once on the cluster with the token (the GitOps tab of *Add cluster* and *Install probe*). Required with Argo CD, Flux and other tools that render with `helm template` ([install.md](install.md#install-with-argo-cd-or-flux)). |
| `serverCA` | `""` | **Required.** Base64-encoded PEM of the Olympos internal CA. Rendered into the ConfigMap `olympos-agent-ca` and mounted at `/etc/olympos/ca.crt`; the agent pins it. |
| `serverName` | `""` | TLS server name override (`OLYMPOS_SERVER_NAME`). Empty: the host part of `server`. |
| `clusterName` | `""` | Not used by any chart template. The agent's identity comes from its enrolled certificate. |
| `providerOverride` | `""` | `OLYMPOS_PROVIDER_OVERRIDE`. One of `azure`, `aws`, `gcp`, `oracle`, `huawei`, `onprem` (`on-prem` is accepted as `onprem`); other values are ignored. Applied only while the cluster has no override set in the UI. |
| `image.repository` | `ghcr.io/warewave-technology/olympos-agent` | |
| `image.tag` | `""` (chart `appVersion`) | |
| `image.digest` | `""` | When set, used instead of the tag. |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | |
| `maxTunnels` | `16` | Concurrent tunnels the agent accepts (`OLYMPOS_MAX_TUNNELS`). |
| `manageNamespace` | `false` | Render the release Namespace with Pod Security `restricted` (enforce and warn) labels. Set when Helm should own the namespace. |
| `sensitiveData.enabled` | `true` | Scan ConfigMaps for credentials on the agent (`OLYMPOS_SENSITIVE_DATA`). Only the location and rule are reported. |
| `sensitiveData.excludeNamespaces` | `[kube-system, kube-public, kube-node-lease, olympos-system, olympos-bench]` | Namespace globs not scanned (`OLYMPOS_SENSITIVE_DATA_EXCLUDE`). Also applies to the Secret inventory. An empty list excludes nothing. |
| `secretsInventory.enabled` | `false` | Opt-in Secret inventory (key names only). Adds `list`/`watch` on `secrets` to the agent's ClusterRole and sets `OLYMPOS_SECRETS_INVENTORY`. Read [security-model.md](security-model.md) first: RBAC cannot limit this to metadata. |
| `bench.enabled` | `false` | Enable kube-bench (`OLYMPOS_BENCH_ENABLED`). Renders the bench Namespace (Pod Security `privileged`), a Role/RoleBinding there, and the optional Kyverno exceptions. |
| `bench.maxParallel` | `3` | Concurrent kube-bench jobs (`OLYMPOS_BENCH_MAX_PARALLEL`; values below 1 become 1). |
| `bench.namespace` | `olympos-bench` | Namespace for kube-bench jobs (`OLYMPOS_BENCH_NAMESPACE`). |
| `bench.imageRepository` | `""` (Docker Hub) | Pull the pinned kube-bench digest from a mirror (`OLYMPOS_BENCH_IMAGE_REPOSITORY`), e.g. `ghcr.io/warewave-technology/kube-bench`, signed by each release. A repository only: a tag or digest is refused. The digest stays the one in the agent binary. See [Installing › The kube-bench image](install.md#the-kube-bench-image). |
| `bench.imagePattern` | `""` | Image match in the legacy Kyverno PolicyException only; `""` follows `bench.imageRepository` (`<repository>:*@sha256:*`). |
| `bench.kyverno.legacyException` | `false` | Render a `kyverno.io/v2` PolicyException for all policies (Kyverno ≤ 1.19 with `kyverno.io` policies; Kyverno 1.20 rejects this kind). |
| `bench.kyverno.policyRefs` | `[]` | Render a `policies.kyverno.io/v1` PolicyException naming these policies (Kyverno CEL policies), e.g. `[{name: require-run-as-nonroot, kind: ValidatingPolicy}]`. |
| `runtime.enabled` | `false` | [Runtime detection](runtime-security.md) with Falco (v0.5). Renders the runtime Namespace (Pod Security `privileged`), the Falco DaemonSet and its ConfigMaps, and one Role/RoleBinding there that lets the agent get, list and watch pods and read `pods/log`. Nothing cluster-wide. The agent follows the Falco pods' logs (`OLYMPOS_RUNTIME_ENABLED`). |
| `runtime.hostEvents` | `false` | Keep events of processes on the node itself (`container.id=host`) as events of the workload `Node/<name>` (`OLYMPOS_RUNTIME_HOST_EVENTS`). `false`: the agent drops and counts them. |
| `runtime.maxEventsPerMinute` | `600` | Events the agent sends per minute (`OLYMPOS_RUNTIME_MAX_EVENTS_PER_MINUTE`). One workload may send a tenth of it (at least 1). The first event of each rule in each workload in a minute goes even over the cap, up to the cap again. More are counted per rule and not sent. |
| `runtime.baseline.enabled` | `false` | The process baseline (`OLYMPOS_RUNTIME_BASELINE`). Adds a Falco rule that matches every program a container starts. The agent sends each new (program, parent program) pair per workload and image, never as events, and Olympos opens an incident for a pair it did not learn. |
| `runtime.baseline.learnDays` | `7` | How long Olympos learns each workload's programs per image (`OLYMPOS_RUNTIME_BASELINE_LEARN_DAYS`, 1–90). |
| `runtime.namespace` | `olympos-runtime` | Namespace for Falco. |
| `runtime.imageRepository` | `""` (Docker Hub) | Pull the pinned Falco digest from a mirror, e.g. `ghcr.io/warewave-technology/falco`, signed by each release. A repository only. The tag and digest stay the ones in the chart. See [Installing › The Falco image](install.md#the-falco-image). |
| `runtime.customRulesConfigMap` | `""` | A ConfigMap of yours in the runtime namespace with Falco rules files. Falco loads them last, after its default rules and the Olympos rules. The DaemonSet does not start while the ConfigMap is missing. |
| `runtime.privileged` | `false` | `false`: Falco runs with the capabilities of the modern eBPF probe's least-privileged mode (`BPF`, `PERFMON`, `SYS_RESOURCE`, `SYS_PTRACE`). `true`: a privileged container, for kernels where that mode does not load. |
| `runtime.seccompProfile` | `{type: RuntimeDefault}` | The Falco pod's seccomp profile. `{type: Unconfined}` for a container runtime whose default profile stops the probe (the sensor shows *Driver failed* with `Operation not permitted`). A privileged container (`runtime.privileged`) runs unconfined anyway. |
| `runtime.resources` | requests `100m`/`512Mi`, limit `1Gi` memory | Falco pods. |
| `runtime.nodeSelector` / `runtime.tolerations` / `runtime.priorityClassName` | `{}` / `[{operator: Exists}]` / `""` | Falco pods. By default Falco runs on every node but control-plane ones, tainted ones included. |
| `runtime.controlPlane` | `false` | `false`: Falco stays off nodes labelled `node-role.kubernetes.io/control-plane` or `node-role.kubernetes.io/master` (a node affinity), and the agent leaves them out of the sensor report (`OLYMPOS_RUNTIME_CONTROL_PLANE`). `true`: Falco runs there too. A sensor there can read the node's cluster-admin credentials if it is compromised ([Security model](security-model.md)). |
| `runtime.kyverno.legacyException` / `runtime.kyverno.policyRefs` | `false` / `[]` | Kyverno exceptions for the Falco pods, as `bench.kyverno.*` for kube-bench. |
| `resources` | requests `50m`/`64Mi`, limit `256Mi` memory | |
| `nodeSelector` / `tolerations` / `affinity` / `podAnnotations` | `{}` / `[]` / `{}` / `{}` | Agent pod. |
| `probe.enabled` | `true` | Install `olympos-probe` (synthetic monitoring) next to the agent: the Deployment, ServiceAccount and Secret `olympos-probe-identity`, the agent's Role on that Secret, and `OLYMPOS_PROBE_ENABLED`. The probe's ServiceAccount has no RBAC and no token. `false`: none of these, and the cluster shows *Probe: not installed*. On a cluster that already had a probe, Olympos shows it *offline* and its alerts keep firing: also choose *Revoke probe* ([Synthetic monitoring](synthetic-monitoring.md#install-the-probe)). |
| `probe.replicas` | `1` | Probe replicas. Runs are idempotent by run id. |
| `probe.image.repository` | `ghcr.io/warewave-technology/olympos-probe` | |
| `probe.image.tag` | `""` (chart `appVersion`) | |
| `probe.image.digest` | `""` | When set, used instead of the tag. |
| `probe.image.pullPolicy` | `IfNotPresent` | |
| `probe.bootstrapToken` | `""` | One-time probe token from *Settings › Clusters & agents › Install probe*. The chart adds it to the Secret `olympos-probe-identity` and keeps what is there; the agent enrolls the probe with it. A new cluster does not need it: the agent enrolls the probe with `bootstrapToken`. Without either, the upgrade succeeds and the probe waits. The chart does not write the same token twice (it keeps the token's SHA-256 in the annotation `olympos.io/bootstrap-token-sha256`), so `--reuse-values` does not replay a spent token. |
| `probe.maxConcurrency` | `20` | Runs one replica runs at once (`OLYMPOS_PROBE_MAX_CONCURRENCY`, 1 to 1000). |
| `probe.networkPolicy.egressCIDRs` | `[]` | Non-empty: a NetworkPolicy lets the probe pods reach only these CIDRs, plus the cluster DNS (`probe.networkPolicy.dns`). Include the Olympos gateway (`server`) and the allowlisted hosts. The host allowlist in Olympos applies either way. |
| `probe.networkPolicy.dns.namespaceSelector` / `.podSelector` / `.ports` | empty: `kubernetes.io/metadata.name: kube-system` / `k8s-app: kube-dns` / UDP and TCP 53 | The DNS pods the NetworkPolicy allows. A field you set replaces its default as a whole; an unset or empty one keeps it (the defaults are in the template, so Helm does not merge your labels into them). **OpenShift**: `namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: openshift-dns}}`, `podSelector: {matchLabels: {dns.operator.openshift.io/daemonset-dns: default}}`, `ports: [{protocol: UDP, port: 5353}, {protocol: TCP, port: 5353}]` (the DNS pods listen on 5353). **NodeLocal DNSCache**: the cache answers on the node, not in a DNS pod, so add the nameserver address from the pod's `/etc/resolv.conf` to `egressCIDRs` (usually `169.254.20.10/32`, or the `kube-dns` Service IP when the cache listens on it). |
| `probe.resources` | requests `20m`/`32Mi`, limit `128Mi` memory | `GOMEMLIMIT` follows the memory limit. |
| `probe.nodeSelector` / `probe.tolerations` / `probe.affinity` | `{}` / `[]` / `{}` | Probe pods. `imagePullSecrets` applies to them too. |

## Environment variables

### Server

| Variable | Effect |
|---|---|
| `OLYMPOS_CONFIG` | Config file path when `-config` is not given. |
| `OLYMPOS_PUBLIC_URL` | Overrides `publicURL` when non-empty. |
| `OLYMPOS_ENTRA_TENANT_ID` | Overrides `entra.tenantID` when non-empty. |
| `OLYMPOS_ENTRA_CLIENT_ID` | Overrides `entra.clientID` when non-empty. |
| `OLYMPOS_AUTH_MODE` | Overrides `auth.mode` when non-empty. |
| `OLYMPOS_DATABASE_DSN` | Overrides `database.dsn` when non-empty. Fails validation if `database.dsnRef` is also set. |
| `OLYMPOS_DEV_MODE` | `1` sets `devMode: true`. **Dev build only**; a release binary then refuses the config. |
| `OLYMPOS_AGENT_CHART` | Chart reference in the generated agent install command. Default `oci://ghcr.io/warewave-technology/charts/olympos-agent`. |
| `OLYMPOS_AGENT_INSTALL_SETS` | Extra `--set` entries for the generated agent install command, as `k=v,k2=v2` (e.g. an image mirror). Entries without `=`, or containing spaces, tabs or any of `` ; \| & $ ` ' " ``, are dropped without a warning. |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_CERTIFICATE_PATH`, … | Read by the Azure SDK default credential chain, used when `keyVault.managedIdentityClientID` is empty. On systemd, put them in `/etc/olympos/environment` (the unit's optional `EnvironmentFile`). |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` (and lower case) | Used by the S3 client and passed to trivy, kubescape and polaris. |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Passed to trivy, kubescape and polaris. `SSL_CERT_FILE` is also the CA bundle for `pg_dump` when its libpq is older than 16. |
| `PATH` | Used to find `kubescape`, `polaris`, `trivy` (when not absolute paths) and the fallback `pg_dump`. |

Child processes (trivy, kubescape, polaris) see only the variables above, never the full server
environment. `GOMEMLIMIT`, read by the Go runtime, is the server's soft memory limit: the Helm chart sets it to
80 % of the container's memory limit (`goMemLimitPercent`); on systemd, set it in `/etc/olympos/environment` to
about 80 % of the memory the server may use. Typst (report PDFs) sees none of them. `OLYMPOS_TEST_PG_DSN`, `OLYMPOS_REQUIRE_DB` and `OLYMPOS_REQUIRE_DOCKER` are for the test suite
only.

### Agent

The chart sets all of these except `OLYMPOS_HEALTH_ADDR` and `OLYMPOS_IDENTITY_SECRET`, which keep their
defaults.

| Variable | Default | Effect |
|---|---|---|
| `OLYMPOS_SERVER` | — | **Required.** Gateway `host:port`. |
| `OLYMPOS_SERVER_NAME` | host of `OLYMPOS_SERVER` | TLS server name. |
| `OLYMPOS_SERVER_CA_FILE` | `/etc/olympos/ca.crt` | Pinned server CA. |
| `POD_NAMESPACE` | `olympos-system` | Namespace of the identity Secret (the chart sets it from the pod). |
| `OLYMPOS_IDENTITY_SECRET` | `olympos-agent-identity` | Identity Secret name. The chart's Role allows only the default name. |
| `OLYMPOS_PROVIDER_OVERRIDE` | — | See `providerOverride`. |
| `OLYMPOS_MAX_TUNNELS` | `16` | Integer. |
| `OLYMPOS_BENCH_ENABLED` | off | On only when `true`. |
| `OLYMPOS_BENCH_NAMESPACE` | `olympos-bench` | |
| `OLYMPOS_BENCH_MAX_PARALLEL` | `3` | Integer. |
| `OLYMPOS_SENSITIVE_DATA` | on | Off only when `false`. |
| `OLYMPOS_SENSITIVE_DATA_EXCLUDE` | the five system namespaces | Comma-separated globs. Unset: the default list. Set but empty: nothing excluded. |
| `OLYMPOS_SECRETS_INVENTORY` | off | On only when `true`. |
| `OLYMPOS_PROBE_ENABLED` | off | On only when `true` (`probe.enabled`): the agent enrolls and renews the probe's identity. |
| `OLYMPOS_RUNTIME_ENABLED` | off | On only when `true` (`runtime.enabled`): the agent follows the logs of the Falco pods, redacts their events and sends them. |
| `OLYMPOS_RUNTIME_NAMESPACE` | `olympos-runtime` | Where the Falco pods run (`runtime.namespace`). |
| `OLYMPOS_RUNTIME_HOST_EVENTS` | off | `runtime.hostEvents`. |
| `OLYMPOS_RUNTIME_CONTROL_PLANE` | off | `runtime.controlPlane`: off, the sensor report leaves control-plane nodes out. |
| `OLYMPOS_RUNTIME_MAX_EVENTS_PER_MINUTE` | `600` | `runtime.maxEventsPerMinute`; at least 1. |
| `OLYMPOS_RUNTIME_BASELINE` | off | `runtime.baseline.enabled`. |
| `OLYMPOS_RUNTIME_BASELINE_LEARN_DAYS` | `7` | `runtime.baseline.learnDays`; 1 to 90. |
| `OLYMPOS_PROBE_IDENTITY_SECRET` | `olympos-probe-identity` | Secret the agent keeps the probe's identity in. The chart's Role allows only the default name. |
| `OLYMPOS_HEALTH_ADDR` | `127.0.0.1:8081` | Health endpoint used by `olympos-agent health` (the liveness probe). Must start with `127.0.0.1:` or `localhost:`. |

A non-integer `OLYMPOS_MAX_TUNNELS` or `OLYMPOS_BENCH_MAX_PARALLEL`, a missing `OLYMPOS_SERVER`, or a
non-local `OLYMPOS_HEALTH_ADDR` stops the agent at start.

### Probe

The chart sets all of these. The probe reads no Kubernetes API and gets no token.

| Variable | Default | Effect |
|---|---|---|
| `OLYMPOS_SERVER` | — | **Required.** Gateway `host:port`, the agent's. |
| `OLYMPOS_SERVER_NAME` | host of `OLYMPOS_SERVER` | TLS server name. |
| `OLYMPOS_PROBE_IDENTITY_DIR` | `/etc/olympos-probe` | `tls.crt` and `tls.key` from `olympos-probe-identity` and `ca.crt` from `olympos-agent-ca`, in one projected volume. The probe reloads them when they change. |
| `OLYMPOS_PROBE_MAX_CONCURRENCY` | `20` | Integer, 1 to 1000. |
| `OLYMPOS_HEALTH_ADDR` | `127.0.0.1:8082` | Health endpoint used by `olympos-probe health` (the liveness probe). Loopback only. |
| `GOMEMLIMIT` | the memory limit | Go runtime soft memory limit. |

A missing `OLYMPOS_SERVER`, an out-of-range `OLYMPOS_PROBE_MAX_CONCURRENCY` or a non-loopback
`OLYMPOS_HEALTH_ADDR` stops the probe at start.

## Examples

### Minimal `config.yaml` (systemd)

This passes validation. The tool and `pg_dump` paths are the ones the package installs; with the
defaults (`kubescape`, `polaris`, `trivy` on `PATH`) `check-config` would fail on a host where they are not
on `PATH`.

```yaml
olympos:
  publicURL: https://olympos.example.internal
  agentGatewayURL: olympos.example.internal:8443
  entra:
    tenantID: <tenant-id>
    clientID: <client-id>
    clientSecretRef: kv://<vault>/olympos-oidc-client-secret
  bootstrapAdmins: [<admin-object-id>]
  keyVault:
    name: <vault>
  # database: default is the local PostgreSQL over the Unix socket (role and database "olympos")
  backup:
    pgDumpDir: /usr/lib/olympos/pg:/usr/lib/postgresql:/usr/pgsql-{major}/bin
    clickhouseClient: /usr/lib/olympos/bin/clickhouse
  audit:
    kubescapeBin: /usr/lib/olympos/bin/kubescape
    polarisBin: /usr/lib/olympos/bin/polaris
  security:
    trivyBin: /usr/lib/olympos/bin/trivy
    trivyCacheDir: /var/lib/olympos/trivy-cache
  reports:
    typstBin: /usr/lib/olympos/bin/typst
```

Behind a reverse proxy the UI listens on `:8080`; with more than one proxy in front, set
`listen.trustedProxyHops`. To serve HTTPS directly, add `listen.tlsCertFile` and `listen.tlsKeyFile`.

### Minimal Helm values

Uses the bundled PostgreSQL and Azure Workload Identity. The image already has the tools on `PATH` and
`pg_dump` under `/usr/lib/postgresql`, so the defaults apply.

```yaml
workloadIdentity:
  enabled: true
  clientID: <managed-identity-client-id>
olympos:
  publicURL: https://olympos.example.internal
  agentGatewayURL: olympos-gw.example.internal:8443
  entra:
    tenantID: <tenant-id>
    clientID: <client-id>
    clientSecretRef: kv://<vault>/olympos-oidc-client-secret
  bootstrapAdmins: [<admin-object-id>]
  keyVault:
    name: <vault>
ingress:
  enabled: true
  className: <ingress-class>
  host: olympos.example.internal
  tlsSecretName: <tls-secret>
```

With `keyVault.managedIdentityClientID` empty, the server uses the Azure SDK default credential chain,
which picks up the Workload Identity variables the webhook injects into the pod. Setting it switches the
server to the managed identity endpoint only.

For an external database add `postgresql: {bundled: false}` and
`olympos.database.dsnRef: kv://<vault>/olympos-db-dsn`.

See also [getting-started.md](getting-started.md) for a local lab, [access.md](access.md) for grants, and
[troubleshooting.md](troubleshooting.md).
