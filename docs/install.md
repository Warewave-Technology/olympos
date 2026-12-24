# Installing Olympos

Olympos is one installation per organization: a server (on Kubernetes, this guide, or on a
[Linux VM](install-systemd.md)) and one agent per Kubernetes cluster. Agents dial out to the server; the
server never connects into a cluster. Keys live in Azure Key Vault, which is required. People sign in with
**local accounts** (the default) or with **Microsoft Entra ID**: see [Choosing a sign-in mode](#choosing-a-sign-in-mode).
To try Olympos first, without Azure, see [Getting started](getting-started.md).

## Choosing a sign-in mode

One installation runs exactly one sign-in mode, `auth.mode` in the server configuration:

| | `local` (default) | `entra` |
|---|---|---|
| Who signs in | Users that Olympos admins create in *Settings › Users* | People of one Entra tenant |
| How | Username, password (14+ characters) and a mandatory TOTP code from an authenticator app | Microsoft sign-in (Authorization Code + PKCE) |
| Needs in Entra ID | Nothing | An app registration (below), and optionally the Graph role `User.ReadBasic.All` for people search |
| First admin | `olympos-server user create --admin` on the server | `bootstrapAdmins` (object IDs) |
| Password resets, lost phones | An admin (or the server CLI) issues a one-time link; there is no email | Entra ID |
| Leavers | Disable the user; users idle for 90 days become stale | Disabled or deleted Entra accounts go stale daily (with Graph) |

Choose `local` when you cannot get Entra admin consent for an app registration, or do not want Olympos to
depend on Entra ID; choose `entra` to reuse your organization's accounts, MFA and conditional access. Grants
are Olympos's own either way. An install upgraded from v0.4 used Entra ID and **must set `auth.mode: entra`**
(the chart refuses to render Entra settings without a mode, and the server warns).

Switching later: `olympos-server auth set-mode local|entra` checks that the new mode has an admin who can
sign in, lists who stops being authorized, and with `--yes` writes the setting (systemd installs; with
Helm, change `olympos.auth.mode` in your values). Nothing is deleted: the other mode's grants stay, shown as
*inactive · other sign-in mode*, and work again if you switch back. The server records the switch
(`auth.mode_changed`) at its next start. Change and restore requests still pending from the old mode cannot be
approved or rejected in the new one (one person may hold an account in each); they expire at their usual
time, and their makers open them again.

### The first local admin

After the server is up (§2), create the first admin on the server. It prints a one-time setup link:

```bash
# Helm
kubectl -n olympos exec deploy/olympos -- /olympos-server user create --username yigit --display-name "Yiğit Başalma" --admin
# systemd
sudo -u olympos olympos-server user create --username yigit --display-name "Yiğit Başalma" --admin
```

Open the link (it works once, in one browser, for 24 hours), set a password, scan the QR code with an
authenticator app and save the 10 recovery codes.

| 1. Password | 2. Authenticator | 3. Recovery codes |
|---|---|---|
| ![Set a password](images/local-setup-password.png) | ![Scan the QR code](images/local-setup-authenticator.png) | ![Save the recovery codes](images/local-setup-codes.png) |

Then sign in with the username and password, and a code from the authenticator:

| Sign in | Two-step verification |
|---|---|
| ![Sign in with a local account](images/local-login.png) | ![The authenticator code](images/local-login-mfa.png) |

 Then sign in and invite the others in *Settings › Users*
([Access › Local accounts](access.md#local-accounts)). The same CLI is the recovery path when every admin
is locked out: `olympos-server user reset --username NAME --password` (or `--mfa`), `user unlock`,
`user list`. It needs the server's configuration and identity (Key Vault), so it runs where the server runs.
There is no default password and no email.

## 1. Prerequisites

| Item | Notes |
|---|---|
| AKS (or any Kubernetes ≥ 1.27) for the server | Helm chart `deploy/helm/olympos-server` |
| PostgreSQL 16 | Azure Database for PostgreSQL Flexible Server recommended; in-cluster is fine for small installs |
| User-assigned **Managed Identity** for the server | Used for Key Vault, Blob and Microsoft Graph, via Azure Workload Identity on AKS |
| **Azure Key Vault** | Holds the KEK (RSA key), the HMAC key and every `kv://` secret |
| **Azure Blob Storage** | Backup destination, hardened as in §4 below |
| **Entra ID app registration** | `auth.mode: entra` only. Web platform, redirect URI `https://<publicURL>/auth/callback`, ID tokens |
| Network | Users → server `:443`; agents → server gateway `:8443` (mTLS). With native ClickHouse backups (§5), ClickHouse → server ingest `:9444` (HTTPS). Nothing else inbound. |

### Entra ID

Only with `auth.mode: entra`.

1. Register an app (single tenant). Add redirect URI `https://olympos.contoso.internal/auth/callback`.
2. Create a client secret and store it in Key Vault (`olympos-oidc-client-secret`).
3. Add no API permission here: sign-in only asks for `openid profile email`. Olympos calls Microsoft Graph
   as the **server's identity** (the managed identity above, or the service principal on a VM outside
   Azure), not as this app. That identity needs the Graph app role **`User.ReadBasic.All`**, given with a
   Graph call: see [Azure prerequisites › Microsoft Graph](azure.md#microsoft-graph). It is used for the
   person search in *Settings › Access › Grant access* and the daily principal sync (disabled/deleted
   accounts → stale grants). Without it the server still runs: the grant dialog takes an object ID typed
   in, the daily sync is skipped, and the dashboard says so.
4. Enterprise application → Properties → **Assignment required = Yes** and assign the people who may
   sign in. This is a second gate in front of Olympos's own grants.
5. Note the tenant ID and client ID. Olympos validates `iss`, `tid`, `aud`, `exp`, `nbf` on every token
   and ignores group claims.

### Key Vault

**Soft delete and purge protection must be on.** Olympos encrypts its secrets with a KEK in Key Vault
(envelope encryption): a dump of the Olympos database (the built-in `olympos-self` backup) is useless
without that key. `deploy/bicep/keyvault.bicep` creates a vault with both enabled, the KEK and the role
assignments, but no secrets; [Azure prerequisites](azure.md) walks through it, the managed identity and
Workload Identity step by step. The server checks the KEK's recovery level at startup (needs `keys/get`, part of *Key Vault
Crypto User*) and shows "Key Vault · purge protection is off" in *Needs attention* otherwise.

```bash
az keyvault update --name kv-platform-weu --enable-purge-protection true   # existing vault
az keyvault key create --vault-name kv-platform-weu --name olympos-kek --kty RSA --size 3072 --ops wrapKey unwrapKey
az keyvault secret set --vault-name kv-platform-weu --name olympos-hmac --value "$(openssl rand -hex 32)"
# only for native ClickHouse backups (§5):
az keyvault key create --vault-name kv-platform-weu --name olympos-manifest --kty EC --curve P-256 --ops sign verify
# for archived scheduled reports (§4, Archived scheduled reports):
az keyvault key create --vault-name kv-platform-weu --name olympos-report-signing --kty EC --curve P-256 --ops sign verify
# only for an external database (postgresql.bundled=false):
az keyvault secret set --vault-name kv-platform-weu --name olympos-db-dsn \
  --value 'postgres://olympos:<password>@<server>.postgres.database.azure.com:5432/olympos?sslmode=verify-full'
```

Grant the server identity: *Key Vault Crypto User* on the key (wrap/unwrap), *Key Vault Secrets User*
on the secrets it reads, and *Key Vault Secrets Officer* if Vault AppRole secret IDs should be stored
there (**Configure** on a vault's **Connection** tab writes `olympos-vault-<id>-secret-id`). For native ClickHouse backups, also *Key
Vault Crypto User* on `olympos-manifest` ([The manifest key](#the-manifest-key)), and for archived scheduled
reports on `olympos-report-signing` ([The report signing key](#the-report-signing-key)); the Bicep template does
all of them.

### Azure subscriptions for Clouds (optional)

[Clouds](clouds.md) (v0.10) reads Azure subscriptions with an identity of its own: a managed identity, a
service principal with a certificate, or workload identity federation. Never use the server's identity
for it, and never a client secret. The identity needs **Reader** on each subscription (or on a management
group), and **Security Reader** and **Cost Management Reader** are recommended: some tenants and offers allow
Defender and cost reads only with them ([Assign the roles](clouds.md#assign-the-roles)). Nothing else: Olympos
warns when the identity can write. With az CLI, per subscription:

```bash
for ROLE in "Reader" "Security Reader" "Cost Management Reader"; do
  az role assignment create --assignee-object-id $CLOUDS_OBJECT_ID --assignee-principal-type ServicePrincipal \
    --role "$ROLE" --scope /subscriptions/$SUBSCRIPTION_ID
done
```

With Bicep: `az deployment sub create --subscription $SUBSCRIPTION_ID -l $LOC -f deploy/bicep/clouds-reader.bicep
-p principalId=$CLOUDS_OBJECT_ID`. [Clouds](clouds.md#create-the-identity) shows how to create each kind of
identity. Then connect it in *Settings › Clouds*. The server needs outbound HTTPS to `management.azure.com`
and `login.microsoftonline.com`.

## 2. Server

```yaml
# values.yaml
workloadIdentity: {enabled: true, clientID: <managed identity client id>}
olympos:
  publicURL: https://olympos.contoso.internal
  agentGatewayURL: olympos-gw.contoso.internal:8443
  # Sign-in mode (see "Choosing a sign-in mode"): local, or entra with the
  # entra block below. The chart refuses entra settings without a mode.
  auth: {mode: entra}
  entra:
    tenantID: <tenant guid>
    clientID: <app client id>
    clientSecretRef: kv://kv-platform-weu/olympos-oidc-client-secret
  bootstrapAdmins: [<object id of the first admin>]   # used only while no grants exist
  keyVault:
    name: kv-platform-weu
    kekName: olympos-kek
    hmacSecretName: olympos-hmac
    # Who besides global admins may enter kv:// references (backup credentials), and for which
    # clusters. Without rules only global admins can. Olympos' own secrets are never referenceable.
    # references:
    #   - {ref: "kv-platform-weu/dev-*", scope: "env=dev"}
    #   - {ref: "kv-platform-weu/prod-*", scope: "env=prod"}
    # managedIdentityClientID: leave empty with Workload Identity (it would bypass it; see azure.md)
  # database: by default the chart runs a bundled PostgreSQL 16 in the same namespace
  # (postgresql.bundled=true). For an external one: postgresql.bundled=false and
  #   database: {dsnRef: kv://kv-platform-weu/olympos-db-dsn}
  slack:
    botTokenRef: kv://kv-platform-weu/olympos-slack-bot-token   # chat:write, files:write (report PDFs)
  deadMansSwitch:
    url: https://heartbeat.example/olympos                       # strongly recommended
  targetTLS:
    caBundleFile: /etc/olympos/target-ca/ca.crt                  # CAs that issue your targets' certificates
    # systemRoots: false   # public CAs are not trusted for targets unless set (see below)
ingress: {enabled: true, className: nginx, host: olympos.contoso.internal, tlsSecretName: olympos-tls}
```

```bash
helm upgrade --install olympos deploy/helm/olympos-server -n olympos --create-namespace -f values.yaml
```

### Client addresses behind a proxy

Olympos records the client's address in sessions and the activity log, and limits sign-in attempts per
address. Each proxy or ingress in front of the UI appends the address it received the request from to
`X-Forwarded-For`; Olympos takes the entry that the outermost of them added, counting
`olympos.listen.trustedProxyHops` entries from the right, and ignores what a client wrote there itself.

- One ingress or reverse proxy (the chart's `ingress`, or nginx, Caddy or Traefik on a VM): the default, 1.
- Two layers, for example Azure Front Door or Application Gateway in front of the ingress: set 2.
- Nothing in front (`kubectl port-forward`, a LoadBalancer straight to the Service): set 0, so the TCP peer
  is used. A server that terminates TLS itself (`listen.tlsCertFile`) defaults to 0.

Anyone who reaches the UI port without passing the proxies can write their own `X-Forwarded-For`, so keep that
port reachable only from them: the chart's Service is `ClusterIP`, and a NetworkPolicy can admit only the
ingress controller.

The gateway (`:8443`) is exposed by an internal LoadBalancer by default. Its TLS certificate is
issued by Olympos's internal CA for the host of `agentGatewayURL` (agents pin that CA); set
`gatewayTLSSecret` to use your own. **Do not terminate TLS for `:8443` in a proxy** — mTLS must reach
the server.

The server image is about 1.8 GB (it was about 0.8 GB) because it carries the static ClickHouse client used for ClickHouse restores; plan registry and node disk accordingly.

### Target certificates

The server verifies every target's certificate end to end against `targetTLS.caBundleFile` (and a
per-target CA where one is set). **Public CAs are not trusted for targets by default**: the name a
target is verified against comes from its Service (`olympos.io/tls-server-name`), and anyone who can
edit that Service could otherwise point it at a pod with a public certificate for a domain they own.
Set `targetTLS.systemRoots: true` only if your targets really use publicly issued certificates.

The TLS name is pinned when Olympos first sees a target. If the annotation changes later, backups and
Vault calls keep verifying the pinned name, *Needs attention* shows "TLS name changed", and an admin of
that cluster accepts the new name under *Backups* (or reverts the annotation).

### Olympos' own database

By default the chart deploys a single-instance PostgreSQL 16 next to the server (`postgresql.bundled:
true`): the official `postgres` image pinned by digest, a PVC (`postgresql.size`, default 8 Gi), a
NetworkPolicy that admits only the server pods, and a generated password in the Secret
`<release>-postgresql` (kept on upgrade and uninstall). Host connections use SCRAM-SHA-256. For an
external database (Azure Database for PostgreSQL) set `postgresql.bundled: false` and
`olympos.database.dsnRef`. The schema needs the `pgcrypto` extension: on Azure Database for PostgreSQL
allow it first (`az postgres flexible-server parameter set -g <rg> -s <server> --name azure.extensions
--value PGCRYPTO`); elsewhere install the PostgreSQL contrib package.

Its state (grants, the internal CA key, change requests, schedules) must survive a lost cluster: after
installing, open **Backups › Olympos database** and choose a destination, or a destination group to keep
two independent copies ([Getting started](getting-started.md#6-write-each-backup-to-two-destinations)).
The built-in job `olympos-self` (`pg_dump -Fc`, daily by default, same manifest, tags and retention as
every job) cannot be deleted; the Dashboard shows *Needs attention* until it has a destination. Restore:
`docs/restore-olympos.md`.

#### A server role that owns no table (optional)

By default the server runs the migrations at start-up with its own login, so that role owns every table. The
append-only triggers (`activity_log`, `backup_runs`, `report_runs` and the others) then bind the server's code,
but not a compromised server: the owner can disable or drop a trigger, or `TRUNCATE` a table
([security model › What the triggers do not bind](security-model.md#what-the-triggers-do-not-bind)). This
hardening splits the two. The migrations run as an owner role, `olympos`, and the server logs in as
`olympos_server`, which reads and writes rows and can do nothing else: no `ALTER`, `DROP`, `TRUNCATE` or
`session_replication_role`.

It is not the default, because it adds a step to every upgrade: after a new version is installed, the server stops
at start-up with a migration error (`must be owner of table …` or `permission denied for schema public`, SQLSTATE
42501) until you run its migrations as the owner (step 4). Only a version whose migrations change no table, just rows,
starts without it. It needs an external PostgreSQL (`postgresql.bundled: false`) or the local PostgreSQL of a systemd install. The
bundled database does not support it: there the server logs in as `olympos`, the superuser the chart creates.

1. **Create the server's login role**, as an administrator of the PostgreSQL server:

   ```bash
   sudo -u postgres createuser olympos_server        # systemd: peer authentication, no password
   ```

   On an external PostgreSQL (on Azure Database for PostgreSQL, as the server admin):
   `CREATE ROLE olympos_server LOGIN PASSWORD '<password>';`
2. **Give it the rows**, as the owner role `olympos` in the `olympos` database. This SQL is also in
   [`deploy/postgres/server-role.sql`](../deploy/postgres/server-role.sql); it can be run again at any time:

   ```sql
   -- A server role that owns no table (docs/install.md, "A server role that
   -- owns no table"). Run as the owner role olympos, in the olympos database,
   -- once the login role olympos_server exists; again after a restore.
   REVOKE CREATE ON SCHEMA public FROM PUBLIC;
   GRANT USAGE ON SCHEMA public TO olympos_server;
   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO olympos_server;
   GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO olympos_server;
   -- The same for what later migrations, run as olympos, create.
   ALTER DEFAULT PRIVILEGES FOR ROLE olympos IN SCHEMA public
     GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO olympos_server;
   ALTER DEFAULT PRIVILEGES FOR ROLE olympos IN SCHEMA public
     GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO olympos_server;
   ```

   ```bash
   sudo -u olympos psql -d olympos -f server-role.sql   # systemd, before step 3
   psql "<the owner's DSN>" -f server-role.sql          # external PostgreSQL
   ```
3. **Let the server log in as `olympos_server` only.**
   - systemd: map the operating system users in `pg_ident.conf`, so that the `olympos` user (the server) reaches
     only `olympos_server` and `root` (you, for migrations) reaches the owner:

     ```text
     # MAPNAME       SYSTEM-USERNAME  PG-USERNAME
     olympos-server  olympos          olympos_server
     olympos-owner   root             olympos
     ```

     and use the maps in `pg_hba.conf`, above the `local all all peer` line:

     ```text
     local  all  olympos_server  peer  map=olympos-server
     local  all  olympos         peer  map=olympos-owner
     ```

     Reload PostgreSQL (`sudo systemctl reload postgresql`), set `database.dsn:
     postgres:///olympos?host=/var/run/postgresql&user=olympos_server` in `/etc/olympos/config.yaml` and
     restart the server.
   - Helm with an external PostgreSQL: store the server's DSN with `olympos_server` and its password in the Key
     Vault secret `olympos-db-dsn`, and restart the server (`kubectl -n olympos rollout restart deploy/olympos`).
     Keep the owner's password where the server's identity cannot read it: not in that Key Vault.

   *Backups › Olympos database* (`pg_dump`) works with the server's role: it can read every table.
4. **On every upgrade, migrate as the owner.** Install the new version as usual ([Upgrading](upgrade.md)); the
   server then stops at start-up until the migrations ran:
   - systemd:

     ```bash
     sudo env OLYMPOS_DATABASE_DSN='postgres:///olympos?host=/var/run/postgresql&user=olympos' olympos-server migrate
     sudo systemctl restart olympos-server
     ```

   - Helm: take the server's configuration
     (`kubectl -n olympos get configmap olympos-config -o jsonpath='{.data.config\.yaml}' > config.yaml`), replace
     `database.dsnRef` with `database.dsn: <the owner's DSN>`, and run `olympos-server migrate -config
     config.yaml` of the new version (the release tarball) on a host that reaches the database. Kubernetes
     restarts the server, which then starts.

   After a [restore](restore-olympos.md), restore as the owner and run step 2 again.

**v0.1 runs as a single replica.** Availability comes from Kubernetes restarting the pod; agents reconnect
automatically. Multi-replica is planned for v0.2 ([#21](https://github.com/Warewave-Technology/olympos/issues/21)). A tunnel can only be opened on the replica the agent is
connected to, so more replicas would work only sometimes: the chart refuses `replicas > 1` and uses the
`Recreate` strategy. Every server instance registers in the database; if a second live instance appears
(two hosts pointed at the same database, a stuck old pod), the newer one logs an error and reports
`/readyz` not ready until the older one is gone. `experimental.multiReplica: true` lifts both checks and
is unsupported.

## Restricted networks

Olympos works without internet egress from the server:

- **kubescape**: the frameworks, controls, exceptions and control inputs are downloaded when the image and
  the packages are built (`/usr/share/olympos/kubescape-artifacts`) and scans run with
  `--use-artifacts-from`, so no call to the ARMO API is made. They are as recent as the Olympos release; to
  refresh them in between, run `kubescape download artifacts --output <dir>` on a connected host, copy the
  directory in (a volume in Helm, any path for systemd) and set `audit.kubescapeArtifacts: <dir>`.
- **trivy**: the vulnerability DB is pulled from an OCI registry; mirror `ghcr.io/aquasecurity/trivy-db`
  (and `trivy-java-db`) into your registry and set `security.trivyDBRepo: <your-registry>/trivy-db`. The
  server updates the DB at most once an hour and keeps scanning with the last one while the mirror is
  unreachable.
- **Images and charts**: mirror `ghcr.io/warewave-technology/*` and use `OLYMPOS_AGENT_INSTALL_SETS` to make
  the generated agent install command point at the mirror, for the agent and the probe
  (`image.repository=…,probe.image.repository=…`).
- **Entra ID, Key Vault, backup storage** need private endpoints (see §1 and §4).
- **Scheduled reports by email** need the server to reach your mail server (§6, [Email](#email-smtp)) on its
  submission port (587, or 465 for implicit TLS), and **Slack** needs `slack.com` and `files.slack.com`.

## Verifying releases

Every release (tag `v*`) is built by `.github/workflows/release.yml` and signed keyless with cosign through
GitHub's OIDC identity: images (`olympos-server`, `olympos-agent` and, from v0.3.0, `olympos-probe`),
binaries, tarballs, `.deb`/`.rpm` and both Helm charts. Each artifact has an
SBOM (SPDX and CycloneDX) and SLSA provenance. Signatures and GitHub attestations are made only while the
repository is public (keyless signing writes to the public Rekor log); a release from the private repository
carries the SBOMs and `SHA256SUMS-<arch>` only. Verify before installing (`v0.1.0` as an example):

```bash
ID='^https://github.com/Warewave-Technology/olympos/.github/workflows/release.yml@refs/tags/v'
ISSUER=https://token.actions.githubusercontent.com

# Images (signature, SBOM attestation)
cosign verify ghcr.io/warewave-technology/olympos-server:0.1.0 --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
cosign verify-attestation --type spdxjson ghcr.io/warewave-technology/olympos-server:0.1.0 \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" >/dev/null && echo sbom ok
# The same for olympos-agent, and for olympos-probe (synthetic monitoring, v0.3.0 and later)
cosign verify ghcr.io/warewave-technology/olympos-probe:0.3.0 --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
cosign verify-attestation --type spdxjson ghcr.io/warewave-technology/olympos-probe:0.3.0 \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" >/dev/null && echo sbom ok

# Helm charts (OCI)
cosign verify ghcr.io/warewave-technology/charts/olympos-server:0.1.0 --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
helm install olympos oci://ghcr.io/warewave-technology/charts/olympos-server --version 0.1.0 -n olympos --create-namespace -f values.yaml

# Packages and tarballs (bundle next to each file)
cosign verify-blob olympos-server_0.1.0-1_amd64.deb --bundle olympos-server_0.1.0-1_amd64.deb.sigstore.json \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"

# Checksum of exactly the file you downloaded (same for the .rpm and the tarball)
f=olympos-server_0.1.0-1_amd64.deb   # olympos-server-0.1.0-1.x86_64.rpm, olympos-server_0.1.0_linux_amd64.tar.gz
grep " $f\$" SHA256SUMS-amd64 > check.sha256 && sha256sum -c --strict check.sha256

# Build provenance (GitHub attestation)
gh attestation verify olympos-server_0.1.0-1_amd64.deb --repo Warewave-Technology/olympos
```

A release candidate's packages have a dot where its tag has a hyphen (v0.7.0-rc.2:
`olympos-server_0.7.0.rc.2-1_amd64.deb`, `olympos-server-0.7.0.rc.2-1.x86_64.rpm`); its tarballs keep the tag's
version (`olympos-server_0.7.0-rc.2_linux_amd64.tar.gz`). The version inside the package is `0.7.0~rc.2-1`, which
sorts before the final `0.7.0-1`.

The checksum step must print `<file>: OK`. Anything else, or no output at all, means the file was not verified:
do not install it. Checking the whole `SHA256SUMS` file while skipping missing files is not enough: that
succeeds when none of the listed files is present (with a renamed download, for example). On macOS,
`sha256sum` (macOS 14+) works the same way.

Pin images by digest in production (`image.digest` in the chart values, and `probe.image.digest` for the
probe in the agent chart).

### The kube-bench image

kube-bench (opt-in per cluster, `bench.enabled`) runs `docker.io/aquasec/kube-bench`, pinned by digest in the
agent binary: an agent only ever starts that exact image. The kube-bench project does not sign its images, so
there is no upstream signature to check. Instead, each Olympos release copies the pinned index, byte for byte,
to `ghcr.io/warewave-technology/kube-bench` and signs it with the release identity above. The signature says
that an Olympos release pinned this digest; it does not come from the kube-bench project.

```bash
# The digest the agent pins (also printed by scripts/kube-bench-pin.sh print)
D=sha256:75506f222d1eb6ce2a751a5533bdc0a3b54c898e2e49e7751d0ee22cfb862679
cosign verify ghcr.io/warewave-technology/kube-bench@$D --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
```

To pull from the mirror instead of Docker Hub, install the agent with
`--set bench.imageRepository=ghcr.io/warewave-technology/kube-bench`. For a registry you run, copy the image
with its signature and point the agent at it; the digest stays the pinned one whatever the repository:

```bash
cosign copy ghcr.io/warewave-technology/kube-bench@$D registry.example.com/mirror/kube-bench:v0.16.0
helm upgrade olympos-agent … --reuse-values --set bench.imageRepository=registry.example.com/mirror/kube-bench
```

Clusters that enforce image signatures with Kyverno (1.17 or later) can apply
[deploy/kyverno/kube-bench-signature.yaml](../deploy/kyverno/kube-bench-signature.yaml): it admits pods in
`olympos-bench` only with an image signed by an Olympos release (adjust its `glob` for your own mirror).

### The Falco image

[Runtime detection](runtime-security.md) (v0.5, opt-in per cluster, `runtime.enabled`) runs `docker.io/falcosecurity/falco`,
pinned by digest in the agent chart. Unlike kube-bench, the Falco project signs its images. Each Olympos release
first verifies that signature (`scripts/falco-pin.sh verify`), then copies the pinned index, byte for byte, to
`ghcr.io/warewave-technology/falco` and signs it with the release identity above.

```bash
# The digest the chart pins (also printed by scripts/falco-pin.sh print)
D=sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e
# The Falco project's signature on the upstream image
cosign verify docker.io/falcosecurity/falco@$D --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/falcosecurity/falco/.github/workflows/reusable_publish_docker.yaml@refs/tags/0.45.2
# The Olympos release signature on the mirror
cosign verify ghcr.io/warewave-technology/falco@$D --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
```

To pull from the mirror, set `runtime.imageRepository=ghcr.io/warewave-technology/falco`, or copy it with
`cosign copy` to a registry you run. Clusters that enforce image signatures with Kyverno (1.17 or later) can
apply [deploy/kyverno/falco-signature.yaml](../deploy/kyverno/falco-signature.yaml): it admits pods in
`olympos-runtime` only when every image (init and ephemeral containers too, on create and update) is the
mirror's, and only with an image signed by an Olympos release. With your own copy, or another
`runtime.namespace`, edit the repository and the namespace in both of its policies.

## 3. Agents

In the UI: **Dashboard › Add cluster** → name, labels, kube-bench opt-in → copy the generated Helm
command (it contains a one-time bootstrap token valid for 1 h and the server CA) and run it against the
cluster. The cluster turns *online* within seconds. Show the command again from *Settings › Clusters & agents* (*Show install command*)
if the token expired.

For on-prem clusters set `--set providerOverride=onprem` (or change it later in *Settings › Clusters & agents*).

The agent chart also installs `olympos-probe`, which runs synthetic monitoring scenarios from inside the
cluster. It dials out to the same gateway, has a ServiceAccount with no RBAC and no token, and its identity
is kept by the agent in the Secret `olympos-probe-identity`; the install command enrolls both. Opt out with
`--set probe.enabled=false`. On a cluster added before the probe existed, `helm upgrade` adds the probe, and
it waits ("Probe: not installed") until you run the command from *Settings › Clusters & agents › Install
probe*. `probe.networkPolicy.egressCIDRs` restricts its egress at the network level too (see
[configuration.md](configuration.md#agent-helm-values-deployhelmolympos-agent)).

Annotate Services to be discovered (`olympos.io/backup`, `olympos.io/vault`, `olympos.io/port`,
`olympos.io/tls-server-name`, see SPEC §5).

### NATS for Queues

Queues (v0.9, SPEC §21) reads NATS's HTTP monitoring port, through the agent, from every pod of a
StatefulSet or Deployment annotated `olympos.io/queue: nats`. The annotation goes on the **workload**, not
on a Service and not on the pod template. For a NATS cluster installed from raw manifests:

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: nats
  namespace: messaging
  annotations:
    olympos.io/queue: nats
    olympos.io/queue-monitor-port: "8222"   # optional, default 8222
    olympos.io/queue-name: orders-bus      # optional, the name shown in Olympos
spec:
  serviceName: nats
  replicas: 3
  selector: {matchLabels: {app: nats}}
  template:
    metadata: {labels: {app: nats}}
    spec:
      containers:
        - name: nats
          image: nats:2.11
          args: ["--config", "/etc/nats/nats.conf"]   # with http_port: 8222 (or -m 8222)
          ports:
            - {name: client, containerPort: 4222}
            - {name: cluster, containerPort: 6222}
            - {name: monitor, containerPort: 8222}
```

Or on a running workload: `kubectl -n messaging annotate statefulset nats olympos.io/queue=nats`. The agent
picks it up within a minute and *Settings › Queues* lists it as *Monitored*. A workload that runs an image
named `nats` and declares a port named `monitor` or numbered 8222, but carries no annotation, is listed as
*Not monitored* with the annotation to add; Olympos never reads it.

- **No authentication, by design.** NATS serves its monitoring port without authentication and read-only.
  Olympos reads it only from inside the cluster, through the agent, and never exposes it. It never connects
  to NATS as a client (4222), route (6222), leafnode (7422) or gateway, holds no NATS credential, and never
  asks for `auth=true`. The agent forwards only `GET` on ten monitoring paths with listed parameters
  ([security model](security-model.md#queues-the-nats-monitoring-port-v09)). NATS's default client, route,
  leafnode and gateway ports (4222, 6222, 7422, 7222) and the default MQTT ports (1883, 8883) are refused
  even when the annotation names one.
- **Not supported in v0.9:** `http_base_path`, a monitoring port served over HTTPS only, and NATS pods on the
  host network.
- **NetworkPolicy.** If the NATS pods restrict ingress, allow the agent's namespace to the monitoring port, and
  to nothing else: never 4222, 6222, 7422, 7222, 1883 or 8883. Policies add up, so this one can sit next to the policies that
  let your clients in:

  ```yaml
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata: {name: nats-monitor-from-olympos, namespace: messaging}
  spec:
    podSelector: {matchLabels: {app: nats}}
    policyTypes: [Ingress]
    ingress:
      - from:
          - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: olympos-system}}
            podSelector: {matchLabels: {app.kubernetes.io/name: olympos-agent}}
        ports:
          - {protocol: TCP, port: 8222}
  ```

  The agent itself needs no change: its RBAC already reads pods, Deployments and StatefulSets.

### Prometheus for Metrics

[Metrics](metrics.md) (v0.11, SPEC §23) reads each cluster's own Prometheus through the agent, read-only. The agent
finds the Prometheus Operator's `Prometheus` objects (kube-prometheus-stack makes one), or a Service annotated
`olympos.io/prometheus: "true"` for a Prometheus installed without the operator. The v0.11 agent chart adds one rule
to the agent's ClusterRole for it: `list` and `watch` on `prometheuses.monitoring.coreos.com`. An agent older than
v0.11 does not look for Prometheus.

- **No authentication.** The agent reads Prometheus over plain HTTP from inside the cluster, with no token and no
  client certificate, and only on nine read paths of its API. A Prometheus that serves only HTTPS or needs
  authentication is not supported in v0.11.
- **Prometheus's own bounds.** Olympos estimates what an Explore query costs Prometheus and refuses a heavy one
  (`metrics.exploreMaxSamples`). That stops accidents, not someone who means to exhaust Prometheus, and other readers
  have no such check. Keep a memory limit on
  Prometheus's pod (`prometheus.prometheusSpec.resources` in kube-prometheus-stack) and lower its
  `--query.max-samples` (`prometheus.prometheusSpec.query.maxSamples`) to what that memory holds: the default of
  50,000,000 does not protect a Prometheus of 1 GiB
  ([limits](metrics.md#limits-that-protect-prometheus-and-the-server)).
- **NetworkPolicy.** If a NetworkPolicy already restricts ingress to the Prometheus pods, add one that lets the
  agent reach their web port (9090 in kube-prometheus-stack). Do not add it where no policy selects those pods yet:
  on its own it would let only the agent in, and cut off Grafana and everything else that reads Prometheus.

  ```yaml
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata: {name: prometheus-from-olympos, namespace: monitoring}
  spec:
    podSelector: {matchLabels: {app.kubernetes.io/name: prometheus}}
    policyTypes: [Ingress]
    ingress:
      - from:
          - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: olympos-system}}
            podSelector: {matchLabels: {app.kubernetes.io/name: olympos-agent}}
        ports:
          - {protocol: TCP, port: 9090}
  ```

When a cluster has several Prometheus instances, or one found only through the annotation, an admin chooses which
one Metrics reads in *Settings › Clusters & agents* ([Metrics](metrics.md#choose-another-prometheus-or-none)).

### Install with Argo CD or Flux

Argo CD, and any pipeline that renders the charts with `helm template` (a Flux `Kustomization` of rendered
manifests, for one), cannot use Helm's `lookup`: it finds nothing there, so two Secrets the charts keep with `lookup` would be rewritten on every sync: the bootstrap token
would be written again into the agent's identity Secrets (the probe then retries a spent token on every
sync, and the application never shows in sync), and the server chart would generate a new database
password (the server then loses its database). Two values keep these Secrets out of the rendered output:

- **Agent chart: `identity.manageSecrets: false`.** The chart renders neither `olympos-agent-identity` nor
  `olympos-probe-identity`. Create them once on the cluster instead, with the bootstrap token, before the
  application syncs. *Add cluster* and *Install probe* show the commands under **GitOps (Argo CD, Flux)**,
  with the chart values for Git next to them. The token never goes into Git: it is valid for one hour and
  used once, and the agent replaces it with its certificate.

  ```bash
  kubectl create namespace olympos-system --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n olympos-system create secret generic olympos-agent-identity \
    --from-literal=bootstrap-token=<token> --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n olympos-system create secret generic olympos-probe-identity \
    --from-literal=bootstrap-token=<token> --dry-run=client -o yaml | kubectl apply -f -
  ```

  `kubectl apply` adds the token to a Secret that exists and keeps its other keys, so the same command
  installs a probe again on a cluster whose probe was revoked.

  ![Add cluster, GitOps tab: the Secrets with the token (masked here), and the chart values for Git](images/install-gitops.png)
- **Server chart: `postgresql.existingSecret`.** Create a Secret with a `password` key once, name it here,
  and the chart renders no password. A Secret from Git (SealedSecrets, External Secrets) is fine here: the
  password is meant to last.

  ```bash
  kubectl -n olympos create secret generic olympos-db --from-literal=password="$(openssl rand -base64 30)"
  ```

Never sync these Secrets with `Replace=true` (Argo CD) or `force: true` (Flux): a replace drops the keys
the agent wrote, and the agent and the probe lose their certificates. Plain `apply` (client-side or
server-side) keeps them.

An Argo CD `Application` for the agent:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: olympos-agent, namespace: argocd}
spec:
  project: default
  destination: {server: https://kubernetes.default.svc, namespace: olympos-system}
  source:
    repoURL: ghcr.io/warewave-technology/charts   # registered in Argo CD as an OCI Helm repository
    chart: olympos-agent
    targetRevision: 0.4.0
    helm:
      valuesObject:            # the values from the GitOps tab of Add cluster
        server: olympos-gw.contoso.internal:8443
        clusterName: oke-fra-mes
        serverCA: LS0tLS1CRUdJTi…
        identity: {manageSecrets: false}
  syncPolicy:
    automated: {selfHeal: true}
    syncOptions: [ServerSideApply=true]
```

A Flux `HelmRelease` for the agent (with an `OCIRepository` named `olympos-agent` that points at
`oci://ghcr.io/warewave-technology/charts/olympos-agent`):

```yaml
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata: {name: olympos-agent, namespace: olympos-system}
spec:
  interval: 10m
  chartRef: {kind: OCIRepository, name: olympos-agent}
  values:                      # the values from the GitOps tab of Add cluster
    server: olympos-gw.contoso.internal:8443
    clusterName: oke-fra-mes
    serverCA: LS0tLS1CRUdJTi…
    identity: {manageSecrets: false}
```

A Flux `HelmRelease` installs with Helm itself, where `lookup` works, so plain values work there too. With
`driftDetection` on, use the two values above: the agent changes its identity Secrets after the install,
which drift detection reports and corrects as drift. The server chart takes `postgresql.existingSecret: olympos-db` the same way.

## 4. Backup storage hardening (required)

Use `deploy/bicep/backup-storage.bicep`, or apply the same settings by hand:

1. Public network access **disabled**; access only through a **Private Endpoint** in the server VNet.
2. Managed Identity option: `allowSharedKeyAccess = false`.
3. Data-plane RBAC only for the server MI, custom role with `blobs/read`, `blobs/write`,
   `blobs/add/action`, `blobs/tags/read`, `blobs/tags/write` — **no `blobs/delete`**. No human data-plane
   roles; break-glass through a PIM time-bound assignment.
4. Blob **versioning + soft delete**. An immutability policy, with version-level immutability support on the
   container, is your choice and off by default: see
   [Immutability (optional)](#immutability-optional). On S3, Olympos already locks each object for its own
   tier when the bucket has Object Lock ([Object Lock](#object-lock-per-object-locks)); the same per-version
   locks on Azure, on a short locked container default, wait for the checks on a real account listed in
   [#79](https://github.com/Warewave-Technology/olympos/issues/79).
5. Resource lock `CanNotDelete` on the account.
6. Azure Policy: deny public network access and shared-key re-enablement.
7. Diagnostic logs to Log Analytics; alert on any data-plane operation by a principal other than the
   server MI.

**Retention is done by lifecycle rules, not by Olympos.** Every backup blob carries the index tag
`olympos-tier=daily|weekly|monthly` (GFS decided at write time), dry runs carry `olympos-tier=test` and
archived scheduled reports `olympos-tier=report` ([Archived scheduled reports](#archived-scheduled-reports)).
The Bicep module renders one lifecycle rule per tier (`reportDays`, default 2557 days, for reports), which deletes the current version, and one rule,
`olympos-previous-versions`, which deletes previous versions `previousVersionDays` (default 1) after they were
written. Azure refuses a rule that pairs a blob index tag filter with a version action
(`InvalidManagementPolicyRule`), so previous versions are deleted by age alone, whatever their tier. With
versioning on, the current version that a tier rule deletes becomes a previous version, which that rule then
removes; a long `previousVersionDays` keeps every expired backup that long, a cost like that of a long
immutability default. The server has no delete permission and no
delete code path; *Settings › Destinations › Test destination* warns if the credential can delete. It can
write and tag, though, and what that allows a compromised server is described under
[Immutability (optional)](#immutability-optional).

**Weekly retention must be at least daily retention plus 7 days, plus the job's retry window**, for native
ClickHouse jobs with incrementals. A chain of native backups (a full and the daily incrementals on it) spans at
most one week, and the server re-tags the chain's daily runs `weekly` when it takes an incremental on them, so
a week's incrementals are kept as long as the weekly tier ([configuration.md](configuration.md#ingest),
*Retention of incrementals*). The week is counted by the runs' scheduled times, and lifecycle rules count from
when an object was written: a run retried after an agent disconnect keeps its scheduled time and can be written
up to the retry window later (half the time to the job's next scheduled run, 12 hours for a daily job). The
first run of a month is a full, so monthly backups never depend on a chain. The same holds for the S3 and NFS
rules below; the Bicep module's defaults (7 and 28 days) meet it.

**Objects of runs that did not finish.** A native ClickHouse backup writes its objects with the tag
`olympos-state=incomplete` and retags them `olympos-state=complete` only after the run's signed manifest is
written, the manifest itself last; every object also carries its `olympos-tier`. A run that dies (a server
restart, a lost network, a stopped ClickHouse) leaves incomplete objects behind, and Olympos does not delete
them. The Bicep module renders the rule `olympos-incomplete`, which deletes objects tagged
`olympos-state=incomplete` 7 days after creation (parameter `incompleteDays`); for S3 and NFS see
[S3 and S3-compatible storage](#s3-and-s3-compatible-storage) and [NFS](#nfs). A backup that completed is not
affected: the retag replaces the tag, so the rule's filter no longer matches its objects. A server that shuts
down does not cut a retag under way: it goes on for up to 30 minutes, or until the process is killed (on
Kubernetes, at the end of the pod's termination grace period). A retag cut that way leaves some objects
tagged `complete` under a manifest still tagged `incomplete`. The `incomplete` rule then removes the
manifest and the objects still incomplete, and the run is failed; the objects already tagged `complete` are
removed by their tier's rule (for example `olympos-daily`), not after 7 days.

> **Time-based immutability defers the delete.** An object under a time-based immutability policy (an Azure
> container default policy, an S3 Object Lock default retention, WORM on an NFS share) cannot be deleted
> before its period ends, so an incomplete object is kept until then, not for 7 days, and the same holds for
> every tier rule. The Bicep module sets no such policy unless you give it `defaultImmutabilityDays`; see
> [Immutability (optional)](#immutability-optional). On S3 the per-object locks of
> [Object Lock](#object-lock-per-object-locks) avoid this: an incomplete object is locked for 1 day only.

### Immutability (optional)

Whether backup versions are immutable is the storage owner's decision, best made **when the container is
created** (see *Turning it on*). Olympos works either way; this section says what each choice protects and what it costs.

**What it protects.** The server's role cannot delete, but it has to write and tag: it writes every backup and
sets its `olympos-tier`. A compromised server, or anyone holding its credential, can therefore still have a
backup destroyed without a delete permission:

- by **re-tagging** it to a short tier such as `test`, after which the `olympos-test` rule deletes it;
- by **overwriting** it, after which `olympos-previous-versions` deletes the old version.

A time-based immutability policy stops both for as long as it lasts: a version under it cannot be deleted,
and an overwrite only adds a new version. That is what makes "a compromised server cannot destroy the
backups" hold.

**What it costs.** A container default policy applies to every new blob version, whatever its tier: backups,
dry runs (`test`), the objects of native runs that did not finish, and the probe blobs of *Test
destination*. None of them can be deleted before the default period ends, so every lifecycle rule waits for
it. A default of 400 days with daily backups kept for 7 days stores, and bills, every daily backup for 400
days, about 57 times what the retention suggests. A default shorter than the longest tier costs less but
protects each backup only for its first N days: after that, a re-tag or an overwrite can again lead to its
deletion. For example, 30 days covers the daily and weekly tiers of the module's defaults for their whole
retention and monthly backups for their first 30 days, and keeps each daily backup for 30 days instead of 7.
(Probe blobs and audit raw reports have no lifecycle rule in the module: on Azure they stay until someone
removes them, with or without a policy. For raw reports add the rule from [Audit raw results](#audit-raw-results).)

**Without a policy** (the Bicep module's default, `defaultImmutabilityDays=0`), the module also leaves
version-level immutability support off: the container is a plain versioned container, and the lifecycle
rules delete each tier on time. The server still cannot delete anything itself. A backup older than 2 days
that a compromised server re-tags to `test` is deleted at the next lifecycle runs, usually within a day or
two (the rule counts from when the backup was written, not from the re-tag). An overwritten version becomes a
previous version, which `olympos-previous-versions` deletes `previousVersionDays` (default 1) after that version
was written: an overwritten backup older than that is deleted at the next lifecycle runs. A version that a rule deletes is then kept **soft-deleted** for 30 days (the module's soft
delete), and an administrator can restore it in that time: without a policy, this is the real recovery margin.
The diagnostic logs of step 7 record every tag change and write, which is how you would notice one.

**Turning it on.** Pass `defaultImmutabilityDays=<days>` (1 or more). The module then turns on version-level
immutability support on the **container** and sets the container's default policy. A new account does not use
the account's own setting (`accountVersionLevelSupport`, `false` by default): Microsoft lets an account get it
only when the account is created, and a container can have support without it. Only accounts deployed before
v0.4.0 set it to `true` (below). A container's support cannot be turned off once it is on, and a
container gets it either when it is created or by a migration, so it is decided per container:

- **A new container** gets it from the deployment that creates it with a value: the first deployment, or a
  deployment with a new `containerName`, after which you point the destination at the new container.
- **An existing plain container** (deployed with `0`): do not redeploy it with a value; use the migration
  procedure. Microsoft's procedure is a container policy followed by a migration of the container to
  version-level support (`az storage container immutability-policy create`, then `az storage container-rm migrate-vlw`, see
  [Configure immutability policies for blob versions](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-policy-configure-version-scope)).
  During the migration that policy holds every blob already in the container for its period, so keep it
  short. This has not been tried with this module.

A storage account that has a container with version-level support cannot be deleted while that container
exists, even when it is empty (`AccountProtectedFromDeletion`, seen on a real account on 2026-11-29). Delete the
container first, which is possible only once no version in it is still under a policy.

The policy is created **unlocked**. An unlocked policy already blocks deletes and overwrites. It can be
shortened or extended (an update, which the module's `CanNotDelete` resource lock allows) and removed (a
delete, which that lock blocks until it is lifted). The versions written under it get unlocked policies of
their own, which a principal with `blobs/immutableStorage/runAsSuperUser/action` (*Storage Blob Data Owner*)
can shorten or remove one version at a time. The server has none of these permissions. **Locking**
(`az storage container immutability-policy lock … --if-match <etag>`) cannot be undone: a locked policy can be
extended, never shortened or removed, and new versions get locked policies. Lock it only once you are sure of
the period. A changed or removed default applies to new versions only; existing versions keep the policy they
were written with until it ends.

**Accounts deployed before v0.4.0.** The module used to turn version-level support on for both the account
and the container and set a 400-day default policy (`longestRetentionDays`), unlocked: nothing in the module or
in Olympos locks it. Both settings stay on, since support cannot be turned off; with account-level support,
every container in the account can take version-level policies. **Always redeploy such an account with
`accountVersionLevelSupport=true`**, so that the module sends the account setting it was created with. The
container setting is sent with any `defaultImmutabilityDays` of 1 or more.

Without the flag, the module's account update leaves out a setting that is on. What Azure does then is not
verified ([#79](https://github.com/Warewave-Technology/olympos/issues/79)): the expected outcome is that it
refuses the account update and changes nothing, since support cannot be turned off, but that is unverified
too. It is the first thing such an install meets on its next deployment of the new module, so pass the flag.

The policy stays until you change it:
deploying the new module does not remove it, because a deployment in incremental mode (the default) leaves
resources that the template no longer has. Lifecycle deletes on such a container are expected to work once no
policy covers a version, because support alone makes nothing immutable; this is still to be verified on a real
account (#79). To stop new backups from being held for 400 days:

1. Look at the policy:

   ```bash
   az storage container immutability-policy show -g $RG --account-name $SA --container-name olympos-backups \
     --query "{state:state, days:immutabilityPeriodSinceCreationInDays}"
   ```

2. If it is `Unlocked`, **shorten** it to 1 day, the minimum. Redeploy the module with
   `accountVersionLevelSupport=true defaultImmutabilityDays=1`: it shortens the policy with its own update,
   which the resource lock allows, and sends the account and container settings as they already are. Keep both
   values in every later deployment: with `defaultImmutabilityDays=0` the module leaves out the container
   setting, which is on, the same unverified case for the container. By hand instead:

   ```bash
   etag=$(az storage container immutability-policy show -g $RG --account-name $SA \
     --container-name olympos-backups --query etag -o tsv)
   az storage container immutability-policy create -g $RG --account-name $SA \
     --container-name olympos-backups --period 1 --if-match "$etag"
   ```

   New versions are then held for 1 day, and after that they are expected to follow their tiers (to be
   verified, [#79](https://github.com/Warewave-Technology/olympos/issues/79): a container with a default
   policy is the case that Microsoft's lifecycle known issue names).
3. Removing the policy instead (`az storage container immutability-policy delete … --if-match "$etag"`) is a
   delete, which the module's lock `olympos-backups-cannot-delete` refuses. Someone with *Owner* or *User
   Access Administrator* (`Microsoft.Authorization/locks/*`) must lift the lock first
   (`az lock delete --name olympos-backups-cannot-delete -g $RG --resource $SA --resource-type Microsoft.Storage/storageAccounts`),
   and put it back afterwards by redeploying the module. Shortening to 1 day gives almost the same result
   without lifting the lock.
4. If it is `Locked` (someone locked it by hand), it can only be extended: new backups stay held for 400 days.

Either way, **versions already written keep their own 400-day policy until it ends**. Shortening them one
version at a time needs *Storage Blob Data Owner*, which step 3 of the hardening keeps from people outside a
break-glass assignment, and is impractical for a backup container. Expect existing backups to stay until 400
days after they were written; new ones are expected to follow their tiers (to be verified, #79).

**Still to be verified on a real account** ([#79](https://github.com/Warewave-Technology/olympos/issues/79)).
Azurite has no immutability, so these are checked in a test storage account before they are stated as fact:

1. A container with version-level support and no policy: a version tagged `test` and older than 2 days is
   deleted: the current version by `olympos-test`, then the previous version by `olympos-previous-versions`,
   then soft-deleted.
2. A container with a 1-day default policy that has expired for a version: the same deletion happens.
3. Under the `CanNotDelete` lock, shortening the policy (a redeploy with `accountVersionLevelSupport=true
   defaultImmutabilityDays=1`, and `immutability-policy create --period 1 --if-match`) works, and deleting it
   is refused.
4. On an account from before v0.4.0: a redeploy with `accountVersionLevelSupport=true
   defaultImmutabilityDays=1` goes through, and what a redeploy without the flag, or with
   `defaultImmutabilityDays=0`, does (expected: the update that leaves out a setting is refused and nothing
   changes).
5. Microsoft's policy-and-migration procedure works on an existing plain container.
6. A new container with support, in an account without account-level support, takes a default policy.

**Planned for Azure** ([#79](https://github.com/Warewave-Technology/olympos/issues/79)): the server locks each
blob version for its own tier when it writes it (a short **locked** container default, extended per version
with *Set Blob Immutability Policy*), so every backup is protected for its whole retention and kept no longer.
S3 has this since v0.5 ([Object Lock](#object-lock-per-object-locks)). The Azure half waits for the checks
above and those listed in #79 on a real account; until then nothing in this section changes. The checks of #79
run with the playbook in `test/azure-immutability/` (its README says what it creates and for how long).

### SAS token option

If Managed Identity is not possible, paste a **container-scoped SAS** with permissions `r c w t` only
(no `d`, no `l`). Olympos parses `se` and raises `sas.expiring` 14 and 3 days before expiry; runs fail
fast after expiry. Account/service SAS requires shared-key access on the account.

### Azure endpoint override

`endpoint_override` (Settings › Destinations, or the API) replaces
`https://<account>.blob.core.windows.net` — for sovereign clouds, private DNS names or Azurite
(`http://azurite.olympos.svc:10000/devstoreaccount1`). The scheme decides TLS.

### S3 and S3-compatible storage

Kind **s3** writes to an AWS S3 bucket, or to any S3-compatible service (MinIO, Ceph RGW, NetApp
StorageGRID, Wasabi, …) through `endpoint_override` (`https://minio.example.internal:9000`; the scheme
decides TLS; empty = `https://s3.<region>.amazonaws.com`, region default `us-east-1`). Most
S3-compatible services need **path-style** addressing; AWS uses virtual-hosted style. Auth is a static
access key: the access key ID is shown in the UI, the secret key is stored envelope-encrypted or as a
`kv://` reference and is read at use time. Private CAs: set `olympos.backup.storageCABundleFile` (PEM,
added to the system roots; independent of `targetTLS`).

```yaml
olympos:
  backup:
    storageCABundleFile: /etc/olympos/storage-ca/ca.crt   # optional
    s3PartSizeMiB: 32        # multipart part size; memory per running upload; max object = 10 000 parts
```

Uploads stream (no temp file) as multipart uploads, compute sha256 on the fly, set the object tag
`olympos-tier` with the upload and never overwrite an existing key (HEAD before every upload; objects
up to 8 MiB additionally use `If-None-Match: *`). On a bucket with Object Lock, every upload also sets the
object's retention ([Object Lock](#object-lock-per-object-locks) below).

**Policy — no `s3:DeleteObject`.** Give the Olympos user exactly this (AWS IAM policy; MinIO and Ceph
accept the same document):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow",
     "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:ListBucketMultipartUploads",
                "s3:GetBucketObjectLockConfiguration"],
     "Resource": "arn:aws:s3:::olympos-backups"},
    {"Effect": "Allow",
     "Action": ["s3:PutObject", "s3:GetObject", "s3:PutObjectTagging", "s3:GetObjectTagging",
                "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
                "s3:PutObjectRetention", "s3:GetObjectRetention"],
     "Resource": "arn:aws:s3:::olympos-backups/*"}
  ]
}
```

`s3:ListBucket` is needed so that a missing key answers 404 (the existence check before each upload)
and for the bucket check of *Test destination*. The three Object Lock permissions let the server see whether
the bucket has Object Lock, set each object's retention and extend it. None of them can shorten or remove a
compliance-mode retention, and on a bucket without Object Lock they do nothing. On AWS, add a bucket policy
statement that denies deletes to everyone but a break-glass role:

```json
{"Effect": "Deny", "Principal": "*",
 "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutLifecycleConfiguration", "s3:PutBucketObjectLockConfiguration"],
 "Resource": ["arn:aws:s3:::olympos-backups", "arn:aws:s3:::olympos-backups/*"],
 "Condition": {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::<account>:role/backup-break-glass"}}}
```

*Test destination* checks the endpoint (reachable, TLS verified, bucket exists), writes/reads/tags a
probe under `{prefix}/.olympos-probe/` and expects the delete of the probe to be refused
(`AccessDenied`); if the delete succeeds the destination is saved with a **can delete** warning. On a bucket
with Object Lock, the probe is written locked for 12 hours, and the step **Object Lock** reads its retention
back, extends it to a day from the test and reads it again; the test fails when the user lacks
`s3:PutObjectRetention` or `s3:GetObjectRetention`, as backups would. A user that may not read the bucket's
Object Lock configuration (`s3:GetBucketObjectLockConfiguration`, which the policy of v0.4 did not have) gets a
warning: until it is granted, Olympos cannot tell whether the bucket has Object Lock and sets no retention of
its own. Every backup written there meanwhile sends the event
[`backup.unlocked`](findings-and-events.md#events-and-notifications), once per destination and day, so a permission
that a later policy edit or an explicit `Deny` takes away does not go unseen until someone runs the test.

#### Object Lock (per-object locks)

The policy above keeps the key from deleting, but it can re-tag (`s3:PutObjectTagging`) and overwrite
(`s3:PutObject`) a backup, and the lifecycle rules below then delete it. An Object Lock retention in
**compliance** mode stops that: nobody can delete or overwrite a locked object version before its retention
date, not even the root user, and nobody can shorten the date. Object Lock is optional and is the bucket owner's
choice (the trade-off of [Immutability (optional)](#immutability-optional)); Olympos works either way.

**On a bucket with Object Lock, Olympos locks every object for its own tier when it writes it.** Each upload
sets a compliance-mode retention (`x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`), so no
object is ever stored unlocked. The date is counted from the upload with the job's retention:

| Object | Locked for |
|---|---|
| `daily` backup and its manifest | the job's daily count, in days (default 7) |
| `weekly` | the weekly count, in weeks (default 4) |
| `monthly` | the monthly count, in calendar months (default 12) |
| dry run (`test`), probe of *Test destination*, audit raw report | 1 day |
| archived scheduled report (`report`): `report.json`, `report.pdf`, `manifest.json` and its signature | `reports.archiveRetentionYears` (default 7), counted from the report's generation |
| object of a native ClickHouse run, until the run completes | 1 day, or until the run's credential ends (`ingest.maxRunDuration`) when that is later; then extended to the copy's tier, counted from the copy's start |
| daily run of a native chain, kept `weekly` by an incremental on it | extended to the weekly retention, counted from that run's start |
| every run of a native chain, its full included | extended at least to the lock of each incremental on it |

Every lock is at least 1 day. A chain's full is locked at least as long as its last incremental, even when
the daily retention is longer than the weekly one, so no base can be overwritten while an incremental that
needs it is still locked. (The lifecycle rules still delete a weekly full at its own date: keep the weekly
retention at least the daily retention plus 7 days, as [above](#4-backup-storage-hardening-required).)
An object that already has a **governance**-mode retention, for example one written before v0.5 under a
governance default, keeps that mode: Olympos extends it in governance mode when it must, and leaves it as it is
when it is long enough. Changing it to compliance would need `s3:BypassGovernanceRetention`, which Olympos's
user must not have.

The server only ever **extends** a lock, never shortens one, and a run fails
when a lock cannot be set or extended: a native run's objects then stay `olympos-state=incomplete`, under
their 1-day lock, and the `incomplete` rule removes them. With the lock, a compromised server that re-tags a
backup `test` or overwrites it destroys nothing: the locked version stays until its tier's date, and only then
do the lifecycle rules delete it. Storage costs follow the retention you chose; nothing is kept longer, except
that objects outside the tiers are kept at least 1 day.

A job's retention applies to the objects written after it changes: raising it does not extend the locks of
earlier backups, and lowering it does not shorten them.

**Turning it on.** Object Lock is a bucket setting and turns versioning on. Create the bucket with it:
`aws s3api create-bucket --bucket olympos-backups --object-lock-enabled-for-bucket …`
(MinIO: `mc mb --with-lock <alias>/olympos-backups`; AWS can also turn it on for an existing versioned bucket
with `put-object-lock-configuration`). Object Lock cannot be turned off again. No bucket **default**
retention is needed: Olympos sets each object's retention itself, and that overrides a default. A default
still applies to versions written without one, by anyone else, or by an Olympos user that may not read the
bucket's Object Lock configuration (above).

Compliance mode fixes the retention of each **object version**. The bucket's default retention is only the
rule for new versions written without one: a principal allowed `s3:PutBucketObjectLockConfiguration` can lower
or remove it (Object Lock itself cannot be turned off), and the bucket policy above leaves that to the
break-glass role. A bucket set up with the 400-day default of earlier versions of this guide holds every
version written without its own retention for 400 days. Olympos's own objects no longer are, once the user has
the three Object Lock permissions; to remove the default anyway, as the break-glass role:
`aws s3api put-object-lock-configuration --bucket olympos-backups --object-lock-configuration '{"ObjectLockEnabled":"Enabled"}'`
(MinIO: `mc retention clear --default <alias>/olympos-backups`). Versions already written keep their
compliance lock until it ends.

Without Object Lock, still turn **versioning** on
(`aws s3api put-bucket-versioning --bucket olympos-backups --versioning-configuration Status=Enabled`): an
overwrite then keeps the old version for 1 day (the `NoncurrentVersionExpiration` below), where without
versioning it replaces the backup at once. S3 has no soft delete: a version a rule expires is gone.

**Retention = lifecycle rules filtered by the `olympos-tier` tag** (Olympos never deletes):

```json
{"Rules": [
  {"ID": "daily",   "Status": "Enabled", "Filter": {"Tag": {"Key": "olympos-tier", "Value": "daily"}},   "Expiration": {"Days": 8},   "NoncurrentVersionExpiration": {"NoncurrentDays": 1}},
  {"ID": "weekly",  "Status": "Enabled", "Filter": {"Tag": {"Key": "olympos-tier", "Value": "weekly"}},  "Expiration": {"Days": 29},  "NoncurrentVersionExpiration": {"NoncurrentDays": 1}},
  {"ID": "monthly", "Status": "Enabled", "Filter": {"Tag": {"Key": "olympos-tier", "Value": "monthly"}}, "Expiration": {"Days": 366}, "NoncurrentVersionExpiration": {"NoncurrentDays": 1}},
  {"ID": "test",    "Status": "Enabled", "Filter": {"Tag": {"Key": "olympos-tier", "Value": "test"}},    "Expiration": {"Days": 7},   "NoncurrentVersionExpiration": {"NoncurrentDays": 1}},
  {"ID": "audit",   "Status": "Enabled", "Filter": {"Tag": {"Key": "olympos-tier", "Value": "audit"}},   "Expiration": {"Days": 400}, "NoncurrentVersionExpiration": {"NoncurrentDays": 1}},
  {"ID": "report",  "Status": "Enabled", "Filter": {"Tag": {"Key": "olympos-tier", "Value": "report"}},  "Expiration": {"Days": 2557}, "NoncurrentVersionExpiration": {"NoncurrentDays": 1}},
  {"ID": "incomplete", "Status": "Enabled", "Filter": {"Tag": {"Key": "olympos-state", "Value": "incomplete"}}, "Expiration": {"Days": 7}, "NoncurrentVersionExpiration": {"NoncurrentDays": 1}},
  {"ID": "probe",   "Status": "Enabled", "Filter": {"Prefix": "olympos/.olympos-probe/"},                 "Expiration": {"Days": 1},   "NoncurrentVersionExpiration": {"NoncurrentDays": 1}},
  {"ID": "markers", "Status": "Enabled", "Filter": {}, "Expiration": {"ExpiredObjectDeleteMarker": true}},
  {"ID": "mpu",     "Status": "Enabled", "Filter": {}, "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 2}}
]}
```

Apply with `aws s3api put-bucket-lifecycle-configuration --bucket olympos-backups --lifecycle-configuration file://lifecycle.json`
(MinIO: `mc ilm import`). Choose `Days` from the job retention (`daily: 7` → 8 days, …), with the weekly
`Days` at least the daily ones plus 8 for native incrementals of a daily job (7 days and the retry window, see
above), and adjust the probe prefix to your destination
prefix. With versioning on, an expiration only adds a delete marker and makes the version noncurrent, which
`NoncurrentVersionExpiration` then removes; with Object Lock, not before the lock period of the version has
ended. The `markers` rule removes delete markers that no longer hide any version. With Olympos's per-object
locks, a tier's rule with `Days` at least the tier's retention (`daily: 7` → 8) expires each version after its
lock has ended; a shorter rule only adds the delete marker earlier, and the version goes once its lock ends.

The `incomplete` rule removes what a native ClickHouse backup left behind when its run died: the run writes
every object with `olympos-state=incomplete` and replaces the tag with `olympos-state=complete` after the
run's manifest is signed, so only unfinished objects match. It uses `Days: 7`, not `8`: a run is over long
before then. The `mpu` rule above is separate: it aborts multipart uploads that were never completed, which
are not objects yet and carry no tags. With Object Lock, an incomplete object is locked for 1 day, well within
the rule's 7 days; a version under a longer bucket default is expired only once that default has ended, as on
Azure ([Immutability (optional)](#immutability-optional)).

### NFS

Kind **nfs** writes files below a volume mounted into the server. Volumes live under
`olympos.backup.nfsRoot` (default `/var/lib/olympos/nfs`); **every first-level subdirectory is one
mount** (the Helm value `nfsMounts: [{name, <volume source>}]` mounts each at
`/var/lib/olympos/nfs/<name>`; hidden names and symlinks are ignored). *Settings › Destinations* lists
them (`GET /destinations/mounts`, with a writable check). A destination `path` must resolve — after
cleaning and symlink evaluation — inside a mount, e.g. `/var/lib/olympos/nfs/backup-nas/olympos`; `..`
is rejected. The pod runs as uid/gid 65532 with fsGroup 65532: export the share so that this user can
write (e.g. `all_squash,anonuid=65532,anongid=65532`, or a directory owned by 65532).

```yaml
olympos:
  backup:
    nfsRoot: /var/lib/olympos/nfs   # default
```

Each file is written as `<file>.partial` (0640, created exclusively) → fsync → hard-linked to its
final name (never replaces an existing file; filesystems without hard links fall back to check +
rename) → `.partial` removed; directories are 0750. Tags are stored next to each file in
`<file>.tags.json` (`{"olympos-tier":"daily"}`) and the tier is also in the manifest.

**Retention is the storage's job.** Olympos never deletes backups, but on a filesystem it technically
*can* (the server user owns the files), so *Test destination* reports **can delete** with a warning.
Protect backups on the storage side with read-only **snapshots** on their own schedule or **WORM**
(NetApp SnapLock, PowerScale SmartLock, ZFS snapshots with holds), and expire files by tier with a
storage-side job that reads the `.tags.json` sidecars. For native ClickHouse runs only the sidecars decide
retention, not the `Tier` in the run's manifest: an incremental re-tags the runs of its chain (a daily run to
weekly) in their sidecars, while the manifest keeps the tier the run was written with, so a job that follows
the manifests would delete a chain's runs before the incrementals that need them.

**Cleaning up incomplete runs.** A native ClickHouse backup writes each file, then its sidecar
`<file>.tags.json` with `{"olympos-state":"incomplete","olympos-tier":"daily"}`, and rewrites the sidecars
with `"olympos-state":"complete"` once the run's manifest is signed (the manifest's own sidecar last). A run
that died can leave four kinds of files behind, and each has its own check below. Run them as the storage
administrator, on the NFS server or on any host that mounts the share with write access (the Olympos server
keeps its no-delete permissions). Every check lists first; delete only what the list shows you expect. The
age is `-mtime +7`, files last changed at least 8 days ago, far longer than a run lasts.

Run all the blocks below in one shell session, in order: they share the directory and the list file `$list`
that this first block sets.

```sh
cd /srv/backup-nas/olympos &&     # the destination path, on the share
list=$(mktemp)                    # private list files, not a fixed name in /tmp
```

1. **Files whose sidecar says `incomplete`.** A died run, or a run that failed while writing the sidecars.
   Dry run:

   ```sh
   find . -name '*.tags.json' -mtime +7 -exec grep -q '"olympos-state":"incomplete"' {} \; -print0 > "$list"
   tr '\0' '\n' < "$list"
   ```

   Each entry is a sidecar. Delete each file first and its sidecar second, so that an interrupted
   delete never leaves a file without the sidecar that finds it again (`-r` is GNU xargs; on BSD and macOS
   leave it out, `xargs` already does nothing for an empty list):

   ```sh
   xargs -0 -r -n1 sh -c 'rm -v -f -- "${1%.tags.json}" && rm -v -- "$1"' _ < "$list"
   ```

2. **`*.partial` files.** A write that was killed leaves `<file>.partial`, and a killed retag leaves
   `<file>.tags.json.<id>.partial`. Olympos never publishes a name ending in `.partial`, so none of them is a
   backup; one that is 8 days old belongs to no upload that is still running.

   ```sh
   find . -name '*.partial' -mtime +7 -print0 > "$list"
   tr '\0' '\n' < "$list"
   xargs -0 -r rm -v -- < "$list"      # after you have read the list
   ```

3. **Files with no sidecar.** If the process died after a file was written and before its sidecar, or the
   sidecar write failed, the file stays with no tag at all, and check 1 cannot find it. This list is for
   **review only**: a file without a sidecar is also what a backup made by another tool or by an older
   Olympos looks like. It lists only files inside a run directory (a directory named by the run's UUID) whose
   run is not complete, that is, whose manifest sidecar `<run-id>.manifest.json.tags.json` does not say
   `complete`. Every object of a completed run has a sidecar, and a completed run is skipped as a whole.

   ```sh
   find . -type d -name '????????-????-????-????-????????????' | while IFS= read -r d; do
     grep -q '"olympos-state":"complete"' "$d.manifest.json.tags.json" 2>/dev/null && continue
     find "$d" -type f ! -name '*.tags.json' ! -name '*.partial' -mtime +7 | while IFS= read -r f; do
       [ -e "$f.tags.json" ] || printf '%s\n' "$f"
     done
   done
   ```

   Check that each listed run really has no manifest or an incomplete one, then remove its files with
   `rm`. Do not automate this check.

4. **Empty directories** of removed runs stay. `find . -mindepth 1 -type d -empty` lists them; remove them
   with `rmdir` if you want.

`rm "$list"` when you are done. Run checks 1 and 2 from a scheduled job (cron, a systemd timer on the
storage host) to keep up. On a share with WORM or snapshot protection the delete is refused, or only affects
the live view, until the protection ends; the files then stay as long as that protection says
([#79](https://github.com/Warewave-Technology/olympos/issues/79) tracks the same effect on Azure).

### Audit raw results

The full JSON of every Kubescape, Polaris and kube-bench run can be kept, redacted (ConfigMap and Secret
data, literal env values), at `<prefix>/audit/{cluster}/{tool}/{run_id}.json`. Choose the destination in
*Audit › Raw reports* (a global admin; `PUT /api/v1/audit/settings`). Until one is chosen only the findings
are kept. Olympos never deletes raw reports: add a lifecycle rule deleting `audit/` after 400 days (the
objects carry the tag `olympos-tier=audit` for tag-filtered rules).

### Archived scheduled reports

A scheduled report reaches people who may have no Olympos login, so each one is kept as signed evidence
([design](design/scheduled-reports.md), milestone E). Once its snapshot is made, the server writes it to the
definition's **archive destination** (any destination: Azure Blob, S3 or NFS), under
`<prefix>/reports/<definition id>/<first day>_<last day>/`:

| Object | What it is |
|---|---|
| `report.json` | the report's data, byte for byte the snapshot every view of it is rendered from |
| `report.pdf` | the PDF, rendered by Typst from the same snapshot (`reports.typstBin`); byte for byte the same for the same snapshot |
| `manifest.json` | the definition, the run, the period, the SHA-256 of `report.json` and `report.pdf`, the template version and the generation time |
| `manifest.json.sig` | the ES256 signature of `manifest.json`, as stored, with the key `olympos-report-signing` (`{"alg","key_id","signature"}`, the signature r‖s in base64) |

Every object carries `olympos-tier=report`. A report is **archived** once its objects are written and read back
verified. Without a working Typst there is no PDF, and the attempt fails like a storage error. Until it is archived it is tried again, 1, 2, 4 … minutes apart and at most 4 hours apart, and after 10 attempts
(about 8 hours) it fails with the event [`report.archive_failed`](findings-and-events.md#events-and-notifications).
A destination used by a report definition or an archived report cannot be deleted.

**Viewing reads the archive only.** An archived report is rendered from its archived `report.json`, never from
the database or from live data, so it shows the numbers of its period however the data changed since. Before
anything is shown the server checks the signature (with the key's public key, which it keeps for an hour), that
the manifest is the one it signed for this run and period, and the SHA-256 of `report.json` and `report.pdf`. The
PDF is served the same way, verified first.
Who may view a report, make one or retry a failed archive is in [Scheduled reports](reports.md#who-can-do-what): `report-admin` or `admin`, within the report's scope.
When any of them fails nothing of the report is shown: the server logs the refusal and emits
[`report.verification_failed`](findings-and-events.md#events-and-notifications), once per report and day. When
the destination or Key Vault does not answer, the view says so and nothing is emitted.

**How long reports are kept is the report tier**, `reports.archiveRetentionYears` (default 7 years):

- **S3 with Object Lock:** the server locks each object in compliance mode until the report's generation time
  plus the tier, as it does for backups ([Object Lock](#object-lock-per-object-locks)). Nobody can delete or
  overwrite it before then. Add the `report` lifecycle rule above (2557 days for 7 years) to delete it after.
- **S3 without Object Lock, Azure Blob:** a lifecycle rule keeps it: the `report` rule above on S3,
  `reportDays` (default 2557) in `deploy/bicep/backup-storage.bicep` on Azure. Nothing then stops a compromised
  server, or anyone holding its credential, from overwriting a report; the signature shows that it changed, but
  the original is kept only as a previous version, for the 1 day of `NoncurrentVersionExpiration` or
  `previousVersionDays`. A container default immutability policy ([Immutability
  (optional)](#immutability-optional)) of at least the tier, on a container of its own for reports, keeps the
  original instead.
- **NFS:** as for backups, retention and protection are the storage's (snapshots, WORM); the sidecars carry
  `{"olympos-tier":"report"}`.

#### The report signing key

The manifests of archived reports are signed with the Key Vault key `olympos-report-signing`
(`keyVault.reportSigningKeyName`; EC P-256, sign and verify only), in the vault of the KEK (`keyVault.name`). It
is separate from the KEK, the HMAC key and the backup manifest key. `deploy/bicep/keyvault.bicep` creates it and
its role; by hand ([§1 Key Vault](#key-vault)):

```bash
az keyvault key create --vault-name kv-platform-weu --name olympos-report-signing --kty EC --curve P-256 --ops sign verify
az role assignment create --role "Key Vault Crypto User" --assignee-object-id <managed identity principal id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show --name kv-platform-weu --query id -o tsv)/keys/olympos-report-signing"
```

The server's identity needs **`keys/sign`** and **`keys/get`** on it, both in *Key Vault Crypto User*; it
verifies locally with the public key. At start and in `check-config -db` the server signs and verifies a test
value: a key it cannot use is a warning there (the server still starts) and archiving fails until it works.

**Keep every version of the key for as long as reports are archived** (the report tier, 7 years by default). The
server signs with the newest version, and a report verifies only with the version that signed it; rotate by
adding a version (`az keyvault key rotate`). A disabled or deleted version takes effect within the hour: every
report it signed is refused from then on.

## 5. Native ClickHouse backups (optional)

A ClickHouse job can take **native** backups: ClickHouse runs its own `BACKUP` and sends the files to the
Olympos server, which stores them in the job's destinations ([ClickHouse backups](clickhouse-backups.md)
compares the two methods). This needs four things: the server's ingest endpoint, a certificate ClickHouse
trusts, egress from the ClickHouse pods to the endpoint, and a Key Vault key that signs the backups. Until
`ingest.url` is set the server opens no ingest port, and ClickHouse jobs use the logical method.

### The endpoint

The ingest endpoint is a small S3 server in the Olympos server (`listen.ingest`, `:9444`): ClickHouse writes a
backup to it and reads one back for a restore, and every run signs its requests with its own short-lived
credential ([security model](security-model.md#native-clickhouse-backups-the-ingest-endpoint)). Turn it on with
the URL ClickHouse reaches it by:

```yaml
olympos:
  ingest:
    url: https://olympos-ingest.contoso.internal:9444
ingestService:                    # the Service <release>-ingest, rendered only with olympos.ingest.url
  type: LoadBalancer
  annotations:
    service.beta.kubernetes.io/azure-load-balancer-internal: "true"
# ingestTLSSecret: olympos-ingest-tls   # optional: your own certificate (below)
```

When ClickHouse runs in the same cluster as the server, the default `ClusterIP` Service is enough:
`url: https://olympos-ingest.olympos.svc:9444` (release `olympos` in namespace `olympos`). Clusters elsewhere
need an address they can reach, such as an internal LoadBalancer and a DNS name for it. The endpoint needs one
server instance (`ingest.url` is refused with `experimental.multiReplica`). The chart also mounts a spill
volume for parts that arrive out of order; the limits of a run (`ingest.maxRuns`, `maxRunDuration`,
`maxRunBytes`) are in [configuration › `ingest`](configuration.md#ingest). On a VM (systemd) set
`ingest.url` in `/etc/olympos/config.yaml` and open the port in the host's firewall.

### Its certificate

By default the internal CA issues the endpoint's certificate for the host of `ingest.url` and renews it
itself (90 days, re-issued when fewer than 30 are left). ClickHouse then has to trust the Olympos CA (next
section). A certificate from your PKI or a public CA, which ClickHouse already trusts, is simpler: put it in a
`kubernetes.io/tls` Secret and name it in `ingestTLSSecret` (on a VM: `ingest.tlsCertFile` and
`ingest.tlsKeyFile`, reloaded on `SIGHUP`). Its name must match the host of `ingest.url`.

### ClickHouse trusts the endpoint

With the internal-CA certificate, add the Olympos CA to ClickHouse's own TLS client settings. The CA is in the
agent's ConfigMap of every cluster with an agent:

```bash
kubectl -n olympos-system get configmap olympos-agent-ca -o jsonpath='{.data.ca\.crt}' > olympos-ca.crt
```

Mount it into the ClickHouse pods (for example from a ConfigMap at `/etc/clickhouse-server/olympos-ca/`) and add
a file under `config.d`:

```xml
<!-- /etc/clickhouse-server/config.d/olympos-ingest-ca.xml -->
<clickhouse>
  <openSSL>
    <client>
      <caConfig>/etc/clickhouse-server/olympos-ca/ca.crt</caConfig>
    </client>
  </openSSL>
</clickhouse>
```

`openSSL.client` is ClickHouse's setting for every TLS connection it opens (S3 disks, `url()`, other
servers), so a `caConfig` already set there must hold the Olympos CA too; with `loadDefaultCAFile` (on by
default) the system CAs stay trusted. The pods restart when the volume is added, which also loads the file.
A restore target needs the same: it reads the backup through the endpoint.

### Egress from the ClickHouse pods

ClickHouse connects to the endpoint directly, not through the agent, so the ClickHouse pods need egress to the
host and port of `ingest.url`. Where the ClickHouse namespace restricts egress with NetworkPolicies, allow it
(the labels are examples; use your ClickHouse pods' labels and the endpoint's address):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: clickhouse-to-olympos-ingest, namespace: analytics}
spec:
  podSelector:
    matchLabels: {app.kubernetes.io/name: clickhouse}
  policyTypes: [Egress]
  egress:
  - to:
    - ipBlock: {cidr: 10.20.30.40/32}          # the internal LoadBalancer of <release>-ingest
    # in the server's cluster, the server pods instead:
    # - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: olympos}}
    #   podSelector: {matchLabels: {app.kubernetes.io/name: olympos-server}}
    ports:
    - {protocol: TCP, port: 9444}
```

A pod's first `Egress` policy denies all its other egress (DNS, Keeper, the other replicas), so add this only next
to the egress rules the namespace already has. Where the ClickHouse pods have no egress policy, they reach the
endpoint already and need none. A policy added anyway must also allow DNS (the `kube-dns` pods in `kube-system`,
UDP and TCP 53, or ClickHouse cannot resolve the host of `ingest.url`), Keeper and the other replicas. If the
server's namespace restricts ingress, allow the ClickHouse pods to the server pods on `9444` there too. Firewalls
between the clusters need the same port.

### The manifest key

Every native run's manifest is signed with the Key Vault key `olympos-manifest` (`keyVault.manifestKeyName`;
EC P-256), in the vault of the KEK (`keyVault.name`). `deploy/bicep/keyvault.bicep` creates it and its role;
by hand ([§1 Key Vault](#key-vault)):

```bash
az keyvault key create --vault-name kv-platform-weu --name olympos-manifest --kty EC --curve P-256 --ops sign verify
az role assignment create --role "Key Vault Crypto User" --assignee-object-id <managed identity principal id> \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show --name kv-platform-weu --query id -o tsv)/keys/olympos-manifest"
```

The server's identity needs **`keys/sign`** (to sign) and **`keys/get`** (to read the public key) on it, both
in *Key Vault Crypto User*. It does not need `keys/verify`: the server verifies locally with the public key,
which it keeps for an hour. Purge protection is a setting of the vault, so the server's KEK check (*Key Vault ·
purge protection is off*) covers this key as well.

**Keep every version of the key.** The server signs with the newest version, and a manifest verifies only
with the version that signed it. Rotate by adding a version (`az keyvault key rotate`); never disable or
delete a version while a backup it signed is within retention, that is, for the longest tier plus the time a
restore may take. A disabled or deleted version takes effect within the hour: backups it signed can no longer
be restored or used as the base of an incremental.

**Verification fails closed.** When Key Vault does not answer while the server needs a public key (a version it
has not read in the last hour), the manifest does not verify: an incremental that was due is taken as a full
backup (the server log says *the base chain cannot be used*), and a restore check answers *the backup's
manifest does not verify*. Nothing is lost; check again once Key Vault answers.

## 6. Notifications and email

### Slack

Create a Slack app with the `chat:write` and `files:write` bot scopes, store the bot token in Key Vault
(`slack.botTokenRef`), invite the bot to the channels, then add channels and routes in *Settings ›
Notifications*. Messages contain links only — no buttons, never secret values. `files:write` is for
[scheduled reports](reports.md#how-a-report-is-sent), which post their PDF with the summary (`files.uploadV2`);
an app installed before v0.6 needs it added and the app reinstalled to the workspace, else a report's Slack
post fails with `missing_scope` (the email is not affected). A report goes only to a channel an admin marked
*May carry reports* in *Settings › Notifications*; no channel carries reports until it is marked. A posted report
stays in Slack under your workspace's retention ([Slack and its retention](reports.md#slack-and-its-retention)).

### Email (SMTP)

Scheduled reports are emailed through your mail server over SMTP. Olympos sends; it never relays mail itself.
Set the server once, for everything in Olympos that sends email, in **Settings › Email** (global admins), or in
the config file's [`email`](configuration.md#email) block (then the page is read-only):

- **Encryption**: STARTTLS (the default, port 587) or implicit TLS (port 465). Plain SMTP is not offered: a
  server that does not offer STARTTLS is refused.
- **Certificate**: always verified, against the system CAs (the server image's, or the host's on systemd) plus,
  for a server whose certificate an internal CA issued, a **private CA** (PEM). There is no "skip verify".
- **Sign-in**: a username and password, or none for a relay that accepts the server by its address. A password
  typed in *Settings › Email* is envelope-encrypted with the KEK and never shown again; in the config file it is
  a Key Vault reference (`email.smtp.passwordRef`). PLAIN or LOGIN, only over TLS. The stored password stays with
  the server it was typed for: a change of the server, port, encryption, username or private CA asks for it again,
  so it is never sent to another server.
- **From** and an optional **Reply-To**. Use an address your mail server may send as.
- **Allowed recipient domains**, matched exactly: reports go only to addresses in them (list `mail.contoso.com`
  on its own if it is one). A `report-admin` chooses recipients inside them and cannot widen them.
- **Attachment limit** (10 MB): a larger PDF is left out, and the email says it is in the archive.

**Send test** sends a short email to an address in an allowed domain and shows the server's reply code and text
(such as `250 2.0.0 Ok: queued`); a `report-admin`'s *Send test to me* shows the code only, with a generic text. Every change emits [`smtp.config_changed`](findings-and-events.md#events-and-notifications)
and is in the activity log, and so is every test.

**DKIM, SPF and DMARC are your mail server's job.** Olympos does not sign messages. Send through a server that
signs mail for the From domain with DKIM and is in that domain's SPF record, with a DMARC policy the messages
pass; else recipients' servers may reject or quarantine the reports. *Accepted* in Olympos means your mail server
accepted a message, not that it reached the mailbox: Olympos reads no bounces.

## 7. Operating

- `/metrics` on `:9090` (agents online, tunnels, backup durations/results, backup copies per
  destination, scheduler lag, outbox backlog, change requests, [restore tests and runners](restore.md#metrics)).
  `/healthz`, `/readyz`.
- Logs are JSON (slog) with a redaction layer. A few lines from inside the backup and storage code
  are plain text and do not pass through it.
- Upgrade: read the release's upgrade notes and back up Olympos first; see [Upgrading](upgrade.md).
  Migrations run at start-up; downgrades are refused.
- Restore procedures: [Restoring backups](restore.md) and [Restoring Olympos](restore-olympos.md).
  Vault break-glass: [runbook](runbooks/vault-break-glass.md).
- When something does not work: [Troubleshooting](troubleshooting.md).
