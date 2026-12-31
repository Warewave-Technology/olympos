<p align="center"><img src="web/src/assets/logo.svg" alt="Olympos" width="96"></p>

<h1 align="center">Olympos</h1>

<p align="center">Backups, Vault change control, audits and security for a fleet of Kubernetes clusters — self-hosted,
with an agent that only ever dials out.</p>

Olympos gives platform teams one place for the chores every cluster needs: it inventories the fleet, backs up
PostgreSQL, ClickHouse and Vault/OpenBao on a schedule to storage it cannot delete from, changes Vault
secrets only through maker/checker approval, runs kubescape, polaris and kube-bench, and shows running images
with their CVEs, Kyverno violations, NetworkPolicy gaps and credentials left in ConfigMaps. One server runs in
your environment (Kubernetes or a systemd VM); a small, read-only agent per cluster connects out to it over
mTLS. Credentials are never stored in a cluster or sent to the agent, and the agent has no listening port.
The agent cannot read Secret values other than its own identity. An optional inventory lists Secret metadata
(names, key names) only; it is off by default, and Kubernetes has no metadata-only permission, so with it on a
stolen agent token could read values ([trade-offs](docs/security-review-v0.1.md#accepted-trade-offs)).

![Fleet overview](docs/images/dashboard.png)

> **Status:** v0.11.2 is the latest release. A native ClickHouse restore of a large backup goes on when a read breaks
> off, and a restore test is placed by the size its databases had when they were backed up. v0.11 brought Metrics,
> ready dashboards on each cluster's own Prometheus, read-only through the agent, with Explore for free PromQL, a war
> room across clusters and displays for a screen on a wall. It comes on top of v0.10's Clouds, a read-only view of your
> Azure subscriptions next to the clusters, with their inventory, posture, risky changes and cost, read with an Azure
> identity of Olympos's own through an allowlist of reads, v0.9's Queues, a read-only view of NATS streams, consumers
> and connections in your clusters, with alerts, read through the agent from NATS's monitoring port only, and a refresh
> control on every data page, v0.8's Vaults v2, where one change request changes one secret, all of its keys written as
> one new version, v0.7's restore tests, which restore a job's latest backup on a schedule into a throwaway PostgreSQL
> or ClickHouse server on a restore runner and check what came back, v0.6's scheduled reports for leadership, v0.5's
> local accounts and runtime detection with Falco, v0.4's native ClickHouse backups, v0.3's synthetic monitoring and
> v0.2's restore from the UI, on one server instance with Azure Key Vault.
> v0.11.0 went through two independent security reviews and five release candidates tested against a real Prometheus
> ([security review v0.11](docs/security-review-v0.11.md)).
> v0.11.1 went through one more review and two release candidates ([security review v0.11.1](docs/security-review-v0.11.1.md)).
> v0.11.2 went through a review with a second look at its fixes, and two release candidates
> ([security review v0.11.2](docs/security-review-v0.11.2.md)).
> v0.11.3-rc.1 is the release candidate for v0.11.3: a native ClickHouse backup goes on when the upload of a file breaks
> off, and Metrics has a Traefik dashboard in place of Ingress NGINX.
> Changes are in [CHANGELOG.md](CHANGELOG.md), what comes next under [Roadmap](#roadmap).

## Is it for you?

Olympos fits a platform team that runs several Kubernetes clusters and wants backups, Vault change control,
audits and security findings in one self-hosted place. A production installation needs:

| | |
|---|---|
| **Sign-in** | Microsoft Entra ID (OIDC). Access is granted per person in Olympos. |
| **Keys and secrets** | Azure Key Vault: the key that encrypts stored credentials, and any `kv://` secret you reference. |
| **Server** | Kubernetes ≥ 1.27 (Helm chart) or a Linux VM (`.deb`, `.rpm`, systemd), with PostgreSQL 16 (bundled by default). |
| **Backup storage** | Azure Blob, S3 or S3-compatible (MinIO, Ceph RGW, …), or NFS. |
| **Clusters** | Any Kubernetes. The agent needs no inbound port: it dials out to the server's gateway (`:8443`, mTLS). |

Entra ID and Azure Key Vault are required in release builds; there is no other identity or key provider
yet. To try Olympos without Azure, use the local lab below.

## Architecture

```mermaid
flowchart LR
  user([People<br/>Entra ID SSO]) -->|HTTPS| server
  subgraph env [Your environment]
    server[olympos-server<br/>API + UI + schedulers]
    db[(PostgreSQL<br/>bundled or external)]
    kv[(Key Vault<br/>KEK, secrets)]
    storage[(Backup storage<br/>Blob / S3 / NFS<br/>no delete *)]
    server --- db
    server --- kv
    server -->|write, no delete *| storage
  end
  subgraph c1 [Each cluster]
    agent[olympos-agent<br/>read-only RBAC]
    targets[(PostgreSQL · ClickHouse<br/>Vault / OpenBao)]
    agent -. tunnel .-> targets
  end
  agent ==>|gRPC mTLS, dials out| server
```

\* Azure Blob (SAS) and S3 (policy) credentials cannot delete; a file system cannot enforce that, so NFS
destinations show a permanent warning and need storage-side snapshots or WORM.

- **Server**: Go, PostgreSQL, React SPA. Backups run on the server and reach targets through a byte tunnel the
  agent opens on request. In `e2e-tls` mode (default) the server speaks TLS end to end and the agent sees
  ciphertext; a PostgreSQL target without TLS is backed up only with SCRAM, so the agent sees the data but
  never the password, and the target is flagged `tls.missing`.
- **Agent**: distroless, read-only ClusterRole, discovery by Service annotations, reports state snapshots.
- **Security model** (details in [docs/security-model.md](docs/security-model.md)): maker ≠ checker for every
  Vault change, envelope encryption with a Key Vault KEK, blob credentials without delete, no password over
  plaintext in `e2e-tls` mode, dev login compiled out of release builds, signed releases with SBOMs.

| Security | Backups | Approvals |
|---|---|---|
| ![Security](docs/images/security.png) | ![Backups](docs/images/backups.png) | ![Approvals](docs/images/approvals.png) |

## Try it locally

A local lab with two kind clusters, databases, Vaults and backup storage, and a development build of the
server (dev login, local key vault: no Azure needed). Requires Docker, [kind](https://kind.sigs.k8s.io),
`kubectl`, Helm, Go and `openssl`:

```bash
./test/e2e/env.sh
```

Then follow **[Getting started](docs/getting-started.md)**: add both clusters, back up a database, change a
Vault secret with a second person's approval, restore a backup into a new server, and run audits and image
scans, with a screenshot for every step. `./test/e2e/env.sh down` removes the lab.

## Install

- Kubernetes: [docs/install.md](docs/install.md) (Helm; bundled PostgreSQL by default).
- Linux VM as a systemd service: [docs/install-systemd.md](docs/install-systemd.md) (`.deb`, `.rpm`, tarball).
- Verify release signatures before installing: [docs/install.md#verifying-releases](docs/install.md#verifying-releases).

## Roadmap

Released in v0.11 ([all roadmap issues](https://github.com/Warewave-Technology/olympos/issues?q=is%3Aissue+label%3Aroadmap)):

- Metrics: dashboards for Kubernetes and the components Olympos knows, on each cluster's own Prometheus, with Explore,
  a war room and displays ([#287](https://github.com/Warewave-Technology/olympos/issues/287), [Metrics](docs/metrics.md))

Released in v0.10:

- Clouds: Azure subscriptions next to the clusters, read-only with an identity of Olympos's own: inventory, AKS
  clusters not in Olympos, posture, risky changes and cost, with alerts and reports
  ([#204](https://github.com/Warewave-Technology/olympos/issues/204), [Clouds](docs/clouds.md))

Released in v0.9:

- Queues: health, streams, consumers and connections of NATS with JetStream, read-only through the agent, with
  alerts ([#245](https://github.com/Warewave-Technology/olympos/issues/245), [Queues](docs/queues.md))
- A refresh control on every data page ([#244](https://github.com/Warewave-Technology/olympos/issues/244))

Released in v0.8:

- Vaults v2: one request changes several keys of a secret, the secret is locked while it waits, and new screens
  to draft, review and approve it ([#203](https://github.com/Warewave-Technology/olympos/issues/203), [Getting started](docs/getting-started.md#8-change-a-secret-with-approval))

Released in v0.7:

- Restore tests: the latest backup restored on a schedule into a throwaway server on a restore runner, and checked
  ([#182](https://github.com/Warewave-Technology/olympos/issues/182), [Restore tests](docs/restore.md#restore-tests))

Released in v0.6:

- Scheduled reports for leadership: executive, backup and security summaries as signed, archived snapshots,
  sent to Slack and by email ([#105](https://github.com/Warewave-Technology/olympos/issues/105), [Scheduled reports](docs/reports.md))

Released in v0.5:

- Local accounts: sign-in without Entra ID, with an authenticator code, the default mode ([#121](https://github.com/Warewave-Technology/olympos/issues/121))
- Runtime security: what running containers do, seen by Falco, detection only ([#63](https://github.com/Warewave-Technology/olympos/issues/63))
- S3 backups locked at write time for their own tier ([#79](https://github.com/Warewave-Technology/olympos/issues/79))

Released in v0.4:

- ClickHouse backups with ClickHouse's own `BACKUP`/`RESTORE`, written through Olympos ([#62](https://github.com/Warewave-Technology/olympos/issues/62))
- Identity Secrets and the database password survive GitOps syncs ([#59](https://github.com/Warewave-Technology/olympos/issues/59))
- A release candidate for every security-model change ([#60](https://github.com/Warewave-Technology/olympos/issues/60))

Released in v0.3:

- Synthetic monitoring: scenarios that run from every cluster, with alerts ([#46](https://github.com/Warewave-Technology/olympos/issues/46))

Released in v0.2:

- Restore from the UI into a new target, with approval ([#22](https://github.com/Warewave-Technology/olympos/issues/22))
- More than one destination per backup job, one dump stored in each ([#32](https://github.com/Warewave-Technology/olympos/issues/32))
- Signature verification of the pinned kube-bench image ([#26](https://github.com/Warewave-Technology/olympos/issues/26))

Next, on the first installation on real Azure: an acceptance run end to end
([#58](https://github.com/Warewave-Technology/olympos/issues/58)) and published recovery time and data-loss figures
([#61](https://github.com/Warewave-Technology/olympos/issues/61)). v0.4.0, v0.5.0 and v0.6.0 were tested in the kind lab, not on real Azure.

Still planned from the v0.5 milestone ([milestone](https://github.com/Warewave-Technology/olympos/milestone/6)): backups locked
at write time for their own tier on Azure, after the real-account checks
([#79](https://github.com/Warewave-Technology/olympos/issues/79)).

Later, not scheduled ([milestone](https://github.com/Warewave-Technology/olympos/milestone/4)): more than one approval for
Vault changes ([#23](https://github.com/Warewave-Technology/olympos/issues/23)), S3 destinations with IAM roles
([#24](https://github.com/Warewave-Technology/olympos/issues/24)), image scans from ACR with the server's managed identity
([#25](https://github.com/Warewave-Technology/olympos/issues/25)).
- Restore: an admin can cancel an approved request; an event when a request expires ([#42](https://github.com/Warewave-Technology/olympos/issues/42), [#43](https://github.com/Warewave-Technology/olympos/issues/43))

Ideas and comments are welcome on the issues.

## Documentation

Start with [Getting started](docs/getting-started.md); the full map is in [docs/README.md](docs/README.md).

| | |
|---|---|
| [Getting started](docs/getting-started.md) | The local lab, step by step with screenshots |
| [Azure prerequisites](docs/azure.md) · [Install on Kubernetes](docs/install.md) · [on a Linux VM](docs/install-systemd.md) | Production installation |
| [Configuration](docs/configuration.md) · [Upgrading](docs/upgrade.md) · [Troubleshooting](docs/troubleshooting.md) | Running it |
| [Access](docs/access.md) · [Findings and events](docs/findings-and-events.md) | Roles and scopes; what each finding and notification means |
| [Security model](docs/security-model.md) · [Security review v0.1](docs/security-review-v0.1.md) | Trust boundaries, what is enforced where, accepted trade-offs |
| [Restore](docs/restore.md) · [Restoring Olympos](docs/restore-olympos.md) | Recovering targets and Olympos itself |
| [REST API](docs/openapi.yaml) | OpenAPI description of `/api/v1` |
| [SPEC.md](SPEC.md) | The specification |

## Development

```bash
make dev-db && OLYMPOS_REQUIRE_DB=1 go test -tags dev ./...   # unit + integration (dev build)
make test-release                                             # release build checks
cd web && pnpm install && pnpm test && pnpm build             # SPA
./test/e2e/run.sh                                             # kind e2e suite
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately: [SECURITY.md](SECURITY.md).
Versioning follows [SemVer](https://semver.org); changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

[Apache License 2.0](LICENSE).
