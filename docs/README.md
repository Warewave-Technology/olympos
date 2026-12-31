# Olympos documentation

New to Olympos? Start with **[Getting started](getting-started.md)**: a local lab, every step with a
screenshot, no Azure account needed.

## Use

| | |
|---|---|
| [Getting started](getting-started.md) | Add clusters, back up a database, change a Vault secret with approval, restore a backup into a new server, run audits and image scans, watch a service from every cluster |
| [Access](access.md) | Roles, scopes, granting access, guests and the first admin |
| [Findings and events](findings-and-events.md) | What each finding, *Needs attention* item and notification means, and how to fix it |
| [Restoring backups](restore.md) | Restore from the UI into a new target with approval (and what each engine restores), restores by hand, the backup format and manifests, choosing a copy |
| [ClickHouse backups](clickhouse-backups.md) | Native or logical: what each keeps, what a native backup needs (versions, egress, trust, privileges), incrementals, limits |
| [Restoring Olympos itself](restore-olympos.md) | Recovering the server from its `olympos-self` backup |
| [Synthetic monitoring](synthetic-monitoring.md) | Scenarios that run from inside every cluster: the probe, the host allowlist, credentials, results, alerts, roles |
| [Queues](queues.md) | NATS clusters in your clusters, read-only: health, servers, streams and their history, consumers, connections with their pods, "Who receives a subject?", subjects, accounts, roles |
| [Clouds](clouds.md) | Azure subscriptions, read-only, with an identity of Olympos's own: choosing and creating the identity, the read roles by az CLI or Bicep, the inventory and AKS clusters not in Olympos, the write-access self-check, who sees what |
| [Metrics](metrics.md) | Ready dashboards on each cluster's own Prometheus, read-only: what it needs, choosing the Prometheus, the Kubernetes and component dashboards, Explore, the war room and Firing now, displays on a wall, limits, who sees what |
| [Scheduled reports](reports.md) | Weekly, monthly and quarterly summaries for leadership: who may make them (`report-admin` and its scope rule), the editor, the signed archive, viewing and retrying |
| [Runtime detection](runtime-security.md) | Falco in every node, opt-in per cluster: sensors, rules, incidents, what leaves the cluster, exceptions, the process baseline, roles |
| [Runbook: Vault break-glass](runbooks/vault-break-glass.md) | When Olympos' Vault access is lost or must be bypassed |

## Install and operate

| | |
|---|---|
| [Azure prerequisites](azure.md) | Entra app, managed identity and Workload Identity, Key Vault and backup storage with the Bicep templates |
| [Installing on Kubernetes](install.md) | Prerequisites (Entra ID, Key Vault, storage), the Helm charts, agents, storage hardening, notifications, verifying releases |
| [Installing on a Linux VM](install-systemd.md) | `.deb` / `.rpm` packages, the hardened systemd unit, local PostgreSQL |
| [Installing a restore runner](install-runner.md) | The VM that starts throwaway databases for restore tests: Docker with `userns-remap` and an XFS data root, the network rules, enrolling, `runner.yaml`, images, revoking |
| [Configuration](configuration.md) | Every server setting, Helm value and environment variable |
| [Upgrading](upgrade.md) | Upgrading the server and agents, downgrades, uninstalling |
| [Troubleshooting](troubleshooting.md) | Common problems by what you see, with the fix |
| [Repository settings](development.md#repository-settings) | How the public repository is protected (for maintainers) |

## Understand

| | |
|---|---|
| [Security model](security-model.md) | Trust boundaries and how each property is enforced |
| [Security review v0.1](security-review-v0.1.md) | Findings of the independent review and the accepted trade-offs |
| [Security review v0.7](security-review-v0.7.md) | The review of restore runners and restore tests, and how each finding was resolved |
| [Security review v0.8](security-review-v0.8.md) | The review of Vaults v2 (change requests, fingerprints, the read API), and how each finding was resolved |
| [Security review v0.8.1](security-review-v0.8.1.md) | The review of the native ClickHouse fix for `metadata_version.txt` (what the ingest endpoint keeps, how a manifest counts rows from its base), and how each finding was resolved |
| [Security review v0.10](security-review-v0.10.md) | The review of Clouds (the Azure allowlist, the identity and its certificate, scope by subscription), how each finding was resolved, and what the lab tests against a real Azure subscription showed |
| [Security review v0.11](security-review-v0.11.md) | The review of Metrics (the Prometheus tunnel and its allowlist, the guard, Explore, display tokens), the second review of its fixes, how each finding was resolved, and what the lab tests of five release candidates against a real Prometheus showed |
| [Security review v0.11.1](security-review-v0.11.1.md) | The review of the fixes for restore tests, restore runners and the transfer of native backups, how each finding was resolved, and what the lab tests of two release candidates showed |
| [Security review v0.11.2](security-review-v0.11.2.md) | The review of native restores that go on after a break and of the databases' size, how each finding was resolved, the check of the fixes, and what the lab tests of two release candidates showed |
| [Security review v0.11.3](security-review-v0.11.3.md) | The review of native backups that go on when an upload breaks off, and of the Traefik dashboard, how each finding was resolved, and what the lab test of the release candidate showed |
| [SPEC.md](../SPEC.md) | The specification: what Olympos must do, and why |
| [Changes to the specification](spec-changes.md) | Decisions that changed or extended a requirement |
| [REST API](openapi.yaml) | OpenAPI description of `/api/v1` |

## Contribute

| | |
|---|---|
| [CONTRIBUTING.md](../CONTRIBUTING.md) | How to propose changes |
| [Development guide](development.md) | Layout, conventions, tests, migrations, the lab |
| [The e2e lab](../test/e2e/README.md) | What the kind lab contains and how the e2e suite uses it |
| [SECURITY.md](../SECURITY.md) | Reporting a vulnerability privately |

`docs/design/` holds the HTML mockups the UI was built from and the designs of features in progress
([destination groups](design/destination-groups.md), [restore from the UI](design/ui-restore.md),
[synthetic monitoring](design/synthetic-monitoring.md), [native ClickHouse backups](design/clickhouse-native.md),
[runtime security](design/runtime-security.md) and [local accounts](design/local-auth.md), planned for v0.5, [scheduled reports](design/scheduled-reports.md), planned for v0.6, and [restore tests](design/restore-tests.md), planned for v0.7, and the [refresh control](design/ui-refresh.md) of data pages and [Queues for NATS](design/queues-nats.md), planned for v0.9, and [Clouds for Azure](design/clouds-azure.md), planned for v0.10, and [Metrics on each cluster's Prometheus](design/metrics-prometheus.md), planned for v0.11), with the decisions taken while building them;
they are not user documentation.
