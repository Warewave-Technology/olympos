# Troubleshooting

Each section starts with what you see, then the cause and the fix. Error messages are quoted as Olympos
shows them. The server log is the first place to look:

```bash
kubectl -n olympos logs deploy/olympos            # Helm
journalctl -u olympos-server -e                   # systemd
kubectl -n olympos-system logs deploy/olympos-agent   # an agent, in its cluster
```

## A cluster stays pending: the agent does not connect

**The install command was not run in time, or twice.** The bootstrap token in the command is valid for one
hour and can be used once. Open *Settings › Clusters & agents*, select the cluster and choose **Show install
command**; it issues a fresh token. Run it again.

**The agent cannot reach the gateway.** The agent dials `agentGatewayURL` (server configuration), port
`8443` by default. Check from the cluster that the name resolves to the gateway Service (a LoadBalancer by
default, internal on Azure) and that the port is open. The connection is mutual TLS with client certificates:
a proxy or load balancer in between must pass TCP through, not terminate TLS.

**The agent trusts a different CA.** The command carries `serverCA`, the CA that signs the gateway
certificate. If you replaced the gateway certificate (`gatewayTLSSecret`) after generating the command,
generate it again.

## The server is not ready

`/readyz` (on the metrics port, `9090`) fails when the database is unreachable, or when a second server
instance uses the same database. In that case the log says:

> another olympos-server instance (…) uses this database; v0.1 supports a single instance

v0.1 runs one instance: keep `replicas: 1`. During a rolling restart the new instance becomes ready once
the old one has stopped (instances heartbeat every 10 seconds and count as gone after 30). See
[Configuration](configuration.md) for the database settings.

## The server stops at start: pgcrypto is not available

> migrate: ERROR 00001_init.sql: … ERROR: extension "pgcrypto" is not available

Olympos' schema uses the `pgcrypto` extension. On Rocky/Alma install `postgresql16-contrib` (Debian and
Ubuntu ship it in `postgresql-16`); on Azure Database for PostgreSQL allow it in the server parameter
`azure.extensions` (`PGCRYPTO`). `sudo -u olympos olympos-server check-config -db` reports this before the
first start.

## Backups fail with a TLS error

> no CA is trusted for targets: set targetTLS.caBundleFile (PEM with the CAs that issue your targets'
> certificates), a per-target CA, or targetTLS.systemRoots: true

Targets do not trust public CAs by default, so that someone who can edit a Service cannot point Olympos at a
server with a public certificate for a domain they own. Put the CAs that issue your databases' and vaults'
certificates in a PEM file and set `targetTLS.caBundleFile`, or set `targetTLS.systemRoots: true` if your
targets use publicly trusted certificates ([install](install.md#target-certificates)).

**A target's certificate name does not match.** Olympos verifies the name in the
`olympos.io/tls-server-name` annotation, or `<service>.<namespace>.svc` without it. The name is pinned the
first time the target is seen. If the annotation changes, the Dashboard shows *TLS name changed* under
*Needs attention*; an admin of that cluster accepts the new name under *Backups* (only if the change was
expected).

## A target without TLS is refused

In the default transfer mode (`e2e-tls`) no password crosses a connection without TLS:

- **PostgreSQL** without TLS is backed up only when the server asks for SCRAM-SHA-256. MD5 or cleartext
  password authentication is refused: use `scram-sha-256` in `pg_hba.conf` and reset the password, or enable
  TLS.
- **ClickHouse** and **Vault/OpenBao** without TLS are refused: enable TLS.

The other way out is the cluster's transfer mode `compressed` (*Settings › Clusters & agents*): traffic
inside the cluster is then plaintext and visible to the agent. Olympos opens the
`transfer.compressed_mode` finding on that cluster for as long as it is set. Every target without TLS also
gets the `tls.missing` finding.

## A Key Vault reference is refused

> this Key Vault reference is not allowed for this cluster: an admin has to allow it (keyVault.references)

People without `admin` with scope `all` can only use `kv://` references that a `keyVault.references` rule
allows for that cluster ([configuration](configuration.md)). Olympos' own secrets can never be referenced:

> this Key Vault secret is used by Olympos itself and cannot be referenced

## Key Vault purge protection is off

> Key Vault purge protection is off: the KEK can be purged and every Olympos backup of its own database
> becomes useless

Olympos' own backups can only be restored with the same Key Vault key. Turn on soft delete and purge
protection on that vault (it cannot be turned off again):

```bash
az keyvault update --name <vault> --enable-purge-protection true
```

*could not check purge protection of the KEK (needs keys/get)* means the server's identity cannot read the
key's properties; grant it `keys/get` (the *Key Vault Crypto User* role includes it).

The server checks again every hour, so the Dashboard item goes away within an hour of the fix (a restart
checks at once). When the check passes again, the log says *Key Vault purge protection is on: the KEK is
recoverable*.

## A backup is incomplete (Partial)

A run shows **Partial**, the Dashboard shows *Backup incomplete · \<service\> · missing \<destination\>*
(*Olympos backup incomplete* for Olympos' own database), or Slack shows *Backup incomplete: ns/svc*. The job
writes to a destination group and at least one member did not get its copy. The copies that were written
are complete backups, so nothing is lost yet.

Open the run under **Backups › Runs**. The *Copies* table shows each failed copy's error; the run's result
repeats it as `<destination>: <error>`. Then open that destination under **Settings › Destinations**
(**Edit**, **Test destination**): the test usually fails with the same error.

| The error contains | Cause | Fix |
|---|---|---|
| `connection refused`, `no such host`, `i/o timeout` | The server cannot reach the storage endpoint: network, private endpoint, DNS or firewall, or the service is down. | Fix the path from the server to the endpoint. |
| `SAS token expired` | The Azure Blob SAS has expired. | [Rotate it](#a-destinations-sas-token-expired). |
| `AuthenticationFailed`, `AuthorizationPermissionMismatch`, `AccessDenied`, `InvalidAccessKeyId`, `403` | The credential is no longer valid or has lost a permission. | Renew the SAS or S3 key, or the managed identity's role assignment (read, write, tag). |
| `ContainerNotFound`, `NoSuchBucket` | The container or bucket was deleted or renamed. | Recreate it, or point the destination at the right one. |
| `stalled: no progress for 10m0s`, `stalled: upload did not finish within 10m0s after the end of the stream` | The destination accepted the connection but stopped taking data, for example a hanging NFS server or a throttled endpoint. Olympos detached it after 10 minutes so the other copies could finish. With `the upload did not return within 30s after it was cancelled and was left behind` the upload was stuck where Olympos cannot interrupt it, typically a write blocked in the kernel on a hard NFS mount whose server is gone: Olympos stops waiting for it after another 30 seconds, but that upload stays blocked in the server process (logged as *abandoning an upload*) until the kernel returns or olympos-server restarts. | Check the storage itself. For NFS, check the mount on the server host (a `stat` of the path hangs); once the NFS server is back, or after a restart of olympos-server, the blocked upload is gone. |
| `is not writable by the server`, `no space left on device` | NFS: permissions or a full export. | Fix the export's owner or free space. |
| `upload manifest:` | The data was written, its manifest was not, so the copy cannot be verified and counts as failed. | The same causes as above, usually a credential without create or write permission. |

Olympos repairs on its own: after a partial run it queues up to three repair runs, marked *Repair*, that
write only the missing copies. The first starts 5 minutes after the partial run, the second 30 minutes
after the first, the third 2 hours after the second, as long as each starts inside the job's retry window
(half the time to the next scheduled run). The partial run's details say when the next one starts. If the
destination stayed down, the last repair failed too and sent *Backup failed* with the missing
destination. Once the destination test passes, choose **Run now** on the job (a waiting repair does not
block it), or wait for the next scheduled run: both write to every member again. *Backup incomplete* goes
away when a repair or a later run has written every copy, or 48 hours after the run.

## A ClickHouse backup runs out of memory

A logical ClickHouse run fails with `partition …: the ClickHouse server ran out of memory reading it, with one
thread, 4 times over 15m0s: …` (before v0.6.3: `… with one thread: …`) and ClickHouse's
`MEMORY_LIMIT_EXCEEDED (241): … (total) memory limit exceeded`. The ClickHouse
server reached its total memory limit (`max_server_memory_usage`, by default 90% of the memory of its pod or
host) while Olympos read one partition, and stopped the query that used the most (`OvercommitTracker
decision`). Olympos reads each partition with one thread, so most of that memory was in use by something else:
the error's `current RSS` is what the server held, with its other queries, merges and caches.

Such a peak often passes in minutes (a large merge, a burst of inserts), so Olympos waits and reads the
partition again, on a new connection: after 1, 4 and 10 minutes, so a run can take up to 15 minutes longer per
such partition. A run that then succeeds lists each wait in its warnings (`… ran out of memory on attempt N, read
again after …`), and its manifest marks the partition (`attempts`). The run fails only when the fourth read runs
out of memory too
(`… with one thread, 4 times over 15m0s: …`). Then the server is short of memory for its own work, not only
for a moment:

- Give ClickHouse more memory (its pod's memory limit), or schedule the job when the server's load is lower.
- On ClickHouse 24.8 or later, use the [native method](clickhouse-backups.md): ClickHouse's own `BACKUP`
  copies the files of the parts as they are, without reading the rows.

To see what held the memory, run on the ClickHouse server, around the time of the failure:

```sql
-- the largest queries and merges in the 10 minutes before the failure
SELECT event_time, query_kind, formatReadableSize(memory_usage) AS mem, exception_code, left(query, 80)
FROM system.query_log
WHERE event_time BETWEEN '<failure time>' - INTERVAL 10 MINUTE AND '<failure time>' AND type != 'QueryStart'
ORDER BY memory_usage DESC LIMIT 10;
SELECT event_time, event_type, table, formatReadableSize(peak_memory_usage) AS mem, duration_ms
FROM system.part_log
WHERE event_time BETWEEN '<failure time>' - INTERVAL 10 MINUTE AND '<failure time>' + INTERVAL 10 MINUTE
ORDER BY peak_memory_usage DESC LIMIT 10;
```

A read that fails after it wrote data leaves an incomplete entry in the backup's archive; the manifest lists it
in `discarded_entries`, and no restore reads it ([the archive](restore.md#clickhouse)).

A logical run sets `max_threads` to 1 on each query that reads table data. A settings profile of the backup user
that constrains `max_threads` (`CONST`, or a `MIN` above 1) refuses those queries with a settings constraint
error: allow `max_threads` 1 for that user.


Olympos warns 14 and 3 days before an Azure Blob SAS token expires (`sas.expiring`) and backups to that
destination fail once it has. Issue a new SAS with the same permissions (read, create, write, tag; no
delete) and paste it under *Settings › Destinations*, or update the Key Vault secret it references.

## Approving a change answers "try again"

> another change to this vault is being applied; try again in a moment

Changes to one vault are applied one at a time; approve waits up to 15 seconds for the previous one. Approve
again. A request whose Vault write timed out stays *applying* until Olympos has checked the vault; it then
becomes *applied* or *failed*.

## Images are not scanned

Each image row on *Security* says why it was not scanned. Common causes:

- **A private registry.** Add a pull credential for it under *Settings › Registries*.
- **The registry is not reachable from the server.** Images are scanned with Trivy on the server, which
  needs network access to the registries your workloads pull from and to Trivy's vulnerability database
  (or a mirror; see [install](install.md#restricted-networks)).
- **The running digest is gone from the registry** (rebuilt or retagged image). The image with the same tag is
  scanned instead and marked *Scanned by tag*: its results may differ from what runs.

Failed scans are retried automatically; operators can retry now from the row.

## kube-bench has not run

kube-bench needs a privileged Job on every node, so it is off until enabled on the cluster's agent:

```bash
helm upgrade olympos-agent <chart> -n olympos-system --reuse-values --set bench.enabled=true
```

or tick *Enable kube-bench* when adding the cluster.

## Someone signs in and sees "no access"

They have no grant yet. An admin grants roles under *Settings › Access* ([Access](access.md)). If they
cannot sign in at all, check that they are assigned to the Olympos enterprise application in Entra
(*Assignment required*).

## The person search fails

> Entra ID directory search failed; check the Graph permission User.ReadBasic.All

*Settings › Access › Grant access* cannot find anyone, and the server log has `directory search` with
`403 Forbidden`. The daily principal sync fails the same way (`principal sync`, `403 Forbidden`), so grants of
disabled or deleted accounts are not marked stale. Olympos calls Microsoft Graph as the server's identity
(its managed identity, or the service principal on a VM outside Azure), not as the Entra sign-in app: a
Graph permission on the app registration has no effect. Give the server's identity the Graph app role
`User.ReadBasic.All` ([Azure prerequisites › Microsoft Graph](azure.md#microsoft-graph)), then restart the
server.

## Still stuck

Open an issue with the server version (`olympos-server version`, or the image tag), the agent version
(*Settings › Clusters & agents*), the exact message and what you were doing. Do not paste secrets, tokens or connection strings. Security problems go
to [SECURITY.md](../SECURITY.md), not to a public issue.
