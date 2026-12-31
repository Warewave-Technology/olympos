# ClickHouse native backup through an Olympos S3 endpoint (#62)

Status: approved by the owner on 2026-11-25, with option 1 of *Owner decision* below (an allowlist on the
parsed definitions, no opt-in). The decisions marked *my call* came from an independent builder check. The approach (ClickHouse writes to Olympos, which looks like
S3) was approved in the v0.4 plan. This page turns it into a design, with the spike's findings
([clickhouse-native-spike.md](clickhouse-native-spike.md)) and the code as it is today.

## Why

Today's ClickHouse backup is logical: one `SELECT` per partition, and a restore that regenerates DDL. It loses
views, materialized views, dictionaries, defaults, TTLs, skip indexes and codecs, and it is not consistent
across a table. ClickHouse's own `BACKUP`/`RESTORE` keeps all of that, is consistent per table, fast and
compressed, and supports incrementals. Letting ClickHouse write straight to Blob or S3 would break the rule that
the Olympos server is the only writer to backup storage, so ClickHouse writes to Olympos.

## Goals

- A ClickHouse job can be **native**: a full backup and optional incrementals, stored on the job's destination
  or destination group like any other backup, restored into a new target through the existing maker/checker
  restore.
- Nothing about storage changes for the operator: same destinations, same tiers, same "the server never
  deletes".
- What enters the cluster is one short-lived credential per run, scoped to that run.

Non-goals: restoring native backups in place (into the source database); point-in-time restore; ClickHouse on
S3 disks copying server-side (disabled, below); backups of `system` databases.

Anti-goals: a restored Replicated table that joins the source's replica set; a backup that reports success
without a signed manifest; any path that lets ClickHouse delete or overwrite stored objects.

## Approaches

**The endpoint.**

1. **Our own minimal S3 handler (chosen).** About seven operations on one bucket, deny by default. The spike's
   277-line version ran full, incremental and restore unchanged on 24.8 and 25.8.
2. *gofakes3.* Rejected: it has no SigV4 check, and its whole-object backend model fights the write-through.
3. *versitygw.* Rejected: a full gateway with its own IAM and backends, which is a large dependency for a part
   of the security model.

**How ClickHouse reaches the endpoint.** The v0.4 plan decided this: directly over TLS, not through the agent
tunnel (point 8 of #62). The alternative is an S3 proxy in the agent that forwards over the tunnel; it would
keep the cluster's only egress at the gateway, at the cost of all backup bytes going through the agent and of a
listening port in the agent. It stays out.

**The lock file.** A refused delete of `.lock` fails the backup (spike §2), so the endpoint keeps each run's
`.lock` in memory, and its delete is real. The alternative, telling ClickHouse that a delete succeeded when
nothing was deleted, was rejected.

## Design

### 1. The ingest endpoint

- **Listener and certificate.**
  - Config: `listen.ingest` (default `:9444`; empty turns the endpoint off) and `ingest.url`, the base URL
    clusters use (for example `https://olympos-ingest.contoso.internal:9444`).
  - Certificate: `ingest.tlsCertFile` and `ingest.tlsKeyFile`, reloaded on SIGHUP like the gateway's. Without
    them the server uses an internal-CA certificate for the host of `ingest.url`.
  - Helm: `ingestTLSSecret`, a Service port and a container port, the same as the gateway.
  - It is a fourth listener in `internal/app` (raise the `errc` channel).
- **One bucket.** Every request is under `/olympos/`; the URL given to ClickHouse is
  `<ingest.url>/olympos/<run-id>/`. Virtual-host style addressing is refused.
- **Operations.** Only these; everything else gets `403 AccessDenied`:

  | Operation | Allowed when |
  |---|---|
  | `ListObjects` v1 (bucket level, `prefix`, `max-keys`, `marker`) | `prefix` lies inside a prefix the credential may read or write |
  | `PutObject`, `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload` | write credential, key inside its own run prefix |
  | `GetObject` (whole, or `Range: bytes=<offset>-` to go on with a read that broke off, [below](#a-read-that-breaks-off); the base chain's and the restore's sources refuse any other range, as they check each object's SHA-256 when the object ends) | read: a credential that may read that prefix, of an object a verified manifest lists (the restore's source answers `403` for another key); a backup also reads back its own `.lock` and `.backup` |
  | `DeleteObject <run-id>/.lock` | write credential of that run (memory only, see below) |

  Never allowed: other deletes, `DeleteObjects`, `CopyObject`, `UploadPartCopy`, `HeadBucket` and other bucket
  operations, and `ListObjectsV2`. `ListObjectsV2` can be added if a ClickHouse version needs it, with the same
  prefix rule.
- **SigV4.**
  - The header signature is checked before the body is read. Errors are `SignatureDoesNotMatch` and
    `InvalidAccessKeyId`.
  - The body's SHA-256 is computed while it streams and compared with `x-amz-content-sha256` at the end, and
    the same for `Content-MD5` when it is sent.
  - Over HTTPS the endpoint also accepts `UNSIGNED-PAYLOAD`, because ClickHouse's S3 client sends it on every
    request over HTTPS; over plain HTTP (`devMode` only) the body must be signed with its SHA-256, and
    `aws-chunked` is always refused. With `UNSIGNED-PAYLOAD` the signature no longer covers the body, so a
    PutObject or UploadPart must carry a `Content-MD5` that the signature covers, which binds the body again
    through its MD5 (ClickHouse 24.8 sends one, signed, on both). TLS protects the body in transit, and the
    endpoint's own SHA-256 of every object goes into the signed manifest. A CompleteMultipartUpload has no
    `Content-MD5`; its part list must match the parts received. Decided in the lab (Task 19; spec-changes #28).
  - The signature code is tested against AWS's published SigV4 test vectors.
- **The `.lock`.** `PUT`, `GET` and `List` of `<run-id>/.lock` use a map in the run's session; `DELETE` removes
  it. It never reaches storage, and it is not in the manifest.
- **Refusals.** Every deliberate refusal is a `403` with an S3 error body, because ClickHouse does not retry
  those on `List`. A failure during the run is never handed back for ClickHouse to retry, except a body that
  broke off (*A body that breaks off*, below).
- **A destination fails one object (my call).** Its copy is detached for the rest of the run, as `FanOut`
  detaches a failing destination today. The request still succeeds while at least one destination took the
  object. The run ends `partial` with that copy failed, and the copy's objects stay `incomplete`. When no
  destination is left, the request gets `403` and the run is ended (§4, step 6).
- **A body does not match its hash** (`x-amz-content-sha256` or `Content-MD5`). The object has already streamed
  to the destinations, so the run fails: `400 BadDigest`, then `KILL QUERY`. ClickHouse sends correct bodies over
  TLS, so this means a fault worth stopping for.
- **A body that breaks off.** Until v0.11.2 a connection that dropped in the middle of a body stopped the run as
  well. That was wrong: it is not rare, and ClickHouse sends the body again. Measured on 24.8 and 25.8.
  - **What ClickHouse does.** On the first try of a `PutObject` or `UploadPart` it waits 1 s for the endpoint to
    take more bytes (`s3_use_adaptive_timeouts`, as for reads, §5); later tries wait an hour. Over the endpoint's
    TLS it took longer in the v0.11.3-rc.1 lab test: 3 s of silence broke nothing, 5 s did. The endpoint takes
    bytes only as fast as the destinations do, so a few seconds in which a destination takes nothing break the body
    off. A file of up to 32 MiB is one `PutObject`; the Azure writer holds 24 MiB of an object before it stops
    reading, so files of 24 to 32 MiB broke off at any speed we tried up to 60 MB/s in all.
  - **A `PutObject`** is dropped at every destination, and the one sent again writes the object from the start. No
    destination is taken for failed.
  - **A part that waits on disk** is deleted there, and taken when it is sent again.
  - **The part in order** has already streamed into the object, and that cannot be taken back. The endpoint keeps
    how many bytes of it were written and their SHA-256. The part sent again must begin with exactly those bytes,
    and only the rest is written; if it does not, or is shorter, the run is stopped (`multipart`). The signed hash
    is checked over all of the second body, so the object is what ClickHouse signed. An upload cannot be completed
    while the object holds the start of a part that was not sent again (`multipart`).
  - **A part that is sent again while the first try is still being read** waits for that one to end.
  - **Limits.** One body may break off ten times; the next time stops the run (`incomplete body`). The bytes of a
    body count once against the run's limit (R39), however often it is sent, until the lost bytes of the run reach
    that limit themselves: a destination can keep what a dropped object staged for days (Azure's uncommitted
    blocks), so a client that loses bodies without end is stopped as well (`quota`).
  - **The log.** The request's line has `got_bytes` of `body_bytes`, `unread_ms` (the longest time the endpoint
    took nothing, because the destinations did not) and `broke_off`, the read's own error.
- **Decided while building Milestone A.**
  - The endpoint is on only when `ingest.url` is set; `listen.ingest` is the address used then (R14). This
    replaces "empty `listen.ingest` turns the endpoint off" above.
  - An `http://` `ingest.url` serves plain HTTP and is accepted only with `devMode` (R16).
  - The listener speaks HTTP/1.1 only, as ClickHouse does, and drops idle connections after 120 s. A body has no
    read or write timeout; the session bounds the run.

### 2. Per-run credentials

- **Minting.** A backup run mints an access key ID (`OLY` plus 17 random base32 characters) and a 40-character
  secret just before it sends the statement.
- **Scope.** The scope is tied to the run:
  - **backup:** write and list its own prefix; read and list its base chain (an incremental, spike §5);
  - **restore:** read and list the chain of the selected copy.
- **Lifetime (my call).** Jobs have no timeout today, so the credential ends at the earliest of:
  - the run's end;
  - `ingest.maxRunDuration` after it is minted (default 6 h, configurable). A run that reaches it is ended
    with `KILL QUERY`;
  - 5 minutes after the `BACKUP` or `RESTORE` is sent, when no signed request came by then (added after the
    v0.4.0-rc.1 lab test: a target that cannot reach the endpoint retried until the 6 h limit; the window starts
    at the statement since rc.3, so the work before it does not count). The run is ended with `KILL QUERY`.
  A restore's credential is minted when the restore starts executing, not when it is approved, and has the same
  limit.
- **Storage (my call: memory only).** SigV4 needs the secret itself to check a signature, so a hash cannot
  verify requests. The secret lives only in the server's memory for the run. The database records the key ID,
  the scope, the expiry, and an `hm:` fingerprint for audit; the secret is never logged, persisted or returned
  by the API. A server restart ends every running native run (its credentials are gone), and the scheduler's
  retry rules apply. That is acceptable for a single-replica server.
- **Never logged.** The agent and the server never log the statement that carries the secret; they log the
  run ID and the statement with the secret replaced. The spike showed that ClickHouse masks the secret
  (`[HIDDEN]`) in `query_log`, `system.backups`, `processes` and its server log (24.8, 25.8). `docs/install.md`
  says so and points to `query_masking_rules` for older versions.

### 3. Storage layout and write-through

- A native run is a directory:
  `<dest prefix>/<cluster>/<ns>/<service>/clickhouse/YYYY/MM/DD/<run-id>/<key>`, where `<key>` is
  ClickHouse's own (`.backup`, `metadata/…`, `data/…`). The manifest is `<run-id>.manifest.json` next to the
  directory, as for logical runs.
- Each object streams through `blob.Writer.Upload` to every destination of the job (the existing
  `NewFanOut`) with the tags `olympos-state=incomplete` and `olympos-tier=<tier>`.
  - It is not staged first.
  - It is not overwritten: `Upload` already refuses an existing name.
  - The endpoint keeps each object's size and SHA-256 per destination for the manifest.
- **Multipart.** Parts are not stored as parts. The endpoint streams `UploadPart` bodies in order into one
  `Upload` per object. A part that arrives out of order is held on local disk, under a per-run byte limit, until
  its turn. `CompleteMultipartUpload` closes the stream. ClickHouse sends parts in order (spike), so the disk
  limit is a safeguard.
- **Decided while building Milestone A (R18).** This replaces "ClickHouse sends parts in order, so the disk limit
  is a safeguard" above.
  - ClickHouse uploads parts in parallel, so parts do arrive out of order.
  - An out-of-order part whose `Content-Length` would take the run's spill over its 1 GiB budget gets
    `503 SlowDown` before its body is read. ClickHouse sends it again later; the run continues.
  - The next part in order is always accepted, so an upload always moves on. One that arrives while the
    previous part is still being written is held on disk without the budget check, so the spill can exceed
    1 GiB by one part.
  - An `UploadPart` without a `Content-Length` is refused `403`. A full budget never ends a run; a disk error
    while holding a part still does.
- **Lifecycle.** A lifecycle rule (Bicep and docs) deletes objects tagged `olympos-state=incomplete` after 7
  days. With a container default immutability policy, that rule, like the existing 7-day daily rule, cannot
  delete before the immutability period ends. The storage template used to set one of the longest retention;
  since [#79](https://github.com/Warewave-Technology/olympos/issues/79) the policy is the storage owner's
  choice and off by default. Native backups add nothing to it. NFS has no tags-based lifecycle: incomplete runs are listed
  in the docs' NFS cleanup procedure, like today's partial files.

### 4. The backup run

1. The worker checks the target:
   - ClickHouse 24.8 or later (`version()`);
   - the databases;
   - no sharding (my call): a selected database with a `Distributed` table, or a host in a `system.clusters`
     cluster with more than one shard, is refused for the native method with a message. A `BACKUP` without
     `ON CLUSTER` would save one shard and report success. `ON CLUSTER` is a later step.
2. It mints the credential and opens an ingest session for the run.
3. It opens **one** connection to the target through the tunnel (`Dial` and ch-go, as the logical engine
   does) and keeps it for the run. The statement, the polls and a `KILL` all go over it: `system.backups` is per
   node, and a Service may route a new connection to another pod. If the connection drops, the run fails; the
   credential is revoked, so the pod's backup can write nothing more. It sends:
   ```sql
   BACKUP DATABASE db1, DATABASE db2 TO S3('<url>/olympos/<run-id>/', '<key>', '<secret>')
   SETTINGS async = 1, allow_s3_native_copy = 0, id = '<run-id>'
            [, base_backup = S3('<url>/olympos/<base-run-id>/', '<key>', '<secret>')]
   ```
4. It polls `system.backups WHERE id = '<run-id>'` every 5 s over that connection.
5. On `BACKUP_CREATED`:
   1. The endpoint gets the `.backup` metadata, which it kept a copy of while the object streamed.
   2. It parses `.backup` (XML: files, sizes, checksums, base backup) and checks that every file it lists
      that is not in the base was written and closed.
   3. It builds the manifest (§5), signs it and writes it to each destination.
   4. It re-tags every object to `olympos-state=complete` with its tier (`SetTags`).
   5. It revokes the credential, and the run succeeds.
6. On failure (`BACKUP_FAILED`, a timeout, a quota, a lost tunnel), the server sends `KILL QUERY WHERE
   query_id = …` and checks that `system.backups` reports `BACKUP_FAILED` (spike §3). It then revokes the
   credential, and the run fails. The objects stay `incomplete`.

**Test runs (R40).** A test run (the wizard's dry run) sends the same statement with `structure_only = 1`.
ClickHouse then writes only `metadata/*.sql` and `.backup` (seen on 24.8 and 25.8), so the run checks egress,
the certificate, the credential, the signed manifest and the tags in seconds, whatever the databases hold. Its
manifest records the setting and has no part rows. It is not the last full of the byte limit (§9), and not a
base (§7).

**Left-over backups (R41).** A server crash or a lost agent can leave a run's `BACKUP` running on the target,
retrying refused uploads, with nothing to end it. Before its `BACKUP` every run reads the native backups running
on the server it reached (`system.processes`, query ids `olympos-backup-<run-id>`), and the worker ends with
`KILL QUERY … SYNC`, on the run's connection, those whose runs are not `running` in the database. The backup of
a run still running (another job on the same target) is never ended, nor one of a run the database does not
know. The error of a run that may have left one, and the restart error, name the `KILL QUERY` to run by hand.

### 5. The signed manifest

- **Format.** `olympos.clickhouse.native/v1`, inside the existing sidecar's `Details`:
  - every object `.backup` declares, and `.backup` itself: key, size, SHA-256. An object the client stored
    besides is not signed: it stays `incomplete`, so the lifecycle rule removes it, and the run logs its key
    (R43);
  - ClickHouse version, backup settings, base run ID and its manifest's SHA-256;
  - the databases, tables, dictionaries and views, from the `metadata/*.sql` objects;
  - rows per table: the endpoint keeps the body of every part's `count.txt` (a few bytes) while it streams, and
    the manifest sums them per table. Parts that an incremental takes from its base are counted from the base's
    manifest. It also keeps every part's `metadata_version.txt`: the table's metadata version as a number, which
    an `ALTER` of a `Replicated` table raises, has the bytes of a `count.txt` of as many rows, and ClickHouse
    stores such a `count.txt` as that file (`data_file`) or takes it from the base's (`use_base`). A `count.txt`
    whose bytes the base has in another file is read where ClickHouse reads it: the first file of a run's
    `.backup` with that size and checksum, followed down the chain while it is in its own base. This is the count of the `BACKUP` snapshot itself, so the post-restore check compares like with
    like.
- **Signature.** A new Key Vault key `keyVault.manifestKeyName` (default `olympos-manifest`, EC P-256, sign and
  verify only) signs the manifest's canonical JSON (ES256). The sidecar carries `signature` and `key_id` (the
  key version).
  - `secrets.KeyVault` gains `Sign(ctx, name, digest)` and `Verify(ctx, keyID, digest, sig)`: `azkeys` in
    Azure, a key file in the dev Key Vault.
  - The install docs add the key, and the managed identity's `keys/sign` and `keys/get` permissions on it.
- **Key versions.** A version that signed a manifest stays enabled for as long as any backup it signed is
  within retention (the longest tier, plus the time a restore may take). The install docs say so, and
  rotation keeps old versions.
- **No signature, no run.** A native run whose manifest does not verify does not exist for restore. Logical
  runs keep their unsigned sidecars, unchanged.
- **Decided while building Milestone B.**
  - The managed identity needs `keys/get`, not `keys/verify` (R25): Olympos verifies locally with the public
    key it fetches (cached for an hour), and never calls the vault's verify.
  - A DDL key may name an object of any run in the chain, not only the manifest's own run (R23): ClickHouse
    stores unchanged metadata once and an incremental reuses its base's. A single manifest checks its own
    keys: every object is under its run, every DDL key is `<run-id>/<path>`, and a DDL key under its own run
    is one of its objects. `VerifyChain` verifies a chain, base first. It checks:
    - the links: each base run ID and canonical SHA-256 is the previous manifest's;
    - that the last manifest is the expected run;
    - that every DDL key is one of the chain's objects;
    - that no run is in the chain twice.

    A full backup is a chain of one.
  - `VerifySigned` takes the expected run ID and refuses another run's manifest before the vault is asked
    (R24), so a sidecar copied from another run does not verify.
  - Run IDs, base run IDs and the run part of a DDL key are canonical lower-case UUIDs (as `uuid.UUID.String()`
    writes them), and a base is never the run itself.

### 6. Restore

The existing flow, with these changes for a native source:

- **Check** (`POST /restores/check`):
  - Verify the manifest signature of the selected copy and of every base in its chain.
  - List the databases, tables, dictionaries and views from the manifest.
  - Decide what is restored with the allowlist (*Owner decision*, option 1): Olympos parses each object's
    `metadata/*.sql` from the verified manifest. Whatever is not allowed goes into `EXCEPT TABLES` and is
    listed in the request and the result with the reason; the maker cannot select it.
- **Names and targets.** As today: the databases keep their names, and the target is another service (a new
  target, never the source). Renaming is not part of this.
- **Execute:**
  1. Mint a read-only credential over the chain.
  2. Create the target databases.
  3. Create every Replicated table from the backup's own `CREATE TABLE` text, changing only the
     `ReplicatedMergeTree` engine's first two arguments to `/olympos-restore/<request id>/<db>/<table>` and
     `{replica}` (`keeperPath`, spike §8). The text is not rebuilt by today's parser, which would drop codecs,
     TTLs and indexes. A statement whose engine arguments cannot be found exactly is refused at check time.
  4. Run:
     ```sql
     RESTORE DATABASE db1 [EXCEPT TABLES …] FROM S3('<url>/olympos/<run-id>/', '<key>', '<secret>')
     SETTINGS async = 1, allow_different_table_def = 1, allow_s3_native_copy = 0,
       use_same_s3_credentials_for_base_backup = 1, id = '<request-id>'
     ```
     `allow_different_table_def` applies only to tables that already exist, which are the Replicated tables
     Olympos just created from the backup's own DDL.
  5. Poll as in a backup.
- **Serving reads.**
  - The endpoint serves only objects listed in a verified manifest of the chain.
  - It reads them from the copy's destination and checks each object's SHA-256 while streaming. On a mismatch
    it aborts the connection, so the `GET` fails and the restore with it, and it reports the object.
- **Afterwards.** The existing post-restore checks run: row counts per table against the manifest.
- **Decided while building Milestone E (Task 16, the check).**
  - The chain of the selected copy is its run's backup credential's read scope (the base chain the run was
    taken on, the full first) and the run, at most 32 runs. Every run of it needs a succeeded copy on the
    copy's destination; the sidecars are read from there, each at most 65 MiB, and verified with
    `VerifyChain`, one chain held at a time per server: the check keeps only the databases and the
    decisions once it gives the slot back. Each verified manifest must be the one its copy row records, and a
    run with records of more than one chain is refused. Any failure to read or verify refuses the check with "the backup's manifest does not verify" on
    the copy (the cause is logged, never shown); the objects the copy's own manifest lists, when it verifies
    by itself, are shown, every one left out with that reason, and nothing is read on its strength.
  - Each object's definition is read through the chain's checked source (only objects of the verified
    manifests, size and SHA-256 checked) and the allowlist decides for the selected databases only: an object
    that reads a database left unselected is not restored. The Replicated rewrite runs for every allowed
    Replicated table at check time, so a table whose Keeper path cannot be rewritten is left out with its
    reason in the check, and so is what depends on it.
  - Each incremental's `.backup` names its base by its URL under the endpoint it was taken through, and the
    restore's `RESTORE` follows it. A chain whose base URL is not `ingest.url` as it is now is refused, with
    the old URL in the reason; a full backup restores whatever URL it was taken through.
  - A native run's restore guide (`GET /backup/runs/{id}`) lists its succeeded copies and no commands; the run
    page offers **Restore…** and shows the tier the run was written with, and "kept at least as long as
    weekly" once an incremental based on it succeeded (R45).
- **Decided while building Milestone E (Task 17, the restore).**
  - The request records, when it is opened, the databases it restores and every object of them it leaves
    out, with the reason (`options.native`, R50); the request page shows that list to the checker. At start
    the executor checks the chain again and refuses to start, before the target is contacted or a credential
    minted, with "the backup or Olympos's restore rules changed since the request was approved: …" when the
    check now leaves out anything else or gives another reason (the reasons are compared as text, so an upgrade
    that rewords one refuses requests approved before it).
  - The check's one-at-a-time slot is held only to verify the chain and bind it. What the restore keeps for
    the hours its `RESTORE` runs is the restore's source: one entry per object of the verified manifests
    (key, size, SHA-256, run), none of the parsed manifests, at most 8 Mi objects (32 runs of 256 Ki, twice
    the ~250k files a run holds) and 1 GiB of keys, about 1.8 GiB at that bound; a chain past it is refused
    at the check. A manifest key the endpoint would not serve refuses the source; a key is only ever looked
    up, and mapped to a path only below its run's directory on the copy's destination. The check reads
    definitions 8 at a time.
  - A selected database whose own definition in the backup is not `CREATE DATABASE <db> [UUID '…'] ENGINE =
    Atomic` is refused at the check, with the reason (R52): the restore creates its databases as Atomic, and
    RESTORE refuses a database whose definition differs.
  - The credential is a read-only ingest session (`kind = 'restore'`, `run_id` the request) over the chain's
    prefixes, the full first, with the same lifetime as a backup's; it counts against `ingest.maxRuns`, and it
    is revoked when the engine returns. A key in its scope that the manifests do not list is `403` and the
    restore goes on; an object that does not match is never served whole: its last read fails, the endpoint
    aborts the connection, the session stops, the `RESTORE` is killed and the request fails naming the object.
    Every chunk written to a client has a 2-minute deadline. A client that goes away while its object is read
    (its request's context ends) is not a source failure: the session goes on.
  - The order is: the selected databases (`CREATE DATABASE … ENGINE = Atomic`, or an existing empty one), the
    allowed Replicated tables from the backup's own text with the Keeper path rewritten and the backup's
    `UUID '…'` removed, then:

    ```sql
    RESTORE DATABASE db [EXCEPT TABLES db.x, …], … FROM S3(…)
    SETTINGS async = 1, allow_different_table_def = 1, allow_s3_native_copy = 0,
      use_same_s3_credentials_for_base_backup = 1, id = '<request id>'
    ```

    with query id `olympos-restore-<request id>` and the read throttle of R29; `allow_s3_native_copy = 0`
    (R51), as on `BACKUP`, so a table on an S3 disk never copies its files server-side past the verified
    read. `RESTORE` fills a table it finds and creates the others (24.8 and 25.8): a pre-created table is
    not named in `EXCEPT TABLES`, and without `allow_different_table_def` it is refused as "a different
    definition". A pre-created table needs no UUID of the backup: it gets its own, so on a shared Keeper
    nothing of the source's table (its `table_shared_id`) is shared.
  - The `RESTORE` is polled every 5 s in `system.backups` (id = the request id) and ended with `KILL QUERY …
    SYNC` on a stop of the session, a cancelled restore (the request ended elsewhere, the lease, a shutdown)
    and every way out that did not see it end, on a new connection when its own is lost; when even that does
    not end it, the error names the `KILL QUERY` to run. A failed `RESTORE` records only ClickHouse's error code,
    its name and the start of the first line, cut before any quoted text or `CREATE` (R52): the whole message
    can quote the backup's DDL; it stays in `system.backups` on the target, and the error says how to read it.
    After `RESTORED`, the restored databases must hold exactly the allowed objects (with the inner tables of
    the allowed materialized views): an object left out that is there, one no one decided, or an allowed one
    that is missing fails the request, named. Then every allowed table's row count must be the manifest's; a
    table that differs fails the request, named.
  - Seen on 24.8 and 25.8 through the endpoint: `RESTORE` sends `GetObject` without `Range`, unless
    a read breaks off ([below](#a-read-that-breaks-off)), and two `ListObjects`; a dictionary whose ClickHouse source names a `TABLE` and no `DB` reads
    that table in its own database; `EXCEPT TABLES` leaves out an object listed as `other` by its name.

#### A read that breaks off

Found in v0.11.1 with a restore of a large backup; measured on 24.8 and 25.8.

- **What ClickHouse does.** On the first try of a GET it waits 500 ms for the next bytes of the body
  (`s3_use_adaptive_timeouts`, on by default and read from the server's default profile, so a `SETTINGS` of the
  statement does not change it); later tries wait an hour. After a timeout or a cut connection it asks for the
  rest with `Range: bytes=<offset>-`, where the offset is what it has read in full buffers of 1 MiB; a break before
  the first one is read again from the start, without a `Range`. A `403` ends the `RESTORE` (or the `BACKUP`, when
  the object is the base's `.backup`). One slow answer of the destination among many thousands was enough.
- **What the endpoint serves.** Only `bytes=<offset>-`, with the offset inside what the source gave of that object
  in this session. A source that checks whole objects implements `ingest.ResumeSource` for it.
- **What is checked.** ClickHouse keeps the bytes it got before the break, so checking the second read alone would
  pass an object that was altered only during the first one. The source keeps the SHA-256 of each 512 KiB block it
  gave and of all of them in order. A block that is read again must be the same one, or nothing of it is sent; the
  last block is sent only when all of the blocks together have the signed SHA-256. So every read of an object in a
  session gives one version of it, and only the signed one is given to its end. An object of one block is checked
  before any of it is sent.
- **What it costs.** Server memory until the session ends: 64 bytes per MiB of the objects over 512 KiB, and about 230
  bytes for each of them. That is 64 MiB for 1 TiB of very large objects, 121 MiB with objects of 4 MiB and 291 MiB with
  objects of 600 KiB (measured), with no limit but the size of the backup. A block is one request to the destination, where it was one
  per 32 KiB. Each open read holds one block, so a session reads at most 128 objects at once; one more is answered
  `503 SlowDown`, and ClickHouse sends it again (tested with a limit of 1).
- **A slow destination.** Nothing of a block is sent before all of it is there, so a stream slower than about
  1 MiB/s breaks off at ClickHouse's 500 ms. The read goes on, and only its first try has that limit.
- **A first read that was wrong.** When the destination gives a wrong block once and the right one later, the
  session keeps to the first: the restore fails, and a new one starts afresh.
- **A destination that cuts its answer.** The storage clients retry a request until its answer begins, not a body
  that breaks off. A read of the destination now goes on with a request for the rest, of the same version of the object
  (its ETag), until three answers broke off. Without an ETag it does not, because the rest could be of another version.
  Every restore from Azure and S3 has it, not only a native one.
- **What it does not cover.** A destination that fails after these retries stops the run, as before, and a server
  restart ends the session.

### 7. Incrementals

- **Job option.** `incremental`: off, or "weekly full, daily incrementals" (a full on the first run of the
  week, by the job's timezone, an incremental otherwise).
- **The base (my call).** The latest run of the same job that **succeeded on every destination** and whose
  manifests verify. One `BACKUP` statement writes the same backup to every destination, so its base must exist,
  identical, on each of them. A `partial` run is never a base, and the next run after one is a full. A test run
  is never a base either: it holds no data (R40). The base's
  reads are served from the first destination of the group that holds it.
- **Repairs (my call).** They are off for native runs. A repair runs the engine again, so it would be a
  different backup, with a different snapshot, under the same run. The next scheduled run (a full after a
  partial one) is the remedy, and the run page says so.
- **Retention.** A base must outlive every incremental that depends on it. When an incremental's tier is longer
  than its base's (a monthly incremental on a weekly full), the server re-tags the base chain's objects and
  manifests to that tier. Amended by R45 below: the chain is kept at least weekly, and monthly copies are fulls.
- **Restore.** A restore resolves the chain from the manifests and verifies every link (§6).
- **Decided while building Milestone D (Task 13).**
  - The week starts on Monday at 00:00 in the job's time zone. The first run of the week and the first run of
    the month (job time zone) are fulls, and so is every run with a weekly or monthly copy (R45): a chain
    spans at most one week, and only daily copies depend on one. The base is the latest run since the
    period's start (not a test run) that ended succeeded or partial; a partial one makes the run a full. Its
    chain is its credential's read scope and itself, and every run of it must have succeeded and be of the
    job, the first within the period. A read scope that is not a chain makes the run a full, with a warning.
  - An incremental that failed after the base makes the next run a full: it may have failed on its base (an
    object that no longer matches its manifest fails every incremental on that base).
  - A run that would make its chain (its full and the run included) longer than 32 runs is a full: it bounds
    what a run reads and verifies before its `BACKUP`.
  - Every run of the chain must have a succeeded copy, of the same manifest, on every destination of the run.
    The manifests are read from the run's first destination and verified there as a chain; anything that
    does not hold makes the run a full, with a warning in the log.
  - A test run is always a full (structure only) and is never a base.
  - Retention (R45, amends "Retention" above). Lifecycle rules count from when an object was written, so a
    base written days before its incremental would go first. When an incremental is taken, every run of its
    chain whose copy's tier is shorter than weekly, or than the incremental's when that is longer, is
    re-tagged to it, objects and manifest, on each destination, before the incremental's objects are tagged
    complete. A member then lives at least the weekly retention from its creation, which outlasts the week's
    daily incrementals when weekly retention ≥ daily retention + 7 days (the docs say so); a week's
    incrementals are kept as long as the weekly tier. No tier is lowered; an unknown tier fails the re-tag,
    and that copy. A copy whose re-tag fails fails. The copy rows keep the tier each run was written with,
    which is what the re-tag compares: every incremental is a daily copy, so a member's tags only go from its
    copy's tier to weekly.
  - The chain's source serves whole objects, or goes on with a read that broke off: it checks an object when it
    ends, so the endpoint refuses any other ranged GET of it. The restore's source does the same.
  - An incremental's manifest is bound to its verified base: its `.backup` names the base URL the run gave
    ClickHouse and the base `.backup`'s `<uuid>`, and every file it takes from the base is a file of the base's
    `.backup` of that size and checksum.
  - A count.txt partly in the base (a Log table's, `base_size` < `size`) is the base's count.txt of that
    size and `base_checksum`, whose rows the base's manifest holds, followed by the bytes the run stored.
  - A full backup's DDL keys are all its own; in a chain, a DDL key is an object of its run or of a run
    before it.

### 8. Network and TLS

- ClickHouse connects to `ingest.url` directly, so the cluster needs egress from the ClickHouse pods to the
  Olympos server on that port. The docs give a NetworkPolicy example.
- ClickHouse must trust the endpoint's certificate:
  - **Recommended:** a certificate from the customer's PKI or a public CA.
  - **Otherwise:** the Olympos CA in ClickHouse's `openSSL.client.caConfig`. The docs show the config.d file.
- Transfer modes (`e2e-tls`, `compressed`) do not apply to this path. The job page says so.

### 9. Limits and metrics

- **Bytes per run (R39).** A run may write the largest of twice its job's last full native run (not a test
  run), 1.5 times the size on disk of its databases (`bytes_on_disk` of their active parts, read on the target
  before the `BACKUP`) and 1 GiB. `ingest.maxRunBytes` replaces it when set.
  - **Decided while building Milestone D (R44).** Twice the last full counts up to twice the databases' size,
    so a run that wrote junk up to its limit does not double the next limit. The size also counts the tables
    `system.parts` does not hold, by their `total_bytes` in `system.tables` (Log, TinyLog, StripeLog, Memory:
    seen on 24.8 and 25.8). It is not read when `ingest.maxRunBytes` is set. Bytes ClickHouse sends again for an
  object already stored (a repeat, R35) are drained and not counted.
- **Requests per run.** 200 per second.
- **Concurrent runs.** At most `ingest.maxRuns` (default 4).
- **Over a limit.** The request gets `403`, and the run is ended with `KILL QUERY`.
- **Metrics.** `/metrics`: `olympos_ingest_requests_total{op,code}`, `olympos_ingest_bytes_total`,
  `olympos_ingest_runs` and `olympos_ingest_refused_total{reason}`.
- **Decided while building Milestone A.**
  - Over the request rate the endpoint answers `503 SlowDown` before the body is read, and the run continues.
    Only 30 s in a row over the rate stops the run (R17). For the rate, this replaces "over a limit → `403` and
    `KILL`"; the byte quota keeps `403` and `KILL`.
  - The endpoint is on only with `ingest.url`, plain HTTP only with `devMode` (R14, R16); see §1.
  - An extra metric, `olympos_ingest_stops_total{reason}`, counts the runs the endpoint stopped, by reason.

### 10. Job setting, UI, docs

- **Job setting.** `engine_options.method`: `native` or `logical` (the default for existing jobs, which keep
  their behaviour). New ClickHouse jobs default to `native` when the endpoint is configured and the target is
  24.8 or later, with Native "Recommended" (R42 held this back until native restore, Milestone E, Task 16).
  Incrementals are taken since Task 13: the API takes `incremental` with the native method, and the wizard
  offers it for native jobs.
- **UI.** The backup wizard gets a ClickHouse step:
  - the method;
  - incrementals (native only);
  - a note on egress and the certificate.

  The restore dialog shows the object list with the risky ones flagged. Mockups come first:
  `backup-wizard-2-credentials.html` (or a new step) and the restore dialog.
- **Docs.**
  - `docs/backup-engines.md` (or the ClickHouse section): native vs logical, versions, what is kept,
    incrementals.
  - `docs/install.md`: the endpoint, its certificate, the Key Vault key, egress.
  - `docs/security-model.md`: the new listener and the per-run credential entering the cluster.
  - A `docs/spec-changes.md` row (27), the CHANGELOG, OpenAPI.

## Owner decision: SQL text from the backup on the target (decided: option 1)

SPEC §10.4 says: "ClickHouse: no SQL text from the backup runs on the target." Olympos generates the DDL
instead. It was decided for v0.2 (spec-changes row 20) because validating source DDL "could be bypassed again
and again in review". A native `RESTORE` cannot keep that rule: ClickHouse runs the backup's own
`metadata/*.sql`. That is also how it keeps views, materialized views, dictionaries, codecs and TTLs, which is
the point of #62. The manifest's signature proves the DDL is what Olympos stored; it does not prove the source
was not compromised when it was backed up.

Options; the owner chose **1** on 2026-11-25:

1. **Allowlist on the parsed definitions (recommended).** Olympos parses every object in the manifest and
   restores only what it can prove harmless:
   - MergeTree-family, Replicated, Log and Memory tables, with any column and table features (codecs, TTL,
     defaults, indexes, projections, settings), on the `default` disk and storage policy only. These cannot
     reach outside the server; another disk or policy (an S3 disk, one defined inline) can, and is left out;
   - views and materialized views whose query reads only tables in the restored set, with no table functions;
   - dictionaries with a local ClickHouse source in the restored set.

   Everything else is left out (`EXCEPT TABLES`) and listed for the operator, as today. That covers other
   engines, anything the parser cannot read with certainty, and anything that names a host, a URL, a file or a
   command. The parser gates what is allowed; it does not filter what is denied. A mistake can therefore only
   leave something out, never let something in. SPEC §10.4 gets a native rule, and spec-changes row 27.
2. *Allowlist, with an opt-in.* As 1, but the maker may select a left-out object, and the checker sees it
   flagged before approving. Not chosen: a left-out object is re-applied by the operator after the restore,
   as today.
3. **Denylist** (as #62 is written). Restore everything except known risky constructs. Rejected by me: it is
   the validation the v0.2 decision distrusted.

## Security model

This is a security-model change (`internal/secrets` gains Sign and Verify), so its release needs an RC, a
focused lab test plan and an independent review (#60). New in the model:

- a listening port, authenticated per run;
- a credential that enters the cluster: short-lived, scoped to one run prefix, write-only for a backup and
  read-only for a restore. It is a documented exception to "Cluster ↛ credentials";
- a signing key in Key Vault;
- backup SQL text running on the target, limited by the allowlist: SPEC §10.4 and spec-changes row 27.

## Tests

- **Unit.**
  - SigV4 against the AWS test vectors.
  - Every handler operation, allowed and refused: prefix, scope, expiry, `.lock`, deletes, out-of-order parts.
  - The manifest's canonical JSON and its signature.
  - The `.backup` parser on a real `.backup` from 24.8 and 25.8.
- **Integration** (Docker, 24.8 and 25.8):
  - full and incremental to Azurite and to MinIO, restore into a new database, hashes;
  - a refused `DELETE` of data;
  - a credential used after its run;
  - one byte changed in an object or in the manifest is refused;
  - `KILL` on a quota.
- **e2e** (the done-when of #62):
  - a ClickHouse with codecs, a TTL, defaults, skip indexes, a dictionary, a view, an MV feeding an aggregate,
    and a `ReplicatedMergeTree`;
  - backed up natively (full and one incremental) to Blob and to S3, and restored into a new target;
  - the MV keeps working, counts and hashes match, and the source's replica set is untouched;
  - tampering is refused, a `DELETE` from ClickHouse is refused, and the credential stops working after the
    run;
  - the secret is in no Olympos log or table.

## Left to the builder

The package layout (`internal/ingest` is the obvious one); the exact canonical JSON; the poll and retry
intervals; the metric label sets; how the wizard step is split.
