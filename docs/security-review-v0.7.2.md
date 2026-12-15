# Security review v0.7.2

Independent review of the changes from v0.7.1 to v0.7.2-rc.1 (`git diff v0.7.1 v0.7.2-rc.1`, PRs #217, #219, #221),
read against [`security-model.md`](security-model.md). [Releases](development.md#releases) requires it before the final
tag. The reviewer did not write the code. It was done on 2026-12-15, before the final v0.7.2 tag. Images and
`web/dist` were left out of the diff. #223, which came after this review, had a review of its own:
[The cut upload (#223)](#the-cut-upload-223). v0.7.2 gives a native ClickHouse restore two forms
([design](design/clickhouse-replicated-databases.md)):

- **As in the backup** (`as_in_backup`, the default of a request and always the form of a restore test): `RESTORE`
  creates every database and table as the backup has it, `Replicated` databases and Replicated tables on the
  backup's own Keeper paths. It is allowed only when no selected database exists on the target and no Keeper path
  the restore would use exists on the target's Keeper.
- **Next to the source** (`next_to_source`): `Atomic` databases, every Replicated table on
  `/olympos-restore/<id>/…`, and `allow_different_database_def` for a database that is `Replicated` in the backup.

The release also runs several `RESTORE` statements when more than one database leaves objects out, and makes a
logical restore turn a `Replicated` database into an `Atomic` one. The model's *Keeper paths, by form* section states
what stands between form A and a live replica set. Form A is the first place where Olympos lets `RESTORE` use the
source's Keeper paths, which the native design ruled out until now.

**Method.** The reviewer read [security-review-v0.7.md](security-review-v0.7.md) first, then the design with its
spikes, *A native backup* in [restore.md](restore.md) and the model's native ClickHouse sections. The product code
of the diff was read in full: `internal/backup/engines/clickhouse/{keeper.go, native_restore.go, replicated.go,
allowlist.go, restore.go, restore_shared.go}`, `internal/backup/native_restore.go`, `internal/restore/{api.go,
native_execute.go, request.go, test_worker.go}`, the restore dialog and the request page, and `docs/openapi.yaml`.
Data flows were followed end to end:

- the form: from the API field `native_form` and the dialog, through the check, the record the checker approves
  (`options.native`), and the execution, which re-runs the check with the stored form and compares;
- the Keeper paths: from the backup's `metadata/*.sql` (database definition, table engine arguments), through
  their expansion with the target's `system.macros` and `system.server_settings`, the look in `system.zookeeper`
  at the check and before the `RESTORE`, to the reads after it (`system.replicas`, `system.databases`) and the
  drop guard;
- what `RESTORE` may create: the allowlist, the batches and their `EXCEPT TABLES`, the session database
  `_olympos_restore_<id>`, and `allow_different_database_def`;
- what the new reads send back to the requester, the result, the events and the log;
- every statement built from backup or target data, for quoting.

Each finding was verified in one of these ways:

- ClickHouse 24.8.14 in Docker (`clickhouse/clickhouse-server:24.8`, one server with its embedded Keeper, a backup
  disk, and macros chosen for each case), run by hand with `clickhouse-client` (findings 1, 2 and 4);
- a throwaway Go test in a copy of v0.7.2-rc.1 made with `git archive`, over the package's own functions
  (`keeperTarget.expand`, `replicatedEnginePath`, `restoreBatches`, `restoreStatement`) (findings 2, 4 and 5);
- a precise trace through the code, said so in the finding.

Nothing ran in the lab, on a runner or against the dev Postgres. The integration and end-to-end tests of the change
were read, not run. No sub-agent was used. The containers, the throwaway test and the copy's test file are not kept,
and nothing was committed with this review. No product code was changed. Every finding is open; the owner decides to
fix or accept each one before the final tag.

## Findings

| # | Severity | Finding | Recommendation | Status |
|---|---|---|---|---|
| 1 | Medium | **A path that is free on the target's Keeper can still be inside a live object's Keeper tree, and the restored object then joins that object's replica set.** The check before a restore as in the backup asks only whether the exact node exists: `SELECT count() FROM system.zookeeper WHERE path = <parent> AND name = <last>` (`keeper.go:159-174`, called by `checkKeeperPathsFree` `:188-212`, at the check through `CheckNativeKeeperPaths` `:23-47` and before the `RESTORE` at `native_restore.go:747-752`). It does not look at the path's ancestors. A table path such as `/clickhouse/tables/live/replicas/x`, or a `Replicated` database path such as `/ldb/replicas/s1\|r9`, does not exist until `RESTORE` creates it, yet it lies in the replica list of a live table or database. After the `RESTORE` the path is the one the check expected, so `checkRestoredPaths` (`keeper.go:220-281`) sees nothing wrong and the restore succeeds. **Verified:** in Docker on 24.8.14. A live table on `/clickhouse/tables/live` had one replica. The check's own query found no `x` under `…/live/replicas`. A table was then created on `/clickhouse/tables/live/replicas/x`, as `RESTORE` would create it from a backup. The live table then showed `total_replicas: 2` with `x` as an inactive replica, and a quorum insert (`insert_quorum = 'auto'`) was refused with *Number of alive replicas (1) is less than requested quorum (2/2)*. (On this one-server setup a quorum insert into a table with no such child did not succeed either: it timed out with an unknown status. So the quorum effect is shown only by the count of 2.) A live `Replicated` database on `/ldb` got a second, inactive replica in `system.clusters` once a database was created on `/ldb/replicas/s1\|r9`. After that, a `CREATE TABLE` in the live database waited for that replica (`QUEUED`) and failed when `distributed_ddl_task_timeout` ran out. The same statement on a database with no such child returned at once. **Impact:** a restore as in the backup onto a target whose Keeper also holds a live system adds a replica that never answers to that system's table or database. On the live side this stalls every DDL until it times out and counts the restored object in quorums. An operator who runs `SYSTEM DROP REPLICA` or drops the database's replica there removes the restored object's Keeper data. This breaks the model's claim that the check keeps the restore away from a live replica set (`security-model.md:715-722`). It needs a backup whose engine names such a path: a mistake, or a user with `CREATE TABLE` on the source who knows a path on the target's Keeper. The checker approves the form and the list of `Replicated` databases, but never sees the paths. A restore test is not exposed: its server has its own Keeper. | Before a restore as in the backup, also refuse a path when one of its ancestors is a replicated object's node. A simple test is that no ancestor has a `replicas` child (for tables also `log` or `metadata`), checked with the same query. Or refuse any path that has a component that ClickHouse writes inside such a node (`replicas`, `log`, `blocks`, `queue`, `parts`, …). Show the Keeper paths to the checker. Add both cases to the integration test. | Fixed |
| 2 | Low | **A target macro named `table`, `database` or `uuid` makes ClickHouse use a path other than the one the check looked at.** `keeperTarget.expand` replaces `{database}`, `{table}` and `{uuid}` by the names (or treats `{uuid}` as new) before it looks at the target's macros (`keeper.go:110-126`). ClickHouse does it the other way round: a macro the server defines wins. **Verified:** in Docker on 24.8.14 with `<macros><table>MACROTABLE</table><database>MACRODB</database></macros>`, a table `a.t1` on `'/x/{table}/{database}'` got `/x/MACROTABLE/MACRODB`, and a database `r` on `'/rdb/{database}/{shard}'` got `/rdb/MACRODB/s1`. The throwaway Go test showed that `expand` gives `/x/t1/a` and `/rdb/r/s1` for the same input, and those are the paths the check looks up. With `<macros><uuid>FIXEDUUID</uuid></macros>`, two tables with the default path both got `/clickhouse/tables/FIXEDUUID/s1` (the second was refused with `REPLICA_ALREADY_EXISTS`), while `expand` marks the path as new (`fresh`) and never looks it up (`keeper.go:198-200`). **Impact:** on such a target, a path that exists on a shared Keeper passes the check, and `RESTORE` joins the live replica set that the model says the check prevents. `checkRestoredPaths` reports the mismatch afterwards, but by then the target has joined and started to fetch. The drop guard reads the replica list at the path Olympos expanded, not the one ClickHouse used (`keeper.go:323-326`). Defining these macros is rare, so this is Low. | Expand as ClickHouse does: a macro of `system.macros` first, then `{database}`, `{table}` and `{uuid}`. Simpler: refuse form A when the target defines a macro named `database`, `table` or `uuid`. | Fixed |
| 3 | Low | **Paths are checked once, before the first `RESTORE`, but a request can run several `RESTORE` statements, one after the other.** `RestoreNative` reads the target's databases (`inspectTarget`) and checks every Keeper path once (`native_restore.go:720-752`). Then it runs the batches in order and waits for each (`:820-827`). A database that leaves objects out, after the first such one, has a `RESTORE` of its own (`restoreBatches`, `:595-614`). So the window between the check and the `RESTORE` that creates the paths of batch 2 or later lasts as long as batch 1 takes, which can be hours for a large backup. The same holds for the check that the databases do not exist yet. If a database appears in that time with the backup's definition, `RESTORE` restores into it. **Verified:** by trace. **Impact:** the model calls the open window *that moment* (`security-model.md:725-726`). For the later batches of a request it can be hours. The model's own condition still applies: another system has to create the same path in that time. | Before each batch, check its databases and Keeper paths again. At least, describe the window in the model as it is. | Fixed |
| 4 | Info | **The checks after a restore as in the backup misread `Replicated` databases whose path holds a macro or `{uuid}`. Both mistakes fail closed.** (a) `checkRestoredPaths` compares the path in `system.databases.engine_full` with the expanded path (`keeper.go:265-278`). ClickHouse shows the database engine as written, with its macros not expanded. **Verified:** on 24.8.14, `engine_full` was `Replicated('/rdb/{database}/{shard}', …)`, and the throwaway test showed that the comparison then fails (`/rdb/{database}/{shard}` against `/rdb/r/s1`). So a restore or a restore test of such a database is reported as failed after the data was restored. (b) For a `{uuid}` database path, `keepDropsOfLoneReplicas` counts the replicas at the path with the literal `{uuid}` (`keeper.go:323-326`). **Verified:** that query returns 0 on 24.8.14, so nothing is dropped, and the restore fails with *may have replicas other than this target's*. (c) Before the `RESTORE`, a `{uuid}` database path counts as new, and nothing afterwards checks that the database got a UUID other than the backup's, as is done for tables. **Verified:** on 24.8.14, `RESTORE … AS` gave the database a new UUID while the backup's `metadata/<db>.sql` kept the old one, so the assumption holds there. The integration and lab tests use only database paths without macros (`/clickhouse/databases/prod`, `/clickhouse/databases/rdb`). | Read a restored database's actual path and replicas from ClickHouse: compare the unexpanded engine path with the backup's text, and count the replicas in `system.clusters` (`cluster = <db>`), which lists the replicas of a `Replicated` database. Compare the database's UUID with the backup's. Add a database path with `{database}`, `{shard}` and `{uuid}` to the integration test. | Fixed |
| 5 | Info | **`allow_different_database_def` applies to every database of every `RESTORE` of the restore, not only to the `Replicated` one.** The setting is added to each statement once a selected database is `Replicated` in the backup (`native_restore.go:651-656`). It goes into every batch, including a batch that holds only an `Atomic` database. **Verified:** throwaway Go test over `restoreBatches` and `restoreStatement`. Next to the source, an existing empty database of the `Ordinary`, `Lazy` or `Memory` engine passes `databaseEngineProblem` (`:735`, `restore_shared.go:69`). Without the setting, `RESTORE` refuses it because its definition differs from the backup's. With the setting, the restore goes into it. **Impact:** none found for security. The model says the setting is *used only on a database Olympos created or found empty and `Atomic`* (`security-model.md:710-711`), and the code does not keep to that. | Next to the source, refuse an existing database that is not `Atomic`, or put a `Replicated` database of the backup in a `RESTORE` of its own. Otherwise, correct the model. | Fixed |

## Resolution

The owner decided on 2026-12-15 to fix all five findings before the final v0.7.2, in v0.7.2-rc.2. The mechanisms
are Claude Code's choices from the recommendations above; the fixes were written by Claude Code, not by the
reviewer, each test first. `TestRestoreNativeReviewV072` (Docker, ClickHouse 24.8 and 25.8) failed on
v0.7.2-rc.1 for findings 1, 4 and 5 (the live table and the live database got a second replica; a good restore
of a database on `/rdb/{database}/{shard}` was reported as failed; the restore went into an existing `Memory`
database) and passes with the fixes. All five are fixed. The reviewer then read the fixes: all five close their
findings, and the two new problems that review found, in the fixes of findings 1 and 3, are fixed as said below.

| # | Resolution |
|---|---|
| 1 | **Fixed.** Before a restore as in the backup, every path is also refused when a node above it is the root of a replicated table or database on the target's Keeper: a node with `replicas`, `log` and `metadata` children, which both have (`replicatedAncestor`, checked from the top, cached per check; a *No node* error ends the walk, a count of 0 goes on). The review of the fix found that a `replicas` child alone also matched a legitimate layout (a table named `replicas` on `/clickhouse/tables/s1/d/replicas` made its sibling `/clickhouse/tables/s1/d/events` refused), hence the three. A path inside other Keeper data than a replicated table's or database's (the DDL queue, KeeperMap) is not spotted; that is outside the finding. For a `{uuid}` path, the part above its first `{uuid}` component is checked the same way. The refusal names both: *the Keeper path of table inside.t, "/clickhouse/tables/live/replicas/x", is inside "/clickhouse/tables/live", the Keeper node of a replicated table or database on the target's Keeper: a restore as in the backup would add a replica to it …*. It applies at the check (on `native_form`), right before the `RESTORE` and before each later `RESTORE` (finding 3). Tests: `TestKeeperPathAncestors`, and `TestRestoreNativeReviewV072` with a live table on `/clickhouse/tables/live` and a live `Replicated` database on `/ldb`. The checker does not see the paths; the refusal does not depend on it. |
| 2 | **Fixed.** A path that names `{database}`, `{table}` or `{uuid}` is refused (`errKeeperPath`, on `native_form` at the check) on a target that defines a macro of that name: *the target defines the macro {table}, which ClickHouse puts in the path in place of the table's name*. The default path names `{uuid}`, so such a target refuses every table whose engine names no path. Olympos does not try to expand as ClickHouse would. Test: `TestKeeperPathExpandRefusesShadowingMacros`. |
| 3 | **Fixed.** As in the backup, before each later `RESTORE` of the structure (`restoreBatches`, batch 2 on), the restore checks again that none of that statement's databases exists on the target and that their Keeper paths are free, finding 1's rule included (`checkBatchFree`). A refusal says that the databases restored before it stay on the target. The review of the fix found that the failed restore's comparison then covered every selected database, so it dropped a table of the database that had appeared, when its name was one the restore allows; it now covers only the databases of the statements that ran (`nativeRestorePlan.only`). The model now describes the window as the time between the last check and the `RESTORE` it guards. Tests: `TestRestoreNativeReviewV072` (an existing database and a path inside a live table, each refused for a later statement; and end to end, a database `bb` with a table `bb.t` of another definition created between the two `RESTORE`s: the second is refused, `bb.t` stays, the first database is restored). That last case dropped `bb.t` before the fix. |
| 4 | **Fixed.** (a) After the `RESTORE`, a `Replicated` database must name the backup's path as written (ClickHouse shows it unexpanded), not the expanded one. (b) The drop guard expands a `{uuid}` in the database's path with the restored database's UUID. (c) The check records the database's UUID in the backup (`NativeKeeperPath.UUID`), and a database with a `{uuid}` path that kept it fails the restore, as a table does. Test: `TestRestoreNativeReviewV072` restores `mprod` on `/rdb/{database}/{shard}` and `uprod` on `/rdb/u/{uuid}` as in the backup, with their replicas on the expanded paths and a new UUID for `uprod`. |
| 5 | **Fixed.** Next to the source, when the backup has a `Replicated` database (the statements then carry `allow_different_database_def`), every selected database that exists on the target must be `Atomic`, or the restore stops before anything is written: *database inside exists on the target with the Memory engine; next to the source, a restore with a database that is Replicated in the backup goes into Atomic databases only*. The model says so. Test: `TestRestoreNativeReviewV072`. |

The lab test of v0.7.2-rc.2 repeats M10 and M15 and the restore tests end to end on the runner; its results are in
the pull request of the final release.

## Checked and found sound

- **The form and the approval.**
  - `native_form` is checked (`Valid`) and refused for a backup that is not native. It defaults to `as_in_backup`
    (`api.go:304-314`).
  - The form goes into the check. `options.native` records the form and the `Replicated` databases, which the
    request page shows to the checker.
  - At execution the check runs again with the stored form (`native_execute.go:112-113`). The new record must equal
    the approved one byte for byte, form and list included (`sameNative`, `:122`). The Keeper paths are derived
    again from the verified chain; they are never read from the stored request.
  - A request opened before v0.7.2 has no form and runs next to the source, as before. Its record had no
    `Replicated` database, because v0.7.1 refused them.
  - A restore test always uses as in the backup (`test_worker.go:1392`), on a server whose Keeper is its own
    (`runner/templates/clickhouse/config.xml.tmpl`).
  - The field is authorized like the rest of the request. The dialog sends it only for a native backup, and React
    escapes what the page shows.
- **Fail closed.** At the check, an error while reading the target's Keeper refuses the request on `native_form`
  (`api.go:396-404`). Before the `RESTORE`, any error stops the restore before anything is written
  (`native_restore.go:746-756`). An existing selected database refuses form A at both points.
- **Expansion, where it holds.**
  - A path that does not start with `/` after expansion is refused. That covers an auxiliary Keeper, also one that
    comes from a macro or from `default_replica_path`. A path with `//`, `.`, `..`, NUL, braces left over or an
    unknown macro is refused too.
  - `{shard}` and `{replica}` of a table in a `Replicated` database follow the server's macros first, as in
    ClickHouse (verified on 24.8.14 with a database with a literal shard `zz`).
  - The default path and name come from `system.server_settings`, which lists both on 24.8.14.
  - A first engine argument that is not a string literal counts as no path, as ClickHouse reads it. A `{uuid}`
    path, or no path, is refused in an `Atomic` database.
  - Tables get new UUIDs on `RESTORE`, and the backup's text keeps the old UUID. So the check that a table kept
    the backup's UUID (`keeper.go:261`) has the value it needs.
- **What `RESTORE` may create.**
  - The allowlist decides as before; form A only reads the path instead of rewriting it.
  - Batches put every database that leaves something out last in its statement, or alone, and each statement
    carries that database's `EXCEPT TABLES` (`restoreBatches`, `restoreStatement`). Both phases of a test use the
    same batches.
  - `KeeperMap`, refreshable views, an inner Replicated table and a policy or disk other than the default stay
    left out.
  - The objects found afterwards are still compared with their approved definitions. For a table of a
    `Replicated` database, the definition is filled with the target's default path and replica (`fillApproved`).
    In a `Replicated` database a drop runs only when the replica list holds one replica (but see findings 2
    and 4).
- **The session database.** `_olympos_restore_<id>` is created plainly, so one that already exists fails the
  restore and is never adopted. It is dropped (`IF EXISTS … SYNC`) on every way out after it was created; if the drop
  fails, a note says so. The name comes from a request UUID that was checked, and it is quoted.
- **Quoting.** Every statement built from backup or target data quotes with `quoteString` or `quoteIdent`, which
  escape the quote, the backslash and control bytes. This covers the `system.zookeeper` lookups, the
  `system.replicas` and `system.databases` reads, the `RESTORE` with its `EXCEPT TABLES`, and the rewritten and
  filled engine arguments. The secret stays out of the log through `redactStatement` in every batch.
- **What the new reads reveal.** The reads (`system.macros`, `system.server_settings`, `system.zookeeper`) use the
  request's own credential, read only, with the inspector's timeout. What they send back is a Keeper path from the
  backup, expanded with the target's macros, clipped, and scrubbed at the API. No row data and no Keeper data
  beyond a count. Macro values (shard and replica names) can reach a failed restore's error and its event. That is
  configuration, not data.
- **The logical restore.** A `Replicated` database of the backup goes into a new or existing empty `Atomic` one,
  with a note. Every Replicated table gets Olympos's path, with the backup's two string arguments removed. A target
  database that is `Replicated` is still refused.
- **Docs.** `openapi.yaml`, `restore.md` and the model describe the two forms, the defaults, the refusal and the
  session database as the code has them, except where findings 1 to 5 say otherwise.

## Out of scope / not reviewed

- The lab test M15 and the integration tests (`native_replicated_integration_test.go`, the end-to-end
  `mzy_replicated_test.go`): read, not run.
- ClickHouse 25.8. Every Docker check above ran on 24.8.14 only.
- MergeTree settings that name a Keeper path of their own (`remote_fs_zero_copy_zookeeper_path` for zero-copy
  replication on a remote default disk). Not new in this release, and not tested. It is a suspicion, not a finding.
- The rest of the cluster after a rebuild (the docs' manual steps), the web UI beyond what the checker sees, `web/dist`
  and the images.

## Verdict

No Critical or High finding. Finding 1 breaks the model's main promise for form A: a backup whose Keeper path lies
inside a live object's tree passes the check and adds a dead replica to that live table or database. That stalls its
DDL. It should be fixed before the final tag, or the claim narrowed and the risk accepted in writing. Finding 2 is
the same gap through rare macros, and the check could simply refuse those macros. Finding 3 should at least be
described in the model as it is. The Info findings fail closed or concern only the docs. The rest of the design
holds as stated: form A is refused where a selected database or path exists, the check runs again right before the
first `RESTORE`, the checker's approval binds the form and the list, a restore test keeps to its own Keeper, and the
allowlist and the comparison after the `RESTORE` decide what stays.

## The cut upload (#223)

A second independent review read #223 (`git diff dcfb129 baa752d`, in v0.7.2-rc.2) against the model's native
ClickHouse sections on 2026-12-15. #223 is on the security-model list (the ingest endpoint and the native sink). A
native backup failed with *upload data/…: upload …: context canceled* when ClickHouse closed a PUT's connection
after its whole body and before the endpoint answered: the endpoint took the cut upload for a failed destination,
detached it and stopped the run. #223 makes the native sink decide once, per object, whether the request's end cut
the uploads or the body was whole first (`nativeSink.Put`); a cut object is dropped with `context.Canceled`, and
the endpoint answers *RequestTimeout* without stopping the run, so the PUT that ClickHouse sends again stores it.

**Method.** The reviewer read the diff and the code around it: `internal/backup/{native.go, fanout.go}`
(`nativeSink.Put`), `internal/blob/fs.go`, `internal/ingest/{handler.go, multipart.go}` and
`internal/backup/engines/clickhouse/native_manifest.go`. It ran the ingest and native sink tests, and a test
against a real `blob.FS` in a scratch copy.

### Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Medium | **On NFS, the dropped object is still written, so the PUT sent again fails and stops the run.** When the request's end cut the uploads, `Put` still closed the branches' pipes with a plain EOF (`fo.Close(nil)`). An NFS upload checks its context only before each `Read` (`blob.FS`'s `ctxReader`); it is usually already waiting in that `Read` when the cut comes, so it gets the EOF, syncs the file and publishes it. `Put` returns `context.Canceled` and the object is not recorded. ClickHouse sends the PUT again, `writeExclusive` refuses it (*x.bin already exists; refusing to overwrite*), the destination is detached and the run stops: #223's bug, on NFS, with another message. **Verified:** in a scratch copy, against a real `blob.FS`. No integrity loss: the file holds the verified body, is not in a manifest, and the run fails closed. | Fixed |
| 2 | Low | **A destination that really failed is reported as a client that went away.** When every destination fails while the body arrives, the state stayed *reading*; a client that hangs up then (ClickHouse's own timeout, which a slow destination causes) turned it into a cut: nothing was detached, the endpoint answered *RequestTimeout*, and the destination was never named. Each retry could do the same until ClickHouse gave up. Fails closed, within the run's time limit and byte quota. | Fixed in part; a slow destination accepted |
| 3 | Low | **The client-gone paths had no failure tests:** a client gone with another sink error, `context.Canceled` with the request still live, and a multipart upload's object must all still stop the run; and the sink's tests had no destination that ignores its context while it reads (finding 1). | Fixed |
| 4 | Info | **The RC's test plan predates #223.** The focused plan of v0.7.2-rc.2 was written in #224, before #223 was merged; the plan of the next RC must test a client that hangs up after its body, on NFS and on object storage. | Fixed |

### Resolution

The owner decided on 2026-12-15 to fix all four in v0.7.2-rc.3. The fixes were written by Claude Code, not by the
reviewer, each test first. The reviewer then read the fixes: all four close their findings, finding 2 for a
destination that fails, not for one that is only slow. That review found one new problem, in the fix of finding 2,
and one more case of what finding 2 accepts; both are below the table.

| # | Resolution |
|---|---|
| 1 | **Fixed.** When the body's end comes after the request's end cut the uploads, `Put` closes the branches' pipes with `context.Canceled`, not with EOF, so no upload commits what it read and the NFS upload removes its `.partial`. Test: `TestNativeSinkClientGoneBeforeEOFOnFS`, against a real `blob.FS` whose upload waits in a `Read` when the client hangs up: nothing is written, nothing is detached, and the PUT sent again stores the object. It failed before the fix (*a dropped object was written*). `TestNativeSinkClientGoneBeforeEOFOnS3` runs the same against MinIO; it passed before the fix too, as the review said. |
| 2 | **Fixed.** A destination whose upload failed while the body was still being read, before any cut, is detached as before, with its own error, even when the client then hangs up (`early`); one that failed after the cut is not told apart from the cut and is not detached. When every destination failed before the cut, the cut can no longer happen (state *failed*): the object goes the old way, *no destination took*, and the run stops. Test: `TestNativeSinkClientGoneAfterADestinationFailed`: its case *one of two* checks the detaching of a destination that failed before the cut (it failed before the fix, *detached <nil>*); its case *the only destination* checks the state *failed*. **Accepted:** a destination that is only slow, under the fan-out's stall limit, is still not named when ClickHouse hangs up on it: it did not fail. |
| 3 | **Fixed.** `TestHandlerClientGoneFailures`: a client gone while the sink fails with another error, a sink canceled while the client is still there, and a multipart upload whose client goes away during *CompleteMultipartUpload* each stop the run as a failed destination. Each of the three conditions of `clientGone` was removed in turn, and each time one of the three cases failed. |
| 4 | **Fixed.** The focused test plan of v0.7.2-rc.3 tests a client that hangs up after its body on NFS and on object storage, as Docker tests on the runner VM's Linux too, besides M10 and M15 again. ClickHouse cannot be made to hang up on cue in the lab, so the hang-up itself is tested at the sink with real destinations. |

**The review of the fixes** found:

- **A. Low, fixed: a healthy destination could be detached when an object was aborted.** When the body ended with
  an error, the state stayed *reading*. When the handler aborts an object, it closes the body with the error and
  then ends the object's context. An upload that failed on that error before the context ended was marked as
  failed before a cut, and the context's end then counted as a cut. The destination was detached with the abort's
  error. That matters for a multipart upload that ClickHouse starts again for the same key (*replaced*): it does
  not stop the run, so a destination detached that way would stop the next upload when it was the only one. The
  reviewer reproduced it in 6 to 20 runs of 20,000. **Fix:** a body that ends with an error moves the state to
  *aborted* before the uploads are closed, so no cut can follow. Test: `TestNativeSinkAbortedThenRequestEnds`
  orders the two events, so it fails every time without the fix (*an aborted object detached destination a:
  upload data/x.bin: replaced*).
- **B. Info, accepted: whether a stalled destination is named depends on when its upload returns.** The fan-out
  detaches a destination that made no progress for its stall limit. Its upload may return only after a later cut,
  and is then not detached by the sink. This is the slow-destination case of finding 2: it fails closed, and the
  next object's upload meets the same destination.

### Checked and found sound

- **The decision is made once.** One compare-and-swap per object, local to that `Put`: *cut* implies that the
  request's context is done, and an object found *whole* is never cancelled by the request.
- **EOF only after verification.** The sink sees EOF only after the handler read the body to its end and its digest
  matched (SHA-256, or a signed Content-MD5). A short body, with or without a matching `Content-Length`, or a broken
  chunked body fails as a lost body or a digest error, so it is never taken as whole.
- **No false success.** A dropped object is never recorded and the client never gets a 200 for it. A run whose
  `.backup` names an object that was not stored fails (`native_manifest.go`).
- **Concurrent and repeated PUTs of one key** go through `claimPut`; one after a recorded PUT compares size and SHA.
- **Who can reach it.** Only a request with a valid SigV4 signature of a live run's credential: a stolen credential
  gains nothing it could not already do to its own run's prefix.
- **Logs.** The new warning goes through the same scrubbing as the existing ones; the info line carries the run and
  the key only.
- **Cleanup.** An object stored but not recorded stays tagged incomplete and is in no signed manifest, so restores
  and retention do not trust it.

### Verdict

No Critical or High finding, and no way to record an object that a destination did not store whole. Finding 1 meant
that #223 did not fix its bug on NFS; with the fixes, a cut object is stored nowhere and the PUT sent again stores it.
Tests show this on NFS (`blob.FS`) and on S3 (MinIO). For Azure Blob it rests on reasoning and on a model of its
writer (`eofWriter`), not on a test against Azure.
