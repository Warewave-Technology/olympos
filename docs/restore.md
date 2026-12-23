# Restoring backups

A backup is restored into a **new server**, never over the one it came from. There are two ways:

- **From the UI** ([below](#restore-from-the-ui)): pick a run, a new target Olympos discovered and the
  target's admin login; a second person approves; the server verifies the backup and restores it through the
  target's agent tunnel. This is the quickest way in a disaster, and nothing is written before a second
  person agrees (or an admin uses the recorded break-glass path).
- **By hand** ([Restore by hand](#restore-by-hand)): the details of every successful run show the download,
  checksum and restore commands, filled in for that run. Use them to restore somewhere Olympos does not
  reach, into the original server, or to restore what the UI does not (single tables, and the views and
  dictionaries of a logical ClickHouse backup). Native ClickHouse backups are restored from the UI only.

To know that a backup restores before you need it, turn on [restore tests](#restore-tests): Olympos then
restores the job's latest backup into a throwaway server on a schedule, checks it and removes the server.

## Restore from the UI

A UI restore is a **restore request**: someone opens it from a backup run, another person approves it, and
the server runs it. It copies production data into another system, so it follows the same maker/checker
rule as Vault changes. The request, the decision and every step are in the audit log.

### Before you start

1. **Deploy the new server** (PostgreSQL, ClickHouse, or Vault/OpenBao with raft storage) in any cluster
   that has an Olympos agent; the backup's own cluster may be gone. Annotate its Service like any target
   (`olympos.io/backup: postgresql`, `clickhouse` or `vault`, plus `olympos.io/vault` and
   `olympos.io/tls-server-name` as needed; see [Installing on Kubernetes](install.md)) and wait until its
   agent reports it. Olympos does not create targets, namespaces or users.
2. **Have the new server's admin login** at hand: a PostgreSQL or ClickHouse user that may create databases,
   or, for Vault, a token of the **new** Vault (see [Vault and OpenBao](#what-a-vault-or-openbao-restore-does)).
   Give it as a Key Vault reference or store it in Olympos for the request: either way it is encrypted while
   the request is open and **deleted in every way the request ends** (succeeded, failed, rejected, expired,
   withdrawn). It is never shown again, not even to the checker.
3. **Roles.** The person who opens the request (the *maker*) needs `read` on the backup's cluster and
   `operate` on the target's cluster. The *checker* must be **another person** with `operate` on **both**
   clusters, and not a guest; an admin cannot approve their own request either. People are compared by
   tenant and object ID ([Access](access.md#maker-and-checker)).

### Open the request

On **Backups › Runs**, open a succeeded or partial run (not a dry run) and choose **Restore…**. For a run with
several copies, pick the copy to read. Then choose the **target**: discovered targets of the same engine,
in any cluster, except the backup's own and, for Vault, any Vault that is configured in Olympos. Enter the
credential, an optional CA certificate to verify the new target's TLS certificate, and choose **Check
target**.

The check connects to the target through its agent with the credential you gave, without writing anything,
and shows what it found: the server version, whether the credential is a superuser (PostgreSQL), which
databases in the backup already exist on the target, and, for Vault, whether it is initialized, unsealed,
the active node and whether the token may restore a snapshot. Every check is recorded in the activity log
(`restore.checked`). PostgreSQL and ClickHouse restores let you choose which databases of the backup to
restore; all of them are selected by default.

![Restore dialog with the target check](images/restore-01-dialog.png)

Add a justification (10 to 2000 characters: what happened, an incident or ticket number) and choose
**Submit for approval**. The request waits on **Approvals** for a checker. A pending request **expires**
after `changeRequests.ttl` (72 hours by default, the same as Vault change requests) and its credential is
deleted. The maker can **Withdraw** it while it is pending, or approved and not yet started.

### Approve it

The checker finds the request on **Approvals** (*Waiting for me*), next to Vault change requests. It shows
the backup and its copy, the target and its server version, the databases, whether roles are restored, the
credential's user name (never the password), the CA certificate if one was given, the maker, the
justification and what the check found.

![A restore request waiting for the checker](images/restore-02-approvals.png)

**Approve restore** lets the server start it as soon as the target's agent is connected to this server.
An approved request that has not started within **24 hours** (the agent stayed away, for example) expires,
which frees the target and deletes the credential. **Reject** needs a comment and also deletes the
credential.

**Break-glass.** An admin on **both** clusters can tick *Break-glass: start now, without a checker* in the
dialog. The request is approved at once, with the maker recorded as the decider, and the critical event
`restore.break_glass` is sent with the justification. Guests cannot use it. Use it when no second person can
approve in time, and route `restore.break_glass` to a channel someone watches
([Findings and events](findings-and-events.md#events-and-notifications)).

### What the server does

1. **Verifies the backup before writing anything:** one full pass over the copy computes its SHA-256 and
   compares it with the run's copy and its manifest. A mismatch fails the request before the target is
   touched. While restoring, every zip entry's CRC-32 is checked as well. A native ClickHouse backup is
   verified by its signed manifests instead, and each of its objects while it is read
   ([A native backup](#a-native-backup)).
2. **Checks the target again**, because time passes between approval and start: the same checks as when the
   request was opened, with the same credential.
3. **Restores** through the target's agent tunnel, reading the copy straight from its destination: no
   temporary files, nothing sent to the cluster but the target's own protocol. A native ClickHouse restore is
   the exception: the target reads the backup itself, from the server's ingest endpoint, with a read-only
   credential that ends with the restore. The request shows progress
   (the database or table, bytes read) and then a result per database, or for the snapshot: status, size,
   duration, tables (and rows for ClickHouse), errors, and what was **not** restored, with the reason.
4. **Never overwrites.** A database that already exists on the target **with user objects in it** stops the
   request (when it is opened and again when it starts). An existing database **without** user objects (the
   `postgres` or `default` database of a fresh server, for example) is restored into. Nothing on the target
   is dropped or replaced. After a failure, the databases the restore created stay on the target and are
   listed in the result: drop them before you try again.

The check and the start need the target cluster's agent to be connected to the Olympos server that handles
them. This is checked per server replica: with more than one replica (`experimental.multiReplica`), a check
that lands on a replica the agent is not connected to answers `agent_offline`, and an approved request waits
for the replica that has the agent.

One restore at a time per target: while a request into a target is approved or running, another one into
the same target is refused until it ends. A server runs at most two restores at once, and running restores
count against the target cluster's `backup.perClusterConcurrency` together with its backups. There are no
retries: a failed restore is a new request (often with another target or credential).

**When the server stops during a restore.** A restore whose server cannot finish it fails, and the error
says that part of the data may have been written. The databases created so far are listed: check the
target and drop them before you open a new request.

- `interrupted: server stopped during the restore`: the server shut down while it restored.
- `interrupted: the server running the restore stopped or lost contact with Olympos' database`: the
  request showed no progress for 5 minutes and was not running on any server, so a server (another
  replica, or this one after a restart) failed it and freed the target.
- `stopped: this server lost contact with Olympos' database for <duration>`: the server could not write the
  restore's progress for 4 minutes and stopped the restore itself. After 5 minutes another replica may fail
  the request and free the target, so the server stops writing to the target before that. A server never
  fails a restore it is still running, and a restore whose request was failed elsewhere stops at its next
  progress write without recording anything more.

![A PostgreSQL restore that succeeded](images/restore-03-result.png)

### What a PostgreSQL restore does

- **`pg_restore` matches the target**, not the backup: the server uses the `pg_restore` of the target's
  major version (from `backup.pgDumpDir`), and the dump's major version must be the same or older than the
  target's. A dump of PostgreSQL 17 cannot be restored into PostgreSQL 16; the check says so before the
  request is opened.
- **Roles (`globals.sql`) only with a superuser.** With a superuser credential the roles of the backup are
  created first, then each database is created (owner, encoding and locale from the dump) and restored with
  its owners and privileges. A role that **already exists** on the target is left alone, with all its
  statements, so the target's admin login and the roles you manage are never changed; tablespaces are not
  created (`pg_restore --no-tablespaces`). Both are listed in the result.
- **Without a superuser** (CloudNativePG's default application user, for example) roles are skipped and the
  databases are restored with `--no-owner --no-privileges`: the credential's user owns everything. The
  check, the request (the checker sees it) and the result say so. You can also turn roles off for a
  superuser in the dialog.

### What a ClickHouse restore does

A ClickHouse job takes **logical** or **native** backups ([ClickHouse backups](clickhouse-backups.md)), and
the two are restored differently. The run's details say which one a run is.

#### A logical backup

> **Logical restores are deliberately conservative.** Olympos restores **databases and tables with their
> data**, and it **generates** every `CREATE DATABASE` and `CREATE TABLE` itself from the backup's manifest:
> **no SQL text from the backup runs on the target.** Everything else is reported, never dropped silently,
> so you can recreate or re-apply it from your schema (migrations, Terraform, the backup's `schema/*.sql`
> entries).

- **Created, with their data:** databases (`ENGINE = Atomic`), and tables of the MergeTree family
  (`MergeTree`, `ReplacingMergeTree`, `SummingMergeTree`, `AggregatingMergeTree`, `CollapsingMergeTree`,
  `VersionedCollapsingMergeTree`), their `Replicated*` variants, `Log`, `TinyLog`, `StripeLog` and
  `Memory`. Each table gets its ordinary columns and types, its engine and its sorting, partition and
  primary keys when they are plain columns (a partition key `toYYYYMM(col)`, `toYYYYMMDD(col)`, `toDate(col)`
  or `toStartOfMonth(col)` is kept too). Rows written are compared with the rows in the backup per table.
- **Not created, listed by name and reason only:** views, materialized views, dictionaries, live and window
  views, `GraphiteMergeTree`, and tables of any other engine (Kafka, S3, URL, MySQL, PostgreSQL,
  Distributed, Merge, Buffer, Join, Set, KeeperMap, EmbeddedRocksDB, …). Their DDL is not shown.
- **Not restored on the tables that are created, listed per table ("re-apply from your schema"):** column
  `DEFAULT` expressions, `MATERIALIZED`, `ALIAS` and `EPHEMERAL` columns, TTL, skip indexes, projections,
  constraints, codecs, comments, the sampling key, table settings, and keys that are not plain columns (a
  `MergeTree` table then gets `ORDER BY tuple()`).
- **Not created, data not restored, listed with the reason; the rest of the database is restored** (and
  its result still says *Succeeded*, so read the list): `Replacing`, `Summing`, `Aggregating`, `Collapsing`
  and `VersionedCollapsing` tables (and their `Replicated*` variants) whose keys or engine parameters are
  expressions (an `ORDER BY tuple()` would merge
  their rows differently), and tables with a column type outside the supported list. Restore their data by
  hand from the backup ([Restore by hand](#clickhouse)).
- **The whole request fails before anything is written:** a database whose engine is a proxy for another
  system (`MySQL`, `PostgreSQL`, `MaterializedPostgreSQL`, `SQLite`, …), a database that already exists on the
  target with tables, views or dictionaries in it, and one that exists there with the `Replicated` engine (a
  statement in it would reach its other replicas). The result names the database and the reason; the other
  databases of the request are listed as *Skipped*. Leave such a database out of the selection. Other
  database engines (`Ordinary`, `Lazy`, `Memory`) are created as `Atomic`, and the result notes it.
- **A `Replicated` database** of the backup is restored into an `Atomic` one, and the result notes it: its
  Replicated tables get Olympos's Keeper path (below), never the source's or the database's. To make it a
  `Replicated` database again, create one and move the tables, as the ClickHouse documentation describes for an
  `Atomic` database. A native backup can rebuild it as it was ([A native backup](#a-native-backup)).
- **Materialized views:** the data of a view without `TO` is restored into a table named
  `<view>__restored_data`; recreate the view with `TO` that table. A view with `TO` needs only to be
  recreated: its target is a table of the backup.
- **Replicated tables** get a Keeper path that Olympos generates, `/olympos-restore/<request id>/<db>/<table>`
  (replica `{replica}`), so they share no Keeper state with the source. The target needs Keeper and the
  `{replica}` macro.
- **Errors** from the target are reported as code and name only (for example `Code 36 BAD_ARGUMENTS`), never
  with the server's message.
- The data goes through the pinned `clickhouse client` in the server image (`backup.clickhouseClient`), which
  reads every format the backup uses.

![A ClickHouse restore with what it did not restore](images/restore-04-clickhouse-result.png)

#### A native backup

A native backup ([ClickHouse backups](clickhouse-backups.md)) is restored by ClickHouse's own `RESTORE`, from
the backup's own definitions: tables keep their codecs, TTLs, defaults, indexes, projections and settings, and
views, materialized views and dictionaries come back as they were defined. That runs SQL text from the backup
on the target, so Olympos first decides, object by object, what may be created, and the checker approves that.

**Before you start.** The target is ClickHouse 24.8 or later, reaches the server's ingest endpoint and trusts
its certificate, as a server that takes native backups does
([install](install.md#5-native-clickhouse-backups-optional)); for Replicated databases and tables it needs Keeper
and the `{shard}` and `{replica}` macros their paths use. The Olympos server needs `ingest.url`: the restore reads the backup through it. A copy can be
restored when every run of its chain (the full and the incrementals it is based on) has a succeeded copy on the
same destination.

**The check verifies the backup.** It reads the manifests of the copy's chain, at most 32 runs, from the copy's
destination and verifies their signatures and how they link. A chain that does not verify is refused with
*the backup's manifest does not verify* (the cause is in the server log); when the copy's own manifest verifies
alone, its objects are listed, every one left out for that reason. A chain with an incremental taken through
another `ingest.url` is refused, naming that URL: set `ingest.url` back to restore it.

**How many checks run.** Checking a native copy holds its chain in memory, so the server checks few at once.
These limits are fixed, not settings:

- The checks of the restore dialog and of opening a request share 2 slots; each user runs one check at a time.
  A second check while yours runs is refused at once (*a check of yours runs already*): check again when it
  has ended.
- The check at the start of an approved restore has a slot of its own, so checks in the dialog never hold up
  an approved restore.
- A check ends after 5 minutes (*it took longer than 5m0s*), the wait for a slot included in the dialog. At the
  start of a restore the 5 minutes run from when it holds its slot; the request then fails before anything is
  sent to the target.
- Two users who check over and over can keep both slots of the dialog busy, so another user's check waits up to
  5 minutes for one; approved restores are not held up.

**What is created: the allowlist.** Olympos reads each object's definition from the verified backup, with a
strict parser, and creates only what it can prove harmless:

- tables of the MergeTree family (`MergeTree`, `ReplacingMergeTree`, `SummingMergeTree`, `AggregatingMergeTree`,
  `CollapsingMergeTree`, `VersionedCollapsingMergeTree`, `CoalescingMergeTree`), their `Replicated*` variants,
  `Log`, `TinyLog`, `StripeLog` and `Memory`, with any column or table feature, on the default disk and storage
  policy;
- views and materialized views whose query reads only objects that are restored, with no table function; a
  materialized view's `TO` table must be restored too;
- dictionaries whose source is a table or query of the local ClickHouse (no `HOST` or `PORT`) on objects that
  are restored, with a layout that keeps nothing on the server's disk (not `SSD_CACHE`).

What a definition reads is every table after `FROM` and `JOIN` (a `SAMPLE … OFFSET` or an alias does not end
the list), every table after `IN` (bare or in brackets, as ClickHouse writes it, and the second argument of
`in`, `notIn`, `globalIn` and the rest of that family), and the object a `dictGet*` or `joinGet` names. Each must
be named with its database: ClickHouse writes the definitions it stores that way, and it would resolve a name
without one against the restore's session, not the object's database. A dictionary's local source with
`TABLE` and no `DB` is the exception: ClickHouse reads it from the dictionary's own database.

Everything else is **left out**, listed in the check with its reason, and not created:

- other table engines (Kafka, S3, URL, MySQL, PostgreSQL, Distributed, Merge, Buffer, Join, Set, KeeperMap, …),
  and `GraphiteMergeTree`, which needs the `graphite_rollup` configuration on the target;
- a table on another disk or storage policy, or with a disk defined in its settings: it can store outside the
  server;
- a column with an `AES_128_GCM_SIV` or `AES_256_GCM_SIV` codec, which needs the source's encryption keys;
- a materialized view without `TO` whose inner table is `Replicated*` (it would keep the backup's Keeper path), a
  refreshable materialized view, live and window views;
- a definition that reads a table function or calls a function that reads outside the server (`url`, `s3`,
  `file`, `remote`, `mysql`, `executable`, …), and a column default or TTL that holds a query;
- an object that reads one that is left out, or one in a database you did not select;
- an object that names a table without its database (*it reads events without naming its database*);
- an object that calls `encrypt`, `decrypt`, `tryDecrypt`, `aes_encrypt_mysql` or `aes_decrypt_mysql` with
  anything but a literal or a column name from the second argument on (a function call, a subquery, an
  expression, a table name): ClickHouse hides those arguments on the target, so Olympos cannot check them after
  the restore (*it calls decrypt with an argument that is not a literal or a column …*). Pass the key, the IV and
  the value as literals or columns;
- anything Olympos cannot read with certainty.

A mistake in these rules can only leave something out, never let something in. That is also why `x IN f(…)` is
left out as a table function for any `f` other than `tuple` and `array`, `range(10)` included. Re-create what
was left out from your schema after the restore. You select databases, not objects: a left-out object cannot be
selected.

![The restore dialog of a native backup: the check verified the manifests, and the URL table is left out](images/clickhouse-native-03-restore.png)

**Definers.** A view or materialized view defined with `DEFINER = <user> SQL SECURITY DEFINER` is restored
as it was, and `RESTORE` does not need that user on the target. Until a user of that name exists there,
reading the view fails with `UNKNOWN_USER`, and so does every `INSERT` into the table a materialized view of
that kind reads from. Create the user on the target (with `SELECT` on what the view reads and, for a
materialized view, `INSERT` on its `TO` table), or re-create the view with `SQL SECURITY INVOKER` or another
definer. A view without `DEFINER` needs nothing.

**Two forms: as in the backup, or next to the source.** The request says how the restore lays out what it
restores (*How the restore lays it out* in the dialog, `native_form` in the API;
[design](design/clickhouse-replicated-databases.md)):

- **As in the backup** (the default) rebuilds the system the backup was taken from: every database and object
  comes back as the backup has it. A `Replicated` database is `Replicated` again, on its own Keeper path, and a
  Replicated table is on its own path. This is the restore after a disaster, onto a new server or cluster, and
  what a [restore test](#restore-tests) does. Because the restore uses the backup's Keeper paths, it is allowed
  only where no live system uses them:
  - every selected database must be new on the target: the restore creates it;
  - no Keeper path the restore will use may exist on the target's Keeper: each `Replicated` database's, and each
    Replicated table's that names one, expanded with the target's own macros. A table whose path holds `{uuid}`,
    and the tables of a `Replicated` database whose engine names no path, get a new path: `RESTORE` gives each
    table and database a new UUID, which the restore checks after it ran;
  - no path may lie inside the Keeper node of a live replicated table or database on the target (a path such as
    `/clickhouse/tables/live/replicas/x`): there the restored object would be one more replica of that table or
    database;
  - no path may be on an auxiliary Keeper (`<name>:/path`), every macro a path uses must exist on the target, and
    a path that names `{database}`, `{table}` or `{uuid}` is refused on a target that defines a macro of that name
    (ClickHouse would put that macro there instead).

  The check looks with the request's credential, which needs `SELECT` on `system.zookeeper`, and the restore
  looks again right before its `RESTORE` (and before each later `RESTORE` when it runs several, for that one's
  databases and paths). A path it finds is named: *the Keeper path of database prod,
  "/clickhouse/databases/prod", exists on the target's Keeper: the target shares it with a system that uses this
  path …*, or *… is inside "/clickhouse/tables/live", the Keeper node of a replicated table or database on the
  target's Keeper …*. On such a target, restore next to the source, or onto a target with its own Keeper. A target
  that shared the source's Keeper would otherwise join the source's replica sets and copy its data.
- **Next to the source** is for a target that shares a Keeper with the live source, for example to take data
  back beside it. Every database is created as `Atomic` (an existing empty `Atomic` one is used); a `Replicated`
  database of the backup is restored into an `Atomic` one, and the request says so. When the backup has a
  `Replicated` database, a selected database that exists on the target with another engine (`Ordinary`, `Memory`,
  …) is refused before anything is written. Every Replicated table is
  created by Olympos on a Keeper path of its own (step 3 below), so nothing is shared with the source.

The rest of the cluster after a rebuild: the restore rebuilds one server. Each other server of the new cluster
creates the `Replicated` database with the same `ENGINE = Replicated(…)` statement (`SHOW CREATE DATABASE` on the
restored server shows it), and the database gives it the tables, whose data then replicates.

A selected database whose engine in the backup is neither `Atomic` nor `Replicated` (`Lazy`, …), or whose
`Replicated` definition holds more than its path, shard and replica, is refused at the check, with the reason:
leave it out of the selection.

**The checker approves the list.** The request records the databases and every object it leaves out, with the
reason, and the request page shows the list to the checker. When the restore starts, the server checks the chain
again; if it would now leave out anything else, or give another reason (an upgrade of Olympos may reword one),
the request fails before the target is touched (*the backup or Olympos's restore rules changed since the
request was approved: …*): open a new request.

![The request page shows the checker what the restore leaves out](images/clickhouse-native-04-approval.png)

**What the server does**, after the steps every restore takes ([above](#what-the-server-does)):

1. It opens a read-only ingest session over the chain, with its own short-lived credential (it counts against
   `ingest.maxRuns` and ends with the restore). The session serves only what the `RESTORE` reads: the `.backup`
   file of every run, the definitions of the selected databases, and the definitions and data of the objects it
   creates. The target holds the credential while the restore runs, so it can read nothing else of the backup:
   not a database you did not select, not the definition or data of an object left out (a request for one is
   refused, `403`). A file whose bytes are those of a file the restore reads is served, whatever its name:
   ClickHouse reads a file of a backup by its size and checksum. The `.backup` files list every file of the
   backup with its size, so the target learns the names of what it does not restore, not their contents.
2. Next to the source, it creates the selected databases (`ENGINE = Atomic`), or uses an existing empty one. As
   in the backup, it checks the Keeper paths again and creates an empty session database of its own
   (`_olympos_restore_<request id>`, dropped when the restore ends); `RESTORE` creates the databases.
3. Next to the source, it creates every allowed Replicated table itself, from the backup's own `CREATE TABLE`,
   with only the engine's Keeper path and replica changed to `/olympos-restore/<request id>/<db>/<table>` and
   `{replica}` (put in front of the engine's own arguments for a table of a `Replicated` database whose engine
   names none) and the backup's `UUID` removed, so the table shares nothing in Keeper with the source. A table
   whose path and replica cannot be found exactly in its definition is left out at the check. As in the backup,
   `RESTORE` creates every table as the backup has it.
4. It runs `RESTORE DATABASE … EXCEPT TABLES <what is left out> FROM S3('<ingest.url>/olympos/<run id>/', …)`,
   in the first restored database (the default database of its session, which held nothing before the restore).
   ClickHouse reads the backup through the endpoint, which serves only the objects the verified manifests list,
   whole, and checks each one's SHA-256 while it streams; an object that does not match is cut off, and the
   request fails naming it, with the databases of steps 2 and 3 left in place. ClickHouse's server-side copy for S3 disks is off (`allow_s3_native_copy = 0`), so
   nothing is copied past that check.
5. When the `RESTORE` is done, the restored databases must hold exactly the allowed objects (and the inner tables
   of the allowed materialized views), each as it was approved, and every allowed table the backup's row count.
   Anything else fails the request, named. *As it was approved* means that the object's engine and definition on
   the target (`system.tables`) are the definition the check allowed, and that the allowlist allows that
   definition again; an inner table must be one the allowlist allows, on its view's engine.
6. An object the `RESTORE` created other than approved, or created although it was left out, is **dropped**
   (`DROP … SYNC`), and the request fails naming it (*… is not what was approved (…); it was dropped*). The
   restored databases held nothing before the restore, so that object is the restore's own, and what it is was
   never approved: it could read the target's other tables or reach outside it. This is checked after a
   `RESTORE` that fails or is ended too. An object in those databases that the restore was not to create at all
   is someone else's: it is named, never dropped. A drop that fails is named with the statement to run. Do not
   create objects in a database that is being restored: one created there under the name of an object of the
   backup while the restore runs is taken for the restore's own, and may be dropped. An honest object that calls
   `encrypt` or `decrypt` with literals and columns is restored as approved, although ClickHouse hides its key
   arguments (`'[HIDDEN]'`).

**Errors.** ClickHouse's error message can quote the backup's DDL, which can hold a password (a dictionary's
source, for example), so the result keeps only its code, its name and the start of its first line. The whole
message stays on the target: `SELECT error FROM system.backups WHERE id = '<request id>'`. When the server
cannot end a `RESTORE` it started, the error names the `KILL QUERY` to run.

**Limits.** A chain of at most 32 runs, with at most 8 Mi objects and 1 GiB of object names between them: the
server keeps one entry per object for as long as the `RESTORE` runs. A larger chain is refused at the check.

**After a disaster, Olympos first.** A native restore needs a running Olympos server with `ingest.url` set and
the manifest key in Key Vault: ClickHouse reads the backup through the server's endpoint, and the server verifies
the manifests with that key. There are no commands to restore a native backup by hand. When Olympos itself is
gone, bring it back first, from its own backup (`olympos-self`, [restore-olympos.md](restore-olympos.md)), and then
restore ClickHouse.

**When the server stops during a restore.**

- A server that shuts down cleanly sends `KILL QUERY` for the `RESTORE` (through the agent tunnel, while it is
  still up) and records the request as failed (*interrupted: server stopped during the restore …*).
- A server that crashes or is killed sends no `KILL`. The restore's credential lived only in its memory. While
  no server runs, the target's reads fail to connect and its `RESTORE` retries them; once a server runs again
  they are refused (`403`) and the `RESTORE` fails. To end it at once, run
  `KILL QUERY WHERE query_id = 'olympos-restore-<request id>' SYNC` on the target. The request stays
  *running* until a server finds it without progress for 5 minutes and marks it failed (*interrupted: the server
  running the restore stopped …*); the databases it created are listed and stay on the target.
- Either way, the databases created are left in place. To clean up, drop them (`DROP DATABASE <db> SYNC`, which
  also removes their Replicated tables' Keeper data), then remove what is left under the request's Keeper path
  with `clickhouse-keeper-client` on the target: `rmr '/olympos-restore/<request id>'`. Do not remove the path
  of a restore whose tables you keep.

**When the target does not reach the endpoint, or is lost.** A `RESTORE` whose target sends no request to the
endpoint within 5 minutes of the statement is ended with `KILL QUERY`, and the request fails with *no request
from the target reached the ingest endpoint …*: check the target's egress and its trust of the endpoint's
certificate, as for a backup ([ClickHouse backups](clickhouse-backups.md#when-a-native-run-fails)). A target
that restarts or stops answering during the restore fails the request with *the native restore may still be
running on the target …* and the `KILL QUERY` that ends it, if it still runs.


### What a Vault or OpenBao restore does

A Vault restore loads the backup's raft snapshot with `snapshot-force`. It is **all or nothing**: there is no
database selection, and it replaces all of the target's data.

- **The target** must be a new Vault or OpenBao with raft storage that is **not configured in Olympos**,
  initialized, unsealed, and the **active node** (point the target at a Service that selects only the active
  pod; a standby would redirect the upload).
- **The token** is a token of the new Vault. It needs the `default` policy (Olympos reads its capabilities
  with `sys/capabilities-self`) plus **both `update` and `sudo`** on `sys/storage/raft/snapshot-force`, or it
  is the new Vault's root token:

  ```hcl
  path "sys/storage/raft/snapshot-force" { capabilities = ["update", "sudo"] }
  ```

  It is sealed until the request ends, then wiped.
- **After the restore the target holds the source's data, encrypted with the source's keys.** Right after
  `snapshot-force` it may still report unsealed; a Vault with Shamir keys seals itself shortly after (or at
  its next restart), and the result notes which state it saw. Unseal it with
  the **source** Vault's unseal keys (or let the source's auto-unseal do it, with access to the same seal
  key); its own unseal keys no longer apply. Its root token, policies, auth methods and secrets are now the
  source's, and the token given for the request most likely stops working. The result says so:

  ```bash
  vault operator unseal      # with the SOURCE's unseal keys, as often as its threshold requires
  vault status               # Sealed: false
  ```

![A Vault restore: unseal with the source's keys](images/restore-05-vault-result.png)

### Events, audit and API

- Events (none is opt-in; nothing is routed until you route it): `restore.requested`, `restore.approved`,
  `restore.rejected`, `restore.started`, `restore.succeeded`, `restore.failed` and `restore.break_glass`
  ([Findings and events](findings-and-events.md#events-and-notifications)). Route at least
  `restore.failed` and `restore.break_glass`. An upgrade routes these two to every channel that gets
  `backup.failed`.
- **Who sees a request:** people with `read` on the **backup's** cluster. Its audit rows and events are
  recorded on that cluster too, because they name the backup's run and databases; `read` on the target's
  cluster alone shows nothing.
- API: `POST /api/v1/restores/check` (the dialog's check, nothing stored), `POST /api/v1/restores` (open;
  `break_glass: true`), `GET /api/v1/restores`, `GET /api/v1/restores/{id}`, and
  `POST /api/v1/restores/{id}/approve`, `/reject`, `/cancel` ([REST API](openapi.yaml)). Credentials and
  tokens are write-only.
- Olympos' own database (`olympos-self`) is not restored from the UI: see
  [Restoring Olympos](restore-olympos.md).

## Restore tests

A **restore test** restores a backup job's latest backup into a throwaway server on a
[restore runner](install-runner.md), checks what was restored, and has the server and its data removed. It runs
on the job's schedule or on demand, so a backup that no longer restores is found on a quiet day, not during an
outage. Tests are for PostgreSQL and ClickHouse jobs (logical and native), not for `olympos-self`. A test is no
restore request: it needs no checker, writes to no target of yours, and sends no `restore.*` event.

Tests are turned on in the backup job's *Test restores* section, shown in the *Restore test* column of
*Backups › Jobs*, and read in each job's test history, where every test opens its result. Each part below says
the API too ([REST API](openapi.yaml)).

### Before you start

- **A restore runner.** An admin adds one ([Installing a restore runner](install-runner.md)). It must be online,
  with its disk quota and user namespaces working (*Settings › Restore runners*, or `quota_ok` and
  `docker_userns` in `GET /api/v1/restore-runners`). Without one, every test fails as *did not start*; the
  *Test restores* section of a job that has a backup says so.
- **An image for the backup's version line.** The test runs a server of the version line that took the backup
  (the manifest's `server_version`): PostgreSQL 16 and 17, ClickHouse 24.8 and 25.8 have Olympos images; an admin
  can approve others ([Images](install-runner.md#7-images)). A line with no image fails the test with
  *\<engine\> \<line\> has no approved image (Settings › Restore runners)*, for example *PostgreSQL 15 has no
  approved image …*.

  A PostgreSQL backup's line is also that of the `pg_dump` that wrote it, when that is newer. Olympos dumps with
  the closest `pg_dump` it has at or above the server's major (the manifest's `tool_version`), and a dump restores
  only into its `pg_dump`'s major or newer. Where Olympos has `pg_dump` 16 and 17 but not 15, a backup of
  PostgreSQL 15 is a `pg_dump` 16 dump: its test runs PostgreSQL 16, whatever is approved for 15, and its notes say
  *Tested on PostgreSQL 16: pg_dump 16 wrote this backup of PostgreSQL 15 …*. That backup also restores only into
  PostgreSQL 16 or newer. For backups that restore into PostgreSQL 15, install its `pg_dump` where Olympos runs
  ([packages](install-systemd.md#2-olympos-own-database-local-postgresql); the container image has 13–17); the
  next backup uses it, and its test runs 15.
- **Native ClickHouse jobs** also need the ingest endpoint (`ingest.url`) and `ingest.host` and `ingest.port` in
  the runner's `runner.yaml`: the test server reads the backup from the endpoint through the runner.
- **Roles.** Turning tests on, changing them and *Run test now* need `operate` on the job's cluster, like any
  edit of the job; without it, *Run test now* is not shown. Seeing the tests and their results needs `read`
  there.

### Turn tests on

In the backup wizard, for a new job or with *Edit* on *Backups › Jobs*, the step *Destination & schedule* has a
**Test restores** section under the schedule and the retention. It is there for PostgreSQL and ClickHouse jobs,
not for Vault, OpenBao or `olympos-self`. Tick **Test restores of this job**, then:

- **Schedule:** *Weekly, Sunday 04:00* (the default), *Daily 04:00*, or *Custom* with a cron. A test runs at most
  once a day; a cron that runs more often is refused when you save.
- **Time zone:** the job's when you edit a job, your browser's for a new one.
- **Maximum duration:** 30 minutes to 24 hours, 6 hours by default. A test that takes longer is stopped and fails.
- **Databases:** *All of the backup's databases*, or *Only these*, where you type names or add the job's own
  databases with one click. Leave out a large database to keep a test short; its backup is then not proven.
- **Image:** a choice only when an admin approved more than one image for the backup's version line, or the job
  is pinned to one. The default comes first. An image the line no longer approves stays listed, marked *not
  approved for this line*, until you pick another: such a test would fail with *\<image\> is not approved for
  \<engine\> \<line\>*. Otherwise
  the section says the test runs the default image of the line. The line is that of the job's latest backup,
  as its latest test found it, else the version Olympos detected on the target: a job never tested on a target
  whose version was never detected offers no choice until its first test.
- **Restore as a superuser** (PostgreSQL only): see below.

When you edit a job that has a backup, the section also says whether the latest backup fits on a restore runner
and how much disk a test needs, or why it does not fit (for example no runner, or none with enough disk). A new
job is checked after its first backup. The review step shows the option on a *Restore tests* line (*Off* when it
is off). Unticking the box turns tests off.

![The Test restores section of a PostgreSQL job: weekly on Sunday at 04:00, all of the backup's databases, the default image, as the test user, and the latest backup fits on a restore runner with the disk a test needs](images/restore-tests-01-section.png)

Through the API, send `restore_test` with the job (`PATCH /api/v1/backup/jobs/{id}`, or
`POST /api/v1/backup/jobs` when you create it). Omitted fields take their defaults:

```json
{"restore_test": {"cron": "0 4 * * 0", "timezone": "Europe/Amsterdam", "databases": [], "max_duration_seconds": 21600}}
```

| Field | Default | Rule |
|---|---|---|
| `cron`, `timezone` | `0 4 * * 0` (Sunday 04:00), the job's time zone | At most once a day on the zone's wall clock. |
| `databases` | `[]`: every database of the backup | At most 1000 names. A name the tested backup does not hold fails the test. |
| `max_duration_seconds` | `21600` (6 hours) | 1800 to 86400. A native ClickHouse job is also capped at `ingest.maxRunDuration`. |
| `image` | `null`: the line's Olympos image (else the oldest image an admin approved for it) | An approved image by digest (`repo@sha256:…`). A test whose image is no longer approved fails with *\<image\> is not approved for \<engine\> \<line\>*. |
| `as_superuser` | `false` | PostgreSQL only; see below. |

`"restore_test": null` turns tests off and cancels a queued test; a running one finishes, with its cleanup.
Turning tests on, or changing their cron or time zone, starts their schedule from now: there is no catch-up.
Every change is in the activity log (`backup.job.updated`, with `restore_test` in `changed`).

**PostgreSQL tests restore as a test user without superuser** by default: Olympos creates `olympos_test` (with
`CREATEDB`) on the throwaway server and restores with `--no-owner --no-privileges`, without roles. That tests the
data and the schema, and the dump's code runs without superuser. It also leaves out publications and subscriptions
(`--no-publications --no-subscriptions`): a `FOR ALL TABLES` publication, as change data capture tools create,
needs a superuser and would fail a backup that is fine. A restore that fails on anything else only a superuser may
do says to turn on `as_superuser`. With `as_superuser: true` the test restores as the server's superuser, which
also restores and tests roles, owners, privileges and publications, but runs as superuser any code the dump's
functions call. The server has no network, but that code runs. It also restores the roles **with their password
hashes**, when the backup has them (its credential could read them): the SCRAM or md5 hashes of the production
roles then pass through the runner into the test server. An md5 hash works as a password against a server that
still accepts md5 authentication ([Security model](security-model.md#restore-runners-production-data-on-a-vm-with-docker)).

### Run test now

**Run test now** queues a test at once. It sits next to *Run now* on *Backups › Jobs*, for a job with tests on,
and in the header of the job's test history. It is disabled, and its tooltip says why, while a test of the job is
queued or running and while the job is paused or disabled (its test would not run). When the test cannot be
queued, the message says why.

![Backups › Jobs: the Restore test column with two passed tests and a failed one that says why, and Run test now next to Run now](images/restore-tests-02-jobs.png)

Through the API, `POST /api/v1/backup/jobs/{id}/restore-test/run` answers `202` with the run (activity
`restore_test.run_now`), and `409` when:

- tests are off for the job;
- a test of the job is already queued, starting or running;
- the job has no backup to test (nothing is recorded and no event is sent, so repeated clicks page nobody);
- the job is disabled or paused, or its cluster was revoked (*a restore test of this job would not run: …*, with
  why).

A deleted job is not found (`404`).

`GET /api/v1/backup/jobs/{id}/restore-test/fit` says whether the latest backup fits on a runner (`fits`,
`estimate_bytes`, `reason`), without naming runners. It is a hint from what the runners last reported. `hint` is set when the
backup fits but may need more than the largest runner has; the job form shows it as *The latest backup may not fit: …
The test runs anyway.*
`GET /api/v1/backup/jobs/{id}/restore-test/images` lists the images a test of the job may run for the backup's
version line (`line`), the default first; the wizard's image choice reads it.

### What a test does

1. **It is queued** by the scheduler at the cron's time, or by *Run test now*. It picks the job's latest run,
   succeeded or partial, that has a succeeded copy (a repair's copy included), as the run's restore guide picks
   it. A dry run never counts. It works out the disk the test needs
   ([below](#how-much-disk-a-test-needs)).
2. **It waits for room.** Restore requests come first: a test takes one of the server's two restore slots, and
   only while both are free. A native test also needs two free ingest sessions and the native check slot. It
   needs a runner connected to the same Olympos server, with no pending cleanup, fewer than
   `restoreTests.perRunner` tests (default 1), and room for the disk the test is expected to need. Of those runners, the test
   goes to the one with the fewest tests running, then to the one that got a test least recently (each Olympos server
   keeps its own turn); the free disk a runner reports only rules it out, so it cannot draw a test that another
   runner could hold. When no runner has that room, one with less can take the test
   ([below](#how-much-disk-a-test-needs)). A test still queued after `restoreTests.startWindow` (default 2
   hours) fails with *did not start* and the reason.
3. **The runner starts a server** of the backup's engine and version line (for PostgreSQL, the newer of the server's
   major and its `pg_dump`'s), with no network. The server gets the
   disk the runner can give, not the estimate: its free disk less a reserve (a tenth of it, at least 5 GiB), within
   `cap_disk_bytes`, and never less than the test needs; half the runner's memory, at most 8 GiB and within
   `cap_memory_bytes`; half its CPUs. Nothing is divided for a second test: the server runs one
   test at a time (step 2), whatever `restoreTests.perRunner` says. It must be ready within 5 minutes.
4. **Olympos restores the copy into it** with the code a restore request uses. A logical copy is verified first
   (its SHA-256 and its manifest). A native ClickHouse test restores **as in the backup**, as a disaster recovery
   would ([two forms](#a-native-backup)): `Replicated` databases and tables come back `Replicated`, on the test
   server's own Keeper. It creates the tables, stops merges, then restores the data, so that tables of merging
   engines (Replacing, Collapsing, …) are counted before any merge.
5. **Olympos checks what was restored:**
   - ClickHouse: every table's rows against the backup's manifest. A table whose rows differ fails the test.
   - PostgreSQL: every table of the dump's table of contents is on the server, and every table, partitioned table
     and materialized view is counted with `count(*)`. A table that is missing or cannot be read fails the test.
     Foreign tables and materialized views that were not populated are listed as not read; a table whose
     row-level security applies to the role that counted it is marked, as its count may leave rows out. A
     database of which no table could be read fails the test (*nothing in … could be tested*, see
     [Results](#results)).
   - What a restore leaves out (the views of a logical ClickHouse backup, objects outside the native allowlist) is
     listed and does not fail the test. A test whose restore left out every table fails.
6. **The runner removes the server and its data**, and confirms it within 10 minutes.

A test that runs longer than `max_duration_seconds` is stopped and fails (*took longer than 6h0m0s*), and so does
a test whose checks did not get to every table in that time. A test whose runner goes away fails with
*interrupted: the runner went away*; one whose Olympos server stopped fails with *interrupted*, by that server or,
after 5 minutes without a heartbeat, by another. A test whose server stops under it fails with what the runner
found when it stopped, and the restore's own error is then in `result.notes`:

- its volume at its disk quota: *The test server ran out of disk: …* ([Results](#results));
- the kernel killed it for memory: *The test server ran out of memory: it had 2.0 GiB, half the runner's memory
  (at most 8 GiB, within cap_memory_bytes).* Give the runner more memory, or raise its `cap_memory_bytes`;
- else *the test server stopped: its container exited (container_exited)*, or what else the runner said.

A server that stops while it starts fails the test with the same two sentences for disk and memory; any other code
then reads *the runner could not start the test server: \<code\>*.

### How much disk a test needs

A backup records what each of its databases held on disk (*Database size* in the run's details). A test uses the size of
the databases it restores: all of them, or those the job's option names. An incremental counts its own run's size.

![A backup run's details with its database size](images/backup-run-database-size.png)

| Backup | Expected | Least |
|---|---|---|
| PostgreSQL | the databases' size + 2 GiB, for WAL and sort files | the smaller of *expected* and the copy's size × 4 |
| ClickHouse, logical | the size × 2, because merges keep the old parts for a while | the size |
| ClickHouse, native | the size | the size |
| The size was not recorded | the copy's size × 4 (PostgreSQL), × 3 (ClickHouse, logical) or × 1.5 (ClickHouse, native; for an incremental, its whole chain) | the same |

Both get 10% more, and are at least 1 GiB. They decide **where** a test runs, not how much disk its server gets, which is
all the runner can give (step 3 above). A runner has *room* for its free disk less 1 GiB, which it keeps for itself,
within `cap_disk_bytes` and less the disk of its running tests:

- A runner with room for *expected* comes first, and the test gets at least that much, from the reserve too when the disk
  is short.
- When no connected runner could hold *expected*, even with no other test on it, the roomiest with room for *least* takes
  the test. It can fail with a full disk.
- When one could but is busy, the test waits for it for half of `restoreTests.startWindow` (1 hour by default), then takes a
  runner with room for *least*.
- With no room for *least* the test waits, and fails as *did not start* after `restoreTests.startWindow`.

A PostgreSQL database holds more on disk than its dump restores when it is bloated: old row versions take space, and a
dump leaves them out. That is why a runner smaller than the database still takes its test.

After an upgrade from v0.11 or older, a job's tests use the size from its next backup on.

### Results

**The *Restore test* column** of *Backups › Jobs* shows each job's latest test:

- its badge, under which a failed, missed or partly tested test says why in one line, and any other test when it
  ran and the age of the backup it tested (*backup 26 h old*; a test that never started has none). A long line is
  cut; hover it for the whole line;
- *Cleanup pending* next to it while the data of a test of the job, this one or an older one, may still be on a
  runner (a newer test does not clear it), and *Cleanup abandoned* when the latest test's runner was revoked
  first ([Cleanup](#cleanup));
- *Not tested yet* for a job with tests on and no test so far, *Off* for a job with tests off (with a *History*
  link when it had tests before), and *Not available for Vault* or *Not available for Olympos's own backup*.

The badge opens the job's **test history** (*Backups › Restore tests · <job>*, at
`/backups/restore-tests?job=<id>`): every test of the job, newest first, with when it ran, its trigger (who ran it
by hand), its result and why, the age of the backup it tested (*—* for a test that never started), the runner and
the duration. It refreshes while a test is queued or running. Click a test to open its **result**; the address then
names the test too (`&run=<id>`), so a link to a result can be shared. Without `job`, the page lists the latest 100
tests of every job you can see.

![The test history of orders-pg: each test with its trigger, result, the age of the backup it tested, the runner and the duration](images/restore-tests-03-history.png)

| Badge | `status` | Meaning |
|---|---|---|
| *Queued* | `queued` | Waiting for a runner, a restore slot or an ingest session. |
| *Running* | `starting` | A runner is booked; its server is starting. |
| *Running* | `running` | Restoring and checking. |
| *Passed* | `succeeded` | The restore and the checks passed. |
| *Partly tested* | `succeeded` | Passed, but part of the backup could not be tested: see *partly tested* below. |
| *Failed* | `failed` | `error` says why: *no backup to test*, *… has no approved image* or *… is not approved for …* (the image), *did not start: …*, a corrupted copy, a failed restore or check, *nothing in … could be tested*, *The test server ran out of disk: …*, *The test server ran out of memory: …*, *took longer than …*, *the test server stopped: …*, *interrupted: …*. |
| *Missed* | `missed` | A scheduled test that did not run: Olympos was not scheduling at that time, a later one replaced it, or a test of the job was still running. It is not run late and sends nothing. |
| *Cancelled* | `cancelled` | A queued test that was cancelled: tests were turned off, or the job was deleted, disabled or paused, or its cluster revoked. It sends nothing. |

**A test's result** shows:

- when it ran and its badge; how long it took; the backup it tested, when that backup was taken and how old it was
  when the test started; the destination it was read from; the runner; and the image, as the engine, the server
  version and the start of its digest;
- five steps, each done, failed, skipped or still to come: *Server started*, *Backup verified*, *Restored*, *Rows
  match* (ClickHouse) or *Tables readable* (PostgreSQL), and *Server removed*. The failed step is the one the
  test records it failed in, kept when its server is removed afterwards: a damaged copy fails *Backup verified*.
  Once the restore began, its failure can show on the checks' step, with *Restored* marked as done, also when no
  database was restored. The error says what failed;
- the error, as a restore shows it, or for a partly tested test the reason, as a warning. This is the only place
  with the whole error: the events, the backups report and the server log carry its safe reason
  ([Events](#events));
- per database: whether it restored, the count of its tables (ClickHouse: restored of all objects), its size and
  how long it took, then its tables: failures first, then what was left out or not read, then the tables read,
  of which the first 10 are shown and the rest open with one click. ClickHouse tables show the rows in the
  backup and the rows restored; PostgreSQL tables show the rows counted, since a dump does not record them;
- the notes: what to do about what was not tested. A PostgreSQL test that restored as the test user says that
  roles, owners and privileges were not tested;
- what was left out, as a real restore leaves it out, and the removal: when the runner removed the server and its
  data, or that it has not confirmed it yet.

![A passed PostgreSQL test: its five steps done, the table it read with its rows, the notes on what a test as the test user leaves out, and the removal](images/restore-tests-04-result.png)

![A failed test of a PostgreSQL 15 backup that pg_dump 16 wrote: the job is pinned to an image approved for PostgreSQL 15, which is not approved for PostgreSQL 16, so no server was started and there was nothing to remove](images/restore-tests-05-failed.png)

Through the API, `GET /api/v1/restore-test-runs?job_id=<id>` lists a job's tests, newest first (`status` and
`limit` filter them), and `GET /api/v1/restore-test-runs/{id}` returns one. Each job also shows its latest test in
`last_restore_test` (`GET /api/v1/backup/jobs`).

A run also names the backup it tested and when that backup was taken (`backup_run_id`, `copy_run_id`,
`destination_name`, `backup_started_at`: the age of the backup the test proved), the runner, the image and the
server version. `result.items` has one item per database, with `table_results`: per table its `kind`,
`rows_backup` (ClickHouse), `rows_restored`, `status` (`match`, `mismatch`, `read`, `not_read`, `unreadable`,
`left_out`, `created`) and `reason`. At most 500 tables per database are listed, failures first;
`table_results_truncated` counts the rest. `result.notes` says what to do about what was not tested. A failed
test's `progress.failed_phase` is the phase it failed in: `start` (the image or the server), `verify` (the copy's
checksum), `check` (the test user and the empty server, before the restore), `restore` or `checks`;
`progress.phase` then says `remove` once the server's removal started.

**Partly tested is a success, not a failure.** A test is `succeeded` with `partly_tested: true` when part of the
backup could not be tested but at least one table of every database was read. `error` then starts with *partly
tested:* and says what:

- the restore stopped, after some tables, on an extension the image does not have (for example PostGIS on the
  official image) or a locale it does not have: approve an image that has it;
- it stopped on an extension the test user may not create without superuser: turn on `as_superuser` to test it;
- the dump's table of contents lists more relations than a restore keeps: those were not checked;
- two tables have the same name there (names are not quoted in it): those were not read.

**A database of which no table was read fails the test**, with *nothing in <database> could be tested:*, what
stopped it and what to do. A missing extension or locale usually does this: pg_restore stops at `CREATE EXTENSION`
(or the database's locale at `CREATE DATABASE`), before any table exists. A database the restore never reached,
because an earlier one stopped it, fails the same way.

Read partly tested as a pass with a warning: it counts as a last success in the metrics. `restore_test.succeeded`
is opt-in, like `backup.succeeded`: it is sent only when the job has `notify_on_success` (and a route), and then
says *passed, partly tested*, with the reason. Without it, neither a success nor a partly tested test sends an
event.

**A test whose server ran out of disk fails** with an error whose first line says so, for example:

> The test server ran out of disk: it had 90.0 GiB, what the runner could give this test (its free disk, within
> cap_disk_bytes). What it restores held 200.0 GiB when it was backed up. Give the runner a larger Docker data disk.

The second sentence is there when the backup recorded the size of its databases.

When the server stopped for lack of disk (PostgreSQL usually does: it stops when it cannot write its WAL), the
runner finds the run's volume at its quota, and the sentence is the whole error; the restore's own error, often
only *server closed the connection unexpectedly*, is in `result.notes`. When the server kept running, the
restore's own error follows on the next line (PostgreSQL's *No space left on device*, SQLSTATE 53100;
ClickHouse's *Code: 243*, `NOT_ENOUGH_SPACE`; the volume's *Disk quota exceeded*). The size is the disk the
server got ([What a test does](#what-a-test-does), step 3). It means that the restored data does not fit there, not
that the backup is damaged: a dump of data that compresses very well, such as repeated text, restores to many times
its size, and while PostgreSQL restores, its WAL and the temporary files of index builds need more: 1.3 to 1.6 GB
more for a 2.6 GB database in our lab. Give the runner a larger disk for
Docker's data root (`/var/lib/docker`), raise its `cap_disk_bytes` when it has one, or, to test part of the backup,
limit `databases` to those that fit. Up to v0.11.0 the server got only the estimate + 10%, and the error said *the
backup's size × 4 plus 10%*: such a test can pass now on the same runner. When the error names a full disk, Olympos does not add the *as_superuser* hint to it: a full disk
explains a later permission error, not the reverse.

### Cleanup

A test's `cleanup_state` is `none` until its server is started, then `done` once the runner confirms the
removal. When the removal is not confirmed (the runner went away, or could not remove everything) it is
`pending`: the data stays on the runner, `restore_test.cleanup_failed` is sent once, and **the runner takes no new
test** until it is removed. Olympos asks again every 3 minutes while the runner is connected, and the runner
removes it when it reconnects. Then the state is `done` and `restore_test.cleaned_up` is sent. When the runner is
revoked first, the state is `abandoned`, with `restore_test.cleanup_abandoned`: the restored data stays on the
VM until you [wipe or destroy it](install-runner.md#9-revoke-and-wipe-a-runner).

A pending or abandoned cleanup shows as *Cleanup pending* or *Cleanup abandoned* next to the test's badge, in the
*Restore test* column, the history and the result, whose *Removal* box says what is left. The column shows
*Cleanup pending* for the job: also when a newer test of the job is queued, running or done
(`last_restore_test.cleanup_pending`). On *Settings › Restore
runners* (admins), a runner's *Cleanup pending* lists each test whose data it still holds, by job and time, linked
to its result; *Revoke* lists them the same way before it confirms.

### Events

The events are `restore_test.succeeded` (opt-in, like `backup.succeeded`), `restore_test.failed`,
`restore_test.cleanup_failed`, `restore_test.cleanup_abandoned` and `restore_test.cleaned_up`
([Findings and events](findings-and-events.md#events-and-notifications)). The upgrade routes the three failure
events to every channel that gets `backup.failed`. `restore_test.cleaned_up` has no route: it reaches the job's own
channel when the job has one; route it to the channel that gets `restore_test.cleanup_failed` to see the
all-clear there. Each event links to the test's result in the job's history
(`/backups/restore-tests?job=<id>&run=<id>`).

The reason that `restore_test.failed` and a partly tested `restore_test.succeeded` carry is the error's **safe
reason**, as in the backups report and the server log. A test server's message can quote a row of the backup: a
value that a `COPY` could not parse, or the text that a function called by a `CHECK` constraint or an index
raised. So the safe reason keeps Olympos's own sentences as they are (*took longer than …*, *The test server ran
out of disk: …*, *nothing in shop could be tested: none of its 4 tables was read*). Of another system's error it
keeps only pg_restore's own words before the server's message, a ClickHouse client's code, and the SQLSTATE when
the error names one, never quoted text. For example, *the restore failed for shop: pg_restore: error: COPY failed
for table*. A partly tested reason is Olympos's own sentence, such as *partly tested: shop: an extension or locale
the image lacks; approve an image that has it (Settings › Restore runners)*: the extension's or locale's name is
in the result, not in the reason. An error with nothing of these is *the restore failed; the full error is in the
test's result*. The whole error stays in the test's result, which readers of the job's cluster see.

The activity log records *Run test now* (`restore_test.run_now`), every change of a job's option
(`backup.job.updated`), and every removal that failed or was abandoned (`restore_test.cleanup_failed`,
`restore_test.cleanup_abandoned`).

### Metrics

`/metrics` (port 9090) has:

| Metric | Type | Meaning |
|---|---|---|
| `olympos_restore_test_runs_total{result}` | counter | Finished tests by `result`: `succeeded`, `partly` (succeeded, partly tested), `failed`, `missed`, `cancelled`. Each server counts the tests it ended: sum it over the servers. |
| `olympos_restore_test_last_success_timestamp_seconds{job}` | gauge | When the last successful test of a job finished (Unix time; partly tested counts), by job ID. |
| `olympos_restore_runner_up{runner}` | gauge | 1 when a runner is online, 0 when it is not, by runner name. Revoked runners are not listed. |
| `olympos_restore_test_cleanup_pending` | gauge | Tests whose data a runner has not confirmed removed. |

The three gauges are read from the database every 15 seconds, so every server instance reports the same values:
aggregate them with `max` or `avg`, never `sum`. For example, to hear of a job whose last good test is older than
8 days: `time() - max by (job) (olympos_restore_test_last_success_timestamp_seconds) > 8 * 86400`.

## Restore by hand

The sections from here on are the procedures by hand: the backup format of each engine, and the commands to
download, verify and restore a copy yourself ([PostgreSQL](#postgresql), [Vault / OpenBao](#vault--openbao-raft),
[ClickHouse](#clickhouse)). A run's restore commands link to them.

The details of every successful run in *Backups* (click the run) show these commands already filled in for
that run: download from its destination, checksum, restore. Every backup blob comes with a
`{run_id}.manifest.json` written by the server (sha256, size, engine, versions, timestamps). Blob data-plane
access for humans is break-glass only (PIM, SPEC §10.3.1). Download the backup and check it before restoring:

```bash
az storage blob download --auth-mode login --account-name <account> --container-name <container> \
  --name "<prefix>/<cluster>/<namespace>/<service>/<engine>/YYYY/MM/DD/<run_id>.<ext>" --file backup.<ext>
sha256sum backup.<ext>   # must match "sha256" in <run_id>.manifest.json
```

## Backups with several copies

A job that writes to a **destination group** stores each run once in every member. Every successful copy is
a complete backup with its own manifest, so restore from whichever copy you can reach.

- **Choosing a copy.** A run's details list its *Copies* (destination, status, size, SHA-256, tier, error).
  *Restore from copy* picks the copy the commands are built from; they then download from that copy's
  destination. The default is the first successful copy in the group's member order. A destination whose
  copy failed in this run is listed as *Failed* and cannot be chosen, even when its data blob was written
  (only the manifest failed, so the copy cannot be verified).
- **The same in the API.** `GET /api/v1/backup/runs/{id}?copy=<destination id>` returns the run with the
  restore guide for that copy; `restore.copies` lists every copy it can be built from, with `selected` on
  the one in use. For `olympos-self`, use `GET /api/v1/backup/self?copy=<destination id>`. A destination
  without a successful copy of the run answers `422`.
- **Copies completed by a repair.** When a run was `partial`, a repair run writes the missing copies later:
  5 minutes after the run, or after 30 minutes or 2 hours more when the first repairs failed
  ([Findings and events](findings-and-events.md#partial-backups-and-repairs)). In the original run's
  *Restore from copy*, that destination stays *Failed*; its line says when a repair wrote a copy there and
  links to the repair run, whose details have the restore commands for it. A repaired copy is a
  **different, later dump**:
  its blob and manifest are named after the repair run (`<repair_run_id>.<ext>`,
  `<repair_run_id>.manifest.json`, in the folder of the day the repair started), and its `sha256` differs
  from the other copies. Verify it against its own manifest.
- **Which copy is which.** Each manifest names the destination it was written to and, for a group, the
  group and its members in order:

  ```json
  "destination": {"name": "lab-azurite", "kind": "azure_blob"},
  "group": {"name": "lab-copies", "members": ["lab-minio", "lab-azurite"]}
  ```

  Runs of a single-destination job have `destination` and no `group`. Manifests written before destination
  groups have neither.

The commands differ by kind: `az storage blob download` for Azure Blob, `aws s3 cp` for S3, and a plain copy
from the mounted export for NFS. The run's details fill them in for the copy you choose.

## A locked S3 backup hidden by a delete marker

On an S3 bucket with Object Lock, a backup that was re-tagged to a shorter tier (for example by a compromised
server or a stolen key) is still there until its lock ends, but the lifecycle rule of the new tier adds a
**delete marker** over it. The locked version becomes noncurrent: Olympos's restore, the run's commands and
`aws s3 cp` no longer see it, and the restore fails with *not found*. The data survives only until the
version's lock ends, so act within the backup's retention.

As the break-glass role, which may delete markers (`s3:DeleteObjectVersion`; Olympos's user may not):

1. Find the hidden versions under the run's folder (a native ClickHouse run is a folder of objects, and its
   manifest is `<run_id>.manifest.json` next to it):

   ```bash
   aws s3api list-object-versions --bucket olympos-backups --prefix "<prefix>/<cluster>/<namespace>/<service>/<engine>/YYYY/MM/DD/<run_id>" \
     --query 'DeleteMarkers[?IsLatest].[Key,VersionId]' --output text
   ```

2. Delete each **delete marker** by its version ID. That removes only the marker, not data, and makes the
   locked version current again:

   ```bash
   aws s3api delete-object --bucket olympos-backups --key "<key>" --version-id "<marker version id>"
   ```

3. Put the tier tag back on each object, so the lifecycle rules keep it for its real tier, for example
   `aws s3api put-object-tagging --bucket olympos-backups --key "<key>" --tagging 'TagSet=[{Key=olympos-tier,Value=weekly}]'`
   (a native run's objects also carry `olympos-state=complete`). The run's *Copies* show its tier.

Then restore as usual. Rotate the destination's key if the re-tag was not yours. On MinIO, `mc ls --versions`
lists the markers and `mc rm --version-id` removes one.

## PostgreSQL

### What a backup contains

`<run_id>.zip` (stored, not re-compressed — `pg_dump -Fc` output is already compressed):

| Entry | Content |
|---|---|
| `globals.sql` | `pg_dumpall --globals-only` (roles, tablespaces). Role passwords are included as hashes. |
| `<db>.dump` | `pg_dump -Fc` of one database (custom format, restore with `pg_restore`) |

The manifest records the server version and the pg_dump version used (`server_version`, `tool_version`).
Use the `pg_restore` of the new server's major version, which must be the dump's (`tool_version`) or newer.
A newer `pg_restore` can fail against an older server: `pg_restore` 17 into PostgreSQL 16 stops with
`unrecognized configuration parameter "transaction_timeout"`.

### Restore

```bash
unzip backup.zip -d restore/
# 1. Roles and tablespaces (review first: it may contain roles you do not want on the new server).
psql "host=<new-host> user=postgres dbname=postgres sslmode=verify-full" -f restore/globals.sql
# 2. Each database.
createdb -h <new-host> -U postgres orders
pg_restore -h <new-host> -U postgres -d orders --no-owner --role=<owner> -j 4 restore/orders.dump
# Inspect without restoring:
pg_restore --list restore/orders.dump | head
```

Restoring into the original server: add `--clean --if-exists` to `pg_restore`, ideally into a new database
that you then swap in by renaming. Dry-run (`olympos-tier=test`) blobs contain globals plus schema only.

## Vault / OpenBao (raft)

### What a backup contains

`<run_id>.snap`: the raw output of `GET /v1/sys/storage/raft/snapshot`, encrypted by Vault's barrier. It can
only be restored into a cluster that can be unsealed with the **same unseal/recovery keys**.

### Restore

```bash
export VAULT_ADDR=https://vault.example:8200
# Needs a token with sys/storage/raft/snapshot-force (break-glass root token, see runbooks/vault-break-glass.md).
vault operator raft snapshot restore -force backup.snap     # OpenBao: bao operator raft snapshot restore -force
vault operator unseal   # if the cluster seals after restore
vault token revoke -self
```

After a restore the Olympos AppRole and policy are those of the snapshot time. If the AppRole's secret_id was
rotated since, the vault shows *Cannot index*: choose **Configure** again on its **Connection** tab. Expect `vault-drift` findings for every version written after
the snapshot (they are now "missing"), which is correct: review and resolve them.

## ClickHouse

This section is about **logical** ClickHouse backups. A **native** backup is a directory in ClickHouse's own
backup format, `<run_id>/` with `<run_id>.manifest.json` next to it ([ClickHouse backups](clickhouse-backups.md));
it has no commands to restore by hand and is restored from the UI ([A native backup](#a-native-backup)).

### What a backup contains

A logical ClickHouse backup is a zip (`<run_id>.zip`) written front to back by the server over the native
protocol. Entries:

| Entry | Content |
|---|---|
| `schema/<db>.sql` | `CREATE DATABASE` (`SHOW CREATE DATABASE`) |
| `schema/<db>/<object>.sql` | `CREATE TABLE / VIEW / MATERIALIZED VIEW / DICTIONARY` (`SHOW CREATE ...`) |
| `data/<db>/<table>/<partition_id>.native` | rows of one partition (`all` = whole table), ClickHouse **Native** format |
| `data/<db>/<table>/<partition_id>.rowbinary` | same, **RowBinaryWithNamesAndTypes**. Used for tables with a column type the Native block codec cannot stream (for example `AggregateFunction`, `Tuple`, `Variant`/`Dynamic`/`JSON`, `LowCardinality(Nullable(...))`). The table's `fallback_reason` in the manifest says which column. |
| `data/<db>/<table>/<partition_id>.attempt<N>.native` (or `.rowbinary`) | the same partition, read again (attempt 2 to 4) after the ClickHouse server ran out of memory. The manifest's `entry` names the read that succeeded; an earlier attempt that had written data is left in the archive, incomplete, and listed in `discarded_entries`. Never restore a discarded entry. |
| `manifest.json` | written last: objects, kinds, columns, partitions, row counts, sha256 per data entry, `restore_order` |

Names in entry paths are escaped (anything outside `[A-Za-z0-9_.-]` becomes `%XX`). Always read the real
database and table names, and the entry paths, from `manifest.json`.

Useful manifest fields (`.databases[].tables[]`):

- `kind`: `table`, `dictionary`, `view`, `materialized_view`, `materialized_view_inner` (the `.inner_id.<uuid>`
  table of a materialized view without `TO`; it is created by its view, see `inner_of`), `other`.
- `has_data`, `data_format` (`Native` or `RowBinaryWithNamesAndTypes`), `data_note` (why there is no data:
  views, engines without local data such as `Distributed`, `Merge`, `Buffer`, `Kafka`, `S3`, `MySQL`, ...).
- `partitions[]`: `id`, `entry` (empty when the partition had no rows), `rows` (streamed), `rows_expected`
  (from `system.parts` at backup start, or from `count()`: see `rows_source`), `sha256` of the entry content.
  After the server ran out of memory: `attempts` (how many reads the partition took) and `discarded_entries`
  (incomplete entries of failed reads, not to be restored). Take entry names from `entry`, never from
  `unzip -l`: the verification and the script below do.
- `restore_order`: `db.object` in creation order: tables, then dictionaries, then views and materialized views.

A dry run (`"dry_run": true`) contains schema and manifest only.

Things the backup does **not** contain, by design:

- **Secrets in DDL.** `SHOW CREATE` masks credentials of external sources (dictionary `SOURCE(... PASSWORD ...)`,
  `MySQL`/`PostgreSQL`/`S3`/`URL` engines, named collections) as `'[HIDDEN]'`. Put them back before running the
  statement.
- **UUIDs.** Statements are portable (no `UUID '...'`); the original UUIDs are in the manifest for reference.
- **Users, roles, quotas, settings profiles, named collections.** Recreate them separately.
- **A point-in-time snapshot.** Each data entry is one `SELECT` (one partition, or the whole table). Writes during
  the backup can make partitions disagree by a few rows; the manifest lists them under `warnings`.

Each ClickHouse target is backed up through one service. On a sharded cluster, back up each shard (each
shard's service) separately; for replicated tables one replica per shard is enough.

### Restore, step by step

You need `unzip`, `jq` and a `clickhouse-client` matching the target server. Keep the connection settings in a
client config file rather than on the command line:

```bash
ZIP=backup.zip
CH=(clickhouse-client --config-file ./restore-client.xml)   # host, port 9440, secure, user, password
manifest() { unzip -p "$ZIP" manifest.json; }

manifest | jq '{server_version, started_at, dry_run, rows_source, warnings, totals}'
manifest | jq -r '.databases[].tables[] | [.kind, .name, .data_format // "-", .rows] | @tsv'
```

1. **Optional: verify entries** against the manifest:

   ```bash
   manifest | jq -r '.databases[].tables[].partitions[]? | select((.entry // "") != "") | [.sha256, .entry] | @tsv' |
   while IFS=$'\t' read -r sum entry; do
     [ "$(unzip -p "$ZIP" "$entry" | sha256sum | cut -d' ' -f1)" = "$sum" ] || echo "MISMATCH $entry"
   done
   ```

2. **Create the databases** (edit the statement to restore under another name or engine):

   ```bash
   unzip -p "$ZIP" schema/shop.sql | "${CH[@]}" --multiquery
   ```

3. **Create the tables** (`kind == "table"`), in `restore_order`:

   ```bash
   unzip -p "$ZIP" schema/shop/events.sql | "${CH[@]}" --multiquery
   ```

   For `Replicated*MergeTree` tables, make sure the ZooKeeper/Keeper path and replica name do not collide
   with live tables (edit the statement), create the table on every replica, and load data on **one** replica.

4. **Load the data** of each table, one entry per partition, as the manifest names them:

   ```bash
   manifest | jq -r '.databases[] | select(.name == "shop") | .tables[] | select(.name == "events")
     | .partitions[] | select((.entry // "") != "") | .entry'
   unzip -p "$ZIP" data/shop/events/202401.native   | "${CH[@]}" --query "INSERT INTO shop.events FORMAT Native"
   unzip -p "$ZIP" data/shop/agg/all.rowbinary      | "${CH[@]}" --query "INSERT INTO shop.agg FORMAT RowBinaryWithNamesAndTypes"
   ```

   Load only the partitions' `entry` files. A partition that was read again after the ClickHouse server ran
   out of memory also has an earlier, incomplete file (`discarded_entries`): it is a valid file, and loading it
   too would duplicate rows.

   The files hold the columns `SELECT *` returns; `MATERIALIZED` columns are recomputed on insert, `ALIAS`
   columns are not stored. Columns are matched by name.

5. **Create dictionaries, views and materialized views** (the remaining objects of `restore_order`). Create
   materialized views **after** loading the tables so they do not re-ingest the restored rows.

6. **Load materialized view data.** For a view without `TO` (its data is the `materialized_view_inner` table),
   insert into the view itself; this writes straight into its new inner table without running the view's query:

   ```bash
   unzip -p "$ZIP" "data/shop/.inner_id.<uuid>/all.native" | "${CH[@]}" --query "INSERT INTO shop.mv_daily FORMAT Native"
   ```

   As in step 4, take the file names from the inner table's `partitions[].entry`.

   Views with `TO db.target` need nothing extra: the target is an ordinary table restored in step 4.

7. **Check row counts** against `rows` in the manifest:

   ```bash
   "${CH[@]}" --query "SELECT count() FROM shop.events"
   ```

### Everything at once

Restores every database of the backup under its original name (the target databases must not exist). Save it
as `restore-clickhouse.sh`: the restore commands shown for each run in *Backups* call it by that name.
Review it first, in particular for `[HIDDEN]` secrets and replicated tables.

```bash
#!/usr/bin/env bash
set -euo pipefail
ZIP=${1:?backup.zip}
CH=(clickhouse-client --config-file ./restore-client.xml)
manifest() { unzip -p "$ZIP" manifest.json; }

# objects of the given kinds, in restore_order: db <TAB> name <TAB> schema entry
objects() {
  manifest | jq -r --arg kinds "$1" '
    ([.databases[] | .name as $db | .tables[] | {key: ($db + "." + .name), value: (. + {db: $db})}] | from_entries) as $t
    | .restore_order[] | $t[.] | select(.kind as $k | $kinds | split(",") | index($k))
    | [.db, .name, .schema_entry] | @tsv'
}
# data entries of the given kinds: db <TAB> insert target <TAB> format <TAB> entry
entries() {
  manifest | jq -r --arg kinds "$1" '
    .databases[] | .name as $db | .tables[] | select(.has_data) | select(.kind as $k | $kinds | split(",") | index($k))
    | . as $t | .partitions[] | select((.entry // "") != "")
    | [$db, ($t.inner_of // $t.name), $t.data_format, .entry] | @tsv'
}
q() { local s=${1//\\/\\\\}; s=${s//\`/\\\`}; printf '`%s`' "$s"; }   # quote an identifier

for e in $(manifest | jq -r '.databases[].schema_entry'); do unzip -p "$ZIP" "$e" | "${CH[@]}" --multiquery; done
objects table | while IFS=$'\t' read -r db name entry; do unzip -p "$ZIP" "$entry" | "${CH[@]}" --multiquery; done
entries table | while IFS=$'\t' read -r db table fmt entry; do
  unzip -p "$ZIP" "$entry" | "${CH[@]}" --query "INSERT INTO $(q "$db").$(q "$table") FORMAT $fmt"
done
objects dictionary,view,materialized_view,other | while IFS=$'\t' read -r db name entry; do
  unzip -p "$ZIP" "$entry" | "${CH[@]}" --multiquery
done
entries materialized_view_inner | while IFS=$'\t' read -r db table fmt entry; do
  unzip -p "$ZIP" "$entry" | "${CH[@]}" --query "INSERT INTO $(q "$db").$(q "$table") FORMAT $fmt"
done
```

Views that select from other views may need to be created in a different order than `restore_order` (which
sorts views by name); re-run the failed statements once the others exist.

To restore into **another database name**, create the new database yourself and rewrite the qualified names
(`old_db.` → `new_db.`) in the statements, including inside view and materialized view queries, then insert
into `new_db.<table>`.

### Large datasets

This logical backup (`SELECT ... FORMAT Native` per partition) is slower than ClickHouse's own `BACKUP` for
very large datasets, and a restore re-inserts every row. For ClickHouse 24.8 or later, a job can take
**native** backups instead: ClickHouse runs `BACKUP` to the Olympos server's ingest endpoint and `RESTORE`
through it, while the server stays the only writer to backup storage and ClickHouse never receives a storage
credential ([ClickHouse backups](clickhouse-backups.md)).
