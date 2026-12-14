# Restoring ClickHouse databases of the Replicated engine

Status: **proposed** (2026-12-14), for the owner's decisions below. Nothing is built yet.

## The problem

A restore test of a native ClickHouse backup failed on a real v0.7.1 installation:

> the backup cannot be restored on the test server: a native restore cannot create these databases (leave them
> out): vmetricnextdb: it has the Replicated database engine; a native restore creates Atomic databases only, and
> RESTORE refuses a database of another engine (restore it with the logical method)

This is not a fault of restore tests. Olympos restores no database of the `Replicated` engine, by either method:

- **Native** (`native_restore.go`, `atomicDatabase`): the restore creates each database as `Atomic` and then runs
  `RESTORE DATABASE`. ClickHouse compares the backup's `CREATE DATABASE` with the database it finds and refuses a
  different one, so the check refuses every selected database whose definition is not `ENGINE = Atomic`
  ([clickhouse-native.md](clickhouse-native.md), R52).
- **Logical** (`restore_shared.go`, `databaseEngineProblem`): a `Replicated` database is refused, because "its
  Keeper path could collide with the source's when Keeper is shared".
- A restore test tries every database of the backup by default, so one refused database fails the whole test.
- The native message's advice is wrong: the logical method refuses the database too.

A `Replicated` database is how many ClickHouse clusters run (DDL replicated across replicas, no `ON CLUSTER`), so a
job on such a cluster can be backed up but never restored or tested.

## Spike (2026-12-14)

Run on the lab's `native-ch` and `restore-native-ch` (ClickHouse 24.8.14, one shared embedded Keeper, `{shard}`
and `{replica}` macros), and on ClickHouse 25.8.33 (the runner image of that line) in Docker with an embedded
Keeper. Everything the spike made was removed.

A database `ENGINE = Replicated('/spike/rdb', '{shard}', '{replica}')` held:

- `implicit`: `ReplicatedMergeTree` with no arguments (both versions);
- `plain`: `MergeTree` (both);
- `summing`: `ReplicatedSummingMergeTree` with no arguments, and `mem`: `Memory` (24.8);
- `rep`: `ReplicatedReplacingMergeTree(ver)`, the engine's own argument only (25.8).

It was backed up with `BACKUP DATABASE … TO S3(…)` (24.8) or `TO Disk(…)` (25.8). Findings, the same on both
versions:

1. **The backup's table definitions have no Keeper path.** `metadata/<db>/<table>.sql` holds the text the
   table was created with: `ENGINE = ReplicatedMergeTree ORDER BY id`, `ENGINE = ReplicatedReplacingMergeTree(ver)`.
   The database fills in `/clickhouse/tables/{uuid}/{shard}` and `{replica}` when it creates the table.
   `system.tables.engine_full` and `SHOW CREATE TABLE`, which the logical backup records, show the filled-in
   form: `ReplicatedReplacingMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}', ver)`. Olympos refuses
   both forms today: no path and replica, or a path with `{uuid}` (`replicated.go`).
2. **`RESTORE` into an existing Atomic database is refused** without a setting: *The database has a different
   definition: … ENGINE = Atomic comparing to its definition in the backup: … ENGINE = Replicated(…)* (code 607).
3. **With `allow_different_database_def = 1` it works.** The database stays `Atomic`. Olympos pre-created the
   Replicated tables with its own path (`ReplicatedMergeTree('/olympos-restore/<id>/<db>/<table>', '{replica}')`,
   and `ReplicatedReplacingMergeTree('/olympos-restore/…', '{replica}', ver)`). `RESTORE` filled them with every
   row (`implicit` 1000 on both, `summing` 100 summed on 24.8, `rep` 300 on 25.8), and created and filled
   `plain` (500) and `mem` itself.
4. **Nothing joins the source.** The source database's replica list in Keeper (`/spike/rdb/replicas`) kept its
   one replica. The restored tables live under the Olympos path only.
5. Without pre-created tables, `RESTORE` (24.8) gave each Replicated table a new UUID and the server's default
   path `/clickhouse/tables/{uuid}/{shard}`, so a new path. Olympos does not rely on this: it keeps creating every
   Replicated table itself, as the native design requires ([spike §8](clickhouse-native-spike.md)).

## Proposal

**A `Replicated` database is restored as an `Atomic` database**, by both methods, into a restore target and onto
a restore test's server. Its tables keep their engines; their replication is in Olympos's Keeper path, not the
source's.

1. **The database.** A selected database whose backup definition is exactly
   `CREATE DATABASE <db> [UUID '…'] ENGINE = Replicated('<path>', '<shard>', '<replica>')` is accepted: three
   plain non-empty string literals, nothing after them. Anything else stays refused, as today. The restore
   creates it as `Atomic`, or uses an existing empty database only when that one is `Atomic`. A request and a
   test say so in their notes: *\<db\>: restored as an Atomic database (the backup's was Replicated); its tables
   are not replicated with the source's database replicas*.
2. **Native: `allow_different_database_def = 1`** is added to `RESTORE` only when a selected database is
   `Replicated` in the backup and Olympos created it, or found it empty and `Atomic`. Every other `RESTORE` keeps
   today's settings.
3. **The Replicated tables of such a database** are created by Olympos, as today, with
   `/olympos-restore/<request id>/<db>/<table>` and `{replica}`. Two forms are added to `rewriteReplicated`, for a
   table of a `Replicated` database only (an `Atomic` database never holds them, and ClickHouse refuses them there):
   - **no path and replica** (native's text): `ENGINE = ReplicatedX` or `ENGINE = ReplicatedX(<engine
     arguments>)` whose first argument is not a string literal. The path and replica are written in front of the
     engine's own arguments: `ReplicatedReplacingMergeTree('/olympos-restore/…', '{replica}', ver)`;
   - **the filled-in form** (logical's text): `ReplicatedX('<path with {uuid}>', '<replica>', …)`: the path is
     replaced as today, so its `{uuid}` is never used.

   The allowlist of engines does not change. A table whose engine cannot be read exactly stays left out, with the
   reason, as today.
4. **Logical.** `databaseEngineProblem` accepts `Replicated` (the database is created `Atomic`, the logical
   restore already writes each Replicated table's path itself) and keeps refusing the proxy engines.
5. **The messages.** The native refusal no longer points to the logical method. A database still refused says
   what to do: *leave it out, or restore its tables into an Atomic database by hand*.
6. **Restore tests** need nothing of their own: they run the same restore code, and the test server's Keeper is
   its own.

### Why not restore it as a `Replicated` database

A new `Replicated` database on the target needs a Keeper path of its own (`/olympos-restore/<id>/<db>`),
`{shard}` and `{replica}` macros on the target, and every table created through its replicated DDL queue, in which
`RESTORE` does not take part the way Olympos pre-creates tables. A user who wants replication back turns the
restored tables into a `Replicated` database by hand, as the ClickHouse documentation describes for an Atomic
one. An Atomic restore gives back the data and every table definition, which is what a restore and a test prove.

## Security model

The change touches files on the security-model list: `internal/backup/engines/clickhouse/native_restore.go`,
`replicated.go` and `restore_shared.go`. A release with it ships a release candidate first, with a focused lab
test, and passes an independent security review (`docs/development.md` › Releases).

What the review should look at:

- `allow_different_database_def` is set only for a database Olympos created as `Atomic`, or found empty and
  `Atomic`. It never lets `RESTORE` write into a database of another engine on the target.
- A table of a `Replicated` database never keeps the source's path: the implicit form gets Olympos's path, and
  the filled-in form has its path replaced. A table Olympos does not create is not `Replicated` (MergeTree,
  Log-family, Memory), so `RESTORE` cannot create one with the source's path.
- The source's database path (`/spike/rdb` above) is never written into anything Olympos runs.

## Tests and lab

- Unit: the database definition parser (the three-literal form, and refusals: an expression, a fourth argument,
  `SETTINGS`); `rewriteReplicated` with both new forms and every engine of the allowlist, and their refusals; the
  `RESTORE` settings with and without a `Replicated` database.
- Integration (24.8 and 25.8, embedded Keeper): a `Replicated` database restored natively and logically, rows
  checked, and the source's database replicas unchanged.
- Lab: `native-ch` gets a `Replicated` database next to its Atomic one. M10 restores it into
  `restore-native-ch`, and checks the rows and that Keeper holds no new replica under the source's paths. M14 tests it
  on the runner.

## Decisions for the owner

1. **Restore as `Atomic`** (above), or refuse `Replicated` databases and only fix the message.
2. **Both methods**, or native only (the installation's job is native).
3. **Release.** As v0.7.2 off `release/v0.7.x`, with a release candidate (v0.7.2-rc.1), a focused lab test and
   the independent security review; or in the next minor release with Vaults v2.
