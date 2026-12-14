# Rebuilding ClickHouse from a native backup, Replicated databases included

Status: **approved** by the owner on 2026-12-14, with the three decisions at the end, and **built** for v0.7.2
on `release/v0.7.x`. It was revised after the owner set the goal. One part is not built: a materialized view
whose inner table is Replicated stays left out in both forms (the allowlist's rule), so its path needs no check.

## The goal

The owner's words, in short: *we have a native backup. If the system it was taken from breaks, we rebuild it from
that backup. A restore test means the same thing: rebuild the system from the backup, in an isolated place.*

So a native restore must be able to bring the system back **as it was**, and a restore test must be a rehearsal
of exactly that.

## The problem

A restore test of a native ClickHouse backup failed on a real v0.7.1 installation:

> the backup cannot be restored on the test server: a native restore cannot create these databases (leave them
> out): vmetricnextdb: it has the Replicated database engine; a native restore creates Atomic databases only, and
> RESTORE refuses a database of another engine (restore it with the logical method)

Olympos restores no database of the `Replicated` engine, by either method:

- **Native** (`native_restore.go`, `atomicDatabase`) creates every database as `Atomic`, then runs `RESTORE`.
  ClickHouse refuses a database whose definition differs from the backup's, so the check refuses any database
  that is not `Atomic` in the backup ([clickhouse-native.md](clickhouse-native.md), R52).
- **Logical** (`restore_shared.go`, `databaseEngineProblem`) refuses it because "its Keeper path could collide
  with the source's when Keeper is shared". The native message's advice to use the logical method is wrong.
- A native backup has no commands to restore it by hand ([restore.md](../restore.md#clickhouse)).

Today a system whose data is in a `Replicated` database **cannot be rebuilt from its native backup**, through
Olympos or by hand following the docs, and its restore test always fails.

The reason for the refusal is sound. Every Replicated database and table has a Keeper path. A server whose
Keeper is shared with the live source, and that creates the same path, joins the source's replica set. Spike 4
below shows that this happens.

## Spikes (2026-12-14)

They ran on the lab's `native-ch` and `restore-native-ch` (ClickHouse 24.8.14, one shared embedded Keeper,
`{shard}` and `{replica}` macros), and on two ClickHouse 25.8.33 servers in Docker (the runner image of that line),
each with its own embedded Keeper. Everything the spikes made was removed.

1. **What the backup holds.** In a `Replicated` database, `metadata/<db>/<table>.sql` keeps the text the table was
   created with: `ENGINE = ReplicatedMergeTree ORDER BY id` and `ENGINE = ReplicatedReplacingMergeTree(ver)`, with
   no path. `SHOW CREATE TABLE`, which the logical backup records, shows the filled-in form:
   `ReplicatedReplacingMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}', ver)`. The database is
   `ENGINE = Replicated('<path>', '{shard}', '{replica}')`. Both versions.
2. **As it was, on an isolated server (25.8).** A database `prod` held:
   - `Replicated('/clickhouse/databases/prod', '{shard}', '{replica}')`;
   - `events` (`ReplicatedMergeTree`, no arguments);
   - `agg` (`ReplicatedSummingMergeTree`);
   - `plain` (`MergeTree`).

   It was backed up on one server. On a second server, empty and with its own Keeper, a plain
   `RESTORE DATABASE prod` rebuilt it as it was:
   - the database is `Replicated` with the same path;
   - the tables have the same engines, each with a **new UUID**, so their Keeper paths
     (`/clickhouse/tables/{uuid}/{shard}`) are new;
   - every row came back (1000, 100 summed, 500);
   - the database's replica list holds the new server only.
3. **Next to the source (24.8 and 25.8).** `RESTORE` into an existing `Atomic` database is refused (code 607)
   unless `allow_different_database_def = 1` is set. With that setting it works: Olympos pre-created the
   Replicated tables on its own path (`/olympos-restore/<id>/<db>/<table>`), and they received every row. `RESTORE`
   created the `MergeTree` and `Memory` tables. The source's replica sets did not change.
4. **As it was, on a shared Keeper (24.8): the danger.** `native-ch` held:
   - a `Replicated` database (`/spike_dr/db`);
   - an `Atomic` database with a `ReplicatedMergeTree('/spike_dr/tables/t', '{replica}')`.

   A plain `RESTORE` on `restore-native-ch`, which shares the Keeper, put that server into **both replica sets of the
   source**: the database's (`['01|restore-native-ch', '01|native-ch']`) and the table's. It then fetched the
   source's data and stopped with *already contains some data*. Before the `RESTORE`, a look into the target's
   Keeper (`system.zookeeper`) found both paths. Dropping the restored databases on `restore-native-ch` took it out
   of both sets again, and the source kept its rows.

## Proposal: two forms of a native restore

### A. As in the backup (rebuild)

`RESTORE` creates every selected database and object **as the backup has it**: engines, Keeper paths and all. A
`Replicated` database comes back `Replicated` on its path, and a Replicated table on its own path. Nothing is
pre-created or rewritten. This is the disaster recovery: the source is gone, or the target is a new cluster with
its own Keeper.

The form is allowed only when the restore cannot join a live replica set. The check verifies this, and so does
the restore again right before its `RESTORE`. Each refusal names the database or table, and the Keeper path where
there is one:

- **The selected databases do not exist on the target.** `RESTORE` creates them.
- **None of the Keeper paths the restore would use exist on the target's Keeper:**
  - the path of every `Replicated` database;
  - the path of every Replicated table that names one, expanded as ClickHouse does: `{database}` and `{table}` from
    the names, every other macro from the target's `system.macros`.

  A path with `{uuid}` is new on every restore: `RESTORE` gives each table a new UUID (spike 2, on 24.8 and 25.8).
  The restore checks that its tables got UUIDs other than the backup's, and fails if not. The look is
  `SELECT count() FROM system.zookeeper WHERE path = <parent> AND name = <last part>`, on the target, with the
  restore's own credential. That credential needs `SELECT` on `system.zookeeper`.
- **No path on an auxiliary Keeper** (`<zookeeper name>:/path`): the restore cannot look there.
- **Every macro a path uses exists on the target.** Otherwise `RESTORE` would fail half-way.

What a refusal tells the user: the target shares a Keeper with a system that still uses this path. Restore with
form B, or onto a target with its own Keeper.

The native allowlist and its leave-outs apply as today. A materialized view whose inner table is Replicated
stays left out in both forms (not built for form A: its inner path would need checking too).

**How the restore works does not change.** ClickHouse runs the `RESTORE` and reads the backup with S3 calls
from Olympos's ingest endpoint, with a read-only session. The endpoint serves only the objects the verified
manifests list, checks each one's SHA-256 as it streams, and `allow_s3_native_copy = 0` stays. A restore test
reads it through the runner. Only what Olympos does before and after the `RESTORE` depends on the form.

**After the `RESTORE` (form A).** Steps 5 and 6 of a native restore ([restore.md](../restore.md)) compare every
restored object with its approved definition, in `restoredMismatch` (`native_verify.go`), and drop what is not
what was approved. In form A the approved definition is the backup's own text, because nothing is rewritten:

- **Two differences are accepted, and nothing else.** ClickHouse shows a restored object
  (`system.tables.create_table_query`) with a new `UUID`. For a table of a `Replicated` database it also shows
  the engine arguments the database filled in: `'/clickhouse/tables/{uuid}/{shard}', '{replica}'` in front of the
  engine's own arguments (spike 1). The comparison accepts these two differences. The engine, the columns,
  every clause and the allowlist's verdict on the definition must be what was approved, as today.
- **The paths are read again.** The `RESTORE` used Keeper paths, and they are listed again: `system.replicas`
  for the tables, and the database's engine for a `Replicated` database. Each must be a path the check found
  absent, or a `{uuid}` path of a new UUID. A restored Replicated table with the backup's UUID fails the restore.
- **A drop is replicated DDL in a `Replicated` database.** Before it drops an object there (step 6), the restore
  checks that the database's replica list in Keeper holds this server only. Otherwise it drops nothing, fails,
  and names the database and its replicas: a drop there could reach another system.
- The row counts and the rest of step 5 stay as they are.

If the restore fails, the databases it created stay, as
every restore leaves them today ([restore.md](../restore.md)). The page says to drop them with
`DROP DATABASE <db> SYNC`, which takes the target out of its replica sets.

**The rest of the cluster.** Form A rebuilds one server. The other servers of the new cluster join the way
ClickHouse runs a `Replicated` database: each creates the database with the same `ENGINE = Replicated(…)`
statement, and the database replicates its tables to them, and those replicate their data. The docs show the
statements. The lab checks this with two servers that share a Keeper of their own.

### B. Next to the source

This is for a target that shares a Keeper with the live source, for example to take data back next to it.

- A `Replicated` database is restored as `Atomic`, with `allow_different_database_def = 1` (spike 3). The setting
  is used only for a database Olympos created, or found empty and `Atomic`.
- Every Replicated table is created by Olympos on `/olympos-restore/<request id>/<db>/<table>` with `{replica}`,
  as today. `rewriteReplicated` learns two more forms, for a table of a `Replicated` database only:
  - **no path**: the path and replica go in front of the engine's own arguments;
  - **a `{uuid}` path**: the path is replaced.
- The request and the result say so in a note: *\<db\>: restored as an Atomic database (the backup's was
  Replicated); its tables replicate under Olympos's Keeper path, not the source's*.

This is today's behaviour for `Atomic` databases. For a `Replicated` one, it is what the first draft of this page
proposed.

### Which form

- **A restore request:** the maker chooses (`form: as_in_backup | next_to_source`), and the checker sees the
  choice. The default is *as in the backup* when its check passes. When it does not, the check says why and
  suggests *next to the source*. A request opened before this change keeps today's behaviour, which is form B
  without `Replicated` databases.
- **A restore test:** always form A. The test server is empty, its Keeper is its own, and it has `{shard}` and
  `{replica}` macros (`internal/runner/templates/clickhouse/config.xml.tmpl`), so the check passes. The check
  still runs. A test then runs the same `RESTORE` a disaster recovery runs, which is the rehearsal the owner
  wants.
- **The message** of a database that is still refused no longer points to the logical method.

### The logical method

A logical restore writes every `CREATE` itself, so it can follow either form. This change gives it **form B for
`Replicated` databases**: the database is created `Atomic`, and each Replicated table on Olympos's path, the
`{uuid}` form included. A rebuild of the source's paths from a logical backup (form A) can follow later.

## Security model

The change touches files on the security-model list: `internal/backup/engines/clickhouse/native_restore.go`,
`replicated.go` and `restore_shared.go`. A release with it ships a release candidate first, with a focused lab
test, and passes an independent security review (`docs/development.md` › Releases).

Form A deliberately lets `RESTORE` use the backup's Keeper paths, which the native design ruled out. What stands
between it and a live replica set:

- the absence check, run at the check and again right before the `RESTORE`;
- the expansion of macros as ClickHouse expands them;
- the refusal of auxiliary Keepers;
- the new-UUID check.

Spike 4 shows what a gap here costs: the restored server joins the source's replica sets and receives its data,
and a destructive statement on the restored side could reach the source.

The review should cover:

- whether every path a restore can create is among those checked. Database paths, explicit table paths and
  `{uuid}` table paths are covered. Are there engines or settings whose paths are elsewhere (for example a
  `zookeeper_path` setting, or `ReplicatedMergeTree` with an expression)? Anything Olympos cannot read exactly
  makes form A refuse;
- the window between the second check and the `RESTORE`: another system would have to create the same path in
  that moment;
- that form B's `allow_different_database_def` is used only on an `Atomic` database Olympos created or found empty.

## Tests and lab

- **Unit:**
  - the database definition parser;
  - form A's comparison after the `RESTORE` (a new UUID and the filled-in default path accepted, any other
    difference refused), the paths read again, and the replica-list check before a drop;
  - the Keeper path expansion and its refusals (auxiliary Keeper, unknown macro, expression);
  - form A's checks;
  - `rewriteReplicated`'s new forms for every Replicated engine of the allowlist;
  - the `RESTORE` statement and settings of each form.
- **Integration** (24.8 and 25.8, embedded Keeper): form A onto an empty server, with rows and engines as in the
  backup; form A refused on a shared Keeper, with nothing created; form B next to the source.
- **Lab:**
  - `native-ch` gets a `Replicated` database next to its `Atomic` one;
  - M10 restores it with form B into `restore-native-ch`, and checks that form A is refused there with the path
    named;
  - M14 tests it on the runner with form A;
  - a second empty ClickHouse server with its own Keeper takes a form A restore, and a third joins its
    `Replicated` database, to check the rest of the cluster as the docs describe it.

## Decisions (the owner, 2026-12-14)

1. **The two forms**, with *as in the backup* (A) as the default for a request when its check passes, and always
   for a test.
2. **The logical method** gets form B for `Replicated` databases now, and form A later.
3. **Release:** v0.7.2 off `release/v0.7.x`, with a release candidate (v0.7.2-rc.1), the focused lab test and the
   independent security review.
