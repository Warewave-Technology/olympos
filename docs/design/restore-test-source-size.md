# Restore tests: record the database's size when it is backed up

Status: **approved** by the owner on 2026-12-23.
Follows [restore-tests.md › Changes after v0.11.0](restore-tests.md#changes-after-v0110).

## Intent

Olympos guesses how much disk a restore test needs from the size of the backup copy: × 4 for PostgreSQL, × 3 for a
logical ClickHouse backup, × 1.5 for a native one. The guess is poor, because a copy is compressed and holds an index
only as its definition: with generated data a PostgreSQL restore needed 3 to 57 times its dump.

Since v0.11.1 a test gets all the disk its runner can give, so a poor guess no longer makes a sound backup fail on a
runner with room. The guess still decides three things, and is wrong in each:
- **Where a test runs.** A database that cannot fit is placed anyway and fails after a long restore. A ClickHouse
  backup that would fit can be refused.
- **What the job form says** (*The latest backup fits on a restore runner: a test needs about …*).
- **What is booked** on a runner while a test starts there.

The database knows its size. Olympos should read it when it takes the backup, and keep it with the run.

## What was measured

Throwaway containers, generated data, 2026-12-23. MB are decimal; *peak* is the most the whole data directory held.

| Data | Copy | Source | Restored | Peak | Peak ÷ source |
|---|---|---|---|---|---|
| PostgreSQL 16, 1.5 million rows, 4 indexes | 76 | 712 | 712 | 1593 | 2.2 |
| The same rows after two full `UPDATE`s, not vacuumed | 76 | 1807 | 712 | 1573 | 0.9 |
| PostgreSQL 16, the lab's database (rc.2) | 71 | not read | 2588 | 3840 | 1.5 of the restored size |
| ClickHouse 25.8, one 20-million-row table, inserted as a logical restore does | not taken | 988 | 988 | 1924 growth | 1.9 |
| ClickHouse 25.8, 10 million rows in 10 partitions, the same | not taken | 493 | 493 | 752 growth | 1.5 |

- **PostgreSQL:** `pg_database_size` is the restored size or more, never less in these runs. More is bloat: space that old row
  versions hold and a dump leaves out. On top of the data a restore writes 0.7 to 1.6 GB of WAL and sort files.
- **ClickHouse:** the active parts' `bytes_on_disk` is exactly the restored size. A logical restore needs up to twice
  that, because it merges the parts it inserts and keeps the old ones for 8 minutes. A native test stops merges.
- **Not measured:** databases above 3 GB. A large index needs sort files of about its own size.

## Approaches

1. **Read the size at backup time (recommended).** One cheap query per database; exact for ClickHouse, an upper bound
   for PostgreSQL. Backups taken before the upgrade have no size.
2. **Learn it from the last test.** Record what a passed test used and expect that next time. Exact, bloat included,
   but it says nothing before the first test, which is the one that fails, nor after the database grows.
3. **Better factors.** No new data, but no factor fits a range of 3 to 57.

## Design

### Reading the size

| Backup | What is read, per database | When it cannot be read |
|---|---|---|
| PostgreSQL | `pg_database_size`, before the dumps. It needs `CONNECT`, which a dump needs too | unknown |
| ClickHouse, logical | `sum(bytes_on_disk)` of the active parts of the tables in the backup, and `total_bytes` of the other tables | unknown (`system.parts` is an optional grant) |
| ClickHouse, native | the same, for the whole databases. The run already reads this sum for its byte limit; it is now read per database, and also when `ingest.maxRunBytes` is set | with `ingest.maxRunBytes`: unknown. Without it the run fails, as today |

- **Reading the size never fails a backup that works today.** An error is logged, and the size is unknown. So it is when
  the name of a database cannot be stored: `jsonb` takes no NUL, which ClickHouse allows in a name. PostgreSQL
  gets 30 seconds for it, because `pg_database_size` looks at every file of a database. ClickHouse gets no limit of its
  own: the query reads the same in-memory tables a run already reads, and a user with `readonly = 1` may not set one.
- **A materialized view is not counted.** ClickHouse gives it the bytes of its inner table, which is counted itself. The
  sum a native run read until now counted those twice, which only made its byte limit higher.
- A ClickHouse user that sees nothing of the databases gets *unknown*, not 0.
- A dry run records no size: it copies definitions only.
- No new grant is needed. *Test connection* says that without `system.parts` the size is not recorded.

### Keeping it

- **Migration 00068** adds `backup_runs.source_sizes jsonb`: `{"shop": 2588400663}`; `NULL` is unknown. It is written in the
  statement that finishes the run, so finished rows stay append-only, and no old run is changed.
- The run's manifest gets the same map as `details.source_sizes`, for people who restore without Olympos.
- The API returns `source_bytes`, the sum, on a backup run; `null` when unknown.

### Using it

*Expected* is the disk a test is thought to need, and *least* is what it certainly needs. Both get today's 10% margin and
today's minimum of 1 GiB.

| Backup | Expected | Least |
|---|---|---|
| PostgreSQL | size + 2 GiB | the smaller of *expected* and copy × 4 |
| ClickHouse, logical | size × 2 | size |
| ClickHouse, native | size | size |
| Size unknown | today's factors | the same |

- **The size is that of the databases the test restores.** Today a test of one database out of ten counts all ten.
- **An incremental counts its own run's size**, not the sum of its chain's copies.
- **Placement:** a runner with room for *expected* comes first. When no connected runner could hold *expected* even with
  nothing else on it, one with room for *least* takes the test, the roomiest first. When one could but is busy, the test
  waits for it for half of `restoreTests.startWindow`, then takes a runner with room for *least*. With no room for *least*
  the test waits, and fails as *did not start*, as today.
- **What a runner reports counts for a little more.** A runner that reports a huge disk still cannot draw a test that another
  runner has room for, but it gets the tests that no other runner has the expected room for, and more tests are such ones
  now. A busy runner counts by the quota of the test on it, since its free disk is low then. A runner on another Olympos server
  counts by its free disk.

*Least* is there because of bloat. A 200 GB PostgreSQL database may restore to 60 GB, and its test passes today on a
runner with 100 GB. Refusing it for its 200 GB would break a working test, so no PostgreSQL test that is placed today is
refused. A ClickHouse test is refused below its real size, because it could not pass.

### The v0.11.1 quota stays

A test still gets all its runner can give, not *expected*. The size is read before the dump, and WAL, sort files and merges
come on top, so a quota cut to *expected* could again fail a sound backup. The size decides **where** a test runs; the runner's
disk decides **how much** it gets.

### What people see

- **A backup run's details:** one line, *Database size: 2.6 GB (the backup is 71 MB)*, or *not recorded*. The runs table gets no column.
- **The job form:** *needs about …* from the real size. When only *least* fits: *The latest backup may not fit: a test
  may need 222.2 GiB of disk (its database held 200.0 GiB when it was backed up), and the largest runner can give 99.0 GiB. The
  test runs anyway.* The size it names is the runner's room; the test itself gets that less the reserve.
- **A test that ran out of disk** also says the database's size at the backup.

## Not in this change

- A smaller `max_wal_size` on the test server. It cut the peak by 330 MB here, which no longer matters with the whole
  disk.
- Showing the size when a restore is requested into a real target. It is useful, and easy once the size is recorded.
- Recording what a test used (approach 2). It can come later if bloat turns out to matter.

## Work and release

1. **Record:** the two engines, migration 00068, the manifest, the API, the run's details.
2. **Use:** the estimate, placement, the form's hint, the disk error; tests for old backups, a subset of the databases,
   an incremental, bloat, and a missing grant.
3. **Docs:** SPEC §8, §10.3 and §10.4, `spec-changes.md`, `restore.md`, `install-runner.md`, `clickhouse-backups.md`, a new
   screenshot of a run from the lab.

The runner and the agent do not change. The native part touches `internal/backup/native.go` and
`internal/backup/engines/clickhouse/native.go`, security-model paths, so the release needs a release candidate, a lab test and an independent review. After the upgrade a
job's tests use the size from its next backup on.
