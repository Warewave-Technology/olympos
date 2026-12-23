# Restore tests: restore a job's latest backup into a throwaway server on a schedule

Status: **approved** by the owner on 2026-12-09, with the recommended answers to the three questions
(decisions 7 to 9). RT0 of issue #182. RT1 (the runner), RT2 (the tests, through the API), RT3 (the UI and
the results) and RT4 (the docs and the end-to-end test) are implemented; the release is next.
Mockups: [restore-tests.html](restore-tests.html).

**Revised on 2026-12-09.** The owner changed the direction:
- **Before:** the first version restored into a test server that the user deploys in a cluster, under a
  standing two-person approval.
- **Now:** tests run on a **restore runner**, a VM next to the Olympos server. For each test it starts a
  fresh database in Docker and removes it afterwards.

An independent review of this version against the code shaped the container isolation, the protocol, the
limits and the security section.

## Changes during implementation (RT1)

RT1 of #182 built the runner, its enrollment and its server side (not the tests). What changed from this design,
decided while building it and tested in a lab VM:

1. **The CA is delivered whole, not pinned by its hash.** The install command carries `--ca <base64 PEM>`, as
   an agent gets its CA. A SHA-256 pin would need the gateway to send its CA in the TLS chain, and a gateway
   with its own `gateway.tlsCertFile` does not. The mockup's command is updated.
2. **The disk bound is an XFS project quota on Docker's data root, not a loop-file volume.** Docker's local
   driver refuses `o=loop` (`loop: invalid argument`), so the runner cannot mount a file per run. Docker's data
   root must be on XFS mounted with `pquota`, and a run's volume is made with `--opt size=<bytes>`. Every
   volume name is unique and never reused (`olympos-test-<run id>-<16 random hex digits>`, picked by the runner
   per start: a test that goes back to the queue starts again under the same run id, maybe with a seq it had
   before; the name is recorded in the run's directory, and a name Docker already has is refused): Docker silently applies no quota to a name it has seen. The runner self-tests the quota (a 64 MiB volume, 128 MiB written, expecting a failure) in the
   background from its start, so that a reconnect never waits for it: the hello says `quota_ok` false until the
   test passed, and a capacity report carries the result when it ends and every minute. A test that could not
   finish is tried again every 15 minutes. The runner refuses a start without it (`docker_no_quota`). The same quotas bound the
   database container's writable layer (`StorageOpt size`, `limits.rootfsBytes`, 2 GiB by default), and both
   containers log through Docker's `local` driver (3 files of 10 MB); ClickHouse logs to the console only.
   `e2fsprogs` is no prerequisite; the package depends on `acl` for the run directories' ACLs.
3. **Enrollment runs as the runner's user.** `sudo -u olympos-runner olympos-runner enroll …`; the command
   refuses root, so the identity is never owned by root.
4. **A token can be re-issued.** `POST /api/v1/restore-runners/{id}/token` gives a pending runner a new install
   token (the old one stops working), because the design had no way to recover from an expired one.
5. **The runner package is opt-in** (`OLYMPOS_PACKAGE_RUNNER=1 ./scripts/package.sh`), because the release
   workflow's packages job assumed one `.deb` per architecture. Since RT1 the release workflow sets it and checks
   each package by name (#189), so releases carry the runner package from the next release on.
6. **Pids limits per engine:** 4096 for ClickHouse (it starts many threads), 512 for PostgreSQL.
7. **The admin password is enforced inside the container**: PostgreSQL with `scram-sha-256` for every
   connection, ClickHouse with its `default` user removed.
8. **One stream per runner is enforced across server instances**, through the database: a stream claims the
   runner's row and refreshes it with its traffic, and a claim that nobody refreshed for 35 seconds can be taken
   over.

**Before RT2 starts** (the restore tests themselves), these had to hold; RT1 left them open on purpose. All
three hold in RT2:

- **Install the gateway's `RunningRuns` hook.** Until then every `ReconcileList` is empty, and a runner removes
  every run it has at each list (at each connection and every 15 minutes), including the ones a test just
  started. *Held:* the hook lists the runner's starting and running tests, and the booking is committed before
  `StartServer` goes out, so a reconcile never removes a test that just started.
- **The server books runner capacity from its own estimates.** What a runner reports (free disk, memory) is
  only a hint, and a compromised runner can lie about it; placement and the caps (`cap_disk_bytes`,
  `cap_memory_bytes`) use the server's record of the runs it started. *Held:* placement subtracts the disk of
  the runner's starting and running tests (each test's estimate + 10%, at least 1 GiB) from its last reported
  free disk, within `cap_disk_bytes`; a test server's memory is at most `cap_memory_bytes`.
- **The `Ready`, `Failed` and `Removed` hooks check run ownership.** The run id comes from the runner: a hook
  acts only on a run that the server started on that runner. *Held:* each hook looks the run up by its id and
  the runner's, and ignores (and logs) a run the runner does not hold or that is no longer active.

## Changes during implementation (RT2)

RT2 of #182 built the tests behind the API: the job option, the scheduler, the shared restore limit, the claim,
the worker, the checks, the cleanup, the events and the metrics. The UI is RT3. What changed from this design,
decided while building it and tested on the lab's Linux runner:

1. ***Run test now* answers 409 when the test cannot be queued**, and records nothing: when the job has no backup
   to test, and when the job is disabled or paused or its cluster was revoked. Only a scheduled test without a backup is recorded as failed
   (*no backup to test*) and sends `restore_test.failed`, so repeated clicks page no channel. When it can be
   queued it answers 202 with the run, like the job's *Run now*.
2. **The image and the server version are chosen when the test starts, not when it is queued.** They come from
   the backup's manifest in storage, which the scheduler's transaction does not read. The disk estimate is still
   computed at queue time, from the copy sizes in the database, because placement needs it. A job without an
   image of its own gets the line's Olympos image, or else the oldest image an admin approved for the line; never
   an image that is not approved.
3. **Per-table results are a new field, `table_results`**, next to the item's `tables` count, which keeps its
   meaning; restore requests' results and the web types stay compatible. A ClickHouse restore request fills it
   too.
4. **Merges are stopped by statement, not by the server template.** A native test restores in two phases: a
   `RESTORE` of the structure only, then `SYSTEM STOP MERGES`, then the data into the existing tables. Restore
   requests still run one `RESTORE`. The lab test checks that a ReplacingMergeTree with unmerged duplicates
   counts the backup's rows.
5. **A partly tested test is `succeeded`, with the reason in `error`** and `partly_tested` set. Besides a
   missing extension or locale, it covers an extension the non-superuser test user may not create (the notes
   suggest `as_superuser`), PostgreSQL 16's wording for a missing extension, relations the dump's table of
   contents lists beyond what a restore keeps (not checked), and tables whose names are the same there (not
   read). It needs a table read in every database (item 15). Its event is `restore_test.succeeded` (*passed,
   partly tested*), opt-in like any success; there is no warning event of its own.
6. **A test server's disk is at least 1 GiB**: the estimate + 10%, or 1 GiB when that is more, and placement books
   the same value. In the lab a 10 KB dump got a 48 KB volume, on which PostgreSQL could not even initialize.
7. **Placement books disk only.** Memory is bounded per server (half the runner's, at most 8 GiB, within
   `cap_memory_bytes`) and by `restoreTests.perRunner`, not booked.
8. **A native test checks its chain and the ingest headroom before any server starts.** When the ingest sessions
   or the native check slot are taken, the test goes back to the queue without a server, and is tried again
   after the claim's poll interval, doubling up to 5 minutes.
9. **The claim also cancels a queued test whose job was disabled or paused, or whose cluster was revoked**, not
   only one whose option was turned off or whose job was deleted. A test that already started finishes.
10. **More activations are missed.** An activation that comes due while a test of the job is still active, or
    that a later one replaced, is recorded `missed` and sends nothing, as one that came due while the server was
    down. *At most once a day* is measured on the wall clock of the schedule's time zone, so a daily test stays
    daily across a change of daylight saving time.
11. **A runner that goes away is noticed at the next heartbeat** (every 30 seconds), or at once when the
    restore's connection to it breaks, not by a hook of the gateway. The test fails with *interrupted: the runner
    went away*.
12. **A pending cleanup is asked for again every 3 minutes** while its runner is connected, not only when the
    runner reconnects.
13. ***Did not start* names what kept the test waiting**: no runner connected (or the runners connected to other
    Olympos servers did not take it), every runner busy or with a cleanup pending, no room for its disk, the
    restore slots, or the ingest sessions.
14. **`restore_test.cleaned_up` has no route after the upgrade.** The migration routes only the three failure
    events; `cleaned_up` reaches the job's own channel when it has one, and otherwise a channel someone routes it
    to.
15. **A PostgreSQL database of which no table was read fails the test**, even when what stopped its restore is
    something the test server cannot test: *nothing in <database> could be tested*, with what stopped it and
    what to do. pg_restore stops at the first error, and `CREATE EXTENSION` comes before every table, so a
    missing extension used to make a test *partly tested* with nothing checked, and count as a success. A
    database the restore never reached fails the same way. Partly tested still counts as a last success.
16. **A table the checks did not read in time fails the test** as *took longer than* the maximum duration,
    decided from the table results: the check stops by the clock and by the server's statement timeout, which
    can come before the worker's own deadline. A deadline that passes after the checks all finished no longer
    fails a test that passed.
17. **A PostgreSQL test as the test user leaves out publications and subscriptions.** Backups keep them, and a
    `FOR ALL TABLES` publication (change data capture) needs a superuser, so a fine backup failed. Any other
    failure that only a superuser could have avoided says to turn on `as_superuser`. Restore requests are
    unchanged.
18. **A test server that stops under the test is named as the reason.** When a test fails after its server was
    ready, the worker looks for the runner's word that the server stopped (its container exited, usually out of
    memory), waiting up to 30 seconds when the restore's connection to it ended, and fails the test with *the
    test server stopped: …*. Before, the restore's own error blamed the backup.
19. **The tests of one runner share its half.** A test server gets half the runner's memory and CPUs divided by
    `restoreTests.perRunner`, so that two or more servers together stay within half the VM; nothing changes at
    the default of 1.

User documentation: [Installing a restore runner](../install-runner.md) and
[Restoring backups › Restore tests](../restore.md#restore-tests).

## Changes during implementation (RT3)

RT3 of #182 built the UI: the wizard's *Test restores* section, the *Restore test* column and *Run test now* on
*Backups › Jobs*, a job's test history and a test's result, the pending cleanups on *Settings › Restore runners*,
and the backups report's *Restore tests* section. What changed from this design, decided while building it:

1. **A new route lists a job's images: `GET /api/v1/backup/jobs/{id}/restore-test/images`**, with `read` on the
   job's cluster. It returns the version line and the images a test may run for it, the default first, so that
   the wizard offers a choice only when an admin approved more than one. The line comes from the database, not
   from the backup's manifest in storage, which a page should not read: the version that the latest test of the
   job's latest backup found, else the version Olympos detected on the target. A job never tested on a target
   whose version was never detected offers no choice until its first test, and a target upgraded since its last
   test shows the old line until a test runs.
2. **The test history is a page of its own**, *Backups › Restore tests* (`/backups/restore-tests?job=…&run=…`),
   not a filter of *Backups*. `run` opens a test's result in a dialog, so a result has an address. The events of
   a test link there.
3. **The backups report's Restore-tested (90 d) counts restore tests.** A database is restore-tested when a
   restore of its backups succeeded or a restore test of its job passed or was partly tested in the 90 days
   before the period's end; the *By engine* column and the untested list count the same way. The owner approved
   it with the plan. Reports are template 4; older reports render as they were. The first report after the
   upgrade works out the previous period again (a stored snapshot older than schema 4 is not used for the
   trend), so the trend compares like with like.
4. **The report's Restore tests table shows four jobs**, the worst first (failed, missed, partly tested, not
   tested yet, cancelled, passed), and counts the rest under it: with long names and reasons, more did not fit
   the PDF's one page. `report.json` keeps 25, with the total, like every list of a snapshot. The last test is
   the last one that finished before the period's end, and a failed test or a pending cleanup adds a row to
   *Needs attention*.
5. **The server writes the non-superuser note.** A PostgreSQL test that restores as the test user adds the note
   that roles, owners and privileges were not tested to its result, and the UI shows the notes as they are. The
   UI does not guess it from the job's current option, which may have changed since the test.
6. **The fit line speaks of disk, not of the backup's size**: *The latest backup fits on a restore runner: a test
   needs about 3.9 GiB of disk.* The fit route returns the disk estimate (the copy's size times the engine's
   factor), not the backup's size that the mockup showed, and the line shows the disk a test books from it, as the
   server books it and as a fit that does not fit names it: the estimate plus 10%, at least 1 GiB (a small
   backup's test says *about 1 GiB*). Without a runner the line is the route's reason
   (*no restore runner: tests fail until an admin adds one*). A new job has no backup to fit yet, so the section
   says that this is checked after the first backup, and does not say whether a runner exists.
7. **A job pinned to an image keeps a way back.** The image is a select whenever the job is pinned to one, even
   when the line has one image. An image the line no longer approves stays in the list, marked *not approved for
   this line*, until someone picks the default or another approved one, rather than being hidden behind *the
   default image* while every test fails with *\<image\> is not approved for \<engine\> \<line\>*.
8. **The schedule is chosen with buttons**, *Weekly, Sunday 04:00*, *Daily 04:00* and *Custom*, like the job's own
   schedule, not a select. The time zone is a select of its own, the job's when a job is edited.
9. **The steps of a result follow what the worker records.** After a failure the worker removes the server and
   records the removal as the last phase, so it also records the phase the test failed in, `progress.failed_phase`
   (no migration: `progress` is JSON), and the UI marks that step failed. A restore that failed after a database
   was restored shows on the checks' step, and the error says what failed; one that failed before any database is
   recorded as `restore`. Changed after the v0.7.0-rc.1 lab test: at first the UI guessed the step from whether
   the result listed restored databases, which showed a damaged copy as *Backup verified* and *Restored* failed.
   A run recorded without the field (before v0.7.0-rc.2, or failed by another server's reaper, which keeps the
   phase it stopped in) keeps that guess.

## Changes during implementation (RT4)

RT4 of #182 wrote the docs, the lab test and the screenshots, and fixed what they found. What changed from this
design, decided while building it:

1. **A test server that ran out of disk or memory is named.** The runner gives two new `ServerFailed` codes next to
   `container_exited`: `disk_full`, when less than 1 % of the run's volume's quota or 64 MiB, whichever is more, is
   left (a short-lived container of the quota self-test's image mounts it read-only, because only the runner can see
   the volume, and PostgreSQL often dies of a full disk before it can say so: it panics when it cannot write a 16 MiB
   WAL segment and removes the part it wrote, which leaves a 1 GiB volume about 98 % used), and `oom_killed`, when
   Docker says the kernel killed the database's container (not the relay's: it is Olympos's own). The disk check
   comes first. A test then fails with *The test server ran out of disk: it had 1.0 GiB, the backup's size × 4
   plus 10% (at least 1 GiB). This backup restores larger than Olympos estimates.* or *The test server ran out of
   memory: it had 2.0 GiB, half the runner's memory divided by restoreTests.perRunner (at most 8 GiB, within
   cap_memory_bytes).* The size is the disk or memory the server got, the factor the engine's estimate. When the
   restore's own error is a full disk (PostgreSQL's SQLSTATE 53100 or *No space left on device*, ClickHouse's
   `NOT_ENOUGH_SPACE`, the volume's *Disk quota exceeded*) but the server kept running, the sentence is the first line
   of the error and the restore's error follows; no *as_superuser* hint is added to a full disk. The restore's own
   error is kept in the result's notes when the runner's word replaces it.
2. **Revoking a runner writes `restore_test.cleanup_abandoned` to the activity log**, one row per abandoned
   cleanup, by the admin who revoked it, as the worker records an abandonment it finds. The event had been sent and
   the state set, but the log had no row. *Revoke and wipe* in the install guide is one bash block of `sudo`
   commands that also removes a disk check left behind; a wipe by an admin who is not `olympos-runner` failed on the
   runs' directories before.
3. **A failed image choice is recorded without its sentinel's prefix:** *PostgreSQL 15 has no approved image (Settings
   › Restore runners)*, not *no image for this version: PostgreSQL 15 has …*. The jobs table shows a failed test's
   reason cut to one line, and the prefix pushed the useful part out of it. A test as the test user no longer repeats
   the *credential is not a superuser* note of restore requests: its own note says what was not tested.
4. **The fit line shows the disk a test books**, at least 1 GiB, not the estimate (RT3 change 6 says how).
5. ***Backups › Jobs* has no *Status* column.** A paused or disabled job says so in *Next run*, where its next run
   would be; *Last run* keeps the last result. *Schedule* shows the cron, its readable form and the time zone on
   up to three lines, *Est. monthly* the transfer with its cost under it (the cost column went), and the actions sit in two
   rows, so that the table fits a laptop and every job's monthly figures show at every width. The owner approved this layout
   on 2026-12-10.
6. **The lab runs the tests on an installed runner (M14).** `TestM14RestoreTests` needs an OrbStack machine
   (`E2E_RUNNER_MACHINE`; it skips without one), outside kind, with Docker (`userns-remap`) and its data root on
   XFS with `pquota`. `test/e2e/runner.sh` installs the runner's `.deb` there, built with
   `OLYMPOS_PACKAGE_RUNNER=only ./scripts/package.sh`, and enrolls it as the install guide says. The machine reaches the
   gateway through a port-forward the test starts, as `host.orb.internal:<port>`; the runner's `runner.yaml` sets
   `serverName: olympos-gateway.olympos.svc`, so that the gateway's certificate is checked against its in-cluster name.
   The test runs restore tests of M2's PostgreSQL and ClickHouse jobs, waits for each runner's removal to be
   confirmed, and fails a job on a version line no image serves (`legacy-pg`, PostgreSQL 15, applied by the test).
   `run.sh down` and every reset wipe the runner (the install guide's *Revoke and wipe*) and purge its package. The
   cases of the disk quota, a dictionary and a revoked runner with a pending cleanup stay in the Linux end-to-end test
   of `internal/restore`, which runs on the lab's runner machine.
7. **The tour takes the screenshots and checks the UI** (`web/scripts/restore-tests-tour.mjs`), from what M14 leaves in
   the lab, and fails on a console error, an uncaught exception or a 5xx response. **The backups report's screenshot
   is opt-in** (`RESTORE_TESTS_REPORT=1`) and is not in the docs: M13's reports end on the last day rolled up
   (yesterday, UTC) and list only the tests that finished before that, so in a lab built in one day every job in the
   report's *Restore tests* section is *Not tested yet*, and a screenshot would show no test.

User documentation: [Restoring backups › Restore tests](../restore.md#restore-tests), [Installing a restore
runner](../install-runner.md) and the [e2e lab](../../test/e2e/README.md).

## Changes after v0.7.0

1. **A PostgreSQL test runs the line of the dump's `pg_dump` when that is newer than the server's** (2026-12-14).
   A PostgreSQL backup records two majors: the server's it was taken from (`server_version`) and the `pg_dump`'s
   that wrote it (`details.pg_dump_major`). Olympos dumps with the closest `pg_dump` it has at or above the
   server's, so a host without `pg_dump` 15 (a package install with the recommended clients 16 and 17) dumps
   PostgreSQL 15 with `pg_dump` 16. A dump restores only into its `pg_dump`'s major or newer: the restore refuses
   it otherwise, and so did every test of such a backup, on an image an admin had approved for 15 (*the backup
   was made by pg_dump 16; the target runs PostgreSQL 15 … nothing was written*, found on a v0.7.0
   installation). *The backup's version line* is therefore the newer of the two majors: the test of that backup
   runs PostgreSQL 16, the oldest server a restore of it accepts, and its result says so in a note, with what to
   install for backups that restore into PostgreSQL 15. The other choice, a `pg_dump` of the server's own major
   for every backup, cannot be made by Olympos: it is a package the host has or lacks, and backups already
   written keep their `pg_dump`. `restore_test_runs.line` (and `line` in the API) records the line a test ran;
   `server_version` stays the backup's server. The e2e lab's server has `pg_dump` 16 and 17 only, so its
   `legacy-pg` (PostgreSQL 15) is this case: M14 approves a PostgreSQL 15 image, checks that the test runs 16 and
   passes, then pins the job to the 15 image, which fails as *not approved for PostgreSQL 16*.

## Intent

A backup is only as good as its restore. Olympos checks a copy when it restores it (SHA-256, manifests,
CRC-32), and the restore itself compares ClickHouse row counts with the backup. But nobody knows that a
backup restores until someone opens a restore request, and that usually happens during an incident.

A **restore test** gives that proof on a schedule. On a backup job, the user turns on *Test restores*. Then:
1. A restore runner starts a fresh server of the backup's engine and version in Docker.
2. Olympos restores the job's latest backup into it, through the runner, with the restore code a real
   restore uses.
3. Olympos checks what was restored.
4. The runner removes the container and its data.

When a backup stops restoring, people learn it from a red Slack message on a quiet weekday. They do not learn
it in the middle of an outage.

## Changes after v0.11.0

1. **A test's disk quota is what its runner can give, not the estimate.** A sound PostgreSQL
   backup could fail its test with a full disk while the runner had plenty of room, and no setting raised the quota.
   No factor fits: measured on PostgreSQL 16 with generated data, a restore needed 3 to 57 times the dump's size, because a dump is
   compressed, holds an index only as its definition, and the restore writes up to about 1 GB of WAL. The estimate
   now only places the test (*needs*: the estimate + 10%, at least 1 GiB). The quota is the runner's last reported
   free disk less a reserve (a tenth, at least 5 GiB, for the containers' writable layers, image pulls and what
   changed since the report), within `cap_disk_bytes`, less the quotas of the tests on it, divided by the tests
   `restoreTests.perRunner` still lets start there; never less than the need. `restore_test_runs.disk_bytes`
   (migration 00067) records it and placement books it, so two tests are never promised the same disk. The sentence
   of a full disk says what the runner could give. A runner that lies about its free disk changes only the quota it
   enforces on itself; its report still only rules it out of placement.
2. **The free disk comes with the removal, and nothing is divided for a test that cannot run** (v0.11.1-rc.2). The
   lab test of rc.1 found a sound backup that failed at 3.4 GiB with 12 GiB free: a runner reports once a minute, the
   last report was made while the previous test's volume was full, and tests follow each other by default (every job's
   schedule is the same). A report sent right after the removal would not do: the gateway drops one that comes within
   30 seconds of the last, and the next claim could come first. So `ServerRemoved` carries the free disk, read once it
   stood still for a second (XFS gives removed space back in the background: measured on the lab, within 60 ms for a
   few large files, 1.3 seconds for 4.5 GB in very many extents, with pauses of at most 42 ms), and the server stores
   it before it records the cleanup: until then the run keeps the runner from another test. It does so in a statement
   of its own, because a transaction that holds the runner's row and waits for the run's can deadlock with the finish
   of the test, which locks them the other way round. A runner older than v0.11.1 does not say it. The
   share of the disk, the memory and the CPUs also follows the restore slots: with two, one test runs at a time, so
   `restoreTests.perRunner` above 1 no longer makes a test's server smaller, and the errors of a server out of disk or
   memory no longer name it.
3. **The size of the databases places a test, not the copy's** (after v0.11.1). A backup records what its databases held
   on disk, and a test is placed by that: [restore-test-source-size.md](restore-test-source-size.md).

## Decisions taken with the owner

1. **A restore test is an option of the backup job** (2026-12-09). Turning it on or changing it needs
   `operate` on the job's cluster, like any other edit of the job. There is no maker/checker for tests.
2. **Adding a restore runner is an admin's job** (2026-12-09), like adding a cluster. The runner is where
   production data is restored, so only admins decide where that is.
3. **The runner is a separate VM next to the Olympos server** (2026-12-09), with Docker. It is in the
   server's trust zone, not in a customer cluster.
4. **Vault/OpenBao is not in the first phase** (2026-12-09). A snapshot could be loaded into a throwaway Vault,
   but it would need the source's unseal keys to be checked.
5. **PostgreSQL and ClickHouse (logical and native)** are in the first phase (#182).
6. **What is checked** (#182):
   - ClickHouse: every restored table's rows against the backup's manifest.
   - PostgreSQL: every table of the dump exists and can be read, and its rows are reported; dumps record no
     counts.
   - Everything a restore already checks is checked too.
7. **PostgreSQL tests restore as a non-superuser test user by default** (2026-12-09): `CREATEDB`,
   `--no-owner --no-privileges`, no roles. A job may opt into *as superuser*, which also tests roles, owners
   and privileges; the risk is stated next to the switch.
8. **A restore request does not stop a running test** (2026-12-09). Tests never take the last restore slot or
   ingest session, and that is enough.
9. **Images** (2026-12-09). Admins approve images per version line, and a job picks one. A missing extension
   or locale makes a test *partly tested* (a warning), not failed.

## Why a throwaway server

The first version had to protect a server the user owns and keeps. Its review produced rules that are not
needed now:
- pinning the server's identity;
- recording every object before creating it;
- never restoring into an existing database;
- an isolated-Keeper flag;
- a standing credential with a 90-day approval.

Each test now gets a server nobody else uses, a throwaway admin password, its own Keeper and no network.
Cleanup is removing the container. It also tests what a real disaster recovery does: a restore into a new,
empty server of the same version.

What the runner adds instead is a host that runs what a backup contains. Most of this design is about
keeping that host safe from a hostile backup, and keeping tests from getting in the way of real restores.

## Goals

- **Restore runners.** *Settings › Restore runners* (admin) does the following:
  - adds a runner with a one-time install command;
  - shows each runner: status, version, Docker version, CPU, memory, free disk, the tests it runs, and its
    pending cleanups;
  - revokes and deletes runners.
- **The job option.** *Test restores* on a PostgreSQL or ClickHouse job, in the wizard and in the job's edit,
  sets:
  - the schedule (weekly by default, at most once a day);
  - the databases (all by default);
  - the maximum duration;
  - the image, when an admin has approved more than one for the backup's version line.

  *Run test now* runs a test at once.
- **A test run:**
  1. It picks the job's latest restorable copy and a runner with room for it.
  2. The runner starts a server of the same engine and version line.
  3. Olympos restores into it and checks it.
  4. The runner removes it, and the run records the result.
- **Results.**
  - Per database and per table: rows in the backup, rows restored, what was left out and why.
  - The runner and the image.
  - The removal.

  The jobs table shows each job's last test, and the backups report gets a *Restore tests* section.
- **Events**, in the Slack layout with tones: a passed test, a failed test, a failed cleanup, a runner offline.
- **Docs:**
  - `docs/install-runner.md`;
  - *Restore tests* in `docs/restore.md`;
  - the security model;
  - the events;
  - SPEC;
  - lab screenshots.

## Non-goals

- Vault/OpenBao (decision 4).
- Restoring into a server the user owns. Restore requests do that.
- Runners in customer clusters or on Kubernetes.
- Comparing PostgreSQL row counts with the source, or restored data with the live source.
- Table-level selection, partition sampling, or a point in time other than the latest backup.
- Restore tests of `olympos-self`.
- Building database images. An admin can approve their own image (with extensions or locales) by digest.

## Anti-goals (failures even if everything "works")

- A test that reports a pass for a damaged copy, a missing table or rows that differ (ClickHouse).
- Production data left on a runner without a red event and a visible "cleanup pending", including on a
  runner that was revoked.
- A restored object, or code that a backup contains, that reaches anything outside its own container: the
  runner VM, the Olympos server, its database, Key Vault, a customer cluster or the internet. The one
  exception is a native test's single ingest host and port.
- A runner that receives a storage, Vault, cluster or job credential.
- A test that delays or fails a restore request or a backup.
- One user, who is not an admin, choosing which machine production data goes to.

## Constraints

- **The server stays the only reader of backup storage.** It streams the copy through the runner's tunnel to
  the container, as it streams a restore through an agent's tunnel. A native ClickHouse restore reads from the
  server's ingest endpoint with its per-run credential, as it does today.
- **Tests restore with the restore code.** That means the engines' `Restorer`, the target inspectors, the
  verify pass, the native allowlist, and Keeper paths under `/olympos-restore/<run id>/`. A test must not
  become a second restore implementation. Where that code is tied to restore requests today, it is split, as
  listed in [What changes in the existing code](#what-changes-in-the-existing-code).
- **Tests come after restores and backups.** They never take the last free restore slot, the last free ingest
  session, or the single native check slot.
- Plain pgx, goose migrations (merged migrations are immutable), append-only audit. English in code, docs
  and UI.
- The release that ships this changes the security model: a new component that holds production data and
  runs what a backup contains, a new identity, and a new credential exception. It needs an RC, a focused lab
  test and an independent review (`docs/design/rc-rule.md`).

## Approaches considered

1. **A runner with its own gateway service that serves a throwaway target (chosen).**
   - The runner enrolls with its own identity and uses its own gRPC service on the gateway, as the probe
     does.
   - For a test, the server asks it to start a container and then tunnels to it.
   - The engines' restore code runs against that target through a dialer built for the run.
2. **The server starts the containers itself**, on its own host. That needs no new component. But it puts
   Docker (root-equivalent) and code from backups on the Olympos server, and it competes with the server for
   disk and memory. It contradicts decision 3. Rejected.
3. **The runner pulls the copy from storage and restores locally.** That makes the runner a second reader of
   backup storage, with storage credentials and its own restore code. Rejected (constraints).

## Design

### The restore runner

- **Binary and install.**
  - `olympos-runner` is a static Go binary, shipped as `.deb` and `.rpm` with a systemd unit, like the server.
  - `olympos-ansible` gets a role for it, and `docs/install-runner.md` covers a manual install.
  - It needs Docker Engine on the VM, configured with `userns-remap` (or rootless Docker): a container's root
    is then not the VM's root.
  - The runner runs as the user `olympos-runner`, which may use Docker. Docker access is root on that VM,
    which is why the VM runs nothing else.
  - **The VM's own network.** Outbound, it may reach only the Olympos gateway (`:8443`), the ingest
    endpoint (`:9444`, for native tests) and the image registry. It has no route to the Olympos database,
    Key Vault or the customer clusters.
  - The install guide gives the NSG rules. `olympos-ansible` applies them where it can, and says where it
    cannot.
  - **Disks.** The runner's data directory (`/var/lib/olympos-runner/runs`) is on a filesystem of its own, not
    the one that holds `/var/lib/docker` or the runner's state. A full disk then stops tests, not the runner.
- **Enrollment.**
  1. *Settings › Restore runners › Add runner* (admin) creates a runner row and a one-time token. The token
     lasts one hour, and its hash is stored on the runner row.
  2. The UI shows the install command, which carries the gateway address and the **SHA-256 of the server's
     CA**. The runner refuses a server whose chain does not match it.
  3. The token is read from standard input, not from the command line.
  4. The runner makes an ECDSA P-256 key in memory and enrolls (`RunnerGateway.Enroll`). It gets a client
     certificate with CN `runner/<runner id>`, valid 30 days. The key and certificate are kept in
     `/var/lib/olympos-runner/identity` (0600).
  5. **Renewal** (`RunnerGateway.RenewCert`) happens at two thirds of the certificate's life. As for the
     probe, only the **current** serial may connect, and the previous one may only retry a renewal. Unlike
     the probe, the runner renews only while no stream of it holds its claim, from any host: it closes its
     stream first (a stream's end releases its claim), renews, and connects again. Any other serial of a
     runner that is not revoked is superseded: refused, recorded and alerted.
  6. Optional: an admin sets a source CIDR per runner. A connection from elsewhere is refused and recorded.
     The UI shows each connection's peer address.
- **One stream per runner.** A second `Connect` while one is open is refused, and sends
  `restore_runner.duplicate_connection`. The first stream is not replaced: a thief with a copied certificate
  cannot take over a runner that is online, neither by connecting nor by renewing.
- **Revocation** adds the serial to the deny list and drops the stream. Revoking a runner with pending
  cleanups lists them and says that their data stays on the VM until someone wipes or destroys it. Those
  runs become *cleanup abandoned*, which sends `restore_test.cleanup_abandoned`.
- **Delete** is allowed only for a revoked runner. Runs keep the runner's name.

### `RunnerGateway` (`proto/olympos/v1/runner.proto`)

```proto
service RunnerGateway {
  rpc Enroll(RunnerEnrollRequest) returns (RunnerEnrollResponse);      // token, CSR; server-TLS only
  rpc RenewCert(RenewCertRequest) returns (RenewCertResponse);         // runner identity
  rpc Connect(stream RunnerMessage) returns (stream ServerRunnerMessage); // runner identity, one per runner
  rpc Tunnel(stream TunnelFrame) returns (stream TunnelFrame);         // runner identity, one per open tunnel
}
// Runner → server: RunnerHello { version, docker_version, arch, cpu, memory, free_disk, hpke_public_key,
//                                containers: [run_id] }
//                  Capacity { free_disk, memory }                       (every minute)
//                  ServerReady { run_id } | ServerFailed { run_id, code } | ServerRemoved { run_id, error_code,
//                  free_disk_bytes }
//                  TunnelAccepted / TunnelRejected, Pong
// Server → runner: ReconcileList { seq, run_ids }                       (after the hello, then every 15 min)
//                  StartServer { run_id, seq, engine, image@digest, limits, SealedCredentials, native: { ca_pem } }
//                  StopServer { run_id }, OpenTunnel { tunnel_id, run_id }, Ping
```

- **The identity.** A runner identity may use `RunnerGateway` only. An agent or probe identity never may.
  The identity check looks up `restore_runners`, not `clusters`.
- **No credentials in clear.** `runner.proto` joins `TestProtoHasNoCredentialFields`. Only `SealedCredentials`
  may carry a secret: the container's admin password, sealed per run with HPKE to the key the runner sent in
  its hello, as for the probe.
- **Errors are codes.** `ServerFailed` and `ServerRemoved` carry a code and a fixed reason, never the
  container's log. A database's log can quote production data.
- **`OpenTunnel` names a run id.** The runner connects only to that run's relay (below), never to a host or
  port of the server's choosing.
- **Reconciling.**
  - The runner keeps the containers of the latest `ReconcileList`, and of every `StartServer` whose `seq`
    is newer than that list. It removes every other labelled container and its data.
  - The server writes `runner_id` and `starting` before it sends `StartServer`.
- **Multiple server replicas.** Runner messages are applied through the database, as agents' are. A test is
  claimed only by the replica that holds the runner's stream, as `Claim` checks `Dialer.Connected` for
  agents.

### Containers

Each test runs two containers from the same pinned image:

- **The database container**, `olympos-test-<run id>`, labelled `olympos.run=<run id>`:
  - **Network:** `--network none`, so it has no interface but loopback.
  - **Privileges:** `--cap-drop ALL`, plus only the capabilities the image's entrypoint needs (`CHOWN`,
    `SETUID`, `SETGID`, `DAC_OVERRIDE`, `FOWNER`); `--security-opt no-new-privileges`; the default seccomp
    profile; `--pids-limit`.
  - **Limits:** memory and CPU limits, and a core limit of 0 on every container the runner starts (ClickHouse's
    `core_dump.size_limit` is 0 too): a core dump would put restored rows on the VM's disk.
  - **Filesystem:** a tmpfs `/tmp`; no Docker socket, no host paths but its run directory. The data is on the
    run's volume: `PGDATA` is set to it, and an image that declares any volume but exactly that path (one under it included) is refused
    (`image_unsupported`), since Docker would give that one an anonymous volume with no quota.
  - **The admin password** is given as a file (`POSTGRES_PASSWORD_FILE`, ClickHouse's users file), never
    in Docker's container configuration, where `docker inspect` would show it. Inside a PostgreSQL container
    the server's own environment holds it: the image's entrypoint exports it from the file (finding 7 of the
    v0.7 security review, accepted; [security model](../security-model.md#restore-runners-production-data-on-a-vm-with-docker)).
  - **Server configuration** comes from a template that Olympos ships:
    - ClickHouse: the admin user, an embedded Keeper and `{replica}` macros, so that Replicated tables
      restore; `max_server_memory_usage` fitted to the container; and **merges stopped** for the test
      (below).
    - PostgreSQL: the test user (see [question 1](#questions-for-the-owner)).
- **The relay**, run with `--network container:<db>`, so it shares the database's loopback and nothing else.
  It is the runner's own small binary, mounted read-only into the same pinned image. It does two things:
  - It exposes the database's port to the runner over a Unix socket in the run directory. The runner's
    tunnel for this run dials that socket only.
  - For a native ClickHouse test, it listens on `127.0.0.1:<ingest port>`. The database container gets
    `--add-host <ingest host>:127.0.0.1`. The relay passes bytes to the runner, which dials **the ingest host
    and port from its own `runner.yaml`**. The server cannot widen that. TLS and its server name stay end to
    end.

Nothing here depends on Docker bridges, internal networks or the embedded DNS. The database container cannot
reach the VM, the Olympos server or the internet. A dictionary, foreign table, `remote()`, Kafka or S3 table
it restores fails to connect, and a function that tries to open a connection fails the same way.

**Data and its limit.**
- Each run gets its own directory, on its own disk quota: an XFS project quota, or a loop-mounted file per
  run. The builder picks one and proves it in the lab.
- A run that reaches its quota fails with *the restore did not fit*, and nothing else is affected.
- The quota is the run's disk estimate plus a margin, capped at what the runner has free.

**Removal.** The runner stops both containers and removes the run's directory. The files belong to the
database's user, so they are removed with a one-off container from the same image:
`docker run --rm -v <dir>:/d <image@digest> rm -rf /d`. Then the quota or loop file is removed.
`ServerRemoved` is sent only when everything is gone.

**Images.**
- Each Olympos release pins one image per supported version line, by digest, in `deploy/runner-images.env`:
  - PostgreSQL: one per major version;
  - ClickHouse: one per release line, for example 24.8 or 25.8.
- An admin can approve more images per line by digest under *Settings › Restore runners*, for example one with
  PostGIS or a Turkish locale. This is audited.
- A job chooses one of the approved images of its line. The default is the Olympos one.
- A test uses the line of the server that took the backup (the manifest's `server_version`); for PostgreSQL, the
  major of the `pg_dump` that wrote it when that is newer (*Changes after v0.7.0*, 1). A line with no approved
  image fails the test with *\<engine\> \<line\> has no approved image*.
- The runner pulls only by digest, from Docker Hub or from the registry mirror it is configured with.

### The job option

- **Where it is stored.** `backup_jobs.restore_test jsonb`. When it is null the option is off. Otherwise it
  holds:
  - `cron` and `timezone`. The schedule may fire at most once a day; the default is weekly, Sunday 04:00.
  - `databases`: empty means all of the backup's databases.
  - `max_duration_seconds`: 6 hours by default, from 30 minutes to 24 hours. For native ClickHouse it is
    also capped at `ingest.maxRunDuration`.
  - `image`: the digest of an approved image, or null for the line's default.
  - `last_scheduled_for`.
- **Who may change it.** Turning it on or off, or changing it, needs `operate` on the job's cluster and is
  audited.
- **What the wizard checks.**
  - It warns when no runner exists.
  - For a native job, it checks that `ingest.url` names a host that a runner can reach. An in-cluster
    Service name cannot be reached, and the wizard says so.
- **What it shows.** It does not name the runners, because the runner list is admin-only. It says whether the
  latest backup fits on a runner.
- **Which jobs.** PostgreSQL and ClickHouse jobs only.
- **Scheduler rules.** The scheduler follows the job's own: a paused or disabled job queues no test. A test
  that came due while the server was down is *missed*: it is not run late, and it sends nothing. Turning the
  option off, or deleting the job, cancels a queued test. A running test finishes.

### A test run

1. **Queue.**
   - The backup scheduler (leader only) queues due tests, and *Run test now* queues the same way.
   - The queueing transaction inserts a `restore_test_runs` row with the job's latest run that has a
     succeeded copy (a repair's copy included, as the restore guide offers; a dry run never counts), that
     copy's destination, the image, and the disk estimate.
   - With no such backup, it records a failed run (*no backup to test*).
   - A partial unique index on `(job_id) WHERE status IN ('queued', 'starting', 'running')` keeps one test per
     job, so *Run test now* answers 409 while one is queued or running.
2. **Claim.** A test is claimed when all of these hold:
   - **A spare restore slot.** Restore requests and tests share one restore limit per server, moved out of
     the restore executor's loop. A test may take a slot only while at least one stays free.
   - **A spare ingest session** (native only). A test may open one only while at least one stays free for
     backups and restore requests. It never takes the single native check slot while a restore request needs
     it.
   - **A runner with room.**
     - The server books runners by the disk it gave the tests it has assigned to them, against each runner's
       last reported free disk and memory, and an admin cap per runner. It does not rely on the reports
       alone.
     - The runner's stream must be on this replica.
     - The runner must have no pending cleanup.
     - At most `restoreTests.perRunner` tests per runner (default 1).
3. **Start the server.** The replica writes `runner_id` and `starting`, then sends `StartServer`. If there is
   no `ServerReady` within 5 minutes, the test fails with the runner's code.
4. **Restore.** The test worker builds a `RestoreContext` for the run:
   - The dialer opens the runner's tunnel for this run. `UseTLS` is false and the transfer is compressed:
     there is no certificate on a throwaway server, and the runner sees the data in clear anyway. Runner
     targets open no `tls.missing` finding.
   - The credential is the run's admin password.
   - Then the worker runs the verify pass (SHA-256, manifests) and the inspector, which on a fresh server
     finds nothing. Then it runs the engine's `Restore`.
   - **Native ClickHouse:** the worker calls `WithNativeRestore` directly. The exclusions (the allowlist)
     are computed at the start and recorded in the result; there is no approved list to compare them with.
   - **PostgreSQL:** see [question 1](#questions-for-the-owner) for the test user.
   - **Tunnel limits.** Runner tunnels get an idle limit of 30 minutes and a lifetime of the maximum duration
     plus 15 minutes, enforced at both ends. A long `count(*)` or index build sends nothing for minutes.
5. **Check.**
   - **ClickHouse logical:** the restore fails a table when the rows it sent differ from the manifest. The
     result shows that number per table as *rows sent*.
   - **ClickHouse native:** the restore compares every table's rows with the manifest, and the result shows
     both numbers. The test server's template stops background merges before `RESTORE`, so that tables of
     merging engines (Replacing, Collapsing, Summing, Aggregating) are counted before any merge. The lab proves
     it with unmerged duplicates. Restore requests may need the same fix; that is checked separately.
   - **PostgreSQL:**
     - every table of the dump's TOC exists;
     - each ordinary, partitioned or materialized table (`relkind` `r`, `p`, `m`) is counted with
       `SELECT count(*)` under the run's deadline, and the count is reported;
     - foreign tables are listed as *not read*, and a table with row-level security that applies to the test
       user is marked;
     - a table that cannot be read fails the test.
   - **Not testable on this image.** A missing extension or locale is a warning, not a failure, for example
     `CREATE EXTENSION postgis` or `LC_COLLATE 'tr_TR.UTF-8'` on the official image. The test is marked
     *partly tested*, says that the image lacks an extension or a locale, and suggests approving an image that
     has it; the result names what was missing.
   - **What was left out** is listed and does not fail the test: views of a logical ClickHouse backup, and
     objects outside the native allowlist. A test whose restore left out every table fails.
6. **Remove.** `StopServer` goes out, and the run waits up to 10 minutes for `ServerRemoved`.
   - **Every terminal state without a confirmed removal sets `cleanup_pending`:** succeeded, failed,
     interrupted, timed out, or a runner that went away.
   - It sends `restore_test.cleanup_failed` once.
   - The runner's reconciliation removes the data when it is back. `restore_test.cleaned_up` is sent then,
     only after a `cleanup_failed`.
   - A runner with cleanup pending takes no new test.
7. **Result.** The run succeeds when the restore and the checks passed. A pending cleanup does not change the
   result of the restore, but it is shown next to it with its own event. `restore_test.succeeded` or
   `restore_test.failed` is sent.

**Maximum duration.** A test that passes it is stopped: the restore is cancelled, with `KILL QUERY` for a
native `RESTORE`. Then the server is removed and the run fails.

**A stopped Olympos server, or a lost runner.** A run left `running` without a heartbeat is failed by a
reaper (`interrupted`), as restores are. A runner that disconnects fails its running tests at once, because
the tunnel is gone. In both cases `cleanup_pending` is set until the runner confirms the removal.

### What changes in the existing code

The builder must not assume reuse "as it is":

- **Gateway:**
  - `RunnerGateway`, with its own session map keyed by runner id;
  - the CN form `runner/<id>` in `pki.ParseIdentityCN`;
  - a runner branch in the identity check, which today joins `clusters`;
  - enrollment against `restore_runners`;
  - the probe's current-serial rule;
  - refusing a second stream.
- **The dialer:** a `RunnerDialer` that builds an `EngineContext` from the run (tunnel, credential,
  `UseTLS = false`). Today's dialers are keyed by cluster and take a `targets` row.
- **The restore pieces:**
  - the progress writer, parameterized by table (today it writes `restore_requests`);
  - the restore slot limit, moved out of `Executor.Run` and shared with tests;
  - `Claim` keeping restore requests first;
  - the native path called without the request's R50 record;
  - PostgreSQL options set from the test user (question 1).
- **The engines' results:** `RestoreItem` gains `Tables []{name, kind, rows_backup, rows_restored, status,
  reason}`, filled by both ClickHouse paths and by the PostgreSQL check. It is capped as under *Left to the
  builder*. Restore requests gain the same detail.
- **Tunnels:** runner tunnels use their own idle and lifetime limits.

### Data model (one migration)

- **`restore_runners`:**
  - `id`, `name`, `status` (`pending`, `online`, `offline`, `revoked`);
  - `cert_serial`, `prev_cert_serial`, `token_hash`, `token_expires_at`;
  - `source_cidr`, `cap_disk_bytes`, `cap_memory_bytes`;
  - the last hello: version, Docker version, architecture, CPU, memory, free disk;
  - `last_seen_at`, `last_peer`, `created_by`, timestamps.
- **`restore_runner_images`:** `engine`, `line`, `image`, `digest`, `label`, `source` (`olympos` or
  `admin`), `added_by`, `added_at`.
- **`backup_jobs.restore_test jsonb`:** as above.
- **`restore_test_runs`:**
  - **The source:** `id`, `job_id` (`ON DELETE CASCADE`), `backup_run_id`, `copy_run_id`, `destination_id`,
    `scheduled_for`, `trigger`.
  - **Where it ran:** `runner_id` (`ON DELETE SET NULL`), `runner_name`, `image`, `estimate_bytes`.
  - **Lifecycle:** `status` (`queued`, `starting`, `running`, `succeeded`, `failed`, `missed`, `cancelled`),
    `started_at`, `finished_at`, `heartbeat_at`.
  - **Outcome:** `progress jsonb`, `result jsonb`, `error`, `cleanup jsonb`, and `cleanup_state`
    (`none`, `pending`, `done`, `abandoned`).
- **Indexes:** the partial unique index per job above, and `(runner_id) WHERE cleanup_state = 'pending'`.
- Restore requests and their approval states are not touched.

### Security

`docs/security-model.md` gains a *Restore runners* section.

- **What a runner holds.** While a test runs, a runner holds a restored copy of production data, on its disk
  and in its containers' memory. A runner is as sensitive as backup storage.
  - Its disk should be encrypted at rest (Azure managed disks are, by default).
  - Data is removed after each test, and reconciliation removes what a crash left.
  - A revoked runner's leftovers are listed until someone wipes the VM. The install guide says how.
- **What a backup can do there.** A test runs what the backup contains: DDL, functions and, for PostgreSQL
  as superuser, code that a function or a role's settings call. A database that an attacker controls in a
  customer cluster could plant code that runs on the next test. The containers limit what that code
  reaches:
  - no network;
  - no capabilities beyond the entrypoint's;
  - a remapped user namespace;
  - a disk quota;
  - the VM's outbound rules.

  The security model names this risk and what is accepted. Question 1 decides how much of it PostgreSQL tests
  take.
- **What it receives.**
  - The throwaway admin password of its own containers, sealed per run.
  - For a native test, its container receives the per-run ingest credential, read-only and limited to that
    run's prefix, as any native restore target does.
  - It never receives a storage, Vault, cluster or job credential.
  - This is the **fourth** documented exception to SPEC §0.
- **What a stolen runner identity or a compromised runner can do.**
  - It can receive the tests sent to it, which means production data. Several measures limit that:
    - only the current certificate connects;
    - a second stream is refused, and announced;
    - the optional source CIDR;
    - certificates last 30 days;
    - revocation is immediate.
  - It can lie: report capacity it does not have (the server books by its own estimates and the admin's
    caps), report a removal it did not do, or answer a test with a fake database. **Results and cleanup are
    only as trustworthy as the runner.** The security model says so.
- **Enrollment** pins the server's CA by hash, and the token never appears in a process list or shell history.
- **Images.** Only images approved by digest run: Olympos's own list, or an admin's audited addition.

### API

- **Runners (admin):**
  - `GET /api/v1/restore-runners` and `POST /api/v1/restore-runners` (adds one, and returns the install
    command once);
  - `PATCH /api/v1/restore-runners/{id}` (source CIDR, caps);
  - `POST /api/v1/restore-runners/{id}/revoke`;
  - `DELETE /api/v1/restore-runners/{id}` (revoked only).
- **Images (admin):** `GET|POST|DELETE /api/v1/restore-runners/images`.
- **The job option:**
  - `PATCH /api/v1/backup/jobs/{id}` accepts `restore_test`;
  - `GET /api/v1/backup/jobs/{id}/restore-test/fit` answers whether the latest backup fits on a runner, with
    no runner names;
  - `POST /api/v1/backup/jobs/{id}/restore-test/run` is *Run test now*, with `operate` on the job's cluster.
- **Results:** `GET /api/v1/restore-test-runs?job_id=…` and `GET /api/v1/restore-test-runs/{id}`, visible
  with `read` on the job's cluster. Runner names are shown on runs.

### UI (mockups: [restore-tests.html](restore-tests.html))

- **Settings › Restore runners** (admin):
  - The header holds *Add runner*, the only button for it. The empty state explains what a runner is and
    what it needs, without repeating the button.
  - Each runner shows:
    - its status (`pending`, online, offline, `revoked`);
    - its version and Docker version;
    - its CPU, memory and free disk;
    - its peer address;
    - the tests it runs;
    - its pending cleanups.
  - *Add runner* shows the install command once.
  - *Revoke* lists pending cleanups before it confirms.
  - An *Images* section lists the approved images per line.
- **The job (wizard step 3, and editing a job):** a *Test restores* section with:
  - the switch;
  - the schedule;
  - the databases;
  - the maximum duration;
  - the image;
  - whether the latest backup fits.

  Without a runner, it says that tests fail until an admin adds one.
- **Backups › Jobs:**
  - a *Restore test* column shows the last test's badge, when it ran, and the age of the backup it proved;
  - *Run test now* sits next to *Run now* for a job with tests on;
  - the badge opens the job's test history.
- **A test run's result:**
  - the backup and its age;
  - the runner and the image;
  - each step with its status: start server, verify, restore, checks, remove;
  - per database and per table, the rows;
  - what was left out, and what this image could not test;
  - the removal.

  Server errors are shown as a restore shows them: code, name and the start of the first line.

### Events, reports, metrics, audit

- **Events, each with a tone in `internal/notify/tone.go`,** with the same tones as agents and probes:

  | Event | Tone |
  |---|---|
  | `restore_test.succeeded` | success |
  | `restore_test.failed` | failure |
  | `restore_test.cleanup_failed` | failure |
  | `restore_test.cleanup_abandoned` | failure |
  | `restore_test.cleaned_up` | success |
  | `restore_runner.offline` | failure |
  | `restore_runner.online` | success |
  | `restore_runner.duplicate_connection` | failure |

  - `restore_test.failed` carries `reason` as a wide field: *did not start*, *no backup to test*, *no image
    for this version*, *the restore did not fit*, a failed check.
  - Fields name the job's target and cluster, the runner, the image, and the backup's time and age.
  - `restore_runner.offline` follows the agent's debounce (5 minutes); `online` is sent only after an
    `offline`.
- **Routes:** the migration routes the failure events to every channel that gets `backup.failed`.
  `restore_test.succeeded` follows the job's *notify on success*, as `backup.succeeded` does.
- **The backups report** gains a *Restore tests* section: per job, the last test, its result, and the age of
  the backup it proved.
- **Metrics:**
  - `olympos_restore_test_last_success_timestamp_seconds{job}`;
  - `olympos_restore_test_runs_total{result}`;
  - `olympos_restore_runner_up{runner}`;
  - `olympos_restore_test_cleanup_pending`.
- **Audit:**
  - adding, changing, revoking and deleting a runner;
  - every refused connection;
  - image approvals;
  - every change of a job's option;
  - *Run test now*;
  - every removal that fails or is abandoned.

### Configuration

| Key | Default | Meaning |
|---|---|---|
| `restoreTests.startWindow` | `2h` | A queued test not started by then fails as `did not start`. |
| `restoreTests.perRunner` | `1` | Tests one runner runs at once. |

The runner's own file (`/etc/olympos-runner/runner.yaml`):
- the gateway address and the CA file;
- the data directory and its quota method;
- the registry mirror;
- the share of the VM's memory and CPU a container may take (default 75%);
- the one ingest host and port that native tests may reach.

## Questions for the owner (answered)

The owner chose the recommended answer in each, on 2026-12-09 (decisions 7 to 9).

1. **As which user are PostgreSQL tests restored?** As superuser, a test also restores roles, owners and
   privileges, so it tests them. But it then runs, as superuser, any code the dump's functions call, for
   example `COPY … TO PROGRAM` from a function a CHECK constraint uses. In a container without network, on a
   remapped user, on a VM of its own, that code can do little, but it runs.
   - **Recommended: a non-superuser test user by default** (`CREATEDB`, `--no-owner --no-privileges`, no
     roles). It tests the data and the schema, and the dump's code runs without superuser.
   - A job may opt into *as superuser* (roles and owners tested), with the risk stated next to the switch.
2. **May a restore request stop a running test?** The design keeps one restore slot and one ingest session
   free for restore requests and backups, so a test never blocks them.
   - **Recommended: that is enough.** A test that runs is not stopped.
   - The alternative: an incoming restore request also cancels the newest running test, which fails as
     *pre-empted* without a red event.
3. **Images for real databases.** The official PostgreSQL image has no PostGIS or TimescaleDB, and only the
   `en_US.UTF-8` locale.
   - **Recommended: admins approve images per line, a job picks one, and a missing extension or locale makes a
     test *partly tested* (a warning), not failed.**
   - The alternative: Olympos ships only the official images, and such jobs fail their tests until an admin
     adds an image.

## My calls, for the owner to confirm

1. The schedule is a cron expression: weekly by default, at most once a day. A test that came due while the
   server was down is missed, not run late.
2. All of the backup's databases by default. A database added to the job later is tested from the next run
   on.
3. One test per runner at a time.
4. A test that cannot be removed does not fail; it has its own red event, and the runner takes no new test
   until the removal is done.
5. `restore_test.succeeded` follows the job's *notify on success*.

## Left to the builder

- **Messages and packaging:** the exact protobuf messages, and the packaging (paths, unit hardening, the
  relay binary).
- **The disk quota:** the method (XFS project quotas or loop files), and the disk estimate's factors per
  engine, measured in the lab.
- **Server templates:** the templates per engine and line. That includes how merges are stopped on
  ClickHouse 24.8 and 25.8, and how `max_server_memory_usage` is fitted.
- **The result size:** how the per-table result is capped for databases with thousands of tables. Keep the
  failures and the totals, and cap the rest.
- **The lab:** a runner on a **Linux** VM (an OrbStack Linux machine with Docker and `userns-remap`), not on
  macOS. An e2e test covers:
  - a PostgreSQL, a logical ClickHouse and a native ClickHouse test that pass, the native one with a
    ReplacingMergeTree holding unmerged duplicates;
  - a damaged copy that fails;
  - a version line with no image;
  - a restore over its quota;
  - a runner that stops mid-test and reconciles;
  - a dictionary, a foreign table and a function that try to reach out, and fail;
  - a second connection with the same certificate, refused;
  - a revoked runner with a pending cleanup.

## Milestones

- **RT0:** this document and the mockups. The owner approves them and answers the questions.
- **RT1: the runner.**
  - `cmd/olympos-runner`, the relay, `RunnerGateway`;
  - enrollment, renewal, revocation and the one-stream rule;
  - capacity, containers, quotas, images and reconciliation;
  - packaging, and the `olympos-ansible` role with the VM's network rules;
  - *Settings › Restore runners*;
  - `docs/install-runner.md`;
  - the security model.
- **RT2: tests.**
  - the job option and the API;
  - the scheduler, the shared restore limit, the claim and the start window;
  - the test worker and the `RunnerDialer`;
  - the checks, per-table results, removal and reaper;
  - events and routes.
- **RT3: the UI and the results.**
  - the wizard section;
  - the jobs column and history;
  - the run result;
  - the backups report;
  - the metrics.
- **RT4: the docs and the end-to-end test.**
  - the docs (`restore.md`, `findings-and-events.md`, `configuration.md`, SPEC §0, §1, §4, §7 and §10.4,
    `spec-changes.md`, the CHANGELOG);
  - the lab e2e test;
  - screenshots.
- **Release:** an RC, a focused lab test and an independent review, then the final tag.
