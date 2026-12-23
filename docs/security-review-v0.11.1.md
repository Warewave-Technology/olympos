# Security review v0.11.1

Independent review of v0.11.1-rc.1 (tag at `9cf31e3`) against v0.11.0: `git diff v0.11.0 v0.11.1-rc.1`, 40 files, 585
added lines. It is read against [`security-model.md`](security-model.md), mainly *Restore runners: production data
on a VM with Docker* and *Native ClickHouse backups: the ingest endpoint*. The reviewer did not write the code. The
review was done on 2026-12-23. The diff touches `internal/runner/`, `internal/ingest/` and `internal/backup/native.go`,
which are on the security-model list, so [Releases](development.md#releases) requires it before the final tag.

What the diff changes in the product:

- **The disk of a restore test.** The estimate only places a test. The quota is what the runner can give: its reported
  free disk less a reserve (a tenth, at least 5 GiB), within `cap_disk_bytes`, less the bookings, divided by the tests
  that can still start there. Migration 00067 records it (`disk_bytes`), and placement books it.
- **The free disk a runner reports** is that of Docker's data root only. A start also needs 64 MiB in the data dir.
- **Wire bytes of native ClickHouse backups** include what ClickHouse exchanges with the ingest endpoint. The monthly
  estimate averages a week of runs.
- **`release.yml`** tries a chart push up to five times.

**Method.**

- **What was read.** The whole diff, with the code around it: `pickRunner`, `quota`, `room`, `ClaimTest`, `requeue`,
  `limits`, `startServer`, `ExpireNotStarted`, `notStartedReason`, the restore slots and their wiring
  (`internal/app/modules_backup.go`), `restorerunner.Service.connected` and `capacity`, the runner's `startRun`, `free`,
  `freeAt`, `exitCode` and `volumeAtQuotaCheck`, its systemd unit, the ingest handler's `copyBody`, `serveBytes` and
  `serveSource`, `runNative`, `completeNative`, `finishRunTx`, `JobView`, and the `charts` job.
- **What was run**, one package at a time, on macOS with the local development PostgreSQL and `-tags dev`:
  - the tests the diff adds or changes in `internal/restore`, `internal/runner`, `internal/ingest`, `internal/backup`,
    `internal/queues` and `internal/server`, with the tests of placement, limits and safe reasons. They ran (`-v`) and
    pass. The Linux test is an exception (see *Not reviewed*);
  - throwaway tests (`TestZZ…` below), which are not in the repository;
  - the sign-in timing test against two mutants of `Hasher.Verify`, with `go test -overlay` (no file changed);
  - the retry loop of `release.yml`, taken from the file, with a stub `helm`.

No tracked file was changed. No cluster, VM or remote system was touched.

## Findings in rc.1

Line numbers are those of `9cf31e3`. No finding is Critical, High, Medium or Low.

| # | Severity | New? | Finding | Recommendation |
|---|---|---|---|---|
| 1 | Info | New effect of an older gap | **A runner's reported numbers are not checked, and the new bookings can overflow the query that places every test.** `connected` and `capacity` store the free disk as sent (`internal/restorerunner/service.go:144-148`, `:241-243`). With a test booked on a runner, a free disk near the lowest `int64` makes `room()` wrap to a large positive number (`internal/restore/test_runners.go:518-524`), and `quota` wraps too (`:537-543`). The two `disk_bytes` then add up to more than a `bigint`, and the `::bigint` cast in `pickRunner` (`:613`) fails.<br>**Scenario.** `perRunner` is 2. A compromised runner reports 2^63-1 bytes, gets a test, then reports -9·10^18 and gets a second. While both are active and the runner is connected, `ClaimTest` fails for every test, also for an idle honest runner. `ExpireNotStarted` fails as well when it has to ask `pickRunner`, so a waiting test neither starts nor sends its *did not start* alert.<br>**Verified:** `TestZZLyingRunnerOverflow`, `TestZZOverflowStopsExpiry` (*bigint out of range*, SQLSTATE 22003). With `disk_bytes` set to 0, which leaves v0.11.0's bookings, the same claim works. Revoking the runner also ends it.<br>**Why only Info.** The tests book the two runs without the restore slots. The product cannot run two tests at once on one server (finding 2). Two active rows on a runner need a server that stopped and left one behind, which is failed after 5 minutes without a heartbeat, and the slot rule then blocks further claims anyway. With `perRunner` 1, the default, a runner with a test is skipped and one row cannot overflow. | Clamp what a runner reports when it is stored: free disk and memory to 0 or more, and to a sane maximum (such as 1 EiB). In `pickRunner`, do not let one runner's sum fail the query for all: cap the sum, or read it as `numeric`. Do this before anything raises the number of restore slots. |
| 2 | Info | Older limit, new effect on the disk | **`restoreTests.perRunner` above 1 halves a test's disk for a second test that cannot start.** `TryAcquireTest` gives a test a slot only while two are free (`internal/restore/slots.go:68-76`). The server has two slots, and nothing sets another number: `executor.Global` is never set and there is no key for it (`internal/app/modules_backup.go:79-85`). So one server runs one test at a time, whatever `perRunner` says. It already divided memory and CPUs for nothing. Now `quota` divides the disk too: on a runner with 120 GiB free, 54 GiB instead of 108 GiB. A sound backup can again fail with a full disk while half of the runner's disk is unused, which is the defect this release fixes. The error advises a larger disk, not a lower `perRunner`.<br>If the slots are ever raised, note also that what a running test wrote is counted twice: in its booking, and in the lower free disk the runner reports. With 100 GiB free and a first test that got 45 GiB and wrote 40, a second that needs 20 GiB is refused (*largest free 15.0 GiB*) and can wait until it fails.<br>**Verified:** the wiring by reading; the slot rule by `TestTryAcquireTestKeepsOneFree`; the shares by `TestRunnerQuota`; the double count by `TestZZDoubleCount`. | Say in `docs/configuration.md` and `docs/install-runner.md` that a server runs one test at a time today, so `perRunner` stays 1. Or divide by the tests that can really run at once. Name `perRunner` in the advice of the full-disk sentence. `docs/install-runner.md:29-30` and `SPEC.md:140` still say that only memory and CPUs are shared. |
| 3 | Info | Older, matters more now | **A data root the runner's user cannot see is measured on a parent, silently.** `freeAt` climbs to the nearest parent that `Lstat` can see (`internal/runner/runs_host.go:381-390`). In the documented layout this is right: the runner cannot enter `/var/lib/docker`, which is itself the mount. If the mount lies below a directory the user cannot enter (a disk at `/data/docker` with `/data` at mode 0700), the number is that of the filesystem of `/data`. If that one is larger, the quota can exceed the real disk. The reserve is then lost, and a large restore can fill Docker's data root completely. v0.11.0 reported the same wrong number, but the quota followed the estimate, so it was seldom reached. The effect stays on the runner's own VM.<br>**Verified:** `TestZZFreeFallsBackToTheParent` (a data root under a mode 0 directory is measured at that directory). The filling itself was not run. | Climb only from the `<uid>.<gid>` directory to the data root itself, and otherwise report 0 with a log line that says why. Or take the number from the quota self-test's container, which already sees the data root's filesystem. At least, say in `docs/install-runner.md` that every directory above the data root must be traversable. |
| 4 | Info | New | **A job's view reads its whole history.** The estimate's window functions run over every succeeded run of the job (`internal/backup/jobs.go:484-488`), and the runs are never deleted. The job list does this once per job. Any reader of the cluster can ask for it.<br>**Verified:** `TestZZEstimateCost`, best of three: 0.4 ms for 365 runs, 3 ms for 8,760, 10 ms for 35,040 (a year of a run each 15 minutes) and 40 ms for 105,120. The v0.11.0 query took 0.2, 0.9, 3 and 7 ms. | Not needed for this release. Later, bound the scan by `created_at`, which the index on `(job_id, created_at)` serves. |
| 5 | Info | Older | **The release-candidate rule does not watch the code that places tests and sets their limits.** `scripts/security-model-paths.sh` lists `internal/restorerunner`, `internal/runner` and two files of `internal/restore`, but not `test_runners.go` or `test_worker.go`. The model's sentence *It cannot draw tests by what it reports* and a test server's memory and disk limits rest on them. The main change of this release would not have required a candidate or a review by itself.<br>**Verified** by reading the script. | Add both files to the list. |

## Resolution

v0.11.1-rc.2 fixed findings 1 and 2, with a defect that the lab test of rc.1 found (below).

| # | In v0.11.1 | Later |
|---|---|---|
| 1 | **Fixed in rc.2.** The sizes a runner reports are held to 0 to 1 EiB wherever they are stored | |
| 2 | **Fixed in rc.2.** A test's share counts the tests that the restore slots let run at once, one today, so `restoreTests.perRunner` above 1 divides nothing | |
| 3 | [Restore runners](install-runner.md#the-docker-data-root-on-xfs-with-pquota) says that the runner's user must be able to reach the data root | The runner says when it cannot see the data root |
| 4 | Accepted: 40 ms at 105,000 runs | The estimate's query is bounded by time |
| 5 | Accepted. `internal/runner/` is on the list, so rc.2 needed a candidate anyway | Both files go on the security-model list |

## The review of the fixes (rc.2)

The same reviewer read `git diff v0.11.1-rc.1` against the fix before it was merged
([#341](https://github.com/Warewave-Technology/olympos/pull/341)): a runner now says its free disk with the removal of a
test's server (`ServerRemoved.free_disk_bytes`), and the server stores it. The review found no way for a runner to
move another runner's number, to go round the limit on its capacity reports or to gain a test by it. It found two Low
defects of the fix itself. Both could make a sound backup's test look failed, and both were fixed in the same pull
request and checked again by the reviewer.

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 6 | Low | The free disk was stored in the transaction that records the cleanup. That transaction could deadlock with the finish of the test, whose outcome was then lost (4 of 4 when forced). | Fixed: a statement of its own, before the cleanup is recorded. A test forces the order. |
| 7 | Low | The runner took two equal readings, 250 ms apart, for the final free disk. A pause of the filesystem would have given the old number again. | Fixed: the disk must stand still for a second (10 seconds at most). On the lab's XFS the longest pause was 42 ms. |
| 8 | Info | After a restart, each leftover run delayed the adoption of the runs that the server still has. | Fixed: those are adopted first. A removal takes a second longer than before. |
| 9 | Info | The bounds of finding 1 and the check for a revoked runner had no test. | Fixed: tests for both. |
| 10 | Info | Some errors and docs still divided by `restoreTests.perRunner`. | Fixed. |
| 11 | Info | When the statement of finding 6 fails, the cleanup is recorded all the same, and the next test can start with the old number. | Accepted: a cleanup that is not recorded would be worse, and the next report, within a minute, corrects the number. |

## The lab tests

Both candidates ran in the lab: a server and two clusters with their agents, and a restore runner on a VM whose Docker
data root is XFS with project quotas on a filesystem of its own.

**rc.1** (2026-12-23)

- **What the release is about works.** A PostgreSQL backup of 8.8 MB that restores to 2.6 GB failed its test before
  the upgrade and passes after it, also with the older runner. The volume's XFS limit is the `disk_bytes` recorded.
  A small filesystem under the runner's data directory no longer hides Docker's free disk. *On the wire* of a native
  backup is what ClickHouse's own counters say, plus the tunnel.
- **A test right after another could fail** (Medium, fixed in rc.2). The second test got its disk from a report made while the
  first one's volume was full: 3.4 GiB with 12 GiB free.
- **`restoreTests.perRunner` above 1 made a test's server smaller** (Low, fixed in rc.2): finding 2.
- **Docker that stops under a connected runner** (Low, in v0.11.0 too, open): tests are still placed on it and fail with
  *the runner could not start the test server: internal*.

**rc.2** (2026-12-23)

- **Ten pairs of tests, one right after the other: all 20 passed**, and the second always got the whole disk. In 9 pairs the
  runner's last report before the removal was of a disk with the first test's data on it; in 4 of these the old
  behavior would have given the second test too little. The number stored with the removal was that of `df`, also after a
  ClickHouse volume with 103,000 files. A removal took 1.2 seconds for PostgreSQL and 1.6 to 2.6 seconds for ClickHouse.
- **The older runner with the new server** works as before: its row changes with the next report.
- **`restoreTests.perRunner` 2** gives a test the same disk, memory and CPUs as 1.
- **Ends that are not clean:** a killed server, a runner that went away, a restarted runner service, a cancelled test and a
  restarted Olympos server all ended with the cleanup done, the right free disk and nothing left on the VM.
- **Two Low defects**, which by the code v0.11.0 has too, open:
  - a runner service that restarts during a test, as an upgrade of its package does, fails that test with a
    connection error, although the backup is sound;
  - a PostgreSQL restore that failed is shown as *Restored* done and *Tables readable* failed. The error is right.

**Not tested:** the published server image (the lab runs a build of the same tag), the amd64 and `.rpm` packages of the runner, a
runner with two real disks, a removal that fails, a server killed so hard that another one has to clean up after it,
and a new runner with an older server.

## Checked and found sound

**A lying runner**

- **It still cannot draw tests.** `placesBefore` uses the server's own count and the last placement.
  `TestPlacementIgnoresAnInflatedDisk` and `TestPlacementRoundRobin` pass. An inflated disk raises only the quota that
  the same runner enforces on itself.
- **Very large, zero and small reports.** With 2^63-1 the quotas of a runner cannot add up to more than its report. A
  free disk of 0 or below gives no room when nothing is booked. Below 5 GiB the share is negative and the need is used.
- **Old and new versions together.** An old runner reports, and checks at the start, the lesser of its two
  filesystems, so the new server's quota fits it. A new runner with an old server gets the estimate, as before.

**Placement and booking**

- **No race between placement and booking.** The runner's row is locked, the bookings are read in a later statement,
  and `disk_bytes` is written in the same transaction as `starting`.
- **`requeue` clears the booking.** A claim computes it again.
- **A disk that shrank after the claim.** `limits` lowers the quota to what is free now less the reserve, never above
  the admin cap. Only the test's need may use the reserve, as placement allowed.
- **A crafted backup** can use its quota and no more: the XFS quota on the volume, the bound on the writable layer and
  the refusal of other volumes are unchanged. A runner starts no server that leaves less than 1 GiB free.

**The runner**

- **It fails closed.** Without an answer from Docker, or when the filesystem cannot be read, the free disk is 0 and no
  test starts (`no_space`). The data dir has its own check before anything is written.

**The migration**

- 00067 up adds a column with a constant default. Down drops it. After down and up with a test running, the row has 0
  and books its estimate (`TestZZMigrationDownUp`, which runs the file's own statements). The server chart uses
  `Recreate` with one replica, so two versions do not place tests side by side.

**Ingest and wire bytes**

- **The counter decides nothing.** `Transferred` is a separate atomic number. The run's byte limit still uses
  `AddBytes`, before each write, and the repeated bodies that are not charged are the same as before. Every place that
  counts is behind the request's signature and scope checks. Another run's numbers cannot be reached.
- **No server-side copy** exists on the endpoint, so a run that counted its bytes is not under its size.
  `TestNativeRunSucceeds` finds the exact sum. The rule for older runs therefore does not double a new one.
- **The SQL** is built from constants. The API returns no new field, and the change adds no route or permission.

**Messages**

- The new full-disk sentence is fixed text and one size. It quotes nothing of the backup, and `SafeReason` keeps it, and
  the sentence of stored results, as Olympos's own. The new log lines have byte counts only. The new texts in the UI are
  constants.

**The release workflow**

- The digest that is signed comes from the push that succeeded, also when a failed attempt printed one. Five failures
  end the job with exit 1, before signing. All attempts push the same file. Permissions, triggers and actions are
  unchanged, and `go.mod` and `go.sum` are not in the diff.

**Tests that prove security properties**

- **Sign-in timing.** The test now accepts one good round of three. It still fails in all three rounds when an unknown
  user skips the hash (ratio 0.04) and when the dummy hash costs 20% less (0.80). It is weaker only for differences
  near its 10% bound.
- **Stalled lookups.** The test still requires that the answer stalls, that it holds exactly one slot, and that the
  deadline frees it. It is stricter than before about the answer's status.
- **End to end.** The changes are the Azurite client's connections and the port-forward's error output. No assertion was
  removed. The Linux test keeps the full-disk case, with a cap, and adds the case that passes without it.

**Documented limits.** The model's statements about restore runners and the ingest endpoint are still true. The texts
that finding 2 names are out of date.

## Accepted trade-offs

These are stated in the docs or follow from the design. They are not findings.

- **One test may now fill almost all of a runner's free disk**, for up to its maximum duration, where it had about the
  estimate before. The runner is a VM of its own, one test runs at a time, and `cap_disk_bytes` is the control.
- **A failed test tells a reader of the job what the runner could give**, so roughly its free disk. The fit line and the
  *no runner has room* reason already say the same.
- **A target can inflate its own wire bytes** by sending objects again, which the run's byte limit does not count. Only
  its own estimate and cost change, and the request rate and the run's duration bound it.
- **The reserve is a guess.** It holds the writable layer (2 GiB by default) and an image pull. A larger
  `limits.rootfsBytes` can use it up. The runner's own check is made before the pull.

## Out of scope / not reviewed

- `internal/restore/test_e2e_linux_test.go` was read, not run: it needs Linux with XFS project quotas. So a real quota of
  the new size, a data root on a disk of its own, and a restore that fills it were not seen here.
- The end-to-end tests of `test/e2e` and the lab test of the candidate, which runs separately.
- The web tests, the type check and the pages in a browser: the checkout has no `node_modules`. The diff was read.
- The published artifacts of the tag: images, packages, charts and their signatures.
- The rest of the restore runner, the ingest endpoint and sign-in, which earlier reviews cover.

## Verdict on rc.1

**Nothing blocks the final tag.** The review found no Critical, High, Medium or Low finding, and five Info findings. The
change keeps the model's guarantees: a runner cannot draw tests by what it reports, a test's disk stays bounded by a
quota on its volume, and the ingest endpoint's scope and byte limit are as they were.

Findings 1 and 2 share a cause worth knowing: the code for several tests on one runner cannot be reached with today's
two restore slots. Correct the text about `perRunner` with this release if it is cheap. Fix finding 1 before the number
of slots can be raised.

The disk quota on a real XFS data root was not exercised in this review. The lab test should show it before the final
tag: a test's volume with the quota in `disk_bytes`, and the free disk of a runner whose data root is on its own disk.

## Summary

| # | Severity | Title |
|---|---|---|
| 1 | Info | A runner's reported numbers are not checked; the new bookings can overflow the placement query |
| 2 | Info | `perRunner` above 1 halves a test's disk for a second test that cannot start |
| 3 | Info | A data root the runner cannot see is measured on a parent, silently |
| 4 | Info | A job's view reads its whole run history |
| 5 | Info | The release-candidate rule does not watch the files that place tests and set their limits |
| 6 | Low | The new free disk could deadlock with the finish of a test (fixed in rc.2) |
| 7 | Low | A pause of the filesystem was read as the final free disk (fixed in rc.2) |
| 8 | Info | Leftover runs delayed the adoption of running ones (fixed in rc.2) |
| 9 | Info | Bounds and the check for a revoked runner had no test (fixed in rc.2) |
| 10 | Info | Texts that still divided by `perRunner` (fixed in rc.2) |
| 11 | Info | A failed update of the free disk does not stop the cleanup |

## Final state (v0.11.1)

v0.11.1 has the code of v0.11.1-rc.2 (43f813c): after it, only the changelog, the README and pages under `docs/`
changed, not the security model. No Critical, High, Medium or Low finding of the review is open.
