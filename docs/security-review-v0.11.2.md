# Security review v0.11.2

Independent review of v0.11.2-rc.1 (tag at `02cc1e5`) against v0.11.1: `git diff v0.11.1 v0.11.2-rc.1`, 62 files, about 2,300
added lines. It is read against [`security-model.md`](security-model.md), mainly *Restore runners: production data on a VM
with Docker* and *Native ClickHouse backups: the ingest endpoint*. The reviewer did not write the code. The review was done
on 2026-12-23, the [second look at its fixes](#second-look-the-fixes-for-rc2) on 2026-12-24. The diff touches `internal/ingest/`, the native
ClickHouse backup and restore code and the security model, so [Releases](development.md#releases) requires it before the final tag.

What the diff changes in the product:

- **A native read that broke off goes on.** The ingest endpoint serves `Range: bytes=<offset>-` of an object it checks as a
  whole, from within what the session read of it before. It keeps the SHA-256 of each 512 KiB block. A session reads at
  most 128 objects at once.
- **A backup records its databases' size** (`backup_runs.source_sizes`, the manifest, `source_bytes` in the API; migration 00068).
- **A restore test is placed by that size** (`least_bytes`, `source_bytes`; migration 00069).

**Method.**

- **What was read.** The whole diff, with the code around it: the ingest handler's path of a GET,
  `Session`, `chainSource`, `NativeRestoreSource`, `givenObjects`, `checkedObject`, the range readers of `internal/blob`,
  `runNative`, `nativeQuota`, `finishRunTx`, `ReapStale`, both engines' size queries, `latestTestNeed`, `needOf`, `pickRunner`,
  `ClaimTest`, `ExpireNotStarted`, `limits` and `testFit`.
- **What was run**, one package at a time, on macOS with the local development PostgreSQL and `-tags dev`:
  - the tests the diff adds or changes for the resumed reads, the read limit, the sizes, placement and the range readers' errors. They ran
    (`-v`) and pass;
  - `TestNativeReadGoesOn` on ClickHouse 25.8 in a container (a stall of 700 ms, a cut connection, an object altered before the break,
    one read at a time, an incremental's base). It passes. 24.8 was not run;
  - throwaway tests (`TestZZ…` below), some with `-race`;
  - the resume tests against three mutants of `native_chain.go`, with `go test -overlay` (no file changed).

No cluster, VM or remote system was touched.

## Findings

Line numbers are those of `02cc1e5`. No finding is Critical or High. The last column says what became of each.

| # | Severity | New? | Finding | Recommendation | State in v0.11.2 |
|---|---|---|---|---|---|
| 1 | **Medium** | New | **A database with a NUL in its name makes every logical ClickHouse backup of the whole server end as failed.** `finishRunTx` writes the sizes by database name as `jsonb` (`internal/backup/worker.go:440-446`). PostgreSQL refuses `\u0000` in `jsonb`, so the statement that finishes the run fails, and with it the record of the copies. ClickHouse accepts such a name, and an empty database is recorded too (size 0).<br>**Scenario.** A job backs up all databases of a shared ClickHouse server. Someone who may only create a database there runs ``CREATE DATABASE `a\0b` ``. From then on each run dumps and uploads everything, then cannot be finished. It stays *running* for 5 minutes, holds one of the cluster's backup places, and is then failed as interrupted. The copy is in the storage, but Olympos has no record of it: it cannot be restored from the UI, tested, or counted for the RPO. The alert is sent, but names the wrong cause; the real one is only in the server log (*finish backup run*).<br>This breaks the stated rule that reading the size never fails a backup (`SPEC.md:758`, `internal/backup/engine.go:76`).<br>**Verified** in two halves. `TestZZNULDatabase`: on a real ClickHouse 25.8 the engine's run succeeds and returns `{"a\u0000b":0,"default":0,"shop":4220}`. `TestZZFinishWithNULName`: `finishRunTx` with such a name fails (*unsupported Unicode escape sequence*, SQLSTATE 22P05) and the run stays `running`; the same outcome without sizes, as in v0.11.1, is recorded as `succeeded`. The two were not run as one. A native run of all databases records the names the same way; that was not run. | Never let the size fail the finish: before the run is finished, drop the sizes (unknown) when a name holds a NUL or is not valid UTF-8, and log it. Do it in one place for both engines. In `postgres.go:458`, also keep only names that were asked for: the server's answer is trusted for the names today. Add a test that finishes a run with such a name. | **Fixed in rc.2.** The sizes are dropped and logged when a name cannot be stored; PostgreSQL's answer counts only for the names asked for. `TestRunWithNameThatCannotBeStored` leaves the run `running` without the fix. In the lab such a backup finished in under a second. |
| 2 | Low | Older limit, much cheaper to reach now | **False sizes can keep other jobs' restore tests from starting.** A claim looks at the 20 oldest queued tests only (`testClaimCandidates`, `internal/restore/test_worker.go:64`, `:444`). A test that fits on no runner stays among them until `restoreTests.startWindow` (2 hours) ends. Until v0.11.1 a test needed a really large copy to fit nowhere. Now the target's word is enough: a copy of 1,000 bytes whose ClickHouse server claims 1 EiB needs at least 1.1 EiB.<br>**Scenario.** Someone with `operate` on one cluster has 20 jobs on a server that lies about `system.parts` and presses *Run test now* on each. No test of any other cluster starts for 2 hours, although a runner is idle; tests whose own window ends in that time fail as *did not start*. It can be repeated.<br>**Verified:** `TestZZFalseSizesHoldTheQueue`: with 20 such tests before it an honest 1 GiB test is not claimed; with 19 it is. | Do not let tests that fit nowhere fill the window: go on past them, or fail at once a test whose *least* is more than any runner that can run tests could hold with nothing on it. A bound per cluster also works. It can wait for a later release. | **Open**, for a later release; in the changelog. |
| 3 | Info | New text | **The security model is not exact on what a lying runner draws.** `docs/security-model.md:568-573` says that a test with no room elsewhere *goes to one that reports it*. A runner need not report the expected room. When none has it, *the roomiest* with room for *least* takes the test (`internal/restore/test_runners.go:706-718`), so reporting a little more than the others is enough. The bold sentence can also mislead: a runner that has room for a bloated database's test, and ran it until v0.11.1, no longer gets it when another one claims more.<br>**Verified:** `TestZZLyingRunnerDraws`, ten placements, an honest runner with 100 GiB and a lying one. A test placed as in v0.11.1 (60 GiB): 5 and 5. A 200 GiB database that needs at least 60 GiB: 0 and 10, also when the liar reports 199 GiB. A liar with a cleanup it never confirms makes such a test wait for half the start window; then the honest runner gets it.<br>The behaviour is the approved design. Only the text falls short. | Say it: *when no runner reports room for what the test is expected to need, the one that reports the most gets it, every time*. The comment on `runnerRow.FreeDiskBytes` (*never a reason to prefer it*) is out of date as well. | **Fixed in rc.2** (text and comment). |
| 4 | Info | New | **The memory for the digests is more than the documents say, and has no limit.** They say 64 MiB for 1 TiB (`CHANGELOG.md:48-49`, `docs/design/clickhouse-native.md:379`, `internal/backup/native_restore.go:622-624`). That holds for very large files only. Each object over 512 KiB also costs about 230 bytes: 121 MiB for 1 TiB of 4 MiB files, 291 MiB for 1 TiB of 600 KiB files. The chart's default limit is 1 GiB for the whole server, so a restore of a backup of several TiB can get the server killed, and the next try would end the same way.<br>A client cannot raise it past what the signed manifest lists, and it is freed with the session.<br>**Verified:** `TestZZDigestMemory`, by the heap. The kill itself was not run. | Give the range (64 to about 300 MiB for 1 TiB) and say in `docs/clickhouse-backups.md` or `docs/configuration.md` to raise the memory limit for restores of several TiB. Today only the changelog tells an operator. | **Fixed in rc.2** (documents): [limits](clickhouse-backups.md#limits), changelog. |
| 5 | Info | New | **Two documents still say that `ingest.maxRunBytes` skips the size query.** `docs/configuration.md:218-219` (*the server does not read the databases' size at all*) and `docs/clickhouse-backups.md:152` (*which skips this query*). The query now always runs, and its failure is only logged when the key is set.<br>**Verified** by reading `nativeTargetState`; `TestNativeTargetState` shows it. | Correct both. | **Fixed in rc.2** (documents). |

**Findings 1, 3 and 5 of the v0.11.1 review.** The change makes none of them worse. The reported sizes are still held to 0 to 1 EiB, the
largest source size gives no overflow (`TestZZLargest`), and a test's quota is computed as before. The files that place tests
(`test_runners.go`, `test_worker.go`, `test_store.go`) are still not on the list in `scripts/security-model-paths.sh`. This release
changes placement again, and needed a candidate only because of its other files.

## Checked and found sound

**A resumed read**

- **No client gets a whole object that is not the signed one.** `TestZZClientNeverHoldsAnotherObject`: 400 rounds with four clients at once that
  break off at any byte, go on or begin again, over a destination that gives other bytes per request. Sizes 0, 1, one block less a byte,
  one block, one more, two blocks, and others. 1,389 whole objects, all the signed one; 2,260 reads failed. With `-race`, no race.
- **The order of blocks.** A block is recorded only as the next one, under a lock, and hashed from the same buffer that is sent. A block
  read again must be the same. The last one needs the signed SHA-256 of all of them, for every reader.
- **The tests prove it.** Without the comparison of earlier blocks, without the check of the last block, and without the check of the offset, the
  repository's own tests fail.
- **Other ranges are refused** before the object is opened: with an end, a suffix, several, a sign, a number past `int64`. An offset at or past the
  size, or past what was read, is 403 and does not stop the run. An object of one block is checked whole before a byte of it is sent, so any
  offset of it is harmless.
- **No new oracle.** The credential already lists and reads the same objects. Keys that the manifests do not list are refused as before.
- **A changed object.** Each open is pinned to the object's ETag; the digests bind reads across opens. NFS has no ETag, and the digests cover it.
- **The bound of 128** is released on every path: not served, missing, not resumable, a bad range, an empty object, a client that stops
  reading, goes away, or goes away from a stalled source (`TestZZReadsAreReleased`, with a limit of 1). A read over the limit gets 503 and the
  run goes on. The buffers are at most 64 MiB for a session, 256 MiB for the default `ingest.maxRuns` of 4.
- **The end of a session.** A read checks the session before each chunk. A new session has its own source, so no digest outlives it.
- **The log.** `broke_off` has the source's or the connection's error. The storage errors of Azure and S3 pass through the same cleaning as before
  (their tests pass), which takes the query (the signature) out of URLs. A write error holds the client's address and port. It goes to the server log only, not to
  the API or the UI.

**The databases' size**

- **False sizes.** Negative, unreadable, past 1 EiB in all: unknown, or for a native run without `ingest.maxRunBytes` a failed run, as before.
  ClickHouse's answer counts only for the databases asked for.
- **The queries.** Names are quoted for ClickHouse and a parameter for PostgreSQL. No new right is needed. PostgreSQL has 30 seconds; the connection
  is closed before the dump. ClickHouse has the run's own limit, on tables a run already reads.
- **Who reads it.** The sum is on the run, under the same permission as its other sizes. The names are in the database and the manifest, not in the API.
  Olympos never reads the size back from a manifest, so whoever can write to the destination cannot change placement.
- **The byte limit of a native run** follows the same size, without materialized views twice. It got tighter, not looser.

**Placement**

- **Who can run a test** is unchanged: not revoked, isolated, connected here, no pending cleanup, within `perRunner`, and room for *least*. The rows are
  locked and the booking is written in the same transaction.
- **A lying runner** gets no larger quota than its report, and its own admin cap still counts. Revoking it ends the wait.
- **An offline runner** is not waited for.
- **Messages.** The new sentences are fixed text and sizes. The UI renders them as text.

**Migrations and old versions**

- Both add columns that may be `NULL`; down drops them. A test queued before them is placed by its estimate (`TestZZMigrationsDownUp`, which runs the files'
  own statements). Agents, runners and `proto/` are not in the diff.

**Changed tests**

- The restore test no longer fails when ClickHouse sends a range, since one is served now; new tests prove what may be served. The changes in
  `internal/promread` and the web tests fix the clock or wait for a query, and drop no assertion. No security test proves less.

## Accepted trade-offs

- **A lying runner gets the tests that no other has the expected room for.** Approved in the design; before, it got its turn only.
- **A wrong block, given once by the destination, fails the restore**, although a second read would be right. It fails closed.
- **A break in the first tries costs a whole block again**, so a client can make the server read a block of 512 KiB for one byte. The rate limit and the
  bound of 128 hold it.
- **The target's word decides where its tests run.** It can send them to a larger runner or none. Finding 2 is what goes beyond its own tests.

## Not reviewed

- The lab test of the candidate, which ran separately ([below](#lab-tests)), the end-to-end tests, and `TestNativeReadGoesOn` on ClickHouse 24.8.
- Real Azure and S3 destinations with a break in the middle of a block.
- The web tests, the type check and the pages in a browser: the checkout has no `node_modules`. The diff was read.
- The published artifacts of the tag.
- What earlier reviews cover and this diff does not touch.

## Verdict on rc.1

**Finding 1 should be fixed before the final tag.** It is new in this release, someone with few rights on a shared ClickHouse server can use it to stop
the backups of all its databases, and it breaks a rule the release states. The fix is small. A second candidate needs a focused check
of that fix only.

Nothing else blocks. Finding 2 can follow in a later release. Findings 3, 4 and 5 are corrections of documents, best made with the fix.
The part with the highest risk, the resumed read, held against everything that was tried.

## Second look: the fixes for rc.2

The same reviewer read the fixes before the second candidate was tagged: three commits after rc.1, then one more that answers what this look
found. Besides the review's findings they fix two defects of the rc.1 lab test: a restore failed when the destination cut the connection in
the middle of an answer, and a restore test could get less disk than it was placed for.

| # | Severity | Finding | State in v0.11.2 |
|---|---|---|---|
| 6 | **Medium** (reliability) | **A test placed for its expected need could be refused by its runner.** The first fix gave a test its whole need up to the last byte of the free disk, but a runner starts a server only with 1 GiB on top. With less than that between them the test always ended as *no_space*. | **Fixed before rc.2.** Placement, the job form and the limits count that GiB, from one constant shared with the runner. 936 random placements and 747 cases of a disk that shrinks after the claim: every test that fits can start |
| 7 | Low | **On S3 a request without an answer was repeated three times over**, on top of the client's own four tries: 13 requests instead of 5, and by reading up to 24 minutes instead of 8 on a storage that never answers. | **Fixed before rc.2**: 5 requests, as in v0.11.1 |
| 8 | Low, older | **Text from a target can still make a run's finish fail.** A NUL or invalid UTF-8 in an error message or a server version leaves the run *running* for five minutes, and it is then failed as *interrupted*. An error loses no backup, as that run had failed. With such a version the stored copy is not recorded; only a server that lies about its version sends one. | **Open**, for a later release; in the changelog |
| 9 | Info | **The rest of a read was taken on trust.** A storage that ignores `Range`, or gives no ETag, could give wrong or mixed bytes. Native reads and the hash of logical copies would have caught it. | **Fixed before rc.2.** The answer must say that it starts at the offset asked for, and without an ETag the rest is not asked for |
| 10 | Info | A reader that goes away in the last try could see a storage failure. | **Fixed before rc.2** |
| 11 | Info | The log line did not name the object; PostgreSQL's size query took an answer that leaves a database out. | **Fixed before rc.2** |

**What held.** Byte counts are right for short and long answers, and nothing is written past the length asked for. An object replaced between two
requests is refused on both storages. An answer such as 404 or 412 is not asked for again. The SAS signature was in no error and no
log line. A test's disk is never more than its booking, the free disk or the admin cap.

**The new check of the answer's range** refused nothing on MinIO (single and multipart objects) and Azurite. It refuses only what the HTTP
standard forbids, with a clear error.

**Verdict on rc.2:** nothing blocks the tag.

## Lab tests

Both candidates were tested in the lab: a server on Kubernetes, a restore runner on its own VM, MinIO and Azurite as destinations, and ClickHouse 24.8. A proxy
delayed, cut or changed chosen answers. Content was compared by row counts and two hashes over all rows.

**rc.1**

- The defect of v0.11.1 was repeated first: one silence of 700 ms in a 120 MB object failed the restore.
- Every read that ClickHouse gave up, and every cut of its connection, was gone on with, on ClickHouse 24.8 and 25.8. The content was the same.
- A changed byte, before the break, after it, in the block that is read again or in the last one, failed the restore, 11 of 11 times.
- 20.1 GB restored three times: undisturbed, with one block in 500 late, and with ClickHouse's connections cut. The server used no more memory than before.
- The recorded size was what the server said, in all three kinds of backup. Rows from before the upgrade did not change.
- Found: a destination that cuts an answer failed the whole restore (Medium, in v0.11.1 too), and a test got 1.5 GiB where it was placed for 6.5 GB (Low).

**rc.2**

- Both defects were repeated on rc.1 and are gone. A restore passed with every answer of the destination cut once, and with 8 GB and one answer in 50 cut.
- An answer cut always fails the restore after three requests. A changed byte after a cut, and an object replaced between two requests, fail it too.
- A test gets the disk it was placed for, compared with the volume's own limit. No test ended as *no_space*, also at the edge of the 1 GiB.
- Found, all Low and in the changelog: a restore test or a restore of a database with a NUL in its name does not end properly; the job form names more disk than a
  test gets; new log lines that are plain text; errors that do not name the destination as the cause.

**Not tested:** a restore larger than 20.1 GB, two runners at once, and real Azure or AWS storage.

## Final state (v0.11.2)

v0.11.2 has the code of v0.11.2-rc.2 (ce02caa): after it, only the changelog, the README and pages under `docs/` changed, not the security
model. No Critical, High or Medium finding is open. Findings 2 and 8, both Low, are open for a later release.
