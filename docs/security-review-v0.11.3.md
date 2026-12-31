# Security review v0.11.3

Independent review of the code of v0.11.3-rc.1 (`123b26c`; the tag is at `43b3c7e`) against v0.11.2: `git diff v0.11.2 123b26c`, 95 files. Most of the
36,900 added lines are recorded test data. It is read against [`security-model.md`](security-model.md), mainly *Native ClickHouse backups:
the ingest endpoint*, and [the design](design/clickhouse-native.md). The reviewer did not write the code. The review was done on 2026-12-31. The
diff touches `internal/ingest/` and the security model, so [Releases](development.md#releases) requires it before the final tag.

The candidate was tagged after the review. `git diff --stat 123b26c v0.11.3-rc.1` names only `CHANGELOG.md` and `README.md`, so the
candidate has the code that was reviewed.

What the diff changes in the product:

- **A body that breaks off no longer stops a native backup** (#366). ClickHouse may send it again. A `PutObject` is dropped at every
  destination and written anew. Of the part in order, the bytes already written stay in the object: the part sent again must begin with
  them, by their SHA-256, and only the rest is written. A part sent again while the first try is still read waits for that one. One body
  may break off ten times.
- **A Traefik dashboard in place of Ingress NGINX** (#362), also in the war room. Migration 00070 moves the displays that showed the old one.
- **The rule for what is unusual now, and a replay tool** (#363). The server does not use them yet.

**Method.**

- **What was read.** The whole diff without the recorded answers, with the code around it: every path of a PUT and of a multipart upload in
  the ingest handler, `Session` (quota, spill, claims, expiry, repeats, kept bodies), `objectStream`, `nativeSink.Put`, `FanOut`, the three writers of
  `internal/blob`, the error paths of the S3 and Azure clients they use, the listener, `internal/displays` for the migration, and all of `internal/anomaly`.
- **What was run**, one package at a time, on macOS with the local development PostgreSQL and `-tags dev`. All of it passes:
  - `internal/ingest` whole, with `-race`; the native sink, run and quota tests of `internal/backup`, with `-race`; `internal/anomaly`,
    `internal/dashboards` and `internal/displays`; the migration and server role tests of `internal/store`;
  - `TestNativeBackupSendsAgain` on ClickHouse 24.8 and 25.8 in containers: a destination that stalls for 1.5 s, a cut `PutObject`, a cut part;
  - throwaway tests (`TestZZ…` below), most with `-race`;
  - the new ingest tests against 16 mutants, with `go test -overlay` (no file changed).

No tracked file was changed. No cluster, VM or remote system was touched, except `git fetch`.

## Findings

Line numbers are those of `123b26c`. No finding is Critical, High or Medium. The last column says what became of each.

| # | Severity | New? | Finding | Recommendation | State in v0.11.3 |
|---|---|---|---|---|---|
| 1 | Low (reliability) | New for parts; older for `PutObject` | **A first try that goes silent holds every later try, for as long as its connection stays open.** The endpoint reads a body without a time limit (`internal/ingest/handler.go:718`); only the end of the session cuts it. A part sent again now waits for the first try to end (`internal/ingest/multipart.go:363-376`). Until v0.11.2 it stopped the run at once (`multipart`). A `PutObject` sent again has waited like this before (`claimPut`, `internal/ingest/session.go:747-762`).<br>**Scenario.** A proxy or load balancer between ClickHouse and the endpoint loses the client's side of a connection in the middle of a part and keeps the server's side open. ClickHouse sends the part again and gets no answer. The run hangs, up to `ingest.maxRunDuration` (6 hours), and holds one of the `ingest.maxRuns` places. The log names nothing, as a request is logged when it ends. Without a middlebox, TCP keepalive ends such a connection after some minutes.<br>**Also:** a waiting try whose client has gone is not noticed. It keeps its connection and two goroutines, and counts as a lost body once it is let go. With 11 of them the run is stopped (`incomplete body`) although a sound try waits behind them. This is unlikely with ClickHouse, which waits long after its first try.<br>It fails closed: nothing wrong is stored. Only the run itself, its place and its connections are affected, and whoever holds the credential could always hold connections open.<br>**Verified:** `TestZZSilentFirstTry` (a whole second try has no answer after 12 s and the run is not stopped, for a part and for a `PutObject`; 50 gone tries leave 100 goroutines). `TestZZGoneWaitersCount` (after 9 gone tries the live one gets 200, after 11 it gets 403). The 6 hours, the proxy and keepalive are by reading. | Limit how long one `Body.Read` may wait, as `WithWriteTimeout` (2 minutes) does for a served object. Set the deadline before each read and clear it after, so that a slow destination does not count. The first try then ends as a lost body and the next one goes on. It can wait for a later release. | **Open**, for a later release; in the changelog and in [ClickHouse backups](clickhouse-backups.md). The lab test found it too. |
| 2 | Info | New text | **The limits of lost bodies are described as tighter than they are.** `docs/security-model.md:738-739` says that *the bytes lost so are bounded by the run's byte limit too*. That is true for a `PutObject` and for a part that waits on disk. It is not for the part in order, nor for a repeat of what is stored: there, the bytes sent again are read and hashed, but count nowhere. Nothing of them is stored twice, so only the network and the CPU pay.<br>Also, a run stopped because its *lost* bytes passed the limit says *the run wrote more than …; raise ingest.maxRunBytes* (`internal/backup/native.go:1102-1109`), which names the wrong cause.<br>**Verified:** `TestZZLostPartBytes`: with a limit of 1 MiB, a part of 1 MiB lost ten times at its last byte moves 11 MiB, and the upload completes. | Say that the byte limit bounds what a destination may be left with, and that one body can be read up to eleven times. Mention lost bodies in the quota error or in `docs/clickhouse-backups.md`. | **Partly fixed**: [ClickHouse backups](clickhouse-backups.md#when-a-native-run-fails) names lost uploads as a cause of the limit. The sentence of the security model is **open** (below). |
| 3 | Info | New path to an older gap | **The count of lost bodies has no limit of its own and is kept until the run ends** (`internal/ingest/session.go:687-693`). A body lost before its first byte costs nothing of the quota, and each new key or part adds an entry. At 200 requests a second with the longest keys that is about 4 GiB in 6 hours; the chart's default memory limit is 1 GiB for the whole server. Until v0.11.2 the first lost body stopped the run.<br>It is not worse than what the same client can do with empty objects, which cost about 1,170 bytes each against 1,080 here, and have no limit either.<br>**Verified:** `TestZZLostMapMemory` (by the heap), `TestZZManyLostKeys` (150 lost keys, limit 1,000 bytes, not stopped). The 4 GiB is a calculation. | Drop a body's entry when it arrives whole. Later, limit the number of objects and of lost bodies of a run together. | **Open**, for a later release. |
| 4 | Info | New | **The design of *Unusual now* says that nothing is built** (`docs/design/metrics-anomalies.md:3`). The rule, its queries and the replay tool are in this release; the job, the tables and the page are not. | Say that step 1 is built and that the server does not use it. | **Fixed** in v0.11.3. |

**The security model's sentence (finding 2).** `docs/security-model.md` still says that the lost bytes *are bounded by the run's byte limit
too*. It is corrected after v0.11.3: that file is on the security-model list, so a change after the candidate would need another candidate
([Releases](development.md#releases)). Until then, read it so: the limit bounds what a destination may be left with. The bytes of one body can be received
up to eleven times, which costs network and CPU, and nothing of it is stored twice.

## Checked and found sound

**What is stored is one signed body**

- **Random breaks, with tries that overlap.** `TestZZLostInterleavings`, with `-race`: 150 uploads of 1 to 5 parts, sent up to three at once in random
  order, with 877 broken tries cut at any byte, many at the same time as the next one, some from clients that had gone; and 150 `PutObject`s the same way. Each
  object was stored once with the right bytes. No race, no spill file and no spill budget left over.
- **The start that stays in the object** is compared before the first new byte is written, over all lost tries together. A shorter second body, an empty one, and
  one that differs in any byte before the break stop the run. The signed digest is then checked over the whole second body, not only its rest.
- **A part list cannot complete an upload** that holds the start of a part that was not sent again.
- **Real destinations.** `TestZZLostOnRealDestinations`: the handler with the native sink over MinIO and a filesystem at once, objects of 30 MiB. The client
  behaved as ClickHouse does: some tries cut at random, others given up when MinIO took nothing for a second. All four objects are the same on both, no
  destination was detached, no unfinished multipart upload was left on MinIO and no `.partial` file.
- **The read's own error does not reach a destination.** For a cut connection it is `io.ErrUnexpectedEOF`, which a client could take for the end of a short
  object. The sink gets another error. By reading, the Azure client commits nothing after it.
- **A network that changes bytes and then cuts** can only stop the run: the second body does not begin with the changed bytes. Over HTTPS it cannot change them.

**Limits and repeats**

- **The quota.** What is stored counts in full, once. Lost bytes are given back only up to the run's limit, and before the key is free for the next try. A dropped object
  that a destination may keep staged (Azure) is within that.
- **Ten losses for a body**, by key and part: a new upload of the same key does not start the count again. It holds for repeats of stored objects too.
- **The spill budget and the file** of a lost early part are given back.
- **The end of a run.** A stop, a revoke or expiry, and a new upload of the key, let the waiting tries go.
- **The kept bodies** (`.backup` and others) are collected anew for each try, so the signed manifest never reads a mix.
- **The log** has the byte counts, the times and the connection's error, which can hold the client's address. No header, no body, no secret.

**The tests prove it.** 15 of 16 mutants fail the repository's own tests: among them no comparison of the start, a shorter body taken, a start kept for the next part, a
start that shrinks, a completed upload that ignores it, the raw read error passed on, and each error in the charging. The one that survives removes the wait on
the session's end from a waiting part. The end of the upload, which a session's end causes, wakes it too; the difference shows only when a destination hangs.

**Traefik and migration 00070**

- The definition has fixed queries through the same guard and the same check of variable values as the others. Label values are shown as text.
- The migration changes only the items that name the old dashboard and keeps their cluster and range. It gives no display another cluster. Up and down are tested.
- **The changed role test proves no less.** It uses 00069, which alters a table, in place of the latest migration. The new sentence in `docs/install.md` is true: with
  only 00070 pending, a server that does not own the tables starts (run with an overlay).

**The anomaly code** is in no binary: `go list -deps ./cmd/...` does not name it. The replay tool sends only `GET`, limits what it reads, writes nothing,
and replaces unprintable characters in names. With `-hide-names` it prints no name and no Prometheus error.

**The documents.** The other claims of the changelog, `SPEC.md`, `docs/clickhouse-backups.md` and the design match the code. So does the
prepared changelog of rc.1: agents, runners, probes and `proto/` are not in the diff. The recorded Traefik answers hold only names of the test setup.

## Accepted trade-offs

- **A connection that breaks more than ten times for one body** still fails the run.
- **A client can make a destination take up to twice the run's byte limit**, half of it in objects that are dropped.
- **A display that showed one ingress now shows every Traefik service** of the same cluster, and the names on its certificates, to whoever sees the screen. Metrics are
  not sensitive by owner decision, and the changelog says *with every service*. An operator who wants less must edit the display after the upgrade.

## Open points of earlier reviews

The change makes none worse. Findings 2 (false sizes hold the test queue) and 8 (text from a target can fail a run's finish) of the v0.11.2 review are not touched
and stay open.

## Not reviewed

- The lab test of the candidate, which ran separately ([below](#lab-test)), and the end-to-end tests.
- Real Azure and AWS storage, and Azurite: the Azure path was read, not run with a broken body.
- A proxy or load balancer between ClickHouse and the endpoint (finding 1), and a ClickHouse that tries more than twice.
- Objects larger than 48 MB, and the memory of the server under many broken bodies.
- The web tests, the type check and the pages in a browser. The diff of the web code was read.
- Whether the numbers of the anomaly rule are good ones.
- The published artifacts, as there was no tag yet.
- What earlier reviews cover and this diff does not touch.

## Verdict

**Nothing blocks a v0.11.3 tag.** No finding is Critical, High or Medium. Finding 1 is a limit worth adding in a later release: it can make a run hang, but not
store a wrong object. Findings 2 and 4 are corrections of documents; finding 3 can wait.

The part with the highest risk, writing the rest of a part behind bytes that an earlier try left, held against everything that was tried.

## Lab test

v0.11.3-rc.1 was tested in the lab on 2026-12-31: the server on Kubernetes (a dev build of the tag, as release builds refuse dev mode), two clusters with the
published agents and probes, the published restore runner on its own VM, MinIO and Azurite as destinations, and ClickHouse 24.8 and 25.8. A proxy cut, held, slowed or
changed chosen uploads, before the endpoint and before the destinations. Stored files were compared by SHA-256 with the manifest and with ClickHouse's own
files, restores by row counts and hashes.

**Backups**

- The defect was repeated first, on v0.11.2's code: a file or a part cut once, or a destination silent for 5 s, failed the backup.
- The same cases pass on rc.1: whole files, first, middle and last parts, cut at any byte; an answer that was lost; every file and part of a backup cut once;
  incrementals; two destinations with one of them failing; 2.9 GB with a file of 1.2 GiB.
- Ten breaks of one body pass and the eleventh stops the run. No query was left in ClickHouse, no file on the server's disk and no unfinished upload in MinIO.
- A byte changed in what is sent again stops the run, before and after the break. The byte limit stops it too, also with lost bytes.
- The log tells a slow destination (`unread_ms` 5,046 to 18,698) from a cut connection (0 to 125). It held no password, key or signature.

**The rest**

- All seven panels of the Traefik dashboard and the war room's *Ingress 5xx rate* equal direct PromQL. Migration 00070 changed only the item with
  *Ingress NGINX*.
- Agents, probes and the runner of v0.11.2 work with the new server. Runs, copies and restore tests from before the upgrade did not change.

**Found**

| Severity | Finding | State in v0.11.3 |
|---|---|---|
| Low | Finding 1, on its own: a connection held open for 60, 120 and 300 s held the backup as long, without a word in the log. It then succeeded. When the network lost every packet of a connection, TCP ended it after 154 s. | **Open**, in the changelog. |
| Low, in v0.11.2 too | A part that arrives whole but changed stops the run, but the error says *upload aborted* instead of *bad digest*. Seen once. | **Open**, in the changelog. |
| Documents | ClickHouse gives up after some seconds, not one; `s3_use_adaptive_timeouts` needs a restart of ClickHouse. | **Fixed** in v0.11.3. |

**Not tested:** real Azure or AWS storage, the published server image, a shorter part with a valid signature (a unit test covers it), and Traefik's PodMonitor, own
buckets, WebSocket and SSE.

## Final state (v0.11.3)

v0.11.3 has the code of v0.11.3-rc.1 (43b3c7e): after it, only the changelog, the README and pages and pictures under `docs/` changed, not the security model. No
Critical, High or Medium finding is open. Finding 1 (Low), finding 3 and the security model's sentence of finding 2 (Info), and the lab test's error text
(Low) are open for a later release.
