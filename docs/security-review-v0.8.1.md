# Security review v0.8.1

v0.8.1 fixes native ClickHouse backups of `Replicated` tables that were altered: a part's `metadata_version.txt`
can have the bytes of a `count.txt`, and the manifest could not count that part. The change touches paths on the
security-model list (`internal/ingest`, `native_manifest.go`), so [Releases](development.md#releases) requires an
independent review before the final tag. v0.7.3 ships the same change, backported to `release/v0.7.x`, so this
review covers it too.

## The metadata_version.txt fix (2b54c8e)

Independent review of commit `2b54c8e` ("fix(native): a count.txt with the bytes of a metadata_version.txt is
counted") against its parent `f814372` (v0.8.0), read against [`security-model.md`](security-model.md). The
reviewer did not write the code. The review was done on 2026-12-15. The commit makes two changes:

- **What the ingest endpoint keeps.** It now keeps the body of every `data/…/metadata_version.txt` under the run's
  own prefix, up to 64 bytes each, the same as a `count.txt` (`internal/ingest/session.go:797`).
- **How an incremental's manifest counts rows taken from the base.** When a `count.txt` that is in the base
  (`use_base`) has a size and checksum that no `count.txt` of the base has, the manifest finds a file of the base
  chain with those bytes (`chainMeta.stored`, `native_manifest.go:806-834`). It reads that file through
  `in.Base.Read` and parses it as a row count (`baseCounts`, `:886-930`).

**Method.**

- **What was read.** The reviewer first read the model's sections *Native ClickHouse backups: the ingest
  endpoint*, *A signing key* and *The definition read is the one `RESTORE` runs*, then §5 and §7 of
  [the native design](design/clickhouse-native.md) and [security-review-v0.7.2.md](security-review-v0.7.2.md). The
  product code of the diff was read in full, together with the code around it:
  - `backupmeta.go`: `ParseBackupMeta`, `parseMetaFile`, `MetaFile.Written`, `holders`, `ParseCount`;
  - `native_manifest.go`: `BuildNativeManifest`, `sameContentSameBytes`, `chainMeta.meta`/`definition`/`stored`,
    `boundToBase`, `baseCounts`, `partRows`, `SignNativeManifest`;
  - `internal/ingest/handler.go`: `get`, `serveBytes`, `stored`, `newObject`;
  - `Session.CaptureLimit` and `Session.Capture`;
  - `internal/backup/native.go` (how the worker builds `NativeManifestBase`);
  - `native_chain.go` (`chainSource.Open`/`read`, `checkedObject`).
- **How findings were verified.**
  - A throwaway Go test, in a copy of `2b54c8e` made with `git archive`, over `BuildNativeManifest` with the
    package's own test helpers (`mvFull`, `mvIncr`, `partRun`, `fileXML`). This covers findings 1, 2 and 3.
  - A precise trace through the code, where a finding says so.
  - ClickHouse's own lookup (the first file a `.backup` lists with a size and checksum) is taken from the model and
    from security review v0.4, finding 1. It was not run again in Docker.
- **What was not done.** The existing unit tests `TestBuildNativeManifest*`, `TestParseBackupMeta*` and
  `TestCaptureLimits` pass on the copy. The Docker integration tests and the end-to-end test of the change were
  read, not run. Nothing ran in the lab or against a cluster. No sub-agent was used. The copy and the throwaway
  test are not kept. Nothing was committed, and no product code was changed.

### Findings

Line numbers are those of `2b54c8e`.

| # | Severity | Finding | Recommendation | Status |
|---|---|---|---|---|
| 1 | Low | **`chainMeta.stored` does not pick the file ClickHouse reads, so a hostile base `.backup` makes the manifest sign a row count that `RESTORE` will not produce.** ClickHouse finds a file of a backup by size and checksum, from the *first* file the `.backup` lists with them (`holders`, `backupmeta.go:120`; the model's *The definition read is the one `RESTORE` runs*). `definition` follows that rule. `stored` does not: it scans every file of base run k (`native_manifest.go:813-827`) and returns the first one written whole (`:818`). It treats a file held whole in the base (`:824`) as "go to run k-1" only when no written one follows, and it skips an append. Nothing refuses a run whose `.backup` lists one content as `use_base` first and as written (or appended) later. `boundToBase` only checks that the pair exists in the base. `sameContentSameBytes` (`:696`) compares written files only. ClickHouse never writes such a `.backup`; a target that controls the XML can. **Verified** with the throwaway test, on a chain full → mid → last:<br>(a) mid lists `all_1_1_0/metadata_version.txt` ("2", `use_base`) first, then a written `columns.txt` with the same size and checksum and the body "9". Both runs build. Last's new `count.txt` with that content is signed as **9 rows**. ClickHouse reads mid's first holder, then the full's "2".<br>(b) mid lists an append (`base_size` 1, the full's "2", then "3") first, then a `use_base` file of the same content. `stored` skips the append and goes to the full, whose written file holds "55". The manifest signs **55**; ClickHouse reads "23".<br>The same gap exists before this commit, shown with the same test: `baseCounts`' `byContent` (`:890-901`) takes the first *`count.txt`* of a content in the last base, not the first file. In addition, `partRows` reads a run's own written `count.txt` (`:952`) even when an earlier `use_base` entry of the same content is listed before it. In that test, mid's own manifest signed 9 rows for a part that `RESTORE` gives 2. The commit widens this from `count.txt` files to any file of any run of the chain. **Impact:** the signed `PartRows`/`Rows` are not the backup's. The post-restore row check then fails the restore (fail-closed). A target that can do this can already spoil its own backups, so no cross-run or cross-database effect was found. It breaks the rule that the manifest holds what `RESTORE` reads, which the model states for definitions. | Resolve by ClickHouse's rule. In `stored`, use `c.holders[k][content]` and the switch from `definition` without the name check: holder written whole → that object; holder whole in the base → k-1; anything else → refuse. In `baseCounts`, take the first holder of the last base's `.backup`: its `PartRows` if it is a `count.txt`, otherwise the same resolution. Better still, refuse in `ParseBackupMeta` (incremental) any `.backup` in which two files of one size and checksum differ in `use_base`/`base_size`/`base_checksum`. This generalises `sameContentSameBytes` to entries that are not written, closes the pre-existing case for a run's own `count.txt` and `data_file` too, and makes every holder of a content equivalent. Add (a) and (b) as refusal cases to `TestBuildNativeManifestMetadataVersion`. | Fixed |
| 2 | Low | **The new lookup costs quadratic CPU and one storage read per `count.txt`, with no cache.** Each `count.txt` that misses `byContent` calls `stored`, which walks every file of the base `.backup` (`:813`), then calls `c.body(key)` (`:920`). That is `in.Base.Read`, a blob open and a SHA-256 check (`:1024`, `native_chain.go:477-492`). Nothing is cached per content, so N such `count.txt` files mean N scans of up to M base entries and N reads of the same object. **Verified** with the throwaway test: a base with 3·n empty `<file>` entries before the holder, and a run with n `count.txt` files `use_base` on one `metadata_version.txt` content. n = 2000 took 30 ms, 4000 took 87 ms, 8000 took 303 ms: about ×3.5 per doubling, about 1.6 ns per comparison, and exactly n reads of the one base object. Empty files cost the attacker no upload, and `use_base` entries need no object. Two 64 MiB `.backup` files (about 1.3 M entries in the base, about 0.5 M `count.txt` in the run) extrapolate to roughly 15–20 minutes of one core in `BuildNativeManifest`, which checks no context, plus about 0.5 M storage reads. Signing has no deadline of its own (`native.go:718`). Before this commit, the step was a map lookup per `count.txt`. A benign backup reaches this path only for contents the base has as no `count.txt`, so it is cheap there. | Memoise the result per `contentKey` in `baseCounts`, so each content is resolved and read once. Find the holder through `c.holders[k]` (O(1)), which finding 1's fix gives. Optionally bound signing with a context deadline. | Fixed |
| 3 | Info | **`stored` accepts any file of the base, and its error quotes the bytes. The read limit is 64 MiB, not 64 bytes.** `stored` does not restrict the holder's name, so a definition of ≤ 64 bytes can be the file read. **Verified** with the throwaway test: a run whose `count.txt` is `use_base` with the size and checksum of the full's `metadata/db.sql` fails with *…its bytes in the base are "…/metadata/db.sql": … count.txt "CREATE DATABASE db ENGINE = Atomic" is not a row count*. Up to 64 bytes of a base file, a definition included, go into the run's error (`:926`, through `ParseCount`'s `clip`). The model keeps backup DDL out of a restore's errors (R52). The bytes are the same target's own and the error fails closed, so no leak across runs or targets was found. `SignNativeManifest` reads chain objects with limit `MaxBackupMetaBytes` (`:1024`) for this ≤ 64-byte case too. **Verified by trace:** the signed size bounds the read (`chainSource.Open` checks size and SHA-256), and run k's own build checked that the size is `f.Size` ≤ 64. | Accept only a holder under `data/` that is not a `metadata/*.sql`. Do not quote the bytes in this error (name the key only). Pass `maxCountBytes` as the limit when reading a count's bytes. | Fixed |

Nothing above Low was found. The reviewer checked these and found no problem:

- **Reads stay inside the verified chain.** `stored` returns `<base run>/<name>` only for a name `ParseBackupMeta`
  accepted (`validBackupPath`) and only when the base's verified manifest lists the key (`c.objects[k]`, `:820`).
  `SignNativeManifest` serves a body only from the run's own captures or from a run of the verified chain
  (`inChain`, `:1018-1023`). `chainSource.read` checks size and SHA-256 against the signed record.
- **Bounded data.** The resolution runs only for `0 < size ≤ maxCountBytes` (`:913`). A content that a `count.txt`
  of the base has without rows is refused (`counts`). A file held only after its base's bytes (an append) is not
  read whole, apart from finding 1(b). Bytes that are not a canonical decimal are refused (`ParseCount`). The
  `partRows` append path still requires `len(FormatUint(n)) == BaseSize`.
- **Fail-closed paths.** Every new branch returns `ErrNativeMeta` or a read error. None returns a default count.
  The new wrap in `partRows` (`:954-956`) keeps `%w`.
- **The ingest change.** `CaptureLimit` keeps `metadata_version.txt` only under the run's own `Write` prefix, and
  never for a restore (`Write == ""`). Kept bodies stay under the 64-byte limit and the 64 MiB total; a larger one
  stops the run (`ReasonCaptureLimit`), and ClickHouse writes a small decimal there. Serving the kept body back
  through `get` (`handler.go:930-932`) returns to the run's own credential only the bytes it uploaded; until now
  that GET was refused. The map overhead per kept body is not counted in the 64 MiB, which was already so for
  `count.txt`. The request rate and the run's byte limit bound it, so nothing new there.
- **Docs.** The CHANGELOG's security note describes what the code reads ("an object the base's signed manifest
  lists, a file the base wrote whole"). The design doc's phrase "the base chain's object that holds them" should
  name ClickHouse's first-holder rule once finding 1 is fixed.

### Resolution

All three findings are fixed in the commit after `2b54c8e`, in the same pull request, with the reviewer's cases
as tests (`TestBuildNativeManifestMetadataVersion`, *first holder*):

- **Finding 1.** The manifest now reads a `count.txt`'s bytes where ClickHouse reads them, the first file of a
  run listed with its size and checksum, in all three places:
  - `chainMeta.stored` takes the base run's first holder (`c.holders[k]`): written whole, or its `data_file`, is
    that object; whole in its own base goes one run down; an append is refused;
  - `baseCounts` takes the first holder of the last base: a `count.txt` counts as the base manifest's rows for it
    (a `count.txt` the base did not count is refused, as before), any other file goes through `stored`;
  - `partRows` takes the first holder of the run itself, so a run's own `count.txt` listed after a file of the
    same bytes in the base counts the base's bytes (the pre-existing case the reviewer showed).

  Case (a) now counts 2 rows, as `RESTORE` does, and case (b) is refused. The stricter `ParseBackupMeta` rule (refuse
  any `.backup` in which two files of one content differ in `use_base`, `base_size` or `base_checksum`) was not
  taken: ClickHouse decides `use_base` per file, and refusing such a `.backup` would fail backups that ClickHouse
  can restore, in a patch release; reading the first holder gives the same rows as `RESTORE` without refusing them.
- **Finding 2.** `baseCounts` resolves each size and checksum once and finds holders by map
  (`c.holders`, `c.names`), so the cost is one lookup per `count.txt` and one read per distinct content. The test
  checks that two `count.txt` files of one content read the base's object once.
- **Finding 3.** `stored` and `partRows` read only a holder under `data/`; a definition's bytes are never read as
  a count. When the bytes read are not a row count, the error names the file and does not quote them.
  `SignNativeManifest` reads a base `.backup` with its 64 MiB limit, a definition with 1 MiB and anything else, a
  count's bytes, with 64 bytes (`chainReadLimit`).
