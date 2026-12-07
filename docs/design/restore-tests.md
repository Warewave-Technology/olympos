# Restore tests: restore the latest backup into a test server on a schedule

Status: **proposed**, waiting for the owner's approval before any code (RT0 of issue #182). The questions
for the owner are [at the end](#questions-for-the-owner).
Mockups: [restore-tests.html](restore-tests.html).

## Intent

A backup is only as good as its restore. Olympos checks a copy when it restores it (SHA-256, manifests,
CRC-32), and the restore itself compares ClickHouse row counts with the backup. But nobody knows that a
backup restores until someone opens a restore request, and that usually happens during an incident.

A **restore test** gives that proof on a schedule. It restores a job's latest backup into a test server kept
for this purpose and checks what was restored. Then it drops what it wrote and reports the result. When a
backup stops restoring, people learn it from a red Slack message on a quiet weekday. They do not learn it in
the middle of an outage.

The restore machinery exists (`docs/design/ui-restore.md`, `docs/design/clickhouse-native.md`): the restore
executor, the engines' restorers, the target inspectors and the agent tunnels. This design adds what an
unattended restore needs:
- an approval that lasts, and stays tied to the server it approved;
- a credential that outlives one request;
- a record of everything a run writes, made before it writes;
- cleanup of that, and nothing else;
- results that people see.

[What changes in the existing code](#what-changes-in-the-existing-restore-code) lists, for the builder,
where the existing restore does not fit as it is.

## Decisions taken with the owner

The plan in #182, which the owner accepted as the basis for this design on 2026-12-08:

1. **Engines: PostgreSQL and ClickHouse (logical and native).** Vault/OpenBao is out. A snapshot restore
   replaces the test Vault's tokens and unseal keys with the source's, so the target cannot be used again
   after the first test.
2. **A dedicated test target; names are not changed.** The test restores into a target kept for it, under the
   backup's own database names. A native restore's objects refer to other databases by name. Renaming the
   databases would test something other than a real restore.
3. **Approved once, by two people.** A test is set up like a restore request: a maker, then a checker who is
   another person, with the same roles. After approval it runs on its schedule without a new approval.
   Changing what it tests needs a new approval. The approval expires after `restoreTests.approvalTTL`
   (90 days by default).
4. **A standing credential.** The test target's admin login is kept for as long as the test exists: a Key
   Vault reference, or stored envelope-encrypted.
5. **What is checked.** ClickHouse: every restored table's rows against the backup's manifest. PostgreSQL:
   every table of the dump exists on the target and can be read; row counts are reported, not compared.
   Everything a restore already checks is checked too.
6. **Cleanup.** After the checks the test drops exactly what that run wrote, and never anything else. A failed
   cleanup is its own event. The next test does not start until the target is clean again.
7. **Scope: chosen databases.** ClickHouse table-level selection is not in v1.
8. **Resources.** A test counts as a restore against every limit. A restore request always goes first.

## Goals

- Set up a restore test for a PostgreSQL or ClickHouse backup job:
  - the test target and its credential;
  - the copy to read, for destination groups;
  - the databases;
  - a schedule;
  - a maximum duration;
  - a justification.
  A checker approves it on *Approvals*.
- On its schedule, and on *Run now*, the test restores the job's latest restorable copy into the test target,
  checks it, drops what it wrote and records the result.
- A result per database and per table: rows in the backup, rows restored, and what was left out, with the
  reason. Then the cleanup: what was dropped.
- Events for a passed test, a failed test, a failed cleanup, data left on a target, and an approval that runs
  out. They use the Slack layout with tones. The backups report shows each job's last restore test.
- Docs:
  - a *Restore tests* section in `docs/restore.md`;
  - the security model;
  - the events;
  - SPEC §10.4 and a spec-changes row;
  - lab screenshots.

## Non-goals

- Vault/OpenBao (decision 1).
- Creating, starting or sizing the test server. As with restores, the user deploys and annotates it, and the
  agent discovers it.
- Restoring under other names, into a database that already exists on the test server, or into a server
  that holds other data.
- Comparing PostgreSQL row counts with the source. Dumps do not record them; recording counts at backup time
  could be a follow-up.
- Comparing restored data with the live source (checksums of rows, sampling queries).
- Table-level selection, partition sampling, or restoring a point in time other than the latest backup.
- Restore tests of `olympos-self`.

## Anti-goals (failures even if everything "works")

- A test that drops or changes anything it did not write, on the test server or on any other server its name
  later points at.
- A test that restores into a server holding anything else: another restore, a backup job's data, an
  application's data.
- Production data left on a test server without a red event and a visible "cleanup pending" state, including
  objects the run did not manage to record.
- A test that reports a pass for a copy that is damaged, a table that is missing, or rows that differ
  (ClickHouse).
- One person setting up a standing copy of production data into another system, widening one (a new
  database, a new server, more runs), or keeping it after the approval has run out or the people who gave it
  have lost the rights.
- A test that delays a restore request during an incident.
- The test credential returned by the API, logged, or sent anywhere but the pinned test server.
- Usable production credentials copied to the test server, such as PostgreSQL role passwords.

## Constraints

- The existing restore rules hold for every test run:
  - verify before writing;
  - re-check the target;
  - no SQL text from a logical backup runs on the target;
  - the native allowlist;
  - Keeper paths under `/olympos-restore/<request id>/`.
- Authorization, with no new roles:
  - the **maker** needs `read` on the job's cluster and `operate` on the target's cluster;
  - the **checker** must be another person, not a guest, with `operate` on both clusters. People are
    compared by `principal_id`, as for restores.
  - There is no break-glass: a test is never urgent.
- Limits:
  - a test run counts against the server's two running restores and against the target cluster's
    `backup.perClusterConcurrency`;
  - one approved or running restore per target still applies.
- Plain pgx, goose migrations (merged migrations are immutable), append-only audit. English in code, docs
  and UI.
- The release that ships this changes the security model. It needs an RC, a focused lab test and an
  independent review (`docs/design/rc-rule.md`).

## Approaches considered

1. **A test object; each run is a restore request (chosen).**
   - A new `restore_tests` table holds the configuration and its approval.
   - Each run is a `restore_requests` row with `test_id` set, created already approved under the test's
     approval.
   - The executor, its lease and progress, the reaper, the per-target index, the limits and the result view
     are reused, with the changes listed below.
2. **A separate executor for tests.** It would be cleaner to read, but it would copy the lease, reaper,
   progress and limit logic that took several review rounds to get right. Rejected.
3. **A test as an option of the backup job.** It would be fewer screens. But a job is edited without
   approval today, so the job edit would have to become a maker/checker flow, or the test's approval would
   live apart from the setting it guards. Rejected.

## Design

### The test server, pinned

A target id is computed from cluster, namespace, Service and port (`internal/agent/discovery.go`). Whoever
may change that Service in Kubernetes decides which server answers. A standing approval must guard **a
server**, not a name.

- **Server identity.**
  - At *Check target* the inspector reads the server's identity: PostgreSQL `system_identifier` from
    `pg_control_system()`, ClickHouse `serverUUID()`.
  - The approval records the identity and the checker sees it.
  - Every run, and every cleanup attempt, reads it again before its first write or drop. A different
    identity stops the run or the cleanup before anything is sent: `the test server changed: approve the
    test again`.
- **TLS.** The approval records whether the connection is verified TLS (a CA certificate and the server name,
  as for restores), and the checker sees it. Without TLS the identity guards against mistakes, such as a
  Service pointed at another server, but not against someone who controls the test namespace and answers
  with a fake identity. Whether verified TLS is required is [question 1](#questions-for-the-owner).
- **Object identity.** Each database the run creates is recorded with its identity right after `CREATE`:
  PostgreSQL's database oid, ClickHouse's database UUID (`Atomic`). The same goes for PostgreSQL roles (role
  oid). Cleanup drops an object only while the name still has the recorded identity.

### Data model (one migration)

- **`restore_tests`:**
  - **What is tested:** `id`, `job_id` (→ `backup_jobs`), `target_id` (→ `targets`), `destination_id` (→
    `destinations`, nullable: the copy to read; null takes the restore guide's default),
    `databases text[] NOT NULL` (explicit, never empty).
  - **The pinned server:** `server_identity`, `tls_verified bool`, `keeper_isolated bool` (ClickHouse; see
    [Replicated tables](#clickhouse-replicated-tables-and-keeper)).
  - **Native ClickHouse:** `native_excluded jsonb`, the objects the allowlist leaves out, as approved.
  - **When:** `cron`, `timezone`, `max_duration_seconds`.
  - **Access:** `options jsonb` (`tls_ca_pem`), `credential_id` (→ `credentials`, owned by this row
    alone).
  - **Approval:** `status`, `maker_principal_id`, `justification`, `checker_principal_id`, `decided_at`,
    `decision_comment`, `expires_at` (pending), `approved_until`, `replaces_id` (→ `restore_tests`),
    `ended_reason`.
  - **Scheduling:** `last_scheduled_for`, `last_run_now_at`, timestamps.
  - **Checks:** `CHECK (checker_principal_id IS NULL OR checker_principal_id <> maker_principal_id)`;
    `CHECK (cardinality(databases) > 0)`.
- **Status:**
  - `pending`: waits for a checker;
  - `active`: approved and running on its schedule;
  - `disabled`: approved, not scheduled;
  - `rejected`;
  - `expired`: a pending one past `changeRequests.ttl`; an approved one past `approved_until`; or one whose
    maker or checker lost the rights (`ended_reason`);
  - `superseded`: replaced by an approved change or renewal;
  - `deleted`.

  Rows are never removed, so the audit trail can always name a test.
- **Partial unique indexes:**
  - one `pending`, `active` or `disabled` test per job, not counting a pending row that replaces another;
  - one per target, with the same rule.
- **`restore_requests`** gains:
  - `test_id` (nullable → `restore_tests`);
  - `scheduled_for` (nullable), with a partial unique index on `(test_id, scheduled_for)`;
  - `intent jsonb`: what the run is about to create, written **before** each create (below);
  - `cleanup jsonb`: the cleanup's status, each statement's outcome, attempts and next attempt.
- **A test run's row.** The backup is picked when the row is queued, so the row's `source_*` columns, which
  are NOT NULL, are filled as for any request. `credential_id` stays null: the executor resolves the test's
  credential. So the rule that deletes a request's credential at every terminal state never touches it.
  `decided_at` is the time the row is queued, so restore requests approved earlier are claimed first.
- **The target stays reserved** while any test row on it is not `deleted`, `rejected` or `superseded`, or
  any of its runs has cleanup pending:
  - a restore request into it is refused;
  - a backup job on it is refused;
  - a second test on it is refused.

  Setting up a test is refused on a target that a job backs up, that a restore request uses, or that is a
  configured Vault. Another Service or port in front of the same server is a different target id: the
  identity check catches it. A test refuses a server whose identity another test has pinned.

### Setting up, changing and renewing a test

- **Setup.**
  1. The maker opens *New restore test* on *Backups › Restore tests* and picks a job (PostgreSQL or
     ClickHouse, not `olympos-self`) and a test target. The target must be discovered, of the same engine, in
     any cluster, not the job's own target, and not reserved.
  2. The maker gives the credential (a Key Vault reference or stored), an optional CA certificate, the
     databases, the schedule, the maximum duration and a justification.
  3. *Check target* runs without writing anything. The same checks run again before every test run:
     - the credential works;
     - the server's identity, and whether TLS is verified;
     - **the target holds no user database with user objects in it**, checking every database, not only the
       selected ones;
     - **none of the selected databases exists on the target**, even empty. A test never restores into an
       existing database, so it never has to undo writes into one. `postgres` (PostgreSQL) and `default`
       (ClickHouse) exist on every server, so they cannot be selected. A backup whose data is in them is
       tested on a server prepared without that database (PostgreSQL allows `DROP DATABASE postgres`),
       or left out.
     - PostgreSQL: whether the credential is a superuser; the dump's major against the target's (same or
       older);
     - native ClickHouse: the latest backup's chain verifies, and the objects the allowlist leaves out. Those
       are recorded in `native_excluded`.
- **Databases.** An explicit list, chosen from the latest backup's databases. A database added to the job
  later is not tested until the test is changed and approved again. A run tests the selected databases that
  are in the backup it reads; one that is missing from it fails the run.
- **The schedule** is a cron expression with a time zone, as for jobs. It may fire **at most once a day**; the
  default is weekly. A test reads a full copy and fills a server, so a test every hour is a mistake.
- **Maximum duration:** 6 hours by default, from 30 minutes to 24 hours. For native ClickHouse the limit is
  also capped at the ingest credential's lifetime (`ingest.maxRunDuration`).
- **Approval.**
  - The checker sees on *Approvals*:
    - the job and its cluster;
    - the test target, its server identity, and whether TLS is verified;
    - the copy;
    - the databases;
    - the schedule and maximum duration;
    - the credential's user name, never the password;
    - the CA certificate;
    - for ClickHouse, whether Keeper is isolated;
    - for native backups, the objects left out;
    - the check's findings;
    - the justification;
    - `approved_until`.
  - The dialog states the effect: *every run copies production data into the test target without asking
    again, until \<date\>*.
  - **Approve** sets `active` and `approved_until = now + restoreTests.approvalTTL`. **Reject** needs a
    comment. A pending test expires after `changeRequests.ttl`.
- **A change.** Any change to what the checker saw creates a new `pending` row with `replaces_id`. The
  approved row keeps running until the new one is approved. A change that keeps the credential copies it
  into a new `credentials` row, so rejecting the change never deletes the running test's credential.
  *Renew* is the same flow with nothing changed.
- **Rights at every run.** Before a run is queued, the maker's rights (`read` on the job's cluster, `operate`
  on the target's) and the checker's (`operate` on both, not a guest) are evaluated again. A principal
  that is disabled, deleted or has lost a right moves the test to `expired`, with that reason in
  `ended_reason`, and `restore_test.expired` is sent.
- **The approval runs out.** `restore_test.approval_expiring` is sent once, 14 days before `approved_until`.
  At `approved_until` the test moves to `expired` and `restore_test.expired` is sent.
- **Disable, expiry and delete.** A queued run is cancelled. A running one finishes, with its cleanup.
  - *Disable* stops scheduling. It is allowed with `operate` on either cluster, because stopping is always
    safe.
  - *Enable* needs the maker's rights and an approval that has not run out.
  - *Delete* needs the maker's rights and deletes the credential, unless cleanup is pending. Then:
    - the delete is refused;
    - an admin on both clusters can delete with *leave the data on the target*;
    - that sends `restore_test.data_left` (failure tone, routed like `restore_test.failed`) and is audited;
    - the target stays reserved until someone empties it and a check finds it clean.

### A test run

1. **Queue.** The backup scheduler (leader only) queues due tests. *Run now* queues the same way. The queueing
   transaction:
   - takes the job's latest backup run with a succeeded copy on the test's destination, including a
     repair's copy, as the restore guide offers. A dry run (`trigger = 'test'`) never counts.
   - inserts a `restore_requests` row: `approved`, the test's maker and checker, `decided_at = now`, and
     `scheduled_for` for scheduled runs.
   - when there is no such backup, records a terminal `failed` row (`no backup to test`).
   - when a run of this test is already queued or running, does not queue another. *Run now* answers 409.
   - queues nothing for an `expired`, `disabled` or `deleted` test.
2. **Claim.** `Claim` orders rows without `test_id` first, so a restore request always gets the next free
   slot. A test that has started is not pre-empted. A test run that has not started within
   `restoreTests.startWindow` (2 hours) ends `failed` with `did not start` and the reason: the agent was
   offline, a restore held the target, or the limits were full. It does not end with the 24-hour expiry
   of restore requests.
3. **Lock the target.** The run takes an advisory lock on the test target for its whole life. Cleanup
   attempts take the same lock, so a cleanup retry and the next run never overlap, even on two replicas.
4. **Finish an earlier cleanup.** A pending cleanup of an earlier run of this test is attempted first (step
   8). If it fails, the run fails without writing.
5. **Check the target.** These run inside the executor, right before the first write:
   - the server's identity;
   - every database is empty;
   - the selected databases do not exist;
   - native ClickHouse: the excluded objects equal `native_excluded`. A different set fails the run with
     `the backup's objects changed: approve the test again`, and the diff. A run does not record exclusions
     that nobody approved.
6. **Restore, recording intent first.** The existing executor verifies the copy, re-checks the target and
   restores. Before each object is created, the run writes what it is about to create into `intent`, and
   it refuses to create the object if that write fails:
   - each database;
   - each PostgreSQL role;
   - for native ClickHouse, the whole list of objects `RESTORE` will create, before `RESTORE` is sent.

   After each create, the object's identity is added. This replaces the best-effort flush of
   `Progress.Created`, which can fail silently. A run that passes the maximum duration is stopped, cleaned
   up, and fails.
7. **Check.** These come on top of what the restore checks:
   - **ClickHouse logical:** the restore fails a table when the rows it sent (the client's processed-rows
     count) differ from the manifest. The result shows that number per table as *rows sent*.
     - There is no `count()` afterwards. A table of a merging engine (Replacing, Summing, Aggregating,
       Collapsing) may lose rows to background merges after the restore, so a later count would fail a
       correct restore.
   - **ClickHouse native:** the restore compares every table's rows with the manifest. The result shows
     both numbers per table.
   - **PostgreSQL:**
     - every table of the dump's TOC exists on the target;
     - each ordinary, partitioned or materialized table (`relkind` `r`, `p`, `m`) is counted with
       `SELECT count(*)` under the run's deadline, and the count is reported;
     - foreign tables are listed as *not read*: they would reach whatever their restored server definition
       names, possibly production;
     - a table with row-level security that applies to the credential is marked, because its count may be
       short;
     - a table that cannot be read fails the test.
   - **Everything left out** (views of a logical ClickHouse backup, objects outside the native allowlist,
     roles that existed) is listed. It does not fail the test, because a real restore leaves out the same
     things. A test whose restore left out **every** table fails.
8. **Clean up.** Under the target lock, after the identity check, cleanup drops what `intent` lists and
   nothing else, each object only while its recorded identity still matches:
   - **PostgreSQL:**
     - from `template1`, `DROP DATABASE … WITH (FORCE)` for each database of the run;
     - then, for each role of the run, `DROP OWNED BY` in each database that is left, then `DROP ROLE`.
   - **ClickHouse:**
     - first, if a `RESTORE` with this request's query id still runs (`system.processes`,
       `system.backups`), it is killed (`KILL QUERY`, as a stopped restore does today) and the cleanup
       waits until it ends;
     - then `DROP DATABASE … SYNC` for each database of the run;
     - then the Keeper part, below.
   - Each statement's outcome is recorded in `cleanup`.
   - A cleanup that fails sets the run's cleanup to pending, sends `restore_test.cleanup_failed` once, and
     is tried again every `restoreTests.cleanupRetry` (1 hour).
   - When a later attempt succeeds, `restore_test.cleaned_up` is sent.
   - An object listed in `intent` without an identity (the run stopped between the intent write and the
     create) is dropped only if it exists and the empty check before the run proves it was not there.
     Otherwise it is reported and left alone.
9. **Result.** The run is `succeeded` only when the restore, the checks and the cleanup all passed; otherwise
   it is `failed`. `restore_test.succeeded` or `restore_test.failed` is sent; never `restore.*`.

**A stopped server.** The reaper fails a run left `running`, as it fails a restore (`interrupted`). For a test
run it sets cleanup to pending from `intent`. The cleanup retries, or the next run's step 4, drop it.

### ClickHouse Replicated tables and Keeper

A Replicated table in the test restore gets the Keeper path `/olympos-restore/<request id>/<db>/<table>`, as in
a restore. If the test server shares Keeper with production, an admin login on the test server can create
tables on any Keeper path, including production's. Then the test credential reaches further than the test
server.

- At setup the maker states whether the test server's Keeper is **isolated** from production. The checker
  sees it, and it is recorded as `keeper_isolated`. Olympos cannot verify it.
- With `keeper_isolated = false`, Replicated tables are **left out** of the test and listed as left out, with
  the reason. The rest of the database is tested. Whether this is the rule is
  [question 4](#questions-for-the-owner).
- **Cleanup.** `DROP DATABASE … SYNC` removes the last replica and its Keeper path. Then `SYSTEM DROP REPLICA
  … FROM ZKPATH` removes what is left under the run's prefix. The code asserts that every path starts with
  `/olympos-restore/<this request id>/` before sending it. The credential needs the `SYSTEM DROP REPLICA`
  grant, which the setup check tests. The lab e2e test proves that nothing is left under the prefix.

### PostgreSQL roles

`globals.sql` sets every role's production password hash. On a test server those hashes would sit for hours,
or for days if cleanup fails, and md5 hashes can be used as passwords.

A test therefore restores roles **without passwords and as `NOLOGIN`**: the role statements run with the
password and `LOGIN` taken out, which still tests the role definitions and memberships. Roles that exist on
the test server are left alone, as in a restore. A credential that is not a superuser restores no roles,
also as in a restore. Cleanup drops the run's roles after its databases (step 8).

### What changes in the existing restore code

The builder must not assume reuse "as it is". These need a change, each covered by tests:

- **`checkTarget`** fails when the request has no credential (`internal/restore/executor.go`). For a test run
  it resolves the test's credential.
- **`Claim`** orders by `decided_at` (`claim.go`). It must put requests without `test_id` first.
- **`recordStarted` and `finishTx`** always send `restore.*`. For test runs they send `restore_test.*` and do
  not append "databases created and left in place".
- **`ExpireDue`** expires an approved request 24 hours after approval. Test runs instead fail after
  `startWindow`, with `did not start`.
- **The target re-check** checks the selected databases (`CheckReport`). For test runs it adds every
  database, the server's identity and the `native_excluded` comparison.
- **`Progress.Created`** is best effort and lists databases only. Test runs use `intent`, written before each
  create, with identities.
- **`RestoreItem`** has totals per database:
  - logical ClickHouse sums the rows;
  - native ClickHouse keeps only the strings for mismatches.

  The restorers report per-table rows: rows sent (logical) and rows in the manifest and on the target
  (native).
- **The native per-request exclusion rule (R50)** compares a run's exclusions with the request's. Test runs
  compare them with the test's `native_excluded`.
- **The inspectors** read the server identity, and the PostgreSQL globals restore takes a "no passwords,
  `NOLOGIN`" mode.
- **`GET /restores`** leaves test runs out unless it is given `test_id`, so *Approvals* stays a queue of
  decisions.

### Secrets

- The test credential is stored like a restore request's: a Key Vault reference (recommended: a password
  rotated in Key Vault needs no new approval) or a `credentials` row encrypted with the KEK. Each test row
  owns its own credential row.
- The credential is deleted when the test is rejected, deleted, or expires while pending. An expired
  approved test keeps it for renewal, for at most `approvalTTL` after it expired.
- The API never returns it. Only the server reads it: at the check, while a run executes and for its
  cleanup attempts. It is sent only to the pinned test server.
- Native ClickHouse runs mint their own ingest credential per run, as restores do.
- `docs/security-model.md` gains:
  - a row in the secrets table;
  - a *Restore tests* section: the standing approval, the pinned server and its limits without TLS, the
    reserved target, the Keeper rule, roles without passwords, what a stolen test credential reaches, and
    why the approval expires and follows people's rights.

### API

- `GET /api/v1/restore-tests` and `GET /api/v1/restore-tests/{id}`: the configuration, the approval, the
  last run and any pending cleanup. Visible with `read` on the job's cluster.
- `POST /api/v1/restore-tests`: set up, with the credential write-only. `POST /api/v1/restore-tests/check`:
  check without saving.
- `POST /api/v1/restore-tests/{id}/change`: a change or a renewal. It creates the replacing pending row.
- `POST /api/v1/restore-tests/{id}/approve|reject|disable|enable|run|delete`.
  - **`run` (*Run now*)** needs the maker's rights. It is allowed once per day per test, plus once after
    each failed run.
- `GET /api/v1/restore-tests/{id}/runs`: the runs. Each run's detail is `GET /api/v1/restores/{id}`, which
  gains `test_id`, `intent` and `cleanup`.

### UI (mockups: [restore-tests.html](restore-tests.html))

- **Backups › Restore tests**, a new tab next to *Jobs* and *Runs*.
  - The tab header holds *New restore test*, the only button for it. The empty state explains what a test
    is and what to deploy first, without repeating the button.
  - Each row of the table shows:
    - the job;
    - the test target;
    - the schedule and the next run;
    - the last test (badge, when, and the age of the backup it restored);
    - the approval (active until, pending, expires in N days, expired);
    - the actions *Run now* and *Disable*.

  A row with cleanup pending shows a red badge.
- **The test's details:**
  - the configuration;
  - the approval (maker, checker, until), with *Renew…* and *Change…*;
  - the run history.
- **A run's result:**
  - the backup it read, and its age;
  - each step (verify, check, restore, checks, cleanup) with its status;
  - per database: per table, the rows (as above), then what was left out;
  - the cleanup: what was dropped.

  It is the restore detail page with a test header and a cleanup section. Server errors are shown as a
  restore shows them: code, name and the start of the first line.
- **Approvals:** a *Restore test* kind next to Vault changes and restore requests.
- **The issue said "the job page's section".** There is no job page today; jobs are a table. A tab keeps
  restore tests next to *Jobs* and *Runs* without adding one.

### Events, reports, metrics, audit

- **Events, each with a tone in `internal/notify/tone.go`:**

  | Event | Tone |
  |---|---|
  | `restore_test.requested` | info |
  | `restore_test.approved` | info |
  | `restore_test.rejected` | info |
  | `restore_test.succeeded` | success |
  | `restore_test.failed` | failure |
  | `restore_test.cleanup_failed` | failure |
  | `restore_test.data_left` | failure |
  | `restore_test.cleaned_up` | success |
  | `restore_test.approval_expiring` | warning |
  | `restore_test.expired` | warning |

  `restore_test.failed` carries `reason` as a wide field (`did not start`, `no backup to test`, `the test
  server changed`, a failed check). Each event's fields name the job's target and cluster, the test target,
  the run, and the backup run's time and age. There is no `started` event; the UI shows progress.
- **Routes:** the migration routes `restore_test.failed`, `restore_test.cleanup_failed`,
  `restore_test.data_left`, `restore_test.approval_expiring` and `restore_test.expired` to every channel
  that gets `backup.failed`, as 00023 did for `restore.failed`. `restore_test.succeeded` is routed nowhere
  by default; adding a route turns it on.
- **The backups report** (scheduled reports) gains a *Restore tests* section: per job, the last test, its
  result, and the age of the backup it proved.
- **Metrics:**
  - `olympos_restore_test_last_success_timestamp_seconds{job}`;
  - `olympos_restore_test_runs_total{result}`;
  - `olympos_restore_test_cleanup_pending`.
- **Audit:** the following are audited, with the job's and the target's clusters:
  - setup;
  - change;
  - renewal;
  - every decision;
  - disable, enable and delete (with or without leaving data);
  - *Run now*;
  - every cleanup statement;
  - every identity mismatch.

### Configuration

| Key | Default | Meaning |
|---|---|---|
| `restoreTests.approvalTTL` | `2160h` (90 days) | How long an approval lasts. 7 to 365 days. |
| `restoreTests.startWindow` | `2h` | A queued run that has not started by then fails as `did not start`. |
| `restoreTests.cleanupRetry` | `1h` | Interval of the cleanup retries. |

## Questions for the owner

My recommendation comes first in each. The design above is written with the recommendations.

1. **Verified TLS for test servers?** Recommended: **recommended, not required**. The checker sees whether it
   is verified, and the server identity catches a Service pointed at the wrong server. Requiring it also
   stops someone who controls the test namespace from posing as the server, but every test server then
   needs a certificate.
2. **A test never restores into an existing database, so `postgres` and `default` cannot be tested.**
   Recommended: **yes**. Undoing writes into an existing database cannot be done safely: it would lose
   extensions, settings, grants and anything written meanwhile. A backup whose data lives in `postgres` is
   tested on a server prepared without that database.
3. **Roles without passwords and `NOLOGIN`?** Recommended: **yes**. Production password hashes do not belong
   on a test server.
4. **ClickHouse with a shared Keeper.** Recommended: Replicated tables are tested only when the maker states
   that Keeper is isolated and the checker approves it. Otherwise they are left out. The alternative is to
   require an isolated Keeper for every ClickHouse test.
5. **Native backups whose objects change.** Recommended: the left-out objects are part of the approval. A run
   whose set differs fails with "approve the test again". SPEC §10.4 is amended to say so.
6. **Leaving data on a deleted test's target.** Recommended: only an admin on both clusters may do it. It
   sends a red event, and the target stays reserved until a check finds it clean.
7. **Rights and limits.**
   - Rights: a maker or checker who loses a right, is disabled or is deleted stops the test until it is
     renewed.
   - Schedule: at most once a day, and the schedule is part of the approval.
   - *Run now*: once a day, plus once after each failure.
   - Start: a run that does not start within 2 hours fails.
   - Credential: an expired approved test keeps it for at most another 90 days.

## Left to the builder

- The exact queries of the empty-target check per engine, of the identity reads, and how the PostgreSQL TOC
  lists tables for the existence check.
- How the per-table result is stored in `result`. It may grow large for databases with thousands of tables:
  keep the failures and the totals, cap the rest.
- The advisory lock key per target, and the intent write's format.
- Event payload fields, API error texts, UI copy within the mockups.
- The lab: a test PostgreSQL (prepared without `postgres`, to prove that path) and a test ClickHouse with
  its own Keeper.

## Milestones

- **RT0:** this document and the mockups. The owner approves them and answers the questions.
- **RT1:**
  - the migration, setup, approval, change and renewal;
  - the server identity and the target reservation;
  - the credential lifecycle;
  - rights at every run;
  - the API;
  - `docs/security-model.md`.
- **RT2:**
  - queueing and claim order;
  - the target lock;
  - intent records;
  - the run's checks;
  - roles without passwords;
  - cleanup, retries and the reaper;
  - the start window and the maximum duration;
  - the changes to the existing restore code listed above.
- **RT3:**
  - the events and routes;
  - the UI tab, dialogs, Approvals and run result;
  - the backups report;
  - the metrics.
- **RT4:**
  - the docs (`restore.md`, `findings-and-events.md`, `configuration.md`, SPEC §10.4, `spec-changes.md`, the
    CHANGELOG);
  - a lab e2e test that covers:
    - a PostgreSQL, a logical ClickHouse and a native ClickHouse test that pass;
    - a damaged copy that fails;
    - a target that is not empty and is refused;
    - a server whose identity changed and is refused, with no drop sent;
    - a cleanup after a stopped server, including an interrupted native `RESTORE`;
    - nothing left in Keeper;
    - roles restored without passwords;
  - screenshots.
- **Release:** an RC, a focused lab test and an independent review, then the final tag.
