# Security review v0.8

Independent review of the changes from v0.7.0 to `main` at 6fad196 (`git diff v0.7.0..6fad196`, PRs #205–#214),
read against [`security-model.md`](security-model.md) as it is on `main`. [Releases](development.md#releases) requires
it before the final tag. The reviewer did not write the code. It was done on 2026-12-14, before any v0.8 tag. Images
(except the six docs screenshots named below) and `web/dist` were left out of the diff. v0.8 is Vaults v2 (#203).
The release changes the security model in these places:

- **The request model** (V1, #206; SPEC §11.3–§11.4): one change request changes one secret path; at most one request
  is open per `(vault, mount, path)` (the partial unique index `change_requests_path_open`, migration 00045); eligible
  approvers are counted with `CheckDecide`; approve checks the base version again under the vault lock and fails the
  request with `conflict` without writing; the production confirmation is enforced by submit.
- **Preflight and the reuse oracle** (V1, #206; the model's new section [*Vault change requests: fingerprints and the
  reuse check*](security-model.md#vault-change-requests-fingerprints-and-the-reuse-check)): `POST
  /change-requests/preflight` fingerprints the values of a draft in memory; the maker's reuse check compares only with
  the maker's own applied values, the approver's with the whole history; fingerprints go only to a request's parties
  while it is open; legacy `cr.opened` activity rows are redacted in `GET /activity` and its search; preflight is
  rate-limited per principal and process; Slack's `cr.opened` and the new `cr.expiring` carry key names.
- **The read API** (V2, #207): `GET /vaults/{id}/secrets` (paged, filtered and sorted on the server), the secret's
  detail with who wrote each version and key, and the search by key name.
- **The browser's draft** (V3, #212): values in masked, uncontrolled textareas and React state only, the leave guards
  and the `pagehide` scrub.
- **The lab test, the docs and the screenshots** (V4, #214), including the e2e helpers' token redaction.
- **Restore tests** (#208, migration 00046): a PostgreSQL test runs the line of the dump's `pg_dump` when it is newer.

#211 (the v0.7.1 notes) and #213 (a ClickHouse design, nothing built) change no code.

**Method.** The reviewer read [security-review-v0.7.md](security-review-v0.7.md) first, then the design
([vaults-v2.md](design/vaults-v2.md)) with its *Decisions after approval* and *Implementation choices*, SPEC §11 and
the model's new section and residual risks. Data flows were followed end to end:

- secret values: from the draft's textareas (`DraftEditor.tsx`, `useDraftGuards.ts`, `ReviewStep.tsx`) through
  `decodeDraft`, `preflight` and `runChecks` (fingerprint, zero, activity row, limiter) and `create` (checks again,
  seal, zero) to `approveTx`, `apply` (one merge `PATCH` with `cas`) and the scrub of every terminal state; every log
  line, error message, activity row, change event, outbox event and response on the way;
- fingerprints: every query that selects `hmac_fingerprint`, every response that carries one, and who can compute one
  of a value of their choice;
- maker ≠ checker, `EligibleApprovers`, `approveBaseCheck` and `conflictTx` under the vault session lock, the path
  lock and its race, the production confirmation;
- the read API: scope on every query, `LIKE` escaping, the sort whitelist, the columns selected;
- migrations 00045 and 00046, up and down, against data written by v0.7;
- the e2e helpers, `docs-tour.mjs` and the screenshots `start-14`, `start-17`, `start-17b`, `start-18`, `start-20`
  and `approvals`.

Every guarantee in the model's new section was checked against the code, and so were guarantees a reader would
assume. Each finding was verified in one of these ways:

- a throwaway Go test, run with `-tags dev` against the dev Postgres over the real approvals API (`apitest`, the
  real handlers, the fake inspector and applier the package's own tests use) (findings 1 and 3);
- a throwaway unit test of `ValidateItems`, `Plan` and `secrets.Fingerprinter` (findings 1 and 4);
- a precise trace through the code, said so in the finding.

The tests ran in a copy of the commit made with `git archive`, not in the checkout. The package's own `-tags dev`
tests of `internal/approvals`, `internal/vaults`, `internal/store` and the activity tests of `internal/server` passed
there; `go vet` on `approvals` and `vaults` was clean. Nothing ran in the lab or in a browser. No sub-agent was used.
The throwaway tests and the copy are gone, and nothing was committed with this review. No product code was changed.
Every finding was open when the review was written; the [resolution](#resolution) says what became of each.

## Findings

| # | Severity | Finding | Recommendation | Status |
|---|---|---|---|---|
| 1 | Medium | **One preflight call fingerprints 50 guesses, under a key that is the same for every vault, so the guess bound the model states is 50 times too low and is not tied to the vault.** `ValidateItems` accepts up to `MaxItems` = 50 items on one path (`approvals/machine.go:180`), each a `create` with its own key name and any value up to 64 KiB. `runChecks` fingerprints every create and replace item and returns them all in `items[].fingerprint`, also when a blocking check fails (`approvals/checks.go:257-272`). The limiter counts calls, not values (`api.go:74-86`, `:315`). `Fingerprint` is `HMAC-SHA256(key, value)` with one server-wide key (`secrets/hmac.go:24-30`, `app/app.go:371`): the vault, mount, path and key are not in it. So a `vault-maker` on **any** configured vault, on a throwaway path of a managed mount, gets fingerprints that compare with those of a request on any other vault. `POST /change-requests` is the same with 50 values per visible request, on any vault. **Verified:** a throwaway test over the real API. A principal with `vault-approver@env=prod` and `vault-maker@env=dev` read the fingerprint of a pending production request, then made 30 preflight calls of 50 `create` items each on the dev vault: 1,500 fingerprints came back, one of them equal to the production one (its value was among the guesses); the 31st call got 429. The `cr.preflight` rows were written on the dev cluster. **Impact:** the model says preflight *allows 30 guesses a minute*, that the person fingerprints guesses *as a `vault-maker` on the vault*, and that *beyond that* every guess costs one visible change request (`security-model.md:179-187`, `:995-997`). The real bound is 1,500 guesses a minute per principal and server process (2.16 million a day), from any vault the person may change, with the trail on that vault's cluster rather than the target's. A list of common passwords is tested in hours. The attacker needs a fingerprint of the target: an approver of a pending request in scope (the accepted residual risk), the maker, or a copy shared out of band (finding 2). Random, long values are not at risk. | Bind the fingerprint to where the value goes: an HMAC over a domain, the vault ID, mount, path, key and value. Every comparison Olympos makes (the maker's and the approver's reuse checks) is already per vault, mount, path and key, so nothing is lost; a guess then needs `vault-maker` on that vault and leaves its rows on that cluster. Stored pre-v0.8 fingerprints cannot be recomputed: keep a version column and compare those rows in the old form in memory only, never returned. Count the limit per fingerprinted value (for example 30 values a minute), not per call. Correct the model's numbers in both places. | **Fixed** in (this PR) |
| 2 | Low | **Fingerprints shared out of band outlive the request.** Decision 4 after approval limits who gets fingerprints from the API, and only while the request is open (`approvals/store.go:364-374`). The UI then asks the maker to share them: the submitted step shows *Fingerprints to share if asked* with a **Copy** button (`web/src/pages/vaults/SubmittedBanner.tsx:84-85`), and the review says the approver compares them *over a separate channel* (`ReviewStep.tsx:173`). A fingerprint pasted into a chat or a ticket stays there after the request closes, and once it is applied it is the fingerprint of the secret's current value. With finding 1, anyone who reads that channel and is a `vault-maker` on any vault can test guesses against it. The model's residual risk names only the approver of a pending request. **Verified:** by trace. | Finding 1's binding narrows this to makers of the same vault. Say in the model, and next to **Copy**, that a shared fingerprint lets a `vault-maker` of the vault test guesses for as long as the value is current. | **Documented** in (this PR) |
| 3 | Low | **Every preflight call over the rate limit writes an activity row.** Over the limit, `preflight` records `cr.preflight` with the outcome `rate_limited` before it answers 429 (`approvals/api.go:315-324`), after `decodeDraft` has read the vault. Nothing throttles those rows, and `activity_log` is append-only by trigger. **Verified:** in the test of finding 1, 100 more calls over the limit wrote 101 `rate_limited` rows. **Impact:** a `vault-maker`, or a script with their session, writes rows into the append-only log at request rate: they cannot be deleted, they bury the cluster's trail and grow the database. SPEC §11.3 asks for one row per call. The v0.7 review's finding 8 throttled refusal rows of runners for the same reason. | Write the `rate_limited` row at most once per principal and minute (with a count of the calls refused), and check the limiter before the vault is loaded. Adjust SPEC §11.3 and the model. | **Fixed** in (this PR) |
| 4 | Info | **The display fingerprint has no domain, and shares its key with local sign-in's lookup hashes.** `Fingerprint(v)` is `HMAC(key, v)`; `Sum(domain, v)` is `HMAC(key, domain ‖ 0x00 ‖ v)` (`secrets/hmac.go:24-42`). So the fingerprint of `domain ‖ 0x00 ‖ v` is the first 12 hex digits of `Sum(domain, v)`. `Sum` is the lookup key of recovery codes, setup tokens and session cookies (`localauth/codes.go:45-53`), and the native ingest credential's stored fingerprint is a plain `Fingerprint` (`ingest/session.go:300-301`), all under the one key (`app/app.go:371`, `:661`, `:727`). Preflight lets any `vault-maker` compute these prefixes for inputs of their choice. **Verified:** a unit test (`Fingerprint("local-recovery\x00ABCD")` equals `Sum("local-recovery", "ABCD")[:12]`). No exploit was found: those inputs are random, and no API returns the stored hashes, so only someone who already reads the database could compare. Also, `notify/events.go:136-137` still says that *HMAC fingerprints are fine* in an event's payload, against the new rule. | Give the display fingerprint its own domain (with finding 1), or derive a subkey per use. Update the comment on `notify.Event`. | **Fixed** in (this PR), with finding 1 |
| 5 | Info | **An approver's honest answer to a reuse warning tells the maker whether a guess was right.** `reuse_warnings` goes only to whoever may decide the request (`store.go:325-329`), and the approve page says *The new value of `<key>` equals a value written in vN* (`ApproveRequest.tsx:305-306`). A rejection needs a comment (`api.go:519-522`), and the comment is in the trail the maker reads. An approver who rejects with *reuses v7* tells the maker that their submitted value equals v7's. The model says that confirming a guess *takes two people: one to submit the guess and one to look* (`security-model.md:160-163`), which reads as needing a complicit second person; an honest one is enough. Each such guess costs a visible request and a decision, so it is slow and loud. **Verified:** by trace. | Say so in the model. Optionally, the approve page can say not to quote the version to the maker. | **Documented** in (this PR) |
| 6 | Info | **Zeroing a value in preflight and submit is best effort.** `secretValue.UnmarshalJSON` decodes the JSON string into a Go `string` and copies it to bytes (`approvals/api.go:128-134`); the string is immutable and never zeroed, and the decoder's buffer holds the whole body (`httpx/httpx.go:93-100`). The code says *best effort* (`api.go:124-125`); the model says that preflight reads each value *and zeroes it afterwards, also when the call is refused* (`security-model.md:149-150`). **Verified:** by reading the code. | Say *best effort* in the model: the copies the JSON decoder makes stay in memory until they are collected. | **Documented** in (this PR) |
| 7 | Info | **An `env` label that means production but is not `prod` or `production` is not treated as production.** `environment.Classify` matches only `prod`, `production` and the empty label (`environment/environment.go:24-37`); `prd`, `live`, `prod-eu` and `production-1` get the tone `other` and need no confirmation (`approvals/checks.go:196-199`). SPEC §11.3's table documents it, and a missing label fails safe. **Verified:** by reading the code. | Treat a value that starts with `prod` (and optionally `prd`, `live`) as production, or document that production clusters must use exactly `prod` or `production`. | **Accepted**, documented in (this PR) |
| 8 | Info | **The production confirmation is kept only in a column that the down migration drops.** Submit stores `production_confirmed` on the request (`approvals/api.go:403-406`); the `cr.opened` activity entry and the `opened` change event record only the vault and the items (`:432-436`). The down of 00045 drops the column (`00045_vaults_v2_requests.sql:53`). The append-only records never say that the maker confirmed a production change. **Verified:** by reading the code. | Add `production_confirmed` and the environment's label to `cr.opened`'s details and to the `opened` event. | **Fixed** in (this PR) |

## Resolution

Each finding was ruled on 2026-12-14, before v0.8.0-rc.1: fix 1, 3, 4 and 8, document 2, 5 and 6, and
accept 7. The fixes were written by Claude Code, not by the reviewer, each test first; the mechanisms beyond the
rulings are Claude Code's choices, which the owner may overrule ([spec changes](spec-changes.md), row 49).

| # | Resolution |
|---|---|
| 1 | **Fixed** in (this PR). A change item's fingerprint is now the display form of `HMAC(key, "change-item" ‖ 0 ‖ vault id ‖ 0 ‖ mount ‖ 0 ‖ path ‖ 0 ‖ key ‖ 0 ‖ value)` (`secrets.ChangeItemFingerprint`), so a fingerprint compares only with values of the same key on the same vault, and a guess needs `vault-maker` on that vault and leaves its rows on that cluster. Migration 00047 adds `change_items.fingerprint_version` (1 for rows written before, 2 from now on). The maker's check and submit compare a new value with version-1 rows in the old form, computed in memory and never returned, logged or stored; submit then gives a matching row (of an applied request, on the same vault, mount, path and key, a scope its `UPDATE` repeats) the bound form, which the approver's check compares. A draft over `MaxItems` is refused by validation without spending tokens. Preflight's limiter counts values: a bucket of 50 per principal (one full request) and one value back every 2 s, so 30 values a minute after a first 50; a call without a new value costs one. It runs before the vault is loaded, and `Retry-After` says when the draft's values fit. The model's two passages and SPEC §11.3 give the new bound. Tests: `TestChangeItemFingerprint`, `TestFingerprintBoundToVaultPathAndKey`, `TestLegacyFingerprintReuse`, `TestLegacyFingerprintKeptWhenNoMatch`, `TestLegacyUpgradeOnlySameKey`, `TestFingerprintVersionMigration`, `TestPreflightRateLimitCountsValues`, `TestPreflightRateLimitBeforeVault`, `TestPreflightOverMaxItemsSpendsNothing`. |
| 2 | **Documented** in (this PR). The model's residual risks say that a fingerprint shared out of band lets a `vault-maker` of that vault test guesses for as long as the value is current. The submitted step says it in one line next to **Copy**. |
| 3 | **Fixed** in (this PR). Over the limit, the `cr.preflight` row with the outcome `rate_limited` is written at most once a minute per principal, with `refused`, the number of calls refused since the previous such row. It goes to the draft's vault only when the caller may open requests on it, and carries no mount, path or key, since the limiter runs before the body is validated. SPEC §11.3 and the model say so. Test: `TestPreflightRateLimitedRowsThrottled` (100 refused calls in a minute write one row; the next minute's row counts 100). |
| 4 | **Fixed** in (this PR), with finding 1: the change-item fingerprint has its own domain, so it shares no input with `Sum`'s other domains. The comment on `notify.Event` says that payloads carry no values and no fingerprints. The native ingest credential's plain `Fingerprint` is unchanged: its input is random and never chosen by a caller. |
| 5 | **Documented** in (this PR). The model says that an honest approver who quotes a reuse warning in a rejection tells the maker their guess was right, and that each such guess costs a visible request and a decision. The approve page's reuse warning adds *Do not quote the version to the maker.* |
| 6 | **Documented** in (this PR). The model and SPEC §11.3 say that zeroing in preflight and submit is best effort: the copies the JSON decoder makes stay in memory until they are collected. |
| 7 | **Accepted**, documented in (this PR). The owner's design fixed the mapping. SPEC §11.3, [access.md](access.md#scopes) and the getting-started guide say that production clusters must be labelled exactly `env=prod` or `env=production`, that any other value is not treated as production, and that a missing label is. |
| 8 | **Fixed** in (this PR). The `cr.opened` activity row and the `opened` change event record `production_confirmed` and the environment's label (`environment`). Test: `TestOpenedRecordsProductionConfirmation`. |

## Accepted trade-offs

These were found as described and are stated in the docs. They are not findings.

- **An approver can test guesses against a pending request** with preflight, and the limiter is per process.
  [security-model.md › Residual risks](security-model.md#residual-risks) (the bound is corrected by finding 1).
- **Activity rows written before v0.8 keep their fingerprints in the database.** `GET /activity` drops them and its
  search does not match them (`activity/activity.go:126-147`); no other reader of `activity_log` returns details.
- **Slack's `cr.opened` and `cr.expiring` carry the secret's path and its key names** to the routed channels, whose
  members may have no Olympos login. SPEC §11.4 and §14; design *API and data*.
- **Preflight returns the eligible approvers' names and IDs to the maker.** Design: the review and the submitted step
  say who can approve.
- **A maker holds a path's lock until the request is decided, withdrawn or expires** (72 h by default); an approver's
  rejection frees it. Requests opened before v0.8 that span several paths stay outside the lock. SPEC §11.3.
- **Readers of a cluster see its `cr.preflight` rows:** key names, the outcome and the failed checks, `reuse`
  included (the maker is sending one of their own earlier values again). SPEC §11.3.
- **The approver's reuse warning names the version** whose value the new one equals, also a destroyed one: the
  approver may have written that value. Design, decision 1 after approval.

## Checked and found sound

- **Values.**
  - No value reaches a response, a log, an activity row, a change event or the outbox: the package's canary checks
    (`assertNoCanary`, over responses, logs and six tables) cover preflight and submit, and passed.
  - Preflight stores nothing but its activity row and the limiter's state. An unreachable vault answers 503 before
    any value is fingerprinted (`checks.go:223-240`), and no 503 writes a row. Every exit of `decodeDraft`,
    `preflight` and `create` zeroes the decoded values (within finding 6).
  - Error messages and field errors are fixed sentences; `httpx.Decode`'s error text is not returned.
  - Approve unseals in transaction 1, sends one merge `PATCH` with `cas` per path (`Plan`), zeroes after the call, and
    every terminal state scrubs (`rejectTx`, `recordFailure`, `finishApply`, `cancel`, `expireOne`; the trigger too).
- **The browser.** Values go only to `api.post` for preflight and create, never `useQuery` or `useMutation`; they
  live in React state only and are cleared after the send and on *Discard*. The textareas are uncontrolled (no value
  attribute or text node), masked, with no `name` and no form, `autocomplete="off"`, the password-manager and
  grammar-checker opt-outs, and are emptied on `pagehide` and refilled on a back/forward-cache `pageshow`.
  `beforeunload` and the router's blocker ask while a draft holds work. The URL holds only table state (`k_*`) and
  the path. The mocks load only behind `VITE_MOCK`.
- **Fingerprints.** `showFingerprints` gives them to the maker, and to whoever passes `CheckDecide`, only while the
  request is `pending`, `approved` or `applying`, in the list and in the detail. `cr.opened` records none. Slack
  fields are redacted and escaped, and multi-line values go in a code block.
- **The reuse checks.** The maker's compares only with the same principal's applied items on the same vault, mount,
  path and key (`ownFingerprints`). The approver's is computed only in `GetRequest` and only when `CanApprove`, which
  excludes the maker, guests and the other sign-in mode; it returns the key and the version, never a fingerprint.
- **Maker ≠ checker.** `CheckDecide` is unchanged. `EligibleApprovers` runs it on `LoadSubject` for every principal
  with an active grant, so stale grants, disabled accounts, guests and the other issuer drop out as on approve
  (`TestEligibleApproversMatchesApprove`).
- **Approve.** The base check runs on the vault session lock, before transaction 1. A moved base goes `approved →
  applying → failed` (`conflict`) in one transaction: no Vault call, nothing unsealed, values scrubbed. A Vault
  check-and-set refusal is `conflict` too. Requests without a path and `destroy_history` skip it, and `cas` still
  guards them. An unreachable vault decides nothing.
- **The path lock.** The partial unique index is the lock; a lost race is caught by constraint name and answered
  `path_locked` (`TestConcurrentCreateOnePathOneWins`). `destroy_history` and data requests lock each other.
- **The production confirmation** is enforced by submit, after the checks and before sealing, and stored only when the
  environment is treated as production.
- **The read API.** Every route goes through `visible` (read scope, revoked clusters excluded); every query binds the
  vault's ID; search filters vaults by read scope before it reads the index. User text is a bound parameter, escaped
  by `likeEscape` (backslash included) with `ESCAPE '\'`. `sort` and `order` come from a whitelist, `page` and
  `per_page` are bounded. No query selects `sealed_value` or `hmac_fingerprint`; `keys_changed` joins items on the
  version's own mount and path, so a legacy request's other paths do not show.
- **Migrations.** 00045 backfills only requests with one path, gives a collided path to the oldest open request,
  then builds the index; its down is symmetric (`migrations_vaults_v2_test.go`). 00046 adds a column with a default;
  a requeue clears it.
- **Restore tests (#208).** `pg_dump_major` comes from the backup's manifest and only selects a version line; the
  image is still chosen among images approved for that line, never an unapproved one. The note is Olympos's text.
- **The lab test and the docs.** `run` redacts token assignments and registered secrets in a failing command's
  arguments and output; `rv` redacts; the init output of a new Vault is not printed before its keys are registered.
  The screenshots show masked values, lab key names and fingerprints of lab values only. `docs-tour.mjs` dumps text
  only with `DEBUG`, and `innerText` does not include field values.

## Out of scope / not reviewed

- The lab end-to-end test (M3's Vaults v2 part) and the web UI in a real browser: password managers, session restore
  and the back/forward cache were not tried.
- Vault and OpenBao, as third-party code; `ReconcileApplying`, which this release does not change.
- #213 is a design with nothing built; its own questions belong to the v0.7.2 review it asks for. One note for that
  review: form A needs the restore credential to have `SELECT` on `system.zookeeper`, which on a shared Keeper reads
  every system's znodes, and the design's *Security model* section does not mention it.
- `web/dist` and the images other than those named above.

## Verdict

No Critical or High finding. Finding 1 should be fixed before the final tag, or the model's numbers corrected and the
risk accepted again in writing with its real bound: one preflight call fingerprints 50 values, and the fingerprint
is the same on every vault, so a `vault-maker` anywhere can test 1,500 guesses a minute against a fingerprint they
hold. Binding the fingerprint to the vault, path and key closes most of it, and also narrows findings 2 and 4.
Finding 3 is a small change. The Info findings are for the owner to fix or accept. The rest holds as stated: values
stay in memory and are scrubbed, maker ≠ checker and the eligible approvers share one rule, the base check and the
path lock hold under concurrency, and the read API reads no value or fingerprint and keeps to the caller's scope.

## Summary

| # | Severity | Title |
|---|---|---|
| 1 | Medium | One preflight call fingerprints 50 guesses, under a key that is the same for every vault |
| 2 | Low | Fingerprints shared out of band outlive the request |
| 3 | Low | Every preflight call over the rate limit writes an activity row |
| 4 | Info | The display fingerprint has no domain, and shares its key with local sign-in's lookup hashes |
| 5 | Info | An approver's honest answer to a reuse warning tells the maker whether a guess was right |
| 6 | Info | Zeroing a value in preflight and submit is best effort |
| 7 | Info | An `env` label that means production but is not `prod` or `production` is not treated as production |
| 8 | Info | The production confirmation is kept only in a column that the down migration drops |
