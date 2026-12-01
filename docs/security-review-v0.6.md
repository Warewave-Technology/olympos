# Security review v0.6

Independent review of the changes from v0.5.0 to `main` at 454e749 (`git diff v0.5.0..454e749`, PRs #147–#153),
read against [`security-model.md`](security-model.md). [Releases](development.md#releases) requires it before the final
tag. The reviewer did not write the code. It was done on 2026-12-01, before the first v0.6 release candidate.
v0.6 is scheduled reports (#105), and it changes the security model in four places:

- **Report content leaves Olympos** (B–D, #147, #148, #150): a nightly metrics rollup, a JSON snapshot per run, and
  HTML and a Typst PDF rendered from it. These reach people who have no Olympos login.
- **Signed archive** (E, #149): the Key Vault key `olympos-report-signing`, a manifest signed as stored, an archive
  under `reports/<definition>/<period>/` locked for the report tier, and a view that reads the archive only.
- **`report-admin` and its scope rule** (F, #152): the scope rule is checked when a definition is saved, previewed,
  listed or viewed, and checked again against the definition's owner before each run.
- **Delivery** (G, #153): SMTP with a stored credential, the allowed recipient domains, Slack `files:write`, an outbox
  handler that runs inside the dispatcher's transaction, and *Send test to me*.

**Method.** Data flows were followed across components:

- report content, from each collector query through the snapshot, the HTML, the PDF, the email and the Slack
  blocks;
- the scope rule, from a grant through every endpoint that saves, lists, previews or views a report, to the
  scheduler's owner check;
- the archive, from signing through each upload and the read-back to the view, the PDF and delivery;
- delivery, from the queue through the outbox handler and the SMTP or Slack call to the final state;
- Settings › Email, from the form through the sealed password to the TLS connection and the sign-in.

Every guarantee in the security model that the diff touches was checked against the code, and so were guarantees
a reader would assume but the model does not state. Each finding was verified in one of these ways:

- a throwaway Go test, run with `-tags dev` against the dev Postgres where it needed a database: the in-repo
  `smtptest` server, the fake Slack API and the NFS archive of `delivery_test.go`, or the pinned Typst 0.15.1;
- a precise trace through the code, said so in the finding.

Part of the content review (collector queries, canary coverage, collection cost) was delegated to a sub-agent with no
other context. Each of its findings was checked here against the code. The tests it reported were run again where
they are cited, except the memory measurement in finding 3, which is quoted.

The throwaway tests are gone, and nothing was committed with this review. No product code was changed. Every finding
is **open**: the owner decides to fix or accept each one before the final tag.

## Findings

| # | Severity | Finding | Recommendation | Status |
|---|---|---|---|---|
| 1 | Medium | **The stored SMTP password follows a changed host.** `PUT /settings/email` keeps the stored password when the request leaves it empty (`in.Check(old != nil && old.passwordCredential != nil)`, `email/api.go:146`; `settings.go:134`; `Save` keeps `old.passwordCredential`, `settings.go:363`). Host, port, username and the private CA can change in the same request. Sign-in then sends the password to the new host (`smtp.PlainAuth`, `smtp.go:235`). The certificate check does not stop this: the private CA is a field of the same form, and a public certificate for the attacker's own name also passes. **Verified:** a throwaway test saved Settings › Email against the test server, then `PUT` a second `smtptest` server's host, port and CA with no password (200). *Send test* then answered 200, and the second server accepted `AUTH` as `olympos` with the canary password `CANARY-smtp-password`. **Impact:** the model says the credential is "never shown again". Anyone with an admin session, including a stolen cookie, reads it in one request. They can then send mail as the org's From address through its mail server, to any recipient and outside the allowed domains. `smtp.config_changed` and the activity row record the change. With the file's `email` block (`passwordRef`) the page is read-only, so this case is not affected. | Drop the stored password whenever host, port, username, encryption or the CA changes, and ask for it again (as browsers and most CI systems do). Say so in the form. | Fixed (#156) |
| 2 | Medium | **A definition narrowed from a wider scope carries the wider scope's previous period into its next report.** `collector.previous` (`collect.go:247-255`) reuses the previous run's `Current` facts as the "vs October" figures whenever a run of that definition and period exists, whatever its scope or type was. **Verified** (sub-agent's throwaway test, run again for this review): an October run over `all`, then the definition narrowed to `team=payments` and the November run made. November's snapshot has scope `team=payments` with `pay-1` only, but `previous.security.cis_clusters` is `[{data-secret-cluster 42.5}]`. The out-of-scope cluster's name is in `report.json`, and its score drives the HTML's "▲ 47.5 pt vs Oct". **Impact:** this breaks *Scope*: "its snapshot holds those clusters only". The report is visible to `team=payments` report-admins (`RunView.visible` checks only the selectors), archived, and sent to the recipients. The same applies to the install-wide access review and the counts of `Previous`. It needs someone with the wider scope to narrow the definition, which the model says must not open the wider reports. | Reuse the previous snapshot only when its `scope.selector` and `report.type` equal the definition's; otherwise compute it from `metrics_daily`. Add the narrowing case to the scope tests. | Fixed ([#157](https://github.com/Warewave-Technology/olympos/pull/157)) |
| 3 | Medium | **Every collection reads the whole install's `metrics_daily` window into memory, and the preview is not limited.** `Load` selects all rows of the window without a cluster or metric filter (`metrics.go:200`): six periods plus the lookback, about 650 days for a quarterly report. The scope is applied afterwards in Go. `GET /reports/preview` (`definitions_api.go:658`) runs a full `Collect` for each request, for any report-admin however narrow their scope. It holds one of the pool's 16 connections in a repeatable-read transaction, with no rate limit or timeout. **Verified** (sub-agent's throwaway test, quoted): with 1.92 M `cve.critical_open` rows, all on a cluster outside `team=payments`, one quarterly `Collect` for that scope allocated 1.9 GB (heap 1.28 GB) and found 0 relevant rows. At 192 k rows it allocated 179 MB, so the cost grows linearly. **Not verified:** how many rows a real install has. A cluster with many open critical CVEs adds one row per CVE and day. **Impact:** the chart's default limit is 1 GiB (`values.yaml:136-138`). A large install's quarterly run OOM-kills the server with no attacker involved, and a scoped report-admin can do the same with a few concurrent previews. A run that kills the process is never counted as a failure (`scheduler.go:151`, attempts rise only when `Collect` returns an error), so the next leader starts it again (by trace). | Filter in SQL by the scope's cluster IDs (plus the NULL rows for `all`) and by the metrics the type needs. Bound concurrent previews and give them a timeout. Count an attempt before collecting. | Fixed ([#157](https://github.com/Warewave-Technology/olympos/pull/157)). Also beyond the recommendation: open critical CVEs are read only on the periods' ends, which bounds an all-cluster report too. Previews and *Send test to me* share the bound: 2 at once per server (429), 30 s each (503) |
| 4 | Low | **A reply that the database refuses makes a delivery repeat forever, sending the report again each time.** `report_deliveries` allows codes 0 or 200–599 (`00041_report_delivery.sql:44`). The SMTP client cuts the reply text at 400 bytes, not at a rune boundary (`clip`, `smtp.go:334`). When `end` writes such a code or invalid UTF-8 (`deliver.go:251-257`), the statement fails. The savepoint then rolls back the rows of the recipients that were already accepted, and the handler is retried with the usual backoff, with no attempt limit (`handler.go:96`). **Verified** with two throwaway tests: an `RCPT` reply `699 odd` after an accepted `ok@contoso.com`, and a 550 reply whose text is 393 × `a` + `üüüü`. Five dispatches delivered five copies to `ok@`, and three dispatches three copies. The run stayed `pending`, and no `report.failed` was sent. **Impact:** a non-conforming or localised mail server sends the report to every accepted recipient once an hour for as long as the server runs, and nothing alerts. The same byte cut is in `Archiver.failed` and `Scheduler.generate` (`msg[:500]`, `archive.go:376`, `scheduler.go:213`). There the failed update leaves the attempt uncounted, so a non-ASCII error would retry each minute without end (by trace only). | Cut at rune boundaries and drop invalid UTF-8. Map an unexpected code to 0 (with the text kept), or widen the check. Give handler retries an attempt limit, after which the delivery fails. | Fixed (#156): also each recipient's try is counted before the send, so even a result that is never stored sends at most 4 copies (Slack 8) |
| 5 | Low | **A slow mail server or Slack delays every alert in the same outbox batch.** `DispatchOnce` claims up to 20 events and handles them one after the other in one transaction (`dispatcher.go:130-163`). A report delivery may take up to `HandlerTimeout`, 3 minutes (`dispatcher.go:67`): the archive read, then the SMTP transaction (2 minutes) or the Slack upload. Alerts claimed in that batch wait, because other replicas skip the locked rows. **Verified:** a throwaway test with an `RCPT` that takes 4 s, then a `backup.failed` routed to Slack. The alert was sent 4.0 s after the batch started. **Impact:** with a stalled mail server, alerts such as `report.verification_failed` and runtime incidents can wait up to an hour (20 × 3 minutes). The transaction also stays open that long. | Handle report deliveries in a batch of their own (or one per transaction), and keep the SMTP or Slack call outside the dispatcher's transaction: claim, send, then commit the result. | Fixed (#156): handler events leave the batches; one per transaction, claimed with a lease, the send outside any transaction |
| 6 | Low | **A scoped report-admin sees every local user's name and email.** In local mode `GET /reports/delivery-options` lists every active or invited local user with an email in an allowed domain, whatever the caller's scope (`delivery_api.go:103-140`). Before v0.6 only an admin with scope `all` could list users. **Verified:** by trace. | List users only to callers with report-admin over `all`, or let the picker search by exact address. | Fixed (#156) |
| 7 | Low | **A team's report can name an image by another team's repository and tag.** `imageRef` (`collect.go:728`) prints `images.repo` and `tags[1]`. `images` has one row per digest: the repository is the one the first cluster reported, and the tags are the union across clusters. **Verified** (sub-agent's throwaway test, run again for this review): a digest that an out-of-scope cluster pulled as `registry.data-team.internal/project-x/api:a-data-codename` appears under that name in the `team=payments` report's riskiest images. **Impact:** an out-of-scope registry, project and tag reach the report's HTML, PDF and archive. No credential is involved: references are parsed, and userinfo is refused at ingest. | Name an image from the `image_usage` row of an in-scope cluster. | Fixed ([#157](https://github.com/Warewave-Technology/olympos/pull/157)): named by `image_usage.image`, the reference the in-scope workload uses |
| 8 | Low | **The write-once trigger does not bind a compromised server, and the model reads as if it did.** The server runs the migrations with its own pool (`store.Migrate(ctx, d.DB)`, `app.go:155`), so its role owns `report_runs`. It can `ALTER TABLE … DISABLE TRIGGER` and rewrite a run's manifest, signature and path. It can also sign with `olympos-report-signing`. **Verified:** by trace. **Impact:** the model says a forgery "is accepted only together with a change of the run's row, which the trigger refuses to the server's own writes". That holds for the code, not for a compromised server, which can make Olympos show a forged report. On S3 with Object Lock the originals still survive (the model says so). The same applies to the other append-only tables (`activity_log`, `backup_runs`), which v0.6 does not change. | Say in the model that the trigger guards against the code, not against the server's role. Optionally migrate with an owner role and run the server with a role that cannot alter tables. | Fixed ([#155](https://github.com/Warewave-Technology/olympos/pull/155)): the model says what the triggers do not bind. The owner/server role split is documented as an optional hardening with tested SQL (`docs/install.md`, *A server role that owns no table*), not the default: the bundled database's server role is its superuser, and every upgrade would need a migration step as the owner. |
| 9 | Low | **A report-admin can make unbounded report work and storage.** There is no limit on definitions (`createDefinition`, `definitions_api.go:384`). A scoped report-admin can make many weekly definitions on any destination an admin made. On S3 with Object Lock, each run writes four objects in compliance mode for `archiveRetentionYears` (default 7), which nobody can delete. The snapshot's object lists (`Unacknowledged`, `NoDefaultDenyProd`, `RiskyImages`, `NoJob`) are not capped, so `report.json` grows with the install; only the HTML is capped. Each definition also runs the load of finding 3 at its period boundary. **Verified:** by trace. Every create is audited. | A per-install (or per-principal) definition limit, and caps on the snapshot's lists like the HTML's. | Fixed ([#157](https://github.com/Warewave-Technology/olympos/pull/157)): both per install (`reports.maxDefinitions`, 200) and per owner (`reports.maxDefinitionsPerOwner`, 25), disabled definitions counted; each list keeps 25 objects with its total (snapshot schema 2, template version 2) |
| 10 | Info | **A deleted archive object is not a refusal.** `readVerified` returns a plain read error for a missing `report.json`, `report.pdf`, manifest or signature (`archive.go:589`). The view answers 503 "try again later", and delivery treats it as a temporary failure ("the archive could not be read", `deliver.go:326`) until its retries end. No `report.verification_failed` is sent. **Verified:** by trace. Where storage does not lock objects, deleting an archive is as quiet as an outage. | Treat a not-found object of an archived run as a refusal, and emit `report.verification_failed`. | Fixed ([#155](https://github.com/Warewave-Technology/olympos/pull/155)) |
| 11 | Info | **Down-migrations drop the reports' audit data without a guard.** 00040's down refuses while `report-admin` grants exist. 00039's down drops the signed manifests and the archive state (`00039_report_archive.sql:130`), and an up again re-archives every run with a new signature, which fails where the objects already exist. 00041's down drops `report_deliveries`, rewrites failed outbox rows as delivered (`:123`), and leaves the sealed SMTP password in `credentials`. 00038's down drops the runs. **Verified:** by reading the migrations. | Refuse 00038, 00039 and 00041's down while report runs or deliveries exist, as 00040 does. Delete the credential with `email_settings`. | Fixed ([#155](https://github.com/Warewave-Technology/olympos/pull/155)); also refused while an outbox event ended failed, and the `smtp_last_test` setting goes with `email_settings`. |
| 12 | Info | **Smaller email points.** Verified with a throwaway test of `CheckRecipient` and by trace:<br>• `user%evil.com@contoso.com` and `a!evil.com!b@contoso.com` pass the allowlist for `contoso.com`. Only a mail server that still relays these old forms (rare) would send them on;<br>• names allow Unicode format characters (`unicode.IsControl` is false for U+202E and U+2028, `definitions.go:173`). A report-admin can reverse part of a subject or a Slack header;<br>• *Send test* (admin) and *Send test to me* (report-admin) return the mail server's reply text (`delivery_api.go:270`). With Settings › Email, an admin can make the server connect to any host and port and see the greeting;<br>• `report.failed` carries up to three recipient addresses to the alert channels (`deliver.go:477`). | Refuse `%`, `!` and source routes in recipients; refuse Unicode categories Cf, Zl and Zp in names; give report-admins the code and a generic text. | Fixed (#156): the generic text goes to every caller who is not a global admin; `report.failed` carries no address (count and reply codes only) |
| 13 | Info | **Slack is wider than email.** Any notification channel an admin made can carry reports, including a Slack Connect channel shared with another organisation. A scoped report-admin sees and picks every channel (`delivery_api.go:141`). A posted PDF stays in Slack under Slack's retention, beyond Olympos's control. Adding `files:write` to the shared bot token lets a compromised server upload files to any channel the bot is in. **Verified:** by trace. | Let an admin mark the channels that may carry reports, as the allowed domains do for email. Document Slack's retention in `docs/reports.md`. | Fixed (#156): `notification_channels.reports` (migration 00042), set by an admin with scope all, who alone may also move a marked channel |
| 14 | Info | **The canary test does not test the scope boundary or the previous period.** `TestSnapshotFromRawTables` uses scope `all`, and `TestSnapshotScope` has an out-of-scope cluster with no data. So nearly every query's `cluster_id = ANY(inScope)` filter is untested, and finding 2 was not caught. Fields no collector reads today have no canary either: change-request `decision_comment` and `failure`, scenario URLs, headers and responses, `images.scan_error`, Kyverno and drift `resource_ref` (a secret path), and the destination's account and path. **Verified:** by reading the tests. | Add an out-of-scope cluster holding a canary in every table, a two-run test with a narrowed scope, and canaries for these fields. | Fixed ([#157](https://github.com/Warewave-Technology/olympos/pull/157)): `TestSnapshotOutOfScope` and the new field canaries of `TestSnapshotFromRawTables` |

## Checked and found sound

- **Report content.**
  - Every collector query on a raw table filters on the scope's cluster IDs, and metric rows by `Scope.has`.
    Target and scenario names are read only by IDs from scoped rows. The access review has no data outside an
    all-cluster scope (in `Current`; see finding 2 for `Previous`).
  - No query selects a credential, secret value or path, change-request contents, a finding's title or details, a
    runtime command line, a sensor's reason, a note or a synthetic response. ConfigMap findings yield the namespace
    only (`split_part(resource_ref, '/', 1)`).
  - Collection errors stay in the run's `error`: never notified, emailed or posted.
  - The preview uses no definition ID, so it never reads a previous run.
- **The scope rule.**
  - `ScopeRefusal` is applied when a definition is saved (the old scope under `FOR UPDATE`, and the new one), when
    it is previewed or sent as a test, in both lists, by ID, and before `view` and `pdf`. Those check the run's
    definition, its stored snapshot's scope and the verified archived snapshot's scope. Out of scope answers 404.
  - `Scope.Within` is conservative: `In`/`=` by value, `!=`/`notin` by subset, `!key` by the empty set, and `>`/`<`
    and `exists` only against `exists`. `all` needs report-admin with scope `all`.
  - The scheduler loads the owner's grants in the install's issuer before each collection and fails the run without
    data. The definition it checks is the one it collects. Guests are refused at grant time and in `permAllowed`.
  - `schedule_from = now()` on create, re-enable and reschedule, so nobody can force a back-fill.
- **Signing and archive.**
  - The manifest is made once, stored before any upload, and signed as stored. Verification checks the key name
    before the vault, then the signature, then that the manifest is byte for byte the run's. It then checks the
    run, the definition, the period, `data_sha256` against the file and the run, `pdf_sha256`, and the snapshot's
    run and template version. Strict JSON with no trailing data; every read is size-bounded.
  - One run's archive cannot pass for another's: the stored manifest names the run.
  - Every backend refuses an overwrite (`If-None-Match: *` on S3 and Azure). A retry keeps an object only when its
    bytes are equal, then extends its lock. The lock date is the generation time plus the tier, in compliance mode.
  - The key is P-256 with `sign`/`verify` only, and the Bicep role is scoped to that key.
  - The restore gap is as documented (`docs/restore-olympos.md`): a period re-made after a database restore cannot
    be archived over the earlier objects. So it is neither viewed nor delivered, and the earlier objects stay the
    signed record.
- **Typst.**
  - Data reaches Typst only as `data.json`. The templates call no `eval` and import nothing, and the version is
    checked against the embedded templates.
  - `--root` is a fresh 0700 directory. Packages are empty and the proxy is closed. The environment holds no
    credential, and there is a one-minute limit and a 32 MiB output limit.
  - One render took 0.28 s and about 33 MB of resident memory (`/usr/bin/time -l`, the pinned 0.15.1), so an
    unthrottled *Send test to me* is not a meaningful load. As the model says, Typst is not otherwise confined:
    a Typst flaw runs as the server's user, with its network and files.
- **SMTP.**
  - STARTTLS is required on `starttls`, before any credential. `net/smtp` sends EHLO again after TLS and discards
    plaintext buffered before it.
  - Implicit TLS is used on `tls`. The certificate is checked against the host, with TLS 1.2 or later. PLAIN and
    LOGIN refuse a connection without TLS, and no setting skips verification.
  - CR/LF is refused in every header value and address. Addresses are ASCII 33–126, `net/mail`-parsed and
    lowercased, with the domain matched exactly. The subject is RFC 2047-encoded, and the attachment name is
    checked.
  - The password is sealed with a fresh DEK and AAD bound to its ID, zeroed after use, and absent from logs, the
    outbox, events and the API.
  - Recipients are checked at save and again at send. *Send test to me* goes only to the caller's own address in
    an allowed domain.
- **Templates and views.**
  - The report and email HTML are `html/template` with no `template.HTML`, and links are sanitised.
  - The view and the preview are served with `sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src
    data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'`, `X-Frame-Options: SAMEORIGIN`, `nosniff`
    and `no-store`. The SPA frames them with `sandbox=""` and shows *Signature verified* only after a 200 from the
    view.
  - The PDF is an attachment with a sandbox CSP.
  - Slack text is escaped (`&`, `<`, `>`), so a name cannot mention `@channel` or make a link. The link is the
    configured public URL only.
  - The preview is a GET that changes nothing, and the session cookie is `SameSite=Strict`.
- **Migrations.** The constraints tie a manifest to its signature, its destination, its path and its lock. An
  archived run needs a manifest. Encryption is `starttls` or `tls` only, and password sign-in needs a credential.
  Recipients are at most 50, and delivery rows are write-once once they end.

## Out of scope / not reviewed

- The lab e2e (milestone H), run in parallel by another session: Mailpit, the Slack test workspace, the Object Lock
  bucket and the screenshots. Nothing here ran against a real mail server, Slack or Key Vault.
- olympos-ansible's key and role for `olympos-report-signing`.
- The metric definitions' correctness (spec §5) beyond what reaches a report from out of scope. The rollup was
  read for its cost only.
- The web UI beyond how it frames reports and the views it renders. The UI's own CSP and dependencies are unchanged
  in v0.6.
- Typst itself, the fonts and `slack-go`, as third-party code.
- `internal/secrets` key-vault providers, which v0.6 does not change, beyond `Sign`/`Verify`'s use here.
