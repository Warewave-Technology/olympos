# Scheduled reports (spec addendum)

Status: **planned for v0.6**. Tracks issue [#105](https://github.com/Warewave-Technology/olympos/issues/105)
(milestone v0.6). This is the owner's spec of 2026-11-29, received as `olympos-reports.zip`, with the
decisions taken in review below. Mockups (Gruvbox palette, A4 sample pages in the light print palette):
- [`reports-list.html`](reports-list.html): the list of schedules and archived reports;
- [`reports-editor.html`](reports-editor.html): the report editor;
- [`report-executive.html`](report-executive.html), [`report-backups.html`](report-backups.html),
  [`report-security.html`](report-security.html): sample report pages;
- [`report-email.html`](report-email.html): the sample email.
- [`settings-email.html`](settings-email.html): Settings › Email, the SMTP settings (decision 15).

## Decisions after review

These change or settle parts of the spec below. Where they conflict, they win. The mockups are updated to them.

1. **Milestone v0.6 [decided].**
2. **The Runtime area is in scope [decided; updated 2026-11-30]**. It waited for Falco
   ([#63](https://github.com/Warewave-Technology/olympos/issues/63)), which shipped in v0.5.0. Milestone B
   computes the Runtime metric of §5 (incidents opened in the period by severity, median time to acknowledge);
   milestone C adds the Runtime row of the area table and the Runtime rules T1–T3. The four KPI tiles stay as
   they are, *Restore-tested · 90 d* included: there is no Runtime tile [decided, 2026-11-30]. The Runtime
   status rules and T1–T3, approved provisionally on 2026-11-30, are **decided [owner, 2026-12-01]** after the
   rc.1 lab test, with the Security conditions, incidents closed without being acknowledged and the grace at
   period end of [*The rules*](#status-and-top-actions-the-rules-milestone-c-as-built).
3. **"CIS score" is kube-bench [decided]**, the CIS benchmark Olympos already runs per node. A kubescape
   *posture score* can be added later, under its own name.
4. **Email by SMTP, not Microsoft Graph [decided].** This replaces §7.1. Slack and the archive ship first; email
   is the last delivery step.
   - **Config:** `reports.smtp` with `host`, `port`, `tls: starttls|implicit` (never plain), `username`,
     `passwordRef` (a Key Vault secret, like the other credentials), `from` and `replyTo`. A certificate the
     server cannot verify is refused.
   - **Recipients:**
     - email addresses in a configured `reports.allowedDomains`;
     - when the Graph sync works (`User.ReadBasic.All`), also Entra people picked by search, stored by object
       ID and resolved at send time;
     - guests are refused either way, and mail-enabled groups are typed as addresses.

     No Graph permission is needed for email.
   - **Message:** the HTML body of the sample (inline CSS, no remote resources), a plain-text alternative and
     the PDF. Above `reports.smtp.maxAttachmentBytes` (default 10 MB) the email links to the archived report
     instead.
   - **Delivery state:** *accepted by the SMTP server* per recipient, or *refused* (an SMTP 5xx at send time).
     There is no bounce reading.
   - **Security model:** an SMTP credential that can send as `from` is one more secret the server holds. A
     compromised server can email aggregate data to the allowed domains. The security model says both.
5. **No live "test send as a second mailbox" check [decided]**, and no `Mail.Send` scoping: it is not needed
   with SMTP. A check that sends real email when it fails would reach someone.
6. **Top actions come from the rule table below [decided, 2026-11-30]**: the area order, 14 days for *Act* and
   process actions owned by a team settle its open points. The Security and Runtime rules are decided
   (decision 2, 2026-12-01).
7. **Archive and immutability.** Since #79 (v0.4.0), immutability is the storage owner's choice. The per-object
   locks planned for v0.5 are the way to keep a report unchangeable for its tier, the new `report` tier (default
   7 years). Without them a report is kept by a lifecycle rule only, and the docs say so. The tier needs its
   lifecycle rule in Bicep and in the S3 docs.
8. **A new Key Vault key, `olympos-report-signing`** (EC P-256, `sign`/`verify`), with the same pattern as
   `olympos-manifest`:
   - signing in Key Vault, and verification with the cached public key;
   - the signature covers the manifest, which carries the SHA-256 of `report.json` and `report.pdf`;
   - `keyvault.bicep`, the install docs and olympos-ansible create the key and its role.
9. **PDF with Typst [Claude Code's choice, §4.3]:**
   - one pinned binary, fetched and checksum-verified like trivy and clickhouse (`scripts/fetch-tools.sh`),
     with the fonts self-hosted and embedded;
   - headless Chromium was rejected because it adds about 300 MB to the image and a browser to the server.
10. **Two templates, one snapshot.** `html/template` renders the UI view and the email, and a Typst template
    renders the PDF. Both are versioned, and their version is stored in the snapshot. A test checks that the
    HTML and the PDF text carry the same numbers from the same snapshot fields.
11. **Metrics store.** `metrics_daily` is back-filled on first start from what the raw tables still hold: 30
    days of synthetic runs, 400 days of hourly aggregates, and all backup runs. Periods before that show
    *no data*, never zeros. How each source back-fills: [*The metrics store*](#the-metrics-store-milestone-b-as-built).
12. **Delivery through the notification outbox**, with the same retries and the new events `report.sent` and
    `report.failed`. Slack uses the existing app, which gains the `files:write` scope (documented).
13. **A security-model change.** Report content reaches people with no Olympos login, and a `report-admin`
    chooses the recipients. The release that ships reports therefore needs an RC and an independent review
    (#60), and the report, delivery and signing files go on `scripts/security-model-paths.sh`.
14. **Team ownership.** A `team` label on namespaces needs the agent to report namespace labels. This must stay
    within the agent's current RBAC (SPEC: no new RBAC); if it does not, reports group by the cluster's `team`
    label only.
15. **Email via SMTP, see local-auth [decided, 2026-11-29].** The owner's local-accounts spec
    ([`local-auth.md`](local-auth.md), spec §6) settles the email design, and the owner's revised §7.1 below
    points to it. Where it differs from decision 4, it wins. Local accounts ship in v0.5 without any email
    (setup links are handed over by an admin), so all of it lands here, in milestone G.
    - **Config:** SMTP is set in **Settings › Email** (admin only, [`settings-email.html`](settings-email.html)),
      also settable in the config file, and shared by everything that sends email, not a `reports.smtp`
      block. Encryption `starttls` (the default, port 587) or implicit `tls` (465), never plain. The
      certificate is always verified, against the system CAs plus an optional private CA (PEM), with no
      "skip verify". Auth `password` (envelope-encrypted, write-only in the UI) or `none` (relay by source
      address). *Send test* shows the server's reply code. A change emits `smtp.config_changed`.
    - **Recipients:** email addresses in the **allowed recipient domains** (Settings › Email; exact match,
      subdomains listed one by one), checked when a definition is saved and again at send time. In local mode
      the picker also offers local users that have an email. There is no Entra people search, so email needs
      no Graph permission at all; this replaces decision 4's Graph picker and its guest rule.
    - **Delivery state:** per recipient `accepted` (a 2xx on `RCPT`/`DATA`) or `failed`, with the reply code.
      The UI and docs say "accepted by mail server", never "delivered"; bounces are not tracked. A 4xx is
      retried three times (after 1, 5 and 15 min); a 5xx fails at once with `report.failed`. This replaces
      decision 4's *refused*.
    - **Headers:** recipient and subject values with CR or LF are refused; addresses are parsed with
      `net/mail`.
    - **Size:** above the attachment limit (default 10 MB) the email goes without the PDF and says the PDF is
      in the Olympos archive. The archive needs an Olympos sign-in; there are no public links.
    - **Sender domain:** DKIM, SPF and DMARC are the mail server's job; `docs/install.md` says so.
    - **Tests:** the SMTP tests of the local-accounts spec §10 move to milestone G, against an in-test SMTP
      server: STARTTLS required (a server without it is refused), a bad certificate refused, 4xx retried, 5xx
      failed, an attachment over the limit, CR/LF injection refused, the domain allowlist at save and at
      send. The e2e send through an SMTP test server is milestone H.
    - **Mockups:** `reports-list.html` shows recipients as addresses and a failed delivery as "1 failed";
      `reports-editor.html` takes an address or a local user.

## The metrics store (milestone B, as built)

What milestone C computes the report snapshot from. Code: `internal/reports` (`Compute` gives every metric of
§5 for a period and a scope).

- **Rows.** `metrics_daily(day, cluster_id, metric, value, dims)`: one row per UTC day, cluster, metric and
  dimensions, with string dimension values. `cluster_id` is NULL for what belongs to the whole install
  (grants). There is no foreign key to `clusters`: the history of a removed cluster stays until it ages out.
  Rows are kept 25 months. `internal/reports/metrics.go` lists the metrics and their dimensions.
- **No data is not zero.** `metrics_rollups(source, day)` records each day a source rolled up. A day without
  a row has no data; a rolled day without rows is zero. Every result carries a coverage: *full*; *partial*
  (some days of the window, or a snapshot from before the period's last day); or *none*, shown as "no data",
  never as 0.
- **The job.** It runs every hour on the leader of `LockReportsRollup`, and rolls a day up 30 minutes after
  it ends (UTC). *Event* sources are computed again from the raw tables, rows replaced, so rolling a day twice
  changes nothing: backup runs, restores, synthetic runs, kube-bench, Kyverno, secret changes, grants and
  runtime incidents. Backup runs roll their last 35 days again: a scheduled activation is retried up to half
  its interval and counts once its last attempt ends. The others roll their last day again. *State* sources
  take one snapshot a day, at the first pass after the day ends, as the state at its end: backup targets,
  CVEs, scenarios, access and platform. They cannot be back-filled, and a day the server was down has none.
- **Back-fill (decision 11).** On its first pass, each event source back-fills from the first day its raw
  tables hold, at most 25 months back:
  - all backup runs and restores;
  - synthetic runs from `synthetic_hourly` (400 days), without the day the retention cuts into. The hourly
    rows also hold the 30 days of raw runs, which synthetic maintenance rolls up before it deletes any, so the
    raw runs are not read again;
  - runtime incidents for 400 days, after which resolved ones are deleted;
  - kube-bench runs, Kyverno failures (open at the end of each day, from the findings' history), applied
    change requests, drift writes and grants, as far back as they go.

  A source with no raw rows starts with the day just ended. State metrics start with the first night. Before
  it, these have no data: Coverage, Restore-tested, Fixable criticals, Critical CVE MTTR, stale grants, guest
  approvers and EOL.
- **Definitions as built** (§5, with the edge cases of §10):
  - *Backup run success* counts scheduled activations. An activation counts once, with its last attempt: a
    retry after an agent disconnect is an attempt, and an activation still running counts when it ends.
    *Missed* counts against. *Partial* is not success, even when a repair later completes the missing copy
    (**retried copies**). Dry runs and manual runs are not activations. The self-backup belongs to no cluster
    and is left out.
  - *RPO met*: a recovery point is a successful or partial scheduled or manual run, at the time it started.
    A repair copies the same dump, so it is no new point. The gap counts across the period's start (from the
    last point in the 100 days before) and up to its end. A target with no point in the period has the whole
    period as its gap; one with no earlier point is not penalised before its first. The targets are those with
    a scheduled activation in the period, against the smallest RPO of their jobs on the last such day.
    `backup_jobs.target_rpo` NULL is 1.5 × the longest interval between two activations, not the average: a
    weekday schedule would otherwise miss its RPO every weekend.
  - *Restore-tested* counts a restore for the target whose backup was restored, whatever target it went into
    (**restore from another target**), out of the targets covered at period end.
  - *Availability* and *SLO met*: `synthetic_hourly` counts no skipped runs (**probe offline**) and no test
    runs; an error counts as failed. The tiers and SLO targets are those of the scenario snapshot at period
    end, or of the first snapshot for a back-filled period. A scenario in no snapshot is left out. Scenarios
    are `customer_facing` at 99.9 % unless set otherwise.
  - *Critical CVE MTTR* is per cluster. A CVE is resolved in the first snapshot in which no running image
    (`image_usage`) of the cluster has it, at that snapshot's time. Its first-seen time carries over while it
    stays open, so a rebuilt image with the same CVE does not restart the clock.
  - *Secret changes approved*: *approved* is an applied change request with a checker; a change outside
    Olympos is each version drift detection found (`vault.unmanaged_write`).
  - *Access review* belongs to the whole install, so it has data only in an all-cluster scope. A guest
    approver is a guest with an active `vault-approver` or `admin` grant.
  - *Runtime incidents* count by the day Olympos opened them. The time to acknowledge runs from the opening to
    the acknowledgement, or to the resolve by a person who did not acknowledge; an incident resolved because it
    went quiet has none, and counts as *closed without being acknowledged* when nobody acknowledged it (template 3).
  - *EOL* uses the built-in table (`inventory.EOL`) at period end; *within 90 days* is of period end.
- **Teams (decision 14).** Results group by the cluster's `team` label; a cluster without one is
  *Unassigned*. The agent does not report namespace labels, so B does not use them.
- **Days are UTC.** A period in another time zone covers the same dates as whole UTC days (milestone C, below).
- **The new fields** are in the API (`target_rpo_seconds` and `effective_target_rpo_seconds` on backup jobs,
  `tier` and `slo_target` on scenarios). The backup wizard and the scenario editor gain them in milestone F.

## Status and Top actions: the rules (milestone C, as built)

The rules are deterministic: the same snapshot always gives the same status, lead sentence and list. They live in
`internal/reports/summary.go`, with the templates; a change that changes what a snapshot says is a new template
version.

**Status by area (spec §6).** Each area is *On track*, *Watch* or *Act*, from the definition's thresholds (the
defaults below, editable per definition, stored as `thresholds` with only the changed keys). An area without data
is *No data*, never *On track*. Counts are compared as "at least n"; a count threshold of 0 turns its condition
off.

| Area | Watch | Act |
|---|---|---|
| Backups | backup run success < 99 % | < 97 % |
| Recoverability | > 0 covered backups not restore-tested in 90 days | > 20 % of the covered backups |
| Availability | customer-facing availability < 99.95 % | a customer-facing scenario below its own SLO target |
| Security **[decided, 2026-12-01]** | critical CVE MTTR > 5 days; or ≥ 1 open critical CVE with a fix, ≥ 1 credential in a ConfigMap, ≥ 1 production namespace without default-deny, or ≥ 1 stale grant or guest approver (all-cluster reports) | critical CVE MTTR > 7 days |
| Runtime **[decided, 2026-12-01]** | ≥ 1 sensor not running for more than 1 h at period end, ≥ 1 critical or high incident closed without being acknowledged, or median time to acknowledge > 4 h | ≥ 1 critical or high incident open for more than 4 h and not acknowledged at period end, ≥ 1 critical incident closed without being acknowledged, or median time to acknowledge > 24 h |
| Platform | ≥ 1 cluster reaching end of life within 90 days | ≥ 1 cluster past end of life |
| Change control | ≥ 1 change made outside Olympos | ≥ 1 applied change without a second-person approval, or ≥ 1 break-glass restore |

Two readings of §6 that the spec left open:
- **Availability *Act* "< SLO"** is per scenario: a customer-facing scenario whose availability is below its own
  `slo_target`. The fleet's availability is compared with the Watch threshold only.
- **Security with no CVE fixed [decided, 2026-12-01].** MTTR has no value when no critical CVE was resolved in the
  period, which would show a fleet whose criticals are never fixed as *On track*. The age at period end of the
  oldest open critical CVE is then compared with the same thresholds.

Three more rules, decided with the owner on 2026-12-01 after the rc.1 lab test:
- **Fixes not deployed and hygiene make Security Watch.** The time rules alone missed two cases. A CVE's age
  counts from when Olympos first saw it, so a fleet whose criticals all appeared this week, or a new install,
  is *On track* however many have a fix (the rc.1 lab: 18 open, 15 with a fix, the oldest 0 days old, and S1
  silent). And S3–S5 fire only when the area is *Watch* or *Act*, which the CVE times alone decided. So each of
  open critical CVEs with a fix, credentials in ConfigMaps, production namespaces without default-deny, and stale
  grants or guest approvers makes Security at least *Watch* at its threshold (default 1; 0 turns it off). *Act*
  stays the time rule. When one of them alone makes the area *Watch*, the first in that order is the headline.
- **Incidents closed without being acknowledged.** An incident goes quiet and resolves after 24 hours without
  events. One nobody acknowledged has no time to acknowledge and is not open at period end, so a team that
  ignored every incident looked *On track*. Critical and high incidents that went quiet in the period without
  an acknowledgement now count: ≥ 1 critical is *Act*, ≥ 1 critical or high *Watch* (each a threshold), and T1 lists them.
- **Grace at period end.** A report is made right after its period, so the state at period end catches what
  just happened: an incident opened minutes before it, a sensor restarting. An incident counts as open and not
  acknowledged at period end once open for more than 4 hours (`UnackedGrace`, the default *Watch* time to
  acknowledge, fixed: it does not follow the threshold), a sensor as not running once down for more than 1 hour (`SensorGrace`).

The thresholds, T1–T3's texts and their owners stay as they were. These rules are template 3: a report made
before keeps the status, headline and actions it was made with.

The status-by-area table lists the areas in the order of spec §2: Backups, Recoverability, Availability, Security,
Runtime, Platform, Change control. A backups report has the first two, a security report Security, Runtime and
Change control.

**Runtime in the executive summary [decided, 2026-11-30].** Runtime is a row of the status-by-area table, with the
rules above and T1–T3 below. The four KPI tiles stay as they are, *Restore-tested · 90 d* included; there is no
Runtime tile.

**Lead sentence.** From the areas, in table order: the areas on track ("Backups and Availability are on track", or
"Every area is on track this period"); then, in bold, "{N} things need leadership attention:" and each *Act* area's
headline; then "Also to watch:" (or "To watch:") and each *Watch* area's headline; then the areas with no data.
Each area has one headline per state, such as "11 backups were not restore-tested in 90 days".

**When a rule fires.** Only when its area is *Watch* or *Act*. An *On track* or *No data* area adds no action. Top
actions are on the executive summary only.

**Order [decided, 2026-11-30].** Sort by:
1. status, *Act* first;
2. area, in this order: Change control, Recoverability, Backups, Security, Runtime, Platform, Availability. Data
   loss and integrity come first, and Runtime comes right after Security;
3. the rule's number within the area;
4. the number of affected objects, highest first;
5. the first object's name, A–Z.

Keep the first five. With none: "No actions this period."

**Owner [decided, 2026-11-30].**
- The `team` label of the affected cluster (decision 14; namespaces once the agent reports their labels).
- When several teams are affected: the team with the most objects, plus "+N teams" (a tie goes to the first name
  A–Z).
- No label: "Unassigned", which counts as a team.
- Process actions (marked *process* below) go to a team, the definition's `process_owner` (default "Platform
  team"), never to a person.

**Due date [decided, 2026-11-30].**
- *Act*: the period's last day + 14 days (November → 14 December).
- *Watch*: the next report's send date.

Both come from the period, not from the generation time, so they are reproducible.

**Text.** Names in an action are capped at three, ordered production first (`env=prod` on the cluster), then by
the rule's own order, then by name. Then "and N more". Names are those of spec §8: clusters, namespaces,
workloads, databases, vaults, scenarios, images and nodes. Vault paths are not on that list, so C1 and C3 name the
vaults, not the secrets.

| Rule | Area | Fires when (from the snapshot) | Action text | Owner |
|---|---|---|---|---|
| C1 | Change control | ≥ 1 applied secret change without a second-person approval (should be impossible) | "Investigate {n} secret changes applied without approval: {vaults}" | process |
| C2 | Change control | ≥ 1 break-glass restore (the only restore without an approval) | "Review break-glass use: {n} in {period}" | process |
| C3 | Change control | ≥ 1 change made outside Olympos (Olympos has no "reviewed" mark, so every one counts) | "Review {n} changes made outside Olympos: {vaults}" | team of the vault's cluster |
| R1 | Recoverability | covered targets with no successful restore in 90 days | "Restore-test {n} backups not tested in 90 days, starting with {names}" | team |
| B1 | Backups | discovered targets with no enabled job | "Add backup jobs for {n} databases without one: {names}" | team |
| B2 | Backups | targets that missed their RPO in the period | "Bring {n} databases back within their RPO: {worst} (worst gap {gap} vs {rpo})", the worst by gap ÷ RPO | team |
| B3 | Backups | jobs whose last scheduled run failed or was missed, or with ≥ 2 failed/missed runs in the period | "Fix {n} failing backup jobs: {names}", most failures first | team |
| S1 | Security | open critical CVEs with a fixed version | "Deploy fixes for {n} critical CVEs, starting with {image} ({package} {fixed version})", the image with the most first | team of the workload's cluster |
| S2 | Security | critical CVE MTTR (or the oldest open one's age, above) over the Watch threshold | "Critical fixes take {mttr} days against a target of {target}: review the patch process" | process |
| S3 | Security | credentials in ConfigMaps open at period end | "Move {n} credentials out of ConfigMaps: {namespaces}" | team |
| S4 | Security | production namespaces without default-deny | "Add default-deny NetworkPolicies to {n} production namespaces: {names}" | team |
| S5 | Security | stale grants not revoked, or guests holding approver roles | "Revoke {n} stale grants" / "Remove approver roles from {n} guests" | process |
| T1 **[decided, 2026-12-01]** | Runtime | critical or high incidents open for more than 4 h and not acknowledged at period end | "Acknowledge {n} critical or high runtime incidents open at period end: {workloads}", critical first | team |
| T1 **[decided, 2026-12-01]** | Runtime | critical or high incidents that closed (went quiet) in the period without being acknowledged | "Review {n} critical or high runtime incidents that closed without being acknowledged: {workloads}", critical first | team |
| T2 **[decided, 2026-12-01]** | Runtime | sensors not running for more than 1 h at period end | "Restore {n} runtime sensors on {nodes}" | team |
| T3 **[decided, 2026-12-01]** | Runtime | median time to acknowledge over the Watch threshold | "Runtime incidents take {tta} to acknowledge (median) against a target of {target}: review the on-call process" | process |
| P1 | Platform | clusters past Kubernetes end of life | "Upgrade {n} clusters off Kubernetes {versions} (end of life)" | team |
| P2 | Platform | clusters reaching end of life within 90 days | "Plan upgrades of {n} clusters reaching end of life by {date}" | team |
| A1 | Availability | customer-facing scenarios below their SLO | "Investigate {scenario} on {clusters}: {availability} against an SLO of {slo}", the worst, and "(and N more scenarios)" | team of the scenario's clusters |

## Snapshot and HTML (milestone C, as built)

Code: `internal/reports` (`period.go`, `scheduler.go`, `collect.go`, `snapshot.go`, `summary.go`, `render.go`,
`templates/v1/`).

- **Tables.** `report_definitions` (spec §3 without the delivery and archive columns, which milestones E and G add
  with their constraints; plus `process_owner` and `schedule_from`) and `report_runs`, one run per definition and
  period. A definition is never deleted (its runs are the archive's index). A run is never deleted, its period and
  `late` never change, and its snapshot, `data_sha256` and template version are written once (a trigger, like
  `backup_runs`).
- **The scheduler.** A leader job (`LockReportsScheduler`, every minute) makes a run for each period of an enabled
  definition whose send time has come, since the definition's last run or its `schedule_from` (set at creation,
  and again by F when a definition is enabled), and no further back than `metrics_daily` keeps (25 months, at most
  120 periods). Weekly is Monday to Sunday, sent on the ISO weekday `send_day` of the week after; monthly and
  quarterly are sent on day `send_day` (1–28) of the month after, at `send_time` in the definition's time zone.
- **Late runs.** The first pass is at leadership, so the runs missed while the server was down are made on start,
  each for its own period, oldest first, and marked `late` when made more than 10 minutes after their send time.
  The report says so in its footer. A definition's runs are made whatever the outage; whether all of them are
  delivered is for milestone G.
- **A period in a time zone is the same dates in UTC days.** `metrics_daily` is by UTC day, so a report for
  November in Europe/Istanbul counts the UTC days 1 to 30 November. Its edges are off by the zone's offset (at most
  14 hours), every UTC day is in exactly one period of a definition, and a period's numbers do not depend on where
  the reader is. The snapshot records the UTC days, and the definitions page says which they are.
- **Waiting for the data.** A run is collected at its send time, but not before its last UTC day is rolled up and
  the state snapshots of that day are taken: 90 minutes after the UTC day ends (`Settle` plus one rollup
  interval). In UTC+14 the send time comes first, so the run waits. A snapshot that fails is tried again every
  minute, five times, then the run fails.
- **The snapshot.** One JSON document per run, stored byte for byte in `report_runs.snapshot` with its SHA-256 (what
  E signs and archives as `report.json`). The collector reads `metrics_daily` (`Load`, `Compute`) in one
  repeatable-read transaction for the period, the period before and the six-period trends, and the current tables
  for names and for what has no daily history. It holds:
  - the definition as it was (name, type, cadence, time zone, thresholds, process owner) and the period, its UTC
    days, its send time and the next one;
  - the scope's clusters with their team and production label;
  - the period's facts by area, with each metric's coverage (*no data* stays *no data*); the facts of the period
    before, from the previous run's snapshot when there is one (so "vs October" matches what October's report
    said), else from `metrics_daily`; and the trends;
  - the objects the rules and tables name: databases without a job, missing their RPO, failing or not
    restore-tested; images with open critical CVEs and their first fix; namespaces with credentials in
    ConfigMaps or without default-deny; clusters past or near end of life; scenarios below their SLO; vaults of
    unapproved or outside changes; workloads with unacknowledged incidents; nodes whose sensor is not running;
  - the summary: each area's status, text and change, the lead sentence and the Top actions.

  A report type holds the sections it shows (decision 13): the executive summary all of them, a backups report
  Backups and Recoverability, a security report Security, Runtime, Change control and Access.
- **At period end.** State from `metrics_daily` is the last daily snapshot in the period. Credential findings and
  runtime incidents keep their timestamps, so they are read as they were at period end. NetworkPolicy status and
  runtime sensors keep only their current state, so they are read when the report is made, and the definitions
  page says so. Names (databases, images, scenarios, vaults) are read when the report is made.
- **What a snapshot may hold (spec §8).** Names and aggregate numbers only. Every query of the collector selects
  names and numbers; it never reads credentials, secret values or paths, change request contents, finding titles or
  details, runtime events (where command lines are), notes or synthetic responses. A test puts canary values in all
  of those and checks that none reaches the snapshot or the HTML.
- **HTML.** `html/template` over the snapshot alone, versioned (`templates/v1/`, the version stored in the
  snapshot): a stored snapshot renders with the templates of its version, and an unknown version is refused. The
  pages follow the mockups: the executive summary (lead, four KPI tiles, status by area, Top actions, two trends),
  the backups page (tiles, needs attention, restores and success trends, by engine), the security page (tiles,
  critical CVE trend, riskiest images, change and access evidence with the Runtime row, CIS by cluster), and a
  definitions page with the metric definitions and the report's thresholds. The page is self-contained: inline CSS
  and SVG, no script, no remote font or image (the email body of G uses it as is). The same snapshot renders to
  the same bytes, checked against golden files.
- **Version 2 (the v0.6 security review).** Snapshot schema 2 cuts each object list at 25 (`MaxObjects`, those the
  rules rank first, production first) and keeps the full counts in `objects.totals`; the summary is made from the
  whole lists before the cut. The templates of version 2 are those of version 1; the text "+ N more" names where
  the rest is. A schema 1 snapshot is still read, and renders with `templates/v1/` as before (checked against the
  version 1 golden files). The *vs previous* figures reuse the previous run's snapshot only when its scope
  selector and type are the definition's.
- **Version 3 (the rules decided on 2026-12-01).** Snapshot schema 3 adds the incidents closed without being
  acknowledged (`unattended_critical`, `unattended_high`, `objects.unattended`) and the new threshold keys; the
  summary follows the rules above. The templates of version 3 are those of version 2 with the definitions
  updated and the thresholds table's new rows (smaller in the PDF, so the page still fits). A schema 2 snapshot
  renders exactly as before, with the summary it was made with (checked against stored version 2 snapshots and
  their golden files).
- **Not in the mockups' data.** Storage, egress estimate and median backup duration (backups page) and high CVEs
  (security trend) are not in `metrics_daily`; the pages leave them out until a rollup source adds them.
- **No API yet.** `reports.RenderRun` renders a stored run for tests; the archive view (E) and the UI (F) add the
  endpoints, behind `report-admin`.

## PDF (milestone D, as built)

Code: `internal/reports/pdf.go`, `templates/v1/*.typ`, `fonts/`.

- **One view, two templates.** The PDF renders the same view of the snapshot as the HTML (`newView` in
  `render.go`), so every string in it, numbers included, is formatted once. `TestPDFMatchesHTML` checks that every
  text of each HTML page is on the same PDF page and that the two pages hold the same numbers; each section fits
  one A4 page with the sample data (the test fails if one overflows). The Typst templates sit beside the HTML ones
  in `templates/v1/` and share their version: a change to either is a new `TemplateVersion`.
- **Data, never source.** The view goes to Typst as `data.json`, which `report.typ` reads with `json()`. Typst
  shows a string as text and parses it only when it is passed to `eval`, so no escaping is needed and none is
  done: a name like `#read("/etc/passwd")` or `*bold*` prints as typed (`TestPDFHostileNames`). The templates
  call no `eval`, import no package, make no link, and read only `data.json` and `logo.svg`
  (`TestPDFTemplatesAreClosed`). Technical values (JetBrains Mono) print without ligatures, so `//` or `->` in a
  name is not drawn as one glyph.
- **The subprocess.** Each rendering copies the version's templates, the fonts and `data.json` into a new
  private temporary directory (0700) and runs `typst compile` with that directory as its root (no file outside
  it can be read), `--ignore-system-fonts --ignore-embedded-fonts --font-path <dir>/fonts` (the PDF does not
  depend on the host's fonts), empty package directories, an environment of `TZ=UTC` and a closed proxy only (no
  credentials of the server, and a package download fails at once), and a one-minute limit (`PDF.Timeout`). The
  directory is removed afterwards. The PDF is read back, at most 32 MiB. `TestPDFSandbox` covers each of these.
- **Determinism.** `--creation-timestamp` is the snapshot's `generated_at`, so the same snapshot gives the same
  PDF, byte for byte (`TestPDFDeterministic`), and its metadata dates the report, not the rendering.
- **Fonts.** Inter 4.1 (Regular, SemiBold, Bold), Space Grotesk 2.0.0 (Bold) and JetBrains Mono 2.304 (Regular),
  the static TTFs of the upstream releases, embedded in the server binary (about 1.6 MB) and subset into each PDF.
  They are the web UI's families, under the SIL Open Font License 1.1: `TestFontLicences` checks each file
  against `fonts/SHA256SUMS`, the licence in its name table and its licence text; the image and the packages ship
  the licences in `/usr/share/doc/olympos-server/fonts/`. A character the fonts lack (Chinese, emoji) prints as a
  box. That is also why the PDF is not PDF/A: Typst refuses such a character in PDF/A, and one name would stop the
  report.
- **Typst.** Version 0.15.1, the official static (musl) Linux builds, about 55 MB (amd64) and 45 MB (arm64)
  unpacked. Typst publishes no checksum file, so `deploy/tools.env` pins the SHA-256 of each release archive (the
  digests GitHub shows for the assets, checked against a download), and `scripts/fetch-typst.sh` verifies it for
  the image, the packages (`fetch-tools.sh`) and the tests. The tests fetch the pinned Typst for the host
  (Linux or macOS) into the user cache when it is not on `PATH`.
- **API.** `PDF.RenderPDF(ctx, snapshot)` and `PDF.RenderRunPDF(ctx, q, runID)`, next to `RenderRun`. Milestone E
  stores the PDF as `report.pdf` and puts its SHA-256 (`pdf_sha256`) in the signed manifest; G attaches it.

## Sign and archive (milestone E, as built)

Code: `internal/reports` (`archive.go`, `archive_api.go`), migration `00039_report_archive.sql`. Decisions 7, 8
and 13; spec §4 steps 4 and 6.

- **The key.** `olympos-report-signing` (`keyVault.reportSigningKeyName`), EC P-256 with `sign` and `verify`, in the
  KEK's vault: signing in Key Vault, verification with the public key the server caches for an hour, as
  `olympos-manifest`. Every key-vault provider takes any key name, so the local one of the lab creates it at the first
  signature. `keyvault.bicep` creates it with *Key Vault Crypto User* on it; olympos-ansible does the same. At start
  and in `check-config -db` the server signs and verifies a test value; a key it cannot use is a **warning**, not a
  reason not to start: the key is needed only once a definition has an archive destination, and then archiving fails
  with `report.archive_failed` (below).
- **The manifest.** Spec §4's fields plus the format and the run, so that a valid archive of another run cannot be
  shown for this one:

  ```json
  {"format": "olympos.report.manifest/v1", "run_id": "…", "definition": "…",
   "period": {"start": "2026-11-01", "last": "2026-11-30"},
   "data_sha256": "…", "pdf_sha256": "…", "template_version": "1", "generated_at": "2026-12-01T05:30:00Z"}
  ```

  The signature covers the SHA-256 of `manifest.json` **as stored**, not a canonical form: the manifest is made once,
  kept in `report_runs.manifest` and written as it is, so nothing re-encodes it, and a retry writes the same bytes.
  `manifest.json.sig` is `{"alg": "ES256", "key_id": "<name>/<version>", "signature": "<r||s, base64>"}`.
- **The PDF.** `Archiver.PDF` is `(*PDF).RenderPDF` (milestone D): the archive renders the snapshot's PDF, stores it
  as `report.pdf` and signs its SHA-256 as `pdf_sha256`. D's PDF is byte for byte the same for the same snapshot, so
  a retry renders it again and checks it against the signed hash. A server whose Typst does not run cannot archive
  (the attempt fails, then `report.archive_failed`): the PDF is part of what is signed, never left out silently. A
  manifest with an empty `pdf_sha256` (an archiver without a renderer, as in tests) has no `report.pdf`, and one
  found next to it is refused. **No signature line in the PDF [Claude Code's choice, milestone E; owner may overrule].** The PDF cannot carry its own
  hash, and the key version is known only after signing; a line with the data hash would change template v1 for
  what the manifest beside it already proves. F or G can add one in a new template version.
- **The archive.** `report_definitions.archive_destination_id` (NULL: not archived, nothing to view; a destination
  in use cannot be deleted). The scheduler's leader archives each generated run of such a definition: it signs the
  manifest and stores it with the destination, the path and the lock date before uploading anything; writes
  `report.json`, `report.pdf`, `manifest.json` and `manifest.json.sig` (last) under
  `<prefix>/reports/<definition-id>/<first day>_<last day>/`, each tagged `olympos-tier=report`; reads them back and
  verifies them; and only then marks the run `archived`. An object a previous attempt wrote is kept when it holds the
  same bytes, and its lock extended. Attempts are 1, 2, 4 … minutes apart, at most 4 hours; after 10 (about 8 hours)
  the run's archive is `failed` and `report.archive_failed` is emitted. A run's manifest, signature, destination,
  path and lock date never change once set, and an archived run stays archived (trigger).
- **The `report` tier.** `reports.archiveRetentionYears`, default 7, counted from the generation time. Where the
  destination locks objects (S3 Object Lock since v0.5), every object is locked in compliance mode until then.
  Elsewhere a lifecycle rule keeps it: `reportDays` (default 2557) in `backup-storage.bicep`, a `report` rule in the
  S3 guide; on Azure the per-object locks still wait for #79.
- **Viewing.** `Archiver.Open` reads the archive only, never `report_runs.snapshot` or live data, and shows nothing
  unless: the signature file is ES256 by a version of the trusted key (checked before the vault is asked); the
  signature verifies over the archived manifest; that manifest is byte for byte the one stored at archive time; it
  names this run, definition and period; and the SHA-256 of `report.json` (and of `report.pdf`, when it names one)
  matches it and the run's `data_sha256`. A refusal is logged and emits `report.verification_failed`, once per run and
  day; a destination or vault that does not answer is not a refusal (the view says so, no event). The endpoint is
  `GET /api/v1/reports/runs/{id}/view` (HTML, a sandboxing Content-Security-Policy) and `…/pdf` (the archived
  `report.pdf`, verified the same way), for global admins until milestone F, which adds `report-admin` (below).
- **Left for later milestones.** F: the editor's archive destination (and whether it is required), the Archive tab,
  a retry of a failed archive (`archive_status` back to `pending`), the view in the UI. G: deliver a run once it is
  archived (or when its definition has no archive destination); the email's link to the archive; attach the archived, verified PDF rather than a new rendering. H: the archive in
  the lab e2e (Object Lock bucket) and the independent review.

## UI and report-admin (milestone F, as built)

Code: `internal/reports` (`scope.go`, `definitions.go`, `definitions_api.go`; the view endpoints in `archive_api.go`;
the run-time check in `scheduler.go`), `internal/authz` (the role), migration `00040_report_admin.sql`, and
`web/src/pages/reports/`. User guide: [`docs/reports.md`](../reports.md).

- **The role.** `report-admin`: read in its scope (like `viewer`), and `PermReportEdit`: create, edit, enable,
  disable and preview definitions, view and download their archived reports, retry a failed archive. `admin` has
  it too. Never a guest's (refused at grant time, and a guest's grant gives none of it).
- **The scope rule (spec §8).** A definition over `all` needs the role with scope `all`. A selector must lie
  inside the scope of one grant that holds it (`authz.Scope.Within`, as for synthetic scenarios and runtime
  exceptions, without their "names clusters in scope today" alternative: a report is made every period, long
  after it was saved). The check is made when a definition is saved (its old and its new scope), previewed or
  listed (one outside the scope is left out, or not found), and before an archived report is read (the run's
  definition, the scope stored in its snapshot and, once it verifies, the archived snapshot's scope). A
  definition narrowed later does not open the runs made over the wider scope.
- **At run time [Claude Code's choice, milestone F; owner may overrule].** The owner (`owner_principal_id`) is
  whoever saved the definition last. Before a run's snapshot is collected, the scheduler loads the owner's grants
  in the install's sign-in mode and applies the same rule. When they no longer cover the scope (a grant revoked
  or narrowed, an account disabled, stale or gone, the other sign-in mode, no owner) the run **fails at once**:
  no snapshot, the reason in its `error`, and the new event `report.scope_refused` (routed like `backup.failed`).
  The intersection was rejected: a report that quietly left clusters out would read as complete to people who
  cannot tell. The definition stays enabled; the next period runs once someone with the scope saves it (so
  becomes its owner) or the owner's grant is back. The refused period keeps no report (a failed run without a
  snapshot is append-only, milestone C).
- **The archive destination is required [Claude Code's choice].** A report is viewed from its archive only, so
  one without a destination could never be seen in Olympos, and until delivery (G) not anywhere. The column stays
  nullable for definitions made outside the API. A `report-admin` picks from the destinations an admin made.
- **The API.** `GET/POST /reports/definitions` (the list carries the default thresholds), `GET/PUT
  /reports/definitions/{id}` (all fields, `enabled` included; no delete, C made definitions permanent), `GET
  /reports/preview?definition=<JSON>`, `GET /reports/runs[?definition=]`, `GET /reports/runs/{id}`, `POST
  /reports/runs/{id}/retry-archive`, and E's `…/view` and `…/pdf`, now for `report-admin` in scope. Every route
  needs the role (`RequireAny`). Thresholds are stored as the keys that differ from the defaults, each checked
  (percentages 0–100, counts ≥ 0, Act never before Watch). Names have no control characters (from G they are
  email subjects). Enabling a definition again, or changing its cadence, day, time or time zone, sets
  `schedule_from` to now, so the periods in between are not made afterwards. Activity: `report.created`,
  `report.edited` (with the changed fields), `report.enabled`, `report.disabled`, `report.archive_retried`.
- **No send-test endpoint.** Nothing is sent before milestone G, which adds *Send test to me* with delivery.
- **Retry.** A failed archive goes back to `pending` with its attempts at 0 and no retry time; the signed manifest
  and its destination, once set, stay (E's trigger), so the retry writes the same bytes. `report.archive_failed`
  is keyed per failed round, so a retry that fails again alerts again.
- **The preview** collects a snapshot for the definition as typed (no ID, no previous run) for its last full
  period, in a read-only repeatable-read transaction, and renders it like the view (same sandboxing CSP). It is
  not stored, signed or archived. It is a GET with the definition in the query, so that the editor can frame it;
  it changes nothing.
- **The UI.** *Reports* after Monitoring, shown to `report-admin` and `admin` only, with *Schedules* (name,
  saved by, type, scope with its cluster count, schedule, last report, next) and *Archive* (generated, report,
  period, signature, archive, View / PDF / Retry archive). The editor follows the mockup: type cards with
  Availability and Platform as *Later*, name, process owner, scope chips with the live count (from the clusters
  the user can read), cadence, day, time, time zone, the covered period and the next report (computed in the
  browser as the server does), the thresholds of the type's areas, the archive
  destination, and *Preview* in a dialog. The archived view asks the view endpoint first and shows *Signature
  verified* from its headers, then frames the same endpoint with `sandbox` (the SPA's own CSP would block the
  report's inline styles in a `srcdoc`); the server's page allows framing by Olympos only. Recipients, email and
  Slack controls are **left out** of the editor and the tables until G; a *Delivery* card says so.
- **B's fields.** The backup wizard sets *Target RPO* in hours (empty: 1.5 × the longest interval; the saved
  job's effective value is shown), the scenario editor *Tier* and *SLO target*.
- **Not in this milestone.** The *size* column of the archive mockup (the archive's size is not stored), and
  the *signature verified* state in the archive list: verifying means reading every archive, so the list shows
  *Signed* and the view verifies, every time. Screenshots for the docs come with the lab e2e (H).
- **Left for G:** recipients (addresses in the allowed domains, local users), email + PDF and Slack toggles, the
  sender note and *Send test to me* in the editor; the delivery column of both tables; deliver a run once archived.
  **Left for H:** the lab e2e (a report-admin scoped to a team in the lab, the archive on the Object Lock bucket),
  the docs screenshots, and the independent review of the files above.

## Delivery (milestone G, as built)

Code: `internal/reports` (`deliver.go`, `delivery_api.go`, `email.go`, `slack.go`, `templates/email/`),
`internal/email` (Settings › Email, the SMTP client, `smtptest` for the tests), `internal/notify/handler.go`, migration
`00041_report_delivery.sql`, and `web/src/pages/reports/ReportEditor.tsx`, `ReportsPage.tsx`,
`web/src/pages/settings/Email.tsx`. User guide: [`docs/reports.md`](../reports.md#how-a-report-is-sent). Decisions 12
and 15, spec §7.

- **From the archive only.** A run is delivered once it is archived (E): the email and the Slack post are made from
  the snapshot `Archiver.Open` returns, once it verifies, and carry the archived `report.pdf`, never a new rendering.
  A run that is not archived is not delivered; a definition without an archive destination (only possible outside
  the API) never is.
- **Through the outbox (decision 12).** The dispatcher gains **handlers**: an event type with a handler is not routed
  to channels but handed to it, with the handler's own retry delay (`notify.RetryAfter`), a give-up
  (`notify.Permanent`, outcome `failed`) or the usual backoff. Since the v0.6 security review (finding 5) handler
  events are not in the message batches: a loop of their own claims one at a time in a short transaction (the
  attempt counted, a lease past the handler's timeout), the handler sends outside any transaction (claim the
  recipients and count their try, send, record the results), and after 10 attempts the event fails. As first built
  it ran in the dispatcher's transaction after a savepoint, which held up the alerts of its batch. When a run is
  archived, the scheduler's leader decides its delivery in one transaction: it fixes the recipients
  (`report_deliveries`, one row per address and one for the Slack channel, `pending`), writes one
  `report.delivery` event per channel (not in the catalog, never routed) and sets `report_runs.delivery` to
  `pending` (or `none`, or `skipped`). The handler locks the run's row, so that the email and the Slack handler of
  one run never finish it both. Delivery is at least once: a crash between a send and its commit sends again.
- **Email (decision 15).** One SMTP transaction per run for its pending addresses, one `RCPT TO` each, with
  `net/smtp` and its `textproto` connection (for the reply codes of `RCPT` and `DATA`): no library. STARTTLS is
  required on `starttls` (a server that does not offer it is refused, before `MAIL FROM`), implicit TLS on `tls`;
  the certificate is verified against the system CAs plus the private CA, TLS 1.2 at least; PLAIN, or LOGIN when the
  server offers only that, after TLS. A 2xx on `RCPT` and `DATA` is **accepted**; a 5xx **failed** at once; a 4xx,
  or a connection that fails, keeps the address pending and is tried again after 1, 5 and 15 minutes, then fails
  with "still deferred after 3 retries" and the last code. A retry sends only to the addresses still pending. A
  certificate that does not verify, a server without STARTTLS or a sign-in refused with a 5xx fail every address at
  once. The allowed domains are read again at send time; an address outside them fails ("refused at send time").
- **The message.** `templates/email/report.html` is the sample's body (table layout, inline CSS, no script, no remote
  font or image, nothing but the snapshot's area lines, period and scope count), `report.txt` its plain-text
  alternative, both executed over the snapshot; a link to the run in Olympos (sign-in required) and the data hash.
  The subject is spec §7's: `Olympos · <period> <report name> — <N> areas need action` (or *1 area to watch*,
  *all on track*, *no data*). The PDF is `olympos-<type>-<first day>.pdf`; over the attachment limit, or with
  *Attach the PDF* off, the body says the PDF is in the Olympos archive. Headers: From, To (every address of the
  run), Reply-To, Subject (RFC 2047), Date, Message-ID (`report.<run>.<attempt>@<from domain>`),
  `Auto-Submitted: auto-generated`. CR or LF in any header value is refused before a connection is made.
- **Slack.** A definition names a **notification channel** an admin made, not a raw Slack ID [Claude Code's
  choice]: a `report-admin` picks where the bot posts from the channels an admin configured, as F's archive
  destination. One `files.uploadV2` upload (`files.getUploadURLExternal`, the upload, `files.completeUploadExternal`
  with the blocks), so the Slack app needs `files:write`. The blocks: a header (Olympos · period · name), the outlook
  and scope, one section per area (area · status, its line), Act first, and a context line (late note, *Open in
  Olympos*). No actions or buttons. Retried with the outbox backoff, 8 attempts (about 2 hours), then failed.
- **The end.** When no row of a run is pending, its status is `sent` (all accepted), `partial` or `failed`,
  `delivery` is `done`, and `report.sent` or `report.failed` is emitted once, with the counts and up to three failed
  recipients with their codes. So `report.failed` comes when the run ends, at most about 21 minutes after a 5xx when
  other addresses are being retried.
- **Late runs: only the latest is delivered [Claude Code's choice].** A late run with a newer run of its definition
  (made in the same catch-up pass) is archived but not delivered (`delivery` `skipped`, *not sent (late)* in the UI).
  After a three-month outage, one email instead of twelve: the latest report is the one that matters, and the others
  are in the archive. A late run that is the latest is delivered, and says it was made late.
- **Who may receive a report [Claude Code's choice].** The scope rule (F) limits what a report holds, not who
  receives it: spec §8 has recipients see a report whatever their grants, and most have no sign-in. Where reports may
  go is the admin's allowed domains; whom, inside them, is the `report-admin`'s choice. Recipients are stored as
  addresses; a local user picked in local mode is stored as their address too.
- **Settings › Email.** One row, `email_settings`, absent until saved; the password a `credentials` row sealed with
  a fresh DEK (AAD `smtp_password:<id>`), dropped when sign-in is `none` or the password replaced. The config file's
  `email` block, when it sets `smtp.host`, **is** the settings and the page is read-only (PUT answers 409)
  [Claude Code's choice]: two sources that both write would leave an admin guessing which one is in effect. The
  password is then a Key Vault reference, reserved like the other references of the file. A change emits
  `smtp.config_changed` with the changed field names; *Send test* stores the last result (`smtp_last_test`) for
  either source and is in the activity log (`smtp.test_sent`).
- **Send test to me.** The definition as typed, from live data for its last full period (the preview's snapshot),
  with a freshly rendered PDF, subject `[Test] …`, to the caller's own address only: a local user's email, or an
  Entra user's UPN when it is an address, in an allowed domain [Claude Code's choice: there is no archived run to
  send for a definition not saved yet]. Never to the recipients or Slack. Activity `report.test_sent`.
- **The UI.** The editor's *Recipients* card (the addresses as chips, checked as typed against the allowed domains;
  the local users in local mode; *Email*, *Attach the PDF*; the Slack channel; the sender note; *Send test to me*,
  also in the header), the *Recipients* column and the last report's delivery (*sent*, *1 failed*) in Schedules, the
  *Delivery* column in Archive (*Email 2 · Slack*, *Email 1 · 1 failed*, *Not sent: a newer report was*), and
  Settings › Email for global admins. The UI says "accepted by mail server", never "delivered".
- **Tests.** `internal/email`: STARTTLS required, a bad certificate and a wrong name refused, 4xx and 5xx per
  recipient, a refused sign-in, CR/LF injection, the domain allowlist, the file's block. `internal/reports`:
  delivery end to end against `smtptest` and a fake Slack API (`TestDeliveryEmailAndSlack`: the archived PDF, not a
  new rendering; no SMTP password or Slack token in the email, the Slack payload, the logs, the activity log, the
  outbox; the password stored encrypted), retries (`TestDeliveryRetries`), 5xx, plain SMTP refused, the attachment
  limit, the domains at send time, late runs, Slack retries, the definition API and Send test to me, Settings ›
  Email; the canary test (`TestSnapshotFromRawTables`) extended to the email's HTML, text and headers and the Slack
  payload. `internal/notify`: the handler outcomes and a handler that fails its transaction.
- **Left for H.** The e2e through Mailpit and a Slack test workspace in the lab (with real screenshots for
  `docs/reports.md`), the independent security review of the files above (now on `scripts/security-model-paths.sh`),
  and the RC.

## Lab and release (milestone H, as built)

Code: `test/e2e/mzz_reports_test.go` (`TestM13ScheduledReports`), `test/e2e/manifests/reports.yaml`,
`test/e2e/cmd/fake-slack`, `web/scripts/reports-tour.mjs`. The RC's focused lab test plan is in the RC's preparation
pull request.

- **Nothing leaves the lab.** The lab gains a mail server and a Slack:
  - Mailpit is the server of *Settings › Email*: STARTTLS required, a certificate of the lab CA, a password, and
    chaos triggers for the failure paths (an SMTP error code on sign-in, `MAIL FROM` or `RCPT TO`);
  - `fake-slack` answers the Slack Web API calls Olympos makes (`files.uploadV2`'s three calls, `chat.postMessage`),
    checks the bot token and keeps what it was sent; the lab server's `slack.apiURL` points at it.

  The SMTP password and the bot token are canaries. A real Slack workspace is not used: it would need the owner's
  test workspace and token.
- **A shortened period.** The lab's history is all from the day of the run, and the rollup counts only the days that
  are over. The test therefore empties the rollup and restarts the server, as an upgrade to v0.6 finds it: the first
  pass takes the state of the day just ended from the current tables and back-fills the events. It then queues one
  run per definition, due now, for the month up to that day, as the scheduler does at a send time; the scheduler's
  next pass collects, archives and delivers it. Between 00:30 and 01:30 UTC the day just rolled is not ready yet,
  so the period ends a day earlier, without state facts.
- **What it checks.**
  - A monthly executive summary over all clusters (by an admin) and a backups report of a `report-admin` scoped to
    `team=platform`, each sent to Mailpit and to `fake-slack`.
  - The server runs the pinned Typst, and the PDF says so.
  - Each of the four objects is on the Object Lock bucket, locked in compliance mode for the report tier.
  - The view and the PDF verify, and the archived `report.json` and `manifest.json` match them. A `report.json`
    changed with the destination's own key is refused, with `report.verification_failed`; removing that newer
    version brings the locked original back.
  - The email: the subject of spec §7, the recipients, `Auto-Submitted`, the data hash in both bodies, and the
    archived PDF attached. *Send test* fails without the lab CA and with a wrong password (535).
  - The Slack post: one share in the channel, with the blocks and the archived PDF, and no interactive element.
  - Scope: the `report-admin` gets 403 for all clusters, `env=lab`, `team=data` and `team in (platform,data)`, and
    404 for the all-cluster definition and its runs. Its report covers the `team=platform` clusters only, and
    another team's cluster is nowhere in it.
  - No canary of the lab is in the JSON, the view, the PDF, the email or the Slack post.
- **Found by it.** In dev mode without an Entra tenant (the lab), the scheduler's run-time owner check used the issuer
  `entra:`, while the HTTP server and the dev login use the zero tenant. Every report of the lab was refused with
  `report.scope_refused`. The scheduler now uses the server's issuer (`TestIssuerOfIsTheServers`). Installs with a
  tenant, every real Entra install, and local mode were not affected.
- **Found by the screenshots.** The archive and the view showed a lock date without its year (*Locked until Nov 30*,
  for a lock until 2033); they now show the year.
- **A first report has little data.** The lab's history starts on the day of the run, so the screenshots show *no
  data* for what needs history (backup run success, restores, events) and only the state facts of the day just
  ended. That is what a new install's first report looks like. The RC's lab test retakes them on a lab with a few
  days of history.
- **For the review.** On S3 with Object Lock, the destination's own key may write a newer version of an archived
  object (it may write, not delete). The view reads the latest version, so it refuses the report until that
  version is removed; the locked original stays. This is availability, not integrity.
- **Screenshots.** `pnpm reports-tour` takes those of [`docs/reports.md`](../reports.md) from the reports the test
  leaves in the lab. No image holds a secret: Settings › Email shows that a password is set, not the password, and
  the report pages hold names and numbers only.

## Milestones

| # | Milestone | Content | Done when |
|---|---|---|---|
| A | Spec and design | this document and the six mockups | merged |
| B | Metrics rollup | migrations: `metrics_daily`, `backup_jobs.target_rpo`, `scenarios.tier`/`slo_target`; nightly leader job; back-fill; table-driven tests per definition of spec §5, with the edge cases of spec §10 | every spec §5 metric, Runtime included, from fixtures |
| C | Snapshot and HTML | `report_definitions`, `report_runs` (append-only), the scheduler (period in the definition's timezone, late runs); the snapshot collector; status by thresholds; lead sentence and Top actions by rules; HTML templates | same snapshot → byte-identical HTML; late-run test |
| D | PDF | Typst pinned in `fetch-tools.sh`, server image, packages; Typst templates; fonts | identical PDF text for a snapshot; image size noted |
| E | Sign and archive | key `olympos-report-signing` (Bicep, install docs, olympos-ansible); manifest signing and verification; archive to a destination under `reports/<id>/<period>/` with a `report` tier; viewing from the archive only | a changed `report.json` is refused; a view after the data changed shows the archived numbers |
| F | UI | Reports in the sidebar: Schedules and Archive tabs, the editor, the archived report view; role `report-admin` with its scope rule | UI tests; scope test (`team=payments` cannot make an all-cluster report) |
| G | Delivery | Slack (summary blocks + PDF) first, then SMTP email (decisions 4 and 15): Settings › Email, allowed domains at save and send, retries, attachment limit with the archive note above it | the SMTP tests of decision 15; canary test (no secrets in JSON, PDF, email or Slack) |
| H | Lab and release | e2e: monthly executive report with a shortened period in the lab, PDF + SMTP (Mailpit) + Slack + archive; docs tour screenshots; security review; RC; focused lab test plan | release rule (#60) passes |

Order: A → B → C → D and E (parallel) → F → G → H. #63 shipped in v0.5.0, so B computes the Runtime metric and
C adds the Runtime area (decision 2).

SPEC (§8, §14, §15, §18), `docs/spec-changes.md` and `docs/security-model.md` change in the milestone that implements each part, as they did for #62.

## The owner's spec (as received)

> Owner decisions **[decided]**: audience **CTO and management**; reports in **English**; email via **SMTP** (changed Nov 29 2026 — see `docs/design/local-auth.md` §6; Graph `Mail.Send` is no longer used).
> Mockups: `docs/design/reports-list.html`, `reports-editor.html`, sample pages `report-executive.html`, `report-backups.html`, `report-security.html`, and `report-email.html`. Same rules as SPEC §15. Sample report pages are A4 and use the light (print) palette below.

---

### 1. Goals
- Leadership gets a short, regular, trustworthy summary: **status, change since last period, what to do next**.
- Numbers are **reproducible**: fixed definitions (§5), thresholds decide colours (§6), and every report is a **frozen, signed snapshot** of its period.
- Reports double as **audit evidence** (change approvals, access review), archived to immutable storage.
- No secrets, no raw command lines, no credential material in any report, email or Slack message.

### 2. Report types (v1)
| Type | Default cadence | Content |
|---|---|---|
| **Executive summary** | Monthly | One page: plain-language lead sentence; 4 KPI tiles; status by area (Backups, Recoverability, Availability, Security, Runtime, Platform, Change control) with RAG + change vs previous period; **Top 5 actions** (owner team, due date); two 6-period trends. Pages 2–3 are the Backups and Security sections below; page 4 definitions. |
| **Backups & recoverability** | Weekly or monthly | Coverage, run success (ok/partial/failed/missed), RPO met, restore-tested in 90 days, needs-attention table, restores per period, storage and egress estimate, by-engine table. |
| **Security & compliance** | Monthly or quarterly | Critical CVE MTTR, fixable criticals, CVE trend, riskiest images, policy violations, CIS score by cluster, **change and access evidence** (secret changes with second-person approval, changes outside Olympos, restore requests and break-glass, access review, credentials in ConfigMaps, namespaces without default-deny), runtime incidents. |

Later (data already exists): **Availability** (synthetic SLOs, incidents, MTTR by scenario/cluster) and **Platform lifecycle** (versions, EOL within 90 days, skew, capacity, agent/probe health). The editor shows them as "Later".

### 3. Data model
```
report_definitions(id, name, type[executive|backups|security], scope_selector, cadence[weekly|monthly|quarterly],
                   send_day, send_time, timezone, thresholds jsonb, recipients jsonb /*entra object ids + display snapshot*/,
                   email bool, attach_pdf bool, slack_channel_id null, archive_destination_id, owner_principal_id,
                   enabled, created_at, updated_at)
report_runs(id, definition_id, period_start, period_end, status[queued|rendering|sent|partial|failed],
            generated_at, data_sha256, pdf_sha256, signature, archive_path, late bool, error)        -- append-only
report_deliveries(run_id, channel[email|slack], recipient, status[accepted|failed], detail, at)
metrics_daily(day, cluster_id, metric, value numeric, dims jsonb)                                    -- 25 months
```
- **`metrics_daily`** is a nightly rollup (leader job) of everything reports need. Trends come from it, not from raw tables, so they survive raw retention (runs 30 days, events 30 days). Back-fill from existing tables on first run where data exists.
- New fields needed by the definitions:
  - `backup_jobs.target_rpo` (duration; default = 1.5 × schedule interval, editable in the wizard).
  - `scenarios.tier[customer_facing|internal]` and `scenarios.slo_target` (default 99.9 %).
  - Team ownership: label key **`team`** on clusters and (via agent inventory) on workloads/namespaces; reports group "owner" by it, else "Unassigned".

### 4. Generation pipeline
1. **Schedule** (leader, same scheduler as backups): due definitions create a `report_runs` row for the **previous full period** in the definition's timezone (monthly = previous calendar month, weekly = previous Mon–Sun, quarterly = previous quarter). If Olympos was down at send time, the run is created on start and marked `late`.
2. **Collect** a single JSON **data snapshot** for the period and scope from `metrics_daily` plus current state where the definition says "at period end". All numbers in the report come from this JSON.
3. **Render** HTML (UI view) and PDF from the same JSON with versioned templates (`report_template_version` stored in the JSON).
   - PDF engine: Claude Code chooses and explains. Preferred: a small pinned renderer such as **Typst** (single binary, good typography, no browser) over headless Chromium (image size). Fonts embedded (Inter, Space Grotesk, JetBrains Mono — self-hosted, same licence checks as the web UI).
4. **Sign & archive**: `manifest = {definition, period, data_sha256, pdf_sha256, template_version, generated_at}` signed with a Key Vault key **`olympos-report-signing`** (separate from HMAC and backup-manifest keys). Write `report.json`, `report.pdf`, `manifest.json` + signature to the definition's archive destination under `reports/<definition-id>/<period>/`, tagged with a long retention tier (default 7 years; immutability per destination policy).
5. **Deliver** (§7). Delivery failures do not change the snapshot; retries via the outbox.
6. Viewing an archived report in the UI renders from the archived `report.json` (verifying the signature first) — never from live data.

**Determinism:** the lead sentence and the "Top actions" list are generated by **rules**, not by an LLM: same snapshot → same text. Text templates live with the report templates.

### 5. Metric definitions (printed on the definitions page)
| Metric | Definition |
|---|---|
| Backup run success | succeeded runs ÷ (succeeded + partial + failed + missed) scheduled runs in the period; dry runs and manual tests excluded. Partial is not success. |
| Coverage | discovered backup targets (not `gone`) with ≥ 1 enabled job ÷ all discovered targets, at period end. |
| RPO met | targets whose longest gap between consecutive successful copies (any destination) during the period ≤ `target_rpo`. |
| Restore-tested (90 d) | targets with ≥ 1 successful restore (any target) from one of their backups in the 90 days before period end. |
| Availability | passed ÷ (passed + failed) runs of `customer_facing` scenarios; probe-offline and skipped runs excluded. |
| SLO met | availability ≥ `slo_target` per scenario. |
| Critical CVE MTTR | mean of (resolved − first seen) for critical CVEs in running images resolved during the period; resolved = no running digest has it. |
| Fixable criticals | open critical CVEs with a fixed version available, at period end. |
| Policy violations | open Kyverno failures at period end. |
| CIS score | mean kube-bench score (decision 3: passed ÷ (passed + failed) checks, 0–100) of the latest run per cluster in the period. |
| Secret changes approved | applied change requests ÷ applied changes (incl. drift-detected changes outside Olympos). |
| Access review | principals with active grants at period end; grants added/removed in period; stale grants; guests with approver roles. |
| Runtime incidents | incidents opened in period by severity; time to acknowledge (median). |
| EOL | cluster API minor version past upstream end of life at period end; "EOL within 90 days" uses the built-in EOL table. |

### 6. Thresholds and status
- Each area's status is computed only from the definition's thresholds (defaults below, editable per report). Labels are **On track / Watch / Act** (never colour alone).
- Defaults: backup success Watch < 99 %, Act < 97 %; untested backups Watch > 0, Act > 20 %; availability Watch < 99.95 %, Act < SLO; critical CVE MTTR Watch > 5 d, Act > 7 d; platform Watch = EOL within 90 days, Act ≥ 1 past EOL; change control Watch ≥ 1 change outside Olympos, Act ≥ 1 unapproved applied change (should be impossible) or break-glass.
- "vs previous period" uses the previous snapshot's JSON when available, else `metrics_daily`.

### 7. Delivery
#### 7.1 Email via SMTP [decided]
- **Superseded:** the Graph `sendMail` design is removed. Email is sent over SMTP as specified in `docs/design/local-auth.md` §6 (STARTTLS/TLS only, verified certificate, allowed recipient domains, per-recipient "accepted by mail server" status, 10 MB attachment limit with archive fallback).
- Recipients are email addresses (plus local users with an email in local mode, offered to a `report-admin` with scope `all` only since the v0.6 security review, finding 6). External domains are refused.
- Message format, subject pattern and plain-text alternative are unchanged.

#### 7.2 Slack (optional per report)
Summary blocks (area, status, one line each) + PDF upload (`files.uploadV2`; adds the `files:write` scope to the Slack app; documented).

### 8. Access and safety
- New role **`report-admin`**: create/edit report definitions. A report's scope can never exceed the creator's own scope; global admins can create all-cluster reports.
- Recipients see the report content regardless of their Olympos grants (they may have no login); therefore report content is limited to the fields in this spec: names of clusters/namespaces/workloads/databases/images and aggregate numbers. Never secret values, credentials, redacted or raw command lines, response bodies or IPs of external parties beyond what the incident title needs.
- Every create/edit/delete/send-test → activity log. Test sends go only to the requesting user.

### 9. UI
| File | Screen |
|---|---|
| `reports-list.html` | Sidebar **Reports** (after Monitoring). Tabs *Schedules* / *Archive*. Schedules: name, type, scope, schedule, recipients (people, groups, Slack), last sent (with delivery state), next, edit. Recent reports: generated, report, period, **signature verified**, size, delivery, View / PDF. |
| `reports-editor.html` | Type cards (Executive, Backups, Security; Availability and Platform "Later"), name, scope (label chips, live cluster count), schedule (weekly/monthly/quarterly, day/time, timezone, covered period, next run), thresholds table, recipients (email addresses, allowed domains), email + PDF / Slack toggles, sender note, archive destination and signing, live preview thumbnail, *Send test to me*, *Preview*. |
| `report-executive.html` | Sample page 1 (A4). |
| `report-backups.html` | Sample page 2. |
| `report-security.html` | Sample page 3. |
| `report-email.html` | Sample email. |

Print palette (light Gruvbox): paper `#fbf1c7`, panels `#f2e5bc`, text `#3c3836`/`#282828`, muted `#7c6f64`, On track `#e3e3a6`/`#5f5c0a`, Watch `#f5dba0`/`#7a5410`, Act `#f3c1b3`/`#7c0e0e`, accent `#af3a03`, info `#458588`. Logo: light variant.

### 10. Tests and acceptance
- **Metrics:** table-driven tests per definition in §5 on fixture data (edge cases: missed runs, partial, retried copies, restore from another target, probe offline).
- **Determinism:** same snapshot → byte-identical HTML and identical PDF text; lead sentence and actions stable.
- **Snapshot integrity:** viewing an archived report after changing underlying data shows the archived numbers; a modified `report.json` fails signature verification and is not shown.
- **SMTP:** see `docs/design/local-auth.md` §10.
- **Scope:** a `report-admin` scoped to `team=payments` cannot create an all-cluster report; report contains no data from other clusters.
- **Content safety:** canary values (secrets, command lines) in the lab never appear in report JSON, PDF, email or Slack payloads.
- **Late runs:** server down at send time → report generated on start, marked late, covers the right period.
- e2e: monthly executive report for the lab generated with a shortened period, PDF + email (SMTP test server) + Slack + archive verified.
- Update SPEC: §8 tables, §14 events (`report.sent`, `report.failed`), §15 screens, §18 checklist lines above; `docs/security-model.md` (SMTP credentials).
