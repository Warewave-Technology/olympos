# Clouds: Azure posture, exposure and cost (read-only)

Status: **approved by the owner on 2026-12-11.**
Mockups: `clouds-overview.html`, `clouds-subscription.html`, `clouds-security.html`, `clouds-cost.html`, `dialog-cloud-cost-alerts.html`, `settings-clouds.html`. Same rules as SPEC §15.

## Goal
A new top-level **Clouds** panel (nav: after Monitoring) that shows, **per Azure subscription**, what exists, what is exposed, how the security posture looks and what it costs. Cost also feeds scheduled reports and alerts. Azure first; AWS and GCP later through the same provider interface.

## Owner decisions [decided]
1. **Read-only, always.** Olympos never writes to Azure. No agent is involved; a server-side collector does the work.
2. **Broken down per subscription.** Everything (findings, cost, budgets, alerts) is keyed by subscription.
3. **Works with or without Defender for Cloud.** Olympos's own rules run on every subscription with `Reader` alone. Defender recommendations, secure score and alerts are added where they are available.
4. **Cost is in v1**, in the reports, and alertable.
5. **Budget:** if an Azure budget exists for the subscription, it is read and used (read-only). Otherwise an admin can set an **Olympos budget** for the subscription. The UI says which one is in use.
6. **Environment** comes from the subscription tag `env`, mapped the same way as the cluster label in Vaults v2. **No tag = treated as production.**

## Identity and access
- Options: **Managed Identity** (recommended when Olympos runs in Azure), **service principal with a certificate**, or **workload identity federation**. No client secrets.
- Roles per subscription, or once on a management group: `Reader`, `Security Reader` (Defender data), `Cost Management Reader` (cost). A part is switched off for a subscription only when Azure refuses its reads (403), naming the role to assign; *Settings › Clouds* shows a matrix (see point 12 of *Changes after approval*).
- **No Microsoft Graph and no admin consent.** These are Azure RBAC roles. Role assignments show object ID and principal type. Names are not shown (consistent with local mode).
- **Self-check:** at connect and daily, Olympos reads its own role assignments. Any write-capable role (`Owner`, `Contributor`, `*/write` in a custom role) on any scope → a high finding and a banner. Olympos keeps working.
- **Never call `list*` / POST actions** (`listKeys`, `listSecrets`, `listCredentials`, `listConnectionStrings`, …), even where `Reader` would allow them. Enforce it in one HTTP client wrapper (method + path allowlist: GET, plus `POST` only to the Resource Graph and Cost Management query endpoints) with a test that fails on any other call.
- Subscriptions: all subscriptions the identity can read are listed. Admins untick ones to stop collecting them; unticked subscriptions keep no data.

## Collection
| Data | Source | Default interval |
|---|---|---|
| Inventory, exposure, configuration | Azure Resource Graph (`resources`, `resourcecontainers`) | 15 min |
| Defender recommendations, secure score, plans, alerts | ARG `securityresources`, Microsoft.Security pricings (GET) | 1 h |
| Policy compliance | ARG `policyresources` | 1 h |
| Advisor (cost and security) | ARG `advisorresources` | 6 h |
| Risky changes | Activity Log (per subscription), ARG `resourcechanges` | 15 min |
| Cost (actual + amortized), forecast, budgets | Cost Management Query, Forecast and Budgets APIs | 6 h |

- One collector job per data type, advisory-locked like other schedules. ARG paging is handled; throttling (`429`, `x-ms-ratelimit-*`) gets backoff.
- Every run stores a **snapshot**; differences between snapshots become events. Inventory history is kept 90 days. Findings follow the existing findings retention.
- Cost is rolled up daily per `(subscription, service, resource group)` into `metrics_daily` (25 months, like the reports rollup). Azure cost data lags 8–24 h; the UI says "cost data up to <date>" and never shows today.

## Screens
| Mockup | Content |
|---|---|
| `clouds-overview.html` | Provider tabs (Azure; AWS/GCP "later"). KPIs: resources, AKS not in Olympos, exposed endpoints, high findings, cost MTD (vs same days last month), month forecast vs total budget. **Subscriptions data table**: name + short id + attention badges (forecast over budget, AKS not in Olympos, missing role), env, AKS in/not in Olympos, posture source + secure score, findings H/M/L, exposed count, cost MTD, forecast, budget bar. Filters: text, environment, posture source, attention. Sort, pagination, URL state. |
| `clouds-subscription.html` | Tabs: Overview, Security, Cost, Inventory, Changes. Overview: secure score (or "—" without Defender), findings, exposed endpoints, cost MTD/forecast/budget, risky changes (7 d). **AKS clusters** matched to Olympos (by the Azure resource ID the agent reports; add it to the agent's inventory if missing): version and EOL, node pools, API server public/private, Azure RBAC and local accounts, Olympos status with *Add*, cost MTD. **Exposed to the internet** with the reason. **Defender plans** on/off per plan. |
| `clouds-security.html` | **Findings data table**: severity, resource, type, finding, source label (`Defender`, `Policy`, `Olympos`), since, state (New, Open, Accepted until …). Filters: severity, source, resource type, state; quick filters: exposed, new this week, RBAC, accepted. Duplicates across sources are merged (same resource + mapped rule) and show both labels. Accept = reason + end date (existing findings model). **Risky changes** table from the Activity Log with who did it and where it was sent. |
| `clouds-cost.html` | MTD vs same days last month, forecast, budget used (Azure budget name or "Olympos budget"), idle and orphaned total. Daily bar chart for the month: actual, forecast as dashed bars, the daily budget pace, and spikes highlighted. Actual/Amortized toggle, group by service / resource group / AKS cluster. Tables: by service with change vs last month; idle and orphaned resources with monthly cost ("Olympos only lists them"). |
| `dialog-cloud-cost-alerts.html` | Rules per subscription: **Budget** (thresholds, default 80 % and 100 %), **Forecast** above budget, **Daily spike** (a service's day > *k* × its 14-day median **and** > *$n* more; defaults 1.5× and $100), **New costly resource** (> $X/month within its first N days), **Idle resources** (new orphan above $Y/month). Route to notification channels. Checked after each cost refresh; at most one alert per rule per day. |
| `settings-clouds.html` | Tenant, identity type, identity id, roles to assign, write-access self-check, "Graph: not used". Subscriptions table with monitored checkbox and Reader / Security Reader / Cost Mgmt Reader ticks and a status. Collection intervals. The `list*` note. Admin only. Also where an **Olympos budget** is set for a subscription without an Azure budget (per subscription, monthly amount + currency). |

## Olympos built-in rules (v1)
Each rule has a stable id (`azure.<area>.<name>`), a severity, a one-line finding text and a remediation line. They run on ARG data only.
- **Exposure:** AKS API server public without authorized IP ranges; storage account with public network access and anonymous blob access on any container; PostgreSQL Flexible / Azure SQL firewall allowing `0.0.0.0–255.255.255.255` or public access with no rules; Key Vault public network access with no firewall; NSG inbound from `Internet`/`*`/`0.0.0.0/0` to 22, 3389, 5432, 1433, 3306, 6379, 9200, 27017; public IP on a VM NIC.
- **AKS:** version past end of support; local accounts enabled; Azure RBAC off; no network policy; auto-upgrade channel `none`; **AKS cluster not in Olympos**.
- **Storage:** shared key access enabled; min TLS < 1.2; blob soft delete off; **backup destinations** without a resource lock or without versioning.
- **Key Vault:** purge protection off; soft delete off; access policy model instead of RBAC (low).
- **Databases:** backup retention < 7 days; geo-redundant backup off for prod (medium); HA off for prod (low).
- **RBAC:** more than *n* Owners at subscription scope (default 2); service principal with Owner/Contributor at subscription scope; custom role with `*` actions; classic administrators present.
- **Logging:** diagnostic settings missing on Key Vault, NSG (flow logs), AKS (control plane logs), storage accounts holding backups.
- **Hygiene (cost):** unattached managed disks, unassociated public IPs, unattached NICs, snapshots older than 180 days, stopped-but-allocated VMs. These also feed *Idle and orphaned*.

## Events (routed through Settings › Notifications)
`cloud.finding_new` (high only by default), `cloud.exposure_new`, `cloud.risky_change` (NSG rule, role assignment, public access, Key Vault network/access, resource lock deleted, diagnostic setting deleted), `cloud.aks_unmanaged`, `cloud.self_write_access`, `cloud.collection_failed`, `cost.budget_threshold`, `cost.forecast_over_budget`, `cost.daily_spike`, `cost.new_costly_resource`, `cost.idle_resource`. Slack messages link to the screen and carry no secrets, keys or connection strings (none are read).

## Roles
- Read: `viewer` and up, scoped by subscription. Grant scope gains a **subscription selector** (`cloud.subscription=<id>`, or `env=` via the subscription tag) next to cluster labels.
- Accept findings, cost alert rules, Olympos budgets: `operator`.
- Connect identity, choose subscriptions, intervals: `admin`.

## Reports
- **Executive summary** gets a **Cloud** section: forecast vs budget per subscription (worst first), month-over-month change, exposed endpoints (count and trend), AKS not in Olympos, high findings open > 30 days. Status colours come from the report thresholds (new rows: forecast > 100 % budget = red, > 90 % = amber; exposed endpoints > 0 in prod = amber).
- New report type **Cloud cost & posture** (monthly by default): per-subscription cost and 6-month trend, top 5 services by increase, idle/orphaned total and list, budget performance, findings opened and closed, risky changes count, Defender coverage per subscription. Frozen, signed and archived like the other reports.

## Tests
- Azure API mock (recorded ARG, Activity Log and Cost responses) for every rule: positive and negative fixtures.
- HTTP allowlist test: any non-allowed method/path fails the build; explicit test that no `list*` action is ever called.
- Self-check: an identity with Contributor produces `cloud.self_write_access`.
- Role matrix: missing Security Reader → Defender parts empty, Olympos rules still run; missing Cost Management Reader → Cost tab off with the reason.
- Defender off vs on: posture source label, secure score "—", duplicate merge with both labels.
- Cost: lag handling (no today), amortized vs actual, forecast, Azure budget vs Olympos budget, each alert rule including the once-a-day limit.
- Throttling and paging (ARG > 1000 rows, 429 with retry-after).
- Reports: Cloud section and the new report type in the lab, signed and archived.
- Lab: a real test subscription with Reader-only and full-role identities (as in the existing Azure lab tests).

## Out of scope (v1)
Any write or remediation action; AWS and GCP (later, via the same `CloudProvider` interface: inventory, findings, cost); Entra ID objects (users, sign-ins) because they need Graph; per-resource cost allocation inside AKS (namespace cost) — later, possibly via OpenCost data from the agent.

## Changes after approval
Recorded in milestone C0 (2026-12-19). Decisions 1–3 are the owner's of 2026-12-12 (`SPEC.md` §22); the rest are Claude Code's choices while writing the contracts, which the owner may overrule. Each is in `docs/spec-changes.md` (row 63).

1. **Identity (owner decision 1).** Clouds always uses its own identity, configured in *Settings › Clouds*: a user-assigned managed identity (by client ID), a service principal with a certificate, or workload identity federation. The server's identity (Key Vault, Blob, the Graph app role) is never used; a client ID equal to one of the server's is refused, and a system-assigned identity is not offered.
2. **Accepting a cloud finding needs `security-admin`** on the subscription (owner decision 2), like runtime exceptions, not `operator` as *Roles* above says.
3. **Grant scope (owner decision 3).** A subscription carries the labels `olympos.io/subscription=<id>` and `env=<tag>`; existing grants scoped `env=prod` cover prod subscriptions after the upgrade. The selector is `olympos.io/subscription`, not `cloud.subscription` (keys under `olympos.io/` are reserved, so no cluster can carry it).
4. **AKS matching** uses the node resource group, not a resource ID the agent reports: an AKS cluster's `nodeResourceGroup` against the subscription and resource group in the `providerID` of an enrolled cluster's nodes, which every deployed agent already sends. No agent or protocol change.
5. **Cloud findings get their own tables** (`cloud_findings`, `cloud_finding_acceptances`), as Queues did: the existing `findings` table is bound to a cluster. They open and resolve as other findings do; acceptance is new and exists for cloud findings only.
6. **The Olympos budget** is set on the subscription's *Cost* tab by an `operator`, as *Roles* says, not in *Settings › Clouds* (admins only). Settings shows which subscriptions use one.
7. **Risky changes** show the Activity Log's caller (an e-mail address or an app ID) on the page only; Slack messages name the resource, the change and the link.
8. **The allowlist names paths, not every `GET`.** Some `GET`s in ARM return values (older AKS `accessProfiles`, `Microsoft.Web` configuration); the contract should not depend on the identity's roles, so the client allows only the reads Clouds shows (`docs/security-model.md`).
9. **Inventory history** is each run's counts and changes plus first seen, last seen and deleted per resource, not a full copy of the inventory per run: 50,000 resources every 15 minutes for 90 days would be about 90 GB. A run that read only part of a subscription marks nothing deleted.
10. **Navigation:** Clouds sits after Queues (Queues took the place after Monitoring in v0.9) and shows once an admin has connected Azure; admins with scope `all` see it before too, to connect it.
11. **Scope of v0.10:** one Azure connection (one tenant) per install, Azure public cloud only (`management.azure.com`).
12. **Roles and parts (open for the owner).** `Reader` holds `*/read`, which already reads Defender data and Cost Management, so an identity with `Reader` alone can usually read what `Security Reader` and `Cost Management Reader` add. Olympos switches a part off when its reads are refused (403), with the role to assign, and the matrix shows which roles are assigned. It does not switch off a part whose reads succeed. **The lab's answer (v0.10.0-rc.1, 2026-12-20):** with `Reader` alone on a real subscription, Azure allowed Defender's plans (`pricings`, 200), the posture's Resource Graph queries including Defender's `securityresources`, Policy, Advisor, the Activity Log and Cost Management `query` (200); nothing was refused with 403 for any identity. The forecast and budgets were not reached with `Reader` alone (throttling stopped the run first), so whether `Reader` may read them is still open. The docs and *Settings › Clouds* therefore recommend `Security Reader` and `Cost Management Reader`, because some tenants and offers restrict those reads to them, and say that a part goes off only on a 403.
13. **Self-check:** `Reader`, `Security Reader` and `Cost Management Reader` are exempt by their built-in IDs (`Cost Management Reader` holds `Microsoft.Support/*`, `Security Reader` a few IoT download actions); any other role with an action that is not a read is write-capable.

Recorded in milestone C2 (2026-12-20), Claude Code's choices while building posture, which the owner may overrule
(`docs/spec-changes.md` row 65):

14. **Acceptance is columns of `cloud_findings`** (reason, until, by, at), not a `cloud_finding_acceptances` table
    (item 5): a finding has one acceptance at a time, and the activity log keeps the history.
15. **Olympos rules v1 are the 31 that Resource Graph can check** (`docs/clouds.md` › The Olympos rules). SQL and
    PostgreSQL firewall ranges, blob soft delete, backup destination locks and versioning, diagnostic settings,
    classic administrators and SQL database backup retention need data ARG does not return (more `GET`s on the
    allowlist), and are left for later; Defender and Policy cover most of them when on. "Anonymous blob access on
    any container" is checked at the account (`allowBlobPublicAccess`), the part ARG shows. "More than *n* Owners"
    uses *n* = 2, fixed.
16. **Advisor is read with the rest of posture, every hour,** not every 6 hours: it is one Resource Graph query.
17. **Duplicates are merged through built-in policy definitions:** a fixed map from 13 built-in Azure Policy
    definition IDs to the Olympos rule that checks the same thing; Defender assessments carry the definition they
    come from. Defender and Policy items that no rule covers keep their own finding.
18. **A failed source resolves nothing; a forbidden one is switched off.** Findings of a source that failed or was
    cut stay as they were; a source the identity may not read (403) has its findings resolved and its parts say
    which role to assign.
19. **Events:** the first posture and changes runs of a subscription are a baseline and send nothing; a new finding
    sends one event (AKS not in Olympos, else exposure, else high finding); at most 20 events per subscription and
    run; at most 20,000 findings per subscription and run.
20. **Risky changes:** Key Vault network changes come from `resourcechanges` (its firewall's default action), not
    from every `vaults/write` in the Activity Log, which would include any change to a vault; the Activity Log
    window is read again 30 minutes back each time, because events arrive late.
21. **The self-check is a finding too,** `azure.clouds.identity_can_write` (high) on each monitored subscription a
    write-capable role covers.

Recorded in milestone C3 (2026-12-20), Claude Code's choices while building cost, which the owner may overrule
(`docs/spec-changes.md` row 66):

22. **Six months on the first read**, then the current month (and the month before until the 5th): enough for the
    month-over-month figures and the reports' six-month trend, without asking Cost Management for 25 months at once.
23. **Each resource's cost is kept for the current month and the one before** (`cloud_resource_costs`), not per day:
    it feeds idle and orphaned resources, new costly resources and the cost of an AKS cluster (the cluster and its
    node resource group). The daily history is per service and resource group in `metrics_daily`.
24. **The Azure budget** is the monthly cost budget on the subscription that covers today; with several, the smallest.
    Its notifications (contact addresses) are never read.
25. **Rule defaults the design left open:** new costly resource 500 a month within 7 days; idle resource 50 a month;
    amounts in the subscription's currency. A missing day counts 0 in the daily spike's median.
26. **Budget thresholds:** one event per threshold and month, the highest reached; other rules one a day.
27. **Cost alert rules have no channel of their own:** their `cost.*` events are routed in *Settings › Notifications*
    like every other event.

Recorded in milestone C4 (2026-12-20), Claude Code's choices while building reports, which the owner may overrule
(`docs/spec-changes.md` row 68):

28. **The executive summary's Cloud section is a page of its own** after its first page, not a block on it: the
    first page must stay one PDF page. The *Cloud* area row is on the first page with the others.
29. **No Cloud area without a subscription in scope** (or without Clouds): otherwise every install without Azure
    would carry a permanent *No data* row.
30. **Only the executive summary and the cloud type read subscriptions;** the backups and security reports keep
    their clusters-only scope text.
31. **Amounts need one currency;** with several, only per-subscription amounts; counts always add up.
32. **The cloud report has two pages** (cost, posture); one did not fit at full size. Its definitions page lists only
    the terms and thresholds it uses.
33. **Cloud top actions** (`CL1`–`CL5`) go to the report's process owner: a subscription has no team label.

Recorded after the v0.10.0-rc.1 lab test against a real Azure subscription (2026-12-20), Claude Code's choices
while fixing what it found, which the owner may overrule (`docs/spec-changes.md` row 70):

34. **One retry loop, in the ARM client.** Cost Management throttles with its own headers
    (`x-ms-ratelimit-microsoft.costmanagement-clienttype-retry-after` and `…-entity-retry-after`, 10–53 s in the lab)
    and no `Retry-After`, which azcore's retry policy does not read. The client's own loop waits for the largest
    retry-after header of any kind, at most 3 retries; a wait over 90 s or past the run's deadline is not started,
    and the call fails so the run can stop cleanly. The 60 s timeout bounds each try, not the waits.
35. **The six-month backfill resumes, newest month first.** Each run reads the current month, the cost by resource,
    the forecast and the budgets first, so the Cost tab fills on the first run, then goes back one month at a time
    from the oldest month stored (`cost_backfill_from`, migration 00058). A run that stops part-way is `partial` and
    due again after 15 minutes, not after the cost interval. The cost alert rules wait until the six months are in
    (they were skipped on the first run only), so a spike is never measured against a history that is not there.
36. **Only the current month's daily cost can fail a cost run.** A forecast Azure cannot make yet (`424`, *not enough
    cost training data*, as for the lab's new subscription) is no forecast and no failure; the Cost tab says *no
    forecast yet*. Any other failure of the cost by resource, the forecast or the budgets keeps their last values
    and makes the run `partial`, naming what is missing.
37. **The tenant is named by its domain, else its display name, else its ID.** Azure's `/tenants` answer to the lab's
    service principal had neither `defaultDomain` nor `displayName`. Graph would have the domain, but Clouds does not
    use Graph (*Identity and access* above), so the page falls back instead; the display name is kept in
    `cloud_connections.tenant_name` (migration 00059).
