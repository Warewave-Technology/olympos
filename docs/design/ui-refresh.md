# UI: refresh control on data pages

Status: **requested by the owner on 2026-12-16, approved the same day; built for v0.9 (#244).** Applies to the whole app.

## Problem
Users reload the browser tab to see new data. That loses filters that are not in the URL, open drawers, scroll position and draft state (which in Vaults v2 is deliberately memory-only).

## Rule
Every page that shows data collected or changed over time gets a **refresh control** in its header, right side, same order everywhere:

`updated 12 s ago` · **[↻ Refresh]** · **[Auto: off ▾]** · (page-specific controls such as the time range)

- **Refresh** re-fetches every query on the page (TanStack Query `invalidateQueries` for the page's keys). It does **not** reload the page: filters, sort, pagination, open drawers, scroll position, form inputs and drafts stay. While fetching, the icon spins and the button is disabled; data stays on screen (no skeleton flash).
- **Keyboard:** `R` when focus is not in an input.
- **`updated … ago`** shows the time of the last successful fetch of the page's main query and ticks every second up to 1 min, then every minute. On a failed fetch: "update failed · retry", old data stays.
- **Auto refresh:** off / 15 s / 30 s / 1 min / 5 min. Default **off**, except Queues (30 s) and live run pages (already polling). Choice is remembered per page in local storage (wrapped in try/catch). Auto refresh pauses when the tab is hidden and while a dialog or a draft is open.
- **Refresh is not "collect now".** It re-reads what Olympos already has. Pages whose data comes from a slower collector show the collector's age next to it ("Azure cost data up to Dec 10", "indexed 4 min ago"). Where triggering a new collection makes sense and is cheap, that stays a separate, explicit, role-gated action (e.g. Vaults *Refresh index*, Clouds *Collect now* for operators, rate-limited). Do not merge the two.

## Where
Dashboard, Backups (list, job, run), Vaults (index, vault, secret, but never while a draft has values), Approvals (list, request), Audit, Security (all tabs), Runtime, Monitoring (synthetic), Queues (all), Clouds (all), Reports (list, archive), Activity, Settings › Clusters & agents. Not on pure settings forms.

## Implementation notes
- One shared `<RefreshControl queryKeys={…} autoDefault={…} />` component plus a `useLastUpdated` hook; no per-page copies.
- Tests: refresh keeps URL state and an open drawer; auto refresh pauses on hidden tab and with an open dialog; `R` ignored inside inputs; failed fetch keeps old data and shows the retry state.

## Decisions taken while building it (v0.9)
- **Retry is the same button.** A failed read shows *update failed*, and **Refresh** reads **Retry** until a read succeeds, so the header never has two buttons for one action. A page that has no data yet shows its own error and Retry instead of the control's.
- **Drafts.** While a secret's draft holds a change (the state that turns its leave guards on), auto refresh waits and **Refresh** and `R` wait too, with the reason in the button's tooltip. The draft never rebases on a refetch, so this only keeps the screen still while someone types.
- **`R`** is ignored while a dialog or drawer is open, with a modifier key, and on a held key.
- **Where, in detail.** Security's detail pages (a Kyverno policy, a namespace's NetworkPolicies, a runtime incident, Sensors and exceptions) have the control as well. An archived report does not: it is a signed snapshot that never changes. *Settings › Restore runners* keeps its own 15 s poll of runner state.
- **Keys.** Each page exports the query key prefixes it reads (`DASHBOARD_REFRESH_KEYS`, `vaultRefreshKeys(id)`, …); the first names the main query whose age the control shows. One refresh invalidates every query under any of them once.
- **Storage.** The auto choice is stored as `olympos.refresh.auto.<page>` only when the user picks one.
