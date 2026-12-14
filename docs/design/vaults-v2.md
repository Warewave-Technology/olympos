# Vaults v2: data tables and one request per secret

Status: **approved by the owner on 2026-12-11**, with the decisions of 2026-12-12 at the end of this document. Issue: [#203](https://github.com/Warewave-Technology/olympos/issues/203).
Mockups: `vaults-v2-index.html`, `vaults-v2-browse.html`, `vaults-v2-secret.html`, `vaults-v2-edit.html`, `vaults-v2-review.html`, `vaults-v2-submitted.html`, `vaults-v2-approve.html`. Same rules as SPEC §15.

## Why
The current Vaults page is confusing and invites mistakes:
1. The left column stacks three things: the vault list, a cross-vault path search, and the selected vault's mount picker and path tree. You lose track of where you are, and with many secrets the tree does not scale.
2. Every key change is its own change request. Two requests on the same secret both carry the same `base_version`. When the first is applied, the second **always fails its cas check** and has to be opened and approved again.
3. The environment is invisible. A change dialog shows `lab / lab / vault`, which does not say whether the target is prod or dev.
4. Nothing tells the maker that nobody else can approve. The request then expires silently after 72 h.

## Decisions [decided]
1. **One change request = one secret path.** A request holds any number of key operations on that path: create, replace, delete. On approval they are written as **one** `PATCH` with `cas` = the base version, so one new version, all or nothing.
   - A request never spans paths. Vault cannot write several paths atomically, and a half-applied request is worse than two requests.
   - `destroy_history` stays a separate request type on the same path.
2. **At most one open request per secret path** (`pending`, `approved` or `applying`). While one is open, the secret is locked: *Change this secret* is disabled and links to the request. The maker can **withdraw** it (existing `cancel`).
3. **Keep the confirm field.** Every new value is typed twice (*New value* and *Confirm*), each with a show/hide toggle. The draft cannot be reviewed until both match.
4. **Environment comes from the cluster label `env`.** `prod`/`production` → PRODUCTION (red), `staging`/`stg` → STAGING (amber), anything else → that value (blue, e.g. DEV). A cluster **without** an `env` label shows **NO ENV** and is treated as **production**, with the same extra confirmation.
5. **Data tables everywhere a list can grow:** the vaults list, the secrets of a vault, the keys of a secret, the versions of a secret, and the draft. Each has filter, sort and pagination, and its state lives in the URL so a filtered view can be shared.

## Screens
| Mockup | What it shows |
|---|---|
| `vaults-v2-index.html` | Vaults as a table: vault + provider, cluster › namespace, environment badge, status, secrets, waiting requests, drift, last index. Quick filters (All, Production, Needs attention, Has waiting requests). A separate cross-vault search (`/` focuses it). Results are path + environment badge + cluster, and same-named paths in different environments are never merged. Picking one opens that secret. |
| `vaults-v2-browse.html` | One vault. Tabs: *Secrets · N*, *Requests · N*, *Connection*. **Secrets data table**: path (folder part dimmed), keys, version, last changed, last written by (*maker → approver*, *imported*, or *Outside Olympos*), status (*Waiting · CR*, *Drift*, *Never changed*). Toolbar: text filter (path or key name), mount, folder, status, changed-since, column chooser, *New secret*. Quick filters: Waiting, Drift, Not changed in 180 days. Pagination (10/25/50/100), default sort last change desc. KV v1 mounts are not listed (read-only note). The tree is removed. |
| `vaults-v2-secret.html` | One secret, full width, breadcrumb `Vaults / cluster › ns › vault / path`. Header: environment badge, key count, current version, who wrote it. **Keys data table**: key, value (always dots), version, last changed, request link. Filters: text, changed-since, version, written-by. Quick filters: changed in last request, not changed in 180 days, imported and never changed. **Versions data table**: version, written, request, maker → approver, keys changed (`~ db_password`, `+ x  − y`, or *unknown* for writes outside Olympos), state (Kept, Soft-deleted, Destroyed). Filters: written by, state, text (key or CR). *Destroy old versions…* lives here. One button for edits: *Change this secret*. |
| `vaults-v2-edit.html` | The **draft**. A target strip at the top shows environment, cluster › ns › vault, provider, path, *based on vN*, *Draft · not sent*. Rows: unchanged keys (*Replace*, *Remove*), replaced (amber), removed (red, struck through), added (green, key name input). Changed rows are **pinned to the top of every page**; unchanged keys are paginated. Toggle *All · N / Changed · N*, text filter, *+ Add key*. Each value has *New value* + *Confirm* and live checks (below). Sticky bar: *N changes · a added · r replaced · d removed*, *Discard*, *Review N changes*. Values stay in browser memory until send: never stored in localStorage, never sent before submit. |
| `vaults-v2-review.html` | Target strip, the diff table (op, key, change, **new value fingerprint**, then *N other keys unchanged*), *Why* (required), and for production or NO ENV a checkbox *I am changing a production secret*. Side panel *Checked before sending* (server-side, see below). *Send for approval* stays disabled while a check fails. |
| `vaults-v2-submitted.html` | After send: a banner with the CR number, *secret locked until approved, rejected, withdrawn or expired (date)*, who was notified, the progress *Sent → Approval → Written to Vault*, *Open request*, *Withdraw*. The fingerprints to share if asked. The secret below is shown dimmed and locked. |
| `vaults-v2-approve.html` | Approver view, with the same target strip and diff. *Requested by*, *Why*. The primary button names the environment: *Approve and write to production*. Side panel *Checked now*: secret still at base version, you did not open it, you are vault-approver in scope, plus a warning for each **removed** key. |

## Checks
**In the draft (browser, live):**
- Both entries match.
- Length in characters.
- Leading or trailing whitespace, or a trailing line break: warning; a trailing `\n` is removed unless the maker clicks *keep it*.
- New key name: `^[A-Za-z0-9_.-]{1,128}$`, not already present, and not a near-duplicate of an existing key (same after lower-casing and removing `_ - .`, e.g. `DB_PASSWORD` vs `db_password`): warning.

**Before sending (server, `POST /change-requests/preflight`, also enforced again on submit):**
- The secret is still at the draft's base version (otherwise: "Changed to vN by …, review your draft again").
- No other open request on this path.
- `eligible_approvers ≥ 1` (vault-approver in scope, excluding the maker, active, not stale). With 0, **sending is refused** and the message says who could grant the role.
- **No reuse:** the HMAC of each new value is compared with the fingerprints Olympos stored for values it wrote on the same key (`change_items.hmac_fingerprint`, applied requests). A match is a warning the maker must acknowledge. It can only see values written through Olympos.
- Expiry time (`changeRequests.ttl`). Maker and approvers are notified 12 h before (new event `cr.expiring`).

**When approving (server):** the base version is checked again; the maker ≠ checker rule is unchanged.

## API and data
- `change_items` already allows several items per request. Add validation on `POST /change-requests`: **all items share one `(mount, path)`**, except `destroy_history`, which must be the only item. One `base_version` for the request.
- Add a partial unique index or a transactional check: **one open request per `(vault_id, mount, path)`**. Return 409 `path_locked` with the open request's id.
- Apply: build **one** JSON merge patch from all items (replace/create → value, delete → `null`) and send one `PATCH` with `cas`. No per-item writes.
- New `POST /api/v1/change-requests/preflight`: same body as create, without sealing or storing anything. Returns the checks above. It must not accept or log values beyond computing the HMACs in memory.
- New query params on `GET /vaults/{id}/secrets` (a paginated list replacing the tree for the UI): `q`, `mount`, `folder`, `status` (`waiting|drift|never_changed`), `changed_before`, `changed_after`, `sort`, `order`, `page`, `per_page`. The keys and versions of `GET /vaults/{id}/secrets/{path}` gain the same pattern (`keys_*`, `versions_*`) or separate endpoints. Claude Code picks and documents.
- Per-version *keys changed*: from Olympos's own `change_items` for versions it wrote; `unknown` for writes outside Olympos (no value or key read).
- `env` badge: from cluster labels, computed server-side and returned on vaults and change requests (`environment: {label, tone, treated_as_production}`).
- Slack `cr.opened` message: one line per key (`~ db_password`, `+ webhook_secret`, `− webhook_url`) plus the environment.

## Removed
- The left-column vault list, path tree, mount picker and in-column search of `Vaults.tsx`.
- Per-key *Replace* and *Delete* buttons that open one request each, and the per-key "pending" badge (the whole secret is locked instead).

## Tests
- Two keys in one draft → one request → one new version. Approve → vault shows v+1 with both changes.
- A second request on the same path while one is open → 409 `path_locked`; the UI shows the lock and the link.
- Items on two paths in one request → 422.
- Base version moved during the draft → preflight and submit refuse; on approve → `conflict`, nothing written.
- `eligible_approvers = 0` → send refused.
- A reused value → warning must be acknowledged; the HMAC is never logged.
- Confirm mismatch, trailing newline removal and *keep it*, near-duplicate key name.
- Production and NO ENV need the checkbox; DEV does not.
- Data tables: filter, sort, pagination and URL state for secrets, keys, versions; 5 000 secrets in one vault stay under 300 ms server time per page.
- Screenshots for docs/getting-started (replace start-13 … start-20).

## Decisions after approval (owner, 2026-12-12)
These replace the parts of the sections above that they touch.

1. **Reuse check without an oracle.**
   - Preflight and submit compare a new value's HMAC only with values **the same maker** wrote that Olympos applied (same vault, mount, path and key). A match must be acknowledged (`reuse_acknowledged`). A maker learns nothing about values written by others.
   - The comparison with the **whole history**, the current value included, is made only on the approve screen and shown to the approver as a warning: *new value of `<key>` equals a value written in vN*. It is computed only for a viewer who may decide the request and is not its maker. No API returns it to the maker.
   - Preflight is rate-limited per principal and every call is written to the activity log without values or HMACs. The limit counts the values fingerprinted: 50 at once, then 30 a minute ([security review v0.8](../security-review-v0.8.md), finding 1; it was 30 calls a minute, each of up to 50 values).
   - `docs/security-model.md` explains why this closes the oracle: a maker can only confirm values they wrote themselves, and the whole-history result is shown only for values someone else submitted, so confirming a guess against the current value takes two people.
2. **Eligible approvers come from one source:** the count in preflight and submit uses the same function that decides, on approve, whether a principal may approve. A test proves that everyone counted can approve.
3. **The draft lives only in memory:** a warning before the page is left (`beforeunload`) and a confirmation before an in-app route change while the draft holds values; value fields are masked, uncontrolled textareas (line breaks kept, for PEM keys and certificates) with `autocomplete="off"`, the password-manager and grammar-checker opt-outs and no `name`, emptied on `pagehide` and filled again from memory after a back/forward-cache restore, so browsers neither offer to save the values nor restore them with the page (ruling 4 of the V3 execution, 2026-12-14); values are cleared from state after a successful send and on *Discard*.

4. **Fingerprints only to a request's parties, only while it is open** (owner, 2026-12-14). Change item fingerprints are returned only to the maker and to whoever may decide the request, and only while it is `pending`, `approved` or `applying`. After that, and to every other reader, they are empty. The `cr.opened` activity entry no longer records them. Otherwise anyone with read on a vault could compare the fingerprint of a value they submit with the fingerprints of past requests, which is the oracle of decision 1 by another route.

## Implementation choices (accepted with the plan, 2026-12-12)
- **Error codes:** 409 `path_locked` (with `open_request_id`), 409 `base_version_moved`, 422 `no_eligible_approvers`, 422 `production_confirmation_required`; 429 when preflight is over its limit. Create takes `production_confirmed` and `reuse_acknowledged`.
- **Withdraw** calls the existing `POST /change-requests/{id}/cancel`; the status stays `cancelled`.
- **Keys and versions** of a secret stay in the one `GET /vaults/{id}/secrets/{path}` response and are paged in the browser with URL state. A secret has at most a few hundred keys and Vault's `max_versions` bounds its versions, so separate paged endpoints would add calls without a benefit. The list of secrets (`GET /vaults/{id}/secrets`) is paged on the server.
- **`cr.expiring`** goes to the channels routed for `cr.opened`: Olympos notifies channels, not people.
- **Path lock:** `change_requests` gets the request's `mount` and `path` and a partial unique index over open requests. Requests opened before the upgrade that span several paths, or collide on one, keep an empty path and finish under the old rules (they expire within 72 h).
- **A moved base version on approve** closes the request as `failed` with `failure_code = conflict`, and nothing is written. A check-and-set failure from Vault maps to `conflict` too.
- **`GET /vaults/{id}/tree`** stays for one release, marked deprecated; the UI no longer uses it.
