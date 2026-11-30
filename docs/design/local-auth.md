# Local accounts: sign-in without Entra ID (spec addendum)

Status: **planned for v0.5**. Tracks issue [#121](https://github.com/Warewave-Technology/olympos/issues/121)
(milestone v0.5). This is the owner's spec of 2026-11-29, received as `olympos-local-auth.zip`, with the
owner's decisions of the same day and the decisions taken in review below. Mockups (Gruvbox palette, same
rules as SPEC §15):
- [`login-local.html`](login-local.html) and [`login-mfa.html`](login-mfa.html): the two sign-in steps;
- [`account-setup.html`](account-setup.html) and [`account-recovery-codes.html`](account-recovery-codes.html):
  the setup flow behind a one-time link;
- [`settings-users.html`](settings-users.html) and [`dialog-invite-user.html`](dialog-invite-user.html):
  Settings › Users and the invite dialog;
- [`account-security.html`](account-security.html): the user's own account page;
- [`settings-email.html`](settings-email.html): Settings › Email, for scheduled reports (v0.6, decision 5).

Why: some customers cannot get Entra ID admin consent, so they cannot use Olympos at all today.

## Decisions after review

These change or settle parts of the spec below. Where they conflict, they win. The mockups are updated to
them.

### Owner decisions (2026-11-29)

1. **Azure stays the only platform [decided].** Azure Key Vault stays required in local mode too, reached with
   the managed identity as today: the KEK wraps the TOTP secrets (envelope encryption, AAD
   `local_users:<id>`), the HMAC key fingerprints setup tokens and recovery codes, and the manifest key signs
   backups as before. There is no non-Azure key provider.
2. **`auth.mode` defaults to `local` [decided].** This replaces spec §1, "required, no default". `mode: entra`
   must be set explicitly. Reason: the customer cannot get admin consent, so the default must be the mode they
   can use. A value other than `local` or `entra` still refuses to start.
3. **Milestone v0.5 [decided].**
4. **No SMTP in this work [decided].** Local auth never sends email: the admin hands setup links over (spec
   §3.3). SMTP is only needed by scheduled reports ([#105](https://github.com/Warewave-Technology/olympos/issues/105),
   v0.6), so spec §6, Settings › Email (`settings-email.html`), the `smtp.config_changed` event and the SMTP
   tests of spec §10 move to the reports milestone G. The reports design records it
   ([`scheduled-reports.md`](scheduled-reports.md), decision 15).

### Resolutions of the review findings

5. **Mockups.** The zip's `settings-destinations.html`, `settings-clusters.html` and `settings-synthetic.html`
   were older snapshots of the files on `main` (they lacked destination groups, the probe column and the
   credential states). Only their navigation changes were applied: *Reports* in the sidebar, *Users* and
   *Email* in the Settings side navigation. `settings.html` and `settings-registries.html` got the same
   navigation only; `reports-editor.html` and `reports-list.html` take the zip's recipient changes (email
   addresses, no Entra groups). The new mockups are copied as they are.
   - The *Email* link appears in the mockups, but the v0.5 UI shows it only once reports ship (decision 4).
   - `reports-list.html` said "1 bounce", but bounces are not tracked (spec §6.2): it now says "1 failed".
   - `settings-users.html` says passwords are "checked against common and breached passwords". The breach
     check is opt-in (decision 16), so the UI shows "breached" only when it is on.
6. **Config layout.** `auth.mode` and `auth.local` are new. The Entra settings stay where they are today,
   top-level `entra` and `bootstrapAdmins`, rather than moving under `auth.entra` as spec §1 sketches: every
   existing config keeps working, and in local mode neither is read. `entra.tenantID` and `entra.clientID` are
   required only in entra mode (today `config.Validate` requires them in every mode).
7. **The upgrade guard.** Because the default is `local`, an Entra install that upgrades without setting
   `mode: entra` would silently switch to local mode, with no local users, so nobody could sign in. Nothing
   becomes reachable that was not, but the install is locked until someone notices. So:
   - when `entra.tenantID` or `entra.clientID` is set and the mode is `local`, the server logs a warning at
     start and every hour, `check-config` prints it, and the local login page with no users says to set
     `auth.mode: entra` if this install used Entra ID;
   - the Helm chart (`deploy/helm/olympos-server`), the systemd example config and the olympos-ansible docs
     set `auth.mode` explicitly, and the chart refuses to render with `entra` values but no `auth.mode`;
   - the release notes of v0.5 say it first, under *Upgrade notes*.
8. **Principals by `(issuer, subject)`.** Migration (one file):
   - `principals` gains `issuer` and `subject`, filled with `'entra:' || tenant_id` and `object_id`, then
     `NOT NULL` and `UNIQUE (issuer, subject)`;
   - `tenant_id` and `object_id` become nullable and stay readable for v0.5 (filled for Entra principals,
     `NULL` for local ones), and v0.6 drops them;
   - grants, change requests, restore requests, sessions and activity reference `principal_id` and do not
     change.

   The API's principal gains `issuer` and `subject`; `tenant_id` and `object_id` stay in v0.5 (empty for
   local principals). Dev builds' dev login stays an Entra emulation: it exists only in entra mode.
9. **Maker ≠ checker by `principal_id`.** `internal/approvals/rules.go` compares principal IDs instead of
   `(tenant_id, object_id)`. With `UNIQUE (issuer, subject)` one person has one principal per issuer, and only
   one issuer authorizes (decision 10). The rules tests cover a maker and a checker that differ only by
   issuer.
10. **Grants of the other issuer.** The active issuer is `local` in local mode and `entra:<tenantID>` in entra
    mode. A principal of another issuer has no usable grants: `authz` drops them, the session middleware
    refuses its sessions, and the last-admin guard does not count it. Settings › Access lists such grants as
    *inactive · other sign-in mode*, and an admin can still revoke them. A mode switch deletes nothing.
11. **A local user's state is its principal's `account_enabled`.** `disabled` and `stale` set it to false,
    `active`, `invited` and `locked` leave it true. Every existing check (usable grants, the last-admin
    guard, `/me`) applies unchanged. A locked user's grants keep authorizing their existing sessions; the
    lock only stops new sign-ins.
12. **Graph is optional in entra mode.** Login asks only for `openid profile email`. The server probes Graph
    (`User.ReadBasic.All`) at start and every hour. Without it:
    - the server starts, and Settings › Access shows a warning;
    - the grant dialog takes an Entra object ID typed in (with a link to where Entra shows it) instead of a
      search. The name and guest flag come from the ID token at the person's next sign-in, and the guest rules
      are enforced at check time as today (`authz.permAllowed`), so a guest typed in by object ID still never
      approves. Without Graph the guest flag comes from the ID token: a B2B guest's and a personal account's
      token carries an `idp` claim other than its issuer;
    - the daily stale job is skipped (and says so in the log).

    `bootstrapAdmins` apply while no principal of the tenant's issuer has ever held a grant (SPEC §3.2 said:
    while the grants table is empty). Grants of local users do not count, so an install that switches to entra
    mode can bootstrap its first Entra admin.

    The OIDC routes (`/auth/login`, `/auth/callback`) exist only in entra mode.

### Implementation choices (Claude Code)

The code is in `internal/localauth` (users, links, sign-in, lockout; the common list in `commonpw/`),
`internal/server/auth_local.go` (the `/auth/local/*` routes) and `internal/app/usercli.go` (the CLI).

13. **argon2id, with a concurrency limit.** `golang.org/x/crypto/argon2`, `m=64 MiB, t=3, p=2`, 16-byte
    salt, 32-byte key, stored as a PHC string (`$argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>`). A hash with
    other parameters is re-hashed with the current ones at the next successful sign-in.

    Each hash holds 64 MiB for its duration, so a burst of sign-ins could exhaust the server's memory. A
    semaphore bounds the hashes running at once: `auth.local.maxConcurrentHashes`, default 4 (about 256 MiB at
    peak). A request waits up to 2 s for a slot, then gets `429 Too Many Requests` with `Retry-After: 2`. Every
    hash goes through it: sign-in, the dummy hash for unknown users, setup and password change. Waiting
    requests count toward the per-IP limit like any other attempt.
14. **The common-password list.** Source: `xato-net-10-million-passwords.txt` from
    [SecLists](https://github.com/danielmiessler/SecLists) (MIT license, commit
    `c205c36a445bff37f8e58a9ec829105cd4975c58`). Mark Burnett published the underlying 10 million passwords
    in 2015 and released them into the public domain; SecLists ships them ordered by frequency. Both terms
    are compatible with Apache-2.0; the MIT notice ships next to the list.

    Passwords shorter than 14 characters are refused by the length rule anyway, so the embedded list holds
    the **100,000 most frequent passwords of 14 to 128 characters** in the source (after NFKC and lowercasing,
    deduplicated): every one of them could otherwise pass. A list of the top 100,000 of any length would be
    mostly entries the length rule already refuses. The list is about 1.7 MB, about 0.7 MB gzipped in the
    binary, and is loaded at the first password check. `go generate` rebuilds it from the source file
    (`internal/localauth/commonpw/gen.go`); the source itself (48 MB) is not committed.
15. **Comparisons.** Passwords are NFKC-normalised before hashing and before every rule. The common-list and
    the contains-username/display-name rules compare lowercase forms; the previous-password rule verifies
    against the stored hash.
16. **The breach check (HIBP) waits.** It is optional and off by default in the spec, and it needs egress
    from the server. v0.5 ships without it; `auth.local.breachCheck` is reserved and refused with a clear
    message until it exists.
17. **TOTP.** Implemented in the package (RFC 6238 with HMAC-SHA1 is short), no dependency. The setup page
    shows a QR code the server renders as a PNG data URL (the CSP allows `data:` images), with
    [`rsc.io/qr`](https://pkg.go.dev/rsc.io/qr) (BSD-3-Clause, no dependencies), plus the base32 key. The
    secret leaves the server only during that setup step.
18. **One-time links.** 32 random bytes, base64url, stored as a full HMAC-SHA256 with the server's HMAC key
    (domain `local-setup`; display fingerprints are truncated, lookup keys are not), bound to one purpose and
    one user, single use. Issuing a link voids every unused link of that user. The token travels in the URL
    fragment; the setup page posts it. The access log logs the path only, so even a token sent as a query
    string would not be logged; a test checks it.
    - **Claimed by one browser.** The setup flow has several steps, so the first `POST` of the token claims
      the link: it binds it to a random `olympos_setup` cookie (`HttpOnly; Path=/auth/local/setup`) and
      shortens its life to 30 min. Later steps go by the cookie. Another browser with the same link is
      refused, so a link that leaks after its owner opened it is worthless; the owner's own reload works.
    - **A reset makes the old factor stop at once.** *Reset password* clears the password hash (kept as the
      previous one, which the new password must differ from); *Reset two-step verification* deletes the TOTP
      secret and the recovery codes. A leaked password or a lost phone is useless from the moment of the
      reset, not from the moment the link is used.
    - **Steps.** Invite: password, authenticator (the secret is sealed in the link's row until a code
      confirms it, then moves to the user), recovery codes, *I saved them*; only then is the user `active`.
      Password reset: the password only. MFA reset: the authenticator and the codes.
19. **The pending sign-in.** After the password step the server stores a pending row (5 min) keyed by the
    hash of a random cookie `olympos_pending` (`HttpOnly; Secure; SameSite=Strict; Path=/auth/local`). It
    allows 5 code attempts; each failure counts toward the lockout. The session cookie is created fresh at the
    second step, so no session ID exists before both steps pass.
20. **CSRF before a session.** `GET /auth/local/state` sets a double-submit cookie `olympos_login_csrf`
    (`SameSite=Strict`, readable by the SPA). Every `POST /auth/local/*` sends it back in `X-CSRF-Token` and
    is refused (403) without a match; a request whose `Origin` is not `publicURL` is refused too.
21. **Lockout and per-IP limits.**
    - *Locked* is not a stored status: it is `locked_until > now()`, so a lock ends by itself. The stored
      statuses are `invited`, `active`, `stale` and `disabled`.
    - Per account: `failed_count`, `lock_count` and `locked_until` on `local_users`. The fifth consecutive
      failure (password or code) locks the account for 15 min × 2^`lock_count`, at most 24 h, and raises
      `lock_count`. A successful sign-in resets both counters; Unlock clears them.
    - A locked account answers the same generic message after the same hash work, so a lock is not visible
      to the person trying.
    - Per IP: 20 attempts a minute and 200 an hour across all usernames, counted in memory per server
      process (with `experimental.multiReplica`, per replica). An IPv6 address counts as its /64, and at
      most 10,000 addresses are kept, the least recently seen dropped first (security review v0.5 #7).
    - The client address: `listen.trustedProxyHops` proxies (default 1, or 0 when the server terminates
      TLS itself with `listen.tlsCertFile`) each append to `X-Forwarded-For`, and the client is the entry
      the outermost one added, counted from the right. Entries left of it are the client's own and never
      used; `X-Real-IP` is not read. With 0 hops the TCP peer is used. (Before v0.5.0 the leftmost entry
      was taken, which the client chooses: security review v0.5 #6.)
    - The account page's changes (a password change, new recovery codes) check the password and a code
      under the same lockout: a locked account is refused before either is checked, a failure counts like
      a sign-in failure, and every failure is one message (security review v0.5 #1).
22. **Sessions.** The existing `sessions` table and middleware, with two new columns, `user_agent` and `ip`,
    for the account page. Local mode takes the lifetimes from `auth.local.sessionAbsolute` and
    `sessionIdle` (defaults 8 h and 30 min, as SPEC §3.1). Every session of a user ends on a password or MFA
    reset, a disable and *Sign out everywhere*; a password change by the user ends all their other sessions.
23. **Unknown-user timing.** An unknown username runs argon2id against a dummy hash made at start with the
    current parameters, and takes the same database round trips as a known one. A test checks the two
    timings are within 10 % of each other.
24. **The first admin.** Only the CLI creates it (`olympos-server user create --admin`), which also grants
    `admin` with scope `all`. The CLI runs on the server host (or with `kubectl exec` in the server pod),
    reads the same config, talks to the database directly and reads the HMAC key from Key Vault, so it needs
    the server's identity. Its activity rows have `actor_kind = 'cli'` and `details.actor = "cli@<hostname>"`.
25. **A local user's email** is optional, format-checked with `net/mail` and unique. The allowed-domain rule
    of spec §3 applies once Settings › Email exists (v0.6).
26. **Admin guards.** The last active admin with scope `all` cannot be disabled, lose the admin grant or be
    reset by themselves. An admin never resets their own password or two-step verification from Settings ›
    Users (the API refuses it too); they use the account page, another admin, or the CLI.
27. **Events.** The new event types of spec §7 get a migration that copies the routes of `grant.changed`, as
    `synthetic.allowlist_changed` did. `auth.login_failed` is an activity row on every failure. For Slack, a
    leader job sums the failures of each closed 10-minute window per username and sends one message each
    ("12 failed sign-ins for `can` in 10 min"), keyed by username and window so a window sends at most once.
    Unknown usernames are summed as one line, without the names tried (they are often passwords typed in the
    wrong field).
28. **Security model.** Auth is core to the security model. `scripts/security-model-paths.sh` gains the
    files that decide who signs in and what a principal may do: `internal/localauth/`,
    `internal/server/auth.go`, `internal/server/auth_local.go`, `internal/authz/` and
    `internal/approvals/rules.go`. Any release that touches them needs a release candidate and an independent
    review first (#60). `docs/security-model.md` gains the local-auth threat model of spec §11: credential
    stuffing, phishing of setup links, the admin as the single trust root, and the CLI as the recovery path.

## Milestones

| # | Milestone | Content | Done when |
|---|---|---|---|
| L0 | Design | this document, the mockups (decision 5), the reports design update, issue #121 | merged |
| L1 | Mode and principals | `auth.mode` (default `local`) and mode exclusivity (the other mode's routes are 404); the upgrade guard (decision 7); principals by `(issuer, subject)` with the migration; maker ≠ checker by `principal_id`; grants of the other issuer inactive (decision 10); Graph optional (decision 12) | mode, migration and foreign-issuer tests of spec §10 |
| L2 | Local users | tables; argon2id with the concurrency limit and rehash; the password policy with the common list; TOTP with replay protection; recovery codes; one-time links; the two-step sign-in with the pending cookie; lockout, per-IP limits and the dummy hash; sessions and CSRF; the CLI `user create/reset/unlock/list` | password, TOTP, lockout, timing, token and content-safety tests of spec §10 |
| L3 | API and UI | Settings › Users, the invite dialog, the login and MFA pages, the setup flow, the account page (password, recovery codes, sessions); the local-user picker in the grant dialog; stale after 90 days, disabled; the events and activity rows of spec §7 | reset, guard and UI tests of spec §10 |
| L4 | Mode switch, lab, docs | `olympos-server auth set-mode`; e2e in local mode in the lab (CLI admin → setup → invite → grant vault-maker → change request → approval); `docs/install.md`, `docs/security-model.md`, SPEC §2.1/§3/§8/§14/§15/§18, `docs/spec-changes.md` | e2e passes; docs merged |

The release candidate itself is the owner's call.

## The owner's spec (as received)

> Why: some customers cannot get Entra ID admin consent. Olympos must work fully without Entra.
> Owner decisions **[decided]**:
> 1. **Local login is a primary sign-in method**, not break-glass.
> 2. **`entra` and `local` are mutually exclusive.** One install runs exactly one mode. Never both at once.
> 3. **Generic OIDC is out of scope** for now. The principal model below keeps the door open.
> 4. **All email goes over SMTP.** Microsoft Graph `Mail.Send` is removed from the reports feature.
>
> Mockups: `docs/design/login-local.html`, `login-mfa.html`, `account-setup.html`, `account-recovery-codes.html`, `settings-users.html`, `dialog-invite-user.html`, `settings-email.html`, `account-security.html`. Same rules as SPEC §15.
> Unchanged and still binding: maker ≠ checker on every vault change, grants per person (never groups), secret values never shown, no credentials sent to clusters.

---

### 1. Sign-in mode

```yaml
olympos:
  auth:
    mode: local            # entra | local   (required, no default)
    entra: { ... }         # only read when mode=entra (SPEC §2.1)
    local:
      sessionAbsolute: 8h
      sessionIdle: 30m
      inactivityStale: 90d
      inviteTTL: 24h
```

- **MUST** refuse to start if `mode` is missing or not one of the two values. No silent default.
- `mode=local`: the OIDC routes (`/auth/login`, `/auth/callback`) return 404. The login page shows only the username/password form. Nothing from the `entra` block is read; Graph is never called.
- `mode=entra`: the local routes (`/auth/local/*`, `/setup`) return 404. The login page shows only "Sign in with Microsoft".
- The mode is **not changeable from the UI or API.** It is a server config value, so changing it needs host access. See §8.

### 2. Principals

- Change principal identity from `(tenant_id, object_id)` to **`(issuer, subject)`**:
  - Entra: `issuer = "entra:<tid>"`, `subject = <oid>`.
  - Local: `issuer = "local"`, `subject = <user uuid>` (not the username).
- DB migration: existing rows → `issuer = 'entra:' || tenant_id`, `subject = object_id`. Keep the old columns readable for one release, then drop them. Grant, change request, activity and report rows reference `principal_id` and do not change.
- **Authorization uses only principals whose issuer matches the current mode.** A grant held by a principal from the other issuer does not authorize anything. The grant stays in the DB and is shown on Settings › Access as "inactive · other sign-in mode", so a mode switch never deletes history.
- Maker ≠ checker compares `principal_id`. Because only one issuer is active, a person can hold only one usable account. Two local accounts for the same person are prevented in practice by: admin-only account creation, unique email per user, and a `user.created` event in Slack (§7).

### 3. Local users

```
local_users(id uuid pk, principal_id fk unique, username citext unique, display_name, email citext unique null,
            password_hash text null, password_changed_at, totp_secret_enc bytea null, totp_last_step bigint null,
            totp_enrolled_at, status[invited|active|locked|stale|disabled], locked_until, failed_count,
            last_login_at, created_by, created_at, disabled_by, disabled_at)
local_recovery_codes(user_id, code_hmac, used_at null)
local_setup_tokens(token_hmac pk, user_id, purpose[invite|password_reset|mfa_reset], expires_at, used_at null, created_by)
```

- **Username:** `^[a-z][a-z0-9._-]{1,31}$`, lowercase, immutable, **never reused** (deleted users stay as `disabled`).
- **Email:** optional; when set it must be in the allowed recipient domains (§6.3) and unique.
- **No self-registration.** Only `admin` can create, disable, enable, unlock and reset users.
- Guards: the last active admin cannot be disabled, have admin removed or be reset by themselves. An admin cannot reset their own password or MFA from the UI; they use the account page (they know the current password) or another admin, or the CLI.

#### 3.1 Passwords
- Hash: **argon2id**, parameters at least `m=64 MiB, t=3, p=2`, 16-byte random salt; parameters stored in the PHC string so they can be raised later (re-hash on next login).
- Rules: **min 14, max 128 characters**, any Unicode (NFKC-normalised). No composition rules (no "one digit, one symbol").
- Refuse: passwords in a bundled common-password list (≥ 100k entries, shipped in the binary), passwords containing the username or display name, and the previous password.
- Optional breached-password check via the HIBP k-anonymity range API: **off by default** (server needs egress); `auth.local.breachCheck: hibp`.
- Password managers must work: proper `autocomplete="username|current-password|new-password"`, no paste blocking.

#### 3.2 Two-step verification (mandatory)
- TOTP per RFC 6238: SHA-1, 6 digits, 30 s, accept ±1 step. **Replay protection:** store the last accepted step; a code for that step or earlier is refused.
- Secret: 20 random bytes, stored **envelope-encrypted** like other secrets (DEK + Key Vault KEK). Shown once as QR + base32 during setup, never again.
- **10 recovery codes**, format `XXXX-XXXX` (Crockford base32, ≥ 40 bits each), stored as HMAC (server HMAC key), single use. Shown once. User can regenerate (needs password + TOTP); old ones are voided.
- There is no way to turn MFA off for a user. WebAuthn/passkeys: later.

#### 3.3 Invite and resets (one-time links)
- Admin creates a user → server returns a **setup link once** in the API response: `https://<publicURL>/setup#k=<token>`. Token: 32 random bytes, stored as HMAC, TTL `inviteTTL` (24 h), single use. The token is in the URL **fragment** so it does not land in proxy/access logs; the page posts it.
- The link is **not emailed** by Olympos. The admin passes it on (dialog text says so). Reason: an intercepted email would be a full account takeover.
- Setup page: (1) set password, (2) scan QR and confirm one TOTP code, (3) save recovery codes and confirm. Only after step 3 does the user become `active`. Grants are given separately on Settings › Access.
- **Reset password** and **Reset two-step verification** create a new link with the matching purpose, end all of the user's sessions and void older links. A password reset keeps the TOTP; an MFA reset keeps the password and requires a new TOTP enrollment plus new recovery codes.
- "New link" on an invited user voids the previous invite link.

#### 3.4 Sign-in flow
1. `POST /auth/local/password {username, password}` → on success creates a **pending** auth (server-side, 5 min, bound to a cookie) and returns `mfa_required`. On failure: one generic message ("Username or password is incorrect"), same response time for unknown users (verify against a dummy hash).
2. `POST /auth/local/mfa {code | recovery_code}` → session (same session model as SPEC §3.1: server row, `HttpOnly; Secure; SameSite=Strict`, 8 h absolute, 30 min idle, CSRF). Session ID is rotated at this point.
- Login form has CSRF protection (double-submit token) even before a session exists.
- **Lockout:** 5 failures (password or TOTP) → account locked 15 min, doubling each time up to 24 h; reset on success. Response is the same generic message; the user is not told it is locked (admins see it). **Per-IP limit:** 20 attempts/min, 200/hour across all usernames → 429.
- Admin **Unlock** clears the counter.

#### 3.5 Lifecycle
- No sign-in for `inactivityStale` (90 d) → `stale`; grants stop authorizing; `user.stale` event. Admin **Reactivate** → `active` (the user still needs their password + TOTP).
- `disabled`: ends sessions immediately, grants stop authorizing. Re-enable possible.
- Invited users whose link expired stay `invited` with "link expired"; admin can issue a new link.

### 4. Self-service (account page)
- Change password: current password **and** a TOTP code; ends all other sessions.
- Regenerate recovery codes (password + TOTP). Remaining code count shown.
- List own sessions (start, user agent summary, IP, last active), sign out any of them.
- Display name change: allowed. Username and email: admin only.

### 5. What changes elsewhere in local mode
| Area | Entra mode (unchanged) | Local mode |
|---|---|---|
| Grant dialog person picker | Graph search | Search local users (username, display name, email) |
| Stale grants | Graph `accountEnabled` daily job | §3.5 inactivity / disabled |
| Guest rule for `vault-approver` | refuse `#EXT#` | not applicable |
| Bootstrap | `bootstrapAdmins` (oids) | CLI only (§8) |
| Activity "login" detail | `Entra ID · tid verified` | `local · password + TOTP` |
| Access review in reports | grants list | grants list **+ local users: status, MFA, last sign-in, created by** |

In Entra mode, Graph is used only for people search and the stale job (`User.ReadBasic.All`). Login requests only `openid profile email`. If the Graph permission is missing, the server still starts, people search falls back to "enter object ID", the stale job is skipped, and Settings shows a warning. **No Graph permission is required for anything else any more.**

### 6. Email over SMTP [decided] — replaces Graph in `docs/design/scheduled-reports.md` §7.1

#### 6.1 Config (Settings › Email, admin only; also settable via config file)
- Host, port, **encryption: `starttls` (required, default, 587) or `tls` (implicit, 465). Plain SMTP is not offered.** Certificate is always verified (system CAs + optional private CA PEM). No "skip verify" option.
- Auth: `password` (username + password; password stored envelope-encrypted, write-only in the UI) or `none` (relay by source IP). Mechanisms: PLAIN/LOGIN only over TLS.
- From (display name + address), optional Reply-To.
- Attachment limit, default **10 MB**.
- **Send test** to an address in an allowed domain; result shows the server's reply code.

#### 6.2 Sending
- Go `net/smtp` with explicit TLS handling (or a small maintained library; Claude Code chooses and explains). One SMTP transaction per report run, one `RCPT TO` per recipient.
- Message: same as before (HTML with inline CSS, plain-text alternative, PDF attachment). If the PDF is over the limit, send without the attachment and say "PDF is in the Olympos archive" (the archive needs an Olympos login; no public links).
- Delivery status per recipient: **`accepted`** (2xx on RCPT/DATA) or **`failed`** (with the reply code). Bounces are not tracked. The UI and docs say "accepted by mail server", not "delivered".
- Retries: transient 4xx → 3 retries with backoff (1 m, 5 m, 15 m); 5xx → failed, `report.failed` event.
- Header injection: recipient and subject values are validated (no CR/LF); addresses parsed with `net/mail`.
- DKIM/SPF/DMARC are the mail server's job; `docs/install.md` says so.

#### 6.3 Recipients
- Recipients are **email addresses** (in local mode the picker also offers local users that have an email). Stored as addresses.
- **Allowed recipient domains** list (Settings › Email). Addresses outside it are refused at save time and again at send time. Exact domain match; subdomains must be listed explicitly.
- Remove from the reports spec: Graph `Mail.Send`, the Exchange application access policy step, the Graph mock tests, and the "Entra people/groups" picker.

### 7. Events and audit
New activity rows and Slack events (route via Settings › Notifications, default channel = the one that gets `grant.changed`):
`auth.login` (success, local), `auth.login_failed` (activity only, rate-limited aggregation in Slack: "12 failed sign-ins for `can` in 10 min"), `auth.locked`, `user.created`, `user.invite_reissued`, `user.password_reset`, `user.mfa_reset`, `user.disabled`, `user.enabled`, `user.unlocked`, `user.stale`, `user.recovery_codes_regenerated`, `user.recovery_code_used`, `smtp.config_changed`.
Never log: passwords, TOTP secrets or codes, recovery codes, setup tokens.

### 8. CLI (on the server host)
```
olympos-server user create --username yigit --display-name "Yiğit" --email yigit@contoso.com --admin
    → prints a one-time setup link (and grants admin, scope all)
olympos-server user reset  --username yigit [--password] [--mfa]   → prints a one-time link
olympos-server user unlock --username can
olympos-server user list
olympos-server auth set-mode local|entra    → updates config, prints what will stop authorizing, requires --yes
```
- The CLI talks to the DB directly (Unix socket for systemd installs; `kubectl exec` into the server pod for Helm). It is the recovery path when every admin is locked out. Every CLI action writes an activity row with actor `cli@<hostname>`.
- First start in local mode with no users: server starts, the login page says "No users yet. Run `olympos-server user create --admin` on the server." **There is no default password.**
- `auth set-mode`: refuses unless the target mode has at least one usable admin (local: an active or invited admin user; entra: a `bootstrapAdmins` entry or an existing entra admin grant). Emits `auth.mode_changed`.

### 9. Screens
| Mockup | Notes |
|---|---|
| `login-local.html` | Username + password, "ask an admin" text, no email reset. |
| `login-mfa.html` | 6-digit code, "Use a recovery code", expiry and lockout note. |
| `account-setup.html` | Invite flow step 2: QR + manual key + code. Step 1 (password, with the rule list from `account-security.html`) is the same layout. |
| `account-recovery-codes.html` | 10 codes, copy/download, must confirm before finishing. |
| `settings-users.html` | Users table with status badges (Active, Invited, Locked, Stale, Disabled), MFA, last sign-in; sign-in policy summary; user detail actions. Settings side nav gains **Users** and **Email** (Users is hidden in Entra mode). |
| `dialog-invite-user.html` | Create user → link shown once. |
| `settings-email.html` | SMTP form, allowed domains, test send. |
| `account-security.html` | Own account: change password (with live rule checks), MFA status, recovery codes, sessions. Reached from the user name at the bottom of the sidebar. |
| `reports-editor.html` | Recipients are now email addresses; note says SMTP. |

### 10. Tests
- Mode exclusivity: in each mode the other mode's routes are 404; missing/invalid `mode` fails start-up; grants of the other issuer do not authorize (API test with a seeded foreign-issuer admin).
- Migration: Entra install upgraded → all grants and change requests still resolve; maker ≠ checker still enforced.
- Passwords: length limits, common list, contains-username, argon2id params, rehash on login when params change.
- TOTP: ±1 step window, replay refused, recovery code single use, regeneration voids old codes.
- Lockout and per-IP limits; unknown-user timing within 10 % of known-user timing.
- Setup tokens: single use, expiry, voided by reissue, not present in server access logs (fragment).
- Resets end sessions; last-admin guards; self-reset blocked in UI.
- SMTP: against an in-test SMTP server — STARTTLS required (server without STARTTLS → refused), bad cert refused, 4xx retry, 5xx fail, attachment over limit, CR/LF injection refused, domain allowlist at save and send.
- Content safety: canary password/TOTP/recovery code/setup token never appear in logs, activity, Slack or email payloads.
- e2e (local mode): CLI creates admin → setup → admin invites user → user sets up → admin grants vault-maker → user opens change request → admin approves; scheduled report sent via SMTP test server.

### 11. Docs to update
SPEC §2.1 (config), §3 (auth modes, principals), §8 tables, §14 events, §15 screens, §18 checklist; `docs/design/scheduled-reports.md` §7.1 (now SMTP, points here); `docs/security-model.md` (local auth threat model: credential stuffing, phishing of setup links, admin as single trust root, CLI as recovery path); `docs/install.md` (choosing a mode, first admin, SMTP, DKIM note).
