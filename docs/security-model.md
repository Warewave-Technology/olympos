# Olympos security model

This document explains what Olympos protects, against whom, and which mechanism enforces each
property. The SPEC (§0, §18) is normative; this is the rationale and the map to code.

## Assets

| Asset | Where it lives | Who can use it |
|---|---|---|
| Database / ClickHouse passwords | Key Vault (`kv://` ref, recommended) or Postgres, envelope-encrypted | Server workers, in memory, per run |
| Vault AppRole secret_id | Key Vault | Server (index, changes, snapshots) |
| New secret values in change requests | `change_items.sealed_value` (envelope), nulled at every terminal state | Server, at apply time only |
| Restore target credentials (admin login of the new database) | Key Vault ref, or a `credentials` row envelope-encrypted; deleted at every terminal state of the restore request | Server, at the check and while the restore runs; never returned by the API |
| Vault restore tokens (token of the new Vault) | `restore_requests.sealed_token` (envelope, AAD `restore_requests:<id>`), wiped at every terminal state | Server, at the check and for `snapshot-force` only |
| Blob credentials (MI or SAS) | MI: none stored. SAS: Key Vault ref or envelope-encrypted | Server only |
| Native ClickHouse ingest credentials (one per backup or restore run) | Server memory only, for the run; the database keeps the key ID, scope, expiry and an HMAC fingerprint | ClickHouse, for its own run's prefix only ([below](#native-clickhouse-backups-the-ingest-endpoint)) |
| Manifest signing key (`olympos-manifest`) | Key Vault, in the KEK's vault; never leaves it | Server: signs (`keys/sign`) and reads the public key (`keys/get`) |
| Report signing key (`olympos-report-signing`) | Key Vault, in the KEK's vault; never leaves it | Server: signs the manifest of each archived report (`keys/sign`) and reads the public key (`keys/get`) |
| Registry credentials | Key Vault ref or envelope-encrypted | Server (trivy child env) |
| SMTP password (v0.6, outgoing email) | A `credentials` row, envelope-encrypted (AAD `smtp_password:<id>`), write-only in *Settings › Email*; or Key Vault (`email.smtp.passwordRef`) | Server, at each send, over TLS only ([below](#delivery-by-email-and-slack-milestone-g)); never returned by the API |
| Slack bot token | Key Vault (`slack.botTokenRef`) | Server: notifications (`chat:write`) and, from v0.6, report posts with their PDF (`files:write`) |
| Backups | Azure Blob or S3 (versioned, lifecycle retention, immutable only where the storage owner turns it on), or NFS | Written by the server; deleted only by lifecycle rules (on NFS, by the storage) |
| Synthetic monitoring credentials (bearer, basic, header, OAuth2 client) | Key Vault ref, or a `credentials` row (envelope-encrypted) that `synthetic_credentials` names with its bound hosts | Server, per run; sealed to one probe connection for that run ([below](#synthetic-monitoring-credentials-in-the-cluster)) |
| Agent identity | Client cert + key in the agent's own Secret | The agent |
| Probe identity | Client cert + key in `olympos-probe-identity`, written and renewed by the agent | The probe (read-only mount) |
| Internal CA key | Postgres, envelope-encrypted | Server |
| Clouds identity (v0.10): a managed identity's client ID, or a service principal's certificate, or a federated token file's path | `cloud_connections`; the certificate envelope-encrypted (AAD `cloud_connections:<id>:certificate`), never returned | Server: reads Azure through the allowlisted ARM client only ([below](#clouds-the-outbound-azure-identity-v010)) |
| Display tokens (v0.11, one per paired screen) | `displays.token_hash` (SHA-256 only); the token itself only in the screen's `HttpOnly` cookie | The screen, for its playlist's panels in its scope ([below](#displays-a-principal-that-is-not-a-person)) |

## Trust boundaries

```
 user, display ──HTTPS──▶ server (BFF) ──Managed Identity──▶ Key Vault / Blob / Graph
                              └─Clouds identity, allowlisted reads──▶ Azure Resource Manager (v0.10)
                    ▲      ▲
                    │      └── HTTPS, SigV4 per run: ClickHouse (native backups, when ingest.url is set)
                    │ gRPC, mTLS, agent dials out
                 agent (per cluster) ──TCP──▶ discovered Service only
                    │                └─HTTP GET, allowlist──▶ NATS monitoring port of an annotated workload's pod (v0.9)
                    │                └─HTTP/2 GET/POST, allowlist──▶ the cluster's Prometheus, read API only (v0.11)
                    │ gRPC, mTLS, probe dials out (own identity)
                 probe (per cluster) ──HTTP/DNS/TCP/TLS──▶ allowlisted hosts only
```

1. **Cluster ↛ credentials.** No credential, SAS or Blob key is ever sent to an agent
   (`internal/gateway/proto_test.go` scans every proto field). Work needing credentials runs on the
   server and reaches targets through the tunnel, speaking TLS end-to-end (`e2e-tls`, default): the
   agent sees ciphertext only. Exception: a PostgreSQL target without TLS is backed up with SCRAM-SHA-256
   only (no password crosses the agent), so the agent sees the data in the clear; the target gets the
   `tls.missing` finding. `compressed` mode trades that for egress cost; enabling it always opens
   the `transfer.compressed_mode` finding. Second exception: synthetic monitoring sends the credentials
   a scenario uses to the cluster's probe for each run
   ([below](#synthetic-monitoring-credentials-in-the-cluster)). Third exception (SPEC §0's second): a native ClickHouse backup
   or restore gives ClickHouse a credential of its own, for that run's prefix of the ingest endpoint only,
   short-lived and never a storage credential ([below](#native-clickhouse-backups-the-ingest-endpoint)).
   Fourth exception (SPEC §0's third): a restore runner receives the admin password of each throwaway server it
   starts, sealed per run ([below](#restore-runners-production-data-on-a-vm-with-docker)).
   The agent still never receives one.
2. **Server ↛ arbitrary hosts in a cluster.** `OpenTunnel` carries a `target_id`, never `host:port`.
   The agent looks it up in its *own* discovered set (annotated Services) and refuses anything else.
   The server also recomputes target IDs and ignores agent-supplied IDs that do not match. Tested in unit
   tests and the e2e (`TestM1TunnelRealAgent`).
3. **Agent is narrow.** Distroless, non-root, read-only root FS, no capabilities, seccomp
   RuntimeDefault, no listening port (health is localhost, probed by exec). RBAC is read-only and has
   no Secrets unless the opt-in Secret inventory is enabled (`list`/`watch`, see below; golden-file test
   `deploy/helm/chart_test.go`); its single writable object is its own
   identity Secret (resourceNames-restricted). The kube-bench exception is opt-in, in its own PSA
   `privileged` namespace, with a Job spec compiled into the agent and a pinned image digest.
4. **NATS monitoring reads** (v0.9, Queues): `OpenQueueMonitor` names an annotated NATS workload and one of
   its pods, never an address. The agent answers only `GET` on 10 monitoring paths with known parameters,
   on that pod's monitoring port, and never ports 4222, 6222, 7422, 7222, 1883 or 8883
   ([below](#queues-the-nats-monitoring-port-v09)).
5. **Azure reads** (v0.10, Clouds): the server reads Azure Resource Manager with an identity of its own
   for Clouds, never the server's, through one client that refuses every call but the listed reads and
   any `list*` action ([below](#clouds-the-outbound-azure-identity-v010)).
6. **Prometheus reads** (v0.11, Metrics): `OpenPrometheus` names a Prometheus instance the agent itself
   discovered, never an address. The agent answers only `GET` or form `POST` on 9 read paths of
   Prometheus's API with known parameters, never its admin, write, configuration or flags endpoints
   ([below](#metrics-the-prometheus-tunnel-and-display-tokens-v011)).
7. **Read-only API proxy** for kubescape/polaris: the agent injects its own ServiceAccount token,
   accepts only `GET`, rejects upgrades, `exec/attach/portforward/proxy`, pod logs and any path under Secrets
   (after path normalisation), and strips client `Authorization`/`Impersonate-*` headers.
8. **Agent identity.** One-time bootstrap token (hashed, TTL 1 h, single use) → ECDSA P-256 key
   generated in memory → CSR → client cert with CN = cluster UUID chosen by the server (CSR subject
   ignored), 30-day validity, renewed at 2/3 lifetime. Revocation adds the serial to a deny list, marks
   the cluster revoked (every RPC re-checks) and drops open streams.
9. **Probe identity.** The probe has no Kubernetes API access, so the agent enrolls it (after its own
   identity exists, with the same one-time token, `probe` role, or a probe-only token from *Install
   probe*) and keeps its certificate (CN `<cluster-uuid>/probe`) in `olympos-probe-identity`, the one
   extra Secret name in the agent's Role. Its serial is stored apart from the agent's: only the current
   probe certificate may connect, the previous one only to retry a renewal whose answer was lost. A probe
   identity may only use `ProbeGateway` (no tunnel, inventory or API proxy) and an agent identity never
   may. Revoking the cluster revokes both; *Revoke probe* revokes the probe alone and drops its stream.
   The probe pod: distroless, non-root, read-only root FS, no capabilities, a ServiceAccount with no
   bindings and no token, the key mounted 0440 for its group only.

## People

- One sign-in mode per install (`auth.mode`): **local accounts** (the default) or **Entra ID**. The other
  mode's routes do not exist (404) and its people's grants never authorize. Both end in the same session:
  an `HttpOnly; Secure; SameSite=Strict` cookie plus a CSRF token for writes, server-side rows, 8 h absolute
  and 30 min idle. The SPA never sees tokens or secrets. [Local accounts](#local-accounts) below has their
  threat model.
- Entra ID sign-in is OIDC (code + PKCE) handled by the server (BFF).
- **Displays** (v0.11) are not people: a paired screen holds a display token that reads only its playlist's
  panels in its scope, through `/display/api/v1`; every `/api/v1` route refuses it with 403
  ([Displays](#displays-a-principal-that-is-not-a-person)).
- Tokens must match `iss = …/<tenant>/v2.0`, `tid`, `aud`, `exp`, `nbf`, `nonce`
  (`internal/server/oidc_test.go` includes foreign-tenant tokens).
- Authorization is by Entra **object ID** grants stored in Olympos (group claims ignored), with label
  scopes. Out-of-scope objects answer 404. Grants of disabled/deleted users go **stale** daily and stop
  authorizing. `vault-approver`, `report-admin` (and admin) cannot be granted to guests, guests can never approve, and a
  guest's admin grant gives no admin: one made by typed object ID without Graph (no user type) or held by a
  member who later became a guest. It does not count as the last admin either.
- **Maker/checker** for every Vault change: maker ≠ checker by principal ID, enforced in code *and* by a DB
  check constraint; no role bypasses it, admin included. A principal is unique per `(issuer, subject)` (an
  Entra tenant + object ID, or a local user), and only the issuer of the install's sign-in mode
  (`auth.mode`) authorizes, so one person has one usable principal. Across a mode switch one person can
  have two: a change or restore request whose maker is of the other issuer cannot be approved or rejected,
  and expires at its TTL.

## Local accounts

Users that Olympos admins create, signing in with a password and a mandatory TOTP code
([design](design/local-auth.md)). What is stored:

- passwords as argon2id hashes (64 MiB, t=3, p=2, salted, parameters in the hash, raised by rehash);
- TOTP secrets envelope-encrypted with the KEK, bound to the user (AAD);
- recovery codes and one-time setup tokens as HMAC-SHA256 with the server's HMAC key, in their own domains.

None of these, nor a password, a code or a token, is ever logged, put in the activity log, sent as an event
or returned after the moment it is shown (tests check it with canaries). The server holds no plaintext
second factor at rest.

| Threat | Defence | Residual |
|---|---|---|
| **Credential stuffing, password spraying** | Passwords of 14+ characters, not among 100,000 common ones, not containing the name; a TOTP code on every sign-in, so a password alone opens nothing. Five failures lock the account for 15 min, doubling up to 24 h (password and code failures alike); 20 attempts a minute and 200 an hour per address. One generic message, and an unknown username costs the same argon2id work (timing within 10 %). | The per-address limit is per server process. The address is the `X-Forwarded-For` entry that the outermost of `listen.trustedProxyHops` proxies added (default 1, counted from the right; 0, the TCP peer, when the server terminates TLS itself); what a client writes there itself is ignored, but a client that reaches the UI port without passing the proxies chooses its address, and so does one behind more proxies than configured. An IPv6 client counts as its /64, and at most 10,000 addresses are kept (the least recently seen goes first), so a client with more addresses than that can start again. Lockouts can be triggered on purpose to keep a known user out (an admin unlocks). |
| **Memory exhaustion by sign-ins** | At most `auth.local.maxConcurrentHashes` (default 4) hashes at once; the rest wait 2 s, then get 429. | Real users may see 429 during an attack. |
| **Phishing or interception of setup links** | Olympos never emails a link: the admin passes it on. The token is in the URL fragment (never in a log or a `Referer`), 32 random bytes, stored as an HMAC, valid 24 h, single use, voided by any newer link. The first browser that opens it claims it (a cookie) and has 30 min to finish; a link opened elsewhere is refused. | Whoever opens a fresh link first owns the account: pass links through a channel you trust, and reissue one that may have leaked. The setup page shows who created the user and when the link expires. |
| **Stolen session cookie** | `HttpOnly; Secure; SameSite=Strict`, CSRF on writes, idle and absolute expiry. Resets, disabling, a password change and *Sign out everywhere* end sessions; the user's account page lists them with address and device. The account page's changes need the password and a code: failures count toward the lockout, a locked account is refused before either is checked, and every failure is one message, so a session is no oracle for either factor. | As with Entra ID; within the session's life, five guesses per lock period, as at sign-in. |
| **Lost phone, lost password** | An admin resets one factor with a link; the old password, or the old authenticator and recovery codes, stop working at the reset, not when the link is used. An admin never resets their own account from the UI. | A reset by a malicious admin takes over the account; it is logged and sent as an event. |
| **Replay of a TOTP code** | The last accepted time step is stored, under a row lock at sign-in and on the account page, so concurrent requests accept a code once and never move the step back; a code of that step or earlier is refused. Recovery codes work once. | Within one 30-second step a shoulder-surfed code works once, as with any TOTP. |
| **The admin as the single trust root** | Only admins create, reset and disable users (no self-registration). Every change is an activity row and an event (`user.*`, `auth.*`) to the channel of `grant.changed`. Maker ≠ checker still holds for every admin. Email addresses are unique per user. | An admin can create a second account for themselves and give it a role; the `user.created` event in Slack and the activity log make it visible, not impossible. Separation of duties needs more than one admin watching the channel. |
| **The CLI as the recovery path** | `olympos-server user create/reset/unlock` needs the server's host, configuration, database and Key Vault identity. It writes activity rows of actor `cli@<host>`. | Whoever controls the server host can create an admin: that host is already trusted with every credential (KEK access, database). |
| **Switching modes** | `auth set-mode` refuses a mode without an admin who can sign in; nothing is deleted; the server records `auth.mode_changed` at its next start, and while Entra settings are set in local mode it warns hourly. | A mode switch is a config change on the host; it stops every grant of the other mode at once. |

Breached-password checks (HIBP) and WebAuthn are not available yet.

## Secrets never shown

- Vault: the Olympos policy has **no read on `<mount>/data/*`** — keys come from `subkeys` (values
  null), changes are JSON merge `PATCH` with `cas`. Even a compromised server cannot read secret values
  through its token (e2e asserts 403). Root tokens are used once for setup and never stored.
- API: no endpoint returns a secret value; write-only fields only. Checkers see HMAC fingerprints
  (`HMAC-SHA256`, key from Key Vault), never plain hashes, and only while a request is open
  ([below](#vault-change-requests-fingerprints-and-the-reuse-check)).
- Logs: a redaction layer masks credential-shaped attributes and known token formats; integration tests
  assert canary secrets never reach logs.

## Vault change requests: fingerprints and the reuse check

A fingerprint is the first 12 hex digits of an HMAC-SHA256 (`hm:xxxx·xxxx·xxxx`), under a key the server holds.
Whoever can have the server fingerprint a value of their choice, and can also see the fingerprint of a secret, can
confirm a guess of that secret: fingerprint the guess, compare. From v0.8 ([design](design/vaults-v2.md),
decisions 1 and 4 after approval; [security review v0.8](security-review-v0.8.md)) Olympos limits both halves:

- **A fingerprint is bound to where the value goes.** The HMAC covers a domain of its own (`change-item`), the
  vault's ID, the mount, the path and the key, then the value, each separated by a zero byte. The same value on
  another vault, path or key has another fingerprint, and the domain keeps it apart from the other uses of the
  key (local sign-in's lookup hashes). Every comparison Olympos makes is on one vault, mount, path and key, so
  nothing is lost; testing a guess against a fingerprint needs `vault-maker` on that vault, and leaves its
  activity rows on that vault's cluster. Change items stored before v0.8 keep their fingerprint of the value
  alone (`change_items.fingerprint_version` 1). The reuse checks compare a new value with those rows in the old
  form, computed in memory and never returned, logged or stored; when a submitted value equals one, submit gives
  that row the bound form, which is the new item's.
- **Preflight handles values only in memory.** `POST /api/v1/change-requests/preflight` takes the body of a new
  request and runs its checks without sealing or storing it. It reads each new value only to compute its
  fingerprint and zeroes it afterwards, also when the call is refused. The zeroing is best effort, in preflight
  as in submit: the copies the JSON decoder makes (the request body and the decoded string) stay in memory until
  they are collected. Its only writes are an activity row
  `cr.preflight` (the vault, mount, path, key names and operations, the outcome and the failed checks, never a
  value or a fingerprint) and the rate limiter's state. It returns the fingerprints of the caller's own draft,
  which the review screen shows.
- **The maker's reuse check compares only with the maker's own values.** Preflight and submit compare a new
  value's fingerprint with the fingerprints of values the **same maker** wrote on the same vault, mount, path
  and key through requests Olympos applied. A maker can only confirm values they wrote themselves, which they
  knew.
- **The whole history is compared only for the approver.** `GET /change-requests/{id}` compares the request's
  new values with every value Olympos applied on the same key, the values that are current included, and returns
  matches as `reuse_warnings` (the key and the version vN, never a fingerprint) only to a viewer who may decide
  the request, never to its maker and never in the list. The values compared there were submitted by someone
  else, so confirming a guess against the current value takes two people: one to submit the guess and one to
  look. The second need not be complicit: an honest approver who rejects with *reuses v7* tells the maker their
  guess was right. The approve page asks the approver not to quote the version to the maker; each such guess
  still costs a visible request and a decision.
- **Fingerprints go only to a request's parties, and only while it is open.** Change items carry their
  fingerprints only for the request's maker and for whoever may decide it, and only while it is `pending`,
  `approved` or `applying`. Approvers see them while it is pending, to compare them out of band with what the
  maker shares; every other reader, and everyone once the request is closed, gets them empty. Otherwise anyone
  with read on a vault could compare the fingerprint of a value they submit with those of past requests. The
  `cr.opened` activity entry no longer records fingerprints.
- **Preflight is rate-limited by the values it fingerprints**: a bucket of 50 per principal (one full request
  can be checked at once) that refills one value every 2 s, so 30 values a minute after a first 50. A draft
  without a new value counts as one. The limiter runs before the vault is loaded; over it, preflight answers
  429 `rate_limited` with `Retry-After` and fingerprints nothing. The limiter is in memory and **per server
  process**: with several server replicas a principal gets as many from each, and a restart resets it.
- **Refusals do not flood the trail.** Over the limit, the `cr.preflight` row with the outcome `rate_limited` is
  written at most once a minute per principal, with the number of calls refused since the previous one
  (`refused`), and only on a vault the caller may open requests on. The activity log is append-only, so one row
  per refused call would let a script bury a cluster's trail.
- **Slack gets key names, never values.** `cr.opened` carries the vault, cluster, environment, secret path and one
  line per key with its operation (`~ key`, `+ key`, `− key`); `cr.expiring` the same without the keys. Neither
  carries a fingerprint.

### Residual risks

- **An approver can test guesses against a pending request.** Preflight returns the fingerprints of the
  caller's own draft, and someone who may decide a pending request sees that request's fingerprints, because
  comparing them out of band is what they are for. Such a person can fingerprint guesses, but only as a
  `vault-maker` on that vault and on the same path and key, and compare them with the request's new values.
  Accepted, and bounded only partly: preflight allows 50 guesses at once and then 30 a minute, per principal
  and server process, and writes activity rows on that vault's cluster. `POST /change-requests` is not
  rate-limited and also returns the maker's own fingerprints while the request is open, so beyond the preflight
  limit every guess costs one visible change request: a row in the queue, a `cr.opened` notification, the
  path's lock, and its activity entry.
- **A fingerprint shared out of band outlives the request.** The submitted step offers the fingerprints to copy,
  to share with the approver if asked, and says next to **Copy** what that allows. A fingerprint pasted into a
  chat or a ticket stays there after the request closes; once the request is applied it is the fingerprint of the
  secret's current value. Anyone who reads that channel and is a `vault-maker` of that vault can test guesses
  against it, at the rate above, for as long as the value is current. Random, long values are not at risk.
- **An honest approver can confirm a guess** by quoting a reuse warning in a rejection (above). Each such guess
  costs the maker a visible request and someone's decision.
- **Activity rows written before v0.8 keep their fingerprints in the database.** The `cr.opened` entries of
  earlier versions recorded each new value's fingerprint, and the activity log is append-only, so the rows
  are not rewritten. The API never returns those fingerprints (`GET /activity` drops `items[].fingerprint`
  from `cr.opened` rows) and its search (`q`) does not match them; only someone with direct database access
  reads them.
- **The rate limit is per process**, so its bound scales with the number of server replicas (above).

## Auditability

Append-only by trigger: `activity_log`, `change_events`, and `backup_runs` once finished, and from v0.6
`report_runs` and `report_deliveries`. Every user action and every sensitive system transition writes an
activity row in the same transaction as the change; notifications go through a transactional outbox.

### What the triggers do not bind

The triggers guard against the server's code: no code path, and no bug in one, can change or delete an
audit row, a finished backup run or an archived report's manifest. They do not bind a compromised server. The
server runs the migrations at start-up with its own login, so that role owns the tables, and an owner can
`ALTER TABLE … DISABLE TRIGGER`, drop a trigger or `TRUNCATE` a table (a row trigger does not fire on
`TRUNCATE`). With the bundled PostgreSQL the server's role is the database's superuser, which can do more
still, such as run programs in the PostgreSQL container (`COPY … TO PROGRAM`).

So whoever controls the server process can rewrite or delete the database's audit trail, and can make Olympos
show a forged archived report: it can sign with `olympos-report-signing` ([Signed archive](#signed-archive-milestone-e))
and rewrite the run's manifest and path. What still holds:

- **What left the database before.** `olympos-self` dumps already written, alerts already sent to Slack or email,
  and logs already shipped elsewhere keep the earlier rows, as long as their storage keeps them.
- **Locked objects.** On S3 with Object Lock, or under an immutability policy, the archived reports' original
  objects and the backups cannot be deleted or overwritten for their retention, so a forgery can be shown up
  against them.
- **What the server's identity cannot do anyway**: read Vault secret values or delete blobs
  ([Secrets never shown](#secrets-never-shown), [Backups](#backups)).

The optional hardening [a server role that owns no table](install.md#a-server-role-that-owns-no-table-optional)
runs the migrations as an owner role and the server as a role that reads and writes rows only. The triggers then
bind a compromised server too: it can still insert rows and change the ones the triggers allow (a pending run, a
pending delivery), but it cannot disable, drop or get around a trigger, or `TRUNCATE`. It needs an external
PostgreSQL or the systemd install, and a migration step on every upgrade, so it is not the default.

## Backups

The server is the only writer to Blob and has no delete permission (custom role without
`blobs/delete`; on S3, a policy without `s3:DeleteObject`); retention is lifecycle rules on the
`olympos-tier` tag. *Test destination* verifies delete is refused and warns otherwise. Native ClickHouse
backups keep this: ClickHouse writes to the server's ingest endpoint, never to storage, and the server writes
each object to the destinations itself, never over an existing one
([below](#native-clickhouse-backups-the-ingest-endpoint)).

No delete permission is not, on its own, "a compromised server cannot destroy the backups". The server needs
`blobs/write` and `blobs/tags/write` (S3: `s3:PutObject`, `s3:PutObjectTagging`) to write backups and set
their tier, and with them a compromised server, or a stolen credential, can re-tag a backup to a short tier
such as `test`, or overwrite it, and let the lifecycle rules delete it. Storage immutability is what closes
that gap. It is the storage owner's choice, off in the Bicep module by default
([install › Immutability (optional)](install.md#immutability-optional), SPEC §10.3.1 step 4,
`docs/spec-changes.md` #29):

- **With immutability on** (an Azure container default policy, an S3 Object Lock default retention in
  compliance mode), no version can be deleted or overwritten during the policy's period, so neither a re-tag
  nor an overwrite destroys a backup within it. A default applies to every object, whatever its tier: it holds
  every backup, dry run and probe for at least that long, and the lifecycle rules wait for it. Only a default
  of at least the longest tier protects every backup for its whole retention; a shorter one protects each
  backup for its first days. **On S3 this holds only while the server locks nothing itself**: S3 applies an
  explicit retention instead of the bucket default, not on top of it. With the permissions of v0.5, every
  object the server writes carries its own lock (*Per-object locks on S3*, below), so
  each is held for its tier's retention, and dry runs, probes and audit raw reports for 1 day, however long
  the default is. Who can weaken it:
  - Azure: an unlocked container policy can be shortened by its owner and removed once the module's
    `CanNotDelete` resource lock is lifted; the version policies under it can be shortened or removed by a
    holder of `blobs/immutableStorage/runAsSuperUser/action`; a locked policy by no one.
  - S3: the compliance retention of each object version can be shortened or removed by no one, not even root.
    The bucket's default retention, though, is a bucket setting that a principal allowed
    `s3:PutBucketObjectLockConfiguration` can lower or remove for new versions; the documented bucket policy
    leaves that to the break-glass role.

  The server has none of these permissions.
- **With it off**, the server still cannot delete, but a re-tag or an overwrite leads to a deletion through
  the lifecycle rules: a backup re-tagged `test` at the rules' next runs, usually within a day or two (the
  rules count from when the backup was written); an overwritten version at the next runs of the rule for previous
  versions (Azure: `previousVersionDays` after the version was written, 1 by default; S3: 1 day after the
  overwrite in the documented rules). On
  Azure the deleted version stays soft-deleted for the soft-delete period (30 days in the module) and can be
  restored in that time; S3 has no soft delete. A new Azure install without a policy has a plain container;
  an account deployed with the module before v0.4.0 keeps version-level support on the account and the
  container, where lifecycle deletes are expected to work once no policy covers a version, including a
  version whose shortened 1-day policy has expired (to be verified on a real account, #79).
- **On NFS** the server can delete files itself (`docs/spec-changes.md` #13); protection is storage-side
  snapshots or WORM, and the destination shows a permanent warning.

**Per-object locks on S3** (v0.5, [#79](https://github.com/Warewave-Technology/olympos/issues/79),
`docs/spec-changes.md` #30). On a bucket with Object Lock, the server writes every object with a
compliance-mode retention until its tier's retention has passed (the job's daily, weekly or monthly count,
from the upload; at least 1 day), and extends it when an object is kept longer (a native run's objects when the
run completes, chain members kept weekly, and every member of a chain, its full included, at least as long as
each incremental that needs it). This closes the gap above for each backup's whole retention without
the cost of a bucket default: a re-tag or an overwrite destroys nothing before the date, and nothing is kept
longer than its tier.

- The lock is set **with the upload**, so no version is ever stored unlocked, and a run fails when it cannot
  be set or extended. A native run's objects are locked from their upload until the run can no longer complete
  (its credential's lifetime, `ingest.maxRunDuration`, at least 1 day), then for their tier.
- The per-object lock **replaces** a bucket default retention for that object (see *With immutability on*
  above): a default longer than the tier no longer holds the server's objects. Keep the lifecycle rules, not
  the default, as what decides how long a backup is kept.
- The server needs `s3:PutObjectRetention`, `s3:GetObjectRetention` and
  `s3:GetBucketObjectLockConfiguration`. In compliance mode, `s3:PutObjectRetention` can only extend a
  retention: no one, the server included, can shorten or remove one. The server's code only ever extends.
- What a compromised server can still do: write **new** objects with short locks, or none at all through a
  path that writes without one. It cannot shorten the lock of an object already written. Objects outside the
  tiers (dry runs, probes, audit raw reports) are locked for 1 day only.
- An object that already carries a **governance-mode** retention (one written before v0.5 under a governance
  default) keeps that mode: changing it needs `s3:BypassGovernanceRetention`, which the server does not have.
  The server extends such a lock in governance mode, and leaves one that is long enough as it is. A principal
  allowed to bypass governance can shorten it; the server cannot.
- Which objects get a lock depends on the bucket, which the server reads: Object Lock cannot be turned off on
  a bucket. A credential that may not read the bucket's configuration (the policy of v0.4, or a later policy
  edit or bucket-policy deny) makes the server lock nothing itself. *Test destination* warns, and every backup
  written there sends `backup.unlocked`, once per destination and day; the event goes wherever
  `backup.failed` goes on an upgrade.

On Azure the same model, a short **locked** container default extended per version with
`Set Blob Immutability Policy`, is planned; it needs checks on a real storage account first (#79).

## ConfigMaps and Secrets in clusters

- **ConfigMaps** are readable by the agent (read-only, deviation #2). The agent scans their values for
  credentials (gitleaks rules + key names) inside the informer transform and keeps only metadata; the
  `SensitiveDataReport` it sends carries where a match is and which rule matched — never the value, a
  part of it or a hash (enforced by a proto test, e2e canary checks of the server's database and logs).
- **kubescape and polaris do see ConfigMap values.** They run on the server and read the cluster through
  the agent's read-only API proxy, which serves ConfigMaps and pod specs (with literal `env` values) by
  design: the controls need them. The values exist only in the tool process's memory. The raw report
  Olympos stores (when a raw-report destination is set) is redacted first: ConfigMap/Secret `data`,
  `binaryData` and `stringData`, container `env[].value`, `last-applied-configuration` and
  `managedFields` are replaced (security review v0.1 #4). Keep credentials out of ConfigMaps and env
  literals regardless — that is what *Sensitive data* reports.
- **Secrets** are never read by default, except the agent's own identity Secret. The opt-in Secret
  inventory (`secretsInventory.enabled`) lists them with their key names only.
  **Kubernetes RBAC has no "metadata only" permission.** Listing Secret metadata requires `list` on
  `secrets`, and the same token could read values with a normal request. Olympos code never requests
  values — the agent uses only the metadata client (PartialObjectMetadata), reads key names from
  `managedFields`, drops every annotation (kubectl's `last-applied-configuration` carries the data) and a
  test fails the build if any other client touches Secrets — but a stolen agent token could. Therefore
  the inventory is **opt-in and off by default**, like kube-bench. The API proxy keeps rejecting every
  Secret path and the server never reads Secrets. Prefer server-side apply (or `kubectl create`) for
  Secrets: client-side `kubectl apply` stores the values in an annotation that every metadata reader
  (not only Olympos) receives.

## Synthetic monitoring: credentials in the cluster

SPEC §0 principle 1 says credentials never enter a cluster. Synthetic monitoring is a **documented
exception** (like the `compressed` transfer mode): a scenario that logs in to a service needs its
credential where the request is made, inside the cluster. It is contained like this:

- **Stored like backup credentials**: a Key Vault reference or envelope encryption, write-only in the API,
  created and rotated by global admins only. Editors can use a credential, never read it.
- **Sealed per run, per connection.** For each connection the probe makes an HPKE key pair (RFC 9180,
  DHKEM(X25519)) in memory and sends the public key inside its mTLS stream. The server seals each run's
  credentials (only those the scenario uses) to that key, with the run and the cluster as associated
  data. Another probe, or the same probe after a reconnect, cannot open them, and a captured message
  cannot be replayed elsewhere. The certificate key only signs; it never decrypts.
- **In memory only on the probe**: never logged, never written to disk, zeroed after the run.
- **Bound hosts.** A credential is attached only to requests whose host matches its bound hosts (each
  inside the allowlist) and removed when a redirect leaves them. Values extracted from a credentialed
  exchange, or from any response of a bound host, are tainted and may only be sent to that credential's
  bound hosts (checked at save and at run time, on every redirect hop). A response that echoes the
  credential in any encoding gives no extracts at all.
- **Redaction before anything leaves the probe**: `Authorization`, `Proxy-Authorization`, `Cookie`,
  `Set-Cookie`, `X-Api-Key`, the credential's own header, sensitive header and JSON field names (as for
  ConfigMaps) and gitleaks matches; every form of the run's credentials and tainted values is scrubbed
  from excerpts, assertion values and error messages. Excerpts are cut to 2 KiB after redaction and can
  be switched off per scenario. Messages never carry a credential or a response body.

### The SSRF boundary

A probe makes requests from inside the cluster network, so where it may go is bounded:

- **The allowlist** (global, admin only, every change notified): a host must match a rule by whole labels.
- **Always denied**, whatever the rules: IP literals; the names `localhost` and `*.localhost`,
  `kubernetes`, `kubernetes.default` and `kubernetes.default.svc*` (any name containing the labels
  `kubernetes.default.svc`); and resolved addresses in loopback, link-local, cloud metadata
  (`169.254.169.254`, `fd00:ec2::254`, Alibaba `100.100.100.200`, Oracle `192.0.0.192`), unspecified,
  multicast, broadcast, and the Kubernetes API service IP.
- **One resolution, the checked address dialled.** The probe resolves each name once with its own stub
  resolver (it does not read `/etc/hosts` and uses no search list), checks every answer and connects to the
  address it checked, so a second DNS answer cannot rebind the connection.
- **Every redirect hop** is checked again the same way (`redirect_blocked`, `ip_denied`).
- The allowlist travels with each run with its version; a probe refuses a run that carries an older one.

### Residual risks

- A **cooperating bound server** (one inside a credential's bound hosts) can transform a credential
  (reverse, interleave) or echo part of it, so that redaction does not recognise it, and it then shows up
  in a response excerpt of a step on a bound host. A DNS alias of a bound server is not tainted, because
  taint follows names. Both need a server you already trust with the credential. `store_responses=false`
  removes the excerpt path.
- The **endpoint IPs** of the Kubernetes API server are not denied (only its service IP and names). The
  probe has no ServiceAccount token, so it reaches them unauthenticated, like any pod.
- A **compromised probe** sees the credentials of the runs sent to it while it is compromised. Revoke the
  probe (or the cluster) and rotate the credentials.
- The chart renders `olympos-probe-identity` with what is in it on every upgrade, so the probe's key ends up
  in the Helm release history; `helm rollback` or a GitOps renderer without `lookup` can overwrite the
  Secret. The agent's Secret has the same limitations.

## Restore runners: production data on a VM with Docker

A [restore runner](install-runner.md) is a VM next to the Olympos server where a throwaway database receives a
restored backup. Restore tests are built on it. It is the first place outside a customer's cluster and the
server where **production data is written to a disk** that Olympos does not run, so it has its own section.
SPEC §0 principle 1 gets one more documented exception (the fourth in the list of
[Trust boundaries](#trust-boundaries), SPEC §0's third): Olympos gives a runner the admin password of each
throwaway server it starts, sealed per run, and, for a native ClickHouse restore, the CA of the ingest endpoint.
The container of a native ClickHouse restore holds that run's short-lived ingest credential (the second
exception's credential, minted per run, scoped to the run and revoked when it ends). A runner never holds a
storage credential, a cluster credential or a Key Vault credential. It does hold what the backup holds: with
`as_superuser`, a PostgreSQL test restores the backup's roles **with their password hashes** (`ALTER ROLE …
PASSWORD 'SCRAM-SHA-256$…'` or `'md5…'`, when the backup's credential could read them), so these reach the
runner and its test server. An md5 hash works as a password against a server that still accepts md5
authentication. A test as the test user restores no roles (finding 10 of the v0.7 security review, accepted:
the runner already holds the backup that carries them).

- **Only an admin adds a runner** (global scope), revokes it, deletes it or approves an image. Adding one
  creates a one-time install token (`olyr_` and 32 random bytes; only its hash is stored; it works once and
  expires in an hour; the runner reads it from standard input, never from the command line). The runner
  enrolls with an ECDSA P-256 key made on the VM and gets a certificate with CN `runner/<uuid>`, valid 30 days,
  renewed at two thirds of its life. The install command carries the internal CA whole, and the runner sends
  the token only to a server that CA vouches for.
- **Only the current certificate connects**; the previous one may only retry its renewal, as for agents and
  probes. A runner has **one stream**: a second `Connect` is refused and the first kept, so a copied
  certificate cannot take over a runner that is online. This holds across server instances, through the
  database: a stream claims its runner's row and refreshes it with its traffic, and a claim that nobody
  refreshed for 35 seconds can be taken over; a stream that ends releases its claim, and a server instance
  that stops ends its runner streams before it closes its database, so only one that is killed or crashes
  leaves a claim to lapse. **While a stream holds
  the claim, the certificate is not renewed**, from any host: the runner closes its stream before it renews
  and connects again with the new certificate, so a copy cannot make its own certificate the current one and
  push an online runner out. The rule does not depend on the peer's address, which a load balancer may
  replace. Without the claim (the runner is offline), a renewal is limited only by the source CIDR. A
  certificate that is neither the current one nor the previous one is **superseded**; the runner does not
  hold one in normal operation, so it is refused from any host. A second connection from another host, a
  renewal while a stream holds the claim, and any use of a superseded certificate raise
  `restore_runner.duplicate_connection` (at most once per 30 minutes per runner) and are recorded in the
  activity log, at most once per 30 minutes per runner and kind of refusal (and with every event); the server
  log has each one.
- **An optional source CIDR** per runner: its certificate is accepted at enrollment and at connection only from
  that range. A refusal is logged, and recorded in the activity log (`restore_runner.refused`) at most once per
  30 minutes per runner. The range, and the *other host* of the duplicate alert above, are matched against **the
  address the gateway sees**. Behind a load balancer that replaces the client's address, that is the load
  balancer's or a node's: the server chart's gateway Service is a `LoadBalancer` with
  `gatewayService.externalTrafficPolicy: Cluster` by default, and Kubernetes then usually translates the
  client's address to a node's. A range of the VM's network then refuses the runner, a range of the nodes admits
  any host, and a copy's second connection through the node of the runner's stream counts as the stream's host:
  it is refused but only logged. Set the value to `Local` to keep the client's address
  ([Installing a restore runner › Network](install-runner.md#network)). The renewal rule above does not depend
  on the address (finding 6 of the v0.7 security review, accepted with the chart value, whose default is
  unchanged). **Revoking** denies the runner's certificates and drops its stream. A revoke or a change of the
  source CIDR clears the stream's claim, and the server instance that holds the stream drops it at the
  runner's next message: within about one ping (15 seconds) on every instance.
- **The admin password is sealed per run, per connection.** The runner makes an HPKE key pair (RFC 9180,
  DHKEM(X25519), HKDF-SHA256, AES-256-GCM) for each stream, in memory only, and sends the public key in its
  hello. The server seals each run's password to that key with the run and the runner as associated data. A
  password cannot be opened by another runner, by the same runner on another stream, or replayed for another
  run. The password reaches the container only as a file (`POSTGRES_PASSWORD_FILE`, or the ClickHouse users file
  with a SHA-256 of it), never in an environment variable or the command line that Docker keeps (`docker
  inspect` does not show it), and the runner clears its copy once the files are written. **Inside a PostgreSQL
  container the password is in the server's environment**: the image's entrypoint reads the file into
  `POSTGRES_PASSWORD` and starts PostgreSQL with it, so every PostgreSQL process's `/proc/<pid>/environ` holds
  it. Only the container's `postgres` user can read that: code that runs as that user got there as the server's
  superuser (as a dump's functions may with `as_superuser`) and already has the admin's power (finding 7 of the
  v0.7 security review, accepted). It never appears in a log or a message: `ServerFailed` and `ServerRemoved`
  carry a code from a fixed list, never a container log line.
- **A runner's codes come from a fixed list, and its run messages have two limits.** A `ServerFailed` code
  outside the list is recorded as `internal`, and a `ServerRemoved` code other than `remove_failed` as
  `remove_failed`: what else the runner sent goes to the server log only, at most 128 bytes, never into a test's
  error, an event or a report. Per stream and minute, the run messages (`Ready`, `Failed`, `Removed`,
  `TunnelRejected`) have two limits: **30 unexpected ones**, about runs or tunnels the server does not hold for
  that runner (unknown, another runner's, or finished) or repeating what the runner already reported (a `Ready`
  past starting, a `Removed` of a run whose cleanup is done), and **300 in all**. A successful `Removed` of a run
  the server does not attribute to the runner, which a runner's sweep of leftovers sends after it connects,
  counts only toward the 300. Past either limit the stream is dropped, with a warning in the server log and an
  activity row (`restore_runner.stream_dropped`, at most once per 30 minutes per runner and limit); the runner
  connects again. Within the limits, each run message may still cost the server a query and a log line.
- **The admin password is enforced inside the container.** PostgreSQL runs with `scram-sha-256` for every
  connection and no trust or peer rule, and ClickHouse runs with its `default` user removed and only the
  run's admin user. Another process that reaches the database, in or out of the container, needs the password.
- **The container is isolated.** The database container has **no network** (`--network none`, only the
  loopback), all capabilities dropped except the five its entrypoint needs (`CHOWN`, `SETUID`, `SETGID`,
  `DAC_OVERRIDE`, `FOWNER`), `no-new-privileges`, Docker's default seccomp profile, a pids limit (512 for
  PostgreSQL, 4096 for ClickHouse), a `noexec` tmpfs for `/tmp`, memory and CPU limits from the request (at most
  75% of the VM's by default, `limits.share`), no Docker socket, and no host path except its volume and its
  secrets directory (read-only). **User namespace remapping** is required: the runner refuses to start a server
  unless Docker reports `name=userns` (`docker_not_isolated`), so the container's root is an unprivileged user
  on the VM. **The disk is bounded** by XFS project quotas on Docker's data root: the run's volume has the
  run's disk limit, the database container's writable layer (what it writes outside the volume) has
  `limits.rootfsBytes` of `runner.yaml` (2 GiB by default), and both containers log through Docker's `local`
  driver, at most 3 files of 10 MB each (ClickHouse logs to the console only). The runner proves the volume
  quota with a self-test before it takes a run (`docker_no_quota`). **The data stays on the bounded volume**:
  PostgreSQL's `PGDATA` is set to the volume, and the runner refuses an image that declares a volume (`VOLUME`)
  other than exactly that path, one under it included (`image_unsupported`): Docker would give it an anonymous
  volume with no quota. After creating the database container, the runner also checks that it mounts no volume
  but the run's. **No core
  dumps**: every container the runner starts has a core limit of 0 (ClickHouse's own `core_dump.size_limit` is
  0 too), so a server that crashes does not write its memory, restored rows and the password, to the VM's disk,
  where the host's `core_pattern` (`systemd-coredump` on Rocky and Alma) would keep it outside the run's cleanup. The only way into the database is the **relay**, a
  second container in the same network namespace with no capabilities, a read-only root and no mount but the
  runner binary (read-only) and the run's socket directory: it passes the bytes of Olympos's tunnel to the database over a Unix socket whose directory only
  the runner and the remapped container root can enter. Images are pulled **by digest**.
- **Cleanup is verified, not assumed.** A run is removed (relay, database, volume, directory) when it ends,
  fails or is stopped. Its containers and its volume carry the run's labels, and its directory stays until the
  containers and the volume are gone, so a removal that failed is found and tried again. After a restart of the
  runner or the server, and every 15 minutes, a **reconcile list** from the server says which runs still exist;
  the runner removes the others, and removes nothing before the list arrives. A run
  that could not be removed is reported to Olympos (`remove_failed`), and Olympos lists it as a pending
  cleanup on the runner's row (`restore_test.cleanup_failed`); the runner takes no new test until it is removed.

### What a stolen or compromised runner can do

A runner holds, while a test runs, **the restored production data** of that run on its disk and in its
database's memory, and the run's admin password. Whoever controls the VM, or the `olympos-runner` user, or
the Docker socket, can read both: the VM's root, or the `docker` group, is the whole of it. From the runner's
identity alone (a stolen `identity.pem`):

- It can **connect as that runner** while the real one is offline, and then **receive tests**: the sealed
  passwords and the data Olympos restores into the throwaway servers it reports. A runner that is online keeps
  its stream, so a copy is refused and alerted. A copy cannot renew while the runner is connected either:
  that renewal would have made the copy's certificate the current one, ended the runner's stream and refused
  the runner from then on (finding 1 of the v0.7 security review). A copy can renew only while the runner is
  not connected. The runner's certificate is then the previous one, which may only renew: its connections are
  refused and logged, without an alert. **The alert follows once the copy connects**: that clears the
  previous certificate, so the runner's is superseded and its next connection or renewal is refused and
  raises `restore_runner.duplicate_connection`. Before the copy connects, the runner's own renewal, at two
  thirds of its certificate's life, makes a new current certificate and silently supersedes the copy's, whose
  next use is then refused and alerted. Until either happens the runner stays out, and
  `restore_runner.offline` is sent after `restoreRunners.offlineAlertAfter`. Revoke the runner, then add it
  again.
- It can **lie**: about its capacity, about a server being removed, and about the data in it. **It cannot draw
  a test that another runner has the expected room for**: among the runners with room for what the test is expected to need, Olympos
  places it by its own bookings, on the one with the fewest tests running, then on the one placed least recently
  (finding 9 of the v0.7 security review). A test that no other runner has that room for goes to one that reports it, or
  waits up to half of `restoreTests.startWindow` for it. **When no runner reports that room, the one that reports the
  most gets the test, every time**, if it has room for the least the test can need: a runner that lies about its disk
  draws these tests, also from a runner that could have run them. So a compromised runner can **refuse or slow tests** (fail them,
  report no room, or hold them until they time out). One that ends
  tests sooner is free sooner, so it gets the next one sooner, as any fast runner does.
  A restore test's
  **result is only as trustworthy as the runner that reports it**. A compromised runner can report a
  restore that never happened, or hide one that failed. Treat a runner as part of the trust zone of your
  backups, not as an independent witness.
- It **cannot** reach another runner's runs, any cluster, the backup storage, Key Vault or Olympos's database,
  and holds no credential that does. It cannot choose what Olympos restores into it.

### Mitigations

- **A VM of its own, with nothing else on it.** The same VM must not carry other workloads or users: Docker access
  is root on it. Give it an **encrypted data disk**, and delete the VM (and its disk) when you retire it.
- **Network**: outbound only, to the gateway, the ingest endpoint (native ClickHouse only) and the image
  registry; no inbound port ([Installing a restore runner](install-runner.md#network)). The restored servers
  have no network at all.
- **Short-lived identity**: certificates last 30 days, only the current one connects, and a **revoke** ends it
  within about one ping (15 seconds), on whichever server instance holds the stream. A runner offline for more
  than 30 days must be added again.
- **Source CIDR**, if the VM's network is fixed: a stolen identity file is useless elsewhere.
- **Alerts**: `restore_runner.offline`, `restore_runner.online` and `restore_runner.duplicate_connection` go to
  the channels that get `backup.failed` ([Findings and events](findings-and-events.md)).
- **Every change is audited**: adding, changing, revoking and deleting a runner, new install tokens, and image
  approvals and removals are in the activity log (`restore_runner.*`, `restore_runner_image.*`). Those rows
  belong to no cluster, and the activity list shows them only to admins of scope `all`, who alone see
  *Settings › Restore runners* (finding 11 of the v0.7 security review): they name runners, certificate serials,
  peer addresses and source CIDRs.
- **A test's error stays with the test.** A test server's message can quote restored rows (a value a `COPY`
  could not parse, the text a function raised). `restore_test.failed`, a partly tested `restore_test.succeeded`,
  the backups report and the server log carry only the error's safe reason: Olympos's own sentences,
  pg_restore's own words before the server's message, a ClickHouse client's code and the SQLSTATE when there is
  one, never quoted text ([Restore tests › Events](restore.md#events), finding 5 of the v0.7 security review). The whole error is
  in the test's result, for readers of the job's cluster, who may read its backups anyway.
- **The record of data on a runner is kept.** The down migration of `restore_test_runs` (00044) is refused while a
  test is starting or running or a cleanup is pending or abandoned, and that of the runners (00043) while a
  runner is not revoked (finding 12 of the v0.7 security review).

### Residual risks

- **A compromised runner reads the restored data and its password**, as above. The run's data is production
  data: the runner's disk and memory are in the scope of your data protection rules, and the runner's own removal
  of a run is no protection against a compromised VM.
- **A runner can lie about its results** (see above). Restore tests prove that a backup restores on an honest
  runner; they do not prove anything against a compromised one.
- **The Docker socket is root on the VM.** The `olympos-runner` user is in the `docker` group by design. A
  compromise of the runner process is a compromise of the VM, and a container escape would reach the data
  of the other runs on it. User namespace remapping, the dropped capabilities and the default seccomp profile
  make an escape harder; they do not remove the kernel from the trusted base.
- **A native ClickHouse run's container holds its run's ingest credential** and the ingest endpoint's CA, and
  can read that run's prefix of the ingest endpoint while the run lasts. The credential is
  scoped and revoked when the run ends; a run's container has no other network, so it reaches the endpoint only
  through the runner's relay.
- **An approved image is code that runs next to production data.** Only an admin approves one, by digest, and
  Olympos's own list is pinned in the repository; the image is not scanned.
- **The disk quota depends on Docker's behaviour.** The runner's self-test checks it on each start of the
  process, not on each run, and a Docker daemon that was changed afterwards is not noticed until the next start;
  a volume is never created under a name that was used before, which would silently have no quota: the runner
  names each start's volume itself, with its run id and 64 random bits, so a test that goes back to the queue
  gets a new one, and it refuses a name the Docker daemon already has. A name removed long ago cannot be
  checked, so the random part is what makes a reuse impossible in practice.
- **A restore test runs what the backup contains**: its DDL and functions, and for PostgreSQL the code those
  functions call. A database that an attacker controls in a customer cluster can plant code that runs on the
  next test. It runs in a container with no network, no capabilities beyond the entrypoint's, a remapped user
  and a disk quota. PostgreSQL tests restore as a test user without superuser by default (`CREATEDB`,
  `--no-owner --no-privileges`, no roles); a job that turns on `as_superuser` runs that code as the test
  server's superuser ([Restore tests](restore.md#restore-tests)), and restores the roles with their password
  hashes, which then reach the runner. Olympos keeps the test user's password, like the
  admin's, in its memory for the test only; neither reaches a log, an event or a test's result.
- **A runner can reconnect as often as it likes.** The limits on run messages are per stream, and there is no
  per-runner limit on `Connect`: a runner, or a copy of its identity within the source CIDR, that connects
  again and again costs the server an identity check, a claim and a reconcile list each time. Every connection
  needs the runner's current certificate, and a second one while a stream holds the runner is refused. Open
  for a later release.
- **The relay container gets an anonymous volume** when the image declares one: the relay runs the database's
  image without mounting the run's volume, so Docker gives it a volume for the image's `VOLUME`, with no quota.
  The relay writes nothing there (it runs only the runner's relay binary, with a read-only root), and the
  volume is removed with the container. Open for a later release.

## Runtime detection: a privileged sensor per node (v0.5)

Runtime detection ([design](design/runtime-security.md), SPEC §13.7) is opt-in per cluster
(`runtime.enabled`). It is the second privileged component Olympos can run in a cluster, after kube-bench.
It is contained like this:

- **The sensor.** Falco runs as a DaemonSet in `olympos-runtime`, a namespace of its own with PSA
  `privileged`; `olympos-system` stays `restricted`.
  - Its image is pinned by digest. Each release checks the Falco project's signature, then mirrors and signs the
    image.
  - It runs with four capabilities (`BPF`, `PERFMON`, `SYS_RESOURCE`, `SYS_PTRACE`), not `privileged`, under the
    runtime's default seccomp profile. Its root filesystem is read-only. Host `/proc` and `/sys/kernel/tracing`
    are mounted read-only, and of host `/etc` only `os-release`, `passwd` and `group`.
  - It does not run on control-plane nodes unless `runtime.controlPlane` is set.
  - It has **no Kubernetes API token** (no bindings, no automount) and **no container-runtime socket** (the
    socket is full control of every container on the node), and it listens on no port.
- **The agent's addition** is one Role in the runtime namespace: `pods` get/list/watch and `pods/log` get. It
  gets nothing cluster-wide, no exec and no write. The read-only API proxy refuses pod logs, so the agent's
  token cannot hand Falco's raw log to the server.
- **Command lines are redacted in the cluster.** Falco never emits its rendered message. The agent builds each
  event from a fixed allowlist of fields and redacts every command line, program name and sensor reason before
  it leaves the cluster: credential options, the password options of common clients (`mysql -p`, `sshpass -p`,
  `redis-cli -a`, …), `user:password`, sensitive pairs and headers, URL userinfo, query values and gitleaks
  matches. No wire field can carry a raw command line, an environment or Falco's output (proto
  test). Slack messages carry no command line at all.
- **No false attribution.** An event is attached only to a pod on the node whose sensor saw it. Host events
  are off by default.
- **Detection only.** Olympos never stops, changes or execs into a workload. The *Investigate* commands are
  shown, never run.
- **Exceptions** silence detection. They need `security-admin` or `admin` (never a guest) with a scope that
  contains the exception's selector, so that no cluster registered or relabelled later falls under it from outside
  that scope. A selector that names clusters (`olympos.io/cluster=<name>`) is checked against those clusters when
  saved. Every exception expires within 365 days (the database requires an expiry) and is audited. The server
  keeps only their hit count.
- **The server limits what an agent sends.** A compromised agent can only report about its own cluster, and the
  server bounds that too: per cluster, an events budget (1,200 a minute, burst 20,000, baseline pairs included)
  and an alerts budget (60 incident messages, one more a minute); counts capped and saturating; tags clipped.
  Workload, pod, node and namespace names must be Kubernetes names, and the *Investigate* commands shell-quote
  them as well, so a pasted line cannot run more than `kubectl`.

### Residual risks

- **Raw command lines on the node.** Falco's stdout, in the kubelet's container log, holds unredacted command
  lines until rotation. Anyone who can read logs in `olympos-runtime` (other than through the agent's proxy), or
  the node's disk, can read them. Keep the kubelet's `containerLogMaxSize` small on these clusters, and keep
  secrets out of command arguments.
- **The sensor is privileged.** A Falco compromise is a node compromise. With `SYS_PTRACE` and the host's
  `/proc`, the sensor reaches every container's filesystem on its node through `/proc/<pid>/root`, other pods'
  ServiceAccount tokens included, and can write there: the read-only mounts, no API token and no runtime socket
  do not stop that. AppArmor or SELinux on the nodes confines it further; Olympos ships no profile for them. On a
  control-plane node it would reach cluster-admin credentials, which is why Falco stays off those nodes unless
  `runtime.controlPlane` is set. The pinned and signed image, the seccomp profile and a namespace of its own make
  a compromise less likely; they do not shrink what it reaches.
- **Redaction is pattern-based.** A secret in an unusual form can pass through. The design's redaction table
  guards the known forms.
- **Detection gaps.** Unsupported kernels, kernel drops and the per-minute cap (600 per cluster, 60 per workload)
  mean missed events. A workload that makes noise uses only its own share, and the first event of each rule in
  each workload in a minute goes over the cap, so the noise does not hide another workload's incident. The
  sensor states and counters show the gaps; they do not recover them. Control-plane nodes have no sensor by
  default.

## Native ClickHouse backups: the ingest endpoint

A native ClickHouse backup ([ClickHouse backups](clickhouse-backups.md)) is taken by ClickHouse's own `BACKUP`,
which writes to the Olympos server as if it were S3; a native restore is ClickHouse's `RESTORE`, reading back
through the same endpoint. This adds four things to the model (SPEC §0 principle 1 and §10.4, spec-changes
#27). It is all off until `ingest.url` is set.

**A listening port.** `listen.ingest` (`:9444`) speaks a small part of S3 on one bucket: list, put, the multipart
upload calls, get, and the delete of a run's `.lock`, which lives in the run's memory and never reaches storage.
Everything else (head, other deletes, copies, bucket operations) is refused `403`. Every request is signed (SigV4)
with the credential of one run; the signature is checked before a body is read, and the body's SHA-256 (and
`Content-MD5` when sent) while it streams. Over HTTPS the endpoint also accepts `UNSIGNED-PAYLOAD`, because
ClickHouse's S3 client sends it on every request over HTTPS; over plain HTTP (`devMode` only) the body must be
signed with its SHA-256, and `aws-chunked` is always refused. With `UNSIGNED-PAYLOAD` the signature no longer
covers the body, so a PutObject or UploadPart must carry a `Content-MD5` that the signature covers, which binds the
body again through its MD5 (ClickHouse 24.8 sends one, signed, on both). TLS protects the body in transit, and the
endpoint's own SHA-256 of every object goes into the signed manifest. A CompleteMultipartUpload has no
`Content-MD5`; its part list must match the parts received. Over TLS the signature then binds the body only through
its MD5: someone who saw a request's headers within the 15 minutes of clock skew (a TLS-terminating middlebox,
ClickHouse's trace log of S3 requests) could replay them, onto a key the run has not written yet, only with a body
of the same MD5, which for a body they did not choose takes an MD5 second preimage ([spec-changes](spec-changes.md)
#28). The port serves HTTPS (TLS 1.2 or later, HTTP/1.1 only), plain HTTP only in a dev build with `devMode`.
Limits per run bound what a misbehaving client can do: bytes written ([configuration](configuration.md#ingest)),
200 requests a second (30 seconds over it stops the run), 128 reads of a base or a copy at once, the run's
duration, and `ingest.maxRuns` runs at once. A body that breaks off is dropped and may be sent again, ten times at
most. When the start of a part has already gone to the destinations, the part sent again must begin with the same
bytes (by SHA-256), or the run is stopped: what is stored is always one body that was signed. The byte limit bounds
what a destination may be left with, not what the endpoint receives: what is stored counts once, and dropped bodies,
which a destination may keep for days, may add up to the limit once more. Bytes that are only compared with what is
stored already, the start of such a part or a body sent again after it was stored, are read and hashed but not
counted. They cost network and CPU, within the requests a second and the run's duration.

**A credential that enters the cluster** (the third exception to [Cluster ↛ credentials](#trust-boundaries),
SPEC §0's second).
Each backup or restore run mints an access key and secret just before it sends its statement, and sends them
inside the `BACKUP` or `RESTORE` statement over the run's connection to the target (through the agent tunnel,
TLS end to end in `e2e-tls`). Its scope is the run:

- a backup writes and lists its own run prefix, and reads its base chain (an incremental);
- a restore reads only what its `RESTORE` reads of the copy's chain: the `.backup` file of every run, the
  definitions of the selected databases themselves (`metadata/<db>.sql`), and the definitions and data of the
  objects it creates, each resolved as ClickHouse resolves it (by size and checksum). Every other object of the
  chain is refused `403`: anything of a database left unselected, and the definition and data of an object left
  out (whose definition can hold an external source's credentials in plain text: an S3, URL or MySQL table, a
  remote dictionary). The target holds the credential while the restore runs, so the request's approval bounds
  what the target can read of the backup, not only what it creates. The `.backup` files are served whole, as
  ClickHouse needs them, and they list the name, size and checksum of every file of the backup, of the
  databases left unselected too: the target learns the backup's object and file names and sizes, not their
  contents.

It can never delete (except its own `.lock`) or overwrite: a stored object is written once, a repeat with the
same body is answered with the stored one, and another body stops the run. It ends when the run ends, after
`ingest.maxRunDuration` (6 hours), or when no signed request came in the 5 minutes after the run sent its
statement, and a server restart ends every one. The secret lives only in the server's memory; the database
keeps the key ID, the scope, the expiry and an HMAC fingerprint, and the secret is never logged, stored or
returned by the API (Olympos logs the statement with the secret replaced). ClickHouse 24.8 and 25.8 mask it
themselves (`[HIDDEN]`) in `query_log`, `system.backups`, the process list and their log, and the server
checks that a target runs 24.8 or later before it sends the statement, so an older one never receives a
secret. A stolen credential can write into its own run, up to that run's limits, or read what its restore
reads, until its run ends; it reaches no other run and no storage credential.

**A signing key.** The server signs every native run's manifest (the objects ClickHouse declared, with sizes
and SHA-256, the databases, objects and rows) with the Key Vault key `olympos-manifest` (EC P-256, ES256,
`keys/sign`), and verifies locally with its public key (`keys/get`, kept for an hour). Verification pins the key
name and the run: a manifest signed by another key of the vault, or copied from another run, does not verify,
and neither does a chain whose links (each base's run and manifest hash) do not hold. A native run whose
manifests do not verify is not restored and is not a base. Verification fails closed: when Key Vault does not
answer, an incremental becomes a full and a restore check is refused. A disabled key version stops verifying
within the hour. The signature proves that the backup is what Olympos stored; it does not prove that the source
was healthy when it was backed up.

**SQL text from the backup runs on the target.** A native `RESTORE` runs the backup's own `metadata/*.sql`, so
the rule of logical restores, "no SQL text from the backup runs on the target", is replaced for native ones by
an allowlist (SPEC §10.4). Before a restore is checked, Olympos reads every object's definition from the
verified manifests with a strict lexer (no comments, no query parameters, nothing it does not read) and lets an
object be created only when a rule matches it:

- table engines: MergeTree-family, their Replicated variants, Log-family and Memory, by name, and only on the
  `default` disk and storage policy (another disk or policy, or a disk defined inline, can be outside the
  server: an S3 disk, for example). GraphiteMergeTree and encryption codecs, which need the target's
  configuration, are left out;
- what views, materialized views and dictionaries read: every `FROM` and `JOIN` source (a `SAMPLE … OFFSET` or
  an alias does not end the clause), `IN <table>` (bare or in brackets, and the second argument of the `in`
  function family: `in`, `notIn`, `globalIn`, `globalNotIn`, `nullIn`, `notNullIn`, their `global` and
  `IgnoreSet` forms), and the object of a `dictGet*` or `joinGet` must be an object that is restored, named with
  its database (ClickHouse would resolve a name without one against the restore's session); a source followed by
  `(` is a table function and is refused, whatever its name; a dictionary's source must be the local ClickHouse
  (no `HOST` or `PORT`), with a layout from a list.

**The definition read is the one `RESTORE` runs.** ClickHouse reads a file of a backup by its size and
checksum, from the first file its `.backup` lists with them (and from the base by the same pair), and never
checks the checksum against the bytes. So a backup is refused when a definition is not the first file of its
size and checksum, when two files it wrote share a size and checksum but not their bytes, or when an unchanged
definition is held in the base under another name; an unchanged definition is taken from the base by size and
checksum, as ClickHouse takes it.

Everything else is left out with `EXCEPT TABLES` and listed with the reason. The request records that list
when it is opened and shows it to the checker; when the restore starts, the chain is checked again and the
restore refuses to start when it would leave out anything else. A materialized view whose inner table is
Replicated is left out, because `RESTORE` would create that table with a path Olympos does not check.

**Keeper paths, by form** ([design](design/clickhouse-replicated-databases.md)). A Replicated database or table
that a restore creates with a path a live system uses joins that system's replica set: it receives its data, and
a statement on the restored side can reach the source. So:

- **Next to the source** (a request's choice): every database is `Atomic` (a `Replicated` one of the backup is
  restored into an `Atomic` one with `allow_different_database_def`; with that setting, every database of the
  restore that exists on the target must be empty and `Atomic`, or nothing is written). Replicated tables are created by Olympos from the backup's own text with only the
  Keeper path and replica rewritten (`/olympos-restore/<request id>/…`; put in front of the engine's own
  arguments for a table of a `Replicated` database whose engine names none) and the backup's UUID removed, so a
  restored table never joins the source's replicas.
- **As in the backup** (the default of a request, and every restore test): `RESTORE` creates every database and
  table on the backup's own Keeper paths, which the native design otherwise rules out. What stands between it
  and a live replica set: every selected database must be new on the target; every path the restore will use (a
  `Replicated` database's, a Replicated table's that names one) is expanded with the target's macros as
  ClickHouse expands them and must not exist on the target's Keeper, nor lie inside the node of a replicated
  table or database there (a node above it with `replicas`, `log` and `metadata` children), where it would be one
  more replica of that live object. This is checked when the request is checked, again right before the `RESTORE`, and when a restore
  runs several `RESTORE` statements, again right before each later one, for its databases and paths; when that
  check refuses, only the databases of the statements that ran are compared and dropped from. A path on an
  auxiliary Keeper, with a macro the target lacks, or that names `{database}`, `{table}` or `{uuid}` on a target
  that defines a macro of that name (ClickHouse would put the macro there instead), is refused. A `{uuid}` path
  (or a table of a `Replicated` database whose engine names no path) is new because `RESTORE` gives each table
  and database a new UUID; the part of it above the `{uuid}` is checked as above. After the `RESTORE`, every
  Replicated table's path (`system.replicas`) must be the expected one and every `Replicated` database must name
  the backup's path, and a table or a database with a `{uuid}` path that kept the backup's UUID fails the restore.
  A drop of step 6 in a `Replicated` database is replicated DDL: it runs only when the database's replica list
  on Keeper (its path expanded with its own UUID) holds this target alone. The window between the last check and
  the `RESTORE` it guards is open: another system would have to create the same path in that moment. A restore
  test's server has a Keeper of its own. The paths of the restore's own objects are not checked against each
  other: a backup whose table path lies inside one of its own databases' nodes can only harm the restored copy.

The `RESTORE` reads only the objects of the verified manifests it needs, each checked against its SHA-256 while
it streams, and ClickHouse's server-side S3 copy is off (`allow_s3_native_copy = 0`), so nothing reaches the target past that check. An
object is served whole; the one range the endpoint takes goes on with a read that broke off, from inside what this
session read of the object. The server keeps a SHA-256 of every block it read, so that the bytes from before
the break and those after it are together the signed object, or its last block is never sent
([design](design/clickhouse-native.md#a-read-that-breaks-off)). The `RESTORE` runs
with the first restored database as its session's database (as in the backup, an empty database of its own,
`_olympos_restore_<request id>`, dropped after), which held nothing before the restore, so a name without its
database could only reach what the restore creates. After the `RESTORE` (also one that failed or was
ended), each allowed object's engine and `create_table_query` must be its approved definition (without its
UUIDs, a dictionary's password shown as `[HIDDEN]`, and, as in the backup, a table of a `Replicated` database
with the default path and replica the database filled in), which the allowlist must allow again; an object other than
approved, or one that was left out, is dropped and the restore fails naming it. An object the restore was not
to create at all is named, never dropped. ClickHouse shows the arguments of `encrypt`, `decrypt`, `tryDecrypt`,
`aes_encrypt_mysql` and `aes_decrypt_mysql` from the second on as one `'[HIDDEN]'`, and that form is accepted:
what those arguments hold on the target is the one part of a definition this comparison cannot see. So the
allowlist takes only a literal or a column name there, which cannot read anything (an object with a call, a
subquery, an expression or a table name there is left out, *it calls decrypt with an argument that is not a
literal or a column …*), and the checks of the backup's files above bind the text.

**Checks are bounded.** Checking a native copy holds its chain in memory. The API's checks share 2 slots and a
user runs one at a time (a second is refused at once); the check at the start of an approved restore has a
slot of its own, so checks sent in a loop cannot hold up an approved restore; a check ends after 5 minutes. ClickHouse's error
messages, which can quote the DDL, are kept only as code, name and the start of their first line.

What the allowlist does **not** check, by design or because it cannot:

- **Scalar functions** are checked against a list of functions known to read outside the server (`url`, `s3`,
  `file`, `remote`, `mysql`, `executable` and the other table-function names, `hasColumnInTable`, the model
  evaluation functions), not against an allowlist. A function outside that list that reads outside the server
  is not caught. **Executable user-defined functions** are defined in the target's own configuration, so a
  call to one looks like any other function call: the allowlist cannot tell. They exist only on a target whose
  administrator configured them.
- `x IN f(…)` is read as a table function for any `f` other than `tuple` and `array`, so an object that uses a
  scalar function there (`IN range(10)`) is left out although it is harmless: the safe direction.
- A dictionary with a local ClickHouse source keeps its `USER` and `PASSWORD`: they are part of the backup's DDL
  and are restored with it.

### Residual risks

- **A compromised source** can write what it wants into its own run, up to the run's byte limit, and declare it
  in its `.backup`; the signature then vouches for what it sent. The allowlist bounds what that DDL can do on a
  target, and a restore never goes into the source itself.
- **ClickHouse 24.8 stores a dead secret.** An incremental's `.backup` on 24.8 keeps the run's own secret in its
  `<base_backup>` setting, so the stored backup holds a credential. It was revoked when the run ended and lived
  only in that run's session, so it opens nothing. 25.8 stores none.
- **In `compressed` transfer mode** the statement, and with it the run's credential, crosses the agent and the
  node network in the clear, as the backup data does there for logical backups (the `transfer.compressed_mode`
  finding). The backup data of a native run never crosses the agent: ClickHouse sends it to the endpoint over
  HTTPS.
- **New egress from the cluster.** The ClickHouse pods connect to the server's ingest port, a path into the
  server besides the agents' gateway. It accepts only signed requests of a running run.

## Scheduled reports: content that leaves Olympos (v0.6)

Scheduled reports ([`docs/design/scheduled-reports.md`](design/scheduled-reports.md)) reach people who may have no
Olympos login, and from v0.6 a `report-admin` chooses who. What a report shows is therefore fixed by the code,
not by the reader's grants:

- **A frozen snapshot.** Each report is one JSON snapshot, collected once by the server (`internal/reports`,
  `collect.go`) and stored with its SHA-256 in an append-only run. The HTML and the PDF are rendered from the
  snapshot alone, so a report never shows data read after it was made.
- **Names and aggregate numbers only (spec §8).** The collector selects the names of clusters, namespaces,
  workloads, databases, vaults, scenarios, images and nodes, and counts. It never reads a credential, a secret
  value or path, a change request's contents, a finding's title or details, a runtime event (where command lines
  are), a note or a synthetic response. A canary test fills all of those, and the fields no collector reads (a
  change request's decision and failure, scenario URLs, headers and responses, image scan errors, Kyverno and drift
  resources, a destination's account and path), and checks that none reaches the snapshot, the HTML, the PDF, the
  email or the Slack post. An image is named as a workload of the report's clusters references it
  (`image_usage`), never by the repository and tags that other clusters reported for the same digest.
- **Scope.** A definition's scope is a label selector over clusters, as for grants; its snapshot holds those
  clusters only, and the install-wide access review only in an all-cluster scope. That includes the *vs previous*
  figures: they reuse the previous run's snapshot only when it had the same scope selector and type, and are
  otherwise computed for the current scope, so a definition narrowed from a wider scope does not carry the wider
  scope's clusters into its next report. The collector reads `metrics_daily` in SQL for the scope's clusters only.
  A second canary test puts a canary in every table the collector reads on a cluster outside the scope, narrows
  a definition from all clusters between two runs, and checks that nothing of that cluster reaches the next
  report (`TestSnapshotOutOfScope`).
- **Bounded.** Each list of a snapshot keeps at most 25 objects (those the rules rank first) and counts them all,
  so `report.json` does not grow with the install. A collection reads only its scope's metrics, those of its
  type, and the open critical CVEs of its periods' ends. An install holds at most `reports.maxDefinitions`
  definitions (default 200), one owner at most `reports.maxDefinitionsPerOwner` (25), disabled ones counted. A run
  is tried at most 5 times, and an attempt is counted before its collection, so one that stops the server is
  counted too.
- **Self-contained pages.** The HTML has no script and loads nothing remote, and every value is escaped by
  `html/template`.
- **The PDF renderer is a subprocess that gets data, not code.** Typst (`reports.typstBin`, pinned and
  checksum-verified at build time) renders the PDF from the same view as the HTML. The snapshot reaches it as a
  JSON file that the versioned templates read and print as text: a name with Typst markup or code in it prints as
  it is (`TestPDFHostileNames`), and the templates call no `eval`, import no package and read no file but their
  data and logo (`TestPDFTemplatesAreClosed`). Typst runs in a private temporary directory that is its root, so it
  reads no file outside it; with none of the server's environment (no credentials), a closed proxy and empty
  package directories, so it has no network; with only the fonts in the server binary; and with a one-minute limit
  (`TestPDFSandbox`). It is not otherwise confined: a flaw in Typst that the templates or the data could reach
  runs with the server's rights.

### Signed archive (milestone E)

Report content leaves Olympos, so a report must be tamper-evident: whoever reads it later, and the auditor it is
evidence for, can tell whether it is what Olympos made for that period (`internal/reports/archive.go`).

- **What is signed.** Each generated run gets a manifest: the definition, the run, the period, the SHA-256 of
  `report.json` (the snapshot) and of `report.pdf`, the template version and the generation time. The manifest is
  made once, stored in the run before anything is written, and signed as stored (ES256 over the SHA-256 of
  `manifest.json`, no re-encoding) with the Key Vault key `olympos-report-signing`. The key is separate from the
  KEK, the HMAC key and the backup manifest key, and never leaves Key Vault; the server's identity can sign with
  it and read its public key, nothing else.
- **What the signature guarantees.** A changed `report.json`, `report.pdf` or manifest, a signature by any other
  key (the key ID is checked against `keyVault.reportSigningKeyName` before the vault is asked: a key ID read
  from storage can name any key in the vault), or a valid archive of another run or period is refused. The
  manifest read from storage must also be byte for byte the one stored in the run when it was signed. An object
  that is missing (deleted) is refused like a changed one. A refused report shows nothing at all, is logged and
  emits `report.verification_failed`, and its delivery fails instead of waiting. Storage or Key Vault that does not
  answer is not a refusal: the view answers 503 and delivery tries again. On S3 a deleted key answers 404 only with
  `s3:ListBucket` ([S3](install.md#s3-and-s3-compatible-storage)); without it, 403 reads as an outage.
- **Viewing reads the archive only.** The view of an archived report renders its archived `report.json` once it
  verifies, never the database's copy or live data: changing the data later, or the database row, does not
  change what a report shows. The page is served with a sandboxing Content-Security-Policy (no script, no
  request) and framed by Olympos pages only (`frame-ancestors 'self'`); the Reports page frames it with the
  `sandbox` attribute as well. Who may view it: [the report-admin scope rule](#who-decides-what-a-report-covers-milestone-f).
- **Write-once in the database.** A trigger keeps the manifest, its signature, the destination and the path of a
  run from changing once set, and an archived run archived (`00039_report_archive.sql`). Like every trigger it
  binds the server's code, not a compromised server, which owns the table
  ([What the triggers do not bind](#what-the-triggers-do-not-bind)).
- **Kept for the report tier.** On S3 with Object Lock each object is locked in compliance mode for
  `reports.archiveRetentionYears` (default 7) from the report's generation, so not even a compromised server can
  delete or overwrite it. Elsewhere the tier's lifecycle rule keeps it and a compromised server can overwrite it:
  the signature then shows the change, but the original survives only where the storage keeps it (a previous
  version for a day, an immutability policy).

What the signature does **not** guarantee: that the numbers were right when the report was made (it proves only
that they are the ones Olympos computed then), or anything once the key is compromised. Anyone who can sign with
`olympos-report-signing`, the server's identity included, can sign a manifest of their own. Such a forgery is
accepted only together with a change of the run's row. The trigger refuses that change to the server's code, but
not to a compromised server, whose role owns the table (unless [the server's role owns no
table](install.md#a-server-role-that-owns-no-table-optional)), nor to anyone else who owns the database: Olympos
can then be made to show a forged report. On S3 with Object Lock the original objects stay in any case, and a
forgery can be shown up against them. Disabling or deleting a version of the key makes every report it signed
unverifiable within the hour.

### Who decides what a report covers (milestone F)

A report shows its scope's data to whoever receives it, whatever their own grants. So a report's scope can never
exceed the scope of the person who answers for it (spec §8; `internal/reports/scope.go`):

- **The role.** `report-admin` (or `admin`) creates, edits, enables, disables and previews report definitions,
  views their archived reports and retries a failed archive. It also reads, like a viewer, in its scope. It is
  never granted to a guest, and a guest's grant gives none of it (`permAllowed`).
- **The rule.** A definition for all clusters needs the role with scope `all`. A selector must lie inside the
  scope of one of the caller's `report-admin` or `admin` grants (`authz.Scope.Within`: `team=payments,env=prod`
  lies inside `team=payments`; `env=prod` does not, since a cluster labelled later could fall into it). Naming
  the clusters in scope today is not enough, as it is for runtime exceptions, because a report is made every
  period long after it was saved.
- **Checked every time.** At save (the old and the new scope), at preview, in every list (a definition outside
  the scope is left out, one asked for by ID is not found), and before an archived report or its PDF is read:
  the run's definition, the scope stored in its snapshot and, once it verifies, the archived snapshot's scope
  must all lie inside the caller's. A definition narrowed later does not open the reports made over a wider scope.
- **And again at run time.** The definition's owner is whoever saved it last. Before each run is collected, the
  scheduler loads the owner's current grants in the install's sign-in mode: when they no longer cover the scope
  (a grant revoked or narrowed, a disabled, stale or deleted account, the other sign-in mode, a definition with
  no owner), the run fails at once, holds no data, and `report.scope_refused` is emitted. It does **not** fall
  back to the intersection: a report that silently left clusters out would read as complete. The definition
  stays enabled; the next period runs once someone with the scope saves it (and so becomes its owner).
- **The preview** renders live data for the last full period with the same scope rule and the same sandboxed
  page; it is not stored, signed or archived. A server collects at most two previews or test sends at once (a
  third answers 429), each for at most 30 seconds (503), so a scoped `report-admin` cannot tie up its database
  connections and memory.
- **Recorded.** Every create, edit, enable, disable and archive retry is in the activity log, with the scope.

What this does **not** cover: a report reflects its scope's data at the time it is made, so a cluster relabelled
into a scope before a run is in that run; and an `admin` with scope `all` can make a report over everything. A
`report-admin` picks the archive destination from those an admin configured; reports are written under
`<prefix>/reports/<definition-id>/`, so a destination used for backups also holds reports.

### Delivery by email and Slack (milestone G)

From v0.6 report content leaves Olympos by email and Slack (`internal/reports/deliver.go`, `internal/email`):

- **The server now holds an SMTP credential.** It can send mail as the configured From address through your mail
  server. It is stored envelope-encrypted with the KEK (or read from Key Vault at each send), never shown again,
  never logged, and sent only over TLS (PLAIN or LOGIN after STARTTLS or implicit TLS). Plain SMTP is not
  offered: a server that does not offer STARTTLS is refused, and the certificate is always verified against the
  system CAs plus an optional private CA, with no way to skip it. Give it an account that may send only as that
  address. **The stored password stays with its server:** a change of the host, port, encryption, username or
  private CA in *Settings › Email* needs the password typed again, else it is refused, so an admin session (or a
  stolen cookie) cannot make Olympos sign in to another server with it and so read it.
- **Where reports may go is an admin's choice.** Recipients are bare addresses in the **allowed recipient
  domains** that a global admin sets in *Settings › Email* (or the config file), matched exactly. A
  `report-admin` chooses recipients inside them and cannot widen them; each address is checked when the definition
  is saved and again when the report is sent. An address that asks a mail server to relay it elsewhere (`%` or
  `!` before the `@`, a source route) is refused. Slack posts go only to a notification channel that an admin with
  scope `all` marked as one that may carry reports (*Settings › Notifications*), checked at save and again before
  each post; only such an admin changes the mark, or the Slack ID of a channel that has it. In local mode only a
  `report-admin` with scope `all`, who may list users anyway, is offered the local users as recipients; anyone else
  types an exact address. The scope rule above limits what a report holds, not who receives it: recipients see a
  report whatever their Olympos grants (spec §8).
- **Only the archived report is sent.** The email and the Slack post are made from the archived snapshot, once its
  signature and hashes verify, and carry the archived `report.pdf`: what reaches people is what the archive holds.
  A report that does not verify is not sent.
- **Headers cannot be injected.** A recipient or a subject with CR or LF is refused before a connection is made;
  addresses are parsed with `net/mail` and must be bare ASCII addresses; names in subjects come from report names,
  which have no control characters, format characters or line and paragraph separators (Unicode Cc, Cf, Zl and
  Zp: no right-to-left override can reverse part of a subject or a Slack header).
- **The content rule holds in transit.** The email (HTML with inline CSS and nothing remote, a plain-text
  alternative) and the Slack blocks carry the snapshot's area lines, its period and scope count and a link that
  needs a sign-in: no secret, credential, command line or response body (the canary test covers the email's HTML,
  text and headers and the Slack payload). There are no public links to a report.
- **Send test to me** goes only to the caller's own address (their local account's email, or their Entra UPN),
  in an allowed domain, and is in the activity log. It shows a `report-admin` the reply code and a generic text:
  the mail server's own text (its greeting, its host names) is shown to admins only, in Settings › Email's *Send
  test*. That test and every change of Settings › Email (`smtp.config_changed`) are recorded and notified.
- **Delivery holds up no alert, and a reply cannot make it loop.** Report deliveries run apart from the
  notification batches, one at a time, and the SMTP or Slack call is made outside any database transaction: the
  try is counted and committed, the call made, then the result recorded. A recipient is tried at most four times
  (a Slack post eight), even when its result cannot be recorded, then fails; any outbox handler's event ends after
  ten attempts, failing what is still pending with `report.failed`. Replies are stored as valid UTF-8 without
  control characters, and a reply code outside 200–599 as 0 with its text.
- **`report.failed` names no recipient.** It carries the number of failed addresses with their reply codes, and the
  failed Slack channel: the alert channels it is routed to may be read by more people than the report. Each
  recipient and its reply are on the run, for whoever may see the report.
- **The sender domain is the mail server's.** Olympos does not sign mail: DKIM, SPF and DMARC are set on your mail
  server ([install › Email](install.md#email-smtp)).

What this does **not** cover: a **compromised server can email aggregate report data to the allowed domains**,
and post it to the Slack channels the bot is in, as any report could; it holds the SMTP credential and the Slack
token to do so. The bot token is shared with the notifications, so with `files:write` it can upload files to any
channel the bot is in, marked or not: invite the app only where it is needed. **A posted report stays in Slack**
under the workspace's retention, outside Olympos's control, for everyone who can read the channel, including
another organisation's members in a Slack Connect channel ([Slack and its
retention](reports.md#slack-and-its-retention)). It cannot send outside the allowed domains through Olympos's code, but with the credential it could
use the mail server directly, as far as that server lets the account. "Accepted" is the mail server's 2xx: Olympos
reads no bounces, so it cannot tell whether a message reached a mailbox, and a mailbox can forward a report on.

The files that decide this are on `scripts/security-model-paths.sh`.

## Queues: the NATS monitoring port (v0.9)

Queues (SPEC §21, [design](design/queues-nats.md), [#245](https://github.com/Warewave-Technology/olympos/issues/245))
shows the health, streams, consumers and connections of NATS servers in a cluster. It adds the first agent
tunnel to a **pod** rather than a discovered Service, and the second, after the API proxy, whose requests
the agent reads and filters. This section is the contract that milestone Q1 implements and the release's
security review checks.

**What Olympos never does.** It never connects to NATS as a client: it speaks only HTTP, and only to the port
the workload's annotation names. The agent refuses NATS's default client (4222), route (6222), leafnode (7422)
and gateway (7222) ports and the default MQTT ports (1883, 8883) even when the annotation names one. A port
set to another number in a NATS configuration (a client, route, leafnode, gateway, websocket or MQTT port) is
not known to the agent and is not refused: annotated, it is sent the same allowlisted `GET`, which a NATS
protocol port answers with a protocol error before it closes, so the read fails. It holds **no NATS credential**
of any kind (user, password, token, NKEY, JWT, creds file), so nothing in this feature can publish,
subscribe, purge or change a NATS server. It never reads or stores **message contents**. It never requests
`auth=true`, so usernames, `authorized_user`, JWTs, issuer keys, tags and TLS peer certificates of
connections never leave the server. Client names and client IPs are read and shown: they are what a
person debugging a queue needs.

**Why the monitoring port.** NATS serves its monitoring endpoints over HTTP without authentication, on
8222 by convention. They are read-only by design. Olympos reads them from inside the cluster, through the
agent, and never exposes the port. Reading them needs no credential, so §0 principle 1 holds without an
exception.

### The tunnel: `OpenQueueMonitor`

- **What the server sends:** `OpenQueueMonitor{tunnel_id, queue_id, pod}`. `queue_id` names a workload
  that the agent itself reported as annotated `olympos.io/queue: nats` (SPEC §5), and `pod` names one of its
  pods. The server never sends a host, an address or a port. Candidates (workloads that look like NATS
  but carry no annotation) are never read.
- **What the agent checks before it dials:** the `queue_id` is in its own set of annotated workloads; the
  pod is in its informer cache and is owned by that workload: its controller is the StatefulSet, or a
  cached ReplicaSet whose controller is the Deployment, each matched by name **and UID** (a pod that only
  claims the workload in its owner reference, with another UID, is refused); the pod is not on the host
  network (its IP would be the node's); the pod is in phase `Running` (a pod that has not started, or has
  ended, keeps no sandbox, and an ended pod's last IP may already be another pod's); the pod has an IP; no
  other pod in the agent's cache that has not ended, and is not on the host network, holds that IP; the
  address is not loopback, link-local, unspecified or multicast; and the port is the workload's
  `olympos.io/queue-monitor-port` (default 8222), which may never be 4222, 6222, 7422, 7222, 1883 or 8883,
  even when the annotation names one. Readiness is not required: a server that runs but is not ready is
  what Queues is there to show, and its IP is its own. Anything else ends in `TunnelRejected` and nothing is
  dialled. The checks run again on **every request** in the tunnel, so a pod that is deleted, ends, loses its
  owner or changes its IP mid-tunnel is refused from then on, and the HTTP client checks the address and
  port once more when it connects. The pods the agent reports for a workload leave out the ones that ended.
- **How it reads:** the agent terminates HTTP/1.1 on the tunnel, as it does for the API proxy, and sends
  each allowed request to `http://<pod IP>:<port>` with a client of its own: no proxy, no TLS, an IP literal
  only. It follows no redirect, passes on no header of the caller's, and sends no body. The query it sends
  is rebuilt from the checked values, never copied. A monitor tunnel counts against the agent's limit of
  concurrent tunnels (16 by default); the agent keeps at most 2 monitor tunnels open at once and refuses a
  third, and the server opens at most 2 per cluster (`Gateway.DialQueueMonitor`).
- **Size and time:** a response body larger than **8 MiB** is cut off and answered with an error, never
  passed on in part. Each request has **10 s** (3 s to connect). The tunnel's idle timeout is the agent's
  usual one. The response's status and body go back as they are (`/healthz` answers 503 when a server is
  unhealthy), with no header of the pod's: `Content-Type` is `application/json` when NATS said JSON and
  `text/plain` otherwise (NATS's 400 answers are plain text, such as `filtered response: not leader`). An
  answer the agent makes itself, a refusal (403) or a failure (502), carries `X-Olympos-Queue-Monitor:
  refused` or `failed`, so it is never mistaken for NATS's. A server configured with `http_base_path` or an
  HTTPS-only monitoring port is not supported in v0.9: its reads fail and say so.

### The allowlist

A **positive list**, checked by the agent on every request after decoding. The API proxy uses a deny-list
on paths; this filter names what is allowed instead, and refuses everything else.

- **Method:** `GET` only. `HEAD`, `POST`, `CONNECT`, upgrades and every other method are refused.
- **Path:** exactly one of `/varz /connz /routez /gatewayz /leafz /subsz /accountz /accstatz /jsz /healthz`.
  Refused: any other path, including NATS's own `/`, `/stacksz`, `/ipqueuesz`, `/raftz`, `/expvarz`,
  `/debug/vars`, `/debug/pprof/*` and the alias `/subscriptionsz`; a trailing slash; `..`, `//`, `;`,
  `%`-encoding or a fragment.
- **Query parameters:** only those below, each at most once, each with a value of the shape given. An
  unknown parameter, a repeated one or a value of another shape refuses the whole request.

  | Path | Parameters |
  |---|---|
  | `/varz` | none |
  | `/connz` | `sort` (`cid`, `start`, `subs`, `pending`, `msgs_to`, `msgs_from`, `bytes_to`, `bytes_from`, `last`, `idle`, `uptime`, `stop`, `reason`, `rtt`), `subs` (boolean or `detail`), `offset`, `limit` (at most 1024), `cid`, `state` (`open`, `closed`, `all`), `acc` |
  | `/routez` | `subs` (boolean or `detail`) |
  | `/gatewayz` | `subs` (boolean or `detail`), `accs`, `gw_name`, `acc_name` |
  | `/leafz` | `subs`, `acc` |
  | `/subsz` | `subs`, `offset`, `limit` (at most 1024), `test` (a literal subject), `acc` |
  | `/accountz` | `acc` |
  | `/accstatz` | `unused` |
  | `/jsz` | `acc`, `accounts`, `streams`, `consumers`, `config`, `offset`, `limit` (at most 1024), `leader-only`, `stream-leader-only` |
  | `/healthz` | `js-enabled-only`, `js-server-only` |

  Each name and value is percent-decoded once before it is checked. Booleans are `true`, `false`, `1` or `0`. Numbers are decimal, at most 7 digits. Names (`acc`,
  `gw_name`, `acc_name`) are 1–255 printable ASCII characters without spaces, `*` or `>`. `test` is a
  subject of dot-separated tokens with no wildcard and no empty token, at most 255 characters.
- **Never, on any path:** `auth` (connection usernames, JWTs, tags and peer certificates), `callback` (it
  turns the answer into JSONP), `user` (a filter by username, which would let anyone test usernames) and
  `mqtt_client`, in any letter case.
- **Tests (Q1):** allowlist tables for every path and parameter (`internal/agent/queue_monitor_test.go`, which also
  checks this table against the code), `FuzzQueueMonitor` over request lines, encodings, methods, headers,
  parameters and annotated ports, like `FuzzAPIProxy`, and `TestQueueMonitorAllowlist`: whatever workload and
  pod the server names, only a pod of a workload the agent found annotated resolves, like `TestTunnelAllowlist`.
  Since the v0.9 review, `FuzzQueueMonitor` checks what reaches the pod against this table written out in the test,
  not against the code's own list, and `FuzzQueueMonitorResolve` fuzzes the pod the server names and what the
  agent's cache says of it (namespace, controller, UID, phase, host network, IP, port annotation) and the dial
  check; `TestResolveMonitorPodLifecycle` covers ended, pending and stale-IP pods.

**What the agent keeps in memory for this.** The informer transforms drop everything Queues does not need
before an object enters the cache: of a Deployment or StatefulSet, the name, UID, replicas, container names,
images and ports, and only the annotations `olympos.io/queue`, `olympos.io/queue-monitor-port` and
`olympos.io/queue-name`; of a pod, besides what the other reporters keep, its IP, host-network flag, start
time and `Ready` condition. No environment, volume, Secret reference or other annotation is cached.

### What is stored, and what never is

The server parses the answers (milestone Q2) and stores a **positive list** of fields per path. A field
that the list does not name is never stored, whatever a NATS version adds. The golden responses of
milestone Q0 (`internal/queues/nats/testdata/`), from NATS 2.10.29 and 2.11.17 with fake canary credentials
in their configuration, show that no credential reaches any of the 10 paths in those versions: route,
gateway and leafnode URLs appear as `host:port` only.

- **Never stored from `/varz`:** `trusted_operators_jwt` and `trusted_operators_claim` (operator mode), the
  URLs of `cluster`, `gateway` and `leaf`, `connect_urls` and `ws_connect_urls`, `tags` and `metadata`. The
  positive list is the set of Go types in `internal/queues/nats/wire.go`: a field they do not name is never
  decoded. `TestCredentialCanary` (`internal/queues/collector_test.go`) feeds a collection a hand-made `/varz`
  with user info in those URLs, operator JWTs and claims, tags, metadata and a store directory, an
  `/accountz` with an account's JWT, a `/connz` with what `auth=true` would add and a `/jsz` with
  descriptions and metadata, then reads every Queues table (each partition included) and the log, and finds
  none of it.
- **Never stored from `/accountz`:** `jwt`, `decoded_jwt`, `issuer_key` and `revoked_user`, which an
  operator-mode server includes for an account.
- **Never stored from `/connz`:** with `auth` never requested, NATS sends no usernames, JWTs, issuer keys,
  tags or peer certificates; the parser ignores them should they appear.
- **Closed connections (Q4):** a server whose `/varz` counts slow consumers is also asked
  `/connz?state=closed&sort=stop&limit=64` (allowlisted since Q1; no `acc`, never `auth`), so that the
  slow-consumer diagnosis can name the client. Of its answer only the connections NATS closed as a slow
  consumer (`reason` *Slow Consumer (Pending Bytes)* or *(Write Deadline)*) are kept, at most 64 per server,
  with the same fields as an open connection plus `reason` and `stop`; they have no account.
- **Stored:** server, stream, consumer and account names and numbers; subjects and queue group names;
  client names and IPs, and the pod a client IP belongs to. Connections are kept as the latest snapshot
  only; servers, streams and consumers as samples (14 days) and hourly values (90 days). The diagnoses
  (Q4) store one line per finding and alert built from these names and numbers; alert messages (their title
  and every field, opened and resolved) carry names and numbers only, never a client IP
  (`TestMessagesCarryNoClientIP` runs every rule with client IPs in the snapshot); a finding's detail, shown
  on the page only, may name a client's IP.
- **How much (since the v0.9 review and its fix verification).** The 8 MiB cap bounds an answer's bytes, not
  what it names or what is built from it. So one collection is bounded at every step, whatever its answers:
  - **Objects.** Limits per NATS cluster, 5,000 streams, 20,000 consumers, 500 accounts and 10,000 connections
    by default (`queues.maxStreams` and the others, [configuration](configuration.md#queues)), bound the
    samples it writes: at most `maxStreams` + `maxConsumers` rows, plus one per server.
  - **Answers read:** 64 MiB per pod and 256 MiB per collection.
  - **Decoded:** 112 MiB held per collection. Streams and consumers are decoded one at a time and kept only within
    the limits; every other list in an answer is decoded up to a fixed number of elements and the rest skipped
    without being decoded; the strings of `/varz` and `/healthz`, always read, are cut at once.
  - **The snapshot built from it:** at most **32 MiB as JSON**, its parts and its connections together,
    measured element by element as it is built, so nothing over it is built whole. Each list in a stream's,
    consumer's or server's details (subjects, sources, filter subjects, route peers, gateways) keeps at most
    8 KiB of text; a push consumer names at most 32 clients, each connection once, and all of them together at
    most 10,000. It is encoded **without HTML escaping**, so a character costs at most two bytes (`\"`, `\\`)
    instead of six for `<`, `>` and `&`; this changes nothing a browser runs, because every Queues answer is
    `application/json` with `nosniff`, read by `fetch` and rendered by React as text.
  - **The database:** the snapshot is stored as `json`, each part (cluster, servers, streams, consumers, slow
    clients, connections) in its own column of `queue_snapshots`, which PostgreSQL checks but does not parse
    into a tree as it did `jsonb`: that tree, 15 to 30 times the part's size, took a backend to 991 MiB for a
    snapshot at the bound, and glibc's `malloc` kept most of it after, in each of the server's 16 pooled
    connections (the v0.9.0-rc.6 lab test: the bundled PostgreSQL, 1 GiB, was OOM-killed four times). One
    snapshot is written at a time per server, and a connection that wrote or read a snapshot of 1 MiB or more
    is closed after, so its backend gives its memory back. A page reads the columns it needs as they are
    stored.
  - **The server as a whole:** what the collections under way hold, the decoded answers and then each snapshot
    until it is stored, counts against 256 MiB together; at most 8 collections run at once. The 256 MiB are
    shared fairly: each collection may always hold 16 MiB, whatever the others hold, and they share the other
    128 MiB first come, first served, so hostile collections that stall while holding all they may leave every
    other collection its 16 MiB (an honest cluster of 3,000 streams with three replicas needs about 13 MiB).
    One collection alone still decodes its 112 MiB and builds its 32 MiB snapshot.
  - **Matching connections to push consumers** is linear: each deliver subject's consumers are indexed, a
    connection is matched at most once per subject and with at most 64 subscriptions, and the matching stops
    when the collection's 90 s run out.
  - **Pages.** At most **3 requests read stored snapshots at once** on a server; a request waits at most 5 s for
    one of them, then gets 503 with `Retry-After`, and the web UI says it is busy and tries again. A request,
    the subject lookup's included, holds its slot until its answer is written, which must be within 30 s, so a
    client that does not read its answer cannot keep one; the 30 s bound the writing, not the reading of the
    snapshot before it. Each page reads only what it shows: PostgreSQL sends only the columns of the snapshot it
    needs, and the server decodes its lists one element at a time from the driver's buffer and keeps only what
    the page shows (the overview a summary of each cluster, one at a time; the consumers page the consumers
    without their filter subjects; a stream's page its consumers, kept compactly and written one at a time; a
    series the one consumer it is about). The subjects page is paged on the
    server: it keeps each subscription as 12 bytes and its key, and builds only the rows of the page. The alerts
    pages read none. The Helm chart sets `GOMEMLIMIT` to 80 % of the server's memory limit, so that the Go
    runtime collects garbage before the heap nears it; `goMemLimit` must be in Go's units, or the install
    fails.

  What is over a bound is left out and the cluster shows *Partly collected* in *Needs attention*. The collector
  applies the limits and the 32 MiB bound to every snapshot again before storing it, whatever the provider
  read. A read that a server which answers could not deliver (an account's `/jsz` over the agent's 8 MiB cap,
  even per account; a `/connz` or `/accountz` that failed; an account whose name the agent does not ask about)
  cuts the snapshot the same way and names the server, the account and why. A stream or consumer missing from a
  snapshot whose cut may have left it out keeps its findings, so a cut never resolves its alert. Each cut says
  what it may have left out (streams and their consumers, consumers, or connections only; every account or
  some), so a cut that could not have left a stream or consumer out keeps none of their findings: one that was
  deleted resolves, also on a cluster cut every time (more connections than `queues.maxConnections`, or more
  accounts than `queues.maxAccounts`, whose accounts past the limit leave out only their connections unless a
  server read `/jsz` one account at a time). A cut for account names the agent does not ask about names them
  as the snapshot's streams carry them (control characters dropped, spaces trimmed, at most 255 bytes), and
  covers every account when more than 100 are refused. A panic in one cluster's collection is recorded as a failed collection, and
  the leader goes on.
  Measured with the hostile answers of the review and of its fix verification
  (`internal/queues/nats/limits_test.go`, `snapshot_bound_test.go`, and through PostgreSQL
  `TestHostileSnapshotIntoPostgres`, `TestParallelPageReadsAtTheBound`, `TestPagesOfStreamsAtTheBound`,
  `TestPagesOfConsumersAtTheBound`, `TestPagesOfConnectionsAtTheBound`, `TestServerBudgetIsFair`): one
  collection grows the heap by at most about 130 MiB and stores at most 32 MiB (31 MiB measured at the bound);
  one page that reads a cluster's snapshot at the bound, whether the row is full of streams, consumers or
  connections, or a stream that holds all the consumers, grows the heap by at most about 80 MiB, and the three
  that may read at once by at most about 230 MiB, with up to about 100 MiB more that the garbage collector has not
  freed yet while many requests cycle through the slots (the subjects page of 36,000 connections grew it by
  474 MiB alone and 1,466 MiB for three, the consumers page by 349 MiB for three, and in v0.9.0-rc.6 a stream's
  page of 92,000 consumers by 183 MiB alone and 419 MiB for three; the numbers of each page are in
  [configuration](configuration.md#queues)); a PostgreSQL backend writes a snapshot at the bound in at most about
  131 MiB, reads it for a page in about 67 MiB and keeps 0 to 4 MiB after (`TestDatabaseMemoryOfASnapshot`; it was
  991 MiB, keeping 804 MiB, as `jsonb`);
  matching 10,000 connections of 64 subscriptions each against 20,000 push consumers on one subject takes about
  30 ms (31.5 s before, for half as many connections).

### The pod address index

To show which pod a client connection comes from, the agent sends `PodAddresses`: each pod IP with the
pod's namespace and name and its owner workload's kind and name. Nothing else about the pod (no labels,
annotations, images, environment or node). Pods on the host network, pods that ended and loopback or
link-local addresses are left out; when two pods hold one IP, a running one wins. It is a full replacement, sent **only while the cluster has at
least one workload annotated `olympos.io/queue: nats`**; when the last annotation goes, the agent sends an
empty index and the server deletes what it held. The server also drops an index from a cluster where it holds
no annotated workload. It is used only to label connections on the Queues pages,
for people who may read that cluster.

### Who can read it

Queues data is read with `viewer` and up, scoped by cluster labels like everything else; a cluster out of
scope answers 404. *Who receives a subject?* is open to `viewer` and limited to 10 lookups a minute per
user and server process (429 with `Retry-After`). It is the only read API call that reaches NATS, and it checks
before any tunnel opens: the caller's scope (404), a literal subject of printable ASCII without `*` or `>`, at
most 255 characters, and an account the last collection listed for that cluster (422). It sends only
`/subsz?subs=true&test=<subject>&acc=<account>` to each pod of the workload, through the same monitor tunnels as
the collector (at most 2 per cluster at once), of which lookups hold at most one, so a collection always has a
tunnel and lookups cannot make it report servers down; it joins the answers to the connections already stored
(at most 1,024 subscriptions per server are decoded). A lookup refused before NATS, or one no server answered,
does not count against the limit. Every other Queues page reads only what the collector stored. Every Queues
route also needs `read` on some scope before its handler runs, as `/notifications/*` does.

Alerts (Q4): the default alerts and their channels are changed by `operator` with scope all (the channels are
notification routes, which are global); a cluster's overrides, and an override's own channel, by `operator` on
that cluster's labels; the collection interval and retentions by `admin` with scope all. Each change is in the
activity log. No role or `internal/authz` change, and no change to the dispatcher or the Slack sink: queue
alerts are ordinary outbox events.

### Residual risks

- **Anyone who can reach port 8222 can read it.** The monitoring port has no authentication. Olympos does
  not add exposure, but it does not remove the existing one either. `docs/install.md` (Q1) recommends a
  NetworkPolicy that allows the agent's namespace to 8222 only.
- **A compromised agent** can read every pod it can reach, NATS monitoring ports included, as it already
  could. The allowlist protects against a compromised or confused **server**: it cannot make the agent
  read another port, another path or another pod.
- **Subject names, client names and stream names** may carry meaning (a customer's name in a subject, for
  example). Olympos shows and stores them, as it shows namespaces and workload names. Message contents
  are never read.
- **A monitoring answer is trusted for its numbers.** A NATS server that lies about its state makes the
  Queues pages and alerts wrong, not Olympos unsafe: the parser keeps only its own list of fields, and the
  limits and bounds above (not the 8 MiB cap alone) bound what one collection costs, from the answers read to
  the row stored. A pod that answers up to them costs that much every collection: about 160 MiB of the
  server's memory while it runs and a 32 MiB row rewritten each time (its TOAST and WAL every interval),
  and within the limits it can still fill the database with samples of objects it invents, up to
  `maxStreams` + `maxConsumers` rows per collection. The limits and the 32 MiB bound cut only the hostile
  cluster's own snapshot. The server's 256 MiB are shared: hostile collections that stall can hold up to 176 MiB
  of them for the 90 s a collection may run, and another cluster collected meanwhile is then held to its 16 MiB,
  so a large honest cluster may be *Partly collected* for that time (its findings stay as they were); a small
  one is not affected.
- **The annotation is self-service.** Anyone who can create or annotate a Deployment or StatefulSet in any
  namespace of a connected cluster starts collection of it, and makes the agent send the cluster-wide pod
  address index, without an Olympos role; the annotation is the only opt-in (the agent keeps at most 500 such
  workloads per cluster). The limits bound what each costs, but they add up over workloads: restrict who may
  annotate with the cluster's RBAC or an admission policy where it matters.
- **While an answer is decoded** the server holds it (up to 8 MiB) and the whole decoded answer before it is
  measured and kept or dropped (a list of at most its fixed number of elements, or one stream or consumer of
  `/jsz` at a time); encoding a snapshot to store it holds about its size again. At most 2 pods per Kubernetes
  cluster are read at once and at most 8 collections run at once on a server, so these come on top of the
  256 MiB the collections hold together: measured, eight hostile collections at once grew the heap by about
  180 MiB in all; the bounds allow up to about 32 MiB more while a snapshot is encoded, one at a time (up to
  v0.9.0-rc.6, eight at once: 256 MiB).
- **Reading snapshots costs memory, up to a bound.** At most 3 requests read stored snapshots at once on a
  server; at the 32 MiB bound each grows the heap by at most about 80 MiB, measured, so about 230 MiB for the
  three (16 requests to one page at once measured about 250 MiB). The bounds together come to roughly 520 MiB of
  live heap in the worst case they allow (256 MiB held by collections, 32 MiB more while a snapshot is encoded,
  230 MiB of page reads), under the default 819 MiB `GOMEMLIMIT`; the measured cases stay far below it. The
  Go runtime lets the heap grow to about twice what is live (`GOGC=100`) unless `GOMEMLIMIT` is set, so the Helm
  chart sets it to 80 % of the memory limit: near it the runtime collects garbage harder instead of letting the
  container be killed. So the heap in use, garbage included, approaches `GOMEMLIMIT` under load even when what is
  live is far less: in the v0.9.0-rc.6 lab test it peaked at 650 MiB with about 380 MiB live (the docs said
  "under 500 MiB", which holds for what is live only). A server run without it (systemd, or
  `goMemLimitPercent: 0`) needs about twice the live heap.
- **The database's memory is bounded per server, not per cluster.** One snapshot is written at a time and at most
  3 are read at once, each by a PostgreSQL backend that holds at most about 131 MiB writing one at the bound and
  67 MiB reading it, and gives it back when its connection is closed after. The stream and consumer samples of at
  most 2 collections are written at once (`MaxSampleWrites`). With 8 collections at the bound ending together and
  3 page reads, PostgreSQL's own memory peaked at about 360 MiB, within the bundled PostgreSQL's 1 GiB with its
  shared buffers; the backends of the 8 writes held at most 200 MiB together, which
  `TestDatabaseMemoryOfConcurrentWrites` bounds. v0.9.1 wrote every collection's samples at once, and
  PostgreSQL's memory reached about 510 MiB ([#282](https://github.com/Warewave-Technology/olympos/issues/282)). Each replica of the server that collects or serves pages
  adds as much (`experimental.multiReplica`), and an external database must be sized for it. The cost of many readers moves to waiting: a viewer who opens many pages of a hostile cluster at once,
  or many viewers at once, make the others wait for a slot, and a request that waits more than 5 s gets 503
  with `Retry-After`, which the web UI shows as *busy* while it tries again. Every reader needs `read` on the
  cluster.
- **A pod's IP comes from its status** in the agent's cache. The agent refuses a pod that is not running and
  one whose IP another live pod holds, but a cache that is behind by a moment can still name an IP that changed
  hands within it; the reads are allowlisted `GET`s either way. Addresses outside loopback, link-local,
  unspecified and multicast (a ULA, a cloud's other metadata address) are not refused and are reachable only by
  whoever can write a pod's status.
- **Monitor tunnels cost the agent's tunnel budget:** 2 of its 16, held up to the tunnel's idle timeout of 5 min
  by a server that keeps them open. A closed monitor tunnel is counted by the gateway until the agent's end of it
  has gone (the collector retries a refusal for a few seconds): a delay, not a leak.
- **A pod that accepts and never answers** holds a tunnel until its request times out. The server reads a pod
  whose last first read did so on a lane of its Kubernetes cluster: those pods hold at most one of its two
  tunnels at once, have 5 s for their first answer instead of 12 s, and wait at most 10 s for the lane before
  they are left unread that time. So one such workload, or many, cannot keep the other NATS workloads of the
  Kubernetes cluster from being read ([#285](https://github.com/Warewave-Technology/olympos/issues/285)). This
  orders the server's own reads only: what the agent allows and counts is unchanged.
- **A pod that invents names** writes up to the limits every collection, names included: a pod that answers new
  stream and consumer names each time adds that many name rows, kept until the hourly retention forgets them.

## Clouds: the outbound Azure identity (v0.10)

Clouds (SPEC §22, [design](design/clouds-azure.md), [#204](https://github.com/Warewave-Technology/olympos/issues/204))
shows Azure subscriptions: their inventory, posture and cost. It adds the first **outbound identity** that
Olympos uses to read a customer's cloud on its own initiative, and the first data source outside the
clusters. This section is the contract that milestones C1 to C3 implement and the release's security review
checks.

**What Olympos never does.** It never writes to Azure: no `PUT`, `PATCH` or `DELETE`, no `POST` but three
read endpoints, and no action. It never calls a `list*` action (`listKeys`, `listSecrets`,
`listCredentials`, `listConnectionStrings`, `listAdminCredentials`, …), even where the identity's roles
would allow it, so keys, secrets and connection strings are never read and cannot be stored, shown or
sent. It never uses Microsoft Graph and never needs admin consent. It never uses the server's own identity
(owner decision 1): the identity that holds the Key Vault roles and the Graph app role
([azure.md](azure.md)) cannot read a subscription through Clouds, and the Clouds identity is not used for
anything else.

### The identity

- **Kinds:** a user-assigned managed identity (by client ID), a service principal with a certificate, or
  workload identity federation (a projected service account token). A client secret cannot be entered: no
  field, no API property and no configuration key takes one. A system-assigned managed identity is not
  offered: on a host that runs the server it is the server's own.
- **Not the server's:** a client ID equal to `keyVault.managedIdentityClientID`, to `AZURE_CLIENT_ID` in the
  server's environment, or to `entra.clientID` (the sign-in app) is refused with 422 for every kind.
- **The certificate:** the PEM (the certificate and its unencrypted RSA private key; Entra accepts only RSA) is write-only. It is sealed with
  the envelope like the internal CA key (AAD `cloud_connections:<id>:certificate`), opened in memory to build
  the credential, and never returned, logged or written to the activity log; the API shows its SHA-1
  thumbprint (as Entra shows it) and its expiry. Replacing it needs the whole PEM again.
- **The token file:** workload identity federation reads a service account token from a path the admin
  sets. The path must be absolute, under `/var/run/secrets/` (where Kubernetes projects tokens), with no
  `..`; the file is read at each token request, must be at most 16 KiB and look like a JWT (three base64url
  parts), and its content is never logged, stored or put in an error. This keeps the setting from turning
  into a way to send another file on the server to the token endpoint.
- **Scope of the token:** azidentity is asked for `https://management.azure.com/.default` only. The token
  lives in azidentity's in-memory cache and is never stored. Its `oid` claim (the identity's object ID) is
  stored and shown; nothing else of the token is kept.
- **Token requests** go through azidentity, whose HTTP client has its own allowlist: HTTPS to
  `login.microsoftonline.com` (token, instance discovery and OpenID configuration), and for a managed
  identity the endpoint the host gives (`http://169.254.169.254/metadata/identity/oauth2/token`, or
  `IDENTITY_ENDPOINT` on App Service and Container Apps). Any other host is refused.

### The ARM client and the allowlist

Every call to Azure goes through one client, `internal/clouds/azure/arm`: an azcore pipeline whose
transport checks each request against the list below **before** it is sent, and refuses anything else with
an error that names the call. The transport is an `http.Transport` used as a round tripper, so a redirect
is never followed (the client's retries go through the same check). No other file in `internal/clouds`
builds an `http.Client`, an `http.Transport` or a dialer, and none uses `http.DefaultClient` or
`http.Get`; a source check fails the build otherwise (`TestNoOtherHTTPClient`).

The check, in order:

1. **Scheme and host:** `https`, host `management.azure.com`, no port other than 443, no user info, no
   fragment. Sovereign clouds are not supported in v0.10.
2. **Path shape:** no percent-encoding (the raw path equals the decoded one), no empty, `.` or `..`
   segment, no trailing slash, at most 32 segments.
3. **No `list`:** a segment that starts with `list`, in any case, is refused whatever the method, even if a
   row below would match.
4. **Method and path:** one of the rows below, matched without case (ARM paths are case-insensitive).
   `{guid}` is a GUID, `{name}` an ARM name (`[A-Za-z0-9._()-]{1,90}`, not `.` or `..`), `{location}`
   lower-case letters and digits.
5. **Query:** `api-version` is required and must be the row's; other parameters only as the row lists them,
   each at most once, with the shape given. Nothing else, and no repeated key.
6. **Body:** none on `GET`. A `POST` body is built by Olympos (a query it wrote) and is at most 64 KiB.

| Method | Path | `api-version` | Other query | Since | What it reads |
|---|---|---|---|---|---|
| `GET` | `/tenants` | `2022-12-01` | `$skiptoken` | C1 | The tenant's default domain and display name, when Azure returns them (its answer to a service principal may have neither), to name the tenant in *Settings › Clouds* |
| `GET` | `/subscriptions` | `2022-12-01` | `$skiptoken` | C1 | The subscriptions the identity can read, their state and tags |
| `GET` | `/subscriptions/{guid}/providers/Microsoft.Authorization/roleAssignments` | `2022-04-01` | `$filter` = `assignedTo('{guid}')` with the identity's own object ID; `$skiptoken` | C1 | The identity's own role assignments at, above and below the subscription |
| `GET` | `[/subscriptions/{guid} \| /providers/Microsoft.Management/managementGroups/{name}]/providers/Microsoft.Authorization/roleDefinitions/{guid}` | `2022-04-01` | — | C1 | The definition of a role assigned to the identity |
| `GET` | `/subscriptions/{guid}/providers/Microsoft.ContainerService/locations/{location}/kubernetesVersions` | `2024-02-01` | — | C1 | Supported AKS versions, for end of support |
| `POST` | `/providers/Microsoft.ResourceGraph/resources` | `2021-03-01` | — | C1 | Resource Graph queries (inventory in C1; posture, Defender, Policy, Advisor, `resourcechanges` in C2) |
| `GET` | `/subscriptions/{guid}/providers/Microsoft.Security/pricings` | `2024-01-01` | — | C2 | Defender plans on or off |
| `GET` | `/subscriptions/{guid}/providers/Microsoft.Insights/eventtypes/management/values` | `2015-04-01` | `$filter`: exactly `eventTimestamp ge '<UTC time>' and eventTimestamp le '<UTC time>'`; `$skiptoken` | C2 | The Activity Log, for risky changes |
| `POST` | `/subscriptions/{guid}/providers/Microsoft.CostManagement/query` | `2025-03-01` | `$skiptoken` (a next page: the same query posted to its `nextLink`) | C3 | Actual and amortized cost |
| `POST` | `/subscriptions/{guid}/providers/Microsoft.CostManagement/forecast` | `2025-03-01` | — | C3 | The month's forecast |
| `GET` | `/subscriptions/{guid}/providers/Microsoft.Consumption/budgets` | `2024-08-01` | `$skiptoken` | C3 | Azure budgets |

A row marked *planned* is not in the code until its milestone, which fixes its `api-version` here. The
Activity Log's `$filter` takes no other clause (no `resourceGroupName`, `resourceUri`, `caller` or
`correlationId`) and is read without `$select`; its times are UTC with a `Z`.

**What the C2 queries read.** Every Resource Graph query is written by Olympos and projects, per resource
type, a positive list of properties in the query itself (`pack(...)`), so the answer holds nothing else:
the network access, TLS, shared key, soft delete, purge protection and RBAC settings of storage accounts and
Key Vaults; the rules of NSGs (addresses, ports, direction, access); which VM a network interface is attached
to and whether it has a public IP (by ID); the state of disks, public IPs, snapshots and VMs; the public
access, backup and high availability settings of PostgreSQL flexible servers and SQL servers;
`authorizationresources` role assignments (principal ID and type, role, scope) and custom roles (name and
permissions); Defender's unhealthy assessments (key, resource ID, title, severity, the policy it comes from,
remediation text) and secure score; Policy's non-compliant states (resource, definition, assignment name);
Advisor's security recommendations (resource, type, problem, solution, impact); and `resourcechanges` that
set `publicNetworkAccess`, `allowBlobPublicAccess` or a firewall's default action to open (change ID, time,
resource, `changedBy`, the new values). The Activity Log answer carries more (claims, the HTTP request with
the caller's IP address, the response body); the reader decodes only the event ID, time, operation, status,
caller, resource ID and type, and drops the rest (a test serves canary values in those fields).

**What the C3 reads return.** Cost Management queries are written by Olympos: the daily cost by service and
resource group (actual and amortized), the month's cost by resource ID, and the daily forecast of the rest of
the month, all at subscription scope and never for today. Budgets are read for their name, category, amount,
time grain, period and current spend; their notifications, which hold contact e-mail addresses, groups and
roles, are never decoded (a test serves a canary address there). The queries and the forecast are `POST`s
because Cost Management takes its query in the body; they read and change nothing.
`$skiptoken` is opaque, at most 4,096 characters, printable ASCII. ARM's `nextLink` is an absolute URL
and goes through the same check; a `nextLink` to another host or path is refused. Resource Graph paging
uses `$skipToken` in the body, not in the query.

**Why a positive list of paths, not all `GET`s.** A `GET` in ARM can return more than metadata: some older
API versions return credentials on `GET` (AKS `accessProfiles`), and `Microsoft.Web`'s configuration and
`Microsoft.Automation`'s variables hold values. The identity's roles should prevent these reads, but the
contract must not depend on the roles: Olympos asks only what it shows.

**Limits:** each try of a call has 60 s; a body over 16 MiB fails and is never used in part. A `408`, `429`,
`500`, `502`, `503` or `504` answer, or a transport error, is tried again at most 3 times, in one place (the
client's loop; azcore's retry policy is off), after the longest wait the answer asks for: `Retry-After`,
`retry-after-ms`, `x-ms-retry-after-ms` or any `x-ms-ratelimit-…-retry-after`. Cost Management throttles with
`x-ms-ratelimit-microsoft.costmanagement-clienttype-retry-after` and `…-entity-retry-after` only, in seconds
(10 to 53 in the v0.10.0-rc.1 lab test). A wait over 90 s, or past the run's deadline, is not started: the
call fails at once, and the run keeps what it stored and continues next time (the cost backfill resumes from
the oldest month it stored). Resource Graph's `x-ms-user-quota-remaining: 0` waits for
`x-ms-user-quota-resets-after`. A subscription's inventory run
reads at most `clouds.maxResources` resources (50,000 by default, up to 200,000) and has 10 minutes; at most
4 subscriptions are read at once. Each Resource Graph page (1,000 rows) is decoded into a positive list of
fields and written before the next is read, so memory is bounded by a page, not by the subscription. A
risky-changes run reads at most 20,000 Activity Log events a pass and 5 passes, and 20,000 resource changes.
A run that stops there is `partial`, says which interval it did not read, and moves its window
(`changes_until`) only as far as it read every event from the window's start, never past an unread one:
whoever floods the Activity Log with writes delays the risky changes behind them but cannot hide them from
the next runs, unless the flood lasts the 7 days a window reaches back (`TestReadActivity`,
`TestRiskyChangesCut`).

**Tests:** a table of allowed and refused calls for every rule above (methods, hosts, ports, user info,
encodings, dotted and empty segments, `list` in every case and position, every row with a wrong
`api-version`, a missing, extra or repeated parameter, a `$filter` naming another object ID, a body on
`GET`, a redirect); every collector runs against a recording transport that serves recorded responses and
fails the test on any call outside the allowlist; `TestNoOtherHTTPClient` reads the package's sources.

### The read-only guarantee

Olympos cannot write to Azure because the only code path to Azure refuses every request but the listed
reads, whatever roles the identity holds. Least privilege is the second line: the install guide
([clouds.md](clouds.md), from C1) assigns `Reader`, `Security Reader` and `Cost Management Reader` only, by
az CLI or Bicep. The **self-check** watches the second line: at connect, on *Check again* and every 24 h,
Olympos reads its own role assignments (the `roleAssignments` row) and their definitions. A role is
**write-capable** when it is not one of the three roles above (matched by their built-in definition IDs)
and any of its `actions` or `dataActions` that its `notActions` or `notDataActions` do not remove is not a
read: `*`, a provider wildcard (`Microsoft.Support/*`), `*/write`, `*/delete` or `*/action`. The three
roles are exempt by ID because their non-read actions do not change resources: `Cost Management Reader`
holds `Microsoft.Support/*` (support tickets), `Security Reader` a few IoT download actions. A
write-capable role shows a banner on every Clouds page and in *Settings › Clouds*, naming the role, its
scope and its first non-read actions; sends `cloud.self_write_access` at most once a day per connection;
and opens a high cloud finding (`azure.clouds.identity_can_write`, C2) on each monitored subscription it
covers. Collection goes on: the banner says the identity is wider than it
needs to be, not that Olympos used it.

### What is stored, and what never is

| Stored | Where | Shown to |
|---|---|---|
| Tenant ID, default domain and display name, identity kind, client ID, object ID, token file path, certificate thumbprint and expiry | `cloud_connections` | Admins (*Settings › Clouds*) |
| The certificate PEM | `cloud_connections`, sealed with the envelope | Never shown; opened in memory to build the credential |
| Subscription ID, name, state, tags, monitored flag, roles held, write-capable roles found, last runs | `cloud_subscriptions` | Readers of the subscription; the roles and write-capable roles to admins |
| Resources: ID, type, name, resource group, location, kind, SKU name, tags; for AKS the positive list of SPEC §22.5 | `cloud_resources`, 90 days after deletion | Readers of the subscription |
| Inventory runs: counts by type, added, changed, removed, errors | `cloud_inventory_runs`, 90 days | Readers of the subscription |
| Cloud findings (C2): resource ID, type and name, rule, severity, title, remediation, source labels, exposed, first and last seen, resolved; an acceptance's reason, end date, who and when | `cloud_findings`; a resolved finding is deleted 90 days after it was resolved once its resource is gone | Readers of the subscription; accepting needs `security-admin` on it |
| Secure score, Defender plans, each posture source's state and error | `cloud_subscriptions` | Readers of the subscription |
| Risky changes (C2): time, kind, operation, resource, the caller as Azure records it (an e-mail address or an app ID), the new values of a public access change | `cloud_changes`, 90 days | Readers of the subscription; the caller is in the UI and the API only |
| Cost (C3): the daily cost per service and resource group, actual and amortized | `metrics_daily` (`cloud.cost.*`, `cluster_id` NULL), 25 months | Readers of the subscription; reports whose scope covers it (C4) |
| Each resource's cost of the month and the month before; the forecast of the month; the Azure budget used (name, amount, current spend); the cost run's state | `cloud_resource_costs`, `cloud_subscriptions` | Readers of the subscription |
| The Olympos budget and the cost alert rules | `cloud_budgets`, `cloud_cost_alert_rules` | Readers of the subscription; set by `operator` on it |

Never stored: the token, a key, secret, connection string or credential of any resource (never read),
names of users, groups or service principals (no Graph; the RBAC findings name a service principal by
its object ID), resource properties outside the positive list, the Activity Log's claims, HTTP request and
response body, and Resource Graph answers as they came. **Tags** are stored and shown as Azure returns them: they are what
any `Reader` of the subscription sees, but they are user content, so they are rendered as text, never as
HTML or a link, and they are not put in event messages. Events name the subscription, the resource and the
link to the screen, never a tag, a caller's address or a value read from a resource's properties.

### Who can read it

- A subscription carries the labels `{olympos.io/subscription: <id>, env: <env tag>}`, and a grant's scope
  is matched against them as against a cluster's (SPEC §22.8). Keys under `olympos.io/` are reserved on
  clusters, so no cluster can carry `olympos.io/subscription` and a grant scoped to a subscription covers no
  cluster; a scope of other cluster labels covers no subscription. An untagged subscription counts as
  production but carries no `env` label, as an unlabelled cluster does today: a scope `env!=prod` covers it.
  `internal/authz.SubscriptionLabels` builds these labels; `Scope` is unchanged.
- **The `env` label is the tag's value written one way.** The tag's name is matched without case (Azure
  keeps one tag per name, without case), and its value is trimmed and lower-cased, with the values the
  environment badge treats alike written as one: `production` as `prod`, `stg` as `staging`
  (`environment.Value`, which `environment.Classify` uses too). So `Env: Prod`, `env: " prod "` and
  `ENV: PRODUCTION` all give `env=prod`: an `env=prod` grant covers the subscription and an `env!=prod` grant
  does not, as its *Production* badge says. A blank value is no tag. The API's scope checks, the posture
  rules' production flag and a report's scope all use these labels, so they cannot disagree
  (`TestSubscriptionEnvLabel`, `TestCloudSnapshotOutOfScope`).
- **Whoever may tag the subscription in Azure decides which `env` grants cover it.** A cluster's labels are
  set in Olympos by its admins; a subscription's `env` tag is set in Azure by anyone with `Owner`,
  `Contributor` or `Tag Contributor` on it, who needs no Olympos role, and Olympos cannot correct it.
  Retagging a production subscription `env: dev` moves it out of `env=prod` grants and into `env!=prod` ones
  at the next connection check, which reads the tags (daily, or **Check again**). Where that matters, scope
  grants and reports with `olympos.io/subscription=<id>`, which no tag changes.
- Every Clouds route needs `read` on some scope, and each handler checks the subscription's; outside the
  caller's scope is 404. The connection, the subscriptions' monitored flags and the intervals need `admin`
  with scope all.
- **Accepting a cloud finding** (C2) needs `PermCloudFindingAccept` on the subscription, which
  `security-admin` and `admin` hold (owner decision 2), never a guest. An acceptance has a reason and an end
  date at most 365 days ahead; while it lasts the finding counts in no total and sends no event; it ends by
  itself, and when the finding resolves (a finding that comes back is new, and no earlier acceptance covers
  it: `TestAcceptanceEndsWhenResolved`). Accepting and removing an acceptance are in the activity log, and so
  is the end of one when its finding resolves (`cloud.finding.acceptance_removed`, by the system).
- **The Olympos budget and the cost alert rules** (C3) need `operator` on the subscription, as the design's
  *Roles* says; both are in the activity log. They change what Olympos alerts on, never Azure.
- **Reports** (C4): a scheduled report's scope covers a subscription when its selector matches the
  subscription's labels, as for a grant; containment for `report-admin` is unchanged (`Scope.Within`), so a
  `report-admin` scoped `team=payments` makes reports that cover no subscription (`TestCloudSnapshotFromRawTables`).
  Only the executive summary and the *Cloud cost & posture* type read Clouds. `internal/reports/cloud.go` reads,
  for the subscriptions in scope only: from `cloud_subscriptions` the name, tags (only to derive the environment
  label; no tag reaches a report), cost currency and day, secure score and the count of Defender plans on; the
  month's forecast and budget amount (`clouds.LoadCostSummary`; an Azure budget's name is not output); sums of
  `cloud.cost.actual` in `metrics_daily` per subscription, period and service; from `cloud_findings` the resource
  name and type, rule ID, severity, exposed flag, state and dates (never the title or remediation text, which
  come from Azure); `cloud_resource_costs` of idle resources; and the number of `cloud_changes` (never the caller,
  operation or resource). The generic metrics load skips `cloud.*` rows, so a report's memory does not grow with
  the cost history. Canary tests put values in every field that must not reach a report (tags, finding titles,
  remediation, acceptance reasons, callers, change details, resource properties), in out-of-scope, unmonitored
  and gone subscriptions, and check the snapshot and the HTML (`TestSnapshotFromRawTables`,
  `TestCloudSnapshotOutOfScope`).

### Residual risks

- **A compromised server holds the Clouds token.** Whoever runs code in the server process can use the
  token for anything the identity's roles allow, past the allowlist. With the three read roles that is
  reading ARM metadata of the monitored subscriptions (and, through `Reader`, other `*/read` paths such as
  resource properties Olympos does not ask for), not keys or secrets. A write-capable role widens this,
  which is why the self-check exists. The certificate in the database is as safe as the envelope's KEK.
- **Groups and deny assignments.** The self-check reads what `assignedTo` returns, which includes the
  identity's group memberships per Microsoft's API; it does not evaluate deny assignments, so it may report
  a write action that a deny assignment blocks (a false alarm, never a miss).
- **Tags are user content** shown to readers of a subscription; they can name people or systems. They are
  what Azure shows any `Reader`.
- **Resource Graph freshness:** ARG can lag ARM by minutes; the inventory may show a resource briefly after
  it was deleted.
- **Callers are personal data.** A risky change shows who made it as the Activity Log records it, often an
  e-mail address, to readers of the subscription, as Azure shows it to any `Reader`. It is kept 90 days and
  never sent in an event (Slack or e-mail messages name the resource and the change only).
- **An accepted finding is silenced.** A `security-admin` can hide a real exposure for up to a year; the
  activity log records who did it and why, and the Security tab lists accepted findings with their reason.
  The acceptance covers that finding only while it is open: once it resolves, a return is not silenced.

## Metrics: the Prometheus tunnel and display tokens (v0.11)

Metrics (SPEC §23, [design](design/metrics-prometheus.md), [#287](https://github.com/Warewave-Technology/olympos/issues/287))
shows built-in dashboards, Explore, a war room and paired screens, read from **each cluster's own Prometheus**
through its agent. It adds two things this model did not have: a **third filtered agent tunnel**, after the
API proxy and the Queues monitor, and the first **principal that is not a person**: a display, a screen on a
wall that reads a playlist without anyone signed in. This section says what v0.11 does: milestones M1 (the
tunnel, the guard) to M6 (displays) built it, and the v0.11 security review checked it against the code; its
findings are fixed as described below.

**What Olympos never does.** It never writes to Prometheus: no admin API (delete series, snapshot, clean
tombstones), no remote write, no OTLP, no reload or quit. It never installs, configures or scrapes anything:
no Prometheus, exporter, `ServiceMonitor` or rule. It never stores metrics: every number on a page is read
from the cluster's Prometheus when the page asks, kept at most 15 s in a memory cache, and the only rows
Metrics writes are what was discovered (and how many instances a report left out), an admin's or the pinned
automatic choice, the daily list of metric names found, displays, their pairing codes (hashed, with the
screen's address, deleted an hour after they were asked for, whatever became of the display since; a code and its
claim are cleared once used), and the activity log. It holds **no Prometheus credential**: the agent speaks plain HTTP inside the cluster
without a token or a client certificate, so a Prometheus that needs one is not supported in v1 and is never
read. It never routes Prometheus alerts: they are shown, and Alertmanager keeps sending them.

**Metrics are treated as not sensitive, by owner decision.** Metric names, label values and sample values
are shown to `viewer` and up within their cluster scope, and Explore lets `operator` and up (by default) run
any read-only PromQL against a cluster in their scope. Labels can carry more than an install expects (a user
name, an e-mail address, a URL with a query string, a customer's name in a namespace). An install whose
metrics may carry sensitive labels sets `metrics.exploreRole: admin`; dashboards then still show what their
fixed queries select, which is aggregates by namespace, workload, pod, node and instance.

### The tunnel: `OpenPrometheus`

- **What the server sends:** `OpenPrometheus{tunnel_id, instance_id, max_response_bytes}`. `instance_id`
  names an instance that the agent itself discovered (SPEC §23.2): a `monitoring.coreos.com/v1`
  `Prometheus`, or a Service annotated `olympos.io/prometheus: "true"`. The server never sends a host, an
  address, a port or a path prefix. It opens the tunnel only to the instance an admin chose for the
  cluster, or the automatic one; an instance found only through the annotation is **never chosen
  automatically**, because anyone allowed to annotate a Service in the cluster could otherwise point the
  dashboards at a server of their own that answers what they want. **A `Prometheus` object is the same kind
  of input:** anyone allowed to create one in some namespace (a team that runs its own, or namespace admins
  where the operator's roles are aggregated into `admin` and `edit`) chooses its name, namespace and labels.
  So the automatic choice is made **once and pinned**: when a cluster first has exactly one `Prometheus`
  object, Olympos stores that instance as the cluster's choice (`metrics_cluster_settings.automatic`, no
  `chosen_by`) and keeps it. An instance that appears later is never used without an admin (*Settings ›
  Clusters & agents* counts it), and a pinned instance that disappears leaves the cluster without Metrics
  (*chosen_gone*) instead of moving to another. Nor can annotated Services push the cluster's Prometheus out
  of the agent's report: it lists every `Prometheus` object first, then at most 3 annotated Services per
  namespace and 50 in all, and says how many it left out (shown in Settings); the server never drops the
  instance in use from a report that is full where that instance would be, and one that has room for it but does
  not name it means that it is gone. With several at first sight nothing is chosen until an admin chooses, also
  when only one of them is left later (`prometheus_reports.several`). Labels on the object, kube-prometheus-stack's included, never decide, not even the first time,
  because whoever creates the object sets them. Every change of the instance in use, an admin's or Olympos's
  (the pin, the pinned or chosen instance gone or back), writes the activity row `metrics.instance.chosen`;
  no event goes out for it.
- **What the agent checks before it dials:** the instance is in its own discovered set (the server also
  recomputes the ID and drops a mismatch); the endpoint is a ready address of that instance's pods (the
  operator's `operator.prometheus.io/name` or `prometheus` label, or the annotated Service's endpoints),
  not on the host network, and not loopback, link-local, unspecified or multicast; the port is the
  instance's own (the operator's `web` port, or `olympos.io/prometheus-port`). An instance with TLS is
  refused. Anything else ends in `TunnelRejected` and nothing is dialled. The checks run again on every
  request, and the HTTP client checks the address once more when it connects, as the queue monitor does.
- **How it reads:** the tunnel carries **cleartext HTTP/2 with prior knowledge** (no `Upgrade`): the agent
  serves at most **8 concurrent streams** per tunnel, with HTTP/2's frame, header-list and window sizes
  bounded, so one stalled query holds one stream, never the tunnel. The server is the only client of
  this server, through the mTLS gRPC stream. For each allowed request the agent sends a new request to
  `http://<pod IP>:<port><routePrefix><path>` with a client of its own: no proxy, no TLS, an IP literal
  only, no redirect followed, no header or cookie of the caller's, and a query or form body **rebuilt from
  the checked values**, never copied. The agent keeps at most 2 Prometheus tunnels open; the gateway
  reserves them apart from the queue monitor's 2 (each kind has its own count, never the other's slots),
  both within the agent's limit of 16 concurrent tunnels.
- **Size and time:** `timeout` is at most **30 s**, each request has **35 s** (3 s to connect). The server asks
  for `max_response_bytes` = its own cap (`metrics.maxResponseBytes`) plus **64 KiB**, so that its decoder meets
  the cap first and refuses the answer with its reason (422 `bytes`). The agent never passes on more than it was
  asked for, and never more than **64 MiB** whatever the server asks: when Prometheus gives a length over it, the
  agent answers 413 marked `refused`, which the server reports as the same bytes refusal; otherwise it **resets
  the stream** at the first byte past it, and the server shows nothing of it. A refused, reset or undecodable
  answer ends that query's stream only: the server drops the cluster's HTTP/2 connection only when the
  connection itself has failed (or the cluster's instance has changed), so the other queries in flight on the
  cluster go on; one that finds all its streams taken waits at most 2 s for one.
  The answer's status and body go back as data, with `X-Content-Type-Options: nosniff` and a `Content-Type`
  of `application/json`, or `text/plain` when Prometheus's is not JSON, and no other header of Prometheus's.
  Prometheus's status is passed on as it is, a 3xx included, without its `Location`; the server shows nothing
  of an answer that is not a JSON status of Prometheus's API. An answer the agent makes itself, a refusal (403) or a failure (502, 504), carries
  `X-Olympos-Prometheus: refused` or `failed`, so it is never mistaken for Prometheus's.

### The allowlist

A **positive list**, checked by the agent on every request after decoding, like the queue monitor's.

- **Method:** `GET`, or `POST` with `Content-Type: application/x-www-form-urlencoded` (an optional
  `charset=utf-8`), a body of at most **64 KiB** and no query string in the URL; Prometheus accepts both for
  its read APIs, and a long query fits only in a body. `HEAD`, `PUT`, `DELETE`, `CONNECT` and every other
  method are refused, and so are the method-override headers `X-HTTP-Method-Override`, `X-HTTP-Method` and
  `X-Method-Override` (whatever their value) and a parameter `_method`.
- **Path:** exactly one of the table's, compared byte for byte (no case folding). Refused: any other path,
  including `/api/v1/admin/*`, `/federate`, `/api/v1/read`, `/api/v1/write`, `/api/v1/otlp/*`, `/-/reload`,
  `/-/quit`, `/api/v1/targets` (large; dashboards use `up`), `/api/v1/status/config` and
  `/api/v1/status/flags` (the configuration can hold credentials: remote-write passwords, scrape
  `authorization` and `basic_auth`, `bearer_token`), `/api/v1/status/tsdb`, `/api/v1/targets/metadata`,
  `/api/v1/metadata`, `/graph`, `/metrics` and `/-/healthy`; a trailing slash; `..`, `.`, `//`, `;`,
  `%`-encoding, a fragment, or a byte outside printable ASCII.
- **Parameters:** only those below, each at most once except `match[]` (at most **20**), each decoded once
  and of the shape given. An unknown, repeated or malformed one refuses the whole request.

  | Path | Parameters |
  |---|---|
  | `/api/v1/query` | `query` (required), `time`, `timeout` |
  | `/api/v1/query_range` | `query`, `start`, `end`, `step` (all required), `timeout` |
  | `/api/v1/series` | `match[]` (1–20, required), `start`, `end`, `limit` |
  | `/api/v1/labels` | `match[]` (0–20), `start`, `end`, `limit` |
  | `/api/v1/label/<name>/values` | `match[]` (0–20), `start`, `end`, `limit`; `<name>` matches `[a-zA-Z_][a-zA-Z0-9_]*` |
  | `/api/v1/rules` | `type` (`alert` or `record`) |
  | `/api/v1/alerts` | none |
  | `/api/v1/status/buildinfo`, `/api/v1/status/runtimeinfo` | none |

  `query` is UTF-8 text of at most 16 KiB without NUL; `match[]` a series selector of at most 4 KiB without
  NUL; times are RFC 3339 or a decimal Unix time (at most 20 characters); `step` and `timeout` a Prometheus
  duration (`[0-9]+(ms|s|m|h|d|w|y)`, at most 6 digits) or decimal seconds, `timeout` at most 30 s and
  `step` at least 1 s; `limit` a decimal of at most 7 digits; `type` one of its two values.
- **Tests (M1):** allowlist tables for every path and parameter (`internal/agent/prometheus_test.go`, which
  also checks this table against the code); every refused path above in plain, encoded, doubled-slash,
  dotted, upper-case and method-override variants, by `GET` and `POST`; `FuzzPrometheusTunnel` over request
  lines, encodings, methods, headers, bodies and parameters, checking what reaches the fake Prometheus
  against this table written out in the test, not against the code's own list; and
  `TestPrometheusTunnelResolve`: whatever instance the server names, only one the agent discovered resolves,
  never an address on the host network or a loopback one.

**What the agent keeps in memory for this.** The `Prometheus` informer's transform keeps the name,
namespace, UID, resource version and five labels (`app`, `release`, `app.kubernetes.io/name`,
`app.kubernetes.io/instance` and `app.kubernetes.io/part-of`), and of the spec `routePrefix`, the path of `externalUrl`, version, retention,
`portName`, `listenLocal` and whether `web.tlsConfig` is set (SPEC §23.2): no spec of remote write, scrape
secrets, alerting or storage. The RBAC rule is `list` and `watch` on `prometheuses`
only, never `get`, and nothing else of the operator's API group (golden files of `deploy/helm`).

### The guard: a query cannot take the server or another cluster down

A query is user input that a cluster's Prometheus executes, and its answer is untrusted input that the
server decodes. `internal/promread` bounds both.

- **Before sending:** the range (7 days), the points per series (the step), the query's length (16 KiB),
  the role and, for Explore, the rate (30 a minute per person), and four rules of its PromQL:
  every selector names a metric (a metric name, `__name__="…"`, or a `__name__=~` that leaves out at least one of
  five common names: a hint for the usual mistake, not a bound. Olympos compiles only a regex of at most 256 bytes
  of ASCII without `{` or `\`, since a compiled one can take a hundred MiB of the server or seconds of its CPU, and
  takes any other to name some); the check itself takes a few MiB and milliseconds at most for a query of 16 KiB.
  A subquery has at most 11,000 steps
  (`metrics.exploreMaxPoints`); `label_replace` and `label_join` grow no label past 4 KiB, taking the labels they read
  to be 128 bytes; and the query makes Prometheus hold at most 2,000,000 samples (`metrics.exploreMaxSamples`). For the
  last, the reader asks Prometheus for the `count()` of the query's selectors, each as often as it is written and with
  its `offset` and `@`, at up to five moments of its range, one instant query after another, and multiplies the largest
  by the steps, a subquery's at its own resolution over the whole range (`internal/promread/estimate.go`). A count that
  fails refuses the query, and so does an `offset` or `@` it cannot follow (after a subquery, or not a plain value). A
  cluster runs one count at a time. Explore's step, when the person gives none, aims at the dashboards' 1,100 points
  and is raised, to at least 60 points, until the query fits. A cluster's running Explore queries share the same
  2,000,000; the counts are not in it. **These rules are a guard against accidents, not a security boundary**: they
  read the query's text, and three release candidates each showed a spelling they did not know. The estimate does not
  count the samples a range selector reads for each step of a range query; an instant query's it does, 16 as one, as
  they stay compressed. One person's query may take all of a cluster's 2,000,000, and counts run one at a time, so
  one person can keep the others' Explore on that cluster *busy* (503 after 2 s), never its dashboards. The range bounds the request's `start`,
  `end` and `step`, not the data a query reaches: range selectors (`up[365d]`), `offset` and subqueries read whatever
  Prometheus holds, bounded by Prometheus's own `--query.max-samples`, memory limit and `timeout` (30 s). A dashboard's viewer never sends PromQL:
  the server builds the query from the built-in definition and places the variables' values, escaped
  (`\`, `"` and newlines), only inside quoted label matchers (`internal/dashboards/interpolate.go`; a test
  of the loader fails on any other placement); `=~` and `!~` match the values literally (regexp quoted), and a
  property test checks that no value ends its string. Links of table rows take label values URL-escaped, so a value
  never changes a link's path or adds a parameter.
- **While reading:** a streaming decoder counts series and bytes and stops at the first past the cap
  (500 or 2,000 series, 16 MiB); the answer is refused with its reason (422 `{error, refused}`), never cut
  into something that looks whole. The bytes of answers being decoded at once are at most 128 MiB
  server-wide, one cluster's at most a quarter, and `metrics.maxResponseBytes` may be at most that quarter
  (32 MiB), so one answer under the cap always fits a cluster that decodes nothing else. The budget bounds
  bytes, not memory: decoding allocates about ten times an answer while it reads (garbage at once), and a
  decoded answer is about the size of its bytes and lives on in the cache (at most 64 MiB) and the response.
  A panic while an answer is read fails that query and is logged; it does not end the server.
  There is no PromQL parser: Explore's rules come from a small lexer (`internal/promread/selector.go`) that
  knows strings, comments, identifiers, selectors, parentheses and brackets. It refuses a subquery it cannot read,
  and leaves a selector or a string it cannot read to Prometheus, which refuses a query it cannot parse. The limits
  on the answer protect the server and the agent; Explore's samples protect the cluster's Prometheus by an estimate.
  What bounds a query for certain is Prometheus itself: `--query.max-samples`, the memory limit of its pod and
  the `timeout` (30 s) every query carries, which ends before the agent's 35 s and the server's 37 s; the
  per-cluster limits bound how many run.
- **Isolation:** each cluster has its own tunnel, 8 queries in flight, at most 4 of them one principal's;
  a query waits at most 2 s for a slot, then gets 503. Three timeouts in a minute of the fixed queries
  (dashboards, the war room, displays) stop that cluster's queries for 30 s. Explore's timeouts are counted
  per person and stop only that person's Explore queries on the cluster for 30 s: a free query that times
  out says it is heavy, not that Prometheus is down, so one person cannot close a cluster for others.
  Nothing of one cluster waits behind another's: the lesson of the Queues reviews (#285).
- **The cache** keys on the cluster, the instance, the endpoint, the query, the rounded range and the step,
  and is consulted **after** the scope and role checks, so an answer cached for one person reaches another
  only when that person could have asked for it. It holds at most 64 MiB for 15 s.
- **Answers are data.** Label values and alert annotations are rendered as text, never HTML or Markdown,
  and never placed in a link but the ones a dashboard definition fixes.

### Explore: free PromQL, logged

- `metrics.exploreRole` (`operator` by default; `viewer` or `admin`) on the cluster. Every query that reaches
  the reader, a refused or failed one included, writes an activity row `metrics.explore.query`: the person, the
  cluster, the query text, the range and the duration, and then either the step, series, points and bytes of
  the answer and whether it came from the cache, or what went wrong (the refusal with its limit). The row does not
  depend on the caller: a query whose caller closed the connection, which may run on in Prometheus, has one
  (`caller_left`). It is written when the query ends or its caller leaves, so a server killed meanwhile loses it. It
  keeps at most 16 KiB of the text, with the length of a longer one (which was refused). A request
  refused before that writes no row: a malformed body or a query with a NUL byte (400, 422), below the Explore role (403), a cluster outside
  the scope (404), a malformed range (422), or the rate (429, counted only). The log is append-only and never purged (owner decision: one row per run, auto refreshes
  included; Explore auto-refreshes at most once a minute). The metric browser's reads of label names, label
  values and series (Explore role, cached, guarded) are not logged, since they run no PromQL, and have no
  per-minute rate: at most 4 at once per person, series of the last hour only, and at most 10,000 values or
  2,000 series an answer. A `series` read of `{__name__=~".+"}` still makes Prometheus walk its index. Refusals of the rate limit (429) are only
  counted, in `/metrics`, so that a script cannot fill the log faster than 30 rows a minute per person.
- Explore reads only what the allowlist allows: a query can name any metric the cluster's Prometheus holds,
  but cannot read its configuration, its targets' credentials or another cluster.

### Displays: a principal that is not a person

A display is a screen on a wall. It is paired once by an `operator`, then reads its playlist without
anyone signed in. It is **not a user, not a session and not an `authz.Subject`**: it has its own table
(`displays`), its own credential, its own middleware (`internal/server/display_auth.go`) and its own routes,
and it can do only what those routes do.

- **The token:** `olyd1_` and 32 bytes from `crypto/rand`, stored as its SHA-256 only, in the cookie
  `olympos_display` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/display`), so a browser never sends it
  to `/api/v1`. Valid **90 days** from pairing or renewal; renewed only by hand (`display.renewed`); the
  screen's cookie follows the token's expiry, set again by every `/display/api/v1/me`. A display is read,
  edited, renewed, revoked and deleted only by its **owner** (its creator, or whoever paired it last) or an
  admin: its creator, once someone else owns it, cannot. Revoked at once (`display.revoked`). A revoke by an
  admin (reason `admin`) can be undone by the owner pairing it again; only a suspension (`owner_access`) needs
  an admin. Renewal does not check the owner's `operator` again: the next request of the screen does.
- **Pairing:** the screen asks `POST /display/api/v1/pair` for a code: 6 characters from an alphabet of
  31 without look-alikes (about 8.9 × 10⁸ codes), stored hashed, single use, **10 minutes**, bound to a
  claim secret in an `HttpOnly` cookie of that screen only. An operator types the code on the display's
  page; only the screen that holds the claim cookie receives the token, on its next poll. Guessing is
  bounded: at most 100 waiting codes in all, 5 new codes per address an hour, and 5 entries a minute per
  operator (429), each in the activity log. A wrong code says only that no screen waits with it. Asking for a
  code needs no credential, so anyone with 20 addresses can hold the 100 waiting codes (see residual risks).
- **What it can read:** `GET /display/api/v1/me` (its name, playlist and the definitions of its dashboards),
  `GET /display/api/v1/screens/{i}/panels/{p}` (one panel of one playlist item) and
  `GET /display/api/v1/firing`. The dashboard, its variables, the cluster and the range come from the
  playlist item stored on the server, never from the request (a query string is refused), so a display can
  read nothing its playlist does not name: no Explore, no other dashboard or variable, no Vaults, no
  settings, no activity log, no user data.
- **Its scope:** the display's allowed clusters, a label selector that must lie within one of its owner's
  `operator` grants when it is saved (`authz.Within`; the owner is its creator, or whoever paired it last).
  A cluster outside it is never read, also when its labels change after the display was saved; a war room
  fans out only inside it, and *Firing now* is filtered by it.
- **Every request** checks that the token is known, not revoked and not expired, that the client address
  (as `listen.trustedProxyHops` reads it) is in the display's IP allowlist when it has one, and that its
  owner still holds `operator` on the display's scope. An owner who lost it suspends the display
  (`display.revoked`, reason `owner_access`) until an admin pairs it again (owner decision 3).
- **`/api/v1` refuses it:** the session middleware answers **403** to any request that carries a display
  credential (the cookie or an `olyd1_` bearer), before it reads a session, and the display middleware
  answers 401 to anything but a display token. `TestDisplayCannotReachTheAPI` walks every route of the
  router with a display credential (`chi.Walk`, as `internal/app/authz_matrix_test.go` does for roles) and
  expects 403 from each; a route added later is covered without a change to the test.
- **Visible:** pairing, renewal, revoke and *offline for more than 24 h* (once per spell) are in the
  activity log and are sent as events (`display.paired`, `display.renewed`, `display.revoked`,
  `display.offline`). The upgrade to v0.11 routes them to every channel that then received `grant.changed`;
  after that their routes are the install's own (*Settings › Notifications*), and an event with no route
  reaches no channel ([findings and events](findings-and-events.md)).
  `last_seen` (address and time) is written at most once a minute.

### Residual risks

- **A stolen display token reads its playlist** until it is revoked or expires (90 days): the dashboards it
  names, in its scope. It cannot read anything else. Mitigations: the IP allowlist, the `HttpOnly` cookie,
  the list's *last seen* address, and revoke.
- **An admin who chooses an annotation-only instance trusts whoever controls that Service** to answer
  honestly; the dashboards show what it answers. Olympos never sends it anything but the allowlisted reads.
- **The first automatic choice trusts the cluster's first `Prometheus` object.** On a cluster where someone
  creates the only `Prometheus` object before the real one is installed, Olympos pins theirs. *Settings ›
  Clusters & agents* shows the instance in use and the activity log the pin; an admin chooses another.
- **A heavy query can exhaust the cluster's Prometheus.** In the v0.11.0-rc.1 lab test one Explore query that
  read every metric (`{__name__=~".+"}`) OOM-killed a Prometheus with a 1 GiB limit, and a heavy subquery did
  again about 10 s after Olympos gave up on it: Prometheus checks its `timeout` between evaluation steps, so a
  query Olympos stopped waiting for may run on, and every reader of that cluster got 503 while Prometheus
  restarted. In v0.11.0-rc.2 another spelling (`{__name__=~"..+"}`) passed the rule that was to stop such
  selectors, and did it again. In v0.11.0-rc.3 Explore counted a query's series before it sent it, and queries
  written to get past the count (one selector 24 times, an `offset` out of an empty range, nested `label_replace`)
  still ended it. Those are closed, but **we accept that someone with Explore's role who means to exhaust a small
  Prometheus can**: Olympos has no PromQL engine, and its estimate does not see long range selectors, native
  histograms, long labels or series that come and go between the counts. What the checks are for is the query that is
  heavy by mistake. The controls against intent are Explore's role (`metrics.exploreRole`, `operator` by default;
  `admin` puts it in fewer hands), its rate and the activity log, which keeps every query with who ran it. Set
  Prometheus's own bounds too: a memory limit, and `--query.max-samples` lowered to what it holds (the default,
  50,000,000, does not protect a Prometheus of 1 GiB); it does not count the bytes of labels, so it does not stop a
  query that grows them. The harm is that cluster's metrics and Prometheus's alerting, until Prometheus has restarted:
  no data leaves the scope and no other cluster is affected. 8 queries can run per cluster at once, 4 of them one
  person's. An Explore user's timeouts stop only their own Explore queries; but heavy
  queries that slow Prometheus down can make the fixed queries time out too, and those do stop the cluster for
  30 s.
- **Metrics are not sensitive by owner decision.** An install whose labels hold personal data restricts
  Explore to admins; dashboards still show their aggregates to viewers in scope.
- **Scope follows the Prometheus that answers, not where the series come from.** A cluster whose Prometheus
  federates, remote-reads or scrapes other clusters shows their series to everyone who may read that cluster.
  Owner decision 1 says there is no central Prometheus; an install that adds one decides who may read it.
- **Whoever runs the chosen Prometheus decides what Olympos shows.** A compromised Prometheus pod can answer
  anything within the caps, and the queries it is sent reveal what people look at.
- **Pairing codes can be held without a credential.** Anyone with 20 addresses (one IPv6 /64 has plenty, and a
  client that reaches the server without its proxy chooses its `X-Forwarded-For`) can hold the 100 waiting
  codes and block every pairing for 10 minutes at a time. Nothing is exposed; codes expire and pairing works
  again. The same trust in `X-Forwarded-For` (`listen.trustedProxyHops`) is what a display's IP allowlist
  relies on.
- **A cookie named `olympos_display` locks a browser out of `/api/v1`**, whatever its value: a real display
  cookie never reaches `/api/v1` (`Path=/display`), but one set for `Path=/` on a parent domain, by a sibling
  subdomain or a script there, makes every API call of that browser 403 until it is cleared. Refusing only
  values with the `olyd1_` prefix would not help: such a cookie can carry the prefix.
- **Some per-request costs grow with history or cluster size.** Explore's history groups every
  `metrics.explore.query` row the person ever wrote (the log is never purged); Firing now's backup source reads
  every finished run of every enabled job on each refresh of a war room or display; the agent lists the
  cluster's EndpointSlices and Services on every proxied request. Bounded by the rates and slots above, not
  by a cache.

## Residual risks / accepted trade-offs

- A compromised server can *write* Vault secrets (create/patch) but still cannot read them; drift
  detection only catches writes that bypass Olympos, so the change-request trail is the control here.
- In `compressed` transfer mode the agent can observe backup data in cleartext (visible finding).
- **Fingerprints can confirm a guess.** Someone who may decide a pending change request, or who reads a
  fingerprint shared out of band while its value is current, can compare it with preflight fingerprints of
  guesses if they are a `vault-maker` on that vault: 30 values a minute after a first 50, per principal and server
  process, with activity rows on that vault's cluster, and beyond that one visible change request per guess
  ([Vault change requests](#vault-change-requests-fingerprints-and-the-reuse-check)).
- **Backups without storage immutability** can be destroyed by a compromised server through a re-tag or an
  overwrite and the lifecycle rules, though it cannot delete them ([Backups](#backups)). Immutability is the
  storage owner's choice in v0.4, and a default keeps every object at least its period; per-tier locks are
  planned for v0.5 ([#79](https://github.com/Warewave-Technology/olympos/issues/79)).
- **Restores write to clusters.** A restore is the one path where the server writes data into a target:
  the new server it restores into, through that target's agent tunnel, with the admin login or Vault
  token given for the request. Controls: only targets the agent discovered, never the backup's own, no
  drop or overwrite, the SHA-256 checked before any write, a second person's approval or a recorded,
  notified break-glass, and the credential deleted when the request ends. A compromised server could still
  write to any discovered target whose admin credential it is given.
- In `compressed` transfer mode the agent can also observe **restore** data in cleartext, and the restore
  credential too when the target has no TLS: the same trade-off and finding as for backups.
- kube-bench pods are privileged-adjacent (`hostPID`, read-only host mounts) by necessity; opt-in only.
- The runtime detection sensor (Falco) holds four kernel capabilities on every node of a cluster that enables
  it, and its container log holds unredacted command lines until rotation
  ([Runtime detection](#runtime-detection-a-privileged-sensor-per-node-v05)); opt-in only.
- **Report delivery** puts an SMTP credential on the server and sends aggregate report data to people with no
  Olympos login: a compromised server can email it to the allowed recipient domains and post it to the bot's Slack
  channels ([Delivery](#delivery-by-email-and-slack-milestone-g)).
- **A restore runner** is a VM with Docker that holds restored production data while a test runs, and whose
  Docker access is root on it; a compromised one can read that data and lie about its results
  ([Restore runners](#restore-runners-production-data-on-a-vm-with-docker)); admin-only, on a VM of its own.
- **Queues reads NATS monitoring ports** of annotated workloads through the agent: unauthenticated HTTP
  by NATS's design, read-only, through a positive allowlist; no NATS credential and no message content
  ([Queues](#queues-the-nats-monitoring-port-v09)).
- **Metrics reads each cluster's Prometheus** through the agent, read-only and allowlisted, and treats
  metrics as not sensitive by owner decision; a **display token** on a wall screen reads its playlist until
  revoked or expired ([Metrics](#metrics-the-prometheus-tunnel-and-display-tokens-v011)).
- Dev mode (local key vault, dev login) must never be enabled in production; the server logs a loud
  warning and the config validator refuses `keyVault.provider=local` without it.
