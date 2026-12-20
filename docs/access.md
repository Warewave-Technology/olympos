# Access: people, roles and scopes

People sign in in one of two ways, chosen per installation with `auth.mode` ([configuration](configuration.md#auth)):

- **Local accounts** (`local`, the default): users that Olympos admins create in *Settings › Users*. They sign
  in with a username, a password and a code from an authenticator app. See [Local accounts](#local-accounts).
- **Microsoft Entra ID** (`entra`): people of your Entra tenant, by object ID. Entra group membership is
  ignored.

Either way, Olympos decides what each person can do from its **own grants**, one person at a time. Grants
of the other mode's people never authorize: after a mode switch they stay listed as *inactive · other
sign-in mode* until revoked, so nothing is deleted.

## Roles

| Role | Can |
|---|---|
| `viewer` | Read everything except secret values: inventory, backups, runs, audits, findings, security, the activity log (its restore runner rows only with `admin` of scope `all`, like *Settings › Restore runners*) |
| `operator` | Everything a viewer can, plus configure and run backups, audits and image scans, route notifications, open and approve restores ([maker and checker](#maker-and-checker)), and acknowledge and resolve runtime incidents |
| `vault-maker` | Read, and send Vault change requests: change the keys of a secret, add a secret, destroy old versions. Withdraw their own request while it is pending |
| `vault-approver` | Read, and approve or reject Vault change requests **opened by someone else** |
| `synthetic-editor` | Read, and create, edit, run, test and delete [synthetic monitoring](synthetic-monitoring.md) scenarios on the clusters in scope, using the existing credentials |
| `security-admin` | Read, acknowledge and resolve runtime incidents, and create, edit and delete runtime exceptions on the clusters in scope ([Runtime detection](runtime-security.md#who-can-do-what)); accept cloud findings on the Azure subscriptions in scope ([Clouds](clouds.md#accepting-a-finding)) |
| `report-admin` | Read, and create, edit, enable, disable and preview [scheduled reports](reports.md) whose scope lies inside its own, view their archived reports and retry a failed archive |
| `admin` | All of the above, plus grants, clusters and agents (and their probes), destinations, registries, Vault configuration, the synthetic host allowlist and credentials, and accepting changed target TLS names |

Nobody sees a secret value: not the maker, not the approver, not an admin. A change request shows the keys
and the operation, and to its maker and the people who may approve it, while it is open, an HMAC fingerprint of
the new value ([Security model](security-model.md#vault-change-requests-fingerprints-and-the-reuse-check)).

## Scopes

Every grant has a **scope**: `all`, or a selector over the labels you give clusters in Olympos (*Add cluster*
or *Settings › Clusters & agents*). It uses Kubernetes label selector syntax:

| Scope | Covers |
|---|---|
| `all` | Every cluster, including ones added later |
| `env=prod` | Clusters labelled `env=prod` |
| `env=prod,team=payments` | Clusters with both labels |
| `team in (payments,shop)` | Clusters whose `team` is either value |

**Production clusters must be labelled exactly `env=prod` or `env=production`** (any case). Vault change
requests treat those, and a cluster with no `env` label, as production: the maker confirms a production change
and the approver's button says so. Any other value, such as `prd`, `live` or `prod-eu`, is not treated as
production ([SPEC §11.3](../SPEC.md)).

A grant only applies to clusters its scope matches. Objects outside it answer *not found*, as if they did not
exist. Every cluster also has the label `olympos.io/cluster=<name>`, so `olympos.io/cluster=prod-weu-01`
scopes a grant to one cluster.

Azure subscriptions in [Clouds](clouds.md#who-can-see-what) (v0.10) carry the labels
`olympos.io/subscription=<subscription ID>` and `env=<their env tag>`, and grants are matched against them the
same way. A grant scoped `env=prod` covers prod subscriptions as well as prod clusters (the tag is read without
case or spaces, and `production` counts as `prod`), and one scoped `olympos.io/subscription=<id>` covers one
subscription and no cluster. The `env` tag is set in Azure: whoever may tag the subscription there decides which
`env` grants cover it, so use `olympos.io/subscription=<id>` where that matters. A scope of other cluster labels, such
as `team=payments`, covers no subscription. Accepting a cloud finding needs `security-admin` (or `admin`) on
the subscription; its Olympos budget and cost alert rules need `operator`.

Some objects belong to no cluster, so changing them needs a role with scope `all`:

| Change | Needs |
|---|---|
| Grants, destinations, registries, cluster enrollment and *Install probe*, where raw audit reports go, the Olympos database backup, the synthetic host allowlist and credentials | `admin` with scope `all` |
| A synthetic scenario that runs on **all** clusters | `synthetic-editor` (or `admin`) with scope `all`; a scenario that runs on a label selector needs the role on every cluster the selector matches now |
| A runtime exception for **all** clusters | `security-admin` (or `admin`) with scope `all`; an exception for a label selector needs the role on every cluster the selector matches now |
| A scheduled report over **all** clusters | `report-admin` (or `admin`) with scope `all`; a report over a label selector needs the role through a grant whose scope contains the selector (`team=payments,env=prod` inside `team=payments`), and its owner must keep it for the report to be made ([Scheduled reports](reports.md#who-can-do-what)) |
| Audit schedules, notification channels and routing | `operator` (or `admin`) with scope `all` |

Destinations and notification channels are readable by every signed-in person (names, kinds, endpoints,
last test result; never credentials), because every job and schedule form offers them. See the
[accepted trade-offs](security-review-v0.1.md#accepted-trade-offs).

## Granting access

1. Entra ID: the person signs in once. Until they have a grant they see *no access*; that first sign-in
   records them in Olympos. Local accounts: an admin [invites the user](#local-accounts) first.
2. An admin opens **Settings › Access › Grant access**, searches the person by name or e-mail (Entra ID:
   through Microsoft Graph; local: among the local users), ticks one or more roles and sets the scope. The
   dialog shows how many clusters the scope matches today. Without the Graph permission `User.ReadBasic.All`
   the dialog takes the person's Entra object ID instead of a search; their name appears after their next
   sign-in. Olympos cannot tell then whether the person is a guest: if they turn out to be one, an `admin`
   grant gives them no admin (see [Guests](#guests-disabled-and-deleted-accounts)).

![Grant access](images/start-16-grant-access.png)

Each grant is a separate row; a person can hold several roles with different scopes. Grants and revokes are
recorded in the activity log (`grant.created`, `grant.revoked`) and send the `grant.changed` notification.
Olympos refuses to revoke the last `admin` grant with scope `all`; grant admin to someone else first.

![Access grants](images/settings-access.png)

### The first admin

**Local accounts**: on the server, run

```bash
olympos-server user create --username yigit --display-name "Yiğit Başalma" --admin
```

(with Helm: `kubectl -n olympos exec deploy/olympos -- /olympos-server user create …`). It grants `admin` with
scope `all` and prints a one-time setup link. There is no default password.

**Entra ID**: the object IDs in `bootstrapAdmins` (server configuration) get `admin` with scope `all` the
first time anyone signs in, **only while no person of the tenant has ever held a grant**. After that, change
admins in *Settings › Access*; editing `bootstrapAdmins` has no effect any more.

Find your object ID in the Entra admin center (*Users › your user › Object ID*) or with
`az ad signed-in-user show --query id -o tsv`.

## Local accounts

Only admins (scope `all`) manage local users, in **Settings › Users**. There is no self-registration and no
email: Olympos never sends a link, so a stolen mailbox is never a way in.

![Settings › Users in local mode](images/local-settings-users.png)

- **Invite user** asks for a username (lowercase, 2–32 characters; it never changes and is never reused), a
  display name and an optional email, and shows a **one-time setup link** once. Pass it on through a channel
  you trust. The link works once, in one browser, for 24 hours (`auth.local.inviteTTL`); once opened it must
  be completed within 30 minutes. On it the person sets a password, scans a QR code into an authenticator app
  (Microsoft Authenticator, Google Authenticator, 1Password, Aegis…) and saves 10 recovery codes
  ([the screens](install.md#the-first-local-admin)). Then grant roles in *Settings › Access*.

  ![The one-time setup link, shown once](images/local-invite-link.png)
- **Passwords**: 14 to 128 characters, any characters, no composition rules; not one of 100,000 common
  passwords, not containing the username or name, not the previous one. Password managers work.
- **Signing in** takes the password, then a 6-digit code (or a recovery code, each usable once). Five
  failures lock the account for 15 minutes, doubling up to 24 hours; the person is not told it is locked, the
  admin sees it and can **Unlock**. One address may try 20 times a minute and 200 times an hour; an IPv6
  address counts as its /64. Behind a proxy or ingress, the address is the one your proxy saw
  ([which one](install.md#client-addresses-behind-a-proxy)).
- **Reset password** and **Reset two-step verification** make the old password, or the old authenticator and
  recovery codes, stop working at once, end the user's sessions and show a new one-time link. An admin cannot
  reset their own account here: another admin or the server CLI does (`olympos-server user reset --username
  NAME --password` or `--mfa`), and `olympos-server user unlock` unlocks.
- **Disable** ends the user's sessions and their grants stop authorizing; **Enable** brings them back. Users
  who do not sign in for 90 days (`auth.local.inactivityStale`) become **stale** the same way, until an admin
  **Reactivates** them. The last active admin cannot be disabled.
- **Your account** (click your name at the bottom of the sidebar): change your password (current password and
  a code; your other sessions end), make new recovery codes, see and end your sessions, change your display
  name. A wrong password or code there counts toward the lockout like a failed sign-in, the answer does not
  say which of the two was wrong, and a locked account cannot change anything until the lock ends or an
  admin unlocks it.

  ![Your account](images/local-account.png)

Every account change is in the activity log and sends an event (`user.created`, `user.password_reset`,
`auth.locked`, …) to the channel that gets `grant.changed`, unless you route it elsewhere in *Settings ›
Notifications*. Failed sign-ins are summed per username and 10 minutes.

## Guests, disabled and deleted accounts

- **Guests** (Entra B2B, `userType: Guest` or `#EXT#` in the UPN) cannot be given `vault-approver`,
  `synthetic-editor`, `security-admin`, `report-admin` or `admin`. Whatever grant they hold, they can never
  approve a change request, edit a synthetic scenario, make a runtime exception, accept a cloud finding, make or
  view a scheduled report or act as admin. An `admin` grant made by typed
  object ID (without Graph), or held by a member who later became a guest, still gives the other permissions
  of the role, but not admin, and it does not count as the last admin. (An editor attaches credentials that admins
  created and sees the headers and bodies of credentialed steps. An exception silences runtime detection. A
  report reaches people who may have no Olympos login.)
- **Disabled or deleted accounts**: once a day Olympos asks Microsoft Graph about every person with a grant.
  Grants of accounts that are disabled or gone become **stale** and stop authorizing immediately. They stay
  visible in *Settings › Access* until revoked.
- In Entra, set *Assignment required* on the Olympos enterprise application and assign the people who may
  sign in ([install](install.md#entra-id)). That is a second gate in front of Olympos' own grants.

## Maker and checker

Every Vault change needs two different people: the maker sends the request, someone else with
`vault-approver` in the vault's cluster scope approves it. Olympos compares people by principal ID (one per
Entra object ID or local user), in code and in the database, and no role bypasses it: an admin cannot approve their own request either.
A request that nobody else could approve is not sent: the review says *Nobody else can approve this request*,
and an admin grants `vault-approver` on the vault's cluster first. On their own request the maker sees
**Withdraw** and no approve button; on a production cluster the approver's button reads *Approve and write to
production*.
One person can hold a local account and an Entra ID account, so a change or restore request opened before a
[sign-in mode switch](install.md#choosing-a-sign-in-mode) cannot be approved or rejected after it. It
expires at its usual time; its maker opens it again in the new mode.
[Getting started](getting-started.md#8-change-a-secret-with-approval) shows the whole flow.

Restores from the UI follow the same rule with other roles, because they copy production data into another
system: the maker needs `read` on the backup's cluster and `operate` on the target's cluster; the checker
must be another person with `operate` on **both** clusters, never a guest. An admin on both clusters may
start a restore without a checker as **break-glass**, with a justification; it is recorded and sends the
critical event `restore.break_glass`. Only people with `read` on the backup's cluster see a restore request
([Restore from the UI](restore.md#restore-from-the-ui)).

## Synthetic monitoring

Everyone sees the results of the scenarios that run on clusters in their scope. Without
`synthetic-editor` (or `admin`), a step that uses a credential shows its URL and assertions but not its
headers or body. A scenario of a scoped editor that no longer matches any cluster (for example after
its clusters were relabelled or removed) can only be cleaned up by an admin. See
[Who can do what](synthetic-monitoring.md#who-can-do-what).
