# Security review v0.10

Independent review of the changes from v0.9.2 to `main` at 111f7dd (`git diff v0.9.2..111f7dd`, 172 files), read
against [`security-model.md`](security-model.md) as it is at 111f7dd. [Releases](development.md#releases) requires
it before the final tag. The reviewer did not write the code. It was done on 2026-12-20 at 111f7dd, before
v0.10.0-rc.1. v0.10 is Clouds for Azure ([#204](https://github.com/Warewave-Technology/olympos/issues/204),
[Clouds](clouds.md)). The release changes the security model in these places:

- **C0, 1273915: the contract.** [The design](design/clouds-azure.md), SPEC §22 and the model's new section
  [*Clouds: the outbound Azure identity (v0.10)*](security-model.md#clouds-the-outbound-azure-identity-v010). This
  adds the first outbound identity Olympos uses on its own initiative, and the first data source that is not a
  cluster.
- **C1, de3e450 and 6075dfc: the client, the connection, the inventory and the screens.** The allowlisted ARM client
  (`internal/clouds/azure/arm`). The identity in three kinds: managed identity, certificate and workload identity
  federation. The connection check and the self-check, the inventory collector, the read API, *Settings › Clouds*,
  `docs/clouds.md` and `deploy/bicep/clouds-reader.bicep`. Migration 00054.
- **C2, 4394072: posture.** Olympos rules, Defender, Policy, Advisor, risky changes from the Activity Log and Resource
  Graph `resourcechanges`, finding acceptance and the new permission `PermCloudFindingAccept`. Migration 00055.
- **C3, 109faa3: cost.** Cost Management query and forecast, Consumption budgets, the Olympos budget and the cost alert
  rules. Migration 00056; the daily cost goes into `metrics_daily`.
- **C4, 8a902d9: reports.** The Cloud area of the executive summary, the *Cloud cost & posture* type and template 5.
  Migration 00057.
- **M0, 111f7dd: the Metrics contract, docs only.** Checked only for whether its security-model text is marked as
  planned for v0.11.

**Method.** The reviewer read [security-review-v0.9.md](security-review-v0.9.md) for format, then the model's
Clouds section, which this review treats as the contract, and its residual risks. Data flows were followed end to end:

- **The ARM client:** `Check`, `guard.Do`, `TokenTransport` and `tokenGuard.check`, `Client.do`, `GetPages`, `PostNext`
  and the quota wait. The reviewer also read azcore v1.24.0's `bodyDownloadPolicy`, `exported.Payload` and the retry
  policy's `Retry-After` handling in the module cache.
- **The identity:** `Identity.Validate`, `ParseCertificate`, `checkTokenPath`, `readTokenFile`, `Identity.Credential`
  and `TokenClaims`, and the wiring of `ServerClientIDs` in `internal/app/modules_clouds.go` and of the server's own
  credential in `internal/app/app.go`.
- **The connection API:** `putConnection` (sealing, the AAD, the activity row, `secrets.Zero`), `deleteConnection`,
  `patchSubscription`, `checkConnection`, the settings, and the PEM field in `web/src/pages/settings/Clouds.tsx`.
- **The check and self-check:** `Service.Check`, `assess`, `Assess`, `WriteActions` and `selfCheck` with its event.
- **The collectors:** inventory (`Inventory`, `upsert`, `endOfSupport`), posture (every Resource Graph query, `graph`,
  `Merge`, the rules' titles, `store`, `findingEvent`), changes (`ActivityLog`, `PublicAccessChanges`, `FromActivity`,
  `store`) and cost (`query`, `Daily`, `ByResource`, `Forecast`, `Budgets`, `writeDaily`, `checkCostRules`).
- **Retention and data:** `Maintenance.Tick`, migrations 00054–00057 up and down, and the settings read path.
- **The read API:** `readable`, `findReadable`, `visibleWriteRoles`, `aks`, every handler in `read_api.go`,
  `posture_api.go` and `cost_api.go`, and `authz.SubscriptionLabels`, `EnvTag` and `environment.Classify`.
- **Reports:** `internal/reports/cloud.go` (`loadSubscriptions`, the cost, findings, changes, idle and increase
  queries), the HTML and Typst templates' data path, and `email.go`.
- **The web:** every Clouds page and component for how it renders Azure-sourced strings and links.
- **Other files:** `scripts/security-model-paths.sh`, `internal/app/authz_matrix_test.go` and the M0 diff of
  `docs/security-model.md`, `docs/openapi.yaml` and `CHANGELOG.md`.

Each finding was verified in one of these ways:

- a throwaway Go test in the `arm` package (findings 2 and 6);
- a throwaway Go test in the `authz` package (finding 1);
- a precise trace through the code, said so in the finding. Where the reviewer could not confirm Azure's own
  behaviour, the finding says so.

**Tests run:**

- `go vet ./internal/clouds/... ./internal/authz/... ./internal/reports/...` was clean.
- `go test ./internal/clouds/... ./internal/authz/...` passed without tags.
- With `-tags dev` and `OLYMPOS_REQUIRE_DB=1` against the local dev Postgres, so no database test was skipped, these
  passed: `go test ./internal/clouds/... ./internal/reports/... ./internal/store/...` and `TestAuthzMatrix`
  (220 routes × 3 principals).

The throwaway tests ran in a copy of the commit made with `git archive`, in a scratch directory outside the checkout.
Nothing ran against Azure, a Kubernetes cluster, Docker or a browser. No product code was changed and nothing was
committed. Every finding was open when the review was written; the Status column and
[Resolution](#resolution) say what happened since.

## Findings

| # | Severity | Finding | Recommendation | Status |
|---|---|---|---|---|
| 1 | Medium | **A subscription's `env` label is its tag value as Azure returns it, while the environment badge and the production classification ignore case and spaces. A production subscription tagged `Env: Prod` is covered by an `env!=prod` grant and not by an `env=prod` one.** `SubscriptionLabels` copies the tag value as is (`internal/authz/subscription.go:13-19`, `:23-33`; the tag *name* is matched without case). Grants match it exactly (`authz.go:166-171`, the Kubernetes selector). `environment.Classify` lower-cases and trims the same value, and treats `prod` and `production` as production (`internal/environment/environment.go:24-31`). The value is used for the API's scope (`read_api.go:123-127`), the posture rules' production flag (`posture.go:288`) and reports' scope (`reports/cloud.go:201-205`). **Verified** with a throwaway test. For the tags `{Env: Prod}`, `{env: Production}`, `{env: " prod "}` and `{ENV: PROD}`, the UI badge says *Production* and `TreatedAsProduction` is true. In every case an `operator` scoped `env!=prod` may **read and operate** the subscription, and a `viewer` scoped `env=prod` may not. Only `{env: prod}` behaves as the model describes. **Who:** this needs no attacker. Capitalized tags such as `Env: Prod` or `Environment: Production` are common Azure tag conventions. A second issue: whoever may write tags on a subscription in Azure (`Owner`, `Contributor`, `Tag Contributor`) decides which Olympos grants cover it. That person needs no Olympos role, and Olympos admins cannot correct the label in Olympos. For clusters the label is set in Olympos. **Impact:** people whose grant is meant to exclude production read a production subscription's inventory, findings and risky changes, including callers' e-mail addresses. An `operator` among them may set its Olympos budget and cost alert rules. A scheduled report scoped `env!=prod` includes it. People with the intended `env=prod` grant do not see it. The model says only that an *untagged* subscription has no `env` label (`security-model.md:1565`). It does not mention case or tag writers. | Normalize the `env` label once, in `SubscriptionLabels`: trim it and lower-case it. Consider writing `prod` whenever `Classify` treats the value as production, so that the label and the badge always agree. Add the cases above to `TestSubscriptionScopes`, with a report scope too. In the model's *Who can read it* and in `docs/clouds.md`/`docs/access.md`, say that anyone who may tag a subscription in Azure decides which `env` grants cover it, and recommend `olympos.io/subscription=<id>` grants where that matters. | **Fixed in v0.10.0-rc.1 ([#310](https://github.com/Warewave-Technology/olympos/pull/310)).** `SubscriptionLabels` writes the `env` label one way: trimmed, in lower case, `production` as `prod` and `stg` as `staging`, so grants, the badge, the production flag and report scope agree (`TestSubscriptionEnvLabel` and `TestSubscriptionScopes` have the cases above). The model, [Clouds](clouds.md#who-can-see-what) and [Access](access.md) say that whoever may tag the subscription in Azure decides which `env` grants cover it. |
| 2 | Low | **The 16 MiB answer cap is checked after azcore has read the whole body into memory.** `Client.do` reads `io.LimitReader(resp.Body, MaxBody+1)` (`internal/clouds/azure/arm/client.go:182-194`), but `runtime.NewPipeline` includes azcore's `bodyDownloadPolicy`. That policy calls `exported.Payload`, which runs `io.ReadAll(resp.Body)` with no limit before the response returns from `pl.Do` (azcore v1.24.0 `runtime/policy_body_download.go:16-29`, internal v1.13.0 `exported/exported.go:52`). It always downloads error bodies. **Verified:** a throwaway test gave the client a 256 MiB answer. It failed with *answer over 16 MiB* as designed, but the heap peaked at 572 MiB. **Who:** only the TLS peer of `management.azure.com`: Azure itself, or a TLS-intercepting proxy the host trusts. The 60 s call timeout bounds the size by the link's speed. **Impact:** one oversized answer can take memory from the server process, and four collectors run up to 4 subscriptions each. The model says that *a body over 16 MiB fails and is never used in part* (`security-model.md:1504`), which holds. Its statement that memory is *bounded by a page* (`:1509`) does not. | Skip azcore's body download for every request (`runtime.WithSkipBodyDownload` on the request's context) so the client's own `LimitReader` is the only reader, error bodies included. Then cap the error body that `do` decodes, for example at 64 KiB. Add a test that measures the heap, like the throwaway test. | **Open.** azcore's body download still reads a whole answer before the 16 MiB check, so one oversized answer from Azure's TLS peer can still take memory. Left for a later release. |
| 3 | Low | **A run of risky changes that reaches 20,000 Activity Log events still moves its window forward, so the changes it did not read are never read.** `ActivityLog` stops at `MaxChangeEvents` and reports `truncated` (`azure/posture.go:354-389`, `changes.go:29`, `:175-193`). The run's status becomes `partial`, and `store` sets `changes_until = now` for every status but `failed` (`changes.go:215-216`). The next run starts 30 minutes before that. **Verified** by trace. The reviewer did not confirm which events Azure returns first, so which changes are skipped is not known. **Who:** anyone who can make many write operations in the subscription. Busy automation can also do it. **Impact:** a role assignment, NSG rule or lock deletion inside the window can be missed with no event. The UI shows *partial*, but nothing says which interval was lost. | When the Activity Log is truncated, do not move `changes_until` past the oldest event read. Or split the window and read it in parts until it is complete, within the run's timeout. Say on the Changes tab which interval was not read. | **Fixed in v0.10.0-rc.1 ([#310](https://github.com/Warewave-Technology/olympos/pull/310)).** A run cut at 20,000 events reads the rest of its window in further passes (up to five times the limit), moves its watermark only as far as it read, and the Changes tab says which part of the window it did not read. |
| 4 | Low | **An acceptance outlives the finding it was given for: a finding that resolves and comes back is accepted again at once, without anyone deciding.** When a resolved finding is seen again, `store` reopens it and leaves `accepted_reason`, `accepted_until` and `accepted_by` as they were (`posture.go:452-455`). Only `Maintenance` clears an acceptance, and only once its end date passes (`maintenance.go:51-52`). The reopened finding then counts as *accepted* again: it is in no total, no report and no exposure count (`posture_api.go:33-34`, `reports/cloud.go:427-437`). One `cloud.exposure_new` or `cloud.finding_new` event is sent, because it is in `news` (`posture.go:516-531`). **Verified** by trace. **Impact:** a `security-admin` accepts *storage account public for the migration* until next year. The account is closed, then opened again months later. The exposure is silenced again with the old reason. The model says that *while it lasts the finding counts in no total and sends no event* (`security-model.md:1572`). | Clear the acceptance when a finding resolves, or when it reopens, and write an activity row. Say in the model what happens. | **Fixed in v0.10.0-rc.1 ([#310](https://github.com/Warewave-Technology/olympos/pull/310)).** An acceptance ends when its finding resolves, with a `cloud.finding.acceptance_removed` activity row by the system; a finding that comes back is open, counted and sent again. |
| 5 | Low | **The check that Clouds never uses the server's own identity compares client IDs from configuration only. It does not cover a server that authenticates with its system-assigned managed identity.** `ServerClientIDs` holds `keyVault.managedIdentityClientID`, `$AZURE_CLIENT_ID` and `entra.clientID` (`internal/app/modules_clouds.go:21`). A server with neither of the first two set uses `DefaultAzureCredential` (`internal/app/app.go:681-686`), which on a VM falls back to the system-assigned identity. That identity's client ID is on no list. A Clouds connection of kind `managed_identity` is then accepted with the system-assigned identity's client ID (`azure/identity.go:69-81`), and IMDS is asked for that client ID. **Not confirmed:** the reviewer could not check whether IMDS issues a token for a system-assigned identity when it is named by client ID. If it does, Clouds reads ARM as the server's identity, through the allowlist, against owner decision 1. The model says a system-assigned identity *is not offered* (`security-model.md:1408-1411`). | After the check gets the Clouds token, compare its `oid` claim with the server's own identity's object ID, read once at start from `d.Cred`'s token. Refuse the connection if they match. That covers every kind and every way the server authenticates. Add `internal/app/modules_clouds.go` to `scripts/security-model-paths.sh`. | **Open.** The check still compares configured client IDs only; the `oid` comparison and adding `internal/app/modules_clouds.go` to the security-model list are left for a later release. What IMDS does is still not confirmed. |
| 6 | Info | **A `nextLink` is checked against the allowlist, not against the list it continues.** `GetPages` follows any `nextLink` that passes `Check` (`arm/client.go:147-165`). **Verified:** a throwaway test returned a `/subscriptions` page whose `nextLink` was `/tenants?api-version=2022-12-01`. The client followed it and fed the tenants answer to the subscriptions decoder. Only Azure writes `nextLink`, and every followed call is still an allowlisted read. The model says that *a `nextLink` to another host or path is refused* (`security-model.md:1496`). | Require the `nextLink`'s path to equal the first request's path, without case. Or change the model's sentence. | **Open.** A `nextLink` is still checked against the allowlist only; the path check or a corrected sentence in the model is left. |
| 7 | Info | **Event titles carry property values and text written in Azure, which the model says events never carry.** An exposure's title includes the NSG's open ports (`azure/rules.go:293`). A high finding's title is Defender's display name, a Policy assignment's name (`azure/merge.go:110`) or Advisor's problem text, and any of these becomes the message title (`posture.go:550`, `:553`). A Policy assignment's name and a custom assessment's text can be written by anyone allowed to create them in Azure. The model says that *events name the subscription, the resource and the link… never a tag, a caller's address or a value read from a resource's properties* (`security-model.md:1557`). **Verified** by trace. Slack text is escaped by the sink, which predates this release. | Use the rule's fixed title in messages and keep Azure's text on the page. Or reword the model to say which Azure text reaches messages. | **Open.** Event titles still carry NSG ports and text written in Azure; the fixed titles or a corrected sentence in the model are left. |
| 8 | Info | **The `env` tag's value reaches reports as the subscription's environment label.** `loadSubscriptions` puts `environment.Classify(labels).Label` into the snapshot (`reports/cloud.go:205`, `:408`). For a value other than prod or staging, that label is the tag's value with its first letter upper-cased. The canary test leaves the `env` tag out on purpose (`collect_cloud_test.go:21`). The model says that tags are read *only to derive the environment label; no tag reaches a report* (`security-model.md:1581`). This is the same for clusters' `env` label. | Say in the model that the `env` tag's value is shown as the environment. Or show only *Production*, *Staging* or *Other* in reports. | **Open.** The `env` tag's value still reaches reports as the environment label; a sentence in the model, or the three fixed labels, is left. Since #310 the value is normalized (finding 1). |
| 9 | Info | **The token file may be any JWT-shaped file under `/var/run/secrets/`, the server's Kubernetes service account token included.** `checkTokenPath` and `readTokenFile` allow any path under that root (`azure/identity.go:43`, `:124-164`), so `/var/run/secrets/kubernetes.io/serviceaccount/token` passes. An admin can make Olympos send the server's Kubernetes API token to `login.microsoftonline.com` for a tenant the admin chooses. The token goes to Entra only, which normally refuses it because its audience is the API server's. No one can read it there. **Verified** by trace. | Narrow the root to `/var/run/secrets/azure/tokens/`, or check that the JWT's `aud` is `api://AzureADTokenExchange` before sending it. | **Open.** The token file root is still all of `/var/run/secrets/`; narrowing it or checking the JWT's `aud` is left. |
| 10 | Info | **`TestAuthzMatrix` walks the Clouds routes against a subscription that does not exist.** `seedProd` seeds no cloud connection or subscription, and `fill` replaces `{subscriptionId}` with a random UUID (`internal/app/authz_matrix_test.go:201-222`). Every Clouds route answers 404 for every principal, so the matrix checks nothing for them. The package's own tests check scope on some routes (`clouds_test.go:434-462`, `posture_integration_test.go:301-355`, `cost_integration_test.go:186`). They did not catch finding 1. | Seed a monitored subscription tagged `env=prod`, with a finding, a change, a budget and cost rows, and add it to `fill` and `leaks`. | **Open.** `TestAuthzMatrix` still has no Clouds subscription to read. Both lab tests checked scope on the Clouds routes with real grants (see [Lab tests](#lab-tests-v0100-rc1-and-rc2)). |
| 11 | Info | **Token errors are stored in fields every reader of the subscription sees.** The token is fetched on the first ARM call of a run, so a failing credential becomes that run's error: `last_inventory_error`, `posture_error`, `changes_error` and `cost_error`, cut at 500–1,000 characters. These fields are returned to `viewer` and up (`read_api.go:41`, `:51`, `:449`; `cost_api.go:47`). azidentity's error text includes the token endpoint with the tenant ID and Entra's answer (`AADSTS` code, description, trace and correlation IDs). The description can name the client ID and the certificate thumbprint, which only admins see elsewhere. No secret is in it. **Verified** by reading azidentity's error format; not run. | Store a fixed message for credential errors in the per-subscription fields (*Olympos could not get a token: see Settings › Clouds*). Keep the full text in `last_check_error`, which only admins see. | **Open.** Token errors still reach the per-subscription error fields; a fixed message there is left. |
| 12 | Info | **Every Clouds request counts the resources and open findings of every monitored subscription.** `readable` runs a correlated `count(*)` over `cloud_resources` and a lateral aggregate over `cloud_findings` for each subscription (`read_api.go:97-107`). Every handler calls it through `findReadable`, including the Changes and Cost tabs. At 200,000 resources per subscription (`clouds.maxResources`' ceiling) and many subscriptions, any reader repeats that work on every page load. A related point: the hourly `Maintenance` delete of orphaned cost rows scans every `cloud.cost.*` row of `metrics_daily` (`maintenance.go:39-40`). Also, *at most 4 subscriptions are read at once* (`security-model.md:1508`) holds per collector, and four collectors run, so up to 16 run at once. **Verified** by trace. | Look up only the subscription of the URL in `findReadable`, and keep the counts for the overview. Or store the counts on `cloud_subscriptions` at the end of each run. Reword the model's *4 at once*. | **Open.** `findReadable` still counts every subscription's resources and findings; the narrower lookup and the model's *4 at once* are left. |
| 13 | Info | **The Metrics (v0.11) text added by M0 is marked in its headings, but its body and one global residual risk read as if Metrics already exists.** The section heading says *(v0.11)*, and the asset, trust-boundary and people rows carry *(v0.11)*. The OpenAPI file lists the routes under `x-planned-paths`, and `CHANGELOG.md` says *No code yet*. But the section is in the present tense (*It never writes to Prometheus*, *The agent keeps at most 2 Prometheus tunnels open*), and nowhere says that none of it is in v0.10. The global residual risk *Metrics reads each cluster's Prometheus…* has no version (`security-model.md:1838`). No protection of today is claimed for code that exists today. A reader of v0.10's model could believe a display token or the Prometheus tunnel exists. | Open the section with one sentence: *Planned for v0.11: none of this is in v0.10.* Add *(v0.11, planned)* to the global residual risk. | **Open.** The Metrics section and its residual risk are not yet marked as planned in the body; the model changes only with a release candidate, so the sentence waits for the next one. |

## Resolution

The fixes were written by Claude Code, not by the reviewer. Findings 1, 3 and 4 were fixed in one pull request
after the review, [#310](https://github.com/Warewave-Technology/olympos/pull/310), one squash commit on `main`
(5d737e6), and ship in v0.10.0-rc.1, the first release candidate, as the Verdict asked. No migration. The ways of
doing them are Claude Code's choices, which the owner may overrule ([spec changes](spec-changes.md), row 69).

Findings 2 and 5 (Low) and 6 to 13 (Info) were neither fixed nor accepted for v0.10.0. They stay open for a later
release; the Status column says what is left of each.

After rc.1, the fixes of the rc.1 lab test ([#311](https://github.com/Warewave-Technology/olympos/pull/311), in
v0.10.0-rc.2; [spec changes](spec-changes.md), row 70) changed the ARM client's retries. azcore's retry policy is
off. The client tries a call again at most 3 times, after the longest wait the answer asks for, Cost Management's
own `x-ms-ratelimit-…-retry-after` headers included, and never starts a wait over 90 s or past the run's deadline
(the model's *Limits*). The allowlist did not change. This review did not read #311; the rc.2 lab test observed it
([Lab tests](#lab-tests-v0100-rc1-and-rc2)).

## Accepted trade-offs

These are as described and stated in the docs. They are not findings.

- **A compromised server holds the Clouds token** and can use it past the allowlist for anything the identity's roles
  allow. With the three read roles, that is ARM metadata, not keys or secrets. The self-check exists for wider
  roles.
- **Tags, resource names, Defender and Advisor text, and callers' addresses** are stored and shown to readers of the
  subscription, as Azure shows them to any `Reader`. Callers are personal data, kept 90 days and never sent in an
  event.
- **An accepted finding is silenced for up to 365 days** by a `security-admin` on the subscription, with a reason, in
  the activity log. Finding 4 is about an acceptance that survives the finding.
- **Write-capable roles on a management group or the root are shown to every reader**, even one who can read no
  subscription (`visibleWriteRoles`, `read_api.go:201-220`). This names the management group, the role and up to
  5 actions. The model's banner on every Clouds page asks for it.
- **The self-check does not evaluate deny assignments, conditions or PIM-eligible roles.** It can raise false alarms,
  never miss an active write role.
- **`GET /clouds/status`** tells every signed-in reader whether Azure is connected, for the navigation.
- **A subscription-scoped `operator` enables cost alert rules** whose events go to the global channels in *Settings ›
  Notifications*. The messages carry the subscription's name and cost figures.

## Residual risks

What remains after the findings are fixed, for the model's residual risks:

- **Azure tag writers decide `env` scope** (finding 1). After normalization, anyone who may tag a subscription in
  Azure still decides which `env` grants in Olympos cover it. The model should say so.
- **Any identity the host can get from IMDS can be named as the Clouds identity.** On AKS this includes the node
  pool's kubelet identity, and on a VM every user-assigned identity on it. Olympos refuses only the identities it
  knows to be the server's (finding 5 widens that). An admin who picks one of these makes Clouds read with that
  identity's roles, through the allowlist. The self-check reports its write roles.
- **A managed identity token from IMDS and the outbound calls use `HTTP(S)_PROXY`** from the environment, as the
  rest of the server does. An install that sets `HTTP_PROXY` without `NO_PROXY=169.254.169.254` sends the IMDS
  exchange, token included, through the proxy in clear text. This is not new to v0.10, but Clouds adds a token that
  goes this way.
- **Resource Graph and Activity Log lag and limits.** The data can be minutes old. Finding 3 is about the limit.

## Checked and found sound

- **The allowlist (`arm.Check`).**
  - *Scheme and host:* `https` only. The host must equal `management.azure.com`, so `MANAGEMENT.AZURE.COM`,
    `management.azure.com.`, a user info part and a port other than 443 are refused. An opaque URL, a fragment and a
    `Host` header that differs from the URL are refused.
  - *Path:* any percent-encoding sets `RawPath` and is refused, and only `[A-Za-z0-9/._()-]` may appear. Empty, `.`
    and `..` segments, a trailing slash and more than 32 segments are refused. A segment starting with `list`, in any
    case, is refused before any row is matched.
  - *Rows:* each row is anchored (`^…$`) and matched on the lower-cased path. GUIDs, ARM names (which cannot be `.` or
    `..`) and locations have their own patterns.
  - *Query:* the query is parsed with `url.ParseQuery`, so `;` is refused. A repeated key, any unknown key, a key in
    another case (`API-VERSION`, `$Filter`) and two skip tokens in different cases are refused. `api-version` must be
    the row's. `$filter` must be exactly `assignedTo('<own oid>')` with the token's `oid`, or the anchored time range.
    `$skiptoken` must be printable and at most 4,096 characters. A `$skiptoken` that decodes to `a&api-version=1`
    stays a single value, as ARM reads it too.
  - *Body:* `GET` has none. `POST` is 1 byte to 64 KiB, and every body is built by Olympos.
  - *No bypass:* the guard is azcore's `Transporter`, under the retry and bearer policies, so every retry is checked.
    A refusal returns before the inner `RoundTrip` and is `NonRetriable` (`TestRefusedIsNotSentOrRetried`). The inner
    transport is a round tripper, so a redirect comes back as a 302 `ResponseError` and is not followed.
    `TestNoOtherHTTPClient` holds for `internal/clouds`. `armtest` is imported by tests only.
  - *Paths built from Azure data:* role definition IDs from role assignments are passed as paths, and AKS locations
    come from Resource Graph. Both still go through `Check`, which refuses a `?`, an `@`, a `%` or an unexpected
    pattern.
- **No query built from user input.** Every Resource Graph query is a constant. The only values formatted into one
  are the fixed type list and two RFC 3339 times. Each query names one subscription in the body, and that ID comes
  from the database (a GUID by `CHECK`). Rows whose ID is outside the subscription are dropped. Cost queries are typed
  structs, and the Activity Log `$filter` is built from times.
- **Token requests.** `tokenGuard` allows HTTPS to `login.microsoftonline.com:443`, `http://169.254.169.254/metadata/identity/…`
  and the scheme and host of `IDENTITY_ENDPOINT` or `MSI_ENDPOINT` only. It refuses user info and a differing `Host`
  header. Instance discovery is off for the certificate and assertion credentials, and the scope is
  `https://management.azure.com/.default` only (`TestTokenScopeIsARMOnly`). azcore's bearer policy also refuses to
  attach a token to plain HTTP.
- **The certificate.**
  - *Write-only:* the PEM is accepted only for kind `certificate` and parsed by azidentity: RSA only, no encrypted
    keys. The error text never echoes the PEM. Before the database write, it is sealed with the envelope with the AAD
    `cloud_connections:<id>:certificate`, and the request's copy is zeroed.
  - *Never returned:* the connection view, the activity row (tenant, kind, client ID, thumbprint, token path), errors
    and logs never carry it.
  - *Kept or cleared:* the seal is kept only for the same tenant and client ID, and the table's `CHECK` ties the
    ciphertext to the kind. The PEM is opened only to build the credential and zeroed after.
  - *In the UI:* the PEM is an uncontrolled `textarea`, never prefilled, never in React state or the query cache, and
    cleared after a save.
- **The token file.** The path must be absolute, clean, without `..` and under the root. It is resolved with
  `EvalSymlinks` and checked again under the root or its resolved form, which handles `/var/run` → `/run` and the
  projected volume's `..data` links. At most 16 KiB is read, and the content must look like a JWT. Errors are fixed
  strings, and the content is never logged or stored. Within finding 9.
- **Authorization.**
  - *Route guard:* every route is under `RequireAny(PermRead)`. Connection, check, disconnect (which needs the tenant
    ID typed), monitored flags and settings need `CanGlobal(PermAdmin)`.
  - *Per-subscription scope:* every per-subscription route goes through `findReadable`, which reads only monitored
    subscriptions that are not gone and matches their labels. Out of scope is 404.
  - *Finding IDs:* findings are updated by `id` **and** `subscription_id`, so a finding ID from another subscription
    is 404.
  - *Acceptance:* needs `PermCloudFindingAccept` on the subscription's labels, which `security-admin` and `admin` hold
    and a guest never does. The reason must be 3–500 characters and the end date after now and at most 365 days
    ahead.
  - *Budgets and cost alert rules:* need `PermOperate` on the subscription. Their bounds are checked, and the currency
    must match the cost's. Each change writes an activity row.
  - *Inputs:* sort columns come from maps, and filters are bound parameters.
  - *Links:* the AKS-to-cluster link is shown only for a cluster the caller may read.
- **Data minimisation.**
  - *Inventory:* the AKS positive list. Other resources keep only the core columns and tags.
  - *Posture:* posture queries `pack` positive lists.
  - *Activity Log:* only the ID, time, operation, status, caller (cut to 256), resource and type are decoded.
  - *Budgets:* notifications are never decoded.
  - *Cost:* rows are cut (service 200, resource group 90, currency 3).
  - *Events:* none carries a caller or a tag. Risky-change events name the operation and resource only. Within
    finding 7.
- **Reports.**
  - *Scope:* only monitored, live subscriptions whose labels match the definition's selector are read. Containment for
    `report-admin` is unchanged.
  - *What is read:* findings are read as counts and, for idle resources, name, type and Olympos rule ID. Changes are
    read as counts. Cost is read as sums.
  - *Rendering:* HTML goes through `html/template` with no `template.HTML`. Typst reads `data.json` with `json()`, so
    Azure strings are text, not markup.
  - *Tests:* the canary tests pass. Within finding 8.
- **Web UI.**
  - *Sinks:* no `dangerouslySetInnerHTML`, `innerHTML` or `href` built from Azure data in any Clouds page or
    component. Tags, names, titles, remediation, callers and role names are React text.
  - *Mocks:* only in dev builds (`main.tsx`).
- **Limits.**
  - *Calls:* 60 s per call (retries included). azcore retries 429 and 503 after `Retry-After`, at most 3 times, and
    does not retry when `Retry-After` is over 60 s. Resource Graph's quota waits at most 60 s.
  - *Paging:* `GetPages` stops at 1,000 pages, cost queries at 100, and Resource Graph loops at `max/1000 + 10`.
  - *Rows:* inventory stops at `maxResources` (1,000–200,000, checked in the config and the API, and again when the
    settings row is read). Findings are capped at 20,000 per run, risky changes at 20,000 events per source, cost
    rows at 200,000 per query, events at 20 per run. Every run has 10 minutes.
  - *Panics:* panics in runs are recovered and recorded.
  - *Within:* findings 2 and 12.
- **Retention and migrations.**
  - *Retention:* runs, deleted resources, gone subscriptions and changes go after 90 days (indexes on
    `cloud_inventory_runs (subscription_id, started_at)`, `cloud_resources_deleted` and `cloud_changes_created`).
    Resolved findings of gone resources go too. Ended acceptances are cleared. Cost rows of an unmonitored or
    disconnected subscription go at once.
  - *Migrations:* 00054–00056 create Clouds objects only, with `CHECK`s on IDs, states and kinds. No column can hold a
    client secret. Down drops them, and 00056's down deletes only `cloud.cost.*` rows. 00057 widens the report type,
    and its down refuses while a `cloud` definition exists.
- **The Bicep file** assigns exactly Reader, Security Reader and Cost Management Reader by built-in GUID at
  subscription scope, with `principalType: ServicePrincipal`, and the last two can be turned off. `docs/clouds.md`'s
  az CLI loop assigns the same three, and `az ad sp create-for-rbac` is used without a role.
- **`scripts/security-model-paths.sh`** lists all of `internal/clouds`, the Bicep file, the four migrations and the
  report files. `internal/authz` was already on it. `internal/app/modules_clouds.go` is not (finding 5).

## Out of scope / not reviewed

- Azure's own behaviour: what IMDS does with a system-assigned identity's client ID (finding 5), the order of Activity
  Log pages (finding 3), real error texts, and Cost Management's paging in practice.
- The lab end-to-end test, a real tenant, and the UI in a browser.
- The golden answers under `internal/clouds/azure/testdata/` and the web mocks, other than as test input.
- The design mockups (`docs/design/*.html`). The Metrics design, SPEC §23 and the planned OpenAPI paths, beyond
  finding 13.
- `web/dist` and the images.

## Verdict

**Fix first: finding 1, then cut v0.10.0-rc.1.** No finding is Critical or High. The allowlist holds as the model
states it: no code path sends a method, path, query, body or host that is not on the list. `list*` actions, encoded
or dotted segments, query injection and `nextLink`s to other hosts are refused before a byte leaves the process. The
host is pinned to `management.azure.com` and token requests to `login.microsoftonline.com` or the managed identity
endpoint. The certificate is sealed and never returned, logged or audited. Every route keeps to its role and to the
subscription's scope.

Finding 1 should be fixed before an RC is published, because the scope a grant covers depends on how a subscription
is tagged in Azure: on common tag spellings, an `env!=prod` grant reads and operates production subscriptions. The fix
is small, one normalization and its tests, and it touches a security-model path, so it belongs in the first RC rather
than after it. Findings 2 to 5 are small and should be fixed in the same RC, or accepted by the owner with a sentence
in the model. The Info findings are for the owner to fix or accept. Most need only a corrected sentence in the model.

## Summary

| # | Severity | Title |
|---|---|---|
| 1 | Medium | A subscription's `env` label keeps the tag's case and spaces, so `Env: Prod` is covered by `env!=prod`, not `env=prod` |
| 2 | Low | The 16 MiB answer cap is checked after azcore has read the whole body into memory |
| 3 | Low | A truncated Activity Log run still moves its window forward; the unread changes are lost |
| 4 | Low | An acceptance survives the finding's resolution and silences it again when it comes back |
| 5 | Low | The server's own identity is refused by configured client IDs only, not a system-assigned identity (IMDS behaviour not confirmed) |
| 6 | Info | A `nextLink` is checked against the allowlist, not against the list it continues |
| 7 | Info | Event titles carry NSG ports and text written in Azure |
| 8 | Info | The `env` tag's value reaches reports as the environment label |
| 9 | Info | The token file root admits the server's Kubernetes service account token |
| 10 | Info | `TestAuthzMatrix` checks the Clouds routes against a subscription that does not exist |
| 11 | Info | Token errors are stored in fields every reader of the subscription sees |
| 12 | Info | Every Clouds request counts the resources and findings of every subscription |
| 13 | Info | The M0 Metrics text does not say plainly that none of it is in v0.10 |

## Lab tests (v0.10.0-rc.1 and rc.2)

Both release candidates were tested on 2026-12-20 in the kind lab, upgraded in place, against a real Azure test
subscription. Olympos was the only thing that talked to Azure. rc.1 connected three identities of its own, each
with a certificate: one with Reader only, one with the three read roles, and one that also held Contributor on a
resource group. rc.2 kept the second. **rc.1 passed 13 of 15 tests:** the Cost tab never filled (Medium) and the
tenant's domain was never shown (Low). The role texts also promised more than happened (Low). None of these is a
security defect; #311 fixed them. **rc.2 passed 9 of 9**, with four Low defects in how cost is shown. What the two
tests showed for security:

- **The allowlist in practice.** In both tests every HTTPS call of the server went through a logging proxy in the
  lab. It logged the method, host, path, query keys, `api-version` and status, never headers, tokens or bodies.
  - Azure calls went only to `management.azure.com` and `login.microsoftonline.com`.
  - Each was a `GET` or one of the allowlisted read `POST`s: Resource Graph `resources`, Cost Management `query`
    and `forecast`, and the token. No `PUT`, `PATCH` or `DELETE`, and no path segment starting with `list`. Every
    path and `api-version` is a row of the model's table. rc.2 also made the Consumption budgets `GET`, which rc.1
    never reached.
  - Nothing was refused, and no refusal was logged: Clouds never tried a call outside the list.
  - With the identity that held Contributor, Clouds still sent only reads. It showed the banner on every Clouds
    page, sent `cloud.self_write_access` once and raised the high finding *The Clouds identity can change this
    subscription*.
- **#311's retries.** In rc.2's first cost read, Cost Management answered 429 nine times, with its own headers
  only. Each wait was at least as long as asked, the longest 37 s, and no retry came early. The six months of
  history were read in one run of 4 minutes 23 seconds.
- **The certificate and the identity.**
  - Refused, with nothing saved: a client secret (as a field and as a kind), encrypted PEMs, EC and Ed25519 keys,
    token files outside `/var/run/secrets/`, a tenant that is not a GUID, and the server's own client IDs from
    `AZURE_CLIENT_ID` and `keyVault.managedIdentityClientID`, also in upper case and with spaces. `entra.clientID`
    could not be tested, because the lab signs in without Entra.
  - After connecting, no line of any certificate or private key was found in the server's logs, the proxy's logs,
    a dump of the Clouds and activity tables, or the API's answers, while the thumbprint was found (the positive
    control). The activity row holds the tenant, kind, client ID and thumbprint only.
- **Scope**, with real grants, on both candidates:
  - a grant on `olympos.io/subscription=<id>` read every Clouds route, and one on `env!=prod` read the untagged
    subscription;
  - grants on `env=prod`, `team=payments` and other environments got an empty list and *not found* on every route;
  - only a `security-admin` on the subscription could accept a finding (viewer and operator 403, more than 365
    days 422), and a viewer could not remove an acceptance;
  - only an `operator` could change the Olympos budget and the cost alert rules (viewer and `security-admin` 403).

  The test subscription had no `env` tag, so finding 1's normalization was checked by its unit tests, not in the
  lab.
- **Events and reports.**
  - The `cloud.risky_change` message for a new NSG rule (rc.2) named the change, the resource and the
    subscription, and not who made it. The Changes tab, which readers of the subscription see, shows the caller as
    Azure records it, as the model says.
  - The *Cloud cost & posture* report (both candidates) and the Executive summary (rc.1) were generated with
    template 5, signed and archived. None held a finding's title or remediation, a caller's address, a client or
    tenant ID, a policy assignment's name or an NSG rule's name: only subscription and idle resource names, and
    numbers.
- **What Reader alone could read** (rc.1). With only Reader on the subscription, Azure allowed Defender's plans,
  the posture's Resource Graph queries (Defender's security tables included), Policy, Advisor, the Activity Log and
  Cost Management queries. No identity was refused with *403*. Olympos switches a part off only on a *403*, so
  nothing was switched off. #311 changed the role texts in *Settings › Clouds* and [Clouds](clouds.md) to say so,
  and to assign Security Reader and Cost Management Reader anyway. The forecast and budgets were not reached with
  Reader alone, so whether Reader may read them is not known.
- **Not covered:** managed identity and workload identity federation (the lab used certificates, so finding 5 was
  not tried); a subscription with an `env` tag; an Activity Log over the 20,000-event limit (finding 3); e-mail
  delivery of the reports. The server has no log line or metric of its own Azure calls, so the proxy was the only
  way to see them.

## Final state (v0.10.0)

v0.10.0 has rc.2's code (968e015); only documentation changed after it. The Verdict above describes the code at
111f7dd.

- **Fixed in v0.10.0-rc.1:** findings 1 (Medium), 3 and 4.
- **Open, for a later release:** findings 2 and 5 (Low) and 6 to 13 (Info). The Verdict asked for 2 and 5 to be
  fixed in the first release candidate or accepted with a sentence in the model; neither was done, so the model's
  sentences that memory is bounded by a page (finding 2) and that a system-assigned identity is not offered
  (finding 5) still claim more than the code holds. Finding 2 needs Azure's own TLS peer, or a proxy the server
  trusts, to send an oversized answer; finding 5 depends on what IMDS does, which no one has confirmed.
- **Lab:** rc.1 passed 13 of 15, and #311 fixed what failed; rc.2 passed 9 of 9, with four Low defects in how cost
  is shown and none of Medium or higher. The allowlist held in practice in both: only the two hosts, only reads,
  no `list*` call and no refusal.
- **Verdict for v0.10.0:** no finding is Critical or High, and the one Medium finding is fixed. What is open is Low
  or Info, and is listed in the [changelog](../CHANGELOG.md).
