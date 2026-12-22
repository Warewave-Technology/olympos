# Security review v0.11

Independent review of Metrics (#287) on `main` at df591dc, against v0.10.0 at 86fb22e (`git diff 86fb22e..df591dc`,
354 files, most of them golden answers and web fixtures). It is read against
[`security-model.md`](security-model.md) as it is at df591dc: the section *Metrics: the Prometheus tunnel and
display tokens (v0.11)* and its asset, trust-boundary and people rows. The reviewer did not write the code. The review
was done on 2026-12-21 at df591dc, before v0.11.0-rc.1. What changed after it is under [Resolution](#resolution).
The six squash commits it covers are:

- **M1, 7742c4e: discovery, the filtered tunnel, the guard and the cache.** Prometheus discovery in the agent
  (`internal/agent/prometheus_discovery.go`), `OpenPrometheus` and its allowlist (`internal/agent/prometheus.go`),
  the gateway's per-kind tunnel slots, `internal/promread` (instances, the choice per cluster, the guard, the
  isolation per cluster, the decoder and the 15 s cache). Migration 00060 and the agent's ClusterRole rule.
- **M2, e749d30: dashboards.** The YAML format, the renderer, interpolation (`internal/dashboards/interpolate.go`),
  Metrics home and the Kubernetes dashboards. Migration 00061 and the daily data-in job.
- **M3, 485b23e: component dashboards, context links and the server's own counters.**
- **M4, 87a0e2c: Explore.** `internal/explore`: free PromQL, the role, the rate, the activity row and the history.
  Migration 00062.
- **M5, bd31c9f: the war room and Firing now.** Fan-out panels and `internal/firing`.
- **M6, df591dc: displays.** `internal/displays`, `internal/server/display_auth.go`, the router walk and migration
  00063.

**Method.** The reviewer read [security-review-v0.10.md](security-review-v0.10.md) for format, then the model's
Metrics section (the contract), [`docs/design/metrics-prometheus.md`](design/metrics-prometheus.md) and SPEC
§23. Data flows were followed end to end:

- **The agent:** `stripPrometheus`, `operatorEntry`, `annotationEntry`, `promServicePort`, `endpoints`, `entries`,
  `resolve`, `openPrometheus`, `CheckPrometheusRequest`, `checkPromParams`, `PrometheusHandler`, `promDialControl`,
  `promClient` and `ServePrometheusTunnel`.
- **The gateway:** `DialPrometheus`, `open`, `session.reserve` and `release`, and the dispatch of
  `PrometheusInstances`.
- **The server's reader:** `checkInstance`, `Ingest`, `Choose`, `Load`, `Using`, `Reader.do` and `fetch`, the gate
  (slots, fail-fast, budget, connection), `Plan`, `request`, `key`, the cache and `decode`.
- **Dashboards:** `interpolate.go` (`scan`, `CheckPlacement`, `CheckValues`, `Interpolate`), `RunPanel`,
  `tableRows`, `ExpandLink`, `RunFanPanel` and every handler in `internal/dashboards/api.go`.
- **Explore and Firing now:** every handler in `internal/explore/api.go`, `History`, and every source in
  `internal/firing`.
- **Displays:** `Check`, `startPairing`, `pollPairing`, `me`, `panel`, `firing`, the operator routes, `Revoke`,
  `OfflineJob`, `display_auth.go`, `clientAddr`, `authz.Within` and `CanWithin`, migration 00063 and
  `TestDisplayCannotReachTheAPI`.
- **Configuration, docs and web:** `internal/config` (`Metrics`), `docs/configuration.md#metrics`,
  `docs/openapi.yaml`, `scripts/security-model-paths.sh`, the Helm ClusterRole and chart test, and every new web
  page and component for how it renders Prometheus-sourced strings and links.

Each finding was verified in one of these ways:

- a throwaway Go test in `internal/agent` (findings 1 and 3, and the allowlist and memory checks);
- a throwaway Go test in `internal/promread` that uses the package's own harness: the agent's real handler and
  HTTP/2 server over a `net.Pipe`, in front of a fake Prometheus (findings 2, 4, 5 and 7);
- the same reader against a real Prometheus v3.5.0 in a throwaway container (findings 2 and 9);
- a throwaway Go test in `internal/displays` with the dev PostgreSQL (findings 6 and 8);
- a precise trace through the code, said so in the finding.

**Tests run** (in a `git archive` copy of df591dc; the review's own tests were skipped with `-skip TestReview`):

- `go test -count=1` with `OLYMPOS_REQUIRE_DB=1` of `./internal/promread/... ./internal/displays/...
  ./internal/dashboards/... ./internal/gateway/... ./internal/agent/... ./internal/server/... ./internal/explore/...
  ./internal/firing/...` passed. Without tags, `displays`, `explore` and `firing` have no tests: theirs are
  `//go:build dev`.
- The same with `-tags dev` passed, with no database test skipped.
- `TestAuthzMatrix` (242 routes × 3 principals) and `TestDisplayCannotReachTheAPI` in `./internal/app/` passed with
  `-tags dev`.
- `-race -tags dev` on `promread`, `displays` and `gateway` passed.
- `go vet` of the packages above was clean.
- Web: `vitest run` of the eight Metrics, displays, Explore, context, war room, Prometheus settings, monitoring and
  empty-state test files passed (75 tests).

No command timed out. A Prometheus container ran for about ten minutes on 127.0.0.1:59090; it and its image were
removed. Nothing ran against a Kubernetes cluster or the lab. No product code was changed and nothing was committed.
Every finding was open when the review was written; the Status column and [Resolution](#resolution) say what happened
since.

## Findings

| # | Severity | Finding | Recommendation | Status |
|---|---|---|---|---|
| 1 | Medium | **Anyone who may create a `Prometheus` object in any namespace can become a cluster's automatic Prometheus, the same risk the model rules out for the annotation.** `Choose` takes the only operator instance, else the only one flagged kube-prometheus-stack (`internal/promread/instances.go:191-205`). The flag comes from the object's own labels `app.kubernetes.io/part-of` or `app` (`internal/agent/prometheus_discovery.go:264`). The agent accepts any `Prometheus` object in any namespace, with that namespace's `prometheus-operated` Service and any pod there labelled `operator.prometheus.io/name` or `prometheus` with the object's name (`:255-288`, `:343-391`). It needs no operator to have made either. **Verified** with a throwaway test. A cluster with one Prometheus from a plain operator install (not labelled kube-prometheus-stack) used `monitoring/main` automatically. After a tenant added `team-a/evil` labelled `app.kubernetes.io/part-of: kube-prometheus-stack`, `Choose` picked `team-a/evil` with no admin, and the agent resolved it to the tenant's pod (`10.2.0.9:9090`). With a real kube-prometheus-stack install, the same object makes the choice ambiguous instead (`several_instances`), and Metrics stops on that cluster until an admin chooses. **Who:** anyone with `create` on `prometheuses.monitoring.coreos.com` in some namespace: teams that run their own Prometheus, or namespace admins where the operator's roles are aggregated into `admin`/`edit`. The reviewer did not check the charts' RBAC defaults. **Impact:** every dashboard, the war room, Firing now and every display for that cluster shows what the tenant's server answers. For example, no firing alerts and healthy numbers during an incident. Every viewer's and Explore user's query text goes to the tenant's pod. Nothing records the change: no activity row and no event, because no one chose. The model says the annotation is never chosen automatically because *anyone allowed to annotate a Service in the cluster could otherwise point the dashboards at a server of their own* (`security-model.md:1672-1675`). A `Prometheus` object is the same kind of input and the model does not mention it. | Do not let labels on a cluster object decide the automatic choice. Pin the first automatic choice: store it with `chosen_by` NULL, and from then on use that instance only. When the set of operator instances changes, show *several instances* and ask an admin, with an event. At minimum, drop the kube-prometheus-stack tie-break and choose automatically only when there is exactly one operator instance. Then also require that instance to have had an operator-made StatefulSet pod (`ownerReferences`). Write `metrics.instance.chosen` (actor *Olympos*) whenever the instance in use changes. Add the model's sentence for `Prometheus` objects next to the one for the annotation. | **Fixed** (#319, rc.1): the first automatic choice is pinned and made only when the cluster has exactly one `Prometheus` object; labels never decide; every change writes `metrics.instance.chosen`. Left, and in the model: the first object of a cluster is trusted, and no event goes out |
| 2 | Low | **An answer over `metrics.maxResponseBytes` is never refused with its reason. It ends as a broken tunnel, and that fails every other query in flight on the cluster.** The agent resets the stream at the first byte past the cap (`internal/agent/prometheus.go:427-434`), so the server's decoder, whose cap is the same value, never reads a byte past it. `countingReader` never returns `errTooLarge` (`internal/promread/decode.go:90-101`). The truncated answer is a decode error, and `fetch` then calls `g.drop(cc)`, which closes the cluster's one HTTP/2 connection (`reader.go:287-294`, `gate.go:219-227`). Every other stream on that connection fails. **Verified:** with a 1 MiB cap, a 3 MiB answer to *mallory*'s Explore query gave `503 tunnel_failed`, not `422 bytes`. *alice*'s query, running on the same cluster at the same time, also failed with `tunnel_failed`. With a `Content-Length` over the cap, the agent answers 502 itself and the reader says `prometheus_unreachable` (*The agent could not reach this cluster's Prometheus*). A real Prometheus v3.5.0 sent a 105 KB answer without a `Content-Length` (the agent's client asks for gzip), so the reset path is the usual one. The 422 appeared only when the test gave the agent a larger cap than the server. The package's own test accepts either outcome (`reader_test.go:291-300`). **Who:** any Explore user (`operator` by default), up to 30 times a minute. A dashboard panel near its caps can trigger it without anyone meaning to (500 series × 1,100 points is about 16 MiB). **Impact:** brief outages for everyone on the cluster, including the war room and displays, and a misleading message where the model promises *refused with its reason (422 `{error, refused}`), never cut* (`security-model.md:1758-1760`). Nothing is passed on in part, which holds. | Give the agent a cap a little above the server's, for example the server's plus 64 KiB, so that the server's decoder refuses with `LimitBytes` first. Or have the agent answer a 413 of its own, marked `X-Olympos-Prometheus: refused`, mapped to the bytes refusal. On a single stream's failure, reset that stream (`resp.Body.Close`) and do not drop the connection; drop it only on a connection error. Test both halves: the 422 and that a parallel query survives. | **Fixed** (#319, rc.1): the agent's cap is the server's plus 64 KiB, so the server refuses with 422 `bytes`; one stream's failure ends only that stream |
| 3 | Low | **50 annotated Services push a cluster's Prometheus out of the agent's report and out of `resolve`.** `entries` sorts every instance by ID and keeps the first 50 (`prometheus_discovery.go:248-252`; the server cuts at 50 too, `instances.go:121`). An annotated Service's ID is a hash of a namespace and name its creator chooses (`targetid.PrometheusID`), so a name can be found whose ID sorts before the cluster's Prometheus. **Verified:** 50 Services annotated `olympos.io/prometheus: "true"` in `team-a`, with names picked so that their IDs sort first. The operator instance `monitoring/main` was then missing from the report, and `resolve` refused it with *unknown Prometheus instance*. **Who:** anyone who can create Services in any namespace, which is the usual namespace `edit` role. **Impact:** Metrics on that cluster stops: *chosen_gone* for an admin's choice, or a different automatic outcome (with finding 1, possibly the tenant's). Nothing in Olympos says why. | Never cut the instance in use. Keep every operator instance before any annotation-only one, and cap annotation instances per namespace. Report how many were dropped, show it in *Settings › Clusters & agents*, and send an event when the instance in use is dropped. | **Fixed** (#319, rc.1): `Prometheus` objects come first, then at most 3 annotated Services per namespace and 50 in all; the count left out is in Settings. No event |
| 4 | Low | **One Explore user can stop a cluster's Metrics for everyone, 30 s at a time.** Three timeouts within a minute open the cluster's fail-fast for 30 s (`gate.go:153-167`). Prometheus's own `errorType: timeout` counts (`decode.go:174-176`, `reader.go:280-282`), whoever asked. **Verified:** three Explore queries by *mallory* that Prometheus answered with a timeout. A display's panel right after got `503 not_answering`. **Who:** any Explore user (`operator` by default). Four queries at once per person and 30 a minute are enough to keep the cluster closed, with one activity row per query. **Impact:** dashboards, the war room and displays show *not answering* for that cluster. The model presents fail-fast as protection (`security-model.md:1764-1765`) and its residual risks name a heavy query's cost to Prometheus (`:1831-1832`). It does not say that one person can close a cluster for others. | Count timeouts per principal for the fail-fast, or open it only when timeouts come from at least two principals. Or keep Explore's timeouts out of the cluster-wide count and give Explore its own, lower `timeout` (for example 15 s). Say it in the model's residual risks. | **Fixed** (#319, rc.1): Explore's timeouts count per person and stop only that person's Explore. Left, and in the model: heavy queries can slow Prometheus until the fixed queries time out too |
| 5 | Info | **`metrics.maxResponseBytes` accepts up to 64 MiB, but an answer over 32 MiB can never be read: it is always *busy*.** One cluster's decoding budget is a quarter of 128 MiB (`gate.go:31`, `:100`), and `takeFn` fails past it (`reader.go:262-279`). **Verified:** with `maxResponseBytes` 64 MiB on an idle reader, a 40 MiB answer gave `503 busy`, with `Retry-After: 2`, every time. `docs/configuration.md` gives 1 MiB to 64 MiB. | Cap `metrics.maxResponseBytes` at 32 MiB, or make one cluster's share at least the cap. Map a budget overrun of a single answer to the bytes refusal, not *busy*. | **Fixed** (#319, rc.1): at most 32 MiB |
| 6 | Info | **A display's creator keeps managing it after an admin owns it, and an admin's revoke is not final.** `mayManage` allows the owner, the creator or a global admin (`internal/displays/api.go:92-94`), and `renew`, `revoke` and `remove` check nothing more (`:313-337`, `:463-513`). `pair` refuses only reason `owner_access` to non-admins (`:397-400`). **Verified:** *olga* created and paired a display scoped `env=prod`, then lost `operator` on `env=prod`. The display was suspended, and an admin paired it again and became its owner. *olga*, now an operator on `env=dev` only, could still read it (`can_manage: true`), renew it for 90 days (a `display.renewed` event), revoke it and delete it. Editing was refused. In another test, after an admin revoked a display, its owner paired it again (200). The OpenAPI file says *its owner, or an admin* for each of these routes (`docs/openapi.yaml:2822-2884`). The model says renewal is *by an operator's hand* and is silent on these cases. | Let only the owner or an admin manage a display, and drop `created_by` from `mayManage` and from the list's filter. Require `CanWithin(PermOperate, scope)` for renew, as pairing does. Decide whether an admin's revoke may be undone by the owner: if not, refuse `pair` to non-admins after reason `admin`, as after `owner_access`. | **Fixed in part** (#319, rc.1): only the owner or an admin manages a display. The model says that an owner may undo an admin's revoke, and that renewing does not check `operator` again (the screen's next request does) |
| 7 | Info | **The 128 MiB budget bounds the bytes being decoded, not the memory decoding takes or the answers held after it.** The budget is given back as soon as `decode` returns (`reader.go:274-276`), while the answer lives on in the cache and in the response. Decoding allocates about ten times the answer, because each point is decoded as a `[2]any` of two boxed strings (`decode.go:278-281`). **Measured** (throwaway test): a 15.8 MiB matrix decoded to about 13 MiB of live data (0.83×, so the cache's 2× estimate is safe), with 149 MiB allocated while reading. With `GOMEMLIMIT=819MiB` (the chart's value for a 1 GiB limit), 12 clusters × 8 concurrent ~15 MiB answers peaked at 752 MiB of heap in use. 40 clusters peaked at 754 MiB. Only 9 and 7 answers were served; the rest were *busy*, so the limit held. Both ends of every tunnel ran in that one test process. The model says *Decoded answers hold at most 128 MiB server-wide* (`security-model.md:1760`). | Reword the model and `docs/configuration.md`: the budget limits bytes being decoded at once. Decode samples with a token decoder into `Sample` directly, which saves most of the garbage. Keep the measurement as a test. | **Open**, described: the model and the configuration say that the budget bounds bytes, not memory. The decoder is as it was |
| 8 | Info | **Without a credential, anyone with 20 addresses fills the 100 waiting pairing codes and blocks every pairing for 10 minutes.** `startPairing` counts 5 codes an hour per address and 100 waiting in all (`internal/displays/screen.go:59-74`). **Verified:** 20 addresses × 5 requests, then a real screen got 429. One IPv6 /64 gives enough addresses. Behind `listen.trustedProxyHops`, a client that can reach the server without the proxy chooses its address in `X-Forwarded-For`. No data is exposed. | Count waiting codes per /24 (IPv4) and /64 (IPv6) as well as per address. Or scope the global limit to codes from addresses outside the allowlists of existing displays. Or accept it and say so in the model. | **Accepted**, in the model's residual risks |
| 9 | Info | **The 7-day range guard does not bound what a query reads, and the metric browser has no rate.** `Plan` checks the HTTP range and step only (`guard.go:178-207`, `:248-256`). **Verified** on the real Prometheus: the instant queries `count_over_time(up[365d])` and `max_over_time(rate(…[1m])[7d:1s])` (604,800 steps per series) passed the guard. The model's *Before sending: the range (7 days)* (`security-model.md:1751`) reads as a bound on the data a query can reach. Separately, `/explore/labels`, `/explore/label-values` and `/explore/series` have no per-minute limit and no log (`internal/explore/api.go:326-382`). A `series` call with `{__name__=~".+"}` makes Prometheus walk its whole index, bounded only by 4 at once per person. The model says that these reads are not logged, but not that they are not rate-limited. | Say in the model that range selectors, `offset` and subqueries are bounded only by Prometheus's `timeout` and `--query.max-samples`. Count the browser's reads against Explore's rate, or give them a rate of their own. | **Described** (#319), and for queries narrowed since: Explore estimates a query's samples before it sends it (#321, #323, #325). The browser's reads still have no rate per minute |
| 10 | Info | **`TestAuthzMatrix` reaches none of the per-cluster Metrics routes.** `fill` puts a random UUID into `{id}` (`internal/app/authz_matrix_test.go:196-222`), so `/metrics/dashboards/{id}/panels/{panel}` and `/variables/{name}` answer 404 for an unknown dashboard before any scope check. No route gets `?cluster=`, and Explore gets `{}` as its body. The lists (`/metrics/overview`, `/alerts`, `/firing`, `/instances`) are covered by the leak check. The packages' own tests do check scope (`dashboards/api_test.go:106-144`, `explore/api_test.go:113-130`, `displays/api_test.go`). | Give `fill` a real dashboard and panel ID and `?cluster=<prod>`, and give Explore a body naming the prod cluster. Seed a display owned by the in-scope operator for `/metrics/displays/{id}`. | **Fixed** (#319, rc.1) |
| 11 | Info | **`scripts/security-model-paths.sh` misses files that hold the model's Metrics controls.** It lists `internal/promread`, `internal/displays`, `interpolate.go`, `display_auth.go`, migration 00063, `internal/agent` and the gateway's `session.go` and `gateway.go`. It does not list: `internal/explore` (the role, the rate, the activity row, the history); `internal/dashboards/api.go` and `panels.go` (every scope check of dashboards, the war room and Firing now; `ExpandLink`); `internal/firing` (the display's Firing now scope); `internal/server/server.go`, where `refuseDisplays` is put in front of `/api/v1` (`:101`); `internal/app/modules_metrics.go`; and migrations 00060–00062. | Add them. | **Fixed** (#319, rc.1) |
| 12 | Info | **Sentences of the model that the code at df591dc does not match.** (a) *This section is the contract that milestones M1 … and M6 … implement and the v0.11 security review checks* (`:1647-1648`): for the release it should say what v0.11 does. The *(v0.11)* markers in the headings and the asset, trust-boundary and people rows are right as they are. (b) The informer keeps *five labels* and four fields (`:1741-1743`). It also keeps `externalUrl`'s path, `portName`, `listenLocal`, the UID and the resource version (`prometheus_discovery.go:68-110`). (c) The answer goes back *with `Content-Type: application/json` and no other header* (`:1695`). It also carries `X-Content-Type-Options`, its type is `text/plain` when Prometheus's is not JSON, and Prometheus's status, a 3xx included, is passed on (the `Location` header is dropped, as the reviewer verified). (d) The Explore row records *the range and step, the series and bytes* (`:1775-1777`). The step, series and bytes are recorded only on success, and a 403 or 404 (role or scope) writes no row. (e) Display events *go to Slack* (`:1821-1822`). Migration 00063 routes them only to the channels that had `grant.changed` at upgrade, so an install that routes `grant.changed` later, or has no route, gets none. (f) *The only rows Metrics writes* (`:1653-1655`) leave out `display_pairings`, which keeps each screen's address for an hour. (g) Findings 2, 4, 5, 7 and 9. | Correct each sentence, and add the missing ones. | **Fixed** (#319, rc.1): the sentences are corrected |
| 13 | Info | **A cookie named `olympos_display`, whatever its value, locks a person out of `/api/v1`.** `refuseDisplays` answers 403 to any request that carries the cookie (`display_auth.go:49-54`, `:70-78`). A real display cookie never reaches `/api/v1` (`Path=/display`). But a cookie set for `Path=/` on the parent domain, by a sibling subdomain or an XSS there, makes every API call of that browser fail until the cookie is cleared. **Verified** by trace and by the walk test's own case *a cookie that is not a token*. | Refuse only a cookie whose value has the `olyd1_` prefix, and say so in the model. Or keep the rule and explain the 403 in the UI, so that a person knows to clear the cookie. | **Accepted**, in the model's residual risks: a cookie with the prefix would do the same |
| 14 | Info | **Some per-request costs grow with history or cluster size.** Explore's history groups every `metrics.explore.query` row the person ever wrote (`explore/api.go:420-427`). The log is never purged, at up to 30 rows a minute. Firing now's backup source runs `DISTINCT ON` over every finished run of every enabled job (`firing/firing.go:185-192`), on each refresh of each display and war room. The agent's `resolve` lists every EndpointSlice and Service of the cluster on every proxied request (`prometheus_discovery.go:224-253`, `:343-391`). **Verified** by trace; not measured. | Keep the history's last 50 in a small table, or bound the scan by time. Read the backups' latest run through an index on `(job_id, finished_at DESC)`, or keep the last status on the job. Cache the resolved endpoint for a few seconds. | **Open**, described in the model's residual risks |

## Resolution

The fixes were written by Claude Code, not by the reviewer. Findings 1 to 5 and 10 to 12 were fixed, and 6 in part, in
one pull request after the review, [#319](https://github.com/Warewave-Technology/olympos/pull/319) (9e7e55b), which
ships in v0.11.0-rc.1 as the Verdict asked. Migrations 00064 and 00065. The ways of doing them are Claude Code's
choices, which the owner may overrule ([spec changes](spec-changes.md), row 71).

Three more pull requests fixed what the lab tests of the release candidates found
([#321](https://github.com/Warewave-Technology/olympos/pull/321),
[#323](https://github.com/Warewave-Technology/olympos/pull/323) and
[#325](https://github.com/Warewave-Technology/olympos/pull/325); [spec changes](spec-changes.md), rows 72 to 74). The
part that matters here is the guard: before Explore sends a query it checks its selectors, subqueries and label growth,
asks Prometheus how many series the selectors match, and refuses more than 2,000,000 samples. **The owner decided that
this is a guard against accidents, not a security boundary**: someone with Explore's role who means to exhaust a small
Prometheus can. The model says so, with the controls that are left: the role, the rate, the activity log, and
Prometheus's own limits.

## Second review: the fixes

The code written after this review was itself reviewed on 2026-12-22, again by someone who had not written it: first
`git diff df591dc..0dd5748` (#319, #321, #323 and #325; 0dd5748 is v0.11.0-rc.4), then each commit of the pull request that
fixed what it found, [#327](https://github.com/Warewave-Technology/olympos/pull/327) (152b869), up to a last round without findings. It confirmed that findings
1 to 5 and 10 to 12 are fixed, with gaps in 1, 2 and 3 (now 19, 18 and 20), and that 7, 8, 9, 13, 14 and the rest of 6 are
described in the model as they are. Its verdict on rc.4 was **do not ship**, because of finding 15; so there is an rc.5.

| # | Severity | Finding | Resolution (#327) |
|---|---|---|---|
| 15 | High | To see whether a `__name__=~` regex matches every name, Explore's check compiled it before any slot or budget. One 16 KiB regex of counted repetitions took 361 MiB of the server's memory, six at once 1.3 GiB: a person with Explore's role on one cluster could end the server for all. | Only a regex of at most 256 bytes of ASCII without `{` or `\` is tried. Any other is taken to name some metrics, and the count of its series decides. |
| 16 | Medium | The activity row was written with the request's context, so a query whose caller closed the connection ran without one. | The row has a context of its own (`caller_left`). A server killed while a query runs still loses that row; the model says so. |
| 17 | Low | A refused query was logged whole, up to 1 MiB; one with a NUL byte gave 500 and no row. | At most 16 KiB with the full length; a NUL byte is 422 before the reader. |
| 18 | Low | With all 8 streams of a cluster taken, one unreadable answer closed the connection under the 7 others. | The server asks for the connection's state, reserves its stream, and waits at most 2 s for one. |
| 19 | Low | The last one left of several `Prometheus` objects was pinned without an admin. | The server remembers that there were several until an admin chooses (migration 00066). |
| 20 | Info | One annotated Service too many hid that the instance in use was gone. | It is kept only when the report is full where that instance would be. |
| 21 | Info | A panic while reading an answer ended the server. | It fails that query and is logged. |
| 22 | Info | One person can take all of a cluster's shared Explore samples. | Described in the model: others get *busy*, dashboards are not affected. |
| 23 | High | The same check copied the strings of nested parentheses from level to level: 4,096 parentheses around 4,095 empty strings took up to 517 MiB. In rc.2 to rc.4; the first round had timed this input, not measured its memory. | Two strings and a number per parenthesis. A test bounds the memory and the time of every pair of the lexer's pieces, repeated and nested (at most 2.5 MiB). |
| 24 | Info | *Firing now* did not name a cluster whose agent is too old or whose instance has TLS. | Every cluster whose Prometheus in use cannot be read is named. |
| 25 | Medium | A short regex that ignores case over all of Unicode took 45 ms to compile, a 16 KiB query of them 5 s of CPU. | See 15: ASCII only. |
| 26 | Info | A gone instance was not named when the agent was too old as well. | It is named. |

None of these was in a final release: v0.10.0 has no Metrics, and 15, 23 and 25 came with rc.2.

**Not reviewed:** the web changes after df591dc, the built-in dashboards' changed queries, and behaviour against a real
Prometheus, which the lab tests below cover.

## Accepted trade-offs

These are as described and stated in the docs. They are not findings.

- **Metrics are not sensitive, by owner decision.** Viewers in a cluster's scope see every namespace's aggregates on
  dashboards. Explore users see any series of that cluster's Prometheus. Grants are cluster label selectors. Olympos
  has no namespace-scoped grant, so no namespace isolation is claimed, and the model says what a cluster-scoped Explore
  user can see. `metrics.exploreRole: admin` is the control.
- **An admin who chooses an annotation-only instance trusts whoever controls that Service.** The dashboards show what
  it answers.
- **Explore runs any read-only PromQL** that Prometheus's `timeout` and `--query.max-samples` allow, logged one row
  per run, append-only. Within findings 4 and 9.
- **A display token is a bearer credential.** It works from any address unless the display has an allowlist, also as
  `Authorization: Bearer`, until it is revoked or expires (90 days). The list shows *last seen* and its address.
- **`last_seen` and the screen's address** are written at most once a minute, or when the address changes. The
  pairing event and row carry the screen's address.
- **Firing now shows Olympos's own alerts in the caller's scope.** This includes runtime incidents' rule names and
  workload names, and synthetic fleet alerts when one of the scenario's clusters is in scope, as Synthetic itself
  does.

## Residual risks

What remains after the findings are fixed, for the model's residual risks:

- **Scope follows the Prometheus that answers, not where the series come from.** A cluster whose Prometheus federates,
  remote-reads or scrapes other clusters shows their series to everyone who may read that cluster. Owner decision 1
  says there is no central Prometheus today. The model should say this for installs that add one.
- **Whoever runs the chosen Prometheus decides what Olympos shows.** After finding 1, that is the operator's own
  instance or an admin's choice. A compromised Prometheus pod can still answer anything within the caps, and the
  queries it is sent reveal what people look at.
- **Heavy queries cost the cluster's Prometheus** up to its `timeout` and `--query.max-samples`, 8 at once per
  cluster. Explore's role, rate and log are the controls (findings 4 and 9).
- **A stolen display token** reads its playlist and Firing now in its scope until revoked or expired. Mitigations: the
  IP allowlist, the `HttpOnly` cookie, *last seen* and revoke. `X-Forwarded-For` is trusted per
  `listen.trustedProxyHops`. A client that can reach the server without the proxy chooses its address and so passes
  any allowlist. This is not new in v0.11, but displays add an allowlist that depends on it.

## Checked and found sound

- **The allowlist (`CheckPrometheusRequest`).**
  - *Method and headers:* `GET`, or `POST` with `application/x-www-form-urlencoded` (charset UTF-8 only, no other
    parameter). `HEAD`, `PUT` and every other method are refused, and so are the three override headers
    (whatever their value) and `Upgrade`/`Connection: upgrade`.
  - *Path:* compared byte for byte after Go's parse, and `RequestURI` must equal the decoded path, so `%71uery` and
    `query%2F` are refused. `..`, `.`, `//`, `;`, `\`, a trailing slash, case changes, bytes outside printable ASCII,
    a fragment, `*` and absolute-form targets are refused. `<name>` of a label's values matches the label grammar, so
    `label/a/b/values` and `label/../values` are refused.
  - *Parameters:* `query` twice, `Query`, `query[]`, `lookback_delta`, `stats`, `limit` on a query, `_method`, `;`,
    `#`, a NUL, `timeout` over 30 s or as `1y`, `step` under 1 s, `time=1e9`, and 21 `match[]` are refused. An
    encoded `%26stats%3Dall` stays inside `query`. The form is rebuilt with `url.Values.Encode`, and a POST carries no
    URL query.
  - *Bodies:* a body on `GET` is refused, also when chunked. A POST over 64 KiB is refused, also when chunked
    (`LimitReader(64 KiB + 1)`). `query` is at most 16 KiB.
  - *Tests:* every case above was run through the filter and, for raw `:path` values, over the real HTTP/2 tunnel.
    The package's tables, fuzzing and `TestPrometheusAllowlistMatchesTheDocs` pass.
- **What reaches Prometheus.** A fresh request to `http://<pod IP>:<port><prefix><path>` with only `Accept`,
  `User-Agent` and, for POST, `Content-Type`, from a client with no proxy, no redirect and a dial control that refuses
  loopback, link-local, unspecified and multicast addresses. The answer comes back with only `Content-Type` and
  `X-Content-Type-Options`: `Location` and `Set-Cookie` were dropped in the test.
- **Where the agent dials.** Only an instance in its own discovered set, re-resolved on every request. Only ready
  endpoints of controller-made EndpointSlices whose pod the agent caches, is running, is not on the host network,
  holds that address and (for an operator instance) carries the instance's label in its namespace. A route prefix
  must match `^(/[A-Za-z0-9._~-]+)*$` without dot segments, on the agent and again on the server. TLS and
  `listenLocal` instances are refused. The server recomputes each ID and drops a mismatch. The server never sends an
  address. Within findings 1 and 3.
- **RBAC.** One new rule, `list` and `watch` on `prometheuses` (`TestAgentMetricsRBAC`). The informer's transform
  drops remote write, scrape secrets, alerting and storage (`TestPrometheusDiscoveryReport`'s `remoteWrite`
  fixture).
- **Streams, slots and the agent's memory.** At most 8 streams per tunnel, 2 Prometheus tunnels per agent and per
  cluster in the gateway, counted apart from the queue monitors' and within `MaxTunnels`. HTTP/2 frame, header and
  upload sizes are bounded. **Measured:** 2 tunnels × 8 streams of 64 MiB answers peaked at 143 MiB of heap, with
  both ends in one process; the agent's limit is 1 GiB.
- **The guard and the cache.** Range, points, series, query length and the list cap (10,000, asked as `limit+1`)
  refuse with their reason. Within findings 2, 5 and 9. The cache key is the cluster, the instance, the endpoint,
  the series cap and the encoded request, so the scope is the cluster. Every caller checks the cluster's scope and
  role before `Reader.Do`: `cluster`, `clusterFor`, `ScopedClusters` and the display's `scope.Matches`. An answer
  cached for one person reaches another only within the same cluster. Singleflight followers share the leader's
  answer only for the same key.
- **Interpolation.** Variables are allowed only inside double-quoted matchers in braces. All and Multi values are
  allowed only in `=~`/`!~`. Values are 1–1,024 bytes of UTF-8 without NUL, at most 100, and are `QuoteMeta`d in
  regex matchers and then `strconv.Quote`d, whose escapes PromQL's lexer reads the same way. The property test
  passes. Row links use `url.QueryEscape` on templates fixed by the definitions.
- **Scope of every Metrics route.** Panels, variables, overview, alerts, Firing now, the war room, Explore and the
  browser all check scope: 404 outside it, 403 below the Explore role. A person's war room fans out over
  `ScopedClusters(PermRead)`, and a display's over its own scope, checked against its owner's grant on every
  request. A display's single-cluster item is refused once its cluster leaves the scope. The vault, Queues and
  Backups entry points use the same routes. Only global admins may choose an instance, with an activity row.
- **Explore.** `metrics.exploreRole` maps to read, operate or admin on the cluster. The rate is per person, and a
  429 is only counted. A row is written for every run that reaches the reader, refusals and errors included, and a
  failure to write it fails the request. The history is the caller's own rows on clusters still in scope with the
  Explore role. It stores and returns only the query text, cluster and time.
- **Displays.**
  - *Secrets:* the token is `olyd1_` plus 32 bytes from `crypto/rand`, stored as SHA-256 and sent only in an
    `HttpOnly`, `Secure`, `SameSite=Strict` cookie with `Path=/display`. The code (31⁶ ≈ 8.9 × 10⁸) and the claim
    secret are stored hashed, and the code is cleared on use.
  - *Pairing and expiry:* the claim cookie gets the token once. Re-pairing ends the earlier token. Revoke and
    delete end it at the next request. The token expires after 90 days. Suspension for `owner_access` is
    automatic, with an event.
  - *Allowlist:* the IP allowlist uses `netip` with v4-mapped addresses unmapped.
  - *The `/api/v1` refusal:* `refuseDisplays` runs before `authenticate` for every method under `/api/v1`. The walk
    covers every registered route and method, with the cookie and the bearer, with and without a session. It is
    `//go:build dev`, and it ran.
  - *What a display reads:* only the playlist item's dashboard, panel, variables, cluster and range. A query string
    on a panel is 403.
  - *Events and job:* the four events and their rows are emitted. The offline job sends once per spell and deletes
    pairing rows after an hour.
  - Within findings 6, 8 and 13.
- **Web.** No `dangerouslySetInnerHTML`, `innerHTML` or data-built `href` in the Metrics, Explore, war room, display or
  settings pages. Labels, legends, panel titles, alert summaries and Explore results are React text. Row links go
  through `SpaLink` from server-built paths. The display page never sees its token, and nothing puts a token or a
  code in a URL.
- **Configuration.** Every `metrics.*` default and bound in `internal/config` matches `docs/configuration.md`, except
  the effective ceiling of finding 5. Values over a ceiling stop the server.
- **OpenAPI.** Every new route under `/metrics` is in `docs/openapi.yaml`, and the display API is under
  `x-display-paths`. Within finding 6.
- **Migrations 00060–00063.** They create Metrics objects only, with `CHECK`s on IDs, kinds and reasons, and
  `ON DELETE CASCADE` from clusters. Down drops them. 00063 copies `grant.changed` routes to the four display
  events (within finding 12e).

## Out of scope / not reviewed

- The lab end-to-end test, a real cluster with kube-prometheus-stack, and the UI in a browser.
- The charts' RBAC defaults for the Prometheus Operator's CRDs (finding 1's *who*).
- Prometheus's own behaviour beyond what the throwaway container showed: `--query.max-samples`, its timeouts under
  load, and whether it gzips every API answer.
- The correctness of the built-in dashboards' PromQL, the golden answers under `internal/dashboards/testdata/`, and
  the web mocks and fixtures, other than as test input.
- The design mockups (`docs/design/*.html`), `web/dist` and the images.

## Verdict

**Fix first: finding 1, then cut v0.11.0-rc.1.** No finding is Critical or High. The tunnel holds as the model states
it. No method, path, parameter, header or body outside the list reaches Prometheus. Encoded, dotted, doubled,
cased and smuggled variants are refused. The agent dials only ready pod addresses of instances it discovered, never
an address the server names. The guard, the per-cluster isolation and the cache keep to the caller's cluster scope.
A display cannot reach `/api/v1`, reads only its playlist in a scope its owner still holds, and is stopped by
revoke, expiry, the allowlist and the owner's loss of access.

Finding 1 should be fixed before an RC is published. Without any admin action, a tenant with a common permission
decides what every dashboard, the war room, Firing now and the displays of a cluster show, and nothing records
it. The model rules out the same risk for the annotation, and the fix is small and in `internal/promread`, a
security-model path. Findings 2 to 4 are small and should be fixed in the same RC, or accepted by the owner with a
sentence in the model. The Info findings are for the owner to fix or accept; most need only a corrected sentence
in the model or the OpenAPI file.

## Summary

| # | Severity | Title |
|---|---|---|
| 1 | Medium | A tenant's `Prometheus` object labelled kube-prometheus-stack becomes a cluster's automatic Prometheus |
| 2 | Low | An answer over `maxResponseBytes` is never refused with its reason, and it drops every other query on the cluster |
| 3 | Low | 50 annotated Services push a cluster's Prometheus out of the agent's report |
| 4 | Low | One Explore user can stop a cluster's Metrics for everyone, 30 s at a time |
| 5 | Info | `maxResponseBytes` over 32 MiB can never be read: always *busy* |
| 6 | Info | A display's creator keeps managing it after an admin owns it; an admin's revoke is not final |
| 7 | Info | The 128 MiB budget bounds bytes being decoded, not decoding's memory (measured) |
| 8 | Info | Without a credential, 20 addresses block every display pairing for 10 minutes |
| 9 | Info | The 7-day range does not bound look-back or subqueries; the metric browser has no rate |
| 10 | Info | `TestAuthzMatrix` reaches none of the per-cluster Metrics routes |
| 11 | Info | `security-model-paths.sh` misses Explore, the dashboards API, Firing now and the `/api/v1` wiring |
| 12 | Info | Model sentences the code does not match (contract wording, informer fields, headers, Explore row, event routes) |
| 13 | Info | Any cookie named `olympos_display` locks a person out of `/api/v1` |
| 14 | Info | Per-request costs grow with Explore history, backup runs and the cluster's EndpointSlices |

## Lab tests (v0.11.0-rc.1 to rc.5)

The five release candidates were tested from 2026-12-21 to 2026-12-23 in the two kind clusters of the lab, upgraded in
place, with the published agent and probe images. One cluster ran kube-prometheus-stack (Prometheus 3.17, a 1 GiB
memory limit, about 63,000 series), the other a plain Prometheus found by its annotation.

| | Passed | What failed |
|---|---|---|
| rc.1 | 14 of 15 | Docs. Also a **Medium** defect: one Explore query could end the cluster's Prometheus |
| rc.2 | 6 of 8 | Explore (the Medium again, by another spelling), docs |
| rc.3 | 4 of 7 | Explore (the Medium again, by queries written to get past the count, and by the count itself), the war room (Low), docs |
| rc.4 | 5 of 6 | Docs. Two Low defects, fixed in rc.5 |
| rc.5 | 10 of 10 | One Low defect outside security, below |

What they showed for security:

- **The tunnel in practice** (rc.1). Prometheus's own request counters named only the read paths of the allowlist, apart
  from the cluster's own probes and scrapes. Nothing was refused. The NetworkPolicy example of
  [installing](install.md#prometheus-for-metrics) kept another pod out while Explore went on.
- **The automatic choice** (finding 1, rc.1). A second `Prometheus` object labelled as kube-prometheus-stack's did not
  change the instance in use. Settings showed it as found since. With *Automatic* chosen while both existed, no
  instance was used. An instance found only by its annotation was used only after an admin chose it.
- **The size cap** (finding 2, rc.1). Three oversize Explore queries got 422 `bytes`, while every dashboard read that ran
  beside them answered.
- **Timeouts** (finding 4, rc.1 and rc.4). Three timeouts stopped one person's Explore; another person's Explore and the
  dashboards went on.
- **Scope** (rc.1), with real grants: five people, 22 calls each. Lists held only the clusters in scope, every route of
  a cluster outside it answered 404, and viewers got 403 on Explore and displays.
- **Displays** (rc.1 and rc.2). A display's token got 403 on nine `/api/v1` routes, as a cookie and as a bearer. The
  allowlist, revoke, expiry after renewal, and the owner's loss of `operator` worked as the model says. Once an admin had
  paired the display again, its creator got 404. One suspension sends one event since rc.2.
- **Explore and Prometheus.** In the tests of rc.1, rc.2 and rc.3, queries made the 1 GiB Prometheus restart seven times in
  all. In rc.4's test none did: the queries that had done it are refused, 60 careless ones and the heaviest that pass left it
  running, and all 117 dashboard queries still answer in Explore.
- **Left by rc.4 (Low), fixed in rc.5.** An instant query with a long range was not counted: four at once, sent by an API
  client, held Prometheus at 959 MiB of 1,024 for 30 s and slowed the dashboards to about 4 s. *Firing now* did not name a
  cluster whose Prometheus had no ready pod.
- **The second review's findings, live** (rc.5).
  - *15, 23 and 25:* bursts of 30 and 60 hostile queries by one and by two people, with the regexes, the nested parentheses and
    the wide classes above, left the server at 232 MiB of its 1 GiB. Other pages answered within 0.11 s, and another person's
    query on the other cluster within 0.02 s.
  - *16 and 17:* a query whose caller left had its row (`caller_left`), from curl and from a closed tab. A 900 KB query was
    logged with 16 KiB of its text and its length, and a NUL byte got 422.
  - *18:* a timeout and answers over the series and size limits ran beside 63 slow queries, and all of those answered.
  - *19 and 20:* the last of two `Prometheus` objects stayed unused until an admin chose, also after the agent restarted, and an
    instance deleted beside four annotated Services was *gone* within 5 s, with its row.
  - *24:* a cluster with no ready pod, or whose instance was gone or had TLS, was named; *None* was not.
  - Migration 00066 ran down and up on a copy of the lab's database.
- **Left in rc.5.** The *Choose Prometheus* dialog cannot save *Automatic* while a cluster waits for an admin (Low; the instance
  itself can be chosen). Prometheus compiles a query's regexes too: one query of 16 KB, written for it, took 350 MiB of the
  lab's Prometheus, which is within the trade-off above. A control character other than NUL in a query gives a misleading 503.
- **Not covered:** an agent and a Prometheus on a cluster with thousands of nodes; Prometheus Agent mode, Thanos, Mimir
  or VictoriaMetrics; findings 3, 8, 13 and 21 in the lab, and in *Firing now* an agent that
  is too old.

## Final state (v0.11.0)

v0.11.0 has the code of v0.11.0-rc.5 (152b869): after it, only the changelog, the README and pages under `docs/` changed, not
the security model. No Critical, High or Medium finding of either review is open. Findings 7, 8, 9, 13, 14, 22 and the rest of
6 are described in the model and left as they are.
