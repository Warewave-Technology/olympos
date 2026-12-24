# Monitoring › Metrics: ready dashboards on each cluster's Prometheus, war room and displays

Status: **approved by the owner on 2026-12-18.**
Mockups: `metrics-home.html`, `metrics-dashboard-cluster.html`, `metrics-dashboard-postgresql.html`, `metrics-explore.html`, `war-room.html` (1920×1080), `metrics-displays.html`. Same rules as SPEC §15. Refresh control as in `ui-refresh.md`.

## Goal
A real monitoring area inside Olympos, simpler than Grafana: **ready dashboards** for Kubernetes and for the components Olympos already knows, read from **each cluster's own Prometheus** through the agent, plus a **war room** view that operators can put on a TV.

## Owner decisions [decided]
1. Clusters run **kube-prometheus-stack** (Prometheus Operator, kube-state-metrics, node-exporter, kubelet/cAdvisor). **No central Prometheus** (no Thanos/Mimir/VictoriaMetrics) today.
2. **Ready, built-in dashboards** for Kubernetes and for these components: PostgreSQL, Vault/OpenBao, ClickHouse, NATS, Kyverno, Falco, Olympos agent and probe. **If Prometheus has the metrics, a dashboard fills; if not, its panels show "No data". That is fine and expected**; no setup wizard is needed to use the rest.
3. **Explore (free PromQL) is in v1.** The owner states that metrics carry no sensitive data. Defaults: `operator` and up, every query in the activity log.
4. **War room:** operators can show dashboards on a screen in a room. Screens are **paired displays** with their own narrow read-only token, never a user's session.
5. Read-only. Olympos never writes to Prometheus, never installs or configures Prometheus or exporters, never stores raw metrics.

## How data is read
- **Discovery (agent):** every `monitoring.coreos.com/v1` `Prometheus` object the agent can list → its governing Service (`prometheus-operated` or the stack's `*-prometheus` Service) on the web port. Fallback for non-operator installs: a Service annotated `olympos.io/prometheus: "true"` (+ optional `olympos.io/prometheus-port`). The agent needs `list/watch` on `prometheuses.monitoring.coreos.com` (add to its ClusterRole; read-only). Several Prometheus objects in one cluster → the user picks one per cluster in *Settings › Clusters & agents* (default: the only Prometheus Operator instance, pinned once chosen; see *Changes after approval*, 22).
- **Tunnel (agent):** a new filtered tunnel type, like the Queues monitor tunnel. Allowed: `GET` and `POST` (form-encoded, Prometheus accepts both for queries) on **only**:
  `/api/v1/query`, `/api/v1/query_range`, `/api/v1/series`, `/api/v1/labels`, `/api/v1/label/<name>/values`, `/api/v1/alerts`, `/api/v1/rules`, `/api/v1/status/buildinfo`, `/api/v1/status/runtimeinfo`.
  **Refused:** `/api/v1/admin/*` (delete series, snapshot, clean tombstones), `/federate`, `/api/v1/read`, `/api/v1/write`, `/api/v1/otlp/*`, `/-/reload`, `/-/quit`, `/api/v1/targets` (large; use `up` instead), `/api/v1/status/config` and `/api/v1/status/flags` (config can hold secrets), anything else. Path normalisation, decoding and method-override protection exactly like the API proxy and queue filters; fuzz tests.
- **Server-side query guard** (before the query leaves the server), all configurable with these defaults:
  - range ≤ 7 d (dashboards) / 7 d (Explore); step chosen so points per series ≤ 1,100 for dashboards and ≤ 11,000 for Explore;
  - Prometheus `timeout` 30 s; response size cap 16 MiB; series cap 500 (dashboards) / 2,000 (Explore); over a cap → **refused with the reason**, never silently cut;
  - per-cluster concurrency limit (default 8 queries in flight) and per-user rate limit for Explore (30/min);
  - a cluster whose Prometheus is slow or down never blocks other clusters (same lesson as the Queues reviews: bound everything, isolate clusters).
- **Cache:** identical (query, range rounded to step, cluster) results cached 15 s; dashboards with auto refresh share it, so a war room plus ten viewers do not multiply load.
- **No metric storage in Olympos.** History is whatever the cluster's Prometheus retains. (Daily rollups that reports already keep stay as they are.)

## Dashboards
- Built-in dashboards are **versioned definitions in the Olympos repository** (YAML or JSON, one file each, schema below), loaded at start, shown as "built-in · vN". Not editable in v1.
- **Panel types:** `stat` (value + unit + optional sparkline + thresholds), `timeseries` (lines, optional area, threshold line, legend with last value), `bar`, `gauge`, `table` (instant query → rows), `text`. Each panel: title, subtitle, PromQL query(ies) with legend template, unit, thresholds, span (12-column grid), links (e.g. to a Backups or Vaults object).
- **Variables:** `cluster` (always), and per dashboard `label_values(...)` variables such as namespace, workload, pod, node, instance, database. URL holds variables, range and refresh.
- **Requirements:** each dashboard lists the metric names it needs. *Metrics home* shows, per cluster, whether they were found today (one cheap `series` check per dashboard per cluster per day, cached).
- **Empty panels:** "No data" plus the metric the panel expected and an optional one-line hint (e.g. "enable pg_stat_statements in the exporter"). No error styling.
- **Panel menu:** Explore this query (operator+), copy query, copy as panel JSON, full screen.
- **Synced crosshair** within a dashboard; click a legend entry to isolate a series.

### v1 dashboard set
| Dashboard | Main panels | Typical sources |
|---|---|---|
| Kubernetes · Cluster | nodes, pods by phase, CPU/memory used vs requests vs allocatable, CPU by namespace, node CPU, restarts, OOM kills, network, volumes filling up (`predict_linear` 6 h), top throttled pods | kube-state-metrics, node-exporter, cAdvisor |
| Kubernetes · Nodes | CPU, load, memory, disk IO, filesystem usage and days until full, network, pressure conditions | node-exporter, kube-state-metrics |
| Kubernetes · Namespaces & workloads | usage vs requests/limits, throttling, restarts, network per workload | cAdvisor, kube-state-metrics |
| Kubernetes · Pod | per container CPU, memory, throttling, restarts, network | cAdvisor, kube-state-metrics |
| Kubernetes · Volumes | PVC used, inodes, days until full | kubelet volume stats |
| Kubernetes · CoreDNS | queries, response codes, latency, cache hit | CoreDNS |
| Kubernetes · Traefik | requests, 4xx/5xx rate, p95/p99 latency per service, open connections, days until certificates expire (in place of Ingress NGINX, a project retired in March 2026) | Traefik |
| Prometheus | targets up, scrape failures, rule evaluation failures, TSDB head series, storage | Prometheus self |
| PostgreSQL | up, connections by state vs max, TPS, rollbacks, replication lag, cache hit, locks, longest transaction, slow and most called queries | postgres_exporter, CloudNativePG |
| Vault · OpenBao | sealed, active node, request latency, tokens, leases, raft commit time and peers | `/v1/sys/metrics` |
| ClickHouse | queries/s, failed queries, inserts, merges, parts per table, replication queue, memory | ClickHouse `/metrics` |
| NATS | msgs/bytes, connections, slow consumers, JetStream storage, consumer pending history | prometheus-nats-exporter, surveyor |
| Kyverno | policy results, admission request latency, background scans | Kyverno |
| Falco | events by rule and priority, drops | Falco metrics |
| Olympos agent & probe | tunnel sessions, reconnects, probe runs | Olympos own metrics (if scraped) |

Exact queries: written by Claude Code from the upstream exporters' metric names, with comments naming the exporter and version they were checked against. Golden tests per dashboard against recorded Prometheus responses.

### Context links
Show the matching panels as a **Metrics** tab on existing pages: a Backups target (PostgreSQL / ClickHouse / Vault instance → that dashboard with the instance variable set), a Vault, a Queues NATS cluster (NATS dashboard, 7-day history). The tab only appears when the cluster has a Prometheus.

## Firing alerts
- *Metrics home* lists alerts firing in each cluster's Prometheus (`/api/v1/alerts`): severity, name, cluster, key labels, for how long. Read-only, informational; Alertmanager keeps sending them as today. Olympos does not route Prometheus alerts to Slack in v1.
- The war room merges these with **Olympos's own alerts** (Queues, Backups, Synthetic, Runtime, Clouds) into one "Firing now" list, Olympos ones labelled as such.

## Explore
Cluster picker, PromQL editor with syntax highlighting, metric browser (`labels`, `label values`), history (own last 50 queries), graph and table views, stats per series (last/min/max/mean), copy as panel JSON. `operator` and up by default (configurable to `viewer`). Every query → activity log (user, cluster, query text, range, result size, duration). Guard limits as above; refusals explain which limit.

## War room and displays
- **War room** is a built-in full-screen layout (no navigation), made for 1920×1080 and readable from distance: header with title, playlist position, next screen and countdown, last update, clock; one tile per cluster (status from Olympos health + Prometheus alerts, CPU, memory, not ready pods, restarts 1 h, alert summary, env badge); large charts (ingress 5xx rate per cluster, NATS consumer pending, PostgreSQL replication lag); "Firing now" list. Charts and tiles are dashboard panels in a TV-sized layout, so the war room is itself a built-in dashboard with `layout: tv`.
- Any user can open *War room* full screen in their own browser (normal session, normal scope).
- **Displays** (Monitoring › Displays) are for unattended screens:
  - A display has a name, a **playlist** (ordered dashboards with fixed variables), rotation interval, **allowed cluster scope** (labels, e.g. `env=prod`) and an optional IP allowlist.
  - **Pairing:** the TV opens `/display`, which shows a short code (e.g. `K7Q-4MX`, 10 min, single use). An `operator` enters it on the display's page. The server issues a **display token**: random, stored hashed, bound to that display, valid **90 days** (renewable), revocable.
  - A display token can read **only** the dashboards in its playlist, within its cluster scope, through a dedicated read-only API. No Explore, no other pages, no Vaults, no settings, no activity log, no user data. It is not a user session and never becomes one.
  - Pairing, revoke, token renewal and "offline > 24 h" go to the activity log and are sent as events (`display.paired`, `display.revoked`, `display.renewed`, `display.offline`), which the upgrade to v0.11 routes to the channels that get `grant.changed` (see 25).
  - Display list: name, playlist, paired when and by whom, last seen (IP, time), status (online/offline). Admins see and revoke all; operators manage the ones they own: created, or paired last (see 18 and 25).
  - The display page keeps working through short outages (last data stays, "updated … ago" turns amber after 2 refreshes, red after 5 min).

## Roles
- Built-in dashboards and war room: `viewer` and up within their cluster scope.
- Explore: `operator` and up (setting: `metrics.exploreRole`).
- Displays: create/pair/revoke own: `operator`; all: `admin`.
- Choosing the Prometheus per cluster: `admin`.

## Security model notes (`docs/security-model.md`)
New tunnel type with an allowlist; status/config/flags endpoints excluded because they can contain credentials; admin and write endpoints excluded; display tokens as a new kind of principal with read-only, scope-limited, playlist-limited rights; Explore queries logged. Metrics are treated as non-sensitive by owner decision, which the document must state so a customer with sensitive labels can restrict Explore to admins.

## Tests
- Tunnel filter: allowed paths and methods pass; every refused path above refused, including encoded and method-override variants; fuzz.
- Guard: range, points, series, size, timeout, concurrency and rate limits each refuse with a reason; a slow Prometheus in one cluster does not delay others.
- Cache shared between viewers (one upstream query for N identical panel requests within 15 s).
- Each built-in dashboard: golden responses from kube-prometheus-stack (current major) and each exporter; panels with missing metrics render "No data" with the metric name.
- Displays: pairing code single use and expiry; token limited to playlist and scope (attempts to read another dashboard, another cluster, Explore or any other API → 403); revoke takes effect on the next request; offline event.
- Lab e2e: kube-prometheus-stack in the lab cluster; Cluster dashboard fills; PostgreSQL dashboard fills from postgres_exporter with the slow-query panels empty; a crash-looping pod shows in restarts and in Firing now; a paired headless browser display rotates its playlist and loses access after revoke.

## Out of scope (v1)
User-made dashboards and Grafana JSON import (the panel JSON from Explore prepares for it); central Thanos/Mimir/VictoriaMetrics endpoints reached from the server (needs credentials, own design); routing Prometheus alerts through Olympos notifications; logs and traces.

## Changes after approval
Recorded in milestone M0 (2026-12-19). Decisions 1–5 are the owner's of 2026-12-19, approved with the plan; the rest are Claude Code's choices while writing the contracts, which the owner may overrule. Each is in `SPEC.md` §23 and `docs/spec-changes.md` (row 67).

1. **When it merges (owner decision 1).** M0 merges after Clouds' C0; M1–M6 only after v0.10.0 is tagged, so that v0.10's security-model RC carries no half-built tunnel. Target release: v0.11.0.
2. **Explore and the activity log (owner decision 2).** One `metrics.explore.query` row per run, auto refreshes included, kept as the log is (append-only, never purged). So that refreshes do not fill the log, Explore's auto refresh offers only *off*, 1 min and 5 min; `metrics-explore.html` now shows *Auto: off*.
3. **A display whose creator loses `operator` (owner decision 3)** is suspended (`display.revoked`, reason `owner_access`) until an admin pairs it again.
4. **Annotation-only instances are never picked automatically (owner decision 4).** Without an admin's choice a cluster uses its only Prometheus Operator instance, else its only kube-prometheus-stack instance; one found only through `olympos.io/prometheus` needs an admin, because anyone who can annotate a Service could otherwise decide what the dashboards show. (The kube-prometheus-stack fallback was dropped before the RC: see 22.)
5. **Renewal is by hand (owner decision 5).** An operator renews a display for another 90 days; the list and the screen show *expires in N days* from day 14. Renewal sends `display.renewed`, an event the design did not name.
6. **Explore's series cap is 2,000**, as *Server-side query guard* says; the mockup said 500 (the dashboards' cap) and is corrected.
7. **Package names:** `internal/promread` (the guard, the isolation and the cache), `internal/dashboards` and `internal/displays`, because `internal/metrics` already holds Olympos's own `/metrics`.
8. **One HTTP/2 connection per cluster in the tunnel, at most 8 streams.** A stalled query holds a stream, not the tunnel, and nothing unrelated waits behind it (the lesson of #285). Eight HTTP/1.1 tunnels would take half of the agent's 16, which backups need. The gateway reserves Prometheus tunnels apart from Queues' monitor tunnels.
9. **The guard has no PromQL parser.** It checks the range, the step, the query's length, the role and the rate before sending, and the series and bytes while reading; Prometheus's own `timeout` and `--query.max-samples` bound the work. A refusal is 422 `{error, refused: {limit, max, got}}`, shown in grey.
10. **No TLS or authenticated Prometheus in v1**, shown as *TLS: not supported*, as NATS's HTTPS monitoring port is in Queues. The agent never holds a Prometheus credential.
11. **Dashboard definitions are YAML**, one file per dashboard in `internal/dashboards/builtin/`, decoded strictly against a JSON Schema, because rule 5 asks for comments naming the exporter and version; *Copy as panel JSON* exports the same schema. The server interpolates variables, escaped and only inside quoted matchers; viewers never send PromQL.
12. **Backups has no target page**, so a Backups target row gets a *Metrics* link instead of a tab; a vault and a Queues NATS cluster get the tab.
13. **Olympos agent & probe** reads the server's own metrics: the agent and the probe have no metrics port and stay so. The server adds `olympos_agent_reconnects_total` and `olympos_probe_runs_total`.
14. **The Monitoring tabs** are Metrics, Synthetic and Displays, in that order, each with its own header; Metrics is the default.
15. **The issue's milestone 5 is split** into the war room (M5) and displays (M6), so that the new principal has its own PR.
16. **A display is not an `authz.Subject`.** It has its own table, middleware and routes under `/display/api/v1`; `/api/v1` answers 403 to any request that carries a display credential, proven by a router walk.

Recorded in milestone M6 (2026-12-19), Claude Code's choices while building displays:

17. **A display's scope is a cluster label selector**, as a grant's (`all`, `env=prod`), so that `authz.Within` checks it against the owner's grant; the M0 contract had a map of labels.
18. **Whoever pairs a display becomes its owner.** An admin who pairs a suspended display again (owner decision 3) owns it from then on, so the per-request check of the owner's `operator` holds for the admin and not for the person who lost it.
19. **Pairing rows stay an hour**, their code and claim hashes cleared once used, so that the limit of 5 codes per address an hour counts claimed codes too. A wrong code writes `display.pair_failed`; the answer is the same whatever made it wrong.
20. **The screen's routes take nothing from the request but the item and panel numbers;** a query string is refused (403), and so is a panel of an item whose cluster left the display's scope since it was saved.
21. **Deleting a paired display** ends its token and sends `display.revoked` with reason `deleted`; the row is gone, so `displays.revoked_reason` has no `deleted`.

Recorded before v0.11.0-rc.1, after the v0.11 security review (2026-12-21):

22. **The automatic choice is pinned, and labels never decide (review finding 1).** Anyone who may create a `Prometheus` object in some namespace chooses its labels, so the kube-prometheus-stack tie-break of decision 4 is dropped, also for the first choice. A cluster's first automatic choice is its only Prometheus Operator instance, stored with no `chosen_by` and kept: an instance found later is never used without an admin (Settings counts them), and a pinned instance that is gone leaves the cluster without Metrics until an admin chooses. With several at first sight, an admin chooses. Every change of the instance in use writes `metrics.instance.chosen`, by Olympos when no one chose; no event fits it, so none is sent.
23. **Annotated Services cannot push the cluster's Prometheus out of the report (finding 3).** The agent reports every Prometheus Operator instance first (at most 1,000, more than a cluster has), then annotation-only ones, at most 3 per namespace and 50 in all, and says how many it left out; Settings shows the count. The server keeps the same bounds and never drops the instance in use: when a report leaves it out and says it dropped some, its row stays, and the agent still resolves every instance it discovered, reported or not.
24. **One Explore user cannot stop a cluster (finding 4).** Three timeouts in a minute stop a cluster's queries for 30 s only when they come from the fixed queries (dashboards, the war room, displays). Explore's timeouts are counted per person and stop only that person's Explore on that cluster for 30 s. Of the review's options this is the simplest that is correct: a timed-out free query says that it is heavy, a timed-out fixed query that Prometheus is struggling; Explore keeps the same 30 s timeout.
25. **Texts the code did not match (findings 6, 12, 13).** A display is managed by its owner (its creator, or whoever paired it last) or an admin, never by a creator who no longer owns it; an admin's revoke can be undone by the owner pairing again, only a suspension needs an admin. Display events go to the channels that get `grant.changed` when v0.11 is installed, not to Slack by name. The security model now also says what the informer keeps, which headers an answer carries, what the Explore row holds and when none is written, which rows Metrics writes, and its residual risks: the range guard does not bound look-back or subqueries, the metric browser has no rate, pairing codes can be held without a credential, a cookie named `olympos_display` locks a browser out of `/api/v1`, and some per-request costs grow with history and cluster size.

Recorded before v0.11.0-rc.2, after the v0.11.0-rc.1 lab test (2026-12-21), Claude Code's choices, which the owner may overrule:

26. **Explore refuses a query that reads every metric, before it is sent.** One Explore query, `{__name__=~".+"}` at a 1 s step, OOM-killed a cluster's 1 GiB Prometheus, and a subquery of 1 ms resolution did again after Olympos gave up on it: the series and size limits are checked on the answer. Olympos still has no PromQL parser (`github.com/prometheus/prometheus` would add the whole Prometheus module and its dependencies for one check); a lexer of about 300 lines (`internal/promread/selector.go`) refuses a selector that names no metric (no metric name, no `__name__="…"`, no `__name__=~` that leaves some names out, judged by whether the regex matches every one of a few unlike names) and a subquery of more than `exploreMaxPoints` steps, and leaves what it cannot read to Prometheus. A test runs it on every built-in query, so *Explore this query* is never refused. Explore's step, when the person gives none, aims at the dashboards' 1,100 points; a step of their own may still give 11,000.
27. **Prometheus's timeout was already sent, and is pinned.** Every query and range query carries `timeout=30s`, below the agent's 35 s and the server's 37 s (a test checks both, through the agent's tunnel). No `limit` is passed on `/api/v1/query` or `query_range`: the agent's allowlist does not take it on those paths, older Prometheus versions do not know it, and it would cut the answer after the work is done, which bounds nothing in Prometheus. The docs and the security model say that the limits protect the server and the agent, and that Prometheus must keep `--query.max-samples` and a memory limit.
28. **A caller's deadline holds on a shared query.** The reader's singleflight ran the query detached (right, for the others who wait on it) but the caller waited with it, so Firing now's per-cluster deadline became the agent's 35 s. The reader now returns at the caller's deadline; Firing now gives each cluster the panels' 10 s and lists one that ran out of time as late. The agent's transport lost its own header timeout, which raced the request's and turned a timeout into *could not reach*.
29. **Data in is tried again within a minute.** The leader looks every minute for checks that are due, not every hour, so a cluster skipped at a restart (its agent not connected yet) is read a minute later; a skip is logged with its reason, once per reason.
30. **Events that did not happen are not *No data*.** A panel may name what it says when its query, which keeps only non-zero values, selects nothing while its metric exists (*No restarts in this range*); one label-values read decides. A count falls back to 0 only where its metric exists (`or on () (0 * count(<metric>))`); `or vector(0)` showed *OOM kills* 0 on a cluster without kube-state-metrics. Four recorded answers were renamed to the changed queries' keys, not recorded again (the testdata READMEs say why that is exact).
31. **Displays: one suspension, one event; every code counts.** `Revoke` leaves a display already revoked as it is. A revoke, a new pairing and a delete detach the display's pairing rows (no code, no claim) instead of deleting them, so design point 19's hourly limit counts every code an address asked for. The API refuses a playlist item without its dashboard's variables, with the editor's sentence.
32. **Smaller texts.** *None* chosen is the problem `none_chosen`; a one-namespace dashboard with no namespace to choose says *No data* with its metrics; only the current Monitoring tab is active; the person whose Explore is stopped reads why (`explore_stopped`); Explore's footnote gives the answer size and the queries a minute; the instance in use shows Prometheus's own version and retention (`status/buildinfo`, `runtimeinfo`).

Recorded before v0.11.0-rc.3, after the v0.11.0-rc.2 lab test (2026-12-22), Claude Code's choices, which the owner may overrule:

33. **Explore counts before it asks.** Item 26's rule judged a regex by four made-up names, and `{__name__=~"..+"}` passed it and OOM-killed the lab's Prometheus again. No rule on the text can know what a selector selects, so the reader asks: one range query of `count(<selector>)`, summed over the query's selectors, at five moments of the range (0.1 s for the lab's 63,000 series). The largest count times the steps is what Prometheus holds, and its own `peakSamples` agreed with it. More than `metrics.exploreMaxSamples` is refused (`samples`), after raising an automatic step down to 60 points per series; a step of the person's is never changed. A cluster's running Explore queries share the limit. The default is 2,000,000: on the lab's 1 GiB Prometheus an aggregated query of 4,800,000 samples used no memory to speak of, but one that returned them all (116 MB of JSON) took it from about 750 to 1,010 MiB. Item 26's rule stays for its plain reason, judged now by five common metric names.
34. **A subquery counts over the whole range.** Prometheus evaluates `[1h:1s]` at 1 s over the query's range and the hour before it, not 3,600 times; 7 days make 608,000 steps for each series. The lexer reads parentheses too, so that it knows a range selector that is the answer (`up[1h]`) from a function's argument. A subquery it cannot read is refused instead of left to Prometheus, and a duration too long to hold no longer overflows into a short one.
35. **The reconnects panel says what was counted.** `olympos_agent_reconnects_total` starts again with the server, so the reconnects a server restart causes are in no `increase()`. The panel says *No reconnects counted in this range* and the guide says why. Counting them would need the counter kept in the database, which this panel does not justify.
36. **The war room says *Healthy* and *No alerts firing* only of a cluster whose alerts it read.** Otherwise the tile says *Late* or *Unknown* and *Alerts not read*.

Recorded before v0.11.0-rc.4, after the v0.11.0-rc.3 lab test (2026-12-22). The owner decided item 37; the others are Claude Code's choices, which the owner may overrule:

37. **Explore's limit is a guard against accidents, not abuse.** Each of three release candidates closed the spellings the last test had found, and the next test found others. A lexer cannot bound what a PromQL engine does, and Prometheus's own `--query.max-samples` does not see the length of labels either. So the guide and the security model say that a person with Explore's role who means to exhaust a small Prometheus can; the controls against that are the role, the rate and the activity log. The alternative, `metrics.exploreRole: admin` by default, would take Explore from operators and still leave the count's cost (item 38).
38. **The count is a row of instant queries, one count at a time per cluster.** Item 33's one range query over five moments made Prometheus read everything between them: 0.1 s over an hour, but 3.4 s and 418 MiB over 24 h, and four at once held it at its limit for a minute. An instant query reads a few minutes of each series: 0.1 to 0.2 s for the same 62,000 series, wherever it lies. The range's two ends come first, and the count stops at the first moment that refuses the query. The moments reach back by the longest range selector too.
39. **Every selector counts as often as it is written, where it is read.** Item 33 counted a selector written 24 times once, and left out `offset` and `@`. The count now carries them, `start()` and `end()` as the query's times. On a subquery they would move everything inside it, which the lexer does not follow, so there they are refused with how to write it instead. An instant query of one selector is still not counted: the count would cost as much.
40. **Labels may not grow past 4 KiB.** Seven nested `label_replace` made a 10 MB label on each of 105 series. The rule follows the growth (each `$` of a replacement, each label of a `label_join`, from 128 bytes) rather than the nesting, because mapping five labels with five nested calls is ordinary.
41. **Alerts not read, whatever the reason.** A war room tile takes it from its own status too: a cluster that is late, not answering, offline or without a Prometheus has no *No alerts firing*, also when the alerts were read a refresh earlier. `unavailable` of the Firing lists names a cluster whose agent is offline; one without a Prometheus is not listed, as nothing is broken there.
42. **A timeout is a timeout.** Prometheus reports one that ends while it reads the series as an execution error (*expanding series: context deadline exceeded*). It is 504 now, and counts towards the three that stop a person's Explore.

Added with the fixes before v0.11.0-rc.5 (2026-12-22). 43 to 48 come from a second independent review, of the fixes made since v0.11.0-rc.1 (its findings 15 to 21 and 23 to 26); 49 and 50 from the v0.11.0-rc.4 lab test. They are Claude Code's choices; the owner may overrule them:

43. **No regex of a person's is compiled unless it is short and plain.** Item 34's rule tried every `__name__=~` on five names. Go's compiled form of `x{1000}` written 2,300 times takes hundreds of MiB, before any slot or budget, so a few such queries could end the server. Only a regex of at most 256 bytes of ASCII without `{` or `\` is tried now (a class of all of Unicode that ignores case takes 45 ms, and 60 fit in a query: finding 25); any other is taken to name some metrics, and the count of its series decides. The same reading copied a parenthesis's strings into the one around it, so 4,096 parentheses around 4,095 empty strings took as much (finding 23, in rc.2 to rc.4 as well): it keeps the first two strings and their number now. A test bounds the memory and the time of reading a 16 KiB query, for every pair of the lexer's pieces repeated, nested and closed. A limit on how many queries are read at once was tried and left out: one person's slow query would have made Explore wait on every cluster.
44. **The log does not depend on the caller.** The row was written with the request's context, so a person who closed the connection ran a query that no row showed. It is written with a context of its own now, `caller_left` as the result. One row a run stays: writing it before the query and completing it after would need two, as the log is append-only, so a server killed during a query loses that row. The row keeps at most 16 KiB of the query, with its length, and the history leaves such a query out.
45. **A full connection is not a broken one.** The server asked the connection whether it takes another stream, which is also *no* when all 8 are taken, and then closed it under the other queries. It asks for the connection's state now, reserves its stream, and waits at most 2 s for one when a stream that was reset still holds its place.
46. **Several at first sight stay several.** With nothing pinned, each report chose again, so the last of several `Prometheus` objects was pinned as the only one. The server remembers that there were several (`prometheus_reports.several`) until an admin chooses; *Automatic* then pins the only one there is (in v0.11.0 through the API, or after *None*: the dialog opens on *Automatic* there and does not save an unchanged value; found by the v0.11.0-rc.5 lab test, to be fixed).
47. **A gone instance is gone.** The row of the instance in use was kept whenever a report had left anything out, and one annotated Service too many in a namespace did that for good. It is kept only when the report is full where that instance would be.
48. **A panic fails one query.** An answer is read in a goroutine of its own, where no request handler recovers. It recovers itself, logs the stack and gives its slots and budget back.
49. **An instant query's long range is counted.** Item 39 left out an instant query of one selector because the count would cost as much. That holds for `count(up)`, not for `increase(x[7d])`. What a function reads from a range stays compressed, at 1 to 2 bytes a sample where one held takes 16, so 16 of them count as one: 2,520 for 7 days, 360 for a day, and a range under 8 minutes is still not counted. A range query's long windows stay uncounted: there the steps decide, and counting the window would refuse ordinary panels.
50. **Firing now names every cluster whose alerts it should have read.** Item 41 said that nothing is broken in a cluster without a Prometheus. That is not so when one is in use and cannot be read (no ready pod, TLS, an agent that is too old) or is gone: all of these are in `unavailable` now. A cluster with none in use still is not.
