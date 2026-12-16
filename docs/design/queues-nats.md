# Queues: NATS (read-only), ready for Kafka and RabbitMQ

Status: **approved by the owner on 2026-12-16** ([#245](https://github.com/Warewave-Technology/olympos/issues/245)). Milestones Q0–Q4 amended it: see *Changes from the approved design* and *Field check* at the end.
Mockups: `queues-overview.html`, `queues-cluster.html`, `queues-streams.html`, `queues-stream.html`, `queues-connections.html`, `settings-queues.html`. Same rules as SPEC §15. Refresh control: `docs/design/ui-refresh.md`. Golden monitoring responses: `internal/queues/nats/testdata/`.

## Goal
Teams run NATS (JetStream on) in their clusters and have no dashboard, so debugging means `nats` CLI sessions and guesswork. Add a top-level **Queues** panel (nav: after Monitoring) that shows NATS health, streams, consumers and connections across all clusters, with history and alerts. The panel is broker-neutral so Kafka and RabbitMQ can join later.

## Owner decisions [decided]
1. **Read-only.** No purge, no consumer delete, no replay, no publish. Actions may come later, behind maker/checker.
2. **No message contents** in v1. Olympos never connects to NATS as a client and holds no NATS credentials. Payload viewing may come later as an opt-in, role-gated, audited, redacted feature. Not now.
3. **Installs are raw Kubernetes manifests** (no Helm), monitoring port **8222** is on, **JetStream is in use**.
4. Name of the panel: **Queues**. Broker tabs: NATS now; Kafka and RabbitMQ shown as "later".

## How data is read
- **Discovery (agent):** a workload (StatefulSet or Deployment) annotated `olympos.io/queue: nats` is a NATS cluster. Optional `olympos.io/queue-monitor-port` (default `8222`) and `olympos.io/queue-name` (display name). The annotations go on the workload, not on a Service. The agent also reports **candidates**: workloads whose container image name is `nats` (any registry, any tag) and that declare a container port named `monitor` or numbered 8222. These are shown as *Not monitored* with the annotation to add; they are never read until annotated.
- **Targets:** one target per **pod** of the annotated workload (`/varz`, `/connz` and others are per server). Expected server count = the workload's `spec.replicas`.
- **Transport:** a new agent tunnel type, `OpenQueueMonitor{tunnel_id, queue_id, pod}`. The server names the workload and the pod, never an address; the agent resolves the pod's IP from its own cache, checks that the pod belongs to that annotated workload, and speaks HTTP to it itself. **Allowlist: `GET` only, these 10 paths only:** `/varz /connz /routez /gatewayz /leafz /subsz /accountz /accstatz /jsz /healthz`, each with the query parameters listed in `docs/security-model.md` (*Queues: the NATS monitoring port*). Everything else is refused in the agent. Like the API proxy filter it is checked after normalisation, but it is a positive list, not a deny-list. Never `auth`, on any path. Never ports 4222, 6222 or 7422, even if an annotation names one. No CONNECT to port 4222, ever.
- **What is never shown or stored:** usernames, NKEYs, JWTs, `authorized_user`, permissions/allowed subjects from `/connz?auth=true` (`auth` is never requested), TLS peer certificates. Client IPs and client names are shown (needed for debugging). `/varz` values that are or may hold credentials or identity material are dropped before storage (*Field check*, item 10).
- **Collector (server):** every **30 s** per cluster (configurable 15 s – 5 min).
  - `/varz`, `/routez`, `/gatewayz`, `/leafz` and `/healthz` from every pod.
  - `/jsz?accounts=true&streams=true&consumers=true&config=true` from **every pod**. Each stream is taken from the server that leads it, each consumer from the server that leads it, and the meta cluster from the meta leader (*Changes*, item 6). The meta leader is named by any pod's `/jsz` (`meta_cluster.leader`) or `/varz` (`jetstream.meta.leader`).
  - `/connz?acc=<account>&subs=detail&limit=256&offset=…`, paged, from every pod and for each account that `/accountz` lists (*Changes*, item 7).
  - Subject lookup, `/subsz?subs=true&test=<subject>&acc=<account>`, runs on demand from the UI on every pod and is rate-limited per user (10/min). `test` must be a literal subject: the UI refuses `*` and `>` before the call, and NATS answers 400 to them anyway.
- **Storage:** latest snapshot per cluster plus time series for: server CPU/mem/conns/msgs/bytes/slow consumers; stream messages/bytes/first+last seq; consumer pending, ack pending, redelivered, waiting pulls, last delivery, last ack. Full detail **14 days**, hourly rollup **90 days**. Connections are snapshot-only (no history).
- **Pod mapping:** a client IP is matched to pods the agent already knows in that cluster to show pod and workload name. No match → "not a pod in this cluster". The agent sends this pod address index (IP → namespace, pod, owner workload) only for clusters with an annotated NATS workload.

## Screens
| Mockup | Content |
|---|---|
| `queues-overview.html` | Broker tabs. KPIs: clusters (servers up/down), streams (near a limit), consumers (lag growing), slow consumers 1 h, msgs/s in/out, open alerts. **Clusters data table**: name + version, cluster › namespace, env (same classifier as Vaults v2), servers up/expected, health (Healthy / Degraded / Down), streams (with how many R3), highest JetStream storage %, attention badges, slow consumers 1 h. Filters: text (also matches stream and consumer names), env, health. |
| `queues-cluster.html` | Header: name, env, version, health, JetStream, refresh control, time range. Tabs: Overview, Streams, Consumers, Connections, Subjects, Accounts, Alerts. KPIs. **Servers table** (per pod): role (meta leader), started/uptime, CPU, memory, conns, msgs/s, slow consumers, JetStream store used/max, routes. **Needs attention**: plain-language findings (see "Diagnoses"). **JetStream** card: meta leader, meta cluster peers current, streams, consumers, API errors 1 h, domain. |
| `queues-streams.html` | **Streams data table**: stream + subjects, replicas · storage, messages, size, limit % (max of msgs/bytes/age), retention · max age, consumers, attention (lagging consumer, dropping oldest, R1, replicas behind). KV buckets and object stores are streams with a tag. Filters: text, account, type, storage; quick filters. |
| `queues-stream.html` | Stream detail: config card (subjects, replicas and leader, storage, retention, messages/bytes vs max, max age, first/last seq, dedup window). **Chart** of the selected consumer's pending and ack pending over the time range, with markers (ack pending hit max, leader change, server restart). A diagnosis note under the chart. **Consumers data table**: name, type (pull/push, durable/ephemeral, ack policy and wait), ack pending / max, pending, redelivered, last delivery, last ack, **clients · waiting** (bound clients for a push consumer, waiting pull requests for a pull consumer), state. The header shows the refresh control after a failed read: *update failed* and **Retry** in place of Refresh. |
| `queues-connections.html` | **Who receives a subject?**: subject + account → matching stream subjects and subscriptions (queue groups shown), counts. Nothing is published. **Connections data table**: client name (or *unnamed*), IP, pod, account, subs, pending bytes, msgs in / out, state (slow consumer, no client name). Filters: text, account, server, state. |
| `settings-queues.html` | Discovered NATS workloads with status (Monitored by annotation / Not monitored by image + port) and *Show annotation*. The annotation snippet. The allowlist note with the 10 paths. **Default alerts** with thresholds and channels; per-cluster overrides on the cluster's Alerts tab. Collection interval and retention. |

Every Queues page has the refresh control of `ui-refresh.md` in its header (`updated 12 s ago` · Refresh · `Auto: 30 s`), Auto 30 s by default. A failed read turns Refresh into **Retry**, as `queues-stream.html` shows; there is no separate retry link.

## Diagnoses ("Needs attention")
Rule-based, deterministic, each with a one-line explanation and a link. v1 set:
- **Consumer stuck on acks:** ack pending = `max_ack_pending` for ≥ 5 min and last ack older than last delivery by ≥ 5 min (a consumer that never acked has no `ack_floor.last_active`, which counts as older). Text names the consumer and, for a push consumer, its bound clients and their pods; for a pull consumer, the number of waiting pull requests (`num_waiting`), never pods.
- **Consumer lag growing:** pending increasing over the last 15 min (positive slope over ≥ 80 % of samples) and > 1,000.
- **Consumer inactive:** no delivery for > `inactive_threshold` or 24 h with pending > 0 (ephemeral leftovers are common).
- **Redelivery storm:** redelivered grows > 10 %/min of delivered for 5 min.
- **Stream near a limit:** msgs, bytes or age ≥ 90 % of max; if `discard old`, also "oldest messages are being dropped (n in the last hour)" from first-seq movement.
- **Replica behind / no quorum:** stream or meta replica not current for ≥ 5 min, read from the leader's view; R1 streams on a multi-server cluster flagged once (low).
- **Slow consumer:** any increase of a server's `slow_consumers`, attributed to the connection when `/connz` shows it (also a closed one, whose `reason` starts with `Slow Consumer`).
- **Server or route down:** servers up < expected, or distinct route peers < expected mesh size, for ≥ 2 min. Restart within the last 24 h shown as info.
- **JetStream storage high:** any server's JetStream store ≥ 85 %.
- **Version skew:** servers in one cluster on different versions (info).

## Alerts
Each diagnosis can be an alert (defaults as in the mockup) routed through Settings › Notifications. Events: `queue.consumer_lag`, `queue.consumer_stuck`, `queue.stream_limit`, `queue.slow_consumer`, `queue.server_down`, `queue.route_down`, `queue.replica_behind`, `queue.storage_high`, `queue.collection_failed`. Each alert resolves on its own when the condition clears and sends its own resolved event, named like the catalog's other event names: `queue.consumer_lag_resolved`, `queue.consumer_stuck_resolved` and so on (*Changes*, item 5). When an operator picks channels for an alert, Olympos routes the alert and its resolved event to them both. Slack text contains names and numbers only.

## Roles
Read: `viewer` and up, scoped by cluster labels as usual. Subject lookup: `viewer` (rate-limited). Alert thresholds and overrides: `operator`. Collection settings: `admin`.

## Broker-neutral model (for Kafka and RabbitMQ later)
Code against a `QueueProvider` interface; NATS is the first implementation.
- `Cluster` (health, version, nodes), `Node` (resources, conns, throughput), `Destination` (NATS stream / Kafka topic / RabbitMQ queue: size, rate, limits), `Reader` (NATS consumer / Kafka consumer group / RabbitMQ consumer: **backlog**, in-flight, redeliveries, last activity), `Client` (connection).
- Generic screens use these terms; broker-specific fields go in a "Details" section. Diagnoses are written per provider.
- Not in this release: Kafka (needs a Kafka-protocol client through the tunnel or Strimzi CRDs, to be designed), RabbitMQ (management API + a read-only `monitoring` user stored encrypted in Olympos, to be designed).

## Install notes (`docs/install.md`)
- How to annotate a raw-manifest NATS StatefulSet (example).
- **NetworkPolicy:** if NATS pods restrict ingress, allow the agent's namespace to port 8222. Never 4222/6222/7422.
- The monitoring port has no authentication by design; Olympos reads it only from inside the cluster through the agent and never exposes it.

## Tests
- Agent allowlist: only the listed paths with GET; anything else (other paths, other methods, other parameters, `auth`, `callback`, port 4222) refused; fuzz for path tricks like the API proxy filter.
- Golden-file parsing for every allowlisted path from NATS 2.10 and 2.11 (cluster, single server, with and without JetStream, multiple accounts, a stopped meta leader): `internal/queues/nats/testdata/`.
- `auth=true` never requested; credential-looking fields stripped (canary test).
- Each diagnosis: positive and negative fixtures, including the stuck-on-acks case in the mockup.
- Meta leader change during collection; one pod unreachable (cluster shows Degraded, other data still collected).
- Lab e2e: a 3-node JetStream cluster from raw manifests, a consumer that stops acking → "stuck on acks" alert within 6 min; kill one pod → server down alert and recovery; subject lookup.
- Load: 50 streams × 20 consumers × 3 servers at 30 s for 14 days stays within the documented DB size.

## Changes from the approved design
Made in Q0 (2026-12-16). Items 1–5 are the plan's differences 1–4 and 6, which the owner approved with the plan. Items 6–8 come from the field check below; they change how data is read, not what is read or shown.

1. **No "Ack pending" column on connections.** NATS `/connz` has no per-connection ack-pending value: ack pending belongs to consumers and stays on the stream page. The Connections table shows msgs in / out in its place.
2. **Consumer clients only where NATS says so.** `/jsz` does not say which connections a pull consumer serves. A push consumer's bound clients are the subscribers of its deliver subject (`/connz?subs=detail`); a pull consumer shows its waiting pull requests (`num_waiting`) instead. The stuck-on-acks text names that number for a pull consumer and does not name pods. The mockups (`queues-stream.html`) follow.
3. **Subject lookup uses `acc`, not `account`.** NATS ignores `account=` on `/subsz` and filters nothing; `acc=` filters. `test` must be a literal subject.
4. **The allowlist note lists all 10 paths.** `settings-queues.html` left out `/accstatz`; the doc's 10 paths are the rule.
5. **Each alert has its own resolved event**, named `queue.<alert>_resolved` because every event name in the catalog has one dot. Picking channels for an alert routes both, so a resolution goes where its alert went.
6. **`/jsz` from every pod, not from the meta leader only.** A server's `/jsz` lists only the streams and consumers it hosts, and a follower's numbers are stale: the meta leader did not list an R1 object store hosted on another server, and followers showed `num_pending` 0 for a consumer with 518 pending, `num_waiting` 0 for one with a waiting pull, and `push_bound` for a consumer nobody subscribes to. The meta leader is still the source for the meta cluster (`meta_cluster.replicas` is only on the leader).
7. **Connections are read per account.** Without `auth`, `/connz` leaves out each connection's `account`, and subscription details leave it out too. Since `auth` is never requested, the collector pages `/connz?acc=<account>` once per account.
8. **Route counts are per peer.** `/routez` counts pooled routes (3 per peer by default) and per-account routes: `num_routes` was 8 for 2 peers. "Routes up / expected" counts distinct `remote_name`.

Made in Q2 (2026-12-16), by the collector; they change how data is read, not what is read or shown:

9. **Connections only where there are some.** Before it pages `/connz?acc=` on a pod, the collector reads `/accstatz` (allowlisted) and skips the accounts that have no connection on that pod. Without `/accstatz` it pages every account `/accountz` lists. On a server with many accounts this saves most requests.
10. **A `/jsz` too large for the tunnel is read per account.** When the agent cannot read a pod's full `/jsz` (over 8 MiB), the collector reads it again with `acc=` for each account.
11. **A leader change during a collection.** A stream or consumer is taken from the server that says it leads it; when two say so, the one most servers name wins, then the newest answer. When the leader did not answer, a follower's entry is kept and marked *not from the leader*: its numbers may be behind (Field check, items 1 and 3).
12. **Collection state.** Every attempt is recorded (`queue_collection_state`). Attempts in a row in which no server answered are counted, the agent being offline among them with its own kind, so that Q4 can decide whether `queue.collection_failed` adds to `agent.offline` or not.

Made in Q3 (2026-12-16), by the read API and the screens (items 13 and 15 are superseded by Q4: 19–23):

13. **No diagnosis before Q4.** The overview has no *Open alerts* KPI and no *Attention* column, the cluster's *Needs attention* and *Alerts* tab say that they come later, a consumer has no *State* column, and the API's `attention` lists are empty. The streams page's quick filters are facts of the data, not rules: near a limit (≥ 90 %, the stream_limit threshold), replicas behind as the leader sees them, R1, and numbers not from the leader. The text under the stream chart states the consumer's numbers without a conclusion.
14. **The Subjects tab** (no mockup) lists each stream's subjects and the subjects connections subscribe to, with the queue group and how many connections (`GET …/subjects`; at most 32 subscriptions are kept per connection). *Who receives a subject?* stays on the Connections tab, as `queues-connections.html` draws it.
15. **Connections have no slow-consumer state.** The collector does not attribute slow consumer events to connections (Q2 reads no closed connections), so the state filter is *pending bytes* or *no client name*; slow consumers are counted per server (`slow_consumers_1h`) and per account. Attributing them is for Q4's slow-consumer rule.
16. **The environment is the shared object** (`label`, `tone`, `treated_as_production`) that Vaults uses, not a string, and the server's text filter on the overview also matches stream and consumer names.
17. **A server's series** carries gauges only (CPU, memory, connections, JetStream store), which mean the same in samples and in hourly values; rates come from the last two samples.

Made in Q4 (2026-12-16), by the diagnoses and alerts:

18. **`queue.collection_failed` is not raised while the agent is offline** (the main session's ruling): `agent.offline` already alerts for that. It fires after 3 collections in a row that reached the agent and in which no pod answered; `queue_collection_state.unanswered` counts those (an attempt while the agent is offline neither counts nor resets it), next to Q2's `failures`, which counts both. While the agent is offline nothing is evaluated at all: the findings and alerts stay as they were.
19. **Slow consumers are tied to connections through closed connections.** A server whose `/varz` counts slow consumers is also asked `/connz?state=closed&sort=stop&limit=64` (allowlisted since Q1); the connections it closed as a slow consumer are kept with the snapshot (at most 64 per server). The slow-consumer finding names their clients, and the Connections tab's state filter has *slow consumer*, which lists them (closed connections have no account: they are read without `acc`). NATS always closes a slow consumer, so an open connection is never one.
20. **One alert per object, one message per alert and evaluation.** An alert opens once per cluster, alert and object (a consumer, a stream, a server, or the cluster), so a second stuck consumer is not hidden behind the first; the rows of one alert that open (or resolve) in the same evaluation share one message, which names up to 10 of them. Its idempotency key is the event type and the first row's id.
21. **Rules read like this where the design leaves room.** *Redelivery storm*: `num_redelivered` grows by more than 10 % of the deliveries in at least 80 % of the sample intervals of the last 5 minutes, and by at least 10 in all. *Route down*: a server that answers has no route to another server that answers (a route to a server that is down is the server's problem, `server_down`). *Lag growing* and *stuck on acks* need samples reaching back over their window; a consumer whose numbers do not come from its leader is not judged, and only its samples since its `created` count (a consumer deleted and created again with the same name keeps the samples of that name; found in the lab). *Stream near a limit* on the age limit is information, not a warning (an aging stream is how max age works). *Replica behind*, *route down* and *server down* hold for their minutes from when the condition was first seen (a finding remembers it); *server down* also counts back through the server samples.
22. **What is not judged stays.** When no server answers, only `collection_failed` and `server_down` are evaluated; when the cluster is degraded, a consumer or stream missing from the snapshot keeps its finding (and its alert) rather than resolving. A consumer or stream read from a follower keeps its finding too.
23. **Findings without an alert.** *Consumer inactive*, *redelivery storm*, *version skew*, R1 streams (`stream_r1`, once per cluster) and *restarted within a day* (`server_restart`) show in *Needs attention* and send nothing. At most 100 findings per rule and cluster are kept.
24. **Settings.** The defaults are rows of `queue_alert_rules` without a cluster (none until an operator changes one: the built-in defaults of `internal/queues/alertdefs.go` apply); an override is a whole setting for one cluster, with an optional channel of its own that replaces the routes for the alert and its resolved event. The collection interval and retentions are the settings row `queues_collection`, over the config file's values. A change applies from the next collection (an alert turned off resolves then, with its resolved message); an alert whose workload is no longer monitored resolves at the next maintenance (every 10 minutes).

Made after the security review of v0.9.0-rc.1 ([`docs/security-review-v0.9.md`](../security-review-v0.9.md)):

25. **A collection has limits.** At most 5,000 streams, 20,000 consumers, 500 accounts and 10,000 connections per
    NATS cluster (settable in the config file), 64 MiB of answers per pod, 256 MiB per collection, and 128 MiB held
    once decoded per collection and 256 MiB for every collection under way on a server. Streams and consumers are
    decoded one at a time and the rest skipped; every other list is decoded up to a fixed bound. What is left out
    is named in a *Partly collected* finding (no alert). A panic in one cluster's collection is recorded as a failed
    collection and the leader goes on.
26. **Only running pods are read.** The agent refuses a pod that is not in phase `Running` and one whose IP another
    live pod holds, and leaves ended pods out of the workload's pods. It also refuses NATS's default gateway port
    (7222) and the default MQTT ports (1883, 8883).
27. **Subject lookups hold at most one of a cluster's two monitor tunnels**, so a collection always has one; the
    slow-consumer alert's message title names clients without their IPs (the page still shows them).

The header of every Queues mockup follows the refresh control on `main` (#244): `Auto:` with a colon, and Retry in place of Refresh after a failed read.

## Field check (Q0)
Checked on 2026-12-16 against NATS 2.11.17 (a 3-node JetStream cluster) and 2.10.29 (one server with JetStream and one without), run locally with Docker. The responses are in `internal/queues/nats/testdata/`, whose README says how they were made. The parameter names were also read in each version's `server/monitor.go`.

1. **`push_bound`** exists in 2.10 and 2.11 and is `true` on a push consumer with at least one subscriber on its deliver subject. It is left out when false. Followers may report `true` for an unbound consumer, so it is read from the consumer's leader.
2. **`delivered.last_active` and `ack_floor.last_active`** exist in both versions and are left out until the first delivery or ack. On the consumer that never acks, `delivered.last_active` kept moving with redeliveries while `ack_floor` had no `last_active` and `num_redelivered` grew.
3. **`num_waiting`** exists in both versions and counts waiting pull requests on the consumer's leader; followers show 0.
4. **Meta leader:** `meta_cluster.leader` in `/jsz` and `jetstream.meta.leader` in `/varz`, both the leader's `server_name`. `meta_cluster.replicas` (with `current`, `offline`, `lag`, `active`) appears only on the leader. A non-clustered server has neither field. Its `/jsz` has no `meta_cluster`, its consumers have no `cluster`, and each stream's `cluster.leader` is the server itself. Streams carry `cluster.leader_since` from 2.11 only; on 2.10, leader changes are found by comparing samples.
5. **`/jsz` parameter spelling: `leader-only`** (hyphen). On a server that is not the meta leader it answers 400 `filtered response: not leader`, and with JetStream disabled 400 as well. A non-clustered server answers normally. `leader_only` is silently ignored and answers on every server. Both versions also take `stream-leader-only` (hyphen), which keeps only the streams the server leads but still shows their consumers as that server sees them, so it is not used for consumers.
6. **`/subsz?subs=true&test=<subject>&acc=<account>`** returns `subscriptions_list`: the matching subscriptions **on that server only**, each with `account`, `subject`, `qgroup`, `sid`, `msgs` and `cid`. With no match there is no list and no `total`. A stream's own subscription (for example `orders.>`) shows on the stream's leader as an internal client. A wildcard in `test` answers 400 (`invalid test subject, must be valid publish subject`). `account=` is ignored. The lookup therefore asks every pod and joins each `cid` to that server's `/connz`.
7. **`/accstatz` and `/accountz` work without a system account.** The 2.10 server with JetStream has no `system_account` configured, and the one without JetStream has no accounts at all. Both answer, and `/accountz` names NATS's default `$SYS` as `system_account`. `/accstatz` lists only accounts with connections on that server unless `unused=true` is given. `/accountz?acc=` with an unknown account answers 400.
8. **`/connz`** fills `account` (and `authorized_user`, `jwt`, `issuer_key`, `tags`, `name_tag`, `tls_peer_certs`) only with `auth=true`, which is never sent, so connections are read per account (*Changes*, item 7). `state=closed` keeps recently closed connections with a `reason`. The slow reader showed `Slow Consumer (Pending Bytes)`, and the server log also reported `WriteDeadline of 10s exceeded`. Besides `auth`, the agent refuses `user` (a filter by username, which would let anyone test usernames) and `mqtt_client`.
9. **`/healthz`** answers `{"status":"ok"}` with 200; NATS answers 503 when the server is not healthy. The monitor tunnel passes the status and body back as data. Every handler also takes `callback`, which turns the answer into JSONP (`application/javascript`); the agent refuses it.
10. **Canary credentials in `/varz`:** none leaked. Route, gateway and leafnode URLs with user info appear as `host:port` only in `cluster.urls`, `gateway.gateways[].urls` and `leaf.remotes[].urls`, in both versions, and no endpoint showed a password. The collector still stores only a positive list of `/varz` fields. Among the fields it leaves out are those that hold or may hold credentials or identity material: `trusted_operators_jwt` and `trusted_operators_claim` (operator mode), the URLs in `cluster`, `gateway` and `leaf`, `connect_urls`, `ws_connect_urls`, `tags` and `metadata`. In operator mode `/accountz?acc=` would carry the account's `jwt`, `decoded_jwt`, `issuer_key` and `revoked_user`; none of them is stored.
11. **Slow consumers:** `/varz` has `slow_consumers` and, in both versions, `slow_consumer_stats` (`clients`, `routes`, `gateways`, `leafs`).
