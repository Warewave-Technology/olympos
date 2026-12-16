# Security review v0.9

Independent review of the changes from v0.8.1 to `v0.9.0-rc.1` at 413cf28 (`git diff v0.8.1..v0.9.0-rc.1`, PRs
#242 and #246–#252), read against [`security-model.md`](security-model.md) as it is at 413cf28.
[Releases](development.md#releases) requires it before the final tag. The reviewer did not write the code. It was done
on 2026-12-16, after v0.9.0-rc.1 and before the final tag. Images, the golden NATS answers under
`internal/queues/nats/testdata/` (read, not reviewed line by line) and `web/dist` were left out of the diff. v0.9 is
Queues for NATS (#245) and the refresh control (#244). The release changes the security model in these places:

- **A new agent tunnel, `OpenQueueMonitor`** (Q1, #248; the model's new section [*Queues: the NATS monitoring
  port*](security-model.md#queues-the-nats-monitoring-port-v09), SPEC §21.3): the first tunnel to a **pod** rather
  than a discovered Service, and the second, after the API proxy, whose requests the agent reads and filters. The
  server names an annotated workload and one of its pods, never an address or a port; the agent answers only `GET`
  on 10 monitoring paths with listed parameters (a positive list), never on ports 4222, 6222 or 7422; at most 2
  monitor tunnels per cluster, counted by the agent and by the gateway.
- **New data from the agent** (Q1): `QueueWorkloads` (annotated workloads and candidates: namespace, kind, name,
  replicas, image name and tag, monitor port, display name, pod names, readiness and start time) and `PodAddresses`
  (pod IP → namespace, pod, owner kind and name, for every pod of the cluster, sent only while a workload is
  annotated). The informer transforms now also keep the `olympos.io/queue*` annotations, images and replicas of
  Deployments and StatefulSets, and the IP, host-network flag, start time and `Ready` condition of every pod.
- **What the server stores from NATS** (Q2, #249; migrations 00048 and 00049): a positive list of fields per
  path (`internal/queues/nats/wire.go`), the latest snapshot and connections, daily-partitioned samples (14 days)
  and hourly values (90 days).
- **The read API and the subject lookup** (Q3, #250): viewer and up, scoped by cluster labels; `POST
  …/subject-lookup`, the only read call that reaches NATS, at 10 a minute per user and process.
- **Diagnoses, alerts and their settings** (Q4, #251; migration 00050): 18 new event types, default alerts and their
  routes changed by `operator` with scope all, per-cluster overrides by `operator` on the cluster, the collection
  interval and retentions by `admin` with scope all, in a settings row.
- **The refresh control** (#246): `localStorage` for the auto-refresh choice, and a pause while a Vaults draft holds a
  change.
- **The release workflow** (#242): the `--latest` flag of `gh release create`.

#247 (the design, contracts and golden answers) and #252 (release notes) change no code.

**Method.** The reviewer read [security-review-v0.8.md](security-review-v0.8.md) first, then the design
([queues-nats.md](design/queues-nats.md)) with its *Changes*, SPEC §5, §7, §14, §15 and §21, the model's new
section and its residual risks, and [ui-refresh.md](design/ui-refresh.md). Data flows were followed end to end:

- the tunnel: from `Gateway.DialQueueMonitor` and `session.reserve`/`release` through `OpenQueueMonitor`,
  `openQueueMonitor`, `resolveMonitor`, `ownedBy`, `usableIP`, `CheckMonitorRequest`, `QueueMonitorHandler`,
  `monitorDialControl` and `monitorClient`, back to the server's `tunnelMonitor` and `tunnelPod.Get`;
- discovery: `stripWorkload`, `stripPod`, `queueWorkloadFor`, `podsOf`, `podAddresses`, `build` and `run` on the
  agent; `Service.Workloads` and `Service.PodAddresses` on the server;
- NATS answers: every request `readPod`, `readJSZ`, `readConnz` and `LookupSubject` send, the `wire.go` types,
  `clean`, `merge`, `WriteOutcome`, the interning and sample writers, the snapshot row, maintenance, partitions and
  retention;
- the read API (`load`, `one`, every handler, `history`, `podIndex`), the subject lookup and its limiter;
- the alerts: `Diagnose`, `Evaluate`, `openEvent`, `resolvedEvent`, the outbox, the Slack escaping; the settings API;
  migrations 00048–00050, up and down;
- the web: `RefreshControl.tsx`, `openDrafts.ts`, `focusTrap.ts`, `useDraftGuards.ts` and the Vaults pages; the
  Queues pages for what they render;
- `release.yml`, `release-latest.sh`, `security-model-paths.sh` and the labels of #242–#252.

Every guarantee in the model's new section was checked against the code, and so were guarantees a reader would
assume. Each finding was verified in one of these ways:

- a throwaway Go test in the NATS provider with a hostile monitor (finding 1);
- a throwaway Go test of the store against the dev Postgres, through `nats.Provider.Collect` and
  `queues.WriteOutcome` (finding 1);
- a throwaway Go test of `resolveMonitor` and `build` on the package's own fixture (finding 2);
- a throwaway Go test of `Diagnose` and `openEvent` on `TestRuleSlowConsumer`'s input (finding 3);
- a precise trace through the code, said so in the finding.

`go test ./internal/agent/... ./internal/queues/... ./internal/gateway/...` passed on 413cf28 (the `internal/queues`
tests that need Postgres ran against the local dev database, `TestCredentialCanary` included). `go test
./internal/agent -run '^$' -fuzz FuzzQueueMonitor -fuzztime 120s` ran 3,186,434 executions (677 corpus entries) with
no failure. The throwaway tests ran in a copy of the commit made with `git archive`, outside the checkout. Nothing
ran in the lab, in a Kubernetes cluster, in Docker or in a browser. No sub-agent was used. No product code was
changed and nothing was committed with this review. Every finding is open.

## Findings

| # | Severity | Finding | Recommendation | Status |
|---|---|---|---|---|
| 1 | High | **A NATS monitoring answer is bounded in bytes, not in what it makes the server hold in memory and write to the database.** Only connections are capped (`MaxClients` = 10,000, `queues/provider.go:282`). Streams, consumers and accounts are not: `mergeStreams` keeps every stream and consumer of every answer (`nats/collect.go:546-580`); `readJSZ` falls back, when the full `/jsz` fails, to one `/jsz?acc=` per account, up to `maxAccounts` = 1,000 answers of 8 MiB each, and appends them all (`nats/read.go:24`, `:125-153`); `writeDestinationSamples` writes one sample row per stream and per consumer per collection and interns every new name in `queue_destinations` and `queue_readers` (`queues/store.go:215-281`, `:285-368`); the whole snapshot is one `queue_snapshots.data` row rewritten every collection (`store.go:135-158`), and every overview load unmarshals every cluster's snapshot (`read_api.go:69-125`). JSON of the form `{"name":"s1"}` decodes into structs many times its size. **Verified:** (a) in the provider, one 8 MiB `/jsz` answer made 163,454 streams and 163,454 consumers and +372 MiB of peak heap; a pod whose full `/jsz` fails and whose `/accountz` lists 40 accounts, each `/jsz?acc=` answering 8 MiB, made 6.3 million streams and +16.5 GiB of peak heap in 38 s (in process; through a tunnel the 90 s `CollectTimeout` and the tunnel's throughput bound it, but 1,000 accounts are allowed); (b) against Postgres, one 8 MiB answer whose streams name their leader made 81,550 streams and consumers, 163,100 sample rows and about 27 MiB of sample partitions per collection, 2.5–3.7 s per write. At the default 30 s that is about 77 GiB a day and 1 TiB at 14 days, before the hourly tables (90 days). **Who:** anyone who can make a pod answer on an annotated workload's monitor port: anyone who can create or annotate a Deployment or StatefulSet in any namespace of a connected cluster (the annotation is the only opt-in, needs no Olympos role, and `annotated()` does not even require a NATS image, `agent/queues.go:114-116`); a NATS user allowed to create streams or KV buckets (each bucket is a stream); or the pod holding a reused IP (finding 2). An honest NATS with tens of thousands of KV buckets does it too. **Impact:** the collector runs on the leader; out of memory it takes the server process down, and the next replica takes the lock and reads the same answer, so every cluster loses Olympos. The Postgres that also holds the activity log, change requests and backups fills. The model's residual risk says that *the 8 MiB cap bounds what one answer costs* (`security-model.md:1222`); the load test's 5.7 GiB assumes 50 streams. | Bound what one collection may hold and write: a maximum of streams and of consumers per NATS cluster (for example 5,000 and 20,000, settable within limits), enforced while decoding (a `json.Decoder` that stops at the cap), the rest left out and the snapshot marked truncated, as connections are; a byte budget per pod and per collection across the `/jsz` fallback (for example 64 MiB) instead of 1,000 × 8 MiB; a cap on names interned per collection. Test it with this review's hostile answers. Correct the residual risk, and say in the model and in `docs/queues.md` that anyone who can edit a workload opts it in. Consider an admin's per-cluster switch in Settings › Queues as a second opt-in. | **Fixed** (see Resolution) |
| 2 | Low | **The agent dials the stale IP of a pod that has ended.** `resolveMonitor` checks the owner, the host network and the address, not the pod's phase (`agent/queues.go:456-489`), and `podsOf` reports ended pods to the server (`:314-324`), which reads every pod it is told about (`queues/collector.go:131-139`). `podAddresses` leaves out `Succeeded` and `Failed` pods (`:374`). A pod that has ended keeps `status.podIP` after its sandbox is gone, and the network plugin may give that IP to any other pod; Kubernetes' endpoint controllers leave terminal pods out for this reason. A Deployment's evicted pod stays, with its owner reference, until it is collected. **Verified:** a throwaway test on `queueFixture` plus an evicted pod of `msg/web` whose IP 10.0.2.1 now belongs to `shop/api-1`: `resolveMonitor` returns `10.0.2.1:8223`, while the agent's own index maps 10.0.2.1 to `shop/api-1`. **Impact:** allowlisted `GET`s on the annotated port of an unrelated pod in any namespace; its answers, or the first 120 characters of a non-JSON body (`nats/read.go:233-242`), are stored and shown as that NATS server's, and the answers of a NATS server elsewhere would be stored under this workload (finding 1 applies to them). The server cannot choose the pod. The model says that a pod that is deleted or changes its IP mid-tunnel is refused (`security-model.md:1089`). | Refuse pods in phase `Succeeded` or `Failed` in `resolveMonitor`, and leave them out of `QueueWorkload.pods`; add the case to `TestResolveMonitor` and `TestQueueMonitorAllowlist`. | **Fixed** (see Resolution) |
| 3 | Low | **The slow-consumer alert's message title carries client IPs.** The finding's `Title` names each client as *name (IP)*; only its `Slack` line leaves the IP out (`queues/diagnose.go:529-551`). `openEvent` uses `items[0].f.Title` as the message title when one alert opens (`queues/alerts.go:475`), and the Slack sink and the email subject send the title (`notify/slack.go:111`, `:218`). **Verified:** a throwaway test on `TestRuleSlowConsumer`'s input: the title is *2 slow consumer events for reporting-api (10.20.4.33) · NATS orders on prod-1*. SPEC §14's catalog, `security-model.md:1178` and `docs/queues.md:214` say messages carry *never a client IP*; `TestRuleSlowConsumer` checks only the `Slack` line. **Impact:** client IPs reach the routed channels, whose members may have no Olympos login. | Build the message title from names only (a field of its own on `Finding`, or the `Slack` line), and keep the IP on the page. Add a test that runs `openEvent` and `resolvedEvent` over every rule's fixture and finds no IP of the snapshot in the title or the fields. | **Fixed** (see Resolution) |
| 4 | Info | **Subject lookups share a cluster's two monitor tunnels with the collector, with no bound per NATS cluster.** A lookup opens one tunnel per pod, up to 256 (`nats/lookup.go:30-65`); the limit is 10 per user and process, and a lookup that no server answered is refunded (`lookup_api.go:159-172`). The collector waits on the same semaphore (`monitor.go:58-63`, `collector.go:233-242`) within its 90 s; a pod it gets no tunnel for counts as down. Several viewers, or one on a workload with many pods, keep both slots busy and cause false `queue.server_down` and `queue.collection_failed`. **Verified:** by trace. | Limit lookups per NATS cluster (for example one at a time), and keep one tunnel for the collector. | **Fixed** (see Resolution) |
| 5 | Info | **The port deny-list covers NATS's default client, route and leafnode ports only.** `forbiddenMonitorPorts` is 4222, 6222 and 7422 (`agent/queues.go:50`, `queues/discovery.go:42`). The gateway port (7222 by convention), the websocket and MQTT ports, and a non-default client, route or leafnode port are dialled when an annotation names them, while the model says Olympos makes no connection *to a gateway port* (`security-model.md:1063`). A NATS protocol port answers an HTTP `GET` with a protocol error and closes, so no harm was found. **Verified:** by trace. | Add 7222, and refuse any port the workload's containers declare under the names NATS charts use (`client`, `cluster`, `leafnodes`, `gateways`, `websocket`, `mqtt`); or reword the model. | **Fixed** (see Resolution) |
| 6 | Info | **`FuzzQueueMonitor` checks the filter against itself.** Its oracle is the code under test: `MonitorAllowlist`, `validShape` and `neverParams` (`queue_monitor_fuzz_test.go:104-123`); it resolves to a fixed address with `testClient`, which has no dial check (`queue_monitor_test.go:58`), so `resolveMonitor` and `monitorDialControl` are not fuzzed. It does catch a request forwarded other than as checked (a re-encoding, a path NATS reads differently). A change that widens the policy itself (a name dropped from `neverParams`, `*` allowed in `shapeName`) passes it; only the literal cases of `TestMonitorAllowlistRefuses` and `TestMonitorAllowlistMatchesSecurityModel` would catch it. **Verified:** by reading the test. | Give the fuzzer a literal oracle (the 10 paths, the table's parameters and shapes, the never list, no `*` or `>` in any value), and add a fuzz target over `resolveMonitor` and `monitorDialControl` with arbitrary pod IPs, phases, owners and port annotations. | **Fixed** (see Resolution) |
| 7 | Info | **The collection settings are not checked when they are read.** The API checks the bounds (`alerts_api.go:581-600`), but `ReadCollection` applies the stored row as it is (`queues/settings.go:115-142`). A row with `interval_seconds` 0, from a restored old database, a manual fix or a later bug, makes `offset` divide by zero (`collector.go:100-104`); `RunLeader` does not recover (`schedule/schedule.go:172-202`), so every replica that takes the lock crashes. A sample retention of 0 drops every partition but today's. **Verified:** by trace. | Check the bounds in `ReadCollection` and fall back to the defaults, with a warning. | **Fixed** (see Resolution) |
| 8 | Info | **`GET /queues/alert-settings` and `GET /queues/collection` answer a signed-in principal without any grant.** The module mounts no `RequireAny(PermRead)` (`queues/api.go:41-60`), unlike `/notifications/*` (`notify/api.go:44`). They return thresholds, notification channel IDs and the collection settings; the scoped routes return empty lists or 404. **Verified:** by trace. | `RequireAny(PermRead)` on the module. | **Fixed** (see Resolution) |
| 9 | Info | **`scripts/security-model-paths.sh` leaves out files that carry the Queues contract.** Added: `queues/discovery.go`, `nats/wire.go`, `nats/collect.go`, `queues/monitor.go`. Not on it: `nats/read.go` (which paths and parameters the server asks for, and the fallback of finding 1), `nats/lookup.go` and `queues/lookup_api.go` (the only read path that reaches NATS), `queues/store.go` (what is persisted), `queues/alerts.go` and `queues/diagnose.go` (message text, finding 3), `queues/read_api.go`, `queues/alerts_api.go` and `queues/api.go` (scope and authz), migrations 00048–00050, and `internal/gateway/session.go` and `gateway.go` (tunnel accounting and the per-cluster cap; `gateway.go` also authenticates agents, which predates this release). Every PR that touched a listed path was labelled `security-model` (#247–#251); #242, #246 and #252 touched none. **Verified:** by running `--files` on each PR's files and reading the labels. | Add them. | **Fixed** (see Resolution) |

## Resolution

The fixes were written by Claude Code, not by the reviewer, in one pull request after v0.9.0-rc.1, and ship in
v0.9.0-rc.2: [#253](https://github.com/Warewave-Technology/olympos/pull/253), one squash commit on `main`. Every finding is fixed; where the fix differs from the
recommendation, the reason is given. The values of the limits and bounds, not requiring readiness (finding 2) and
refusing only the default gateway and MQTT ports (finding 5) are Claude Code's choices, which the owner may overrule
([spec changes](spec-changes.md), row 56).

| # | Resolution |
|---|---|
| 1 | **Fixed.** A collection now has **limits per NATS cluster**: 5,000 streams, 20,000 consumers, 500 accounts and 10,000 connections by default, settable in the config file up to 50,000, 100,000, 1,000 and 50,000 (`queues.maxStreams`, `maxConsumers`, `maxAccounts`, `maxConnections`, [configuration](configuration.md#queues)). They are enforced **while decoding**: `/jsz` is read in one pass, token by token, and each stream and each consumer is decoded on its own and kept only within the limits (`decodeJSZ`, `internal/queues/nats/bounded.go`); every other list of every answer is a capped list that decodes at most a fixed number of elements (8 to 4,096) and skips the rest without decoding them, and the strings of `/varz` and `/healthz` are cut at once. **Byte bounds** hold whatever the limits: 64 MiB of answers per pod and 256 MiB per collection (the `/jsz?acc=` fallback stops there instead of 1,000 × 8 MiB), 128 MiB held once decoded per collection, and 256 MiB for all the collections under way on one server, measured by the decoded data's own size. The collector applies the limits again to every snapshot before it is stored (`Limits.Apply`), so the rows one collection writes, samples and interned names alike, are at most `maxStreams` + `maxConsumers` whatever the provider read. What is left out is named on the snapshot and raised in *Needs attention* as *Partly collected* (`collection_truncated`, a finding without an alert). A panic in one cluster's collection is recovered, logged with its stack and recorded as a failed collection, and the leader's tick recovers too, so one answer no longer crash-loops the replicas (`collectSafe`, `tickSafe`); a panic while one pod is read, in a goroutine of its own, is raised again in the collection's goroutine so that it is recovered there, and so is one in a subject lookup's. The model's sentence is corrected: the 8 MiB cap bounds an answer's bytes, the limits and byte bounds bound a collection; the model and `docs/queues.md` say that anyone who can edit a workload opts it in, and the residual risks say what remains. **Tests**, with the review's hostile answers: `TestLimitsOneLargeJSZ` (one 8 MiB `/jsz` of 163,454 streams: 5,000 streams and 5,000 consumers kept, the heap grew by about 17 MiB, was 372 MiB), `TestLimitsJSZPerAccount` (40 accounts × 8 MiB: 8 answers read, 5,000 streams kept, about 33 MiB, was 16.5 GiB), `TestLimitsTinyElements` (every other list filled with `{}`), `TestLimitsManyClustersAtOnce` (8 such collections at once: about 150 MiB, what they held together within 256 MiB and given back), `TestServerHeldBudget`, `TestLimitsSettable`, `TestCollectorHostileAnswerBounded` (through the tunnels into Postgres: 81,549 streams answered, 5,000 stream samples, 5,000 consumer samples and 5,000 names written, about 0.4 s; a second collection adds samples, not names; the finding is active), `TestCollectorSurvivesPanic`, `TestTickSurvivesPanic` and `TestPanicReachesTheCaller`. **Not taken:** an admin's per-cluster switch in *Settings › Queues* as a second opt-in. It would change the opt-in model the owner approved and needs a screen; the self-service annotation stays a residual risk, with the limits bounding what each annotated workload costs. |
| 2 | **Fixed.** `resolveMonitor` refuses a pod that is not in phase `Running` (pending, `Succeeded`, `Failed`) and a pod whose IP another pod in the agent's cache holds that has not ended and is not on the host network (a stale IP that changed hands), on every request in the tunnel; `podsOf` leaves out ended pods, so the server is never told about them. **Readiness is not required:** a NATS server that runs but is not ready is what Queues is there to show (its `/healthz` says why), and a running pod's IP is its own, so requiring `Ready` would hide servers without making any read safer. **Tests:** `TestResolveMonitorPodLifecycle` (the review's case: an evicted pod of `msg/web` whose IP 10.0.2.1 is now `shop/api-1`'s is refused; a pending pod, a succeeded pod and a running pod whose cached IP another live pod holds are refused; the workload's pods leave out the ended one) and `FuzzQueueMonitorResolve` (finding 6). |
| 3 | **Fixed.** The slow-consumer finding's title, which is the message title when one alert opens, names clients without their IPs; the IPs moved to the finding's detail, which only the page shows. **Test:** `TestMessagesCarryNoClientIP` runs every rule (all 15, every alert) on fixtures with client IPs, IPv4 and IPv6, in the slow clients, the connections, the push consumers' bound clients, a node's error and the last collection error, and builds the opened message (one object and two) and the resolved message of every alert: no title, Slack line or message field carries an IP. `TestRuleSlowConsumer` checks the title and that the detail keeps the IP. |
| 4 | **Fixed.** Subject lookups hold at most one of a Kubernetes cluster's two monitor tunnels at once (`LookupTunnelsPerCluster`, taken before the shared ones), so a collection always has one and lookups cannot cause false `queue.server_down` or `queue.collection_failed`. This is per Kubernetes cluster, which bounds the lookups of each NATS cluster on it too. A lookup also decodes at most 1,024 subscriptions per server. **Test:** `TestLookupsLeaveTheCollectorATunnel`. |
| 5 | **Fixed.** The agent and the server also refuse NATS's default gateway port 7222 and the default MQTT ports 1883 and 8883. The model now states exactly what is refused: those six default ports, even when the annotation names one; a port set to another number in a NATS configuration is not known to the agent and is not refused, and annotated it is sent the same allowlisted `GET`, which a NATS protocol port answers with a protocol error. **Not taken:** refusing ports a container declares under the names NATS charts use. The names differ between charts and versions, the annotation is the workload owner's own statement of the monitoring port, and such a port answers an HTTP `GET` with an error. **Tests:** `TestQueueWorkloadPorts`, `TestResolveMonitorRefusesNATSPorts`, `TestMonitorDialControl`, `TestAnnotationAndProblem`. |
| 6 | **Fixed.** `FuzzQueueMonitor`'s oracle is now the policy as the model's table states it, written out in the test (`fuzzPolicy`, `fuzzNever`, `fuzzRefusedPorts`: the 10 paths, each parameter's shape, the never list, no `*`, `>`, space or tab in any value), not the code's `MonitorAllowlist`, `validShape` and `neverParams`. `FuzzQueueMonitorResolve` is new: it fuzzes the pod the server names and what the cache says of it (namespace, controller kind, name and UID, phase, host network, IP, port annotation) through `resolveMonitor`, and any address through `monitorDialControl`, against the same written-out policy. Each ran without a failure: `FuzzQueueMonitor` 970,000 executions in 70 s, `FuzzQueueMonitorResolve` 1.29 million in 75 s (its first runs found two cases where the oracle was stricter than the policy, a port written with a leading zero and a blank port annotation, which are the port number and the default port; both are seeds now). |
| 7 | **Fixed.** `ReadCollection` checks the stored row's bounds (interval 15–300 s, full detail 1–30 days, hourly 1–400 days and at least the full detail): a value out of its bounds takes its default, with a warning in the log. The collector also never divides by a zero interval (`offset`, `Tick`), and the leader's tick recovers from a panic (finding 1). **Tests:** `TestCollectionSettingsCheckedOnRead`, `TestTickSurvivesPanic`. |
| 8 | **Fixed.** Every Queues route is mounted under `RequireAny(PermRead)`, as `/notifications/*` is. In the running server, the session middleware (`authenticate`, `internal/server/auth.go`) already answered 403 to a subject without `read`, so no signed-in principal without a grant reached these handlers; the module no longer depends on that. **Tests:** `TestRoutesNeedRead` (the module alone: every route answers 403 to a subject without a grant before its handler runs), and `TestCollectionSettingsAPI` (end to end, a principal whose grants were removed after signing in). |
| 9 | **Fixed.** `scripts/security-model-paths.sh` lists all of `internal/queues/` (the NATS provider included), the migrations `00048_queue_discovery.sql`, `00049_queue_samples.sql` and `00050_queue_alerts.sql`, and `internal/gateway/session.go` and `gateway.go`, in place of the four Queues files; [Releases](development.md#releases) says so. **Test:** `scripts/test-security-model-paths.sh`. |

## Accepted trade-offs

These are as described and are stated in the docs. They are not findings.

- **The monitoring port has no authentication**, and Olympos does not remove that exposure; `docs/install.md`
  recommends a NetworkPolicy. [security-model.md › Queues › Residual risks](security-model.md#residual-risks-5).
- **A compromised agent** can read every pod it can reach; the allowlist protects against a compromised or confused
  server only.
- **Client names, client IPs, subjects, queue groups and stream names are stored and shown** to readers of the
  cluster, and the pod a client IP belongs to. Olympos has no namespace scope, so a reader of a cluster sees the
  pods of every namespace that connect to NATS.
- **The subject lookup's limit is per user and server process.** The 429 carries `Retry-After`.
- **A NATS server that lies about its numbers** makes the pages and alerts wrong (finding 1 is about size, not
  numbers).
- **A scoped operator's override may name any notification channel** for that cluster's queue alerts (SPEC §21.5),
  and set its thresholds so that it fires; the messages carry that cluster's names and numbers.

## Residual risks

What remains after the findings are fixed, for the model's residual risks:

- **The annotation is self-service.** Anyone who can edit a Deployment or StatefulSet in any namespace of a connected
  cluster starts collection of it, and makes the agent send the cluster-wide pod address index, without an Olympos
  role. With finding 1's caps the cost is bounded; the opt-in is still not an Olympos decision.
- **The pod IP comes from the pod's status.** The agent refuses loopback, link-local, unspecified and multicast
  addresses, so the usual metadata address 169.254.169.254 is out; addresses outside those ranges (a ULA such as
  `fd00:ec2::254`, or 100.100.100.200 on some clouds) are not, and are reachable only by whoever can write a pod's
  status (the kubelet, a cluster admin).
- **Monitor tunnels cost the agent's tunnel budget**: 2 of the 16, held up to the tunnel's idle timeout of 5 min by a
  server that keeps them open.
- **A closed monitor tunnel is counted by the gateway until the agent's stream ends**; the collector retries a
  refusal up to 10 times (`monitor.go:83-106`). This is a delay, not a leak: `release` runs when the tunnel stream
  returns, and the tunnel's idle timeout bounds it.

## Checked and found sound

- **The server cannot name an address.** `OpenQueueMonitor` carries a tunnel ID, a queue ID and a pod name
  (`TestQueueProtoFields` fixes the fields). The agent finds the queue ID only among workloads it found annotated,
  with an ID computed from its own cluster ID; the server drops a reported workload whose ID it does not compute the
  same way. The pod is looked up by namespace and name in the agent's cache and must have the workload's controller
  by name **and UID** (for a Deployment, through a cached ReplicaSet matched the same way); `../shop/api-1`, a forged
  owner UID and a pod of another workload are refused. Host-network pods, loopback, link-local, unspecified and
  multicast addresses are refused; the address is an IP literal joined with the annotated port, and
  `monitorDialControl` checks the address and port again at connect time. No DNS name, no proxy, no redirect, no TLS.
  The checks run on every request in the tunnel (within finding 2).
- **The allowlist.** `GET` only; no body (`Content-Length` 0, no `Transfer-Encoding`); upgrades refused; origin-form
  only; `RawPath` set (any percent-encoding of the path) refused; the path must equal one of the 10 exactly, so `//`,
  `..`, `;`, a trailing slash, a fragment and letter case are refused. The query is split by hand, each name and
  value unescaped once, `auth`, `callback`, `user` and `mqtt_client` refused in any case, unknown and repeated
  parameters refused, each value of its shape, and the query sent is rebuilt with `url.Values.Encode`, so a decoded
  `&` or `=` in a name stays inside its value for NATS's `url.ParseQuery`. No header of the caller's is forwarded;
  none of the pod's comes back but a `Content-Type` of the agent's choosing; the agent's own answers carry
  `X-Olympos-Queue-Monitor`, which a pod cannot set. The body is cut at 8 MiB + 1 and refused whole; 10 s per
  request, 3 s to connect, 64 KiB of response headers. The agent parses requests with Go's HTTP server, so a
  smuggled second request is filtered like the first.
- **Tunnel accounting.** The gateway reserves under the session lock and refuses a third monitor tunnel per agent
  session (`ErrTooManyQueueMonitors`) and anything over `MaxTunnels`; every exit of `open` releases, a late attach
  finds no pending entry, and `release` cannot decrement twice. The agent counts monitor tunnels before tunnels and
  releases both on every path (`TestQueueMonitorTunnelLimit`).
- **Data minimisation.** `stripWorkload` keeps only the three `olympos.io/queue*` annotations (no
  `last-applied-configuration`), images and replicas of Deployments and StatefulSets, nothing new of DaemonSets;
  `stripPod` adds the IP, host-network flag, start time and the `Ready` condition only. `QueueWorkloads` carries
  annotated workloads and NATS-image candidates only; `PodAddresses` is empty unless a workload is annotated, and
  the server deletes the index when none is present and drops one sent without. `TestProtoHasNoCredentialFields`
  holds; `TestQueueProtoFields` pins the six new messages field by field, with no bytes or map field, which is the
  meaningful check here.
- **No credential is stored or requested.** The `wire.go` types name no URL, JWT, claim, tag, metadata, store
  directory, description or user field; `TestCredentialCanary` covers `/varz`, `/accountz`, `/connz` with
  `auth=true`'s fields and `/jsz` descriptions and metadata, across every Queues table, every partition and the
  log, and passed. No request of the collector or the lookup carries `auth`; the closed-connections read is
  `/connz?state=closed&sort=stop&limit=64`. Text from NATS is cleaned of control characters and cut (255 for names,
  512 for subjects).
- **The read API.** Every per-cluster route goes through `one`, which answers 404 out of scope, gone or revoked;
  the overview's KPIs and attention sum only the clusters in scope; `listWorkloads` reads `ScopedClusters`; stream,
  consumer and history queries bind the workload's ID; `sort` and filters are checked; `podIndex` is read only for
  a cluster in scope and only labels client IPs.
- **The subject lookup.** Scope first (404), then a literal subject (no `*`, `>`, empty token or non-printable
  character, at most 255) and an account the last collection listed (422), before any tunnel. The query is built
  with `url.Values`; the agent checks it again. It sends `/subsz` only, publishes nothing and opens no NATS client
  connection. The 429 carries `Retry-After`.
- **Alerts and settings.** Default alerts and their routes: `CanGlobal(PermOperate)`, the same as Settings ›
  Notifications; the routes written are only the alert's two event types. Overrides: `Can(PermOperate, labels)` of
  that cluster, writing only that `queue_cluster_id`'s row, and only a channel that exists. Collection settings:
  `CanGlobal(PermAdmin)`, bounds checked (15–300 s, 1–30 days, ≤ 400 days and ≥ the sample retention). Each change
  writes an activity row. Outbox keys are the event type and the first alert row's ID; Slack text is escaped by the
  sink. Messages other than finding 3's title carry names and numbers.
- **Migrations.** 00048–00050 create Queues objects only; 00050's down deletes `notification_routes` and `outbox`
  rows `LIKE 'queue.%'`, which matches only the 18 new event types (no older type starts with `queue.`), and the
  `queues_collection` settings row.
- **Partitions.** Names and bounds come from the code (`SampleTables`, a formatted day) and are quoted with
  `pgx.Identifier`; drops match a strict regex and roll up first; retention is bounded by the API (within
  finding 7).
- **The refresh control (#246).** Refresh and Auto only invalidate the page's `GET` queries; nothing is posted. The
  auto choice is written to `localStorage` only when the user picks one, in `try`/`catch`, as a number checked
  against the list when read. While a Vaults draft holds a change, `holdDraft` disables Refresh, the `R` key and Auto;
  `R` also ignores inputs, textareas, selects, content-editable elements, modifiers and open dialogs. The draft's
  values stay in uncontrolled textareas and are not touched.
- **The release workflow (#242).** No new secret or permission; the tag reaches `release-latest.sh` through
  `$GITHUB_REF_NAME` in a shell variable, not a `${{ }}` expression; the script prints one of three fixed strings, or
  fails on a tag that is not a release tag; only someone who can push tags can influence which release is Latest.

## Out of scope / not reviewed

- The lab end-to-end test of Queues, a real NATS cluster and the agent in a real cluster; the web UI in a browser.
- NATS itself, and the behaviour of NATS versions other than the golden 2.10.29 and 2.11.17.
- The golden answers and the spike programs under `internal/queues/nats/testdata/`, other than as test input.
- `web/dist` and the images.

## Verdict

No Critical finding. Finding 1 (High) must be fixed before the final tag: as built, a pod of any annotated workload,
or a NATS user who may create streams, can make the collector exhaust the server's memory and the database, and the
model's statement that the 8 MiB cap bounds an answer's cost is not true. Findings 2 and 3 are small and contradict
statements of the model and the SPEC; they should be fixed in the same RC. The Info findings are for the owner to fix
or accept. The rest holds as stated: the server cannot make the agent read anything but an allowlisted `GET` on an
annotated workload's pod and port, no NATS credential or message is read or stored, the read API keeps to the
caller's scope, and the settings keep to their roles. The fixes touch security-model paths, so by the release rule
v0.9.0 goes final after a v0.9.0-rc.2 that contains them.

## Summary

| # | Severity | Title |
|---|---|---|
| 1 | High | A NATS monitoring answer is bounded in bytes, not in what it makes the server hold in memory and write to the database |
| 2 | Low | The agent dials the stale IP of a pod that has ended |
| 3 | Low | The slow-consumer alert's message title carries client IPs |
| 4 | Info | Subject lookups share a cluster's two monitor tunnels with the collector, with no bound per NATS cluster |
| 5 | Info | The port deny-list covers NATS's default client, route and leafnode ports only |
| 6 | Info | `FuzzQueueMonitor` checks the filter against itself |
| 7 | Info | The collection settings are not checked when they are read |
| 8 | Info | `GET /queues/alert-settings` and `GET /queues/collection` answer a signed-in principal without any grant |
| 9 | Info | `scripts/security-model-paths.sh` leaves out files that carry the Queues contract |
