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
| 1 | **Fixed** in rc.2, **completed** in rc.3: the fix verification found that the snapshot built after decoding was not bounded (findings 10 and 11, [Verification of the fixes](#verification-of-the-fixes-v090-rc2)). A collection now has **limits per NATS cluster**: 5,000 streams, 20,000 consumers, 500 accounts and 10,000 connections by default, settable in the config file up to 50,000, 100,000, 1,000 and 50,000 (`queues.maxStreams`, `maxConsumers`, `maxAccounts`, `maxConnections`, [configuration](configuration.md#queues)). They are enforced **while decoding**: `/jsz` is read in one pass, token by token, and each stream and each consumer is decoded on its own and kept only within the limits (`decodeJSZ`, `internal/queues/nats/bounded.go`); every other list of every answer is a capped list that decodes at most a fixed number of elements (8 to 4,096) and skips the rest without decoding them, and the strings of `/varz` and `/healthz` are cut at once. **Byte bounds** hold whatever the limits: 64 MiB of answers per pod and 256 MiB per collection (the `/jsz?acc=` fallback stops there instead of 1,000 × 8 MiB), 128 MiB held once decoded per collection, and 256 MiB for all the collections under way on one server, measured by the decoded data's own size. The collector applies the limits again to every snapshot before it is stored (`Limits.Apply`), so the rows one collection writes, samples and interned names alike, are at most `maxStreams` + `maxConsumers` whatever the provider read. What is left out is named on the snapshot and raised in *Needs attention* as *Partly collected* (`collection_truncated`, a finding without an alert). A panic in one cluster's collection is recovered, logged with its stack and recorded as a failed collection, and the leader's tick recovers too, so one answer no longer crash-loops the replicas (`collectSafe`, `tickSafe`); a panic while one pod is read, in a goroutine of its own, is raised again in the collection's goroutine so that it is recovered there, and so is one in a subject lookup's. The model's sentence is corrected: the 8 MiB cap bounds an answer's bytes, the limits and byte bounds bound a collection; the model and `docs/queues.md` say that anyone who can edit a workload opts it in, and the residual risks say what remains. **Tests**, with the review's hostile answers: `TestLimitsOneLargeJSZ` (one 8 MiB `/jsz` of 163,454 streams: 5,000 streams and 5,000 consumers kept, the heap grew by about 17 MiB, was 372 MiB), `TestLimitsJSZPerAccount` (40 accounts × 8 MiB: 8 answers read, 5,000 streams kept, about 33 MiB, was 16.5 GiB), `TestLimitsTinyElements` (every other list filled with `{}`), `TestLimitsManyClustersAtOnce` (8 such collections at once: about 150 MiB, what they held together within 256 MiB and given back), `TestServerHeldBudget`, `TestLimitsSettable`, `TestCollectorHostileAnswerBounded` (through the tunnels into Postgres: 81,549 streams answered, 5,000 stream samples, 5,000 consumer samples and 5,000 names written, about 0.4 s; a second collection adds samples, not names; the finding is active), `TestCollectorSurvivesPanic`, `TestTickSurvivesPanic` and `TestPanicReachesTheCaller`. **Not taken:** an admin's per-cluster switch in *Settings › Queues* as a second opt-in. It would change the opt-in model the owner approved and needs a screen; the self-service annotation stays a residual risk, with the limits bounding what each annotated workload costs. |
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

## Verification of the fixes (v0.9.0-rc.2)

An independent check of the fixes for this review's nine findings. The reviewer did not write the fixes. It was done
on 2026-12-17 at `v0.9.0-rc.2` (388c9b4). It covers #253 (4d1fa82, the fixes), #254 (45eb04b, the CI image mirror)
and #255 (README only). The Queues section of [`security-model.md`](security-model.md) was read as it is at rc.2.
Each verdict rests on the code, not on the Resolution text.

**Method.**

- The reviewer read the diff of 4d1fa82 and the files it touches in full. These include `internal/queues/nats/bounded.go`,
  `read.go`, `collect.go` and `lookup.go`, `internal/queues/limits.go`, `collector.go`, `monitor.go`, `settings.go`,
  `api.go` and `diagnose.go`, `internal/agent/queues.go` and `queue_monitor_fuzz_test.go`, and `internal/config/config.go`.
  The reviewer also read the paths that use the decoded data afterwards: `merge`, `mergeClients`, `store.go`
  `writeSnapshot` and `read_api.go` `load`.
- `go test -count=1 ./internal/agent/... ./internal/queues/... ./internal/gateway/... ./internal/notify/...` passed.
  The tests that need Postgres ran against the local dev database at the default DSN that `internal/testutil`
  reads. They ran again with `OLYMPOS_REQUIRE_DB=1`, so none was skipped. `TestCollectorHostileAnswerBounded`,
  `TestCollectorSurvivesPanic`, `TestCollectionSettingsCheckedOnRead`, `TestCollectionSettingsAPI` and
  `TestCredentialCanary` passed.
  - One earlier run, made while the fuzzers were running, skipped the database tests. A fuzzer had used up the
    local ports ("can't assign requested address"), so the tests could not connect. The rerun above did not
    have this problem.
- The fuzzers ran 90 s each. Each target ran on its own, because `-fuzz FuzzQueueMonitor` matches both targets
  and Go refuses to fuzz more than one. `FuzzQueueMonitor` made 2,371,165 executions (734 corpus entries) and
  `FuzzQueueMonitorResolve` made 2,246,641 (184). Neither failed, and the checkout stayed clean.
- The reviewer's throwaway tests ran in a `git archive` copy of 388c9b4, outside the checkout:
  - `internal/queues/nats/zz_review_test.go`, in process, through `Provider.Collect` with a hostile monitor;
  - `internal/queues/zz_review_db_test.go`, through `Collector.CollectNow` and the tunnels into the dev Postgres.
  Their results are quoted below.
- Nothing ran in the lab, in a Kubernetes cluster, in Docker or in a browser. No product code was changed and
  nothing was committed.

### Findings

| # | Verdict | Evidence |
|---|---|---|
| 1 | **Partly** | **What holds.** Answers are bounded in bytes per pod and per collection (`budget.spent`/`charge`, `nats/bounded.go`; `read.go:149`). `/jsz` is decoded stream by stream, and only within the stream and consumer limits (`decodeJSZ`, `bounded.go:470`). Every other list is a capped list: once the cap is reached, the remaining elements are skipped without being decoded. What one pod keeps once decoded is charged by `heldSize`, and an answer that would go over 128 MiB per collection or 256 MiB per server is dropped. `Limits.Apply` runs before every write (`collector.go:313`), so the rows written are at most `maxStreams` + `maxConsumers` plus one per pod (`TestCollectorHostileAnswerBounded` passed against Postgres: 5,000 + 5,000 samples). *Partly collected* is raised (`RuleCollectionTruncated`, `diagnose.go`; `web/src/ui/queues.tsx`). A panic is recovered three ways: per cluster (`collectSafe`, `collector.go:274`), per tick (`tickSafe`, `:110`), and in a pod's goroutine, where `group.Wait` raises it again in the collection (`TestCollectorSurvivesPanic`, `TestTickSurvivesPanic`, `TestPanicReachesTheCaller`). The reviewer's scenario holds:<br>• one 8 MiB `/jsz` of 163,454 tiny streams, read from 2 pods: 5,000 streams kept, heap +20 MiB, 0.12 s;<br>• answers chosen to fill the capped lists (8 empty peers per stream and consumer, 64 subjects, 64 sources, 16 filters), on 2 pods: +103 MiB at the default limits, +134 MiB at the ceilings.<br>**What does not hold.** The snapshot that `merge` builds from the bounded data, and every marshal of it, are not counted. They happen after `defer b.release()` (`collect.go:55`), and they can be many times larger than what was held. A hostile pod can still exhaust the server's memory; see new finding 10. `mergeClients` can also pin a CPU core for a minute per collection within the default limits; see new finding 11. The model's residual risk says *the element being decoded besides what the byte bounds count* (`security-model.md:1259`). In fact the whole decoded answer is held before `kept()` checks it (`read.go:191`), and so are the snapshot and its marshalled copies. |
| 2 | **Verified** | `resolveMonitor` refuses any phase but `Running` (`agent/queues.go:515`). It also refuses an IP that another pod in the cache holds, unless that pod has ended or runs on the host network (`ipHeldByOther`, `:467`). `podsOf` leaves out ended pods (`:322`). `podAddresses` uses the same `podEnded`. The checks run again on every request in the tunnel. `TestResolveMonitorPodLifecycle` covers the reviewer's case (an evicted pod of `msg/web` whose IP 10.0.2.1 now belongs to `shop/api-1`), pending pods, succeeded pods and stale IPs. `FuzzQueueMonitorResolve` checks phase, owner, host network, IP and port against a policy written out in the test. The only race left is a cache that is a moment behind, and the model states it as a residual risk. Two costs, neither a security issue: `ipHeldByOther` scans every pod in the cache on each request, and it reads only `status.podIP`, not `podIPs`. |
| 3 | **Verified** | The slow-consumer finding's title and its Slack line name clients only. The IPs went to `Detail` (`diagnose.go`, `slowConsumers`). `openEvent` and `resolvedEvent` (`alerts.go`) build messages only from `Title`, `Slack`, `Object` and the cluster's names, never from `Detail`. `TestMessagesCarryNoClientIP` runs all 15 rules with IPv4 and IPv6 addresses in the slow clients, the connections, the readers' clients, a node's error and the last collection error. It checks the opened message (with one object and with two) and the resolved message. It passed. No other rule puts a node error or `LastError` into a title or a Slack line; they appear only in `Detail`. |
| 4 | **Verified** | `Collector.Monitor` takes the per-cluster `lookups` semaphore (capacity `LookupTunnelsPerCluster` = 1) before the shared one (capacity 2). Every exit path releases both, in the reverse order (`monitor.go:54-66`, release func). The collector never takes `first`, so a collection always has a tunnel. The semaphores belong to one process, but the bound still holds with several replicas. A tunnel can be opened only on the replica the agent is connected to (`Gateway.open`). A collection on any other replica reports the agent offline. So lookups on that replica hold at most 1 of its 2 tunnels. `TestLookupsLeaveTheCollectorATunnel` passed. `/subsz` is decoded to at most 1,024 entries (`subszList`). |
| 5 | **Verified** | The agent's `forbiddenMonitorPorts` (`agent/queues.go:51`) and the server's `ForbiddenMonitorPort` (`queues/discovery.go:43`) both refuse 4222, 6222, 7422, 7222, 1883 and 8883. The agent checks the port in `resolveMonitor` (`:501`) and again in `monitorDialControl` (`queue_monitor.go:280`). The server checks it in `Problem` and `targets()`. The model, `openapi.yaml` and Settings › Queues all list the six ports. Ports declared by name are not refused. Rewording the model was one of the review's two recommendations, and the model now says exactly this. |
| 6 | **Verified** | `FuzzQueueMonitor`'s oracle is now written out in the test: `fuzzPolicy`, `fuzzNever`, `fuzzRefusedPorts`, and no `*`, `>`, space or tab in any value. It matches the model's allowlist table line by line. A change that drops a name from `neverParams` or lets `*` into a shape would fail it. The port oracle `fuzzPortAllowed` is also independent of `MonitorPortAllowed`. `FuzzQueueMonitorResolve` fuzzes `resolveMonitor` with arbitrary namespace, controller kind, name, UID, phase, host network, IP and port annotation. It also checks that `monitorDialControl` accepts any address exactly when the written-out policy allows it. Both fuzzers ran 90 s with no failure (see Method). |
| 7 | **Verified** | `ReadCollection` (`settings.go`) checks each stored field against its bounds before using it (interval 15–300 s, sample retention 1–30 days, hourly retention 1–400 days). The comparison happens before any multiplication, so a huge value cannot overflow. A field out of bounds takes its default, with a warning that names only the field. Hourly retention is raised to at least the sample retention. A row that does not parse is an error: `Settings.Get` then keeps the last good value, or the defaults. `offset` and `Tick` treat an interval of 0 or less as no offset or as the default (`collector.go:120`, `:180`). `TestCollectionSettingsCheckedOnRead` and `TestTickSurvivesPanic` passed. The config file's own defaults are validated at load (`config.go` `Queues.validate`). |
| 8 | **Verified** | `Routes` mounts every route under `r.Route("/queues")` with `httpx.RequireAny(authz.PermRead)` (`queues/api.go:43`). No other module mounts a `/queues` route. `TestRoutesNeedRead` sends a principal with no grant to 9 of the 18 routes, both reads and writes, and each answers 403. `TestCollectionSettingsAPI` passed end to end. |
| 9 | **Verified** | `scripts/security-model-paths.sh` lists `internal/queues` (the whole directory, `nats/` included), `00048_queue_discovery.sql`, `00049_queue_samples.sql`, `00050_queue_alerts.sql`, and `internal/gateway/session.go` and `gateway.go`. The migration names match the files. `scripts/test-security-model-paths.sh` printed `security-model-paths ok`. Run with `--files` on the diff from rc.1 to rc.2, it matches 27 files. Not listed, for the owner to consider: `internal/app/modules_queues.go` (which wires the limits; `WithDefaults` still clamps them) and `internal/notify/catalog.go`/`events.go` (the queue event types). Neither weakens a guarantee on its own. |

### New findings

| # | Severity | Finding | Recommendation |
|---|---|---|---|
| 10 | High | **The snapshot a collection builds and stores is not bounded by finding 1's byte bounds, and can still exhaust the server's memory.** The bounds count what is *decoded* (`heldSize`). Two things grow after decoding, in `merge`, `raw()` and `writeSnapshot` (`collect.go:62`, `:127`; `store.go:137`):<br>• **Client fan-out.** `mergeClients` gives each push consumer up to 32 `ClientRef`s (`collect.go:865`; `provider.go:234`). Each ref repeats a connection's name of up to 255 characters, so the snapshot holds up to `maxConsumers` × 32 copies of names that were held, and counted, once.<br>• **Escaping.** `encoding/json` writes `<`, `>` and `&` as `\u003c`, `\u003e` and `\u0026`, six bytes each. The characters are legal in names, subjects and sources (`>` is the NATS wildcard). So every string that `clean` lets through can grow six times in `Details` and in the stored row.<br>Everything built after decoding is made after `b.release()` (`collect.go:55`), outside the per-collection and per-server budgets. Measured in the `git archive` copy:<br>• **(a)** One pod answers one 8 MiB `/jsz` of 163,453 push consumers on deliver subject `d` (20,000 kept) and one 5 KiB `/connz` of 32 connections named with 255 `<` characters, each subscribed to `d`. The result is 640,000 client refs, **970 MiB of reader JSON, and +2,940 MiB of heap to marshal the readers alone**. The collection's decoded data was +66 MiB.<br>• **(b)** Three pods answer through the tunnels into Postgres: 40 accounts of 8 MiB, with streams of 64 subjects of 512 `>` and 64 sources of 255 `<`. **`CollectNow` grew the heap by 1,951 MiB** (338 MiB with the same answers in plain letters). The stored row is 63 MiB as text. **Each read-API `load` of that row costs +197 MiB and 0.19 s**, and the overview loads the snapshot of every cluster in scope (`read_api.go:110`).<br>**Who:** the same people as finding 1, that is, anyone who can annotate a Deployment or StatefulSet in a connected cluster, or a NATS user who can create consumers and name connections. **Impact:** the server chart's default memory limit is 1 GiB (`deploy/helm/olympos-server/values.yaml:144`). One collection of (a) or (b) gets the leader OOM-killed, and every replica that takes the lock after it reads the same answers. This is finding 1's crash loop through a different door. Viewers who keep the overview open (auto-refresh) add about 200 MiB per load on any replica. The row is rewritten at every collection (63 MiB of TOAST and WAL every 30 s). **Not introduced by #253:** the fan-out and the escaping were in rc.1 as well. The finding is that #253's bounds do not cover them, while the model and `configuration.md` say they bound what a collection costs. | Bound the snapshot by its encoded size, not by what was decoded:<br>• Cap the client refs per collection (for example 2,000 in all, not 32 per reader), or store refs as CIDs that point into the connections list.<br>• Marshal with `SetEscapeHTML(false)` (`raw`, `writeSnapshot`).<br>• Measure each destination's and reader's `Details` and the whole stored row against a byte budget (for example 32 MiB), drop what is over, and note it in `Truncated`.<br>• Keep the budget held until the row is written.<br>• Have the overview read only what it shows, not every cluster's full snapshot.<br>Add (a) and (b) as tests: through `CollectNow` into Postgres, bounding the heap and the row size. Correct the residual risk at `security-model.md:1259` and the bounds in `configuration.md`. |
| 11 | Medium | **`mergeClients` is quadratic, within the default limits.** For every connection kept, it loops over every subscription (up to 64), and for each subscription over every push consumer on that deliver subject (`collect.go:865`), with no cap and no check of the context. The 90 s `CollectTimeout` does not stop this loop. **Verified** in the `git archive` copy, end to end through `Provider.Collect`: one pod, 20,000 push consumers on one deliver subject (a 1 MiB `/jsz`), and 20 `/connz` pages of 256 connections, each subscribed 64 times to that subject (5.4 MiB in all). The collection took **31.5 s of CPU**. With 10,000 connections (two such pods) the estimate is about 60 s, and about 25 times that at the ceilings. **Who:** the same as finding 1. **Impact:** one core of the leader is busy for as long as such a workload is annotated, because a cluster still collecting is skipped and then read again. Eight such workloads (the agent reports up to 500) take every one of the 8 collection slots, so no other cluster on that server is collected. Not introduced by #253 (rc.1 had the same loop with no limits at all). | Look up the readers of each deliver subject once per connection and subject. Stop once every reader on that subject has its 32 clients (keep a count per subject). Cap the total work, and check `ctx` in the loop. Add the case above as a test with a time bound. |
| 12 | Info | **`mirror.yml` can run with `packages: write` from any branch.** `workflow_dispatch` runs the workflow file and script of whatever ref the dispatcher picks. Anyone with write access can push a branch that changes `scripts/mirror-images.sh`, dispatch it, and overwrite tags under `ghcr.io/warewave-technology/mirror/*` without a review on `main`. All three actions touch that token. `actions/checkout@v7` and `docker/login-action@v4` receive it. `sigstore/cosign-installer@v3` installs the `cosign` binary that pushes with the login. All three are pinned by tag, not by commit, the same style as the other workflows. **Fork PRs cannot reach it:** the workflow has no `pull_request` or `pull_request_target` trigger. `schedule` and `push` run only on `main`. The script sends file contents only as quoted arguments, every one prefixed `docker.io/` or `$MIRROR/`. A digest is checked against `^sha256:[0-9a-f]{64}$` and copied by digest. There is no `${{ }}` in a `run:` step, so no script injection was found. **Trust:** a floating tag follows Docker Hub daily without any signature check. That is the same trust as pulling from Docker Hub directly, and at rc.2 nothing pulls from the mirror yet (no workflow names it). `images.txt` and `development.md` say BuildKit and QEMU of the image builds will come from the mirror. Once `release.yml` uses them, the mirror is a release input. | Add `if: github.ref == 'refs/heads/main'` to the job, or put it behind an environment that only `main` may use. Pin the actions that get `packages: write` by commit SHA. Before the release workflow pulls BuildKit or binfmt through the mirror, pin those two by digest in `images.txt` (pinned entries), not by floating tag. |

**Other checks of #253, which found nothing.**

- **New config keys.** `queues.maxStreams`, `maxConsumers`, `maxAccounts` and `maxConnections` take their defaults at 0. A value below 1 or above the ceiling fails validation, and `Limits.WithDefaults` clamps them again, so neither 0 nor a huge value gets through. The ceilings (50,000 / 100,000 / 1,000 / 50,000) let an admin multiply finding 11's cost; findings 10 and 11 should be fixed before an admin raises them.
- **New log lines.** The panic log and `tickSafe`'s error carry the panic value and a stack, no answer data. The settings warning names fields only.
- **New API fields.** `collection_truncated` and the *Partly collected* title carry fixed text and counts only.
- **Docs against code.** The limits, ports, readiness and lookup statements match the code. The statements about what a collection costs do not, because of findings 10 and 11: `security-model.md:1259` (*the element being decoded*), the residual risk *the limits and byte bounds above … bound what one collection costs*, and `configuration.md`'s bounds table.
- **#255** changes two lines of README.

### Verdict

Findings 2 to 9 are fixed as stated. Finding 1 is fixed only for the shapes the review measured:
- the decoded data and the rows written are bounded, and panics no longer take the leader down;
- but a variant of the same attack still costs gigabytes of memory, by fanning client names out over push consumers or by filling strings with characters that JSON escapes (new finding 10, High).
- Within the default limits, a hostile pod can also hold a collection slot and a core for about a minute per collection (new finding 11, Medium).

**v0.9.0 should not go final from rc.2, even after a clean lab test.** By the review's own rule (a High is fixed before the final tag), finding 10 must be fixed first, and finding 11 should be fixed in the same change. Both touch `internal/queues`, a security-model path, so the release rule requires a v0.9.0-rc.3 that contains them. The lab test should then run on rc.3, with this appendix's hostile answers added to the test plan. Finding 12 is Info: the owner can fix it or accept it, and it does not block the release.

### Resolution of findings 10 to 12 (v0.9.0-rc.3)

| # | Resolution |
|---|---|
| 1 | **Completed** with finding 10 and 11's fixes below: one collection is now bounded end to end, from the answers read to the row stored and the pages that read it, and the model's residual risks say what each step costs, with the numbers measured. The sentence about *the element being decoded* (`security-model.md`) is corrected: the whole decoded answer is held before it is measured, and encoding a snapshot holds about its size again. |
| 10 | **Fixed.** The snapshot is bounded by its encoded size, not only by what was decoded. **(1)** It is measured as the JSON it is stored as (`queue_snapshots.data` and `clients` together) and kept within **32 MiB** (`queues.MaxSnapshotBytes`): `merge` measures each server, slow client, stream, consumer, client name and connection as it builds it and stops a list at the first that does not fit, so nothing over the bound is built whole; the collector checks the bound again before storing, whatever the provider built (`fit`, in `Limits.Apply`). **(2)** Per item: each list in a stream's, consumer's or server's details keeps at most 8 KiB of text (subjects, sources, filter subjects, route peers, gateways); a push consumer names at most 32 clients, **each connection once**, and all consumers together at most **10,000** (was 32 per consumer, repeated per subscription, for up to 20,000 consumers). **(3)** No HTML escaping: the details, the stored row and the Queues API answers are encoded with `SetEscapeHTML(false)`, so a character costs at most two bytes. This is safe for how the API serves it: PostgreSQL stores `jsonb` without these escapes anyway, so the API never served what the server escaped; every Queues answer is `application/json` with `nosniff`, read by `fetch`, and the SPA renders names and subjects as React text, with no `dangerouslySetInnerHTML` anywhere. **(4)** What the snapshot holds counts, with the decoded answers it was built from, against the 256 MiB of all collections under way, **until the collector has stored it** (`Snapshot.Held`, released after the write and the diagnoses). **(5)** The row is written element by element into a buffer sized first, so encoding holds about the row's size once, not three times. **(6)** Pages: the overview decodes only the numbers and names of each cluster's snapshot, one cluster at a time, and keeps a summary; a cluster's page reads its one row, at most 32 MiB. A cut is noted on the snapshot (*snapshot: more than 32 MiB as JSON; kept 1,896 of 3,360 streams*, *consumer clients: 10,000 named, the rest left out*) and raised as *Partly collected*. **Measured**, with this appendix's answers: (a) 163,453 push consumers and 32 connections named with 255 `<`: 10,000 client names, a 9 MiB snapshot, collection heap +36 MiB and +12 MiB to encode (was 970 MiB of consumer JSON and +2,940 MiB); (b) through the tunnels into PostgreSQL, 40 accounts of 8 MiB with `<`: collection heap **+156 MiB** (was +1,951 MiB), a **21 MiB** row (was 63 MiB), the overview +54 MiB and a cluster's streams page +65 MiB (was +197 MiB per read); with lists that fill their 8 KiB, the 32 MiB bound cuts the snapshot at 31 MiB, the collection grows the heap by +96 MiB and a page by about 70 MiB. **Tests:** `TestSnapshotReaderClientFanOut`, `TestSnapshotEscapedText`, `TestSnapshotAmplifiedAtCeilings`, `TestSnapshotOverBudgetIsCut`, `TestSnapshotBudgetCutsAndNotes` (`internal/queues/nats/snapshot_bound_test.go`), `TestHostileSnapshotIntoPostgres` (cases (b) escaped, plain and at the bound, through `CollectNow`, bounding the heap, the row, the finding and four page loads), `TestApplyFitsTheSnapshot`, `TestMarshalSnapshotRoundTrip`, `TestMarshalWithoutHTMLEscaping` and `TestHeld`; `TestLimitsManyClustersAtOnce` now also checks that the snapshots hold their part until they are stored. |
| 11 | **Fixed.** `mergeClients` is linear in the subscriptions: `mergeStreams` indexes the push consumers it keeps by account, deliver subject and deliver group; a subscription looks up the consumers without a group and those of its queue group; a consumer that names 32 clients leaves the index; a connection is matched at most once per subject; at most 64 subscriptions per connection are matched (they are all a connection decodes); at most 10,000 client names are made in all; and the loop checks the collection's context every 256 connections, so the 90 s timeout stops it (*connections: the collection's time ran out; N of M matched*). **Measured:** 20,000 push consumers on one subject against 10,000 connections of 64 subscriptions each: **30 ms** (was about 60 s); the appendix's case end to end through `Provider.Collect` (one pod, 20 pages of 256 connections): **0.15 s** (was 31.5 s of CPU). **Tests:** `TestMergeClientsLinear` (within 3 s), `TestMergeClientsLinearEndToEnd` (within 5 s), `TestMergeClientsStopsWithTheContext`, `TestMergeClientsDeliverGroups`, `TestMergeClientsNamesEachConnectionOnce`. |
| 12 | **Open, for the owner.** It needs changes to `.github/workflows/mirror.yml`, which this change does not make: pin `actions/checkout`, `docker/login-action` and `sigstore/cosign-installer` by commit SHA; run the job only on `main` (`if: github.ref == 'refs/heads/main'`, or an environment only `main` may use); and before `release.yml` takes BuildKit and QEMU from the mirror, pin those two in `images.txt` by digest. Info: it does not block the release. |

## Verification of the fixes (v0.9.0-rc.3): the third check

An independent check of [#256](https://github.com/Warewave-Technology/olympos/pull/256) (78ad19f), which fixes
findings 10 and 11 of the previous appendix and was to ship as v0.9.0-rc.3. The reviewer did not write the fix. It
was done on 2026-12-17. No `v0.9.0-rc.3` tag was pushed; the next tag is v0.9.0-rc.4. Each verdict rests on the
code and on measurements, not on the Resolution text.

**Method.**

- The reviewer read the diff of 78ad19f in full, and the code it relies on: `nats/read.go`, `nats/bounded.go`,
  `collector.go`, `schedule.RunLeader`, `diagnose.go`, `alerts.go`, `read_api.go`, the server's security headers and
  the Queues pages in `web/src`.
- `go test -count=1 ./internal/queues/... ./internal/agent/... ./internal/gateway/...` passed, also with `-tags dev`
  (which CI uses, and without which `TestHostileSnapshotIntoPostgres` and `TestReadAPI` do not run) and with `-race`.
  The Postgres tests ran against the local dev database with `OLYMPOS_REQUIRE_DB=1`, so none was skipped.
- The reviewer's throwaway tests ran in a `git archive` copy of 78ad19f: the server-wide budget, in the provider,
  and concurrent page reads, through Postgres. Heap figures are peaks of `HeapAlloc` at `GOGC=10`, as in the
  project's tests; a server at the default `GOGC=100` with no `GOMEMLIMIT` can grow to about twice what is live.
- Nothing ran in the lab, in a Kubernetes cluster, in Docker or in a browser. No product code was changed and
  nothing was committed.

### Findings

| # | Verdict | Evidence |
|---|---|---|
| 10 | **Partly** | **The collection side holds.** `merge` measures each element as the JSON it will be stored as before appending it (`snapBudget.take`), and `fit` measures the snapshot again before it is stored. Details lists keep at most 8 KiB of text; client refs are capped at 32 per reader and 10,000 in all, each connection once; strings from `clean` cost at most twice their size as JSON. The snapshot counts against the server's 256 MiB until it is stored. Measured with `-tags dev`:<br>• the fan-out case (a): 10,000 client names, a 9 MiB snapshot, collection +37 MiB;<br>• the escaped case (b): collection +141 MiB, a 21 MiB row;<br>• at the 32 MiB bound: +127 MiB; at the ceilings: +175 MiB.<br>**Turning off HTML escaping is safe.** Every Queues route answers JSON, the global headers add `nosniff` and a CSP with `script-src 'self'`, no Queues route serves HTML, `web/src` has no `dangerouslySetInnerHTML`, `innerHTML` or `insertAdjacentHTML`, and Slack text still escapes `&<>`.<br>**What does not hold: the read side.** A cluster's pages still decode the whole row for each request, and nothing bounds how many run at once. At the bound one `/subjects` costs +160 MiB, `/streams` up to +118 MiB and the other pages +63 to +70 MiB; 16 `/streams` at once cost +1,102 MiB. See new finding 13. |
| 11 | **Verified** | `mergeClients` is linear. `mergeStreams` indexes the kept push consumers by account, deliver subject and group; a connection matches at most 64 subscriptions, with at most 2 lookups each, and once per key; a reader with 32 clients leaves the index; the context is checked every 256 connections. Measured: 20,000 consumers × 10,000 connections × 64 subscriptions in 29 ms; finding 11's end-to-end case in 0.16 s (was 31.5 s). The `-race` build relaxes only the two time bounds, not the heap bounds. |

### New findings

| # | Severity | Finding | Recommendation |
|---|---|---|---|
| 13 | High | **Concurrent Queues page reads exhaust the server's memory.** Each request to a cluster's pages decodes that cluster's whole snapshot, up to 32 MiB (`read_api.go` `loadRows`, `one`), and each overview request decodes every cluster's row in turn. Nothing limits how many such reads run at once; the database pool (16) limits them only while the row is scanned. **Measured** at the bound (a 31 MiB row of 1,896 streams): one `/subjects` +160 MiB; 16 parallel `GET /streams` **+1,102 MiB of live heap in 0.48 s**. **Who:** any principal with `read` on the cluster, a viewer included, on a snapshot made large by finding 1's attacker or by a big honest NATS cluster. **Impact:** the chart's memory limit is 1 GiB, with no `GOMEMLIMIT`, so one viewer's burst of requests gets a replica OOM-killed, and that replica serves the whole product, not only Queues. | Bound the read side as the collection side is bounded:<br>• a process-wide budget, or a semaphore of 2 to 4 full-snapshot loads, with 503 and `Retry-After` when it is spent;<br>• decode only what each page needs, as the overview already does;<br>• consider `GOMEMLIMIT` in the chart (about 80 % of the limit).<br>Add a test of parallel reads at the bound with a heap ceiling. |
| 14 | Medium | **One tenant's hostile workloads can starve every other cluster's collection, and the cut resolves those clusters' alerts** (`queues.Held`, `budget.spent`, `diagnose.go` `unjudged`). The server's 256 MiB is first come, first served, and a hostile pod can hold its share for most of the 90 s by stalling each read. **Measured:** three hostile collections stalled in `/jsz` held 255 MiB; a benign cluster of 3,000 streams collected meanwhile kept 0 streams and 0 consumers. `unjudged` judged that healthy cluster's missing objects anyway, so their findings went inactive: the alerts sent *Resolved* and opened again at the next full collection. **Who:** anyone who can annotate three workloads in any connected cluster. **Impact:** the monitoring and alerts of other clusters on that server go blind or flap; nothing crashes. Not introduced by #256: the shared budget came with #253. | Give each running collection a guaranteed share (for example 256 MiB / `MaxCollections`). In a snapshot cut for any reason, keep the findings of objects that are missing. Correct the residual risk. |
| 15 | Info | **`Held` is not released when the context ends between `Collect` and the release** (`collector.go` `collect` returns on `ctx.Err()` before `defer s.Held.Release()`). Up to 32 MiB of the server's counter would leak for the life of the process. Today the context ends only at shutdown, so this has no effect yet. | Register the release as soon as `Collect` returns a snapshot. |

**Docs against code.** The bounds table in `configuration.md`, *Partly collected* in `queues.md` and the model's
Queues bullets match the code. Three statements do not: *the bounds cut the hostile cluster's own snapshot first*
(false for the server budget, finding 14); *a page … grows the heap by about 70 MiB* (finding 13); and the residual
risk *a few hundred MiB* does not say that the chart runs without `GOMEMLIMIT` at `GOGC=100`.

### Verdict

Finding 11 is fixed. Finding 10 is fixed on the collection side: the snapshot, the row and their encoding are
bounded end to end as claimed, and turning off HTML escaping is safe. The read side is open: 16 parallel page loads
by one viewer use more than the server's 1 GiB (new finding 13, High).

**v0.9.0 should not go final from 78ad19f, even after a clean lab test.** Finding 13 must be fixed first, and finding
14 should be fixed in the same change, or accepted in writing with the model corrected. Both touch `internal/queues`,
so the release rule requires another release candidate, and its lab test should add parallel page reads. Finding 15
is Info.

### Resolution of findings 10 to 15 (v0.9.0-rc.4)

The fixes of findings 13 to 15 were written by Claude Code, not by the reviewer, in
[#261](https://github.com/Warewave-Technology/olympos/pull/261) (28168ad), and ship in v0.9.0-rc.4. Finding 12 was
fixed in a separate pull request.

| # | Resolution |
|---|---|
| 10 | **Completed** with finding 13's fix below: reading the stored snapshot is bounded too. |
| 12 | **Fixed** in [#260](https://github.com/Warewave-Technology/olympos/pull/260) (a709c89), which ships in v0.9.0-rc.4. `mirror.yml` writes the mirror from `main` only (`if: github.ref == 'refs/heads/main'`), and pins its three actions by commit SHA; `release.yml` pins BuildKit and QEMU by digest, and `deploy/mirror/images.txt` keeps those digests as pinned entries. The later checks were about Queues and did not check it again. |
| 13 | **Fixed** in rc.4, **completed** in rc.6 and rc.7 (findings 17, 18 and 24 below). At most 3 requests read stored snapshots at once on a server (`MaxSnapshotReads`, `read_bound.go`). A request waits at most 5 s for a slot, then gets 503 with `Retry-After`; the web UI tries again after it and says *Olympos is busy reading other large NATS snapshots* meanwhile. A slot is held until the answer is written, at most 30 s. Each page reads only what it shows: PostgreSQL sends only the parts of the snapshot it needs, the server decodes only the fields it shows, from the driver's buffer, and long lists are written one item at a time; the alerts pages read no snapshot. The server chart sets `GOMEMLIMIT` to 80 % of the memory limit (`goMemLimitPercent`, `goMemLimit`). In the fix's tests at the bound, 16 page loads at once grew the heap by 737 to 1,430 MiB before and by 1 to 217 MiB after. |
| 14 | **Fixed.** Each collection under way may always hold 16 MiB of the server's 256 MiB, whatever the others hold (`ShareHeldBytes`, `snapshot_bound.go`); beyond that, collections share a 128 MiB pool, first come, first served. In this check's case the three stalled collections hold at most 176 MiB, and the honest cluster of 3,000 streams keeps all of them. A stream or consumer missing from a snapshot that left something out keeps its findings, so a cut resolves no alert (scoped by what was cut in rc.6, finding 16). |
| 15 | **Fixed.** The collector defers the release of what a snapshot holds as soon as `Collect` returns it, before any early return. |

**The rc.4 lab test, and v0.9.0-rc.5.** The lab test of rc.4 (2026-12-17) passed its 9 planned tests, but found four
defects in Queues. Claude Code fixed them in [#262](https://github.com/Warewave-Technology/olympos/pull/262)
(9ed92b3), which ships in v0.9.0-rc.5. The rc.5 lab test ran the four cases again, with a sanity test and three
regressions: 8 of 8 passed.

| # | Severity | Defect and fix |
|---|---|---|
| D1 | Medium/High | A server's `/jsz` for one account over the agent's 8 MiB cap, even read one account at a time, left that server's streams and consumers out of the snapshot without marking it cut, so their alerts resolved while nothing had changed in NATS. **Fixed:** a read that a server which answers could not deliver cuts the snapshot; *Partly collected* names the server, the account and why; the findings of what is missing are kept. The same for `/connz` and `/accountz`, and a server whose `/routez` was not read no longer counts as having no routes. |
| D2 | Medium | A gap in a consumer's samples, while its server did not answer, resolved its lag alert although pending was still rising; it opened again minutes later. **Fixed:** a window the samples do not cover keeps the finding, for lag and for redelivery. |
| D3 | Low | A new stream reports first sequence 0, so its first message counted as one dropped, and other counts were one too high. **Fixed:** `dropped1h` ignores samples with first sequence 0. |
| D4 | Low | A server that did not answer showed its last message rate, and the cluster's rate added it. **Fixed:** such a server shows no rate, and the cluster's rate leaves it out. |

## Verification of the fixes (v0.9.0-rc.4 and rc.5): the fourth check

An independent check of #261 (28168ad, findings 13 to 15) and #262 (9ed92b3, lab defects D1 to D4). Both are in
`v0.9.0-rc.5` (63c405b). The reviewer did not write the fixes. It was done on 2026-12-18. The verdicts rest on the
code at that tag and on tests and measurements run against it; commit messages, the CHANGELOG and the Resolution
text were not used as evidence.

**Method.**

- The reviewer read both diffs and, in full, `read_bound.go`, `snapshot_bound.go`, `read_api.go`, `api.go`,
  `lookup_api.go`, `history.go`, `collector.go`, `diagnose.go` and `alerts.go`; the provider's `read.go`,
  `collect.go`, `bounded.go` and `lookup.go`; the web client's retry and busy message; the chart's templates and
  values; and the Queues sections of the model, `configuration.md` and `queues.md`.
- In a `git archive` copy of 63c405b, with `OLYMPOS_REQUIRE_DB=1` and the local dev PostgreSQL:
  `go test -count=1 ./internal/queues/... ./internal/agent/... ./internal/gateway/...` and
  `go test -race -count=1 ./internal/queues/...`, each with and without `-tags dev`, passed. `npm test` passed
  (60 files, 583 tests).
- Throwaway tests covered the carry of a cut snapshot, a sample gap, a down server's rate, the fair share, D1's edge
  cases, the pages' heap growth, the overview's time, stalled clients and `dropped1h`. Heap growth used the
  project's `heapPeak` at `GOGC=10`, on rows filled to the 32 MiB bound in three ways: 18,800 pull consumers with
  filter subjects; 10,000 connections × 32 subscriptions; and 30,000 connections × 32 short subscriptions, with
  `queues.maxConnections` raised to 30,000 (the ceiling is 50,000).
- `helm template` ran with temporary Helm homes, and a small Go program checked which `GOMEMLIMIT` values the
  runtime reads.
- No Kubernetes cluster, real NATS server or browser was used. HTTP/2 and ingress buffering were not tested.

### Findings

| # | Verdict | Evidence |
|---|---|---|
| 13 | **Partly** | **What holds.** At most 3 reads run at once; a slot goes to waiters in order, is released on every path, and a waiter gives up when its client cancels. The 30 s write deadline works through the real middleware chain: three stalled `GET /consumers` freed their slots within 40 s. Each page's PostgreSQL query selects the keys its handler decodes. The chart sets `GOMEMLIMIT=819MiB` for `1Gi`.<br>**What does not hold.** The documented cost, about 85 MiB a request and 250 MiB for three, was measured on a row of streams only, so the project's *Consumers +1 MiB* and *Connections +1 MiB* measured nothing. Measured, alone / 3 at once:<br>• `/consumers`: +110 / +264 MiB;<br>• `/subjects` at the default limits: +205 / +432 MiB;<br>• `/subjects` with 30,000 connections: +471 / **+1,073 MiB**;<br>• the subject lookup: +75 to +100 MiB.<br>See new findings 17 and 18. |
| 14 | **Verified**, with the documented residual | `Held.Take` keeps each collection's 16 MiB share outside the 128 MiB pool: seven collections that take all they can hold 240 MiB, and the eighth still gets exactly 16 MiB; the counters return to 0. The pool is still first come, first served, so a large honest cluster can be cut while hostile collections hold it; its findings are kept, and the model says so. |
| 15 | **Verified** | `collector.go` defers `s.Held.Release()` as soon as `Collect` returns a snapshot, before the early returns. The dev tests' `ServerHeld() == 0` checks pass. |
| D1 | **Partly** | A failed `/jsz` (whole or per account), `/connz` or `/accountz` on a server that answers adds a line to `Truncated`, and the server's row says *not all read*; several servers cut at once each add their own line. **Left:** accounts the agent refuses in `acc=` are left out with no cut (new finding 19), and the cut keeps the findings of things it did not cut (new finding 16). |
| D2 | **Verified** | `lag` and `redelivery` keep the previous finding when their window is not covered, unless the consumer was created after it. After a 20-minute gap the finding and its first-seen time are kept; a counter reset resolves the redelivery finding, as it should. |
| D3 | **Verified** | `dropped1h` ignores `first_seq = 0`: a new stream gives 0, and 100 → 150 → 200 gives 100. A stream deleted and created again within the hour still gives a false count (new finding 22). |
| D4 | **Verified** | A server whose newest sample says it does not answer shows no rate, and the overview sums only the rows' rates. With the agent offline the last rate still shows (new finding 23). |

### New findings

| # | Severity | Finding | Recommendation |
|---|---|---|---|
| 16 | Medium | **Any cut keeps the findings of every missing stream and consumer, so on a cluster cut at every collection the alerts of deleted objects never resolve.** `unjudged` treats `len(s.Truncated) > 0` as *anything may be missing* (`diagnose.go`). More than `maxConnections` connections, an account with more than 5,120 connections on one pod, or a `/connz` that keeps failing cut every collection. On such a cluster a deleted consumer's `consumer_lag` or a deleted stream's `stream_limit` keeps firing for good, and *Partly collected* shows permanently. Checked with a cut of connections only. | Scope the carry by what was cut: a cut of connections carries no stream or consumer finding, and a cut of one account's `/jsz` only that account's objects. Add a test with a permanent cut of connections and a deleted consumer. |
| 17 | High | **The subjects and consumers pages still cost far more than the documented bound, and three subjects pages can exceed the chart's 1 GiB.** `listSubjects` decodes every connection's subscriptions and builds one row per distinct subscription; `listConsumers` decodes every reader with its details. Measured on rows within the 32 MiB bound, alone / 3 at once: `/subjects` at the default limits +205 / +432 MiB, with `queues.maxConnections: 30000` +471 / +1,073 MiB; `/consumers` +110 / +264 MiB. With the 256 MiB that collections may hold, the default case passes the 819 MiB `GOMEMLIMIT`, and the raised case gets the pod OOM-killed. **Who:** any viewer of such a cluster; the row can come from an honest large cluster or a hostile NATS pod. | Bound what each page builds, not only how many run: aggregate the subjects while streaming the connections and page them; page the consumers on the server; or weight the slots by the row's size. Measure with rows full of consumers and of connections, and correct the tables in `configuration.md` and the model. |
| 18 | Medium | **One viewer can hold all three read slots indefinitely through the subject lookup.** The lookup takes its second slot without the pages' 30 s write deadline, and the HTTP server sets no `WriteTimeout`. Three lookups whose answers the client never reads keep every slot for as long as the connections stay open, and every Queues page on that server answers 503 for everyone. Checked: another viewer got 503 after 3 s and still after 43 s. The rate limit, 10 lookups a minute, does not help: 3 are enough. | Release the slot before writing the answer, or set the same write deadline. Add a server `WriteTimeout` as a backstop. |
| 19 | Low | **Accounts the agent cannot ask about are left out without a cut** (D1's edge). When a server's whole `/jsz` is over the 8 MiB cap and `/accountz` lists names the agent refuses in `acc=` (a space, a letter outside ASCII, which NATS allows), no read per account is made and nothing counts as failed. Their streams, consumers and connections vanish, and their alerts resolve. | Add a cut line naming the accounts that cannot be asked about. |
| 20 | Low | **The overview's time grows with the number of monitored workloads, inside one slot.** About 0.13 s per workload at the 32 MiB bound (10 workloads: 1.29 s). Annotation is self-service and the agent reports up to 500 workloads per cluster; about 230 workloads at the bound would pass the 30 s deadline (an estimate from the measured slope). | Compute the overview's summary when the snapshot is stored, and read only that. |
| 21 | Low | **`goMemLimit` is passed to `GOMEMLIMIT` unchecked.** Kubernetes-style values (`800Mi`, `1Gi`, `800M`) make the server crash-loop on `malformed GOMEMLIMIT`; a bare `800` means 800 bytes; `goMemLimitPercent` above 100 is accepted. | Check the value against Go's units or `off` in the template, and fail otherwise. Clamp the percentage to 1–100. |
| 22 | Low | **`dropped1h` counts the old stream's sequences when a stream is deleted and created again within the hour.** 1,000,000 → 1,000,500 → 1 → 3 gives 1,000,499 dropped, shown on the streams page and in the `stream_limit` finding's detail. | Sum the positive rises between consecutive samples. |
| 23 | Info | **With the agent offline, a cluster still shows its last message rate.** No new sample arrives, and the newest, up to an hour old, says the server is up. | Show no rate when the collection state is `agent_offline`, or when the newest sample is older than about two intervals. |

### Verdict

D2, D3, D4, 14 and 15 are fixed. D1 is fixed for failed reads, but its cut applies to the whole snapshot, so with
finding 16 a cluster cut at every collection never resolves the alerts of deleted streams and consumers. Finding 13
is fixed only in part: concurrency is bounded, but one subjects or consumers page still costs 110 to 470 MiB at the
bound (17, High), and the subject lookup can hold every slot (18).

**v0.9.0 should not be released from rc.5.** Fix 17 and correct the docs, fix 18 and fix 16. Findings 19 to 23 can
follow in a patch release.

### Resolution of findings 16 to 23 (v0.9.0-rc.6)

The fixes were written by Claude Code, not by the reviewer, in
[#266](https://github.com/Warewave-Technology/olympos/pull/266) (6fd5504), and ship in v0.9.0-rc.6. Findings 20 and 23
are deferred.

| # | Resolution |
|---|---|
| 13 | **Completed** with findings 17 and 18 below, and with finding 24 in rc.7. |
| 16 | **Fixed.** Each cut says what it may have left out (`Snapshot.Cuts`, `limits.go`): streams and their consumers, consumers, or connections only; in every account or in some. A missing stream or consumer keeps its findings only when a cut covers its account and kind, so a cut of connections no longer keeps the alerts of deleted streams and consumers. |
| 17 | **Fixed.** The subjects page is filtered, sorted and paged on the server (`subjects.go`): each subscription that passes the filters is kept as 12 bytes and its key in a chunked arena, and only the page's rows are built. The consumers page decodes one consumer at a time, without its filter subjects; the connections page, a series and the subject lookup decode one element at a time and keep only what they show. Measured by the fix's tests on rows full of streams, consumers or connections at the bound: at most +81 MiB a request and +219 MiB for three at once (the subjects page was +474 and +1,466 MiB on 36,000 connections). `configuration.md` and the model give each page's figures. |
| 18 | **Fixed.** The lookup takes both of its slots with `holdSlot`, which sets the 30 s write deadline when it takes a slot. |
| 19 | **Fixed.** Account names the agent does not ask about cut the snapshot, scoped to those accounts, and the note says they cannot be asked about. |
| 20 | **Open,** [#264](https://github.com/Warewave-Technology/olympos/issues/264) (milestone *Later*). |
| 21 | **Fixed.** The chart fails the install unless `goMemLimit` is in Go's units or `off`, and holds `goMemLimitPercent` to 1–100. |
| 22 | **Fixed.** `dropped1h` sums the rises of the first sequence from one sample to the next, so a stream created again is not counted against the old one. |
| 23 | **Open,** [#265](https://github.com/Warewave-Technology/olympos/issues/265) (milestone *Later*). |

## Verification of the fixes (v0.9.0-rc.6): the fifth check

An independent check of #266 (6fd5504), in `v0.9.0-rc.6` (525ab86), for findings 16 to 19, 21 and 22. Findings 20 and
23 were deferred and are not judged. The reviewer did not write the fixes. It was done on 2026-12-18. The verdicts
rest on the code at 525ab86 and on tests and measurements run against it; commit messages, PR text, the CHANGELOG and
the Resolution text were not used as evidence.

**Method.**

- The reviewer read the diff 63c405b..525ab86 and, in full, `subjects.go` (new), `read_bound.go`, `read_api.go`,
  `lookup_api.go`, `history.go`, `limits.go`, `diagnose.go` and `snapshot_bound.go`; the provider's `read.go`,
  `collect.go` and `bounded.go`; `httpx.IntQuery`; the chart's helpers and values; the subjects tab of the web UI;
  and the Queues parts of the model, `configuration.md` and `queues.md`.
- In a `git archive` copy of 525ab86, with `OLYMPOS_REQUIRE_DB=1`, the same Go test runs as the fourth check passed,
  each with and without `-tags dev` and `-race`; none timed out. `npm test` passed (60 files, 584 tests).
- Throwaway tests covered what each kind of cut keeps; the subjects aggregation, and its sort time for 1,440,000
  rows; the accounts cut and refused account names, through `Provider.Collect` and `Diagnose`; the pages' heap
  growth at the bound; a big stream's page; paging overflow; stalled lookups; `dropped1h`. Heap growth used
  `heapPeak` at `GOGC=10`, on fresh database connections after a GC, each page alone, 3 at once and 16 at once, on
  rows within the 32 MiB bound: 95,000 small consumers; 18,800 consumers with 1.4 KB of filter subjects each; and
  connection rows from 10,000 × 32 subscriptions of 78 bytes to a new worst case of 43,000 minimal connections × 32
  subscriptions of 4 characters (1,376,000 rows).
- `helm template` ran with temporary Helm homes, and a small Go program checked which `GOMEMLIMIT` values the runtime
  reads.
- No Kubernetes cluster, real NATS server or browser was used.

### Findings

| # | Verdict | Evidence |
|---|---|---|
| 16 | **Partly** | **What holds.** Each cut says what it may have left out (`Cut`, `limits.go:116-185`), and `unjudged` keeps a missing object's findings only when a cut covers its account and kind (`diagnose.go:269-293`). Of 10 cuts checked: a cut of connections or of consumer clients resolves a deleted consumer's lag finding and a deleted stream's limit finding; a cut of consumers keeps the consumer's only; a cut of streams keeps both; a `/jsz` cut of one account keeps that account's findings and resolves another's.<br>**What does not hold.** `budget.notes` writes *accounts: N listed, M read* with `Note`, which cuts everything (`bounded.go:443-445`). That line is on every collection of a cluster with more accounts than `queues.maxAccounts`, even when every server's whole `/jsz` was read. See new finding 25. |
| 17 | **Verified** for the subjects and consumers pages | **Subjects:** each connection is decoded on its own; a subscription that passes the filters costs 12 bytes and its key in an arena of 1 MiB chunks; only the page's rows are built. **Consumers:** decoded one at a time, without filter subjects, and written as each is built. Measured, alone / 3 / 16 at once:<br>• `/subjects`: from +68 / +201 / +235 MiB (10,000 × 32 × 78 B) to +88 / +222 / +254 MiB (the new worst row); it was +471 / +1,073 MiB;<br>• `/consumers`: at most +73 / +219 / +221 MiB;<br>• the other pages: at most +75 / +190 MiB.<br>256 MiB of collections plus 222 MiB and the collector's lag is about 510 MiB, under the 819 MiB `GOMEMLIMIT`. Aggregating and sorting 1,440,000 rows takes 0.3 to 0.6 s. The worst row is 9 % over the documented 81 MiB, within the tests' 112 MiB. A stream's page is not bounded the same way (new finding 24). |
| 18 | **Verified** | The lookup takes both of its slots with `holdSlot` (`lookup_api.go:117`, `:196`), which sets the 30 s write deadline when it takes a slot. The fourth check's scenario again: after 3 s every slot was taken and another viewer got 503; after 40 s, with the stalled connections still open, the slots were free and it got 200. |
| 19 | **Verified**, with edges left | A refused name cuts the streams, and the connections, of that account only. With `Sales Team` or `Müşteri` refused, a deleted stream's and consumer's findings in that account are kept. **Edges:** the cut names the accounts as `/accountz` gives them, at most 100; the streams carry `clean(name, 255)`. They differ for a trailing space, a control character, a name over 255 bytes, and any refused name after the 100th (new finding 26). |
| 21 | **Verified** | `goMemLimit` must be in Go's units or `off`: `800Mi`, `1Gi`, `800M`, `800` and `1e9` fail the install. `goMemLimitPercent` is held to 1–100. Small edges are left (new finding 28). |
| 22 | **Verified** | `dropped1h` sums `greatest(first_seq - lag(first_seq), 0)` per destination. 1,000,000 → 1,000,500 → 1 → 3 gives 502 (was 1,000,499). A purge still counts as dropped, as before. The query takes 0.42 to 0.45 s on 5,000 streams × 120 samples (0.23 s before), which is acceptable. |

### New findings

| # | Severity | Finding | Recommendation |
|---|---|---|---|
| 24 | Medium | **A stream's page is not bounded like the others.** `getStream` keeps every consumer of the stream whole, with its details and filter subjects, and writes the answer in one piece (`read_api.go:644`). The project's tests spread consumers over 2,000 streams and miss it. With every consumer on one stream, within 32 MiB: 92,000 small consumers +184 MiB alone and +399 MiB for three; 18,300 with filter subjects +164 / +378 MiB. The docs say at most about 81 / 220 MiB *whatever the row*; the project's test bound is 112 / 288 MiB. **Who:** any viewer with `read`; NATS has no limit of consumers per stream. **Impact:** with the collections and the process's baseline, about 650 to 720 MiB: under the 819 MiB `GOMEMLIMIT`, so the pod is not killed, but the headroom the docs claim is gone. | Decode the stream's consumers one at a time into compact storage, share their repeated strings and write them one at a time, or page them. Add the row to the tests, and correct the docs. |
| 25 | Medium | **On a cluster with more accounts than `queues.maxAccounts`, every collection is still a cut of everything,** so finding 16 stays for those clusters. The *accounts: N listed, M read* line cuts everything and is written on every collection, even when every server's whole `/jsz` was read and only the connections of the accounts past the limit are unread. Checked on the 2.11 golden cluster (4 accounts) with `maxAccounts: 3`: a deleted stream's and consumer's findings are kept. The ceiling is 1,000, so a larger cluster has no workaround. | Cut only connections when every `/jsz` was read; otherwise cut the streams of the accounts not read. |
| 26 | Low | **A cut for refused account names does not cover every account it left out.** The cut names accounts as `/accountz` gives them, at most 100; the snapshot names them with `clean(name, 255)`; the two are compared exactly. A trailing space, a control character, a 300-byte name, and the 101st of 102 refused names each resolved their deleted objects' findings. | Scope the cut by the cleaned name; past 100 names, cut every account. |
| 27 | Low | **A page number whose offset overflows `int` panics the subjects and connections pages.** `(page-1)*perPage` wraps negative (`subjects.go:419`, `read_api.go:994`): `page=9223372036854775807&per_page=100` panics, and chi's `Recoverer` answers 500 and logs a stack trace each time. The slot is freed and nothing leaks, but any viewer can fill the log. | Hold `page` to a range (for example 1 to 1,000,000) and answer 422 otherwise. |
| 28 | Info | **Edges of the chart's `goMemLimit` check.** Tiny values (`0B`, `1B`, `512KiB`, or a percentage giving 10MiB) pass and keep the garbage collector running; `99999999999999999999MiB` passes and makes the server crash-loop; `--set goMemLimitPercent=80.9` now sets no limit (rc.5 set `828MiB`). | Require at least about 64MiB and a bounded number of digits; read the percentage as a number, then round it down. |
| 29 | Info | **Small points on the subjects page.** A connection subscribed twice to one subject counts twice; a stream on `_INBOX.` subjects is hidden with the reply inboxes; an unknown `sort` in the URL gets 422 instead of the default sort. | Count distinct connections per row; apply the inbox rule to subscriptions only; map an unknown sort to `subject` in the web UI. |

### Verdict

Findings 17, 18, 21 and 22 are fixed, and 19 for the names in its scenario, with edges left (26). Finding 16 is
fixed in part: the cut of the accounts limit still cuts everything, on every collection (25). A stream's page costs
about twice the bound the docs state *whatever the row* (24).

**rc.6 should not become v0.9.0 as it is, even after its lab test passes.** Fix 24, or at least correct the bound and
test the row, and fix 25, which has no workaround above 1,000 accounts. Findings 26 to 29 can follow in a patch
release.

**The rc.6 lab test** (2026-12-18) passed 8 of its 9 planned tests. The one that failed expected the dropped count of
a stream created again to cover only the new stream; it also counts the old stream's real drops, as finding 22's fix
and its test specify. It found a new defect, **P1** (Medium/High): with a NATS cluster of 9,000 connections, 1,206
streams and 2,405 consumers, whose snapshot (6.3 MB of `data`, 7.3 MB of `clients`) was within every bound, the
bundled PostgreSQL, at the chart's default limit of 1 GiB, was OOM-killed four times in 22 minutes. Each pooled
backend parsed the snapshot's `jsonb` on every write and kept 100 to 142 MiB after. Collections failed, and the
server was not ready for 20 to 60 s after each kill. The server itself stayed within its memory.

### Resolution of findings 24 to 29 and P1 (v0.9.0-rc.7)

The fixes were written by Claude Code, not by the reviewer, in
[#269](https://github.com/Warewave-Technology/olympos/pull/269) (6f381bd), and ship in v0.9.0-rc.7. Finding 29 is
deferred.

| # | Resolution |
|---|---|
| 16 | **Completed** with finding 25 below. |
| 24 | **Fixed.** `getStream` decodes the stream's consumers one at a time into chunked storage, shares their repeated strings (`sharer`) and writes the list one consumer at a time (`writeWith`). A stream that holds all the consumers costs +76 MiB for one request and +218 MiB for three (was +183 / +419 MiB in the fix's tests). Both of this check's rows were added to `TestPagesOfConsumersAtTheBound`. |
| 25 | **Fixed.** The accounts past `queues.maxAccounts` cut only their connections (`budget.notes`, `bounded.go`). They cut streams and consumers, of those accounts only, where a server read `/jsz` one account at a time (`unreadJSZ`), and of every account when there are too many to name. |
| 26 | **Fixed.** Refused names are kept as the streams carry them, `clean(n, maxName)` (`read.go`), and past 100 such names the cut covers every account (`leftOutOf`). |
| 27 | **Fixed.** `pageQuery` holds `page` to 1–1,000,000 and `per_page` to 10, 25, 50 or 100, and answers 422 otherwise, on both pages. |
| 28 | **Fixed.** The chart refuses a `goMemLimit` under `64MiB` or over `1024TiB`, and a `goMemLimitPercent` that is not a number or gives less than `64MiB`; `--set goMemLimitPercent=80.9` gives `828MiB` again. |
| 29 | **Open,** [#268](https://github.com/Warewave-Technology/olympos/issues/268) (milestone *Later*). |
| P1 | **Fixed.** Migration 00051 stores the snapshot as `json`, one column per part (`cluster`, `nodes`, `destinations`, `readers`, `slow_clients`, and `clients`), which PostgreSQL checks without building a tree; a page reads only the columns it needs. One snapshot is encoded and written at a time per server (`snapshotWrites`, `store.go`), and a connection that wrote or read a snapshot of 1 MiB or more is closed after (`doneWith`), so its backend gives its memory back. Measured on the chart's PostgreSQL 16.11: a backend writes a snapshot at the bound in at most 131 MiB and reads it in at most 67 MiB (the lab's in 47 and 24 MiB), and keeps 0 to 4 MiB after (it kept up to 804 MiB). `configuration.md` says what the database holds. |

## Verification of the fixes (v0.9.0-rc.7): the sixth check

An independent check of #269 (6f381bd), in `v0.9.0-rc.7` (f11c00b), for findings 24 to 28 and the rc.6 lab test's
defect P1. Findings 20, 23 and 29 are deferred and not judged. The reviewer did not write the fixes. It was done on
2026-12-18. The verdicts rest on the code at f11c00b and on tests and measurements run against it; commit messages,
PR text, the CHANGELOG and code comments were not used as evidence.

**Method.**

- The reviewer read the diff 525ab86..f11c00b and, in full, `store.go`, `snapshot_bound.go`, `read_bound.go`,
  `read_api.go`, `subjects.go`, `lookup_api.go`, `history.go` and `collector.go`; the provider's `read.go` and
  `bounded.go`; migration `00051_queue_snapshot_parts.sql`; the chart's helpers and values; the Queues and database
  parts of the model, `configuration.md` and `queues.md`; `ci.yml`; and the two tests that failed in CI, with the
  code they test.
- In a `git archive` copy of f11c00b, with `OLYMPOS_REQUIRE_DB=1` and the local dev PostgreSQL:
  `go test -count=1 ./internal/queues/... ./internal/store/... ./internal/agent/... ./internal/gateway/...` and
  `go test -race -count=1 ./internal/queues/...`, each with and without `-tags dev`, passed. Two runs with the dev
  tag were disturbed by the machine's load (local ports used up by a parallel test, and one timing test in
  `gateway`, which #269 does not touch); run again, they passed. `npm test` passed (584 tests) in three of four
  runs; the first had one failure that was not captured, and #269 changes no web file.
- PostgreSQL's memory was measured in throwaway containers of the chart's own image (`postgres:16.11-bookworm`), one
  without a limit and one with 1 GiB, as the chart sets: each backend's `RssAnon` and `VmHWM`, and the container's
  anonymous memory and `oom_kill` events, every 5 ms. The same harness ran on rc.6 for comparison. The containers
  were removed after.
- Throwaway tests: one write and the page reads of a snapshot; a 90 s soak of 8 writers and 3 page readers; the
  collector's own `Tick` over 32 clusters; findings 24 to 27; migration 00051 on data that rc.6 wrote, up and down.
  The server's heap was measured with `heapPeak`, as before.
- `helm template` ran with temporary Helm homes, and a small Go program checked which `GOMEMLIMIT` values the runtime
  reads. The logs of CI's Go test jobs on `main` and pull request branches from 2026-12-16 to 2026-12-18 were read.
- No Kubernetes cluster, real NATS server or browser was used.

### Findings

| # | Verdict | Evidence |
|---|---|---|
| 24 | **Partly** | **What holds.** `getStream` decodes the stream's consumers one at a time (`each[streamReader]`) into chunked storage, shares their repeated strings and writes them one at a time. The fifth check's rows, alone / 3 / 16 at once:<br>• 92,000 small consumers on one stream: +67 / +199 / +203 MiB (rc.6: +184 / +399 / +383);<br>• 18,300 consumers with filter subjects: +75 / +226 / +220 MiB (rc.6: +164 / +378 / +391);<br>• 100,000 minimal consumers, the ceiling of `queues.maxConsumers`: +68 / +206 / +205 MiB.<br>These match the documented *A stream +76 / +218 MiB*.<br>**What does not hold.** A row of consumers that each carry 17 empty or one-character filter subjects costs +111 to +115 MiB alone and +339 to +342 MiB for three (new finding 30). The new rows of `TestPagesOfConsumersAtTheBound` skip under `-race`, which CI uses for these tests (new finding 33). |
| 25 | **Verified** | The accounts line cuts only connections; it cuts the streams of the accounts past the limit only when a server read `/jsz` one account at a time (`unreadJSZ`, `read.go:313`), and of every account when there are too many to name. The fifth check's scenario (4 accounts, `maxAccounts: 3`, every `/jsz` read): the deleted stream's and consumer's findings now resolve. With 1,002 accounts and one server's whole `/jsz` over the cap, the cut covers every account and keeps them, as it must. |
| 26 | **Verified** | Refused names are kept as `clean(n, maxName)` (`read.go:373`), and past the note's 100 names `leftOutOf` cuts every account. All seven of the fifth check's cases now keep the deleted stream's and consumer's findings; four of them resolved in rc.6. A refused name that cleans to a valid account's name also keeps that account's findings, which errs on the safe side. |
| 27 | **Verified** | `pageQuery` (`read_api.go:1080`) holds `page` to 1–1,000,000 and `per_page` to 10, 25, 50 or 100. The fifth check's three panicking URLs now get 422, with no panic and no slot left taken; `page=1000000` gets 200 with an empty page. `page=abc`, which used to fall back to page 1, now gets 422. |
| 28 | **Verified** | `helm template` refuses `0B`, `1B`, `512KiB` and `63MiB`, values over `1024TiB` or of 17 digits or more, and Kubernetes units; it accepts `64MiB` to `1024TiB` and `off`. `--set goMemLimitPercent=80.9` gives `828MiB`. Two inexact edges are in new finding 34. |
| P1 | **Verified**, with the residuals 31 to 33 | **Storage.** Migration 00051 stores one `json` column per part, and each page selects only its columns; no read path parses `jsonb`: a search of `internal/` finds no `jsonb` cast, function or operator on these columns outside tests. Writes go one at a time, and a connection that moved 1 MiB or more is closed after; no connection is closed inside a transaction, and none leaks.<br>**Per backend**, at the bound, on the chart's image, rc.6 → rc.7:<br>• 36,000 connections: writing 991 → 131 MiB, kept after 804 → 3 MiB;<br>• 95,000 consumers: writing 500 → 131 MiB, reading 630 → 67 MiB; three `/consumers` at once 1,788 → 205 MiB of the container's memory;<br>• the lab's cluster: writing 143 → 47 MiB, kept after 117 → 3 MiB.<br>**Under load in a 1 GiB container** (8 writers and 3 page readers for 90 s): rc.6, with the lab's snapshots, had 202 OOM kills; rc.7 had none, with the lab's snapshots or at the bound (peak 108 to 329 MiB of anonymous memory).<br>**Migration** of data rc.6 wrote: up took 7.6 s for 1 GB of `jsonb` text and carried every part over exactly; down was OOM-killed in a 1 GiB container (new finding 32).<br>**Many clusters**, with limits at their ceilings: the one-at-a-time write starves the clusters visited last (new finding 31). |

**The docs' new figures.** The database figures in `configuration.md`, the model and `values.yaml` (131, 67 and 0 to
4 MiB per backend; 991 and 804 MiB under rc.6) hold, and so does *one write and three reads at once, within 1 GiB*.
The page bound *at most about 80 MiB … whatever the row* does not (finding 30). The chart's message that the runtime
cannot read a `goMemLimit` past `1024TiB` is inexact; it reads up to about 8 EiB (finding 34).

**CI.** Two Go tests failed in the first attempt of rc.7's CI run and passed when it ran again:
`TestClientRunnerPanicFailsOnlyTheRun` (`internal/probe`) and `TestHeartbeatKeepsRunning` (`internal/restore`). #269
did not cause them: its database tests do not run in that job, because they skip under `-race`. The probe test has a
race of its own (the run's slot is freed after the result is sent; a 5 ms delay there makes it fail every time), and
the restore test's 240 ms lease is tight (it failed once in 40 runs under `-race` here). The job's duration is within
its spread since rc.4.

### New findings

| # | Severity | Finding | Recommendation |
|---|---|---|---|
| 30 | Low | **A stream's page can still cost about 40 to 50 % more than the documented bound.** `streamReader` keeps each consumer's filter subjects as a `[]string` (`read_api.go:741`). The collector keeps up to 17 per consumer, and an empty or one-character subject costs 3 to 4 bytes of JSON but a 16-byte string header. A row within 32 MiB of 88,000 to 92,000 minimal consumers on one stream, each with 17 such subjects: +111 to +115 MiB alone, +339 to +342 MiB for three. The docs say about 80 / 230 MiB; the tests allow 112 / 288 MiB. **Who:** any viewer with `read`, on a cluster with such a stream: a hostile NATS pod or an unusual configuration, with `queues.maxConsumers` raised. **Impact:** 256 + 342 MiB stays under the 819 MiB `GOMEMLIMIT`; the pod is not killed. | Keep the filter subjects in an arena or as one joined string per consumer, or page the stream's consumers. Add the row to the tests, or document about 115 / 345 MiB. |
| 31 | Low | **When the one-at-a-time writes take longer than the interval, the collector starves the clusters it visits last.** `WriteOutcome` holds the write slot for the snapshot and for every destination sample (`store.go:69-127`): about 1.2 s for 95,000 consumers. Collections that wait for it keep their collection slots, and `Tick` visits clusters in id order and skips the rest when no slot is free. 32 clusters of 95,000 consumers, limits at their ceilings, 240 s at a 30 s interval: 21 clusters stored 7 or 8 collections, 7 stored 1 to 3, and the last 4 none, with no error recorded, so their alerts neither fire nor resolve. At the default limits roughly 75 such clusters per server would be needed (an estimate, not measured). | Release the write slot once the snapshot row is written; start the most overdue clusters first; record a *late* state after about two missed intervals. |
| 32 | Low | **The down migration of 00051 is OOM-killed on the chart's 1 GiB PostgreSQL when snapshots are near the bound.** Down turns the parts back into `jsonb`, the parsing that caused P1, in one statement: on 53 rows written by rc.6, one backend peaked at 959 MiB, and in a 1 GiB container it was killed and PostgreSQL went through crash recovery. The server refuses downgrades, so this takes an operator running the migration tool by hand. Restoring a dump taken under rc.6 hits the same limit. | Let down empty `queue_snapshots` instead of converting it (the next collection writes it again), and say in the upgrade notes how to restore a dump taken before rc.7. |
| 33 | Low | **The regression tests for P1 and finding 24 never run in CI, and CI's PostgreSQL is not the chart's.** `TestDatabaseMemoryOfASnapshot` and the one-stream rows of `TestPagesOfConsumersAtTheBound` need the dev tag and skip under `-race`, and CI runs the dev tag only with `-race`. CI uses `postgres:16-alpine` (musl); the bounds are stated for the chart's glibc image. | Run these tests once without `-race` in CI, against the chart's image. |
| 34 | Info | **Small points.** Migration 00051 locks `queue_snapshots` for its whole run (7.6 s per GB of rc.6 `jsonb`), before the health endpoint listens; a row without a `cluster` key would fail it, and no release writes one; every page view of a snapshot of 1 MiB or more opens a new database connection; `goMemLimitPercent=1e400` sets no limit; the chart's `1024TiB` message is inexact. | None needed for the release. |

### Verdict

Findings 25 to 28 and P1 are fixed. Finding 24 is fixed for the rows the fifth check measured; one more row still
costs more than documented (30). New findings 30 to 33 are Low and 34 is Info; none of them threatens the server or
the database at the default limits. The two CI failures are timing flakes in tests that #269 does not touch.

**rc.7 is fit to become v0.9.0 once its lab test passes,** and that test should repeat P1. Findings 30, 31 and 32
should be fixed before or soon after the release; 33 and the two flaky tests can follow in a patch release.

### Resolution of findings 30 to 34 (v0.9.0)

No code changed after rc.7. **The rc.7 lab test** (2026-12-18) passed 15 of 15 tests. It repeated P1 with the same
9,000 connections and Queues pages open, also with a 31 MiB snapshot just under the bound: the bundled PostgreSQL was
never OOM-killed and peaked at 363 MiB (817 MiB and four OOM kills under rc.6), and the server peaked at 499 MiB with
no restart. Migration 00051 carried rc.6's snapshots over.

| # | Resolution |
|---|---|
| 24 | **Fixed** for the rows the fifth check measured; the row that still costs more is finding 30. |
| 30 | **Open,** [#271](https://github.com/Warewave-Technology/olympos/issues/271), planned for v0.9.1. |
| 31 | **Open,** [#272](https://github.com/Warewave-Technology/olympos/issues/272), planned for v0.9.1. |
| 32 | **Open,** [#273](https://github.com/Warewave-Technology/olympos/issues/273), planned for v0.9.1. Until then, empty `queue_snapshots` before running the down migration or restoring a dump taken under rc.1 to rc.6, or leave that table out of the restore; the next collection writes it again. |
| 33 | **Open,** [#274](https://github.com/Warewave-Technology/olympos/issues/274), planned for v0.9.1. |
| 34 | **Accepted.** No change is needed for the release. |
| CI | The two flaky tests: [#275](https://github.com/Warewave-Technology/olympos/issues/275). |

v0.9.0 ships with findings 30 to 33 open. That is acceptable because each needs limits raised near their ceilings
(30, 31), a manual downgrade or the restore of an rc.6 dump (32), or concerns CI only (33). At the default limits
the server and the bundled PostgreSQL stay within their memory, and the rc.7 lab test passed.

### Resolution of findings 30 to 33 (v0.9.1)

| # | Resolution |
|---|---|
| 30 | **Fixed** ([#271](https://github.com/Warewave-Technology/olympos/issues/271)). A stream's page keeps each consumer's filter subjects as the JSON they are stored as (`rawSubjects`, `read_api.go`), one allocation per consumer. The finding's row, 88,290 consumers with 17 one-character filter subjects on one stream, costs +75 MiB alone and +221 MiB for three (it cost +110 and +337 MiB measured the same way); `TestPagesOfConsumersAtTheBound` measures it. |
| 31 | **Fixed** ([#272](https://github.com/Warewave-Technology/olympos/issues/272)). `WriteOutcome` gives the write slot back once the snapshot row is written, before the destination samples. `Tick` starts the clusters that have been due longest first. A cluster whose collection has not started for two intervals and `CollectTimeout` shows *Unknown* with `collection_error` `late`, and the collector logs `queue collection: late` once when every slot is busy. `TestSnapshotWriteSlotFreedBeforeSamples`, `TestTickStartsTheLongestDueFirst` and `TestLateCollection` fail without the fix. |
| 32 | **Fixed** ([#273](https://github.com/Warewave-Technology/olympos/issues/273)). 00051 is released and cannot change, so the new migration 00052 empties `queue_snapshots` in its Down, before 00051's Down runs (`TestQueueSnapshotsEmptiedGoingDown`). Restoring a dump taken under rc.1 to rc.6 leaves the snapshots' rows out, as [Restoring Olympos](restore-olympos.md#2-restore-into-an-empty-database) shows. |
| 33 | **Fixed** ([#274](https://github.com/Warewave-Technology/olympos/issues/274)). `ci.yml` › `go-memory` runs `go test -tags dev -run 'AtTheBound\|DatabaseMemory' ./internal/queues/` without the race detector, on the chart's own PostgreSQL (`scripts/chart-postgres-image.sh`, through the CI image mirror), with `OLYMPOS_REQUIRE_CHART_PG=1`, under which `TestDatabaseMemoryOfASnapshot` fails rather than skips on another database or without a superuser. `go` waits for it. |

## Final state (v0.9.0)

v0.9.0 has rc.7's code (f11c00b); only documentation changed after it. The Verdict above, and the verdicts of the first appendices, describe the
release candidates they judged.

- **Fixed:** findings 1 to 19, 21, 22 and 24 to 28 (24 with the residual of finding 30), and the lab defects D1 to D4
  and P1. Finding 12 was fixed in #260, outside Queues.
- **Open, milestone *Later*:** 20 (#264), 23 (#265) and 29 (#268).
- **Open, planned for v0.9.1:** 30 (#271), 31 (#272), 32 (#273) and 33 (#274), and the two flaky CI tests (#275).
- **Accepted:** 34.
- **Lab:** the rc.7 lab test passed 15 of 15, with the bundled PostgreSQL at most 363 MiB and no OOM kill.

## Verification of the fixes (v0.9.1-rc.1): the seventh check

An independent reviewer who did not write the code checked v0.9.1-rc.1 (0ada609) on 2026-12-19: v0.9.0 plus #278
(findings 30 to 32 and the code part of 33) and #279 (the `go-memory` CI job). The verdicts rest on the code and on
tests and measurements run against it, on the chart's PostgreSQL (`postgres:16.11-bookworm`) with and without its
1 GiB limit, compared with v0.9.0 and v0.9.0-rc.6 under the same harness.

### Findings

| # | Verdict | Evidence |
|---|---|---|
| 30 | **Verified** | The finding's row costs a stream's page +74 MiB alone and +217 MiB for three (v0.9.0: +111 / +337). Of 13 row shapes within the bounds, the worst cost +75 / +226 MiB, within the documented 80 / 230 MiB. A fuzz test of the new check of the stored JSON (6.7 million inputs) found nothing. |
| 31 | **Verified** | 32 clusters of 95,000 consumers, interval 30 s, 240 s: every cluster stored 7 collections, the worst gap was 40 s; v0.9.0 stored none for its last clusters. *Late* and its log line work, with the gaps of 36. |
| 32 | **Verified** | Going down from 00052 to 00050 near the bound takes 0.3 s and at most 44 MiB; v0.9.0's path was OOM-killed after 3 s, one backend at 872 MiB. Every other table is unchanged by checksum. On a real rc.6 dump, the plain restore is OOM-killed in 1 s, the documented one restores in 1.4 s in 89 MiB, and the rc.1 server starts on it. |
| 33 | **Verified** | With `OLYMPOS_REQUIRE_CHART_PG=1` the database test fails on alpine and for a role that cannot read backend memory. The job ran without skips on the mirrored chart image in #279 and #280, and fails on v0.9.0's code. |

### New findings

| # | Severity | Finding | Recommendation |
|---|---|---|---|
| 35 | Info | **A stream's page is not byte for byte v0.9.0's.** `filter_subjects` moved from the 11th key of each consumer to the last; the values are the same. An array with a `null` element, which no release writes, now fails the page (500). | None needed; the key order is noted in the CHANGELOG. |
| 36 | Low | ***Late* is shown for a cluster whose collections take more than about 70 s.** The API counts from `last_attempt_at`, stored when a collection ends, so with collections of 85 s at the 30 s interval 45 of 249 looks at the overview showed *late* while a collection had started 61–66 s before. The real health is hidden then, and no log line points to the cause. | Count from the start of a running collection too. |
| 37 | Low | **The samples, now written outside the write slot, raise PostgreSQL's memory with many large clusters past what the docs stated.** Up to 8 collections write their samples at once. With 8 collections of 95,000 consumers at the bound and 3 page readers, the 1 GiB container's own memory peaked at 504–510 MiB (v0.9.0: 318–342), about 640 MiB with shared buffers where the docs said 550; 448 MiB under the real collector over 32 such clusters (v0.9.0: 242). No run was OOM-killed. | Correct the docs' figure, or bound concurrent sample writes. |
| 38 | Info | **Small points.** `go-memory` could still pass without measuring (a `-run` pattern that matches nothing, a sampler that reads nothing, `-race` added); the mirror image is pulled by tag; `chart-postgres-image.sh` takes the first `image:` under `postgresql:`; `check-migrations.sh` sorts `v0.9.0-rc.7` above `v0.9.0`; under a lasting overload `queue collection: late` is logged once per cluster per cycle. | None needed for the release. |

### Verdict

Findings 30 to 33 are fixed. New findings 36 and 37 are Low and 35 and 38 are Info; none threatens the server or the
database at the default limits. **rc.1 is fit to become v0.9.1 once its lab test passes,** and that test should
check that no healthy cluster shows *late* while the collector is loaded and watch PostgreSQL's memory with Queues
pages open.

### Resolution of findings 35 to 38 (v0.9.1)

No code changed after rc.1. **The rc.1 lab test** (2026-12-19) passed 13 of 13 tests. Three NATS clusters, one of
9,000 connections with a 32 MiB snapshot and one with 5,000 consumers of 17 filter subjects on one stream, were
collected every 30 s for 24 minutes with Queues pages open: no cluster was late, the bundled PostgreSQL was never
OOM-killed and held at most 178 MiB of its own memory (rc.7: 216 MiB), and the server peaked at 608 MiB with no
restart. A late cluster, provoked with NATS pods that accept and never answer, showed *Unknown* and `late` in the API
and the web UI. The down migration from 00052 to 00050 ran on a copy of the lab's database in the chart's PostgreSQL
in 35 ms.

| # | Resolution |
|---|---|
| 35 | **Accepted.** The CHANGELOG notes the key order. |
| 36 | **Open,** [#281](https://github.com/Warewave-Technology/olympos/issues/281). |
| 37 | **Open,** [#282](https://github.com/Warewave-Technology/olympos/issues/282). The figure in [Configuration](configuration.md) now counts up to 8 sample writes at once; the [security model](security-model.md)'s figure (about 330 MiB, the snapshots alone) is corrected with the fix, since that file changes only with a release candidate. |
| 38 | **Open** for the CI job and the scripts, [#283](https://github.com/Warewave-Technology/olympos/issues/283); the log volume is part of [#281](https://github.com/Warewave-Technology/olympos/issues/281). |

The lab test also found that one NATS workload that does not answer makes every NATS cluster of its Kubernetes
cluster late, since they share its monitor tunnels ([#285](https://github.com/Warewave-Technology/olympos/issues/285);
[Queues](queues.md) now names it), and that the web UI does not show a consumer's filter subjects
([#284](https://github.com/Warewave-Technology/olympos/issues/284)).

## Final state (v0.9.1)

v0.9.1 has rc.1's code (0ada609); only documentation changed after it.

- **Fixed in v0.9.1:** findings 30 to 33.
- **Open, milestone *Later*:** 20 (#264), 23 (#265) and 29 (#268).
- **Open, for a later patch release:** 36 (#281), 37 (#282) and 38 (#283), and the flaky CI tests (#275).
- **Accepted:** 34 and 35.
- **Lab:** the rc.1 lab test passed 13 of 13, with the bundled PostgreSQL at most 178 MiB of its own memory and no
  OOM kill.

## Verification of the fixes (v0.9.2-rc.1): the eighth check

An independent reviewer who did not write the code checked v0.9.2-rc.1 (218223b) on 2026-12-19. That is v0.9.1
(c3d207f) plus:
- #290: #282 and #283, findings 37 and 38;
- #289: #281 and #285, finding 36 and the log line of finding 38;
- #291: #284;
- #295: a gitleaks entry.

#284 and #285 come from the v0.9.1-rc.1 lab test. The verdicts rest on the code and on tests and measurements run
against it, compared with v0.9.1 under the same harness:
- the collector's own loop over the test gateway, with its limit of 2 monitor tunnels per Kubernetes cluster, and
  the real monitor timeouts;
- the chart's PostgreSQL (`postgres:16.11-bookworm`), with and without its 1 GiB limit;
- the web tests.

No Kubernetes cluster was used: the lab test ran at the same time.

### Findings

| # | Verdict | Evidence |
|---|---|---|
| #281 (36) | **Verified**, with new finding 39 | Three clusters whose collections take 85 s at a 30 s interval, the overview read every 3 s. On v0.9.1, 76 of 414 looks were *late* while a collection ran; on rc.1, none. *Late* still fires for a collection that hangs, a server that crashes mid-collection, a collector that stops, a restored dump without the new column and a new cluster. Migration 00053 goes down and up again and leaves every other table unchanged by checksum. The `behind` log line: 3 lines in 4 minutes with 64 clusters at the bound (v0.9.1-rc.1: 178 `late` lines). |
| #282 (37) | **Verified** | 8 writers at the bound and 3 page readers, in the 1 GiB container. PostgreSQL's own memory peaked at 355–362 MiB (v0.9.1: 506–509), and at 169 MiB without readers (313). The docs' figures hold. The new test fails on v0.9.1's code. The writes are slower, but under the real collector 32 clusters at the bound were each stored every 35 s at worst. The semaphore is always taken in the same order and given back on every return, so it cannot deadlock. |
| #283 (38) | **Verified**, with Info points | The six ways the job could pass without measuring now fail, either in `TestGoMemoryJobRunsTheMemoryTests` or in the memory tests themselves. The mirror image is pulled by digest. CI ran the 6 tests on the chart's image with none skipped. |
| #284 | **Verified** | The API gives `filter_subjects_total`. The panel and the table show hostile subjects as text, and the table's filter finds them. A stream's page stays within the documented 80 and 230 MiB. |
| #285 | **Partly** | Fixed for pods that never answer, once the server has learnt them: with 3 such workloads, a healthy workload's collections took 0.1–0.2 s, where they took up to 35.9 s on v0.9.1. Not fixed: pods that answer `/varz` and then stall, the first rounds after every start of the server, and a healthy pod that stalls once (finding 40). |

### New findings

| # | Severity | Finding | Recommendation |
|---|---|---|---|
| 39 | Low | ***Late* does not show when a cluster's collections start but none is stored.** The start of each collection is written before anything else, and *late* counts from it. So when every write of a collection fails, a cluster shows the health and numbers of its last stored collection, however old, with no note. With every write failing for 6 minutes, v0.9.1 showed *late* after 180 s and rc.1 showed *Healthy* throughout. Possible causes: a `statement_timeout` on an external database, or a backend that is OOM-killed at every collection. The server logs each failure. | Let a running collection delay *late* by at most one `CollectTimeout`, or store a failed attempt. |
| 40 | Low | **The stall lane covers one shape of #285, and can keep a recovered pod unread.** Only a pod's first read (`/varz`) decides whether it is stalled. Pods that answer it and then stall held a healthy workload's collections at 70–85 s, in v0.9.1 and rc.1 alike. The lane is kept in memory, so the first rounds after a restart are as slow as in v0.9.1. The lane serves the pod *attempted* longest ago, and an attempt left unread counts, so a healthy pod that stalled for 40 s beside 30 stalled pods stayed unread for up to 270 s, and its cluster stayed *Degraded* meanwhile. [Security model](security-model.md) says such pods "cannot keep the other NATS workloads … from being read"; that holds only for pods that never answer `/varz`, once they are learnt. It costs monitoring freshness, not data. | Serve the lane by the last read. Decide stalling on any read of a pod, not only the first. Correct the security model. |
| 41 | Info | **Small points.** Some visible edits of `ci.yml` still pass the CI test of the `go-memory` job. `chartPostgres` accepts any PostgreSQL 16 on glibc. The CI test's floor of 10 MiB is low. A consumer with both `filter_subject` and `filter_subjects` keeps 17 subjects. `clean` keeps format characters such as U+202E; this is not new, but filter subjects are now shown too. "(1 more not read)" could be plainer. A lookup can mark a healthy pod as stalled. | None needed for the release. |

### Verdict

#281 to #284 are fixed, and #285 is partly fixed. 39 and 40 are Low and 41 is Info. They affect how fresh the
monitoring is, not security, and none threatens the server, the database or the agent. **rc.1 is fit to become
v0.9.2 once its lab test passes.** That test should restart a NATS pod of a healthy workload while another
workload's pods do not answer, and check that it is read again.

### Resolution of findings 36 to 41 (v0.9.2)

No code changed after rc.1. **The rc.1 lab test** (2026-12-19) passed 14 of 15 tests. It upgraded the lab from
v0.9.1 with five NATS clusters, one of 9,000 connections with a 32 MiB snapshot and one with 5,000 consumers of 17
filter subjects, and collected them every 30 s with Queues pages open.
- **No cluster went *late*.** A cluster whose collections took 81 s was *late* in 8 of 48 looks on v0.9.1 and in
  0 of 187 on rc.1.
- **Memory.** The bundled PostgreSQL was never OOM-killed and held at most 212 MiB of its own memory, for one
  sample of three page reads at once. The server peaked at 532 MiB (v0.9.1-rc.1: 608 MiB).
- **Migration 00053** ran on v0.9.1's data and went down on a copy of the lab's database in 9 ms.
- **T285 failed as written.** When 28 stalled pods appeared, the healthy clusters of their Kubernetes cluster
  waited 90–105 s between collections for 3 minutes. After each server restart they waited 60–120 s. Then they
  were collected every 25–30 s.
- **Finding 40 was confirmed.** A NATS pod frozen for 40 s stayed unread for 3 collections after it answered
  again. Pods that stall after `/varz` held the healthy clusters' collections at 46–71 s.

| # | Resolution |
|---|---|
| 36 | **Fixed** in v0.9.2 ([#281](https://github.com/Warewave-Technology/olympos/issues/281)). |
| 37 | **Fixed** in v0.9.2 ([#282](https://github.com/Warewave-Technology/olympos/issues/282)). |
| 38 | **Fixed** in v0.9.2: the CI job and the scripts ([#283](https://github.com/Warewave-Technology/olympos/issues/283)), and the log volume ([#281](https://github.com/Warewave-Technology/olympos/issues/281)). |
| 39 | **Open,** [#303](https://github.com/Warewave-Technology/olympos/issues/303). [Queues](queues.md) names it. |
| 40 | **Open,** [#304](https://github.com/Warewave-Technology/olympos/issues/304), with the lab test's measurements. [Queues](queues.md) says what the lane does not cover. The [security model](security-model.md)'s claim is corrected with the fix, since that file changes only with a release candidate. |
| 41 | **Accepted.** |

## Final state (v0.9.2)

v0.9.2 has rc.1's code (218223b); only documentation changed after it.

- **Fixed in v0.9.2:** findings 36 to 38, and #284. #285 is fixed for pods that never answer, once the server has
  learnt them; what is left is #304.
- **Open, milestone *Later*:** 20 (#264), 23 (#265) and 29 (#268).
- **Open, for a later patch release:** 39 (#303) and 40 (#304), and the flaky CI tests (#275).
- **Accepted:** 34, 35 and 41.
- **Lab:** the rc.1 lab test passed 14 of 15; T285 failed on finding 40's first-minutes delay, and no cluster went
  *late*.
