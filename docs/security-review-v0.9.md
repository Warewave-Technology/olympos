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
