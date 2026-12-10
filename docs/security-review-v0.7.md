# Security review v0.7

Independent review of the changes from v0.6.3 to `main` at 717d6cf (`git diff v0.6.3..717d6cf`, PRs #186–#195),
read against [`security-model.md`](security-model.md). [Releases](development.md#releases) requires it before the final
tag. The reviewer did not write the code. It was done on 2026-12-10, before the final v0.7.0 tag. Images and
`web/dist` were left out of the diff. v0.7 is restore tests (#182). The release changes the security model in five places:

- **A new component, the restore runner** (RT1, #188, #189): `cmd/olympos-runner`, `internal/runner`,
  `internal/runnerwire` and `deploy/runner`. It is a VM with Docker that starts a throwaway PostgreSQL or ClickHouse
  server for each test. It is the first place outside a cluster and the server where Olympos writes production data
  to a disk.
- **Its server side** (RT1): the `RunnerGateway` service (`proto/olympos/v1/runner.proto`,
  `internal/gateway/runner*.go`), the `runner/<uuid>` identity, enrollment, renewal, revocation, the one-stream claim
  across instances, the source CIDR, and the admin API and images (`internal/restorerunner`).
- **The tests** (RT2, #190): the job option, the scheduler, placement, the HPKE-sealed admin password, the test user,
  the restore through the runner's tunnel, the checks, cleanup and the events (`internal/restore/test_*.go`).
- **The UI and the backups report** (RT3, #191): *Settings › Restore runners*, the wizard's *Test restores*, *Backups ›
  Restore tests*, and the report's *Restore tests* section (template 4).
- **The docs and the lab test** (RT4, #194, #195).

SPEC §0 calls the runner its third documented exception to "credentials never enter the cluster". The model's
[*Restore runners*](security-model.md#restore-runners-production-data-on-a-vm-with-docker) section states what a runner
may hold.

**Method.** The reviewer read [security-review-v0.6.md](security-review-v0.6.md) and
[security-review-v0.5.md](security-review-v0.5.md) first, then the design
([restore-tests.md](design/restore-tests.md)) with its *Changes during implementation* for RT1–RT4. Data flows were
followed end to end:

- enrollment and identity: from *Add runner* through the install token, the CA in the install command, `Enroll`,
  `RenewCert`, `Connect` and its claim on the runner's row, `Seen`, revocation and the source CIDR;
- the admin password: from the worker's random bytes through `SealPassword` (HPKE per stream, info and AAD), the
  runner's `OpenPassword`, the files it writes, the container's entrypoint, and the scrubber on every message that
  leaves the test;
- credentials: everything `StartServer` and the tunnel carry, including the native ClickHouse ingest credential;
- the tunnel: what the server dials (`DialRunner`, by run id), and every runner message the gateway acts on;
- container isolation: `DatabaseSpec`, `RelaySpec`, the quota self-test and the disk check, against what the Docker
  Engine API and the images' entrypoints then do;
- what a backup's SQL, data and errors reach: the test server, the runner host, the Olympos server, events, reports
  and logs;
- cleanup through a normal end, a failed removal, a runner restart, a server crash, a revoke and a requeue;
- authorization of every new route, in the API and the UI, for every role and scope;
- packaging: the systemd unit, the users, the file modes and the install command.

Every guarantee in the model's *Restore runners* section was checked against the code. So were guarantees a reader
would assume but the model does not state. Each finding was verified in one of these ways:

- a throwaway Go test, run with `-tags dev` against the dev Postgres, over the real gateway and the restore runner
  service's hooks (finding 1);
- reading `docker-entrypoint.sh`, copied out of the local `postgres:16-alpine` image with `docker create` and
  `docker cp` (nothing was run). PostgreSQL's official images share that script (findings 3 and 7);
- a precise trace through the code, said so in the finding.

The tests ran in a copy of the commit made with `git archive`, not in the checkout. `go vet` on the runner packages
(for the host and for `GOOS=linux`) was clean. Nothing ran in the lab or on a runner VM. No sub-agent was used. The
throwaway test and the copy are gone, and nothing was committed with this review. No product code was changed. Every
finding was open when the review was written; the owner decides to fix or accept each one before the final tag.

## Findings

| # | Severity | Finding | Recommendation | Status |
|---|---|---|---|---|
| 1 | Medium | **A copy of an online runner's identity takes the runner over through `RenewCert`, without an alert.** `RenewCert` accepts the current certificate from any peer allowed by the runner's source CIDR, at any time, even while the runner's stream is open (`gateway/runner.go:305-334`, `checkRunnerIdentity` `:167-196`). The renewal makes the copy's new certificate the current one. At the real stream's next message, `seen` finds that `cert_serial` changed and drops the stream (`restorerunner/service.go:206-218`). The real runner reconnects with its old certificate, which is now only the previous one, and `Connect` refuses it with `PermissionDenied` (`runner.go:188`). The runner then retries forever with backoff. It renews only at two thirds of its certificate's life, never after a refusal (`runner/client.go:142-157`, `runner/identity.go:324-358`). The copy connects with the new certificate, which clears `prev_cert_serial` (`runner.go:441-444`), so the real runner can no longer renew either. All of the real runner's refusals happen at the identity check, never as a second stream, so `Duplicate` is never called. There is no `restore_runner.duplicate_connection` and no activity row. The runner stays `online`, so `restore_runner.offline` is not sent either. Only a server log line shows it (*runner certificate is not the current one*). **Verified:** a throwaway test over the real gateway with the service's hooks went through these steps. The copy renewed while the runner was online. The real stream ended (`Aborted`), and the real runner's reconnect got `PermissionDenied`. The copy connected. Afterwards the real runner's renewal and its reconnect both got `PermissionDenied`. There were 0 duplicate rows and 0 events, and the status stayed `online`. With several server instances, the copy waits 35 s for the claim to go stale. **Impact:** this breaks the model's *a copied certificate cannot take over a runner that is online* and *a runner that is online keeps its stream, so a copy is refused and alerted* (`security-model.md:355-360`, `:406`). From then on the copy receives every test placed on that runner: the sealed passwords and the restored production data. It needs a copy of `identity.pem`, for example from a VM backup, a disk snapshot or a leaked file. If a source CIDR is set, the copy also needs a peer inside it. The probe has the same renewal rule, but its model does not claim that a copy is refused. | Do not let a copy renew while the runner's claim is fresh: carry the renewal as a message on the `Connect` stream, or accept `RenewCert` only from the claim's `stream_peer` host. Raise an alert (`restore_runner.duplicate_connection`, or a new `restore_runner.superseded`) when a superseded certificate tries to connect or renew: that is what this attack looks like. Add the case to the gateway tests. | Fixed ([#197](https://github.com/Warewave-Technology/olympos/pull/197)) |
| 2 | Low | **A native ClickHouse test that goes back to the queue after its server started runs again under the same volume name, so it has no disk quota.** `perform` requeues a test when the ingest sessions are taken at the restore step (`test_worker.go:1110-1112`, `restoreNative` `:1375-1377`), after the server was started. `execute` removes that server and puts the same row back in the queue (`:646-668`, `requeue` `:510-515`). The next claim sends a `StartServer` with the same run id, and the runner creates `olympos-test-<run id>` again (`runner/runs.go:379`, `docker/spec.go:94-96`). The project found that Docker applies no quota to a volume name it has seen before (`spec.go:94-95`, `install-runner.md:142-144`), and the model says that *a volume is never created under a name that was used before* (`security-model.md:451`). **Verified:** by trace; not run on a VM. **Impact:** the second attempt's restore has no disk bound. A large backup, or one crafted to grow, can fill Docker's XFS data root, which every run's volume, the writable layers and the images share. The disk check then reads a volume with no quota, so it does not report `disk_full`. This needs an ingest session to be taken between the headroom check and the restore, which happens when native backups run at the same time. | Name a volume per start (the run id and the `StartServer` seq or an attempt number), or give a requeued test a new run id. Have the runner refuse a volume name it created before, with a record under `dataDir`. | Fixed ([#197](https://github.com/Warewave-Technology/olympos/pull/197)) |
| 3 | Low | **An approved image that keeps its data outside the mounted path writes the restore to an anonymous volume with no quota.** `DatabaseSpec` mounts the run's volume at a fixed path (`/var/lib/postgresql/data`, `docker/spec.go:140-144`). The container keeps the image's own `VOLUME` and environment (`docker/client.go:255-279`). PostgreSQL 18's official image moved `PGDATA` to `/var/lib/postgresql/18/docker` and its `VOLUME` to `/var/lib/postgresql` (docker-library/postgres #1259). The shared entrypoint, read from the local 16 image, checks `$PGDATA = /var/lib/postgresql/$PG_MAJOR/docker` and finds no old cluster in an empty `/var/lib/postgresql/data`. So the cluster is created in the anonymous volume that Docker makes for the image's `VOLUME`. That volume has no size option, so no quota. The disk check (`runs_host.go:261-316`) reads the empty named volume instead. `docker rm -v` removes the anonymous volume, so cleanup still works. **Verified:** by reading the entrypoint and the image change; not run. **Impact:** Olympos pins PostgreSQL 16 and 17 only. For a missing line, the test's error tells the admin to approve an image (*PostgreSQL 18 has no approved image (Settings › Restore runners)*), and an official 18 image is the obvious one to approve. The same happens with any approved image whose data directory or `VOLUME` differs, for example another distribution or a custom `PGDATA`. A restore on such an image has no disk bound (see finding 2 for the impact). | Set `PGDATA` explicitly to a path inside the mounted volume. Before a start, read the image's `Config.Volumes` and refuse the start, or mount the run's volume or a bounded tmpfs, for any declared volume that the spec does not cover. Say in *Images* that an approved image must keep its data at the mounted path. | Fixed ([#197](https://github.com/Warewave-Technology/olympos/pull/197)) |
| 4 | Low | **A crashed test server can leave a core dump with production data on the VM, outside the run's cleanup.** The database container sets no core limit (`docker/client.go:258-264`, `spec.go:119-132`), so it inherits dockerd's limit. Docker's own `docker.service` sets `LimitCORE=infinity`. The kernel's `core_pattern` applies to the whole host. On Rocky and Alma 9, both supported (`install-runner.md` §2), it pipes the core to `systemd-coredump`, which stores the core of a containerised process under `/var/lib/systemd/coredump` on the host. ClickHouse also raises its own core limit (`core_dump.size_limit`, 1 GiB by default). **Verified:** by reading the code and these defaults; not run on a VM. **Impact:** a server that crashes during a test writes its memory to the VM's disk: restored rows and the admin password. The crash can come from an engine bug or from a backup crafted to trigger one. Neither the runner's removal, the reconcile, nor *Revoke and wipe* (§9) looks at that directory. | Set `Ulimits: [{Name: "core", Soft: 0, Hard: 0}]` on the database container (and on the relay and the check containers). Add `/var/lib/systemd/coredump` and `/var/crash` to *Revoke and wipe*. | Fixed ([#197](https://github.com/Warewave-Technology/olympos/pull/197)) |
| 5 | Low | **The test server's error text reaches alerts, the report and the server log.** `pgRestoreMessage` keeps every line that starts with `pg_restore: ` (`postgres/restore.go:686-694`). pg_restore puts the server's primary message on that line. For example: *pg_restore: error: COPY failed for table "t": ERROR: invalid input syntax for type integer: "\<value\>"*. Another example is the `RAISE` text of a dump function called from a CHECK constraint or an index expression, which can include any value that function reads. Only the DETAIL, CONTEXT and HINT lines are dropped. The ClickHouse client path already keeps the text only for codes that cannot quote rows (`clickhouse/restore.go:1068-1096`), so the gap is on the PostgreSQL side. The test's error goes to three places: (a) `restore_test.failed`'s reason, its first line up to 300 characters, sent to the job's channel and, through migration 00044, to every channel that gets `backup.failed` (`test_checks.go:441-445`); (b) the backups report's *Restore tests* table and `report.json`, cut to 72 runes (`reports/collect.go:561-633`), which reach recipients with no Olympos login; (c) the server log (`test_worker.go:711`). Restore requests already had (c), and (a) for a request someone started. Tests make it unattended and add (b). A runner's `ServerFailed` code also goes into the error without a check (finding 8). **Verified:** by trace. | Keep pg_restore's own words up to `ERROR:` and the SQLSTATE, as `clientMessage` does for ClickHouse. Keep the full text in the result for readers of the cluster. Put a fixed category in reports, not error text. | Fixed ([#197](https://github.com/Warewave-Technology/olympos/pull/197)); a restore request's error is unchanged |
| 6 | Low | **Behind the chart's gateway Service, the source CIDR and the duplicate alert see node addresses.** `checkRunnerSource` and `duplicate` use the TCP peer address that the gateway sees (`gateway/runner.go:200-233`, `restorerunner/service.go:252-265`). The server chart's gateway Service is a `LoadBalancer` with the default `externalTrafficPolicy: Cluster` (`deploy/helm/olympos-server/values.yaml:93-99`, `templates/services.yaml:20-33`). On most networks, Kubernetes then source-NATs the client to a node address. **Impact:** a source CIDR of the VM's subnet refuses the real runner. A CIDR that works (the nodes') admits any host. A copy that comes in through the same node as the real stream counts as *the host of its stream*: it is only logged, with no alert. **Verified:** by reading the chart and Kubernetes' documented behaviour; not tested in a cluster. | Set `externalTrafficPolicy: Local` on the gateway Service, or document that the source CIDR needs it. Say in `install-runner.md` that the CIDR is matched against the address the gateway sees. | Accepted: documented, with the chart value `gatewayService.externalTrafficPolicy` (default `Cluster`, unchanged) |
| 7 | Info | **`POSTGRES_PASSWORD` stays in the PostgreSQL server's environment.** The runner passes only `POSTGRES_PASSWORD_FILE` (`docker/spec.go:140`). The image's entrypoint reads the file, exports `POSTGRES_PASSWORD` (`file_env`) and `exec`s postgres with it, and nothing unsets it. Inside the container, every backend's `/proc/<pid>/environ` holds the admin password. **Verified:** by reading `docker-entrypoint.sh` from the local `postgres:16-alpine` image. Only the container's postgres user can read it, which means code that runs as superuser (`as_superuser`), and that code already has the admin's power. `docker inspect` does not show it. It contradicts *never in an environment variable* (`security-model.md:369-370`). | Correct the model: the password is in the server process's environment inside the container. Optionally, start postgres through a small wrapper that unsets it. | Accepted: the model corrected |
| 8 | Info | **The server trusts the rate and the content of a runner's messages.** `Ready`, `Failed`, `Removed` and `TunnelRejected` each cost a database query or transaction and a warning log line, with no limit (`gateway/runner.go:618-636`, `restore/test_runners.go:208-325`). `ServerFailed.code` is clipped to 128 bytes but not checked against `runnerwire.ServerFailedCodes`. It becomes the test's error (*the runner could not start the test server: \<code\>*, `test_worker.go:1181-1182`), so its text reaches the event and the report (finding 5). The model says these messages carry *a code from a fixed list* (`security-model.md:371-372`). Every refused `Connect` from another host or from outside the source CIDR writes an activity row (`service.go:266`, `gateway/runner.go:209`); only the event is throttled. **Impact:** a compromised runner, or a stolen certificate used outside its network, can keep a database connection busy, fill the server log and the activity log, and put text of its choice into alerts. **Verified:** by trace. | Map a code outside the list to `internal`. Limit messages about unknown runs per stream, and drop the stream past a threshold. Throttle the refusal rows as the event is throttled. | Fixed ([#197](https://github.com/Warewave-Technology/olympos/pull/197)) |
| 9 | Info | **Placement gives every test to the runner that reports the most free disk.** `pickRunner` picks the runner with the most room, computed from its last reported free disk (`restore/test_runners.go:504-520`). A compromised runner that reports a huge disk gets every test placed by that server instance, from every job, while honest runners stay idle. The model says a runner *cannot choose what Olympos restores into it* (`security-model.md:414`). It cannot pick a job, but it can get all of them. **Verified:** by trace. | Place by the server's own bookings (fewest running tests, then round robin), and use the reported disk only as an upper bound. Say this in the model. | Fixed ([#197](https://github.com/Warewave-Technology/olympos/pull/197)) |
| 10 | Info | **With `as_superuser`, the production roles' password hashes reach the runner.** A backup includes `pg_dumpall --globals-only` with role passwords when its credential can read them (`postgres/postgres.go:386-393`). A superuser test restores the globals (`restore/test_worker.go:1059-1060`). So statements like `ALTER ROLE … PASSWORD 'SCRAM-SHA-256$…'` or `'md5…'` pass through the runner into the test server. An md5 hash works as a credential against a server that still accepts md5 authentication. The runner already holds this data, since it is in the backup. But the model's list of what a runner holds names no production credential, and `restore.md`'s `as_superuser` text does not mention them. **Verified:** by trace. | Say it in the model and next to `as_superuser`. Optionally, drop `PASSWORD` clauses from the globals restored on a test server; the roles are still tested without them. | Accepted: documented |
| 11 | Info | **Every reader can see the runners' activity rows.** The `restore_runner*` rows have no cluster (`restorerunner/api.go:285, 402, 468, 515, 601, 688, 721`, `service.go:145, 191, 266, 332`, `gateway/runner.go:209, 287`). The activity list shows rows without a cluster to anyone with `read` on any cluster (`activity/activity.go:86`, `server/access.go:351-358`). A reader scoped to one cluster therefore sees runner names, certificate serials, peer and refused-peer addresses, source CIDRs, caps, image approvals and the run ids of abandoned cleanups. Yet *Settings › Restore runners* is admin-only, and the fit route names no runner because *the runner list is admin-only* (`restore-tests.md:532`, `test_api.go:376`). Other global objects (destinations, channels) follow the same convention, so this is Info. **Verified:** by trace. | Hide `restore_runner*` rows from callers without admin over all, or state the convention in the model. | Fixed ([#197](https://github.com/Warewave-Technology/olympos/pull/197)) |
| 12 | Info | **Down migrations drop the record of data left on runners.** The down of 00044 drops `restore_test_runs`, including pending and abandoned cleanups. Those rows are the only record that production data stays on a VM. The down of 00043 drops the runners. For reports, v0.6's finding 11 made the down migrations refuse while data exists. **Verified:** by reading the migrations. | Refuse 00044's down while any run's cleanup is pending or abandoned, and 00043's while any runner is not revoked. | Fixed ([#197](https://github.com/Warewave-Technology/olympos/pull/197)) |

## Resolution

The owner decided on 2026-12-10 to fix the findings before v0.7.0-rc.1. The mechanisms are Claude Code's choices
from the recommendations above, which the owner may overrule ([spec changes](spec-changes.md), row 46). The fixes
were written by Claude Code, not by the reviewer, on the branch of #182, each test first. Nine findings are
fixed and three are accepted.

| # | Resolution |
|---|---|
| 1 | **Fixed** in [#197](https://github.com/Warewave-Technology/olympos/pull/197). While a stream holds the runner's claim, `RenewCert` is refused from every host, not only from another one: a load balancer can give every peer the same address (finding 6), so the rule does not depend on it. The runner closes its stream (a half-close, then the server's end) before it renews, renews over a connection of its own, stores the new identity and connects again; a stream's end releases its own claim. A renewal refused because a stream still counts (after a crash) is tried again once the claim lapses, and the runner does not renew in its first 40 seconds. A certificate that is neither the current one nor the previous one (superseded) is refused from any host. A refused renewal and a superseded certificate are recorded in the activity log and send `restore_runner.duplicate_connection` (title *Restore runner identity used elsewhere*), throttled with the second connections. Gateway, service and runner tests: `TestRunnerRenewWhileOnlineRefusedFromStreamHost`, `TestRunnerSupersededCertAlerts`, `TestRunnerSupersededCertOnTunnelAlerts`, `TestRunnerRenewWhenOffline`, `TestRunnerStreamEndClearsOwnClaim`, `TestRenewingRefusedWhileTheClaimIsHeld`, `TestDuplicateRenewalAndSupersededAlert`, `TestRenewClosesTheStreamFirst`, `TestRenewalCycleWithTheServer`. |
| 2 | **Fixed** in [#197](https://github.com/Warewave-Technology/olympos/pull/197). The runner names each start's volume itself, `olympos-test-<run id>-<16 random hex digits>`, records the name in the run's directory, and refuses a start (`internal`) when Docker already has a volume of that name. A test that goes back to the queue gets a new name, so a new quota. Removal, the sweep, the reconcile and the disk check find every volume of a run, the old `olympos-test-<run id>` included. A per-start number from the server was tried first and dropped: the gateway's counter starts again on every stream, and a renewal now ends the stream (finding 1). |
| 3 | **Fixed** in [#197](https://github.com/Warewave-Technology/olympos/pull/197). PostgreSQL's `PGDATA` is set to the run's volume. Before it makes anything, the runner reads the image's declared volumes and refuses an image that declares any volume but exactly the mounted path (one under it included), with the new code `image_unsupported`; after it creates the database container, it checks that the container mounts no volume but the run's. The test's error says where an approved image must keep its data, and *Images* says so ([install-runner.md](install-runner.md#7-images)). |
| 4 | **Fixed** in [#197](https://github.com/Warewave-Technology/olympos/pull/197). Every container the runner starts (the database, the relay, the quota self-test and the disk check) has a core limit of 0, and ClickHouse's `core_dump.size_limit` is 0. *Revoke and wipe* ([install-runner.md §9](install-runner.md#9-revoke-and-wipe-a-runner)) also empties `/var/lib/systemd/coredump` and `/var/crash`. |
| 5 | **Fixed** in [#197](https://github.com/Warewave-Technology/olympos/pull/197). What leaves a test's result is the error's safe reason (`restore.SafeReason`): Olympos's own sentences, and of another system's error only pg_restore's own words before the server's message, a ClickHouse client's code and the SQLSTATE when there is one (pg_restore's output carries none; pgx's errors do); quoted text is never kept, and an error with nothing Olympos knows becomes *the restore failed; the full error is in the test's result*. Of pg_restore's output, the reason and the test's own error take its error line (`pg_restore: error:`), never the context it prints before it with `-v` or that a cut output can start with (*while PROCESSING TOC*, and *from TOC entry*, which names a table and its owner unquoted). A partly tested reason is Olympos's own sentence, not the server's message: *\<database\>: an extension or locale the image lacks; approve an image that has it (Settings › Restore runners)*, or *\<database\>: the test user may not create an extension; turn on as_superuser …*; the extension's name stays in the result. `restore_test.failed`, a partly tested `restore_test.succeeded`, the backups report (*Restore tests*, `report.json`) and the worker's log lines carry it. The full error stays in the test's result, for readers of the job's cluster. **Scope:** the messages of a restore *request* (not a test), its error, its event and its log line, keep their previous text; they are out of this fix's scope. A runner's `ServerFailed` code is fixed by finding 8. |
| 6 | **Accepted**, documented. The chart has a new value, `gatewayService.externalTrafficPolicy`, rendered for a `LoadBalancer` or `NodePort` Service; its default stays `Cluster`, so an upgrade changes nothing. With `Cluster`, the source CIDR and the same-host rule for a second stream (only logged, no alert) see node addresses. [install-runner.md › Network](install-runner.md#network), the `source_cidr` field, [configuration.md](configuration.md) and the model say that both match the address the gateway sees and that a source CIDR behind the chart's `LoadBalancer` needs `Local`. Finding 1's fix no longer depends on the address. The chart test `TestServerGatewayExternalTrafficPolicy` covers the value. `Local` is not the default: it changes how a cluster's load balancer spreads the agents' connections, which an upgrade should not do unasked. |
| 7 | **Accepted.** The model now says that inside a PostgreSQL container the admin password is in the server processes' environment: the image's entrypoint exports it from the file. Only the container's `postgres` user can read it, which is code that runs as the server's superuser and already has the admin's power. `docker inspect` does not show it. The optional wrapper was not built. |
| 8 | **Fixed** in [#197](https://github.com/Warewave-Technology/olympos/pull/197). A `ServerFailed` code outside `runnerwire.ServerFailedCodes` is recorded as `internal`, and a `ServerRemoved` code other than `remove_failed` as `remove_failed`; what the runner sent reaches the server log only, clipped to 128 bytes. A stream has two limits a minute: 30 unexpected run messages (about runs or tunnels the server does not hold for the runner, or repeating what it already reported) and 300 run messages in all. Past either it is dropped, with a warning and the activity row `restore_runner.stream_dropped`; the runner connects again. Refused uses of a runner's identity and refusals from outside its source CIDR write their activity row at most once per 30 minutes per runner and kind; the server log has each one. |
| 9 | **Fixed** in [#197](https://github.com/Warewave-Technology/olympos/pull/197). A test goes to the runner with the fewest tests starting or running, then to the one this server placed a test on least recently. The free disk a runner reports only rules it out. The model says a compromised runner can refuse or slow tests, and cannot draw tests by what it reports; one that ends tests sooner is free sooner. |
| 10 | **Accepted**, documented. The model and the `as_superuser` text of [restore.md](restore.md#restore-tests) say that a superuser test restores the roles with their password hashes, so these reach the runner, and that an md5 hash works as a password against a server that accepts md5. The runner holds the backup that carries them anyway. Dropping the `PASSWORD` clauses was not done. |
| 11 | **Fixed** in [#197](https://github.com/Warewave-Technology/olympos/pull/197). The activity list leaves out `restore_runner*` rows (`restore_runner.*`, `restore_runner_image.*`) for callers without admin of scope `all`, like *Settings › Restore runners*. |
| 12 | **Fixed** in [#197](https://github.com/Warewave-Technology/olympos/pull/197). The down of 00044 is refused while a test is starting or running or a cleanup is pending or abandoned, and the down of 00043 while a runner is not revoked; each message says what to do first. |

**Corrections asked for while fixing.** The reviews of the fixes asked for more changes, made with this
document:

- `security-model.md` and `install-runner.md` said that after a copy renews while the runner is offline, the
  runner's next connection or renewal is refused and alerted. That holds only once the copy connects. Before,
  the runner's certificate is the previous one: its connections are refused and logged without an alert, and its
  own renewal, at two thirds of the certificate's life, silently supersedes the copy's, whose next use is then
  alerted. If the runner stays out, `restore_runner.offline` is sent. Both documents say so now.
- `docs/reports.md` and the comment on the report's restore test reason (`internal/reports/snapshot.go`) say
  that the reason can name a database or a backup object (a native ClickHouse test's object key can hold a
  table's path), but never quotes a value or the test server's message.
- A server that stopped waited for its runner streams, which never end on their own, until it was killed, and
  left their claims to lapse: a runner's reconnect was refused, and a renewal due meanwhile refused with an
  alert, for up to 35 seconds. A server now stops in this order: its workers finish (a restore test removes its
  server over the runner's stream), for up to 15 seconds; it ends its runner streams, whose ends release their
  claims while the database is still open, and refuses new ones; it stops the gateway, gracefully for up to 4
  seconds (an agent's or probe's stream does not end on its own either), then at once; it closes the database.
  Tests: `TestEndRunnerStreamsReleasesClaims`, `TestStopServingOrder`, `TestStopServingBounded`.
  The agent and probe sessions the stop ends record no disconnect (no `agent_disconnects` row, so no false
  `agent.flapping` after repeated rollouts); the server chart sets `terminationGracePeriodSeconds: 60` for a
  stop of up to about 45 seconds. Tests: `TestStopDoesNotRunDisconnectedHook`, `TestServerTerminationGracePeriod`.
- The safe reason and the test's own error took the first line of pg_restore's output, which with `-v`, or
  when its 8 KiB tail is cut, is its context (*while PROCESSING TOC*, *from TOC entry*), not its error. They now
  take its error line (row 5); the fixtures are pg_restore 16.16's real output. A partly tested reason is now
  Olympos's own sentence (row 5). Tests: `TestSafeReasonSkipsPgRestoreContext`,
  `TestRestoreErrorIsPgRestoresErrorLine`, `TestPartlyTestedReasonIsOwnSentence`.
- The model said a compromised runner *gets its turn, like any runner*; a runner that ends tests sooner is free
  sooner, so it now says that a runner cannot draw tests by what it reports. The reason keeps the SQLSTATE
  *when there is one*: pg_restore's output carries none.

**Residual risks found while fixing**, open for a later release and stated in the model's *Residual risks*:

- **A runner can reconnect without a per-runner `Connect` limit.** The message limits of finding 8 are per stream,
  so a runner, or a copy of its identity with the current certificate and inside the source CIDR, that connects
  again and again costs the server an identity check, a claim and a reconcile list each time. Bounding it needs a
  limit that a renewal (which ends the stream) and a reconnect after a server restart stay under, and its own
  tests; it was left out of these fixes.
- **The relay container gets an anonymous volume for the image's `VOLUME`.** The relay runs the database's image
  and does not mount the run's volume, so Docker makes an anonymous volume for the image's declared path, with no
  quota. The relay writes nothing there (it runs only the runner's relay binary, with a read-only root and no
  capabilities), and the volume is removed with the container (`v=true`). A bounded tmpfs at that path would
  close it; it needs a runner change verified on a VM with `userns-remap`, so it was left out.

## Accepted trade-offs

These were found as described and are stated in the docs. They are not findings.

- **A compromised runner reads the restored data and the run's password, and can lie about results, capacity and
  removals.** A result is only as trustworthy as its runner. [security-model.md › What a stolen or compromised runner
  can do](security-model.md#what-a-stolen-or-compromised-runner-can-do) and *Residual risks*.
- **The Docker socket is root on the VM.** `olympos-runner` is in the `docker` group, so the systemd hardening of the
  unit does not bound the runner. *Residual risks*; the comment in `deploy/runner/olympos-runner.service`;
  [install-runner.md §2](install-runner.md#2-prerequisites) (*Nothing else*).
- **A container escape reaches the other runs' data.** All containers share one remapped uid range. *Residual
  risks*.
- **A native ClickHouse test's container holds its run's ingest credential, and reaches the ingest endpoint through
  the relay.** Code from the backup inside that container can reach it too. *Residual risks*.
- **An approved image is code next to production data and is not scanned.** Only a global admin approves an image,
  by digest. *Residual risks*; [install-runner.md §7](install-runner.md#7-images).
- **The quota self-test runs once per process start, not per run.** *Residual risks*.
- **A test runs what the backup contains.** With `as_superuser`, that code runs as the test server's superuser.
  `operate` on the job's cluster can turn the option on. *Residual risks*;
  [restore.md › Restore tests](restore.md#restore-tests) (*Roles* and *PostgreSQL tests restore as a test user*).
- **The install token is in the admin's shell history** because of the `<<<` here-string. It works once and expires in
  an hour. [install-runner.md §4](install-runner.md#4-install-the-package-and-enroll) (*The token goes on standard input*).
- **A revoke does not reach into the VM.** Abandoned data stays until someone wipes the VM, and deleted blocks stay on
  the disk until then. Mitigations are an encrypted data disk, deleting the VM, the `restore_test.cleanup_abandoned`
  event and its activity row. [install-runner.md §9–10](install-runner.md#9-revoke-and-wipe-a-runner); model
  *Mitigations*.
- **The tunnel to the test server is compressed and carries no TLS**, and no `tls.missing` finding is opened for it.
  The runner sees the data in clear anyway. [restore-tests.md › A test run](design/restore-tests.md#a-test-run),
  step 4.
- **Readers of a cluster see runner names on its tests and images on its jobs.** The fit line also says how much free
  disk the largest runner has. [restore-tests.md › API](design/restore-tests.md#api); RT3 change 1.
- **The runner VM's outbound reach** (gateway, ingest endpoint, image registry) is the operator's network to set.
  [install-runner.md › Network](install-runner.md#network).

## Checked and found sound

- **Enrollment and identity.**
  - The token is `olyr_` plus 32 random bytes. Only its hash is stored, it lasts an hour, and the row lock makes it
    single-use. Re-issuing it is allowed only for a pending runner and is audited. The token is never in an activity
    row or a log (`TestRunnersAPIAdminOnly`).
  - `enroll` refuses root and reads the token from standard input, never from a terminal. The token goes only to a
    gateway that the CA from the install command vouches for (TLS 1.3, server name checked).
  - The CN is `runner/<uuid>`, chosen by the server; the CSR subject is ignored. A runner identity may use
    `RunnerGateway` only, and agent and probe identities may not use it (`ParseIdentityCN`, `checkIdentity`,
    `TestAgentIdentityCannotUseRunnerGateway`).
  - Only the current serial connects. The previous serial only renews, until a connect with the current one clears
    it. Every RPC (`RenewCert`, `Connect`, `Tunnel`) checks the deny list, the status and the source CIDR.
  - Enrolling again revokes the old serials. A revoke denies both serials, clears the token and the claim, abandons
    pending cleanups with an event and an activity row, and drops the stream: locally at once, and elsewhere at the
    next `Seen`.
  - The one-stream claim is taken in a transaction `FOR UPDATE`. A second stream on the same instance is refused
    before any hook runs. A refusal from another host is recorded, and its event is throttled to one every 30 minutes.
- **The admin password.**
  - Each password is 32 random bytes, hex-encoded. It is sealed with DHKEM(X25519), HKDF-SHA256 and AES-256-GCM,
    using the info `olympos-restore-runner-v1` and the AAD `olympos-restore-run:<run>:<runner>` (ids may not
    contain `:`).
  - The key is per stream and kept in memory only. The hello's key is validated as raw X25519. The `StartServer`
    goes out under the stream's sequence lock, after the booking is committed.
  - The runner clears its copy after writing the files. For PostgreSQL it writes a `0400` file with an ACL for the
    remapped root only, mounted read-only. For ClickHouse it writes the SHA-256 in `users.d`.
  - PostgreSQL requires `scram-sha-256` on every line of `pg_hba.conf`. ClickHouse removes `default` and allows the
    admin only from loopback.
  - The worker scrubs every message that leaves a test, including the test user's password and the ingest secret.
- **Credentials.** `StartServer` carries only the sealed password and the ingest CA (`TestRunnerProtoFields`). No
  storage, Vault, cluster or job credential reaches the runner: the worker uses only the run's own logins. The native
  ingest credential is per run, read-only on the chain's prefixes, revoked when the restore ends, and every object is
  checked against the signed manifest.
- **The tunnel.**
  - `OpenTunnel` names a run id. The runner dials only that run's `db.sock`, and only for a run in the ready state.
  - A `Tunnel` attaches only to an id pending on that runner's own stream, once. It ends with the stream, at most 16
    per runner, with an idle limit of 30 minutes and a lifetime of 24 h 15 min at both ends.
  - The server never dials an address that the runner names.
  - `Ready`, `Failed` and `Removed` act only on a canonical run id that this runner holds (`runner_id`), and
    `Ready`/`Failed` only on an active run. `Capacity` is throttled, and the hello's strings are clipped.
- **Container isolation.**
  - The database container runs with `--network none` and `--cap-drop ALL` plus the five capabilities its entrypoint
    needs. It also has `no-new-privileges`, Docker's default seccomp profile, a pids limit (512 or 4096), memory with
    `MemorySwap` equal to it (no swap), CPU limits and a `noexec` `/tmp`.
  - Its writable layer is bounded by `StorageOpt size`, and its logs by the `local` driver.
  - Its only mounts are its volume, the read-only secrets directory and, for ClickHouse, the read-only config and
    users directories. It has no Docker socket.
  - The relay has no capabilities and a read-only root, and mounts only the binary (read-only) and the socket
    directory. `userns` is required at each start.
  - The image must be pinned by digest at three points: approval, the runner's `validate`, and the Docker client's
    `Pull`. `--add-host` comes only from `runner.yaml`, as a name. The quota self-test and the disk check run a
    pinned image with no network, no capabilities and a read-only mount. All of them are removed with `v=true`.
- **SQL from the backup.** Table names are quoted with `pgx.Identifier` in the checks. The check runs in a read-only
  session with a deadline. The test user has `LOGIN CREATEDB` and no more, and restores with `--no-owner
  --no-privileges --no-publications --no-subscriptions` without globals. ClickHouse client errors keep their text
  only for codes that cannot quote rows.
- **Cleanup.**
  - Containers and volumes carry the run's labels. The run directory stays as a marker until everything else is
    gone.
  - The runner removes nothing before the server's list arrives, and a booking is committed before `StartServer`.
  - A failed removal becomes `remove_failed`, then a pending cleanup, and the runner takes no new test until it is
    removed. The cleanup is asked for again every 3 minutes, and at every reconcile.
  - A runner that was revoked or deleted turns a pending cleanup into an abandoned one, with an event and an
    activity row, whether the revoke or the worker finds it first.
- **Authorization.**
  - `/restore-runners/*` needs admin with scope `all` in every handler (`RequireAny` plus `CanGlobal`). The
    *Settings* section is shown to global admins only.
  - Turning tests on or changing them (including the image and `as_superuser`) and *Run test now* need `operate` on
    the job's cluster.
  - Runs, the fit line and the images need `read`, and an out-of-scope run answers 404 (authz matrix, with the
    runner name as a canary).
  - The report's restore tests and Restore-tested (90 d) are filtered by the scope's clusters.
- **Reports.** Template 4 is `html/template` with no `template.HTML`. Typst reads `data.json` with no `eval`.
  `report.json` keeps 25 tests with their total. The previous period's tests are not carried over.
- **Packaging.**
  - The service runs as `olympos-runner` with `nologin`, `NoNewPrivileges`, `ProtectSystem=strict` with only its
    state directory writable, an empty capability set and `UMask=0027`.
  - The identity directory is `0700` and `identity.pem` is `0600`, replaced atomically. The run directories are
    `0750` with ACLs for the remapped uids.
  - `runner.yaml` is `0640`. A certificate that expired or is damaged stops restarts (exit code 78).

## Out of scope / not reviewed

- The lab end-to-end test (M14) and the Linux end-to-end tests of `internal/restore` and `internal/restorerunner`.
  Nothing here ran on a runner VM, with XFS quotas or with `userns-remap`.
- olympos-ansible's runner role and the NSG rules.
- Docker, the kernel, the seccomp profile and the images' own contents, as third-party code. The restore engines
  beyond the paths that tests add (`TestServer`, the checks, `PrepareTestServer`, the native two phases).
- The web UI beyond who sees what and how results are rendered. `web/dist` and the images.

## Verdict

No Critical or High finding. Finding 1 breaks a guarantee the model states for runners: a copied identity file can
take over a runner that is online, without an alert. It should be fixed before the final tag, or the model's claim
narrowed and the risk accepted in writing. Findings 2–4 are gaps in the runner's own disk and cleanup controls. 2 and
4 are small changes and should go in before the tag. 3 can be closed by setting `PGDATA` and checking an image's
declared volumes. Findings 5 and 6 should be fixed or documented. The Info findings are for the owner to fix or accept.
The rest of the design holds as stated: the sealed password, the tunnel by run id, the container's isolation, cleanup
by reconcile, and authorization by role and scope.
