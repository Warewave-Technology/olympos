# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.11.3] - 2026-12-31

A native ClickHouse backup no longer fails when the upload of a file breaks off: Olympos takes the file when ClickHouse
sends it again, and still stores only bytes that ClickHouse signed. And Metrics has a dashboard for Traefik in place of the
one for ingress-nginx, which Kubernetes has ended. The release went through an independent security review and a release
candidate tested in the lab, with ClickHouse 24.8 and 25.8 and uploads that were cut, held or slowed on the way
([docs/security-review-v0.11.3.md](docs/security-review-v0.11.3.md)). v0.11.3 has rc.1's code.

Open for a later release (all Low), besides those of v0.11.2 below:
- When a proxy or load balancer keeps the connection of a broken upload open without sending, the file sent again waits until
  that connection ends, at most until `ingest.maxRunDuration` (6 hours), and nothing says so. The backup then goes on.
- A part of a large file that arrives whole but changed stops the run, as it should, but the error can say *upload aborted*
  instead of *bad digest*. The server log has both. v0.11.2 does the same.

### Added
- Metrics has a *Traefik* dashboard: requests, 4xx and 5xx share and p95 and p99 latency by service, errors at the entry
  points, open connections and the days until each certificate expires. Checked against Traefik v3.8.2. Its Helm chart does
  not have Prometheus read it by default; [the docs](docs/metrics.md#traefik) have the values to set.

### Changed
- The war room's *Ingress 5xx rate* reads Traefik, not ingress-nginx. A cluster where Traefik answers and nothing has
  failed shows 0, not *No data*.

### Fixed
- A native ClickHouse backup no longer fails with `the ingest session stopped: incomplete body` when the upload of a file
  breaks off once. ClickHouse gives up its first try when a destination takes nothing for some seconds, and sends the file
  again; Olympos stopped the run instead of taking it. It now takes it, and checks that what it had already written is the
  same. A file that breaks off more than ten times still stops the run. The server log says how far a broken upload got and
  why it ended ([docs](docs/clickhouse-backups.md#when-a-native-run-fails)).
- A part of a large file that ClickHouse sent again while Olympos still read the first try no longer stops the run
  (`multipart`).

### Removed
- The *Ingress NGINX* dashboard: Kubernetes ended ingress-nginx in March 2026. The upgrade moves the displays that showed it
  to *Traefik*, with every service. A cluster that still runs ingress-nginx keeps its metrics in its Prometheus, for
  [Explore](docs/metrics.md#explore).

### Upgrade notes
- Migration 00070 moves the displays that showed *Ingress NGINX* to *Traefik*. It changes no table and runs when the server
  starts.
- *Traefik* and the war room's *Ingress 5xx rate* show *No data* for a cluster until its Prometheus reads Traefik's metrics
  ([values for its chart](docs/metrics.md#traefik)). A cluster with ingress-nginx only stays at *No data*.
- If you set `s3_use_adaptive_timeouts` to `0` in ClickHouse against `incomplete body`, you can take it out after the
  upgrade, with a restart of ClickHouse. With a slow destination it still saves sending some files twice.
- Only the server needs the upgrade: agents, restore runners and probes of v0.11.2 work with it as before.

## [0.11.2] - 2026-12-24

A native ClickHouse restore of a large backup no longer fails when a read breaks off: it goes on from there and still
checks every byte. And a backup records what its databases held on disk, so a restore test is placed by that size and not
by a guess from the compressed backup. The release went through an independent security review, with a second look at its
fixes, and two release candidates tested in the lab, with native restores of up to 20 GB
([docs/security-review-v0.11.2.md](docs/security-review-v0.11.2.md)). v0.11.2 has rc.2's code.

Open for a later release (all Low):
- A native ClickHouse backup with files over 1 GB can be slow: the endpoint takes a file's parts in order, holds up to 1 GiB
  of those that come early, and tells ClickHouse to send the others again later. In the lab, 20 GB took 15 minutes. v0.11.1
  does the same.
- A NUL or invalid UTF-8 in an error message of a database server leaves the failed backup *running*. After five minutes it
  is marked failed as *interrupted*, and the real error is only in the server log. A server version with such bytes does the
  same, and the stored copy is then not recorded.
- A backup of a ClickHouse server with a NUL in a database name succeeds, but its restore test ends as *interrupted*, and a
  restore of that database gets an internal error. The other databases can be restored.
- When a restore test may not fit, the job form says how much the largest runner *can give*. The test itself gets less: a tenth
  of the runner's free disk, at least 5 GiB, stays free.
- When the destination of a native restore fails for good, the error says only *source failed*; the reason is in the server log.
  A restore test can say that the manifest does not verify when the destination could not be read.
- The log lines about an answer that broke off and a database name that cannot be stored are plain text, not JSON.
- Twenty queued restore tests that fit on no runner keep the tests queued after them waiting, for up to
  `restoreTests.startWindow`. That took really large backups before; now a database server that reports false, huge sizes
  is enough.

### Added
- A PostgreSQL or ClickHouse backup records what its databases held on disk. The run's details show it as *Database size*
  next to the size of the backup, the manifest has it by database (`details.source_sizes`), and the API as `source_bytes`.
  A restore needs about that much room or more, which the compressed backup does not tell. No new grant is needed; a
  ClickHouse user of the logical method that cannot read `system.parts` leaves it *not recorded*, and so do backups taken
  before the upgrade ([design](docs/design/restore-test-source-size.md)).

### Changed
- A restore test is placed by what its databases held on disk when they were backed up, not by a guess from the size of the
  compressed backup. It goes to a runner with room for that and a margin. When no runner has it, the roomiest still takes
  the test, because a bloated PostgreSQL database restores to less than it held; when the runner that has it is busy, the test
  waits for it for half of `restoreTests.startWindow`. The job form says when the latest backup may not fit, and the error of a
  test that ran out of disk says how much the databases held. A test of some of the databases counts only those. Backups
  taken before the upgrade are placed as before ([how much disk a test needs](docs/restore.md#how-much-disk-a-test-needs)).

### Fixed
- The byte limit of a native ClickHouse backup counted the data of materialized views twice. It was only higher than meant.
- A native ClickHouse restore of a large backup no longer fails with *Objects of this run are served whole only*. ClickHouse
  gives up a read when no byte comes for half a second, or when the connection is cut, and asks for the rest of the file;
  the ingest endpoint refused that. It now goes on from where the read broke off, and still checks that all the bytes
  ClickHouse got are the signed file, those from before the break too. An incremental backup whose base lists some
  thousands of files could fail the same way while it read that list. Restore tests are fixed with it; runners and agents
  need no upgrade for this.
- A native restore asks its destination for 512 KiB at a time, not 32 KiB: a sixteenth of the requests. A run reads
  at most 128 objects at once; ClickHouse is told to send one more again later.
- A restore from Azure or S3 no longer fails when the storage cuts the connection in the middle of an answer: Olympos asks for
  the rest, until three answers of one read broke off. Before, only a request that got no answer was tried again.
- A runner keeps 1 GiB of its free disk for itself. Placement did not count it, so a test that just fitted was refused by its
  runner (*no_space*). Such a runner now takes the test only for the least it needs, and starts it.
- The server log says why a read of a backup's object by ClickHouse broke off (`broke_off`), how much was sent, and the
  longest wait for the destination.

### Upgrade notes
- Migrations 00068 and 00069 add columns to the backup runs and the restore tests. They run when the server starts.
- A job's restore tests use the size of its databases from its next backup on.
- Only the server needs the upgrade: agents, restore runners and probes of v0.11.1 work with it as before.
- While it restores a native ClickHouse backup, the server uses more memory: up to 64 MiB for what ClickHouse reads at once,
  and 64 to 300 MiB per TiB of the backup, the more the smaller its files. Before you restore several TiB, raise the
  server's memory limit ([limits](docs/clickhouse-backups.md#limits)).

## [0.11.1] - 2026-12-23

Fixes for backups and restore tests. A restore test gets the disk its runner can give, so a sound backup no longer fails
its test with a full disk while the runner has room; a runner reports the free disk of Docker's data root; and what a
native ClickHouse backup sends is counted in *On the wire* and in the estimated monthly transfer. The release went
through an independent security review, with a second look at its fixes, and two release candidates tested in the lab
([docs/security-review-v0.11.1.md](docs/security-review-v0.11.1.md)). v0.11.1 has rc.2's code.

Open for a later release (all Low, and in v0.11.0 too):
- A restore runner whose service restarts during a test, as an upgrade of its package does, fails that test with a
  connection error, although the backup is sound. Upgrade runners while no test runs.
- When Docker stops on a connected runner, tests are still placed there and fail with *the runner could not start the test
  server: internal*.
- A PostgreSQL restore that failed is shown as *Restored* done and *Tables readable* failed. The error is right.

### Fixed
- Backups: *On the wire* and the estimated monthly transfer of a native ClickHouse backup count what ClickHouse sends to
  the ingest endpoint. They had only the agent tunnel's bytes, often some 10 KB for a backup of any size, so the estimated
  cost was near zero. Runs already recorded are not changed: they are shown with the size of what they stored added. The
  estimate averages the last week's runs (at least 5), so that the weekly full of an incremental job is in it, and
  *Backups › Runs* says what *Size* and *On the wire* are.
- A restore test no longer fails with a full disk while its runner has room. Its server got only the backup's size
  × 4 (× 3 and × 1.5 for ClickHouse) plus 10%, at least 1 GiB, whatever the runner had free, and a backup that
  compresses well restores to far more. The server now gets the disk the runner can give: its free disk less a
  reserve (a tenth, at least 5 GiB), within `cap_disk_bytes`. The
  estimate only decides where a test fits. The error of a server that still runs out of disk says what the runner
  could give. The upgrade adds a column (migration 00067); runners need no upgrade for this.
- A restore test that starts right after another gets the disk that the first one's removal gave back. A runner reports
  its free disk once a minute, and a report made while the first test's data was still there left the next test too
  little. The runner now says its free disk with the removal. Upgrade the server and the runner's package for this.
- `restoreTests.perRunner` above 1 no longer makes a test's server smaller. A server runs one restore test at a time, so
  the disk, memory and CPUs were divided for a second test that could not start.
- The memory and disk sizes that a restore runner reports are held to sane bounds.
- A restore runner reports the free disk of Docker's data root, where the tests' data is. It reported the lesser of
  that and the free disk of its own data directory, usually the root filesystem, which holds only small files: a small
  root disk kept large tests off a runner with a large Docker disk. Upgrade the runner's package for this. A start
  still needs 64 MiB free in the runner's data directory (`no_space`).

### Upgrade notes
- Migration 00067 adds a column to the restore test runs. It runs when the server starts.
- Upgrade the server and the runner's package (`olympos-runner`): the server decides a restore test's disk, from the free
  disk that the runner reports. Either can go first; the fixes are complete once both are upgraded.
  Upgrade a runner while no restore test runs: the package restarts its service, and the test in progress fails.
- The estimated monthly transfer and cost of native ClickHouse jobs go up. The backups do not send more: what they sent
  was not counted.

## [0.11.0] - 2026-12-23

Metrics ([#287](https://github.com/Warewave-Technology/olympos/issues/287), [design](docs/design/metrics-prometheus.md),
[guide](docs/metrics.md)): ready dashboards on each cluster's own Prometheus, read-only, next to everything else
Olympos shows about the cluster. The agent finds the cluster's Prometheus and serves a filtered tunnel to its read
API; the server reads through it with a guard, a cache and limits per cluster and per person. Eight Kubernetes
dashboards and component dashboards for PostgreSQL, Vault · OpenBao, ClickHouse, NATS, Kyverno, Falco and the
Olympos agent; **Explore** for free PromQL; the **war room** and **Firing now** across clusters; and **displays**,
wall screens with a read-only token of their own. The Prometheus tunnel and the display token are new in the
security model, so the release went through an independent security review, a second one of the fixes that followed it
([docs/security-review-v0.11.md](docs/security-review-v0.11.md)), and five release candidates tested in the lab against
a real Prometheus. The lab tests taught Explore to refuse a query that is heavy by mistake before it is sent: one query
could end a Prometheus of 1 GiB. The second review found that this check itself could take the Olympos server's memory,
in rc.2 to rc.4; rc.5 fixed that. v0.11.0 has rc.5's code.

Open for a later release:
- From the rc.5 lab test (Low): the *Choose Prometheus* dialog cannot save *Automatic* while a cluster waits for an admin,
  that is, when several `Prometheus` objects were found or the instance in use is gone. Choose the instance itself, or save
  *None* first and then *Automatic*.
- From the security review, described in the model and not changed: decoding an answer allocates about ten times its
  size (finding 7), anyone with 20 addresses can block display pairing for 10 minutes (8), the metric browser has no
  rate per minute (9), a stray `olympos_display` cookie locks a browser out of the API (13), and some costs per request
  grow with history (14). Each is in [docs/security-review-v0.11.md](docs/security-review-v0.11.md).
- Smaller things the lab tests saw:
  - Clouds alerts are not in *Firing now*;
  - the Cluster dashboard opens on the first cluster by name, also when that one has few metrics;
  - *Top pods by CPU throttling* is an empty table when nothing is throttled, and the *Network* chart's axis labels are
    cut at 1,440 px;
  - Explore shows the step it used, but does not say when it raised it, and its editor draws `!=` as `≠`;
  - a control character in an Explore query gives a misleading 503.

### Added
- Metrics, milestone M1 ([#287](https://github.com/Warewave-Technology/olympos/issues/287)): the agent finds each
  cluster's Prometheus (the `monitoring.coreos.com` `Prometheus` objects, or a Service annotated
  `olympos.io/prometheus: "true"`) and serves a new filtered tunnel to it: cleartext HTTP/2 with at most 8
  streams, `GET` or form `POST` on nine read paths only, the request rebuilt from checked values, the answer capped
  at `metrics.maxResponseBytes`. The server reads through it with a guard (range, points, series, size, query length),
  isolation per cluster (8 queries in flight, 4 per person, fail-fast after three timeouts) and a 15 s cache shared by
  every viewer. *Settings › Clusters & agents* shows which Prometheus each cluster uses; an admin chooses another,
  or none. New `metrics.*` keys ([configuration](docs/configuration.md#metrics)).
- Metrics, milestone M2 ([#287](https://github.com/Warewave-Technology/olympos/issues/287)): *Monitoring › Metrics*,
  now the first Monitoring tab, lists the built-in dashboards with the clusters where their metrics were found today,
  the alerts firing in each cluster's Prometheus (read-only) and the Prometheus per cluster. Eight Kubernetes
  dashboards: Cluster, Nodes, Namespaces & workloads, Pod, Volumes, CoreDNS, Ingress NGINX and Prometheus, each a
  versioned YAML definition whose queries were checked against kube-prometheus-stack 96 and recorded for golden
  tests. Panels show *No data* with the metric they expected, refusals in grey with their reason; charts are
  hand-written SVG with a crosshair synced across the dashboard and a legend that isolates a series; the panel menu
  copies the query or the panel as JSON and opens it full screen. Variables are placed by the server, escaped and
  only inside quoted label matchers.
- Metrics, milestone M3 ([#287](https://github.com/Warewave-Technology/olympos/issues/287)): component dashboards
  for PostgreSQL (postgres_exporter or CloudNativePG), Vault · OpenBao, ClickHouse, NATS (prometheus-nats-exporter),
  Kyverno, Falco and the Olympos agent & probe, each with goldens recorded against the exporter's version it names.
  A vault and a Queues NATS cluster get a **Metrics** tab, and Backups target rows a *Metrics* link, where the
  cluster has a Prometheus Olympos reads. The server counts agent reconnects (`olympos_agent_reconnects_total`) and
  probe runs by result (`olympos_probe_runs_total`).
- Metrics, milestone M4 ([#287](https://github.com/Warewave-Technology/olympos/issues/287)): **Explore**, free PromQL
  on one cluster for `metrics.exploreRole` (`operator` by default): a highlighted editor (Ctrl+Enter runs), the metric
  browser, the caller's last 50 queries, graph and table views with last, min, max and mean per series, and *Copy as
  panel JSON*; a dashboard panel's menu opens its query in Explore. Every run, refused ones included, writes
  `metrics.explore.query` to the activity log; more than `metrics.exploreQueriesPerMinute` a minute is 429 and only
  counted (`olympos_explore_rate_limited_total`). Explore's auto refresh offers only 1 and 5 minutes.
- Metrics, milestone M5 ([#287](https://github.com/Warewave-Technology/olympos/issues/287)): the **war room**, full
  screen at `/war-room` and linked from the Metrics tab: a tile per cluster (status, CPU, memory, pods not ready,
  restarts in 1 h, alerts, environment), ingress 5xx, NATS consumer pending and PostgreSQL replication lag across
  clusters, and **Firing now**, which merges the alerts firing in each cluster's Prometheus with Olympos's own
  (Queues, Backups, Synthetic, Runtime). Its panels read every cluster at once; a late cluster says so in its tile.
- Metrics, milestone M6 ([#287](https://github.com/Warewave-Technology/olympos/issues/287)): **displays**, screens
  on a wall that show a playlist of dashboards without anyone signed in. *Monitoring › Displays* lists them; an
  operator creates one within their grant (playlist, rotation, the clusters it may show, an optional IP allowlist),
  opens `/display` on the screen and types the code it shows. The screen gets its own read-only display token,
  valid 90 days and renewed by hand, that reads only its playlist's panels in its scope, through
  `/display/api/v1`; every `/api/v1` route answers 403 to it, which a router-walk test proves for each route. A
  display whose owner loses `operator` on its clusters stops until an admin pairs it again. Pairing, renewal,
  revoke and *offline for 24 h* go to the activity log and to the channels that get `grant.changed`
  (`display.paired`, `display.renewed`, `display.revoked`, `display.offline`). The screen keeps its last data
  through short outages; *updated … ago* turns amber after 2 missed refreshes and red after 5 minutes.

### Changed
- The agent's ClusterRole gains one rule, `list` and `watch` on `prometheuses.monitoring.coreos.com` (SPEC §4.2);
  upgrading the agent's chart applies it. An agent older than v0.11 keeps working; its cluster shows *update the
  agent* for Metrics. The gateway now counts queue monitor and Prometheus tunnels per kind, so neither takes the
  other's slots.
- *Monitoring* opens on *Metrics*; Synthetic moved to `/monitoring?tab=synthetic` (links to a scenario still open
  it).

### Upgrade notes
- Migrations 00060 to 00066 add the Metrics tables (the Prometheus found per cluster, the per-cluster choice, the
  dashboards' data, displays and their pairings) and an index on the activity log for Explore's history. On a large
  activity log the index makes the upgrade take longer. The migrations set no `lock_timeout`, so finish or stop long
  transactions before upgrading, as for v0.10.0.
- Upgrade the agent's chart to v0.11 on each cluster where you want Metrics: the agent's ClusterRole gains `list` and
  `watch` on `prometheuses.monitoring.coreos.com`. A v0.10 agent keeps working with this server; its cluster shows
  *update the agent* on the Metrics pages.
- Metrics needs no new outbound connection: the server reads each Prometheus through the agent's existing
  connection. A cluster without a Prometheus the agent can find shows none; an admin can choose one, or none, in
  *Settings › Clusters & agents*.
- Explore is open to `operator` and up by default. Set `metrics.exploreRole: admin` if your metric labels can carry
  personal or sensitive data ([configuration](docs/configuration.md#metrics)).
- Set Prometheus's own bounds: a memory limit, and `--query.max-samples` lowered to what that memory holds. Its
  default, 50,000,000, does not protect a Prometheus of 1 GiB. Olympos estimates what an Explore query costs
  Prometheus and refuses a heavy one. That stops accidents, not someone who writes a query to exhaust Prometheus: give
  Explore's role only to people you would let query Prometheus directly. A query Olympos gave up on may run on in
  Prometheus until its own timeout ([limits](docs/metrics.md#limits-that-protect-prometheus-and-the-server)).
- Explore refuses, before sending it, a query of more than 2,000,000 samples (series × steps;
  `metrics.exploreMaxSamples`, raise it for a large Prometheus) after raising a step you did not choose, a selector
  that names no metric (`{__name__=~".+"}`, `{job="api"}`), a subquery with more steps than
  `metrics.exploreMaxPoints`, `offset` or `@` on a subquery, and `label_replace` or `label_join` nested so that a label
  grows past 4 KiB.
- `display.*` events go to the channels that already get `grant.changed`.
- *Monitoring* now opens on *Metrics*. Synthetic moved to `/monitoring?tab=synthetic`; links to a scenario still
  open it.

## [0.10.0] - 2026-12-20

Clouds ([#204](https://github.com/Warewave-Technology/olympos/issues/204), [guide](docs/clouds.md),
[design](docs/design/clouds-azure.md)): a read-only view of your Azure subscriptions next to the clusters. The
server reads each monitored subscription with an Azure identity of its own (never its own identity, never a client
secret), through an allowlist of reads, and shows the inventory, the posture, the risky changes and the cost, with
alerts and a Cloud part in the scheduled reports. The allowlist is new in the security model, so the release went
through an independent security review ([docs/security-review-v0.10.md](docs/security-review-v0.10.md)), whose
Medium finding and two Low ones were fixed in v0.10.0-rc.1, and two release candidates tested against a real Azure
test subscription. rc.2 waits out Cost Management's throttling and treats a forecast Azure cannot make yet as no
forecast, so the Cost tab fills. v0.10.0 has rc.2's code. The agent does not change: v0.9 agents work with this
server.

Open for a later release:
- Review findings 2 and 5 (Low): a body over 16 MiB is refused only after it was read into memory, and a server
  that authenticates with its system-assigned managed identity could be named as the Clouds identity (not
  confirmed). Findings 6 to 13 (Info) are mostly sentences of the security model to correct. Each is in
  [docs/security-review-v0.10.md](docs/security-review-v0.10.md).
- From the rc.2 lab test (Low):
  - the overview's *Forecast* card shows *$0* while Azure has no forecast yet (the Cost tab says *no forecast
    yet*);
  - amounts under a dollar are rounded to whole dollars, so a small subscription reads as *$0* and the chart's axis
    can repeat a label;
  - the Olympos budget refuses `XXX` with *A three-letter currency code.*, which does not say why;
  - the *Cloud cost & posture* report labels its comparison *vs Dec* for a December period whose period before is
    mostly in November, and its six-month chart can show the same month twice;
  - at 1,440 px the overview's subscriptions table is cut after *Budget*.
- The migrations set no `lock_timeout`, so an upgrade waits behind a long-running transaction, such as a `pg_dump`
  (see Upgrade notes).

### Added
- Clouds, first part ([#204](https://github.com/Warewave-Technology/olympos/issues/204),
  `docs/design/clouds-azure.md`): the server can read Azure, read-only, with an identity of its own: a managed
  identity, a certificate with an RSA key, or a workload identity token file, never the server's identity and never
  a client secret. Every call to Azure goes through an allowlist: `GET` on listed Azure Resource Manager paths and the
  Resource Graph query, never a `list*` action, and a refused call is never sent (`docs/security-model.md` › Clouds).
  Connecting checks which subscriptions the identity can read and raises `cloud.self_write_access` when its roles can
  change any of them. The inventory of each monitored subscription is read every 15 minutes
  (`clouds.inventoryInterval`), up to 50,000 resources a run (`clouds.maxResources`), and kept with first seen, last
  seen and deleted times for 90 days; an AKS cluster is matched to the Olympos cluster that runs in it.
  `cloud.collection_failed` fires after 3 failed runs in a row. Migration 00054 adds the tables. The API is in
  `docs/openapi.yaml`.
- Clouds, second part ([#204](https://github.com/Warewave-Technology/olympos/issues/204)): the **Clouds** pages. The
  overview lists the monitored subscriptions, their resources and the AKS clusters that are not in Olympos yet; a
  subscription's page has its resources, its AKS clusters with their Kubernetes version support, and the runs.
  **Settings › Clouds** connects Azure, runs the check, chooses the subscriptions and sets the collection. `viewer`
  and up see the subscriptions their grants cover: a subscription carries the labels
  `olympos.io/subscription=<id>` and `env=<its env tag>`, the tag's value trimmed and in lower case with
  `production` written `prod`, so a grant scoped `env=prod` covers prod subscriptions however the tag is spelt.
  Whoever may tag a subscription in Azure decides which `env` grants cover it. [Clouds](docs/clouds.md) is the guide, with the read roles by `az` CLI and by
  `deploy/bicep/clouds-reader.bicep`.
- Clouds, posture ([#204](https://github.com/Warewave-Technology/olympos/issues/204), milestone C2): every hour
  Olympos reads each monitored subscription's posture from 31 Olympos rules (exposure, AKS, storage, Key Vault,
  databases, RBAC, hygiene; listed in [Clouds](docs/clouds.md#the-olympos-rules)), Defender for Cloud (recommendations,
  secure score and plans; Security Reader is the role for it), Azure Policy and Advisor, and keeps one finding per resource and
  rule with every source's label. A subscription's new **Security** tab lists them, with filters and quick filters
  for exposed resources, new this week, RBAC and accepted findings; a `security-admin` on the subscription can
  accept a finding with a reason for up to 365 days. The **Changes** tab lists risky changes from the Activity Log
  and Resource Graph (NSG rules, role assignments, public access, Key Vault access, deleted locks and diagnostic
  settings), read every 15 minutes and kept 90 days. New events: `cloud.finding_new`, `cloud.exposure_new`,
  `cloud.aks_unmanaged` and `cloud.risky_change`, none on a subscription's first run and none naming who made a
  change. The overview shows the secure score, findings and exposed resources per subscription. Two reads join the
  allowlist: Defender's plans and the Activity Log (`docs/security-model.md` › Clouds). Settings: `clouds.postureInterval`
  and `clouds.changesInterval`. Migration 00055 adds the tables.
- Clouds, cost ([#204](https://github.com/Warewave-Technology/olympos/issues/204), milestone C3): every 6 hours
  Olympos reads each monitored subscription's cost from Cost Management (needs Cost Management Reader): the daily
  cost by service and resource group, actual and amortized (six months back on the first read, kept 25 months),
  each resource's cost of the month, the month's forecast and the Azure budget. A subscription's new **Cost** tab
  shows the month to date against the same days of the month before, the forecast, the budget used, a daily chart
  with the forecast and spikes, the cost by service, resource group or AKS cluster, and idle and orphaned
  resources with their monthly cost. An `operator` sets an Olympos budget when there is no Azure budget, and the
  cost alert rules: budget thresholds, forecast over budget, daily spike, new costly resource and idle resource,
  each at most once a day (`cost.*` events). The overview shows cost per subscription. Three reads join the
  allowlist: Cost Management query and forecast, and budgets (`docs/security-model.md` › Clouds). Setting:
  `clouds.costInterval`. Migration 00056 adds the tables.
- Clouds, reports ([#204](https://github.com/Warewave-Technology/olympos/issues/204), milestone C4; snapshot schema 5,
  templates 5): a report's scope covers the Azure subscriptions its selector matches (`env=prod` covers prod
  subscriptions; cluster labels such as `team=payments` cover none). The **Executive summary** gains the *Cloud*
  area, with three new thresholds (forecast above 90 % or 100 % of the budget, exposed resources in production), and
  a *Cloud* page. The new report type **Cloud cost & posture** (monthly by default) has a cost page (the period's
  cost and six-period trend, forecast and budget, top services by increase) and a posture page (secure score,
  Defender coverage, findings opened and resolved, exposure, AKS not in Olympos, risky changes, idle and orphaned
  resources). Reports hold names and numbers only, never a finding's text, a caller or a tag
  ([Scheduled reports › Cloud cost and posture](docs/reports.md#cloud-cost-and-posture)). Reports made with
  template 4 keep their pages. Migration 00057 adds the type.
- Metrics, planned for v0.11 ([#287](https://github.com/Warewave-Technology/olympos/issues/287)): the approved design
  and its six mockups, and the contracts the code will follow: SPEC §23, the agent's one new RBAC rule (`list` and
  `watch` on `prometheuses`), the Prometheus tunnel and its allowlist, the query guard, displays as a principal of
  their own, and the planned API ([design](docs/design/metrics-prometheus.md),
  [security model](docs/security-model.md#metrics-the-prometheus-tunnel-and-display-tokens-v011)). No code yet.

### Upgrade notes
- Migrations 00054 to 00059 add the Clouds tables and the Cloud cost & posture report type. Nothing is read from
  Azure until an admin connects an identity in *Settings › Clouds*; until then the Clouds pages say so.
- Clouds needs outbound HTTPS from the server to `management.azure.com` and `login.microsoftonline.com`
  ([Install](docs/install.md#azure-subscriptions-for-clouds-optional)).
- No `cloud.*` or `cost.*` event is routed after the upgrade. Pick the channels in *Settings › Notifications*.
- Reports made with template 4 keep their pages; reports made after the upgrade use template 5, with the *Cloud*
  area in the Executive summary when the report's scope covers a subscription.
- Finish or stop long transactions, such as a `pg_dump`, before upgrading. Migration 00058 alters
  `cloud_subscriptions`, and the migrations set no `lock_timeout`: behind a long transaction the migration waits, and
  the liveness probe can restart the new server pod until it ends.

## [0.9.2] - 2026-12-19

The five issues v0.9.1 left open, from the seventh check of v0.9.0's fixes and the v0.9.1-rc.1 lab test: *late*
showed for a cluster whose collections take more than about 70 s, one NATS workload that does not answer made the
other NATS clusters of its Kubernetes cluster late, up to 8 collections wrote their samples at once and PostgreSQL
held more memory than in v0.9.0, the `go-memory` job could pass without measuring, and the web UI did not show a
consumer's filter subjects. `internal/queues` is on the security-model list, so v0.9.2-rc.1 came first. An
independent eighth check verified #281 to #284, found #285 partly fixed, and found two Low findings and one Info;
its appendix is in [docs/security-review-v0.9.md](docs/security-review-v0.9.md). The rc.1 lab test passed 14 of 15:
a cluster whose collections took 81 s was never *late* (v0.9.1: 8 of 48 looks), and the bundled PostgreSQL held at
most 212 MiB of its own memory. v0.9.2 has rc.1's code. Open for a later patch release:
- *late* does not show when a cluster's collections start but none is stored, for example when every write of
  them fails ([#303](https://github.com/Warewave-Technology/olympos/issues/303), finding 39);
- #285 is fixed for pods that never answer, once the server has learnt them. Three cases are left
  ([#304](https://github.com/Warewave-Technology/olympos/issues/304), finding 40, confirmed by the lab test):
  - pods that answer `/varz` and then stall still slow the other workloads of their Kubernetes cluster;
  - for the first minutes after new stalled pods appear or the server restarts, the healthy clusters wait up to
    about 2 minutes between collections;
  - a pod that stalled once can stay unread for several collections beside many stalled pods.

  [Queues](docs/queues.md) says what the lane covers. The [security model](docs/security-model.md) claims more,
  and is corrected with the fix, since that file changes only with a release candidate.

### Fixed
- Queues: a cluster whose collections take close to their 90 s timeout no longer shows *late* while one runs
  ([#281](https://github.com/Warewave-Technology/olympos/issues/281), finding 36 of
  [docs/security-review-v0.9.md](docs/security-review-v0.9.md)). *Late* was counted from the start of the last
  stored attempt, which is written only when a collection ends: with collections of 85 s at the 30 s interval, a
  cluster showed *late* for part of every cycle, and its real health was hidden. The collector now writes when each
  collection starts, and *late* counts from the latest start. `TestNotLateWhileACollectionRuns` covers four cycles
  of 88 s collections.
- Queues: the collector's log says it is behind in one line at most once a minute, with the number of clusters
  waiting for a collection slot and the longest wait (finding 38). It logged `queue collection: late` once per
  cluster and cycle, 178 lines in 4 minutes for 64 clusters, and earlier than the API's *late*, so the line is now
  `queue collection: behind`.
- Queues: a NATS workload whose monitoring port accepts and never answers no longer makes the other NATS
  workloads of its Kubernetes cluster late ([#285](https://github.com/Warewave-Technology/olympos/issues/285),
  found by the v0.9.1-rc.1 lab test). They share the agent's two monitor tunnels, and each such pod held one for
  12 s at every collection. A pod whose first read did not answer is now read on a lane: those pods hold at most
  one of the two tunnels at once, have 5 s for their first answer, and wait at most 10 s for the lane, so the
  other workloads always have a tunnel. `TestStalledWorkloadDoesNotDelayTheOthers`: a healthy workload read while
  three stalled ones were took 0.2 s, where it waited 6 s before. The agent's limits and allowlist are unchanged.
- Queues: at most 2 collections of a server write their stream and consumer samples at once
  ([#282](https://github.com/Warewave-Technology/olympos/issues/282), finding 37 of
  [docs/security-review-v0.9.md](docs/security-review-v0.9.md)). Since v0.9.1 up to 8 wrote them together, and
  with 8 collections of 95,000 consumers at the bound and three page reads, the bundled PostgreSQL's own memory
  peaked at about 510 MiB (v0.9.0: about 340 MiB). It now peaks at about 360 MiB, and the 8 writes take no longer.
  The new `TestDatabaseMemoryOfConcurrentWrites` bounds what the backends of 8 such writes hold together at 256 MiB:
  175–200 MiB now, 389–474 MiB before. [Configuration](docs/configuration.md) and the
  [security model](docs/security-model.md) give the new figures.
- CI: the `go-memory` job can no longer pass without measuring
  ([#283](https://github.com/Warewave-Technology/olympos/issues/283), finding 38):
  - `TestGoMemoryJobRunsTheMemoryTests`, which runs in `go-test`, fails when the job's `-run` pattern does not
    match exactly the six memory tests (after a rename, say), or when the job runs them with `-race` or without
    `OLYMPOS_REQUIRE_CHART_PG`;
  - with `OLYMPOS_REQUIRE_CHART_PG` set, the memory tests fail under the race detector instead of skipping;
  - the database tests fail when the sampler read no backend's memory, or measured under 10 MiB.
- CI: `scripts/chart-postgres-image.sh --mirror` names the mirror's image with its digest, so `go-memory` pulls
  exactly the chart's image, and the script reads `postgresql.image` only, not an `image:` nested deeper under
  `postgresql:` (`TestChartPostgresImage`). `scripts/check-migrations.sh` takes a final release over its release
  candidates as the latest release: it checked against `v0.9.0-rc.7` instead of `v0.9.0`.
- Queues: a stream's page shows each consumer's filter subjects, in the consumer's panel under the chart and, the
  first three with how many more, in the consumers table, whose filter also finds a consumer by one
  ([#284](https://github.com/Warewave-Technology/olympos/issues/284), found by the v0.9.1-rc.1 lab test). The API
  returned them, but the web UI left them out. The collector keeps 16 of a consumer's filter subjects, and nothing
  said when a list was cut: the API now gives each consumer's `filter_subjects_total` on a stream's page, as
  `subjects_total` does for a stream's subjects, and the panel says how many were not read.

### Upgrade notes
- Migration 00053 runs at start-up and adds `queue_clusters.collection_started_at`.
- The collector's log line `queue collection: late` is now `queue collection: behind`, one line for all the clusters
  that wait, with `clusters_waiting` and `longest_wait`.

## [0.9.1] - 2026-12-19

The four findings that the sixth check of v0.9.0's fixes left for v0.9.1: a stream's page could cost more memory
than documented, the collector could stop collecting the clusters it visits last, going down past migration 00051
needed about 1 GiB of database memory, and the Queues memory tests never ran in CI. `internal/queues` is on the
security-model list, so v0.9.1-rc.1 came first. An independent seventh check verified the four fixes and found
two Low and two Info findings; its appendix is in [docs/security-review-v0.9.md](docs/security-review-v0.9.md).
The rc.1 lab test passed 13 of 13, with three NATS clusters collected every 30 s and the bundled PostgreSQL at most
178 MiB of its own memory. v0.9.1 has rc.1's code. Open for a later patch release:
- *late* shows for a cluster whose collections take more than about 70 s
  ([#281](https://github.com/Warewave-Technology/olympos/issues/281), finding 36);
- the samples of up to 8 collections are now written at once, and with many clusters at the bounds PostgreSQL holds
  more than v0.9.0 did, still within 1 GiB ([#282](https://github.com/Warewave-Technology/olympos/issues/282),
  finding 37; [Configuration](docs/configuration.md) gives the measured figure);
- the `go-memory` job can still pass without measuring ([#283](https://github.com/Warewave-Technology/olympos/issues/283));
- from the lab test: a consumer's filter subjects are not shown in the web UI
  ([#284](https://github.com/Warewave-Technology/olympos/issues/284)), and one NATS workload that does not answer
  makes every NATS cluster of its Kubernetes cluster late
  ([#285](https://github.com/Warewave-Technology/olympos/issues/285), now in [Queues](docs/queues.md)).

### Fixed
- Queues: a stream's page holds its documented memory again when its consumers carry many short filter subjects
  ([#271](https://github.com/Warewave-Technology/olympos/issues/271), finding 30 of
  [docs/security-review-v0.9.md](docs/security-review-v0.9.md)). It kept each filter subject as a string, a
  header of 16 bytes and an allocation for a subject of one character: a stream of 88,290 consumers with 17 such
  subjects each, within the 32 MiB bound, cost its page +110 MiB alone and +337 MiB for three at once. It now
  keeps each consumer's filter subjects as the JSON they are stored as: +75 and +221 MiB, within the documented
  80 and 230 MiB. `TestPagesOfConsumersAtTheBound` measures that row.
- Queues: the collector no longer stops collecting the clusters it visits last when writing snapshots takes
  longer than the interval ([#272](https://github.com/Warewave-Technology/olympos/issues/272), finding 31):
  - the one write slot of a server is given back once the snapshot row is written, not after the stream and
    consumer samples, which took about three quarters of the 1.2 s a cluster of 95,000 consumers held it;
  - the clusters that have waited longest start first, where the first clusters by id took every freed slot;
  - a cluster whose collection has not started for two intervals and 90 s shows *Unknown*, with *No collection
    has started for … minutes* (`collection_error` `late` in the API), and the server logs
    `queue collection: late` once when every collection slot is busy.
- Going down past migration 00051 no longer needs about 1 GiB of database memory
  ([#273](https://github.com/Warewave-Technology/olympos/issues/273), finding 32). The new migration 00052 empties
  `queue_snapshots` on its way down, before 00051's Down rebuilds every snapshot as `jsonb` in one statement;
  the collector writes each snapshot again within an interval. 00051 is released, so it stays as it was.
- The Queues memory tests run in CI ([#274](https://github.com/Warewave-Technology/olympos/issues/274), finding
  33). They skip under the race detector, and CI ran the dev tests only with it, on an alpine PostgreSQL. The new
  `go-memory` job runs `TestDatabaseMemoryOfASnapshot` and the `…AtTheBound` tests without it, on the chart's own
  PostgreSQL (`postgresql.image`, which the CI image mirror now copies by digest), and `OLYMPOS_REQUIRE_CHART_PG`
  makes the database test fail instead of skipping on any other database.

### Upgrade notes
- Migration 00052 runs at start-up and only adds a comment to `queue_snapshots`.
- The Queues API's `collection_error` has a new value, `late`.
- On a stream's page, `filter_subjects` is now the last key of each consumer instead of the 11th; the values are
  the same (finding 35).
- Restoring a dump taken under v0.9.0-rc.1 to v0.9.0-rc.6 into the bundled PostgreSQL can be OOM-killed: those
  dumps hold the Queues snapshots as `jsonb`. Leave their rows out of the restore
  ([Restoring Olympos](docs/restore-olympos.md#2-restore-into-an-empty-database)).

## [0.9.0] - 2026-12-18

Queues ([#245](https://github.com/Warewave-Technology/olympos/issues/245), [design](docs/design/queues-nats.md),
[guide](docs/queues.md)): a read-only view of NATS with JetStream in your clusters. The agent finds NATS by an
annotation on its StatefulSet or Deployment and reads each pod's monitoring port through a new tunnel that
allows `GET` on ten monitoring paths only. Olympos never connects to NATS as a client, holds no NATS credentials
and never shows message contents. The server keeps health, streams, consumers and connections with 14 days of
samples and 90 days of hourly values, finds problems such as a consumer stuck on acks, and sends alerts with
resolved messages. Every data page also gets a refresh control
([#244](https://github.com/Warewave-Technology/olympos/issues/244)). The new agent tunnel changes
`docs/security-model.md`, so the release went through an independent security review. The review of
v0.9.0-rc.1, and the resolution of its nine findings, are in [docs/security-review-v0.9.md](docs/security-review-v0.9.md);
v0.9.0-rc.2 carried the fixes. An independent check of those fixes found that the snapshot built after decoding
was still unbounded, and the merge of connections quadratic (its appendix, *Verification of the fixes*, is in the
same document); those fixes were merged for v0.9.0-rc.3, which was not tagged. A third check of them found
that reading the bounded snapshots was not bounded, and that hostile collections could take the whole server
budget from other clusters; v0.9.0-rc.4 carried both sets of fixes. Its lab test found four defects in Queues; v0.9.0-rc.5 carried their fixes. A fourth check,
of rc.4 and rc.5, found that the subjects and consumers pages still cost far more memory than documented, and
smaller issues; v0.9.0-rc.6 carried those fixes. A fifth check, of rc.6, found that a stream's page was not bounded
like the others, and that a cluster with more accounts than `queues.maxAccounts` still kept the alerts of deleted
streams and consumers; its lab test found the bundled PostgreSQL OOM-killed under a large NATS cluster.
v0.9.0-rc.7 carried those fixes. A sixth check, of rc.7, found only Low and Info findings, and rc.7's lab test
passed, with the bundled PostgreSQL at most 363 MiB under the same NATS cluster; v0.9.0 has rc.7's code. Every
check, its findings and their resolution are appendices of the same document. The sixth check's open findings are tracked
for v0.9.1: a stream's page can hold more memory than documented when its consumers carry many short filter
subjects ([#271](https://github.com/Warewave-Technology/olympos/issues/271)); with many large clusters at limits
near their ceilings, the collector can fall behind on the last ones
([#272](https://github.com/Warewave-Technology/olympos/issues/272)); migration 00051's down migration can need about
1 GiB of database memory ([#273](https://github.com/Warewave-Technology/olympos/issues/273)); and two memory tests
do not run in CI ([#274](https://github.com/Warewave-Technology/olympos/issues/274)).

### Added
- A refresh control in the header of every data page (`docs/design/ui-refresh.md`, #244): *updated 12 s ago*,
  **Refresh** and **Auto: off**. **Refresh** (or `R` outside a text field) reads the page's data again without
  reloading the page, so filters, sort, paging, open panes, the scroll position, typed text and drafts stay, and
  the old data stays on screen; a failed read says *update failed* and keeps it. **Auto** re-reads every 15 s,
  30 s, 1 min or 5 min, remembered per page in the browser once you pick one, and waits while the tab is hidden,
  a dialog is open or a secret's draft holds a change (Refresh waits for the draft too). On the Dashboard,
  Backups, Restore tests, Vaults (index, vault, secret), Approvals (list and request), Audit, Security (every
  tab, a Kyverno policy, a namespace's NetworkPolicies, runtime incidents and sensors), Monitoring (overview and
  scenario), Reports, the Activity log and Settings › Clusters & agents.
- Queues, first part (#245, `docs/design/queues-nats.md`): the agent finds NATS. A StatefulSet or Deployment
  annotated `olympos.io/queue: nats` is listed as *Monitored* in the new **Settings › Queues**, and one that runs
  a `nats` image with a monitoring port but no annotation as *Not monitored*, with **Show annotation**. The agent
  can read a monitored pod's NATS monitoring port through a new read-only tunnel: `GET` on ten paths with
  listed parameters only, never `auth`, never ports 4222, 6222, 7422, 7222, 1883 or 8883 (`docs/security-model.md`). Nothing is
  collected yet; the Queues pages follow. `docs/install.md` has the annotation and a NetworkPolicy for the
  monitoring port.
- Queues, second part (#245): the server collects each monitored NATS cluster every 30 s through that tunnel
  (`queues.interval`, 15 s to 5 min): every pod's `/varz`, `/routez`, `/gatewayz`, `/leafz`, `/healthz` and
  `/jsz`, each stream and consumer from the server that leads it, and the connections per account. A pod that
  does not answer leaves the cluster *Degraded* and the rest is still stored. It keeps the latest snapshot,
  samples of servers, streams and consumers for 14 days (`queues.sampleRetention`) and hourly values for 90
  days (`queues.hourlyRetention`). Only a listed set of fields is stored, never an operator JWT or a URL's
  credentials. 50 streams with 20 consumers each on 3 servers take about 5.7 GiB of database at the defaults
  (`docs/configuration.md` › `queues`). The pages that show it follow.
- Queues, third part (#245, `docs/queues.md`): **Queues** in the navigation, after Monitoring. The overview lists
  the NATS clusters you can read with their health (Healthy, Degraded, Down, Unknown), servers up of expected,
  streams, consumers, JetStream storage and slow consumers, with KPIs; Kafka and RabbitMQ are shown as *later*. A
  cluster's page has Overview (servers per pod with role, uptime, CPU, memory, connections, msgs/s, JetStream store
  and routes; the JetStream card), Streams (KV buckets and object stores included, with limits and quick filters),
  Consumers, Connections (each client IP matched to its pod), Subjects, Accounts, and Alerts.
  A stream's page charts a consumer's pending and ack pending over the chosen range (1 h to 90 days) with
  markers for ack pending at its maximum, leader changes and server restarts. **Who receives a subject?** asks every
  NATS server which subscriptions receive a literal subject, and lists the streams that store it; nothing is
  published, and a user may make 10 lookups a minute. Every Queues page re-reads every 30 s by default. Reads need
  `viewer`, scoped by cluster labels.
- Queues, diagnoses and alerts (#245, `docs/queues.md`): after each collection, rules find a consumer stuck on
  acks, a growing lag, an inactive consumer, a redelivery storm, a stream near a limit (and its oldest messages
  dropped), replicas behind or without a quorum, R1 streams, slow consumers (naming the clients the server
  closed), a server or route down, a restart within a day, high JetStream storage, version skew and a collection
  that failed. They fill a cluster's **Needs attention**, the overview's **Attention** column and **Open alerts**
  KPI, the streams' Attention column and each consumer's **State**; the Connections tab has a *slow consumer*
  filter. Nine of them raise alerts (`queue.consumer_lag`, `queue.consumer_stuck`, `queue.stream_limit`,
  `queue.slow_consumer`, `queue.server_down`, `queue.route_down`, `queue.replica_behind`, `queue.storage_high`,
  `queue.collection_failed`), each with its own `_resolved` message, names and numbers only.
  `queue.collection_failed` is not sent while the agent is offline (`agent.offline` covers it). **Settings ›
  Queues** has the default alerts (thresholds, on or off, channels; operator with scope all), and a cluster's
  **Alerts** tab its open and resolved alerts and per-cluster overrides (operator on the cluster). No alert is
  routed until an operator picks a channel. The collection interval and retentions can now be changed there by
  an admin; the `queues.*` config values are the defaults.

### Changed
- Pages no longer re-read their data every 30 s on their own (Dashboard, Approvals, Backups runs and the Olympos
  database card, Monitoring, Runtime incidents, Settings › Clusters & agents): choose an **Auto** interval in the
  refresh control for that. Polls that stop when something finishes are unchanged (runs, restore tests and
  restores in progress, a change request that is applying, the install dialogs, the waiting-for-me badges).
- A vault's **Refresh** link, which reads the vault's paths and keys from the vault, is now **Refresh index**.

### Fixed
- Queues, the fixes of the rc.4 lab test, in v0.9.0-rc.5:
  - **An answer over the agent's 8 MiB cap cuts the snapshot** (Medium/High). When a server's `/jsz` for one
    account was over the cap even when read one account at a time, the streams and consumers only that server
    listed were left out without a word: the cluster stayed *Healthy*, nothing said *Partly collected*, and their
    alerts resolved with *the condition cleared* although nothing had changed in NATS. A read that a server which
    answers could not deliver now cuts the snapshot as a limit does: *Partly collected* names the server, the
    account and why (*n2 did not give /jsz for account APP (the answer is over the agent's 8 MiB cap)*), the
    server's row says *not all read*, and the findings of what is missing stay as they were, so no alert
    resolves. The same holds for `/connz` and `/accountz` (connections), and a server whose `/routez` was not
    read no longer counts as having no routes.
  - **A gap in a consumer's samples no longer resolves its lag alert** (Medium). While a consumer's server did not
    answer, its samples stopped; once the 15-minute window started in that gap the rule could not judge it, and
    the alert resolved although pending was still rising, then opened again minutes later. A window that the
    samples do not cover keeps the finding it had; so does the redelivery storm's 5-minute window.
  - **Dropped messages are counted from the first message** (Low). A new, empty stream reports first sequence 0,
    so its first message counted as one dropped (*Dropping oldest · 1 in 1h* on streams that never dropped one),
    and every later count was one too high, in the streams list and in *Stream near a limit*.
  - **A server that does not answer shows no message rate** (Low). It showed the rate of its last two samples,
    and the cluster's *Msgs/s* added it in.

### Security
- Queues, the fixes of the independent security review of v0.9.0-rc.1 (`docs/security-review-v0.9.md`), in
  v0.9.0-rc.2:
  - **A collection has limits** (High). An 8 MiB monitoring answer could name 163,454 streams, and 40 accounts of
    8 MiB each made the collector hold 16.5 GiB and could write about 77 GiB of samples a day, from any pod of an
    annotated workload. One collection now keeps at most 5,000 streams, 20,000 consumers, 500 accounts and 10,000
    connections of a NATS cluster (`queues.maxStreams`, `maxConsumers`, `maxAccounts`, `maxConnections`), reads
    at most 64 MiB of answers per pod and 256 MiB per collection, and holds at most 128 MiB once decoded, 256 MiB
    for all collections under way on a server; streams and consumers are decoded one at a time and every other
    list up to a fixed bound. What is left out shows as *Partly collected* in *Needs attention*. A panic in one
    cluster's collection is recorded as a failed collection instead of stopping the server.
  - **The agent reads only running pods** (Low): it no longer dials the last IP of a pod that has ended, which
    the network may have given to another pod, nor an IP another live pod holds.
  - **No client IP in alert messages** (Low): the slow-consumer alert's title, which became the Slack message and
    the email subject, named clients with their IPs; it names them without (the page still shows the IPs).
  - Subject lookups hold at most one of a cluster's two monitor tunnels, so they cannot make collections report
    servers down; the agent also refuses NATS's default gateway port 7222 and the MQTT ports 1883 and 8883;
    collection settings read from the database are checked against their bounds; every Queues route needs `read`;
    the fuzz test checks the monitor filter against the written policy and now covers pod resolution; every
    Queues file is on the security-model list.
- Queues, the fixes of the independent check of the rc.2 fixes (`docs/security-review-v0.9.md` › Verification of
  the fixes), merged for v0.9.0-rc.3, which was not tagged, and released in v0.9.0-rc.4:
  - **A snapshot is bounded as it is stored** (High). The limits bounded what a collection decoded, not what it
    built from it: push consumers repeated up to 32 client names each, and JSON wrote `<`, `>` and `&` as six
    bytes, so one hostile collection could still grow the server's memory by about 2 to 3 GiB and store a 63 MiB
    row that cost 200 MiB at every page load. A collection's snapshot is now at most 32 MiB as JSON, built within
    that bound, and stored without HTML escaping; each list in a stream's, consumer's or server's details keeps at
    most 8 KiB of text; a push consumer names each connection once, 10,000 client names at most in all; the
    snapshot counts against the server's 256 MiB until it is stored; and the overview reads a summary of each
    cluster instead of every snapshot whole. With the check's hostile answers a collection now grows the heap by
    at most about 160 MiB and stores at most 32 MiB, and a page that reads it costs about 70 MiB. What is cut
    shows as *Partly collected*.
  - **Matching connections to push consumers is linear** (Medium): one pod could keep a core busy for about a
    minute per collection, beyond the 90 s timeout, within the default limits. The same case now takes 0.15 s,
    and the collection's timeout stops the matching.
- Queues, the fixes of the third check (findings 13 to 15), in v0.9.0-rc.4:
  - **Reading snapshots is bounded** (High). Each page decoded the whole stored snapshot, and nothing bounded how
    many did so at once: at the 32 MiB bound, 16 page loads at once by one viewer grew the server's heap by 737 to
    1,430 MiB, over the chart's 1 GiB memory limit. At most 3 requests now read stored snapshots at once on a
    server; one that waits more than 5 s gets 503 with `Retry-After`, and the page says *Olympos is busy reading
    other large NATS snapshots* and tries again on its own. Each page reads only what it shows: PostgreSQL sends
    only the parts of the snapshot it needs, the server decodes only the fields it shows, and long lists are
    written one item at a time; the alerts pages read no snapshot. The same 16 loads now grow the heap by 1 to
    217 MiB, and one load by at most about 85 MiB (was 160 MiB). The server's Helm chart sets `GOMEMLIMIT` to
    80 % of the memory limit (`goMemLimitPercent`, or `goMemLimit`), so the heap stays under it instead of
    growing to about twice what is live.
  - **The server's budget is shared fairly** (Medium). The 256 MiB the collections under way may hold together
    were first come, first served: three hostile collections that stalled while holding 255 MiB left another
    cluster's collection with 0 streams, and that cut resolved its alerts, which opened again at the next full
    collection. Each collection may now always hold 16 MiB whatever the others hold, and they share the other
    128 MiB; one holds at most 112 MiB decoded (was 128 MiB) and its 32 MiB snapshot. In the same case the three
    hold 173 MiB and an honest cluster of 3,000 streams is collected whole. A stream or consumer missing from a
    snapshot that left something out keeps its findings, so a cut resolves no alert.
  - A snapshot's share of the server's budget is given back as soon as its collection ends, also when the
    collection's context ends before it is stored (Info).
- Queues, the fixes of the fourth check (findings 16 to 19, 21 and 22), in v0.9.0-rc.6:
  - **The subjects and consumers pages are bounded** (High). The published bound, about 85 MiB a request, was
    measured on a row of streams only. With a row of 36,000 connections of 32 subscriptions each, within the
    32 MiB bound, one subjects page grew the server's heap by 474 MiB and three at once by 1,466 MiB, over the
    chart's 1 GiB memory limit; the consumers page grew it by up to 349 MiB for three. The subjects page is now
    filtered, sorted and paged on the server, like the connections page: each subscription is kept as 12 bytes and
    its key, and only the rows of the page are built (`…/subjects` takes `sort`, `order`, `page`, `per_page` and
    `inboxes`, and answers `total`, `accounts` and `inboxes`). The consumers page decodes the consumers one at a
    time and lists them without their filter subjects, which a stream's page still has; the connections page, a
    series and *Who receives a subject?* decode one connection or consumer at a time and keep only what they show.
    One request now grows the heap by at most about 81 MiB and three at once by about 220 MiB; the numbers of each
    page are in `docs/configuration.md`.
  - **The subject lookup cannot keep the read slots** (Medium). It wrote its answer in one of the 3 read slots
    without the pages' 30 s deadline: a client that sent three lookups and never read the answers kept every
    slot, and every Queues page answered 503 for everyone, for as long as it kept its connections open. Its
    answer must now be written within 30 s too.
  - **A cut of connections no longer keeps the alerts of deleted streams and consumers** (Medium). Any cut of a
    snapshot kept the findings of every missing stream and consumer, so on a cluster cut every time (more
    connections than `queues.maxConnections`, a `/connz` that keeps failing) the alerts of a deleted stream or
    consumer never resolved. Each cut now says what it may have left out (streams and their consumers,
    consumers, or connections only; every account or some), and keeps only those findings.
  - **An account the agent cannot ask about cuts the snapshot** (Low). An account named with a space or a letter
    outside ASCII, which NATS allows, cannot be asked about in `acc=`: its connections, and its streams and
    consumers when the server's whole `/jsz` was over the 8 MiB cap, were left out without a word. *Partly
    collected* now says so (*n2 cannot be asked for /jsz for account …*).
  - **`goMemLimit` is checked** (Low). A value in Kubernetes' units (`800Mi`) made the server crash-loop on
    *malformed GOMEMLIMIT*, and a bare number meant bytes. The chart now fails the install unless the value is
    in Go's units (`800MiB`) or `off`, and holds `goMemLimitPercent` to 1–100.
  - **Dropped messages are not counted across a stream created again** (Low). A stream deleted and created
    again under its name within the hour counted the old stream's sequence against the new one's (1,000,499
    *dropped* for 502); the count now sums the first sequence's rises from one sample to the next.
- Queues, the fixes of the fifth check (findings 24 to 28) and of the rc.6 lab test, in v0.9.0-rc.7:
  - **The database's memory is bounded** (rc.6 lab test). With a NATS cluster of 9,000 connections, a 13 MB
    snapshot, the bundled PostgreSQL (1 GiB) was OOM-killed four times in 22 minutes. PostgreSQL parsed the
    snapshot's `jsonb` into a tree of 15 to 30 times its size on every write, and on every page that read a part
    of it, and each pooled connection's backend kept much of that memory after: 117 MiB for that snapshot, and up
    to 804 MiB for one at the 32 MiB bound, measured on the chart's PostgreSQL 16.11. The snapshot is now stored
    as `json`, each part in its own column, which PostgreSQL checks without building a tree; one snapshot is
    encoded and written at a time per server (the server itself held up to eight encoded at once, 256 MiB), and a
    connection that wrote or read one of 1 MiB or more is closed after, so its
    backend gives its memory back. A backend now writes a snapshot at the bound in at most 131 MiB and reads it
    in at most 67 MiB (the lab's in 47 and 24 MiB), and keeps 0 to 4 MiB after. `docs/configuration.md` says what
    the database holds.
  - **A stream's page is bounded** (Medium). It kept and built every consumer of the stream whole, so a stream
    with most of the cluster's consumers cost +183 MiB for one request and +419 MiB for three, about twice the
    published bound. It now keeps them compactly and writes them one at a time: +76 MiB and +218 MiB.
  - **More accounts than `queues.maxAccounts` no longer keep the alerts of deleted streams and consumers**
    (Medium). The *accounts: N listed, M read* line cut everything, on every collection of such a cluster. The
    accounts past the limit now cut only their connections, and their streams and consumers only where a server
    read `/jsz` one account at a time.
  - **A cut for account names the agent does not ask about covers every account it left out** (Low). It named
    the accounts as `/accountz` gave them, the streams as the snapshot stores them, so a name with a trailing
    space, a control character or over 255 bytes, or past the 100th, resolved the alerts of its deleted streams
    and consumers. It now names them as the streams carry them, and covers every account past 100 such names.
  - **A page number past the end answers 422** (Low). On the subjects and connections pages, a `page` whose
    offset overflowed made the server panic and log a stack trace; `page` is now 1 to 1,000,000.
  - **`goMemLimit` and `goMemLimitPercent` are checked further** (Info). The chart refuses a `goMemLimit` under
    `64MiB` (`0B` kept the garbage collector running) or over `1024TiB` (the server crash-looped), and a
    `goMemLimitPercent` that is not a number or gives under `64MiB`; `--set goMemLimitPercent=80.9` sets
    `828MiB` again, as in rc.5, instead of nothing.

### Upgrade notes
- Migration 00051 (v0.9.0-rc.7) moves the latest NATS snapshot from `jsonb` into one `json` column per part; it
  converts the stored snapshots, and its down migration puts them back. Upgrading from v0.8 it has nothing to
  convert. For anyone who ran a release candidate before rc.7: the down migration, and restoring a dump taken
  under rc.1 to rc.6, parse the snapshots as `jsonb` again: with snapshots near the 32 MiB bound that took
  about 1 GiB of PostgreSQL memory, the bundled PostgreSQL's whole limit; empty `queue_snapshots` first, or leave it out of the
  restore, and the next collection writes it again
  ([#273](https://github.com/Warewave-Technology/olympos/issues/273)).
- Migrations 00048 to 00050 add the Queues tables. The 14-day samples (`queue_server_samples`,
  `queue_stream_samples`, `queue_consumer_samples`) are the first tables partitioned by day; the server creates
  the next days' partitions and drops the oldest day whole. Nothing is stored until a NATS workload is annotated.
- Plan the database size for Queues before annotating a large NATS cluster: 50 streams with 20 consumers each on
  3 servers take about 5.7 GiB at the defaults (`docs/configuration.md` › `queues`). A NATS cluster with more
  than 5,000 streams, 20,000 consumers, 500 accounts or 10,000 connections is collected in part and says so; raise
  `queues.maxStreams` and the other limits in the config file if it should be read whole.
- Anyone who can annotate a Deployment or StatefulSet in a connected cluster turns on its collection; restrict
  who may if that matters (`docs/security-model.md` › Queues › Residual risks).
- Queues needs the v0.9 agent: an older agent neither finds NATS nor opens the monitoring tunnel. If the NATS pods
  restrict ingress, allow the agent's namespace to the monitoring port only (`docs/install.md`).
- No `queue.*` event is routed after the upgrade. An operator picks the channels in *Settings › Queues*; that
  routes each alert and its `_resolved` message.
- The server's Helm chart now sets `GOMEMLIMIT` to 80 % of `resources.limits.memory`. Set `goMemLimitPercent: 0`
  to leave it out, or `goMemLimit` to choose it; on systemd, set `GOMEMLIMIT` in `/etc/olympos/environment`
  (`docs/configuration.md`).
- Pages no longer re-read their data every 30 s on their own. Users who relied on that pick an **Auto** interval
  in the refresh control; the choice is kept per page in the browser.

## [0.8.1] - 2026-12-15

A native ClickHouse backup of a `Replicated` table that had been altered could fail while its manifest was built,
and a restore's progress could go back to an older write. The independent security review of the ClickHouse fix,
and the resolution of its three findings, are in [docs/security-review-v0.8.1.md](docs/security-review-v0.8.1.md);
v0.8.1-rc.1 was tested in the lab. v0.7.3 has the same ClickHouse fix ([0.7.3](#073---2026-12-15)).

### Fixed
- A native ClickHouse backup failed with *native manifest: clickhouse: native backup metadata not read:
  "…/data/\<db\>/\<table\>/\<part\>/metadata_version.txt" was not kept*. A part's `metadata_version.txt` holds
  the table's metadata version as a number, which each `ALTER` of a `Replicated` table raises. A part whose row
  count is that number has a `count.txt` with the same bytes, and ClickHouse stores identical files of a backup
  once: the `count.txt` became a reference to the `metadata_version.txt`, whose body the endpoint did not keep, so
  the rows of that part could not be counted and the run failed. The endpoint now keeps each part's
  `metadata_version.txt` (a few bytes), as it keeps its `count.txt`. Since v0.4.0.
- An incremental of such a table failed with *"…/count.txt" is in the base, and the base has no rows for a
  count.txt of its size and checksum* when a new part's row count matched a `metadata_version.txt` of the base and
  no `count.txt` there: ClickHouse takes the bytes from the base, and the manifest now reads them from the base
  copy that holds them. Since v0.4.0.
- Restore tests and restores: an older progress write no longer overwrites a newer one. When the server stops
  waiting for a progress write (the heartbeat stops before the last write, or a write times out), the database
  can still run that write, after a later one. A restore test that failed fast could then show phase `start` and
  no failed phase, so the UI did not mark the step that failed (its status and error were right). A restore's
  progress could likewise go back to an older phase or fewer created databases (its result was right). Each write
  now carries its writer and its number, and a write older than the progress already there leaves that progress.
  The API does not show these two fields (#233).

### Security
- `internal/ingest` and the native manifest changed: the endpoint keeps the body of a run's own
  `data/…/metadata_version.txt` (64 bytes at most, as a `count.txt`), which ClickHouse may read back with the run's
  credential as its other kept bodies; an incremental's manifest reads, from the verified base chain, the object of
  the base that holds a `count.txt`'s bytes when they are not a `count.txt` of the base (64 bytes at most, a data
  file the base's signed manifest lists and wrote whole).
- The independent security review of the change found three issues, all fixed before v0.8.1-rc.1
  ([docs/security-review-v0.8.1.md](docs/security-review-v0.8.1.md)): the manifest now reads a `count.txt`'s
  bytes where ClickHouse reads them, the first file of a run listed with its size and checksum, so a crafted
  `.backup` cannot make it sign rows that `RESTORE` does not give (finding 1, Low, partly there since v0.4.0);
  each size and checksum is resolved and read once (finding 2, Low); and only a data file is read as a count,
  at most 64 bytes, and its bytes are never quoted in an error (finding 3).

### Upgrade notes
- No migration and no configuration change.
- A job whose runs failed with these errors succeeds on its next run, full or incremental. An incremental on a base
  taken before the upgrade works too: the base's bytes are read from its copy.

## [0.7.3] - 2026-12-15

A native ClickHouse backup of a `Replicated` table that had been altered could fail while its manifest was built.
The fix is v0.8.1's ([#234](https://github.com/Warewave-Technology/olympos/pull/234)). The independent security
review of the fix, and the resolution of its three findings, are in
[docs/security-review-v0.8.1.md](docs/security-review-v0.8.1.md); v0.7.3-rc.1 was tested in the lab.

### Fixed
- A native ClickHouse backup failed with *native manifest: clickhouse: native backup metadata not read:
  "…/data/\<db\>/\<table\>/\<part\>/metadata_version.txt" was not kept*. A part's `metadata_version.txt` holds
  the table's metadata version as a number, which each `ALTER` of a `Replicated` table raises. A part whose row
  count is that number has a `count.txt` with the same bytes, and ClickHouse stores identical files of a backup
  once: the `count.txt` became a reference to the `metadata_version.txt`, whose body the endpoint did not keep, so
  the rows of that part could not be counted and the run failed. The endpoint now keeps each part's
  `metadata_version.txt` (a few bytes), as it keeps its `count.txt`. Since v0.4.0.
- An incremental of such a table failed with *"…/count.txt" is in the base, and the base has no rows for a
  count.txt of its size and checksum* when a new part's row count matched a `metadata_version.txt` of the base and
  no `count.txt` there: ClickHouse takes the bytes from the base, and the manifest now reads them from the base
  copy that holds them. Since v0.4.0.

### Security
- `internal/ingest` and the native manifest changed: the endpoint keeps the body of a run's own
  `data/…/metadata_version.txt` (64 bytes at most, as a `count.txt`), which ClickHouse may read back with the run's
  credential as its other kept bodies; an incremental's manifest reads, from the verified base chain, the object of
  the base that holds a `count.txt`'s bytes when they are not a `count.txt` of the base (64 bytes at most, a data
  file the base's signed manifest lists and wrote whole).
- The independent security review of the change, shared with v0.8.1, found three issues, all fixed before
  v0.7.3-rc.1 ([docs/security-review-v0.8.1.md](docs/security-review-v0.8.1.md)): the manifest now reads a
  `count.txt`'s bytes where ClickHouse reads them, the first file of a run listed with its size and checksum, so a
  crafted `.backup` cannot make it sign rows that `RESTORE` does not give (finding 1, Low, partly there since
  v0.4.0); each size and checksum is resolved and read once (finding 2, Low); and only a data file is read as a
  count, at most 64 bytes, and its bytes are never quoted in an error (finding 3).

### Upgrade notes
- No migration and no configuration change.
- A job whose runs failed with these errors succeeds on its next run, full or incremental. An incremental on a base
  taken before the upgrade works too: the base's bytes are read from its copy.

## [0.8.0] - 2026-12-15

Vaults v2 ([#203](https://github.com/Warewave-Technology/olympos/issues/203), [design](docs/design/vaults-v2.md)):
a change request changes one secret, and all of its keys are written as one new version; at most one request is
open per secret; the server checks a change before it is sent and again on submit and on approve; the maker
confirms a change to a production secret; a value the maker wrote before needs acknowledging, and the approver
sees any value written before; fingerprints are shown only to a request's maker and deciders while it is open.
The Vaults screens are new: a vaults table, a vault's secrets as a data table, a secret's key and version
history, a draft kept only in the browser, review, and an approve page. `docs/security-model.md` changed, so the
release went through an independent security review ([docs/security-review-v0.8.md](docs/security-review-v0.8.md))
and two release candidates tested in the lab: v0.8.0-rc.1, and v0.8.0-rc.2 with the fixes of rc.1's lab test and
v0.7.2 (rebuilding `Replicated` databases from a native ClickHouse backup, and a ClickHouse that hangs up after
sending a backup's file no longer stops the backup; [0.7.2](#072---2026-12-15)), tested after an upgrade from
v0.7.2.

### Added
- `GET /api/v1/vaults/{id}/secrets` lists a vault's secrets one page at a time, filtered and sorted on the server
  (#203, [design](docs/design/vaults-v2.md)): by path or key name (`q`), `mount`, `folder`, `status` (`waiting`,
  `drift`, `never_changed`) and the time of the last change (`changed_after`, `changed_before`), sorted by path,
  keys, version, last change (the default, newest first), who wrote it or status, 10, 25, 50 or 100 to a page. Each
  row says who wrote the current version (`olympos` with the request, its maker and approver; `imported` when it
  existed before Olympos managed the mount; otherwise `outside`) and whether a change request is open on it. The
  answer also counts the vault's waiting secrets, secrets in drift and secrets not changed in 180 days, and lists
  its folders. Key names are counted, never listed, and no value is read ([SPEC §11.2](SPEC.md#112-browsing)).
- A secret's keys and versions say who wrote them: each version has its writer, its state (`kept`,
  `soft_deleted`, `destroyed`) and, when Olympos wrote it, the keys its request created, replaced or deleted
  (`keys_changed`); each key has the last version Olympos wrote it in, when, through which request, and where it
  came from (`olympos`, `imported`, or `unknown` when a version written outside Olympos may have set it). The
  secret also carries its environment and the open change request on it (`open_request_id`).
- Vaults carry their environment, from the cluster label `env`, and the number of open change requests on them
  (`waiting`); vault search also finds a secret by a key name, and its hits carry the environment too.

  The request page shows the checker the form and the databases that are `Replicated` in the backup
  ([Restore › A native backup](docs/restore.md#a-native-backup)).

### Changed
- The Vaults screens are new (#203, #212, [design](docs/design/vaults-v2.md),
  [Getting started](docs/getting-started.md#8-change-a-secret-with-approval)). **Vaults** lists the vaults with
  their environment, status, secrets and waiting requests. A vault has the tabs *Secrets* (filtered, sorted and
  paged on the server), *Requests* and *Connection*, where an admin configures it. A secret shows its keys and
  versions, who wrote each, and *Destroy old versions…*. *Change this secret* opens a draft of several keys at
  once: each new value is typed twice in masked fields that keep line breaks (a PEM stays intact) and stays in the
  browser until *Review*, which sends it to the server's checks; they fingerprint it in memory and store nothing.
  A value is never put in the URL, the browser's storage or a log. The review shows each change with its
  fingerprint and the server's checks (*Checked before sending*), asks why, and on a production cluster asks to
  confirm *I am changing a production secret*. Once sent, the secret is locked until the request is decided, and
  its maker can *Withdraw* it. Approvers decide on the request's own page, whose button names the environment
  (*Approve and write to production*).
- The old two-pane Vaults page is removed, and on **Approvals** a Vault change request opens its own page instead
  of the side pane. Old links still work: `/vaults?vault=<id>` opens the vault's page, with `mount` and `path` the
  secret's page, and `/approvals?cr=<id>` the request's page.
- Vault change requests: one request changes one secret (#203, [design](docs/design/vaults-v2.md)). A request
  holds any number of key changes on one mount and path, written as one new version, all or nothing; a request
  with items on several paths is refused (422), and `destroy_history` is the only item of its request. Before,
  two requests on one secret carried the same base version, so the second always failed its check-and-set after
  it was approved.
- At most one change request is open on a secret (*pending*, *approved* or *applying*). Opening a second one
  answers 409 `path_locked` with the open request's `open_request_id`; its maker frees the secret by withdrawing
  it. The database enforces the lock (the partial unique index `change_requests_path_open`), so two requests sent
  at once cannot both open.
- New `POST /api/v1/change-requests/preflight` runs the checks of a draft without sealing or storing it: the
  secret is still at the draft's base version, no other request is open on it, at least one person can approve
  (counted with the rule approve itself runs), no new value is one the maker wrote there before, and when the
  request would expire. New values are read only to fingerprint them in memory, and the justification is not
  required yet. It fingerprints at most 50 values at once and then 30 a minute per person and server process
  (429 `rate_limited`), answers 503
  `vault_unreachable` when the vault cannot be read, and writes an activity row `cr.preflight` without values or
  fingerprints. Submit runs the same checks and
  refuses with 409 `path_locked` or `base_version_moved`, or 422 `no_eligible_approvers`,
  `production_confirmation_required` or `reuse_not_acknowledged`; it takes `production_confirmed` and
  `reuse_acknowledged`.
- Change requests carry their environment, from the cluster label `env`: `prod` or `production` is
  *Production*, `staging` or `stg` *Staging*, any other value itself, and a cluster without the label *No env*.
  *Production* and *No env* count as production: a request there needs `production_confirmed`, which is stored
  with it. Change requests also carry their `mount` and `path`.
- Approving checks the base version again, under the vault lock. If the secret changed since the request was
  opened, the request fails with `failure_code` `conflict` and nothing is written (*The secret changed to vN since
  this request was opened; nothing was written*). A check-and-set refusal from Vault is `conflict` too, no longer
  `apply_error`. The approver sees `reuse_warnings`: a new value equal to one Olympos wrote on the key before,
  with the version that held it, never a fingerprint.
- A change item's fingerprint is shown only to the request's maker and to whoever may decide it, and only while
  the request is open; the `cr.opened` activity entry no longer records fingerprints, and `GET /activity` neither
  returns nor searches the fingerprints that entries of earlier versions recorded ([Security model](docs/security-model.md#vault-change-requests-fingerprints-and-the-reuse-check)).
- Slack: `cr.opened` lists the change, key names and operations only, never values: the fields *Vault*,
  *Cluster*, *Environment*, *Secret* and *Changes*, one line per key (`~ db_password`, `+ webhook_secret`,
  `− webhook_url`). Before, it carried a link only. The new event `cr.expiring` (warning tone) fires once, 12 hours
  before a pending request expires (*Change request expires in N hours*, the hours left rounded up), with the
  same fields without *Changes*
  ([Events](docs/findings-and-events.md#events-and-notifications)).
- A secret's `pending_change_requests` counts the change requests open on its mount and path (*pending*,
  *approved* or *applying*). Before, it counted the *pending* requests with an item on the secret. Requests opened
  before this version that span several paths have no path, so they are not counted and do not show the secret
  as waiting in the list; they are decided or expire within the TTL (72 hours by default).

### Deprecated
- `GET /api/v1/vaults/{id}/tree`: use `GET /api/v1/vaults/{id}/secrets`. The tree stays in this release and is
  removed in the next one.

### Fixed
- Restore tests: a test run records the version line it ran, `line` (`restore_test_runs.line`, and `line` in the
  API's test run). v0.7.1 already runs a PostgreSQL backup on its `pg_dump`'s line, but records only the backup's
  `server_version`. The result now names the test server's line, and the job's image list
  (`GET …/restore-test/images`) follows the line its latest test ran, not the backup server's.
- Found in the v0.8.0-rc.1 lab test: the maker's reuse check said *No fingerprint matches a value Olympos wrote
  on these keys before* while it compares only the maker's own values; it now says so. The approve page's *Secret
  is still at vN* says it is Olympos's last read of the vault (approving reads Vault itself). The vault and secret
  pages wrote `page` and `per_page` to the URL quoted (`page=%222%22`); they are numbers now.

### Security
- The independent v0.8 security review and the resolution of each of its 8 findings:
  [docs/security-review-v0.8.md](docs/security-review-v0.8.md). Four are fixed (the entries below), three are
  documented and one is accepted. Production clusters must be labelled exactly `env=prod` or `env=production`;
  any other value, such as `prd` or `live`, is not treated as production, and a missing label is
  ([Access › Scopes](docs/access.md#scopes)). Zeroing a value in preflight and submit is best effort. A
  fingerprint shared out of band lets anyone who can change that secret test guesses while the value is current,
  and an approver who quotes a reuse warning to the maker confirms their guess; the submitted step and the
  approve page say so ([Security model](docs/security-model.md#vault-change-requests-fingerprints-and-the-reuse-check)).
- A change request's fingerprint is bound to where the value goes (findings 1 and 4): the HMAC covers its own
  domain, the vault, mount, path and key, then the value. Before, it was the same for a value on every vault, so a
  `vault-maker` on any vault could test guesses against a fingerprint of another vault's secret. Requests stored
  before keep their fingerprints, compared in the old form in memory only, until a submitted value equals one;
  that row then gets the bound form.
- Preflight's limit counts the values it fingerprints, not calls (finding 1): one call could fingerprint 50 values,
  so the stated bound of 30 guesses a minute was 1,500. It is now 50 values at once, then 30 a minute, per person
  and server process, checked before the vault is read.
- Calls refused by preflight's limit write at most one `cr.preflight` row a minute per person, with the number of
  calls refused, instead of one each (finding 3).
- The `cr.opened` activity row and the request's `opened` event record whether the maker confirmed a production
  change and the environment's label (finding 8); before, only a column that a down migration drops kept it.

### Upgrade notes
- Migration 00047 adds `fingerprint_version` to `change_items`. Rows written before it are version 1 and keep
  their fingerprint until a submitted value equals one; that row then gets the bound form. New ones are
  version 2.
- Migration 00046 adds `line` to `restore_test_runs`. Tests that ran before it have none, and their line is
  their `server_version`'s.
- Migration 00045 adds the request's `mount`, `path`, `base_version`, `production_confirmed` and
  `expiring_notified_at` to `change_requests`, and the path lock. It routes `cr.expiring` to every channel that
  already gets `cr.opened`.
- A request with items on several paths is now refused (422). A script or client that sent several secrets in
  one request sends one request per secret.
- Requests opened before the upgrade finish under the old rules: one that spans several paths, or that is the
  newer of two open requests on one path, stays outside the lock and is not base-checked on approve (the
  check-and-set of the write still guards it); it is decided or expires within the TTL (72 hours by default).
  Its fingerprints stay in the old form, so during that time a reuse warning between it and a v0.8 request on
  one of its paths can be missed; nothing is disclosed.

## [0.7.2] - 2026-12-15

Native ClickHouse restores rebuild the system a backup was taken from, `Replicated` databases included, and a
restore test does so on its test server. A native backup no longer fails when ClickHouse hangs up after a PUT's
body. The independent security reviews of v0.7.2-rc.1 and of the native upload fix, and the resolution of every
finding, are in [docs/security-review-v0.7.2.md](docs/security-review-v0.7.2.md).

### Added
- Native ClickHouse restores rebuild `Replicated` databases ([design](docs/design/clickhouse-replicated-databases.md)).
  A request has two forms, `native_form` in the API and *How the restore lays it out* in the dialog:
  - **as in the backup** (the default) rebuilds the system the backup was taken from: every database and table as
    the backup has it, `Replicated` ones on their own Keeper paths. The check refuses it, on that field, when a
    selected database exists on the target or a Keeper path the restore would use exists on the target's Keeper
    (a target that shares the live source's Keeper would join its replica sets); the restore checks again right
    before its `RESTORE` and reads the paths again after it;
  - **next to the source**, today's layout: `Atomic` databases and every Replicated table on Olympos's own Keeper
    path. A `Replicated` database of the backup is restored into an `Atomic` one.

  The request page shows the checker the form and the databases that are `Replicated` in the backup
  ([Restore › A native backup](docs/restore.md#a-native-backup)).

### Fixed
- A native ClickHouse backup could fail with *upload data/…: upload …: context canceled* when ClickHouse closed a
  PUT's connection after sending its whole body and before Olympos answered (its own S3 request timeout, then a
  retry; its BACKUP ending): the endpoint took the cut upload for a failed destination, detached it and stopped
  the run. Such an object is now dropped on every kind of destination, NFS included, the run goes on, and the PUT
  ClickHouse sends again stores it. A destination that failed before the client hung up is still detached and
  named. When a run does stop because no destination took an object, the server log keeps what the target's
  backup said. Since v0.4.0.
- A restore test of a native ClickHouse backup that holds a `Replicated` database always failed with *the backup
  cannot be restored on the test server: a native restore cannot create these databases …*. A test now restores
  as in the backup, as a disaster recovery would, onto its server's own Keeper.
- A logical ClickHouse restore restores a `Replicated` database of the backup into an `Atomic` one, with a note,
  instead of refusing it. The native refusal no longer advises the logical method, which refused it too.
- A native ClickHouse restore (or restore test) of several databases failed with *RESTORE refused: Code 62
  SYNTAX_ERROR* when a database other than the last left objects out: ClickHouse takes an `EXCEPT TABLES` list on
  the last `DATABASE` of a statement only. The restore now runs the databases that leave nothing out with the
  first one that does, and each other such database in a `RESTORE` of its own (ids `<request id>-2`, …, in
  `system.backups`). Since v0.4.0.

### Security
- The independent security review of v0.7.2-rc.1 and the resolution of each of its five findings:
  [docs/security-review-v0.7.2.md](docs/security-review-v0.7.2.md). All five are fixed in v0.7.2-rc.2:
  - as in the backup, a Keeper path that lies inside the node of a live replicated table or database on the
    target's Keeper (for example `/clickhouse/tables/live/replicas/x`) is refused, as one that exists is: the
    restored object would have been one more, dead, replica of that live object (finding 1, Medium);
  - a path that names `{database}`, `{table}` or `{uuid}` is refused on a target that defines a macro of that
    name, which ClickHouse would put there instead (finding 2);
  - a restore that runs several `RESTORE` statements checks the databases and Keeper paths of each later one again
    right before it, and when that check refuses, a database that appeared meanwhile keeps what is in it
    (finding 3);
  - a `Replicated` database whose path holds macros or `{uuid}` is restored as in the backup and passes the checks
    after the `RESTORE`; a database with a `{uuid}` path that kept the backup's UUID fails it (finding 4);
  - next to the source, with a `Replicated` database in the backup, an existing database that is not `Atomic` is
    not restored into (finding 5).
- The independent review of #223 (the cut upload, in v0.7.2-rc.2) found that on NFS the dropped object was still
  written, so the PUT sent again failed as *already exists* and stopped the run (Medium), and that a destination
  that failed while the client hung up was not named (Low). Both are fixed in v0.7.2-rc.3, with the failure paths'
  tests: [docs/security-review-v0.7.2.md](docs/security-review-v0.7.2.md#the-cut-upload-223).

### Upgrade notes
- No migration and no configuration change.
- A native ClickHouse request without `native_form` is now **as in the backup**. Its check refuses a target where
  a selected database exists (before, an existing empty database was restored into) or that shares a Keeper path
  of the backup with another system; send `native_form: next_to_source` for today's layout. A request opened
  before the upgrade keeps its layout.
- As in the backup, the request's ClickHouse credential needs `SELECT` on `system.zookeeper`, `system.macros` and
  `system.server_settings` on the target, and the target the `{shard}` and `{replica}` macros the paths use.

## [0.7.1] - 2026-12-14

A restore test of a PostgreSQL backup failed every time when the backup's `pg_dump` was newer than its server:
a host with `pg_dump` 16 and 17 only, the packages' recommended clients, dumps PostgreSQL 15 with `pg_dump` 16.
The test now runs the `pg_dump`'s major.

### Fixed
- Restore tests: a test of a PostgreSQL backup that a newer `pg_dump` wrote than the server's major runs that
  `pg_dump`'s major (#208). Olympos dumps with the closest `pg_dump` it has at or above the server's, so a host
  with `pg_dump` 16 and 17 only dumps PostgreSQL 15 with 16; a dump restores only into its `pg_dump`'s major or
  newer, and every test of such a backup failed on the image approved for 15 with *the backup was made by
  pg_dump 16; the target runs PostgreSQL 15 … nothing was written*. The test now runs PostgreSQL 16 and its notes
  say why, and what to install for backups that restore into 15
  ([Restore tests](docs/restore.md#restore-tests)). A test run's `server_version` stays the backup's server; the
  image it ran is that of the test's line.
- Package installs: the PostgreSQL step says to install the `pg_dump` of every older PostgreSQL major you back up,
  for backups that restore into that major ([Install with packages](docs/install-systemd.md#2-olympos-own-database-local-postgresql)).

### Upgrade notes
- No migration and no configuration change.
- A job pinned to an image of its server's line whose backups a newer `pg_dump` wrote fails its tests with
  *\<image\> is not approved for PostgreSQL \<line\>*: choose the default image, or an image approved for that
  line.
- To keep backups of an older PostgreSQL restorable into that major, install its `pg_dump` where Olympos runs
  (the container image already has 13–17); the next backup uses it.

## [0.7.0] - 2026-12-11

Restore tests: a backup job can restore its latest backup on a schedule into a throwaway PostgreSQL or ClickHouse
server on a restore runner, a VM with Docker next to the server, check what was restored, and have the server
removed. The restore runner is on the security-model list, so the release went through an independent security
review ([docs/security-review-v0.7.md](docs/security-review-v0.7.md)) and two release candidates tested in the lab:
v0.7.0-rc.1, and v0.7.0-rc.2 with the fixes of rc.1's lab test.

### Added
- Restore runners, the foundation of [restore tests](docs/design/restore-tests.md) (#182): *Settings › Restore
  runners* adds a VM with Docker that starts a throwaway PostgreSQL or ClickHouse server on request and removes
  it afterwards. The runner (`olympos-runner`) only dials out to the gateway, with an identity of its own, and
  refuses to start a server unless Docker remaps users (`userns-remap`) and its data root is on XFS with
  `pquota`, which bounds each run's disk: the run's volume by its disk limit, the database container's writable
  layer by the new `runner.yaml` key `limits.rootfsBytes` (2 GiB by default), and both containers' logs by
  Docker's `local` driver (3 files of 10 MB). A restored server has no network, the admin password is sealed to the
  runner's stream and enforced inside the container, and only an admin may add, revoke or delete a runner or
  approve an image. New events `restore_runner.offline`, `restore_runner.online` and
  `restore_runner.duplicate_connection`, the setting `restoreRunners.offlineAlertAfter` and the endpoints under
  `/api/v1/restore-runners`. The release carries the runner package (`olympos-runner` `.deb`, `.rpm` and
  tarball) next to the server's. See [Installing a restore runner](docs/install-runner.md) and the new
  [security model](docs/security-model.md#restore-runners-production-data-on-a-vm-with-docker) section.
- [Restore tests](docs/restore.md#restore-tests) (#182). A PostgreSQL or
  ClickHouse (logical or native) backup job with `restore_test` set restores its latest backup into a throwaway
  server on a restore runner on a schedule (weekly by default, at most once a day), checks what was restored, and
  has the server removed. ClickHouse tables are compared with the backup's row counts; every PostgreSQL table of
  the dump must exist and be readable, and its rows are counted. PostgreSQL tests restore as a test user without
  superuser (without publications and subscriptions) unless the job sets `as_superuser`. What the test server
  cannot test, such as an extension the image lacks, makes a test *partly tested*, a success with a warning, as
  long as a table of every database was read; a database of which no table was read fails the test. Tests come
  after restore requests and backups: a test takes a restore slot only while both are free, and never the last
  ingest session. A data removal the runner does not confirm is a pending cleanup, and that runner takes no test
  until it is done. New endpoints `POST /api/v1/backup/jobs/{id}/restore-test/run` (*Run test now*),
  `GET /api/v1/backup/jobs/{id}/restore-test/fit` and `GET /api/v1/restore-test-runs`; `restore_test` and
  `last_restore_test` on backup jobs; per-table results (`table_results`) in a test's result, and in the result of
  a ClickHouse restore request too. New events `restore_test.succeeded` (opt-in, like `backup.succeeded`),
  `restore_test.failed`, `restore_test.cleanup_failed`, `restore_test.cleanup_abandoned` and
  `restore_test.cleaned_up`, the settings `restoreTests.startWindow` and `restoreTests.perRunner`, and the
  metrics `olympos_restore_test_runs_total`, `olympos_restore_test_last_success_timestamp_seconds`,
  `olympos_restore_runner_up` and `olympos_restore_test_cleanup_pending`.
- Restore tests in the UI (#182). The backup wizard's *Destination & schedule* step has a *Test restores* section:
  the schedule (weekly by default), the time zone, the maximum duration, all or some databases, the image (a
  choice only when an admin approved more than one for the backup's version line, or the job is pinned to one),
  *Restore as a superuser* for PostgreSQL, and whether the latest backup fits on a restore runner. *Backups ›
  Jobs* has a *Restore test* column with the last test's result, why it failed, was missed or was partly tested,
  or when it ran and how old its backup was when the test started, *Cleanup pending* while the data of any test of
  the job may still be on a runner (`last_restore_test.cleanup_pending`), and *Run test now* next to *Run now*
  (disabled, saying why, for a paused or disabled job). The badge opens the job's test history
  (*Backups › Restore tests*), where each test opens its result: the backup and its age, the runner and the
  image, the five steps, every database and table with its rows, the notes, what was left out and the removal.
  Events of a test link to its result. *Settings › Restore runners* names each pending cleanup, with a link to
  its test. New endpoint `GET /api/v1/backup/jobs/{id}/restore-test/images`; a PostgreSQL test restored as the
  test user notes in its result that roles, owners and privileges were not tested.
- The backups report has a *Restore tests* section (template 4): per job with tests on, its last test, the result
  and the age of the backup it proved, the worst first; failed tests and pending cleanups also go to *Needs
  attention*. *Restore-tested (90 d)* now also counts a database whose job's restore test passed or was partly
  tested, in the KPI, the *By engine* column and the untested list. Archived reports keep their numbers; the
  first report after the upgrade works out the previous period again for its trend, restore tests counted
  ([Scheduled reports](docs/reports.md#restore-tests-on-the-backups-page)).
- A restore test whose server ran out of disk says so on the first line of its error (#182): *The test server ran
  out of disk: it had 1.0 GiB, the backup's size × 4 plus 10% (at least 1 GiB). This backup restores larger than
  Olympos estimates.* The size is the disk the server got and the factor the engine's estimate (× 4, × 3 or
  × 1.5). When the server itself stopped, the runner now says why: `disk_full` (its volume at its quota) or
  `oom_killed`, new `ServerFailed` codes next to `container_exited`, and the test's error is that sentence alone,
  or *The test server ran out of memory: it had …*; otherwise the restore's own error follows on the next line
  ([Results](docs/restore.md#results)).
- Restore tests read better (#182). A test whose image fails says what to do on its own, *PostgreSQL 15 has no
  approved image (Settings › Restore runners)*, without a prefix that pushed it out of the one line *Backups › Jobs*
  shows. A PostgreSQL test as the test user no longer repeats the restore requests' note that the credential is not a
  superuser: its result says what was not tested. The wizard's fit line shows the disk a test books, as the server
  books it (the estimate plus 10%, at least 1 GiB), so a small backup says *about 1 GiB*. *Backups › Jobs* has no
  *Status* column any more: a paused or disabled job says so in *Next run*. *Schedule* shows the cron, its readable
  form and the time zone, and *Est. monthly* the transfer with its cost under it, for every job at every width.
- Revoking a restore runner writes `restore_test.cleanup_abandoned` to the activity log for each test whose data
  stays on its VM, by the admin who revoked it; the event was already sent. The wipe in
  [Installing a restore runner](docs/install-runner.md#9-revoke-and-wipe-a-runner) is one bash block of `sudo`
  commands that also removes a disk check left behind, and works for an admin who is not `olympos-runner`.
  `scripts/package.sh` builds the runner's package alone with `OLYMPOS_PACKAGE_RUNNER=only`.

### Fixed
- Found in the lab test of v0.7.0-rc.1: a failed restore test's result marked the wrong step. A damaged backup
  copy failed with the right error (*the backup copy is corrupted: its SHA-256 …*), but the result showed *Backup
  verified* as passed and *Restored* as failed, because the server's removal after the failure replaced the
  phase the test stopped in. The worker now records that phase as `progress.failed_phase` (`start`, `verify`,
  `check`, `restore` or `checks`), and the result marks it failed, the steps before it done and the ones after it
  skipped. A restore that failed before any database is the *Restored* step. Tests recorded by v0.7.0-rc.1 show
  their steps as before.
- Found in the lab test of v0.7.0-rc.1: on a release candidate, the runner's install command named
  `olympos-runner_0.7.0~rc.1-1_<arch>.deb`, which the release does not have. The release workflow renames `~` in asset
  names to `.`, so the release publishes `olympos-runner_0.7.0.rc.1-1_<arch>.deb`, and the command now names that file.
  Final releases were not affected.
  [Installing a restore runner](docs/install-runner.md#4-install-the-package-and-enroll) and
  [Verifying releases](docs/install.md#verifying-releases) say how a release candidate's packages are named.
- Found in the lab test of v0.7.0-rc.2: the footer of the sign-in page said *Olympos 0.1.0* on every build,
  release images included, because the UI took its version from `web/package.json`. It now shows the version the
  server was built with (`v0.7.0`); local and CI builds say `dev`. Since v0.1.0.

### Security
- The independent v0.7 security review and the resolution of each of its 12 findings:
  [docs/security-review-v0.7.md](docs/security-review-v0.7.md). Nine are fixed (the entries below), and three are
  accepted and documented. Behind the server chart's gateway `LoadBalancer`, a restore runner's source CIDR and
  the alert for its identity used from another host see a node's address: the new chart value
  `gatewayService.externalTrafficPolicy` (default `Cluster`, unchanged) can be set to `Local`, which a source CIDR
  needs ([Installing a restore runner › Network](docs/install-runner.md#network)). Inside a PostgreSQL test
  container the admin password is in the server's environment, readable only by code with the admin's power. A
  test with `as_superuser` restores the production roles' password hashes, which then reach the runner
  ([Security model](docs/security-model.md#restore-runners-production-data-on-a-vm-with-docker)).
- A copy of a restore runner's identity file cannot take the runner over while it is online (#182, finding 1 of
  the v0.7 security review). Before, the copy could renew the certificate from another host, which ended the
  runner's stream and refused the runner from then on, without an alert. While a stream of the runner holds it,
  `RenewCert` is now refused from every host: the runner closes its stream before it renews and connects again
  with the new certificate, and a stream's end releases the runner. A server that stops ends its runner streams,
  after its restore tests removed their servers and before it closes its database, so their runners connect
  elsewhere, or renew, at once, and closes the gateway's other streams (agents, probes) after 4 seconds. Before,
  a stop waited for the gateway's streams until the server was killed, and the runners for their claims to
  lapse. A certificate that is neither the runner's
  current one nor its previous one (what the real runner holds after a copy renewed while it was offline) is
  refused from any host. Both refusals are recorded in the activity log and send
  `restore_runner.duplicate_connection`, throttled with the second connections, whose title is now
  *Restore runner identity used elsewhere* and which says what was refused
  ([Security model](docs/security-model.md#restore-runners-production-data-on-a-vm-with-docker)).
- Every restore test server's disk is bounded, and nothing of it outlives the test (#182, findings 2, 3 and 4 of
  the v0.7 security review). A test that went back to the queue after its server started (a native ClickHouse
  test whose ingest sessions were taken) started again with a volume of the same name, which Docker gives no
  quota. The runner now names each start's volume itself,
  `olympos-test-<run id>-<16 random hex digits>`, records the name in the run's directory and refuses a name
  Docker already has. PostgreSQL's `PGDATA` is set to the run's volume, and
  the runner refuses, with the new code `image_unsupported`, an image that declares any other volume, one
  under that path too, and a database container that mounts any other volume: Docker
  would give that volume no quota, and PostgreSQL 18's official image keeps its data there. The test then says
  where an image must keep its data. Every container the runner starts has a core limit of 0, and ClickHouse's
  `core_dump.size_limit` is 0, so a server that crashes writes no core dump with restored rows to the VM.
  [Revoke and wipe](docs/install-runner.md#9-revoke-and-wipe-a-runner) also empties `/var/lib/systemd/coredump`
  and `/var/crash`.
- The server bounds what a restore runner sends, and no longer places tests by its word (#182, findings 8 and 9
  of the v0.7 security review). A `ServerFailed` code outside the fixed list is recorded as `internal` (a
  `ServerRemoved` code as `remove_failed`), so a runner's text no longer reaches a test's error, its event or the
  backups report; the server log has it, clipped to 128 bytes. A runner stream that sends, in a minute, more than 30
  messages about runs or tunnels the server does not hold for it or that repeat what it already reported, or more
  than 300 run messages in all, is dropped, with a warning and the new activity row
  `restore_runner.stream_dropped`; the runner connects again. A refused use of a runner's identity, and a
  refusal from outside its source CIDR, write their activity row at most once per 30 minutes per runner and kind
  of refusal, like the event; the server log has each one. A test now goes to the runner with the fewest tests
  running, then to the one placed least recently; the free disk a runner reports only rules it out. Before, a
  runner that reported a huge disk got every test
  ([Security model](docs/security-model.md#what-a-stolen-or-compromised-runner-can-do)).
- No value of a restored row leaves a restore test's result (#182, finding 5 of the v0.7 security review). A test
  server's message can quote a row of the backup, such as a value a `COPY` could not parse or the text a function
  called by a `CHECK` constraint raised, and it reached `restore_test.failed`, the backups report and the server
  log. These now carry the error's safe reason: Olympos's own sentences as they are, and of another system's
  error only pg_restore's own words before the server's message (from its error line, never the context it prints
  before it), a ClickHouse client's code and the SQLSTATE when there is one, never quoted text; anything else is
  *the restore failed; the full error is in the test's result*. A partly tested reason is Olympos's own sentence,
  such as *shop: an extension or locale the image lacks; approve an image that has it (Settings › Restore
  runners)*; the extension's name is in the result. The whole error stays in the test's result, for readers of
  the job's cluster
  ([Restore tests › Events](docs/restore.md#events)). A restore request's own error is unchanged.
- Built with Go 1.27.5 and `golang.org/x/net` 0.64.0 (`golang.org/x/crypto` 0.60.0 with it), for six fixes
  `govulncheck` reports in Go 1.27.4 and `golang.org/x/net` 0.63.0, all of them excessive CPU or memory use or
  an HTTP/2 proxy issue: GO-2026-7037 and GO-2026-7049 (`net/http`), GO-2026-7038 (`encoding/json`),
  GO-2026-7039 (`mime/multipart`), GO-2026-7051 (IDNA) and GO-2026-7052 (`ReverseProxy` trailers).
- The restore runners' activity rows (`restore_runner.*`, `restore_runner_image.*`) are shown only to admins of
  scope `all`, like *Settings › Restore runners* (#182, finding 11 of the v0.7 security review). Before, every
  reader saw them, with runner names, certificate serials, peer addresses and source CIDRs.
- The down migrations of restore tests and runners keep the record of data left on a runner (#182, finding 12 of
  the v0.7 security review): 00044's is refused while a test is starting or running or a cleanup is pending or
  abandoned, 00043's while a runner is not revoked, and each says what to do first.

### Upgrade notes
- Migration 00043 adds the restore runner tables; nothing else to do. With no runner added, nothing changes. The
  upgrade routes `restore_runner.offline` and `restore_runner.duplicate_connection` to every channel that
  already gets `backup.failed`.
- Migration 00044 adds restore test runs and the jobs' `restore_test` option (off for every job). The upgrade
  routes `restore_test.failed`, `restore_test.cleanup_failed` and `restore_test.cleanup_abandoned` to every channel
  that already gets `backup.failed`; `restore_test.cleaned_up` has no route.
- Upgrade the restore runners with the server ([Upgrade](docs/install-runner.md#8-upgrade)): a runner built before
  `disk_full` and `oom_killed` reports a test server that ran out of disk or memory as `container_exited`, so its
  tests say *the test server stopped: its container exited (container_exited)*.
- The server chart has a new value, `gatewayService.externalTrafficPolicy`, whose default `Cluster` renders what
  Kubernetes already did. To give a restore runner a source CIDR behind the chart's gateway `LoadBalancer`, set it
  to `Local` first ([Installing a restore runner › Network](docs/install-runner.md#network)). The chart now
  renders the field: an `externalTrafficPolicy` set on the gateway Service outside Helm must now be set in
  `gatewayService.externalTrafficPolicy`, or the upgrade reverts it to `Cluster`.

## [0.6.3] - 2026-12-08

The ClickHouse backup of v0.6.2 ran out of memory again in the field, on a later partition: the server's total
memory was full with its own work for a moment. A partition is now read again when that happens.

### Fixed
- ClickHouse: a logical backup no longer fails at the first partition the server cannot read for lack of memory.
  When ClickHouse answers `MEMORY_LIMIT_EXCEEDED`, the partition is read again on a new connection after 1, 4 and
  10 minutes, because such peaks of the server's own work (merges, inserts) usually pass. A run that then succeeds
  lists each wait in its warnings; the run fails only when the fourth read runs out of memory too. A read that failed after writing data
  leaves an incomplete entry in the archive, which the manifest lists in `discarded_entries` and no restore
  reads ([Troubleshooting](docs/troubleshooting.md#a-clickhouse-backup-runs-out-of-memory)).

### Upgrade notes
- Nothing to do: no migration and no configuration change. A logical ClickHouse manifest may carry two new
  fields per partition, `attempts` and `discarded_entries`; a script that loads data files must take them from
  each partition's `entry`, as the [restore steps](docs/restore.md#clickhouse) now do.

## [0.6.2] - 2026-12-07

Two more from the field: a logical ClickHouse backup ran out of memory on a small server, and a failed and a
succeeded backup looked alike in Slack, and its messages were hard to read. The Slack sink is on the
security-model list: tested as v0.6.2-rc.1 and v0.6.2-rc.2 (the new Slack layout) in the lab, and the independent
reviews of both found nothing above low; those notes are fixed here too.

### Changed
- Slack: a message shows its event's tone at a glance, so that *Backup failed* and *Backup succeeded* no
  longer look alike: its title starts with an emoji (:red_circle: failure, :warning: warning,
  :white_check_mark: success, :information_source: info), also in the notification. [Events and
  notifications](docs/findings-and-events.md#events-and-notifications) lists each event's tone.
- Slack: a message is laid out to be read at a glance. Its fields, which were one line of small grey text, are a
  grid of two columns, each label in bold above its value, with the cluster and the target first; long ones,
  such as the error, run across the message under the grid, in a code block, where a value cannot pass for
  other fields. Times read `2026-12-07 12:00:02 UTC`, and the last
  line holds *Open in Olympos*, the event type and when the event happened.

### Fixed
- Backups › ClickHouse (logical): a partition read could fail with `MEMORY_LIMIT_EXCEEDED` on a small server (a
  4 GiB pod, say): a `SELECT` of a partition read with as many threads as the server has cores, and each held
  blocks of every column. Olympos now reads table data with one thread (`max_threads` 1), about an eighth of
  the memory for a partition of wide rows; the read was never what made a backup slow. A run that still runs out
  of memory says so, and [Troubleshooting](docs/troubleshooting.md#a-clickhouse-backup-runs-out-of-memory)
  says what to do. Since v0.1.0. A settings profile that constrains `max_threads` refuses those reads;
  Troubleshooting says so too.
- Slack: a message's text, which Slack shows in the notification, was redacted but not escaped, so a title with
  `<!channel>` or a `<url|label>` reached it as Slack markup; it is escaped like the message's blocks now. The
  *Open in Olympos* link is redacted, and its `&` escaped. Both since v0.1.0; found by the independent review
  of v0.6.2.

### Upgrade notes
- From v0.6.1 nothing needs action: no migration, no configuration change. On a VM, upgrading the package brings
  the fixes; for example, run olympos-ansible again with `olympos_version: v0.6.2`. A Slack workflow or bot that
  reads Olympos' messages finds the fields in a section's `fields` now (`*Label:*` and the value on the next
  line), not in a context block; the message's metadata (`event_type`, `idempotency_key`) is unchanged.

## [0.6.1] - 2026-12-01

Fixes from the first real installation: the authenticator QR code of the local-account setup could not be
scanned; empty pages repeated their action and did not say what to set up first; the report editor, the backup
wizard's connection test and a vault backup job misled or failed. Tested as v0.6.1-rc.1.

### Fixed
- Local accounts: the QR code of the authenticator setup was drawn at one pixel per module in the corner of
  its image, too small to scan; it fills its image now, with its quiet zone. The QR code library's image did not
  scale its pixels, and the setup now uses the library's own PNG encoder. Typing the key in still worked. Since
  v0.5.0.
- UI: an empty list no longer repeats its header's button. Destinations and groups, clusters (also on the
  dashboard), the synthetic monitoring allowlist and credentials, scenarios, reports and notification channels
  showed the same action twice; the empty state now only says what the list is for.
- Settings › Notifications says what to set up first. Without a Slack bot token (`slack.botTokenRef`) it says so,
  with a link to the install guide, as nothing reaches a channel then (the channel list's API gives
  `slack_configured`). With no channel yet, the steps are listed (the Slack app and its scopes, inviting it, the
  channel ID, routing), and Routing lists the events a channel can get.
- Reports › the editor: a preview or *Send test to me* refused for a field (a report with no name, say) said
  "Check the highlighted fields" but highlighted none, and the preview's dialog covered the form. The editor now
  highlights the fields every one of the three refuses, and the preview names them in its dialog.
- Backups › the job wizard: a failed connection test always said "Check the username and the secret value", also
  when the target's certificate was not trusted (no CA set, `targetTLS.caBundleFile`) or the agent was offline.
  The test now says what failed (`error_kind`: `tls`, `auth` or `offline`, for PostgreSQL and ClickHouse targets),
  and the wizard points at the CAs and *install › Target certificates*, at the credential, or at the agent.
- ClickHouse targets: with no CA trusted for targets, a port without TLS (a plain native port) failed with "no CA
  is trusted for targets" before Olympos had looked at the port. Olympos now checks the port first (a TLS handshake
  against an empty pool; nothing is sent and no credential is read), and a port without TLS gets the message it
  needs: there is no TLS on this port, so use the cluster's *compressed* transfer mode or enable TLS on the target.
- Backups › the job wizard: a vault backup job (whose backups use the vault's Olympos AppRole, so it has no
  credential) crashed the wizard when it was opened to edit or after it was saved ("e.credential is null").

### Upgrade notes
- From v0.6.0 nothing needs action: no migration, no configuration change. On a VM, upgrading the package brings
  the fixes; for example, run olympos-ansible again with `olympos_version: v0.6.1`. A local user who has not set up
  the authenticator yet can scan the setup page's QR code now; one who has is not affected.

## [0.6.0] - 2026-12-01

Scheduled reports for leadership: an executive summary, a backups and a security report per week, month or
quarter, made by fixed rules from a daily rollup, signed with a new Key Vault key, archived (on S3 with Object
Lock, locked for 7 years) and sent from the archive by email over SMTP and to Slack; and the new role
`report-admin`. The 14 findings of the independent security review are fixed:
[docs/security-review-v0.6.md](docs/security-review-v0.6.md). Two release candidates were tested in the lab:
v0.6.0-rc.1, and v0.6.0-rc.2 with the Security and Runtime report rules decided after rc.1's test.

### Added
- **Metrics rollup for scheduled reports** ([#105](https://github.com/Warewave-Technology/olympos/issues/105),
  milestone B of [the design](docs/design/scheduled-reports.md)). A nightly leader job rolls the raw tables up
  into `metrics_daily` (kept 25 months), from which every metric of the reports is computed: backup run
  success, coverage, RPO met, restore-tested in 90 days, availability and SLO met, critical CVE MTTR, fixable
  criticals, policy violations, the kube-bench CIS score, secret changes approved, access review, runtime
  incidents and Kubernetes end of life.
- Backup jobs have a **target RPO** (`target_rpo_seconds` in the API; default 1.5 × the longest interval of
  the schedule) and scenarios a **tier** (`customer_facing` or `internal`) and an **SLO target** (default
  99.9 %). The backup wizard (*Target RPO*) and the scenario editor (*Tier*, *SLO target*) set them.
- **Report snapshots and HTML** (milestone C). Report definitions (`report_definitions`) and their runs
  (`report_runs`, append-only): a leader job makes a run for the previous full week, month or quarter in the
  definition's time zone, catches up on start the runs missed while the server was down (marked late), and
  collects one JSON snapshot per run. The executive summary, backups and security pages render from the snapshot
  alone with versioned templates, the same snapshot to the same bytes; status by area, the lead sentence and the
  Top actions come from fixed rules, never from a language model.
- **The Security and Runtime rules of the reports, decided** with the owner after the rc.1 lab test (template 3).
  Security is at least *Watch* when an open critical CVE has a fix not deployed, a credential is in a ConfigMap,
  a production namespace has no default-deny, or a grant is stale or a guest holds an approver role: before, only
  the time to fix decided it, so a fleet whose critical CVEs were all recent showed *On track* with fixes waiting
  and S1 to S5 stayed silent. Runtime counts the critical and high incidents that went quiet without anyone
  acknowledging them (a critical one is *Act*, a high one *Watch*, and T1 lists them), and at period end counts
  an incident only once it has been open for 4 hours and a sensor once it has been down for an hour. Each is a
  threshold of the report editor; 0 turns it off. Reports made before keep the status they were made with.
- **Report PDFs** (milestone D). The same report as an A4 PDF in the light print palette, rendered by
  [Typst](https://typst.app) from the snapshot alone, with the same text and numbers as the HTML. The same snapshot
  gives the same PDF, byte for byte. The server image and the packages ship a pinned Typst
  (`/usr/lib/olympos/bin/typst` on systemd; new config key `reports.typstBin`), and the fonts (Inter, Space
  Grotesk, JetBrains Mono) are in the binary. Typst runs without network, without the server's environment and
  with a time limit. The PDF is archived and sent with the report (below).
- **Signed archive of scheduled reports** (milestone E). Each generated report is signed and archived to its
  definition's archive destination under `reports/<definition id>/<period>/`: `report.json` (the snapshot),
  `report.pdf`, `manifest.json` (the run, the period and the SHA-256 of `report.json` and `report.pdf`) and
  `manifest.json.sig`, an ES256 signature with the new Key Vault key `olympos-report-signing`
  (`keyVault.reportSigningKeyName`). The objects carry `olympos-tier=report`; on S3 with Object Lock each is locked
  for the new `report` tier, `reports.archiveRetentionYears` (default 7 years), elsewhere a lifecycle rule keeps
  them (`reportDays` in `deploy/bicep/backup-storage.bicep`, a `report` rule in the S3 guide). An archived report
  is viewed from its archive only, after its signature and hashes verify, so it keeps its numbers whatever the data
  does later; a changed report is not shown at all (`GET /api/v1/reports/runs/{id}/view` and `…/pdf`). A server without Typst cannot archive (the PDF is part of the signed report).
  New events `report.archive_failed` and `report.verification_failed`.
- **Reports in the UI and the role `report-admin`** (milestone F, [Scheduled reports](docs/reports.md)).
  *Reports*, after Monitoring, lists the schedules and the archive; the editor sets the type, name, scope (with
  the live cluster count), schedule, thresholds, process owner and archive destination (required), and previews
  the report from live data. An archived report is shown from its verified archive with *Signature verified*, and
  its PDF downloads; a failed archive can be retried. The new role `report-admin` makes and edits reports whose
  scope lies inside its own (a report over all clusters needs scope `all`), never a guest's. The owner of a
  report is whoever saved it last; a report whose owner no longer holds its scope is not made, and the new event
  `report.scope_refused` says so. Every create, edit, enable, disable and retry is in the activity log. New
  endpoints under `/api/v1/reports/` (definitions, preview, runs, retry-archive); the archived view and PDF move
  from global admins to `report-admin` in scope.
- **Report delivery by email and Slack** (milestone G, [Scheduled reports](docs/reports.md#how-a-report-is-sent)).
  Once a report is archived it is sent from its archive: the email and the Slack post carry the archived, verified
  PDF, never a new rendering. **Email goes over SMTP** through your mail server, set in the new **Settings ›
  Email** (global admins) or the config file's new `email` block: STARTTLS (default) or implicit TLS, never plain;
  the certificate always verified (system CAs plus an optional private CA); a password stored envelope-encrypted
  and never shown again, or no sign-in for a relay; the **allowed recipient domains**; an attachment limit (10 MB,
  above it the email says the PDF is in the archive); *Send test* with the server's reply code. The report editor
  gains its *Recipients* card: addresses in the allowed domains (local users with an email in local mode), email
  and PDF toggles, a Slack channel (a notification channel), and *Send test to me* (to your own address only).
  Each address ends *accepted by the mail server* or *failed* with its reply code: a 4xx is retried after 1, 5 and
  15 minutes, a 5xx fails at once. The Slack post holds the summary (area, status, one line each) and the PDF.
  After an outage only the latest late report of a definition is sent. The schedules and archive tables show the
  delivery ("1 failed"). New events `report.sent`, `report.failed` and `smtp.config_changed`; new endpoints
  `/api/v1/settings/email`, `/api/v1/reports/delivery-options` and `/api/v1/reports/send-test`.
- **Reports in the lab** (milestone H). The kind lab gains a mail server, Mailpit (STARTTLS with a certificate of
  the lab CA, a password), and a fake Slack API (`test/e2e/cmd/fake-slack`), which the lab server posts to instead
  of Slack. The e2e test `TestM13ScheduledReports` makes a monthly executive summary and a team's backups report
  for a shortened period from the lab's data, and checks the pinned Typst, the archive on the Object Lock bucket
  (every object locked for the report tier), the verified view (a changed `report.json` is refused), the email
  and its PDF, the Slack post, the scope of a `report-admin`, and that no canary of the lab reaches a report.
  `pnpm reports-tour` takes the screenshots of [Scheduled reports](docs/reports.md).

### Fixed
- Build: the server image and the packages retry their downloads from GitHub release assets (trivy,
  kubescape and its artifacts, polaris, ClickHouse, Typst) up to 5 times, also on unusual HTTP errors such as
  618, which failed CI and release runs on 2026-12-01. The checksum checks are unchanged.
- **Delivery fixes from the v0.6 security review** ([findings 1, 4, 5, 6, 12 and 13](docs/security-review-v0.6.md)),
  before the first release candidate:
  - *Settings › Email* asks for the SMTP password again when the server, port, encryption, username or private CA
    changes: the stored password is never sent to another server.
  - A mail server's reply that the database refused (a code outside 200–599, text cut inside a UTF-8 character)
    made a delivery resend the report every hour. Replies are stored safely, each address is tried at most four
    times (a Slack post eight), and a delivery event ends after ten attempts with `report.failed`.
  - Report deliveries run apart from the notifications, outside any database transaction, so a slow mail server
    or Slack delays no alert.
  - Only a `report-admin` (or `admin`) with scope `all` is offered the local users as recipients; anyone else types
    an exact address.
  - Recipients with `%`, `!` or a source route, and report names with Unicode format characters or line and
    paragraph separators, are refused. *Send test to me* shows a `report-admin` the reply code and a generic text.
    `report.failed` names no address: it carries how many failed, with their reply codes.
  - **Slack channels that may carry reports** are an admin's choice: *May carry reports* in *Settings ›
    Notifications* (`reports` on `/api/v1/notifications/channels`, admins with scope `all` only; migration 00042).
    The editor offers only those, and a post is checked again before it is sent. A posted report stays in Slack
    under its retention ([Slack and its retention](docs/reports.md#slack-and-its-retention)).
- **Scheduled reports hold their scope's clusters only, and their work is bounded** (the v0.6 security review,
  [docs/security-review-v0.6.md](docs/security-review-v0.6.md), findings 2, 3, 7, 9 and 14). A report narrowed
  from a wider scope no longer shows the wider scope's clusters in its *vs previous* figures, and an image is
  named as the report's own clusters reference it, not by another team's registry and tag. The collector reads
  only the scope's metrics, and the open critical CVEs only on the periods' ends, so a team's report no longer
  costs memory for the rest of the install. Previews run two at once, for 30 seconds each. A collection that
  stops the server now counts as an attempt, so the run fails after 5 instead of starting again on every leader.
  `report.json` lists at most 25 of each kind of object, with the totals (snapshot schema 2, template version
  2: reports made before read and render as they did). New config keys `reports.maxDefinitions` (200) and
  `reports.maxDefinitionsPerOwner` (25).
- The advisory lock of the local-accounts job (`LockLocalUsers`) was missing from the key uniqueness check;
  the check now also fails on a lock constant left out of it.

### Security
- **Findings 8, 10 and 11 of the [v0.6 security review](docs/security-review-v0.6.md)**.
  - The security model now says what the append-only triggers do not bind: the server's role owns the tables, so
    a compromised server can disable a trigger and rewrite the audit trail or a report's row, and make Olympos show
    a forged report; locked archive objects and backups still keep the originals
    ([What the triggers do not bind](docs/security-model.md#what-the-triggers-do-not-bind)). A new optional
    hardening runs the migrations as an owner role and the server as a role with row privileges only
    ([install › A server role that owns no table](docs/install.md#a-server-role-that-owns-no-table-optional),
    `deploy/postgres/server-role.sql`); it needs an external PostgreSQL or the systemd install, and a migration
    step on every upgrade.
  - A deleted `report.json`, `report.pdf`, manifest or signature of an archived report is refused like a changed
    one: nothing is shown, `report.verification_failed` goes out and its delivery fails instead of retrying.
    Storage or Key Vault that does not answer is still a 503, and delivery waits.
  - The down-migrations of 00038, 00039 and 00041 refuse while report runs exist (and 00041's while an outbox
    event ended failed), so they no longer drop runs, signed manifests or deliveries, or rewrite failed events as
    delivered; 00041's down deletes the sealed SMTP password with `email_settings`.

### Upgrade notes
- The server image grows by about 55 MB (amd64) and each package by about 25 MB, for Typst. A systemd install
  with its own `config.yaml` (kept on upgrade) should add `reports: {typstBin: /usr/lib/olympos/bin/typst}`;
  `check-config` warns until then, and no report can be archived or sent (the PDF is part of the signed report).
- The first start back-fills `metrics_daily` from what the raw tables hold: all backup runs and restores, 400
  days of synthetic aggregates and runtime incidents, and the history of findings, change requests and grants,
  at most 25 months back. It runs once per source, on the leader, in the background. Existing scenarios become
  `customer_facing` with an SLO target of 99.9 %; set `tier: internal` on health checks that are not.
- **Create the Key Vault key `olympos-report-signing`** before you give a report definition an archive
  destination: EC P-256, operations `sign` and `verify`, in the KEK's vault, with *Key Vault Crypto User* for the
  server's identity on it. Redeploying `deploy/bicep/keyvault.bicep` (or the olympos-ansible installer) creates
  both; by hand, see [install › The report signing key](docs/install.md#the-report-signing-key). Until the key
  exists the server logs a warning at start and `check-config -db` prints one, and archiving fails with
  `report.archive_failed`. Keep every version of the key for as long as reports are archived (7 years by default).
- **Add the `report` lifecycle rule** to S3 destinations that will hold reports (`olympos-tier=report`, 2557 days);
  `deploy/bicep/backup-storage.bicep` adds it on Azure (`reportDays`). `report.archive_failed`,
  `report.verification_failed` and `report.scope_refused` are routed to every channel that gets `backup.failed`.
- The grant dialog offers the new role `report-admin` (migration 00040). Migrating down past it is refused while a
  `report-admin` grant exists.
- **Add the `files:write` scope to the Slack app** if reports are to be posted to Slack: *OAuth & Permissions ›
  Bot Token Scopes*, then reinstall the app to the workspace (the bot token stays the same in most workspaces; if
  Slack issues a new one, update the Key Vault secret of `slack.botTokenRef`). Without it a report's Slack post
  fails with `missing_scope` after its retries and `report.failed` says so; notifications are not affected.
- **Email needs Settings › Email** (or the config file's `email` block, [configuration](docs/configuration.md#email))
  before a report definition can have recipients. Allow the server to reach your mail server on 587 (or 465), and
  have that server sign for the From domain (DKIM, SPF, DMARC): Olympos does not sign mail
  ([install › Email](docs/install.md#email-smtp)).
- Migration 00041 adds `report_deliveries`, `email_settings` and the delivery columns. The reports made before it
  are not delivered. `report.failed` is routed to every channel that gets `backup.failed`, `smtp.config_changed` to
  every channel that gets `grant.changed`; `report.sent` has no route.
- **Mark the Slack channels that may carry reports** (migration 00042): in *Settings › Notifications*, tick *May
  carry reports* on each (admins with scope `all`). No channel carries reports until it is marked, and a post to an
  unmarked channel fails at send time with `report.failed`.

## [0.5.0] - 2026-11-30

Local accounts with a mandatory authenticator code, now the default sign-in mode; runtime detection with Falco,
opt-in per cluster; and every S3 object locked for its own tier. The findings of the independent security review
are fixed or accepted: [docs/security-review-v0.5.md](docs/security-review-v0.5.md).

### Added
- **Runtime detection with Falco** ([#63](https://github.com/Warewave-Technology/olympos/issues/63),
  [Runtime detection](docs/runtime-security.md)), opt-in per cluster with the agent value `runtime.enabled`.
  The agent chart runs Falco 0.45.2 (pinned, its upstream signature verified, mirrored and signed by each
  release) as a DaemonSet in `olympos-runtime` with the modern eBPF probe's four capabilities, no API token, no
  container-runtime socket and no port; the agent gets one Role there and nothing cluster-wide. The agent
  redacts command lines before they leave the cluster, maps each event to its workload on the node that saw it,
  collapses duplicates and caps the rate. Olympos keeps incidents per cluster, rule and workload (also as
  `runtime` findings), sensors per node, exceptions (new role `security-admin`), an optional process baseline
  (`runtime.baseline.enabled`) and the events `runtime.*`; alerts carry no command line. *Security › Runtime*,
  the incident page and *Sensors and exceptions* show them.
- **`olympos-server auth set-mode local|entra`** ([#121](https://github.com/Warewave-Technology/olympos/issues/121)).
  It refuses a mode without an admin who could sign in, lists whose grants stop authorizing, and with
  `--yes` writes `auth.mode` into the config file (with Helm, change `olympos.auth.mode` instead). The server
  records `auth.mode_changed` at its first start in the other mode. `olympos-server user create` also works
  in entra mode, to prepare the first local admin. The server chart sets `OLYMPOS_CONFIG`, so
  `kubectl exec deploy/<release> -- /olympos-server user …` finds the config.
- **Local accounts in the UI** ([#121](https://github.com/Warewave-Technology/olympos/issues/121)). The
  sign-in page asks for username and password, then the authenticator code. *Settings › Users* (admins):
  invite with a one-time link shown once, new link, reset password, reset two-step verification, unlock,
  sign out everywhere, disable and enable. The setup page behind a link sets the password, enrolls an
  authenticator (QR code and key) and shows the 10 recovery codes once. *Your account* (click your name):
  change the password, make new recovery codes, see and end sessions. The grant dialog picks local users.
  Users who do not sign in for 90 days become stale. The account events go to the channel of `grant.changed`.
- **Local accounts** ([#121](https://github.com/Warewave-Technology/olympos/issues/121)), the server side.
  Users managed in Olympos sign in with a username, a password and a mandatory TOTP code (or one of 10
  single-use recovery codes). Passwords: 14–128 characters, checked against 100,000 common passwords and the
  person's name, hashed with argon2id (64 MiB, at most 4 at once: `auth.local.maxConcurrentHashes`). Five
  failures lock the account for 15 minutes, doubling up to 24 hours; 20 attempts a minute per address. There
  is no self-registration and no email: `olympos-server user create --admin` prints the first admin's
  one-time setup link, and `user reset`, `user unlock` and `user list` are the recovery path. The UI follows.
- **Sign-in modes** ([#121](https://github.com/Warewave-Technology/olympos/issues/121), first part of local
  accounts). `auth.mode` is `local` (the default) or `entra`; one install runs exactly one. The other mode's
  sign-in routes return 404, and grants of the other mode's people do not authorize: Settings › Access lists
  them as *inactive · other sign-in mode*, and a mode switch deletes nothing. Principals are identified by
  `(issuer, subject)` (`entra:<tenant>` + object ID, or `local` + the local user's ID); maker ≠ checker compares
  principal IDs. Microsoft Graph is optional in entra mode: without `User.ReadBasic.All` the server starts, the
  grant dialog takes a typed object ID, the daily sync is skipped, and *Needs attention* says so.
- **Per-object locks on S3** ([#79](https://github.com/Warewave-Technology/olympos/issues/79)). On a bucket
  with Object Lock, every object is written locked in compliance mode for its own tier: the job's daily,
  weekly or monthly retention from the upload, at least 1 day (dry runs, probes and audit raw reports: 1 day).
  A native ClickHouse run's objects are locked for 1 day until the run completes, then extended to their tier;
  chain members kept weekly are extended too. The server only ever extends a lock, and a run fails when a lock
  cannot be set. A re-tag or an overwrite by a compromised server then destroys nothing before the tier's
  date, without a bucket default that holds every object for the longest tier. *Test destination* checks the
  lock on the probe (step `object_lock`).

### Fixed
- **The Bicep backup-storage module could not be deployed** ([#79](https://github.com/Warewave-Technology/olympos/issues/79)).
  Each lifecycle rule paired a blob index tag filter with a version delete, which Azure refuses
  (`InvalidManagementPolicyRule`). The tier rules now delete current versions; a new rule,
  `olympos-previous-versions`, deletes previous versions `previousVersionDays` (default 1) after they were written.
  Found by the real-account checks in `test/azure-immutability/`.

### Security
- **Local accounts and sign-in: findings 1, 6–9 and 20 of the
  [v0.5 security review](docs/security-review-v0.5.md)** ([#141](https://github.com/Warewave-Technology/olympos/pull/141)).
  - The account page refuses a locked account before it checks the password or the code, counts every failure
    toward the lockout and answers one message for both, so a stolen session is no oracle for either factor. It
    locks the user's row while it checks the code, so a code is accepted once even when requests race.
  - The client's address behind a proxy is the `X-Forwarded-For` entry that the outermost trusted proxy added,
    counted from the right (`listen.trustedProxyHops`, default 1, or 0 with `listen.tlsCertFile`), not the
    leftmost one that the client chooses. It applies to the per-address sign-in limit, sessions and the activity
    log. **With more than one proxy in front, for example Application Gateway before the ingress, set
    `listen.trustedProxyHops: 2`**; with nothing in front and no `tlsCertFile`, set 0.
  - The per-address limiter keeps at most 10,000 addresses, the least recently seen dropped first, and counts
    an IPv6 client as its /64.
  - A guest's admin grant, made by typed object ID without Graph or held by a member who became a guest later,
    gives no admin and does not count as the last admin (in Settings › Access and in `auth set-mode`).
  - A change or restore request opened under the other sign-in mode cannot be approved or rejected: one
    person may hold a principal of each. It expires at its usual time.
- **Runtime detection: findings 2–5, 15, 16 and 19, and part of 23, of the
  [v0.5 security review](docs/security-review-v0.5.md)** ([#142](https://github.com/Warewave-Technology/olympos/pull/142)).
  - One workload may send a tenth of the per-minute cap, and the first event of each rule in each workload in a
    minute is sent even over the cap, so a noisy workload no longer hides the rest of its cluster.
  - The agent's read-only API proxy refuses pod logs: Falco's log holds raw command lines.
  - The Falco pod mounts only `/etc/os-release`, `passwd` and `group` from the host's `/etc`, runs under the
    runtime's default seccomp profile (`runtime.seccompProfile`) and stays off control-plane nodes unless
    `runtime.controlPlane=true`.
  - Command-line redaction also removes any `Authorization` scheme's credential, every cookie of a `Cookie` or
    `Set-Cookie` header and of curl's `-b`/`--cookie` (found in the v0.5.0-rc.2 lab check), `--user=u:x` and
    `-uu:x`, a value that starts with `-` after a credential option, the password options of `sshpass`,
    `docker`/`podman`/`helm`/`az login`, `mongosh`, `redis-cli`, `sqlcmd` and the OpenLDAP clients, openssl's
    `pass:`, `*_PASS` and `*_PW` names, `config set` of a sensitive name and a token as the user of an HTTP URL.
    Program names, ancestor names and a sensor's reason are redacted too.
  - The agent's runtime pipeline bounds what a workload can make it hold or compute: events over the cap are no
    longer redacted, and collapse windows, held duplicates, lookup retries and baseline pairs (now hashed, also
    per workload and while waiting to be sent) are bounded.
  - `deploy/kyverno/falco-signature.yaml` also requires every image in `olympos-runtime` (init and ephemeral
    containers too, on create and update) to be the mirror's.
- **Runtime exceptions always expire** (security review v0.5 #13). An exception needs an expiry, at most 365
  days ahead; the API, the UI and the OpenAPI no longer offer *never*. Migration 00035 gives an exception saved
  without one an expiry 365 days after the upgrade and makes the column required.
- **A runtime exception's selector must lie inside its author's scope** (security review v0.5 #14). With
  `security-admin` on `env=prod`, `env=prod,team=a` is allowed and `team=a` is not, although it matches only prod
  clusters today: a cluster registered or relabelled later would fall under it. A selector that names clusters
  (`olympos.io/cluster=<name>`, as *Create exception* fills it in) is still checked against those clusters.
- **The server limits what a runtime agent sends** (security review v0.5 #17). Per cluster: an events budget
  (1,200 a minute, burst 20,000, baseline pairs included; the rest dropped and counted per rule) and an alerts
  budget (60 incident messages, one more a minute; incidents still open without one). An event stands for at
  most 1,000,000 identical ones, incident counts and exception hits saturate instead of failing every batch an
  exception for all clusters matches, batch counters are capped and tags clipped to 64 bytes.
- **The *Investigate* commands cannot run more than `kubectl`** (security review v0.5 #18). The server drops an
  event or baseline pair whose namespace, workload, pod or node is not a Kubernetes name (counted as malformed),
  and the incident page shell-quotes every name it puts into the commands.
- **A native chain's full is locked as long as its incrementals** (security review v0.5 #10). On an S3 bucket
  with Object Lock, an incremental now extends the lock of every run of its chain, a weekly or monthly full
  included, to at least its own lock. Before, with a daily retention longer than the weekly one (30 days and 4
  weeks, say), the full's lock ended first, and a compromised server could overwrite the base of incrementals
  that were still locked.
- **`backup.unlocked` says when a backup is written without a lock** (security review v0.5 #11). When the
  destination's key may not read the bucket's Object Lock configuration, Olympos locks nothing itself; until
  now only *Test destination* said so. Every backup written there now sends `backup.unlocked`, once per
  destination and day. Migration 00036 routes it wherever `backup.failed` goes.
- **An S3 object under a governance lock can be kept and extended** (security review v0.5 #21). The server
  extended every lock in compliance mode, which S3 refuses for a governance-mode version without
  `s3:BypassGovernanceRetention`: the first incremental on a v0.4 full under a governance default failed. It now
  leaves a governance lock that is long enough as it is and extends a shorter one in governance mode.
- **Smaller lock fixes** (security review v0.5 #22). The probe of *Test destination* is locked for 1 day in all,
  not about 2. A native run's objects stay locked until the run can no longer complete (the credential's
  lifetime, `ingest.maxRunDuration`), not only for 1 day from their upload. `docs/restore.md` says how to bring
  back a locked backup that a re-tag and a lifecycle rule hid behind a delete marker.
- **The security model says that S3 per-object locks replace a bucket default** (security review v0.5 #12), and
  so do the v0.5 upgrade notes: once Olympos locks its own objects, a long default retention no longer holds them.

### Upgrade notes
- **From v0.4.1, Entra ID installs: set `auth.mode: entra` before upgrading.** Since this release the default sign-in mode
  is local accounts. Without the setting, an upgraded Entra install runs in local mode, where nobody can sign
  in until a local admin exists. Helm: `--set olympos.auth.mode=entra` (the chart refuses to render with
  `olympos.entra` set and no mode). systemd: add `auth: {mode: entra}` under `olympos:` in
  `/etc/olympos/config.yaml`; `olympos-server check-config` and the server's log warn while it is missing.
  A migration moves principals to `(issuer, subject)`; `tenant_id` and `object_id` stay readable until v0.6.
- S3 destinations: add `s3:GetBucketObjectLockConfiguration` (bucket), `s3:PutObjectRetention` and
  `s3:GetObjectRetention` (objects) to the Olympos user's policy (`docs/install.md` › *S3 and S3-compatible
  storage*), all three together. Without them, a bucket with Object Lock is written as before (no lock of
  Olympos's own) and *Test destination* warns; with only the first, uploads to such a bucket fail. A long bucket default retention from earlier versions of the guide is no longer
  needed for Olympos's objects, and **no longer holds them**: S3 applies an object's own retention instead of
  the bucket default, so once the user has the three permissions, each object Olympos writes is locked for its
  tier only (dry runs, probes and audit raw reports for 1 day), however long the default is. Versions written
  before keep the default's lock. Keep the lifecycle rules as what decides how long a backup is kept.
- Runtime detection: on clusters whose nodes are labelled `node-role.kubernetes.io/control-plane` (kubeadm,
  kind, k3s, OpenShift), Falco now stays off those nodes and they leave the sensor list. Set
  `runtime.controlPlane=true` to keep a sensor there. If a sensor shows *Driver failed* with `Operation not
  permitted` after the upgrade, the runtime's default seccomp profile stops the probe: set
  `runtime.seccompProfile.type=Unconfined`.

## [0.4.1] - 2026-11-27

The web UI in the VM packages.

### Fixed
- **The tarball, `.deb` and `.rpm` had no web UI** (every release up to v0.4.0). `scripts/package.sh` built
  the server binary without building the UI, so the binary embedded only a stale `web/dist/index.html` whose
  scripts it did not contain. The browser showed a blank page; its console said that
  `/assets/index-….js` came back as `text/html`. The API and the agent gateway were not affected, and the
  container images were not either: they build the UI. Found on the first VM install of v0.4.0.
  - `scripts/package.sh` builds the UI first, and stops when `index.html` loads a file that the build did not
    write or that the binary does not embed. The release workflow sets up Node and pnpm for it.
  - The systemd smoke test of the `.deb` loads the page and its script, and checks that the script is served
    as JavaScript.
  - The committed `web/dist/index.html` is a placeholder that loads no assets and says the build has no UI. A
    test fails when the embedded `index.html` loads an asset that is not embedded.
  - An `/assets/` file that is not in the build answers 404 instead of `index.html`.

### Upgrade notes
- From v0.4.0 nothing needs action. On a VM, upgrading the package brings the UI; for example, run
  olympos-ansible again with `olympos_version: v0.4.1`.

## [0.4.0] - 2026-11-27

Native ClickHouse backups and restores with ClickHouse's own `BACKUP` and `RESTORE`, written through a new
ingest endpoint of the server and signed; installs with Argo CD or Flux; backup storage immutability as the
storage owner's choice; a release candidate first for every security-model change.

### Added
- **Native ClickHouse backups and restores** ([#62](https://github.com/Warewave-Technology/olympos/issues/62)).
  A ClickHouse job can take its backups with ClickHouse's own `BACKUP` instead of the logical export, and a
  native backup is restored with ClickHouse's own `RESTORE`. It keeps what a logical backup loses: views,
  materialized views, dictionaries, defaults, TTLs, skip indexes, projections and codecs, consistent per
  table. ClickHouse writes to a new **ingest endpoint** of the Olympos server (a minimal S3, `ingest.url`,
  port 9444, off until the URL is set), not to storage: the server streams every object to the job's
  destinations and stays the only writer. See `docs/clickhouse-backups.md`.
  - The job's method: *Native* or *Logical* in a new *Method* step of the backup wizard
    (`engine_options.method`). New jobs on ClickHouse 24.8 or later start on *Native* when the endpoint is on;
    existing jobs stay logical. Native runs back up whole databases and refuse sharded targets.
  - *Weekly full, daily incrementals* (`engine_options.incremental: weekly_full_daily`): the first run of each
    week and month, and every run with a weekly or monthly copy, is a full; the runs of a chain are re-tagged
    so they are kept as long as their incrementals.
  - Every run has its own short-lived credential, for its own backup only, held in memory and revoked when the
    run ends. Its manifest lists every object with its SHA-256 and is **signed** with a new Key Vault key,
    `olympos-manifest` (`keyVault.manifestKeyName`); a run whose manifest does not verify is not restored.
  - Restore from the run's *Restore…*: the check verifies the signed chain and lists every object of the
    selected databases with what the restore does with it. Only what an allowlist on the parsed definitions
    proves harmless is created; the rest is left out with its reason, the checker approves that list, and the
    restore refuses to start when the backup changed since. Replicated tables get Keeper paths of their own.
  - The dry run of a native job is a `BACKUP` of the definitions only (`structure_only`), done in seconds.
  - A byte limit per run, with `ingest.maxRunBytes`; `ingest.maxRuns`, `ingest.maxRunDuration` and
    `ingest.spillDir`; metrics `olympos_ingest_*`; Helm values `olympos.ingest`, `ingestService` and
    `ingestTLSSecret`; the lifecycle rule `olympos-incomplete` (Bicep `incompleteDays`) for the objects of runs
    that did not finish, and the NFS clean-up for them in `docs/install.md`.
  - SPEC §0 principle 1 (a second documented exception: the per-run credential that ClickHouse receives) and
    §10.4 (a native rule next to the logical one): `docs/spec-changes.md` #27, `docs/security-model.md`.
  - The ingest endpoint accepts `UNSIGNED-PAYLOAD` on its HTTPS listener only, because ClickHouse's S3 client
    never signs the body over HTTPS. A PutObject or UploadPart with it must then carry a `Content-MD5` that the
    signature covers; plain HTTP (`devMode`) still needs a body signed with its SHA-256, and `aws-chunked` is
    refused. Over TLS the signature binds the body only through its MD5: `docs/spec-changes.md` #28,
    `docs/security-model.md`.
  - Found in the lab test of v0.4.0-rc.1: a native backup or restore whose target sends no request to the endpoint
    within 5 minutes of its `BACKUP` or `RESTORE` statement is ended with `KILL QUERY` and fails with *no request
    from the target reached the ingest endpoint …*, which points at the ClickHouse pods' egress and their trust of
    the certificate. Before, a ClickHouse that could not reach the endpoint kept retrying, and the run stayed
    *running* until `ingest.maxRunDuration` (6 hours). A restore whose target is lost fails with *the native
    restore may still be running on the target …* instead of *the native backup …*.
- **Install with Argo CD or Flux** ([#59](https://github.com/Warewave-Technology/olympos/issues/59)). Argo CD
  and other tools that render the charts with `helm template` could not keep two Secrets that the charts keep with `lookup`:
  every sync wrote the spent bootstrap token into the agent's identity Secrets again (the probe then retried
  it on every sync) and generated a new database password in the server chart (the server then lost its
  database). The agent chart's `identity.manageSecrets: false` renders no identity Secrets, which are created
  once on the cluster with the token; the server chart's `postgresql.existingSecret` takes the password from
  a Secret the user keeps. *Add cluster* and *Install probe* show a **GitOps (Argo CD, Flux)** variant of the
  command: the Secrets with the token, and the chart values for Git without it. See `docs/install.md`
  (*Install with Argo CD or Flux*).
- Releases that change the security model ship a release candidate first
  ([#60](https://github.com/Warewave-Technology/olympos/issues/60)): the release workflow refuses a final tag
  whose security-model commits are not all in an RC of the same version, before anything is published. Such a
  release is tested in the lab with a focused test plan and passes an independent security review. CI labels
  the pull requests `security-model`. See `docs/development.md` › Releases.

### Changed
- **Storage immutability is the storage owner's choice**
  ([#79](https://github.com/Warewave-Technology/olympos/issues/79)). `deploy/bicep/backup-storage.bicep` put a
  400-day default immutability policy on the backup container (`longestRetentionDays`). A version under it
  cannot be deleted, so no lifecycle rule deleted anything before day 400: every backup and dry run was kept,
  and billed, for 400 days, whatever its tier. The module now takes `defaultImmutabilityDays`, 0 by default,
  which sets no policy and leaves version-level immutability support off, so a new install has a plain
  versioned container; versioning and soft delete stay. A value of 1 or more turns support on for the
  container and sets the policy. The module sets support on the account only with the new
  `accountVersionLevelSupport=true`, which accounts deployed before v0.4.0 pass (Azure allows it only when an
  account is created); a container gets support when it is created, or later by a migration. The
  S3 docs no longer ask for an Object Lock default of at least the longest tier: Object Lock is optional.
  `docs/install.md` (*Immutability (optional)*) and `docs/security-model.md` say what a policy protects (a
  compromised server cannot have backups deleted by re-tagging or overwriting them within its period), what it
  costs (every object is kept at least that long) and what remains without one. SPEC §0 principle 6, §10.3
  and §10.3.1 step 4: `docs/spec-changes.md` #29. Per-tier locks set by the server at write time are planned
  for v0.5.
- The S3 lifecycle rules in `docs/install.md` also expire noncurrent probe versions and remove expired delete
  markers, and the docs ask for versioning on every S3 bucket, with or without Object Lock.
- The S3 destination's help text and its *can delete* warning no longer present Object Lock as the way
  retention is done: retention is lifecycle rules, and Object Lock is optional.

### Security
- Findings of the independent review fixed before the release candidate:
  [docs/security-review-v0.4.md](docs/security-review-v0.4.md).
  - A native restore takes each definition from where ClickHouse's `RESTORE` reads it, by size and checksum: a
    backup in which another file holds a definition's size and checksum is refused, and after the `RESTORE` an
    object that is not the approved definition is dropped and the restore fails, naming it.
  - The restore allowlist reads a table joined after `SAMPLE … OFFSET` or an alias, the `in` function family and
    `IN (db.t)`, and refuses a table named without its database. The `RESTORE` runs in the first restored
    database.
  - A native restore's credential reads only what its `RESTORE` reads: not a database left unselected, not an
    object left out.
  - Native checks: the executor's check at the start of a restore has a slot of its own, a user runs one check
    at a time, and a check ends after 5 minutes.

### Upgrade notes
- From v0.3.1 Olympos itself needs no action: native backups stay off until `ingest.url` is set, and existing ClickHouse jobs keep
  the logical method. Migrations `00026` (ingest credentials, without their secrets) and `00027` (the object
  count of a run) run at start.
- To use native backups, follow `docs/install.md` §5: set `ingest.url`, let ClickHouse trust the endpoint's
  certificate and reach its port, and create the Key Vault key `olympos-manifest` with *Key Vault Crypto User*
  for the server's identity (`deploy/bicep/keyvault.bicep` now does both). For incrementals, weekly retention
  must be at least daily retention plus 7 days plus the job's retry window, and the storage needs the rule for
  `olympos-state=incomplete`.
- **An Azure account deployed with the old Bicep module keeps holding new backups for 400 days** until you
  change its policy. Deploying the new module does not remove the policy (a deployment in incremental mode,
  the default, leaves resources that the template no longer has). Version-level support stays on, on the
  account and on the container, since it cannot be turned off. **Redeploy such an account with
  `accountVersionLevelSupport=true`** in every deployment, so that the module sends the account setting it was
  created with. Without the flag the account update leaves out a setting that is on; the expected outcome, a
  refused account update that changes nothing, is not verified
  ([#79](https://github.com/Warewave-Technology/olympos/issues/79)), and it is the first thing such an install
  meets. The module created the policy **unlocked**; nothing in Olympos locks it. The steps are in
  `docs/install.md` › *Immutability (optional)*, *Accounts deployed before v0.4.0*:
  - Unlocked: **shorten** it to 1 day, the minimum: redeploy with `accountVersionLevelSupport=true
    defaultImmutabilityDays=1` and keep both values. The module shortens the policy with its own update, which
    the module's `CanNotDelete` resource lock allows, and sends the account and container settings as they
    already are. By hand instead: `az storage container immutability-policy create … --period 1 --if-match <etag>`. New
    versions are then expected to follow their tiers after a day (to be verified, #79). Removing the policy
    instead is a delete, which that lock refuses: someone with *Owner* or *User Access Administrator* lifts the
    lock `olympos-backups-cannot-delete` first and puts it back afterwards.
  - Locked (only if someone locked it by hand): it can only be extended, and new backups stay held for 400
    days.
  - Either way, versions already written keep their own 400-day policy until it ends. Shortening them one
    version at a time needs *Storage Blob Data Owner* and is impractical: expect existing backups to stay until
    400 days after they were written; new ones are expected to follow their tiers (to be verified, #79).
  - That lifecycle deletes work on such a container once no policy covers a version is expected, but still to
    be verified on a real account ([#79](https://github.com/Warewave-Technology/olympos/issues/79)).
- A deployment command or parameter file that passes `longestRetentionDays` fails with the new module: remove
  it, or pass `defaultImmutabilityDays` instead.
- **An S3 bucket set up with the 400-day Object Lock default of the earlier docs keeps holding every new
  object for 400 days.** Compliance mode fixes each object version's retention, but the bucket default can be
  lowered or removed with `PutObjectLockConfiguration`; under the documented bucket policy only the
  break-glass role may. As that role, remove it
  (`aws s3api put-object-lock-configuration --bucket olympos-backups --object-lock-configuration '{"ObjectLockEnabled":"Enabled"}'`;
  MinIO: `mc retention clear --default <alias>/olympos-backups`) or set a shorter `Days`. Versions already
  written keep their compliance lock until it ends.
- S3: add the `probe` rule's `NoncurrentVersionExpiration` and the new `markers` rule from `docs/install.md` to
  the bucket's lifecycle configuration.

## [0.3.1] - 2026-11-25

One alert per synthetic credential that cannot be resolved, merged migrations that cannot change, a
tighter secret scan, and a test for ClickHouse restores next to a shared Keeper.

### Changed
- **One alert per synthetic credential that cannot be resolved**
  ([#54](https://github.com/Warewave-Technology/olympos/issues/54)). A credential that could not be read used
  to skip every run of every scenario that used it, silently, and an expired one alerted once per scenario.
  Now each credential sends one message and shows one *Needs attention* item, however many scenarios and
  clusters use it. A permanent failure alerts at once; a temporary one (Key Vault or the key encryption key
  does not answer) alerts when it lasts 30 minutes. See `docs/synthetic-monitoring.md`
  (*Credentials that cannot be resolved*).
  - Behavior change (rulings P13 and P14): a stored value that does not decrypt, an empty secret, a Key Vault
    secret that is missing or forbidden, and a reference the policy refuses, now end the run *error*
    (`credential_broken`) instead of *skipped* (`credential_unavailable`). An expired credential still ends
    *error* (`credential_expired`). These two reasons move no streak and are left out of availability, p95,
    the timeline and the hourly aggregates, so expired credentials no longer open `synthetic.failing` per
    scenario.
  - Found in the lab test of v0.3.1-rc.1 ([#69](https://github.com/Warewave-Technology/olympos/issues/69)):
    the matrix and the scenario's cluster table show *credential unavailable* from the first temporary
    failure, instead of the last run's result while the runs are skipped. The log has one WARN line when a
    credential's state changes and one INFO line when it resolves again, instead of a WARN line per run
    (461 lines in 45 minutes for 3 scenarios on 2 clusters).
- gitleaks allowlists the exact fake values of the tests instead of nine whole test files, so a real secret
  added to one of those files is caught. New fixtures mark their line with `gitleaks:allow`.

### Added
- Events `synthetic.credential_broken` (one per credential and episode) and `synthetic.credential_restored`
  (when it resolves again), a *Needs attention* item (*Synthetic credential*, API kind
  `synthetic_credential_broken`), the matrix cell states *credential error* and *credential unavailable*, and the credential's state on
  *Settings › Synthetic monitoring › Credentials* and on the scenario page. The credential API gains
  `resolve_state`, `resolve_cause` and `resolve_failing_since`.
- CI fails a pull request or a push to `main` that edits, renames or deletes a merged migration, or changes
  one of the latest release (`scripts/check-migrations.sh`).

### Fixed
- Restoring the Olympos database by hand on Rocky / Alma failed at once with `unrecognized configuration
  parameter "transaction_timeout"`: `docs/restore-olympos.md` ran the `pg_restore` on `PATH`, which is 17 there,
  against PostgreSQL 16. The guide now names the PostgreSQL 16 `pg_restore` by its path, and the rule in
  `docs/restore.md`, the *Restore commands* note and a run's restore hint now say to use the new server's
  `pg_restore` (at least the dump's `tool_version`), not any newer one.
- A probe that the gateway refused or revoked before its hello went out logged `EOF` instead of the reason.

### Upgrade notes
From v0.3.0 nothing needs action; the migration runs at start.
- A credential that cannot be resolved is logged once per state change: `synthetic credential cannot be
  resolved` (WARN) and `synthetic credential resolves again` (INFO). The `synthetic run credentials` line of
  each run is now DEBUG; a log alert on it at WARN no longer fires, so move it to the new WARN line.
- `resolve_failures_24h` of a credential now counts only temporary failures; permanent ones end the run as
  `credential_broken` errors and are not counted.
- A `synthetic.failing` that is firing because of an expired credential stays firing until runs pass: runs that
  fail on an expired credential no longer move streaks. Fix the credential, and the next passing runs close it.
- Migration `00025` adds the credential state and copies the routes of `synthetic.credential_expiring` to both
  new events, so every channel that hears about an expiry also hears that a credential cannot be resolved.

## [0.3.0] - 2026-11-24

Synthetic monitoring: scenarios defined once in Olympos run from a probe inside every cluster they target.

### Added
- **Synthetic monitoring** ([#46](https://github.com/Warewave-Technology/olympos/issues/46)): scenarios
  (HTTP requests and flows, DNS, TCP, TLS, with assertions and extracts) defined once in Olympos run from
  inside every cluster they target, and alert when they keep failing. New **Monitoring › Synthetic** area: a
  scenario × cluster matrix with 24-hour availability and p95, scenario details with a 48 × 30-minute
  timeline and alert history, run details with a per-step waterfall, assertions, redacted excerpts and *Copy
  as curl*, and an editor with test runs on one cluster. *Run now* counts toward alerts, test runs never do;
  each person can start 6 of each a minute. See `docs/synthetic-monitoring.md` and `docs/getting-started.md`
  (step 12).
  - **`olympos-probe`**, a new image and Deployment that the agent chart installs next to the agent
    (`probe.enabled: true`; `false` opts out). The probe has no RBAC and no Kubernetes API token; it dials
    out with its own identity (CN `<cluster-uuid>/probe`), which the agent enrolls with the same install
    token, keeps in the Secret `olympos-probe-identity` and renews. Clusters added before: `helm upgrade`,
    then *Settings › Clusters & agents › Install probe* (a probe-only token); the *Status* column shows the
    probe and offers *Revoke probe*. Optional egress NetworkPolicy (`probe.networkPolicy.*`).
  - **Host allowlist** (*Settings › Synthetic monitoring*, admins): exact, wildcard and suffix rules by whole
    labels, *check a host*. IP literals, `localhost`, the Kubernetes API and loopback, link-local, cloud
    metadata, multicast and broadcast addresses are always denied; the probe resolves each name once,
    without the search list, dials the address it checked and checks every redirect hop.
  - **Credentials for scenarios** (bearer, basic, header, OAuth2 client credentials), stored encrypted or as
    Key Vault references, bound to hosts, with expiry. This is a documented exception to "credentials never
    enter the cluster": each run's credentials are sealed with HPKE to the probe's connection, kept in memory,
    attached only to bound hosts and removed on redirects; values derived from them may only go to those
    hosts; responses are redacted on the probe. See `docs/security-model.md`. A header credential cannot use
    a header the probe would never send it in (`Host`, `Cookie`, `Content-Type`, `Accept-Encoding`, `Range`,
    the transport's headers, …): it is refused when saved.
  - Alerts per cluster after N failed runs, a critical fleet alert at N failing clusters, recovery after N
    passes, one message per open and resolve, a per-scenario channel. New events `synthetic.failing`,
    `synthetic.critical`, `synthetic.recovered`, `probe.offline`, `probe.online`,
    `synthetic.credential_expiring` and `synthetic.allowlist_changed`; on upgrade, every channel that gets
    `grant.changed` is routed `synthetic.allowlist_changed` too.
  - New role **`synthetic-editor`** (scenarios in its scope; not for guests). Admins manage the allowlist and
    the credentials.
  - Rate caps (600 requests a minute per cluster, 120 per scenario and cluster, worst case counted) and
    retention (runs 30 days, hourly aggregates 400 days, excerpts and test runs 7 days, alerts forever).
    New server keys `synthetic.runRetention`, `synthetic.aggregateRetention`, `synthetic.excerptRetention`,
    `synthetic.maxRequestsPerMinutePerCluster`, `synthetic.maxRequestsPerMinutePerScenario` and
    `synthetic.probeOfflineAlertAfter`.
  - API `/api/v1/synthetic/*`, `POST /api/v1/clusters/{id}/probe-token` and `DELETE /api/v1/clusters/{id}/probe`
    (OpenAPI updated). Migration `00024` (down refused while `synthetic-editor` grants exist).
  - After a restore of the Olympos database, probes reconnect by themselves: the server moves the allowlist
    version ahead at start-up. Probes whose certificate was renewed after the dump need *Install probe*, and
    credentials rotated after it must be rotated again. See `docs/restore-olympos.md`
    (*Synthetic monitoring after a restore*).
- Lab: `synth-web` in both lab clusters, with CoreDNS answering every `*.olympos-lab.test` name with it and
  `metadata.olympos-lab.test` with `169.254.169.254`; the e2e test `TestM9SyntheticMonitoring` (a second
  Olympos cluster `lab-b` in the same kind cluster).

### Upgrade notes
From v0.2.0 nothing needs action on the server; the migrations run at start.
- Migration `00024` adds synthetic monitoring and the `synthetic-editor` role. Every Slack channel that
  receives `grant.changed` is routed `synthetic.allowlist_changed` too (the migration adds those routes).
  The other new events get no route: add them under *Settings › Notifications › Routing*.
- The agent chart installs the probe by default (`probe.enabled: true`). A `helm upgrade` of an agent adds
  the probe Deployment, which waits until *Settings › Clusters & agents › Install probe* gives it a token.
  Set `probe.enabled=false` to leave it out.
- Mirrored or air-gapped registries need the new image `olympos-probe` next to `olympos-agent`; verify it
  with cosign as described in `docs/install.md`.

## [0.2.0] - 2026-11-23

Restore from the UI, destination groups, a signed kube-bench image.

### Since v0.2.0-rc.1

#### Fixed
- Editing a backup job whose password is stored in Olympos failed with "Invalid job" and no highlighted
  field, unless the password was typed again (also in v0.1.0). The form now keeps the stored password as
  it says, asks for a new one only when the user changes, and shows a refused field on its step.

### Added
- **Restore from the UI into a new target, with approval** ([#22](https://github.com/Warewave-Technology/olympos/issues/22)):
  *Restore…* on a succeeded or partial run loads its copy into a new PostgreSQL, ClickHouse or
  Vault/OpenBao target that Olympos discovered, in any cluster, never the backup's own. The dialog checks
  the target over its tunnel with the given credential (nothing written); the request then waits on
  *Approvals* for another person with `operate` on both clusters (the maker needs `read` on the backup's
  cluster and `operate` on the target's). Admins on both clusters can start it at once as **break-glass**
  with a justification (event `restore.break_glass`). Pending requests expire after `changeRequests.ttl`,
  approved ones that do not start within 24 hours. The server checks the target again, verifies the copy's
  SHA-256 before writing anything and every zip entry's CRC while restoring, never drops or overwrites
  anything (a database with user objects on the target refuses the request), and shows progress and a
  result per database. The target credential and the Vault token are deleted when the request ends. API
  `/api/v1/restores` (`/check`, `/{id}/approve`, `/reject`, `/cancel`); events `restore.requested`,
  `restore.approved`, `restore.rejected`, `restore.started`, `restore.succeeded`, `restore.failed`,
  `restore.break_glass`. See `docs/restore.md` (Restore from the UI) and `docs/getting-started.md` (step 9).
  - PostgreSQL: `pg_restore` of the target's major version (the dump's must be the same or older); roles
    from `globals.sql` with a superuser only, roles that exist on the target are left alone.
  - ClickHouse, deliberately conservative: databases and MergeTree-family, Replicated, Log and Memory tables
    with their data, from DDL Olympos generates (no SQL text from the backup runs on the target). Views,
    materialized views, dictionaries, other engines and secondary table features (defaults, TTL, indexes,
    codecs, settings, …) are listed in the result to re-apply from your schema.
  - Vault/OpenBao: `snapshot-force` with a token of the new Vault (default policy plus `update` and `sudo`
    on `sys/storage/raft/snapshot-force`) into an initialized, unsealed, active node that is not configured
    in Olympos; unseal it afterwards with the source's keys.
- Lab: new, empty restore targets `restore-pg` (PostgreSQL 16, TLS), `restore-ch` (ClickHouse) and
  `restore-vault` (Vault, raft, TLS), and the e2e test `TestM8Restores`.
- The server image and the packages ship the pinned official `clickhouse` binary (LTS) as the restore client;
  new key `backup.clickhouseClient`. Size: packages grow by about 200-230 MB per architecture
  (about 750 MB more under `/usr/lib/olympos/bin`) and the server image goes from about 0.8 to 1.8 GB. See
  `docs/configuration.md`.
- **Signed kube-bench image** ([#26](https://github.com/Warewave-Technology/olympos/issues/26)): upstream
  kube-bench images are not signed, so each release copies the digest the agent pins to
  `ghcr.io/warewave-technology/kube-bench` and signs it with the release identity. New agent chart value
  `bench.imageRepository` pulls that digest from this or your own mirror; the digest never changes with the
  repository. An example Kyverno `ImageValidatingPolicy` is in `deploy/kyverno/kube-bench-signature.yaml`. See
  `docs/install.md` (The kube-bench image).
- **Destination groups** ([#32](https://github.com/Warewave-Technology/olympos/issues/32)): a named list of
  two to four destinations of any kinds (Azure Blob, S3, NFS), under *Settings › Destinations › Groups*
  (`/api/v1/destination-groups`). A backup job, or the Olympos database backup, writes to one destination or
  to a group: wizard step 3, job edit and the *Olympos database* card (`destination_group_id` in the API).
  Each run makes one dump and streams it to every member at once; each copy is verified by size and
  SHA-256. Two members that write to the same location are refused. A destination in a group, and a group
  that a job uses, cannot be deleted. See `docs/getting-started.md` (step 6).
- Per-copy results: a *Copies* table on each run (`copies` in run responses), and manifests name their
  `destination` and `group`. The *Olympos database* card shows the copies of its last run.
- The last successful copy per destination: `destinations_last_success` on jobs and on
  `GET /api/v1/backup/self`; a group job's row on *Backups › Jobs* and the *Olympos database* card list each
  member with the time of its last copy.
- Run status **Partial**: some copies written, not all. Amber badge and *Runs* filter, its own count in the
  24-hour summaries, the event `backup.partial` (not opt-in), and the *Needs attention* items *Backup
  incomplete* (`backup_partial`) and *Olympos backup incomplete* (`self_backup_partial`).
- **Repair runs**: after a partial run, a new dump is written to the missing destinations only
  (`repair_of` names the original run). Up to three repairs, spaced out: 5 minutes after the partial run,
  30 minutes after the first repair, 2 hours after the second, each inside the job's retry window. A
  waiting repair is `queued` with `not_before`; the partial run's details carry `next_repair_at`, and
  `backup.partial` carries `next_attempt_at`. It does not block *Run now*. A repair that completes every
  copy sends `backup.succeeded` (opt-in); one that gives up sends `backup.failed` with the missing
  destinations. A repair that comes due while its job is disabled or paused is skipped quietly.
- Stall detection: a destination that takes no data for 10 minutes, or does not finish within 10 minutes
  after the end of the stream, is detached so the other copies can finish. An upload that does not return
  within 30 seconds after that (blocked in the kernel on a hard NFS mount) is abandoned and logged.
- Restore from a chosen copy: *Restore from copy* on a run and on the *Olympos database* card, and
  `?copy=<destination id>` on `GET /api/v1/backup/runs/{id}` and `GET /api/v1/backup/self`. A destination
  whose copy failed in the run is listed but cannot be chosen; a copy a repair wrote there is restored from
  the repair run (in the API, `?copy=` on the original run still returns it).
- Metric `olympos_backup_copies_total{destination,status}`; `olympos_backup_runs_total` counts
  `status="partial"`.

### Changed
- The retention tier (`olympos-tier`) is decided per destination: a copy is `monthly` or `weekly` when that
  destination has no such copy of the job yet. Copies of one run can carry different tiers.
- The 24-hour counts on *Backups* and the Dashboard count original runs only: repair runs are not counted,
  and a partial run counts as succeeded once a repair has written its missing copies.
- A destination that holds copies of backup runs (`copies` on the destination) cannot be deleted, even when
  no job uses it any more: those runs' restore commands point at it. The refusal says so (409 *destination
  holds copies of N backup run(s)*) and the *Delete* confirmation explains it. Destinations that only hold
  runs from before this release can still be deleted.
- A run's restore commands use the destination the run was written to. Before, they used the job's current
  destination, so after a job moved to another destination, older runs showed commands for the wrong
  storage. Runs from before this release still use the job's destination.

### Upgrade notes
From v0.1.0 nothing needs action; the migrations run at start.
- The server image grows from about 0.8 to 1.8 GB and the packages by about 200-230 MB per architecture
  (the `clickhouse` restore client). Plan node disk and registry space for it.
- Migration `00023` adds restore requests. The new events `restore.failed` and `restore.break_glass` are
  routed to every Slack channel that receives `backup.failed` (the migration adds those routes). The other
  `restore.*` events get no route: add them, or move these two, under *Settings › Notifications › Routing*.
- Migration `00022` runs at start. Existing jobs, runs and single-destination backups are unchanged.
- The new event `backup.partial` is routed to every Slack channel that receives `backup.failed` (the
  migration adds those routes). Review *Settings › Notifications › Routing* if you want it elsewhere.

### Documentation
- `docs/openapi.yaml` listed `notify_on_success` twice in `BackupJobInput`, which strict YAML parsers
  reject.
- The Graph permission `User.ReadBasic.All` was documented on the Entra app registration, where it has no
  effect: Olympos calls Graph as the server's managed identity (or service principal), so the person search
  and the daily principal sync failed with `403 Forbidden`. `docs/azure.md` now assigns the Graph app role to
  that identity with `az rest`, and `docs/troubleshooting.md` covers the error.

## [0.1.0] - 2026-11-21

First public release.

### Upgrade notes
A new installation needs none of this: start with `docs/install.md` (Kubernetes) or
`docs/install-systemd.md` (Linux VM).

From a release candidate: nothing to do. The *Since v0.1.0-rc.N* sections of `CHANGELOG.md` list what
changed.

From a build before v0.1.0-rc.1: these changes came from the security review
(`docs/security-review-v0.1.md`) and can stop backups until the setting is made:
1. **Targets no longer trust public CAs.** Add the CA to `targetTLS.caBundleFile`, or set
   `targetTLS.systemRoots: true`. The error message names the setting.
2. **`kv://` references need a rule for non-global-admin users.** Add a `keyVault.references` rule
   (glob on `<vault>/<secret>` plus cluster label scope); without one, only global admins can enter them.
3. **TLS names are pinned.** When a target's `olympos.io/tls-server-name` annotation changes, the target
   keeps the pinned name until an admin of the cluster accepts the new one (*Needs attention* →
   "TLS name changed", then *Backups*).
4. **One server replica.** The Helm chart refuses `replicas > 1` unless `experimental.multiReplica: true`
   (unsupported; multi-replica is planned for v0.2).

### Since v0.1.0-rc.3
Found by installing the rc.3 packages and charts from scratch. Nothing needs action when upgrading from
rc.3; on Rocky/Alma, install `postgresql16-contrib` if the first start failed with `pgcrypto`.

#### Fixed
- `check-config -db` printed `config ok` for a Key Vault the server could not use; the server then stopped
  at start (`load hmac key`). It now reads the HMAC secret and wraps and unwraps with the KEK like the server,
  checks that the `pgcrypto` extension is available, and (also without `-db`) parses the target and storage CA
  bundles and the `keyVault.references` rules.
- systemd: the documented `sudo olympos-server check-config -db` and `migrate` ran as root and failed against
  the local database (`role "root" does not exist`); they are `sudo -u olympos …` now, in the package's
  post-install message too.
- Rocky/Alma: the install guide missed `postgresql16-contrib` (the schema needs `pgcrypto`) and used the
  x86_64 PGDG repository package, which fails on arm64; the `.rpm` now recommends `postgresql16-contrib`. On
  Azure Database for PostgreSQL, `pgcrypto` has to be allowed in `azure.extensions` (documented).

### Since v0.1.0-rc.2
For anyone testing the release candidates. Nothing here needs action when upgrading from rc.2.

#### Added
- *Audit › Raw reports*: choose where raw Kubescape, Polaris and kube-bench reports are kept
  (`GET`/`PUT /api/v1/audit/settings`, global admin). Before, the `audit.raw_destination_id` setting could
  only be set with SQL.

#### Fixed
- Helm: setting `olympos.listen`, `olympos.experimental` or (with `gatewayTLSSecret`) `olympos.gateway` wrote
  the section twice and the server did not start (duplicate YAML key). The chart now merges its own keys
  with yours, so UI TLS (`listen.tlsCertFile`) and `gateway.extraSANs` can be set. `postgresql.bundled=false`
  without `olympos.database.dsnRef` (or `dsn`) now fails the render instead of starting without a database.
- UI and error messages pointed to *Security* for `tls.missing` and `transfer.compressed_mode`, and to
  *Settings › Clusters*; the Key Vault *Needs attention* items linked to the Access page.
- Scheduler leaders held their advisory lock on a pool connection; on a host with 4 CPUs (pgxpool's default
  pool size) they took the whole pool and the server never became ready. Locks now use their own
  connections; the pool has at least 16 connections unless the DSN sets `pool_max_conns`.
- Release checksums (`SHA256SUMS-<arch>`) and signature bundles name pre-release packages the way GitHub
  stores them (`~` becomes `.`); `sha256sum -c` against v0.1.0-rc.2 found no files.
- Dashboard › Needs attention: the Key Vault items (`kek_purgeable`, `kek_recovery_unknown`) were checked
  only at server start and stayed after the vault was fixed; the server now checks every hour and logs
  when the result changes. The *Agent offline* item used a fixed 5 minutes; it now waits for
  `agents.offlineAlertAfter`, like the `agent.offline` message.
- UI: a backup run's restore commands were squeezed into a narrow column; the Jobs table showed the next run
  in the browser's time zone next to a schedule in the job's zone (now both in the job's zone); change
  requests showed the vault as `cluster / namespace / namespace/service`.

#### Documentation
- New pages: [Configuration](docs/configuration.md) (every server setting, Helm value and environment
  variable), [Access](docs/access.md) (roles, scopes, the first admin, guests),
  [Findings and events](docs/findings-and-events.md) (what each finding, *Needs attention* item and
  notification means and how to fix it), [Troubleshooting](docs/troubleshooting.md),
  [Upgrading](docs/upgrade.md) and [Azure prerequisites](docs/azure.md) (managed identity, Workload Identity,
  the Bicep templates).
- `docs/install.md` set `keyVault.managedIdentityClientID` in the Helm example; with Workload Identity it
  must stay empty (setting it bypasses Workload Identity).
- [Getting started](docs/getting-started.md): the local lab step by step, with a screenshot for every step
  taken by `web/scripts/docs-tour.mjs` (`pnpm docs-tour`), which also checks that the steps still work.
- README: requirements up front (Entra ID and Azure Key Vault are required), a working try-it path
  (`./test/e2e/env.sh`), real screenshots instead of mock data; [docs/README.md](docs/README.md) maps all docs.
- Documentation paths in the UI (restore commands, the Olympos database card) link to the docs on GitHub.

#### Changed
- `release.yml` runs as a dry run on pull requests and main pushes that touch the release inputs, and
  checks checksums and package versions strictly; signed releases verify their own signatures.
- `E2E_CPUS=4 ./test/e2e/run.sh` runs the kind e2e on 4 CPUs, like a CI runner.

### Added
- Cluster inventory through a read-only, outbound-only agent (enrollment with one-time tokens, mTLS, pinned
  internal CA); dashboard with versions, providers, end-of-life and Needs attention.
- Backups of PostgreSQL, ClickHouse and Vault/OpenBao (raft) through the agent tunnel to Azure Blob (managed
  identity, no delete), S3 (and S3-compatible) or NFS; GFS retention by tags and lifecycle rules; missed-run
  detection; dead man's switch; per-run restore commands.
- Vault/OpenBao secret changes with maker/checker approval, envelope-encrypted values, check-and-set writes,
  an `applying` state with reconciliation, and drift detection.
- Audits: kubescape (frameworks baked in, works air-gapped), polaris and opt-in kube-bench, with
  per-check details.
- Security: running images by digest with trivy, Kyverno policies and violations, NetworkPolicy coverage
  with a connection simulator, credentials in ConfigMaps, opt-in Secret inventory (key names only).
- Notifications to Slack with routing; noisy events grouped per cluster and scan.
- Agent reconnect semantics: state snapshots with generations, buffered kube-bench results, retries after
  reconnect, debounced offline/online/flapping alerts.
- Deployment with Helm (bundled PostgreSQL by default) or as a hardened systemd service (`.deb`, `.rpm`,
  tarball); built-in `olympos-self` backup of Olympos' own database.
- Signed releases (cosign keyless) with SBOMs (SPDX, CycloneDX) and provenance.

### Security
- No password crosses a non-TLS connection in `e2e-tls` mode (PostgreSQL only with SCRAM-SHA-256).
- Dev login and the local key vault exist only in development builds.
- Target TLS names are pinned (changes need an admin) and targets trust only configured CAs.
- Key Vault references users enter are limited by `keyVault.references`; Olympos' own secrets are never
  referenceable.
- Findings of the independent review fixed or accepted: [docs/security-review-v0.1.md](docs/security-review-v0.1.md).

[Unreleased]: https://github.com/Warewave-Technology/olympos/compare/v0.11.3...HEAD
[0.11.3]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.11.3
[0.11.2]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.11.2
[0.11.1]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.11.1
[0.11.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.11.0
[0.10.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.10.0
[0.9.2]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.9.2
[0.9.1]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.9.1
[0.9.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.9.0
[0.8.1]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.8.1
[0.7.3]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.7.3
[0.8.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.8.0
[0.7.2]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.7.2
[0.7.1]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.7.1
[0.7.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.7.0
[0.6.3]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.6.3
[0.6.2]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.6.2
[0.6.1]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.6.1
[0.6.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.6.0
[0.5.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.5.0
[0.4.1]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.4.1
[0.4.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.4.0
[0.3.1]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.3.1
[0.3.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.3.0
[0.2.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.2.0
[0.1.0]: https://github.com/Warewave-Technology/olympos/releases/tag/v0.1.0
