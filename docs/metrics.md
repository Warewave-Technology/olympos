# Metrics

**Metrics** shows ready dashboards on each cluster's own Prometheus, next to everything else Olympos shows about the
cluster: Kubernetes dashboards, dashboards for the components Olympos already knows (PostgreSQL, Vault · OpenBao,
ClickHouse, NATS, Kyverno, Falco and the Olympos agent), **Explore** for free PromQL, a **war room** for a screen in a
room, and **displays**, screens on a wall that show a playlist without anyone signed in. Metrics is read-only.
Olympos never writes to Prometheus, never installs or configures Prometheus or an exporter, and never stores a
metric.

- [How it works](#how-it-works)
- [What Metrics is not](#what-metrics-is-not)
- [What it needs](#what-it-needs)
- [Choose another Prometheus, or none](#choose-another-prometheus-or-none)
- [Metrics home](#metrics-home)
- [The dashboards](#the-dashboards)
- [Reading a panel](#reading-a-panel)
- [Metrics on other pages](#metrics-on-other-pages)
- [Explore](#explore)
- [The war room and Firing now](#the-war-room-and-firing-now)
- [Displays](#displays)
- [Limits that protect Prometheus and the server](#limits-that-protect-prometheus-and-the-server)
- [Who can see what](#who-can-see-what)
- [When something is missing](#when-something-is-missing)

## How it works

- **The agent finds Prometheus.** It lists the Prometheus Operator's `Prometheus` objects in its cluster, and
  Services annotated `olympos.io/prometheus: "true"`, and reports them to the server when they change.
- **The server reads only when a page asks.** Each read goes through the cluster's agent, on a tunnel of its own
  that allows `GET` and form `POST` on nine read paths of Prometheus's API, and nothing else: no admin API, no
  remote write, no reload, no configuration, no targets. The full list is in
  [the security model](security-model.md#metrics-the-prometheus-tunnel-and-display-tokens-v011).
- **Nothing is stored.** Every number on a page comes from the cluster's Prometheus when the page asks. Answers are
  kept 15 s in the server's memory and shared by everyone who may read them, so ten people and a war room on the same
  dashboard ask Prometheus once. The history you can see is what the cluster's Prometheus keeps (its retention).
- **Every query is checked before it leaves the server.** A query over a limit is refused with its reason, never cut
  into something that looks whole ([limits](#limits-that-protect-prometheus-and-the-server)).
- **Clusters are kept apart.** A slow Prometheus in one cluster never makes another cluster's panels wait.
- **Viewers never send PromQL.** The server builds each dashboard query from the built-in definition and your
  variables. Only [Explore](#explore) takes a query you write, and every Explore query is in the activity log.

## What Metrics is not

- **Not a place to manage alerts.** Metrics shows the alerts that fire in each cluster's Prometheus, read-only. It
  does not create, edit or silence alert rules, and it does not send Prometheus alerts: Alertmanager keeps sending
  them as before.
- **Not a dashboard editor.** The dashboards are built into Olympos and cannot be edited or added to in v0.11. There
  is no Grafana import. If you need your own dashboards, keep Grafana for them; *Copy as panel JSON* gives a panel's
  definition to start from.
- **Not a central Prometheus.** Metrics reads the Prometheus inside each cluster through its agent. It does not read
  Thanos, Mimir, VictoriaMetrics or any endpoint outside the cluster.
- **Not logs or traces.**

## What it needs

### A Prometheus in each cluster

The Kubernetes dashboards are made for **kube-prometheus-stack** (the Prometheus Operator with kube-state-metrics,
node-exporter and the kubelet's cAdvisor). Any Prometheus with the same metrics fills them too. The agent finds:

- every `monitoring.coreos.com/v1` **`Prometheus`** object, on its web port (`spec.portName`, `web` by default) and
  its `routePrefix`;
- every **Service annotated** `olympos.io/prometheus: "true"`, for a Prometheus installed without the operator:

  ```yaml
  metadata:
    annotations:
      olympos.io/prometheus: "true"
      olympos.io/prometheus-port: "9090"   # optional: a port name or number
  ```

  Without `olympos.io/prometheus-port`, the agent uses the port named `web` or `http-web`, else port 9090, else the
  Service's only port.

Olympos reads Prometheus over plain HTTP inside the cluster, with no token and no client certificate. Not supported in
v0.11: a Prometheus that serves only HTTPS (*TLS: not supported*), one that needs authentication, one that listens on
localhost only (`spec.listenLocal`), and Prometheus pods on the host network.

If a NetworkPolicy guards the Prometheus pods, let the agent's namespace reach their web port. See
[installing](install.md#prometheus-for-metrics).

A cluster's choice is automatic:

| The agent found | Olympos uses |
|---|---|
| One `Prometheus` object | That one, and keeps it |
| Several `Prometheus` objects | None, until an admin chooses, also when only one of them is left later |
| Only annotated Services | None, until an admin chooses |
| Nothing | None: the cluster shows *No Prometheus found* |

Once Olympos has chosen an instance by itself, it keeps that one. A `Prometheus` object created later is listed in
*Settings › Clusters & agents* but never used without an admin, and if the instance in use goes away Olympos does not
switch to another by itself. Labels never decide, kube-prometheus-stack's included: whoever creates a `Prometheus`
object sets them. An instance found only through the annotation is never chosen automatically either: anyone who can
annotate a Service in the cluster could otherwise decide what the dashboards show. Every change of the instance in
use is in the activity log (`metrics.instance.chosen`).

The agent reports every `Prometheus` object, and at most 3 annotated Services per namespace and 50 in all. Settings
says how many were left out; the instance in use is never left out.

### The agent at v0.11

Metrics needs the v0.11 agent and its chart. Upgrading the agent's chart adds one rule to the agent's ClusterRole:
`list` and `watch` on `prometheuses.monitoring.coreos.com`, nothing else of the operator's API group
([upgrading](upgrade.md)). An older agent keeps working for everything else, but it does not look for Prometheus or
serve the Prometheus tunnel, so its cluster shows *Update the agent* on the Metrics pages.

The agent reports a Prometheus Operator installed after it within 5 minutes, and annotated Services as soon as they
change.

## Choose another Prometheus, or none

![Settings › Clusters & agents: the Choose Prometheus dialog with Automatic, the operator instance and None, over the cluster's Prometheus card](images/metrics-01-settings-prometheus.png)

*Settings › Clusters & agents* shows, for the selected cluster, the **Prometheus** card: the instance *In use*, how it
was *Chosen* (*Automatically* or *By* an admin), its *Status* (*Readable*, or why not), and every instance *Found*
when there are several. Each instance shows its kind, *kube-prometheus-stack* when it is one, its version and
retention, and how many pods are ready. The instance in use shows Prometheus's own version and retention, read from
its API. The other instances show what their `Prometheus` object names (`spec.version`, often an image tag such as
`v3.17.0-distroless`, and `spec.retention`), and an instance found through the annotation shows neither.

An admin with scope `all` chooses with **Choose Prometheus**:

- *Automatic*: the rule above. With exactly one `Prometheus` object, Olympos chooses it at once and keeps it. When the
  cluster waits for an admin (several were found, or the instance in use is gone), the dialog of v0.11.0 opens on
  *Automatic* and cannot save it: choose the instance itself, or save *None* first and then *Automatic*.
- One of the instances found. An instance found through the annotation says that whoever can annotate the Service
  decides what the dashboards show. An instance that serves only HTTPS cannot be chosen.
- *None*: Metrics reads nothing from this cluster. Its panels say *An admin turned Metrics off for this cluster*.

The choice applies at once to dashboards, Explore, the war room and displays, and it is in the activity log
(`metrics.instance.chosen`, with the choice before and after). So is a change Olympos makes by itself, by *Olympos*.

## Metrics home

![Metrics home with two clusters: the dashboards with "data in", the alerts firing in Prometheus and the Prometheus of each cluster](images/metrics-02-home.png)

**Monitoring** opens on the **Metrics** tab. Its header has **Explore** (for those who may use it) and **War room**.
The page has:

- **Kubernetes** and **Components**: every built-in dashboard, with the clusters where its metrics were found today:
  *data in* and a chip per cluster, *· some* on a chip when only part of the metrics was found (hover for the
  missing ones), *no data in any cluster*, or *not checked yet*. Once a day, Olympos asks each cluster's Prometheus
  which of each dashboard's metric names it has. It keeps the names only.
- **Firing in Prometheus**: the alerts firing now in each cluster's Prometheus (`/api/v1/alerts`), with their
  severity, name, cluster, the labels that say what they are about, and for how long. kube-prometheus-stack's
  `Watchdog` and `InfoInhibitor`, which always fire, are left out. A cluster that did not answer is named under the
  table.
- **Prometheus per cluster**: the instance in use, its version and retention (Prometheus's own), *Targets up* (from
  `up`), the health and the number of alerts firing.

| Health | Means |
|---|---|
| OK | Prometheus answered and every target is up |
| *N* targets down | Prometheus answered; some targets are down |
| Not answering | Prometheus did not answer, or the agent could not reach it. Hover for the reason |
| No Prometheus found | The cluster has no Prometheus Olympos reads: none found, several, annotation only, *None* chosen (*An admin turned Metrics off for this cluster*), TLS, no ready pod, the instance in use gone. Hover for the reason |
| Update the agent | The agent does not serve the Prometheus tunnel |
| Agent offline | The cluster's agent is not connected |

## The dashboards

![The Cluster dashboard over the last 6 hours: nodes, pods, CPU and memory, restarts, network, and a Volumes panel on No data](images/metrics-03-cluster-dashboard.png)

Each dashboard is a versioned definition in the Olympos repository, shown as *built-in · v1*. Each one names the
exporter and the version its queries were checked against; Olympos's tests compare every query with answers recorded
from that version. Other versions usually work: a metric that was renamed shows as *No data* on its panel.

**Kubernetes**

| Dashboard | Shows | Needs (checked against) |
|---|---|---|
| Cluster | Nodes, pods, CPU and memory used against requests and allocatable, CPU by namespace, restarts, OOM kills, network, volumes filling up, the pods throttled most | kube-state-metrics, node-exporter, kubelet/cAdvisor (kube-prometheus-stack 96.8.2, Prometheus v3.17.0, Kubernetes v1.37.0) |
| Nodes | CPU, load, memory, disk IO, filesystem use and the days until full, network, pressure conditions | node-exporter, kube-state-metrics (as above) |
| Namespaces & workloads | Use against requests and limits, throttling, restarts, network, by namespace and workload | kubelet/cAdvisor, kube-state-metrics (as above) |
| Pod | CPU, memory, throttling, restarts and network per container of one pod | kubelet/cAdvisor, kube-state-metrics (as above) |
| Volumes | Each PVC's use, inodes and days until full | kubelet volume stats (as above); only volumes whose CSI driver reports them |
| CoreDNS | Queries, response codes, latency, cache hits | CoreDNS's `prometheus` plugin (as above) |
| Traefik | Requests, 4xx and 5xx share, p95 and p99 latency by service, open connections, the days until each certificate expires | Traefik's metrics (v3.8.2, chart 43.3.1), which its chart does not have scraped by default: [below](#traefik) |
| Prometheus | Targets up and down, scrape failures, head series, storage, rule evaluation | Prometheus's own metrics (v3.17.0) |

**Components**

| Dashboard | Shows | Needs (checked against) |
|---|---|---|
| PostgreSQL | Up, connections against the maximum, transactions, rollbacks, replication lag, cache hit, locks, the longest transaction, slow and most called queries | postgres_exporter (v0.21.1, chart 8.4.0, PostgreSQL 17.7) or CloudNativePG's metrics (1.31.0, `enablePodMonitor`). The query panels need `pg_stat_statements` and the exporter's `stat_statements` collector; locks need postgres_exporter's locks collector |
| Vault · OpenBao | Sealed state, active node, request latency, tokens, leases, Raft commit time and peers | `/v1/sys/metrics?format=prometheus` scraped by Prometheus (Vault 2.2.2, telemetry with `disable_hostname`). OpenBao keeps Vault's metric names. The Raft panels fill only with integrated storage |
| ClickHouse | Queries, failed queries, inserts, merges, parts, replication queue, memory | ClickHouse's built-in Prometheus endpoint (ClickHouse 25.8, `<prometheus>` on port 9363) |
| NATS | Messages and bytes, connections, slow consumers, JetStream storage, consumer pending | prometheus-nats-exporter (0.20.3, nats chart 2.15.3 with `promExporter` and its PodMonitor). The JetStream panels need the exporter's `-jsz=all` |
| Kyverno | Policy results, failing policies, admission latency, background scans | Kyverno's controllers (v1.20.0, chart 3.10.0, their ServiceMonitors). 1.20 counts CEL policies; older versions count ClusterPolicies; both are read |
| Falco | Events by rule and priority, kernel and output drops | Falco's metrics (0.45.2, chart 9.2.2, `metrics.enabled` and its ServiceMonitor) |
| Olympos agent & probe | Agents online, tunnels open, agent reconnects, probe runs | The Olympos server's own `/metrics` (port 9090), scraped by a Prometheus in that cluster. The agent and the probe have no metrics port. The server chart creates the `<release>-metrics` Service; the ServiceMonitor is yours |

The war room is a dashboard too ([below](#the-war-room-and-firing-now)).

### Traefik

Traefik's Helm chart opens the metrics endpoint but does not ask Prometheus to read it. Turn that on in the chart's
values:

```yaml
metrics:
  prometheus:
    service:
      enabled: true
    serviceMonitor:
      enabled: true
      # The label your Prometheus selects ServiceMonitors by. For kube-prometheus-stack, its release name.
      additionalLabels:
        release: kube-prometheus-stack
```

The dashboard has data as soon as Prometheus reads Traefik. *data in* on Metrics home follows within a day.

![The Traefik dashboard over the last hour: requests, error rate and latency by service, answers by status, errors at the entry points, open connections and a certificate with its days left](images/metrics-09-traefik.png)

- **Service** is Traefik's name for it, such as `payments-api-80@kubernetes`: namespace, Service, port, and where
  Traefik read it from.
- **Errors at the entry points** counts every answer, also those Traefik gives itself: 404 for a request that matches no
  route, 503 for a service with no ready pod. Traefik counts those for no service, so *Error rate* does not have them.
  *Service* does not change this panel, *Open connections* or *Certificates*. The war room's *Ingress 5xx rate* is this
  count over all entry points.
- **Latency is an estimate.** By default Traefik counts requests only as under 0.1, 0.3, 1.2 or 5 seconds, so a
  service that always answers in 10 ms can show a p95 near 95 ms. Set `metrics.prometheus.buckets` in the chart for finer
  steps, such as `"0.01,0.05,0.1,0.3,1.2,5.0"`. WebSocket and SSE connections are left out: they last as long as the
  client stays.
- **gRPC** requests count by their gRPC status: *Unknown*, *Deadline exceeded*, *Unimplemented*, *Internal*, *Unavailable*
  and *Data loss* as 5xx, every other but *OK* as 4xx. *Answers by status* shows the status as Traefik does, 0 to 16.
- **Certificates** lists those Traefik holds itself. One that a load balancer in front of it serves is not there. A
  certificate you removed stays on the list until Traefik restarts.
- With a PodMonitor instead of a ServiceMonitor the dashboard works the same, but *Service* offers only *All*.

Up to v0.11.2 this place had an *Ingress NGINX* dashboard. The Kubernetes project
[ended ingress-nginx](https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/) in March 2026: it gets no more
security fixes. The upgrade moves the displays that showed it to Traefik.

### Cluster, variables and range

A dashboard shows one cluster at a time: choose it in **Cluster**. Clusters without a Prometheus Olympos reads are
listed with *no Prometheus Olympos can read*. Some dashboards have more variables (*Namespace*, *Pod*, *Node*,
*Service*, *Instance*, *Database*, *Server*), whose values come from the cluster's Prometheus. A variable that offers
*All* starts with it. A dashboard that shows one namespace or one pod at a time asks for it first (*Choose namespace
and pod*). When no namespace has the dashboard's metrics, because the component is not scraped in that cluster, there
is nothing to choose: the page says *No data* and names the metrics the dashboard expects.

The range is in the header: *Last 1 h* to *Last 7 days* (6 hours by default). The cluster, the variables and the range
are in the URL, so a link opens the same view. The header has the refresh control (*Refresh* and *Auto*).

Rows of some tables link to another dashboard: a volume of the Cluster dashboard opens Volumes, a throttled pod opens
Pod, a namespace of Namespaces & workloads opens it for that namespace.

### The panel menu

Each panel's **⋯** menu has:

- **Explore this query**: opens the panel's query, with its variables placed, in [Explore](#explore). Only for those
  who may use Explore.
- **Copy query**: the query as Prometheus runs it.
- **Copy as panel JSON**: the panel's definition, in the format of the built-in dashboards.
- **Full screen**.

The crosshair is shared by every chart of the dashboard. Click a legend entry to show that series alone.

## Reading a panel

![The PostgreSQL dashboard from postgres_exporter; the two slow-query panels say No data, name the metric they expect and how to fill it](images/metrics-04-postgresql-no-data.png)

| You see | Means |
|---|---|
| A value or a chart | Prometheus answered. Amber or red values are over the panel's thresholds |
| **No data**, with metric names and sometimes a hint | The query selected no series. The names are the metrics the panel expects; the hint says what fills it (*enable pg_stat_statements in PostgreSQL and the exporter's stat_statements collector to fill this*). This is normal for a component a cluster does not run, and it is not an error |
| *No restarts in this range*, *No restarts in the last hour*, *No reconnects counted in this range* | A panel of events (*Container restarts* on Cluster, *Restarts · 1 h* on Namespaces & workloads, *Agent reconnects* on Olympos agent & probe) shows only what happened. Nothing was counted, and its metric is there. Without the metric it says *No data*. The Olympos server counts reconnects from its own start, so *Agent reconnects* leaves out the agents that reconnect because the server restarted or was upgraded |
| 0 on a count such as *OOM kills · 24 h* | Nothing was counted, and the metric is there. Without it (no kube-state-metrics) the count says *No data*, not 0 |
| Grey text that starts with *Refused:* | The guard refused the query and says which limit: *Refused: more than 500 series; narrow the variables or the query*. Choose a narrower variable or a shorter range |
| Why the cluster cannot be read | No usable Prometheus, an agent offline or too old, or Prometheus busy or not answering. When it is a moment, it ends with *Try again in N s.* |
| *Prometheus did not answer within the query's timeout* | The query took more than 30 s in Prometheus. Prometheus may still be working on it for a while |

A dashboard keeps the last data it showed while a panel reads again.

## Metrics on other pages

Where the cluster has a Prometheus Olympos reads:

- a **vault** has a **Metrics** tab with the Vault · OpenBao dashboard for its namespace;
- a **Queues** NATS cluster has a **Metrics** tab with the NATS dashboard for its namespace, over 7 days;
- a **Backups** target row of PostgreSQL, ClickHouse or Vault has a *Metrics* link to that component's dashboard,
  with the target's cluster and namespace.

Each tab links to the full dashboard (*Open the dashboard*).

## Explore

![Explore on one cluster: a rate() query in the editor, the graph and the table with last, min, max and mean per series](images/metrics-05-explore.png)

**Explore** runs a PromQL query you write on one cluster's Prometheus. Open it from the Metrics header, or from a
panel's *Explore this query*.

- **Who:** the role `metrics.exploreRole` on that cluster: `operator` by default, or `viewer` or `admin`
  ([configuration](configuration.md#metrics)). Below it, Explore says *Explore needs a higher role*. Olympos treats
  metrics as not sensitive. If your metric labels can carry personal or sensitive data (a user name, an e-mail
  address, a URL with a query string), set `metrics.exploreRole: admin`. Dashboards then still show their fixed
  queries to viewers.
- **The editor** highlights PromQL. **Run · Ctrl+Enter** runs the query over the range in the header (*Last 1 h* by
  default). The **Metric browser** lists the cluster's metric names (the first 200 that match your filter) and adds one
  to the query. **History** lists your last 50 queries, on clusters still in your scope.
- **The result:** a graph (**Graph**) or the table only (**Table**), with each series' last, min, max and mean, and a
  line with the series, points, duration, the step and *from the cache* when the answer was shared. **Copy as panel
  JSON** gives the query as a panel definition.
- **Auto refresh** is *off* by default, and offers only 1 and 5 minutes, because every run is logged.

**The guard** checks each query with Explore's limits, which are higher than the dashboards': a range of at most 7
days, at most 11,000 points per series and 2,000 series, 2,000,000 samples in Prometheus, an answer of at most 16 MiB,
30 s in Prometheus. Without a step of your own, the step gives about 1,100 points per series, as on the dashboards; a
smaller step is yours to choose, up to 11,000 points. A query over a limit is refused with the reason, in grey
(*Refused: more than 2000 series; narrow the variables or the query*). Four rules are checked before the query is
sent, because a query can exhaust Prometheus before its answer is ever checked. They catch a query that is heavy by
mistake; they do not stop someone who writes one on purpose
([what the limits do not do](#limits-that-protect-prometheus-and-the-server)):

- **A query reads at most 2,000,000 samples** (`metrics.exploreMaxSamples`): the series its selectors select, times
  its steps. A selector written twice counts twice. Olympos first asks Prometheus how many series there are, with a
  `count()` at up to five moments of the range, one after another; it stops at the first that refuses the query. When
  you gave no step, Olympos raises it until the query fits, down to 60 points per series; the line above the result
  shows the step it used. Otherwise the query is refused: *Refused: about 19023600 samples (series × steps), more
  than 2000000; narrow the selectors, or use a larger step or a shorter range*. A subquery counts at its own resolution
  over the whole range: `[1h:1s]` over 7 days is about 608,000 steps for each series. Explore's page always asks for a
  range; only a client of the API can send an instant query. One with a single selector (`count(up)`) reads one sample
  per series and is not counted, unless it has a subquery, its answer is a range (`up[1h]`), or a function reads a range
  of 8 minutes or more: `increase(http_requests_total[7d])` counts 2,520 samples per series, and so fits about 790
  series.
- **Every selector names a metric**: a metric name (`up{job="api"}`), `__name__="…"`, or a `__name__=~"…"` that
  leaves some common names out (`{__name__=~"node_.*_bytes"}`); Olympos tries only a regex of at most 256 bytes of
  ASCII without `{` or `\`, and takes any other to name some. A selector such as `{__name__=~".+"}` or `{job="api"}`
  is refused: *Refused: a selector that does not name a metric reads every metric; name one, as in up{job="api"}*. The
  rule catches the usual mistake, not every regex that matches nearly every name; for those the samples above are
  counted.
- **A subquery has at most 11,000 steps** (`metrics.exploreMaxPoints`): `[1h:1s]` has 3,600, `[1h:1ms]` 3,600,000
  and is refused: *Refused: a subquery of 3600000 steps, more than 11000; use a larger resolution, as in [1h:1m]*.
- **`label_replace` and `label_join` may not grow a label past about 4 KiB**, taking each label they read to be 128
  bytes long; longer ones (a container's `id`) give a longer result. Nested ones that repeat a label multiply its
  length: *Refused: label_replace or label_join could make a label of about 12800 bytes, more than 4096; nest fewer
  of them, or repeat fewer labels in one*. Mapping several labels, one call each, is fine.

Olympos refuses what it cannot count: a subquery whose range or resolution is not a plain duration (`[1h:1m*2]`), and
`offset` or `@` after a subquery or with anything but a plain duration or time. Write `offset` on the selector inside
the subquery: `max_over_time(rate(http_requests_total[5m] offset 1w)[1d:5m])`.

An error of Prometheus itself shows as *Prometheus:* and its message. The note at the foot of the page gives the
limits your configuration sets: the range, points, series, samples, answer size, timeout and queries a minute.

**The activity log** has a `metrics.explore.query` row for every run, refused ones and auto refreshes included: who,
the cluster, the query text, the range and step, the series, points and bytes of the answer, the duration, whether
it came from the cache, and the refusal. A query whose caller closed the page is there too (*caller_left*): it may run
on in Prometheus. The row is written when the query ends or its caller leaves, so a server that is killed meanwhile
does not write it. A query over 16 KiB is refused, and its row keeps the first 16 KiB and the length; one with a NUL
byte is refused without a row, as it is never sent. The log is append-only and never purged. The metric browser's reads are not
logged: they run no PromQL.

**The rate limit:** a person runs at most 30 queries a minute (`metrics.exploreQueriesPerMinute`). The next one is
refused with *More than the queries a minute Explore allows; try again in a moment.* Those refusals are counted in the
server's `/metrics` (`olympos_explore_rate_limited_total`), not logged, so that a script cannot fill the log.

## The war room and Firing now

![The war room with two clusters, one Healthy and one Warning, the charts across clusters with Traefik's 5xx rate, and Firing now with an alert from Prometheus](images/metrics-06-war-room.png)

The **war room** is a full-screen page made for a 1920×1080 screen and readable from across a room. Open it with
**War room** in the Metrics header, or at `/war-room`. Anyone who can read clusters may open it in their own browser,
with their own session and scope. **Exit** goes back to Monitoring. It reads again every 30 s (the refresh control's
*Auto*) over the last 6 hours.

- **One tile per cluster** in your scope: its environment, a status, CPU and memory used of allocatable, pods *Not
  ready*, *Restarts 1 h*, and its alerts in one line (*No alerts firing*, the alert's name, or *2 critical · 1
  warning*). The status is *Healthy*, *Warning* (a warning alert fires), *Degraded* (a critical alert fires), *Late*
  (Prometheus did not answer within 10 s), *Not answering*, *Agent offline*, *No Prometheus*, or *Unknown* while its
  alerts are not read. When its alerts could not be read, the line says *Alerts not read*; so it does on every *Late*,
  *Not answering*, *Agent offline* and *No Prometheus* tile, unless an alert is known to fire there.
- **Charts across clusters**: *Ingress 5xx rate*, *NATS consumer pending* and *PostgreSQL replication lag*, one line
  per cluster. A cluster that was late is named under the chart (*Late: …*).
- **Firing now**: the alerts firing in each cluster's Prometheus merged with Olympos's own, critical first, then the
  oldest. Olympos's own carry an *Olympos* tag: open Queues alerts, Backups jobs whose last run failed or was missed
  (*Backup failed*, *Backup missed*), Synthetic alerts and open Runtime incidents. Clouds alerts are not in it in
  v0.11. The list shows the first 12.

Each cluster is read on its own, at most 10 s: a slow cluster says so in its tile and the others still show. Firing
now waits for each cluster as long: one whose Prometheus did not answer in time is named under it (*Late: …*), one
that did not answer too (*Not answering: …*), and so is one whose Prometheus cannot be read for now: the agent is
offline or too old, no pod is ready, or the instance in use is gone or has TLS. The alerts of the others still show. A
cluster with no Prometheus in use (none found, several and none chosen yet, annotation only, *None* chosen) is not
named: its tile says *No Prometheus*.

## Displays

A **display** is a screen on a wall, a TV or a monitor in a room, that shows a playlist of dashboards without anyone
signed in. It is paired once by an operator and gets a read-only token of its own. It is not a user and never
becomes a session.

![The editor of a display: its name, rotation, playlist with a Pod item's variables, the clusters it may show, the IP allowlist and the pairing code](images/metrics-07-displays.png)

### Create a display

*Monitoring › Displays* lists the displays you own (an admin sees all). **New display** opens the editor:

- **Name**, and **Rotation**: how long each screen of the playlist stays, every 15 s to 5 min.
- **Playlist**: 1 to 20 dashboards. Each item is a dashboard, a cluster and a range (*Last 1h* to *Last 7d*). The war
  room takes no cluster: it shows *every cluster it may show*. **Add a dashboard** adds an item.
- **Clusters it may show**: a label selector, as in a grant (`all`, `env=prod`). It must lie within your operator
  grant, and each item's cluster within it.
- **IP allowlist (optional)**: addresses or CIDR ranges the screen may connect from, at most 20. Empty: any address.
  Olympos reads the screen's address as `listen.trustedProxyHops` says ([configuration](configuration.md#listen)).

- **Variables** of each item, once it has a dashboard and a cluster: the same pickers as on the dashboard, with the
  values of that cluster. A variable that offers *All* may stay on it. A dashboard that shows one namespace or one pod
  at a time (Pod, PostgreSQL, Vault · OpenBao, ClickHouse, NATS) needs its values before the display can be saved
  (*Choose namespace and pod.*). Changing the item's cluster clears them.

**Create display**, then pair it.

### Pair a screen

![/display on a screen that is not paired: Pair this screen and the code to type in Olympos](images/metrics-08-display-pairing.png)

1. On the screen, open `https://<your Olympos>/display`. It shows **Pair this screen** and a code such as `K7Q-4MX`,
   which works for 10 minutes. A new code appears when it expires.
2. In *Monitoring › Displays*, **Edit** the display, type the code in **Code shown on the screen** and choose **Pair
   display**.
3. The screen shows its playlist within a few seconds.

Pairing needs `operator` on every cluster the display may show. Whoever pairs becomes the display's owner. Pairing
again ends the token of the screen paired before. A code is single use, and the token reaches only the browser that
showed the code.

Guessing is bounded: a screen's address may ask for 5 codes an hour (*Too many pairing codes were asked for. Try again
later.*). Every code it asked for counts, the codes of displays revoked, paired again or deleted since included. A
person may type 5 codes a minute (*At most 5 codes a minute*). A wrong code says only *No screen is waiting with this
code*, whatever made it wrong, and each attempt is in the activity log (`display.pair_failed`).

### The token: 90 days, renew, revoke, delete

- The token is valid **90 days** from pairing. From 14 days before, the list and the screen say *expires in N
  days*. **Renew for 90 days** in the editor sets the expiry 90 days from now; it sends `display.renewed`. The screen
  picks up the new expiry within a minute, without pairing again. Renewal is by hand only.
- **Revoke** (in the row) ends the token at once: the screen's next request fails and it shows a pairing code again.
  Pair it again to show the playlist.
- **Delete display** (in the editor) deletes it and ends its token.

The list shows each display's playlist, when and by whom it was paired, where and when it was last seen, and its
status: *Online* (seen in the last 5 minutes), *Offline* (for how long), *Not paired*, *Waiting for the screen* (the
code was typed, the screen has not taken its token yet), *Expired*, *Revoked* or *Suspended*.

### What a display can read

Only the panels of the dashboards in its playlist, with the cluster, variables and range saved in the playlist, on the
clusters it may show, and *Firing now* for those clusters. The screen asks only for an item and a panel by number; the
rest comes from the display stored on the server. A display cannot use Explore or any other page: no Vaults, no
settings, no activity log, no user data. Every `/api/v1` route answers 403 to a display token.

Every request checks that the token is known, not revoked and not expired, that the screen's address is in the
allowlist, and that the owner still holds `operator` on the display's clusters. A cluster that leaves the display's
clusters (its labels changed) is no longer read for it.

### When the owner loses `operator`

When the display's owner no longer holds `operator` on all of its clusters, the display stops at its next request:
it is **Suspended** (`display.revoked`, reason `owner_access`) and the screen shows a pairing code. Only an admin can
pair it again, and the admin becomes its owner.

### Events

Pairing, renewal, revoke (by its owner, an admin, a delete or a suspension) and *offline for more than 24 h* are in
the activity log and send `display.paired`, `display.renewed`, `display.revoked` and `display.offline`. The upgrade to
v0.11 routes them to every channel that already gets `grant.changed`
([events](findings-and-events.md#events-and-notifications)). An install with no such channel sends no display event
until an admin routes them in *Settings › Notifications*. `display.offline` is sent once per spell, not again until
the screen has been seen. One suspension sends one `display.revoked`, however many of the screen's requests found it.

### The screen

A paired screen reads its panels every 30 s and rotates through the playlist. A dashboard item shows the display's
name, the dashboard and its cluster (*NOC wall · Pod · lab*); the war room shows the display's name only, as it shows
every cluster the display may show. The screen also shows its place in the playlist and *updated … ago*. Through a short
outage it keeps the last data: *updated … ago* turns **amber** after two missed refreshes and **red** after 5 minutes
without an update. When its address is not in the allowlist it says *This display may not be shown from this
address.*

## Limits that protect Prometheus and the server

Each limit refuses a query with its reason; none cuts an answer. The defaults:

| | Dashboards | Explore | Key |
|---|---|---|---|
| Range of one query | 7 days | 7 days | `metrics.maxRange` |
| Points per series | 1,100 (the step is raised to fit) | about 1,100 without a step of yours; a step of yours up to 11,000 (a smaller one is refused) | `metrics.dashboardMaxPoints`, `metrics.exploreMaxPoints` |
| Series per answer | 500 | 2,000 | `metrics.dashboardMaxSeries`, `metrics.exploreMaxSeries` |
| Samples in Prometheus (series × steps) | not counted: the queries are fixed | 2,000,000 per query, and for all of a cluster's Explore queries at once; the count before a query is not in it; a cluster runs one count at a time | `metrics.exploreMaxSamples`, at most 50,000,000 |
| Size of an answer | 16 MiB | 16 MiB | `metrics.maxResponseBytes`, at most 32 MiB |
| Queries per person a minute | — | 30 | `metrics.exploreQueriesPerMinute` |

Fixed: Prometheus's `timeout` of 30 s, a query of at most 16 KiB (in Explore its selectors are first sent once to be
counted and must fit in as much, so one of long selectors is refused a little earlier), at most 8 queries in flight per cluster and 4 of
them one person's or one display's, each waiting at most 2 s for a slot. When the dashboards' queries time out three
times in a minute on a cluster, it is not asked for 30 s. Explore's timeouts count per person: three in a minute stop
only that person's Explore on that cluster for 30 s. Explore also refuses, before sending it, a selector that names no
metric, a subquery of more than 11,000 steps, a query of more than 2,000,000 samples, and labels grown past 4 KiB
([Explore](#explore)). An Explore query waits at most 2 s until its samples fit beside the ones that run, and as long
for another query's count, then says that Prometheus is busy: one person's large query can keep the others' Explore
waiting on that cluster, never the dashboards. Each key's range and ceiling are in
[configuration](configuration.md#metrics).

The range menus offer up to 7 days. With a lower `metrics.maxRange`, the longer ranges are refused. The note at the
foot of Explore gives the limits your configuration sets: the range, points, series, samples, answer size, timeout and
queries a minute.

**What the limits do not do.** The series and size limits are checked on the answer, after Prometheus has done the
work: they protect the server and the agent. The checks before a query protect Prometheus, and only from accidents.
**They are not a security boundary:** someone with Explore's role who means to exhaust a small Prometheus can. Olympos
reads the text of a query without evaluating it, and its samples limit is an estimate that does not see:

- the samples a range such as `[7d]` reads for each step of a range query. An instant query's are counted, 16 of them
  as one, since they stay compressed;
- the data between the steps, which Prometheus reads too. With a large step over a long range, few samples can cost much
  memory: about 1,550,000 samples took 428 MiB over 24 hours, 1,900,000 took 80 MiB over 5 minutes;
- series that come and go between the moments of the count;
- the regexes of a query, which Prometheus compiles: one of 16 KB took 350 MiB of it in our tests;
- the size of a sample: a native histogram's is much larger than a number, and so is one with long labels;
- the count itself, which reads each of the query's series at up to five moments, also for a query it then refuses.

Give Explore only to people you would let query Prometheus directly (`metrics.exploreRole: admin` keeps it to admins);
every run is in the activity log with its query. The default suits a Prometheus of 1 GiB; raise
`metrics.exploreMaxSamples` for a larger one if Explore refuses queries it could answer. Every query carries
Prometheus's own `timeout` of 30 s, and the agent gives up at 35 s, but a query Olympos gave up on may run on in
Prometheus for a while before it stops.

**Set Prometheus's own bounds too.** They hold for every reader, not only Olympos. The default of
`--query.max-samples`, 50,000,000, does not protect a small Prometheus: in our tests a query of 19,000,000 samples ended
one with a 1 GiB memory limit, and one of 5,000,000 brought it within a few MiB of that limit. Lower it to what the
pod's memory holds (kube-prometheus-stack: `prometheusSpec.query.maxSamples`), but not below what your alerting rules
and dashboards need, because it refuses their queries too. It counts samples, not the length of their labels, so it
does not stop a query that grows labels. Keep `--query.timeout` and a memory limit on the pod: the limit does not save
Prometheus from such a query, but keeps it from taking the node's memory.

## Who can see what

| | Needs |
|---|---|
| Metrics home, the dashboards, the war room, the Metrics tabs of vaults and NATS clusters | `viewer` or more on the cluster. A cluster outside your scope is not listed, and its panels answer *not found* |
| Explore | `metrics.exploreRole` (`operator` by default) on the cluster |
| Choosing a cluster's Prometheus | `admin` with scope `all` |
| Displays | `operator`: create displays within your operator grant, and edit, pair, renew, revoke and delete the ones you own. Whoever pairs a display becomes its owner. `admin` with scope `all`: every display |

A display reads with its own token, within its clusters and its owner's grant ([above](#what-a-display-can-read)).

## When something is missing

| You see | Check |
|---|---|
| *No Prometheus found* | The cluster runs a Prometheus Operator `Prometheus`, or a Service annotated `olympos.io/prometheus: "true"`. The agent may list Prometheus objects: `kubectl auth can-i list prometheuses.monitoring.coreos.com --as=system:serviceaccount:olympos-system:olympos-agent`. Hover the badge for the reason |
| *An admin turned Metrics off for this cluster* | An admin chose *None* in *Settings › Clusters & agents*. An admin chooses an instance, or *Automatic*, there |
| *several Prometheus Operator instances*, *found only through the olympos.io/prometheus annotation*, or *The Prometheus this cluster used is gone* | An admin chooses one in *Settings › Clusters & agents* ([above](#choose-another-prometheus-or-none)) |
| *has no ready pod* | A Prometheus pod is ready; it is not on the host network; it does not listen on localhost only (`spec.listenLocal`); the annotated Service has the port `olympos.io/prometheus-port` names |
| *TLS: not supported* | The Prometheus serves only HTTPS. Serve its web port over HTTP inside the cluster, or choose another instance |
| *Update the agent* | Upgrade the agent's chart to v0.11 on that cluster |
| *Not answering*, or *The agent could not reach this cluster's Prometheus* | A NetworkPolicy lets the agent's namespace reach the Prometheus pods on the web port ([installing](install.md#prometheus-for-metrics)); Prometheus is up |
| *Prometheus did not answer within the query's timeout* | The query takes more than 30 s in Prometheus, which may still be working on it for a while. Use a shorter range or a narrower variable. After three dashboard timeouts in a minute, the cluster is not asked for 30 s and its panels say *Prometheus on this cluster is not answering* with when to try again. In Explore, three of your timeouts stop only your Explore on that cluster for 30 s: *Your last Explore queries on this cluster timed out; Explore waits before it asks this Prometheus again.* |
| *Refused: a selector that does not name a metric …*, *Refused: a subquery of N steps …*, *Refused: about N samples …* or *Refused: label_replace or label_join …* in Explore | Name the metric in each selector, use a larger subquery resolution, narrow the query, its range or its step, or nest fewer `label_replace` ([Explore](#explore)). An admin of the installation can raise `metrics.exploreMaxSamples` for a large Prometheus |
| *Prometheus on this cluster is busy with other queries* | 8 queries already run on that cluster, or 4 of yours, or the running Explore queries take the samples yours needs, or another query's series are being counted. It usually clears within seconds; behind a slow Explore query it can take up to 30 s |
| *No data* on a panel | The panel's metric is not in that cluster's Prometheus: the exporter is not installed or not scraped (a ServiceMonitor or PodMonitor), or it names the metric differently. Metrics home shows, per dashboard, which clusters have its metrics. Explore can search the metric names |
| *No data* on every Volumes panel | The cluster's volumes use a driver that does not report volume stats (hostPath, local-path) |
| A dashboard is not in *data in* the day you installed an exporter | The check runs once a day per cluster; open the dashboard, it reads now. A cluster that could not be read when its check was due (its agent was still connecting after a restart or an upgrade) is tried again every minute, and the server logs why it was skipped (`metrics data-in check skipped`) |
| *Refused: …* on a panel | Narrow the variables or shorten the range; or raise the limit ([configuration](configuration.md#metrics)) |
| 429 in Explore (*More than the queries a minute Explore allows*) | Wait a moment; at most `metrics.exploreQueriesPerMinute` queries a minute per person |
| *Explore needs a higher role* | Your role on that cluster is below `metrics.exploreRole` |
| A display shows a pairing code again | It was revoked, deleted, suspended (its owner lost `operator`) or its token expired. *Monitoring › Displays* says which; pair it again |
| A display says *This display may not be shown from this address.* | The screen's address is not in the IP allowlist. Behind a proxy, check `listen.trustedProxyHops` |
| A display's *updated … ago* is red | The screen has not reached Olympos for 5 minutes. Check its network; after 24 hours `display.offline` is sent |
| A display stopped and the list says *Suspended* | Its owner no longer holds `operator` on its clusters. An admin pairs it again |
