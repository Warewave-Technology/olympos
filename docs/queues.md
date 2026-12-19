# Queues

**Queues** shows the message brokers that run in your clusters: their health, streams, consumers,
connections, subjects and accounts, with history. NATS (with JetStream) is the first broker; Kafka and
RabbitMQ are shown as *later*. The panel is read-only: Olympos never publishes, purges, deletes or replays,
never connects to NATS as a client, holds no NATS credential and never shows message contents.

- [How it works](#how-it-works)
- [Turn it on for a NATS cluster](#turn-it-on-for-a-nats-cluster)
- [The overview](#the-overview)
- [A NATS cluster](#a-nats-cluster)
- [Streams and a stream](#streams-and-a-stream)
- [Consumers](#consumers)
- [Connections and "Who receives a subject?"](#connections-and-who-receives-a-subject)
- [Subjects and accounts](#subjects-and-accounts)
- [Diagnoses](#diagnoses)
- [Alerts](#alerts)
- [Settings › Queues](#settings--queues)
- [Refresh and time range](#refresh-and-time-range)
- [Who can see what](#who-can-see-what)
- [When something is missing](#when-something-is-missing)

![Queues: the NATS clusters](images/queues-01-overview.png)

## How it works

- The **agent** finds NATS workloads (a StatefulSet or Deployment annotated `olympos.io/queue: nats`) and reads
  each pod's HTTP monitoring port (8222 by default) through its own tunnel: `GET` on ten paths only, never
  `auth`, never ports 4222, 6222, 7422, 7222, 1883 or 8883. The full list of paths and parameters is in
  [the security model](security-model.md#queues-the-nats-monitoring-port-v09).
- The **server** collects every monitored NATS cluster every 30 s (an admin changes it in *Settings › Queues*;
  `queues.interval` is the default). Each stream and consumer is
  read from the server that leads it, so its numbers are current; the meta cluster from the meta leader.
- It keeps the **latest snapshot**, samples of servers, streams and consumers for **14 days**, and hourly values
  for **90 days** ([configuration](configuration.md)). Connections are kept as the latest snapshot only.
- One collection keeps at most **5,000 streams, 20,000 consumers, 500 accounts and 10,000 connections** of a NATS
  cluster (`queues.maxStreams`, `maxConsumers`, `maxAccounts`, `maxConnections`), reads and holds a bounded
  number of bytes whatever the limits, and stores a snapshot of at most 32 MiB
  ([configuration](configuration.md#queues)). The database's memory for it is bounded too: PostgreSQL stores the
  snapshot as written, one at a time, and a connection that moved a large one is closed after, so the chart's
  PostgreSQL (1 GiB) is enough at these bounds. What is over is left out, not sampled and not diagnosed, and the
  cluster shows *Partly collected* in *Needs attention*. So does what a server that answers could not give: an
  answer over the agent's 8 MiB cap (even read one account at a time) or a read that failed; the server's row
  then says *not all read*.
- After each collection, deterministic **rules** look at what was stored and say what needs attention; some raise
  **alerts**, sent through *Settings › Notifications* with a resolved message each.
- Every Queues page shows what the collector stored. Opening a page or pressing **Refresh** asks NATS nothing;
  only *Who receives a subject?* does, on demand. A server reads at most 3 stored snapshots at once for the pages;
  when it is busy reading large ones, a page says *Olympos is busy reading other large NATS snapshots* and tries
  again on its own.

## Turn it on for a NATS cluster

Annotate the workload (see [install](install.md) for an example and the NetworkPolicy that lets the agent reach
port 8222):

```yaml
metadata:
  annotations:
    olympos.io/queue: nats
    olympos.io/queue-name: orders-bus     # optional: the name shown in Olympos
    olympos.io/queue-monitor-port: "8222" # optional: the default
```

*Settings › Queues* lists the NATS workloads the agents found: *Monitored* ones, and *Not monitored* ones (a `nats`
image with a monitoring port, without the annotation) with **Show annotation**. The first collection runs within one
interval.

The annotation is the only opt-in: **anyone who can edit a Deployment or StatefulSet** in a connected cluster turns
on collection of it, without an Olympos role, and Olympos reads whatever answers on its pods' monitoring port. The
limits above bound what such a workload costs; restrict who may annotate workloads with your cluster's RBAC or an
admission policy if that matters to you ([security model](security-model.md#residual-risks-5)).

## The overview

**Queues** in the navigation, after Monitoring. The KPIs count the NATS clusters you can read: servers up of
expected, streams (and how many are at 90 % or more of a limit), consumers (and how many have a growing lag),
slow consumer events in the last hour, messages per second in and out, and the **open alerts** with the newest
one's title.

The table has one row per NATS cluster: its name and versions, the Kubernetes cluster and namespace, the
environment (from the cluster's `env` label, as on Vaults), servers up of expected (the workload's replicas),
health, streams (and how many have three replicas or more), consumers, the highest JetStream storage use of a
server, **attention** (a badge per kind of finding, worst first: *1 stuck on acks*, *2 growing lag*, *3 lagging
replicas*; findings that are only information are left out), and slow consumer events in the last hour. Filter by text (it also matches stream and consumer names),
environment and health; sort, page and filters are in the URL.

Health is:

| Health | Means |
|---|---|
| Healthy | Every expected server answered the last collection and says it is healthy (`/healthz`) |
| Degraded | A server did not answer, says it is not healthy, or fewer servers run than the workload asks for. What the others answered is still shown |
| Down | No server answered the last collection |
| Unknown | Not collected yet, the agent is offline, the monitor port is not read (an annotation naming port 4222, 6222, 7422, 7222, 1883 or 8883, which Olympos never reads), or no collection has started for two intervals and 90 s (*late*) |

When the last collection failed, the row and the cluster page say why, and what they show is from the last
collection that worked.

## A NATS cluster

![A NATS cluster: servers and JetStream](images/queues-02-cluster.png)

![Needs attention](images/queues-07-needs-attention.png)

The header shows the name, environment, version, health and whether JetStream is on, the refresh control and the
time range. Its tabs are **Overview**, **Streams**, **Consumers**, **Connections**, **Subjects**, **Accounts** and
**Alerts**.

**Overview** has the KPIs (servers and routes, connections, messages per second, slow consumers in the last hour,
the highest JetStream storage use, consumer pending), then:

- **Servers**, one per pod: its role (*Meta leader*, *OK*, *Not answering*, *Not healthy*), when it started, CPU,
  memory, connections, messages per second in and out, slow consumer events in the last hour (the total since it
  started on hover), JetStream store used of its maximum, and routes: distinct peers it has a route to, of the
  expected (pooled routes count once).
- **Needs attention**: what the [diagnoses](#diagnoses) found, worst first, one line each with its numbers and a
  link to the consumer, stream or connections it is about. *Alert* marks a finding that raises an alert.
- **JetStream**: the meta leader, how many meta peers it sees as current, streams, consumers, JetStream API errors
  in the last hour, and the domain.

## Streams and a stream

![Streams of a NATS cluster](images/queues-03-streams.png)

**Streams** lists streams, KV buckets and object stores (a KV bucket is a stream `KV_<bucket>`, an object store
`OBJ_<store>`): subjects, replicas and storage, messages, size, **limit** (the highest of messages, bytes and age
against the stream's maximums), retention and maximum age, and consumers. Under the name it notes what the data
shows: replicas behind (as the leader sees them), *R1 · no replica* on a cluster of several servers, numbers *not
from the leader* (the leader did not answer, so a follower's numbers stand in and may be behind), and *Dropping
oldest* when a `discard old` stream's first sequence moved in the last hour. Filter by text, account, type and
storage, or with the quick filters. The **Attention** column has the findings about the stream and its consumers.

A stream's page:

![A stream: the chart, its configuration and its consumers](images/queues-04-stream.png)

- The **chart** shows one consumer's *pending* (not yet delivered) and *ack pending* (delivered, not acknowledged)
  over the time range. When ack pending is much smaller than pending, it is drawn scaled, and the legend says by
  how much (*ack pending (×20)*). Markers show when ack pending reached the consumer's `max_ack_pending` (NATS then
  sends nothing new to it until some are acknowledged or time out), a change of the stream's leader, and a server
  restart. Choose the consumer with the selector or by clicking its row. A stream without consumers charts its
  messages. Under the chart, the consumer's **filter subjects** (*None: it reads every subject of the stream*
  when it has none); then its numbers now: ack pending of its maximum, pending, last delivery, last ack, and its
  clients or waiting pull requests; then, when there is one, the diagnosis (for example *orders-worker is stuck on
  acks … Looks stuck on acks, not slow on delivery*). The collector keeps a consumer's first 16 filter subjects;
  for one with more, the panel says how many were not read (*(1 more not read …)*), and the API gives the number
  as `filter_subjects_total`.
- The **configuration**: subjects, account, replicas and leader, storage, retention and discard, messages and bytes
  of their maximums, maximum age, the limit, first and last sequence, the duplicate window, a mirror or sources.
- **Consumers**: the name with the first three filter subjects and how many more (the text filter finds a
  consumer by a filter subject too), type (pull or push, durable or ephemeral, ack policy and wait), ack pending of its maximum,
  pending, redelivered, last delivery, last ack, and **clients · waiting**: a push consumer's bound clients (the
  connections subscribed to its deliver subject), a pull consumer's waiting pull requests. NATS does not say which
  connections serve a pull consumer, so Olympos does not guess. **State**: *OK*, *Stuck on acks*, *Redelivery
  storm*, *Lag growing*, *Inactive · 2 days*, or *Unknown* when the numbers are not from the consumer's leader.

Ranges up to 14 days are drawn from the samples; longer ones from the hourly values (the highest value of each
hour). A gap in the line is a time with no sample: the leader did not answer, or the collection failed.

## Consumers

![Consumers of every stream](images/queues-06-consumers.png)

**Consumers** lists the consumers of every stream with the same columns and the stream, but without the filter
subjects, which can be most of a consumer's weight: its stream's page has them. Filter by text, account,
stream, type and state; a row opens the stream with that consumer on the chart.

## Connections and "Who receives a subject?"

![Connections and Who receives a subject?](images/queues-05-connections.png)

**Who receives a subject?** takes a literal subject (no `*` or `>`) and an account. Olympos asks every server of the
NATS cluster for its own subscriptions that match (`/subsz?subs=true&test=<subject>&acc=<account>`): each server
knows only its own. The answer lists the streams whose subjects match, with their consumers, and the
subscriptions: the subject they subscribed with, the queue group, the client, its pod and its server. When a
server does not answer, the result says so and may be incomplete. Nothing is published or received. A user may
make 10 lookups a minute; the next one waits.

The **connections** table is from the latest collection: client name (or *unnamed*), IP and the server it is
connected to, **pod**, account, subscriptions, pending bytes, and messages in and out. The pod comes from matching
the client IP to the pods the agent knows in the same Kubernetes cluster; a client outside it shows *— (not a pod in
this cluster)*. Filter by text (client, IP, pod), account, server and state (pending bytes, no client name, slow
consumer); the
table is paged and sorted on the server. There is no ack-pending column: ack pending belongs to consumers.
Usernames, JWTs and authorized subjects are never read. Olympos keeps at most 10,000 connections per cluster.

**Slow consumer** lists, instead of the open connections, the ones a server closed because the client did not read
fast enough (NATS closes a slow consumer; its reason is *Pending Bytes* or *Write Deadline*). Olympos asks a server
for its newest closed connections only when it counts slow consumers, and keeps at most 64 per server; they have no
account.

## Subjects and accounts

**Subjects** lists, from the latest collection, each stream's subjects and the subjects connections subscribe to,
with the queue group, how many connections and some of their names. At most 32 subscriptions are kept per
connection. Like the connections, it is filtered, sorted and paged on the server: a large cluster has more than a
browser should hold (a million rows at the 32 MiB bound). The filter matches a subject, a stream, a queue group or
a client's name; when it matches only a client's name, a row counts only the connections it names, so the rows
are that client's subscriptions. Reply inboxes (`_INBOX.…`, which clients subscribe to for their requests) are
hidden until you choose **Show reply inboxes**. To see who receives one subject, use *Who receives a subject?*.

**Accounts** lists the NATS accounts with their connections, subscriptions, streams and consumers, the bytes of
their file and memory streams, messages sent and received, and slow consumers. The system account is marked.

## Diagnoses

The rules run after every collection that reached the agent, on what it stored. Each finding is one line with names
and numbers; the screens show a finding once its condition has held for its time.

| Finding | When | Alert |
|---|---|---|
| Consumer stuck on acks | Ack pending at the consumer's `max_ack_pending` for 5 min, and its last ack at least 5 min older than its last delivery (or it never acked). Names a push consumer's bound clients and their pods, or a pull consumer's waiting pull requests | `queue.consumer_stuck` |
| Consumer lag growing | Pending rose in at least 80 % of the sample intervals of the last 15 min, is higher at the end, and is above 1,000 | `queue.consumer_lag` |
| Consumer inactive | Pending messages and no delivery for longer than the consumer's `inactive_threshold`, or a day (often an ephemeral leftover) | none |
| Redelivery storm | `redelivered` grows by more than 10 % of the deliveries in most intervals of the last 5 min | none |
| Stream near a limit | Messages, bytes or age at 90 % of the stream's maximum; with `discard old`, how many of the oldest were dropped in the last hour | `queue.stream_limit` |
| Replica behind / no quorum | A stream replica or a meta peer not current, as its leader sees it, for 5 min (critical without a quorum). Streams with one replica on a cluster of several servers are flagged once, as information | `queue.replica_behind` |
| Slow consumer | A server's slow consumer count went up in the last 15 min; the clients it closed are named | `queue.slow_consumer` |
| Server down | Fewer servers answer than the workload's replicas, for 2 min | `queue.server_down` |
| Route down | A server that answers has no route to another that answers (routes counted by peer), for 2 min. A restart within a day is shown as information | `queue.route_down` |
| JetStream storage high | A server's JetStream store at 85 % of its maximum (critical from 95 %) | `queue.storage_high` |
| Version skew | Servers of one cluster run different versions (information) | none |
| Collection failed | No server answered 3 collections in a row that reached the agent | `queue.collection_failed` |
| Partly collected | The last collection left something out to stay within its limits: more streams, consumers, accounts or connections than the limits, or more bytes than a collection may read or hold, or a snapshot over 32 MiB. Or a server that answers could not give a read: an account's `/jsz` over the agent's 8 MiB answer cap, a `/connz` or `/accountz` that failed, an account whose name the agent does not ask about (a space, a letter outside ASCII). Says what and how many, or which server, account and why | none |

The times and thresholds are the alerts' (below): the defaults, or the cluster's override. What a collection cannot
judge keeps its finding: when no server answered, only *server down* and *collection failed* are judged again; a
consumer or stream missing from a degraded cluster, or from a *Partly collected* snapshot whose cut may have left
it out, or read from a follower, keeps its finding, so a cut never resolves its alert. A cut leaves out only what it
says: one of connections keeps no stream's or consumer's finding, and one of an account's `/jsz` only that
account's, so a stream or consumer deleted meanwhile still resolves on a cluster that is cut every time (more
connections than `queues.maxConnections`, say, or more accounts than `queues.maxAccounts`: the accounts past it
leave out only their connections, unless a server's full `/jsz` was too large and it read the others one account
at a time). A consumer whose samples do not cover a rule's window (a
gap while its server did not answer) keeps that rule's finding (*lag growing*, *redelivery storm*) until they
do; the routes of a server whose `/routez` was not read keep *route down* as it was. While the agent is
offline nothing is judged (*Settings › Clusters & agents* and `agent.offline` say so).

## Alerts

![A NATS cluster's alerts](images/queues-08-alerts.png)

An alert opens once per NATS cluster, alert and object (a consumer, a stream, a server, or the cluster) and sends
its event; it **resolves** with its own resolved event (`queue.consumer_stuck_resolved` and so on) when the
finding goes, when the alert is turned off, or when the workload is no longer monitored. The objects of one alert
that open (or resolve) together share a message. Messages carry names and numbers only, never a client IP. A slow
consumer alert resolves after 15 min without a new event. `queue.collection_failed` is not sent while the agent is
offline: `agent.offline` covers that.

The cluster's **Alerts** tab lists the alerts open now, the alerts' settings on this cluster, and the last 50
resolved ones with how long they were open and why they resolved. An operator on the cluster can **Override** an
alert for this cluster: turn it off, change its thresholds, or send it (and its resolution) to a channel of its own
instead of the default channels. **Use default** removes the override. Changes apply from the next collection.

## Settings › Queues

![Settings › Queues: default alerts](images/queues-09-settings-alerts.png)

Besides the NATS workloads the agents found, *Settings › Queues* has:

- **Default alerts**: each alert's condition with its thresholds, where it is sent, and whether it is on. **Edit**
  (operator with scope all) changes them and picks the channels; the alert and its resolved event are routed to the
  same channels (*Settings › Notifications* shows these routes too). No alert is routed until someone picks a
  channel: until then alerts show in Olympos only.
- **Collection**: how often each NATS cluster is read (15 s to 5 min) and how long its history is kept (full detail
  1 to 30 days, hourly values at least as long and at most 400 days). **Change collection** needs admin with scope
  all; the config file's `queues.*` values are the defaults. A shorter retention drops older samples at the next
  maintenance, after they are rolled up.

## Refresh and time range

Every Queues page has the refresh control in its header (`docs/design/ui-refresh.md`): *updated 12 s ago*,
**Refresh** and **Auto: 30 s**, which is the default on Queues. Refresh reads again what Olympos holds; it does not
make the collector read NATS sooner. The cluster pages also have the **time range** of the chart (1 h to 90 d),
kept in the URL.

## Who can see what

- Every Queues page, and *Who receives a subject?*, needs `viewer` or more on the Kubernetes cluster, scoped by its
  labels like everything else. A NATS cluster outside your scope is not listed and its pages answer *not found*.
- A cluster's alert overrides need `operator` on that cluster; the default alerts and their channels need
  `operator` with scope all (channels are notification routes, which are global); the collection settings need
  `admin` with scope all. Each change is in the activity log.

## When something is missing

| You see | Check |
|---|---|
| No NATS clusters | The workload carries `olympos.io/queue: nats` (*Settings › Queues* lists it), and the agent is connected |
| *Unknown*, the agent is not connected | *Settings › Clusters & agents*: the agent's status |
| *Down*, no server answered | A NetworkPolicy lets the agent's namespace reach the pods on the monitoring port; the port is the one NATS serves its monitoring on (`http_port`, 8222 by default) |
| *Unknown*, no collection has started for … minutes | The server that collects (the leader of its replicas) is behind or not running. It counts from the start of the latest collection, also one still running, so a cluster whose collections are slow is not late while one runs. When every collection slot is busy, its log says *queue collection: behind* at most once a minute, with how many clusters wait and the longest wait; the API says *late* only after two intervals and 90 s. The clusters waiting longest are collected first, so a server that is only behind catches up; one that stays behind has too many large clusters for `queues.interval` (raise it, or lower `queues.maxConsumers` and `queues.maxConnections`). All NATS workloads of one Kubernetes cluster share its agent's two monitor tunnels. A NATS pod that accepts on its monitoring port and never answers shows *Down* in its own cluster, and its next reads hold at most one of the two tunnels with a 5 s timeout, so the other workloads keep one; with many such pods, some are not read again at every collection and keep their last error. The lane does not cover everything ([#304](https://github.com/Warewave-Technology/olympos/issues/304)): a pod is put on it only after one of its reads timed out, and the lane is kept in memory, so for the first minutes after new such pods appear or the server restarts the other workloads can wait up to about 2 minutes between collections; a pod that answers `/varz` and then does not answer the other paths is not put on it and still slows the others; and a pod that stopped answering for a moment can stay unread for several collections beside many such pods. When every collection of a cluster starts but cannot be stored, the cluster is not shown *late*; the server logs each failed write as *queue collection* at error level ([#303](https://github.com/Warewave-Technology/olympos/issues/303)) |
| *Unknown*, the port is not read | The annotation names port 4222, 6222, 7422, 7222, 1883 or 8883; set `olympos.io/queue-monitor-port` to the monitoring port |
| *Not from the leader* | The stream's or consumer's leader did not answer the last collection; its numbers come from a follower and may be behind |
| A pod is *— (not a pod in this cluster)* | The client runs outside this Kubernetes cluster, on the host network, or its pod has ended |
| An alert fired but no message arrived | *Settings › Queues* › Default alerts: the alert has a channel; *Settings › Notifications*: Slack is configured and the channel's last delivery |
| *Unknown* state on a consumer | Its leader did not answer: its numbers come from a follower and are not judged |
| *Who receives a subject?* says the agent is offline | The agent must be connected (with several Olympos replicas, to the one that answered) |
| *Partly collected* | The NATS cluster has more streams, consumers, accounts or connections than Olympos keeps; raise `queues.maxStreams` and the other limits ([configuration](configuration.md#queues)), or accept that the rest is not shown |
| *Partly collected: … did not give /jsz for account …* | That server's answer for the account is over the agent's 8 MiB cap, which is not configurable: it lists every stream and consumer of the account it holds, with their config (long subject lists weigh most). Spread the account's streams over more servers or accounts. What it holds is missing from the pages, and their findings stay as they were |
| *Partly collected: … cannot be asked for /connz for account …* | The account's name has a space or a letter outside ASCII, which the agent does not ask about (NATS allows them in its configuration): its connections are never listed, and its streams and consumers only when the server's whole `/jsz` is under 8 MiB. Rename the account if you can; what is missing is shown nowhere, and the findings of its streams and consumers stay as they were |
| A pod is missing from a cluster's servers | It has ended (phase `Succeeded` or `Failed`): Olympos never reads a pod that ended, whose IP may already be another pod's. A pod that has not started yet is listed and shown as not answering |
