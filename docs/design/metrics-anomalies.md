# Metrics: what is unusual now

Status: **approved** by the owner on 2026-12-24. Step 1 of the [order of work](#order-of-work) is built, in
`internal/anomaly`: the rule, its queries and the replay tool. The server does not use them yet; the job, its tables
and the page are not built.
Builds on [metrics-prometheus.md](metrics-prometheus.md).

## Intent

A dashboard answers *how is this now?* to someone who opens it and knows what it usually looks like. Nobody knows that
for every namespace of every cluster, and an alert rule needs someone to choose a number first.

Olympos can compare: this namespace uses 3.1 cores, and at this hour it usually uses 0.8 to 1.2. Stage 1 shows such
differences as a list, and keeps the list for 30 days, so that we learn how often it is right **before** it may wake
anyone.

```
Unusual now                                                          checked 4 min ago
prod-1   search                      CPU        3.1 cores    usually 0.8–1.2    for 40 min
prod-1   payments                    Restarts   14 / h       usually 0–1        for 25 min
prod-2   shop-api-80@kubernetes      Requests   0 /s         usually 35–60      for 10 min
```

## Goals

- Show, on Metrics home, what differs a lot from its own past at the same hour, with the usual range next to it.
- Nothing to set up: no threshold to choose, no rule in Prometheus, no exporter beyond those the dashboards use.
- Few enough rows to be read. The target is at most 5 a week per cluster, most of them worth a look.
- A record good enough to judge that target.

**Not in stage 1:** notifications, *Firing now*, the war room, displays, thresholds in the UI, rows per workload or pod,
and joining the rows of one incident.

**It fails if** people learn to ignore the list. When in doubt, a rule here stays silent.

## Approaches

| | For | Against |
|---|---|---|
| **A. The server checks every 10 minutes (chosen)** | Sees what happens while nobody looks; keeps a history to judge by; can notify later | Olympos reads metrics on a schedule and stores a few values, which the security model rules out today |
| B. Compute when the page opens | No job, nothing stored | Misses what ended before someone looked; can never notify; the page waits for some 60 queries per cluster |
| C. Rules in each Prometheus | Prometheus does the work | Olympos never writes to Prometheus, so the owner would install and update rules in every cluster |

## What is compared

All queries are fixed, in the code, and pass the same guard as a dashboard's.

| Signal | Per | Value | Flagged | Floor |
|---|---|---|---|---|
| CPU | namespace | cores used, over 5 min | above | 0.5 cores over the median |
| Memory | namespace | working set | above | 1 GiB over the median |
| Restarts | namespace | container restarts in the last hour | above | 5 restarts over the median |
| Requests | Traefik service | requests per second, over 5 min | above | 10 /s over the median |
| | | | below | the median is at least 1 /s |
| Errors | Traefik service | share of 5xx, over 5 min; 0 when it has requests and no 5xx | above | 2 % and 0.1 errors/s |
| Errors of no service | cluster | share of 5xx that Traefik gave itself: entry points less services | above | 2 % and 0.1 errors/s |
| Volume filling | PVC | share of the volume filled per day, at the speed of the last 6 hours, half of which must be known | above | full within 7 days at that speed |

- *Errors of no service* exists because Traefik counts the 503 of a service with no ready pod only at the entry point
  (seen while the Traefik dashboard was recorded). What services count is subtracted, so a failing service is one row, not
  two. A 5xx includes the gRPC statuses the Traefik dashboard counts as such.
- The Traefik service is read from `exported_service` or `service`, as the dashboard does.
- A claim's speed is that of the claim, not of one node's series as in *Days left* on the Volumes dashboard: a pod that
  moves to another node would else look as if its first minutes there went on for a day.
- A drop is flagged for requests only. Less CPU, memory or restarts is rarely a problem by itself, and a drop in requests
  shows the ones that matter.

## When a value is unusual

For a check at time *t*, the past is the same UTC hour, and 30 minutes on each side, on each of the 7 days before: 9
points a day, 15 minutes apart. The day a week ago is the same weekday, so a Monday peak or a quiet Sunday was seen before.

A finding **opens** when all of these hold:

1. **It was not seen at this hour:** above every point of the 7 days. For a drop, below every point.
2. **It is far off:** at least 2 × the median of the days' medians. For a drop, at most half.
3. **It matters:** the floor of the table.
4. **It lasts:** at two checks in a row, 10 minutes apart. CPU, requests and errors are averages over 5 minutes, so a burst
   of a minute is in one check at most. Restarts and volumes look back further, so for them this only leaves out a
   glitch.
5. **The past is known:** at least 4 of the 7 days count. Until then the object is *learning* and never flagged.

It **stays** open while 2 and 3 hold. Rule 1 only opens: otherwise a value that wavers around yesterday's highest point
would open and close all day.

It **ends**, with a reason:

| Reason | When |
|---|---|
| `normal` | 2 or 3 fails at two checks in a row |
| `gone` | its signal is answered, but the object is not in the answer at two checks in a row: a deleted namespace or volume, a service without requests under *Errors* |
| `lasted_a_day` | 24 hours after it opened. By then it is the new usual, or known. It does not open again until 2 or 3 has failed at two checks in a row |
| `not_known` | its signal was not answered for an hour: the cluster or Prometheus cannot be read, *None* was chosen, more than 500 objects, the job was turned off, or the answer is empty, which is an exporter or a Traefik that is not scraped rather than every object gone at once |

*Usually* shows the lowest and highest of the days' medians.

**No data is not zero.** A day counts for an object when it has at least 5 of the 9 points. An object with no value now is
not judged. The exception is requests, because a service that vanishes from Traefik is the drop we want to see:

- now, a missing service has 0 requests if a Traefik is scraped (`traefik_config_reloads_total` exists);
- in the past, it has 0 at a point where another service had requests, from its own first point on. What lies before its
  first point does not count, so a new service is *learning*, not *usually 0*.

So a Prometheus or a Traefik that is not scraped makes no findings.

### What this misses, on purpose

- **A problem that lasts a day leaves the list,** though it may go on. The same event a second time within 7 days, at the
  same hour, is not flagged either: it was seen.
- **A volume that is full** no longer fills: its finding ends as `normal` some hours later. *Used* on the Volumes
  dashboard, and Prometheus's own alerts, show it.
- **Slow growth**, such as a memory leak over weeks: each day is close to the one before.
- **The first 4 days** of a namespace, a service or a cluster, and any Prometheus that keeps less than 4 days.
- **Planned change looks the same as a fault:** a load test, a migration, a holiday, a service removed on purpose (requests
  at 0, for a day at most). So do 2 of 4 Traefik replicas that stop being scraped.
- **A clock change:** days are 24 hours apart, so the past is an hour off for a week, twice a year.

## The job

- One worker on the leader (`schedule.RunLeader`, a lock key of its own in `internal/schedule`), every 10 minutes. It
  checks up to 4 clusters at once, and one query at a time in each, as the principal `system:anomalies`: a cluster has 8
  slots, so people keep 7.
- **The past is read once an hour**, because it is the same for every check in the hour: 7 signals × 7 days = 49 range
  queries of 9 points each. It stays in the leader's memory. A check then reads the present: 8 instant queries, the
  eighth being whether a Traefik is scraped. That is about 100 small queries an hour per cluster. On a small test cluster
  each took 2 to 15 ms; a large one is not measured yet.
- **The first query that is not answered ends the cluster's check.** Three timeouts of fixed queries in a minute stop a
  cluster's queries for everyone for 30 seconds, and this job must never cause that. That query goes to the end of the
  cluster's order, so the next check reaches the others. After three checks in a row in which it failed and others were
  answered, its signal is *not checked* for 6 hours, with the reason. A Prometheus that is down pauses nothing. A signal
  that was not reached keeps its state and the time of its last check.
- Two checks in a row are at most 30 minutes apart; after a longer gap the count starts again.
- A signal with more than `metrics.dashboardMaxSeries` (500) objects is refused by the guard. It is *not checked*, with the
  reason, and the other signals go on.
- At most 50 findings are open per cluster. When more would open, those furthest over their floor come first (the distance
  from the median, divided by the floor, compares cores with restarts); an open one is never pushed out. The page says how
  many were left out.
- What was seen once and waits for its second check is in memory only. A new leader needs two checks to flag
  something new; open findings come from the database.
- A cluster without a usable Prometheus, or with *None* chosen, is not checked.

`metrics.anomalies.enabled` (default `true`) turns the job and the section off. It is not checked when `metrics.maxRange`
is under 2 hours, which is what one day's query spans; the section says so.

## What is stored

```sql
metrics_anomalies(
  id, cluster_id,            -- deleted with the cluster
  signal, object,            -- 'cpu', 'payments'; object at most 512 bytes
  direction,                 -- above, below
  started_at, last_seen_at, ended_at, end_reason,   -- normal, gone, lasted_a_day, not_known
  released_at,               -- after lasted_a_day: when it may open again
  value, peak,               -- at the last check, and the furthest one
  usual_low, usual_high, usual_median               -- when it started
)                            -- one open row per cluster, signal and object
metrics_anomaly_checks(cluster_id, signal, checked_at, state, reason, left_out)   -- ok, learning, no_data, not_checked
```

An ended finding is deleted after 30 days. The past itself, and every value that is not unusual, is never stored.

## What people see

- **Metrics home, *Unusual now*,** above the dashboards: cluster, object, signal, now, usually, since. Newest first. A row
  links to the dashboard that shows it: Namespaces & workloads, Traefik or Volumes, with the cluster and the object
  chosen and the last 24 hours.
- **Empty:** *Nothing unusual*, with when it was checked. Clusters that are learning, not checked or not readable are
  named with the reason, so that an empty list is never mistaken for a check that did not run.
- ***Last 30 days*** in the section's header opens the ended findings: the same columns, how long each lasted and its peak.
- **Who:** `viewer` and up, within their cluster scope, like the dashboards. `GET /api/v1/metrics/anomalies?state=open|ended`.
- Values from Prometheus are shown as text, as everywhere in Metrics.

## What it changes in the security model

`docs/security-model.md` says that Olympos *never stores metrics* and that *every number on a page is read … when the page
asks*. With this, Olympos also reads every cluster's Prometheus on a schedule, and stores the names and the few values
above for 30 days, in its database and so in its own backups. Namespace, service and volume names are label values;
metrics are treated as not sensitive by owner decision, and an install that sees that differently turns the job off.

Nothing else moves: the same tunnel and allowlist, read-only, no write to Prometheus, no change to the agent.
The release needs a release candidate and a security review ([rc-rule.md](rc-rule.md)).

## How we know it works

1. **Unit tests** of the rule: each of the 5 conditions alone, both directions, each reason to end, missing days, 0 as
   median, a Monday peak, a new service, a service that vanishes, a value that wavers for a day.
2. **Replay.** Everything is read *as of a time*, so the same code can run over days that have passed. A test tool runs it
   against a Prometheus URL and prints what it would have flagged, writing nothing. A Prometheus that keeps 10 days gives
   3 days to replay (6 with 4 days of past); the tool counts only the time it could judge. The numbers in the tables are first guesses; the replay is where they are tuned.
3. **Lab test** with the RC: a CPU loop, a crash loop, a service scaled to 0 and a stopped Prometheus, each found or
   rightly not found, and the load on Prometheus measured.
4. **In use:** after 3 weeks, the *Last 30 days* list is read with the owner against the target above.

## After stage 1

Each stage starts only when the one before is good enough:

2. **Notify** on chosen signals, off by default, through the channels and routes that Queues alerts use, and in *Firing now*.
   Only when most findings of 3 weeks were worth a look.
3. **One incident, one row:** a namespace whose CPU, errors and restarts move together, with what Olympos knows happened
   then (a backup, a restore test, a sensor's incident).
4. **Better past:** leave out days that were unusual themselves, slow growth, and more signals (PostgreSQL, NATS).

## Order of work

1. The rule, the queries and the replay tool. Tune the numbers.
2. The job, the tables, the setting, the security model.
3. The API, Metrics home, the guide.
4. RC, lab test, security review.

## Decided with the approval

- The job is **on by default**, also for installs that upgrade.
- The floors, 2 × the median, 7 days, two checks and 4 days of past are first guesses, tuned in the replay. The target is
  at most 5 findings a week per cluster.
- A finding is kept for 30 days.
- A finding leaves the list after a day, though the problem may go on.
