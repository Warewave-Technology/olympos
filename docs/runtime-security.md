# Runtime detection

**Runtime detection** watches what running containers do: a shell that reads `/etc/shadow`, a package manager
started in a production pod, a connection to a mining pool, a reverse shell. [Falco](https://falco.org) sees
it in the kernel; the Olympos agent redacts, maps and deduplicates the events in the cluster; Olympos turns
them into **incidents**, one per cluster, rule and workload, and alerts on Critical and High ones.

It is off by default and turned on per cluster with one agent Helm value.

- [How it works](#how-it-works)
- [Turn it on](#turn-it-on)
- [Sensors](#sensors)
- [Rules](#rules)
- [Incidents](#incidents)
- [What leaves the cluster](#what-leaves-the-cluster)
- [Exceptions](#exceptions)
- [Process baseline](#process-baseline)
- [Alerts](#alerts)
- [Limits and counters](#limits-and-counters)
- [Who can do what](#who-can-do-what)
- [Retention](#retention)
- [Turn it off](#turn-it-off)
- [Try it in the lab](#try-it-in-the-lab)
- [API](#api)

![Security › Runtime: active incidents](images/runtime-01-incidents.png)

## How it works

```
              ┌──────────────────────────── cluster ───────────────────────────────┐
              │  olympos-runtime (privileged PSA)        olympos-system (restricted) │
 kernel ──eBPF──▶ Falco DaemonSet ──stdout JSON──▶ kubelet log ──pods/log──▶ olympos-agent ──mTLS──▶ Olympos
              │  no API token, no runtime socket,                 redacts, maps,     │
              │  no port, four capabilities                       dedupes, caps      │
              └─────────────────────────────────────────────────────────────────────┘
```

- **Falco** runs as a DaemonSet in its own namespace, `olympos-runtime`, rendered by the agent chart (not the
  upstream Falco chart). It uses the modern eBPF probe built into the Falco binary: no kernel module, no driver
  download, no init container.
- **Least privilege.** Falco runs with the four capabilities of the probe's least-privileged mode (`BPF`,
  `PERFMON`, `SYS_RESOURCE`, `SYS_PTRACE`), not as a privileged container, under the container runtime's
  default seccomp profile. It mounts host `/proc` and `/sys/kernel/tracing` read-only, and of the host's `/etc`
  only `os-release`, `passwd` and `group`. It has no Kubernetes API token, no container-runtime socket (which
  would be full control of every container on the node), no host network or PID namespace, and listens on no
  port. Its image is pinned by digest and its signature is verified at every release ([The Falco
  image](install.md#the-falco-image)). It does not run on control-plane nodes unless you opt in (below).
- **The agent** follows the Falco pods' logs through one Role in `olympos-runtime` (`pods` get/list/watch and
  `pods/log` get). Nothing cluster-wide is added. It maps each event's container ID to its pod from the
  inventory it already has, on the node that saw it, and every step below happens before anything leaves the
  cluster.

## Turn it on

Requirements:

- Linux **5.8 or later with BTF** on every node (`/sys/kernel/btf/vmlinux`). Current node images of AKS, EKS
  and GKE have it; check older or custom images. On an older kernel the sensor shows *Kernel too old*.
- The agent of the cluster is connected.

On the cluster:

```bash
helm upgrade olympos-agent oci://ghcr.io/warewave-technology/charts/olympos-agent \
  -n olympos-system --reuse-values --set runtime.enabled=true
```

The upgrade renders the `olympos-runtime` namespace (Pod Security `privileged`; `olympos-system` stays
`restricted`), the Falco DaemonSet and its ConfigMaps, and the agent's Role there. The Runtime tab of a cluster
without runtime detection shows the same command.

![A cluster without runtime detection shows the upgrade command](images/runtime-05-not-enabled.png)

Before you turn it on:

- **Kyverno.** A policy that forbids privileged namespaces or added capabilities rejects the Falco pods. Set
  `runtime.kyverno.policyRefs` (Kyverno CEL policies) or `runtime.kyverno.legacyException` to render a
  `PolicyException` limited to `olympos-runtime` and the Falco image, as for kube-bench
  ([Configuration](configuration.md#agent-helm-values-deployhelmolympos-agent)). [deploy/kyverno/falco-signature.yaml](../deploy/kyverno/falco-signature.yaml)
  admits pods in `olympos-runtime` only when every image (init and ephemeral containers too) is the Olympos
  mirror's and signed by an Olympos release.
- **A mirror.** `runtime.imageRepository=ghcr.io/warewave-technology/falco` pulls the same digest from the
  Olympos mirror instead of Docker Hub.
- **Container log size.** The agent redacts command lines, but Falco writes them in full to its stdout, which
  the kubelet keeps on the node's disk until it rotates the log. Kubernetes has no per-pod limit: the kubelet's
  `containerLogMaxSize` applies to the whole node. On clusters with runtime detection, keep it small (for
  example `10Mi`, the default, rather than more) so raw command lines do not stay on the node for long.
- **Node taints.** Falco tolerates every taint by default (`runtime.tolerations`), so it runs on every worker
  node. A node without a Falco pod shows as *Not scheduled*.
- **Control-plane nodes.** Falco stays off nodes labelled `node-role.kubernetes.io/control-plane` (or the older
  `node-role.kubernetes.io/master`) by default. On those nodes the host's files and the API server's own
  containers hold cluster-admin credentials, and a compromised sensor would reach them (see [Security
  model](security-model.md)). They are not in the sensors list. Set `runtime.controlPlane=true` to run Falco
  there too, for clusters whose control-plane nodes also run workloads. Managed clusters (AKS, EKS, GKE) show
  you no control-plane nodes, so nothing changes there.
- **Seccomp.** The Falco pod runs under the container runtime's default seccomp profile
  (`runtime.seccompProfile`). If a sensor shows *Driver failed* with an `Operation not permitted` error on a
  runtime whose default profile does not allow the probe, set `runtime.seccompProfile.type=Unconfined`. On
  nodes without AppArmor or SELinux, the seccomp profile and the capabilities are what confine the sensor;
  where your nodes have one of them, keep its default profile on.
- **Resources.** Each Falco pod requests `100m` CPU and `512Mi` memory, with a `1Gi` limit
  (`runtime.resources`).

Every value is in [Configuration › Agent Helm values](configuration.md#agent-helm-values-deployhelmolympos-agent).

## Sensors

Each node of an enabled cluster has a **sensor**: its Falco pod. **Security › Runtime › Sensors and
exceptions** lists the clusters (sensors running, Falco version and probe, the rule layers loaded, events in
the last 24 hours with how many were collapsed and dropped) and every node without a working sensor, with
what to do.

![Sensors and exceptions](images/runtime-03-sensors.png)

| State | Means | What to do |
|---|---|---|
| Running | Falco runs and its probe loaded | |
| Starting | The Falco pod has not opened its probe yet (up to 5 minutes) | Wait |
| Driver failed | Falco could not load its probe, or is still not running after 5 minutes. The reason is the line from Falco's log, or the pod's state (`ImagePullBackOff`) | Read the reason. If the least-privileged mode does not load on that kernel, `runtime.privileged=true` runs Falco as a privileged container |
| Kernel too old | The node's kernel is older than 5.8 or has no BTF | Upgrade the node's image |
| Not scheduled | No Falco pod on the node | Check its taints and `runtime.nodeSelector` |
| Dropping events | The kernel dropped events since the last metrics snapshot (every 5 minutes): some activity was not seen | Usually a burst; if it stays, give Falco more CPU |

A node without a working sensor is never shown as "no incidents": the Runtime tab and the Security overview
show the **sensor gap** next to the counts.

## Rules

Falco loads these layers, in this order. The sensors page shows which are loaded and the SHA-256 of each file.

1. **Falco's default rules**, as shipped in the pinned image (`falco_rules.yaml`).
2. **The Olympos rules** (`olympos_rules.yaml`, versioned with the agent chart):
   - *Launch Package Management Process in Container* (from Falco's incubating rules);
   - *Detect crypto miners using the Stratum protocol* (from Falco's sandbox rules);
   - *Outbound connection to mining pool port*: an outbound connection to a public address on a common pool
     port (Olympos's own, so that Falco never resolves pool DNS names itself);
   - *Redirect STDOUT/STDIN to Network Connection in Container*, a reverse shell, raised from Notice to Critical.
3. **The baseline rule**, only with the [process baseline](#process-baseline).
4. **Your rules**: a ConfigMap of yours in `olympos-runtime`, named by `runtime.customRulesConfigMap`, with one
   or more Falco rules files. The Falco pods do not start while it is missing.

Falco does not see pod or image metadata (it has no runtime socket and no API access), so in your rules
`k8s.ns.name` and `container.image.repository` are `<NA>`. Silence events by workload with an Olympos
[exception](#exceptions) instead: Olympos evaluates it on the mapped workload.

**Host events.** Processes on the node itself (not in a container) are dropped and counted by default:
container runtimes alone raise a constant stream of Critical events. `runtime.hostEvents=true` keeps them, as
events of the workload `Node/<name>`.

## Incidents

An incident is one **rule on one workload of one cluster**. Every event of that rule and workload joins the open
incident, so a pod that runs the same thing a thousand times is one incident with a thousand events, and a
Deployment's replicas share one incident. One behaviour can match more than one rule: `nc <address> <port> -e
/bin/sh` is both *Redirect STDOUT/STDIN to Network Connection in Container* and *Netcat Remote Code Execution
in Container*, two incidents.

**Security › Runtime** lists them: status pills (*Active*, the default, is open and acknowledged; *Open*;
*Acknowledged*; *Resolved, 7 days*; *All*), a severity filter and search. Each row shows the severity, the rule,
the workload, the latest redacted command, the events, when it was first and last seen, and its state. The tab's
badge counts the active Critical incidents.

| Falco priority | Olympos severity |
|---|---|
| Emergency, Alert, Critical | Critical |
| Error, Warning | High |
| Notice | Medium |
| Informational, Debug | Low |

- **States.** *Open*; *Acknowledged* (a person has seen it; events keep joining it); *Resolved*, by a person with
  a note, or by itself after 24 hours without events (*Resolved · quiet 24 h*). An event after the incident is
  resolved opens a new one.
- **Escalation.** An incident's severity is the highest of its events. When a higher one joins, the incident
  escalates and alerts again.
- **Findings.** An open or acknowledged incident is also a finding with source `runtime`, so it is in *Needs
  attention* ([Findings and events](findings-and-events.md#runtime-runtime-detection-incidents)). It resolves
  with the incident. Acknowledging does not hide it.

Open an incident for the **process tree** of the latest event (the program, its parent and ancestors), the
**events** (the latest 200, each with the number of identical events collapsed into it), **Investigate**
(`kubectl` lines with the real names filled in: describe the pod, its logs, its previous logs, its events,
which Olympos never runs itself; the server accepts only Kubernetes names from the agent, and the page
shell-quotes any other character, so a pasted line cannot run more than `kubectl`), the **notes** (append-only, up to 4 KiB each), the details and the history.
*Acknowledge*, *Resolve* (a note is required) and *Add note* show only to people who may triage on that
cluster. *Create exception* starts an exception for this rule and workload.

![A Stratum incident: the pool password was removed in the cluster](images/runtime-02-incident.png)

## What leaves the cluster

The agent builds each event from a fixed list of fields (the rule, priority, time and tags; the program's path,
name, PID, user and command line; its parent and ancestors; the file or address it touched) and drops
everything else, including Falco's rendered message. It never collects environment variables. The agent's
protocol has no field for a raw command line: a test fails the build if one is added.

Before an event is sent, every command line, file name and ancestor is **redacted** with the same rules as
[sensitive data in ConfigMaps](findings-and-events.md#sensitive-data-credentials-in-configmaps) (the gitleaks patterns embedded in the agent), plus:

| Pattern | Example | Sent as |
|---|---|---|
| Password and token options | `--password=X`, `--token X`, `--pass X`, `--db-pass X`, `--client-secret=X` | `--password=•••` |
| Programs' password options | `mysql -pX`, `sshpass -p X`, `docker login -p X`, `az login -p X`, `mongosh -p X`, `redis-cli -a X`, `sqlcmd -P X`, `ldapsearch -w X` | `sshpass -p •••` |
| User and password | `curl -u admin:X`, `-uadmin:X`, `--user=admin:X`, `--proxy-user u:X` | `-u admin:•••` |
| Secret headers and cookies | `-H "Authorization: Bearer X"`, `-H "Authorization: ApiKey X"`, `-H 'Cookie: a=1; s=X'`, curl's `-b s=X` and `--cookie=s=X` (a cookie file stays) | `-H "Authorization: Bearer •••"`, `-H 'Cookie: •••'`, `-b •••` |
| Userinfo in URLs | `postgres://app:X@db/orders`, `https://X@git.example/r.git` | `postgres://app:•••@db/orders` |
| Other credential arguments | `openssl … -passin pass:X`, `aws configure set aws_secret_access_key X` | `-passin pass:•••` |
| Secret query values | `?sig=X`, `&token=X` | `?sig=•••` |
| Secret assignments | `PGPASSWORD=X psql`, `AWS_SECRET_ACCESS_KEY=X …`, `--from-literal=DB_PASS=X` | `PGPASSWORD=••• psql` |

An `Authorization` header keeps a known scheme (`Bearer`, `Basic`, `ApiKey`, …) in front of `•••`; with any
other first word, all of it is removed. Program names and their ancestors' names are redacted too, and so is
the reason a sensor reports. The UI marks every removed value with `•••`. A field longer than 1 KiB after redaction is cut and marked *cut
at 1 KiB*. Redaction cannot catch a secret that looks like an ordinary word in a free argument: treat command
lines as sensitive, and keep secrets out of them.

**Alerts carry no command line at all**, not even a redacted one: only the rule, severity, cluster, workload,
event count and a link.

## Exceptions

An **exception** silences a rule where it is expected: a backup job that legitimately reads `/etc/shadow`, a
debugging image that installs packages.

| Field | |
|---|---|
| Rule | The exact rule name |
| Clusters | `all`, or a label selector, as in a grant's scope |
| Namespace | An exact name, or `*` |
| Workload | A kind and a name, `*` for any name |
| Process path | Optional: only this program (`/usr/bin/cat`) |
| Reason | Required, shown on the exception and in the activity log |
| Expires | 30, 90 (suggested), 180 or 365 days. Every exception expires; the upgrade to v0.5.0 gives one saved without an expiry 365 days from the upgrade |

- An event an exception matches opens no incident, sends no alert and is **not stored**: only the exception's
  hit counter and last hit move.
- Creating an exception does not resolve the incidents it covers. The confirmation offers **Resolve the N open
  incidents this covers**, with the exception's reason as their note.
- An expired exception stops matching and stays listed. A deleted one stops matching; its record stays in the
  activity log. Every change sends `runtime.exception_changed`.

![Create exception from an incident](images/runtime-04-exception.png)

## Process baseline

The baseline learns which programs each workload runs and opens an incident for a program it has not seen. It
is off by default:

```bash
helm upgrade olympos-agent oci://ghcr.io/warewave-technology/charts/olympos-agent \
  -n olympos-system --reuse-values --set runtime.baseline.enabled=true
```

- **Learning.** For each workload, Olympos learns every (program, parent program) pair for 7 days
  (`runtime.baseline.learnDays`, 1–90). The agent sends each new pair once, never as events.
- **Detection.** After learning, a new pair opens a *New process (baseline)* incident (Medium, no alert by
  default) on that workload, with the program's redacted command line. The pair is then learned, so it fires
  once; another new pair of the same workload joins the open incident.
- **New images.** A new image digest relearns for 24 hours; the pairs learned before stay.
- **CronJobs** learn per CronJob, not per Job.
- A workload that stops running keeps its baseline for 30 days.

The sensors page shows each cluster's baseline (*Off*, *Learning · N*, *Active · N*) and each workload's state,
with the days left while it learns. `runtime.baseline_ready` says when a cluster's workloads finished learning
(not routed by default).

The baseline adds a Falco rule that matches every program a container starts, the one high-volume rule. An
execution that another rule already caught is not counted again.

## Alerts

| Event | When |
|---|---|
| `runtime.incident_opened` | A Critical or High incident opens |
| `runtime.incident_escalated` | An incident rises to High or Critical |
| `runtime.sensor_degraded` | A node's sensor has not been running for 10 minutes, or it drops events |
| `runtime.sensor_recovered` | That node's sensor runs again |
| `runtime.exception_changed` | An exception is created, edited, deleted or expires |
| `runtime.baseline_ready` | A cluster's workloads finished learning (not routed by default) |

One message per incident and per escalation, never one per event. The upgrade that adds runtime detection
routes the incident events to every channel of `vuln.critical`, the sensor events to every channel of
`agent.offline` and `runtime.exception_changed` to every channel of `grant.changed`. See
[Findings and events](findings-and-events.md#events-and-notifications) for the messages.

## Limits and counters

The agent protects Olympos and your Slack channels from a noisy cluster:

- **Collapse.** Identical events (same workload, rule, command and parent) within 60 seconds become one with a
  count. The first is sent at once, so collapsing never delays an alert.
- **Cap.** At most 600 events a minute per cluster (`runtime.maxEventsPerMinute`), and at most a tenth of that
  (60) from one workload, so a noisy workload cannot use up the cap of the others. The first event of each rule
  in each workload in a minute is sent even over the cap (up to the cap again), so the incident still opens.
  Events over the cap are counted per rule and not sent.
- **Disconnects.** While the agent cannot reach Olympos it keeps up to 8 MiB of events, dropping the oldest and
  counting them, and sends them when it reconnects. A re-sent event is never stored twice.
- **Shared kernels.** Where nodes share a kernel (kind, some VM setups), every Falco pod sees every event; only
  the node that runs the pod maps it, so it counts once.

The sensors page shows the counters of the last 24 hours. Events that map to no pod (a pod that already
ended), host events and log lines that are not events are counted, not sent.

The server does not rely on the agent for these limits. Per cluster:

- **Events budget.** 1,200 events a minute (twice the agent's cap), with a burst of 20,000 so that a reconnect
  can send a full buffer at once. Baseline pairs count on it too. An event over the budget is dropped and counted
  per rule like the agent's cap; the server log says how many.
- **Alerts budget.** 60 `runtime.incident_opened` and `runtime.incident_escalated` messages, refilled at one a
  minute. Past it, incidents still open and escalate in Olympos, without a message; the server log says how many
  it held back.
- **Names.** An event whose namespace, workload, pod or node is not a Kubernetes name (DNS-1123) is dropped and
  counted as malformed.
- **Counts.** One event stands for at most 1,000,000 identical ones; an incident's event count and an
  exception's hits stop at their maximum instead of failing. Each event keeps at most 32 tags of 64 bytes.

## Who can do what

| Role | Runtime detection |
|---|---|
| `viewer` (and every role) | Incidents, events with their redacted commands, sensors, baselines and exceptions of the clusters in scope |
| `operator` | Also acknowledge, resolve and add notes on the clusters in scope |
| `security-admin` | The same, plus create, edit and delete exceptions |
| `admin` | All of it |

- An exception for **all** clusters needs `security-admin` or `admin` with scope `all`. One for a label
  selector needs the role with a scope that contains the selector: with scope `env=prod`, `env=prod,team=a` is
  allowed and `team=a` is not, even when only prod clusters have `team=a` today, because a cluster registered or
  relabelled later would fall under it. *Create exception* on an incident names its cluster
  (`olympos.io/cluster=<name>`): that is allowed when every cluster it names is in your scope now. Either way the
  selector must match at least one cluster now. An edit or delete needs the same for the old and the new selector.
- `security-admin` cannot be granted to a guest, and a guest admin makes no exceptions
  ([Access](access.md)).

## Retention

| Data | Kept |
|---|---|
| Events (redacted) | 30 days |
| Incidents, with their notes | 400 days |
| Counters, per cluster and hour | 30 days |
| Baselines | while the workload runs, then 30 days |
| Exceptions | for ever (with their history in the activity log) |
| Sensors | while the cluster's agent runs runtime detection |

## Turn it off

```bash
helm upgrade olympos-agent oci://ghcr.io/warewave-technology/charts/olympos-agent \
  -n olympos-system --reuse-values --set runtime.enabled=false
```

The upgrade removes the `olympos-runtime` namespace, Falco and the agent's Role there. The cluster's sensors go
away from Olympos within a minute; its incidents and exceptions stay until their retention ends.

## Try it in the lab

The e2e lab of [Getting started](getting-started.md) runs on kind, and Falco runs there as on a real cluster
(OrbStack's Linux kernel has BTF). With the lab agent enrolled:

```bash
export KUBECONFIG=$PWD/test/e2e/.work/kubeconfig
helm upgrade olympos-agent deploy/helm/olympos-agent -n olympos-system --reuse-values --set runtime.enabled=true --wait
kubectl -n olympos-runtime rollout status ds/olympos-falco
kubectl create namespace rt-demo
kubectl -n rt-demo run shop --image=alpine:3.22 --restart=Never -- sleep 3600
kubectl -n rt-demo wait --for=condition=Ready pod/shop
kubectl -n rt-demo exec shop -- cat /etc/shadow          # Read sensitive file untrusted (High)
kubectl -n rt-demo exec shop -- apk --version            # Launch Package Management Process in Container (High)
```

Within seconds both incidents are in **Security › Runtime**, each once although both Falco pods saw it.
`TestM12RuntimeDetection` ([test/e2e](../test/e2e/README.md)) triggers five rules this way and checks that a
canary in a command line reaches neither the database nor the logs nor the alerts. `cd web && pnpm runtime-tour`
runs a small shop that misbehaves on a freshly reset lab and takes the screenshots of this page.

## API

Everything above is in the REST API under `/api/v1/security/runtime` ([OpenAPI](openapi.yaml)): `incidents`
(with `acknowledge`, `resolve` and `notes`), `exceptions` (with `resolve-covered`), `sensors`, `clusters` and
`baselines`.
