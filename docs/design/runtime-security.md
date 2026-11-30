# Runtime security (spec addendum)

Status: **built for v0.5** (milestones A–H); the user guide is [Runtime detection](../runtime-security.md). It is based on the owner's decisions in issue
[#63](https://github.com/Warewave-Technology/olympos/issues/63) (milestone v0.5) and on a check in the lab
(below). The owner approved the six calls this design first marked as proposed on 2026-11-29: least
privilege, no runtime socket, host events off, incidents as findings, the `security-admin` role and Slack
messages without command lines. Milestone B checked the chart in the lab ([Checked in milestone
B](#checked-in-milestone-b-2026-11-29)). Mockups: `security-runtime.html`, `security-runtime-incident.html` and
`security-runtime-settings.html` in this folder.

The user documentation will be `docs/runtime-security.md`, written with the feature. The SPEC sections to
change when it ships are listed under [Spec changes](#spec-changes).

## Why

Olympos shows what images contain (Trivy) and what policies allow (Kyverno, NetworkPolicies, Kubescape,
Polaris, kube-bench). It does not show what running containers actually do. A shell in a payments pod, a read
of `/etc/shadow` or a binary dropped and run from `/tmp` show up nowhere today.

## Owner decisions (from #63)

1. **Falco is the sensor**, with its modern eBPF probe. Olympos deploys and consumes Falco. It does not build a
   kernel sensor.
2. **Same model as kube-bench.**
   - Runtime detection is opt-in per cluster.
   - The privileged component runs in its own namespace.
   - Its image is pinned and its signature verified (mirrored and signed like #26).
   - Its RBAC is rendered only when the feature is enabled.
3. **The agent's security model does not grow.** No new listening port, no new cluster-wide RBAC, no write
   access.
4. **Command lines are redacted in the cluster**, before anything leaves it.
5. **Detection only.** Olympos tells people what happened and what to run. It never changes workloads.
6. **A process baseline** is part of v1. It is off by default.

## Checked in the lab (2026-11-29)

This is the "check first" item of #63. Falco 0.45.2 (upstream chart 9.2.2, aarch64) was installed for a few
minutes on `kind-olympos-edge` with `driver.kind=modern_ebpf`, then removed completely.

| Check | Result |
|---|---|
| Kernel and BTF | OrbStack kernel `7.0.14-orbstack`, `/sys/kernel/btf/vmlinux` present, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_BPF_SYSCALL=y` |
| Driver | Both nodes logged `Opening 'syscall' source with modern BPF probe`, and both pods became ready within a minute |
| Detection | `cat /etc/shadow` in a busybox pod raised `Read sensitive file untrusted` (Warning), with `proc.cmdline`, parent and container ID |
| Metadata | The Falco pod **on the pod's node** resolved pod, namespace and image. The pod on the other node reported the same event with `<NA>` metadata |
| Noise | A steady stream of `Fileless execution via memfd_create` (Critical) from `container_id=host`: OrbStack's own Docker runc |

**The lab shares one kernel.** OrbStack runs every kind node of both lab clusters, and every other OrbStack
container, on one Linux kernel. Each Falco pod therefore sees the syscalls of all nodes, of both clusters and
of the host. On real clusters each node has its own kernel, and this does not happen.

This affects the design in three ways:

- The agent must drop events whose container is not a pod on the Falco pod's own node (see
  [Mapping events to workloads](#mapping-events-to-workloads)). The same rule removes the lab's duplicates and
  cross-cluster events.
- Host events need a decision of their own (see [Host events](#host-events)).
- Falco on a lab node sees the other processes of the developer's machine. The data stays on that machine, but
  the lab docs must say so.

## Checked in milestone B (2026-11-29)

The chart's DaemonSet ran on `kind-olympos-edge` (both nodes), in least-privileged mode, then was removed.

| Check | Result |
|---|---|
| Least privilege | The modern probe loaded with `BPF`, `PERFMON`, `SYS_RESOURCE` and `SYS_PTRACE` only, read-only root filesystem, no token. Without `BPF` it fails at once: `ring buffer map type is not supported (errno: 1 | message: Operation not permitted)` |
| TOCTOU mitigation | Needs `/sys/kernel/tracing` (read-only). On arm64 only `creat` and `open` still fail: that architecture has no such syscalls |
| Container ID | With the `containerd` and `cri` engines on and no socket, `container.id` is the first 12 characters of the pod's `containerID`; metadata is `<NA>` |
| Detection | Each fired, from a pod on the worker: *Terminal shell in container*, *Read sensitive file untrusted*, *Launch Package Management Process in Container*, *Outbound connection to mining pool port* (to `203.0.113.50:3333`), *Detect crypto miners using the Stratum protocol*, *Netcat Remote Code Execution in Container*, and *Redirect STDOUT/STDIN to Network Connection in Container* as Critical |
| Shared kernel | Both Falco pods reported every one of these events, as expected. The agent keeps only the copy from the pod's own node |
| Metrics | The snapshot has `scap.engine_name: modern_bpf`, `scap.n_drops`, `falco.version` and `falco.sha256_rules_file.*` |
| Failure shape | A failing probe still logs `Opening 'syscall' source with modern BPF probe`, then the error and `Error: Initialization issues during scap_init`, and exits 1. The sensor state cannot rely on the "Opening" line alone |

## Components

```
              ┌──────────────── cluster ─────────────────────────────────────────┐
              │  olympos-runtime (PSA privileged)        olympos-system (restricted)│
 kernel ──eBPF──▶ Falco DaemonSet ──stdout JSON──▶ kubelet log ──pods/log──▶ olympos-agent ──mTLS──▶ server
              │  no ServiceAccount token, no runtime socket          redacts, maps,     │
              │                                                      dedupes, caps      │
              └─────────────────────────────────────────────────────────────────────┘
```

### The Falco DaemonSet (agent chart)

- **Values.** `runtime.enabled: false` by default. With it false, the chart renders no runtime objects at all.
  A golden-file test checks this.
- **Namespace.** `olympos-runtime`, with PSA `enforce: privileged`. `olympos-system` stays `restricted`.
- **Rendered by the agent chart.** The upstream Falco chart is not a dependency. Olympos renders one DaemonSet
  with a fixed spec, so the golden files cover everything that runs privileged.
- **Image.** `falcosecurity/falco`, pinned by digest in the chart (0.45.2 at design time).
  - The modern eBPF probe is built into the binary (CO-RE). There is no driver download, no `falcoctl` and no
    init container.
  - Each release copies the pinned index to `ghcr.io/warewave-technology/falco` and signs it with the release
    identity, like kube-bench (§12.3.2). Upstream Falco images are signed too: the mirror step verifies that
    signature first.
  - `runtime.imageRepository` pulls the same digest from a mirror.
- **Privileges** (checked in milestone B):
  - The least-privileged mode of the modern probe: capabilities `BPF`, `PERFMON`, `SYS_RESOURCE` and
    `SYS_PTRACE`, not `privileged: true`. All other capabilities are dropped, and `allowPrivilegeEscalation` is
    false. The container runs as root, which reading other processes' `/proc` entries needs.
  - `runtime.privileged: true` is the documented exception, for kernels where this mode does not load.
  - The pod mounts host `/proc` and `/sys/kernel/tracing` read-only, and of host `/etc` only `os-release`,
    `passwd` and `group`, each as a single file (security review v0.5, finding 4: not `/etc/kubernetes`,
    `shadow` or the SSH host keys). Without tracefs, the probe cannot find the syscall tracepoints of its TOCTOU
    mitigation programs (a privileged container sees them anyway).
  - The pod runs under the runtime's default seccomp profile (`runtime.seccompProfile`). With Docker 29.4's
    default profile, Falco 0.45.2 opened the modern probe with the four capabilities and only the three files
    (2026-11-30). A runtime whose profile stops the probe takes `{type: Unconfined}`.
  - Falco stays off control-plane nodes (a node affinity on `node-role.kubernetes.io/control-plane` and
    `.../master` not existing) unless `runtime.controlPlane`. There, the host's files and the API server's
    containers hold cluster-admin credentials. It still tolerates every taint.
  - No `hostPID`, `hostNetwork` or `hostIPC`. Without `hostPID`, Falco does not use BPF iterators at startup
    and reads the existing processes from `/host/proc` instead.
- **No container-runtime socket.** Falco's container plugin normally mounts the
  containerd/CRI-O/Docker sockets to read pod and image metadata. That socket is full control of every container
  on the node. Olympos does not mount it:
  - Falco reports the container ID (from the cgroup), which needs no socket. The container plugin finds the ID
    only for engines it has enabled. The chart enables `containerd` and `cri` with a socket path under
    `HOST_ROOT` that cannot exist (`/host` holds only `proc` and three files of `etc`) and disables the others. With every
    engine off, each process is `container.id=host`.
  - The agent maps the container ID to its pod from the inventory it already has (§4.2:
    `pods.status.containerStatuses[].containerID`).
  - The lab check shows rules still fire without metadata: the second pod raised the `/etc/shadow` event with
    `<NA>` metadata.
  - The cost: rule conditions and exceptions that test `container.image.repository` or `k8s.ns.name` inside
    Falco see `<NA>`. Olympos exceptions are evaluated by the server, on the mapped workload, instead.
- **No Kubernetes API access.** The Falco ServiceAccount has no bindings and `automountServiceAccountToken: false`.
  Falco's k8s metadata collector is not deployed.
- **Output.**
  - `json_output: true` and `json_include_output_property: false`. The rendered message contains the full
    command line, so it is never emitted.
  - `append_output` adds the same fields to every rule's output: `proc.exepath`, `proc.name`, `proc.cmdline`,
    `proc.pid`, `proc.ppid`, `proc.pname`, `proc.aname[2..4]`, `proc.pcmdline`, `user.name`, `user.uid`,
    `container.id`, `fd.name`, `fd.sip`, `fd.sport`, `evt.type`.
  - The periodic metrics snapshot is on (every 5 min), for kernel drop counters. It also carries the Falco
    version, the engine and the SHA-256 of each rules file, which the sensor report uses.
  - Falco reads only the chart's `falco.yaml` (`-c`), not the image's `/etc/falco/falco.yaml` or `config.d`.
    Only stdout output is on. The webserver is off, so Falco listens on no port.
- **Container log size.** Falco's stdout holds raw command lines on the node disk until the kubelet rotates it.
  Kubernetes has no per-pod log limit: the size is the kubelet's `containerLogMaxSize` for the whole node. The
  user docs (milestone H) recommend a small value on clusters with runtime detection. This is a [residual
  risk](#residual-risks).
- **Rules** (one ConfigMap, loaded in this order):
  1. Falco's default (stable) rules, as shipped in the pinned image.
  2. **The Olympos rules** (`deploy/helm/olympos-agent/files/runtime/olympos_rules.yaml`), versioned with the
     chart:
     - *Launch Package Management Process in Container*, copied unchanged from the incubating rules
       (`falco-incubating-rules-6.0.1`) with its macros;
     - *Detect crypto miners using the Stratum protocol*, copied unchanged from the sandbox rules
       (`falco-sandbox-rules-6.2.0`);
     - *Outbound connection to mining pool port*, Olympos's own: an outbound connection to a public address on
       a common pool port. The sandbox rule also matches the pool's DNS name, which makes Falco send DNS
       queries of its own, so it is not used;
     - a priority override: *Redirect STDOUT/STDIN to Network Connection in Container*, a reverse shell, is
       Critical instead of Notice.
  3. The baseline rule, only when `runtime.baseline.enabled` (below).
  4. An optional ConfigMap of the cluster owner's custom rules, named by `runtime.customRulesConfigMap`, in
     `olympos-runtime`.
  - The UI shows which layers are loaded and their versions.
- **Kyverno.** Like kube-bench, `docs/install.md` gives a `PolicyException` example limited to `olympos-runtime`
  and the Falco image.

### The agent

- **RBAC.** The agent already has cluster-wide `pods` get/list/watch (§4.2). The only addition is a Role in
  `olympos-runtime`, rendered only when `runtime.enabled`:

  ```yaml
  - apiGroups: [""]
    resources: [pods]
    verbs: [get, list, watch]
  - apiGroups: [""]
    resources: [pods/log]
    verbs: [get]
  ```

  There is no `exec`, no `create` and no cluster-wide addition. A golden-file test checks both states. The
  read-only API proxy (§4.4) refuses `pods/<name>/log`, so this Role cannot hand Falco's raw log to the
  server (security review v0.5, finding 3).
- **Collection.** The agent follows the logs of every Falco pod with `follow=true`, one stream per node, through
  an informer on the Falco pods of the runtime namespace.
  - When a stream ends, it continues from the timestamp of the last line it read (`sinceTime`, with
    `timestamps=true`).
  - A container that started after the agent is read from its start. For one that started before (after an agent
    restart), the agent reads the first 64 KiB for the startup lines, and the events from 30 s before the agent
    started. The server drops the events it already has.
  - For a container that is not running, the agent reads the previous container's log (`previous=true`) for the
    sensor state.
- **Capabilities.** `Hello` advertises `runtime`, and `runtime_baseline` when the baseline is on.

## The pipeline in the agent

Every step happens before anything leaves the cluster, in this order.

1. **Parse.** One JSON object per log line. A line that does not parse is counted (`malformed`) and dropped.
2. **Map to a workload** (below). Events that do not map are counted (`unmatched`) and dropped.
3. **Allowlist the fields.** The agent builds a new event from a fixed list: `rule`, `priority`, `time`, `tags`,
   `source`, the `append_output` fields and a few rule-specific fields (`fd.name`, `fd.sip`, `fd.sport`).
   - Every other field is dropped, including Falco's `output` text and any `output_fields` not on the list.
   - Environment variables are never collected, and the agent's proto has no field for a raw command line.
4. **Redact** every string field that can hold user data: `proc.cmdline`, `proc.pcmdline`, `fd.name`, the
   program's and the ancestors' names, and the sensor's reason (a raw Falco log line). The redaction uses the
   sensitive-data engine (the gitleaks rules embedded in the agent, §13.5), plus argument rules:
   - value flags: `--password`, `--passwd`, `--token`, `--secret`, `--api-key`, `--client-secret`, `--pass` and
     any other option with a sensitive name or a name that ends in `_pass`/`-pw`, each as `=<value>` or as the
     next argument, whatever that argument starts with (`--password -x`; `--no-…` and `--…-stdin` take none);
   - programs' password options, spaced or attached (`-p<value>`): `-p` of `mysql`/`mysqldump`/`mariadb` and the
     MongoDB clients (a next argument that starts with `-` is not theirs: `-p` alone prompts), of `sshpass`,
     and of `docker`/`podman`/`nerdctl`/`buildah`/`skopeo`/`helm`/`az` after `login`; `-a` of `redis-cli`; `-P`
     of `sqlcmd` and `bcp`; `-w` of the OpenLDAP clients;
   - the password of `user:password` after `-u`, `--user` and `--proxy-user`, as the next argument, after `=`,
     or attached to `-u`/`-U` (`-uadmin:x`);
   - headers inside `-H`/`--header`: the rest of `Authorization:` and `Proxy-Authorization:` (a known scheme such
     as `Bearer`, `Basic` or `ApiKey` is kept; another first word may be the credential, so all of it goes), and
     all of `Cookie:` and `Set-Cookie:`. A quoted header ends at its quote; an unquoted one, whose words Falco
     joined with spaces, at the next word that starts with `-` or holds `://`;
   - curl's cookie data after `-b` and `--cookie` (spaced, after `=` or attached to `-b`), up to the same end; a
     cookie file (no `=`) stays;
   - userinfo in URLs: `scheme://user:pass@host` becomes `scheme://user:•••@host`, and `https://token@host`
     becomes `https://•••@host` (a user name alone in an HTTP URL is a token; `ssh://git@host` is kept);
   - query strings: values of `token`, `sig`, `signature`, `password`, `key` and `secret`;
   - openssl's `pass:<value>`, and `config set <sensitive name> <value>` (`aws configure set
     aws_secret_access_key …`);
   - environment-style assignments: `KEY=value` where `KEY` matches the sensitive key names of §13.5
     (`AWS_SECRET_ACCESS_KEY=…`, `PGPASSWORD=…`) or ends in `_PASS`/`_PW` (`--from-literal=DB_PASS=…`).

   A redacted value becomes `•••`. A field longer than 1 KiB after redaction is cut at 1 KiB and marked
   truncated.
5. **Collapse.** Identical events within 60 s become one, with a count. "Identical" means the same workload, rule,
   command and parent, compared by a hash of the command lines before redaction, so that a duplicate costs no
   redaction. The first one is sent at once, so that collapsing never delays an alert. When its 60 s window
   ends, the latest of the identical events that followed is sent with their number as `count`.
6. **Cap.** The default cap is 600 events per minute per cluster (`runtime.maxEventsPerMinute`), and one workload
   may use a tenth of it (60 by default, at least 1), so that one noisy workload cannot hide another's events
   (security review v0.5, finding 2). The first event of each (workload, rule) in a minute is sent even over its
   share or the cap, up to the cap again, so that an incident opens for it. Events over the cap are counted per
   rule (`dropped`) and sent as a counter, never as events. Steps 3 and 4 (building and redacting the event) run
   only for an event the cap lets through.

   What a workload makes the agent hold is bounded too (finding 16): 20,000 collapse windows (an event past them
   is not collapsed), 8 MiB of duplicates held by them (past it, a window's duplicates are counted as dropped),
   and 2,000 events waiting for the lookup retry.
7. **Send** a `RuntimeEventBatch` on the control stream, every 2 s and at most 500 events per batch. During a
   disconnect the agent keeps batches in a bounded buffer of 8 MiB (an outbox of their own), dropping the oldest
   and counting them (`buffer_dropped`). It re-sends after the reconnect (§4.5).
   - Counters without events go with the next batch that has events, or after 30 s. Host events and the other
     nodes' copies would otherwise make a batch every 2 s.

### Mapping events to workloads

- `container.id` is looked up in the agent's pod inventory (`containerStatuses[].containerID`). The match must
  be a pod whose `spec.nodeName` is the node of the Falco pod that emitted the event.
  - Short IDs (12 characters) are matched by prefix within that node only.
  - A pod that started within the last 10 s may not be in the inventory yet. The agent retries the lookup once,
    after 2 s, before counting the event as `unmatched`.
- The workload is resolved with the agent's existing ownership rules: ReplicaSet → Deployment, Job → CronJob,
  StatefulSet, DaemonSet, a bare Pod.
- The event carries the cluster, namespace, owner kind and name, pod, container name and image digest, all taken
  from the inventory and not from Falco.

### Host events

Events with `container.id=host` come from processes on the node itself.

Host events are **off by default in v1**:

- `runtime.hostEvents: false` drops them in the agent and counts them (`host`).
- When true, they map to the workload `node/<name>` and follow the same pipeline.

The reasons:

- The lab shows a constant Critical stream from container runtimes (`Fileless execution via memfd_create`).
- Detecting node-level attacks well needs node-specific tuning that v1 does not attempt.
- The e2e lab cannot test host events meaningfully, because the kernel is shared.

### Event identity and reconnects

- Each event gets a key in the agent: a hash of the node, Falco's event time in nanoseconds, the rule and
  `proc.pid`.
- The server ingests idempotently by `(cluster, key)`. A batch re-sent after a reconnect creates no duplicates.
- Batches carry the generation and a per-generation `seq`. A gap is logged and counted. It does not fail
  anything, because events are not result-bearing work like a bench run.

## Sensors

One sensor per node per enabled cluster. The agent reports a `SensorStatus` per node every minute and on every
change:

| State | When | Shown |
|---|---|---|
| `running` | Falco container running, and its log has the modern probe line and no initialization error | Running |
| `starting` | Not running yet, no error, under 5 min since the pod was created | Starting |
| `driver_failed` | The container exited or restarted with an initialization error in its log, or is still not running after 5 min (the reason, such as `ImagePullBackOff`, is shown) | Driver failed |
| `kernel_too_old` | Node `kernelVersion` below 5.8, or a BTF error in Falco's log | Kernel too old |
| `not_scheduled` | Node has no Falco pod (taints, selectors) | Not scheduled |
| `dropping` | Running, and the last metrics snapshot shows kernel drops since the one before | Dropping events |

The first matching state, in the order `not_scheduled`, `kernel_too_old`, `driver_failed`, `starting`,
`dropping`, `running`, wins. The probe line alone does not mean `running`: a failing probe logs it too (see
[Checked in milestone B](#checked-in-milestone-b-2026-11-29)).

Each report also carries the Falco version, the probe, the rule layers loaded (name and version) and the event
counters (`sent`, `collapsed`, `dropped`, `unmatched`, `host`, `malformed`).

A node without a working sensor is never shown as "no incidents". Pages show the sensor gap next to the counts.

Control-plane nodes (labelled `node-role.kubernetes.io/control-plane` or `.../master`) are left out of the report
unless `runtime.controlPlane` is set: Falco does not run there by default, and they would otherwise be
`not_scheduled` sensors that alert. The server drops the nodes a report leaves out.

## Server

### Incidents

- **Key.** An incident is identified by (cluster, rule, workload). Events attach to the open incident with that
  key.
- **States.**
  - `open`.
  - `acknowledged`: a person has seen it. Events keep attaching to it.
  - `resolved`: either by a person, with a note, or automatically after 24 h without events (resolution
    `quiet`).
  - An event that arrives after the incident is resolved opens a new incident.
- **Severity.** The incident's severity is the highest severity of its events. Falco priorities map to Olympos
  severities like this (an Olympos rule can override a priority):

  | Falco | Olympos |
  |---|---|
  | Emergency, Alert, Critical | Critical |
  | Error, Warning | High |
  | Notice | Medium |
  | Informational, Debug | Low (no alert by default) |

- **Escalation.** When an event of a higher severity joins an open or acknowledged incident, the incident
  escalates. This sends `runtime.incident_escalated`.
- **Findings.** An open or acknowledged incident is mirrored as one finding,
  `source=runtime`, `control_id=<rule>`, with the workload as the resource. This puts it in *Needs attention* and
  in the reports (v0.6).
  - The finding resolves when the incident resolves.
  - Findings still have no acknowledge of their own (`docs/findings-and-events.md`). Acknowledging is an
    incident state, and it does not hide the finding.

### Exceptions

- **Matching.** An exception has:
  - a rule (exact name);
  - a cluster selector (label syntax, like grant scopes);
  - a namespace (exact name or `*`);
  - a workload selector: kind and name, `*` allowed for the name;
  - optionally, a process path (`proc.exepath`, exact);
  - a required reason;
  - an optional expiry (at most 365 days, with 90 days suggested in the form).
- **Effect.** The server evaluates exceptions on ingest. A matching event opens no incident and sends no
  alert. The server stores no event for it. It counts the hit on the exception (hits, last hit).
- **Existing incidents.** Creating an exception does not resolve open incidents it would have matched. The form
  offers *Resolve the N open incidents this covers*, which resolves them with the exception's reason as the note.
- **Lifecycle.**
  - An expired exception stops matching and is kept as history.
  - Deleting one is allowed and keeps a record.
  - Every create, edit, expiry and delete goes to the activity log and sends `runtime.exception_changed`.

### Roles

- A new role, **`security-admin`**, can create, edit and delete runtime exceptions. Its cluster
  selector must lie inside the person's scope: an exception for `all` clusters needs scope `all`, the same rule as
  synthetic scenarios.
- `admin` can do the same.
- `operator` and `security-admin` can acknowledge and resolve incidents and add notes in their scope.
- `viewer` reads everything, including the redacted commands.
- The grants dialog, `docs/access.md` and the role matrix change with this.

### Notes

Incidents have notes: plain text up to 4 KiB, with the author and the time. Notes are append-only. A resolve
with a note adds the note. Notes go to the activity log.

### Alerts (§14)

| Event | When | Default route |
|---|---|---|
| `runtime.incident_opened` | A new incident of the routed severities (Critical and High by default) | like `vuln.critical` on upgrade |
| `runtime.incident_escalated` | An incident's severity rises | same |
| `runtime.sensor_degraded` | A node is not `running` for 10 min, or is `dropping` | like `agent.offline` |
| `runtime.sensor_recovered` | That node is `running` again (one message after a degraded alert) | same |
| `runtime.baseline_ready` | A workload's baseline finishes learning (one per cluster per day, grouped) | off |
| `runtime.exception_changed` | An exception is created, edited, deleted or expires | like `grant.changed` |

- One message per open and one per escalation, never one per event.
- Messages carry the rule, severity, cluster, workload, event count and a link. They carry **no
  command line at all**, not even a redacted one. This keeps the Slack guarantee simple to test.

### Data and retention

| Table | Holds | Kept |
|---|---|---|
| `runtime_events` | Redacted events, linked to an incident | 30 days |
| `runtime_incidents` | Key, state, severity, first and last seen, event count, resolution | 400 days |
| `runtime_incident_notes` | Notes | with the incident |
| `runtime_exceptions` | Exceptions, hit counters, history | for ever (small) |
| `runtime_sensors` | Last status per node | while the node exists |
| `runtime_baselines` | Learned pairs per workload and digest | while the workload runs, then 30 days |
| `runtime_counters` | The agent's counters per cluster and hour (sent, collapsed, unmatched, host, malformed, buffer dropped, dropped per rule) | 30 days |

Milestone D built the server side as `internal/runtimesec`, with migration `00028_runtime_detection.sql`:

- **Ingest.** It is idempotent by `(cluster, event_id)`: a re-sent batch changes nothing. A batch of more than 1,000
  events is refused. Strings are cut to their limits: a rule name at 200 bytes, a command line at 1 KiB.
- **Incident updates.** An event joins the active incident of its key, or opens one. The incident's first and last
  seen move to cover the event's time, and its severity only rises.
- **Findings.** The finding of `source=runtime` is opened or refreshed with the incident's severity. It resolves
  with the incident.
- **Maintenance.** A leader loop runs every minute (`LockRuntimeMaintenance`):
  - it resolves quiet incidents;
  - it sends the sensor alerts;
  - it deletes the sensors of clusters whose agent no longer advertises `runtime`;
  - it applies the retention above.
- **API.** All endpoints are under `/api/v1/security/runtime/`:
  - `incidents`, with the filters `state`, `severity`, `q` and `cluster`;
  - `incidents/{id}`, with the latest 200 events and the notes;
  - `incidents/{id}/acknowledge`, `resolve` (a note is required) and `notes`;
  - `sensors` and `clusters`.

  Reading needs read on the cluster. Acknowledging, resolving and notes need operate there. The `security-admin`
  role and exceptions come with milestone F.

### Protocol (§7)

```proto
// AgentMessage additions
RuntimeEventBatch runtime_events = 20;   // generation, seq, events[], counters since the previous batch
SensorStatusReport sensor_status = 21;   // every node's sensor: a full replacement, every minute and on a change
BaselineDelta baseline_delta = 22;       // milestone G: workload, image digest, new (exe_path, parent_exe) pairs

message RuntimeEvent {
  string event_id = 1;            // hash(node, time_ns, rule, pid)
  string rule = 2;
  string priority = 3;
  int64 time_unix_nano = 4;
  repeated string tags = 5;
  string node = 6;
  string namespace = 7;           // 7-12 from the agent's inventory
  string workload_kind = 8;
  string workload_name = 9;
  string pod = 10;
  string container = 11;
  string image_digest = 12;
  RuntimeProcess process = 13;    // exe_path, name, pid, ppid, user, uid, redacted_cmdline, cmdline_truncated
  repeated RuntimeAncestor ancestors = 14; // name; redacted_cmdline for the parent only
  map<string, string> fields = 15; // fd.name, fd.sip, fd.sport, evt.type, redacted
  uint32 count = 16;              // 1, or the collapsed duplicates
}
```

`RuntimeCounters` (in each batch) has `sent`, `collapsed`, `unmatched`, `host`, `malformed`, `dropped_by_rule` and
`buffer_dropped`. The event's ID is `event_id`, not `key`: the proto test bans field names that contain "key".
`Capabilities` gains `runtime`.

`proto_test.go` fails if any field of the agent wire is named like a raw command line (`cmdline` or `command`
without the `redacted_` prefix), an environment, argv or Falco's `output`. It also lists the exact fields of the
runtime messages, so a new field must be reviewed there.

## Process baseline (off by default)

- **Enabling.** The baseline is enabled per cluster with `runtime.baseline.enabled` (Helm), because it adds a rule
  to the Falco ruleset. That rule matches every `execve` in a container. It is the one high-volume rule.
- **The agent never sends baseline executions as events.** It keeps a set of
  `(workload, image digest, exe_path, parent_exe)` per workload. It sends only pairs it has not sent before, as
  `BaselineDelta`, at most once a minute.
- **Learning.** The server learns per workload and image digest for 7 days (`runtime.baseline.learnDays`).
- **Detection.** After learning, a new pair opens a `New process (baseline)` incident (Medium) on that workload.
  The pair is then added, so it fires once.
- **Image changes.** A new image digest relearns for 24 h. Pairs learned for the previous digest are kept as a
  starting point.
- **CronJobs** learn per CronJob, not per Job.
- **The UI** shows each workload's state: learning (with days left), active, or relearning.

Milestone G, the agent half:

- **Rule.** The rule is *Olympos baseline execution* (`files/runtime/olympos_baseline.yaml`). Its condition is
  `spawned_process and container` and its priority Debug. Its output names `proc.exepath` and `proc.pexepath`, so
  both are in `output_fields`.
  - The layer loads after the Olympos rules and before custom rules. With `rule_matching: first`, an execution that
    matched a detection rule is not seen again by the baseline rule. Such an execution is in an incident anyway.
- **Agent.** The agent routes the rule's events to pairs after the pod lookup, so a new container's first programs
  get the 2 s retry. The events skip the collapse and the cap.
  - It remembers up to 200,000 sent pairs, as hashes, at most 10,000 per workload and image, and counts the ones
    over that as dropped. At most 5,000 pairs wait for the next `BaselineDelta`; a pair over that is counted as
    dropped and not remembered, so it is learned the next time it runs.
  - It sends `BaselineDelta` (field 22) every minute through the runtime outbox, at most 2,000 pairs per message.
  - Each pair carries the first execution's redacted command line, pod and node, for the incident a new pair may
    open.
- **Capabilities.** `Hello` carries `runtime_baseline` and `baseline_learn_days`.

Milestone G, the server half (migration `00033_runtime_baselines.sql`):

- **State per workload.** A baseline is kept per workload (cluster, namespace, kind, name): `learning`,
  `relearning` or `active`, with `learn_until`.
  - A new workload learns for the cluster's `baseline_learn_days` (from `Hello`).
  - A pair with another image digest moves the workload to `relearning` for 24 h. The pairs it learned before stay.
- **Pairs.** A pair is stored once per workload: `learned` while learning, otherwise *detected*.
  - A detected pair opens a *New process (baseline)* incident through the normal event path, so the dedupe, the
    finding and the exceptions apply. It is Falco Notice, so Medium, with no alert by default.
  - Its event ID is a hash of the workload and the pair. It carries the first execution's redacted command line and
    the parent program.
  - Another new pair of the same workload joins the open incident.
- **Maintenance.**
  - It activates the baselines whose learning ended and sends one `runtime.baseline_ready` per cluster and day
    (not routed by default).
  - It keeps `last_seen_at` of workloads that still appear in the image report (`image_usage`).
  - It deletes baselines and their pairs 30 days after their workload stopped running.
- **API.** `GET /security/runtime/baselines` lists them. The per-cluster summary gains `baseline`,
  `baseline_learn_days`, `baseline_learning` and `baseline_active`.

### Built in milestone F

- **Role and permissions.** `security-admin` holds read, *triage* and *exceptions*. Triage means acknowledge,
  resolve and notes; operator and admin hold it too. Exceptions are held by admin too. Neither role can be granted
  to a guest, and a guest admin makes no exceptions.
- **Matching.** An exception matches on the rule (exact), clusters (a scope selector), namespace, workload kind and
  name (`*` for any) and, optionally, the process path. The server checks the active exceptions of the cluster
  for each batch. An excepted event adds its count to `hits`; it stores no event, opens no incident and sends no
  alert.
- **Scope.** The rule is that of synthetic scenarios: `all` needs scope all, and a selector needs the role on every
  cluster it matches now, and at least one. An edit needs the role for both the old and the new selector.
  - An exception for all clusters is visible to every reader. One for a selector is visible to whoever reads a
    cluster it matches.
- **Expiry.** At most 365 days. An expired exception stops matching at its `expires_at`; maintenance sends
  `runtime.exception_changed` for it once.
- **Deleting.** A deleted exception stops matching. Its row and activity stay.
- **Open incidents.** Creating an exception resolves nothing by itself. `resolve-covered` resolves the active
  incidents it covers on clusters where the caller may triage, with the exception's reason as the note.

## UI

| File | Screen |
|---|---|
| `security-runtime.html` | Security › Runtime tab: KPIs (open incidents, critical, sensors, events in 24 h with dropped), status pills (Active = open and acknowledged, the default; Open; Acknowledged; Resolved in the last 7 days; All), incidents table with severity, rule, workload, redacted command, events, first and last seen, state; a sensor gap banner |
| `security-runtime-incident.html` | Incident: severity, rule, workload, state; Acknowledge, Resolve with note, Create exception; process tree; 24 h event timeline; event details (redacted); Investigate commands; notes |
| `security-runtime-settings.html` | Security › Runtime › Sensors and exceptions: sensors per cluster and per node (state, kernel, Falco version, probe), rule layers, baseline state per cluster, exceptions with scope, reason, expiry and hits |

- The Security cluster overview gets a Runtime column: open incidents, or *Sensor gap*, or *Not enabled*.
- Enabling runtime detection is a Helm value, like kube-bench. For a cluster without it, the UI shows the
  `helm upgrade` line and does not offer a switch.
- **Investigate commands** are `kubectl` lines with the real names filled in: `describe pod`, `logs`, `logs
  --previous`, `get events --field-selector involvedObject.name=…`. A suggested NetworkPolicy to isolate the pod
  is also shown. Olympos runs none of them.

Milestone E built these screens:

- **Runtime tab** (`/security?tab=runtime`). It has the sensor gap banner, the status pills, a severity filter and
  search, and the incidents table. The tab badge counts the active critical incidents.
- **Incident page** (`/security/runtime/incidents/{id}`). It shows the process tree of the latest event, the events
  (latest 200, with their collapsed count), the Investigate commands, the notes, details and history.
  - Acknowledge, Resolve with note and Add note appear only when the server's `can_operate` says the person may
    operate on that cluster.
- **Sensors page** (`/security/runtime/sensors`). It lists the clusters (enabled, sensors running, Falco and engine,
  rule layers from the metrics snapshot, events in 24 h with the collapsed and dropped counts), the `helm upgrade`
  line for clusters without runtime detection, and the nodes without a working sensor with what to do.
- **Security overview.** Each cluster gets a Runtime column: the number of active incidents with a "gap N" or
  "N crit." line, or *Off*.

The rest of the mockups waits for later milestones: *Create exception* and the exceptions table (F), and the
baseline column (G). The 24 h timeline and the NetworkPolicy suggestion are not built. At 1440 px the overview
table is about 60 px wider than its card and scrolls.

## Acceptance and tests

- **Redaction tables.** Each case must not leak its secret, `X`:
  `mysql -pX`, `mysql -p X`, `--password=X`, `--password X`, `--token=X`,
  `curl -H "Authorization: Bearer X"`, `curl -H 'Cookie: s=X'`, `https://u:X@host/db`, `?sig=X`,
  `AWS_SECRET_ACCESS_KEY=X cmd`, `PGPASSWORD=X psql`, a gitleaks pattern (a GitHub token) in a free argument,
  and a 4 KiB command line (truncated).
- **Canary e2e.** A canary secret in a pod's command arguments must never appear in the server database, server
  logs, agent logs or Slack payloads.
- **RBAC golden files.** With `runtime.enabled=false`: no runtime objects and no Role. With `true`: only the Role
  above. The Falco ServiceAccount has no bindings and no token. No runtime socket is mounted.
- **Mapping.** Unit tests with two nodes: an event for a container on the other node is dropped as `unmatched`;
  a 12-character ID is matched only on its node; a host event is dropped while `hostEvents` is false.
- **Detection e2e** on `olympos-edge`. Each of these opens an incident with the right severity and workload:
  - a shell in a container;
  - a package manager;
  - reading `/etc/shadow`;
  - an outbound connection to a test "pool" host;
  - a reverse-shell pattern to a lab listener.

  Also: exceptions suppress; one Slack message per incident; **no duplicates** although both edge Falco pods
  (and the lab cluster's) see every event. This is the shared-kernel case above.
- **Baseline e2e** with a short learning period: a new binary opens one incident; an image change triggers
  relearning.
- **Reconnect.** Cut the agent's network for 2 min during events. Expect no duplicate incidents, and correct
  buffered and dropped counters.
- **Sensor.** A node where Falco cannot load its probe shows *Driver failed* and raises
  `runtime.sensor_degraded`. The chart has no test-only value for this. The e2e keeps the DaemonSet off one
  node with `runtime.nodeSelector` (that node is `not_scheduled`), then starts a pod of its own in
  `olympos-runtime` on that node, with the DaemonSet's labels and without `CAP_BPF`. That pod fails the way
  the lab check showed (`driver_failed`).

## Residual risks

- **Raw command lines on the node.** Falco's stdout, in the kubelet's container log on the node, holds unredacted
  command lines until rotation. Anyone who can read logs in `olympos-runtime`, or the node's disk, can read them.
  Small log limits shorten the window. They do not close it.
- **The sensor is privileged.** A Falco compromise is a node compromise. With `SYS_PTRACE` and the host's
  `/proc`, the sensor reaches every container's filesystem on its node through `/proc/<pid>/root`, other pods'
  ServiceAccount tokens included, and can write there: the read-only mounts, no API token and no runtime socket
  do not stop that (security review v0.5, finding 4). AppArmor or SELinux on the nodes confines it further;
  Olympos ships no profile for them. On a control-plane node it would reach cluster-admin credentials, so Falco
  stays off those nodes unless `runtime.controlPlane`. The pinned and signed image, the seccomp profile and a
  namespace of its own make a compromise less likely.
- **Redaction is pattern-based.** A secret passed in an unusual form can pass through. Telling people to keep
  secrets out of arguments stays the advice, and the canary tests guard the known forms.
- **Detection gaps are visible but real.** Unsupported kernels, dropped events and the cap all mean missed
  events. The counters and the sensor states show them. They do not recover them.

## Spec changes

When this ships (a security-model change, so an RC first, #60), update:

- SPEC §0: principle 2 (the agent's new namespaced Role) and principle 7 (opt-in).
- SPEC §4.1 (the runtime collector), §4.2 (the Role) and §4.5 (the runtime buffer).
- SPEC §7 (the messages), §8 (the tables), §13 (a new §13.7 Runtime) and §14 (the events).
- SPEC §15 (the screens), §18 (checklist lines for the tests above).
- `docs/security-model.md`: a *Runtime detection* section with the residual risks above.
- `docs/access.md`: the `security-admin` role.
- `docs/findings-and-events.md`: `source=runtime` and the events.
- `docs/spec-changes.md`: a new entry for the role and the privileged DaemonSet.

## Milestones

| | Delivers |
|---|---|
| A | This design and the mockups |
| B | Chart: Falco DaemonSet, rule layers, image mirror and signature, RBAC golden files; least-privilege check; sensor states in the agent |
| C | Agent pipeline: parse, map, allowlist, redact, collapse, cap, buffer; proto; redaction tables |
| D | Server: ingest, incidents, findings, alerts, API, retention |
| E | UI: Runtime tab, incident page, Security overview column |
| F | Exceptions and the `security-admin` role |
| G | Process baseline |
| H | e2e on the lab, user docs, SPEC and security-model updates, RC |
