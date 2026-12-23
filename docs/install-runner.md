# Installing a restore runner

A **restore runner** is a Linux VM with Docker, next to the Olympos server. It starts a throwaway PostgreSQL or
ClickHouse server when Olympos asks, lets Olympos load data into it, and removes the server and its data when
the run ends. Restore runners run [restore tests](restore.md#restore-tests): a scheduled proof that a backup
job's latest backup restores. A job's tests are turned on in its *Test restores* section (backup wizard,
*Destination & schedule*).

The design and the decisions are in [Restore tests](design/restore-tests.md); the risks of running one are in the
[security model](security-model.md#restore-runners-production-data-on-a-vm-with-docker). Read them before you
add a runner: **a runner holds production data, and Docker access on it is root.**

## 1. What a runner is and what it holds

- The runner **only dials out**, to Olympos's gateway (`agentGatewayURL`, port 8443), over mTLS with an identity
  of its own (certificate CN `runner/<uuid>`, valid 30 days, renewed automatically). It has no listening port.
- It keeps **one stream** to the gateway. Olympos sends requests on it: *start a PostgreSQL 16 server with this
  image and these limits*, *remove it*, *open a tunnel to it*.
- For each run it starts a database container with **no network** (`--network none`), plus a small relay
  container that shares the database's network namespace and nothing else. The relay is the only way in: it
  passes the bytes of Olympos's tunnel to the database over a Unix socket. A native ClickHouse restore also
  reaches Olympos's ingest endpoint through the same relay.
- While a run lasts, the runner's disk holds the **restored production data** in a Docker volume with a size
  limit. The volume and the container are removed when the run ends (and when a runner restarts and Olympos's
  list says the run is gone).
- Each test server gets **half the VM's memory** (at most 8 GiB, and within the runner's `cap_memory_bytes`),
  **half its CPUs**, and the disk the runner can give: its free disk less a reserve (a tenth, at least 5 GiB),
  within `cap_disk_bytes`. A test goes to a runner with room for what its databases held on disk when they were
  backed up, and a margin; when no runner has it, one with less can take it
  ([How much disk a test needs](restore.md#how-much-disk-a-test-needs)). One test runs on a runner at a time, because the
  Olympos server runs one restore test at a time.
- The runner receives, per run, the database's **admin password**, sealed to a key that exists only in the
  runner's memory for that stream. For a native ClickHouse restore it also receives the CA of the ingest endpoint
  and the container gets a short-lived ingest credential. It never receives a storage credential.

Because of this, give the runner **a VM of its own that runs nothing else**, with an encrypted data disk.

## 2. Prerequisites

| | |
|---|---|
| **VM** | Linux, amd64 or arm64, with systemd. Ubuntu 24.04 or Debian 12 (`.deb`), Rocky or Alma 9 (`.rpm`). The runner refuses a server that asks for more than 75% of the VM's memory or CPUs (`limits.share`); Olympos asks for at most half of each. Size the VM so that half its memory holds your largest database comfortably. |
| **Docker Engine** | Installed from your distribution or Docker's repository, with **user namespace remapping**: `"userns-remap": "default"` in `/etc/docker/daemon.json` ([how](#user-namespace-remapping)). Without it the runner refuses to start a server (`docker_not_isolated`): a container's root would be the VM's root. |
| **XFS data root** | **Docker's data root (`/var/lib/docker`) on an XFS filesystem mounted with `pquota`.** The disk bound of a run is XFS project quotas that Docker applies: to the run's volume (the run's disk limit) and to the database container's writable layer (`limits.rootfsBytes`, 2 GiB by default). The containers' logs are bounded too (Docker's `local` driver, 3 files of 10 MB). Any other filesystem gives no bound, and the runner refuses to start a server (`docker_no_quota`). [Set it up once](#the-docker-data-root-on-xfs-with-pquota) before you start the runner. |
| **`overlay2` storage driver** | Docker must use the `overlay2` graph driver on that XFS data root. The containerd image store (the `containerd-snapshotter` feature, on by default in some new installs) does not support `StorageOpt size`, so every database start fails there; turn it off with `"features": {"containerd-snapshotter": false}` in `/etc/docker/daemon.json` before Docker has data. Check it with `docker info --format '{{.Driver}}'`: it must print `overlay2` ([see below](#check-the-data-root)). |
| **Data disk** | A disk of its own for the data root, **encrypted at rest** (Azure disk encryption, LUKS or what your platform offers), with room for your largest database as it is on its server, not as its backup, plus about 2 GB for what PostgreSQL writes while it restores (WAL, index builds): for a logical ClickHouse backup, twice the database ([how much disk a test needs](restore.md#how-much-disk-a-test-needs)). *Database size* in a backup run's details says how large it is. Add the images and the reserve of a tenth, at least 5 GiB, that a test does not get. A start fails with `no_space` when the free space is less than the run's disk limit plus 1 GiB. |
| **Core dumps** | Nothing to set: the runner starts every container with a core limit of 0, and its ClickHouse config sets ClickHouse's own `core_dump.size_limit` to 0 (ClickHouse otherwise raises its limit to 1 GiB). A core dump holds a process's memory: restored rows and the test server's admin password. The kernel's `core_pattern` applies to containers too, and on Rocky and Alma 9 it hands cores to `systemd-coredump`, which keeps them under `/var/lib/systemd/coredump` on the VM, outside any run's cleanup; it honours the limit of 0. Do not raise the limit in Docker's or the containers' settings. [Revoke and wipe](#9-revoke-and-wipe-a-runner) removes what `systemd-coredump` or `apport` (`/var/crash`) kept anyway. |
| **`acl` package** | The runner runs `setfacl` on its run directories. The package depends on it. |
| **`jq`** | For the setup below only: it merges the `userns-remap` setting into `/etc/docker/daemon.json` (`apt install jq`, `dnf install jq`). |
| **Network** | Outbound only, see the table below. No inbound port. |
| **Nothing else** | Do not run other workloads, shared users or other services on the VM. Whoever can use the Docker socket is root on it. |

### Network

Open **outbound** traffic from the runner VM to these, and nothing else (apart from what the VM itself needs for
operating-system updates, which you may reach through your own mirror):

| To | Port | Why | When |
|---|---|---|---|
| Olympos gateway (the host of `agentGatewayURL`) | 8443/tcp | The runner's stream, certificate renewal and tunnels. gRPC over mTLS: do not put a TLS-terminating proxy in front of it. | Always |
| Olympos ingest endpoint (the host of `ingest.url`) | 9444/tcp | A restored ClickHouse reads a **native** backup from it, through the runner. | Only for native ClickHouse restores (needs `ingest.url` set on the server) |
| The registry of each image you use | 443/tcp | The Docker daemon pulls images by digest. For Docker Hub (Olympos's default images) allow `registry-1.docker.io`, `auth.docker.io` and the blob CDN `production.cloudflare.docker.com`; for another registry, whatever it needs (its API host and its blob storage). | Always, unless the images are already on the VM. The runner's quota self-test uses the pinned PostgreSQL 16 image when the runner starts, and pulls it only when it is not on the VM, so that image must be on the VM or pullable, even if you never test PostgreSQL |

For an Azure network security group that is outbound rules for these destinations, and a deny rule for the rest
of the internet. The restored servers themselves have no network at all: these rules are for
the runner process and the Docker daemon.

On the Olympos side nothing opens for the runner: it uses the port agents already use. If you set a **source
CIDR** for the runner (below), the gateway accepts its certificate only from that range.

The source CIDR and the alert for a second connection from another host use **the address the gateway sees**,
which is not always the VM's. The server chart's gateway Service is a `LoadBalancer` with
`gatewayService.externalTrafficPolicy: Cluster` by default, and Kubernetes then usually replaces the runner's
address with a node's: a source CIDR of the VM's subnet refuses the runner, one of the nodes admits any host,
and a copy of the runner's identity that comes in through the same node as the runner counts as the runner's
own host (refused, but only logged). With a source CIDR, set the gateway Service to keep the client's address:

```yaml
gatewayService:
  externalTrafficPolicy: Local
```

With `Local` a node forwards only to a server pod on that node, and the load balancer's health check leaves out
the nodes without one. Before you set the range, check what the gateway sees: an online runner's status on
*Settings › Restore runners* says *from* that address. A proxy or load balancer outside Kubernetes that ends the
TCP connection replaces the address too: the gateway then sees the proxy's.

### The Docker data root on XFS with `pquota`

Do this once, as root, before the first start of the runner. A dedicated disk is the supported way: a new,
empty disk `/dev/sdc` here (use `lsblk` to find yours; the command **erases** the disk). `xfsprogs` provides
`mkfs.xfs` (`apt install xfsprogs`, `dnf install xfsprogs`).

**If Docker already has data** in `/var/lib/docker` (images, containers, volumes of other uses), the commands
below move it aside, and you copy it back after mounting: stop Docker, `sudo mv /var/lib/docker /var/lib/docker.old`,
do the steps, then `sudo rsync -aHAX /var/lib/docker.old/ /var/lib/docker/` before you start Docker. On a VM
that only just got Docker, skip the copy (a runner VM should have nothing else anyway).

**If the data root is not `/var/lib/docker`,** every directory above it must let other users pass (`chmod o+x`). The
runner's user cannot see a mount below a directory it may not enter: it would then report the free disk of the
filesystem above, and a test could get more disk than there is.

```bash
sudo systemctl stop docker docker.socket
sudo mv /var/lib/docker /var/lib/docker.old          # only if it exists
sudo mkfs.xfs /dev/sdc
uuid=$(sudo blkid -s UUID -o value /dev/sdc)
echo "UUID=$uuid /var/lib/docker xfs defaults,pquota 0 0" | sudo tee -a /etc/fstab
sudo mkdir -p /var/lib/docker
sudo mount /var/lib/docker
sudo rsync -aHAX /var/lib/docker.old/ /var/lib/docker/   # only if you moved data aside
sudo systemctl start docker
```

Once Docker works on the new data root (`docker info` answers, and your images are listed if you copied any),
remove the old copy: `sudo rm -rf /var/lib/docker.old`. Until then it holds whatever Docker had, on the old disk.

### User namespace remapping

Merge the setting into `/etc/docker/daemon.json` (create the file with just this object when it does not exist),
restart Docker and check it:

```bash
sudo mkdir -p /etc/docker
[ -f /etc/docker/daemon.json ] || echo '{}' | sudo tee /etc/docker/daemon.json >/dev/null
sudo sh -c 'jq ". + {\"userns-remap\": \"default\"}" /etc/docker/daemon.json > /etc/docker/daemon.json.new && mv /etc/docker/daemon.json.new /etc/docker/daemon.json'
sudo systemctl restart docker
sudo docker info --format '{{.SecurityOptions}}'  # contains name=userns
```

The `jq` line writes the merged file next to the old one and replaces the old one only when `jq` succeeded: a
`daemon.json` that is not valid JSON stays as it was (fix it, then run the line again).

Docker then keeps its data under `/var/lib/docker/<uid>.<gid>` (for example `100000.100000`) on the XFS data
root. Do this before the runner has data: images and volumes made without the remapping are not visible with it.

### Check the data root

```bash
findmnt -no FSTYPE,OPTIONS /var/lib/docker        # xfs  rw,...,prjquota
sudo docker info --format '{{.Driver}}'          # overlay2
```

Optionally prove the quota by hand (it needs an image on the VM; use the PostgreSQL 16 image of
`deploy/runner-images.env`). The write must fail at 64 MiB:

```bash
v=quota-check-$(date +%s)                         # a name that was never used
sudo docker volume create --opt size=64m $v
sudo docker run --rm -v $v:/data --entrypoint sh <image@sha256:…> -c 'dd if=/dev/zero of=/data/f bs=1M count=128'
sudo docker volume rm $v
```

For a lab, an XFS image file mounted with `-o loop,pquota` at `/var/lib/docker` behaves the same (that is how the
runner was tested), but it is no encrypted data disk and not for production data.

The runner proves the quota by itself: when it starts, in the background, it makes a 64 MiB volume, writes
128 MiB into it from a container, and expects the write to fail. Its connection does not wait for that: it reports
`quota_ok` as false until the test passed, and sends the result in a capacity report as soon as the test ends (and
every minute after). The server shows it in `GET /api/v1/restore-runners` (`quota_ok`, `docker_userns`) and in
*Settings › Restore runners*. A runner log line says *Docker does not enforce volume size limits* when it fails. A
test that could not finish (no image and no registry, no Docker) is tried again every 15 minutes; until one
passes, the runner refuses to start a server (`docker_no_quota`).

**A volume name is never reused.** Docker applies a project quota when a volume is first mounted and keeps
track of it by name, so a name that was used before silently gets no quota. The runner names each start's volume
itself, `olympos-test-<run id>-<16 random hex digits>` (run ids are UUIDs; a test that goes back to the queue starts
again under the same run id and gets a new name), and records the name in the run's directory, so that a restarted
runner still finds the volume to remove it. It never makes a volume whose name Docker already has: that start fails
(`internal`). Do not create volumes by those names yourself.

## 3. Add the runner in Olympos

You need the **admin** role with scope *all*.

1. Open *Settings › Restore runners* and choose **Add runner**.

   ![Settings › Restore runners with no runner yet](images/runners-01-empty.png)

2. Give it a name: lowercase letters, digits and dashes, for example `runner-weu-1`.
3. Olympos shows the **install command** once. It holds a one-time install token (it works once and expires in an
   hour), so copy it now. The runner is listed as **Pending** until it connects.

   ![The install command of a new runner (the token is masked here)](images/runners-02-install-command.png)

   ![The runner is Pending until it connects](images/runners-03-pending.png)

Once the runner is enrolled and started ([§4](#4-install-the-package-and-enroll)), it shows as **Online** with its
architecture, Docker version, CPUs, memory and free disk. A warning badge next to *Online* names a missing isolation
prerequisite (user namespace remapping, or a disk quota that does not work); without one, as here, the runner is
ready for tests.

![An online runner](images/runners-04-online.png)

The command's first line installs the `.deb` (`sudo apt install ./olympos-runner_…deb`). On an RPM system (Rocky,
Alma) install the `.rpm` instead, with `sudo dnf install ./olympos-runner-….rpm`, and run the second line as shown.

Optional limits are set through the API (`POST /api/v1/restore-runners`, and `PATCH /api/v1/restore-runners/{id}`
later; [the API description](openapi.yaml) lists the fields):

| Field | Meaning |
|---|---|
| `source_cidr` | The runner's certificate is accepted only from this network (for example the VM's subnet), matched against the address the gateway sees: behind the server chart's `LoadBalancer`, set `gatewayService.externalTrafficPolicy: Local` first ([Network](#network)). Enrolling from elsewhere is refused. Changing it drops the runner's stream within about one ping (15 seconds), and the runner reconnects through the new check. |
| `cap_disk_bytes` | The most disk Olympos books on this runner for its tests, below what the VM has free. A test whose disk does not fit waits for another runner, or fails as *did not start* after `restoreTests.startWindow`. |
| `cap_memory_bytes` | The most memory one test server gets on this runner, below half the VM's. |

A token that expired, or that you did not copy, is replaced with **New install command** on the pending runner
(`POST /api/v1/restore-runners/{id}/token`): the old token stops working.

## 4. Install the package and enroll

**Releases carry the runner package from the next release on**: `olympos-runner_<version>-1_<arch>.deb`, an
`.rpm` and a tarball, next to the server's packages. Download it from the release of the version your server runs,
verify it like the server's ([Verifying releases](install.md#verifying-releases)) and copy it to the VM. A release
candidate's packages have a dot where its tag has a hyphen: v0.7.0-rc.2 publishes
`olympos-runner_0.7.0.rc.2-1_amd64.deb` and `olympos-runner-0.7.0.rc.2-1.x86_64.rpm`, and the tarball keeps the
tag's version (`olympos-runner_0.7.0-rc.2_linux_amd64.tar.gz`). The install command names the `.deb` that way. For
a release without it, build it from a checkout of that version with
`OLYMPOS_PACKAGE_RUNNER=1 ./scripts/package.sh <version> <arch>` (for example
`OLYMPOS_PACKAGE_RUNNER=1 ./scripts/package.sh 0.7.0 amd64`), which writes the same files to `dist/` (a
pre-release's with a `~` where the release has the dot: install it by that name).
`OLYMPOS_PACKAGE_RUNNER=only` builds the runner's files alone, without the server's.

Install it, then run the command Olympos showed:

```bash
sudo apt install ./olympos-runner_0.7.0-1_amd64.deb         # Ubuntu / Debian
sudo dnf install ./olympos-runner-0.7.0-1.x86_64.rpm        # Rocky / Alma

# the command from Olympos (this is its shape):
sudo -u olympos-runner olympos-runner enroll --server olympos.example.com:8443 --ca <base64 CA> <<< 'olyr_…'
sudo systemctl enable --now olympos-runner
```

What the package installs:

| Path | |
|---|---|
| `/usr/bin/olympos-runner` | static binary; the same file is the relay inside each restore container |
| `/usr/lib/systemd/system/olympos-runner.service` | the hardened unit (no capabilities, `ProtectSystem=strict`, writes only below `/var/lib/olympos-runner`) |
| `/etc/olympos-runner/runner.yaml` | [configuration](#5-runneryaml), `0640`, kept on upgrade; `enroll` writes `server` into it |
| `/etc/olympos-runner/ca.crt` | the Olympos CA, written by `enroll` |
| `/var/lib/olympos-runner/identity/identity.pem` | the runner's key and certificate, one file, `0600` |
| `/var/lib/olympos-runner/runs/` | per-run sockets, secrets and templates, while runs last |
| system user `olympos-runner` | runs the service; added to the `docker` group when that group exists |

Things to know about the command:

- **It enrolls as the runner's user and refuses root.** The identity is created with that user as owner. Use the
  command exactly as shown, with `sudo -u olympos-runner`.
- **The token goes on standard input** (`<<<`), never on the command line, so it is not in the argument list of
  the process (`ps` does not show it). The `<<<` here-string is part of the command you type, though, so the token
  **is in your shell's history**. That is acceptable because the token works once and expires in an hour; to keep
  it out of the history anyway, start the line with a space (bash with `HISTCONTROL=ignorespace`) or clear the
  entry afterwards.
- **`--ca` is the Olympos CA whole**, base64 of its PEM. The runner trusts only this CA for the gateway, which
  pins the first contact: a token goes only to a server this CA vouches for. The runner checks the gateway's
  certificate against this CA only, so the gateway must present a certificate that chains to it, which is the
  default (the internal CA issues it). A gateway with a certificate of its own from another CA is not supported
  for runners yet.
- **The docker group.** The runner drives Docker through `/var/run/docker.sock`, so its user must be in the
  `docker` group. The package adds it when the group exists; when Docker is installed afterwards it prints a
  warning, and you run `sudo usermod -aG docker olympos-runner && sudo systemctl restart olympos-runner`. That
  membership is root on the VM, which is why the VM is the runner's alone.

In *Settings › Restore runners* the runner turns **Online** within a few seconds, with its version, Docker version,
CPUs, memory and free disk: the free space of Docker's data root (`/var/lib/docker`), where the tests' data is. The
runner reports it every minute, and as soon as a test's server and data are removed (from v0.11.1). Up to
v0.11.0 a runner reported the free space of its root filesystem when that was less.

## 5. `runner.yaml`

`/etc/olympos-runner/runner.yaml`. Every key is optional except `server`, which `enroll` fills in. **An unknown
key is an error** (the runner does not start), so a typo cannot go unnoticed. Restart the service after a
change: `sudo systemctl restart olympos-runner`.

| Key | Type | Default | Description |
|---|---|---|---|
| `server` | `host:port` | — (set by `enroll`) | The gateway: the `agentGatewayURL` of the server. |
| `serverName` | string | the host of `server` | The name the gateway's certificate is checked against. |
| `caFile` | path | `/etc/olympos-runner/ca.crt` | The Olympos CA that signed the gateway's certificate; `enroll` writes it. |
| `dataDir` | path | `/var/lib/olympos-runner/runs` | Sockets, secrets and templates of the runs: small files, any filesystem. **Not** the volume of the data: that is in Docker's data root. The service may write only below `/var/lib/olympos-runner`. |
| `identityDir` | path | `/var/lib/olympos-runner/identity` | Holds `identity.pem`. |
| `dockerSocket` | path | `/var/run/docker.sock` | The Docker Engine API socket. |
| `limits.share` | number, above 0 and at most 1 | `0.75` | The part of the VM's memory and CPUs one server may ask for. A start asking for more is refused (`invalid_request`). Olympos asks for at most half of each. |
| `limits.rootfsBytes` | integer, above 0 | `2147483648` (2 GiB) | What a database container may write outside its volume (its writable layer: temporary files, anything the image writes to `/`). An XFS project quota on Docker's data root; a write past it fails with *No space left on device*. |
| `ingest.host` | string | — | Where a restored **native** ClickHouse reaches Olympos's ingest endpoint: a host name (not an IP address). Set it together with `ingest.port`. |
| `ingest.port` | integer, 1 to 65535 | — | The ingest endpoint's port (`9444` by default on the server). Not one of ClickHouse's own ports. |

On the server, `restoreRunners.offlineAlertAfter` sets how long a runner is offline before an alert
([Configuration](configuration.md#restorerunners)).

## 6. Check it

```bash
sudo -u olympos-runner olympos-runner status
```

```text
enrolled: yes
runner: 3f9c…
server: olympos.example.com:8443
certificate expires: 2027-01-08T10:12:44Z
last connection: 2026-12-09T10:15:02Z
```

It prints `enrolled: no` before an enrollment, and `re-enroll: certificate expired` (exit code 1) when the runner
was offline longer than its certificate lives (30 days) and could not renew it. The service then exits with code
78 (`EX_CONFIG`), for an expired or a damaged identity, and systemd stops restarting it
(`RestartPreventExitStatus=78`); enroll the runner again. Logs: `journalctl -u olympos-runner`
(JSON lines: `connected to olympos`, `restore server ready`, `restore server failed` with a `code`).

In Olympos, *Settings › Restore runners* shows the runner **Online**, when it was last seen and from where, its
version and Docker version, its CPUs, memory and free disk, and the tests it is running:

![Settings › Restore runners: lab-runner online, seen seconds ago, with its version, resources and free disk, and no test running; under it the approved images](images/restore-tests-06-runner.png)

| Symptom | Cause and fix |
|---|---|
| Stays **Pending** | The command did not run, the token expired (use **New install command**), or the VM cannot reach `server` on 8443. |
| `cannot reach Docker: permission denied` in the log | The runner's user is not in the `docker` group: `sudo usermod -aG docker olympos-runner && sudo systemctl restart olympos-runner`. |
| `docker_not_isolated` when a server starts | Docker runs without `userns-remap`. Set it in `/etc/docker/daemon.json`, restart Docker. Existing images and volumes move to a new data root directory, so do this before the runner has data. |
| `docker_no_quota` | The data root is not XFS with `pquota` ([set it up](#the-docker-data-root-on-xfs-with-pquota)); `findmnt` shows what is mounted. The same symptom appears when the quota self-test could not pull its PostgreSQL 16 image (the log says *the disk quota self-test did not finish*): allow the registry or pull the image on the VM. The runner tries again every 15 minutes; `sudo systemctl restart olympos-runner` tries at once. |
| `no_space` | Docker's data root has less free space than the run's disk limit plus 1 GiB, or the runner's `dataDir` less than 64 MiB. The log line says which. |
| `disk_full` | A restore server stopped with its volume at its disk quota (less than 1 % of the quota, or 64 MiB, left): the restored data does not fit in the disk the runner could give. Give Docker's data root a larger disk ([Results](restore.md#results)). The runner checks the volume with a short-lived container of the quota self-test's image that mounts it read-only. |
| `oom_killed` | The kernel killed a restore server for memory. A server gets half the VM's memory, at most 8 GiB and within the runner's memory cap. |
| `container_exited` | A restore server's container stopped for another reason. |
| `image_pull` | The VM cannot pull the image within 10 minutes: check the network rules for the registry. |
| `image_unsupported` | The image declares a volume (`VOLUME`) other than exactly the path where the runner mounts the test's disk (one under it counts too), so its data would go to a volume with no size limit. The log line names the volume. Approve an image that keeps its data at that path ([Images](#7-images)). |
| **Offline** | No traffic for 60 seconds. `restore_runner.offline` is sent when it lasts `restoreRunners.offlineAlertAfter`. |
| A warning that the runner's *identity was used elsewhere* (`restore_runner.duplicate_connection`) | A connection or renewal with the runner's identity was refused: a second connection from another host, a renewal while the runner was connected, or a superseded certificate (a copy renewed while the runner was offline and then connected, or the runner renewed before the copy did; or the VM was restored from a snapshot older than its last renewal). See [Security model](security-model.md#restore-runners-production-data-on-a-vm-with-docker). If you did not start a second copy, revoke the runner and add it again. |

The runner's certificate renews itself at two thirds of its life, with the next one taking over at once. Olympos
refuses a renewal while a connection of the runner is open, so the runner closes its connection, renews, stores
the new certificate and connects again: it is offline for a moment, which sends nothing. A copy of its identity
file therefore can renew only while the runner is not connected. The runner's certificate is then the previous
one, which may only renew: Olympos refuses its connections and logs them, without an alert. The alert,
`restore_runner.duplicate_connection`, follows once the copy connects: the runner's certificate is then
superseded, and its next connection or renewal is refused and alerted. If the runner's own renewal comes first
(at two thirds of its certificate's life), it silently supersedes the copy's certificate instead, and the copy's
next use is refused and alerted. Until then the runner stays out, and `restore_runner.offline` is sent after
`restoreRunners.offlineAlertAfter`. The runner does not renew in the first 40 seconds
after it starts: a connection of a runner that crashed counts until then. Do not restore the VM from a snapshot
older than its last renewal: its certificate is then superseded, refused and alerted, and the runner must be
added again.

## 7. Images

A restore test runs an image **by digest** (`<repository>@sha256:<64 hex digits>`), never by tag. Olympos knows
four by default, in [`deploy/runner-images.env`](../deploy/runner-images.env), one per version line:

| Engine | Lines |
|---|---|
| PostgreSQL | 16, 17 |
| ClickHouse | 24.8, 25.8 |

All four are the official images, pinned by the digest of their multi-arch index (amd64 and arm64). Each release
carries the list it was tested with.

For another version, or your own build (PostGIS, a locale, a private mirror), an admin approves an image in
*Settings › Restore runners › Images*: **Approve image** takes the engine, the line (for PostgreSQL the major
version, for ClickHouse the release line such as `25.8`), the image by digest and a label. A test of that line
may then use it. Approving an image lets the runner pull and run it with production data, so approve only
images you built or reviewed. Remove an approval with **Remove**.

A PostgreSQL backup's line is the newer of its server's major and its `pg_dump`'s (the manifest's `tool_version`):
a dump restores only into its `pg_dump`'s major or newer. A backup of PostgreSQL 15 that `pg_dump` 16 wrote tests
on line 16, so an image approved for 15 serves only backups that `pg_dump` 15 wrote
([Restore tests](restore.md#restore-tests)).

**Where an image keeps its data.** The runner mounts the test's disk, the volume with its size limit, at
`/var/lib/postgresql/data` for PostgreSQL (and sets `PGDATA` to it) and at `/var/lib/clickhouse` for ClickHouse.
An approved image must keep its data there and declare no volume (`VOLUME` in its Dockerfile) other than exactly
that path. Docker skips a declared volume only when a mount has that very path, and gives every other one, one
under the path too (`/var/lib/postgresql/data/pg_wal`), an anonymous volume with no size limit. Before it makes the
volume, the runner reads the volumes the image declares and refuses such an image with `image_unsupported`; after
it creates the database container, it checks that the container mounts no volume but the test's, and refuses the
start the same way if it does. Its log names the volume. Olympos's own images declare exactly that path. PostgreSQL 18's official image declares `/var/lib/postgresql` and is refused,
and so is an image built `FROM` it, which inherits the declaration: for PostgreSQL 18, build an image that does
not declare it.

The first pull of an image takes time; a pull that does not finish in 10 minutes fails the start with
`image_pull`. Pull the images on the VM beforehand to avoid it
(`docker pull <repository>@sha256:…`).

**Another registry.** An admin may approve an image by digest from **any** registry (`registry.example.com/pg16@sha256:…`)
in *Settings › Restore runners*, and the runner's Docker pulls it from there; allow that registry in the network
rules. The runner has no setting of its own for a registry. Docker's `registry-mirrors` in `daemon.json` applies to
Docker Hub images only. The quota self-test always uses Olympos's pinned PostgreSQL 16 image from Docker Hub, so
that one must be pullable or already on the VM.

## 8. Upgrade

Upgrade the runner to the version of your server:

```bash
sudo apt install ./olympos-runner_0.7.1-1_amd64.deb          # or dnf
```

**Upgrade while no restore test runs.** The package restarts the service, and a restart cuts the connection of the
restore in progress: that test fails with a connection error (such as *server closed the connection unexpectedly*),
although the backup is sound. The next test, or *Run test now*, passes.

The package keeps `runner.yaml` and the identity. The restore servers that exist keep running while the process
restarts; the new process adopts them, so that they are removed as usual, or, when Olympos's list says they are gone,
removes them (it removes **nothing** before that list arrives).

Upgrade the runners with the server. An older runner keeps working but says less: one built before `disk_full` and
`oom_killed` reports a test server that ran out of disk or memory as `container_exited`, so the test fails with
*the test server stopped: its container exited (container_exited)* instead of naming the disk or the memory it had. One older than v0.11.1 does not say its free disk when a
test's server is removed, so a test that starts right after another can get too little disk.

## 9. Revoke and wipe a runner

*Settings › Restore runners › Revoke* is irreversible. Olympos denies the runner's certificates, drops its stream
and stops accepting its token. Servers on the runner stop being served, so tests that run there fail
(*interrupted: the runner went away*). Tests whose data the runner had not confirmed removed become **cleanup
abandoned**, each with `restore_test.cleanup_abandoned`: Olympos can no longer remove that data, and *Revoke*
lists them first, by job and time, each linked to the test's result. Use it when the VM is lost, copied,
compromised or retired.

Revoking does not reach into the VM. To make sure no data stays on it, run this on the VM as an admin who may use
`sudo` (the runs' directories belong to `olympos-runner`, so every step runs as root):

```bash
# 1. Stop the service.
sudo systemctl disable --now olympos-runner
# 2. Remove what is left of the restore servers (with their disk checks) and their volumes.
sudo docker ps -aq --filter label=olympos.run | xargs -r sudo docker rm -f -v
sudo docker volume ls -q --filter label=olympos.run | xargs -r sudo docker volume rm
# 3. Remove the runs' directories (or the dataDir of runner.yaml): each test server's password and settings.
sudo find /var/lib/olympos-runner/runs -mindepth 1 -delete
# 4. Remove the host's core dumps and crash reports, which hold the memory of a process that crashed.
for d in /var/lib/systemd/coredump /var/crash; do if [ -d "$d" ]; then sudo find "$d" -mindepth 1 -delete; fi; done
```

Step 4 empties the two directories and keeps them; a directory that does not exist is skipped. The runner gives
its containers no core dumps ([Prerequisites](#2-prerequisites)), so they should hold nothing of a test; the step
is there in case something raised that limit. It also removes the core dumps of the VM's other processes.

Better: delete the VM and its disk. That is the only way to be sure of what was on the disk.

Then **Delete** removes the revoked runner from the list. Its name can be used again. To replace a runner whose
certificate expired, revoke and delete it and add it again: a new install command is only for runners that are
still pending. Wipe the VM (above) before you add a deleted runner again: the new runner removes what the old
one left, but Olympos no longer knows those runs, and nothing records that they are gone.

A revoke reaches every server instance within about one ping (15 seconds): the instance that holds the runner's
stream drops it at the runner's next message, and the revoked certificate can neither open a new stream nor be
renewed.

## 10. Uninstall

```bash
sudo systemctl disable --now olympos-runner
sudo apt remove olympos-runner          # or: sudo dnf remove olympos-runner
sudo rm -rf /var/lib/olympos-runner     # the identity and the runs' directories
```

`remove` keeps `/etc/olympos-runner/runner.yaml` if you changed it and the identity in `/var/lib/olympos-runner`;
delete them for a clean state. Revoke the runner in Olympos first (section 9), and delete the volumes if any are
left. Docker, its data root and the `userns-remap` setting stay as they were.
