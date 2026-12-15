# e2e lab

`./test/e2e/run.sh` creates (or reuses) a 2-node kind cluster **`olympos-lab`** on the local Docker
(OrbStack works), with its own kubeconfig at `test/e2e/.work/kubeconfig`. Your current kube context
is never used or changed.

It builds `olympos-server:e2e` / `olympos-agent:e2e` / `olympos-probe:e2e` / `olympos-synth-web:e2e` /
`olympos-fake-slack:e2e`, deploys:

| Namespace | Workload | Purpose |
|---|---|---|
| `olympos` | `olympos` (Helm chart, dev mode, local key vault on a PVC) | the server, UI at http://127.0.0.1:28080 |
| `olympos` | `olympos-postgresql`, `azurite`, `minio` | Olympos's database (the chart's bundled PostgreSQL), Blob and S3 fakes |
| `olympos` | `mailpit` ([manifests/reports.yaml](manifests/reports.yaml)): SMTP on 587 with STARTTLS required (a lab CA certificate) and a password, its API on 8025 | the mail server of Settings › Email: scheduled reports are emailed here, never out of the lab (`TestM13ScheduledReports`) |
| `olympos` | `fake-slack` ([cmd/fake-slack](cmd/fake-slack)): the Slack Web API calls Olympos makes, with the lab's bot token (`kv://lab/slack-bot-token`, written by `run.sh`) | the server's `slack.apiURL` ([server-values.yaml](server-values.yaml)): reports and notifications are posted here, never to Slack; `GET /posts` shows what it received |
| `olympos-system` | `olympos-agent`, `olympos-probe` (installed by the tests from the local chart) | the agent and the synthetic monitoring probe |
| `lab` | `orders-pg` (TLS, lab CA), `vault` and `openbao` (TLS, raft), `metrics-ch` | annotated targets |
| `lab` | `legacy-pg` (PostgreSQL 15, TLS, a fixture table `legacy.public.invoices`; [manifests/legacy-pg.yaml](manifests/legacy-pg.yaml)), only once `TestM14RestoreTests` has run: the test applies it, every reset deletes it | a PostgreSQL 15 that the lab server's `pg_dump` 16 dumps (it has 16 and 17 only): its restore test runs PostgreSQL 16 though an image is approved for 15, and a second test, with the job pinned to that image, fails as *not approved for PostgreSQL 16* |
| `lab` | `native-ch` (ClickHouse 24.8, embedded Keeper, the Olympos CA in `config.d`, a least-privilege `backup` user) | native ClickHouse backups through the server's ingest endpoint (`TestM10ClickHouseNative`, the docs tour) |
| `lab` | `restore-pg` (PostgreSQL 16, TLS), `restore-ch`, `restore-native-ch` (shares `native-ch`'s Keeper), `restore-vault` (TLS, raft, not configured in Olympos) | new, empty servers that `TestM8Restores`, `TestM10ClickHouseNative` and the docs tour restore backups into (emptied by every reset) |
| `lab` | `rebuild-a` (ClickHouse 24.8 with its own Keeper) and `rebuild-b` (on `rebuild-a`'s Keeper), `nomacro-ch` (its own Keeper, no `{shard}` macro), `macro-ch` (its own Keeper, a `{uuid}` macro) ([manifests/replicated-ch.yaml](manifests/replicated-ch.yaml)), only once `TestM15ReplicatedRestore` has run: the test applies them, every reset deletes them | a native backup of `native-ch`'s `Replicated` database restored as in the backup onto a system with its own Keeper, which `rebuild-b` then joins; `nomacro-ch` refuses it for its missing macro and, with a live `Replicated` database on `/clickhouse/databases`, for a path inside it; `macro-ch` for its `{uuid}` macro |
| `lab` | `synth-web` ([cmd/synth-web](cmd/synth-web), [manifests/synthetic.yaml](manifests/synthetic.yaml)), reachable from the probes only | the synthetic monitoring target: CoreDNS answers every `*.olympos-lab.test` name with it and `metadata.olympos-lab.test` with `169.254.169.254` (`lib.sh` `patch_coredns`); `/synth-web toggle ok\|500\|slow` switches it (reset to `ok` by every reset) |
| `olympos-b` | a second agent and probe release (`TestM9SyntheticMonitoring`) | Olympos cluster `lab-b`, so a scenario runs on two clusters and can go critical |
| OrbStack machine `$E2E_RUNNER_MACHINE` (not in kind) | `olympos-runner`, installed from its `.deb` and enrolled as [docs/install-runner.md](../../docs/install-runner.md) §3–§4 say ([runner.sh](runner.sh)), named `lab-runner`; it reaches the gateway through a port-forward the test starts (`E2E_GATEWAY_PORT`, 28443 by default), as `host.orb.internal` | restore tests of the M2 jobs and of `legacy-pg` (`TestM14RestoreTests`, skipped without `E2E_RUNNER_MACHINE`); `run.sh down` and every reset wipe and purge the runner (§9) |
| `olympos-runtime`, `rt-e2e` | Falco (the agent chart with `runtime.enabled=true`) and four small pods that trigger its rules (`TestM12RuntimeDetection`, which turns runtime detection on and off again) | runtime detection: the kernel is shared, so every Falco pod sees every event and only the emitting node's maps it |

and runs `go test -tags e2e ./test/e2e/...`. Some tests run a gateway **in-process** on the host and
point a second real agent at it through `host.docker.internal`, so they can ask the agent for arbitrary
target IDs (it must refuse anything it did not discover).

Dev sign-in: http://127.0.0.1:28080/auth/dev-login?oid=00000000-0000-0000-0000-00000000ad01&name=Lab%20Admin

Kyverno 1.20 is installed by default (CEL `ValidatingPolicy` only). `KYVERNO_CHART=3.9.2` installs 1.19,
where the legacy `ClusterPolicy` runs as well, so both agent code paths are exercised.

```bash
SKIP_BUILD=1 ./test/e2e/run.sh   # reuse images
# one milestone with the tests it builds on (M8 needs the enrolled agent, the M2 destination and M3's Vault job)
E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM2BackupsPostgresAndClickHouse|TestM3VaultMakerChecker|TestM8Restores)$' ./test/e2e/run.sh
# native ClickHouse backups and restores (M10 needs the enrolled lab cluster; it copies the Olympos CA to native-ch)
E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM10ClickHouseNative)$' ./test/e2e/run.sh
# synthetic monitoring (M9 needs the enrolled lab cluster and its probe)
E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM9SyntheticMonitoring)$' ./test/e2e/run.sh
# runtime detection (M12 needs the enrolled lab cluster; it pulls the pinned Falco image from Docker Hub)
E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM12RuntimeDetection)$' ./test/e2e/run.sh
# restore tests on an installed runner (M14 needs the enrolled lab cluster and M2's jobs; see "The restore runner" below)
E2E_RUNNER_MACHINE=olympos-runner-lab E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM2BackupsPostgresAndClickHouse|TestM14RestoreTests)$' ./test/e2e/run.sh
# Replicated databases, native restores in both forms and a restore test (M15 uses M10's MinIO destination and
# M14's runner; without E2E_RUNNER_MACHINE its restore test skips)
E2E_RUNNER_MACHINE=olympos-runner-lab E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM10ClickHouseNative|TestM14RestoreTests|TestM15ReplicatedRestore)$' ./test/e2e/run.sh
# scheduled reports (M13 needs the enrolled lab cluster; the rest of the suite gives the reports their data)
E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM13ScheduledReports)$' ./test/e2e/run.sh
E2E_CPUS=4 ./test/e2e/run.sh     # nodes limited to 4 CPUs, like a GitHub runner
./test/e2e/run.sh down           # delete the cluster
```

Go sizes some things by the CPU count it sees (pgxpool's default pool is max(4, CPUs)), so a workstation
with many cores can hide bugs that CI shows. `E2E_CPUS` pins the kind node containers to that many CPUs;
running without it resets them to all CPUs.

## The restore runner

`TestM14RestoreTests` needs a Linux machine for its restore runner, outside kind: an
[OrbStack](https://orbstack.dev) machine (Ubuntu 24.04 or later, amd64 or arm64), named in `E2E_RUNNER_MACHINE`.
Without it the test skips. Set the machine up once, as root in it (`orb -m olympos-runner-lab -u root`), the way
[docs/install-runner.md](../../docs/install-runner.md) §2 says:

- Docker Engine (`apt install docker.io`) with `"userns-remap": "default"` in `/etc/docker/daemon.json`, and the
  `overlay2` storage driver;
- Docker's data root `/var/lib/docker` on XFS mounted with `pquota`: in a lab, an XFS image file mounted with
  `-o loop,pquota` (§2, *Check the data root*), set up before Docker has data;
- the `acl` package, and `sudo`.

The test builds the runner's `.deb` for the machine's architecture (`OLYMPOS_PACKAGE_RUNNER=only
./scripts/package.sh`, which needs `nfpm` on the host), and [runner.sh](runner.sh) installs it with `apt`, writes
`server: host.orb.internal:<port>` and `serverName: olympos-gateway.olympos.svc` into `runner.yaml` and enrolls with
the token of the install command on standard input. Every command in the machine runs as root through `orb -u
root`, so the machine's user needs no `sudo`. The runner pulls the images of `deploy/runner-images.env` from
Docker Hub the first time.

`TestM15ReplicatedRestore` runs a **native** ClickHouse restore test on that runner. The lab server's `ingest.url` is
its in-cluster name, `olympos-ingest.olympos.svc:9444`, so the test gives the runner what
[docs/install-runner.md](../../docs/install-runner.md) calls `ingest.host` and `ingest.port`: it adds them to
`runner.yaml` (and restarts the runner), maps the name to `host.orb.internal` in the machine's `/etc/hosts`, and
forwards the Mac's port 9444 to the ingest Service while the test runs.

The test leaves the runner and its results in place for the restore tests tour; it stops only its port-forward, so
`lab-runner` shows as offline a minute later. `./test/e2e/run.sh down` and every reset with `E2E_RUNNER_MACHINE` set
run `runner.sh down <machine>`: §9's wipe, then the package is purged and `/etc/olympos-runner` and
`/var/lib/olympos-runner` removed. A run with a lab that kept its state (`KEEP_STATE=1`) revokes and deletes
the earlier `lab-runner` first.

## Browsable lab and screenshots

`./test/e2e/env.sh` builds the same lab plus a second cluster, `olympos-edge`, enrolls no agent and resets
Olympos to empty, for trying Olympos by hand: [docs/getting-started.md](../../docs/getting-started.md) walks
through it. `cd web && pnpm docs-tour` then replays that guide in Chrome and writes its screenshots to
`docs/images/` (needs a freshly reset lab).

`TestM13ScheduledReports` leaves its reports in the lab, archived and sent: `cd web && pnpm reports-tour` then
takes the screenshots of [docs/reports.md](../../docs/reports.md) from them. Mailpit's messages and fake-slack's
posts are read through the API server, without a port-forward:

```bash
export KUBECONFIG=$PWD/test/e2e/.work/kubeconfig
kubectl get --raw /api/v1/namespaces/olympos/services/mailpit:8025/proxy/api/v1/messages
kubectl get --raw /api/v1/namespaces/olympos/services/fake-slack:8080/proxy/posts
```

`TestM14RestoreTests` leaves `lab-runner` and the tests of `orders-pg`, `metrics-ch` and `legacy-pg` in the lab:
`cd web && pnpm restore-tests-tour` then takes the screenshots of the restore tests in
[docs/restore.md](../../docs/restore.md) and [docs/install-runner.md](../../docs/install-runner.md) §6:

```bash
E2E_RUNNER_MACHINE=olympos-runner-lab E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM2BackupsPostgresAndClickHouse|TestM14RestoreTests)$' ./test/e2e/run.sh
cd web && pnpm restore-tests-tour
```

The tour starts the gateway port-forward that the test stopped (`E2E_GATEWAY_PORT`, 28443 by default, with
`KUBECONFIG` or else the lab's), waits up to 90 seconds for `lab-runner` to come back online, and stops the forward
when it ends. It first checks through the API that the runner and the three jobs' tests are there, and says which
test to run when one is missing. It is also the restore tests UI's end-to-end check: a console error, an uncaught
exception or a 5xx response on any of its pages fails it (exit 1, with the list).

`RESTORE_TESTS_REPORT=1` adds a screenshot of the *Restore tests* section of the newest archived backups report,
which `TestM13ScheduledReports` makes (the tour then fails without one). It is off by default: M13's reports end on
the last day rolled up (yesterday, UTC) and list only the tests that finished before that, so they show M14's tests
only in a lab where M14 ran a day or more before M13. In a lab built in one day, every job in the section is *Not
tested yet*.
