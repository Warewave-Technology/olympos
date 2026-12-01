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
| `lab` | `native-ch` (ClickHouse 24.8, embedded Keeper, the Olympos CA in `config.d`, a least-privilege `backup` user) | native ClickHouse backups through the server's ingest endpoint (`TestM10ClickHouseNative`, the docs tour) |
| `lab` | `restore-pg` (PostgreSQL 16, TLS), `restore-ch`, `restore-native-ch` (shares `native-ch`'s Keeper), `restore-vault` (TLS, raft, not configured in Olympos) | new, empty servers that `TestM8Restores`, `TestM10ClickHouseNative` and the docs tour restore backups into (emptied by every reset) |
| `lab` | `synth-web` ([cmd/synth-web](cmd/synth-web), [manifests/synthetic.yaml](manifests/synthetic.yaml)), reachable from the probes only | the synthetic monitoring target: CoreDNS answers every `*.olympos-lab.test` name with it and `metadata.olympos-lab.test` with `169.254.169.254` (`lib.sh` `patch_coredns`); `/synth-web toggle ok\|500\|slow` switches it (reset to `ok` by every reset) |
| `olympos-b` | a second agent and probe release (`TestM9SyntheticMonitoring`) | Olympos cluster `lab-b`, so a scenario runs on two clusters and can go critical |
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
# scheduled reports (M13 needs the enrolled lab cluster; the rest of the suite gives the reports their data)
E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM13ScheduledReports)$' ./test/e2e/run.sh
E2E_CPUS=4 ./test/e2e/run.sh     # nodes limited to 4 CPUs, like a GitHub runner
./test/e2e/run.sh down           # delete the cluster
```

Go sizes some things by the CPU count it sees (pgxpool's default pool is max(4, CPUs)), so a workstation
with many cores can hide bugs that CI shows. `E2E_CPUS` pins the kind node containers to that many CPUs;
running without it resets them to all CPUs.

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
