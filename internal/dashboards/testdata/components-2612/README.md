# Recorded Prometheus answers: the components (December 2026)

The goldens of the component dashboards, recorded on the same kind cluster as `../kps-96` (kube-prometheus-stack
96.8.2, Prometheus v3.17.0, Kubernetes v1.37.0), with each component installed next to it. `meta.json` names each
golden: a dashboard and its variables; PostgreSQL has two, one per source.

| Golden | Component | Version | Setup |
|---|---|---|---|
| `postgresql` | postgres_exporter | v0.21.1 (prometheus-community chart 8.4.0, its ServiceMonitor) on PostgreSQL 17.7 | `setup/postgres.yaml`, `setup/pgexp-values.yaml`; a pgbench CronJob; no pg_stat_statements, so the slow-query panels have no data |
| `postgresql-cnpg` | CloudNativePG | operator 1.31.0 (chart 0.30.0), a 2-instance cluster with `enablePodMonitor` | `setup/cnpg-cluster.yaml` |
| `vault` | HashiCorp Vault | 2.2.2 in dev mode (in-memory storage, so no Raft metrics), telemetry with `disable_hostname`, `/v1/sys/metrics?format=prometheus` with a ServiceMonitor | `setup/vault.yaml`; a CronJob writing and reading KV and creating tokens |
| `clickhouse` | ClickHouse | 25.8, its built-in `<prometheus>` endpoint on 9363 | `setup/clickhouse.yaml`; a CronJob inserting, selecting and failing a query |
| `nats` | prometheus-nats-exporter | 0.20.3 (nats chart 2.15.3, a 3-server JetStream cluster, `promExporter` with its PodMonitor) | `setup/nats-values.yaml`, `setup/nats-load.yaml`: a publisher whose pull consumer falls behind |
| `kyverno` | Kyverno | v1.20.0 (chart 3.10.0, the three controllers' ServiceMonitors), a `ValidatingPolicy` in Audit | `setup/kyverno-values.yaml`, `setup/kyverno-policy.yaml` |
| `falco` | Falco | 0.45.2 (chart 9.2.2, modern eBPF, `metrics.enabled` and its ServiceMonitor) | `setup/falco-load.yaml`: a CronJob that reads `/etc/shadow` |
| `olympos` | the Olympos server's own `/metrics` | this tree | **shaped by hand** in `golden_test.go` (`shapedOlympos`): no Olympos server was scraped in kind |

The passwords and tokens in `setup/` are throwaway values of the deleted kind cluster.

Record again as `../kps-96/README.md` says, with the components installed, and:

```bash
METRICS_RECORD=http://127.0.0.1:19090 METRICS_RECORD_DIR=components-2612 \
  go test ./internal/dashboards -run 'TestGolden|TestWebFixtures' -update
```

## Changed after recording

Before v0.11.0-rc.2, the war room's *Not ready* and *Restarts 1 h* stopped falling back to `vector(0)`, which
showed 0 on a cluster without kube-state-metrics; they now end in `or on () (0 * count(<metric>))`. Their answer
files were renamed to the new queries' keys, not recorded again: both recorded answers had a value of their own (2
and 24), so the fallback, the only part that changed, was not used and the new query answers the same. *Failed
probe runs · 1 h* changed the same way; the Olympos dashboard is shaped by hand.
