# Recorded Prometheus answers: kube-prometheus-stack 96

The goldens of the built-in Kubernetes dashboards (`../../golden_test.go`) read these answers through the real path
(the guard, the reader, the agent's Prometheus handler and HTTP/2 server, the decoder), so every query of every
panel is checked against what a real Prometheus answered.

## What was recorded

| Part | Version |
|---|---|
| kind | v0.33.0, one node (`setup/kind.yaml`), Kubernetes v1.37.0 |
| kube-prometheus-stack | chart 96.8.2 (operator v0.96.0), Prometheus v3.17.0, values in `setup/kube-prometheus-stack-values.yaml` (no Grafana, no Alertmanager, 6 h retention, 30 s scrape) |
| ingress-nginx | chart 4.15.1 (controller 1.15.1). It had a dashboard until v0.11.2; `../traefik-43` took its place, and its pods and metrics are still in these answers |
| Workloads | `setup/workloads.yaml`: a crash-looping pod (`payments/refund-worker`), CPU-throttled pods (`search/indexer`), a pod killed for memory (`search/cache-filler`), an API behind an Ingress, an Ingress to a Service without endpoints (503s), a client that calls both and resolves names (CoreDNS), and a StatefulSet with a PVC |

The recording was made about 30 minutes after the workloads started; `meta.json` holds its time, the cluster ID used
in the goldens and each dashboard's variables. `alerts.json` is `/api/v1/alerts` at that time.

## Shaped by hand

kind's local-path volumes are hostPath volumes, for which kubelet reports no `kubelet_volume_stats_*`. The Volumes
dashboard (`meta.json` › `shaped`) is therefore answered by `shapedVolumes` in the test: three claims with
kubelet's metric names and labels (`namespace`, `persistentvolumeclaim`) and the values of the mockup. The Cluster
dashboard's *Volumes filling up* panel shows *No data* in its golden for the same reason, as it would on such a
cluster.

## Recording again

```bash
kind create cluster --name metrics-goldens --config setup/kind.yaml --kubeconfig "$KUBECONFIG"
helm install kube-prometheus-stack prometheus-community/kube-prometheus-stack --version 96.8.2 \
  -n monitoring --create-namespace -f setup/kube-prometheus-stack-values.yaml --wait
helm install ingress-nginx ingress-nginx/ingress-nginx --version 4.15.1 -n ingress-nginx --create-namespace \
  --set controller.metrics.enabled=true --set controller.metrics.serviceMonitor.enabled=true \
  --set controller.service.type=NodePort --set controller.admissionWebhooks.enabled=false --wait
kubectl apply -f setup/workloads.yaml
# wait about 30 minutes, set the refund-worker pod's name in meta.json, then:
kubectl -n monitoring port-forward svc/kube-prometheus-stack-prometheus 19090:9090 &
rm answers/*.json
METRICS_RECORD=http://127.0.0.1:19090 METRICS_RECORD_DIR=kps-96 \
  go test ./internal/dashboards -run 'TestGolden|TestWebFixtures' -update
```

`-update` without `METRICS_RECORD` rewrites the goldens from the recorded answers.

The next recording can leave ingress-nginx out: no dashboard reads it. Then take the Ingresses and the `traffic` pod's
address out of `setup/workloads.yaml` too.

## Changed after recording

Before v0.11.0-rc.2, two stats stopped falling back to `vector(0)`, which showed 0 on a cluster without their
metric: *OOM kills · 24 h* (Cluster) and *Targets down* (Prometheus) now end in `or on () (0 * count(<metric>))`.
Their answer files were renamed to the new queries' keys, not recorded again: both recorded answers had a value
of their own (8 and 4), so the fallback, the only part that changed, was not used and the new query answers the
same. `METRICS_RECORD_MISSING=1` with `METRICS_RECORD` records them for real on the next recording.
