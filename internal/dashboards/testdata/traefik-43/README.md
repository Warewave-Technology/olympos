# Recorded Prometheus answers: Traefik and the war room (December 2026)

The goldens of the Traefik dashboard and the war room, read as `../kps-96/README.md` says, from a kind cluster of the
same shape. `../traefik-43-podmonitor` holds the Traefik dashboard once more, from a second Prometheus in the same
cluster.

| Part | Version |
|---|---|
| kind | v0.33.0, one node (`../kps-96/setup/kind.yaml`), Kubernetes v1.37.0 |
| kube-prometheus-stack | chart 96.8.2, Prometheus v3.17.0, the values of `../kps-96/setup` and `setup/kube-prometheus-stack-extra.yaml` |
| Traefik | chart 43.3.1 (v3.8.2), `setup/traefik-values.yaml`: its metrics Service and ServiceMonitor on, everything else as the chart has it |
| Second Prometheus | `setup/podmonitor.yaml`: reads the same Traefik through a PodMonitor |
| NATS, CloudNativePG | for the war room, as in `../components-2612` |
| Workloads | `setup/workloads.yaml`: a crash-looping pod; an API behind an Ingress with TLS, with 404s; a service that answers after 5 to 400 ms and has one path that answers 500; an Ingress to a Service without endpoints; a client that calls them all, one request as gRPC |

## What it showed

- **Two names for the service.** Traefik puts the service in the label `service`. A ServiceMonitor gives the scrape a
  `service` of its own, so Traefik's becomes `exported_service`; a PodMonitor does not. The two recordings hold one each,
  and the dashboard reads both.
- **503 without endpoints is no service's.** Traefik answers it itself and counts it only in
  `traefik_entrypoint_requests_total`. *Errors at the entry points* and the war room read that metric.
- **A renewed certificate leaves its old series.** `api-tls` was renewed (from 60 days to 90) during the recording; the
  answers hold both serials, the dashboard shows 90.
- For gRPC, `code` is the gRPC status, not an HTTP one.
- A 5xx series exists only after the first 5xx, so the war room's query falls back to 0 where Traefik answers at all.

## Recording again

The certificate is made at setup, so no key is in the repository.

```bash
# In internal/dashboards/testdata, with a KUBECONFIG of its own:
kind create cluster --name metrics-goldens --config kps-96/setup/kind.yaml --kubeconfig "$KUBECONFIG"
helm install kube-prometheus-stack prometheus-community/kube-prometheus-stack --version 96.8.2 \
  -n monitoring --create-namespace -f kps-96/setup/kube-prometheus-stack-values.yaml \
  -f traefik-43/setup/kube-prometheus-stack-extra.yaml --wait
kubectl create namespace payments
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 60 -subj /CN=api.payments.test \
  -addext subjectAltName=DNS:api.payments.test -keyout /tmp/tls.key -out /tmp/tls.crt
kubectl -n payments create secret tls api-tls --cert /tmp/tls.crt --key /tmp/tls.key
helm install traefik traefik/traefik --version 43.3.1 -n traefik --create-namespace \
  -f traefik-43/setup/traefik-values.yaml --wait
kubectl apply -f traefik-43/setup/workloads.yaml -f traefik-43/setup/podmonitor.yaml
helm install nats nats/nats --version 2.15.3 -n messaging --create-namespace \
  -f components-2612/setup/nats-values.yaml --wait
kubectl apply -f components-2612/setup/nats-load.yaml
helm install cnpg cnpg/cloudnative-pg --version 0.30.0 -n cnpg-system --create-namespace --wait
kubectl apply -f components-2612/setup/cnpg-cluster.yaml
# renew the certificate: the two openssl and secret lines again, with -days 90 and
#   kubectl -n payments create secret tls api-tls --cert … --key … --dry-run=client -o yaml | kubectl apply -f -
# wait about 30 minutes, then, in the repository's root:
kubectl -n monitoring port-forward pod/prometheus-kube-prometheus-stack-prometheus-0 19090:9090 &
kubectl -n monitoring port-forward pod/prometheus-podmonitor-0 19091:9090 &
rm internal/dashboards/testdata/traefik-43*/answers/*.json
METRICS_RECORD=http://127.0.0.1:19090 METRICS_RECORD_DIR=traefik-43 go test ./internal/dashboards -run TestGolden -update
METRICS_RECORD=http://127.0.0.1:19091 METRICS_RECORD_DIR=traefik-43-podmonitor go test ./internal/dashboards -run TestGolden -update
rm internal/dashboards/testdata/traefik-43*/alerts.json  # the web mocks show those of kps-96 and components-2612
go test ./internal/dashboards -run TestWebFixtures -update
```
