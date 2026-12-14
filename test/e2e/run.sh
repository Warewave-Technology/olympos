#!/usr/bin/env bash
# Olympos e2e lab on kind (SPEC §19): agent + probe + server + Postgres +
# Vault + OpenBao + ClickHouse + Azurite + synth-web + Mailpit + fake-slack.
# Uses its OWN kubeconfig; never touches the caller's current kube context.
#
#   ./test/e2e/run.sh            # create/reuse lab, build images, deploy, test
#   SKIP_BUILD=1 ./test/e2e/run.sh
#   E2E_CPUS=4 ./test/e2e/run.sh # nodes limited to 4 CPUs, like a CI runner
#   ./test/e2e/run.sh down       # delete the lab cluster
#   E2E_RUNNER_MACHINE=olympos-runner-lab ./test/e2e/run.sh
#                                # with a restore runner (TestM14RestoreTests);
#                                # down and every reset wipe its runner
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
WORK=$ROOT/test/e2e/.work
CLUSTER=olympos-lab
export KUBECONFIG=$WORK/kubeconfig
mkdir -p "$WORK"

if [ "${1:-}" = down ]; then
  kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG"
  if [ -n "${E2E_RUNNER_MACHINE:-}" ]; then test/e2e/runner.sh down "$E2E_RUNNER_MACHINE"; fi
  exit 0
fi

source "$ROOT/test/e2e/lib.sh"
log() { printf '\033[1;33m==> %s\033[0m\n' "$*"; }

if ! kind get clusters | grep -qx "$CLUSTER"; then
  log "creating kind cluster $CLUSTER"
  kind create cluster --config test/e2e/kind.yaml --kubeconfig "$KUBECONFIG"
fi
kubectl wait --for=condition=Ready nodes --all --timeout=180s >/dev/null

# Go's runtime.NumCPU (and with it pgxpool's default pool size) follows the
# cpuset, so a workstation with many cores hides bugs that a 4-CPU runner
# shows. The setting sticks to the node containers: reset it when unset.
cpus=$(docker info --format '{{.NCPU}}')
want=${E2E_CPUS:-$cpus}
[ "$want" -le "$cpus" ] || want=$cpus
[ -z "${E2E_CPUS:-}" ] || log "limiting the kind nodes to $want CPUs"
for n in $(kind get nodes --name "$CLUSTER"); do
  docker update --cpuset-cpus "0-$((want - 1))" "$n" >/dev/null
done

if [ -z "${SKIP_BUILD:-}" ]; then
  log "building images"
  docker build -q -f deploy/docker/agent.Dockerfile -t olympos-agent:e2e . >/dev/null
  docker build -q -f deploy/docker/probe.Dockerfile -t olympos-probe:e2e . >/dev/null
  docker build -q -f deploy/docker/server.Dockerfile -t olympos-server:e2e --build-arg PG_VERSIONS="16 17" --build-arg GO_TAGS=dev . >/dev/null
  docker build -q -f test/e2e/cmd/synth-web/Dockerfile -t olympos-synth-web:e2e . >/dev/null
  docker build -q -f test/e2e/cmd/fake-slack/Dockerfile -t olympos-fake-slack:e2e . >/dev/null
fi
log "loading images into kind"
kind load docker-image olympos-agent:e2e olympos-probe:e2e olympos-server:e2e olympos-synth-web:e2e olympos-fake-slack:e2e --name "$CLUSTER" >/dev/null

# Lab CA for target TLS (Postgres verify-full against orders-pg.lab.svc).
if [ ! -f "$WORK/lab-ca.crt" ]; then
  log "generating lab CA"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=Olympos Lab CA" -keyout "$WORK/lab-ca.key" -out "$WORK/lab-ca.crt" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=orders-pg.lab.svc" \
    -keyout "$WORK/pg.key" -out "$WORK/pg.csr" 2>/dev/null
  printf 'subjectAltName=DNS:orders-pg.lab.svc,DNS:orders-pg.lab.svc.cluster.local\n' > "$WORK/pg.ext"
  openssl x509 -req -in "$WORK/pg.csr" -CA "$WORK/lab-ca.crt" -CAkey "$WORK/lab-ca.key" -CAcreateserial \
    -days 30 -extfile "$WORK/pg.ext" -out "$WORK/pg.crt" 2>/dev/null
fi
# restore-pg: the PostgreSQL that backups are restored into (docs/restore.md).
# legacy-pg: PostgreSQL 15, which this server's pg_dump 16 dumps (PG_VERSIONS
# above), so its restore test runs PostgreSQL 16; TestM14 applies it
# (manifests/legacy-pg.yaml).
for name in restore-pg legacy-pg; do
  if [ ! -f "$WORK/$name.crt" ]; then
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name.lab.svc" \
      -keyout "$WORK/$name.key" -out "$WORK/$name.csr" 2>/dev/null
    printf 'subjectAltName=DNS:%s.lab.svc,DNS:%s.lab.svc.cluster.local\n' "$name" "$name" > "$WORK/$name.ext"
    openssl x509 -req -in "$WORK/$name.csr" -CA "$WORK/lab-ca.crt" -CAkey "$WORK/lab-ca.key" -CAcreateserial \
      -days 30 -extfile "$WORK/$name.ext" -out "$WORK/$name.crt" 2>/dev/null
  fi
done
for name in openbao restore-vault; do
  if [ ! -f "$WORK/$name.crt" ]; then
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name.lab.svc" \
      -keyout "$WORK/$name.key" -out "$WORK/$name.csr" 2>/dev/null
    printf 'subjectAltName=DNS:%s.lab.svc,DNS:%s.lab.svc.cluster.local,IP:127.0.0.1\n' "$name" "$name" > "$WORK/$name.ext"
    openssl x509 -req -in "$WORK/$name.csr" -CA "$WORK/lab-ca.crt" -CAkey "$WORK/lab-ca.key" -CAcreateserial \
      -days 30 -extfile "$WORK/$name.ext" -out "$WORK/$name.crt" 2>/dev/null
  fi
done
# mailpit: the lab's mail server (STARTTLS) for scheduled reports.
if [ ! -f "$WORK/mailpit.crt" ]; then
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=mailpit.olympos.svc" \
    -keyout "$WORK/mailpit.key" -out "$WORK/mailpit.csr" 2>/dev/null
  printf 'subjectAltName=DNS:mailpit.olympos.svc,DNS:mailpit.olympos.svc.cluster.local\n' > "$WORK/mailpit.ext"
  openssl x509 -req -in "$WORK/mailpit.csr" -CA "$WORK/lab-ca.crt" -CAkey "$WORK/lab-ca.key" -CAcreateserial \
    -days 30 -extfile "$WORK/mailpit.ext" -out "$WORK/mailpit.crt" 2>/dev/null
fi
if [ ! -f "$WORK/vault.crt" ]; then
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=vault.lab.svc" \
    -keyout "$WORK/vault.key" -out "$WORK/vault.csr" 2>/dev/null
  printf 'subjectAltName=DNS:vault.lab.svc,DNS:vault.lab.svc.cluster.local,IP:127.0.0.1\n' > "$WORK/vault.ext"
  openssl x509 -req -in "$WORK/vault.csr" -CA "$WORK/lab-ca.crt" -CAkey "$WORK/lab-ca.key" -CAcreateserial \
    -days 30 -extfile "$WORK/vault.ext" -out "$WORK/vault.crt" 2>/dev/null
fi

log "deploying lab dependencies and targets"
kubectl apply -f test/e2e/manifests/olympos-deps.yaml >/dev/null
kubectl create namespace lab --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n lab create secret tls pg-tls --cert "$WORK/pg.crt" --key "$WORK/pg.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n lab create secret tls openbao-tls --cert "$WORK/openbao.crt" --key "$WORK/openbao.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n lab create secret tls restore-pg-tls --cert "$WORK/restore-pg.crt" --key "$WORK/restore-pg.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n lab create secret tls legacy-pg-tls --cert "$WORK/legacy-pg.crt" --key "$WORK/legacy-pg.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n lab create secret tls restore-vault-tls --cert "$WORK/restore-vault.crt" --key "$WORK/restore-vault.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n lab create secret tls vault-tls --cert "$WORK/vault.crt" --key "$WORK/vault.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n olympos create configmap target-ca --from-file=ca.crt="$WORK/lab-ca.crt" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n olympos create secret tls mailpit-tls --cert "$WORK/mailpit.crt" --key "$WORK/mailpit.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -f test/e2e/manifests/targets.yaml >/dev/null
# Scheduled reports: Mailpit and the fake Slack API.
kubectl apply -f test/e2e/manifests/reports.yaml >/dev/null
# Synthetic monitoring: synth-web answers every *.olympos-lab.test name.
kubectl apply -f test/e2e/manifests/synthetic.yaml >/dev/null
patch_coredns

# Every e2e run starts from an empty Olympos (it also removes clusters added
# by hand in the browsable lab; run env.sh afterwards to get a clean one).
if [ -z "${KEEP_STATE:-}" ]; then reset_olympos; fi

# Kyverno 1.20 (chart 3.10) runs only policies.kyverno.io CEL policies.
# KYVERNO_CHART=3.9.2 (1.19) also runs the legacy kyverno.io ClusterPolicy.
KYVERNO_CHART=${KYVERNO_CHART:-3.10.0}
if ! helm -n kyverno list -o json 2>/dev/null | grep -q "kyverno-$KYVERNO_CHART"; then
  log "installing kyverno chart $KYVERNO_CHART"
  helm -n kyverno uninstall kyverno --wait >/dev/null 2>&1 || true
  helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null 2>&1 || true
  helm repo update kyverno >/dev/null
  helm upgrade --install kyverno kyverno/kyverno --version "$KYVERNO_CHART" -n kyverno --create-namespace --wait --timeout 5m \
    --set admissionController.replicas=1 --set backgroundController.replicas=1 \
    --set cleanupController.enabled=false --set reportsController.replicas=1 >/dev/null
fi
# The admission webhook can lag the Deployment's readiness for a while.
for i in $(seq 1 24); do
  kubectl apply -f test/e2e/manifests/kyverno-vpol.yaml >/dev/null 2>&1 && break
  [ "$i" = 24 ] && kubectl apply -f test/e2e/manifests/kyverno-vpol.yaml >/dev/null
  sleep 5
done
case "$KYVERNO_CHART" in
  3.10.*|3.1[1-9].*) kubectl delete -f test/e2e/manifests/kyverno-policy.yaml --ignore-not-found >/dev/null 2>&1 || true ;;
  *) kubectl apply -f test/e2e/manifests/kyverno-policy.yaml >/dev/null ;;
esac

log "deploying olympos-server (dev mode, local key vault)"
helm upgrade --install olympos deploy/helm/olympos-server --namespace olympos \
  -f test/e2e/server-values.yaml --wait --timeout 5m >/dev/null
# Same image tag on every build: restart so freshly loaded images are used.
kubectl -n olympos rollout restart deploy/olympos >/dev/null
kubectl -n olympos rollout status deploy/olympos --timeout=180s >/dev/null
# The bot token of slack.botTokenRef (server-values.yaml), which fake-slack checks.
lab_kv_secret slack-bot-token xoxb-CANARY-lab-slack-token
if kubectl -n olympos-system get deploy olympos-agent >/dev/null 2>&1; then
  # Pick up chart changes (RBAC) and the freshly loaded images. A release
  # from before the probe has no probe.image values to reuse.
  helm upgrade olympos-agent deploy/helm/olympos-agent -n olympos-system --reuse-values \
    --set probe.image.repository=olympos-probe --set probe.image.tag=e2e --set probe.image.pullPolicy=Never \
    --wait --timeout 3m >/dev/null
  for d in olympos-agent olympos-probe; do
    kubectl -n olympos-system get "deploy/$d" >/dev/null 2>&1 || continue
    kubectl -n olympos-system rollout restart "deploy/$d" >/dev/null
    kubectl -n olympos-system rollout status "deploy/$d" --timeout=180s >/dev/null
  done
fi

kubectl -n lab rollout status statefulset/orders-pg --timeout=180s >/dev/null
kubectl -n lab rollout status deploy/vault --timeout=180s >/dev/null
kubectl -n lab rollout status deploy/openbao --timeout=180s >/dev/null
kubectl -n lab rollout status deploy/metrics-ch --timeout=240s >/dev/null
for d in native-ch restore-pg restore-ch restore-native-ch restore-vault; do kubectl -n lab rollout status "deploy/$d" --timeout=240s >/dev/null; done
kubectl -n olympos rollout status deploy/azurite --timeout=180s >/dev/null
kubectl -n lab rollout status deploy/synth-web --timeout=120s >/dev/null
# Same image tag on every build: restart so the freshly loaded fake-slack is used.
kubectl -n olympos rollout restart deploy/fake-slack >/dev/null
for d in mailpit fake-slack; do kubectl -n olympos rollout status "deploy/$d" --timeout=180s >/dev/null; done

# Vault and OpenBao run on raft storage with TLS (snapshots need raft):
# init + unseal once per pod; keys in $WORK/<name>-init.json.
kubectl -n lab rollout status deploy/openbao --timeout=180s >/dev/null
init_vault vault vault
init_vault openbao bao
init_vault restore-vault vault

if [ -n "${SETUP_ONLY:-}" ]; then
  log "lab ready (SETUP_ONLY: tests skipped)"
  exit 0
fi

log "running e2e tests"
# The whole suite takes about 25 minutes on a workstation; the restore tests
# on a runner (TestM14RestoreTests) add up to 15 minutes.
timeout=40m
[ -z "${E2E_RUNNER_MACHINE:-}" ] || timeout=60m
OLYMPOS_E2E_KUBECONFIG=$KUBECONFIG OLYMPOS_E2E_URL=http://127.0.0.1:28080 \
  go test -tags e2e -count=1 -timeout "$timeout" -v ${E2E_RUN:+-run "$E2E_RUN"} ./test/e2e/... 2>&1 | tee "$WORK/e2e.log"
