#!/usr/bin/env bash
# The restore runner of the e2e lab (TestM14RestoreTests): olympos-runner
# installed from its .deb in an OrbStack machine, as docs/install-runner.md
# says. The machine needs what §2 lists (Docker with userns-remap, its data
# root on XFS with pquota); test/e2e/README.md says how the lab's is set up.
#
#   test/e2e/runner.sh up <machine> <port>   # install, enroll and start
#   test/e2e/runner.sh down <machine>        # §9's wipe, then purge
#
# up reads the install token on standard input (never on a command line) and
# the --ca value of the install command from RUNNER_CA. The runner reaches the
# lab's gateway through a port-forward on the Mac's <port>: from the machine
# that is host.orb.internal:<port>, and the gateway's certificate is checked
# against its in-cluster name. An earlier install is wiped first.
set -euo pipefail
cd "$(dirname "$0")/../.."

# Every command in the machine runs as root (orb -u root): the lab's user has
# no sudo, and root's sudo -u is how §4 enrolls as the runner's user.
in_machine() { orb -m "$machine" -u root "$@"; }

down() {
  # §9's commands as written (sudo as root changes nothing), each guarded so
  # that a machine without a runner is wiped too. Then §10: the package, its
  # configuration and the identity go.
  in_machine bash -s <<'EOF'
set -euo pipefail
if dpkg -s olympos-runner >/dev/null 2>&1; then
  # 1. Stop the service.
  sudo systemctl disable --now olympos-runner
fi
# 2. Remove what is left of the restore servers (with their disk checks) and their volumes.
sudo docker ps -aq --filter label=olympos.run | xargs -r sudo docker rm -f -v
sudo docker volume ls -q --filter label=olympos.run | xargs -r sudo docker volume rm
# 3. Remove the runs' directories: each test server's password and settings.
if [ -d /var/lib/olympos-runner/runs ]; then
  sudo find /var/lib/olympos-runner/runs -mindepth 1 -delete
fi
DEBIAN_FRONTEND=noninteractive apt-get purge -y -q olympos-runner >/dev/null 2>&1 || true
rm -rf /var/lib/olympos-runner /etc/olympos-runner
EOF
}

up() {
  local port=$1 token arch deb home
  [ -n "${RUNNER_CA:-}" ] || { echo "runner.sh up: RUNNER_CA (the --ca value of the install command) is not set" >&2; exit 2; }
  IFS= read -r token || true
  [ -n "$token" ] || { echo "runner.sh up: no install token on standard input" >&2; exit 2; }

  arch=$(in_machine dpkg --print-architecture)
  OLYMPOS_PACKAGE_RUNNER=only ./scripts/package.sh 0.0.0-e2e "$arch" >/dev/null
  deb=dist/olympos-runner_0.0.0~e2e-1_${arch}.deb
  [ -f "$deb" ] || { echo "runner.sh up: scripts/package.sh did not write $deb" >&2; exit 1; }

  down
  # orb push copies into the home of the machine's default user.
  home=$(orb -m "$machine" sh -c 'printf %s "$HOME"')
  orb push -m "$machine" "$deb" olympos-runner-e2e.deb >/dev/null
  in_machine env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$home/olympos-runner-e2e.deb" >/dev/null
  in_machine rm -f "$home/olympos-runner-e2e.deb"

  # The gateway through the port-forward, its certificate checked against
  # the in-cluster name (§5: server, serverName).
  in_machine sed -i -e "s|^server:.*|server: \"host.orb.internal:$port\"|" \
    -e 's|^# *serverName:.*|serverName: olympos-gateway.olympos.svc|' /etc/olympos-runner/runner.yaml
  in_machine grep -qx "server: \"host.orb.internal:$port\"" /etc/olympos-runner/runner.yaml
  in_machine grep -qx 'serverName: olympos-gateway.olympos.svc' /etc/olympos-runner/runner.yaml

  # §4: enroll as the runner's user, the token on standard input.
  printf '%s\n' "$token" | in_machine sudo -u olympos-runner olympos-runner enroll \
    --server "host.orb.internal:$port" --ca "$RUNNER_CA"
  in_machine systemctl enable --now olympos-runner
}

cmd=${1:-}
machine=${2:-}
case "$cmd" in
  up)
    [ -n "$machine" ] && [ -n "${3:-}" ] || { echo "usage: $0 up <machine> <port>" >&2; exit 2; }
    up "$3" ;;
  down)
    [ -n "$machine" ] || { echo "usage: $0 down <machine>" >&2; exit 2; }
    down ;;
  *)
    echo "usage: $0 up <machine> <port> | down <machine>" >&2; exit 2 ;;
esac
