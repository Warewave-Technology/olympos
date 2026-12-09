#!/bin/sh
# olympos-runner package post-install: user, directories, config ownership.
set -e
if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /usr/lib/sysusers.d/olympos-runner.conf
elif ! getent passwd olympos-runner >/dev/null; then
  useradd --system --home-dir /var/lib/olympos-runner --shell /usr/sbin/nologin --user-group olympos-runner
fi
if command -v systemd-tmpfiles >/dev/null 2>&1; then
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/olympos-runner.conf
fi
chown olympos-runner:olympos-runner /etc/olympos-runner /etc/olympos-runner/runner.yaml
chmod 0750 /etc/olympos-runner
chmod 0640 /etc/olympos-runner/runner.yaml
# The runner drives Docker through its socket. That access is root on this VM.
if getent group docker >/dev/null; then
  usermod -aG docker olympos-runner || true
else
  echo "WARNING: there is no docker group yet. Install Docker, then:"
  echo "  usermod -aG docker olympos-runner && systemctl restart olympos-runner"
fi
cat <<'MSG'
olympos-runner installed. Before you enroll it, check that Docker runs with
userns-remap and that Docker's data root is on an XFS filesystem mounted
with pquota (the run volumes live there): the runner refuses to start a
server otherwise
(https://github.com/Warewave-Technology/olympos/blob/main/docs/install-runner.md).
Then run the install command shown in Olympos. It enrolls as the runner's
user (it refuses root): sudo -u olympos-runner olympos-runner enroll ...
and then:
  sudo systemctl enable --now olympos-runner
MSG
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  if systemctl is-active --quiet olympos-runner; then
    systemctl restart olympos-runner
  fi
fi
