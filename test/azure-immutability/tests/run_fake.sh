#!/usr/bin/env bash
# Drives immutability.yml through run, observe and cleanup against the fake az (tests/fake_az/az). It never
# talks to Azure: the fake must come first on PATH, the real az is refused, and every az call gets an empty
# temporary AZURE_CONFIG_DIR as the owner's, so even a real az would have no login.
#   tests/run_fake.sh          both scenarios
#   tests/run_fake.sh --keep   keep the work directory (state, az log, results)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
export PATH="$here/fake_az:$PATH"
resolved="$(command -v az || true)"
if [ "$resolved" != "$here/fake_az/az" ] || ! grep -q 'FAKE_AZ_MARKER' "$resolved"; then
  echo "refusing to run: az resolves to '${resolved}', not the fake az ($here/fake_az/az)" >&2
  exit 2
fi

work="$(mktemp -d)"
[ "${1:-}" = --keep ] && echo "work directory: $work" || trap 'rm -rf "$work"' EXIT
export ANSIBLE_CONFIG="$root/ansible.cfg"

python3 -I "$here/test_filters.py" >/dev/null 2>&1 || { python3 -I "$here/test_filters.py"; exit 1; }
echo "ok   filters"

scenario() { # name, extra ansible args...
  local name=$1; shift
  local dir="$work/$name"
  mkdir -p "$dir/owner" "$dir/results"
  export FAKE_AZ_STATE="$dir/az-state.json" FAKE_AZ_LOG="$dir/az.log" FAKE_AZ_OWNER_DIR="$dir/owner" AZURE_CONFIG_DIR="$dir/owner"
  export FAKE_AZ_SKEW=0
  play() { # skew in seconds, then ansible args
    local skew=$1; shift
    FAKE_AZ_SKEW=$skew ansible-playbook "$root/immutability.yml" -e subscription_id=00000000-0000-0000-0000-0000000000a1 \
      -e "results_dir=$dir/results" -e rbac_wait_retries=2 -e "clock_skew=$skew" "$@" >>"$dir/ansible.log" 2>&1
  }
  lifecycle() { FAKE_AZ_SKEW=$1 az fake lifecycle-run; }
  check() { python3 -I "$here/check_fake.py" "$name" "$dir" "$1"; }

  play 0 "$@" || { tail -40 "$dir/ansible.log"; echo "FAIL $name: run"; exit 1; }
  check run
  if play 600 -e phase=cleanup; then echo "FAIL $name: cleanup while locked was not refused"; exit 1; fi
  grep -q "no one can delete" "$dir/ansible.log" || { tail -20 "$dir/ansible.log"; echo "FAIL $name: cleanup refusal message"; exit 1; }
  echo "ok   $name: cleanup refused while locked"
  if grep -q -- "-e lifecycle_checks=false" <<<"$*"; then
    play $((2 * 86400)) -e phase=cleanup || { tail -40 "$dir/ansible.log"; echo "FAIL $name: cleanup"; exit 1; }
  else
    for day in 1 2 3; do
      lifecycle $((day * 86400 + 7200))
      play $((day * 86400 + 7300)) -e phase=observe || { tail -40 "$dir/ansible.log"; echo "FAIL $name: observe day $day"; exit 1; }
    done
  fi
  check done
  echo "ok   $name: no secret in the results or the output"
}

# A run that stops half way through setup (here at the lifecycle rule): its state still lists what it made,
# no lock has been written into a blob yet, and cleanup deletes it at once.
broken() {
  local dir="$work/broken"
  mkdir -p "$dir/owner" "$dir/results"
  export FAKE_AZ_STATE="$dir/az-state.json" FAKE_AZ_LOG="$dir/az.log" FAKE_AZ_OWNER_DIR="$dir/owner" AZURE_CONFIG_DIR="$dir/owner"
  local args=(-e subscription_id=00000000-0000-0000-0000-0000000000a1 -e "results_dir=$dir/results" -e rbac_wait_retries=2)
  if FAKE_AZ_FAIL="management-policy create" ansible-playbook "$root/immutability.yml" "${args[@]}" >>"$dir/ansible.log" 2>&1; then
    echo "FAIL broken: the run did not stop"; exit 1
  fi
  ls "$dir"/results/*/state.json >/dev/null || { echo "FAIL broken: no state after the failed run"; exit 1; }
  ansible-playbook "$root/immutability.yml" "${args[@]}" -e phase=cleanup >>"$dir/ansible.log" 2>&1 \
    || { tail -30 "$dir/ansible.log"; echo "FAIL broken: cleanup"; exit 1; }
  python3 -I "$here/check_fake.py" broken "$dir" done
}

# A cleanup whose group delete fails half way (here the Bicep lock stays, so its container cannot go): the
# group is back to Succeeded without the checks account, and a second cleanup finishes the job.
stuck() {
  local dir="$work/stuck"
  mkdir -p "$dir/owner" "$dir/results"
  export FAKE_AZ_STATE="$dir/az-state.json" FAKE_AZ_LOG="$dir/az.log" FAKE_AZ_OWNER_DIR="$dir/owner" AZURE_CONFIG_DIR="$dir/owner"
  local args=(-e subscription_id=00000000-0000-0000-0000-0000000000a1 -e "results_dir=$dir/results" -e rbac_wait_retries=2
              -e lifecycle_checks=false -e clock_skew=$((2 * 86400)))
  ansible-playbook "$root/immutability.yml" "${args[@]:0:8}" >>"$dir/ansible.log" 2>&1 || { tail -30 "$dir/ansible.log"; echo "FAIL stuck: run"; exit 1; }
  export FAKE_AZ_SKEW=$((2 * 86400))
  FAKE_AZ_FAIL="lock delete" ansible-playbook "$root/immutability.yml" "${args[@]}" -e phase=cleanup >>"$dir/ansible.log" 2>&1
  grep -q "delete failed, the group is back to Succeeded (containers not deleted: .*olympos-backups)" "$dir/ansible.log" \
    || { tail -30 "$dir/ansible.log"; echo "FAIL stuck: the failed group delete was not reported"; exit 1; }
  echo "ok   stuck: a failed group delete is reported"
  ansible-playbook "$root/immutability.yml" "${args[@]}" -e phase=cleanup >>"$dir/ansible.log" 2>&1 \
    || { tail -30 "$dir/ansible.log"; echo "FAIL stuck: second cleanup"; exit 1; }
  python3 -I "$here/check_fake.py" stuck "$dir" done
  unset FAKE_AZ_SKEW
}

scenario full
scenario quick -e lifecycle_checks=false -e bicep_check=false
broken
stuck
echo "PASS"
