#!/usr/bin/env bash
# The restore runners' default images (deploy/runner-images.env) are pinned
# by digest, one per supported line, and the server embeds the same file
# (internal/restorerunner/runner_images.env).
set -euo pipefail
cd "$(dirname "$0")/.."
src=deploy/runner-images.env
copy=internal/restorerunner/runner_images.env
fail=0
seen=" "
while IFS= read -r line || [ -n "$line" ]; do
  case $line in '' | '#'*) continue ;; esac
  if ! [[ $line =~ ^RUNNER_IMAGE_(POSTGRESQL_[0-9]+|CLICKHOUSE_[0-9]+_[0-9]+)=[a-z0-9./_-]+@sha256:[0-9a-f]{64}$ ]]; then
    echo "$src: not RUNNER_IMAGE_<ENGINE>_<LINE>=<repo>@sha256:<64 hex>: $line" >&2; fail=1; continue
  fi
  key=${line%%=*}
  case $seen in *" $key "*) echo "$src: $key set twice" >&2; fail=1 ;; esac
  seen="$seen$key "
done < "$src"
for key in RUNNER_IMAGE_POSTGRESQL_16 RUNNER_IMAGE_POSTGRESQL_17 RUNNER_IMAGE_CLICKHOUSE_24_8 RUNNER_IMAGE_CLICKHOUSE_25_8; do
  case $seen in *" $key "*) ;; *) echo "$src: $key missing" >&2; fail=1 ;; esac
done
if ! cmp -s "$src" "$copy"; then
  echo "$copy differs from $src: cp $src $copy" >&2; fail=1
fi
exit $fail
