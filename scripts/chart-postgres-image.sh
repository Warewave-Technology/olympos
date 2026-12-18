#!/usr/bin/env bash
# The chart's bundled PostgreSQL image (postgresql.image in
# deploy/helm/olympos-server/values.yaml), as the chart names it, or with
# --mirror as the CI image mirror holds it (scripts/mirror-images.sh copies
# a digest to the tag pin-<first 12 hex>). ci.yml › go-memory runs it, so
# that the database's memory is measured on the chart's own image, not on
# go-test's alpine one (docs/security-review-v0.9.md finding 33).
#
#   scripts/chart-postgres-image.sh            # docker.io/library/postgres:<tag>@sha256:<digest>
#   scripts/chart-postgres-image.sh --mirror   # $MIRROR/library/postgres:pin-<first 12 hex>
set -euo pipefail
cd "$(dirname "$0")/.."
MIRROR=${MIRROR:-ghcr.io/warewave-technology/mirror}
img=$(awk '/^[^[:space:]#]/ { pg = ($1 == "postgresql:") } pg && $1 == "image:" { print $2; exit }' \
  deploy/helm/olympos-server/values.yaml)
if ! [[ $img =~ ^docker\.io/library/postgres:[^@]+@sha256:[0-9a-f]{64}$ ]]; then
  echo "postgresql.image is not docker.io/library/postgres:<tag>@sha256:<digest>: '$img'" >&2
  exit 1
fi
case ${1:-} in
  "") echo "$img" ;;
  --mirror) d=${img#*@sha256:}; echo "${MIRROR%/}/library/postgres:pin-${d:0:12}" ;;
  *) echo "usage: $0 [--mirror]" >&2; exit 2 ;;
esac
