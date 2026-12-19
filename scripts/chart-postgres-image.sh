#!/usr/bin/env bash
# The chart's bundled PostgreSQL image (postgresql.image in
# deploy/helm/olympos-server/values.yaml), as the chart names it, or with
# --mirror as the CI image mirror holds it (scripts/mirror-images.sh copies
# a digest to the tag pin-<first 12 hex>). ci.yml › go-memory runs it, so
# that the database's memory is measured on the chart's own image, not on
# go-test's alpine one (docs/security-review-v0.9.md finding 33).
#
#   scripts/chart-postgres-image.sh            # docker.io/library/postgres:<tag>@sha256:<digest>
#   scripts/chart-postgres-image.sh --mirror   # $MIRROR/library/postgres:pin-<first 12 hex>@sha256:<digest>
#
# The mirror's name carries the digest, so that docker pulls exactly the
# chart's image and not whatever the tag names (docs/security-review-v0.9.md
# finding 38). Only postgresql.image is read: an image: key nested deeper
# under postgresql (an exporter's, say) is not. VALUES names another values
# file (internal/queues › TestChartPostgresImage).
set -euo pipefail
cd "$(dirname "$0")/.."
MIRROR=${MIRROR:-ghcr.io/warewave-technology/mirror}
VALUES=${VALUES:-deploy/helm/olympos-server/values.yaml}
# In postgresql:, its keys are the lines at the indent of the first one.
img=$(awk '
  /^[[:space:]]*(#|$)/ { next }
  /^[^[:space:]]/ { pg = ($1 == "postgresql:"); child = ""; next }
  pg {
    match($0, /^[[:space:]]*/); ind = RLENGTH
    if (child == "") child = ind
    if (ind == child && $1 == "image:") { print $2; exit }
  }' "$VALUES")
if ! [[ $img =~ ^docker\.io/library/postgres:[^@]+@sha256:[0-9a-f]{64}$ ]]; then
  echo "postgresql.image is not docker.io/library/postgres:<tag>@sha256:<digest>: '$img'" >&2
  exit 1
fi
case ${1:-} in
  "") echo "$img" ;;
  --mirror) d=${img#*@sha256:}; echo "${MIRROR%/}/library/postgres:pin-${d:0:12}@sha256:$d" ;;
  *) echo "usage: $0 [--mirror]" >&2; exit 2 ;;
esac
