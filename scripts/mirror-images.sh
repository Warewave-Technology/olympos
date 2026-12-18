#!/usr/bin/env bash
# The Docker Hub images that CI pulls are mirrored to our own registry,
# ghcr.io/warewave-technology/mirror/<Docker Hub path> (library/ for an
# official image), so that Docker Hub's outages and rate limits do not fail
# CI (docs/development.md › The CI image mirror). The list is
# deploy/mirror/images.txt, plus the Docker Hub bases of
# deploy/docker/*.Dockerfile (by tag), the digests of
# internal/restorerunner/runner_images.env and the ClickHouse capture test,
# and the chart's bundled PostgreSQL (by digest, scripts/chart-postgres-image.sh).
#
#   scripts/mirror-images.sh list     # every entry: upstream -> mirror
#   scripts/mirror-images.sh mirror   # copy what the mirror lacks or what moved upstream
#   scripts/mirror-images.sh check    # every entry is in the mirror (a digest: that digest)
#
# A tag follows upstream: mirror copies it again when its upstream digest
# moved. A digest is copied once, to the tag pin-<first 12 hex>. MIRROR
# overrides the mirror root. mirror and check need docker buildx and jq;
# mirror needs cosign and a login to the mirror's registry.
set -euo pipefail
cd "$(dirname "$0")/.."
MIRROR=${MIRROR:-ghcr.io/warewave-technology/mirror}
MIRROR=${MIRROR%/}

# The references, one per line, as written in their sources.
refs() {
  sed -e 's/#.*//' -e 's/[[:space:]]//g' deploy/mirror/images.txt
  # FROM [--platform=…] <image> [AS <stage>]: not a stage, scratch or an ARG.
  awk 'toupper($1) == "FROM" {
         img = ""
         for (i = 2; i <= NF; i++) if ($i !~ /^--/) { img = $i; break }
         if (img != "" && img != "scratch" && img !~ /\$/ && !(img in stage)) print img
         if (toupper($(NF-1)) == "AS") stage[$NF] = 1
       }' deploy/docker/*.Dockerfile
  sed -n 's/^RUNNER_IMAGE_[A-Z0-9_]*=//p' internal/restorerunner/runner_images.env
  { grep -oE '"[a-z0-9._/-]+@sha256:[0-9a-f]{64}"' internal/backup/engines/clickhouse/backupmeta_capture_test.go || true; } | tr -d '"'
  scripts/chart-postgres-image.sh
}

# entries prints "<kind> <upstream> <mirror> <digest>" per Docker Hub image,
# sorted and unique: kind floating (digest "-") or pinned. References to
# other registries (gcr.io's distroless bases) are left out.
entries() {
  local ref name tag digest first repo
  refs | while read -r ref; do
    [ -n "$ref" ] || continue
    tag="" digest=""
    case $ref in *@*) digest=${ref#*@} ref=${ref%%@*} ;; esac
    name=${ref##*/}
    case $name in *:*) tag=${name#*:} ref=${ref%:*} ;; esac
    first=${ref%%/*}
    if [ "$first" != "$ref" ] && [[ $first == *.* || $first == *:* || $first == localhost ]]; then
      case $first in
        docker.io | index.docker.io) ref=${ref#*/} ;;
        *) continue ;;
      esac
    fi
    [[ $ref == */* ]] || ref=library/$ref
    repo=$ref
    if [ -n "$digest" ]; then
      [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "not a digest: $repo@$digest" >&2; exit 1; }
      echo "pinned docker.io/$repo@$digest $MIRROR/$repo:pin-${digest:7:12} $digest"
    else
      echo "floating docker.io/$repo:${tag:-latest} $MIRROR/$repo:${tag:-latest} -"
    fi
  done | sort -u
}

index() { docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' </dev/null | jq -r .digest; }

# retry runs a command up to 3 times, 15 s and then 45 s apart: Docker Hub is
# what fails.
retry() {
  local n=1 wait=15
  until "$@"; do
    [ "$n" -lt 3 ] || return 1
    echo "  try $n of 3 failed: $*; again in ${wait}s" >&2
    sleep "$wait"
    n=$((n + 1)) wait=$((wait * 3))
  done
}

list=$(entries)
[ -n "$list" ] || { echo "no images to mirror" >&2; exit 1; }

case "${1:-}" in
  list)
    while read -r _ up dst _; do echo "$up -> $dst"; done <<<"$list"
    ;;
  mirror)
    copied=0 current=0 failed=""
    while read -r kind up dst want <&3; do
      src=${up%@*}
      if [ "$kind" = floating ]; then
        src=${up%:*}
        if ! want=$(retry index "$up") || [[ ! $want =~ ^sha256:[0-9a-f]{64}$ ]]; then
          echo "FAILED $up: cannot read its digest" >&2
          failed+="  $up (upstream digest)"$'\n'
          continue
        fi
      fi
      have=$(index "$dst" 2>/dev/null || true)
      if [ "$have" = "$want" ]; then
        echo "current $dst ($want)"
        current=$((current + 1))
        continue
      fi
      echo "copy $src@$want -> $dst (mirror had ${have:-nothing})"
      if retry cosign copy --force "$src@$want" "$dst" </dev/null; then
        got=$(index "$dst" || true)
        if [ "$got" = "$want" ]; then
          copied=$((copied + 1))
          continue
        fi
        echo "FAILED $dst has digest ${got:-none}, want $want" >&2
      else
        echo "FAILED copy $src@$want -> $dst" >&2
      fi
      failed+="  $up -> $dst"$'\n'
    done 3<<<"$list"
    echo
    echo "mirror $MIRROR: $copied copied, $current current, $(printf '%s' "$failed" | grep -c . || true) failed"
    if [ -n "$failed" ]; then
      printf 'failed:\n%s' "$failed" >&2
      exit 1
    fi
    ;;
  check)
    bad=0
    while read -r kind up dst want <&3; do
      have=$(index "$dst" 2>/dev/null || true)
      if [ "$kind" = pinned ] && [ "$have" != "$want" ]; then
        echo "MISSING $dst: digest ${have:-none}, want $want ($up)" >&2
        bad=$((bad + 1))
      elif [ -z "$have" ]; then
        echo "MISSING $dst ($up)" >&2
        bad=$((bad + 1))
      else
        echo "ok $dst ($have)"
      fi
    done 3<<<"$list"
    [ "$bad" -eq 0 ] || { echo "$bad of $(wc -l <<<"$list" | tr -d ' ') images missing from $MIRROR" >&2; exit 1; }
    echo "mirror $MIRROR: all $(wc -l <<<"$list" | tr -d ' ') images present"
    ;;
  *)
    sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
