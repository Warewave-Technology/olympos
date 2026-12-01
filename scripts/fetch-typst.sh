#!/usr/bin/env bash
# Downloads the pinned Typst (deploy/tools.env) for <os>/<arch> into <dir>,
# verified against the SHA-256 pinned there. Used by fetch-tools.sh (the
# packages), the server image and the PDF tests (internal/reports).
#   scripts/fetch-typst.sh linux|darwin amd64|arm64 <dir>
set -euo pipefail
os=${1:?usage: fetch-typst.sh linux|darwin amd64|arm64 dir}
arch=${2:?usage: fetch-typst.sh linux|darwin amd64|arm64 dir}
out=${3:?usage: fetch-typst.sh linux|darwin amd64|arm64 dir}
. "$(dirname "$0")/../deploy/tools.env"
case "$os/$arch" in
linux/amd64) t=x86_64-unknown-linux-musl ;;
linux/arm64) t=aarch64-unknown-linux-musl ;;
darwin/amd64) t=x86_64-apple-darwin ;;
darwin/arm64) t=aarch64-apple-darwin ;;
*) echo "fetch-typst.sh: no Typst build pinned for $os/$arch" >&2; exit 2 ;;
esac
v=TYPST_SHA256_$(echo "${os}_$arch" | tr '[:lower:]' '[:upper:]')
sum=${!v}
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
f=typst-$t.tar.xz
# Retries: GitHub release assets fail now and then with odd HTTP codes (618).
curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 --retry-max-time 120 -o "$tmp/$f" "https://github.com/typst/typst/releases/download/v${TYPST_VERSION}/$f"
if command -v sha256sum >/dev/null; then
  echo "$sum  $tmp/$f" | sha256sum -c - >/dev/null
else
  echo "$sum  $tmp/$f" | shasum -a 256 -c - >/dev/null
fi
tar -xJf "$tmp/$f" -C "$tmp" "typst-$t/typst"
install -m 0755 "$tmp/typst-$t/typst" "$out/typst"
echo "typst $TYPST_VERSION for $os/$arch in $out"
