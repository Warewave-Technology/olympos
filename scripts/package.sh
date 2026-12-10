#!/usr/bin/env bash
# Builds the release artifacts of olympos-server for linux/<arch> (F16):
# static binary, tarball, .deb and .rpm in dist/. Signing and SBOMs are done
# by the release workflow (cosign, syft).
#   scripts/package.sh 0.1.0 amd64
# OLYMPOS_PACKAGE_RUNNER=1 also builds the restore runner's; =only builds the
# runner's alone (no web UI, no tools), as the e2e lab does (test/e2e/runner.sh).
set -euo pipefail
version=${1:?version}; arch=${2:?arch}
cd "$(dirname "$0")/.."
mkdir -p "dist/linux_$arch"
NFPM=${NFPM:-nfpm}
base=${version%%-*}
pre=""
[ "$base" = "$version" ] || pre=${version#*-}
if [ "${OLYMPOS_PACKAGE_RUNNER:-}" != only ]; then
# The web UI is embedded in the binary (web/embed.go): build it first. A
# package without it serves a blank page (CHANGELOG 0.4.1). This replaces
# the committed placeholder web/dist/index.html; do not commit the result.
# OLYMPOS_VERSION is the version the login page footer shows (the server's, with its v).
(cd web && pnpm install --frozen-lockfile && OLYMPOS_VERSION="v$version" pnpm build)
assets=$(grep -o '"/assets/[^"]*"' web/dist/index.html | tr -d '"' | sort -u)
[ -n "$assets" ] || { echo "web/dist/index.html loads no assets: the web UI was not built"; exit 1; }
for a in $assets; do
  [ -f "web/dist$a" ] || { echo "web/dist/index.html loads $a, which the build did not write"; exit 1; }
done
# GO_TAGS=dev only for CI smoke packages (local key vault); releases use none.
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -tags "${GO_TAGS:-}" \
  -ldflags "-s -w -X github.com/Warewave-Technology/olympos/internal/version.Version=v$version" \
  -o "dist/linux_$arch/olympos-server" ./cmd/olympos-server
for a in $assets; do
  grep -q -a -F "${a##*/}" "dist/linux_$arch/olympos-server" ||
    { echo "the binary does not embed ${a##*/}"; exit 1; }
done
{ [ -x "dist/tools/linux_$arch/trivy" ] && [ -x "dist/tools/linux_$arch/clickhouse" ] && [ -x "dist/tools/linux_$arch/typst" ]; } || scripts/fetch-tools.sh "$arch"
# nfpm expands variables in arch and version only, not in contents paths.
cfg=$(mktemp)
sed "s/\${ARCH}/$arch/g" deploy/systemd/nfpm.yaml > "$cfg"
for p in deb rpm; do
  VERSION=$base PRERELEASE=$pre ARCH=$arch $NFPM pkg -f "$cfg" -p "$p" -t dist/
done
rm -f "$cfg"
name=olympos-server_${version}_linux_${arch}
stage=$(mktemp -d)
mkdir -p "$stage/$name/tools" "$stage/$name/systemd"
cp "dist/linux_$arch/olympos-server" "$stage/$name/"
cp "dist/tools/linux_$arch/"* "$stage/$name/tools/"
cp deploy/systemd/olympos-server.service deploy/systemd/config.yaml deploy/systemd/sysusers.conf deploy/systemd/tmpfiles.conf "$stage/$name/systemd/"
cp LICENSE docs/install-systemd.md docs/restore-olympos.md "$stage/$name/"
mkdir -p "$stage/$name/fonts" && cp internal/reports/fonts/OFL-*.txt "$stage/$name/fonts/"
tar -C "$stage" -czf "dist/$name.tar.gz" "$name"
rm -rf "$stage"
fi
# The restore runner (opt-in: the release workflow expects one .deb per arch,
# see RELEASE-WORKFLOW-RUNNER.patch). Static, because its relay runs inside
# the database images.
case "${OLYMPOS_PACKAGE_RUNNER:-}" in 1|only)
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X github.com/Warewave-Technology/olympos/internal/runner.Version=v$version" \
    -o "dist/linux_$arch/olympos-runner" ./cmd/olympos-runner
  cfg=$(mktemp)
  sed "s/\${ARCH}/$arch/g" deploy/runner/nfpm.yaml > "$cfg"
  for p in deb rpm; do
    VERSION=$base PRERELEASE=$pre ARCH=$arch $NFPM pkg -f "$cfg" -p "$p" -t dist/
  done
  rm -f "$cfg"
  name=olympos-runner_${version}_linux_${arch}
  stage=$(mktemp -d)
  mkdir -p "$stage/$name/systemd"
  cp "dist/linux_$arch/olympos-runner" "$stage/$name/"
  cp deploy/runner/olympos-runner.service deploy/runner/runner.yaml deploy/runner/sysusers.conf deploy/runner/tmpfiles.conf "$stage/$name/systemd/"
  cp LICENSE docs/install-runner.md "$stage/$name/"
  tar -C "$stage" -czf "dist/$name.tar.gz" "$name"
  rm -rf "$stage"
  ;;
esac
ls -l dist/*"$version"* 2>/dev/null || ls -l dist
