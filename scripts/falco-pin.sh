#!/usr/bin/env bash
# The Falco image of runtime detection is pinned by digest in the agent chart
# (deploy/helm/olympos-agent/templates/_helpers.tpl: falcoRepository,
# falcoTag, falcoDigest). Upstream Falco images are signed: the release
# verifies that signature, then copies that exact index to
# ghcr.io/warewave-technology/falco and signs it there (release.yml).
#
#   scripts/falco-pin.sh print          # repository, tag and digest of the pin
#   scripts/falco-pin.sh check          # the upstream tag still points at the pinned digest
#   scripts/falco-pin.sh verify         # the pinned digest carries the Falco release signature
#   scripts/falco-pin.sh mirror <repo>  # copy the pinned index to <repo>:<tag>, digest unchanged
#
# check needs docker buildx and jq; verify needs cosign; mirror needs cosign,
# docker buildx, jq and a login to the target registry.
set -euo pipefail
cd "$(dirname "$0")/.."
src=deploy/helm/olympos-agent/templates/_helpers.tpl
pin() { sed -n "s/^{{- define \"olympos-runtime\.$1\" -}}\(.*\){{- end -}}$/\1/p" "$src"; }
repo=$(pin falcoRepository)
tag=$(pin falcoTag)
digest=$(pin falcoDigest)
[ -n "$repo" ] && [ -n "$tag" ] && [[ $digest == sha256:* ]] || { echo "cannot read the Falco pin from $src" >&2; exit 1; }
index() { docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' | jq -r .digest; }

case "${1:-}" in
  print)
    echo "$repo:$tag@$digest"
    ;;
  check)
    got=$(index "$repo:$tag")
    if [ "$got" != "$digest" ]; then
      echo "$repo:$tag is now $got, the chart pins $digest: the tag was moved upstream." >&2
      echo "Check the release before changing the pin in $src." >&2
      exit 1
    fi
    echo "Falco pin ok: $repo:$tag@$digest"
    ;;
  verify)
    # The identity of Falco's release workflow for this tag, exactly.
    tag_re=${tag//./\\.}
    cosign verify "$repo@$digest" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-identity-regexp "^https://github\\.com/falcosecurity/falco/\\.github/workflows/reusable_publish_docker\\.yaml@refs/tags/$tag_re\$" \
      >/dev/null
    echo "Falco signature ok: $repo@$digest"
    ;;
  mirror)
    dst=${2:?usage: falco-pin.sh mirror <repository>}
    cosign copy --force "$repo@$digest" "$dst:$tag"
    got=$(index "$dst:$tag")
    [ "$got" = "$digest" ] || { echo "$dst:$tag has digest $got, want $digest" >&2; exit 1; }
    echo "mirrored $repo@$digest to $dst:$tag"
    ;;
  *)
    sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
