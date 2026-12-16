#!/usr/bin/env bash
# The flag `gh release create` gets for GitHub's Latest release (release.yml).
#
#   release-latest.sh <tag>   the repository's tags on stdin, one per line
#
# Prints --latest when <tag> is a final release (vX.Y.Z, no -rc.N) and no final
# tag on stdin has a higher version, --latest=false for any other final tag:
# a patch release of an older line, tagged on its maintenance branch after a
# newer line's release (v0.7.3 after v0.8.1), is not the latest. Prints
# nothing for a release candidate, which --prerelease keeps from being Latest.
# Without a flag GitHub marks the newest release by date (docs/development.md
# › Releases).
set -euo pipefail
tag=${1:?usage: release-latest.sh <tag> < tags}
# Read every tag first: a writer cut off early (git ls-remote in a pipefail
# pipeline) would fail the step with SIGPIPE.
tags=$(cat)
final='^v[0-9]+\.[0-9]+\.[0-9]+$'
if ! [[ $tag =~ $final ]]; then
  [[ $tag == v*-* ]] || { echo "release-latest.sh: $tag is not a release tag" >&2; exit 2; }
  exit 0
fi
highest=$(printf '%s\n%s\n' "$tags" "$tag" | sed 's|^.*refs/tags/||' | grep -E "$final" | sort -V | tail -1)
if [ "$highest" = "$tag" ]; then echo --latest; else echo --latest=false; fi
