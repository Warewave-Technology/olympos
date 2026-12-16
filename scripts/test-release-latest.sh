#!/usr/bin/env bash
# Tests scripts/release-latest.sh: which release GitHub marks Latest.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/release-latest.sh"
fail=0
expect() { # expect <want> <tag> <tags, space separated>
  local got rc=0
  got=$(tr ' ' '\n' <<<"$3" | "$script" "$2" 2>&1) || rc=$?
  if [ "$got" != "$1" ] || [ $rc -ne 0 ]; then
    echo "FAIL: $2 with tags [$3]: want \"$1\", got \"$got\" (exit $rc)" >&2
    fail=1
  fi
}
expect --latest       v0.8.1 "v0.7.2 v0.8.0 v0.8.1-rc.1"
expect --latest       v0.8.1 "v0.7.2 v0.7.3 v0.8.0 v0.8.1"
expect --latest=false v0.7.3 "v0.7.2 v0.8.0 v0.8.1 v0.8.1-rc.1 v0.7.3-rc.1"
expect --latest       v0.7.3 "v0.7.2 v0.7.3-rc.1"
expect --latest       v0.10.0 "v0.9.4 v0.10.0"                 # versions, not text
expect --latest=false v0.9.5 "v0.9.4 v0.10.0"
expect --latest       v1.0.0 "v1.0.0-rc.2 v0.10.3"             # an RC is never the highest final
expect --latest       v0.8.1 ""                                # no tags yet: the tag itself
expect ""             v0.8.1-rc.1 "v0.8.0 v0.9.0"              # an RC gets no flag
# git ls-remote output, as release.yml pipes it
expect --latest=false v0.7.3 "abc123$(printf '\t')refs/tags/v0.8.1 def456$(printf '\t')refs/tags/v0.7.3"
expect --latest       v0.8.1 "abc123$(printf '\t')refs/tags/v0.8.1 def456$(printf '\t')refs/tags/v0.7.3"
# an RC reads its whole input too: in release.yml a writer cut off early fails
# the pipefail step with SIGPIPE
if ! (set -o pipefail; seq 200000 | sed "s/^/v0.1./" | "$script" v0.8.1-rc.1 >/dev/null); then
  echo "FAIL: v0.8.1-rc.1 leaves its input unread (SIGPIPE)" >&2; fail=1
fi
# a tag that is not a release tag is refused
if echo | "$script" latest >/dev/null 2>&1; then echo "FAIL: 'latest' accepted" >&2; fail=1; fi
[ $fail = 0 ] && echo "release-latest ok"
exit $fail
