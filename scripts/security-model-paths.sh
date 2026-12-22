#!/usr/bin/env bash
# The files that make a change a security-model change, and the release rule
# for them (docs/development.md › Releases, #60): a final release whose
# commits since the previous final touch one of these ships an RC of the
# same version first, and every such commit is in its latest RC.
#
#   security-model-paths.sh --check <tag>   the rule, for the tag just pushed
#   security-model-paths.sh --files         file names on stdin; prints the
#                                           ones on the list, fails if none
# An entry is a directory (everything under it) or a single file (only it).
# Runs in the current directory's repository.
set -euo pipefail
paths=(
  docs/security-model.md
  proto
  internal/secrets
  internal/probe
  internal/agent
  internal/ingest
  internal/backup/engines/clickhouse/native_manifest.go
  internal/backup/engines/clickhouse/backupmeta.go
  internal/backup/engines/clickhouse/allowlist.go
  internal/backup/engines/clickhouse/sqllex.go
  internal/backup/engines/clickhouse/replicated.go
  internal/backup/engines/clickhouse/native.go
  internal/backup/engines/clickhouse/native_restore.go
  internal/backup/engines/clickhouse/native_verify.go
  internal/backup/engines/clickhouse/native_served.go
  internal/backup/engines/clickhouse/restore_shared.go
  internal/backup/engines/clickhouse/keeper.go
  internal/backup/native.go
  internal/backup/native_chain.go
  internal/backup/native_restore.go
  internal/backup/restore_guide.go
  internal/restore/api.go
  internal/restore/native_execute.go
  internal/app/ingest.go
  internal/blob/fs.go
  internal/authz
  internal/localauth
  internal/approvals/rules.go
  internal/server/auth.go
  internal/server/auth_local.go
  internal/server/access.go
  deploy/helm/olympos-server/templates/config.yaml
  deploy/helm/olympos-agent/templates/clusterrole.yaml
  deploy/helm/olympos-agent/templates/bench.yaml
  deploy/helm/olympos-agent/templates/runtime.yaml
  deploy/helm/olympos-agent/templates/_runtime-config.tpl
  internal/reports/collect.go
  internal/reports/metrics.go
  internal/reports/snapshot.go
  internal/reports/summary.go
  internal/reports/render.go
  internal/reports/cloud.go
  internal/reports/cloud_summary.go
  internal/reports/cloud_render.go
  internal/reports/pdf.go
  internal/reports/templates
  internal/reports/archive.go
  internal/reports/archive_api.go
  internal/store/migrations/00039_report_archive.sql
  internal/reports/scope.go
  internal/reports/definitions.go
  internal/reports/definitions_api.go
  internal/reports/scheduler.go
  internal/store/migrations/00040_report_admin.sql
  internal/reports/deliver.go
  internal/reports/delivery_api.go
  internal/reports/email.go
  internal/reports/slack.go
  internal/email
  internal/notify/handler.go
  internal/notify/slack.go
  internal/store/migrations/00041_report_delivery.sql
  internal/store/migrations/00042_report_slack_channels.sql
  internal/notify/dispatcher.go
  internal/restorerunner
  internal/runner
  internal/runnerwire
  cmd/olympos-runner
  internal/gateway/runner.go
  internal/gateway/runner_tunnel.go
  internal/queues
  internal/store/migrations/00048_queue_discovery.sql
  internal/store/migrations/00049_queue_samples.sql
  internal/store/migrations/00050_queue_alerts.sql
  internal/gateway/session.go
  internal/gateway/gateway.go
  deploy/runner
  deploy/bicep/keyvault.bicep
  internal/clouds
  deploy/bicep/clouds-reader.bicep
  internal/store/migrations/00054_clouds.sql
  internal/store/migrations/00055_clouds_posture.sql
  internal/store/migrations/00056_clouds_cost.sql
  internal/store/migrations/00057_reports_cloud.sql
  internal/store/migrations/00058_clouds_cost_resume.sql
  internal/store/migrations/00059_clouds_tenant_name.sql
  internal/promread
  internal/displays
  internal/dashboards/interpolate.go
  internal/server/display_auth.go
  internal/store/migrations/00063_displays.sql
  internal/explore
  internal/dashboards/api.go
  internal/dashboards/panels.go
  internal/firing
  internal/server/server.go
  internal/app/modules_metrics.go
  internal/store/migrations/00060_metrics_instances.sql
  internal/store/migrations/00061_metrics_dashboard_data.sql
  internal/store/migrations/00062_explore_history.sql
  internal/store/migrations/00064_metrics_pinned_choice.sql
  internal/store/migrations/00065_prometheus_dropped.sql
  internal/store/migrations/00066_prometheus_several.sql
)

case "${1:-}" in
--files)
  found=1
  while read -r f; do
    for p in "${paths[@]}"; do
      if [ "$f" = "$p" ] || [[ $f == "$p"/* ]]; then
        echo "$f"
        found=0
        break
      fi
    done
  done
  exit $found
  ;;
--check)
  tag=${2:?usage: $0 --check <tag>}
  if [[ $tag == *-* ]]; then
    echo "$tag is not a final tag; nothing to check"
    exit 0
  fi
  # The previous final release: the final tag just below this one.
  prev=$({ git tag --list 'v*' | grep -v -- -; echo "$tag"; } | sort -uV | grep -B1 -xF -- "$tag" | grep -vxF -- "$tag" || true)
  commits=$(git rev-list --abbrev-commit "${prev:+$prev..}$tag" -- "${paths[@]}")
  if [ -z "$commits" ]; then
    echo "$tag: no security-model change since ${prev:-the first commit}"
    exit 0
  fi
  rc=$(git tag --list "$tag-rc.*" --sort=-v:refname | head -1)
  missing=()
  for c in $commits; do
    if [ -z "$rc" ] || ! git merge-base --is-ancestor "$c" "$rc"; then
      missing+=("$c")
    fi
  done
  if [ ${#missing[@]} -eq 0 ]; then
    echo "$tag: every security-model change since ${prev:-the first commit} is in $rc"
    exit 0
  fi
  {
    echo "$tag changes the security model and needs a release candidate first (docs/development.md › Releases)."
    if [ -z "$rc" ]; then
      echo "There is no release candidate $tag-rc.N."
    else
      echo "These commits came after $rc:"
    fi
    for c in "${missing[@]}"; do git log -1 --format='  %h %s' "$c"; done
    echo "Nothing was published. Delete the tag $tag, tag $tag-rc.N on this commit, test it in the lab with a"
    echo "focused test plan, then tag $tag again."
  } >&2
  exit 1
  ;;
*)
  echo "usage: $0 --check <tag> | --files" >&2
  exit 2
  ;;
esac
