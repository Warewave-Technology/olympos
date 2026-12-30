# Development guide

Read `SPEC.md` first: it is the source of truth. `docs/openapi.yaml` is the REST contract shared by the
backend and the SPA — keep handlers and the SPA in sync with it (extend it in the same change if needed).

## Layout and conventions

- Go module `github.com/Warewave-Technology/olympos`, Go ≥ 1.23, `gofmt`, `go vet` clean.
- **Queries**: plain `pgx` next to the domain code (no sqlc). Each module owns its SQL.
- **Migrations**: `internal/store/migrations/NNNNN_<name>.sql` (goose). `00001_init.sql` has the full v1 schema.
  Milestone modules that need schema changes add their own file: M2 → `00002_*`, M3 → `00003_*`,
  M4 → `00004_*`, M5 → `00005_*`, M6 → `00006_*`. Never edit an earlier migration.
- **API modules** implement `server.Module` (`Routes(r chi.Router)`), mounted under `/api/v1` behind
  session auth + CSRF. Use `internal/httpx` helpers: `Subject(r)`, `JSON`, `Error`, `FieldErrors`,
  `Decode`, `CanCluster` (404 when out of scope, never 403), `ScopedClusters`, `Record` (activity log).
- **Wiring**: each module registers itself in `internal/app/modules_<name>.go` via `app.Register(func(d *app.Deps) (app.Wiring, error))`
  returning its API modules and background workers. Do not edit `app.go` for module wiring.
- **Agent features** register in `internal/agent/<feature>.go` via `registerExtender` (reporters, bench runner).
- **Events**: `notify.Emit(ctx, tx, notify.Event{...})` in the same transaction as the state change.
- **Activity**: every user action → `httpx.Record` (or `activity.Record`) in the same transaction.
- **Findings**: `internal/findings` (`Open`, `Resolve`, `Reconcile`).
- **Scheduling**: `internal/schedule` (`Parse`, `Next`, `RunLeader` with an advisory lock key).
- **Secrets**: `secrets.Envelope` for stored values (AAD = "<table>:<id>"), `secrets.Resolve` for `kv://` refs,
  `secrets.Zero` after use. Never log or return secret values; the slog handler redacts common shapes but
  do not rely on it. HMAC fingerprints via `secrets.Fingerprinter`.
- **Backups**: engines implement `backup.Engine` and `backup.RegisterEngine` in `init()`; storage via `blob.Resolver`.
- Authorization: `authz.Subject.Can(perm, clusterLabels)`; global objects (destinations, channels, grants,
  registries) need `CanGlobal`. Controls the role does not allow are hidden in the SPA (use `/me.permissions`).

## Running tests

```bash
make dev-db                   # Postgres 16 on 127.0.0.1:55432 (olympos/olympos)
OLYMPOS_REQUIRE_DB=1 go test -tags dev ./...
```

Development builds use the `dev` build tag: only they contain the dev login (`/auth/dev-login`) and the local
Key Vault, so tests, lab and e2e images are built with `-tags dev` (`--build-arg GO_TAGS=dev` for the server
image). Release builds have neither and refuse `devMode: true` at startup. `make test-release` runs the
untagged tests and `scripts/check-release-binary.sh` (symbol and string check).

The web UI is embedded in the server binary (`web/embed.go`). The committed `web/dist/index.html` is a
placeholder that loads no assets, so the server builds without Node. `make web` replaces it with the built UI;
do not commit that file, whose assets are never committed (`TestEmbeddedAssetsExist` fails). The server image
builds the UI itself, and `scripts/package.sh` builds it before the binary and stops when the binary does not
embed what `index.html` loads.

Tests that need Docker skip without it, or fail with `OLYMPOS_REQUIRE_DOCKER=1`. `OLYMPOS_SKIP_DOCKER=1` skips them
even then: CI's release-build job sets it, since the dev-build job runs the same Docker tests and what differs
between the builds is not in them.

The report PDF tests (`internal/reports`) run the pinned Typst of `deploy/tools.env`: `$OLYMPOS_TYPST`, `typst` on
`PATH` when it is that version, or else they fetch it once with `scripts/fetch-typst.sh` into the user cache
directory (`~/.cache/olympos-test` on Linux), checksum-verified. Without the network they skip, except in CI
(`$CI` set), where they fail.

Pinned versions have their own checks. `scripts/check-tool-versions.sh` keeps `deploy/tools.env` and the server
image in sync. `scripts/check-runner-images.sh` checks `deploy/runner-images.env`, the images a restore runner runs by
default: one per supported line, each pinned by the digest of its multi-arch index
(`docker buildx imagetools inspect <tag>`). It also checks that the copy the server embeds,
`internal/restorerunner/runner_images.env`, is byte-identical; `TestEmbeddedImagesMatchDeploy` checks the copy in
`go test` too. To move a line to a newer image, change both files.

**The Queues memory tests** (`TestDatabaseMemoryOfASnapshot` and the `…AtTheBound` tests of `internal/queues`)
measure the server's heap and PostgreSQL's backends against the bounds the docs state. They are dev-tagged, and
most of them skip under the race detector, which slows decoding and changes what is measured. The database bounds
hold for the chart's own PostgreSQL (`postgresql.image`, Debian, glibc), not for `make dev-db`'s alpine (musl),
which gives memory back differently; with `OLYMPOS_REQUIRE_CHART_PG=1` the database test fails instead of
skipping on any other database, or without a superuser that may read `/proc`. CI's `go-memory` job runs them so,
once per pull request, on the chart's image through the mirror (from Docker Hub when a chart bump is not mirrored
yet); `go`, the required check, waits for it. To run them as CI does:

```bash
docker run -d --name olympos-chart-pg -e POSTGRES_USER=olympos -e POSTGRES_PASSWORD=olympos \
  -p 127.0.0.1:55433:5432 "$(scripts/chart-postgres-image.sh)"
OLYMPOS_REQUIRE_DB=1 OLYMPOS_REQUIRE_CHART_PG=1 \
  OLYMPOS_TEST_PG_DSN='postgres://olympos:olympos@127.0.0.1:55433/postgres?sslmode=disable' \
  go test -tags dev -count=1 -run 'AtTheBound|DatabaseMemory' ./internal/queues/
```

`internal/testutil.DB(t)` creates a fresh migrated database per test. `internal/apitest` starts the full HTTP
API with dev login: `e := apitest.New(t, apitest.Options{Modules: ...}); c := e.Login(e.Principal("ada", "Member", "operator@env=prod"))`.
`e.LogBuf` holds redacted logs for canary-secret checks.

### Replaying the anomaly check

[*What is unusual now*](design/metrics-anomalies.md) rests on numbers that only real metrics can judge.
`internal/anomaly/replay` runs the same check over days that have passed and prints what would have been listed. It
reads one Prometheus directly, with `GET` and one query at a time, and stores nothing:

```bash
kubectl -n monitoring port-forward svc/kube-prometheus-stack-prometheus 9090:9090
```

```bash
go run ./internal/anomaly/replay -url http://127.0.0.1:9090 -days 3
```

Each day is compared with the 7 before it, so Prometheus must keep 7 days more than `-days`; with 4 to 6 days more, the
first checks know less of the past, and what lies further back is not judged: *DAYS JUDGED* says how much was, and
*A WEEK* counts only that. A replayed day is some 2,300 small queries.
The output names namespaces, services and volumes: use `-hide-names` for one that leaves your computer.

### Fake secrets in tests

CI runs gitleaks over the full history (`.gitleaks.toml`, job `hygiene`). A test that needs a value that
looks like a secret (a canary that redaction must catch, a fake credential) marks its line with
`gitleaks:allow` in a comment, for example `"AKIA…", // gitleaks:allow`. The marker is in the line, so it
survives the squash merge. Do not allowlist a test file by path: a real secret added to it later would go
unnoticed. The values that older commits hold without the marker are listed one by one in `.gitleaks.toml`.

## Migrations

`internal/store/migrations/NNNNN_name.sql` (goose, embedded in the binary, applied at start-up and by
`olympos-server migrate`). Numbers have gaps (00004, 00006, 00009–00011 were folded into others before the
first release); renumbering is not needed. Rules:

- A new migration takes a number **strictly greater** than the latest one on `main`
  (`scripts/check-migrations.sh origin/main`, run in CI on pull requests and on `main`). goose runs without
  `allow-missing`: an older number added later would make `Up` fail on every database that is already past
  it ("missing migrations"), so a late, lower number is never silently skipped or applied out of order.
- **A merged migration is immutable**: never edit, rename or delete it, even before it is released. A
  database that already ran it never runs it again, so an edit reaches only new installs, and the two drift
  apart (a lab server once failed to start this way). Fix a merged migration with a new one. The same
  script fails when a file that exists on the base branch changed, or when a file of the latest `v*` tag
  that `HEAD` contains (the latest release of the branch's line: a maintenance branch such as `release/v0.7.x`
  does not contain main's newer releases) is not byte-identical on `HEAD`. The one exception is the `Down` section of a migration that is in no
  release yet: `Down` is read from the binary when it runs, so every database gets the new one, and the
  script allows a change that leaves the `Up` section byte-identical.
- Every file has `-- +goose Up` and `-- +goose Down`. `Down` exists for development; production never
  migrates down. A `Down` that would drop audit data refuses while that data exists (`RAISE EXCEPTION` in a
  `DO` block, as 00038–00041 do for report runs, deliveries and `report-admin` grants, 00043 for a runner that
  is not revoked, and 00044 for a test whose data may still be on a runner), says what to do first, and deletes
  what goes with what it drops, such as a sealed credential.
- The server refuses to start on a schema newer than the binary (no downgrades); restore the dump taken
  before the upgrade instead.
- **Partitioned tables** (since 00049): the Queues sample tables are range-partitioned by UTC day, because
  dropping a day's partition is the only cheap way to expire millions of rows a day. The migration creates
  only the parents; code creates and drops the partitions (`internal/queues/partitions.go`,
  `queue_<kind>_samples_pYYYYMMDD`), under a transaction-scoped advisory lock, ahead of the days written.
  There is no default partition. A primary key or unique index on a partitioned table must include the
  partition key (`ts`). Use one only where retention would otherwise delete a large share of a table every
  day.
- Upgrade test (`e2e.yml`, job `upgrade`): install the latest `v*` release, create data, upgrade to `HEAD`,
  run the smoke tests.

## Releases

A release is a `v*` tag, pushed by a maintainer (ruleset *release tags* below); `release.yml` builds, signs and
publishes it. Release candidates are `vX.Y.Z-rc.N`. A minor or major release is tagged on `main`.

A patch release of an older line is tagged on its maintenance branch, `release/vX.Y.x`, which starts at that
line's `.0` tag. v0.7.1 and v0.7.2 were tagged on `release/v0.7.x` while v0.8 was being built on `main`.
- **Fixes:**
  - A fix goes to `main` first and is backported to the maintenance branch in its own pull request.
  - When a fix has to start on the branch, it is forward-ported to `main` before the next release from `main`,
    as #227 did for v0.7.2.
- **CHANGELOG:**
  - Each branch's `CHANGELOG.md` gets the patch release's section.
  - `main`'s gets it too, so the history is complete there.
- **GitHub's Latest release** is the highest final version, whichever was published last: `release.yml` marks a
  patch release of an older line `--latest=false` (`scripts/release-latest.sh`). v0.7.3, published after v0.8.1,
  had been marked Latest by date and was moved back by hand.
- **The rule below applies per line:** a patch release's RC must contain the security-model commits since that
  line's previous final release.

**Security-model changes ship a release candidate first** (#60, `docs/design/rc-rule.md`). A release changes
the security model when a commit since the previous final release touches one of the files that
`scripts/security-model-paths.sh` lists: `docs/security-model.md`, `proto/`, `internal/secrets/`,
`internal/probe/`, `internal/agent/`, `internal/ingest/` (the native backup endpoint),
`internal/backup/engines/clickhouse/native_manifest.go` (the signed native manifest),
`internal/backup/engines/clickhouse/backupmeta.go` (what a native manifest lists),
`internal/backup/engines/clickhouse/native.go` (the native run, which hands the run's credential to ClickHouse),
`internal/backup/native.go` (the worker's native run: the credential's scope, the signed manifest, the objects' tags),
`internal/backup/native_chain.go` (an incremental's base chain: what its credential reads and which stored objects it is served),
`internal/app/ingest.go` (the ingest endpoint's listener: its TLS and timeouts), `internal/blob/fs.go` (the NFS
writer, whose `SetTags` rewrites the tags of stored backups), sign-in and authorization (`internal/authz/`,
`internal/localauth/`, `internal/approvals/rules.go` (maker ≠ checker), `internal/server/auth.go`,
`internal/server/auth_local.go`, `internal/server/access.go` (grants), and the server chart's
`templates/config.yaml`, which settles the sign-in mode), the agent chart's RBAC templates (`clusterrole.yaml`, `bench.yaml`), or its runtime detection templates
(`runtime.yaml`, the privileged Falco DaemonSet and the agent's Role; `_runtime-config.tpl`, what Falco emits and
which runtime sockets it may use), or what a scheduled report holds and shows, which reaches people without an
Olympos login (`internal/reports/collect.go`, `metrics.go`, which reads only the scope's metrics, `snapshot.go`,
`summary.go`, `render.go`, `pdf.go` and `templates/`), and
how a report is signed, archived and verified (`internal/reports/archive.go`, `archive_api.go`, the write-once trigger
of `internal/store/migrations/00039_report_archive.sql`, and `deploy/bicep/keyvault.bicep`, which grants the
server its signing keys), and who decides what a report covers (`internal/reports/scope.go`, the scope rule of
`report-admin`; `definitions.go` and `definitions_api.go`, the endpoints that apply it; `scheduler.go`, which checks
the owner's scope before each run; `internal/store/migrations/00040_report_admin.sql`, the role), and how a report
and a notification reach people outside Olympos (`internal/reports/deliver.go`, `delivery_api.go`, `email.go` and
`slack.go`; `internal/email/`; the Slack sink, `internal/notify/slack.go`, which holds the bot token and redacts
what it posts, `handler.go` and `dispatcher.go`; migrations `00041_report_delivery.sql` and
`00042_report_slack_channels.sql`), and the restore runner, a VM that holds restored production data and the
admin password of each throwaway server (`cmd/olympos-runner/`, `internal/runner/`, `internal/runnerwire/`, which
seals the password and carries the tunnel, `deploy/runner/`, its package and systemd unit, and on the server
`internal/restorerunner/`, enrollment, images and the dialer, and `internal/gateway/runner.go` and
`runner_tunnel.go`, its stream), and Queues (`internal/queues/`: the agents' reports, the reads through the monitor
tunnel, the positive list of fields kept and what of them is stored, the limits of a collection, the subject
lookup, the read API's scope and the alert messages; its migrations `00048_queue_discovery.sql`,
`00049_queue_samples.sql` and `00050_queue_alerts.sql`; and `internal/gateway/session.go` and `gateway.go`, which
count the monitor tunnels per agent and sign agents in), and Metrics (`internal/promread/`, the Prometheus choice,
the guard and the reader; `internal/displays/` and `internal/server/display_auth.go`, the display principal;
`internal/server/server.go`, which puts the refusal of display credentials in front of `/api/v1`;
`internal/explore/`; `internal/firing/`; `internal/dashboards/interpolate.go`, `api.go` and `panels.go`, the
placement of values and every scope check of dashboards and the war room; `internal/app/modules_metrics.go`, the
wiring of the limits; and migrations `00060` to `00066`).
CI labels such pull requests `security-model`. Such a release:

1. ships at least one release candidate, and its latest RC contains every one of those commits. `release.yml`
   checks this first on a final tag and fails before anything is built or published; the message names the
   commits. Delete the final tag, tag a new RC, and tag the final again after the steps below;
2. is tested in the lab on that RC with a **focused test plan**, written in the RC's preparation pull request:
   what the change does and how the test exercises it, on both lab clusters, failure paths as well as the
   success path. The results go into the pull request of the final release. An idle lab proves nothing, so
   the plan, not a number of days, decides when the test is done;
3. passes an independent security review before the final tag, like
   [the v0.1 review](security-review-v0.1.md): a reviewer that did not write the change reads the diff since
   the previous final release against `docs/security-model.md`, and the findings are fixed or accepted in
   writing.

A file that should be on the list goes into `scripts/security-model-paths.sh` (and its test,
`scripts/test-security-model-paths.sh`, which CI runs).

## The CI image mirror

The Docker Hub images that the workflows pull are copied to our own registry,
`ghcr.io/warewave-technology/mirror/<Docker Hub path>`, where an official image gets `library/`:
`postgres:16-alpine` is `ghcr.io/warewave-technology/mirror/library/postgres:16-alpine`. On 2026-12-16 CI failed
twice before any of our steps ran: the runners' own Docker Hub access answered "incorrect username or password",
then "too many failed login attempts", while pulling `postgres:16-alpine` and `moby/buildkit`. Our workflows never
log in to Docker Hub, so nothing on our side could fix it. A mirror moves that failure into one job that can
retry, while CI keeps pulling what the mirror already holds.

What is mirrored (`scripts/mirror-images.sh list` prints each entry as `upstream -> mirror`):

- `deploy/mirror/images.txt`: the PostgreSQL service container, BuildKit and QEMU of the image builds, and every
  image that a Docker-backed Go test runs by tag.
- The Docker Hub bases in the `FROM` lines of `deploy/docker/*.Dockerfile`, read when the script runs, so
  Dependabot's tag bumps need no change to the list. gcr.io's distroless images are not mirrored.
- The digests of `internal/restorerunner/runner_images.env` and of `captureImages` in
  `internal/backup/engines/clickhouse/backupmeta_capture_test.go`, also read when the script runs.
- The chart's bundled PostgreSQL, `postgresql.image` of `deploy/helm/olympos-server/values.yaml`, by digest
  (`scripts/chart-postgres-image.sh`, which `--mirror` prints as the mirror holds it, with the digest), for the Queues memory
  tests. A bump of the chart's image reaches the mirror at its next daily run.

A tag follows upstream: every run compares the upstream digest with the mirror's and copies the tag again when it
moved, so a mirrored tag means what it means on Docker Hub, a day late at most. A digest is copied once, to the
tag `pin-<first 12 hex of the digest>`. Copies keep the digest (`cosign copy`, then a check with
`docker buildx imagetools inspect`), so a reference by digest works unchanged against the mirror.

`.github/workflows/mirror.yml` runs `scripts/mirror-images.sh mirror` daily, by hand (`workflow_dispatch`), and on
`main` when the list, the script, the workflow, the Dockerfiles or the pinned digests change. It writes the mirror
from `main` only (a dispatch on another branch skips the job), and its actions are pinned by commit, because the job
holds `packages: write`. Each copy is tried
three times; the job ends with a summary and fails when a copy failed. `scripts/mirror-images.sh check` tells
whether every entry is in the mirror (a pinned entry: with its digest). `MIRROR=<registry>/<path>` points either at
another mirror root.

Who pulls from the mirror:

- `ci.yml`: the PostgreSQL service containers of `go-test` and `go-release` (with the job's `GITHUB_TOKEN` as
  credentials), the chart's PostgreSQL that `go-memory` runs, and the Docker tests of `go-test`. Those run their images through `testutil.Image`, which turns a
  Docker Hub reference into the mirror's when `OLYMPOS_TEST_IMAGE_MIRROR` is set (`go-test` sets
  `ghcr.io/warewave-technology/mirror`) and leaves it alone otherwise, so a local `go test` pulls from Docker Hub
  as before. A new Docker test runs its Docker Hub image through `testutil.Image` too, and the image goes on the
  list.
- `ci.yml` › *image build*: BuildKit, and the Docker Hub bases through BuildKit's registry mirror for `docker.io`.
  BuildKit falls back to Docker Hub for a base the mirror lacks.
- `release.yml` › `images`: QEMU and BuildKit always, pinned by digest, since they run with the release's
  credentials. The two digests are pinned entries of the list too; to move them, read the mirror tag's digest with
  `docker buildx imagetools inspect` and change both places. The bases come through the mirror on dry runs only; a tag
  push takes them fresh from Docker Hub, so a release never builds on a copy up to a day old. The Falco and
  kube-bench checks still read Docker Hub: they compare the pins with upstream, which a copy cannot answer.

What still pulls from Docker Hub, as follow-ups: `e2e.yml` (main and nightly: kind's node image and the lab's
images), the lab, and user installs. The restore runner's own choices are production code and stay on Docker
Hub in tests too: its quota self-test image, and the image the server picks for a restore test from
`runner_images.env` (the restore lab test, `internal/restore`). Those tests need a Docker daemon with user
remapping, so they do not run in CI.

To add an image, add its Docker Hub reference to `deploy/mirror/images.txt`, with a comment that names who pulls
it. The pull request that starts using the image must merge after the mirror has it: merge the list change first,
and check that the mirror run on `main` copied it.

**The packages must be public.** A package that the workflow creates on ghcr.io is private at first. Open it under
the organization's Packages (`mirror/<path>`), *Package settings* › *Change visibility* › *Public*, once per new
image. `scripts/mirror-images.sh check` with a Docker config that holds no login shows whether everyone can pull
it: point `DOCKER_CONFIG` at an empty directory (on Docker Desktop, with a `config.json` whose
`cliPluginsExtraDirs` names `~/.docker/cli-plugins`, so that buildx is found).

## Lab

Kind runs on OrbStack's Docker. **Never touch other kube contexts**: e2e uses its own kubeconfig
(`test/e2e/.work/kubeconfig`). See `test/e2e/README.md`.

## Repository settings

Settings that live in GitHub, not in the code (v0.1.0 final checklist C). Set with `gh api`; check with the
same calls without `-X`.

| Setting | State | Set on | How |
|---|---|---|---|
| Private vulnerability reporting (SECURITY.md links to it) | on | 2026-11-20 | `gh api -X PUT repos/Warewave-Technology/olympos/private-vulnerability-reporting` |
| Secret scanning | on | 2026-11-20 | `gh api -X PATCH repos/Warewave-Technology/olympos` with `security_and_analysis.secret_scanning.status=enabled` |
| Secret scanning push protection | on | 2026-11-20 | same call, `secret_scanning_push_protection` |
| Dependabot alerts | on | before 2026-11-20 | `repos/…/vulnerability-alerts` (204 = on) |
| Dependabot security updates | on | 2026-11-20 | `gh api -X PUT repos/Warewave-Technology/olympos/automated-security-fixes` |
| Dependabot version updates | weekly, minor/patch grouped; no Node image majors | 2026-11-20 | `.github/dependabot.yml` (gomod, npm `web/`, github-actions, docker `deploy/docker/`) |
| Branch protection on `main` | on, admins included | 2026-11-20 | `gh api -X PUT repos/Warewave-Technology/olympos/branches/main/protection` (body below) |
| Ruleset "release tags" | active | 2026-11-20 | `gh api -X POST repos/Warewave-Technology/olympos/rulesets` (body below) |

`main` protection: a pull request is required (no approval count: a sole maintainer cannot approve their own
pull request); the `ci` jobs `go`, `web`, `hygiene` and `image build` must pass, pinned to the GitHub Actions
app (id 15368) so another source cannot satisfy them; the branch does not have to be up to date; linear
history (squash or rebase merges; the merge-commit button fails); no force pushes, no deletion. `e2e` is not
required: it runs on `main` and nightly, so a failure there shows after the merge. Pull requests that change
`.github/workflows/` can only be merged by a token with the `workflow` scope (the web UI, or
`gh auth refresh -s workflow`).

```json
{"required_status_checks": {"strict": false, "checks": [{"context": "go", "app_id": 15368}, {"context": "web", "app_id": 15368},
  {"context": "hygiene", "app_id": 15368}, {"context": "image build", "app_id": 15368}]},
 "enforce_admins": true, "required_pull_request_reviews": {"required_approving_review_count": 0},
 "restrictions": null, "required_linear_history": true, "allow_force_pushes": false, "allow_deletions": false}
```

Ruleset "release tags": creating, moving or deleting a `refs/tags/v*` tag is refused for everyone except
the repository roles admin (id 5) and maintain (id 2). A `v*` tag starts the release workflow, so only
maintainers can publish. Check the bypass roles by name with GraphQL
(`repository.rulesets.bypassActors.repositoryRoleName`).

```json
{"name": "release tags", "target": "tag", "enforcement": "active",
 "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
 "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}],
 "bypass_actors": [{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"},
                   {"actor_type": "RepositoryRole", "actor_id": 2, "bypass_mode": "always"}]}
```

OpenSSF Scorecard (checklist C5) is not set up yet.
