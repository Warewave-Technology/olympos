# Azure immutability checks (#79)

This playbook runs, on a real Azure account, the checks that the Azure half of
[#79](https://github.com/Warewave-Technology/olympos/issues/79) waits for. That half is per-version locks on a
short **locked** container default, extended with *Set Blob Immutability Policy*. Azurite has no immutability, so
these checks cannot run in the lab or in CI.

The playbook:

1. creates a throwaway environment;
2. runs the checks;
3. records what happened, with the error codes;
4. deletes the environment once Azure allows it.

It never changes your az login or your default subscription. Everything it creates goes into one new resource
group, tagged with the run.

> **A locked policy cannot be undone, not even by you.** No version can be deleted before its lock ends, so
> the environment can be deleted at the earliest about a day after the run. With the lifecycle checks on, that
> is 3 to 4 days. The playbook keeps every lock as short as the checks allow.

## What it needs

- azure-cli 2.60 or later, and ansible-core 2.16 or later.
- `az login` as yourself, with **Owner** on the subscription. Contributor plus User Access Administrator also
  works: the run creates custom roles and role assignments.
- An Entra role that can create app registrations (for example *Application Developer*), for the two test
  service principals. Both are deleted at the end of the run.
- The resource providers `Microsoft.Storage` and `Microsoft.Authorization`.
  - With the lifecycle checks, also `Microsoft.EventGrid`, `Microsoft.OperationalInsights` and `Microsoft.Insights`.
  - With the Bicep check, also `Microsoft.Network` and `Microsoft.ManagedIdentity`.
  - The run stops and prints the `az provider register` command when one is missing. It never registers a
    provider itself.

## Running it

```bash
cd test/azure-immutability
```

Day 0 creates the environment and runs every check that needs no waiting:

```bash
ansible-playbook immutability.yml -e subscription_id=<subscription id>
```

On days 1 to 4, run this once a day. It records what the lifecycle rule did, and deletes the environment when
both lifecycle checks are decided and no lock is left:

```bash
ansible-playbook immutability.yml -e subscription_id=<subscription id> -e phase=observe
```

Cleanup deletes every blob version, then the containers with version-level immutability, then the group.
Azure refuses to delete an account that has such a container, even an empty one
(`AccountProtectedFromDeletion`).

Delete the environment yourself only when you did not let observe do it. The run is refused, with the date,
while a lock is still active:

```bash
ansible-playbook immutability.yml -e subscription_id=<subscription id> -e phase=cleanup
```

A run that stops half way, for example on an error during setup, still records what it made in its
`state.json`. Delete it with `-e phase=cleanup -e run_id=<id>` before starting a new run. Until a check has
written a blob, nothing holds the deletion up.

Each run prints what to do next. The results are in `results/<run id>/results.md`; paste that file on #79.
`results/` also holds `state.json` (names, IDs, dates) and `results.json`, which hold no secrets.
`observe` and `cleanup` act on the latest run unless you pass `-e run_id=<id>`.

Options (`-e`, defaults in `vars.yml`):

| Option | Default | |
|---|---|---|
| `location` | `westeurope` | region of everything |
| `lifecycle_checks` | `true` | checks 11 and 12. Off: the environment can go about a day after the run |
| `bicep_check` | `true` | check 13 (a second account with a private endpoint, a VNet and an identity) |
| `auto_cleanup` | `true` | observe deletes the environment when it is done |
| `lifecycle_max_days` | `5` | observe gives up on checks 11 and 12 after this many days and records what it saw |

## What it creates

All of it goes into the resource group `olympos-lock-test-<run id>`:

- Storage account `olylk…`, for the checks:
  - versioning on and blob soft delete off, so cleanup can remove versions at once;
  - shared key on, for the SAS check;
  - containers `checks` and `lifecycle`, both with version-level immutability support and a locked 1-day
    default policy;
  - two lifecycle rules on `lifecycle/lc/`, both deleting at `daysAfterCreationGreaterThan: 0`: one for the
    current version tagged `olympos-tier=test`, one for previous versions, by prefix only. Azure refuses a rule
    that combines a blob index tag filter with a `version` or `snapshot` action (`InvalidManagementPolicyRule`,
    seen on the first real run, 2026-11-29). With versioning on, deleting a current version makes it a
    previous one, which the second rule then deletes.
- With the lifecycle checks:
  - a plain account `olyle…` with a queue;
  - an Event Grid system topic that sends `LifecyclePolicyCompleted` into that queue;
  - a Log Analytics workspace that gets the account's `StorageDelete` and `StorageWrite` logs.
- With the Bicep check:
  - a VNet;
  - a user-assigned identity;
  - the module `deploy/bicep/backup-storage.bicep` as account `olylb…`, with its role, its resource lock and
    its private endpoint.
- Outside the group, for the run only:
  - two custom roles, `writer` and `writer-lock`;
  - two service principals that hold them on the checks account, each logged in into a temporary az
    configuration directory.

The roles:

- **writer**: the Bicep module's writer role (read, write, add, tags; `notDataActions` delete).
- **writer-lock**: the same plus `blobs/immutableStorage/runAsSuperUser/action`.

All of this costs a few cents a day: two LRS accounts with a few small blobs, one workspace with a few log rows,
and one Event Grid topic.

## The checks

Numbers as on #79.

| # | Check | Expected |
|---|---|---|
| 1 | A new version gets the locked 1-day default | Locked, expiry = creation + 1 day |
| 2 | `writer` sets a version policy | refused, 403 |
| 3 | `writer-lock` extends a version's locked default by an hour | succeeds, read back |
| 4a, 4b | It shortens it, Locked and Unlocked | refused |
| 5 | It deletes it | refused |
| 6 | How often one locked version policy can be extended (7 more times, 5 minutes each) | a question (the docs say unlimited, or 5) |
| 7 | Set Blob Tags on a locked version | succeeds |
| 8 | `writer-lock` deletes the blob | refused **by the role** (403), not by the policy (409) |
| 9a to 9d | Put Blob and Put Block List with `x-ms-immutability-policy-until-date` and mode `locked`, as `writer` and as `writer-lock` | a question: does locking at write time need `runAsSuperUser`? |
| 10a, 10b | Set a version policy with a container SAS `rcwt`, then `rcwti` | refused, then succeeds |
| 11 | The lifecycle rule against a version under the default only | deleted after its lock ends |
| 12 | The same against a version extended by a day | kept while locked, deleted after; where the blocked delete shows up (event `errorList`, logs) |
| 13 | The module deployed, its policy locked, then deployed again with the same value and with 2 days | a question: no-op or failure? (A module from before the fix of `olympos-previous-versions` fails the first deployment with `InvalidManagementPolicyRule`; the check records that and skips the rest.) |
| 14 | An overwrite under the locked default | a new version; the old one still there, still locked |

Every check is recorded with:

- what was expected and what happened;
- the service's error code;
- the first line of its message.

The outcome is one of:

- `as expected`
- `differs`: worth a look
- `observed`: a question with no expected answer
- `pending`: decided by a later observe

The six items of `docs/install.md` › *Still to be verified on a real account*, from #97, are not part of this
playbook.

A few things about azure-cli 2.71 shape the run:

- `az storage blob tag set` needs the `storage-blob-preview` extension, so the tags of check 7 are set
  through `az rest`.
- `blob show` and `blob delete` have no `--version-id`, so old versions are deleted through `az rest` with a
  SAS.
- The playbook runs az with `AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no` and with an empty extension directory of its
  own (`AZURE_EXTENSION_DIR=test/azure-immutability/.az-extensions`). So az neither installs nor loads an extension
  during the run. An installed `storage-blob-preview` replaces core storage commands such as `generate-sas` and
  fails in azure-cli 2.71 (`DATA_STORAGE_TABLE`). Your installed extensions are not touched.

## Testing it without Azure

```bash
tests/run_fake.sh
```

This runs the playbook through run, cleanup while locked (refused), three days of observe, and automatic
cleanup. It does this twice: with every check, and with the lifecycle and Bicep checks off. It runs against
`tests/fake_az/az` and never against Azure: it refuses to start unless the fake comes first on `PATH`, and it
gives az an empty configuration directory.

The fake:

- accepts only the commands and options that azure-cli 2.71 has (read from `az … --help`);
- checks that no account key, SAS signature or service principal secret reaches the output or the results.

The fake answers as the playbook **expects** Azure to answer, so the test proves the playbook's mechanics
(names, arguments, recording, timing, cleanup), not Azure's behaviour. Azure's behaviour is what the real run
is for.

`tests/test_filters.py` tests the filters in `filter_plugins/` (dates, error codes, events, policies).
