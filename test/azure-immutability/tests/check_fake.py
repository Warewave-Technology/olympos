"""Checks one stage of a tests/run_fake.sh scenario:  python3 -I check_fake.py <scenario> <dir> <run|done>

The expectations are the fake az's answers (tests/fake_az/az), which are what the playbook expects of Azure."""

import glob
import json
import os
import re
import sys

name, d, stage = sys.argv[1:4]
runs = sorted(glob.glob(os.path.join(d, "results", "*", "state.json")))
assert len(runs) == 1, runs
state = json.load(open(runs[0]))
results = {r["id"]: r for r in json.load(open(os.path.join(os.path.dirname(runs[0]), "results.json")))}
fake = json.load(open(os.path.join(d, "az-state.json")))
problems = []


def want(cond, what):
    if not cond:
        problems.append(what)


def outcome(i, o, observed=None):
    r = results.get(i)
    want(r is not None, "check %s not recorded" % i)
    if r:
        want(r["outcome"] == o, "check %s: outcome %s, want %s (%s)" % (i, r["outcome"], o, r))
        if observed:
            want(re.search(observed, r["observed"]), "check %s: observed %r does not match %r" % (i, r["observed"], observed))


full = name == "full"
if stage == "run":
    for i in ["1", "2", "3", "4a", "4b", "5", "7", "8", "10a", "10b", "14"]:
        outcome(i, "as_expected")
    outcome("6", "observed", r"^7 of 7 more extensions")
    for i in ["9a", "9b", "9c", "9d"]:
        outcome(i, "observed", r"^written; policy locked")
    if full:
        outcome("11", "pending")
        outcome("12", "pending")
        # The module's lifecycle rules have the shape Azure refuses (a version action with a tag filter): its first
        # deployment fails until the module is fixed; after that, the fake's answers for a locked policy.
        outcome("13", "observed", r"^first deploy failed DeploymentFailed / InvalidManagementPolicyRule;"
                                  r"|^first deploy succeeded; lock succeeded; same value succeeded; 2 days failed")
    else:
        want(not {"11", "12", "13"} & set(results), "quick: checks 11 to 13 recorded")
    want(state["apps"] == [] and state["role_assignments"] == [] and state["role_definitions"] == [], "principals left in the state: %s" % state)
    want(fake["apps"] == {}, "applications left: %s" % fake["apps"])
    want(all(r["Name"].startswith("Olympos Backup Writer") for r in fake["roles"].values()), "test roles left: %s" % fake["roles"])
    want(state["lock_until_epoch"] > state["started_epoch"] + 86400, "lock_until not raised: %s" % state["lock_until_epoch"])
    want(os.path.exists(os.path.join(os.path.dirname(runs[0]), "results.md")), "no results.md")
elif stage == "done":
    if full:
        outcome("11", "as_expected", r"^gone")
        outcome("12", "as_expected", r"^gone")
        want(state["observe_done"], "observe not done")
        want(len(state["observations"]) >= 2, "observations: %d" % len(state["observations"]))
        want(any("BlobImmutableDueToPolicy" in json.dumps(o["events"]) for o in state["observations"]), "the blocked delete is not in any event")
    want(state["cleaned"], "not cleaned: %s" % state.get("cleanup"))
    if name == "broken":
        want(results == {}, "a check recorded although setup failed: %s" % list(results))
    want(fake["groups"] == {} and fake["accounts"] == {}, "resources left: %s %s" % (list(fake["groups"]), list(fake["accounts"])))
    want(fake["roles"] == {} and fake["assignments"] == {} and fake["apps"] == {}, "RBAC left: %s %s %s" % (fake["roles"], fake["assignments"], fake["apps"]))

# No secret anywhere the owner or a reader sees: account keys, SP passwords, SAS signatures.
secrets = [a["key"] for a in fake.get("accounts", {}).values()] + [a["password"] for a in fake.get("apps", {}).values()]
seen = open(os.path.join(d, "ansible.log")).read()
for f in glob.glob(os.path.join(d, "results", "*", "*")):
    seen += open(f).read()
for s in secrets:
    want(s not in seen, "a secret reached the output or the results")
want(not re.search(r"fake-[0-9a-f]{32}|sig=FAKE[0-9a-f]+", seen), "an SP password or a SAS signature reached the output or the results")
want("fake-" not in json.dumps(state), "a password in the state")

if problems:
    print("FAIL %s %s:\n  %s" % (name, stage, "\n  ".join(problems)))
    sys.exit(1)
print("ok   %s: %s" % (name, stage))
