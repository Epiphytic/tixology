"""Exercise the managed activation boundary on disposable SQLite and workerd hosts.

The hashes stand in for authenticated fixture traces. Use --fixture-policy only
for a disposable test build. It does not qualify a package for deployment.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import tomllib
from tempfile import TemporaryDirectory

from run import ROOT, native, worker
from workflow_preview_gate import BRANCH, BUILD, PROJECT, REVIEWER, TREE, signed
from signing import OPERATOR, build_signer

PROJECT_ID = PROJECT.rsplit("/", 1)[1]
WORKFLOW = "https://tixology.dev/workflows/predetermined-tree"
ACTIVATIONS = PROJECT + "/workflow/activations"
CUSTOM = "4af68221cc3e4da2662abbd3118d70281055568c4d410989fd8cbd196e7d91a1"
SOURCE = (ROOT / "crates/workflow/packages/predetermined-tree.ttl").read_text()
ENGINE_VERSION = tomllib.loads((ROOT / "crates/domain/Cargo.toml").read_text())["package"]["version"]
TUPLE = {
    "harness_version": "test-only-1",
    "harness_sha256": "a" * 64,
    "engine_revision": "b" * 64,
}
BASE_ACTIVATION = {
    "workflow": WORKFLOW,
    "digest": TREE,
    "expected_generation": 0,
    "idempotency_key": "qualified-built-in",
}


def compact(data):
    return json.dumps(data, separators=(",", ":"))


def sha(text):
    return sha256(text.encode()).hexdigest()


def fixture_report(digest):
    cases = []
    for transition in re.findall(r"^build:([^ ]+) a w:Transition", SOURCE, flags=re.M):
        case = {"transition": BUILD + transition}
        for host in ("sqlite", "workerd"):
            case[host] = {
                gate: [sha(f"test-only/{host}/{gate}/{transition}/{outcome}") for outcome in ("happy", "failure")]
                for gate in ("disabled", "enabled")
            }
        cases.append(case)
    assert len(cases) == 7
    return {"project": PROJECT_ID, "package_digest": digest, "engine_version": ENGINE_VERSION, **TUPLE, "cases": cases}


def fixture_policy():
    official = fixture_report(TREE)
    custom = fixture_report(CUSTOM)
    cases = custom["cases"]
    bad_reports = (
        {**custom, "project": "another-project"},
        {**custom, "package_digest": TREE},
        {**custom, "engine_version": "0.0.0"},
        {**custom, "engine_revision": "c" * 64},
        {**custom, "harness_version": "test-only-2"},
        {**custom, "harness_sha256": "c" * 64},
        {**custom, "cases": cases[:-1]},
        {**custom, "cases": [*cases, cases[0]]},
    )
    return official, custom, bad_reports, {
        **TUPLE, "projects": {PROJECT_ID: [sha(compact(report)) for report in (official, custom, *bad_reports)]}
    }


def exercise(open_host, state, signer, replacement=None):
    official, custom, bad_reports, _ = fixture_policy()

    def request(origin):
        def send(method, route, body=None, *, status=200, actor=1):
            return signed(origin, signer, method, route, body, actor=actor, expected=status)
        return send

    def task(send, name):
        send("POST", PROJECT + "/nodes", {
            "id": name, "path": BRANCH + name + "/", "title": "Managed workflow candidate",
        }, status=201)
        return PROJECT + "/tasks/" + name

    with open_host(state) as origin:
        send = request(origin)
        send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, status=201)
        send("POST", PROJECT + "/phases", {"id": "release", "path": BRANCH}, status=201)
        send("POST", PROJECT + "/phases/release/accept", {"tasks": []})
        send("POST", ACTIVATIONS, BASE_ACTIVATION, status=409)
        assert send("GET", ACTIVATIONS) == []
        original_task = task(send, "original")
        selection = {"workflow_digest": TREE}
        send("POST", original_task + "/accept", selection, status=409)
        assert send("GET", original_task + "/workflow")["workflow"] is None

    if replacement:
        # Enrollment survives replacement before a qualification row exists.
        with replacement(state) as origin:
            send = request(origin)
            send("POST", ACTIVATIONS, BASE_ACTIVATION, status=409)
            send("POST", original_task + "/accept", selection, status=409)
            assert send("GET", ACTIVATIONS) == []

    with open_host(state) as origin:
        send = request(origin)
        first = {**BASE_ACTIVATION, "qualification_report": compact(official)}
        send("POST", ACTIVATIONS, first, actor=2, status=403)
        receipt = send("POST", ACTIVATIONS, first)
        assert receipt["qualification_report_sha256"] == sha(compact(official))
        assert send("POST", ACTIVATIONS, first) == receipt
        primary = send("GET", ACTIVATIONS)
        assert primary[0]["qualification"]["current"]
        send("POST", original_task + "/accept", selection)
        before_review = send("GET", original_task + "/workflow")
        send("POST", PROJECT + "/grants", {
            "id": "phase-reviewer", "parent_id": "root-task", "recipient": REVIEWER,
            "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
        }, status=201)
        send("POST", PROJECT + "/phases/authority", {"grant": "phase-reviewer"}, status=201)
        review_command = {
            "idempotency_key": "retained-review", "workflow_digest": TREE,
            "transition": BUILD + "accept-phase-transition",
            "expected_state": before_review["workflow"]["state"],
            "expected_revision": before_review["work_revision"],
        }
        review = send("POST", original_task + "/workflow/events", review_command, actor=2)
        original = send("GET", original_task + "/workflow")
        assert original["receipts"] == [review]

        admitted = send("POST", PROJECT + "/workflow/packages", {
            "digest": CUSTOM, "turtle": SOURCE.replace('"1.0.0"', '"1.0.1+project.canary"'),
        })
        assert admitted["digest"] == CUSTOM
        alternate = {
            "workflow": WORKFLOW, "digest": CUSTOM, "expected_generation": 1,
            "idempotency_key": "qualified-local-canary",
        }
        for invalid in bad_reports:
            send("POST", ACTIVATIONS, {**alternate, "qualification_report": compact(invalid)}, status=409)
        send("POST", ACTIVATIONS, {**alternate, "qualification_report": compact(custom) + "\n"}, status=409)
        assert send("GET", ACTIVATIONS) == primary
        assert send("GET", original_task + "/workflow") == original

        successor = send("POST", ACTIVATIONS, {**alternate, "qualification_report": compact(custom)})
        assert successor["generation"] == 2
        assert successor["qualification_report_sha256"] == sha(compact(custom))
        assert send("GET", original_task + "/workflow") == original
        after = task(send, "after-activation")
        send("POST", after + "/accept", selection, status=409)
        send("POST", after + "/accept", {"workflow_digest": CUSTOM})
        assert send("GET", after + "/workflow")["workflow"]["digest"] == CUSTOM
        assert send("GET", original_task + "/workflow") == original

        migratable = original["workflow"]
        migration = {
            "expected_workflow_digest": TREE, "expected_work_revision": original["work_revision"],
            "expected_state": migratable["state"], "expected_migration_generation": 0,
            "expected_activation_generation": 2, "target_workflow_digest": CUSTOM,
            "target_state": migratable["state"], "idempotency_key": "migrate-original",
        }
        send("POST", original_task + "/workflow/migrate", migration, actor=2, status=403)
        send("POST", original_task + "/workflow/migrate", {**migration, "target_state": BUILD + "done"}, status=409)
        assert send("GET", original_task + "/workflow") == original
        migrated = send("POST", original_task + "/workflow/migrate", migration)
        assert migrated["new_digest"] == CUSTOM
        assert send("POST", original_task + "/workflow/migrate", migration) == migrated

        # Roll back future selections while keeping both old pins and the migration receipt.
        rollback = {**first, "expected_generation": 2, "idempotency_key": "roll-back-built-in"}
        assert send("POST", ACTIVATIONS, rollback)["generation"] == 3
        current = send("GET", original_task + "/workflow")
        assert current["workflow"]["digest"] == CUSTOM
        assert current["pin_migrations"][-1]["old_digest"] == TREE
        assert current["pin_migrations"][-1]["source_event_id"] == review["event_id"]
        assert current["receipts"] == [review]

    with (replacement or open_host)(state) as origin:
        send = request(origin)
        assert send("GET", original_task + "/workflow") == current
        assert send("POST", ACTIVATIONS, first) == receipt
        assert send("POST", original_task + "/workflow/migrate", migration) == migrated
        assert send("POST", original_task + "/workflow/events", review_command, actor=2) == review
        assert send("GET", ACTIVATIONS)[0]["qualification"]["current"] == (replacement is None)
        fresh = task(send, "after-restart")
        send("POST", fresh + "/accept", selection, status=409 if replacement else 200)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-policy", action="store_true")
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--replacement-native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--replacement-worker-config", type=Path)
    args = parser.parse_args()
    if args.fixture_policy:
        print(compact(fixture_policy()[-1]))
        sys.exit()
    if not (args.native_bin or args.worker_config):
        parser.error("provide at least one built host")
    signer = build_signer()
    with TemporaryDirectory(prefix="managed-workflow-activation-") as scratch:
        path = Path(scratch)
        if args.native_bin:
            replacement = (
                (lambda state: native(state, executable=args.replacement_native_bin))
                if args.replacement_native_bin else None
            )
            exercise(lambda state: native(state, executable=args.native_bin), path / "native", signer, replacement)
            print("SQLite managed activation passed")
        if args.worker_config:
            replacement = (
                (lambda state: worker(state, config=args.replacement_worker_config))
                if args.replacement_worker_config else None
            )
            exercise(lambda state: worker(state, config=args.worker_config), path / "workerd", signer, replacement)
            print("workerd managed activation passed")
