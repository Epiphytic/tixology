"""Rehearse shared root budgets on signed local SQLite and workerd."""
import argparse
import os
from hashlib import sha256
from time import monotonic
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier

from run import native, suite_worker
from signing import build_signer
from workflow_dispatch import CLAIM, REVIEWER, call_body
from workflow_lifecycle_first_event import BRANCH, PROJECT, QUALIFICATION, request
from workflow_phased_coordinator import DIGEST, PACKAGE, claim_request, enroll
from workflow_schedule import policy, seed, wait_until
from workflow_staged_integration import prepare

BUDGET = PROJECT + "/tasks/budget-root/workflow/budget"
POLICY = {
    "build_attempts": 3, "review_attempts": 3, "integration_attempts": 3,
    "retries": 2, "children": 1, "depth": 3,
    "total": {"tokens": 100, "cost_micros": 45, "seconds": 25},
    "per_claim": {"tokens": 60, "cost_micros": 30, "seconds": 15},
}


def contend(call, labels):
    barrier = Barrier(len(labels))

    def start(label):
        barrier.wait(timeout=5)
        return call(label)

    with ThreadPoolExecutor(max_workers=len(labels)) as pool:
        return list(pool.map(start, labels))


def task_budget(task):
    return PROJECT + f"/tasks/{task}/workflow/budget"


def add_phase(api, phase, branch):
    base = PROJECT + "/phases"
    api("POST", base, {"id": phase, "path": branch}, status=201)
    api("POST", f"{base}/{phase}/accept", {"tasks": []})
    policy(api, f"{base}/{phase}/schedule", parallelism=2, build=2)


def ordinary_budget_queue(api, root_path):
    for task, branch, priority in [
        ("legacy-blocked", root_path, 255), ("legacy-unrelated", "/task/", 1),
    ]:
        api("POST", PROJECT + "/nodes", {
            "id": task, "path": f"{branch}{task}/", "title": task, "priority": priority,
        }, status=201)
        api("POST", PROJECT + f"/tasks/{task}/accept", {})
    ready = api("GET", PROJECT + "/tasks/ready")
    assert [row["id"] for row in ready] == ["legacy-unrelated"], ready
    explained = api("GET", PROJECT + "/tasks/ready?explain=1")
    assert [row["task"]["id"] for row in explained["tasks"]] == ["legacy-unrelated"], explained
    why = api("GET", PROJECT + "/tasks/legacy-blocked/why")
    assert not why["eligible"] and "managed_workflow" in {row["code"] for row in why["blockers"]}, why
    api("POST", PROJECT + "/tasks/legacy-blocked/claim", {"lease_seconds": 30}, status=409)
    legacy = api("POST", PROJECT + "/tasks/claim-next", {"lease_seconds": 30})
    assert legacy["task"]["id"] == "legacy-unrelated", legacy


def exercise(host, path, signer):
    state = path / "project"
    root_path = BRANCH + "budget-root/"
    phase_by_task = {"first": "budget-a", "second": "budget-b",
                     "control-a": "normal-a", "control-b": "normal-b"}
    with host(state, crash_on_exit=True) as origin:
        api = request(origin, signer)
        seed(api)
        policy(api, parallelism=5, build=5)
        for name in ("budget-a", "budget-b", "normal-a", "normal-b"):
            add_phase(api, name, (root_path if name.startswith("budget") else BRANCH) + name + "/")
        api("POST", PROJECT + "/nodes", {
            "id": "budget-root", "path": root_path, "title": "Root budget",
        }, status=201)
        api("POST", BUDGET, POLICY, actor=3, status=403)
        api("POST", BUDGET, POLICY)
        api("POST", BUDGET, {**POLICY, "depth": 4}, status=409)
        ordinary_budget_queue(api, root_path)
        contexts = {}
        for task, phase in phase_by_task.items():
            branch = (root_path if phase.startswith("budget") else BRANCH) + phase + "/"
            contexts[task] = enroll(api, task, branch)

        def claim(task, key=None, seconds=10, status=200):
            return api("POST", CLAIM, {
                **call_body(key or task, task=task), "phase": phase_by_task[task],
                "lease_seconds": seconds,
            }, actor=3, status=status)

        controls = contend(claim, ["control-a", "control-b"])
        assert {r["task_id"] for r in controls} == {"control-a", "control-b"}, controls

        assert claim("first", "oversized", seconds=16)["lease"] is None
        assert api("GET", BUDGET)["reservations"] == 0
        results = contend(claim, ["first", "second"])
        claimed, = [response for response in results if response["lease"]]
        assert sum(r["task_id"] is None for r in results) == 1, results
        task = claimed["task_id"]
        other = "second" if task == "first" else "first"
        snapshot = api("GET", BUDGET)
        assert snapshot["charged"] == POLICY["per_claim"] and snapshot["reservations"] == 1, snapshot
        direct, input = claim_request(contexts[other], seconds=4)
        assert "budget capacity" in api("POST", direct, input, actor=3, status=409)["error"]
        api("POST", PROJECT + "/grants", {
            "id": "child-reader", "parent_id": "root-task", "recipient": REVIEWER,
            "branch": root_path + phase_by_task[task] + f"/{task}/", "actions": ["read"], "delegable": False,
        }, status=201)
        api("GET", task_budget(task), actor=4, status=404)
        api("POST", "/".join([task_budget(task), "settlements"]), {
            "operation_key": "wrong", "lease_event_id": claimed["lease"]["event_id"],
            "generation": claimed["lease"]["generation"], "usage": None, "evidence": "9" * 64,
        }, actor=3, status=403)

        def scope(claimed):
            lease = claimed["lease"]
            return {"lease_event_id": lease["event_id"], "generation": lease["generation"]}

        def stop_body(claimed, turn, evidence, progress=None):
            return {**scope(claimed), "turn": turn, "evidence": evidence * 64, "verified_progress": progress}

        stops = task_budget(task) + "/stops"
        progress = stop_body(claimed, "progressed", "a", "b" * 64)
        assert api("POST", stops, progress)["action"] == "continue"
        diagnostic = stop_body(claimed, "one-diagnostic", "c", "b" * 64)
        diagnosed = api("POST", stops, diagnostic)
        assert diagnosed["action"] == "diagnose" and api("POST", stops, diagnostic) == diagnosed
        assert api("POST", stops, {**diagnostic, "turn": "worker-claim-progress"}, actor=3, status=403)
        unknown = {**scope(claimed), "operation_key": "unknown",
                   "usage": None, "evidence": "d" * 64}
        settlements = task_budget(task) + "/settlements"
        unknown_receipt = api("POST", settlements, unknown)

    # Both host storage and the signed supervisor operation survive the lost reply.
    with host(state) as origin:
        api = request(origin, signer)
        assert api("GET", BUDGET) == snapshot
        assert claim(task) == claimed
        assert api("POST", settlements, unknown) == unknown_receipt
        wait_until(claimed["lease"]["expires_at"])
        assert api("POST", settlements, {**unknown, "operation_key": "wrong-generation",
                                         "generation": 99}, status=409)["error"]
        assert claim(other)["lease"] is None  # expired, but actual usage is still unknown
        assert api("POST", stops, {**diagnostic, "turn": "expired"}, status=409)["error"]

        settled = {**unknown, "operation_key": "settled", "usage": {"tokens": 20, "cost_micros": 5, "seconds": 3}}
        api("POST", PROJECT + "/grants", {
            "id": "root-steward", "parent_id": "root-task", "recipient": REVIEWER,
            "branch": root_path, "actions": ["read", "write"], "delegable": False,
        }, status=201)
        receipt = api("POST", settlements, settled, actor=4)
        assert api("POST", settlements, settled, actor=4) == receipt
        api("POST", PROJECT + "/grants/root-steward/revoke")
        api("POST", settlements, settled, actor=4, status=403)
        api("POST", settlements, {**settled, "operation_key": "settled-again"}, status=409)
        assert api("GET", BUDGET)["charged"] == settled["usage"]
        reclaimed = claim(task, "fresh-generation", seconds=12)
        assert reclaimed["lease"]["generation"] == claimed["lease"]["generation"] + 1, reclaimed
        assert api("GET", BUDGET)["retries"] == 1
        schedule = PROJECT + f"/phases/{phase_by_task[task]}/schedule"
        assert api("GET", schedule)["occupancy"]["build"] == 1
        stale = api("POST", stops, {**diagnostic, "turn": "stale-generation"}, status=409)
        assert "retired generation" in stale["error"] or "inactive lease" in stale["error"]
        repeat = stop_body(reclaimed, "same-state", "e", "b" * 64)
        suspended = api("POST", stops, repeat)
        assert suspended["action"] == "suspend" and api("POST", stops, repeat) == suspended
        assert len(api("GET", stops)["stalls"]) == 1
        assert api("GET", schedule)["occupancy"]["build"] == 0
        api("POST", stops, {**repeat, "turn": "third"}, status=409)

        # Preserve the checkout marker and record the responsible owner. Scratch
        # is disposable and can be deleted after its only user closes it.
        checkout = path / "preserved-work"
        checkout.write_bytes(b"uncommitted patch\n")
        with TemporaryDirectory(dir=path, prefix="diagnostic-") as scratch:
            scratch_path = Path(scratch)
            (scratch_path / "temporary").write_text("probe")
        assert not scratch_path.exists()
        proof = {**scope(reclaimed), "resource": "checkout", "owner": "supervisor",
                 "evidence": sha256(checkout.read_bytes()).hexdigest(), "reason": "Uncommitted work remains"}
        retained = api("POST", task_budget(task) + "/retention", proof)
        assert len(api("GET", stops)["retained"]) == 1 and retained["evidence"] == proof["evidence"]
        assert checkout.read_bytes() == b"uncommitted patch\n"

        # This task is in the same owning phase as the now-suspended lease.
        branch = root_path + phase_by_task[task] + "/"
        enroll(api, "phase-peer", branch)
        phase_by_task["phase-peer"] = phase_by_task[task]
        api("POST", task_budget(task) + "/settlements", {
            **scope(reclaimed), "operation_key": "overrun", "usage": {"tokens": 120, "cost_micros": 25, "seconds": 6},
            "evidence": "f" * 64,
        })
        assert claim(other)["lease"] is None and claim("phase-peer")["lease"] is None
        assert api("GET", BUDGET)["charged"]["tokens"] == 140

        def finding(name, key="finding"):
            return api("POST", task_budget(name) + "/findings", {
                "operation_key": f"{key}-{name}", "capability": "https://example.test/capability/parser", "phase": "build", "class": "defect",
                "identity": "  Parser   stalls " if name == task else "parser STALLS",
                "revision": contexts[name][1], "evidence": ("1" if name == task else "2") * 64,
                "title": "Independent parser defect",
            })

        found = contend(finding, [task, other])
        assert sum(f["new_incident"] for f in found) == 1 and all(f["evidence_recorded"] for f in found), found
        assert found[0]["child_id"] == found[1]["child_id"] and found[0]["child_id"], found
        records = api("GET", BUDGET + "/findings")
        assert len(records["findings"]) == 1 and len(records["evidence"]) == 2
        assert api("GET", PROJECT + "/nodes/" + found[0]["child_id"])["id"] == found[0]["child_id"]
        api("POST", PROJECT + "/tasks/" + found[0]["child_id"] + "/claim", {"lease_seconds": 20}, status=409)
        assert finding(task) in found
        assert not finding(task, "dedup")["evidence_recorded"]
        # Overrun is local to this root. No budget was attached to the control.
        assert claim("control-a", "free-control")["lease"] is not None


def review_cycle(host, path, signer):
    with host(path) as origin:
        api = request(origin, signer)
        seed(api)
        policy(api)
        api("POST", PROJECT + "/nodes", {
            "id": "budget-root", "path": BRANCH + "budget-root/", "title": "Review-cycle budget",
        }, status=201)
        api("POST", BUDGET, {
            **POLICY, "review_attempts": 1, "retries": 0,
            "total": {"tokens": 1000, "cost_micros": 1000, "seconds": 1200},
            "per_claim": {"tokens": 60, "cost_micros": 30, "seconds": 300},
        })
        def send(method, route, body=None, *, actor=1, status=200, raw=False):
            if method == "POST" and route.endswith("/dispatch") and actor == 2:
                body, actor = {**body, "dispatch_grant_id": "root-task"}, 1
            return api(method, route, body, actor=actor, status=status, raw=raw)

        prepare(send, package=PACKAGE,
                intake_setup=lambda client, _: enroll(client, "reviewed", BRANCH + "budget-root/"))
        summary = api("GET", BUDGET)
        assert summary["attempts"] == {"build": 1, "review": 1, "integration": 0}, summary
        assert summary["reservations"] == 3, summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    options = parser.parse_args()
    host = (partial(native, executable=options.native_bin, workflow_role_preview=True)
            if options.host == "native"
            else partial(suite_worker(), config=options.worker_config, workflow_role_preview=True))
    started = monotonic()
    with TemporaryDirectory(prefix="tix-budget-") as root:
        settings = {
            "CLOUDFLARE_DEV_REGISTRY_PATH": str(Path(root) / "registry"),
            "CLOUDFLARE_CF_FETCH_ENABLED": "false",
            "WRANGLER_SEND_METRICS": "false",
            "TIXOLOGY_LIFECYCLE_WORKING_ROLES": "1",
            "TIXOLOGY_LIFECYCLE_PHASED_COORDINATOR": DIGEST,
            "TIXOLOGY_LIFECYCLE_HARNESS_REVISION": QUALIFICATION["harness_revision"],
            "TIXOLOGY_LIFECYCLE_HARNESS_SHA256": QUALIFICATION["harness_sha256"],
            "TIXOLOGY_LIFECYCLE_ENGINE_REVISION": QUALIFICATION["engine_revision"],
        }
        with patch.dict(os.environ, settings):
            signer = build_signer()
            exercise(host, Path(root), signer)
            review_cycle(host, Path(root) / "review-cycle", signer)
    print(f"{options.host}: signed root budget, stall and finding replay passed in {monotonic() - started:.2f}s")
