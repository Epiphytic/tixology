"""Verify scheduled phase capacity and retry fencing on both local signed hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic, sleep, time
from unittest.mock import patch

from rdf_revision_index import latest_schema_version
from run import native, worker
from signing import OPERATOR, build_signer
from workflow_lifecycle_first_event import BRANCH, BUILD, PACKAGES_ROUTE, PROJECT, QUALIFICATION, REVIEWER, request
from workflow_merge_recovery import PACKAGE as MERGE_RECOVERY_PACKAGE
from workflow_phased_coordinator import PACKAGE, claim_request, enroll
from workflow_rework_profile import BUILDER, ISSUER, signed as signed_request
from workflow_staged_integration import approve_and_claim, check_schema, prepare
from workflow_staged_working_roles import WORKING_ROLE_PACKAGE

PHASES = PROJECT + "/phases"
RELEASE = PHASES + "/release/schedule"


def seed(send, package=PACKAGE):
    send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, status=201)
    send("POST", PHASES, {"id": "release", "path": BRANCH}, status=201)
    send("POST", PHASES + "/release/accept", {"tasks": []})
    for name, recipient, actions, delegable in (
        ("phase-reviewer", REVIEWER, ["read", "approve"], False),
        ("observer", BUILDER, ["read"], False),
        ("issuer", ISSUER, ["read", "claim", "write"], True),
    ):
        send("POST", PROJECT + "/grants", {
            "id": name, "parent_id": "root-task", "recipient": recipient, "branch": BRANCH,
            "actions": actions, "delegable": delegable,
        }, status=201)
    send("POST", PHASES + "/authority", {"grant": "phase-reviewer"}, status=201)
    send("POST", PACKAGES_ROUTE, {
        "digest": package.digest, "turtle": package.source.read_text(),
        "staged_qualification": QUALIFICATION,
    })


def policy(send, route=RELEASE, *, parallelism=1, build=1, review=1, integration=1, retries=3):
    return send("POST", route, {
        "parallelism": parallelism, "build_limit": build, "review_limit": review,
        "integration_limit": integration, "aging_seconds": 60, "expiry_retry_limit": retries,
    })


def subphase(send, name):
    path = BRANCH + name + "/"
    send("POST", PHASES, {"id": name, "path": path}, status=201)
    send("POST", PHASES + f"/{name}/accept", {"tasks": []})
    policy(send, PHASES + f"/{name}/schedule")
    return path


def wait_until(timestamp):
    sleep(max(0, timestamp / 1_000_000 - time()) + 0.03)


def nested_limits(host, options, state, signer, package):
    with host(state, **options) as origin:
        send = request(origin, signer)
        seed(send, package)
        nested = subphase(send, "a")
        sibling = subphase(send, "b")
        policy(send, parallelism=2, build=2, retries=1)

        first = enroll(send, "first", nested, package=package)
        second = enroll(send, "second", nested, package=package)
        elsewhere = enroll(send, "sibling", sibling, package=package)
        outer = enroll(send, "outer", package=package)
        send("POST", RELEASE + "/listeners", {"stage": "build", "seconds": 60}, actor=3)
        before = send("GET", RELEASE, actor=3)
        assert before["idle_listeners"] == [{"stage": "build", "count": 1}], before
        assert [row["task_id"] for row in before["ready"]] == [first[0], second[0], elsewhere[0], outer[0]], before
        assert all(row["claim_role"] == BUILD + "builder" and row["expected_state"] == BUILD + "ready"
                   for row in before["ready"]), before
        first_route, first_body = claim_request(first, seconds=12)
        first_body["workflow_digest"] = package.digest
        receipt = send("POST", first_route, first_body, actor=3, raw=True)
        second_route, second_body = claim_request(second)
        second_body["workflow_digest"] = package.digest
        error = send("POST", second_route, second_body, actor=3, status=409)
        assert "capacity" in error["error"], error
        assert send("GET", RELEASE, actor=3)["idle_listeners"] == []
        other_route, other_body = claim_request(elsewhere)
        other_body["workflow_digest"] = package.digest
        send("POST", other_route, other_body, actor=3)
        outer_route, outer_body = claim_request(outer)
        outer_body["workflow_digest"] = package.digest
        outer_denial = send("POST", outer_route, outer_body, actor=3, status=409)
        assert outer_denial["error"] == "workflow phase schedule capacity is occupied", outer_denial
        occupancy = send("GET", RELEASE, actor=3)["occupancy"]
        assert occupancy == {"active": 2, "build": 2, "review": 0, "integration": 0}, occupancy
        for task, path, priority in (
            ("blocked-head", BRANCH + "a/blocked-head/", 255),
            ("eligible-tail", "/task/eligible-tail/", 1),
        ):
            send("POST", PROJECT + "/nodes", {
                "id": task, "path": path, "title": task, "priority": priority,
            }, status=201)
            send("POST", PROJECT + f"/tasks/{task}/accept", {})
        assert [row["id"] for row in send("GET", PROJECT + "/tasks/ready")] == ["eligible-tail"]
        lease = send("POST", PROJECT + "/tasks/claim-next", {"lease_seconds": 15})
        assert lease["task"]["id"] == "eligible-tail", lease
        wait_until(json.loads(receipt)["expires_at"])
        alert = send("GET", RELEASE, actor=3)["expiry_alerts"]
        assert alert == [{"task_id": "first", "stage": "build", "role": BUILD + "builder",
                          "expired_leases": 1}], alert
        retry = {**first_body, "expected_generation": 1, "expected_sequence": 4,
                 "idempotency_key": "retry-first", "expected_state": BUILD + "claimed"}
        error = send("POST", first_route, retry, actor=3, status=409)
        assert "expiry retry limit" in error["error"], error
        assert send("POST", first_route, first_body, actor=3, raw=True) == receipt
        send("POST", second_route, second_body, actor=3)
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert send("POST", first_route, first_body, actor=3, raw=True) == receipt
        assert send("GET", RELEASE, actor=3)["expiry_alerts"] == alert
    return occupancy, alert


def cross_stage(host, options, state, signer, package):
    with host(state, **options) as origin:
        signed = request(origin, signer)
        seed(signed, package)
        policy(signed)
        blocker = PROJECT + "/tasks/ordinary-blocker"
        signed("POST", PROJECT + "/nodes", {
            "id": "ordinary-blocker", "path": BRANCH + "ordinary-blocker/", "title": "Competing builder",
        }, status=201)
        signed("POST", blocker + "/accept", {})
        claim_path = blocker + "/claim"
        competing = {}
        for stage in ("review", "integration"):
            name = f"competing-{stage}"
            signed("POST", PROJECT + "/nodes", {
                "id": name, "path": BRANCH + name + "/", "title": name,
            }, status=201)
            route = PROJECT + "/tasks/" + name
            signed("POST", route + "/accept", {})
            competing[stage] = route

        def send(method, route, body=None, *, actor=1, status=200, raw=False):
            if method == "POST" and package == PACKAGE and route.endswith("/dispatch") and actor == 2:
                body, actor = {**body, "dispatch_grant_id": "root-task"}, 1
            if method == "POST" and status == 200:
                stage = next((name for name in competing if route.endswith(f"/{name}-leases")), None)
                if stage:
                    rival = competing.pop(stage)
                    active = signed("POST", rival + "/claim", {"lease_seconds": 15})
                    error = signed(method, route, body, actor=actor, status=409)
                    assert error == {"error": "workflow phase schedule capacity is occupied"}, error
                    signed("POST", rival + "/complete", {"token": active["token"]})
            answer = signed(method, route, body, actor=actor, status=status, raw=raw)
            if method == "POST" and status == 200:
                if route.endswith("/review-leases"):
                    error = signed("POST", claim_path, {"lease_seconds": 15}, status=409)
                    assert "capacity" in error["error"], error
                    assert signed("GET", RELEASE)["occupancy"]["review"] == 1
                if route.endswith("/integration-leases"):
                    error = signed("POST", claim_path, {"lease_seconds": 15}, status=409)
                    assert "capacity" in error["error"], error
                    assert signed("GET", RELEASE)["occupancy"]["integration"] == 1
            return answer

        case = prepare(send, package=package,
                       intake_setup=lambda client, _: enroll(client, "scheduled-review", package=package))
        result = approve_and_claim(send, case, state)
        merge = result["merge"]
        wait_until((result["approval_at"] // 1_000_000 + 1) * 1_000_000)
        merge["proof"]["reported_merged_at"] = int(time())
        receipt = send("POST", result["merge_route"], merge, actor=8, raw=True)
        assert signed("GET", RELEASE)["occupancy"]["active"] == 0
        other = PROJECT + "/tasks/racing-builder"
        signed("POST", PROJECT + "/nodes", {
            "id": "racing-builder", "path": BRANCH + "racing-builder/", "title": "Racing builder",
        }, status=201)
        signed("POST", other + "/accept", {})
        barrier = Barrier(2)

        def claim_racing(route):
            barrier.wait(timeout=5)
            return signed_request(origin, signer, "POST", route, {"lease_seconds": 15}, expect=(200, 409))

        with ThreadPoolExecutor(max_workers=2) as pool:
            contested = list(pool.map(claim_racing, [claim_path, other + "/claim"]))
        assert sum("token" in outcome for outcome in contested) == 1, contested
        assert sum(outcome.get("error") == "workflow phase schedule capacity is occupied"
                   for outcome in contested) == 1, contested
        assert signed("GET", RELEASE)["occupancy"]["build"] == 1
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert send("POST", result["merge_route"], merge, actor=8, raw=True) == receipt
    return json.loads(receipt)["to_state"]


def downstream_priority(host, options, state, signer, package):
    with host(state, **options) as origin:
        send = request(origin, signer)
        seed(send, package)
        policy(send)
        for task in ("ordinary", "prerequisite", "urgent"):
            enroll(send, task, package=package)
        for task, priority in (("ordinary", 200), ("urgent", 255)):
            send("PATCH", PROJECT + f"/nodes/{task}", {
                "expected_version": send("GET", PROJECT + f"/nodes/{task}")["version"], "priority": priority,
            })
        for task in ("dependent-a", "dependent-b"):
            send("POST", PROJECT + "/nodes", {
                "id": task, "path": BRANCH + task + "/", "title": task, "priority": 170,
            }, status=201)
            send("POST", PROJECT + "/edges", {
                "from_id": task, "to_id": "prerequisite", "kind": "depends_on",
            }, status=201)
        expected = ["urgent", "prerequisite", "ordinary"]
        ready = send("GET", RELEASE, actor=3)["ready"]
        assert [row["task_id"] for row in ready] == expected, ready
        assert (ready[1]["assigned_priority"], ready[1]["effective_priority"],
                ready[1]["downstream_count"]) == (10, 340, 2), ready
        queue = PROJECT + "/workflow/dispatch?phase=release&stage=build"
        dispatched = send("GET", queue, actor=3)["tasks"]
        assert [row["task_id"] for row in dispatched] == expected, dispatched
        claim = send("POST", PROJECT + "/workflow/dispatch/claim", {
            "phase": "release", "stage": "build", "lease_seconds": 60,
            "operation_key": "priority-claim",
        }, actor=3)
        assert claim["task_id"] == "urgent", claim
        return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", required=True, type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    signer = args.signer or build_signer()
    hosts = [(native, {"executable": args.native_bin.resolve(strict=True)})]
    if args.worker_config:
        hosts.append((worker, {"config": args.worker_config.resolve(strict=True)}))
    results = []
    with TemporaryDirectory(prefix="phase-schedule-") as directory:
        root = Path(directory)
        with patch.dict(os.environ, {
            "XDG_CONFIG_HOME": directory, "XDG_STATE_HOME": directory,
            "CLOUDFLARE_CF_FETCH_ENABLED": "false", "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"),
        }):
            for host, options in hosts:
                started = monotonic()
                host_results = []
                scenarios = (
                    (downstream_priority, PACKAGE),
                    (nested_limits, PACKAGE),
                    (nested_limits, MERGE_RECOVERY_PACKAGE),
                    (cross_stage, PACKAGE),
                    (cross_stage, WORKING_ROLE_PACKAGE),
                )
                for scenario, package in scenarios:
                    state = root / f"{host.__name__}-{scenario.__name__}-{package.digest[:8]}"
                    host_results.append(scenario(host, options, state, signer, package))
                    check_schema(state, latest_schema_version())
                results.append(host_results)
                print(f"{host.__name__}: five signed scenarios across three staged profiles passed "
                      f"in {monotonic() - started:.2f}s", flush=True)
    assert all(result == results[0] for result in results)


if __name__ == "__main__":
    main()
