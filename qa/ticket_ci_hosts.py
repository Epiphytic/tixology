"""Check CI state against signed requests on disposable local hosts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
from threading import Barrier
from time import monotonic

from run import native, worker
from signing import OPERATOR, build_signer
from workflow_rework_profile import signed


def exercise(origin, signer):
    def send(method, path, body=None, **options):
        return signed(origin, signer, method, "/projects/ci-fixture" + path, body, **options)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    send("POST", "/nodes", {"id": "task", "path": "/task/task/", "title": "CI fixture"}, expect=201)
    send("POST", "/nodes", {"id": "other", "path": "/task/other/", "title": "Other fixture"}, expect=201)
    send("POST", "/grants", {
        "id": "reader", "parent_id": "root-task",
        "recipient": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        "branch": "/task/task/", "actions": ["read"], "delegable": False,
    }, expect=201)
    plan_input = {
        "repository": "example/project", "head": "a" * 40, "tree": "b" * 40,
        "policy_sha256": "c" * 64, "execution_sha256": "d" * 64,
        "checks": [
            {"check_id": "first", "version": "1", "kind": "command", "argv": ["fixture"]},
            {"check_id": "second", "version": "1", "kind": "command", "argv": ["fixture"]},
        ],
    }
    send("POST", "/ci/plans", plan_input, actor=2, expect=403)
    plan = send("POST", "/ci/plans", plan_input)
    route = "/tasks/task/ci/requests"
    selection = {"revision": 1, "plan_sha256": plan["plan_sha256"],
                 "check_ids": ["second", "first"], "operation_key": "fixture"}
    send("POST", route, selection, actor=2, expect=403)
    send("POST", route, {**selection, "revision": 2}, expect=409)
    send("PATCH", "/nodes/other", {"expected_version": 1, "title": "Edited fixture"})
    other_route = "/tasks/other/ci/requests"
    send("POST", other_route, {**selection, "operation_key": "other"}, expect=409)
    closing = {**selection, "revision": 2, "operation_key": "other"}
    lease = send("POST", "/tasks/other/claim", {"lease_seconds": 120})
    closing["revision"] = lease["revision"]
    historical = send("POST", other_route, closing)
    historical_detail = other_route + "/" + historical["request_id"]
    historical_attempts = historical_detail + "/attempts"
    send("POST", historical_attempts, {"run_id": "closing", "check_id": "first", "attempt": 1})
    send("POST", "/tasks/other/complete", {"token": lease["token"]})
    send("POST", other_route, {**closing, "operation_key": "closed"}, expect=409)
    send("POST", historical_attempts + "/closing", {"state": "leased", "generation": 1}, expect=409)
    send("POST", historical_attempts + "/closing", {"state": "cancelled", "generation": 0})
    assert send("GET", historical_detail) == historical
    assert send("POST", other_route, closing) == historical

    workers = 8
    barrier = Barrier(workers)

    def submit(_index):
        barrier.wait(timeout=10)
        return send("POST", route, selection)

    started = monotonic()
    with ThreadPoolExecutor(workers) as pool:
        results = list(pool.map(submit, range(workers)))
    elapsed = monotonic() - started
    request = results[0]
    assert results == [request] * workers
    assert send("GET", route, actor=2)["requests"] == [request]
    send("GET", route, actor=3, expect=404)
    detail = route + "/" + request["request_id"]
    send("GET", detail.replace("/task/", "/other/"), expect=404)
    assert [check["check_id"] for check in request["checks"]] == ["second", "first"]
    send("POST", route, {**selection, "check_ids": ["first", "second"]}, expect=409)
    assert send("GET", detail + "/plan", actor=2) == plan_input
    attempts = detail + "/attempts"
    for attempt in range(1, 3):
        run = f"run-{attempt}"
        send("POST", attempts, {"run_id": run, "check_id": "first", "attempt": attempt})
        send("POST", f"{attempts}/{run}", {"state": "leased", "generation": attempt})
        send("POST", f"{attempts}/{run}", {"state": "running", "generation": attempt})
        send("POST", f"{attempts}/{run}", {"state": "timeout", "generation": attempt})
    page = send("GET", attempts + "?limit=1")
    assert page["attempts"][0]["state"] == "timeout"
    page = send("GET", attempts + f'?limit=1&after={page["next_cursor"]}')
    assert page["attempts"][0]["run_id"] == "run-2" and page["next_cursor"] is None
    send("POST", detail + "/runs", {}, expect=503)
    send("POST", attempts, {"run_id": "run-3", "check_id": "first", "attempt": 3})
    superseded = attempts + "/run-3"
    send("POST", superseded, {"state": "leased", "generation": 3})
    replacement_plan = send("POST", "/ci/plans", {**plan_input, "execution_sha256": "e" * 64})
    replacement = send("POST", route, {**selection, "plan_sha256": replacement_plan["plan_sha256"],
                                        "operation_key": "replacement"})
    assert replacement["request_id"] != request["request_id"]
    assert send("POST", route, selection) == request
    send("POST", route, {**selection, "operation_key": "new-key"}, expect=409)
    send("POST", superseded, {"state": "running", "generation": 3}, expect=409)
    send("POST", superseded, {"state": "cancelled", "generation": 4}, expect=409)
    send("POST", superseded, {"state": "cancelled", "generation": 3})
    send("POST", attempts, {"run_id": "run-4", "check_id": "first", "attempt": 4}, expect=409)
    assert len(send("GET", attempts)["attempts"]) == 3
    assert send("GET", route)["requests"] == [request, replacement]
    print(f"8 concurrent signed submissions replayed one request in {elapsed:.3f}s", flush=True)
    maximum = [{"check_id": f"check-{i}", "kind": "command", "version": "1",
                "argv": ["fixture"]} for i in range(32)]
    started = monotonic()
    maximum_plan = send("POST", "/ci/plans", {**plan_input, "checks": maximum})
    maximum_selection = {**selection, "plan_sha256": maximum_plan["plan_sha256"],
                         "operation_key": "maximum", "check_ids": [item["check_id"] for item in maximum]}
    assert len(send("POST", route, maximum_selection)["checks"]) == len(maximum)
    limit_time = monotonic() - started
    send("POST", route, {**maximum_selection, "check_ids": maximum_selection["check_ids"] + ["extra"]},
         expect=400)
    send("GET", route + "?limit=101", expect=400)
    assert len(send("GET", route + "?limit=100")["requests"]) == 3
    print(f"32-check plan approval and submission completed in {limit_time:.3f}s", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("sqlite", "workerd"))
    args = parser.parse_args()
    signer = build_signer()
    for label, launch in (("sqlite", native), ("workerd", worker)):
        if args.host is not None and args.host != label:
            continue
        with tempfile.TemporaryDirectory(prefix=f"ticket-ci-{label}-") as state:
            with launch(Path(state)) as origin:
                print(label, flush=True)
                exercise(origin, signer)


if __name__ == "__main__":
    main()
