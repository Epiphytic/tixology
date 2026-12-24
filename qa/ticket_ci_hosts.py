"""Check CI state against signed requests on disposable local hosts."""
import argparse
from hashlib import sha256
import json
import subprocess
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
from threading import Barrier
from time import monotonic, sleep, time

from run import ROOT, cargo_target, native, suite_worker
from signing import OPERATOR, build_signer
from workflow_rework_profile import signed
from workflow_handoff_notification import project_db


def exercise(origin, signer, assignment_signer):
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
    dispatch = send("GET", detail + "/dispatch")
    assert dispatch["state"] == "waiting_for_listener"
    assert [item["check_id"] for item in dispatch["checks"]] == ["second", "first"]
    assert len({item["operation_id"] for item in dispatch["checks"]}) == 2
    assert send("GET", detail + "/dispatch") == dispatch
    attempts = detail + "/attempts"
    for attempt in range(1, 3):
        run = f"run-{attempt}"
        send("POST", attempts, {"run_id": run, "check_id": "first", "attempt": attempt})
        send("POST", f"{attempts}/{run}", {"state": "leased", "generation": 2147483648}, expect=400)
        send("POST", f"{attempts}/{run}", {"state": "leased", "generation": attempt})
        send("POST", f"{attempts}/{run}", {"state": "running", "generation": attempt})
        send("POST", f"{attempts}/{run}", {"state": "timeout", "generation": attempt})
    page = send("GET", attempts + "?limit=1")
    assert page["attempts"][0]["state"] == "timeout"
    assert page["attempts"][0]["listener_claimed"] == 0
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
    execution = {
        "devcontainer": {"repository": "example/tool", "commit": "f" * 40,
                         "version": "1", "platform": "fixture"},
        "image": "sha256:" + "e" * 64, "error_tail_limit": 10, "approval": "9" * 64,
    }
    execution_digest = "d" * 64  # CI-07 lock plan digest, distinct from task plan and bundle digests.
    configured = {**plan_input, "checks": maximum, "optional_checks": ["check-31"],
                  "execution": execution, "execution_sha256": execution_digest}
    send("POST", "/ci/plans", {**configured, "execution": {**execution, "approval": "invalid"}}, expect=400)
    send("POST", "/ci/plans", {**configured, "optional_checks": [item["check_id"] for item in maximum]},
         expect=400)
    maximum_plan = send("POST", "/ci/plans", configured)
    maximum_selection = {**selection, "plan_sha256": maximum_plan["plan_sha256"],
                         "operation_key": "maximum", "check_ids": [item["check_id"] for item in maximum]}
    assert len(send("POST", route, maximum_selection)["checks"]) == len(maximum)
    maximum_detail = route + "/" + send("POST", route, maximum_selection)["request_id"]
    policy = send("GET", maximum_detail + "/dispatch")["checks"]
    assert policy[0]["required"] == 1 and policy[-1]["required"] == 0
    send("POST", route, {**maximum_selection, "operation_key": "missing-required",
                        "check_ids": maximum_selection["check_ids"][1:]}, expect=400)
    limit_time = monotonic() - started
    send("POST", route, {**maximum_selection, "check_ids": maximum_selection["check_ids"] + ["extra"]},
         expect=400)
    send("GET", route + "?limit=101", expect=400)
    assert len(send("GET", route + "?limit=100")["requests"]) == 3
    print(f"32-check plan approval and submission completed in {limit_time:.3f}s", flush=True)
    send("POST", "/nodes", {"id": "ci-gate", "path": "/task/ci-gate/", "title": "CI completion gate"}, expect=201)
    gate_plan = send("POST", "/ci/plans", {**configured, "policy_sha256": "0" * 64})
    gate_lease = send("POST", "/tasks/ci-gate/claim", {"lease_seconds": 120})
    gate_request = send("POST", "/tasks/ci-gate/ci/requests", {
        "revision": gate_lease["revision"], "plan_sha256": gate_plan["plan_sha256"],
        "check_ids": maximum_selection["check_ids"],
    })
    def assert_gate_blocks_completion():
        closed = send("POST", "/tasks/ci-gate/complete", {"token": gate_lease["token"]}, expect=409)
        assert closed["error"] == "required CI checks have not passed"

    assert_gate_blocks_completion()
    send("POST", f"/tasks/ci-gate/ci/requests/{gate_request['request_id']}/reruns",
         {"run_id": "a" * 64}, expect=409)
    send("POST", "/tasks/ci-gate/ci/requests", {
        "revision": gate_lease["revision"], "plan_sha256": plan["plan_sha256"],
        "check_ids": ["first", "second"],
    })
    assert_gate_blocks_completion()
    return dispatch_claims(send, assignment_signer, execution)


def dispatch_claims(send, assignment_signer, execution):
    listener = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    registration = {
        "id": "fixture-listener", "principal": listener, "npub": npub(listener),
        "issuer_principal": OPERATOR, "issuer_npub": npub(OPERATOR),
        "audience": "fixture-host", "capacity": 1, "generation": 1,
        "archive_retention_seconds": 600, "lease_seconds": 6,
        "bindings": [{
            "project": "ci-fixture", "policy_sha256": "c" * 64,
            "check": "check-0", "platform": "fixture", "image": "sha256:" + "e" * 64,
        }],
    }
    ready = {"listener": registration["id"], "generation": 1}
    send("POST", "/ci/ready", ready, actor=2, expect=403)
    send("POST", "/ci/listeners", registration, actor=2, expect=403)
    send("POST", "/ci/listeners", {**registration, "npub": npub(OPERATOR)}, expect=400)
    send("POST", "/ci/listeners", registration)
    assert send("POST", "/ci/listeners", registration) == registration
    send("POST", "/ci/ready", ready, actor=3, expect=403)
    offer = send("POST", "/ci/ready", ready, actor=2)
    assert offer["execution"] == execution and offer["execution_sha256"] == "d" * 64
    assignment = offer["assignment"]
    assert assignment["binding"] == registration["bindings"][0]
    assert offer["attempt"] == 1 and offer["operation_id"].endswith(".0")
    assert assignment["request_sha256"] == sha256(json.dumps(
        offer["request"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()).hexdigest()

    claim = ci_claim(assignment, assignment_signer, listener)
    altered = {**claim, "assignment": {**assignment, "audience": "other"}}
    send("POST", "/ci/claim", altered, actor=2, expect=403)
    replay_start = monotonic()
    with ThreadPoolExecutor(4) as pool:
        responses = list(pool.map(lambda _: send("POST", "/ci/claim", claim, actor=2), range(4)))
    assert responses == [{"assignment": assignment}] * 4
    print(json.dumps({"concurrent_claims": 4, "server_claim_replay_ms":
                      round((monotonic() - replay_start) * 1000, 3)}), flush=True)
    assert send("POST", "/ci/ready", ready, actor=2)["assignment"] is None
    detail = "/tasks/task/ci/requests/" + offer["request"]["request_id"]
    attempt = detail + "/attempts/" + assignment["run"]
    assert send("GET", attempt)["state"] == "leased"
    assert send("GET", detail + "/attempts")["attempts"][0]["listener_claimed"] == 1
    send("POST", attempt, {"state": "running", "generation": 1}, expect=403)
    send("POST", "/ci/update", {"run_id": assignment["run"], "state": "running", "generation": 1},
         actor=2)
    send("POST", "/ci/listeners", {**registration, "generation": 2})
    send("POST", "/ci/claim", claim, actor=2, expect=409)
    send("POST", "/ci/update", {"run_id": assignment["run"], "state": "running", "generation": 1},
         actor=2, expect=409)
    assert send("POST", "/ci/ready", {**ready, "generation": 2}, actor=2)["assignment"] is None

    return offer, attempt, ready, registration


def recover_dispatch(origin, signer, assignment_signer, recovery):
    def send(method, path, body=None, **options):
        return signed(origin, signer, method, "/projects/ci-fixture" + path, body, **options)

    offer, attempt, ready, registration = recovery
    assignment = offer["assignment"]
    listener = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    assert send("GET", attempt)["state"] == "running"
    sleep(max(0, assignment["expires_at"] / 1000 - time()) + 0.1)
    next_ready = {**ready, "generation": 2}
    retry = send("POST", "/ci/ready", next_ready, actor=2)
    assert retry["operation_id"] == offer["operation_id"] and retry["attempt"] == 2
    assert retry["assignment"]["run"] != assignment["run"]
    assert retry["assignment"]["generation"] == 2
    send("POST", "/ci/claim", ci_claim(retry["assignment"], assignment_signer, listener), actor=2)
    assert send("GET", attempt)["state"] == "timeout"

    def fail(run):
        send("POST", "/ci/update", {"run_id": run, "state": "infrastructure_error",
                                     "generation": 2}, actor=2)

    dispatch = f"/tasks/{offer['request']['ticket']}/ci/requests/{offer['request']['request_id']}/dispatch"

    def status_of(attempt_offer):
        return next(check for check in send("GET", dispatch)["checks"]
                    if check["run_id"] == attempt_offer["assignment"]["run"])

    fail(retry["assignment"]["run"])
    assert status_of(retry)["retry_exhausted"] is False
    last = send("POST", "/ci/ready", next_ready, actor=2)
    assert last["operation_id"] == offer["operation_id"] and last["attempt"] == 3
    send("POST", "/ci/claim", ci_claim(last["assignment"], assignment_signer, listener), actor=2)
    fail(last["assignment"]["run"])
    terminal = status_of(last)
    assert terminal["state"] == "infrastructure_error" and terminal["retry_exhausted"] is True
    send("POST", "/ci/update", {"run_id": retry["assignment"]["run"], "state": "infrastructure_error",
                                 "generation": 2}, actor=2, expect=409)
    assert send("POST", "/ci/ready", next_ready, actor=2)["assignment"] is None

    sys.path.insert(0, str(ROOT/"docs/ci-migration"))
    from claims import collect
    from observations import reconcile
    before = monotonic()
    pins = collect(lambda path: send("GET", path), "ci-fixture", "task",
                   offer["request"]["request_id"], page_size=1)
    assert [json.loads(line)["job"] for line in pins] == [
        item["assignment"]["run"] for item in (offer, retry, last)]
    assert reconcile(pins, [], [])["missing"] == 3
    print(f"3 claims including retries reconciled in {monotonic()-before:.3f}s", flush=True)

    stopping = {**registration, "generation": 3, "lease_seconds": 60}
    send("POST", "/ci/listeners", stopping)
    next_ready["generation"] = 3
    digest = offer["request"]["plan_sha256"]
    checks = [f"check-{i}" for i in range(31)]
    submitted = {}
    for task in ("stale-stop", "operator-stop", "listener-stop", "next"):
        send("POST", "/nodes", {"id": task, "path": f"/task/{task}/", "title": task}, expect=201)
        send("POST", f"/tasks/{task}/ci/requests",
             {"revision": 1, "plan_sha256": digest, "check_ids": checks})
        submitted[task] = monotonic()

    def claim_task(task):
        offered = send("POST", "/ci/ready", next_ready, actor=2)
        assert offered["assignment"] is not None, (task, offered)
        assert offered["request"]["ticket"] == task
        run = offered["assignment"]
        send("POST", "/ci/claim", ci_claim(run, assignment_signer, listener), actor=2)
        elapsed = (monotonic() - submitted[task]) * 1000
        print(json.dumps({"task": task, "submit_ack_to_claim_ack_ms": round(elapsed, 3)}), flush=True)
        assert send("POST", "/ci/ready", next_ready, actor=2)["assignment"] is None
        path = f"/tasks/{task}/ci/requests/{offered['request']['request_id']}/attempts/{run['run']}"
        return path, {"run_id": run["run"], "generation": 3}

    stale_path, stale = claim_task("stale-stop")
    send("POST", "/ci/update", {**stale, "state": "running"}, actor=2)
    send("PATCH", "/nodes/stale-stop", {"expected_version": 1, "title": "Changed"})
    send("POST", "/ci/update", {**stale, "state": "running"}, actor=2, expect=409)
    send("POST", "/ci/update", {**stale, "state": "infrastructure_error"}, actor=2)
    assert send("GET", stale_path)["state"] == "infrastructure_error"
    assert send("GET", stale_path.split("/attempts/")[0] + "/dispatch")["state"] == "superseded"

    operator_path, operator = claim_task("operator-stop")
    send("POST", operator_path, {"generation": 3, "state": "cancelled"})
    assert send("POST", "/ci/ready", next_ready, actor=2)["assignment"] is None
    confirmed = send("POST", "/ci/update", {**operator, "state": "cancelled"}, actor=2)
    assert send("POST", "/ci/update", {**operator, "state": "cancelled"}, actor=2) == confirmed

    _, stopped = claim_task("listener-stop")
    send("POST", "/ci/update", {**stopped, "state": "cancelled"}, actor=2)
    claim_task("next")


def ci_claim(assignment, assignment_signer, listener):
    # Preserve the CI-06 serialization order independently of the HTTP response order.
    assignment = {key: assignment[key] for key in (
        "listener", "actor", "audience", "generation", "sequence", "run",
        "binding", "request_sha256", "issued_at", "expires_at",
    )}
    assignment["binding"] = {key: assignment["binding"][key] for key in (
        "project", "policy_sha256", "check", "platform", "image",
    )}
    digest = sha256(b"tixology/agentd/ci-assignment/v1\0" + json.dumps(
        assignment, separators=(",", ":")
    ).encode()).digest()

    def signature(actor, principal):
        request = {"actor": principal, "permission": "execute",
                   "grant_digest": list(sha256(assignment["binding"]["project"].encode()).digest()),
                   "envelope_digest": list(digest)}
        return json.loads(subprocess.check_output(
            [assignment_signer, str(actor)], input=json.dumps(request).encode(),
        ))

    return {"assignment": assignment, "issuer": signature(1, OPERATOR),
             "listener": signature(2, listener)}


def npub(principal):
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    bits = f"{int(principal, 16):0256b}" + "0000"
    words = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    hrp = [ord(c) >> 5 for c in "npub"] + [0] + [ord(c) & 31 for c in "npub"]
    checksum = 1
    for word in hrp + words + [0] * 6:
        high = checksum >> 25
        checksum = ((checksum & 0x1ffffff) << 5) ^ word
        for j, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if (high >> j) & 1:
                checksum ^= generator
    checksum ^= 1
    return "npub1" + "".join(alphabet[w] for w in words + [(checksum >> i) & 31 for i in range(25, -1, -5)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("sqlite", "workerd"))
    args = parser.parse_args()
    signer = build_signer()
    manifest = ROOT / "qa/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest, "--example",
                    "ci_assignment_sign"], check=True)
    assignment_signer = cargo_target(manifest) / "debug/examples/ci_assignment_sign"
    for label, launch in (("sqlite", native), ("workerd", suite_worker())):
        if args.host is not None and args.host != label:
            continue
        with tempfile.TemporaryDirectory(prefix=f"ticket-ci-{label}-") as state:
            with launch(Path(state), crash_on_exit=True) as origin:
                print(label, flush=True)
                recovery = exercise(origin, signer, assignment_signer)
            if label == "sqlite":
                with project_db(state) as db:
                    try:
                        with db:
                            db.execute("INSERT INTO task_state(task_id,completed_at) VALUES ('ci-gate',1) "
                                       "ON CONFLICT(task_id) DO UPDATE SET completed_at=1")
                            db.execute("UPDATE nodes SET task_open=0 WHERE id='ci-gate'")
                    except sqlite3.IntegrityError as error:
                        assert str(error) == "required CI checks have not passed"
                    else:
                        raise AssertionError("ledger allowed direct closeout")
                    assert db.execute("SELECT task_open FROM nodes WHERE id='ci-gate'").fetchone() == (1,)
                    assert db.execute("SELECT completed_at FROM task_state WHERE task_id='ci-gate'").fetchone() in (
                        None, (None,),
                    )
            with launch(Path(state)) as origin:
                recover_dispatch(origin, signer, assignment_signer, recovery)


if __name__ == "__main__":
    main()
