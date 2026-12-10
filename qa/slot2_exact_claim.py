"""Verify exact claim selection and replay on disposable signed HTTP hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial
import http.client
import json
import os
from pathlib import Path
import tempfile
from threading import Barrier
from time import monotonic, sleep
from urllib.parse import urlsplit

from run import native, worker
from signing import OPERATOR, authorize
from workflow_rework_profile import signed

PROJECT = "/projects/slot2-exact-claim"
BUILDER = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
OTHER = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
SPLIT = "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
BRANCH = "/task/reserved/"
TARGET = BRANCH + "target/"


def discard_claim_response(origin, signer, body):
    route = PROJECT + "/tasks/target/claim"
    payload = json.dumps(body, separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json",
               "Authorization": authorize(signer, origin, "POST", route, payload, f"{2:064x}")}
    destination = urlsplit(origin)
    with closing(http.client.HTTPConnection(destination.hostname, destination.port, timeout=10)) as conn:
        conn.request("POST", route, payload, headers)
        # Observe the commit without delivering the token or claim receipt to the caller.
        with conn.getresponse() as response:
            assert response.status == 200, response.status


def exercise(origin, signer, *, baseline=False):
    def send(method, path, *args, **kwargs):
        return signed(origin, signer, method, PROJECT + path, *args, **kwargs)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    for grant, actor, branch, actions in (
        ("slot2", BUILDER, BRANCH, ["read", "claim"]),
        ("other", OTHER, "/task/", ["read", "claim", "approve"]),
        ("split-read", SPLIT, BRANCH, ["read"]),
        ("split-claim", SPLIT, BRANCH, ["claim"]),
    ):
        send("POST", "/grants", {
            "id": grant, "parent_id": "root-task", "recipient": actor, "branch": branch,
            "actions": actions, "delegable": False,
        }, expect=201)
    for task, path, priority in (("target", TARGET, 0),
                                 ("earlier", BRANCH + "earlier/", 100),
                                 ("outside", "/task/outside/", 100)):
        send("POST", "/nodes", {"id": task, "path": path, "title": task, "priority": priority}, expect=201)

    def status(task):
        return send("GET", f"/tasks/{task}/status")

    def claim(task, body, *, actor=2, expect=200, raw=False):
        return send("POST", f"/tasks/{task}/claim", body, actor=actor, expect=expect, raw=raw)

    def unchanged(before):
        assert all(status(task) == state for task, state in before.items())

    before = {task: status(task) for task in ("target", "earlier", "outside")}
    ready = send("GET", "/tasks/ready", actor=2)
    assert [row["id"] for row in ready] == ["earlier", "target"]
    if baseline:
        discard_claim_response(origin, signer, {"lease_seconds": 900})
        acquired = status("target")
        assert acquired["status"] == "claimed"
        claim("target", {"lease_seconds": 900}, expect=409)
        assert status("target") == acquired
        unchanged({task: before[task] for task in ("earlier", "outside")})
        return

    exact = {"operation_id": "a" * 64, "path": TARGET, "signer": BUILDER, "grant": "slot2",
             "version": ready[1]["version"], "previous_generation": None}
    body = {"lease_seconds": 900, "exact": exact}

    for path in ("/tasks/claim-next", "/tasks/target/force"):
        send("POST", path, body, actor=2, expect=400)
        unchanged(before)
    for malformed in (body | {"linked_intake": True}, body | {"exact": None},
                      body | {"exact": {key: value for key, value in exact.items()
                                        if key != "previous_generation"}}):
        claim("target", malformed, expect=400)
        unchanged(before)
    for fields in ({"path": BRANCH + "earlier/"}, {"version": exact["version"] + 1},
                   {"previous_generation": "f" * 64}, {"grant": "other"}):
        claim("target", body | {"exact": exact | fields}, expect=409)
        unchanged(before)
    claim("target", body, actor=3, expect=403)
    denial = claim("outside", body | {"exact": exact | {"path": "/task/outside/"}}, expect=404)
    assert claim("absent", body, expect=404) == denial
    claim("target", body | {"exact": exact | {"signer": SPLIT, "grant": "split-claim"}},
          actor=4, expect=409)
    unchanged(before)

    discard_claim_response(origin, signer, body)
    acquired = status("target")
    assert acquired["status"] == "claimed" and acquired["claimant"] == BUILDER

    gate = Barrier(2)

    def recover(_):
        gate.wait(timeout=10)
        return claim("target", body, raw=True)

    with ThreadPoolExecutor(max_workers=2) as callers:
        left, right = callers.map(recover, range(2))
    assert left == right
    recovered = json.loads(left)
    assert recovered["task"]["id"] == "target"
    assert recovered["generation"] == acquired["generation"]
    assert recovered["expires_at"] == acquired["expires_at"]
    assert recovered["claim_grant_id"] == "slot2"
    enrolled = send("GET", "/tasks/target/claim-enrollment?grant=slot2"
                    f"&generation={recovered['generation']}&claim_id={recovered['claim_id']}", actor=2)
    assert enrolled["grant"]["recipient"] == BUILDER and enrolled["grant"]["branch"] == BRANCH
    claim("target", body | {"lease_seconds": 899}, expect=409)
    claim("target", body | {"exact": exact | {"operation_id": "b" * 64}}, expect=409)
    claim("earlier", body | {"exact": exact | {"path": BRANCH + "earlier/"}}, expect=409)
    unchanged(before | {"target": acquired})

    send("POST", "/tasks/target/heartbeat",
         {"token": recovered["token"], "lease_seconds": 3600}, actor=2)
    renewed = status("target")
    assert renewed["expires_at"] > acquired["expires_at"]
    assert claim("target", body) == recovered | {"expires_at": renewed["expires_at"]}
    assert status("target") == renewed

    review = "/tasks/target/detached-review"
    submission = "release-exact-claim"
    send("POST", f"{review}/submit", {
        **{key: recovered[key] for key in ("token", "claim_id", "generation", "revision")},
        "operation_id": submission, "artifact_head": "b" * 40, "evidence": "Fixture verification",
    }, actor=2)
    held = send("POST", f"{review}/acquire", {"handoff_operation_id": submission,
                "operation_id": "acquire-exact-review", "lease_seconds": 900}, actor=3)
    send("POST", f"{review}/decision", {"handoff_operation_id": submission,
         "operation_id": "return-exact-ticket", "review_generation": held["review_generation"],
         "decision": "changes_requested", "evidence": "Fixture rework"}, actor=3)
    reopened = status("target")
    assert reopened["status"] == "open"
    claim("target", body, expect=409)
    [ready_again] = [row for row in send("GET", "/tasks/ready", actor=2) if row["id"] == "target"]
    replacement_exact = exact | {"operation_id": "c" * 64, "version": ready_again["version"]}
    claim("target", body | {"exact": replacement_exact}, expect=409)
    unchanged(before | {"target": reopened})
    replacement = claim("target", body | {"exact": replacement_exact | {
        "previous_generation": recovered["generation"],
    }})
    assert replacement["generation"] != recovered["generation"]
    claim("target", body, expect=409)

    send("POST", "/tasks/target/complete",
         {"token": replacement["token"], "revision": replacement["revision"]}, actor=2)
    settled = status("target")
    assert settled["status"] == "completed"
    claim("target", body, expect=409)
    unchanged(before | {"target": settled})

    early = exact | {"operation_id": "d" * 64, "path": ready[0]["path"], "version": ready[0]["version"]}
    short = {"lease_seconds": 1, "exact": early}
    expired = claim("earlier", short)
    deadline = monotonic() + 10
    while status("earlier")["status"] == "claimed" and monotonic() < deadline:
        sleep(0.05)
    assert status("earlier") == before["earlier"]
    claim("earlier", short, expect=409)
    unchanged(before | {"target": settled})
    fresh = claim("earlier", {"lease_seconds": 900, "exact": early | {
        "operation_id": "e" * 64, "previous_generation": expired["generation"],
    }})
    assert fresh["generation"] != expired["generation"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--baseline", action="store_true")
    options = parser.parse_args()
    for key in list(os.environ):
        if key.startswith("TIXOLOGY_"):
            del os.environ[key]
    with tempfile.TemporaryDirectory(prefix="slot2-exact-claim-") as directory:
        root = Path(directory)
        os.environ["XDG_CONFIG_HOME"] = str(root / "config")
        os.environ["XDG_STATE_HOME"] = str(root / "state")
        os.environ["CLOUDFLARE_DEV_REGISTRY_PATH"] = str(root / "registry")
        os.environ["CLOUDFLARE_CF_FETCH_ENABLED"] = "false"
        host = (partial(native, executable=options.native) if options.host == "native"
                else partial(worker, config=options.worker_config))
        with host(root / "server") as origin:
            exercise(origin, options.signer.resolve(), baseline=options.baseline)
    print(f"Signed {'baseline' if options.baseline else 'exact claim'} passed on {options.host}")
