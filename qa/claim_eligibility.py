"""Exercise signed claim eligibility with synthetic trusted sessions."""

import sys
from pathlib import Path
from time import perf_counter

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/native/scripts"))

from host_placement import race_hosts
from manifest_registry import public
from signing import OPERATOR, build_signer
from slot2_exact_claim import signed


def exercise(origin, signer):
    race_hosts(origin, signer)
    project = "/projects/claim-eligibility"
    worker = public(signer, 2)
    session = public(signer, 3)
    policy = "/eligibility-policy"
    route = policy + "/sessions/" + session

    def send(method, path, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, project + path, body, actor=actor, expect=expect)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    for id, recipient in (("worker", worker), ("session", session)):
        send("POST", "/grants", {"id": id, "parent_id": "root-task", "recipient": recipient,
                                 "branch": "/task/", "actions": ["read", "write", "claim"]}, expect=201)
    definition = {"type": "label", "matching": "any", "mode": "mandatory", "allowed_values": ["metal", "cpu"]}
    update = {"version": 1, "expected_revision": 0, "fields": {"project.renderer": definition}}
    send("PUT", policy, update)
    document = {"execution_requirements": {"project.renderer": "metal"}}
    send("POST", "/nodes", {"id": "build", "path": "/task/build/", "title": "Build fixture",
                             "document": document}, expect=201)
    send("POST", "/nodes", {"id": "outside", "path": "/task/outside/", "title": "Other protected fixture",
                             "document": document}, expect=201)
    assert send("GET", "/tasks/ready", actor=3) == []
    selection = {"version": 1, "capabilities": {"project.renderer": "metal"}, "ignore_preferences": True}
    for actor in (1, 2, 3):
        send("POST", "/tasks/build/claim", {"lease_seconds": 60, "worker_selection": selection},
             actor=actor, expect=409)
    assert send("POST", "/tasks/claim-next", {"lease_seconds": 60}, actor=3) is None
    attestation = {"worker": worker, "branch": "/task/build/", "policy_revision": 1,
                   "capabilities": {"project.renderer": "metal"}, "ttl_seconds": 45}
    send("PUT", route, attestation, actor=3, expect=403)
    approved = send("PUT", route, attestation)
    send("PUT", route, attestation, expect=409)
    ready = send("GET", "/tasks/ready", actor=3)
    assert [ticket["id"] for ticket in ready] == ["build"]
    send("POST", "/tasks/outside/claim", {"lease_seconds": 60}, actor=3, expect=409)
    start = perf_counter()
    for _ in range(20):
        assert [ticket["id"] for ticket in send("GET", "/tasks/ready", actor=3)] == ["build"]
    print(f"20 signed protected ready scans over two tasks: {(perf_counter() - start) * 1000:.1f} ms")

    send("PUT", "/nodes/build", {"expected_version": 1, "document": {}}, actor=3, expect=409)
    send("POST", "/tasks/build/reassign", {"assignee": worker})
    claim = send("POST", "/tasks/build/claim", {"lease_seconds": 900}, actor=3)
    resumed = send("POST", "/tasks/claim-next", {"lease_seconds": 60}, actor=3)
    assert resumed["generation"] == claim["generation"]
    assert resumed["resumed"]

    assert claim["expires_at"] <= approved["expires_at"]
    checkpoint = {key: claim[key] for key in ("token", "claim_id", "generation", "revision")}
    checkpoint.update(operation_id="protected-checkpoint", progress={
        "expected_sequence": 0, "completed": ["Checked fixture"], "remaining": [],
        "next_action": "Verify fixture", "failed_attempts": [], "blockers": [],
        "verification": [], "state": {"dirty": False},
    })
    checkpoint_route = "/tasks/build/detached-review/checkpoint"
    saved = send("POST", checkpoint_route, checkpoint, actor=3)
    send("POST", checkpoint_route, checkpoint | {"token": "0" * 64}, actor=3, expect=409)
    assert send("POST", checkpoint_route, checkpoint, actor=3) == saved

    denied_review = send("POST", "/tasks/build/turn", {"token": claim["token"], "claim": claim["claim_id"],
                         "turn_id": "protected-review", "comment": "Review fixture", "state": "in_progress",
                         "revision": claim["revision"], "review_ready": {"generation": claim["generation"],
                                                                         "artifact_head": "a" * 40}},
                         actor=3, expect=409)
    assert "does not support protected claim eligibility" in denied_review["error"]

    renewed = send("POST", "/tasks/build/heartbeat", {"token": claim["token"], "lease_seconds": 900}, actor=3)
    assert renewed["expires_at"] <= approved["expires_at"]
    child = "/task/build/child/"
    handoff = {"parent_id": "build", "idempotency_key": "trusted-handoff", "assignee": session,
               "task": {"id": "child", "path": child, "title": "Protected child", "document": document},
               "grants": [{"id": "child-session", "parent_id": "root-task", "branch": child,
                           "actions": ["read", "claim"]}]}
    offered = send("POST", "/tasks/handoff", handoff, expect=201)
    assert offered["task"]["status"] == "ready"
    assert offered["task"]["assignee"] == worker
    send("POST", "/tasks/child/claim", {"lease_seconds": 60}, actor=3)
    catalog = "/tasks/build/secrets?lease_generation=" + claim["generation"]
    assert send("GET", catalog, actor=3) == {"catalog": []}
    send("GET", catalog, actor=2, expect=403)
    send("POST", route + "/revoke")
    denial = send("GET", catalog, actor=3, expect=403)
    assert denial["code"] == "WORKER_INELIGIBLE", denial
    assert send("GET", catalog, actor=2, expect=403) == {"error": "permission denied"}

    send("POST", checkpoint_route, checkpoint, actor=3, expect=409)
    assert send("POST", "/tasks/handoff", handoff, expect=201)["task"]["status"] == "blocked"
    send("POST", "/tasks/build/heartbeat", {"token": claim["token"], "lease_seconds": 60}, actor=3, expect=409)
    send("POST", "/tasks/build/force", {"lease_seconds": 60}, actor=3, expect=409)
    assert send("POST", "/tasks/claim-next", {"lease_seconds": 60}, actor=3) is None

    wrong = public(signer, 4)
    send("POST", "/grants", {"id": "wrong", "parent_id": "root-task", "recipient": wrong,
                             "branch": "/task/", "actions": ["read", "write", "claim"]}, expect=201)
    send("PUT", policy + "/sessions/" + wrong, attestation | {"capabilities": {"project.renderer": "cpu"}})
    send("POST", "/tasks/build/claim", {"lease_seconds": 60}, actor=4, expect=409)

    next_session = public(signer, 5)
    next_route = policy + "/sessions/" + next_session
    send("PUT", next_route, attestation)
    send("POST", "/tasks/build/claim", {"lease_seconds": 60}, actor=5, expect=404)
    send("POST", "/grants", {"id": "next", "parent_id": "root-task", "recipient": next_session,
                             "branch": "/task/", "actions": ["read", "write", "claim"]}, expect=201)
    exact = {"lease_seconds": 60, "exact": {"operation_id": "c" * 64, "path": "/task/build/",
             "signer": next_session, "grant": "next", "version": send("GET", "/nodes/build")["version"],
             "previous_generation": claim["generation"]}}
    acquired = send("POST", "/tasks/build/claim", exact, actor=5)
    assert send("POST", "/tasks/build/claim", exact, actor=5) == acquired
    active_catalog = "/tasks/build/secrets?lease_generation=" + acquired["generation"]
    assert send("GET", active_catalog, actor=5) == {"catalog": []}
    send("POST", "/grants/worker/revoke")
    assert send("GET", active_catalog, actor=5, expect=403)["code"] == "WORKER_INELIGIBLE"
    send("POST", "/tasks/build/claim", exact, actor=5, expect=409)
    send("POST", "/tasks/build/heartbeat", {"token": acquired["token"], "lease_seconds": 60},
         actor=5, expect=409)
    send("POST", "/grants", {"id": "new-worker", "parent_id": "root-task", "recipient": worker,
                             "branch": "/task/", "actions": ["read", "write", "claim"]}, expect=201)
    assert send("POST", "/tasks/claim-next", {"lease_seconds": 60}, actor=5)["generation"] != acquired["generation"]
    send("PUT", policy, update | {"expected_revision": 1})
    send("POST", "/tasks/build/claim", {"lease_seconds": 60}, actor=5, expect=409)
    send("POST", "/nodes", {"id": "plain", "path": "/task/plain/", "title": "Unprotected fixture"}, expect=201)
    plain_claim = send("POST", "/tasks/claim-next", {"lease_seconds": 60}, actor=5)
    assert plain_claim["task"]["id"] == "plain"
    send("POST", "/grants/new-worker/revoke")
    assert send("POST", "/tasks/plain/heartbeat", {"token": plain_claim["token"], "lease_seconds": 60},
                actor=5)["generation"] == plain_claim["generation"]



def exercise_limits(origin, signer):
    project = "/projects/claim-eligibility-limits"
    worker, session = public(signer, 2), public(signer, 3)

    def send(method, route, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, project + route, body, actor=actor, expect=expect)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    for id, recipient in (("worker", worker), ("session", session)):
        send("POST", "/grants", {"id": id, "recipient": recipient, "parent_id": "root-task",
                                 "branch": "/task/", "actions": ["read", "claim"]}, expect=201)
    keys = ["harness", "host.arch", "host.os", "llm", "network", "sandbox"]
    keys.extend(f"project.key-{i:02}" for i in range(26))
    alternatives = [f"fixture-{i:02}" for i in range(16)]
    definitions = {key: {"type": "label", "mode": "mandatory", "matching": "any",
                         "allowed_values": alternatives} for key in keys}
    send("PUT", "/eligibility-policy", {"version": 1, "expected_revision": 0, "fields": definitions})
    send("POST", "/nodes", {"id": "limit", "path": "/task/limit/", "title": "Policy limits",
                             "document": {"execution_requirements": {key: alternatives for key in keys}}},
         expect=201)
    send("PUT", "/eligibility-policy/sessions/" + session,
         {"worker": worker, "branch": "/task/limit/", "policy_revision": 1,
          "capabilities": {key: alternatives[-1] for key in keys}, "ttl_seconds": 3600})
    start = perf_counter()
    for _ in range(20):
        assert [row["id"] for row in send("GET", "/tasks/ready", actor=3)] == ["limit"]
    print(f"20 signed ready scans at 32 fields and 16 alternatives: {(perf_counter() - start) * 1000:.1f} ms")
    claim = send("POST", "/tasks/limit/claim", {"lease_seconds": 60}, actor=3)
    catalog = "/tasks/limit/secrets?lease_generation=" + claim["generation"]
    start = perf_counter()
    for _ in range(20):
        assert send("GET", catalog, actor=3) == {"catalog": []}
    print(f"20 signed delivery-catalog checks at 32 fields and 16 alternatives: {(perf_counter() - start) * 1000:.1f} ms")
    for field, original, replacement in (("llm", 4, 6), ("host.os", 5, 7)):
        ticket = field.replace(".", "-")
        scoped = f"/task/{ticket}/"
        send("POST", "/nodes", {"id": ticket, "path": scoped, "title": field,
                                 "document": {"execution_requirements": {field: alternatives[0]}}},
             expect=201)

        def attest(actor, capability):
            identity = public(signer, actor)
            send("POST", "/grants", {"id": f"session-{actor}", "recipient": identity,
                                    "parent_id": "root-task", "branch": scoped,
                                    "actions": ["read", "claim"]}, expect=201)
            route = "/eligibility-policy/sessions/" + identity
            send("PUT", route, {"worker": worker, "branch": scoped, "policy_revision": 1,
                                "capabilities": {field: capability}, "ttl_seconds": 60})
            return route

        route = attest(original, alternatives[0])
        claim = send("POST", f"/tasks/{ticket}/claim", {"lease_seconds": 30}, actor=original)
        catalog = f"/tasks/{ticket}/secrets?lease_generation=" + claim["generation"]
        assert send("GET", catalog, actor=original) == {"catalog": []}
        # A replacement environment has a different attested model or host.
        send("POST", route + "/revoke")
        attest(replacement, alternatives[1])
        assert send("GET", catalog, actor=original, expect=403)["code"] == "WORKER_INELIGIBLE"
        send("POST", f"/tasks/{ticket}/claim", {
            "lease_seconds": 30, "worker_selection": {
                "version": 1, "capabilities": {field: alternatives[0]}, "ignore_preferences": True,
            },
        }, actor=replacement, expect=409)
        assert send("GET", catalog, actor=replacement, expect=403) == {"error": "permission denied"}



def main():
    import argparse
    from tempfile import TemporaryDirectory
    from run import native, suite_worker

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=("native", "workerd"))
    parser.add_argument("--native-bin", type=Path)
    args = parser.parse_args()
    signer = build_signer()
    host = native if args.host == "native" else suite_worker()
    options = {"executable": args.native_bin} if args.host == "native" else {}
    with TemporaryDirectory(prefix="claim-eligibility-") as directory:
        with host(directory, **options) as origin:
            exercise(origin, signer)
            exercise_limits(origin, signer)


if __name__ == "__main__":
    main()
