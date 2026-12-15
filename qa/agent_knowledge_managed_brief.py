"""Verify execution briefs for live staged workflow role leases."""

import argparse
from functools import partial
from hashlib import sha256
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, sleep, time_ns
from unittest.mock import patch

from agent_knowledge_brief import wire
from run import ROOT, native, suite_worker
from signing import build_signer
from workflow_build_dispatch_preview import start_body
from workflow_dispatch import CLAIM, call_body
from workflow_lifecycle_first_event import BUILD, PROJECT, QUALIFICATION, request
from workflow_phased_coordinator import PACKAGE, claim_request, enroll
from workflow_rework_profile import BUILDER
from workflow_schedule import policy, seed, subphase
from workflow_staged_integration import approve_and_claim, prepare


sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
import role_standby

FORMAT = "execution-brief-v1"
TASK = PROJECT + "/tasks/assignment"
BRIEF = TASK + "/execution-brief"
DOCUMENT = {
    "ticket_schema_version": 1,
    "issue_type": "bug",
    "required_skills": ["review-evidence"],
    "description": "Preserve exact output.",
    "criteria": ["Test newline handling."],
    "first_action": "Read the fixture.",
    "affected": {"files": ["src/output.rs"]},
    "required_references": [{"kind": "node", "id": "managed-specification"}],
    "workflow": {"role": "wrong-local-role", "steps": ["wrong-local-step"]},
}


def grant(send, id, recipient, branch, actions):
    send("POST", PROJECT + "/grants", {
        "id": id, "parent_id": "root-" + branch.split("/")[1],
        "recipient": recipient, "branch": branch, "actions": actions, "delegable": False,
    }, status=201)


def verify(send, task, lease, actor, *, expiring=False):
    workflow = send("GET", task + "/workflow", actor=actor)
    started = perf_counter()
    envelope = send("GET", task + "/execution-brief", actor=actor)
    duration_ms = (perf_counter() - started) * 1000
    payload = envelope["payload"]
    assert envelope == {"payload": payload, "sha256": sha256(wire(payload)).hexdigest()}
    assert payload["format"] == FORMAT and payload["project"] == PROJECT.split("/")[-1]
    assert payload["task"]["id"] == task.split("/")[-1]
    assert payload["revision"] == workflow["work_revision"] == lease["work_revision"]
    assert type(payload["generation"]) is int and payload["generation"] == lease["generation"]
    pin = payload["workflow"]
    assert pin["workflow_digest"] == workflow["workflow"]["digest"] == PACKAGE.digest
    assert pin["state"] == workflow["workflow"]["state"]
    assert pin["role"] == lease["role"]
    assert pin["lease_generation"] == lease["generation"]
    assert pin["lease_event_id"] == lease["event_id"]
    assert pin["lease_expires_at"] == lease["expires_at"]
    expected_steps = [step for step in workflow["steps"] if step["role"] == lease["role"]]
    assert pin["steps"] == expected_steps
    assert any(step.get("route") and step.get("lease_event_id") == lease["event_id"] for step in pin["steps"])
    assert "token" not in envelope and "token" not in payload and "token" not in pin
    # Pass the exact signed response through the real launcher. Keep the
    # original request count and test the launcher's lease and role checks.
    capabilities = send("GET", PROJECT + "/tasks/intake-capabilities", actor=actor)
    responses = {"/tasks/intake-capabilities": capabilities, task.removeprefix(PROJECT) + "/execution-brief": envelope}

    def read(command, method, route, **kwargs):
        assert (command, method) == ("request", "GET")
        return responses.pop(route)

    item = dict(lease, task_id=task.split("/")[-1], workflow_digest=PACKAGE.digest)
    with patch.object(role_standby, "read", side_effect=read):
        try:
            prompt = role_standby.managed_brief(item)
        except ValueError as error:
            assert expiring and "lease is expiring" in str(error), error
        else:
            assert not expiring and prompt.count(wire(payload).decode()) == 1
    assert not responses
    if not expiring:
        route = task + "/policy/check"
        check = {"generation": lease["generation"], "event_id": lease["event_id"],
                 "revision": lease["work_revision"], "access": "edit", "paths": ["src/output.rs"],
                 "unknown": False}
        result = send("POST", route, check, actor=actor)
        assert result["format"] == "path-policy-v1" and result["revision"] == payload["revision"]
        assert result["ready"] and result["paths"] == check["paths"]
        if task == TASK:
            assert result["requirements"] == payload["policy"]["requirements"]
        send("POST", route, check | {"generation": lease["generation"] + 1}, actor=actor, status=404)
        send("POST", route, check | {"event_id": "0" * 64}, actor=actor, status=404)
        send("POST", route, check | {"revision": check["revision"] + 1}, actor=actor, status=409)
    return payload, round(duration_ms, 2)


def assignment(send, _state):
    seed(send)
    policy(send, parallelism=2, build=2)
    send("POST", PROJECT + "/nodes", {
        "id": "managed-specification", "path": "/spec/managed/",
        "title": "Output specification", "document": {"description": "Keep the final newline."},
    }, status=201)
    send("POST", PROJECT + "/rules/output-pair/promote", {
        "expected_revision": 0, "selector": {"file": "src/output.rs"},
        "requirements": [{"kind": "paired_file_edit", "file": "tests/output.rs"}],
    }, status=201)
    grant(send, "specification", BUILDER, "/spec/managed/", ["read"])
    grant(send, "policy", BUILDER, "/spec/rules/output-pair/", ["read"])
    _, revision, enrollment_grant, _ = enroll(send, "assignment", document=DOCUMENT)
    send("GET", BRIEF, actor=3, status=404)
    claim = send("POST", CLAIM, call_body("acquire-managed", task="assignment"), actor=3)
    assert claim["task_id"] == "assignment"
    assert claim["work_revision"] == revision
    lease = claim["lease"] | {"work_revision": revision, "role": claim["role"]}
    payload, latency = verify(send, TASK, lease, 3)
    print(f"assignment: {len(wire(payload))} bytes, signed GET {latency:.2f} ms")
    capabilities = send("GET", PROJECT + "/tasks/intake-capabilities")
    assert capabilities["managed_execution_brief"] == FORMAT
    assert capabilities["project"] == payload["project"]
    assert payload["task"]["document"] == DOCUMENT
    requirements = payload["requirements"]
    assert requirements["source"] == {"ticket": "assignment", "revision": revision, "schema": "v1"}
    assert requirements["criteria"] == ["/task/document/criteria/0"]
    assert requirements["skills"] == ["/task/document/required_skills/0"]
    assert requirements["references"] == ["/references/0"]
    assert payload["progress"]["next_action"] == DOCUMENT["first_action"]
    rule = next(rule for rule in payload["rules"] if rule["id"] == "output-pair")
    assert any(requirement["file"] == "tests/output.rs" for requirement in rule["requirements"]), rule
    assert payload["references"][0]["document"]["description"] == "Keep the final newline."
    send("GET", BRIEF, actor=1, status=404)
    send("GET", BRIEF, actor=2, status=404)

    send("POST", PROJECT + "/grants/specification/revoke")
    assert send("GET", BRIEF, actor=3, status=409) == {
        "error": "required execution brief reference is unavailable",
    }
    grant(send, "restored-specification", BUILDER, "/spec/managed/", ["read"])
    assert verify(send, TASK, lease, 3)[0] == payload
    send("POST", TASK + "/comment", {"comment": "Remaining: check the output."})
    start = start_body(PACKAGE.digest, revision, enrollment_grant, lease, "start")
    send("POST", TASK + "/workflow/attempts/1/start", {
        **start, "expected_state": BUILD + "claimed", "expected_sequence": lease["sequence"] + 1,
    }, actor=3)
    resumed, _ = verify(send, TASK, lease, 3)
    assert resumed["progress"]["remaining"] == ["check the output."]
    assert resumed["requirements"] == requirements
    assert resumed["workflow"]["state"] == BUILD + "in-progress"
    send("POST", PROJECT + f"/grants/{enrollment_grant}/revoke", actor=6)
    send("GET", TASK + "/workflow", actor=3)
    send("GET", BRIEF, actor=3, status=404)

    context = enroll(send, "expiring", subphase(send, "expiry"))
    route, body = claim_request(context, seconds=3)
    short = send("POST", route, body, actor=3) | {
        "work_revision": body["expected_revision"], "role": body["role"],
    }
    expiring = PROJECT + "/tasks/expiring"
    verify(send, expiring, short, 3, expiring=True)
    sleep(max(0, (short["expires_at"] - time_ns() // 1_000) / 1_000_000) + 0.05)
    send("GET", expiring + "/execution-brief", actor=3, status=404)


def review_and_integrate(send, state):
    seed(send)
    policy(send)
    task = PROJECT + "/tasks/reviewed"
    seen = set()

    def with_brief(method, route, body=None, *, actor=1, status=200, raw=False):
        if method == "POST" and route.endswith("/dispatch") and actor == 2:
            body, actor = {**body, "dispatch_grant_id": "root-task"}, 1
        result = send(method, route, body, actor=actor, status=status, raw=raw)
        if method == "POST" and route.endswith("/review-leases") and status == 200 and not raw:
            lease = result | {"work_revision": body["expected_revision"], "role": body["role"]}
            payload, latency = verify(send, task, lease, actor)
            print(f"review: {len(wire(payload))} bytes, signed GET {latency:.2f} ms")
            artifact = payload["workflow"]["artifact"]
            evidence = send("GET", PROJECT + artifact["route"], actor=actor)
            assert evidence["event_id"] == artifact["event_id"] == body["artifact_event_id"]
            assert evidence["sha256"] == artifact["sha256"]
            requirements = payload["requirements"]
            assert requirements["source"] == {"ticket": "reviewed", "revision": lease["work_revision"], "schema": "v1"}
            assert requirements["criteria"] == ["/task/document/criteria/0"]
            assert requirements["skills"] == ["/task/document/required_skills/0"]
            assert requirements["file_policy"] == "/policy/requirements"
            assert b"review-evidence" not in wire(requirements)
            seen.add(lease["role"])
            send("GET", task + "/execution-brief", actor=3, status=404)
        return result

    case = prepare(
        with_brief, package=PACKAGE, intake_setup=lambda client, _: enroll(
            client, "reviewed", document={key: value for key, value in DOCUMENT.items() if key != "required_references"},
        ),
    )
    assert seen == {BUILD + "ontology-reviewer", BUILD + "technical-reviewer"}
    send("GET", task + "/execution-brief", actor=4, status=404)
    send("GET", task + "/execution-brief", actor=5, status=404)
    authorized = approve_and_claim(send, case, state)
    _, claim, actor, raw = authorized["claim"]
    lease = json.loads(raw) | {"work_revision": claim["expected_revision"], "role": BUILD + "integrator"}
    payload, latency = verify(send, task, lease, actor)
    artifact = payload["workflow"]["artifact"]
    assert artifact["event_id"] == case[3][BUILD + "submit-transition"]
    evidence = send("GET", PROJECT + artifact["route"], actor=actor)
    assert evidence["sha256"] == artifact["sha256"]
    print(f"integration: {len(wire(payload))} bytes, signed GET {latency:.2f} ms")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--host", choices=("native", "workerd"))
    target.add_argument("--native", type=Path)
    target.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    if args.native or args.host == "native":
        host = partial(native, executable=args.native.resolve() if args.native else None,
                       workflow_role_preview=True)
    else:
        host = partial(suite_worker(), config=args.worker_config.resolve() if args.worker_config else None,
                       workflow_role_preview=True)
    with TemporaryDirectory(prefix="ak06-managed-", dir=ROOT) as directory:
        with patch.dict(os.environ, {
            "CLOUDFLARE_CF_FETCH_ENABLED": "false",
            "CLOUDFLARE_DEV_REGISTRY_PATH": str(Path(directory) / "registry"),
            "npm_config_offline": "true",
            "TIXOLOGY_LIFECYCLE_WORKING_ROLES": "1",
            "TIXOLOGY_LIFECYCLE_PHASED_COORDINATOR": PACKAGE.digest,
            "TIXOLOGY_LIFECYCLE_HARNESS_REVISION": QUALIFICATION["harness_revision"],
            "TIXOLOGY_LIFECYCLE_HARNESS_SHA256": QUALIFICATION["harness_sha256"],
            "TIXOLOGY_LIFECYCLE_ENGINE_REVISION": QUALIFICATION["engine_revision"],
        }):
            signer = args.signer.resolve() if args.signer else build_signer()
            for exercise in (assignment, review_and_integrate):
                state = Path(directory) / exercise.__name__
                with host(state) as origin:
                    exercise(request(origin, signer), state)


if __name__ == "__main__":
    main()
