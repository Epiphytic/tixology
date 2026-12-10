"""Verify signed staged working-role qualification on disposable SQLite and workerd."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from run import ROOT, native, worker
from workflow_lifecycle_first_event import (
    BUILD, PACKAGES_ROUTE, PROJECT, QUALIFICATION, WORKFLOW, candidate,
    refused_pin, request,
)
from workflow_staged_builder_claim import retain_previous_pin
from workflow_build_dispatch_preview import artifact, commit_body, dispatch_body, start_body
from workflow_rework_profile import ISSUER, grant_request
from signing import build_signer

DIGEST = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
PACKAGE = ROOT / "crates/workflow/packages/predetermined-tree-lifecycle-working-preview.ttl"


def stage_working_package(send, *, allow_pin=False):
    earlier = retain_previous_pin(send)
    name = "working-role-admission-candidate"
    candidate(send, name)
    body = {"digest": DIGEST, "turtle": PACKAGE.read_text(), "staged_qualification": QUALIFICATION}
    staged = send("POST", PACKAGES_ROUTE, body)
    assert staged["status"] == "staged"
    assert staged["digest"] == DIGEST
    assert staged["version"] == "0.5.0-preview"
    assert send("POST", PACKAGES_ROUTE, body) == staged
    assert send("POST", PACKAGES_ROUTE, {
        **body, "turtle": body["turtle"] + "\n# graph-equivalent unqualified source\n",
    }, status=400) == {"error": "unrecognized staged lifecycle package source"}
    if not allow_pin:
        refused_pin(send, f"{PROJECT}/tasks/{name}", digest=DIGEST)
    assert send("GET", WORKFLOW) == earlier
    return staged["status"], staged["digest"], staged["version"], earlier["workflow"]["state"]


def builder_to_independent_dispatch(send):
    stage_working_package(send, allow_pin=True)
    name = "working-role-admission-candidate"
    node = f"{PROJECT}/tasks/{name}"
    workflow = node + "/workflow"
    attempt = workflow + "/attempts/1"
    send("POST", node + "/accept", {"workflow_digest": DIGEST, "enrollment_issuer": ISSUER})
    revision = send("GET", workflow)["work_revision"]
    send("POST", workflow + "/events", {
        "idempotency_key": "phase", "workflow_digest": DIGEST,
        "transition": BUILD + "accept-phase-transition", "expected_state": BUILD + "design-scoped",
        "expected_revision": revision, "expected_sequence": 1,
    }, actor=2)
    grants = send("POST", PROJECT + "/tasks/provision", grant_request(name, revision, digest=DIGEST),
                  actor=6, status=201)
    grant = grants["grants"][0]["id"]
    send("POST", workflow + "/events", {
        "idempotency_key": "enrollment", "workflow_digest": DIGEST,
        "transition": BUILD + "enroll-transition", "expected_state": BUILD + "enrollment",
        "expected_revision": revision, "expected_sequence": 2, "enrollment_grant_id": grant,
    }, actor=3)
    lease = send("POST", workflow + "/leases", {
        "idempotency_key": "builder-claim", "workflow_digest": DIGEST, "attempt": 1,
        "role": BUILD + "builder", "expected_state": BUILD + "ready", "expected_revision": revision,
        "expected_sequence": 3, "expected_generation": 0, "lease_seconds": 60, "enrollment_grant_id": grant,
    }, actor=3)
    start = {**start_body(DIGEST, revision, grant, lease, "start"),
             "expected_state": BUILD + "claimed", "expected_sequence": 4}
    start_raw = send("POST", attempt + "/start", start, actor=3, raw=True)
    started = json.loads(start_raw)
    patch = artifact(1)
    submit = {**commit_body(DIGEST, revision, grant, lease, patch, "commit"),
              "expected_state": BUILD + "in-progress", "expected_sequence": 5,
              "lease_event_id": lease["event_id"], "start_event_id": started["event_id"]}
    send("POST", attempt + "/events", {**submit, "start_event_id": "another-start"}, actor=3, status=409)
    send("POST", attempt + "/events", {**submit, "expected_sequence": 6}, actor=3, status=409)
    send("POST", attempt + "/events", submit, actor=2, status=403)
    committed_raw = send("POST", attempt + "/events", submit, actor=3, raw=True)
    committed = json.loads(committed_raw)
    assert send("GET", workflow)["workflow"]["state"] == BUILD + "committed"
    dispatch = {**dispatch_body(DIGEST, revision, committed, patch, "dispatch"),
                "expected_state": BUILD + "committed", "expected_sequence": 6}
    send("POST", attempt + "/dispatch", dispatch, actor=3, status=403)
    send("POST", attempt + "/dispatch", {**dispatch, "artifact_sha256": "0" * 64}, actor=2, status=409)
    dispatched_raw = send("POST", attempt + "/dispatch", dispatch, actor=2, raw=True)
    assert send("POST", attempt + "/events", submit, actor=3, raw=True) == committed_raw
    assert send("POST", attempt + "/dispatch", dispatch, actor=2, raw=True) == dispatched_raw
    assert send("POST", attempt + "/start", start, actor=3, raw=True) == start_raw
    state = send("GET", workflow, actor=2)
    assert state["workflow"]["state"] == BUILD + "ontology-ready"
    assert [event["sequence"] for event in state["receipts"]] == list(range(1, 7))
    assert state["receipts"][-1]["event_id"] == json.loads(dispatched_raw)["event_id"]
    return state["workflow"]["state"], [event["transition"] for event in state["receipts"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["native", "workerd", "both"], default="both")
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--working", action="store_true")
    args = parser.parse_args()
    exercise = builder_to_independent_dispatch if args.working else stage_working_package
    signer = build_signer()
    results = []
    with TemporaryDirectory(prefix="workflow-staged-working-roles-") as temp:
        root = Path(temp)
        if args.host in ("native", "both"):
            with native(root / "sqlite", executable=args.native_bin, workflow_role_preview=True) as origin:
                results.append(exercise(request(origin, signer)))
            print("SQLite signed 0.5 staging and pin fence passed")
        if args.host in ("workerd", "both"):
            with worker(root / "workerd", config=args.worker_config) as origin:
                results.append(exercise(request(origin, signer)))
            print("workerd signed 0.5 staging and pin fence passed")
    if len(results) == 2:
        assert results[0] == results[1]


if __name__ == "__main__":
    main()
