"""Exercise the staged lifecycle phase review and enrollment on disposable local hosts."""

import argparse
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic, time

from test_lifecycle_staged_admission import ACTIVATIONS, PACKAGES, PACKAGES_ROUTE
from rdf_revision_index import project_db, schema_version
from run import ROOT, native, worker
from signing import OPERATOR, build_signer
from workflow_preview_gate import BRANCH, BUILD, PROJECT, REVIEWER, signed
from workflow_rework_profile import ISSUER, grant_request


DIGEST = PACKAGES["predetermined-tree"][0]
SOURCE = ROOT / "crates/workflow/packages/predetermined-tree-lifecycle-preview.ttl"
TASK = PROJECT + "/tasks/lifecycle"
WORKFLOW = TASK + "/workflow"
EVENTS = WORKFLOW + "/events"
BUILDER = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
QUALIFICATION = {
    "harness_revision": "1" * 40,
    "harness_sha256": "2" * 64,
    "engine_revision": "3" * 40,
    "engine_version": "0.1.0",
}


def request(origin, signer):
    def send(method, route, body=None, *, actor=1, status=200, raw=False):
        return signed(origin, signer, method, route, body, actor=actor, expected=status, raw=raw)
    return send


def stage(send):
    return send("POST", PACKAGES_ROUTE, {
        "digest": DIGEST, "turtle": SOURCE.read_text(), "staged_qualification": QUALIFICATION,
    })


def seed(send):
    send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, status=201)
    send("POST", PROJECT + "/phases", {"id": "release", "path": BRANCH}, status=201)
    send("POST", PROJECT + "/phases/release/accept", {"tasks": []})
    candidate(send, "lifecycle")


def candidate(send, name):
    send("POST", PROJECT + "/nodes", {
        "id": name, "path": BRANCH + name + "/", "title": "Lifecycle candidate",
    }, status=201)


def refused_pin(send, task=TASK, digest=DIGEST):
    assert send("POST", task + "/accept", {"workflow_digest": digest}, status=400) == {
        "error": "unknown workflow package digest",
    }
    assert send("GET", task + "/workflow")["workflow"] is None


def first_event(send):
    send("POST", TASK + "/accept", {"workflow_digest": DIGEST, "enrollment_issuer": ISSUER})
    before = send("GET", WORKFLOW, actor=2)
    design = BUILD + "design-scoped"
    assert before["workflow"]["state"] == design
    (step,) = before["steps"]
    assert step == {
        "transition": BUILD + "accept-phase-transition",
        "role": BUILD + "phase-reviewer",
        "event": BUILD + "accept-phase",
        "operation": "reviewPhaseDependencies",
        "required_evidence": ["phaseReview"],
        "unavailable": None,
        "expected_sequence": 1,
    }
    body = {
        "idempotency_key": "phase-review", "workflow_digest": DIGEST,
        "transition": step["transition"], "expected_state": design,
        "expected_revision": before["work_revision"],
    }
    send("POST", EVENTS, body, actor=2, status=400)
    for sequence in (0, 2):
        send("POST", EVENTS, {**body, "expected_sequence": sequence}, actor=2, status=409)
    body["expected_sequence"] = 1
    send("POST", EVENTS, {**body, "expected_revision": body["expected_revision"] + 1}, actor=2, status=409)
    assert send("POST", EVENTS, body, actor=3, status=409)["error"] == (
        "staged lifecycle event requires phase reviewer authority"
    )
    assert send("POST", EVENTS, body, actor=1, status=409)["error"] == (
        "workflow lifecycle phase reviewer is not independent"
    )
    assert send("GET", WORKFLOW, actor=2) == before
    receipt = send("POST", EVENTS, body, actor=2, raw=True)
    send("POST", EVENTS, {**body, "expected_sequence": 2}, actor=2, status=409)
    send("POST", EVENTS, {**body, "idempotency_key": "second-review"}, actor=2, status=409)
    after = send("GET", WORKFLOW, actor=2)
    assert after["workflow"]["state"] == BUILD + "enrollment"
    (step,) = after["steps"]
    assert step == {
        "transition": BUILD + "enroll-transition",
        "role": BUILD + "builder",
        "event": BUILD + "enroll",
        "operation": "enrollWorktree",
        "required_evidence": ["worktreeEnrollment"],
        "unavailable": "enrollment_evidence_required",
        "expected_sequence": 2,
    }
    assert after["receipts"][0]["sequence"] == 1
    assert send("GET", PROJECT + "/tasks/ready") == []
    assert send("POST", TASK + "/claim", {"lease_seconds": 30}, status=409)
    return body, receipt, after


def enroll(send, revision):
    scope = grant_request("lifecycle", revision, digest=DIGEST)
    send("POST", PROJECT + "/tasks/provision", scope, actor=2, status=403)
    granted = send("POST", PROJECT + "/tasks/provision", scope, actor=6, status=201)
    body = {
        "idempotency_key": "enroll-worktree", "workflow_digest": DIGEST,
        "transition": BUILD + "enroll-transition", "expected_state": BUILD + "enrollment",
        "expected_revision": revision, "expected_sequence": 2,
        "enrollment_grant_id": granted["grants"][0]["id"],
    }
    send("POST", EVENTS, {**body, "expected_sequence": 1}, actor=3, status=409)
    send("POST", EVENTS, {**body, "expected_sequence": 3}, actor=3, status=409)
    send("POST", EVENTS, body, actor=2, status=403)
    send("POST", EVENTS, {**body, "expected_revision": revision + 1}, actor=3, status=409)
    assert len(send("GET", WORKFLOW, actor=3)["receipts"]) == 1
    receipt = send("POST", EVENTS, body, actor=3, raw=True)
    after = send("GET", WORKFLOW, actor=3)
    assert after["workflow"]["state"] == BUILD + "ready"
    assert [r["sequence"] for r in after["receipts"]] == [1, 2]
    (step,) = after["steps"]
    assert step["unavailable"] == "missing_adapter"
    assert "expected_sequence" not in step
    send("POST", EVENTS, {**body, "expected_sequence": 3}, actor=3, status=409)
    send("POST", EVENTS, {**body, "idempotency_key": "second-enrollment"}, actor=3, status=409)
    assert send("GET", PROJECT + "/tasks/ready", actor=3) == []
    send("POST", TASK + "/claim", {"lease_seconds": 30}, actor=3, status=409)
    return body, receipt, after


def prepare(send, previous):
    if previous is None:
        seed(send)
        refused_pin(send)
    staged = stage(send)
    assert staged["status"] == "staged"
    if previous is not None:
        assert staged == previous
    send("POST", ACTIVATIONS, {
        "workflow": staged["workflow"], "digest": DIGEST,
        "expected_generation": 0, "idempotency_key": "activate-lifecycle",
    }, status=400)
    send("POST", PROJECT + "/grants", {
        "id": "phase-reviewer", "parent_id": "root-task", "recipient": REVIEWER,
        "branch": BRANCH, "actions": ["read", "approve", "claim"], "delegable": True,
    }, status=201)
    send("POST", PROJECT + "/grants", {
        "id": "issuer", "parent_id": "root-task", "recipient": ISSUER,
        "branch": BRANCH, "actions": ["read", "claim", "write"], "delegable": True,
    }, status=201)
    send("POST", PROJECT + "/phases/authority", {"grant": "phase-reviewer"}, status=201)
    send("POST", PROJECT + "/grants", {
        "id": "builder", "parent_id": "phase-reviewer", "recipient": BUILDER,
        "branch": BRANCH, "actions": ["read", "claim"], "delegable": False,
    }, actor=2, status=201)
    candidate(send, "reviewer-delegated")
    delegated = PROJECT + "/tasks/reviewer-delegated"
    send("POST", delegated + "/reassign", {"assignee": BUILDER})
    send("POST", delegated + "/accept", {"workflow_digest": DIGEST})
    workflow = send("GET", delegated + "/workflow", actor=2)
    assert workflow["steps"][0]["unavailable"] == "not_independent"
    denial = send("POST", delegated + "/workflow/events", {
        "idempotency_key": "delegated-phase-review", "workflow_digest": DIGEST,
        "transition": BUILD + "accept-phase-transition", "expected_state": BUILD + "design-scoped",
        "expected_revision": workflow["work_revision"], "expected_sequence": 1,
    }, actor=2, status=409)
    assert denial["error"] == "workflow lifecycle phase reviewer is not independent"


def qualify(open_preview, signer, state, open_default=None, open_predecessor=None):
    previous = None
    if open_predecessor:
        with open_predecessor(state) as origin:
            send = request(origin, signer)
            seed(send)
            previous = stage(send)
            refused_pin(send)
        with closing(sqlite3.connect(project_db(state))) as db:
            assert schema_version(db) == 55
    with open_preview(state) as origin:
        send = request(origin, signer)
        prepare(send, previous)
        body, receipt, after = first_event(send)
    with open_preview(state) as origin:
        send = request(origin, signer)
        assert send("POST", EVENTS, body, actor=2, raw=True) == receipt
        assert send("GET", WORKFLOW, actor=2) == after
    with closing(sqlite3.connect(project_db(state))) as db:
        assert schema_version(db) == 55
        notes = db.execute(
            """SELECT task_id, workflow_digest, work_revision, transition, from_state, to_state,
                      actor, request_id, event_id, recorded_at FROM workflow_handoff_notifications"""
        ).fetchall()
        (stored,) = after["receipts"]
        fields = tuple(stored[key] for key in (
            "task_id", "workflow_digest", "work_revision", "transition", "from_state", "to_state", "actor",
        ))
        assert notes == [(*fields, body["idempotency_key"], stored["event_id"], stored["recorded_at"])]
    with open_preview(state) as origin:
        send = request(origin, signer)
        enroll_body, enrollment, enrolled = enroll(send, after["work_revision"])
    with open_preview(state) as origin:
        send = request(origin, signer)
        assert send("POST", EVENTS, body, actor=2, raw=True) == receipt
        assert send("POST", EVENTS, enroll_body, actor=3, raw=True) == enrollment
        assert send("GET", WORKFLOW, actor=3) == enrolled
    with closing(sqlite3.connect(project_db(state))) as db:
        transitions = db.execute(
            "SELECT transition, request_id FROM workflow_handoff_notifications ORDER BY sequence"
        ).fetchall()
        assert transitions == [(body["transition"], body["idempotency_key"]),
                               (enroll_body["transition"], enroll_body["idempotency_key"])]
    # Supply a valid lease in the disposable database to exercise the legacy
    # completion guard past credential validation. HTTP cannot mint this lease.
    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute(
            "INSERT INTO task_leases (task_id, owner, token, expires_at) VALUES (?, ?, ?, ?)",
            ("lifecycle", OPERATOR, "legacy-completion-fixture", int(time()) + 120),
        )
    with open_preview(state) as origin:
        send = request(origin, signer)
        assert send("POST", TASK + "/complete", {"token": "legacy-completion-fixture"},
                    status=409) == {"error": "pinned workflow controls task completion"}
    if open_default:
        with open_default(state) as origin:
            send = request(origin, signer)
            candidate(send, "default-refusal")
            refused_pin(send, PROJECT + "/tasks/default-refusal")
            assert send("GET", WORKFLOW)["receipts"] == enrolled["receipts"]
            assert send("GET", WORKFLOW)["steps"][0]["unavailable"] == "preview_host_required"
            send("POST", EVENTS, body, actor=2, status=409)
            send("POST", EVENTS, enroll_body, actor=3, status=409)
            send("POST", PROJECT + "/tasks/provision",
                 grant_request("lifecycle", enrolled["work_revision"], digest=DIGEST), actor=6, status=409)
    for receipt in enrolled["receipts"]:
        del receipt["event_id"], receipt["recorded_at"]
    del stored["event_id"], stored["recorded_at"]
    return after, enrolled, notes[0][:-2], transitions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["native", "workerd", "both"], default="both")
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--default-native-bin", type=Path)
    parser.add_argument("--default-worker-config", type=Path)
    parser.add_argument("--schema55-native-bin", type=Path)
    parser.add_argument("--schema55-worker-config", type=Path)
    args = parser.parse_args()
    signer = build_signer()
    results = []
    with TemporaryDirectory(prefix="workflow-lifecycle-first-") as temporary:
        root = Path(temporary)
        if args.host in ("native", "both"):
            start = monotonic()
            results.append(qualify(
                lambda state: native(state, executable=args.native_bin, workflow_role_preview=True),
                signer, root / "native",
                (lambda state: native(state, executable=args.default_native_bin)) if args.default_native_bin else None,
                (lambda state: native(state, executable=args.schema55_native_bin)) if args.schema55_native_bin else None,
            ))
            print(f"SQLite phase review, enrollment and restart replay passed in {monotonic() - start:.2f} s", flush=True)
        if args.host in ("workerd", "both"):
            start = monotonic()
            if args.worker_config is None:
                parser.error("--worker-config is required for workerd")
            results.append(qualify(
                lambda state: worker(state, config=args.worker_config), signer, root / "workerd",
                (lambda state: worker(state, config=args.default_worker_config)) if args.default_worker_config else None,
                (lambda state: worker(state, config=args.schema55_worker_config)) if args.schema55_worker_config else None,
            ))
            print(f"workerd phase review, enrollment and restart replay passed in {monotonic() - start:.2f} s", flush=True)
    if len(results) == 2:
        assert results[0] == results[1]
        print("Hosts produced equivalent workflow state, steps, receipts and notifications")


if __name__ == "__main__":
    main()
