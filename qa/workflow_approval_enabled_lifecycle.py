"""Exercise the signed technical approval split on disposable local hosts.

Supply prebuilt workflow-role-preview hosts with working roles and the
synthetic QUALIFICATION in workflow_lifecycle_first_event. The Worker
config must omit its build command and use a prebuilt local shim. Use the
disposable fixture signer.

The default invocation requires both profile paths to succeed. The opt-in
--expect-unqualified invocation verifies both exact refusals on the selected schema.
Admission fails before lease, storage fence and review adapter behavior can
be observed for the enabled profile.
"""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time, time_ns
import tomllib
from unittest.mock import patch

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, worker
from test_lifecycle_admission_rollback import project_snapshot
from test_lifecycle_approval_enabled_refusal import DIGEST, SOURCE, SOURCE_SHA256, UNKNOWN_DIGEST, VERSION
from test_lifecycle_staged_admission import ACTIVATIONS
from workflow_disabled_approval_fence import TASK, WORKFLOW, approve, signed_snapshot
from workflow_hold_preview import CONTROLLER, DELEGATOR
from workflow_build_dispatch_preview import artifact, commit_body, dispatch_body, start_body
from workflow_integrating_holds import ACTIVE, CONTROLLER_ACTOR, CONTROLLER_GRANT, PENDING, READY, WORKFLOW_SCOPE, provider_request
from workflow_integration_preview import INTEGRATOR, TARGET
from workflow_lifecycle_first_event import (
    BRANCH, BUILD, PACKAGES_ROUTE, PROJECT, QUALIFICATION, WORKFLOW as RETAINED_WORKFLOW, candidate, request,
)
from workflow_rework_profile import ISSUER, grant_request
from workflow_staged_builder_claim import retain_previous_pin
from workflow_staged_integration import designate, step
from workflow_staged_integrator_recovery import CLOSER, CONTROLLER as INTEGRATION_CONTROLLER, hold_designation
from workflow_squash_integration_preview import VERIFICATION
from workflow_staged_working_roles import (
    WORKING_ROLE_PACKAGE, WorkingRolePackage, builder_to_independent_dispatch,
)

REVIEWER = 5
UNGATED = WORKING_ROLE_PACKAGE.technical_transition
GATED = BUILD + "approve-technical-with-gate-transition"
APPROVAL_READY = BUILD + "approval-request-ready"
ENABLED_PACKAGE = WorkingRolePackage(DIGEST, SOURCE, VERSION, GATED)
SUCCESSOR = WorkingRolePackage(
    "df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71",
    SOURCE.with_name("predetermined-tree-lifecycle-approval-enabled-hold-rework-preview.ttl"),
    "0.6.0-approval-enabled-preview", GATED,
)
SUCCESSOR_SHA256 = "89abb80caaab5aeed81d8ce21dfb8762d2bf3684d555d9c84635a52127c1381b"
ADMISSION_ERROR = "unrecognized staged lifecycle package source"
ACCEPT = f"{PROJECT}/tasks/{TASK}/accept"
DESIGNATE_TASK_APPROVER = "/workflow/working-task-approval-authority"
RESUMING_INTEGRATOR = "gated-post-hold-integrator"


def readonly_project(state):
    return closing(sqlite3.connect(f"{project_db(state).as_uri()}?mode=ro", uri=True))


def exact_unqualified_refusals(send, state, *, expected_schema=74, package=ENABLED_PACKAGE):
    retain_previous_pin(send)
    candidate(send, TASK)

    def read():
        return (
            send("GET", ACTIVATIONS, raw=True),
            send("GET", RETAINED_WORKFLOW, raw=True),
            send("GET", WORKFLOW, raw=True),
        )

    before = read()
    assert json.loads(before[2])["workflow"] is None
    rows = project_snapshot(state)
    reply = send("POST", PACKAGES_ROUTE, {
        "digest": package.digest, "turtle": package.source.read_text(), "staged_qualification": QUALIFICATION,
    }, status=400)
    assert reply == {"error": ADMISSION_ERROR}, reply
    assert read() == before
    assert project_snapshot(state) == rows
    send("GET", f"{PACKAGES_ROUTE}/{package.digest}/staged-admission", status=404)
    reply = send("POST", ACCEPT, {"workflow_digest": package.digest, "enrollment_issuer": ISSUER}, status=400)
    assert reply == {"error": UNKNOWN_DIGEST}, reply
    assert read() == before
    assert project_snapshot(state) == rows

    with readonly_project(state) as db:
        assert schema_version(db) == expected_schema
        for table in ("workflow_packages", "workflow_package_admissions", "workflow_lifecycle_staged_admissions"):
            assert db.execute(f"SELECT 1 FROM {table} WHERE digest = ?", (package.digest,)).fetchone() is None, table
        for table in ("task_workflow_pins", "workflow_transition_receipts", "workflow_working_role_events"):
            assert db.execute(
                f"SELECT 1 FROM {table} WHERE task_id = ? OR digest = ?", (TASK, package.digest),
            ).fetchone() is None, table
    return f"schema {expected_schema} signed stage 400 ({ADMISSION_ERROR}), accept 400 ({UNKNOWN_DIGEST}), receipt 404; rows unchanged"


def active_technical_review(send, package):
    route, body = builder_to_independent_dispatch(send, reviews=True, pause_technical=True, package=package)
    view, _ = signed_snapshot(send)
    assert (body["expected_revision"], body["expected_sequence"]) == (1, 10)
    assert view["work_revision"] == 1
    assert view["workflow"]["state"] == BUILD + "technical-in-review"
    assert view["workflow"]["digest"] == package.digest
    assert [row["sequence"] for row in view["receipts"]] == list(range(1, 10))
    steps = {step["transition"]: step for step in view["steps"]}
    actionable = [
        key for key in (UNGATED, GATED)
        if key in steps and steps[key]["unavailable"] is None and "route" in steps[key]
    ]
    assert actionable == [package.technical_transition], steps
    return route, body, view, steps


def disabled_control(send, state):
    route, body, _, _ = active_technical_review(send, WORKING_ROLE_PACKAGE)
    with readonly_project(state) as db:
        schema = schema_version(db)
    approve(send, state, schema, route, body)
    return "ungated technical approval reached ready-to-push; one effect, retired lease and byte-identical replay"


def disabled_approval_routes(send, state):
    route, review, _, _ = active_technical_review(send, WORKING_ROLE_PACKAGE)
    with readonly_project(state) as db:
        schema = schema_version(db)
    technical = json.loads(approve(send, state, schema, route, review))
    send("POST", PROJECT + "/grants", {
        "id": "gate-off-approver", "parent_id": "root-task", "recipient": DELEGATOR,
        "branch": BRANCH + TASK + "/", "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    rows = project_snapshot(state)
    failures = []
    scoped = {
        "workflow_digest": WORKING_ROLE_PACKAGE.digest, "expected_state": technical["to_state"],
        "expected_revision": 1, "expected_sequence": technical["sequence"] + 1, "round": 0,
        "enrollment_event_id": review["enrollment_event_id"],
        "artifact_event_id": review["review"]["artifact_event_id"], "technical_event_id": technical["event_id"],
        "head": review["review"]["head"], "grant_id": "gate-off-approver", "idempotency_key": "gate-off",
    }
    for target, body, actor in (
        (PROJECT + DESIGNATE_TASK_APPROVER, {"task": TASK, "grant": "gate-off-approver"}, 1),
        (WORKFLOW + "/working-task-approval/request", scoped, 2),
        (WORKFLOW + "/working-task-approval/decision", {
            **scoped, "request_event_id": technical["event_id"], "decision": "approve",
        }, 9),
    ):
        try:
            reply = send("POST", target, body, actor=actor, status=409)
            assert reply == {"error": "working task approval requires a gated workflow"}, reply
        except AssertionError as error:
            failures.append(error.args)
        assert project_snapshot(state) == rows
    assert not failures, failures
    return "signed gate-off designation, request and decision refused without writing"


def enabled_technical_approval(send, state, package=ENABLED_PACKAGE, *, follow=None):
    route, body, before, steps = active_technical_review(send, package)
    assert UNGATED not in steps
    step = steps[GATED]
    assert step["route"] == route.removeprefix(PROJECT)
    assert step["expected_sequence"] == 10
    assert step["lease_event_id"] == body["lease_event_id"]
    assert step["lease_generation"] == body["lease_generation"]
    assert body["transition"] == GATED

    with readonly_project(state) as db:
        lease = db.execute("""
            SELECT effective_expires_at, retired_at
            FROM workflow_working_lease_fences
            WHERE task_id = ? AND role = ? AND generation = ? AND event_id = ? AND digest = ?
        """, (TASK, body["role"], body["lease_generation"], body["lease_event_id"], package.digest)).fetchone()
    assert lease == (step["lease_expires_at"], None), lease

    stored = project_snapshot(state)
    send("POST", route, {**body, "transition": UNGATED}, actor=REVIEWER, status=409)
    assert signed_snapshot(send)[0] == before
    assert project_snapshot(state) == stored

    raw = send("POST", route, body, actor=REVIEWER, raw=True)
    event = json.loads(raw)
    assert (event["sequence"], event["transition"], event["to_state"]) == (10, GATED, APPROVAL_READY)
    assert event["workflow_digest"] == package.digest

    after = project_snapshot(state)
    for table in ("workflow_working_reviews", "workflow_working_role_events", "workflow_handoff_notifications"):
        assert after[table].total() == stored[table].total() + 1, table
        with readonly_project(state) as db:
            assert db.execute(f"SELECT COUNT(*) FROM {table} WHERE task_id = ? AND event_id = ?",
                              (TASK, event["event_id"])).fetchone() == (1,), table
    with readonly_project(state) as db:
        assert db.execute("""
            SELECT workflow_digest, transition, to_state
            FROM workflow_handoff_notifications WHERE task_id = ? AND event_id = ?
        """, (TASK, event["event_id"])).fetchone() == (package.digest, GATED, APPROVAL_READY)
        assert db.execute("""
            SELECT retired_at, active_until FROM workflow_working_lease_fences
            WHERE task_id = ? AND role = ? AND generation = ?
        """, (TASK, body["role"], body["lease_generation"])).fetchone() == (event["recorded_at"],) * 2

    view, _ = signed_snapshot(send)
    assert view["workflow"]["state"] == APPROVAL_READY
    assert [receipt["sequence"] for receipt in view["receipts"]] == list(range(1, 11))
    assert view["receipts"][-1]["event_id"] == event["event_id"]
    (next_step,) = send("GET", WORKFLOW, actor=2)["steps"]
    assert next_step["transition"] == BUILD + "request-approval-transition"
    assert next_step["role"] == BUILD + "phase-reviewer"
    assert all("/integration-leases" not in step.get("route", "") for step in view["steps"])
    assert "/integration-leases" not in next_step.get("route", "")
    assert send("POST", route, body, actor=REVIEWER, raw=True) == raw
    assert project_snapshot(state) == after
    assert signed_snapshot(send)[0] == view
    if follow is not None:
        return follow(send, state, package, event, body)
    return "gated technical approval reached approval-request-ready; one effect, retired lease and byte-identical replay"



def signed_approval_decision(send, state, package, technical, review, *, outcome, designate_route,
                             provider=False, provider_hold=False):
    """Signed positive and boundary failures once the candidate routes are wired."""
    requester, approver = 7, 9
    requester_grant, approver_grant = "working-approval-requester", "working-approval-approver"
    for principal, grant, scope in (
        (CONTROLLER, requester_grant, BRANCH),
        (DELEGATOR, approver_grant, BRANCH + TASK + "/"),
    ):
        send("POST", PROJECT + "/grants", {
            "id": grant, "parent_id": "root-task", "recipient": principal,
            "branch": scope, "actions": ["read", "approve"], "delegable": False,
        }, status=201)
    send("POST", PROJECT + "/phases/authority", {"grant": requester_grant}, status=201)
    designation = {"task": TASK, "grant": approver_grant}
    designation_route = PROJECT + designate_route
    send("POST", PROJECT + "/grants", {
        "id": "phase-only-approval-leaf", "parent_id": "root-task", "recipient": DELEGATOR,
        "branch": BRANCH + TASK + "/", "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    send("POST", PROJECT + "/phases/authority", {"grant": "phase-only-approval-leaf"}, status=201)
    blocked_before = project_snapshot(state)
    send("POST", designation_route, designation, actor=requester, status=403)
    send("POST", designation_route, {**designation, "grant": "phase-only-approval-leaf"}, status=409)
    barred_step = step(send, WORKFLOW, "request-approval", requester)
    assert "route" not in barred_step
    early = {
        "workflow_digest": package.digest, "expected_state": APPROVAL_READY,
        "expected_revision": technical["work_revision"], "expected_sequence": technical["sequence"] + 1, "round": 0,
        "enrollment_event_id": review["enrollment_event_id"],
        "artifact_event_id": review["review"]["artifact_event_id"], "technical_event_id": technical["event_id"],
        "head": review["review"]["head"], "grant_id": requester_grant, "idempotency_key": "without-live-approver",
    }
    send("POST", WORKFLOW + "/working-task-approval/request", early, actor=requester, status=409)
    assert project_snapshot(state) == blocked_before
    signed_designation = send("POST", designation_route, designation, raw=True)
    assert send("POST", designation_route, designation, raw=True) == signed_designation
    send("POST", PROJECT + "/phases/authority", {"grant": approver_grant}, status=409)

    def read_step(transition, actor, suffix, grant):
        view = send("GET", WORKFLOW, actor=actor)
        hint, = [step for step in view["steps"] if step["transition"] == BUILD + transition + "-transition"]
        assert hint["unavailable"] is None and hint["grant_id"] == grant
        route = WORKFLOW + "/working-task-approval/" + suffix
        assert hint["route"] == route.removeprefix(PROJECT), hint
        return route, view, hint

    def refuse(route, payload, actor, status):
        before = project_snapshot(state)
        send("POST", route, payload, actor=actor, status=status)
        assert project_snapshot(state) == before

    request_route, ready, hint = read_step("request-approval", requester, "request", requester_grant)
    request = {
        "workflow_digest": package.digest, "expected_state": ready["workflow"]["state"],
        "expected_revision": ready["work_revision"], "expected_sequence": hint["expected_sequence"],
        "round": hint["round"], "enrollment_event_id": review["enrollment_event_id"],
        "artifact_event_id": review["review"]["artifact_event_id"], "technical_event_id": technical["event_id"],
        "head": review["review"]["head"], "grant_id": requester_grant,
        "idempotency_key": "request-working-task-approval",
    }
    assert request["expected_sequence"] == technical["sequence"] + 1
    refuse(request_route, request, approver, 403)
    for wrong in (
        {"workflow_digest": WORKING_ROLE_PACKAGE.digest}, {"expected_revision": 2},
        {"round": request["round"] + 1}, {"enrollment_event_id": "0" * 64},
        {"artifact_event_id": "0" * 64}, {"technical_event_id": "0" * 64}, {"head": "0" * 40},
    ):
        refuse(request_route, {**request, **wrong}, requester, 409)
    request_raw = send("POST", request_route, request, actor=requester, raw=True)
    opened = json.loads(request_raw)
    assert (opened["to_state"], opened["sequence"]) == (BUILD + "waiting-for-approval", request["expected_sequence"])
    assert send("POST", request_route, request, actor=requester, raw=True) == request_raw

    transition = f"{outcome}-task"
    decision_route, waiting, hint = read_step(transition, approver, "decision", approver_grant)
    assert hint["request_event_id"] == opened["event_id"]
    decision = {
        **request,
        "expected_state": waiting["workflow"]["state"], "expected_sequence": hint["expected_sequence"],
        "request_event_id": hint["request_event_id"], "decision": outcome,
        "grant_id": approver_grant, "idempotency_key": "decide-working-task-approval",
    }
    if outcome == "reject":
        decision["reason"] = "The verified head still needs a follow-up change"
    assert decision["expected_sequence"] == opened["sequence"] + 1
    refuse(decision_route, decision, requester, 403)
    for wrong in ({"request_event_id": "0" * 64}, {"round": request["round"] + 1}, {"head": "0" * 40}):
        refuse(decision_route, {**decision, **wrong}, approver, 409)
    decided_raw = send("POST", decision_route, decision, actor=approver, raw=True)
    decided = json.loads(decided_raw)
    destination = "ready-to-push" if outcome == "approve" else "rework-enrollment"
    assert (decided["to_state"], decided["sequence"]) == (BUILD + destination, decision["expected_sequence"])
    assert send("POST", decision_route, decision, actor=approver, raw=True) == decided_raw
    if outcome == "reject":
        assert decided["reason"] == decision["reason"]
        refuse(request_route, {**request, "idempotency_key": "repeat-rejected-round"}, requester, 409)
        if provider:
            fresh_technical, fresh_review = replacement_work(send, package, decided)
            refuse(request_route, {
                **request, "idempotency_key": "reuse-prior-approval-epoch",
                "expected_sequence": fresh_technical["sequence"] + 1,
            }, requester, 409)
            _, _, hint = read_step("request-approval", requester, "request", requester_grant)
            fresh_request = {
                **request, "round": hint["round"], "expected_sequence": hint["expected_sequence"],
                "technical_event_id": fresh_technical["event_id"], "idempotency_key": "fresh-round-request",
                "artifact_event_id": fresh_review["review"]["artifact_event_id"],
                "enrollment_event_id": fresh_review["enrollment_event_id"], "head": fresh_review["review"]["head"],
            }
            assert (fresh_request["round"], fresh_request["expected_revision"]) == (1, request["expected_revision"])
            assert all(fresh_request[key] != request[key] for key in (
                "technical_event_id", "artifact_event_id", "enrollment_event_id", "head",
            ))
            fresh_raw = send("POST", request_route, fresh_request, actor=requester, raw=True)
            assert send("POST", request_route, request, actor=requester, raw=True) == request_raw
            assert send("POST", decision_route, decision, actor=approver, raw=True) == decided_raw
            _, _, hint = read_step("approve-task", approver, "decision", approver_grant)
            fresh_decision = {
                **fresh_request, "expected_state": BUILD + "waiting-for-approval", "decision": "approve",
                "expected_sequence": hint["expected_sequence"], "request_event_id": json.loads(fresh_raw)["event_id"],
                "grant_id": approver_grant, "idempotency_key": "fresh-round-approval",
            }
            fresh_approved = send("POST", decision_route, fresh_decision, actor=approver)
            assert fresh_approved["to_state"] == BUILD + "ready-to-push"
            verify_provider_approval(send, state, package, fresh_technical, fresh_review, approver_grant, fresh_approved)
    elif provider:
        verify_provider_approval(send, state, package, technical, review, approver_grant, decided, through_hold=provider_hold)
    return f"independent requester and approver recorded {outcome}; exact scope denials and replay preserved"


def verify_provider_approval(send, state, package, technical, review, approver_grant, decision, *, through_hold=False):
    maintainer, integrator = 10, 8
    deployer = "a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7"
    for grant, role, public_key in (
        ("provider-maintainer", "maintainer", deployer),
        ("provider-integrator", "integrator", INTEGRATOR),
    ):
        send("POST", PROJECT + "/grants", {
            "id": grant, "parent_id": "root-task", "recipient": public_key,
            "branch": BRANCH + TASK + "/", "actions": ["read", "approve"], "delegable": False,
        }, status=201)
        send("POST", PROJECT + "/workflow/integration-authority", {"task": TASK, "grant": grant, "kind": role})
    if through_hold:
        hold_designation(send, TASK, CONTROLLER_GRANT, INTEGRATION_CONTROLLER)
        designate(send, TASK, "integrator", "f28773c2d975288bc7d1d205c3748651b075fbc6610e58cddeeddf8f19405aa8",
                  RESUMING_INTEGRATOR)
    artifact = review["review"]
    pull = {
        "id": "9007199254740995", "number": "7", "state": "open",
        "base_repository_id": TARGET["repository_id"], "head_repository_id": TARGET["repository_id"],
        "target_ref": TARGET["ref"], "base": artifact["base"], "head": artifact["head"],
    }
    route = WORKFLOW + "/attempts/1/integration-authorizations"
    scope = {"workflow_digest": package.digest, "expected_revision": 1}
    provider = {
        **scope, "grant_id": "provider-maintainer", "idempotency_key": "authorize-gated-provider",
        "artifact_event_id": artifact["artifact_event_id"], "ontology_event_id": artifact["ontology_event_id"],
        "technical_event_id": technical["event_id"], "integration_target": TARGET, "pull_request": pull,
    }
    exact = {
        **provider, "task_approval_event_id": decision["event_id"], "task_approval_digest": decision["decision_digest"],
    }
    original = project_snapshot(state)
    send("POST", route, provider, actor=maintainer, status=409)
    send("POST", route, {**exact, "task_approval_digest": "0" * 64}, actor=maintainer, status=409)
    send("POST", route, {**exact, "pull_request": {**pull, "head": "f" * 40}}, actor=maintainer, status=409)
    send("POST", route, {**exact, "grant_id": approver_grant}, actor=9, status=403)
    assert project_snapshot(state) == original
    raw = send("POST", route, exact, actor=maintainer, raw=True)
    approved = json.loads(raw)
    assert approved["task_approval_event_id"] == decision["event_id"]
    assert approved["task_approval_digest"] == decision["decision_digest"]
    assert send("POST", route, exact, actor=maintainer, raw=True) == raw
    claim_route = WORKFLOW + "/attempts/1/integration-leases"
    claim = {
        **scope, "grant_id": "provider-integrator", "idempotency_key": "gated-provider-claim",
        "authorization_event_id": approved["event_id"], "approval_digest": approved["approval_digest"],
        "expected_generation": 0, "expected_sequence": decision["sequence"] + 1, "lease_seconds": 60,
    }
    rows = project_snapshot(state)
    send("POST", claim_route, claim, actor=integrator, status=409)
    observation = {"observed_at": time_ns() // 1000,
                   "observation": {"kind": "open", "pull_request": {**pull, "draft": False, "merged": False}}}
    wrong = {"observed_at": observation["observed_at"], "observation": {
        "kind": "open", "pull_request": {**pull, "draft": False, "merged": False, "head": "f" * 40},
    }}
    send("POST", claim_route, {**claim, "provider_observation": wrong}, actor=integrator, status=409)
    assert project_snapshot(state) == rows
    exact_claim = {**claim, "provider_observation": observation}
    claimed = send("POST", claim_route, exact_claim, actor=integrator, raw=True)
    assert send("POST", claim_route, exact_claim, actor=integrator, raw=True) == claimed
    lease = json.loads(claimed)
    if through_hold:
        integrator, lease, exact_claim = continue_after_confirmation(
            send, state, {"approval": (route, exact, maintainer, raw), "maintainer": "provider-maintainer",
                          "claim": (claim_route, exact_claim, integrator, claimed)},
            claim_route, exact_claim, lease, provider,
        )

    merged_at = approved["recorded_at"] // 1_000_000 + 1
    sleep(max(0, merged_at - time() + .03))
    proof = {
        "merge_commit": "b" * 40, "merge_parent_count": 1, "first_parent": pull["base"],
        "target_tip": "c" * 40, "target_contains_merge": True, "merge_tree": "d" * 40,
        "reviewed_head_tree": "d" * 40, "pull_request_id": pull["id"], "pull_request_number": pull["number"],
        "base_repository_id": pull["base_repository_id"], "head_repository_id": pull["head_repository_id"],
        "target_ref": pull["target_ref"], "head": pull["head"], "verification": VERIFICATION,
        "reported_merged_at": merged_at,
    }
    record_route = WORKFLOW + "/attempts/1/integrations"
    record = {
        **scope, "grant_id": exact_claim["grant_id"], "idempotency_key": "gated-provider-record",
        "expected_sequence": lease["sequence"] + 1,
        "authorization_event_id": approved["event_id"], "approval_digest": approved["approval_digest"],
        "lease_generation": lease["generation"], "lease_event_id": lease["event_id"], "proof": proof,
    }
    rows = project_snapshot(state)
    send("POST", record_route, {**record, "proof": {**proof, "head": "f" * 40}}, actor=integrator, status=409)
    assert project_snapshot(state) == rows
    recorded = send("POST", record_route, record, actor=integrator, raw=True)
    assert json.loads(recorded)["to_state"] == BUILD + "closeout-ready"
    assert send("POST", record_route, record, actor=integrator, raw=True) == recorded

    closer, grant = 12, "gated-provider-closer"
    send("POST", PROJECT + "/grants", {
        "id": grant, "parent_id": "root-task", "actions": ["read", "approve"], "delegable": False,
        "branch": BRANCH + TASK + "/", "recipient": CLOSER,
    }, status=201)
    send("POST", PROJECT + "/workflow/integration-authority", {"task": TASK, "grant": grant, "kind": "integrator"})
    hint = step(send, WORKFLOW, "closeout", closer)
    closeout = {
        **scope, "idempotency_key": "gated-provider-closeout",
        **{field: hint[field] for field in (
            "grant_id", "integration_event_id", "approval_digest", "integration_target",
            "lease_event_id", "lease_generation", "merge_commit", "reviewed_head", "expected_sequence",
        )},
    }
    closeout_route = WORKFLOW + "/attempts/1/closeout"
    rows = project_snapshot(state)
    send("POST", closeout_route, {**closeout, "reviewed_head": "f" * 40}, actor=closer, status=409)
    assert project_snapshot(state) == rows
    closed = send("POST", closeout_route, closeout, actor=closer, raw=True)
    assert json.loads(closed)["to_state"] == BUILD + "done"
    assert send("POST", closeout_route, closeout, actor=closer, raw=True) == closed


def continue_after_confirmation(send, state, integration, claim_route, claim, lease, provider):
    successor = 13
    scope = {
        **{key: claim[key] for key in WORKFLOW_SCOPE if key in claim},
        "lease_event_id": lease["event_id"], "lease_generation": lease["generation"],
        "expected_sequence": lease["sequence"] + 1,
    }
    evidence = {key: provider[key] for key in ("artifact_event_id", "technical_event_id")}
    route = WORKFLOW + "/working-integration-hold"
    held = send("POST", route + "/request", {
        **scope, **evidence, "expected_state": ACTIVE, "grant_id": CONTROLLER_GRANT,
        "reason": "Pause verified integration", "idempotency_key": "gated-hold",
    }, actor=CONTROLLER_ACTOR)
    scope.update(hold_event_id=held["event_id"], expected_sequence=held["sequence"] + 1)
    note = "Reviewed GitHub head was verified before pausing."
    ack = send("POST", route + "/ack", {
        **scope, **evidence, "expected_state": PENDING, "grant_id": claim["grant_id"],
        "checkpoint": {"notes": note, "sha256": sha256(note.encode()).hexdigest()}, "idempotency_key": "gated-hold-ack",
    }, actor=8)
    confirmed = BUILD + "integrating-hold-confirmed"
    assert ack["to_state"] == confirmed
    scope.update(expected_sequence=ack["sequence"] + 1)
    observed = provider_request(integration, scope, kind="open")
    observed["resolution_event_id"] = ack["event_id"]
    before = project_snapshot(state)
    send("POST", route + "/observation", {
        **observed, "scope": {**scope, "approval_digest": "0" * 64},
    }, actor=10, status=409)
    assert project_snapshot(state) == before
    receipt = send("POST", route + "/observation", observed, actor=10)
    resume = {
        **scope, **evidence, "expected_state": confirmed, "grant_id": CONTROLLER_GRANT,
        "resolution_event_id": ack["event_id"], "observation_event_id": receipt["event_id"],
        "idempotency_key": "gated-hold-resume",
    }
    before = project_snapshot(state)
    send("POST", route + "/resume", {**resume, "observation_event_id": "0" * 64}, actor=CONTROLLER_ACTOR, status=409)
    assert project_snapshot(state) == before
    resumed = send("POST", route + "/resume", resume, actor=CONTROLLER_ACTOR)
    assert resumed["to_state"] == READY
    continuation = {
        **claim, "grant_id": RESUMING_INTEGRATOR, "idempotency_key": "gated-held-claim",
        "expected_generation": lease["generation"], "expected_sequence": resumed["sequence"] + 1,
    }
    before = project_snapshot(state)
    assert continuation["provider_observation"]["observed_at"] < resumed["recorded_at"]
    send("POST", claim_route, continuation, actor=successor, status=409)
    assert project_snapshot(state) == before
    continuation["provider_observation"] = {"observed_at": time_ns() // 1000, "observation": observed["observation"]}
    continued = send("POST", claim_route, continuation, actor=successor)
    assert continued["generation"] == lease["generation"] + 1
    return successor, continued, continuation


def replacement_work(send, package, rejected):
    attempt = WORKFLOW + "/attempts/1"
    digest, revision = package.digest, rejected["work_revision"]
    basis = {**rejected, "attempt": 1}
    grants = grant_request(TASK, revision, basis, digest=digest)
    result = send("POST", PROJECT + "/tasks/provision", grants, actor=6, status=201)
    replacement = next(row["id"] for row in result["grants"] if row["actions"] == ["claim"])
    base = {"workflow_digest": digest, "expected_revision": revision}
    enrollment = send("POST", attempt + "/enroll", {
        **base, "expected_state": BUILD + "rework-enrollment",
        "expected_sequence": rejected["sequence"] + 1, "expected_binding_generation": 1,
        "rejected_attempt": 1, "rejection_event_id": rejected["event_id"],
        "enrollment_grant_id": replacement, "idempotency_key": "gated-replacement-enroll",
    }, actor=3)
    hint = step(send, WORKFLOW, "claim-build", 3)
    claim = send("POST", WORKFLOW + "/leases", {
        **base, "expected_state": BUILD + "ready", "expected_sequence": hint["expected_sequence"],
        "expected_generation": hint["expected_generation"], "enrollment_grant_id": replacement,
        "role": BUILD + "builder", "attempt": 1, "lease_seconds": 60, "idempotency_key": "gated-replacement-claim",
    }, actor=3)
    started = send("POST", attempt + "/start", {
        **start_body(digest, revision, replacement, claim, "gated-replacement-start"),
        "expected_state": BUILD + "claimed", "expected_sequence": claim["sequence"] + 1,
    }, actor=3)
    patch = artifact(2)
    committed = send("POST", attempt + "/events", {
        **commit_body(digest, revision, replacement, claim, patch, "gated-replacement-submit"),
        "expected_state": BUILD + "in-progress", "expected_sequence": started["sequence"] + 1,
        "lease_event_id": claim["event_id"], "start_event_id": started["event_id"],
    }, actor=3)
    send("POST", attempt + "/dispatch", {
        **dispatch_body(digest, revision, committed, patch, "gated-replacement-dispatch"),
        "expected_state": BUILD + "committed", "expected_sequence": committed["sequence"] + 1,
    }, actor=2)
    evidence = {"artifact_event_id": committed["event_id"]}
    for name, actor, ready in (
        ("ontology", 4, "ontology-ready"), ("technical", 5, "technical-review-ready"),
    ):
        hint = step(send, WORKFLOW, f"claim-{name}-review", actor)
        scoped = {
            **base, "role": BUILD + f"{name}-reviewer", "review_grant_id": f"{name}-review",
            "enrollment_event_id": enrollment["event_id"],
        }
        lease = send("POST", WORKFLOW + "/review-leases", {
            **scoped, **evidence, "expected_state": BUILD + ready, "expected_sequence": hint["expected_sequence"],
            "expected_generation": hint["expected_generation"], "lease_seconds": 60, "attempt": 1,
            "idempotency_key": f"gated-replacement-{name}-lease",
        }, actor=actor)
        review = {
            **scoped, "transition": GATED if name == "technical" else BUILD + "approve-ontology-transition",
            "expected_state": BUILD + f"{name}-in-review", "expected_sequence": lease["sequence"] + 1,
            "lease_generation": lease["generation"], "lease_event_id": lease["event_id"],
            "review": {**evidence, **{field: patch[field] for field in ("base", "head", "sha256")},
                       "verification": "localGitDiff", "findings": f"Independent replacement {name} review"},
            "idempotency_key": f"gated-replacement-{name}-review",
        }
        receipt = send("POST", attempt + "/reviews", review, actor=actor)
        evidence[f"{name}_event_id"] = receipt["event_id"]
    assert receipt["to_state"] == APPROVAL_READY
    return receipt, review


def run_case(host, options, state, signer, case, restart=False):
    if not restart:
        with host(state, **options) as origin:
            return case(request(origin, signer), state)

    receipts = {}
    with host(state, **options) as origin:
        api = request(origin, signer)

        def retain(method, target, body=None, *, actor=1, status=200, raw=False):
            reply = api(method, target, body, actor=actor, status=status, raw=True)
            if method == "POST" and status == 200 and target.endswith((
                "/reviews", DESIGNATE_TASK_APPROVER, "/working-task-approval/request",
                "/working-task-approval/decision", "/integration-authorizations",
                "/integration-leases", "/integrations", "/closeout",
                "/working-integration-hold/request", "/working-integration-hold/ack",
                "/working-integration-hold/observation", "/working-integration-hold/resume",
            )):
                key = (target, actor, json.dumps(body, separators=(",", ":")))
                assert receipts.setdefault(key, reply) == reply
            return reply if raw else json.loads(reply)

        result = case(retain, state)
        views = {actor: api("GET", WORKFLOW, actor=actor, raw=True) for actor in (1, 2, 5, 7, 9, 10)}
        rows = project_snapshot(state)
    with host(state, **options) as origin:
        api = request(origin, signer)
        for (target, actor, payload), reply in receipts.items():
            assert api("POST", target, json.loads(payload), actor=actor, raw=True) == reply, target
        for actor, view in views.items():
            assert api("GET", WORKFLOW, actor=actor, raw=True) == view
        assert project_snapshot(state) == rows
    return f"{result}; {len(receipts)} exact receipts and {len(views)} projections after restart"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-bin", "worker-config", "signer"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--successor", action="store_true", help="probe the 0.6 approval-enabled successor")
    parser.add_argument("--expect-unqualified", action="store_true",
                        help="verify exact stage and accept refusals on the selected schema")
    parser.add_argument("--decision", choices=("approve", "reject"), action="append",
                        help="run the prospective signed working task decision after gated technical approval")
    parser.add_argument("--approval-designation-route",
                        help="project-relative working approver designation route in the qualified test build")
    parser.add_argument("--check-gate-off-routes", action="store_true",
                        help="check scoped signed route denials against an ungated project")
    parser.add_argument("--provider-approval", action="store_true",
                        help="qualify the separate maintained provider authorization and current head")
    parser.add_argument("--provider-hold", action="store_true",
                        help="qualify gated provider use after a signed explicit hold and resume")
    parser.add_argument("--schema", type=int, choices=range(74, latest_schema_version() + 1), default=74,
                        help="expected schema for the unqualified probes")
    args = parser.parse_args()
    if args.decision and (not args.successor or args.expect_unqualified or not args.approval_designation_route):
        parser.error("--decision requires --successor and --approval-designation-route in the qualified build")
    if args.approval_designation_route and not args.approval_designation_route.startswith("/workflow/"):
        parser.error("designation route must be project-relative under /workflow/")
    signer = args.signer.resolve(strict=True)
    config = args.worker_config.resolve(strict=True)
    settings = tomllib.loads(config.read_text())
    if "build" in settings or not (config.parent / settings["main"]).is_file():
        parser.error("Worker config must reference a prebuilt local shim and omit [build]")
    package = SUCCESSOR if args.successor else ENABLED_PACKAGE
    assert sha256(package.source.read_bytes()).hexdigest() == (SUCCESSOR_SHA256 if args.successor else SOURCE_SHA256)
    hosts = (
        ("sqlite", native, {"executable": args.native_bin.resolve(strict=True)}),
        ("workerd", worker, {"config": config}),
    )
    if args.check_gate_off_routes:
        cases = (("disabled-approval-routes", disabled_approval_routes),)
    elif args.expect_unqualified:
        def unqualified(send, state):
            return exact_unqualified_refusals(send, state, expected_schema=args.schema, package=package)

        cases = (("unqualified", unqualified),)
    else:
        def enabled(send, state):
            return enabled_technical_approval(send, state, package)

        def decision_case(outcome):
            def run(send, state):
                def follow(send, state, package, technical, review):
                    return signed_approval_decision(
                        send, state, package, technical, review, outcome=outcome,
                        designate_route=args.approval_designation_route,
                        provider=args.provider_approval,
                        provider_hold=args.provider_hold,
                    )
                return enabled_technical_approval(send, state, package, follow=follow)
            return run

        cases = (("disabled-control", disabled_control),)
        if args.decision:
            cases += tuple((f"enabled-{outcome}", decision_case(outcome)) for outcome in args.decision)
        else:
            cases += (("enabled-positive", enabled),)
    failures = []
    for host_name, host, options in hosts:
        for case_name, case in cases:
            label = f"{host_name} {case_name}"
            started = monotonic()
            with TemporaryDirectory(prefix="approval-enabled-lifecycle-") as temporary:
                state = Path(temporary) / "project"
                env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
                env.update(
                    XDG_CONFIG_HOME=temporary,
                    XDG_STATE_HOME=temporary,
                    CLOUDFLARE_CF_FETCH_ENABLED="false",
                    CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(temporary) / "registry"),
                    WRANGLER_LOG_PATH=str(Path(temporary) / "wrangler.log"),
                    npm_config_offline="true",
                )
                try:
                    with patch.dict(os.environ, env, clear=True):
                        result = run_case(host, options, state, signer, case,
                                          restart=args.provider_approval and case_name.startswith("enabled-"))
                except AssertionError as error:
                    print(f"{label}: FAIL {error!r}", flush=True)
                    failures.append(label)
                else:
                    print(f"{label}: {result} ({monotonic() - started:.2f}s)", flush=True)
    if failures:
        raise SystemExit("Failed cases: " + ", ".join(failures))


if __name__ == "__main__":
    main()
