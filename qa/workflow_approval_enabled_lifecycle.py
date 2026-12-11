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
from time import monotonic
import tomllib
from unittest.mock import patch

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, worker
from test_lifecycle_admission_rollback import project_snapshot
from test_lifecycle_approval_enabled_refusal import DIGEST, SOURCE, SOURCE_SHA256, UNKNOWN_DIGEST, VERSION
from test_lifecycle_staged_admission import ACTIVATIONS
from workflow_disabled_approval_fence import TASK, WORKFLOW, approve, signed_snapshot
from workflow_hold_preview import CONTROLLER, DELEGATOR
from workflow_lifecycle_first_event import (
    BRANCH, BUILD, PACKAGES_ROUTE, PROJECT, QUALIFICATION, WORKFLOW as RETAINED_WORKFLOW, candidate, request,
)
from workflow_rework_profile import ISSUER
from workflow_staged_builder_claim import retain_previous_pin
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



def signed_approval_decision(send, state, package, technical, review, *, outcome, designate_route):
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
    send("POST", PROJECT + designate_route, {"task": TASK, "grant": approver_grant})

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
    return f"independent requester and approver recorded {outcome}; exact scope denials and replay preserved"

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
                    with patch.dict(os.environ, env, clear=True), host(state, **options) as origin:
                        result = case(request(origin, signer), state)
                except AssertionError as error:
                    print(f"{label}: FAIL {error!r}", flush=True)
                    failures.append(label)
                else:
                    print(f"{label}: {result} ({monotonic() - started:.2f}s)", flush=True)
    if failures:
        raise SystemExit("Failed cases: " + ", ".join(failures))


if __name__ == "__main__":
    main()
