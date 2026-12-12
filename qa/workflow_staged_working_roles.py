"""Verify signed staged working-role qualification on disposable SQLite and workerd.

For --resume-hold, build the predecessor hosts from d58f004c73ecce50e373778a50ee70758c10e506.
Build both revisions with workflow-role-preview and TIXOLOGY_LIFECYCLE_WORKING_ROLES=1.
Use the synthetic build values in workflow_lifecycle_first_event.QUALIFICATION.
Supply default builds with --default-native-bin and --default-worker-config to check the route gate.
"""

import argparse
from contextlib import closing, contextmanager
from dataclasses import dataclass
import json
import os
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep, time_ns

from rdf_revision_index import latest_schema_version, project_db, schema_version
from test_lifecycle_staged_admission import WORKING_DIGEST as DIGEST, WORKING_SOURCE_FILE
from run import ROOT, native, worker
from workflow_lifecycle_first_event import (
    BRANCH, BUILD, PACKAGES_ROUTE, PROJECT, QUALIFICATION, REVIEWER, WORKFLOW, candidate,
    refused_pin, request,
)
from workflow_staged_builder_claim import CLAIM_DIGEST, claim_new_package, retain_previous_pin
from workflow_build_dispatch_preview import artifact, commit_body, dispatch_body, start_body
from workflow_rework_profile import ISSUER, ONTOLOGY, TECHNICAL, enrollment_request, grant_request
from signing import OPERATOR, build_signer
from workflow_hold_preview import CONTROLLER, DELEGATOR, cli_hold

PACKAGE = ROOT / "crates/workflow/packages" / WORKING_SOURCE_FILE
HELD = BUILD + "ontology-in-review-hold-unconfirmed"
RESUME_NAME = "ontology-in-review-hold-resume-unconfirmed-transition"
PREDECESSOR_SCHEMA = 63  # d58f004c (PR203)
RESUME_SCHEMA = 64


@dataclass(frozen=True)
class WorkingRolePackage:
    digest: str
    source: Path
    version: str
    technical_transition: str


WORKING_ROLE_PACKAGE = WorkingRolePackage(
    DIGEST, PACKAGE, "0.5.0-preview", BUILD + "approve-technical-transition",
)

HELD_SUCCESSOR_PACKAGE = WorkingRolePackage(
    "7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805",
    ROOT / "crates/workflow/tests/fixtures/predetermined-tree-lifecycle-working-hold-rework-preview.ttl",
    "0.6.0-working-preview",
    WORKING_ROLE_PACKAGE.technical_transition,
)


def stage_working_package(send, *, allow_pin=False, previous_pin=None, package=WORKING_ROLE_PACKAGE):
    earlier = retain_previous_pin(send) if previous_pin is None else previous_pin
    assert send("GET", WORKFLOW) == earlier
    name = "working-role-admission-candidate"
    candidate(send, name)
    body = {"digest": package.digest, "turtle": package.source.read_text(), "staged_qualification": QUALIFICATION}
    staged = send("POST", PACKAGES_ROUTE, body)
    assert staged["status"] == "staged"
    assert staged["digest"] == package.digest
    assert staged["version"] == package.version
    assert send("POST", PACKAGES_ROUTE, body) == staged
    assert send("POST", PACKAGES_ROUTE, {
        **body, "turtle": body["turtle"] + "\n# graph-equivalent unqualified source\n",
    }, status=400) == {"error": "unrecognized staged lifecycle package source"}
    if not allow_pin:
        refused_pin(send, f"{PROJECT}/tasks/{name}", digest=package.digest)
    assert send("GET", WORKFLOW) == earlier
    return staged["status"], staged["digest"], staged["version"], earlier["workflow"]["state"]


@contextmanager
def reject_artifact_notification(host_state):
    with closing(sqlite3.connect(project_db(host_state))) as conn:
        conn.executescript(
            "CREATE TRIGGER reject_working_submit_notification BEFORE INSERT ON workflow_handoff_notifications "
            "WHEN NEW.transition LIKE '%#submit-transition' "
            "BEGIN SELECT RAISE(ABORT, 'working submit notification write failed'); END;"
        )
    try:
        yield
    finally:
        with closing(sqlite3.connect(project_db(host_state))) as conn:
            conn.executescript("DROP TRIGGER reject_working_submit_notification;")


def replace_rejected_round(send, context):
    name = context["name"]
    workflow = context["workflow"]
    attempt = workflow + "/attempts/1"
    revision = context["revision"]
    grant = context["grant"]
    lease = context["lease"]
    sequence = context["sequence"]
    actor = context["actor"]
    review = context["review"]
    start = context["start"]
    start_raw = context["start_raw"]
    patch = context["patch"]
    rejection_step = next(step for step in send("GET", workflow, actor=actor)["steps"]
                          if step["transition"] == review["transition"])
    assert rejection_step["unavailable"] is None and rejection_step["route"] == (
        attempt + "/reviews").removeprefix(PROJECT), rejection_step
    assert rejection_step["expected_sequence"] == review["expected_sequence"]
    assert rejection_step["artifact_event_id"] == review["review"]["artifact_event_id"]
    assert rejection_step["lease_event_id"] == review["lease_event_id"]
    raw = send("POST", attempt + "/reviews", review, actor=actor, raw=True)
    assert send("POST", attempt + "/reviews", review, actor=actor, raw=True) == raw
    rejection = json.loads(raw)
    state = send("GET", workflow)
    assert rejection["to_state"] == state["workflow"]["state"] == BUILD + "rework-enrollment"
    assert [event["sequence"] for event in state["receipts"]] == list(range(1, sequence + 2))
    assert state["receipts"][-1]["event_id"] == rejection["event_id"]
    def enrollment_step(actor):
        return next(step for step in send("GET", workflow, actor=actor)["steps"]
                    if step["transition"] == BUILD + "enroll-rework-transition")

    assert "route" not in enrollment_step(3)
    basis = {**rejection, "attempt": 1}
    grant_body = grant_request(name, revision, basis, digest=DIGEST)
    send("POST", PROJECT + "/tasks/provision", grant_body, actor=2, status=403)
    replacement = send("POST", PROJECT + "/tasks/provision", grant_body, actor=6, status=201)
    assert send("POST", PROJECT + "/tasks/provision", grant_body, actor=6, status=201) == replacement
    altered_scope = {**grant_body["workflow_rework"], "rejection_event_id": json.loads(start_raw)["event_id"]}
    send("POST", PROJECT + "/tasks/provision", {**grant_body, "workflow_rework": altered_scope},
         actor=6, status=409)
    replacement_grant = next(item["id"] for item in replacement["grants"] if item["actions"] == ["claim"])
    assert replacement_grant != grant
    reenroll = {**enrollment_request(revision, basis, replacement_grant), "workflow_digest": DIGEST,
                "expected_sequence": sequence + 2, "expected_binding_generation": 1}
    route = attempt + "/enroll"
    assert "route" not in enrollment_step(2)
    step = enrollment_step(3)
    assert step["unavailable"] is None and step["route"] == route.removeprefix(PROJECT), step
    for field in ("expected_sequence", "expected_binding_generation", "rejected_attempt", "rejection_event_id"):
        assert step[field] == reenroll[field]
    assert step["grant_id"] == replacement_grant
    assert step["artifact_event_id"] == review["review"]["artifact_event_id"]
    assert step["findings"] == review["review"]["findings"]
    send("POST", route, {**reenroll, "enrollment_grant_id": grant}, actor=3, status=409)
    send("POST", route, {**reenroll, "expected_sequence": sequence + 1}, actor=3, status=409)
    send("POST", route, {**reenroll, "expected_binding_generation": 0}, actor=3, status=409)
    reenrolled = send("POST", route, reenroll, actor=3, raw=True)
    assert send("POST", route, reenroll, actor=3, raw=True) == reenrolled
    assert json.loads(reenrolled)["to_state"] == BUILD + "ready"
    rework = {"rejected_attempt": 1, "rejection_event_id": rejection["event_id"],
              "artifact_event_id": review["review"]["artifact_event_id"],
              "rejecting_role": review["role"], "findings": review["review"]["findings"]}

    def check_replacement_step(name):
        transition = BUILD + f"{name}-transition"
        step = next(step for step in send("GET", workflow, actor=3)["steps"]
                    if step["transition"] == transition)
        assert step.get("rework") == rework, step
        assert all("rework" not in step for step in send("GET", workflow, actor=2)["steps"])

    check_replacement_step("claim-build")
    replacement_claim = {
        "idempotency_key": "claim-replacement-round", "workflow_digest": DIGEST, "attempt": 1,
        "role": BUILD + "builder", "expected_state": BUILD + "ready", "expected_revision": revision,
        "expected_sequence": sequence + 3, "expected_generation": lease["generation"], "lease_seconds": 60,
        "enrollment_grant_id": replacement_grant,
    }
    send("POST", workflow + "/leases", {**replacement_claim, "enrollment_grant_id": grant},
         actor=3, status=409)
    fresh = send("POST", workflow + "/leases", replacement_claim, actor=3)
    assert fresh["generation"] == lease["generation"] + 1
    check_replacement_step("start-build")
    assert send("POST", attempt + "/start", start, actor=3, raw=True) == start_raw
    assert send("POST", attempt + "/reviews", review, actor=actor, raw=True) == raw
    new_start = {**start_body(DIGEST, revision, replacement_grant, fresh, "start-replacement-round"),
                 "expected_state": BUILD + "claimed", "expected_sequence": sequence + 4}
    send("POST", attempt + "/start", {**new_start, "lease_event_id": lease["event_id"],
         "lease_generation": lease["generation"], "enrollment_grant_id": grant}, actor=3, status=409)
    started_again = send("POST", attempt + "/start", new_start, actor=3, raw=True)
    assert json.loads(started_again)["to_state"] == BUILD + "in-progress"
    assert send("POST", attempt + "/start", new_start, actor=3, raw=True) == started_again
    check_replacement_step("submit")
    state = send("GET", workflow)
    assert state["workflow"]["state"] == BUILD + "in-progress"
    previous_route = attempt + "/artifact/" + patch["sha256"]
    previous_artifact = send("GET", previous_route, actor=3, raw=True)
    assert json.loads(previous_artifact)["event_id"] == review["review"]["artifact_event_id"]
    fresh_patch = artifact(2)
    submit = {**commit_body(DIGEST, revision, replacement_grant, fresh, fresh_patch, "replacement-submit"),
              "expected_state": BUILD + "in-progress", "expected_sequence": sequence + 5,
              "lease_event_id": fresh["event_id"], "start_event_id": json.loads(started_again)["event_id"]}
    for repeated in ({**fresh_patch, "head": patch["head"]}, {**patch, "head": fresh_patch["head"]}):
        send("POST", attempt + "/events", {**submit, "artifact": repeated}, actor=3, status=409)
    submitted = send("POST", attempt + "/events", submit, actor=3, raw=True)
    assert send("POST", attempt + "/events", submit, actor=3, raw=True) == submitted
    assert send("GET", previous_route, actor=3, raw=True) == previous_artifact
    state = send("GET", workflow)
    assert state["workflow"]["state"] == BUILD + "committed"
    return state["workflow"]["state"], [event["transition"] for event in state["receipts"]]


def builder_to_independent_dispatch(send, *, reviews=False, reclaim=False, renew=False,
                                    expire=False, hints=False, keys=False, rollback_state=None,
                                    prepare=None, previous_pin=None, rework_stage=None, pause_rework=False, resume_hold=False, pause_builder=False, builder_lease_seconds=None,
                                    pause_technical=False, package=WORKING_ROLE_PACKAGE,
                                    technical_lease_seconds=None, pause_ontology=False,
                                    ontology_lease_seconds=None, intake_setup=None, artifact_override=None, after_commit=None,
                                    before_submit=None):
    # Only the common path through the technical lease is shared by the
    # separate approval-enabled qualification fixture.
    if package.technical_transition != WORKING_ROLE_PACKAGE.technical_transition and not (reviews and pause_technical):
        raise ValueError("Alternate working packages require a technical review pause")
    digest = package.digest
    if intake_setup is None:
        stage_working_package(send, allow_pin=True, previous_pin=previous_pin, package=package)
        if prepare is not None:
            prepare()
        name = "working-role-admission-candidate"
        node = f"{PROJECT}/tasks/{name}"
        workflow = node + "/workflow"
        send("POST", node + "/accept", {"workflow_digest": digest, "enrollment_issuer": ISSUER})
        revision = send("GET", workflow)["work_revision"]
        send("POST", workflow + "/events", {
            "idempotency_key": "phase", "workflow_digest": digest,
            "transition": BUILD + "accept-phase-transition", "expected_state": BUILD + "design-scoped",
            "expected_revision": revision, "expected_sequence": 1,
        }, actor=2)
        grants = send("POST", PROJECT + "/tasks/provision", grant_request(name, revision, digest=digest),
                      actor=6, status=201)
        grant = grants["grants"][0]["id"]
        enrollment = send("POST", workflow + "/events", {
            "idempotency_key": "enrollment", "workflow_digest": digest,
            "transition": BUILD + "enroll-transition", "expected_state": BUILD + "enrollment",
            "expected_revision": revision, "expected_sequence": 2, "enrollment_grant_id": grant,
        }, actor=3)
        claim_sequence = 3
    else:
        if prepare is not None:
            prepare()
        # The callback returns the exact accepted task and committed enrollment.
        name, revision, grant, enrollment = intake_setup(send, package)
        workflow = f"{PROJECT}/tasks/{name}/workflow"
        assert enrollment["event_id"] and enrollment["to_state"] == BUILD + "ready"
        claim_sequence = enrollment["sequence"] + 1
    attempt = workflow + "/attempts/1"

    def check_route(name, actor, route, sequence):
        steps = send("GET", workflow, actor=actor)["steps"]
        row = next(step for step in steps if step["transition"] == BUILD + f"{name}-transition")
        assert row["unavailable"] is None and row["route"] == route.removeprefix(PROJECT), row
        assert row["expected_sequence"] == sequence, row
        return row

    if hints:
        claim_step = check_route("claim-build", 3, workflow + "/leases", claim_sequence)
        assert claim_step["grant_id"] == grant and claim_step["expected_generation"] == 0
        phase_steps = send("GET", workflow, actor=2)["steps"]
        assert all("route" not in step for step in phase_steps)
    claim = {
        "idempotency_key": "builder-claim", "workflow_digest": digest, "attempt": 1,
        "role": BUILD + "builder", "expected_state": BUILD + "ready", "expected_revision": revision,
        "expected_sequence": claim_sequence, "expected_generation": 0, "lease_seconds": builder_lease_seconds or (3 if reclaim or expire else 60), "enrollment_grant_id": grant,
    }
    if keys:
        send("POST", workflow + "/leases", {**claim, "idempotency_key": "enrollment"}, actor=3, status=409)
    claim_raw = send("POST", workflow + "/leases", claim, actor=3, raw=True)
    lease = json.loads(claim_raw)
    if reclaim:
        if hints:
            steps = send("GET", workflow, actor=3)["steps"]
            expiry = next(step for step in steps if step["transition"] == BUILD + "expire-builder-claim-transition")
            assert expiry["automatic"] is True and expiry["unavailable"] == "lease_active"
        sleep(max(0, (lease["expires_at"] - time_ns() // 1_000) / 1_000_000) + 0.01)
        send("POST", attempt + "/start", {**start_body(digest, revision, grant, lease, "expired-start"),
             "expected_state": BUILD + "claimed", "expected_sequence": claim_sequence + 1}, actor=3, status=409)
        if hints:
            expiry = check_route("expire-builder-claim", 3, workflow + "/leases", claim_sequence + 1)
            assert expiry["expected_generation"] == 1 and expiry["automatic"] is True
        lease = send("POST", workflow + "/leases", {**claim, "expected_state": BUILD + "claimed",
                     "expected_sequence": claim_sequence + 1, "expected_generation": 1, "lease_seconds": 60,
                     "idempotency_key": "replacement-claim"}, actor=3)
        assert lease["sequence"] == claim_sequence + 2 and lease["generation"] == 2
        assert send("POST", workflow + "/leases", claim, actor=3, raw=True) == claim_raw
    start_sequence = lease["sequence"] + 1
    if hints:
        start_step = check_route("start-build", 3, attempt + "/start", start_sequence)
        assert start_step["lease_event_id"] == lease["event_id"] and start_step["lease_generation"] == lease["generation"]
    start = {**start_body(digest, revision, grant, lease, "start"),
             "expected_state": BUILD + "claimed", "expected_sequence": start_sequence}
    start_raw = send("POST", attempt + "/start", start, actor=3, raw=True)
    started = json.loads(start_raw)
    if pause_builder:
        return dict(task=name, workflow=workflow, claim=claim, lease=lease, start=start, started=started,
                    grant=grant)
    if expire:
        route = workflow + "/working-role-expiry"
        expiry = {
            "workflow_digest": digest, "expected_revision": revision, "expected_sequence": start_sequence + 1,
            "expected_state": BUILD + "in-progress", "lease_event_id": lease["event_id"],
            "lease_generation": lease["generation"],
        }
        send("POST", route, expiry, actor=3, status=403)
        send("POST", route, expiry, status=409)
        sleep(max(0, (lease["expires_at"] - time_ns() // 1_000) / 1_000_000) + 0.01)
        send("POST", route, {**expiry, "lease_event_id": "other-lease"}, status=409)
        expired_raw = send("POST", route, expiry, raw=True)
        assert send("POST", route, expiry, raw=True) == expired_raw
        status = send("GET", workflow)
        assert status["workflow"]["state"] == BUILD + "builder-hold-unconfirmed"
        expired = json.loads(expired_raw)
        assert expired["actor"] == "system:staged-working-role-expiry"
        assert expired["trigger_actor"] == OPERATOR
        assert expired["trigger_event_id"] and expired["trigger_event_id"] != expired["event_id"]
        assert status["receipts"][-1]["event_id"] == expired["event_id"]
        assert status["receipts"][-1]["transition"] == BUILD + "in-progress-expire-working-role-transition"
        return status["workflow"]["state"], [event["transition"] for event in status["receipts"]]
    if renew:
        renewal_route = workflow + "/lease-renewals"
        renewal = {
            "idempotency_key": "builder-renew", "workflow_digest": digest,
            "expected_revision": revision, "expected_state": BUILD + "in-progress",
            "role": BUILD + "builder", "grant_id": grant, "lease_generation": lease["generation"],
            "lease_event_id": lease["event_id"], "expected_expires_at": lease["expires_at"], "lease_seconds": 180,
        }
        send("POST", renewal_route, renewal, actor=2, status=403)
        send("POST", renewal_route, {**renewal, "expected_expires_at": lease["expires_at"] - 1}, actor=3, status=409)
        renewed_raw = send("POST", renewal_route, renewal, actor=3, raw=True)
        renewed = json.loads(renewed_raw)
        assert renewed["generation"] == lease["generation"] and renewed["expires_at"] > lease["expires_at"]
        assert send("POST", renewal_route, renewal, actor=3, raw=True) == renewed_raw
        send("POST", renewal_route, {**renewal, "lease_seconds": 190}, actor=3, status=409)
        send("POST", renewal_route, {**renewal, "idempotency_key": "old-expiration"}, actor=3, status=409)
    if hints:
        submit_step = check_route("submit", 3, attempt + "/events", start_sequence + 1)
        assert submit_step["start_event_id"] == started["event_id"]
    patch = artifact(1) if artifact_override is None else artifact_override
    submit = {**commit_body(digest, revision, grant, lease, patch, "commit"),
              "expected_state": BUILD + "in-progress", "expected_sequence": start_sequence + 1,
              "lease_event_id": lease["event_id"], "start_event_id": started["event_id"]}
    if before_submit is not None:
        before_submit(attempt, submit)
    send("POST", attempt + "/events", {**submit, "start_event_id": "another-start"}, actor=3, status=409)
    send("POST", attempt + "/events", {**submit, "expected_sequence": start_sequence + 2}, actor=3, status=409)
    send("POST", attempt + "/events", submit, actor=2, status=403)
    if rollback_state is not None:
        before = send("GET", workflow, actor=3)
        with reject_artifact_notification(rollback_state):
            send("POST", attempt + "/events", submit, actor=3, status=500)
            assert send("GET", workflow, actor=3) == before
            send("GET", attempt + "/artifact/" + patch["sha256"], actor=3, status=404)
        with closing(sqlite3.connect(project_db(rollback_state))) as conn:
            assert conn.execute("SELECT COUNT(*) FROM workflow_working_artifacts").fetchone() == (0,)
    committed_raw = send("POST", attempt + "/events", submit, actor=3, raw=True)
    committed = json.loads(committed_raw)
    assert send("GET", workflow)["workflow"]["state"] == BUILD + "committed"
    if after_commit is not None:
        after_commit(workflow, committed, grant)
    if hints:
        step = check_route("dispatch-artifact", 2, attempt + "/dispatch", start_sequence + 2)
        assert step["artifact_event_id"] == committed["event_id"] and step["artifact_sha256"] == patch["sha256"]
    dispatch = {**dispatch_body(digest, revision, committed, patch, "dispatch"),
                "expected_state": BUILD + "committed", "expected_sequence": start_sequence + 2}
    dispatcher = 2
    if resume_hold:
        dispatch["dispatch_grant_id"] = "root-task"
        dispatcher = 1
    send("POST", attempt + "/dispatch", dispatch, actor=3, status=403)
    send("POST", attempt + "/dispatch", {**dispatch, "artifact_sha256": "0" * 64}, actor=dispatcher, status=409)
    dispatched_raw = send("POST", attempt + "/dispatch", dispatch, actor=dispatcher, raw=True)
    assert send("POST", attempt + "/events", submit, actor=3, raw=True) == committed_raw
    assert send("POST", attempt + "/dispatch", dispatch, actor=dispatcher, raw=True) == dispatched_raw
    assert send("POST", attempt + "/start", start, actor=3, raw=True) == start_raw
    state = send("GET", workflow, actor=2)
    assert state["workflow"]["state"] == BUILD + "ontology-ready"
    assert [event["sequence"] for event in state["receipts"]] == list(range(1, start_sequence + 3))
    assert state["receipts"][-1]["event_id"] == json.loads(dispatched_raw)["event_id"]
    if reviews:
        for stage, principal in [("ontology", ONTOLOGY), ("technical", TECHNICAL)]:
            grant_id = f"{stage}-review"
            send("POST", PROJECT + "/grants", {
                "id": grant_id, "parent_id": "root-task", "recipient": principal,
                "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
            }, status=201)
            send("POST", PROJECT + "/workflow/review-authority", {"grant": grant_id, "stage": stage}, status=201)
        stored_artifact = send("GET", attempt + "/artifact/" + patch["sha256"], actor=4)
        if submit.get("artifact_attachment"):
            assert stored_artifact["attachment"] == json.loads(patch["patch"])
            assert {name: stored_artifact[name] for name in ("base", "head", "sha256")} == {
                name: patch[name] for name in ("base", "head", "sha256")
            }
        else:
            assert {name: stored_artifact[name] for name in patch} == patch
        assert stored_artifact["event_id"] == committed["event_id"]
        send("GET", attempt + "/artifact/" + "0" * 64, actor=4, status=404)
        previous = None
        for stage, actor, ready, active, sequence in [
            ("ontology", 4, "ontology-ready", "ontology-in-review", start_sequence + 3),
            ("technical", 5, "technical-review-ready", "technical-in-review", start_sequence + 5),
        ]:
            common = {"workflow_digest": digest, "expected_revision": revision,
                      "role": BUILD + f"{stage}-reviewer", "review_grant_id": f"{stage}-review",
                      "enrollment_event_id": enrollment["event_id"]}
            claim = {**common, "expected_state": BUILD + ready, "expected_sequence": sequence,
                     "attempt": 1, "artifact_event_id": committed["event_id"],
                     "expected_generation": 0, "lease_seconds": 3 if resume_hold else 300 if rework_stage or pause_technical else 60,
                     "idempotency_key": f"claim-{stage}"}
            lease_seconds = ontology_lease_seconds if stage == "ontology" else technical_lease_seconds
            if lease_seconds is not None:
                claim["lease_seconds"] = lease_seconds
            proof = {field: patch[field] for field in ("base", "head", "sha256")}
            proof.update(artifact_event_id=committed["event_id"], verification="localGitDiff", findings="Review fixture")
            if previous is not None:
                claim["ontology_event_id"] = proof["ontology_event_id"] = previous["event_id"]
            if hints:
                claim_hint = check_route(f"claim-{stage}-review", actor, workflow + "/review-leases", sequence)
                assert claim_hint["enrollment_event_id"] == enrollment["event_id"]
                assert claim_hint["artifact_event_id"] == committed["event_id"]
                if previous is not None:
                    assert claim_hint["ontology_event_id"] == previous["event_id"]
                assert all("route" not in step for step in send("GET", workflow, actor=2)["steps"])
            review_lease = send("POST", workflow + "/review-leases", claim, actor=actor)
            approve_transition = (BUILD + "approve-ontology-transition"
                                  if stage == "ontology" else package.technical_transition)
            approve_edge = approve_transition.removeprefix(BUILD).removesuffix("-transition")
            if hints:
                review_hint = check_route(approve_edge, actor, attempt + "/reviews", sequence + 1)
                assert review_hint["lease_event_id"] == review_lease["event_id"]
                assert review_hint["lease_generation"] == review_lease["generation"]
                assert review_hint["lease_expires_at"] == review_lease["expires_at"]
            if renew:
                renewal = {
                    "idempotency_key": f"renew-{stage}", "workflow_digest": digest,
                    "expected_revision": revision, "expected_state": BUILD + active,
                    "role": common["role"], "grant_id": common["review_grant_id"],
                    "lease_generation": review_lease["generation"], "lease_event_id": review_lease["event_id"],
                    "expected_expires_at": review_lease["expires_at"], "lease_seconds": 180,
                }
                renewed = send("POST", workflow + "/lease-renewals", renewal, actor=actor)
                assert renewed["generation"] == review_lease["generation"]
                if hints:
                    review_hint = check_route(approve_edge, actor, attempt + "/reviews", sequence + 1)
                    assert review_hint["lease_expires_at"] == renewed["expires_at"]

            review = {**common, "transition": approve_transition,
                      "expected_state": BUILD + active, "expected_sequence": sequence + 1,
                      "lease_generation": review_lease["generation"], "lease_event_id": review_lease["event_id"],
                      "review": proof, "idempotency_key": f"approve-{stage}"}
            if (stage == "technical" and pause_technical) or (stage == "ontology" and pause_ontology):
                return attempt + "/reviews", review
            if resume_hold:
                return record_ontology_expiry(
                    send, name, workflow, claim, review, review_lease, committed, patch,
                )
            if rework_stage == stage:
                review["transition"] = BUILD + f"request-{stage}-changes-transition"
                review["idempotency_key"] = f"reject-{stage}"
                send("POST", attempt + "/reviews", {**review, "lease_event_id": "another-lease"},
                     actor=actor, status=409)
                context = {
                    "name": name, "workflow": workflow, "revision": revision, "grant": grant, "lease": lease,
                    "sequence": sequence, "actor": actor, "review": review, "start": start,
                    "start_raw": start_raw, "patch": patch,
                }
                return context if pause_rework else replace_rejected_round(send, context)
            send("POST", attempt + "/reviews", {**review, "lease_event_id": "another-lease"}, actor=actor, status=409)
            raw = send("POST", attempt + "/reviews", review, actor=actor, raw=True)
            assert send("POST", attempt + "/reviews", review, actor=actor, raw=True) == raw
            previous = json.loads(raw)

        state = send("GET", workflow)
        assert state["workflow"]["state"] == BUILD + "ready-to-push"
        assert [event["sequence"] for event in state["receipts"]] == list(range(1, start_sequence + 7))
    return state["workflow"]["state"], [event["transition"] for event in state["receipts"]]


def record_ontology_expiry(send, task, workflow, claim, review, lease, committed, patch):
    artifact_route = workflow + "/attempts/1/artifact/" + patch["sha256"]
    escrow = send("GET", artifact_route, actor=4, raw=True)
    expiry_route = workflow + "/working-role-expiry"
    expiry = {key: review[key] for key in (
        "workflow_digest", "expected_state", "expected_revision",
        "expected_sequence", "lease_generation", "lease_event_id",
    )}
    sleep(max(0, (lease["expires_at"] - time_ns() // 1_000) / 1_000_000) + 0.01)
    expired_raw = send("POST", expiry_route, expiry, raw=True)
    return dict(task=task, workflow=workflow, claim=claim, review=review, lease=lease,
                artifact_event=committed["event_id"], artifact_route=artifact_route, escrow=escrow,
                expiry_route=expiry_route, expiry=expiry, expired_raw=expired_raw)


def ontology_resume_request(expiry, expired_raw, lease, artifact_event):
    return dict(sorted({
        "idempotency_key": "resume-ontology",
        "workflow_digest": expiry["workflow_digest"],
        "expected_revision": expiry["expected_revision"],
        "expected_state": HELD,
        "expected_sequence": expiry["expected_sequence"] + 1,
        "hold_grant_id": "hold-control",
        "hold_event_id": json.loads(expired_raw)["event_id"],
        "lease_generation": lease["generation"],
        "artifact_event_id": artifact_event,
    }.items()))


def held_evidence(send, context):
    status = send("GET", context["workflow"])
    assert status["workflow"]["state"] == HELD
    assert send("POST", context["expiry_route"], context["expiry"], raw=True) == context["expired_raw"]
    assert send("GET", context["artifact_route"], actor=4, raw=True) == context["escrow"]
    return {field: status[field] for field in ("workflow", "receipts", "work_revision")}


def check_resume_schema(state, expected):
    with closing(sqlite3.connect(project_db(state))) as conn:
        actual = schema_version(conn)
        assert actual == expected, f"expected schema {expected}, got {actual}"
        objects = {row[0] for row in conn.execute("SELECT name FROM sqlite_schema")}
        for name in ("workflow_working_ontology_expiries", "workflow_working_ontology_resume_guard"):
            assert (name in objects) == (expected >= RESUME_SCHEMA), name
        assert "rdf_mirror_delivery" not in objects
        assert "accepted_by" not in {row[1] for row in conn.execute("PRAGMA table_info(rdf_mirror_events)")}
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def resume_ontology_hold(send, run_cli, *, task, workflow, claim, review, lease, artifact_event,
                         artifact_route, escrow, expiry_route, expiry, expired_raw):
    node = workflow.removesuffix("/workflow")
    attempt = workflow + "/attempts/1"
    snapshots = []

    def check_state(state, sequence, successor):
        status = send("GET", workflow)
        assert status["workflow"]["state"] == BUILD + state
        receipts = [receipt["transition"] for receipt in status["receipts"]]
        assert [receipt["sequence"] for receipt in status["receipts"]] == list(range(1, sequence + 1))
        step = next(step for step in status["steps"] if step["transition"] == BUILD + successor)
        ready = send("GET", PROJECT + "/tasks/ready", actor=4)
        assert ready == []
        assert send("GET", artifact_route, actor=4, raw=True) == escrow
        snapshots.append((state, receipts, step["transition"], step["role"], step["required_evidence"], ready))

    for grant, recipient in [
        ("hold-control", CONTROLLER), ("revoked-hold-control", DELEGATOR),
        ("reviewer-hold-control", ONTOLOGY), ("intake-hold-control", REVIEWER),
    ]:
        send("POST", PROJECT + "/grants", {
            "id": grant, "parent_id": "root-task", "recipient": recipient,
            "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
        }, status=201)
        send("POST", PROJECT + "/workflow/hold-authority", {"task": task, "grant": grant})
    send("POST", PROJECT + "/grants/revoked-hold-control/revoke")

    route = workflow + "/working-role-resume"
    transition = BUILD + RESUME_NAME
    expired = json.loads(expired_raw)
    sequence = review["expected_sequence"] + 1
    check_state("ontology-in-review-hold-unconfirmed", sequence - 1, RESUME_NAME)
    status = run_cli(7, "status", task) if run_cli else send("GET", workflow, actor=7)
    step = next(item for item in status["steps"] if item["transition"] == transition)
    assert step["unavailable"] is None and step["route"] == route.removeprefix(PROJECT), step
    assert step["expected_sequence"] == sequence and step["required_evidence"] == ["resolvedHold"]
    assert step["role"] == BUILD + "hold-controller" and step["event"] == BUILD + "resume-role-hold"
    assert step["resume_role"] == claim["role"]
    assert step["hold_event_id"] == expired["event_id"]
    assert step["lease_generation"] == lease["generation"]
    assert step["artifact_event_id"] == artifact_event
    for actor in (1, 2, 4):
        denied = next(item for item in send("GET", workflow, actor=actor)["steps"]
                      if item["transition"] == transition)
        assert denied["unavailable"] == "independent_hold_controller_required"
        assert {"route", "hold_event_id", "grant_id", "artifact_event_id"}.isdisjoint(denied)

    body = ontology_resume_request(expiry, expired_raw, lease, artifact_event)
    assert step["grant_id"] == body["hold_grant_id"]
    assert status["workflow"]["digest"] == body["workflow_digest"]
    assert status["work_revision"] == body["expected_revision"]
    send("POST", route, body, status=403)
    send("POST", route, {**body, "hold_grant_id": "reviewer-hold-control"}, actor=4, status=403)
    send("POST", route, {**body, "hold_grant_id": "intake-hold-control"}, actor=2, status=403)
    send("POST", route, {**body, "hold_grant_id": "revoked-hold-control"}, actor=9, status=404)
    for changes in (
        {"expected_sequence": sequence - 1}, {"expected_revision": status["work_revision"] + 1},
        {"workflow_digest": CLAIM_DIGEST}, {"lease_generation": lease["generation"] + 1},
        {"hold_event_id": "0" * 64}, {"artifact_event_id": "0" * 64}, {"expected_sequence": 2**64 - 1},
    ):
        send("POST", route, {**body, **changes}, actor=7, status=409)
    generic = {key: body[key] for key in (
        "idempotency_key", "workflow_digest", "expected_revision", "expected_state", "expected_sequence",
    )}
    send("POST", workflow + "/events", {**generic, "transition": transition}, actor=7, status=409)
    send("POST", node + "/claim", {"lease_seconds": 30}, actor=3, status=409)
    next_claim = {**claim, "expected_generation": lease["generation"], "expected_sequence": sequence + 1,
                  "idempotency_key": "resumed-ontology-claim", "lease_seconds": 60}
    send("POST", workflow + "/review-leases", next_claim, actor=4, status=409)
    assert send("GET", workflow, actor=7) == status

    if run_cli:
        cli_receipt = run_cli(
            7, "hold", "resume-ontology", "--task", task, "--key", body["idempotency_key"],
            "--work-revision", str(body["expected_revision"]), "--expected-sequence", str(sequence),
            "--hold-grant", body["hold_grant_id"], "--hold-event", body["hold_event_id"],
            "--lease-generation", str(body["lease_generation"]), "--artifact-event", body["artifact_event_id"],
        )
    resumed_raw = send("POST", route, body, actor=7, raw=True)
    resumed = json.loads(resumed_raw)
    if run_cli:
        assert resumed == cli_receipt
    assert resumed["transition"] == transition and resumed["actor"] == CONTROLLER
    assert resumed["hold_event_id"] == expired["event_id"] and resumed["fenced_generation"] == lease["generation"]
    assert resumed["resume_role"] == claim["role"] and resumed["artifact_event_id"] == artifact_event
    send("POST", route, {**body, "expected_sequence": sequence + 1}, actor=7, status=409)
    send("POST", route, {**body, "idempotency_key": "second-resume"}, actor=7, status=409)
    check_state("ontology-ready", sequence, "claim-ontology-review-transition")
    (hint,) = send("GET", workflow, actor=4)["steps"]
    assert hint["transition"] == BUILD + "claim-ontology-review-transition"
    assert hint["route"] == (workflow + "/review-leases").removeprefix(PROJECT)
    assert hint["expected_generation"] == lease["generation"] and hint["expected_sequence"] == sequence + 1
    assert hint["artifact_event_id"] == artifact_event and hint["grant_id"] == claim["review_grant_id"]
    send("POST", workflow + "/review-leases", next_claim, actor=7, status=403)
    send("POST", workflow + "/review-leases", {**next_claim, "expected_generation": 0}, actor=4, status=409)
    fresh_raw = send("POST", workflow + "/review-leases", next_claim, actor=4, raw=True)
    fresh = json.loads(fresh_raw)
    assert fresh["generation"] == lease["generation"] + 1 and fresh["event_id"] != lease["event_id"]
    check_state("ontology-in-review", sequence + 1, "approve-ontology-transition")
    next_review = {**review, "expected_sequence": sequence + 2}
    send("POST", attempt + "/reviews", next_review, actor=4, status=409)
    next_review.update(lease_generation=fresh["generation"], lease_event_id=fresh["event_id"])
    approved = send("POST", attempt + "/reviews", next_review, actor=4, raw=True)
    check_state("technical-review-ready", sequence + 2, "claim-technical-review-transition")
    return snapshots, (
        ("POST", expiry_route, expiry, 1, expired_raw),
        ("POST", route, body, 7, resumed_raw),
        ("POST", workflow + "/review-leases", next_claim, 4, fresh_raw),
        ("POST", attempt + "/reviews", next_review, 4, approved),
        ("GET", artifact_route, None, 4, escrow),
    )


def record_prior_state(send, state):
    earlier = retain_previous_pin(send)
    claim_new_package(send, state, previous_pin=earlier, expected_schema=59)
    node = PROJECT + "/tasks/claim-admission-candidate/workflow"
    pin = send("GET", node, actor=3)
    assert pin["workflow"]["state"] == BUILD + "in-progress"
    with closing(sqlite3.connect(project_db(state))) as conn:
        assert schema_version(conn) == 59
        lease_event, grant = conn.execute(
            "SELECT event_id, grant_id FROM workflow_staged_builder_leases "
            "WHERE task_id = 'claim-admission-candidate' AND generation = 2"
        ).fetchone()
    body = {
        "workflow_digest": CLAIM_DIGEST, "expected_revision": pin["work_revision"],
        "expected_state": BUILD + "claimed", "expected_sequence": 6,
        "lease_generation": 2, "lease_event_id": lease_event,
        "enrollment_grant_id": grant, "idempotency_key": "start-build",
    }
    receipt = send("POST", node + "/attempts/1/start", body, actor=3, raw=True)
    return earlier, node, pin, body, receipt


def check_prior_state(send, state, before):
    earlier, node, pin, body, receipt = before
    assert send("GET", WORKFLOW) == earlier
    assert send("GET", node, actor=3) == pin
    assert send("POST", node + "/attempts/1/start", body, actor=3, raw=True) == receipt
    with closing(sqlite3.connect(project_db(state))) as conn:
        assert schema_version(conn) == latest_schema_version()
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    return earlier


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["native", "workerd", "both"], default="both")
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=Path)
    parser.add_argument("--default-native-bin", type=Path, help="Native build without workflow-role-preview")
    parser.add_argument("--default-worker-config", type=Path, help="Worker build without workflow-role-preview")
    parser.add_argument("--working", action="store_true")
    parser.add_argument("--reviews", action="store_true")
    parser.add_argument("--reclaim", action="store_true")
    parser.add_argument("--renew", action="store_true")
    parser.add_argument("--expire", action="store_true")
    parser.add_argument("--hints", action="store_true")
    parser.add_argument("--keys", action="store_true")
    parser.add_argument("--rollback", action="store_true")
    parser.add_argument("--rework-stage", choices=["ontology", "technical"])
    parser.add_argument("--resume-hold", action="store_true")
    parser.add_argument("--cli-bin", type=Path, help="Use the preview CLI for signed resume")
    args = parser.parse_args()
    if args.cli_bin and not args.resume_hold:
        parser.error("--cli-bin requires --resume-hold")
    if (args.default_native_bin or args.default_worker_config) and not args.resume_hold:
        parser.error("default build checks require --resume-hold")
    if args.resume_hold and any((args.rework_stage, args.expire, args.reclaim, args.renew, args.rollback)):
        parser.error("--resume-hold runs its own expiry and restart scenario")
    if args.expire and (args.reclaim or args.renew or args.reviews or args.rework_stage or args.resume_hold):
        parser.error("working expiry ends this fixture in unconfirmed hold")

    if (args.predecessor_native_bin or args.predecessor_worker_config) and not (args.working or args.rework_stage or args.resume_hold):
        parser.error("predecessor qualification requires --working, --rework-stage or --resume-hold")
    if args.resume_hold:
        for selected, predecessor_bin in (
            (args.host in ("native", "both"), args.predecessor_native_bin),
            (args.host in ("workerd", "both"), args.predecessor_worker_config),
        ):
            if selected and not predecessor_bin:
                parser.error("--resume-hold requires the selected host's d58f004c predecessor build")

    def predecessor(send, state):
        if not args.rework_stage:
            return record_prior_state(send, state)
        context = builder_to_independent_dispatch(send, reviews=True, rework_stage=args.rework_stage,
                                                  pause_rework=True)
        with closing(sqlite3.connect(project_db(state))) as conn:
            assert schema_version(conn) == 61
        return context

    def resume_on_host(host, state, options, old_options, default_options):
        with host(state, crash_on_exit=True, **old_options) as origin:
            send = request(origin, signer)
            context = builder_to_independent_dispatch(send, reviews=True, resume_hold=True)
            held = held_evidence(send, context)
            workflow = context["workflow"]
            route = workflow + "/working-role-resume"
            body = ontology_resume_request(
                context["expiry"], context["expired_raw"], context["lease"], context["artifact_event"],
            )
        check_resume_schema(state, PREDECESSOR_SCHEMA)
        with host(state, crash_on_exit=True, **old_options) as origin:
            send = request(origin, signer)
            assert held_evidence(send, context) == held
            (step,) = send("GET", workflow, actor=4)["steps"]
            assert step["transition"] == BUILD + RESUME_NAME
            assert step["unavailable"] == "missing_adapter" and "route" not in step, step
            send("POST", route, body, actor=4, status=404)
            assert held_evidence(send, context) == held
        check_resume_schema(state, PREDECESSOR_SCHEMA)
        print(f"{host.__name__}: PR203 held at schema 63 and denied resume after restart", flush=True)

        with host(state, crash_on_exit=True, **options) as origin:
            send = request(origin, signer)
            assert held_evidence(send, context) == held
            check_resume_schema(state, latest_schema_version())

            def run_cli(actor, *parts):
                return cli_hold(args.cli_bin, origin, state.parent, actor, *parts, project=PROJECT)

            snapshots, replays = resume_ontology_hold(send, run_cli if args.cli_bin else None, **context)
        with host(state, **options) as origin:
            send = request(origin, signer)
            for method, route, body, actor, expected in replays:
                assert send(method, route, body, actor=actor, raw=True) == expected
            _, resume_route, body, _, _ = replays[1]
        if default_options:
            with host(state, **default_options) as origin:
                send = request(origin, signer)
                # The same controller and body can replay on the preview host.
                send("POST", resume_route, body, actor=7, status=404)
            check_resume_schema(state, latest_schema_version())
            print(f"{host.__name__}: default build denied the signed schema 64 resume replay")
        with host(state, **options) as origin:
            send = request(origin, signer)
            assert send("POST", resume_route, body, actor=7, raw=True) == replays[1][-1]
            send("POST", PROJECT + "/grants/hold-control/revoke")
            send("POST", resume_route, body, actor=7, status=404)
            workflow = resume_route.removesuffix("/working-role-resume")
            assert len(send("GET", workflow)["receipts"]) == len(snapshots[-1][1])
        with closing(sqlite3.connect(project_db(state))) as conn:
            assert conn.execute("SELECT COUNT(*) FROM workflow_working_artifacts").fetchone() == (1,)
            assert conn.execute("SELECT COUNT(*) FROM workflow_working_unconfirmed_holds").fetchone() == (1,)
            assert conn.execute("SELECT COUNT(*) FROM workflow_working_role_events WHERE transition = ?",
                                (BUILD + RESUME_NAME,)).fetchone() == (1,)
            previous = context["lease"]["generation"]
            assert conn.execute(
                "SELECT generation, holder, grant_id FROM workflow_working_role_leases "
                "WHERE task_id = ? AND role = ? ORDER BY generation",
                (context["task"], BUILD + "ontology-reviewer"),
            ).fetchall() == [(generation, ONTOLOGY, context["claim"]["review_grant_id"])
                             for generation in (previous, previous + 1)]
        check_resume_schema(state, latest_schema_version())
        return snapshots

    def exercise(send, state, prior):
        if args.rework_stage and prior:
            before = send("GET", prior["workflow"])
            assert before["workflow"]["state"] == prior["review"]["expected_state"]
            assert before["work_revision"] == prior["revision"]
            assert before["receipts"][-1]["event_id"] == prior["review"]["lease_event_id"]
            result = replace_rejected_round(send, prior)
            with closing(sqlite3.connect(project_db(state))) as conn:
                assert schema_version(conn) == latest_schema_version()
                assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
            return result
        previous_pin = check_prior_state(send, state, prior) if prior else None
        if args.working or args.reviews or args.reclaim or args.renew or args.expire or args.hints or args.keys or args.rollback or args.rework_stage:
            result = builder_to_independent_dispatch(send, reviews=args.reviews or args.rework_stage is not None, reclaim=args.reclaim, renew=args.renew, expire=args.expire, hints=args.hints, keys=args.keys,
                                                     rollback_state=state if args.rollback else None, previous_pin=previous_pin,
                                                     rework_stage=args.rework_stage)
            if args.rework_stage:
                with closing(sqlite3.connect(project_db(state))) as conn:
                    assert schema_version(conn) == latest_schema_version()
                    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
            return result
        return stage_working_package(send)
    signer = build_signer()
    results = []
    with TemporaryDirectory(prefix="workflow-staged-working-roles-") as temp:
        root = Path(temp)
        os.environ["CLOUDFLARE_CF_FETCH_ENABLED"] = "false"
        os.environ["CLOUDFLARE_DEV_REGISTRY_PATH"] = str(root / "registry")
        os.environ["WRANGLER_LOG_PATH"] = str(root / "logs")
        if args.host in ("native", "both"):
            state = root / "sqlite"
            previous = None
            if args.predecessor_native_bin and not args.resume_hold:
                with native(state, executable=args.predecessor_native_bin, workflow_role_preview=True) as origin:
                    previous = predecessor(request(origin, signer), state)
            options = {"executable": args.native_bin, "workflow_role_preview": True}
            if args.resume_hold:
                old = {**options, "executable": args.predecessor_native_bin}
                default = {"executable": args.default_native_bin} if args.default_native_bin else None
                results.append(resume_on_host(native, state, options, old, default))
            else:
                with native(state, **options) as origin:
                    results.append(exercise(request(origin, signer), state, previous))
            print("SQLite signed 0.5 qualification passed")
        if args.host in ("workerd", "both"):
            state = root / "workerd"
            previous = None
            if args.predecessor_worker_config and not args.resume_hold:
                with worker(state, config=args.predecessor_worker_config, workflow_role_preview=True) as origin:
                    previous = predecessor(request(origin, signer), state)
            options = {"config": args.worker_config, "workflow_role_preview": True}
            if args.resume_hold:
                old = {**options, "config": args.predecessor_worker_config}
                default = {"config": args.default_worker_config} if args.default_worker_config else None
                results.append(resume_on_host(worker, state, options, old, default))
            else:
                with worker(state, **options) as origin:
                    results.append(exercise(request(origin, signer), state, previous))
            print("workerd signed 0.5 qualification passed")
    if len(results) == 2:
        assert results[0] == results[1]


if __name__ == "__main__":
    main()
