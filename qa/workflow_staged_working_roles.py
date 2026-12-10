"""Verify signed staged working-role qualification on disposable SQLite and workerd."""

import argparse
from contextlib import closing, contextmanager
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep, time_ns

from rdf_revision_index import project_db, schema_version
from test_lifecycle_staged_admission import WORKING_DIGEST as DIGEST, WORKING_SOURCE_FILE
from run import ROOT, native, worker
from workflow_lifecycle_first_event import (
    BRANCH, BUILD, PACKAGES_ROUTE, PROJECT, QUALIFICATION, WORKFLOW, candidate,
    refused_pin, request,
)
from workflow_staged_builder_claim import CLAIM_DIGEST, claim_new_package, retain_previous_pin
from workflow_build_dispatch_preview import artifact, commit_body, dispatch_body, start_body
from workflow_rework_profile import ISSUER, ONTOLOGY, TECHNICAL, enrollment_request, grant_request
from signing import OPERATOR, build_signer

PACKAGE = ROOT / "crates/workflow/packages" / WORKING_SOURCE_FILE


def stage_working_package(send, *, allow_pin=False, previous_pin=None):
    earlier = retain_previous_pin(send) if previous_pin is None else previous_pin
    assert send("GET", WORKFLOW) == earlier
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
                                    prepare=None, previous_pin=None, rework_stage=None, pause_rework=False):
    stage_working_package(send, allow_pin=True, previous_pin=previous_pin)
    if prepare is not None:
        prepare()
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
    enrollment = send("POST", workflow + "/events", {
        "idempotency_key": "enrollment", "workflow_digest": DIGEST,
        "transition": BUILD + "enroll-transition", "expected_state": BUILD + "enrollment",
        "expected_revision": revision, "expected_sequence": 2, "enrollment_grant_id": grant,
    }, actor=3)
    def check_route(name, actor, route, sequence):
        steps = send("GET", workflow, actor=actor)["steps"]
        row = next(step for step in steps if step["transition"] == BUILD + f"{name}-transition")
        assert row["unavailable"] is None and row["route"] == route.removeprefix(PROJECT), row
        assert row["expected_sequence"] == sequence, row
        return row

    if hints:
        claim_step = check_route("claim-build", 3, workflow + "/leases", 3)
        assert claim_step["grant_id"] == grant and claim_step["expected_generation"] == 0
        phase_steps = send("GET", workflow, actor=2)["steps"]
        assert all("route" not in step for step in phase_steps)
    claim = {
        "idempotency_key": "builder-claim", "workflow_digest": DIGEST, "attempt": 1,
        "role": BUILD + "builder", "expected_state": BUILD + "ready", "expected_revision": revision,
        "expected_sequence": 3, "expected_generation": 0, "lease_seconds": 3 if reclaim or expire else 60, "enrollment_grant_id": grant,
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
        send("POST", attempt + "/start", {**start_body(DIGEST, revision, grant, lease, "expired-start"),
             "expected_state": BUILD + "claimed", "expected_sequence": 4}, actor=3, status=409)
        if hints:
            expiry = check_route("expire-builder-claim", 3, workflow + "/leases", 4)
            assert expiry["expected_generation"] == 1 and expiry["automatic"] is True
        lease = send("POST", workflow + "/leases", {**claim, "expected_state": BUILD + "claimed",
                     "expected_sequence": 4, "expected_generation": 1, "lease_seconds": 60,
                     "idempotency_key": "replacement-claim"}, actor=3)
        assert lease["sequence"] == 5 and lease["generation"] == 2
        assert send("POST", workflow + "/leases", claim, actor=3, raw=True) == claim_raw
    start_sequence = lease["sequence"] + 1
    if hints:
        start_step = check_route("start-build", 3, attempt + "/start", start_sequence)
        assert start_step["lease_event_id"] == lease["event_id"] and start_step["lease_generation"] == lease["generation"]
    start = {**start_body(DIGEST, revision, grant, lease, "start"),
             "expected_state": BUILD + "claimed", "expected_sequence": start_sequence}
    start_raw = send("POST", attempt + "/start", start, actor=3, raw=True)
    started = json.loads(start_raw)
    if expire:
        route = workflow + "/working-role-expiry"
        expiry = {
            "workflow_digest": DIGEST, "expected_revision": revision, "expected_sequence": start_sequence + 1,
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
            "idempotency_key": "builder-renew", "workflow_digest": DIGEST,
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
    patch = artifact(1)
    submit = {**commit_body(DIGEST, revision, grant, lease, patch, "commit"),
              "expected_state": BUILD + "in-progress", "expected_sequence": start_sequence + 1,
              "lease_event_id": lease["event_id"], "start_event_id": started["event_id"]}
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
    if hints:
        step = check_route("dispatch-artifact", 2, attempt + "/dispatch", start_sequence + 2)
        assert step["artifact_event_id"] == committed["event_id"] and step["artifact_sha256"] == patch["sha256"]
    dispatch = {**dispatch_body(DIGEST, revision, committed, patch, "dispatch"),
                "expected_state": BUILD + "committed", "expected_sequence": start_sequence + 2}
    send("POST", attempt + "/dispatch", dispatch, actor=3, status=403)
    send("POST", attempt + "/dispatch", {**dispatch, "artifact_sha256": "0" * 64}, actor=2, status=409)
    dispatched_raw = send("POST", attempt + "/dispatch", dispatch, actor=2, raw=True)
    assert send("POST", attempt + "/events", submit, actor=3, raw=True) == committed_raw
    assert send("POST", attempt + "/dispatch", dispatch, actor=2, raw=True) == dispatched_raw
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
        assert {name: stored_artifact[name] for name in patch} == patch
        assert stored_artifact["event_id"] == committed["event_id"]
        send("GET", attempt + "/artifact/" + "0" * 64, actor=4, status=404)
        previous = None
        for stage, actor, ready, active, sequence in [
            ("ontology", 4, "ontology-ready", "ontology-in-review", start_sequence + 3),
            ("technical", 5, "technical-review-ready", "technical-in-review", start_sequence + 5),
        ]:
            common = {"workflow_digest": DIGEST, "expected_revision": revision,
                      "role": BUILD + f"{stage}-reviewer", "review_grant_id": f"{stage}-review",
                      "enrollment_event_id": enrollment["event_id"]}
            claim = {**common, "expected_state": BUILD + ready, "expected_sequence": sequence,
                     "attempt": 1, "artifact_event_id": committed["event_id"],
                     "expected_generation": 0, "lease_seconds": 300 if rework_stage else 60,
                     "idempotency_key": f"claim-{stage}"}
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
            if hints:
                review_hint = check_route(f"approve-{stage}", actor, attempt + "/reviews", sequence + 1)
                assert review_hint["lease_event_id"] == review_lease["event_id"]
                assert review_hint["lease_generation"] == review_lease["generation"]
                assert review_hint["lease_expires_at"] == review_lease["expires_at"]
            if renew:
                renewal = {
                    "idempotency_key": f"renew-{stage}", "workflow_digest": DIGEST,
                    "expected_revision": revision, "expected_state": BUILD + active,
                    "role": common["role"], "grant_id": common["review_grant_id"],
                    "lease_generation": review_lease["generation"], "lease_event_id": review_lease["event_id"],
                    "expected_expires_at": review_lease["expires_at"], "lease_seconds": 180,
                }
                renewed = send("POST", workflow + "/lease-renewals", renewal, actor=actor)
                assert renewed["generation"] == review_lease["generation"]
                if hints:
                    review_hint = check_route(f"approve-{stage}", actor, attempt + "/reviews", sequence + 1)
                    assert review_hint["lease_expires_at"] == renewed["expires_at"]

            review = {**common, "transition": BUILD + f"approve-{stage}-transition",
                      "expected_state": BUILD + active, "expected_sequence": sequence + 1,
                      "lease_generation": review_lease["generation"], "lease_event_id": review_lease["event_id"],
                      "review": proof, "idempotency_key": f"approve-{stage}"}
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
        assert schema_version(conn) == 62
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    return earlier


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["native", "workerd", "both"], default="both")
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=Path)
    parser.add_argument("--working", action="store_true")
    parser.add_argument("--reviews", action="store_true")
    parser.add_argument("--reclaim", action="store_true")
    parser.add_argument("--renew", action="store_true")
    parser.add_argument("--expire", action="store_true")
    parser.add_argument("--hints", action="store_true")
    parser.add_argument("--keys", action="store_true")
    parser.add_argument("--rollback", action="store_true")
    parser.add_argument("--rework-stage", choices=["ontology", "technical"])
    args = parser.parse_args()
    if args.expire and (args.reclaim or args.renew or args.reviews or args.rework_stage):
        parser.error("working expiry ends this fixture in unconfirmed hold")

    if (args.predecessor_native_bin or args.predecessor_worker_config) and not (args.working or args.rework_stage):
        parser.error("predecessor qualification requires --working or --rework-stage")

    def predecessor(send, state):
        if not args.rework_stage:
            return record_prior_state(send, state)
        context = builder_to_independent_dispatch(send, reviews=True, rework_stage=args.rework_stage,
                                                  pause_rework=True)
        with closing(sqlite3.connect(project_db(state))) as conn:
            assert schema_version(conn) == 61
        return context

    def exercise(send, state, prior):
        if args.rework_stage and prior:
            before = send("GET", prior["workflow"])
            assert before["workflow"]["state"] == prior["review"]["expected_state"]
            assert before["work_revision"] == prior["revision"]
            assert before["receipts"][-1]["event_id"] == prior["review"]["lease_event_id"]
            result = replace_rejected_round(send, prior)
            with closing(sqlite3.connect(project_db(state))) as conn:
                assert schema_version(conn) == 62
                assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
            return result
        previous_pin = check_prior_state(send, state, prior) if prior else None
        if args.working or args.reviews or args.reclaim or args.renew or args.expire or args.hints or args.keys or args.rollback or args.rework_stage:
            result = builder_to_independent_dispatch(send, reviews=args.reviews or args.rework_stage is not None, reclaim=args.reclaim, renew=args.renew, expire=args.expire, hints=args.hints, keys=args.keys,
                                                     rollback_state=state if args.rollback else None, previous_pin=previous_pin,
                                                     rework_stage=args.rework_stage)
            if args.rework_stage:
                with closing(sqlite3.connect(project_db(state))) as conn:
                    assert schema_version(conn) == 62
                    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
            return result
        return stage_working_package(send)
    signer = build_signer()
    results = []
    with TemporaryDirectory(prefix="workflow-staged-working-roles-") as temp:
        root = Path(temp)
        if args.host in ("native", "both"):
            state = root / "sqlite"
            previous = None
            if args.predecessor_native_bin:
                with native(state, executable=args.predecessor_native_bin, workflow_role_preview=True) as origin:
                    previous = predecessor(request(origin, signer), state)
            with native(state, executable=args.native_bin, workflow_role_preview=True) as origin:
                results.append(exercise(request(origin, signer), state, previous))
            print("SQLite signed 0.5 qualification passed")
        if args.host in ("workerd", "both"):
            state = root / "workerd"
            previous = None
            if args.predecessor_worker_config:
                with worker(state, config=args.predecessor_worker_config, workflow_role_preview=True) as origin:
                    previous = predecessor(request(origin, signer), state)
            with worker(state, config=args.worker_config, workflow_role_preview=True) as origin:
                results.append(exercise(request(origin, signer), state, previous))
            print("workerd signed 0.5 qualification passed")
    if len(results) == 2:
        assert results[0] == results[1]


if __name__ == "__main__":
    main()
