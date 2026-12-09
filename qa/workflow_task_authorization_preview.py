"""Exercise an optional pre-intake task authorization under signed local HTTP."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import math
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter_ns

from run import native, worker
from workflow_hold_preview import DELEGATOR, admitted as hold_admitted, cli_hold as workflow_cli, hold_request
from workflow_rework_profile import (
    BRANCH, BUILD, DIGEST as REWORK_DIGEST, ISSUER, PROJECT, WORKFLOW, bootstrap, build_artifact, enrollment_request,
    grant_request, review_request, signed,
)
from workflow_role_preview import CURRENT_PREVIEW_SCHEMA, check_schema_version


HOLD_DIGEST = "d151effa6349c931b3cc60e27d37c65ab17d7038c6caa060100735699102f582"
APPROVER = "5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc"


def create_task(send, task, digest, designate=True):
    branch = BRANCH + task + "/"
    base = f"{PROJECT}/tasks/{task}"
    send("POST", PROJECT + "/nodes", {"id": task, "path": branch, "title": "First scoped revision"}, expect=201)
    send("POST", base + "/accept", {"workflow_digest": digest}, expect=400)
    send("POST", base + "/accept", {"workflow_digest": digest, "enrollment_issuer": ISSUER})
    owner = f"{task}-owner"
    approver = f"{task}-authorizer"
    for grant, recipient, actions in [
        (owner, ISSUER, ["read", "write"]), (approver, APPROVER, ["read", "approve"]),
    ]:
        send("POST", PROJECT + "/grants",
             {"id": grant, "parent_id": "root-task", "recipient": recipient,
              "branch": branch, "actions": actions, "delegable": False}, expect=201)
    body = {"task": task, "grant": approver}
    send("POST", PROJECT + "/workflow/task-authorization-authority?unexpected=1", body, expect=404)
    if designate:
        assigned = send("POST", PROJECT + "/workflow/task-authorization-authority", body)
        assert send("POST", PROJECT + "/workflow/task-authorization-authority", body) == assigned
        send("POST", PROJECT + "/phases/authority", {"grant": approver}, expect=409)
        send("POST", PROJECT + "/workflow/review-authority", {"grant": approver, "stage": "technical"}, expect=409)
    return base, owner, approver


def offer_input(digest, revision, grant, generation, key, previous=None, decision=None):
    return {"workflow_digest": digest, "expected_revision": revision, "owner_grant_id": grant,
            "expected_generation": generation, "idempotency_key": key,
            "previous_request_event_id": previous["event_id"] if previous else None,
            "previous_decision_event_id": decision["event_id"] if decision else None}


def decision_input(digest, revision, grant, offer, decision, key, reason=None):
    result = {"workflow_digest": digest, "expected_revision": revision, "authorization_grant_id": grant,
              "request_event_id": offer["event_id"], "decision": decision, "idempotency_key": key}
    if reason is not None:
        result["reason"] = reason
    return result


def phase_input(digest, revision, key):
    return {"workflow_digest": digest, "expected_revision": revision,
            "expected_state": BUILD + "phase-dependency-review",
            "transition": BUILD + "accept-phase-transition", "idempotency_key": key}


def owner_revises(send, task, base, **changes):
    node = send("GET", PROJECT + f"/nodes/{task}", actor=6)
    send("PUT", PROJECT + f"/nodes/{task}", {"expected_version": node["version"], **changes}, actor=6)
    return send("GET", base + "/workflow")["work_revision"]


def exercise(send, digest):
    task = "authorization-lifecycle"
    base, owner, approver = create_task(send, task, digest)
    send("POST", PROJECT + "/grants/issuer/revoke")  # Leave the owner only its exact task leaf.
    route = base + "/workflow/authorization-requests"
    intake = base + "/workflow/events"
    initial = send("GET", base + "/workflow")
    first = initial["work_revision"]
    assert initial["task_authorization"]["status"] == "missing_request"
    steps = {step["transition"]: step for step in initial["steps"]}
    phase_step = steps[BUILD + "accept-phase-transition"]
    assert phase_step["unavailable"] == "task_authorization_required"
    assert "approvedTaskAuthorization" in phase_step["required_evidence"]
    assert steps[BUILD + "request-task-authorization-transition"]["unavailable"] == "scoped_authorization_owner_required"
    send("POST", intake, phase_input(digest, first, "intake-before-approval"), actor=2, expect=409)
    requested = offer_input(digest, first, owner, 0, "initial-offer")
    send("POST", route, requested, actor=3, expect=404)
    send("POST", route, requested, actor=2, expect=403)
    send("POST", route + "?unexpected=1", requested, actor=6, expect=404)
    offered = send("POST", route, requested, actor=6)
    assert offered["generation"] == 1
    assert offered["work_revision"] == first
    assert send("GET", base + "/workflow")["task_authorization"]["status"] == "waiting_for_approval"
    assert send("POST", route, requested, actor=6) == offered
    decision_route = f"{route}/{offered['generation']}/decision"
    deny = decision_input(digest, first, approver, offered, "reject", "reject-first")
    send("POST", decision_route, deny, actor=7, expect=400)
    send("POST", decision_route, {**deny, "reason": "é" * 513}, actor=7, expect=400)
    deny["reason"] = "Revise the requested outcome."
    send("POST", decision_route + "?unexpected=1", deny, actor=7, expect=404)
    send("POST", decision_route, deny, actor=6, expect=403)
    rejected = send("POST", decision_route, deny, actor=7)
    assert rejected["decision"] == "reject" and rejected["work_revision"] == first
    status = send("GET", base + "/workflow")["task_authorization"]
    assert status["status"] == "rejected" and status["owner"] == ISSUER
    assert send("POST", decision_route, deny, actor=7) == rejected
    send("POST", intake, phase_input(digest, first, "intake-rejected"), actor=2, expect=409)
    send("POST", route, offer_input(digest, first, owner, 1, "same-revision", offered, rejected), actor=6, expect=409)

    revised = owner_revises(send, task, base, title="Owner's revised outcome")
    assert revised > first
    offered = send("POST", route, offer_input(digest, revised, owner, 1, "revised-offer", offered, rejected), actor=6)
    assert offered["generation"] == 2
    approve = decision_input(digest, revised, approver, offered, "approve", "approve-revised")
    accepted = send("POST", f"{route}/2/decision", approve, actor=7)
    assert accepted["decision"] == "approve"
    assert send("GET", base + "/workflow")["task_authorization"]["status"] == "approved"
    # Editing before intake must not allow an earlier approval to carry over.
    revised_again = owner_revises(send, task, base, priority=42)
    assert revised_again > revised
    assert send("GET", base + "/workflow")["task_authorization"]["status"] == "stale"
    send("POST", intake, phase_input(digest, revised_again, "intake-stale-decision"), actor=2, expect=409)
    send("POST", f"{route}/2/decision", {**approve, "idempotency_key": "stale-old-decision"},
         actor=7, expect=409)

    offered = send("POST", route, offer_input(digest, revised_again, owner, 2, "final-offer", offered, accepted), actor=6)
    racing = Barrier(2)

    def contender(key):
        racing.wait(timeout=5)
        return send("POST", f"{route}/3/decision",
                    decision_input(digest, revised_again, approver, offered, "approve", key),
                    actor=7, expect=(200, 409))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(contender, ["one-final-decision", "other-final-decision"]))
    winners = [result for result in results if result.get("decision") == "approve"]
    assert len(winners) == 1, results
    [decision] = winners
    send("POST", PROJECT + "/grants",
         {"id": "authorizer-also-phase", "parent_id": "root-task", "recipient": APPROVER,
          "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False},
         expect=201)
    send("POST", PROJECT + "/phases/authority", {"grant": "authorizer-also-phase"}, expect=201)
    send("POST", intake, phase_input(digest, revised_again, "self-intake"), actor=7, expect=403)
    send("POST", PROJECT + f"/grants/{approver}/revoke")
    send("POST", decision_route, deny, actor=7, expect=403)
    # A committed approval remains evidence. A distinct phase reviewer applies it once.
    final = send("POST", intake, phase_input(digest, revised_again, "intake-approved"), actor=2)
    assert final["to_state"] == BUILD + "enrollment"
    assert final["work_revision"] == revised_again
    return final["event_id"], offered["event_id"], decision["event_id"]


def run(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-task-authorization-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=digest)
        intake_event, request_event, decision_event = exercise(send, digest)
        paths = set(Path(state).rglob("*.sqlite")) | set(Path(state).rglob("*.sqlite3"))
        for path in paths:
            with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
                if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='workflow_task_authorization_decisions'").fetchone():
                    continue
                row = db.execute("SELECT evidence FROM workflow_transition_receipts WHERE event_id=?",
                                 (intake_event,)).fetchone()
                if row:
                    assert json.loads(row[0])["task_authorization"] == {
                        "generation": 3, "request_event": request_event, "decision_event": decision_event,
                    }
                    break
        else:
            raise AssertionError("No stored intake receipt bound the exact authorization decision")
        print("Signed optional gate lifecycle, race, stale revision, and exact durable phase receipt")


def run_without_gate(host, options, signer):
    with TemporaryDirectory(prefix="workflow-no-task-authorization-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=REWORK_DIGEST)
        task = "authorization-disabled"
        base = f"{PROJECT}/tasks/{task}"
        send("POST", PROJECT + "/nodes", {"id": task, "path": BRANCH + task + "/", "title": task}, expect=201)
        send("POST", base + "/accept", {"workflow_digest": REWORK_DIGEST, "enrollment_issuer": ISSUER})
        path = base + "/workflow"
        initial = send("GET", path, actor=2)
        assert "task_authorization" not in initial
        [phase_step] = initial["steps"]
        assert phase_step["transition"] == BUILD + "accept-phase-transition"
        assert phase_step["unavailable"] is None
        assert "approvedTaskAuthorization" not in phase_step["required_evidence"]
        revision = initial["work_revision"]
        offer = offer_input(REWORK_DIGEST, revision, "issuer", 0, "disabled-offer")
        assert send("POST", path + "/authorization-requests", offer, actor=6, expect=409) == {
            "error": "task authorization requires the exact authorization preview pin",
        }
        assert send("GET", path, actor=2) == initial
        step = phase_input(REWORK_DIGEST, revision, "intake-without-approval")
        receipt = send("POST", path + "/events", step, actor=2)
        assert receipt["to_state"] == BUILD + "enrollment"
        assert send("POST", path + "/events", step, actor=2) == receipt
        completed = send("GET", path, actor=2)
        assert completed["receipts"] == [receipt]
        assert "task_authorization" not in completed
        print("Signed phase intake without the optional gate advanced once and replayed its receipt")


def recover_cli(host, options, signer, digest, cli):
    with TemporaryDirectory(prefix="workflow-authorization-cli-") as state:
        task = "authorization-cli-crash"
        directory = Path(state)
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest)
            base, owner, approver = create_task(send, task, digest, designate=False)
            path = base + "/workflow"
            authority = workflow_cli(cli, origin, directory, 1, "task-authorization", "designate",
                                     "--task", task, "--grant", approver)
            assert authority["grant"] == approver
            revision = send("GET", path)["work_revision"]
            offer_args = ("task-authorization", "request", "--task", task, "--grant", owner,
                          "--work-revision", str(revision), "--expected-generation", "0",
                          "--key", "actual-cli-request")
            offer = workflow_cli(cli, origin, directory, 6, *offer_args)
        with host(state, crash_on_exit=True, **options) as origin:
            assert workflow_cli(cli, origin, directory, 6, *offer_args) == offer
            decision_args = ("task-authorization", "decide", "--task", task, "--grant", approver,
                             "--work-revision", str(revision), "--generation", str(offer["generation"]),
                             "--request-event", offer["event_id"], "--decision", "approve",
                             "--key", "actual-cli-decision")
            decision = workflow_cli(cli, origin, directory, 7, *decision_args)
        with host(state, crash_on_exit=True, **options) as origin:
            assert workflow_cli(cli, origin, directory, 7, *decision_args) == decision
            step = phase_input(digest, revision, "actual-cli-intake")
            receipt = signed(origin, signer, "POST", path + "/events", step, actor=2)
            assert receipt["to_state"] == BUILD + "enrollment"
        with host(state, **options) as origin:
            assert workflow_cli(cli, origin, directory, 6, *offer_args) == offer
            assert workflow_cli(cli, origin, directory, 7, *decision_args) == decision
            assert signed(origin, signer, "POST", path + "/events", step, actor=2) == receipt
            assert signed(origin, signer, "GET", path)["workflow"]["state"] == BUILD + "enrollment"
    print("Real CLI signed nomination, offer, decision and independent phase receipt across three host deaths")


def check_upgrade(host, options, old_options, signer, digest):
    with TemporaryDirectory(prefix="workflow-authorization-upgrade-") as state:
        with host(state, crash_on_exit=True, **old_options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=HOLD_DIGEST)
            task = "previous-preview"
            path, revision, _, controller = hold_admitted(send, task, HOLD_DIGEST)
            hold_body = hold_request(HOLD_DIGEST, revision, controller, 0, False, "existing-hold")
            hold_url = path + "/attempts/1/holds"
            held = send("POST", hold_url, hold_body, actor=7)
            previous = send("GET", path)
            assert "task_authorization" not in previous
        check_schema_version(state, 30)
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("GET", path) == previous
            assert send("POST", hold_url, hold_body, actor=7) == held
            send("POST", PROJECT + "/workflow/activations",
                 {"workflow": WORKFLOW,"digest": digest,"expected_generation": 1,
                  "idempotency_key": "activate-authorization"})
            assert send("GET", path) == previous
            send("POST", path + "/authorization-requests",
                 offer_input(digest, revision, controller, 0, "legacy-pin"), actor=7, expect=409)
            base, _, _ = create_task(send, "post-migration-authorization", digest)
            assert send("GET", base + "/workflow")["task_authorization"]["status"] == "missing_request"
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print(f"Real signed v30→{CURRENT_PREVIEW_SCHEMA} upgrade retained the previous preview pin and exact hold receipt")


def phase_lineage(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-authorization-lineage-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=digest)
        task = "authorization-phase-lineage"
        base, owner, _ = create_task(send, task, digest, designate=False)
        branch = BRANCH + task + "/"
        for grant, delegable in [("approved-delegator", True), ("delegators-phase-leaf", False)]:
            send("POST", PROJECT + "/grants",
                 {"id": grant, "parent_id": "root-task", "recipient": DELEGATOR,
                  "branch": branch, "actions": ["read", "approve"], "delegable": delegable}, expect=201)
        send("POST", PROJECT + "/phases/authority", {"grant": "delegators-phase-leaf"}, expect=201)
        approver = "delegated-optional-authorizer"
        send("POST", PROJECT + "/grants",
             {"id": approver, "parent_id": "approved-delegator", "recipient": APPROVER,
              "branch": branch, "actions": ["read", "approve"], "delegable": False}, actor=9, expect=201)
        send("POST", PROJECT + "/workflow/task-authorization-authority", {"task": task, "grant": approver})
        path = base + "/workflow"
        route = path + "/authorization-requests"
        revision = send("GET", path)["work_revision"]
        request = send("POST", route, offer_input(digest, revision, owner, 0, "offer"), actor=6)
        send("POST", route + "/1/decision",
             decision_input(digest, revision, approver, request, "approve", "approve"), actor=7)
        step = phase_input(digest, revision, "related-intake")
        send("POST", path + "/events", step, actor=9, expect=403)
        status = send("GET", path, actor=9)
        stage = next(step for step in status["steps"] if step["transition"] == BUILD + "accept-phase-transition")
        assert stage["unavailable"] == "not_independent"
        assert send("POST", path + "/events", step, actor=2)["to_state"] == BUILD + "enrollment"
        print("Independent intake refused the gate approver's non-root delegator")


def activation_metadata(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-authorization-adapter-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=digest)
        [activation] = send("GET", PROJECT + "/workflow/activations")
        assert activation["version"] == "2.0.0-role-lease-preview.6"
        assert all("task-authorization" not in step for step in activation["unadapted_transitions"]), activation
        print("Activation metadata identified all three signed gate adapters")


def profile(host, options, signer, digest):
    count = 16
    samples = {name: [] for name in ("offer", "decision", "intake")}
    with TemporaryDirectory(prefix="workflow-authorization-profile-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        def timed(name, method, route, body, actor):
            start = perf_counter_ns()
            response = send(method, route, body, actor=actor)
            samples[name].append((perf_counter_ns() - start) / 1_000_000)
            return response

        bootstrap(send, digest=digest)
        for index in range(count):
            task = f"profile-task-{index}"
            base, owner, approver = create_task(send, task, digest)
            route = base + "/workflow"
            revision = send("GET", route)["work_revision"]
            request = timed("offer", "POST", route + "/authorization-requests",
                            offer_input(digest, revision, owner, 0, "profile-offer"), actor=6)
            decision = timed("decision", "POST", route + "/authorization-requests/1/decision",
                             decision_input(digest, revision, approver, request, "approve",
                                            "profile-decision", "x" * 1024), actor=7)
            assert len(decision["reason"]) == 1024
            timed("intake", "POST", route + "/events", phase_input(digest, revision, "profile-intake"), actor=2)
    print(json.dumps({"tasks": count, "signed_operations": count * 3, "decision_reason_bytes": 1024,
                      "p95_ms": {name: sorted(times)[math.ceil(.95 * count) - 1]
                                 for name, times in samples.items()}}, sort_keys=True))


def inherited_rework(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-authorization-rework-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=digest)
        task = "authorized-and-reworked"
        base, owner, approver = create_task(send, task, digest)
        path = base + "/workflow"
        route = path + "/authorization-requests"
        revision = send("GET", path)["work_revision"]
        offer = send("POST", route, offer_input(digest, revision, owner, 0, "offer"), actor=6)
        send("POST", route + "/1/decision",
             decision_input(digest, revision, approver, offer, "approve", "approve"), actor=7)
        send("POST", path + "/events", phase_input(digest, revision, "intake"), actor=2)
        granted = send("POST", PROJECT + "/tasks/provision", grant_request(task, revision, digest=digest), actor=6, expect=201)
        grant = granted["grants"][0]["id"]
        enrollment = send("POST", path + "/events",
                          {"workflow_digest": digest, "expected_revision": revision,
                           "expected_state": BUILD + "enrollment", "transition": BUILD + "enroll-transition",
                           "enrollment_grant_id": grant, "idempotency_key": "initial-enrollment"}, actor=3)
        artifact, receipt = build_artifact(send, path, revision, grant, 1, digest=digest)
        actor, change = review_request(send, path, revision, 1, enrollment, artifact, receipt,
                                       request_changes=True, digest=digest)
        rejected = send("POST", path + "/attempts/1/reviews", change, actor=actor)
        replacement = send("POST", PROJECT + "/tasks/provision",
                           grant_request(task, revision, rejected, digest=digest), actor=6, expect=201)
        grant = replacement["grants"][0]["id"]
        reoffer = {**enrollment_request(revision, rejected, grant), "workflow_digest": digest}
        enrollment = send("POST", path + "/attempts/2/enroll", reoffer, actor=3)
        artifact, receipt = build_artifact(send, path, revision, grant, 2, digest=digest)
        actor, approval = review_request(send, path, revision, 2, enrollment, artifact, receipt, digest=digest)
        ontology = send("POST", path + "/attempts/2/reviews", approval, actor=actor)
        actor, approval = review_request(send, path, revision, 2, enrollment, artifact, receipt,
                                         ontology=ontology, digest=digest)
        technical = send("POST", path + "/attempts/2/reviews", approval, actor=actor)
        assert technical["to_state"] == BUILD + "integration-ready"
        status = send("GET", path)
        assert status["task_authorization"]["status"] == "approved"
        assert len(status["attempts"]) == 2
    print("Authorized pin retained the distinct scoped ontology, rework and technical review path")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("digest")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--previous-host-config", type=Path)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--review-check", choices=("lineage", "activation"))
    args = parser.parse_args()
    cfg = args.host_config.resolve()
    choices = {"native": (native, {"executable": cfg}), "worker": (worker, {"config": cfg})}
    host, options = choices[args.host]
    signer = args.signer.resolve()
    if args.review_check:
        check = {"lineage": phase_lineage, "activation": activation_metadata}[args.review_check]
        check(host, options, signer, args.digest)
        raise SystemExit(0)
    run(host, options, signer, args.digest)
    run_without_gate(host, options, signer)
    phase_lineage(host, options, signer, args.digest)
    activation_metadata(host, options, signer, args.digest)
    if args.cli:
        recover_cli(host, options, signer, args.digest, args.cli.resolve())
    if args.previous_host_config:
        old_options = {next(iter(options)): args.previous_host_config.resolve()}
        check_upgrade(host, options, old_options, signer, args.digest)
    if args.profile:
        profile(host, options, signer, args.digest)
        inherited_rework(host, options, signer, args.digest)
