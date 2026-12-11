"""Exercise the staged changed-head handoff with signed local requests.

Use the qualification build values from workflow_lifecycle_first_event.
Enable working roles and set PYTHONPATH to crates/native/scripts.
Use --expect-red with schema 69 or pass schema 69 predecessor paths to test upgrade.
Use the fixture signer and keep Wrangler offline.
The synthetic pull request tests the signed transport. It does not verify a
GitHub observation.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep, time

from rdf_revision_index import project_db
from run import native, worker
from workflow_build_dispatch_preview import artifact, commit_body, dispatch_body, start_body
from workflow_hold_preview import DELEGATOR
from workflow_rework_profile import enrollment_request, grant_request, signed
from workflow_staged_closeout import prepare_closeout
from workflow_staged_working_roles import builder_to_independent_dispatch
from workflow_staged_integration import (
    BRANCH, BUILD, DIGEST, INTEGRATOR, MAINTAINER, PROJECT, TARGET,
    approve_and_claim, check_schema, designate, prepare, request, step, without_reply,
)


def observation(integration):
    approved = json.loads(integration["approval"][-1])
    lease = json.loads(integration["claim"][-1])
    observed_head = "f" * 40
    assert observed_head != approved["pull_request"]["head"]
    return {
        "workflow_digest": DIGEST,
        "expected_revision": approved["work_revision"],
        "grant_id": approved["grant_id"],
        "authorization_event_id": approved["event_id"],
        "approval_digest": approved["approval_digest"],
        "lease_event_id": lease["event_id"],
        "lease_generation": lease["generation"],
        "expected_sequence": lease["sequence"] + 1,
        "idempotency_key": "invalidate-exact-staged-approval",
        "pull_request": {
            **approved["pull_request"], "head": observed_head, "merged": False, "draft": False,
        },
    }


def changed_head_flow(host, options, root, signer, *, predecessor=None, expect_red=False):
    state = root / host.__name__
    state.parent.mkdir(parents=True, exist_ok=True)
    with host(state, **(predecessor or options), crash_on_exit=True) as origin:
        send = request(origin, signer)
        case = prepare(send)
        task, workflow, *_ = case
        second_maintainer = designate(send, task, "maintainer", MAINTAINER, "another-maintainer-grant")
        integration = approve_and_claim(send, case, state)
        dependent = "waiting-for-replacement-closeout"
        send("POST", PROJECT + "/nodes", {
            "id": dependent, "path": BRANCH + dependent + "/", "title": "Wait for replacement",
        }, status=201)
        send("POST", PROJECT + f"/tasks/{dependent}/accept", {})
        send("POST", PROJECT + "/edges", {
            "from_id": dependent, "to_id": task, "kind": "depends_on",
        }, status=201)
        before = send("GET", workflow)
        assert before["workflow"]["state"] == BUILD + "integrating"
        check_schema(state, 69 if predecessor or expect_red else 70)

    approval_route, approval, actor, approval_raw = integration["approval"]
    claim_route, claim, integrator, claim_raw = integration["claim"]
    route = workflow + "/attempts/1/integration-invalidations"
    body = observation(integration)
    readback = workflow + "/attempts/1/integration-invalidation-receipts/" + body["grant_id"] + "/" + body["idempotency_key"]
    with host(state, **options, crash_on_exit=True) as origin:
        send = request(origin, signer)
        if expect_red:
            # The original signed contract was refused by the staged adapter.
            legacy = {key: value for key, value in body.items() if key not in {
                "approval_digest", "lease_event_id", "lease_generation", "expected_sequence",
            }}
            send("POST", route, legacy, actor=actor, status=409)
            send("POST", route, body, actor=actor, status=400)
            assert send("GET", workflow) == before
            print(f"{host.__name__}: schema 69 RED for both request shapes", flush=True)
            return
        assert send("GET", workflow)["receipts"] == before["receipts"]
        check_schema(state, 70)
        send("GET", readback, actor=actor, status=404)
        for wrong_actor in (3, 4, 5, integrator):
            send("POST", route, body, actor=wrong_actor, status=403)
        send("POST", route, {**body, "grant_id": second_maintainer}, actor=actor, status=403)
        for field in ("lease_event_id", "authorization_event_id", "approval_digest"):
            send("POST", route, {**body, field: "0" * 64}, actor=actor, status=409)
        for field in ("lease_generation", "expected_sequence"):
            send("POST", route, {**body, field: body[field] + 1}, actor=actor, status=409)
        for field, value in {
            "id": "11", "number": "12", "base_repository_id": "13", "head_repository_id": "14",
            "target_ref": "refs/heads/other", "base": "e" * 40, "head": approval["pull_request"]["head"],
            "state": "closed", "merged": True, "draft": True,
        }.items():
            send("POST", route, {**body, "pull_request": {**body["pull_request"], field: value}},
                 actor=actor, status=409)
        hint = step(send, workflow, "invalidate-integration-head", actor)
        assert hint["route"] == route.removeprefix(PROJECT)
        for field in ("grant_id", "authorization_event_id", "approval_digest", "lease_event_id",
                      "lease_generation", "expected_sequence"):
            assert hint[field] == body[field], hint
        assert "route" not in step(send, workflow, "invalidate-integration-head", integrator)
        context = send("GET", workflow + "/attempts/1/integration-context/maintainer/" + body["grant_id"],
                       actor=actor)
        assert context["invalidation"]["approval_digest"] == body["approval_digest"]
        assert send("GET", workflow)["receipts"] == before["receipts"]
        check_invalidation_storage(state, task, body)
        signed_event = without_reply(origin, signer, route, body, actor=actor, confirm_delivery=True)

    with host(state, **options) as origin:
        send = request(origin, signer)
        invalidated_raw = send("GET", readback, actor=actor, raw=True)
        invalidated = json.loads(invalidated_raw)
        assert invalidated["event_id"] == signed_event
        assert invalidated["rework_round"] == 1
        assert send("POST", route, body, actor=actor, raw=True) == invalidated_raw
        send("POST", route, {**body, "expected_sequence": body["expected_sequence"] + 1}, actor=actor, status=409)
        send("POST", route, {**body, "idempotency_key": "invalidate-again"}, actor=actor, status=409)
        send("GET", readback, actor=integrator, status=403)
        after = send("GET", workflow)
        assert after["workflow"]["state"] == BUILD + "rework-enrollment"
        with closing(sqlite3.connect(project_db(state))) as db:
            assert db.execute("SELECT active_until, retired_at FROM workflow_working_lease_fences "
                              "WHERE event_id = ?", (body["lease_event_id"],)).fetchone() == (
                                  invalidated["recorded_at"], invalidated["recorded_at"])
            assert db.execute("SELECT COUNT(*) FROM workflow_working_live_integration_authorizations").fetchone() == (0,)
            for statement in ("UPDATE workflow_working_integration_invalidations SET observation = '{}'",
                              "DELETE FROM workflow_working_integration_invalidations"):
                try:
                    with db:
                        db.execute(statement)
                except sqlite3.IntegrityError as error:
                    assert "invalidation is immutable" in str(error), error
                else:
                    raise AssertionError("SQLite modified an invalidation")
        assert dependent not in {row["id"] for row in send("GET", PROJECT + "/tasks/ready")}
        integration["merge"]["proof"]["reported_merged_at"] = int(time())
        send("POST", integration["merge_route"], integration["merge"], actor=integrator, status=409)
        send("POST", approval_route, {**approval, "idempotency_key": "approval-before-re-review"},
             actor=actor, status=409)
        replacement, patch = replace_artifact(send, task, workflow, invalidated)
        fresh_approval, fresh_claim = integrate_replacement(send, origin, signer, workflow, integration, replacement, patch)
        assert fresh_approval["event_id"] != body["authorization_event_id"]
        assert fresh_claim["generation"] == body["lease_generation"] + 1
        assert send("POST", approval_route, approval, actor=actor, raw=True) == approval_raw
        assert send("GET", workflow + "/attempts/1/integration-receipts/maintainer/" +
                    approval["grant_id"] + "/" + approval["idempotency_key"], actor=actor, raw=True) == approval_raw
        assert send("POST", claim_route, claim, actor=integrator, raw=True) == claim_raw
        assert send("GET", readback, actor=actor, raw=True) == invalidated_raw
        assert dependent in {row["id"] for row in send("GET", PROJECT + "/tasks/ready")}
        with closing(sqlite3.connect(project_db(state))) as db:
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
            for table, count in (("integration_invalidations", 1), ("integration_authorizations", 2),
                                 ("integration_proofs", 1), ("closeouts", 1)):
                assert db.execute(f"SELECT COUNT(*) FROM workflow_working_{table}").fetchone() == (count,)
            for transition, count in (("invalidate-integration-head", 1), ("claim-integration", 2),
                                      ("integrate", 1), ("closeout", 1)):
                assert db.execute("SELECT COUNT(*) FROM workflow_handoff_notifications WHERE transition = ?",
                                  (BUILD + transition + "-transition",)).fetchone() == (count,)
    print(f"{host.__name__}: {'69 -> 70' if predecessor else 'fresh 70'} invalidation, lease retirement, "
          "replacement, claim race, integration, closeout and exact replay", flush=True)


def check_invalidation_storage(state, task, body):
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("PRAGMA foreign_keys = ON")
        insert = "INSERT INTO workflow_working_integration_invalidations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        pull = body["pull_request"]
        for observation, message in (
            ({**pull, "draft": True}, "requires the exact open changed head and active approval lease"),
            (pull, "FOREIGN KEY constraint failed"),
        ):
            try:
                with db:
                    db.execute(insert, (
                        task, "unsigned-invalidation", body["authorization_event_id"], body["approval_digest"],
                        body["lease_event_id"], body["lease_generation"], body["expected_sequence"],
                        int(time() * 1_000_000), json.dumps(observation), "a" * 64,
                    ))
            except sqlite3.IntegrityError as error:
                assert message in str(error), error
            else:
                raise AssertionError("SQLite committed an invalidation without its signed transition")
        assert db.execute("SELECT COUNT(*) FROM workflow_working_integration_invalidations").fetchone() == (0,)


def replace_artifact(send, task, workflow, invalidation, *, digest=DIGEST,
                     excluded_assignees=(MAINTAINER, INTEGRATOR)):
    revision = invalidation["work_revision"]
    round_ = invalidation["rework_round"]
    cause = {"invalidated_attempt": round_, "invalidation_event_id": invalidation["event_id"]}
    provision_route = PROJECT + "/tasks/provision"
    issuer_step = step(send, workflow, "enroll-rework", 6)
    assert issuer_step["rework"] == {**cause, "artifact_event_id": invalidation["artifact_event_id"]}
    assert "route" not in issuer_step
    provision = grant_request(task, revision, {"attempt": round_, "event_id": invalidation["event_id"]}, digest=digest)
    send("POST", provision_route, provision, actor=6, status=409)
    scope = provision["workflow_rework"]
    del scope["rejected_attempt"], scope["rejection_event_id"]
    scope.update(cause)
    for excluded in excluded_assignees:
        send("POST", provision_route, {**provision, "assignee": excluded}, actor=6, status=403)
    granted = send("POST", provision_route, provision, actor=6, status=201)
    assert send("POST", provision_route, provision, actor=6, status=201) == granted
    grant = next(item["id"] for item in granted["grants"] if item["actions"] == ["claim"])
    hint = step(send, workflow, "enroll-rework", 3)
    assert all(hint[field] == value for field, value in cause.items())
    assert "rejection_event_id" not in hint
    assert "route" not in step(send, workflow, "enroll-rework", 7)
    base = {"workflow_digest": digest, "expected_revision": revision}
    attempt = workflow + "/attempts/1"
    enrollment = {**base, **cause, "expected_state": BUILD + "rework-enrollment",
                  "expected_sequence": hint["expected_sequence"], "expected_binding_generation": 1,
                  "enrollment_grant_id": grant, "idempotency_key": "enroll-after-invalidation"}
    mistaken = {k: v for k, v in enrollment.items() if k not in cause}
    send("POST", attempt + "/enroll", {**mistaken, "rejected_attempt": round_,
         "rejection_event_id": invalidation["event_id"]}, actor=3, status=409)
    enrolled = send("POST", attempt + "/enroll", enrollment, actor=3)
    assert send("POST", attempt + "/enroll", enrollment, actor=3) == enrolled
    assert all(enrolled[field] == value for field, value in cause.items())
    hint = step(send, workflow, "claim-build", 3)
    assert hint["rework"] == {**cause, "artifact_event_id": invalidation["artifact_event_id"]}
    claimed = send("POST", workflow + "/leases", {
        **base, "expected_state": BUILD + "ready", "expected_sequence": hint["expected_sequence"],
        "expected_generation": hint["expected_generation"], "enrollment_grant_id": grant,
        "role": BUILD + "builder", "attempt": 1, "lease_seconds": 60, "idempotency_key": "claim-after-invalidation",
    }, actor=3)
    started = send("POST", attempt + "/start", {
        **start_body(digest, revision, grant, claimed, "start-after-invalidation"),
        "expected_state": BUILD + "claimed", "expected_sequence": claimed["sequence"] + 1,
    }, actor=3)
    patch = artifact(2)
    committed = send("POST", attempt + "/events", {
        **commit_body(digest, revision, grant, claimed, patch, "submit-after-invalidation"),
        "expected_state": BUILD + "in-progress", "expected_sequence": started["sequence"] + 1,
        "lease_event_id": claimed["event_id"], "start_event_id": started["event_id"],
    }, actor=3)
    send("POST", attempt + "/dispatch", {
        **dispatch_body(digest, revision, committed, patch, "dispatch-after-invalidation"),
        "expected_state": BUILD + "committed", "expected_sequence": committed["sequence"] + 1,
    }, actor=2)
    events = {"artifact_event_id": committed["event_id"]}
    for stage, actor, ready, active in (
        ("ontology", 4, "ontology-ready", "ontology-in-review"),
        ("technical", 5, "technical-review-ready", "technical-in-review"),
    ):
        hint = step(send, workflow, f"claim-{stage}-review", actor)
        common = {**base, "role": BUILD + f"{stage}-reviewer", "review_grant_id": f"{stage}-review",
                  "enrollment_event_id": enrolled["event_id"]}
        proof = {field: patch[field] for field in ("base", "head", "sha256")}
        proof.update(events, verification="localGitDiff", findings="Independent replacement review")
        leased = send("POST", workflow + "/review-leases", {
            **common, **events, "expected_state": BUILD + ready, "expected_sequence": hint["expected_sequence"],
            "expected_generation": hint["expected_generation"], "lease_seconds": 60, "attempt": 1,
            "idempotency_key": f"claim-{stage}-after-invalidation",
        }, actor=actor)
        reviewed = send("POST", attempt + "/reviews", {
            **common, "transition": BUILD + f"approve-{stage}-transition", "expected_state": BUILD + active,
            "expected_sequence": leased["sequence"] + 1, "lease_generation": leased["generation"],
            "lease_event_id": leased["event_id"], "review": proof, "idempotency_key": f"approve-{stage}-after-invalidation",
        }, actor=actor)
        events[f"{stage}_event_id"] = reviewed["event_id"]
    assert send("GET", workflow)["workflow"]["state"] == BUILD + "ready-to-push"
    return events, patch


def integrate_replacement(send, origin, signer, workflow, integration, events, patch, *, digest=DIGEST):
    approval_route, old_approval, actor, _ = integration["approval"]
    claim_route, old_claim, integrator, _ = integration["claim"]
    merge_route, old_merge = integration["merge_route"], integration["merge"]
    pull = {**old_approval["pull_request"], "base": patch["base"], "head": patch["head"]}
    fresh_approval = {**old_approval, **events, "pull_request": pull, "idempotency_key": "approve-replacement"}
    send("POST", approval_route, fresh_approval, actor=integrator, status=403)
    send("POST", approval_route, {**fresh_approval, "ontology_event_id": old_approval["ontology_event_id"]},
         actor=actor, status=409)
    approval = send("POST", approval_route, fresh_approval, actor=actor)
    hint = step(send, workflow, "claim-integration", integrator)
    assert hint["authorization_event_id"] == approval["event_id"]
    claim = {**old_claim, **{key: hint[key] for key in ("expected_sequence", "expected_generation",
              "authorization_event_id", "approval_digest")}, "idempotency_key": "claim-replacement-integration"}
    send("POST", claim_route, {**claim, "authorization_event_id": old_claim["authorization_event_id"],
                              "approval_digest": old_claim["approval_digest"]}, actor=integrator, status=409)

    def contender(key):
        body = {**claim, "idempotency_key": key}
        result = signed(origin, signer, "POST", claim_route, body, actor=integrator, expect=(200, 409))
        return body, result

    with ThreadPoolExecutor(max_workers=2) as pool:
        answers = list(pool.map(contender, ("claim-replacement-a", "claim-replacement-b")))
    [(winning, lease)] = [(body, reply) for body, reply in answers if "generation" in reply]
    assert send("POST", claim_route, winning, actor=integrator) == lease
    assert sum("error" in reply for _, reply in answers) == 1
    sleep(max(0, approval["recorded_at"] // 1_000_000 + 1 - time() + 0.02))
    merge = {**old_merge, "authorization_event_id": approval["event_id"], "approval_digest": approval["approval_digest"],
             "lease_event_id": lease["event_id"], "lease_generation": lease["generation"],
             "expected_sequence": lease["sequence"] + 1, "idempotency_key": "integrate-replacement",
             "proof": {**old_merge["proof"], "head": patch["head"], "first_parent": patch["base"],
                       "reported_merged_at": int(time())}}
    send("POST", merge_route, {**merge, "authorization_event_id": old_merge["authorization_event_id"],
         "approval_digest": old_merge["approval_digest"]}, actor=integrator, status=409)
    result = send("POST", merge_route, merge, actor=integrator)
    task = workflow.split("/")[-2]
    closer = designate(send, task, "integrator", DELEGATOR, "replacement-closeout-integrator")
    closeout = {"workflow_digest": digest, "expected_revision": result["work_revision"],
                "expected_sequence": result["sequence"] + 1, "grant_id": closer,
                "idempotency_key": "closeout-replacement", "integration_event_id": result["event_id"],
                "approval_digest": result["approval_digest"], "integration_target": TARGET,
                "merge_commit": result["proof"]["merge_commit"], "reviewed_head": result["proof"]["head"],
                "lease_event_id": lease["event_id"], "lease_generation": lease["generation"]}
    send("POST", workflow + "/attempts/1/closeout", {**closeout, "grant_id": merge["grant_id"]},
         actor=integrator, status=403)
    closed = send("POST", workflow + "/attempts/1/closeout", closeout, actor=9)
    assert send("POST", workflow + "/attempts/1/closeout", closeout, actor=9) == closed
    assert send("GET", workflow)["workflow"]["state"] == BUILD + "done"
    return approval, lease


def race_invalidation_with_reconciliation(host, options, root, signer):
    state = root / f"{host.__name__}-settlement-race"
    with host(state, **options) as origin:
        send = request(origin, signer)
        case = prepare(send)
        _, workflow, *_ = case
        integration = approve_and_claim(send, case, state)
        invalidation = observation(integration)
        merge = integration["merge"]
        assert invalidation["expected_sequence"] == merge["expected_sequence"]
        sleep(max(0, integration["approval_at"] // 1_000_000 + 1 - time() + 0.02))
        merge["proof"]["reported_merged_at"] = int(time())
        operations = (
            (workflow + "/attempts/1/integration-invalidations", invalidation, 7, "rework-enrollment"),
            (integration["merge_route"], merge, 8, "closeout-ready"),
        )

        def submit(operation):
            route, body, actor, next_state = operation
            receipt = signed(origin, signer, "POST", route, body, actor=actor, expect=(200, 409), raw=True)
            return operation, receipt

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(submit, operations))
        [(winner, receipt)] = [(op, raw) for op, raw in results if "event_id" in json.loads(raw)]
        [(loser, _)] = [(op, raw) for op, raw in results if "error" in json.loads(raw)]
        route, body, actor, next_state = winner
        assert send("POST", route, body, actor=actor, raw=True) == receipt
        send("POST", loser[0], loser[1], actor=loser[2], status=409)
        assert send("GET", workflow)["workflow"]["state"] == BUILD + next_state
        with closing(sqlite3.connect(project_db(state))) as db:
            counts = tuple(db.execute(f"SELECT COUNT(*) FROM workflow_working_integration_{table}").fetchone()[0]
                           for table in ("invalidations", "proofs"))
            assert counts == ((1, 0) if next_state == "rework-enrollment" else (0, 1))
    print(f"{host.__name__}: same-sequence invalidation and reconciliation had one winner ({next_state})",
          flush=True)


def preserve_reconciliation_and_closeout(host, options, root, signer, *, predecessor=None):
    state = root / f"{host.__name__}-terminal"
    state.parent.mkdir(parents=True, exist_ok=True)
    with host(state, **(predecessor or options), crash_on_exit=True) as origin:
        send = request(origin, signer)
        task, workflow, closeout, _, integration, dependent, _ = prepare_closeout(send, state, red=False)
        invalidation = observation(integration)
        attempt = workflow + "/attempts/1"
        invalidation_route = attempt + "/integration-invalidations"
        merge_route, merge = integration["merge_route"], integration["merge"]
        raw_merge = send("POST", merge_route, merge, actor=8, raw=True)
        designate(send, task, "integrator", DELEGATOR, closeout["grant_id"])
        reconciled = send("GET", workflow)
        if not predecessor:
            send("POST", invalidation_route, invalidation, actor=7, status=409)
        assert send("GET", workflow) == reconciled
        raw_closeout = send("POST", attempt + "/closeout", closeout, actor=9, raw=True)
        done = send("GET", workflow)
        assert done["workflow"]["state"] == BUILD + "done"
    with host(state, **options) as origin:
        send = request(origin, signer)
        send("POST", invalidation_route, invalidation, actor=7, status=409)
        assert send("POST", merge_route, merge, actor=8, raw=True) == raw_merge
        assert send("POST", attempt + "/closeout", closeout, actor=9, raw=True) == raw_closeout
        assert send("GET", workflow) == done
        assert dependent in {row["id"] for row in send("GET", PROJECT + "/tasks/ready")}
    print(f"{host.__name__}: rejected invalidation after reconciliation and closeout"
          f"{' across upgrade' if predecessor else ''}", flush=True)


def preserve_pending_review_binding(host, options, predecessor, root, signer):
    state = root / f"{host.__name__}-pending-review-binding"
    with host(state, **predecessor, crash_on_exit=True) as origin:
        send = request(origin, signer)
        context = builder_to_independent_dispatch(send, reviews=True, rework_stage="technical", pause_rework=True)
        workflow = context["workflow"]
        attempt = workflow + "/attempts/1"
        rejected = send("POST", attempt + "/reviews", context["review"], actor=context["actor"])
        basis = {**rejected, "attempt": 1}
        provision = grant_request(context["name"], context["revision"], basis, digest=DIGEST)
        granted = send("POST", PROJECT + "/tasks/provision", provision, actor=6, status=201)
        grant = next(item["id"] for item in granted["grants"] if item["actions"] == ["claim"])
        enrollment = {**enrollment_request(context["revision"], basis, grant), "workflow_digest": DIGEST,
                      "expected_sequence": context["sequence"] + 2, "expected_binding_generation": 1}
        prior_hint = step(send, workflow, "enroll-rework", 3)
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert step(send, workflow, "enroll-rework", 3) == prior_hint
        assert send("POST", PROJECT + "/tasks/provision", provision, actor=6, status=201) == granted
        ready = send("POST", attempt + "/enroll", enrollment, actor=3, raw=True)
        assert send("POST", attempt + "/enroll", enrollment, actor=3, raw=True) == ready
        assert json.loads(ready)["rejected_attempt"] == 1
        assert send("GET", workflow)["workflow"]["state"] == BUILD + "ready"
        check_schema(state, 70)
    print(f"{host.__name__}: schema 69 pending review rejection binding enrolled at round 1 on schema 70",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=Path)
    parser.add_argument("--expect-red", action="store_true")
    parser.add_argument("--signer", type=Path, required=True)
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("supply at least one host")
    with TemporaryDirectory(prefix="staged-changed-head-") as scratch:
        root = Path(scratch)
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED="false",
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          WRANGLER_LOG_PATH=str(root / "wrangler.log"))
        for host, key, candidate, predecessor in (
            (native, "executable", args.native_bin, args.predecessor_native_bin),
            (worker, "config", args.worker_config, args.predecessor_worker_config),
        ):
            if candidate:
                options = {key: candidate}
                changed_head_flow(host, options, root, args.signer, expect_red=args.expect_red)
                if not args.expect_red:
                    preserve_reconciliation_and_closeout(host, options, root, args.signer)
                    race_invalidation_with_reconciliation(host, options, root, args.signer)
                    if predecessor:
                        old = {key: predecessor}
                        changed_head_flow(host, options, root / "upgrade", args.signer, predecessor=old)
                        preserve_reconciliation_and_closeout(host, options, root / "upgrade", args.signer,
                                                             predecessor=old)
                        preserve_pending_review_binding(host, options, old, root, args.signer)


if __name__ == "__main__":
    main()
