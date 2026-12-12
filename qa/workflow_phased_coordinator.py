"""Replay the staged phased coordinator on local SQLite and workerd."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from unittest.mock import patch

from rdf_revision_index import project_db
from run import ROOT, native, worker
from signing import build_signer
from workflow_build_dispatch_preview import start_body
from workflow_lifecycle_first_event import BRANCH, BUILD, PACKAGES_ROUTE, PROJECT, QUALIFICATION, candidate, request
from workflow_rework_profile import BUILDER, ISSUER, ONTOLOGY, grant_request
from workflow_staged_builder_claim import retain_previous_pin
from workflow_staged_follow_up_approval import proposal_digest
from workflow_staged_integration import INTEGRATOR, TARGET, approve_and_claim, check_schema, designate, prepare
from workflow_staged_integrator_recovery import CLOSER
from workflow_staged_working_roles import WorkingRolePackage

DIGEST = "ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d"
WORKFLOW_ID = "https://tixology.dev/workflows/phased-coordinator"
PACKAGE = WorkingRolePackage(DIGEST, ROOT / "crates/workflow/packages/phased-coordinator.ttl",
                             "0.1.0-preview", BUILD + "approve-technical-transition")
APPROVER = "acd484e2f0c7f65309ad178a9f559abde09796974c57e714c35f110dfc27ccbe"


def seed(send, package=PACKAGE):
    retain_previous_pin(send)
    body = {"digest": package.digest, "turtle": package.source.read_text(), "staged_qualification": QUALIFICATION}
    receipt = send("POST", PACKAGES_ROUTE, body, raw=True)
    assert json.loads(receipt)["digest"] == package.digest
    if package == PACKAGE:
        assert json.loads(receipt)["workflow"] == WORKFLOW_ID
    send("POST", PACKAGES_ROUTE, {**body, "turtle": body["turtle"] + "\n# different source\n"}, status=400)


def enroll(send, task, branch=BRANCH, *, freeze_owner=False, package=PACKAGE, document=None):
    node = {"id": task, "path": branch + task + "/", "title": task}
    if document is not None:
        node["document"] = document
    send("POST", PROJECT + "/nodes", node, status=201)
    route = PROJECT + f"/tasks/{task}"
    send("POST", route + "/accept", {"workflow_digest": package.digest, "enrollment_issuer": ISSUER})
    if freeze_owner:
        send("POST", PROJECT + "/phases", {
            "id": "later-nested-phase", "path": branch + task + "/",
        }, status=201)
    workflow = route + "/workflow"
    revision = send("GET", workflow)["work_revision"]
    intake = {
        "idempotency_key": "intake", "workflow_digest": package.digest,
        "transition": BUILD + "accept-phase-transition", "expected_state": BUILD + "design-scoped",
        "expected_revision": revision, "expected_sequence": 1,
    }
    send("POST", workflow + "/events", intake, actor=1, status=409)
    send("POST", workflow + "/events", {**intake, "expected_revision": revision + 1}, actor=2, status=409)
    send("POST", workflow + "/events", intake, actor=2)
    provision = grant_request(task, revision, digest=package.digest)
    for grant in provision["grants"]:
        grant["branch"] = branch + task + "/"
    grants = send("POST", PROJECT + "/tasks/provision", provision, actor=6, status=201)
    grant = grants["grants"][0]["id"]
    enrollment = send("POST", workflow + "/events", {
        "idempotency_key": "enrollment", "workflow_digest": package.digest,
        "transition": BUILD + "enroll-transition", "expected_state": BUILD + "enrollment",
        "expected_revision": revision, "expected_sequence": 2, "enrollment_grant_id": grant,
    }, actor=3)
    return task, revision, grant, enrollment


def claim_request(context, *, seconds=60):
    name, revision, grant, _ = context
    route = PROJECT + f"/tasks/{name}/workflow/leases"
    body = {
        "idempotency_key": "builder-claim", "workflow_digest": DIGEST, "attempt": 1,
        "role": BUILD + "builder", "expected_state": BUILD + "ready", "expected_revision": revision,
        "expected_sequence": 3, "expected_generation": 0, "lease_seconds": seconds,
        "enrollment_grant_id": grant,
    }
    return route, body


def rejected_storage_write(state, statement, parameters, message):
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("PRAGMA foreign_keys = ON")
        try:
            with db:
                db.execute(statement, parameters)
                raise AssertionError("storage accepted an unauthorized phased coordinator write")
        except sqlite3.IntegrityError as error:
            assert str(error) == message, error


def capacity(host, options, state, signer):
    with host(state, **options) as origin:
        send = request(origin, signer)
        seed(send)
        outside = PROJECT + "/tasks/no-owning-phase"
        send("POST", PROJECT + "/nodes", {
            "id": "no-owning-phase", "path": "/task/no-owning-phase/", "title": "Missing phase",
        }, status=201)
        denied = send("POST", outside + "/accept", {"workflow_digest": DIGEST, "enrollment_issuer": ISSUER},
                      status=409)
        assert "error" in denied
        assert send("GET", outside + "/workflow")["workflow"] is None
        nested_phase = BRANCH + "nested/"
        send("POST", PROJECT + "/phases", {"id": "nested", "path": nested_phase}, status=201)
        send("POST", PROJECT + "/phases/nested/accept", {"tasks": []})
        nested = enroll(send, "nested-child", nested_phase)
        first = enroll(send, "first-child")
        second = enroll(send, "second-child")
        assert len({context[2] for context in (first, second, nested)}) == 3
        assert len({context[3]["event_id"] for context in (first, second, nested)}) == 3
        first_route, first_body = claim_request(first, seconds=5)
        second_route, second_body = claim_request(second)
        send("POST", second_route, {**second_body, "enrollment_grant_id": first[2]}, actor=3, status=403)
        original = send("POST", first_route, first_body, actor=3, raw=True)
        blocked = send("POST", second_route, second_body, actor=3, status=409)
        assert blocked == {"error": "phased coordinator builder capacity is occupied"}
        blocked_steps = send("GET", second_route.removesuffix("/leases"), actor=3)["steps"]
        claim = next(step for step in blocked_steps if step["transition"] == BUILD + "claim-build-transition")
        assert claim["unavailable"] == "phase_builder_capacity_occupied" and "route" not in claim
        nested_route, nested_body = claim_request(nested)
        assert send("POST", nested_route, nested_body, actor=3)["generation"] == 1
        first_lease = json.loads(original)
        rejected_storage_write(
            state, "DELETE FROM workflow_phased_coordinator_owners WHERE task_id = ?", (first[0],),
            "phased coordinator ownership is immutable",
        )
        rejected_storage_write(state, """
            INSERT INTO workflow_working_role_leases
                (task_id, role, generation, digest, work_revision, holder, grant_id,
                 event_id, recorded_at, expires_at)
            VALUES (?, ?, 1, ?, ?, ?, ?, 'unapproved-sibling-lease', ?, ?)
        """, (second[0], BUILD + "builder", DIGEST, second[1], BUILDER, second[2],
              first_lease["recorded_at"] - 1, first_lease["expires_at"]),
            "phased coordinator builder capacity is occupied",
        )
        start = start_body(DIGEST, second[1], second[2], first_lease, "cross-task-start")
        send("POST", second_route.removesuffix("/leases") + "/attempts/1/start", {
            **start, "expected_state": BUILD + "claimed", "expected_sequence": 4,
        }, actor=3, status=409)
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert send("POST", first_route, first_body, actor=3, raw=True) == original
        sleep(max(0, first_lease["expires_at"] / 1_000_000 - time()) + 0.03)
        send("POST", second_route, {**second_body, "expected_generation": 1}, actor=3, status=409)
        assert send("POST", second_route, second_body, actor=3)["generation"] == 1
    return 1


def proposal_approval(send, scope):
    proposer = 4
    approver = 9
    parent = "proposal-parent"
    candidate(send, parent)
    for grant, recipient, actions, branch in (
        ("proposal-source", ONTOLOGY, ["read", "suggest"], BRANCH),
        ("proposer-approval", ONTOLOGY, ["read", "approve"], scope),
        ("proposal-approver", APPROVER, ["read", "approve"], scope),
    ):
        send("POST", PROJECT + "/grants", {
            "id": grant, "parent_id": "root-task", "recipient": recipient, "branch": branch,
            "actions": actions, "delegable": False,
        }, status=201)
    for grant in ("proposal-approver", "proposer-approval"):
        send("POST", PROJECT + "/phases/authority", {"grant": grant}, status=201)
    proposal = send("POST", PROJECT + "/proposals", {
        "kind": "follow_up", "parent_id": parent, "expected_version": 1,
        "id": "follow-up", "title": "Phased follow-up",
    }, actor=proposer, status=201)
    route = PROJECT + f"/proposals/{proposal['id']}/staged/approve"
    body = {"proposal_digest": proposal_digest(proposal["change"]), "review_grant_id": "proposal-approver",
            "enrollment_issuer": ISSUER, "idempotency_key": "approve-follow-up"}
    send("POST", route, {**body, "review_grant_id": "proposer-approval"}, actor=proposer, status=403)
    receipt = send("POST", route, body, actor=approver, raw=True)
    assert json.loads(receipt)["outcome"] == "approved"
    return route, body, approver, receipt


def delivery(host, options, state, signer, *, shared, package=PACKAGE):
    dispatch_replays = {}
    integrator_actor = 8 if shared else 12
    integrator_recipient = INTEGRATOR if shared else CLOSER
    closer_actor = 12 if shared else 8
    closer_recipient = CLOSER if shared else INTEGRATOR

    def client(origin):
        signed = request(origin, signer)

        def send(method, route, body=None, *, actor=1, **kwargs):
            if method == "POST" and route == PROJECT + "/grants":
                if shared and body["id"] in ("ontology-review", "technical-review"):
                    body = {**body, "branch": "/task/"}
            if method == "POST" and route.endswith("/dispatch") and actor == 2:
                if package == PACKAGE:
                    if kwargs.get("status", 200) == 200:
                        signed(method, route, body, actor=2, status=403)
                    body = {**body, "dispatch_grant_id": "root-task"}
                    actor = 1
                if kwargs.get("status", 200) == 200:
                    receipt = signed(method, route, body, actor=actor, raw=True)
                    record = (route, body, actor, receipt)
                    assert dispatch_replays.setdefault(route, record) == record
                    return receipt if kwargs.get("raw", False) else json.loads(receipt)
            if method == "POST" and route.endswith("/reviews") and actor in (4, 5):
                signed(method, route, body, actor=3, status=403)
            return signed(method, route, body, actor=actor, **kwargs)
        return send

    with host(state, **options) as origin:
        send = client(origin)
        seed(send, package)
        proposal = proposal_approval(send, "/task/" if shared else BRANCH)
        case = prepare(send, package=package, intake_setup=lambda client, selected: enroll(
            client, "implementation", freeze_owner=True, package=selected,
        ))
        task, workflow, _, _, _ = case
        integration = approve_and_claim(send, case, state, integrator_recipient=integrator_recipient,
                                        integrator_actor=integrator_actor)
        merge = integration["merge"]
        sleep(max(0, integration["approval_at"] // 1_000_000 + 1 - time() + 0.02))
        merge["proof"]["reported_merged_at"] = int(time())
        route = integration["merge_route"]
        send("POST", route, {**merge, "lease_generation": merge["lease_generation"] + 1}, actor=integrator_actor, status=409)
        send("POST", route, {**merge, "expected_revision": merge["expected_revision"] + 1}, actor=integrator_actor, status=409)
        merged = send("POST", route, merge, actor=integrator_actor, raw=True)
        result = json.loads(merged)
        closeout = {
            "workflow_digest": package.digest, "expected_revision": result["work_revision"],
            "expected_sequence": result["sequence"] + 1, "grant_id": integration["integrator"],
            "idempotency_key": "exact-closeout", "integration_event_id": result["event_id"],
            "approval_digest": result["approval_digest"], "integration_target": TARGET,
            "merge_commit": result["proof"]["merge_commit"], "reviewed_head": result["proof"]["head"],
            "lease_event_id": merge["lease_event_id"], "lease_generation": merge["lease_generation"],
        }
        closeout_route = workflow + "/attempts/1/closeout"
        send("POST", closeout_route, closeout, actor=integrator_actor, status=403)
        closeout["grant_id"] = designate(send, task, "integrator", closer_recipient, "independent-closeout")
        closed = send("POST", closeout_route, closeout, actor=closer_actor, raw=True)
        exact = send("GET", workflow, raw=True)
        final_view = json.loads(exact)
        assert final_view["workflow"]["digest"] == package.digest
        assert final_view["workflow"]["state"] == json.loads(closed)["to_state"] == BUILD + "done"
        transition_fields = ("sequence", "transition", "from_state", "to_state", "actor", "generation")
        transitions = [
            tuple(row.get(field) for field in transition_fields) for row in final_view["receipts"]
        ]
        assert len(dispatch_replays) == 1
        if package == PACKAGE:
            dispatch = json.loads(next(iter(dispatch_replays.values()))[-1])
            rejected_storage_write(state, """
                INSERT INTO workflow_working_role_events
                    (task_id, sequence, digest, work_revision, transition, from_state, to_state,
                     actor, grant_id, event_id, request_id, request_digest, artifact_event_id, recorded_at)
                SELECT task_id, sequence, digest, work_revision, transition, from_state, to_state,
                       ?, grant_id, 'unapproved-dispatch', 'unapproved-dispatch', request_digest,
                       artifact_event_id, recorded_at
                FROM workflow_working_role_events WHERE event_id = ?
            """, (BUILDER, dispatch["event_id"]), "phased dispatch requires the pinned coordinator")
        receipts = (proposal, *dispatch_replays.values(), integration["approval"], integration["claim"],
                    (route, merge, integrator_actor, merged),
                    (closeout_route, closeout, closer_actor, closed))

    with host(state, **options) as origin:
        send = client(origin)
        assert send("GET", workflow, raw=True) == exact
        for route, body, actor, receipt in receipts:
            assert send("POST", route, body, actor=actor, raw=True) == receipt
        assert send("GET", workflow, raw=True) == exact
    return len(receipts), transitions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path, required=True)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--capacity-only", action="store_true")
    parser.add_argument("--schema", type=int, default=87)
    args = parser.parse_args()
    signer = args.signer or build_signer()
    hosts = [(native, {"executable": args.native_bin})]
    if args.worker_config:
        hosts.append((worker, {"config": args.worker_config}))
    results = []
    with TemporaryDirectory(prefix="phased-coordinator-") as directory:
        root = Path(directory)
        overrides = {"XDG_CONFIG_HOME": directory, "XDG_STATE_HOME": directory,
                     "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"),
                     "CLOUDFLARE_CF_FETCH_ENABLED": "false"}
        with patch.dict(os.environ, overrides):
            for host, options in hosts:
                started = monotonic()
                state = root / f"{host.__name__}-capacity"
                result = [capacity(host, options, state, signer)]
                check_schema(state, args.schema)
                if not args.capacity_only:
                    for shared in (False, True):
                        state = root / f"{host.__name__}-{'shared' if shared else 'phase'}"
                        result.append(delivery(host, options, state, signer, shared=shared))
                        check_schema(state, args.schema)
                results.append(result)
                print(f"{host.__name__}: one-slot restart and {sum(case[0] for case in result[1:])} "
                      f"delivery receipt replays in {monotonic() - started:.2f}s", flush=True)
    assert all(result == results[0] for result in results)


if __name__ == "__main__":
    main()
