"""Run signed 0.5 selection and ordinals on private preview hosts.

Pass native/workerd schema78 predecessors and private candidate builds with
the synthetic staged qualification and exact suggestion successor digest.
The candidate migration installs the sealed successor rows.
"""

import argparse
from base64 import b64decode
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import tomllib
from unittest.mock import patch

from rdf_revision_index import project_db, schema_version
from run import native, worker
from test_lifecycle_admission_rollback import project_snapshot
from signing import OPERATOR, authorize
from test_lifecycle_staged_admission import build_signer, signed
from workflow_lifecycle_first_event import BRANCH as COMMON_BRANCH, PROJECT as COMMON_PROJECT, QUALIFICATION
from workflow_preview_gate import REVIEWER
from workflow_rework_profile import ISSUER, grant_request
from workflow_signed_staged_suggestion_intake import DIGEST, PACKAGES, SOURCE
from workflow_signed_suggestion_witness import seed_signed_witness
from workflow_staged_follow_up_approval import PROJECT, SignedStagedFollowUpApproval, proposal_digest
from workflow_staged_suggestion_selection_schema import BUILD, ENROLL, ENROLLMENT, INITIAL, INTAKE, READY, assert_sealed_profile


def verify(open_candidate, state, signer, witness, parent):
    task = f"{PROJECT}/tasks/{witness['task']}"
    workflow = task + "/workflow"
    selection = {
        "workflow_digest": DIGEST, "proposal_id": witness["proposal_id"],
        "proposal_digest": witness["proposal_digest"], "review_event_id": witness["review_event_id"],
        "workflow_grant_id": witness["workflow_grant"], "expected_revision": 1,
        "idempotency_key": "selection-request",
    }
    selection_route = workflow + "/staged-suggestion-selection"
    with open_candidate(state) as origin:
        send = lambda *a, **kw: signed(origin, signer, *a, **kw)
        assert send("POST", witness["review_route"], witness["review_body"], actor=2, raw=True).hex() == witness["review_receipt_hex"]
        assert send("GET", workflow, actor=2)["workflow"] is None
    with closing(sqlite3.connect(project_db(state))) as db:
        assert schema_version(db) >= 84
        assert_sealed_profile(db)

    intake = {
        "workflow_digest": DIGEST, "idempotency_key": "ordinal-one", "transition": INTAKE,
        "expected_state": INITIAL, "expected_revision": 1, "expected_sequence": 1,
        "proposal_id": witness["proposal_id"],
    }
    with open_candidate(state) as origin:
        send = lambda *a, **kw: signed(origin, signer, *a, **kw)
        wrong_binding = {**QUALIFICATION, "harness_sha256": "8" * 64}
        before = project_snapshot(state)
        assert send("POST", PACKAGES, {
            "digest": DIGEST, "turtle": SOURCE.read_text(), "staged_qualification": wrong_binding,
        }, expected=400) == {"error": "invalid staged lifecycle qualification binding"}
        assert project_snapshot(state) == before
        staged = send("POST", PACKAGES, {
            "digest": DIGEST, "turtle": SOURCE.read_text(), "staged_qualification": QUALIFICATION,
        })
        assert staged["digest"] == DIGEST and staged["status"] == "staged"
        baseline = project_snapshot(state)
        send("POST", task + "/accept", {"workflow_digest": DIGEST}, expected=409)
        send("POST", selection_route, {**selection, "workflow_grant_id": "unknown-grant"}, actor=2, expected=403)
        send("POST", selection_route, {**selection, "enrollment_issuer": witness["operator"]}, actor=2, expected=400)
        send("POST", selection_route, {**selection, "review_event_id": "not-the-review"}, actor=2, expected=409)
        assert project_snapshot(state) == baseline

        chosen = send("POST", selection_route, selection, actor=2, raw=True)
        assert json.loads(chosen)["state"] == INITIAL
        assert json.loads(chosen)["enrollment_issuer"] == witness["issuer"]
        assert send("POST", selection_route, selection, actor=2, raw=True) == chosen
        before = project_snapshot(state)
        send("POST", selection_route, dict(reversed(list(selection.items()))), actor=2, expected=409)
        assert project_snapshot(state) == before
        assert send("GET", workflow, actor=2)["workflow"]["state"] == INITIAL
        step, = send("GET", workflow, actor=2)["steps"]
        assert step["expected_sequence"] == 1 and step["transition"] == INTAKE
        assert step["unavailable"] is None
        assert witness["task"] not in [row["id"] for row in send("GET", PROJECT + "/tasks/ready")]
        send("POST", task + "/claim", {"lease_seconds": 30}, expected=409)
        before = project_snapshot(state)
        send("POST", workflow + "/events", {**intake, "expected_sequence": 2}, actor=2, expected=409)
        assert project_snapshot(state) == before
        ordinal_one = send("POST", workflow + "/events", intake, actor=2, raw=True)
        assert json.loads(ordinal_one)["sequence"] == 1
        assert send("GET", workflow, actor=2)["workflow"]["state"] == ENROLLMENT

    with open_candidate(state) as origin:
        send = lambda *a, **kw: signed(origin, signer, *a, **kw)
        assert send("POST", selection_route, selection, actor=2, raw=True) == chosen
        assert send("POST", workflow + "/events", intake, actor=2, raw=True) == ordinal_one
        send("POST", PROJECT + "/grants", {
            "id": "selection-issuer", "parent_id": "root-task", "recipient": witness["issuer"],
            "branch": "/task/", "actions": ["read", "claim", "write"], "delegable": True,
        }, expected=201)
        provision = grant_request(witness["task"], 1, digest=DIGEST)
        for grant in provision["grants"]:
            grant["branch"] = f"/task/{parent}/{witness['task']}/"
        granted = send("POST", PROJECT + "/tasks/provision", provision, actor=6, expected=201)
        enrollment = {
            "workflow_digest": DIGEST, "idempotency_key": "ordinal-two", "transition": ENROLL,
            "expected_state": ENROLLMENT, "expected_revision": 1, "expected_sequence": 2,
            "enrollment_grant_id": granted["grants"][0]["id"],
        }
        second = send("POST", workflow + "/events", enrollment, actor=3, raw=True)
        assert json.loads(second)["sequence"] == 2
        assert send("POST", workflow + "/events", enrollment, actor=3, raw=True) == second
        assert send("GET", workflow, actor=3)["workflow"]["state"] == READY
        claim = {
            "idempotency_key": "builder-claim", "workflow_digest": DIGEST, "attempt": 1,
            "role": BUILD + "builder", "expected_state": READY,
            "expected_revision": 1, "expected_sequence": 3, "expected_generation": 0, "lease_seconds": 60,
            "enrollment_grant_id": granted["grants"][0]["id"],
        }
        third = send("POST", workflow + "/leases", claim, actor=3, raw=True)
        assert send("POST", workflow + "/leases", claim, actor=3, raw=True) == third
        view = send("GET", workflow, actor=3)
        assert view["workflow"]["state"].endswith("#claimed")
        assert [event["sequence"] for event in view["receipts"]] == [1, 2, 3]
        accepted_task, accepted_proposal, _, approve, approval_body = (
            SignedStagedFollowUpApproval().prepare(send, parent, "accepted-before-selection")
        )
        accepted_proof = send("POST", approve, approval_body, actor=2)
        accepted_route = f"{PROJECT}/tasks/{accepted_task}"
        assert send("POST", accepted_route + "/accept", {})["id"] == accepted_task
        before = project_snapshot(state)
        send("POST", accepted_route + "/workflow/staged-suggestion-selection", {
            **selection, "proposal_id": accepted_proposal["id"],
            "proposal_digest": accepted_proof["proposal_digest"],
            "review_event_id": accepted_proof["signed_event_id"], "idempotency_key": "previously-accepted",
        }, actor=2, expected=409)
        assert project_snapshot(state) == before
        send("POST", PROJECT + f"/grants/{witness['workflow_grant']}/revoke", {})
        before = project_snapshot(state)
        send("POST", selection_route, selection, actor=2, expected=403)
        send("POST", workflow + "/events", intake, actor=2, expected=403)
        assert project_snapshot(state) == before


def seed_common_witness(origin, signer):
    """Create real #260 provenance on the common suite's project and branch."""
    send = lambda *a, **kw: signed(origin, signer, *a, **kw)
    actor = 15
    token = authorize(signer, origin, "GET", COMMON_PROJECT + "/nodes", None, f"{actor:064x}")
    proposer = json.loads(b64decode(token.split()[1]))["pubkey"]
    send("POST", COMMON_PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
    send("POST", COMMON_PROJECT + "/phases", {"id": "release", "path": COMMON_BRANCH}, expected=201)
    send("POST", COMMON_PROJECT + "/phases/release/accept", {"tasks": []})
    parent = "suggestion-source-parent"
    task = "working-role-admission-candidate"
    send("POST", COMMON_PROJECT + "/nodes", {"id": parent, "path": COMMON_BRANCH, "title": "Suggestion source"}, expected=201)
    for grant, recipient, actions, delegable in (
        ("suggestion-proposer", proposer, ["read", "suggest"], False),
        ("phase-reviewer", REVIEWER, ["read", "approve"], False),
        ("issuer", ISSUER, ["read", "claim", "write"], True),
    ):
        send("POST", COMMON_PROJECT + "/grants", {
            "id": grant, "parent_id": "root-task", "recipient": recipient,
            "branch": COMMON_BRANCH, "actions": actions, "delegable": delegable,
        }, expected=201)
    send("POST", COMMON_PROJECT + "/phases/authority", {"grant": "phase-reviewer"}, expected=201)
    proposal = send("POST", COMMON_PROJECT + "/proposals", {
        "kind": "follow_up", "parent_id": parent, "expected_version": 1,
        "id": task, "title": "Signed suggestion for common lifecycle",
    }, actor=actor, expected=201)
    approval_route = COMMON_PROJECT + f"/proposals/{proposal['id']}/staged/approve"
    approval_body = {
        "proposal_digest": proposal_digest(proposal["change"]), "review_grant_id": "phase-reviewer",
        "enrollment_issuer": ISSUER, "idempotency_key": "approved-suggestion-common",
    }
    approval_raw = send("POST", approval_route, approval_body, actor=2, raw=True)
    return task, proposal, approval_route, approval_body, approval_raw


def common_intake_setup(witness):
    """Adapt a signed persisted suggestion to the common roles test seam."""
    task, proposal, review_route, review_body, review_raw = witness

    def setup(send, package):
        assert package.digest == DIGEST
        assert send("POST", review_route, review_body, actor=2, raw=True) == review_raw
        stage = send("POST", COMMON_PROJECT + "/workflow/packages", {
            "digest": DIGEST, "turtle": package.source.read_text(), "staged_qualification": QUALIFICATION,
        })
        assert stage["digest"] == DIGEST and stage["status"] == "staged"
        workflow = COMMON_PROJECT + f"/tasks/{task}/workflow"
        selection = {
            "workflow_digest": DIGEST, "proposal_id": proposal["id"],
            "proposal_digest": review_body["proposal_digest"],
            "review_event_id": json.loads(review_raw)["signed_event_id"], "workflow_grant_id": "phase-reviewer",
            "expected_revision": 1, "idempotency_key": "select-suggestion-common",
        }
        selected = send("POST", workflow + "/staged-suggestion-selection", selection, actor=2)
        assert selected["state"] == INITIAL and selected["enrollment_issuer"] == ISSUER
        intake = send("POST", workflow + "/events", {
            "workflow_digest": DIGEST, "idempotency_key": "suggestion-intake", "transition": INTAKE,
            "expected_state": INITIAL, "expected_revision": 1, "expected_sequence": 1,
            "proposal_id": proposal["id"],
        }, actor=2)
        assert intake["sequence"] == 1 and intake["to_state"] == ENROLLMENT
        granted = send("POST", COMMON_PROJECT + "/tasks/provision", grant_request(task, 1, digest=DIGEST),
                       actor=6, status=201)
        grant = granted["grants"][0]["id"]
        enrollment = send("POST", workflow + "/events", {
            "workflow_digest": DIGEST, "idempotency_key": "enrollment", "transition": ENROLL,
            "expected_state": ENROLLMENT, "expected_revision": 1, "expected_sequence": 2,
            "enrollment_grant_id": grant,
        }, actor=3)
        assert enrollment["sequence"] == 2 and enrollment["to_state"] == READY
        return task, 1, grant, enrollment

    return setup


def verify_cold(host, candidate, state, signer, witness, build):
    task = f"{PROJECT}/tasks/{witness['task']}"
    workflow = task + "/workflow"
    selection = {
        "workflow_digest": DIGEST, "proposal_id": witness["proposal_id"],
        "proposal_digest": witness["proposal_digest"], "review_event_id": witness["review_event_id"],
        "workflow_grant_id": witness["workflow_grant"], "expected_revision": 1,
        "idempotency_key": "cold-selection-request",
    }
    with host(state, **candidate) as origin:
        send = lambda *a, **kw: signed(origin, signer, *a, **kw)
        assert send("GET", workflow, actor=2)["workflow"] is None
        with closing(sqlite3.connect(project_db(state))) as db:
            assert_sealed_profile(db)
        before = project_snapshot(state)
        staged = send("POST", PACKAGES, {
            "digest": DIGEST, "turtle": SOURCE.read_text(), "staged_qualification": QUALIFICATION,
        }, expected=400)
        if build != "default":
            assert staged == {"error": "unrecognized staged lifecycle package source"}
        send("POST", PACKAGES, {"digest": DIGEST, "turtle": SOURCE.read_text()}, expected=400)
        send("POST", workflow + "/staged-suggestion-selection", selection, actor=2, expected=404)
        send("POST", task + "/accept", {"workflow_digest": DIGEST}, expected=409)
        assert send("GET", workflow, actor=2)["workflow"] is None
        assert project_snapshot(state) == before


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-bin", "worker-config", "candidate-native-bin", "candidate-worker-config"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--cold-build", choices=("default", "unbound", "wrong"))
    args = parser.parse_args()
    print(f"Fixture host arguments: {args}", flush=True)
    def local_config(path):
        config = path.resolve(strict=True)
        settings = tomllib.loads(config.read_text())
        if "build" in settings or not (config.parent / settings["main"]).is_file():
            parser.error("Worker configuration must point to a prebuilt local shim")
        return config
    hosts = (
        ("SQLite", native, {"executable": args.native_bin.resolve(strict=True)},
         {"executable": args.candidate_native_bin.resolve(strict=True)}),
        ("workerd", worker, {"config": local_config(args.worker_config)},
         {"config": local_config(args.candidate_worker_config)}),
    )
    with TemporaryDirectory(prefix="signed-staged-suggestion-selection-") as root:
        env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
        env.update(XDG_CONFIG_HOME=root, XDG_STATE_HOME=root, CLOUDFLARE_CF_FETCH_ENABLED="false",
                   CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(root) / "registry"), WRANGLER_LOG_PATH=str(Path(root) / "wrangler.log"))
        with patch.dict(os.environ, env, clear=True):
            signer = build_signer()
            for label, host, options, candidate in hosts:
                for parent in ("managed", "standalone"):
                    state = Path(root) / f"{label}-{parent}"
                    state.mkdir()
                    with host(state, **options) as origin:
                        witness = seed_signed_witness(origin, signer, parent)
                    if args.cold_build:
                        verify_cold(host, candidate, state, signer, witness, args.cold_build)
                        print(f"{label}/{parent}: sealed profile remained cold on {args.cold_build} build", flush=True)
                    else:
                        verify(lambda path: host(path, **candidate), state, signer, witness, parent)
                        print(f"{label}/{parent}: signed selection, restart replay and ordinals one through three passed", flush=True)


if __name__ == "__main__":
    main()
