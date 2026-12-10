"""Check staged integration authority with signed requests on local hosts.

Use the preview build values from workflow_lifecycle_first_event. Enable
working roles, set PYTHONPATH to crates/native/scripts and use a fixture signer.
Use schema 71 hosts for qualification. Supply schema 70 predecessor paths to
test upgrade. Use schema 70 as the candidate to reproduce the approval failure.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import sleep, time

from rdf_revision_index import project_db
from run import native, worker
from workflow_hold_preview import DELEGATOR
from workflow_rework_profile import signed
from workflow_staged_changed_head import observation, replace_artifact
from workflow_staged_integration import (
    BUILD, INTEGRATOR, PROJECT, approve_and_claim, check_schema, designate, prepare, request, step,
)


def expired_integration(host, options, state, signer):
    with host(state, **options) as origin:
        send = request(origin, signer)
        case = prepare(send)
        task, workflow, *_ = case
        successor = designate(send, task, "integrator", DELEGATOR, "independent-successor")
        integration = approve_and_claim(send, case, state, lease_seconds=2)
        claim_route, claim, former, receipt = integration["claim"]
        lease = json.loads(receipt)
        invalidation = observation(integration)
        before = send("GET", workflow)
        sleep(max(0, lease["expires_at"] / 1_000_000 - time() + 0.02))
        assert "route" not in step(send, workflow, "integrate", former)
        assert "route" not in step(send, workflow, "invalidate-integration-head", 7)
        merge = integration["merge"]
        merge["proof"]["reported_merged_at"] = int(time())
        send("POST", integration["merge_route"], merge, actor=former, status=409)
        send("POST", workflow + "/attempts/1/integration-invalidations", invalidation, actor=7, status=409)
        context_route = workflow + "/attempts/1/integration-context/integrator/" + successor
        assert send("GET", context_route, actor=9)["authorization"] == json.loads(integration["approval"][-1])
        send("POST", claim_route, {
            **claim, "grant_id": successor, "expected_sequence": lease["sequence"] + 1,
            "expected_generation": lease["generation"], "idempotency_key": "claim-expired-integration",
        }, actor=9, status=409)
        assert send("POST", claim_route, claim, actor=former, raw=True) == receipt
        assert before["workflow"]["state"] == BUILD + "integrating"
        after = send("GET", workflow)
        assert after["workflow"]["state"] == BUILD + "integrating"
        assert after["work_revision"] == before["work_revision"]
        assert after["receipts"] == before["receipts"]
        with closing(sqlite3.connect(project_db(state))) as db:
            assert db.execute("SELECT generation FROM workflow_working_role_leases WHERE task_id = ? "
                              "AND role = ?", (task, BUILD + "integrator")).fetchall() == [(1,)]
    print(f"{host.__name__}: ordinary expiry fences the old lease; exact approval has no successor edge", flush=True)


def historical_integrator(host, options, state, signer, *, predecessor=None):
    with host(state, **(predecessor or options), crash_on_exit=True) as origin:
        send = request(origin, signer)
        case = prepare(send)
        task, workflow, *_ = case
        historical_grant = designate(send, task, "maintainer", INTEGRATOR, "former-integrator-as-maintainer")
        replacement_grant = designate(send, task, "integrator", DELEGATOR, "replacement-integrator")
        integration = approve_and_claim(send, case, state)
        approval_route, first_approval, maintainer, approval_receipt = integration["approval"]
        claim_route, first_claim, former, claim_receipt = integration["claim"]
        invalidation_route = workflow + "/attempts/1/integration-invalidations"
        first_invalidation = observation(integration)
        invalidated_raw = send("POST", invalidation_route, first_invalidation, actor=maintainer, raw=True)
        events, patch = replace_artifact(send, task, workflow, json.loads(invalidated_raw))
        before = send("GET", workflow)
        assert before["workflow"]["state"] == BUILD + "ready-to-push"
        if predecessor:
            check_schema(state, 70)

    with host(state, **options) as origin:
        send = request(origin, signer)
        assert send("GET", workflow) == before
        replacement = {
            **first_approval, **events, "idempotency_key": "approve-replacement-independently",
            "pull_request": {**first_approval["pull_request"], "base": patch["base"], "head": patch["head"]},
        }
        conflicting = {**replacement, "grant_id": historical_grant, "idempotency_key": "approve-as-former-integrator"}
        result = signed(origin, signer, "POST", approval_route, conflicting, actor=former, expect=(200, 403))
        if "event_id" in result:
            # Establish what the old server allowed and which later handoff it blocked.
            lease = claim_replacement(send, workflow, claim_route, first_claim, replacement_grant)
            blocked = observation({"approval": [json.dumps(result)], "claim": [json.dumps(lease)]})
            blocked["idempotency_key"] = "invalidate-as-former-integrator"
            send("POST", invalidation_route, blocked, actor=former, status=403)
            assert "route" not in step(send, workflow, "invalidate-integration-head", former)
            raise AssertionError("historical integrator approved the replacement but cannot invalidate it")
        check_schema(state, 71)
        assert send("GET", workflow) == before
        assert "route" not in step(send, workflow, "claim-integration", 9)
        reject_historical_approval_insert(state, json.loads(approval_receipt), conflicting, patch)

        def approve(body, actor):
            return signed(origin, signer, "POST", approval_route, body, actor=actor, expect=(200, 403, 409), raw=True)

        with ThreadPoolExecutor(max_workers=2) as pool:
            denied = pool.submit(approve, conflicting, former)
            accepted = pool.submit(approve, replacement, maintainer)
            assert "error" in json.loads(denied.result())
            replacement_raw = accepted.result()
        approval = json.loads(replacement_raw)
        assert approval["artifact_event_id"] == events["artifact_event_id"]
        lease = claim_replacement(send, workflow, claim_route, first_claim, replacement_grant)
        hint = step(send, workflow, "invalidate-integration-head", maintainer)
        assert hint["route"] == invalidation_route.removeprefix(PROJECT)
        assert hint["authorization_event_id"] == approval["event_id"]
        assert hint["lease_event_id"] == lease["event_id"]
        second_invalidation = observation({"approval": [replacement_raw], "claim": [json.dumps(lease)]})
        second_invalidation["idempotency_key"] = "invalidate-independently-approved-replacement"
        invalidated = send("POST", invalidation_route, second_invalidation, actor=maintainer, raw=True)
        assert json.loads(invalidated)["rework_round"] == 2
        assert send("POST", invalidation_route, second_invalidation, actor=maintainer, raw=True) == invalidated
        assert send("POST", approval_route, replacement, actor=maintainer, raw=True) == replacement_raw
        for route, body, actor, raw in (
            (approval_route, first_approval, maintainer, approval_receipt),
            (claim_route, first_claim, former, claim_receipt),
            (invalidation_route, first_invalidation, maintainer, invalidated_raw),
        ):
            assert send("POST", route, body, actor=actor, raw=True) == raw
        with closing(sqlite3.connect(project_db(state))) as db:
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
            assert db.execute("SELECT COUNT(*) FROM workflow_working_integration_authorizations").fetchone() == (2,)
            assert db.execute("SELECT COUNT(*) FROM workflow_working_integration_invalidations").fetchone() == (2,)
    print(f"{host.__name__}: historical integrator denied; independent approval, claim, invalidation and replay passed"
          f"{' after schema 70 upgrade' if predecessor else ''}", flush=True)


def reject_historical_approval_insert(state, original, replacement, patch):
    receipt = {
        **original, **{key: replacement[key] for key in (
            "artifact_event_id", "ontology_event_id", "technical_event_id",
            "idempotency_key", "grant_id", "pull_request",
        )},
        "actor": INTEGRATOR, "event_id": "a" * 64, "approval_digest": "b" * 64,
        "artifact_sha256": patch["sha256"], "recorded_at": int(time() * 1_000_000),
    }
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("PRAGMA foreign_keys = ON")
        sql = """
            INSERT INTO workflow_working_integration_authorizations
            SELECT :task, :work_revision, :event_id, :artifact_event_id, :ontology_event_id,
                   :technical_event_id, :actor, :grant_id,
                   json_set(authority_lineage, '$[0].id', :grant_id, '$[0].recipient', :actor),
                   :idempotency_key, 'fixture-request-digest', :approval_digest, :receipt, :recorded_at
            FROM workflow_working_integration_authorizations WHERE event_id = :first
        """
        params = {**receipt, "receipt": json.dumps(receipt), "first": original["event_id"]}
        try:
            with db:
                db.execute(sql, params)
                raise AssertionError("SQLite stored an approval by a former integrator")
        except sqlite3.IntegrityError as error:
            assert "approval requires independence from prior integrators" in str(error), error


def claim_replacement(send, workflow, route, claim, grant):
    hint = step(send, workflow, "claim-integration", 9)
    assert hint["grant_id"] == grant
    return send("POST", route, {
        **claim, **{key: hint[key] for key in ("authorization_event_id", "approval_digest",
                                              "expected_sequence", "expected_generation")},
        "grant_id": grant, "idempotency_key": "claim-independently-approved-replacement",
    }, actor=9)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=Path)
    parser.add_argument("--signer", type=Path, required=True)
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("supply at least one host")
    with TemporaryDirectory(prefix="staged-integration-independence-") as scratch:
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
                expired_integration(host, options, root / (host.__name__ + "-expiry"), args.signer)
                historical_integrator(host, options, root / host.__name__, args.signer)
                if predecessor:
                    historical_integrator(host, options, root / (host.__name__ + "-upgrade"),
                                          args.signer, predecessor={key: predecessor})


if __name__ == "__main__":
    main()
