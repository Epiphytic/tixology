"""Check staged integration authority with signed requests on local hosts.

Use the preview build values from workflow_lifecycle_first_event. Enable
working roles, set PYTHONPATH to crates/native/scripts and use a fixture signer.
Use current schema hosts for qualification. Supply schema 71 successor predecessor
paths to test the expired lease upgrade. The approval predecessor paths use
schema 70. Use --successor-only with schema 71 to reproduce the successor failure.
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

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, worker
from workflow_hold_preview import DELEGATOR
from workflow_rework_profile import signed
from workflow_staged_changed_head import observation, replace_artifact
from workflow_staged_integration import (
    BUILD, INTEGRATOR, PROJECT, approve_and_claim, check_schema, designate, prepare, request, step,
)


OTHER_INTEGRATOR = "a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7"


def expired_integration(host, options, state, signer, *, predecessor=None, race_expiry=False):
    with host(state, **(predecessor or options), crash_on_exit=True) as origin:
        send = request(origin, signer)
        case = prepare(send)
        task, workflow, *_ = case
        successor = designate(send, task, "integrator", DELEGATOR, "independent-successor")
        alternate = designate(send, task, "integrator", INTEGRATOR, "alternate-former-grant")
        rival = designate(send, task, "integrator", OTHER_INTEGRATOR, "competing-successor")
        integration = approve_and_claim(send, case, state, lease_seconds=3)
        claim_route, claim, former, receipt = integration["claim"]
        lease = json.loads(receipt)
        next_claim = {
            **claim, "grant_id": successor, "expected_sequence": lease["sequence"] + 1,
            "expected_generation": lease["generation"], "lease_seconds": 60,
            "idempotency_key": "claim-expired-integration",
        }
        send("POST", claim_route, next_claim, actor=9, status=409)
        assert not has_successor(send, workflow, 9)
        before = send("GET", workflow)
        if predecessor:
            check_schema(state, 71)

    with host(state, **options) as origin:
        send = request(origin, signer)
        invalidation = observation(integration)
        invalidation_route = workflow + "/attempts/1/integration-invalidations"
        sleep(max(0, lease["expires_at"] / 1_000_000 - time() + 0.02))
        assert "route" not in step(send, workflow, "integrate", former)
        assert "route" not in step(send, workflow, "invalidate-integration-head", 7)
        merge = integration["merge"]
        merge["proof"]["reported_merged_at"] = int(time())
        send("POST", integration["merge_route"], merge, actor=former, status=409)
        send("POST", invalidation_route, invalidation, actor=7, status=409)
        context_route = workflow + "/attempts/1/integration-context/integrator/" + successor
        approval = json.loads(integration["approval"][-1])
        assert send("GET", context_route, actor=9)["authorization"] == approval
        for field, value in (
            ("expected_sequence", lease["sequence"] + 2), ("expected_generation", 0),
            ("expected_revision", claim["expected_revision"] + 1),
            ("authorization_event_id", "0" * 64), ("approval_digest", "0" * 64),
        ):
            send("POST", claim_route, {**next_claim, field: value}, actor=9, status=409)
        assert send("POST", claim_route, claim, actor=former, raw=True) == receipt
        assert send("GET", workflow)["receipts"] == before["receipts"]

        with closing(sqlite3.connect(project_db(state))) as db:
            supports_successor = schema_version(db) >= 72
        if supports_successor:
            send("POST", claim_route, {**next_claim, "grant_id": alternate}, actor=former, status=403)
            send("POST", claim_route, {**next_claim, "grant_id": claim["grant_id"]}, actor=former, status=403)
        hints = [step for step in send("GET", workflow, actor=9)["steps"]
                 if step["transition"] == BUILD + "claim-integration-transition" and "route" in step]
        assert not has_successor(send, workflow, former)
        competing = {**next_claim, "grant_id": rival, "idempotency_key": "competing-successor"}
        submissions = [(next_claim, 9), (competing, 10)]
        expiry = {
            **{key: next_claim[key] for key in ("workflow_digest", "expected_revision", "expected_sequence")},
            "expected_state": BUILD + "integrating", "lease_generation": lease["generation"],
            "lease_event_id": lease["event_id"],
        }
        expiry_route = workflow + "/working-role-expiry"
        with ThreadPoolExecutor(max_workers=4) as pool:
            stale = pool.submit(send, "POST", integration["merge_route"], merge, actor=former, status=409)
            requests = [
                pool.submit(signed, origin, signer, "POST", claim_route, body, actor=actor,
                            expect=(200, 409), raw=True)
                for body, actor in submissions
            ]
            expiry_result = pool.submit(signed, origin, signer, "POST", expiry_route, expiry,
                                        expect=(200, 409)) if race_expiry else None
            stale.result()
            results = [future.result() for future in requests]
            expired = expiry_result.result() if expiry_result else {}
        winners = [(body, actor, raw) for (body, actor), raw in zip(submissions, results)
                   if "event_id" in json.loads(raw)]
        assert len(winners) + ("event_id" in expired) == 1, (results, expired)
        if not winners:
            assert send("GET", workflow)["workflow"]["state"] == BUILD + "integrating-hold-unconfirmed"
            assert not has_successor(send, workflow, 9)
            send("POST", claim_route, next_claim, actor=9, status=409)
            assert send("POST", claim_route, claim, actor=former, raw=True) == receipt
            print(f"{host.__name__}: explicit expiry won the race and fenced the successor", flush=True)
            return

        winner, actor, successor_raw = winners[0]
        assert len(hints) == 1
        hint = hints[0]
        assert hint["route"] == claim_route.removeprefix(PROJECT)
        for key in ("grant_id", "expected_sequence", "expected_generation", "authorization_event_id", "approval_digest"):
            assert hint[key] == next_claim[key]
        check_schema(state, latest_schema_version())
        fresh = json.loads(successor_raw)
        assert fresh["generation"] == lease["generation"] + 1
        assert fresh["sequence"] == lease["sequence"] + 1
        assert fresh["state"] == BUILD + "integrating"
        send("POST", expiry_route, expiry, status=409)
        assert not has_successor(send, workflow, 9)
        assert not has_successor(send, workflow, 10)
        assert send("POST", claim_route, winner, actor=actor, raw=True) == successor_raw
        assert send("POST", claim_route, claim, actor=former, raw=True) == receipt
        send("POST", claim_route, {**claim, "lease_seconds": 4}, actor=former, status=409)
        send("POST", integration["merge_route"], {**merge, "expected_sequence": fresh["sequence"] + 1},
             actor=former, status=409)
        send("POST", invalidation_route, {**invalidation, "expected_sequence": fresh["sequence"] + 1},
             actor=7, status=409)
        after = send("GET", workflow)
        assert after["work_revision"] == before["work_revision"]
        assert after["receipts"][:-1] == before["receipts"]
        assert after["receipts"][-1]["event_id"] == fresh["event_id"]
        hint = step(send, workflow, "integrate", actor)
        assert hint["lease_event_id"] == fresh["event_id"]
        assert hint["authorization_event_id"] == approval["event_id"]
        assert hint["approval_digest"] == approval["approval_digest"]
        final = {
            **merge, "grant_id": winner["grant_id"], "expected_sequence": fresh["sequence"] + 1,
            "lease_generation": fresh["generation"], "lease_event_id": fresh["event_id"],
        }
        if race_expiry or predecessor:
            current = observation({"approval": [integration["approval"][-1]], "claim": [successor_raw]})
            invalidated = send("POST", invalidation_route, current, actor=7)
            assert invalidated["lease_event_id"] == fresh["event_id"]
            assert send("GET", workflow)["workflow"]["state"] == BUILD + "rework-enrollment"
            denied_claim = {**next_claim, "expected_generation": fresh["generation"],
                            "expected_sequence": fresh["sequence"] + 2}
            send("POST", claim_route, denied_claim, actor=9, status=409)
            assert not has_successor(send, workflow, 9)
            assert send("POST", claim_route, claim, actor=former, raw=True) == receipt
            assert send("POST", claim_route, winner, actor=actor, raw=True) == successor_raw
            check_successor_ledger(state, task, lease, fresh)
            print(f"{host.__name__}: successor bound changed-head invalidation"
                  f"{' after schema 71 upgrade' if predecessor else ' after the expiry race'}", flush=True)
            return

        result = send("POST", integration["merge_route"], final, actor=actor)
        assert result["state"] == BUILD + "closeout-ready"
        closer, closer_grant = (10, rival) if actor == 9 else (9, successor)
        denied_claim = {**next_claim, "grant_id": closer_grant, "idempotency_key": "claim-after-reconciliation",
                        "expected_generation": fresh["generation"], "expected_sequence": result["sequence"] + 1}
        send("POST", claim_route, denied_claim, actor=closer, status=409)
        closeout = step(send, workflow, "closeout", closer)
        closeout_body = {
            key: closeout[key] for key in (
                "grant_id", "integration_event_id", "approval_digest", "integration_target",
                "lease_event_id", "lease_generation", "merge_commit", "reviewed_head", "expected_sequence",
            )
        }
        closed = send("POST", workflow + "/attempts/1/closeout", {
            **closeout_body, "workflow_digest": claim["workflow_digest"], "expected_revision": claim["expected_revision"],
            "idempotency_key": "closeout-successor-integration",
        }, actor=closer)
        assert closed["state"] == BUILD + "done"
        assert not has_successor(send, workflow, closer)
        send("POST", claim_route, {**denied_claim, "expected_sequence": closed["sequence"] + 1},
             actor=closer, status=409)
        assert send("POST", claim_route, claim, actor=former, raw=True) == receipt
        assert send("POST", claim_route, winner, actor=actor, raw=True) == successor_raw
        send("POST", PROJECT + f"/grants/{claim['grant_id']}/revoke")
        send("POST", claim_route, claim, actor=former, status=403)
        check_successor_ledger(state, task, lease, fresh)
    print(f"{host.__name__}: expired integrator fenced; one successor claimed and reconciled the same approval",
          flush=True)


def check_successor_ledger(state, task, old, new):
    with closing(sqlite3.connect(project_db(state))) as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute("SELECT generation, event_id FROM workflow_working_role_leases WHERE task_id = ? "
                          "AND role = ? ORDER BY generation", (task, BUILD + "integrator")).fetchall() == [
            (1, old["event_id"]), (2, new["event_id"]),
        ]
        assert db.execute("SELECT COUNT(*) FROM workflow_working_integration_authorizations").fetchone() == (1,)
        assert db.execute("SELECT event_id, from_state, to_state FROM workflow_handoff_notifications "
                          "WHERE task_id = ? AND transition = ? ORDER BY sequence",
                          (task, BUILD + "claim-integration-transition")).fetchall() == [
            (old["event_id"], BUILD + "ready-to-push", BUILD + "integrating"),
            (new["event_id"], BUILD + "integrating", BUILD + "integrating"),
        ]


def has_successor(send, workflow, actor):
    return any(row["transition"] == BUILD + "claim-integration-transition" and "route" in row
               for row in send("GET", workflow, actor=actor)["steps"])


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
        check_schema(state, latest_schema_version())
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
    parser.add_argument("--successor-predecessor-native-bin", type=Path)
    parser.add_argument("--successor-predecessor-worker-config", type=Path)
    parser.add_argument("--successor-only", action="store_true")
    parser.add_argument("--signer", type=Path, required=True)
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("supply at least one host")
    with TemporaryDirectory(prefix="staged-integration-independence-") as scratch:
        root = Path(scratch)
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED="false",
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          WRANGLER_LOG_PATH=str(root / "wrangler.log"))
        for host, key, candidate, predecessor, successor_predecessor in (
            (native, "executable", args.native_bin, args.predecessor_native_bin, args.successor_predecessor_native_bin),
            (worker, "config", args.worker_config, args.predecessor_worker_config, args.successor_predecessor_worker_config),
        ):
            if candidate:
                options = {key: candidate}
                expired_integration(host, options, root / (host.__name__ + "-expiry"), args.signer)
                expired_integration(host, options, root / (host.__name__ + "-expiry-race"),
                                    args.signer, race_expiry=True)
                if successor_predecessor:
                    expired_integration(host, options, root / (host.__name__ + "-expiry-upgrade"),
                                        args.signer, predecessor={key: successor_predecessor})
                if not args.successor_only:
                    historical_integrator(host, options, root / host.__name__, args.signer)
                    if predecessor:
                        historical_integrator(host, options, root / (host.__name__ + "-approval-upgrade"),
                                              args.signer, predecessor={key: predecessor})


if __name__ == "__main__":
    main()
