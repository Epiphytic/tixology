"""Qualify signed integrator recovery on SQLite and local workerd.

Use fixture signing keys and the staged preview build values. Supply actual
schema 72 hosts as predecessor binaries to qualify persisted hold upgrades.
"""

import argparse
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import sleep, time, time_ns

from rdf_revision_index import project_db
from run import native, worker
from workflow_hold_preview import DELEGATOR
from workflow_rework_profile import signed
from workflow_staged_integration import (
    BRANCH, BUILD, INTEGRATOR, MAINTAINER, PROJECT, TARGET, approve_and_claim, check_schema,
    designate, prepare, request, step,
)
from workflow_staged_integration_independence import OTHER_INTEGRATOR, expired_integration
from workflow_staged_changed_head import observation as changed_head

CLOSER = "d01115d548e7561b15c38f004d734633687cf4419620095bc5b0f47070afe85a"
CONTROLLER = "774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb"
HELD = BUILD + "integrating-hold-unconfirmed"
RESUME = "integrating-hold-resume-unconfirmed"


def hold_designation(send, task, grant, recipient):
    send("POST", PROJECT + "/grants", {
        "id": grant, "parent_id": "root-task", "recipient": recipient,
        "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    send("POST", PROJECT + "/workflow/hold-authority", {"task": task, "grant": grant})


def prepare_hold(send, state, *, repeated, package=None, intake_setup=None):
    case = prepare(send, package=package, intake_setup=intake_setup)
    task, workflow, *_ = case
    designate(send, task, "integrator", DELEGATOR, "recovery-integrator")
    if repeated:
        designate(send, task, "integrator", OTHER_INTEGRATOR, "second-recovery-integrator")
        designate(send, task, "integrator", CLOSER, "recovery-closer")
    else:
        designate(send, task, "integrator", OTHER_INTEGRATOR, "recovery-closer")
    designate(send, task, "integrator", CONTROLLER, "controller-alternate")
    hold_designation(send, task, "recovery-controller", CONTROLLER)
    hold_designation(send, task, "expired-holder-controller", INTEGRATOR)
    branch = BRANCH + task + "/"
    send("POST", PROJECT + "/grants", {
        "id": "old-holder-ancestor", "parent_id": "root-task", "recipient": INTEGRATOR,
        "branch": branch, "actions": ["read", "approve"], "delegable": True,
    }, status=201)
    send("POST", PROJECT + "/grants", {
        "id": "dependent-controller", "parent_id": "old-holder-ancestor", "recipient": CONTROLLER,
        "branch": branch, "actions": ["read", "approve"], "delegable": False,
    }, actor=8, status=201)
    send("POST", PROJECT + "/workflow/hold-authority", {"task": task, "grant": "dependent-controller"})
    designate(send, task, "maintainer", MAINTAINER, "alternate-maintainer-grant")
    integration = approve_and_claim(send, case, state, lease_seconds=3)
    _, prior, _, raw = integration["claim"]
    lease = json.loads(raw)
    expiry = {
        "workflow_digest": prior["workflow_digest"], "expected_revision": prior["expected_revision"],
        "expected_state": BUILD + "integrating", "expected_sequence": lease["sequence"] + 1,
        "lease_generation": lease["generation"], "lease_event_id": lease["event_id"],
    }
    sleep(max(0, lease["expires_at"] / 1_000_000 - time() + 0.02))
    route = workflow + "/working-role-expiry"
    expired = send("POST", route, expiry, raw=True)
    hold = json.loads(expired)
    assert hold["to_state"] == HELD
    integration["merge"]["proof"]["reported_merged_at"] = integration["approval_at"] // 1_000_000 + 1
    assert integration["merge"]["proof"]["reported_merged_at"] * 1_000_000 < lease["expires_at"]
    return task, workflow, integration, (route, expiry, expired), hold


def snapshot(state, task):
    with closing(sqlite3.connect(project_db(state))) as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        queries = (
            "SELECT state FROM task_workflow_pins WHERE task_id = ?",
            "SELECT sequence, transition, event_id FROM workflow_working_role_events WHERE task_id = ? ORDER BY sequence",
            "SELECT generation, event_id FROM workflow_working_role_leases WHERE task_id = ? ORDER BY role, generation",
            "SELECT transition, event_id FROM workflow_handoff_notifications WHERE task_id = ? ORDER BY sequence",
            "SELECT event_id FROM workflow_working_unconfirmed_holds WHERE task_id = ?",
            "SELECT event_id FROM workflow_working_integration_proofs WHERE task_id = ?",
            "SELECT event_id FROM workflow_working_closeouts WHERE task_id = ?",
        )
        return tuple(db.execute(query, (task,)).fetchall() for query in queries)


def settle(send, workflow, integration, lease, *, merged, repeated=False):
    proof = integration["merge"]["proof"]
    if not merged:
        proof = {**proof, "reported_merged_at": int(time())}
    integrator_actor, integrator_grant = ((10, "second-recovery-integrator") if repeated
                                        else (9, "recovery-integrator"))
    result = {
        **integration["merge"], "proof": proof, "grant_id": integrator_grant,
        "expected_sequence": lease["sequence"] + 1, "lease_event_id": lease["event_id"],
        "lease_generation": lease["generation"],
    }
    endpoint = integration["merge_route"]
    send("POST", endpoint, {**result, "proof": {**proof, "head": "e" * 40}}, actor=integrator_actor, status=409)
    if merged:
        send("POST", endpoint, {**result, "proof": {**proof, "merge_commit": "7" * 40}},
             actor=integrator_actor, status=409)
    raw = send("POST", endpoint, result, actor=integrator_actor, raw=True)
    assert send("POST", endpoint, result, actor=integrator_actor, raw=True) == raw
    recorded = json.loads(raw)
    assert recorded["proof"] == proof
    assert recorded["state"] == BUILD + "closeout-ready"
    closeout = {
        "workflow_digest": result["workflow_digest"], "expected_revision": result["expected_revision"],
        "expected_sequence": recorded["sequence"] + 1, "grant_id": "recovery-closer",
        "idempotency_key": "close-recovered-integration", "integration_event_id": recorded["event_id"],
        "approval_digest": result["approval_digest"], "integration_target": TARGET,
        "merge_commit": proof["merge_commit"], "reviewed_head": proof["head"],
        "lease_event_id": lease["event_id"], "lease_generation": lease["generation"],
    }
    route = workflow + "/attempts/1/closeout"
    send("POST", route, {**closeout, "grant_id": integrator_grant}, actor=integrator_actor, status=403)
    if merged:
        send("POST", route, {**closeout, "grant_id": integration["integrator"]}, actor=8, status=403)
    closer = 12 if repeated else 10
    closed = send("POST", route, closeout, actor=closer, raw=True)
    assert send("POST", route, closeout, actor=closer, raw=True) == closed
    assert json.loads(closed)["state"] == BUILD + "done"
    return recorded, json.loads(closed)



def successor_first(host, options, state, signer):
    with host(state, **options) as origin:
        send = request(origin, signer)
        case = prepare(send)
        task, workflow, *_ = case
        designate(send, task, "integrator", DELEGATOR, "recovery-integrator")
        designate(send, task, "integrator", OTHER_INTEGRATOR, "recovery-closer")
        integration = approve_and_claim(send, case, state, lease_seconds=3)
        route, old, holder, old_raw = integration["claim"]
        lease = json.loads(old_raw)
        sleep(max(0, lease["expires_at"] / 1_000_000 - time() + 0.02))
        replacement = {
            **old, "expected_generation": lease["generation"], "expected_sequence": lease["sequence"] + 1,
            "grant_id": "recovery-integrator", "idempotency_key": "successor-before-explicit-expiry",
            "lease_seconds": 60,
        }
        raw = send("POST", route, replacement, actor=9, raw=True)
        expiry = {
            **{key: replacement[key] for key in ("workflow_digest", "expected_revision", "expected_sequence")},
            "expected_state": BUILD + "integrating", "lease_generation": lease["generation"],
            "lease_event_id": lease["event_id"],
        }
        send("POST", workflow + "/working-role-expiry", expiry, status=409)
        settle(send, workflow, integration, json.loads(raw), merged=False)
        assert send("POST", route, old, actor=holder, raw=True) == old_raw
        assert send("POST", route, replacement, actor=9, raw=True) == raw
    print(f"{host.__name__}: ordered successor first preserved existing reconciliation and receipts")


def recover(host, options, state, signer, *, merged, predecessor=None, red=False,
            repeated=False, revoked=False, changed=False, timed_out=False):
    with host(state, **(predecessor or options), crash_on_exit=True) as origin:
        send = request(origin, signer)
        task, workflow, integration, expiry_replay, hold = prepare_hold(send, state, repeated=repeated)
        before = snapshot(state, task)
        if predecessor or red:
            check_schema(state, 72)
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert snapshot(state, task) == before
        claim_route, prior_claim, holder, old_claim = integration["claim"]
        _, _, maintainer, raw_approval = integration["approval"]
        approval = json.loads(raw_approval)
        scope = {
            **{key: prior_claim[key] for key in (
                "workflow_digest", "expected_revision", "authorization_event_id", "approval_digest",
            )},
            "expected_sequence": hold["sequence"] + 1, "hold_event_id": hold["event_id"],
            "lease_generation": hold["generation"], "lease_event_id": hold["lease_event"],
        }
        claim = {
            **prior_claim, "expected_sequence": hold["sequence"] + 1,
            "expected_generation": hold["generation"], "grant_id": "recovery-integrator",
            "idempotency_key": "claim-after-explicit-recovery", "lease_seconds": 60,
        }
        send("POST", claim_route, claim, actor=9, status=409)
        pull = {**approval["pull_request"], "merged": False, "draft": False}
        observed = ({"kind": "merged", "draft": False, "proof": integration["merge"]["proof"]} if merged
                    else {"kind": "open", "pull_request": pull})
        observation = {
            "scope": scope, "grant_id": integration["maintainer"], "idempotency_key": "provider-observation",
            "observed_at": time_ns() // 1000, "observation": observed,
        }
        observe_route = workflow + "/working-integrator-observation"
        resume_route = workflow + "/working-integrator-resume"
        if red:
            # Expect success so the predecessor fails at the real signed interface.
            send("POST", observe_route, observation, actor=maintainer)
            raise AssertionError("schema 72 unexpectedly supported observation")
        check_schema(state, 73)
        resume = {
            "scope": scope, "hold_grant_id": "recovery-controller", "idempotency_key": "consent-exact-observation",
            "observation_event_id": "0" * 64,
        }
        send("POST", resume_route, resume, actor=11, status=409)
        send("POST", workflow + "/events", {
            **{key: scope[key] for key in ("workflow_digest", "expected_revision", "expected_sequence")},
            "expected_state": HELD, "transition": BUILD + RESUME + "-transition",
            "idempotency_key": "generic-controller-consent",
        }, actor=11, status=409)
        send("POST", observe_route, observation, actor=11, status=403)
        send("POST", observe_route, {**observation, "observation": {"kind": "unknown"}},
             actor=maintainer, status=400)
        send("POST", observe_route, {**observation, "grant_id": "alternate-maintainer-grant"},
             actor=maintainer, status=403)
        other_evidence = (
            {**observed, "draft": True},
            {**observed, "proof": {**observed["proof"], "head": "e" * 40}},
        ) if merged else (
            {**observed, "pull_request": {**pull, "draft": True}},
            {**observed, "pull_request": {**pull, "head": "e" * 40}},
            {**observed, "pull_request": {**pull, "base_repository_id": "1"}},
            {**observed, "pull_request": {**pull, "number": "8"}},
            {**observed, "pull_request": {**pull, "target_ref": "refs/heads/other"}},
            {**observed, "pull_request": {**pull, "state": "unknown"}},
            {**observed, "pull_request": {**pull, "state": "closed"}},
        )
        for evidence in other_evidence:
            send("POST", observe_route, {**observation, "observation": evidence}, actor=maintainer, status=409)
        for field, value in (
            ("expected_revision", scope["expected_revision"] + 1), ("expected_sequence", scope["expected_sequence"] + 1),
            ("lease_generation", scope["lease_generation"] + 1), ("approval_digest", "0" * 64),
            ("lease_event_id", "0" * 64), ("hold_event_id", "0" * 64),
        ):
            send("POST", observe_route, {**observation, "scope": {**scope, field: value}},
                 actor=maintainer, status=409)
        send("POST", observe_route, {**observation, "observed_at": 1}, actor=maintainer, status=409)
        assert snapshot(state, task) == before
        context = workflow + "/attempts/1/integration-context/maintainer/" + integration["maintainer"]
        witness = send("GET", context, actor=maintainer)["hold_observation"]
        assert witness["scope"] == scope and witness["route"] == observe_route.removeprefix(PROJECT)
        raw = send("POST", observe_route, observation, actor=maintainer, raw=True)
        assert send("POST", observe_route, observation, actor=maintainer, raw=True) == raw
        send("POST", observe_route, {**observation, "observed_at": observation["observed_at"] - 1},
             actor=maintainer, status=409)
        send("POST", observe_route, {**observation, "idempotency_key": "separate-observation"},
             actor=maintainer, status=409)
        resume["observation_event_id"] = json.loads(raw)["event_id"]
        assert "hold_observation" not in send("GET", context, actor=maintainer)
        if timed_out:
            # Compress the clock window in this disposable SQLite state. The
            # trigger remains installed and checks every production request.
            with closing(sqlite3.connect(project_db(state))) as db:
                trigger = db.execute(
                    "SELECT sql FROM sqlite_schema WHERE name = 'workflow_working_integrator_observation_no_update'"
                ).fetchone()[0]
                with db:
                    db.execute("BEGIN")
                    db.execute("DROP TRIGGER workflow_working_integrator_observation_no_update")
                    db.execute("UPDATE workflow_working_integrator_observations SET observed_at = observed_at - 301000000 "
                               "WHERE event_id = ?", (resume["observation_event_id"],))
                    db.execute(trigger)
            send("POST", resume_route, resume, actor=11, status=409)
            assert "route" not in step(send, workflow, RESUME, 11)
            assert snapshot(state, task) == before
            observation = {**observation, "observed_at": time_ns() // 1000,
                           "idempotency_key": "provider-observation-after-timeout"}
            raw = send("POST", observe_route, observation, actor=maintainer, raw=True)
            resume["observation_event_id"] = json.loads(raw)["event_id"]
        if revoked:
            send("POST", PROJECT + f"/grants/{integration['maintainer']}/revoke")
            assert "route" not in step(send, workflow, RESUME, 11)
            send("POST", resume_route, resume, actor=11, status=403)
            assert snapshot(state, task) == before
            print(f"{host.__name__}: revoked approval preserved the explicit hold")
            return
        hint = step(send, workflow, RESUME, 11)
        assert hint["observation_event_id"] == resume["observation_event_id"]
        assert hint["route"] == resume_route.removeprefix(PROJECT)
        assert "route" not in step(send, workflow, RESUME, 8)
        send("POST", resume_route, {**resume, "hold_grant_id": "expired-holder-controller"},
             actor=8, status=403)
        send("POST", resume_route, resume, actor=maintainer, status=403)
        send("POST", resume_route, {**resume, "hold_grant_id": "dependent-controller"},
             actor=11, status=403)
        assert snapshot(state, task) == before
        with ThreadPoolExecutor(max_workers=2) as pool:
            deliveries = [pool.submit(signed, origin, signer, "POST", resume_route, body,
                                      actor=11, expect=(200, 409), raw=True)
                          for body in (resume, {**resume, "idempotency_key": "competing-controller-consent"})]
        resumed = [(body, received) for body, received in zip(
            (resume, {**resume, "idempotency_key": "competing-controller-consent"}),
            [delivery.result() for delivery in deliveries],
        ) if json.loads(received).get("to_state") == BUILD + "ready-to-push"]
        assert len(resumed) == 1
        consent, consent_raw = resumed[0]
        assert send("POST", resume_route, consent, actor=11, raw=True) == consent_raw
        claim["expected_sequence"] += 1
        for actor, grant in ((8, prior_claim["grant_id"]), (11, "controller-alternate")):
            assert "route" not in step(send, workflow, "claim-integration", actor)
            send("POST", claim_route, {**claim, "grant_id": grant}, actor=actor, status=403)
        if merged:
            assert step(send, workflow, "claim-integration", 9)["recovery_mode"] == "reconcile_existing_merge"
        if repeated:
            claim["lease_seconds"] = 3
        replacement_raw = send("POST", claim_route, claim, actor=9, raw=True)
        replacement = json.loads(replacement_raw)
        assert replacement["generation"] == hold["generation"] + 1
        send("POST", integration["merge_route"], {
            **integration["merge"], "expected_sequence": replacement["sequence"] + 1,
        }, actor=holder, status=409)
        expiries_expected = [(hold["event_id"],)]
        if changed:
            invalidation = changed_head({**integration, "claim": [replacement_raw]})
            result = send("POST", workflow + "/attempts/1/integration-invalidations", invalidation, actor=maintainer)
            assert result["lease_event_id"] == replacement["event_id"]
            assert send("GET", workflow)["workflow"]["state"] == BUILD + "rework-enrollment"
            assert send("POST", claim_route, claim, actor=9, raw=True) == replacement_raw
            assert send("POST", claim_route, prior_claim, actor=holder, raw=True) == old_claim
            print(f"{host.__name__}: existing changed-head invalidation used the recovered open lease")
            return
        if merged:
            invalidation = changed_head({**integration, "claim": [replacement_raw]})
            send("POST", workflow + "/attempts/1/integration-invalidations", invalidation,
                 actor=maintainer, status=409)
            assert step(send, workflow, "integrate", 9)["reconciliation_proof"] == observed["proof"]
        if repeated:
            sleep(max(0, replacement["expires_at"] / 1_000_000 - time() + 0.02))
            ordinary = {
                **claim, "expected_generation": replacement["generation"],
                "expected_sequence": replacement["sequence"] + 1, "grant_id": prior_claim["grant_id"],
                "idempotency_key": "original-holder-after-second-expiry",
            }
            send("POST", claim_route, ordinary, actor=8, status=403)
            next_expiry = {
                **expiry_replay[1], "expected_sequence": replacement["sequence"] + 1,
                "lease_event_id": replacement["event_id"], "lease_generation": replacement["generation"],
            }
            next_expiry_raw = send("POST", expiry_replay[0], next_expiry, raw=True)
            new_hold = json.loads(next_expiry_raw)
            expiries_expected.append((new_hold["event_id"],))
            next_scope = {
                **scope, "expected_sequence": new_hold["sequence"] + 1,
                "hold_event_id": new_hold["event_id"], "lease_event_id": new_hold["lease_event"],
                "lease_generation": new_hold["generation"],
            }
            next_observation = {
                **observation, "scope": next_scope, "idempotency_key": "repeat-provider-observation",
                "observed_at": time_ns() // 1000,
            }
            send("POST", observe_route, {
                **next_observation, "observation": {"kind": "open", "pull_request": pull},
            }, actor=maintainer, status=409)
            next_proof = send("POST", observe_route, next_observation, actor=maintainer)
            send("POST", resume_route, {
                **resume, "scope": next_scope, "idempotency_key": "second-controller-consent",
                "observation_event_id": next_proof["event_id"],
            }, actor=11)
            retry = {
                **ordinary, "expected_sequence": next_scope["expected_sequence"] + 1,
                "idempotency_key": "second-recovery-claim",
            }
            send("POST", claim_route, retry, actor=8, status=403)
            send("POST", claim_route, {**retry, "grant_id": "recovery-integrator"}, actor=9, status=403)
            replacement = send("POST", claim_route, {**retry, "grant_id": "second-recovery-integrator"},
                               actor=10)
            assert send("POST", expiry_replay[0], next_expiry, raw=True) == next_expiry_raw
        recorded, closed = settle(send, workflow, integration, replacement, merged=merged, repeated=repeated)
        assert send("POST", claim_route, claim, actor=9, raw=True) == replacement_raw
        assert send("POST", claim_route, prior_claim, actor=holder, raw=True) == old_claim
        expiry_route, expiry_body, expiry_raw = expiry_replay
        assert send("POST", expiry_route, expiry_body, raw=True) == expiry_raw
        assert send("POST", observe_route, observation, actor=maintainer, raw=True) == raw
        assert send("POST", resume_route, consent, actor=11, raw=True) == consent_raw
        states, roles, _, notifications, expiries, proofs, closeouts = snapshot(state, task)
        assert states == [(BUILD + "done",)]
        assert sum(transition == BUILD + RESUME + "-transition" for _, transition, _ in roles) == 1 + repeated
        assert set(expiries) == set(expiries_expected) and proofs == [(recorded["event_id"],)]
        assert closeouts == [(closed["event_id"],)]
        assert roles[-1] == (closed["sequence"], BUILD + "closeout-transition", closed["event_id"])
        assert notifications.count((BUILD + "closeout-transition", closed["event_id"])) == 1
    profile = "schema 72 upgrade" if predecessor else "fresh schema 73"
    print(f"{host.__name__}: {profile}, {'merged' if merged else 'open'} recovery and closeout"
          + (" after repeated explicit expiry" if repeated else ""))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=Path)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--expect-red", action="store_true")
    parser.add_argument("--merged", action="store_true", help="use the merged case in a RED run")
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("supply at least one preview host")
    with TemporaryDirectory(prefix="integrator-expiry-recovery-") as directory:
        root = Path(directory)
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED="false",
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          WRANGLER_LOG_PATH=str(root / "wrangler.log"))
        for host, key, candidate, predecessor in (
            (native, "executable", args.native_bin, args.predecessor_native_bin),
            (worker, "config", args.worker_config, args.predecessor_worker_config),
        ):
            if not candidate:
                continue
            options = {key: candidate}
            if args.expect_red:
                recover(host, options, root / "red", args.signer, merged=args.merged, red=True)
            for merged in (False, True):
                recover(host, options, root / f"{host.__name__}-fresh-{merged}", args.signer, merged=merged)
                if predecessor:
                    recover(host, options, root / f"{host.__name__}-upgrade-{merged}", args.signer,
                            merged=merged, predecessor={key: predecessor})
            recover(host, options, root / f"{host.__name__}-repeat", args.signer, merged=True, repeated=True)
            recover(host, options, root / f"{host.__name__}-revoked", args.signer, merged=False, revoked=True)
            recover(host, options, root / f"{host.__name__}-changed-after-open", args.signer,
                    merged=False, changed=True)
            recover(host, options, root / f"{host.__name__}-timeout", args.signer, merged=False, timed_out=True)
            successor_first(host, options, root / f"{host.__name__}-successor-first", args.signer)
            expired_integration(host, options, root / f"{host.__name__}-ordinary-race", args.signer,
                                race_expiry=True)


if __name__ == "__main__":
    main()
