"""Run signed builder hold scenarios on disposable staged workflow hosts.

Build both hosts from 488b6ba6 and from the candidate with
workflow-role-preview and TIXOLOGY_LIFECYCLE_WORKING_ROLES=1.
Use the synthetic build values in workflow_lifecycle_first_event.QUALIFICATION.
Use the candidate without workflow-role-preview for the default host checks.

Supply the 488b6ba6 builds as --native-bin and --worker-config with
--expect-red --scenario automatic. Repeat with --scenario ack for the
missing explicit request. For green, supply the candidate hosts and use
--predecessor-native-bin and --predecessor-worker-config for the
488b6ba6 hosts. Add --ontology-compat and the default host options.
"""

import argparse
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time_ns

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, worker
from signing import build_signer
from workflow_build_dispatch_preview import artifact, commit_body, start_body
from workflow_lifecycle_first_event import BRANCH, BUILD, BUILDER, PROJECT, request
from workflow_staged_working_roles import (
    CONTROLLER, HELD_SUCCESSOR_PACKAGE, WORKING_ROLE_PACKAGE, builder_to_independent_dispatch, resume_ontology_hold,
)


def prepare(send, short, package=WORKING_ROLE_PACKAGE):
    case = builder_to_independent_dispatch(
        send, package=package, pause_builder=True, builder_lease_seconds=5 if short else 60,
    )
    task = case["task"]
    send("POST", PROJECT + "/grants", {
        "id": "builder-hold-control", "parent_id": "root-task", "recipient": CONTROLLER,
        "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    send("POST", PROJECT + "/workflow/hold-authority", {"task": task, "grant": "builder-hold-control"})
    send("POST", PROJECT + "/grants", {
        "id": "builder-self-hold", "parent_id": "root-task", "recipient": BUILDER,
        "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    send("POST", PROJECT + "/workflow/hold-authority", {"task": task, "grant": "builder-self-hold"})
    send("POST", PROJECT + "/grants", {
        "id": "broader-hold", "parent_id": "root-task", "recipient": CONTROLLER,
        "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    send("POST", PROJECT + "/workflow/hold-authority", {"task": task, "grant": "broader-hold"}, status=400)
    return case


def wait_for_expiry(lease):
    sleep(max(0, (lease["expires_at"] - time_ns() // 1_000) / 1_000_000) + 0.02)


def command(case, state, sequence, key):
    return {
        "workflow_digest": case["claim"]["workflow_digest"], "expected_revision": case["claim"]["expected_revision"],
        "expected_state": BUILD + state, "expected_sequence": sequence, "idempotency_key": key,
        "lease_generation": case["lease"]["generation"], "lease_event_id": case["lease"]["event_id"],
        "grant_id": "builder-hold-control",
    }


def automatic_expiry(send, case):
    expiry = command(case, "in-progress", 5, "not-used")
    del expiry["idempotency_key"], expiry["grant_id"]
    wait_for_expiry(case["lease"])
    route = case["workflow"] + "/working-role-expiry"
    raw = send("POST", route, expiry, raw=True)
    held = json.loads(raw)
    case.setdefault("hold_replays", []).append((route, expiry, 1, raw))
    assert held["to_state"] == BUILD + "builder-hold-unconfirmed"
    return held


def step(send, case, transition, actor):
    return next(item for item in send("GET", case["workflow"], actor=actor)["steps"]
                if item["transition"] == BUILD + transition + "-transition")


def reject_stale_builder(send, case, sequence, *, pending=False):
    workflow = case["workflow"]
    lease, grant = case["lease"], case["grant"]
    revision = case["claim"]["expected_revision"]
    renewal = {
        "idempotency_key": "stale-heartbeat", "workflow_digest": case["claim"]["workflow_digest"],
        "expected_revision": revision, "expected_state": BUILD + "in-progress",
        "role": BUILD + "builder", "grant_id": grant, "lease_generation": lease["generation"],
        "lease_event_id": lease["event_id"], "expected_expires_at": lease["expires_at"], "lease_seconds": 180,
    }
    send("POST", workflow + "/lease-renewals", renewal, actor=3, status=409)
    if pending:
        send("POST", workflow + "/lease-renewals", {**renewal, "expected_state": BUILD + "hold-requested"},
             actor=3, status=400)
    submit = {**commit_body(case["claim"]["workflow_digest"], revision, grant, lease, artifact(2), "stale-submit"),
              "expected_state": BUILD + "in-progress", "expected_sequence": sequence,
              "lease_event_id": lease["event_id"], "start_event_id": case["started"]["event_id"]}
    send("POST", workflow + "/attempts/1/events", submit, actor=3, status=409)


def resume_and_claim(send, case, held, state, *, next_lease_seconds=60):
    workflow = case["workflow"]
    route = workflow + "/working-builder-hold/resume"
    generation = case["lease"]["generation"]
    body = command(case, held["to_state"].removeprefix(BUILD), held["sequence"] + 1, f"resume-builder-{generation}")
    body["hold_event_id"] = held["event_id"]
    transition = "resume-builder-hold" if held["to_state"] == BUILD + "on-hold" else "builder-hold-resume-unconfirmed"
    hint = step(send, case, transition, 7)
    assert hint["route"] == route.removeprefix(PROJECT) and hint["unavailable"] is None, hint
    assert hint["hold_event_id"] == body["hold_event_id"] and hint["grant_id"] == body["grant_id"]
    denied = step(send, case, transition, 3)
    assert denied["unavailable"] == "independent_hold_controller_required" and "route" not in denied, denied
    assert send("GET", PROJECT + "/tasks/ready", actor=3) == []
    reject_stale_builder(send, case, body["expected_sequence"])
    send("POST", route, {key: value for key, value in body.items() if key != "hold_event_id"}, actor=7, status=400)
    send("POST", route, {**body, "grant_id": "builder-self-hold"}, actor=3, status=403)
    send("POST", route, {**body, "grant_id": "broader-hold"}, actor=7, status=403)
    send("POST", workflow + "/events", {
        **{key: body[key] for key in ("workflow_digest", "expected_revision", "expected_sequence",
                                     "expected_state", "idempotency_key")},
        "transition": BUILD + transition + "-transition",
    }, actor=7, status=409)
    if held["to_state"] == BUILD + "on-hold" and held["checkpoint_event_id"]:
        before = send("GET", workflow, actor=7)
        with closing(sqlite3.connect(project_db(state))) as db:
            db.executescript(
                "CREATE TRIGGER reject_builder_resume_notification BEFORE INSERT ON workflow_handoff_notifications "
                "WHEN NEW.transition LIKE '%#resume-builder-hold-transition' "
                "BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END;"
            )
        try:
            send("POST", route, body, actor=7, status=500)
            assert send("GET", workflow, actor=7) == before
        finally:
            with closing(sqlite3.connect(project_db(state))) as db:
                db.executescript("DROP TRIGGER reject_builder_resume_notification;")
    for key, value in (("lease_generation", 999), ("expected_sequence", 1), ("expected_revision", 999),
                       ("workflow_digest", "0" * 64), ("hold_event_id", "0" * 64)):
        send("POST", route, {**body, key: value}, actor=7, status=409)
    resumed_raw = send("POST", route, body, actor=7, raw=True)
    resumed = json.loads(resumed_raw)
    assert resumed["to_state"] == BUILD + "ready"
    assert resumed["resume_role"] == BUILD + "builder" and resumed["resume_stage"] == BUILD + "ready"
    assert resumed["hold_event_id"] == held["event_id"]
    assert resumed["fenced_generation"] == case["lease"]["generation"]
    send("POST", route, {**body, "idempotency_key": "second-resume"}, actor=7, status=409)
    for key, value in (("lease_generation", 999), ("expected_sequence", 1), ("expected_revision", 999),
                       ("workflow_digest", "0" * 64), ("hold_event_id", "0" * 64)):
        send("POST", route, {**body, key: value}, actor=7, status=409)
    send("POST", route, body, actor=1, status=403)
    assert resumed["checkpoint_event_id"] == held.get("checkpoint_event_id")
    claim_route = workflow + "/leases"
    claim_hint = step(send, case, "claim-build", 3)
    assert claim_hint["route"] == claim_route.removeprefix(PROJECT), claim_hint
    if resumed["checkpoint_event_id"]:
        assert claim_hint["checkpoint_event_id"] == resumed["checkpoint_event_id"]
        checkpoint = send("GET", PROJECT + claim_hint["checkpoint_route"], actor=3)
        assert checkpoint["workflow_digest"] == case["claim"]["workflow_digest"]
        assert checkpoint["checkpoint"] == {**artifact(2), "bytes": len(artifact(2)["patch"].encode())}
        assert resumed["checkpoint"] == {key: value for key, value in checkpoint["checkpoint"].items() if key != "patch"}
    else:
        assert "checkpoint_route" not in claim_hint
    next_claim = {**case["claim"], "idempotency_key": f"claim-after-hold-{generation}",
                  "expected_sequence": resumed["sequence"] + 1, "lease_seconds": next_lease_seconds,
                  "expected_generation": 0}
    send("POST", claim_route, next_claim, actor=3, status=409)
    next_claim["expected_generation"] = case["lease"]["generation"]
    for used_key in (body["idempotency_key"], case["start"]["idempotency_key"]):
        send("POST", claim_route, {**next_claim, "idempotency_key": used_key}, actor=3, status=409)
    fresh = send("POST", claim_route, next_claim, actor=3)
    assert fresh["generation"] == case["lease"]["generation"] + 1
    assert send("POST", route, body, actor=7, raw=True) == resumed_raw
    status = send("GET", workflow)
    assert status["workflow"]["digest"] == case["claim"]["workflow_digest"]
    assert status["workflow"]["state"] == BUILD + "claimed"
    assert [r["sequence"] for r in status["receipts"]] == list(range(1, fresh["sequence"] + 1))
    fresh_start = {**start_body(case["claim"]["workflow_digest"], body["expected_revision"], case["grant"], fresh, f"fresh-start-{generation}"),
                   "expected_state": BUILD + "claimed", "expected_sequence": fresh["sequence"] + 1}
    send("POST", workflow + "/attempts/1/start", {
        **fresh_start, "lease_generation": case["lease"]["generation"], "lease_event_id": case["lease"]["event_id"],
    }, actor=3, status=409)
    started = send("POST", workflow + "/attempts/1/start", fresh_start, actor=3)
    reject_stale_builder(send, case, started["sequence"] + 1)
    fresh_case = {**case, "claim": next_claim, "lease": fresh, "start": fresh_start,
                  "started": started, "checkpoint_event_id": resumed["checkpoint_event_id"]}
    return (route, body, resumed_raw), [r["transition"] for r in status["receipts"]], fresh_case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=Path)
    parser.add_argument("--default-native-bin", type=Path)
    parser.add_argument("--default-worker-config", type=Path)
    parser.add_argument("--held-successor", action="store_true",
                        help="use the exact predetermined held successor on qualified hosts")
    parser.add_argument("--signer", type=Path, help="use a prebuilt fixture signer")
    parser.add_argument("--scenario", choices=("automatic", "ack", "no-progress", "expire", "force", "all"), default="all")
    parser.add_argument("--expect-red", action="store_true")
    parser.add_argument("--ontology-compat", action="store_true", help="Replay PR205 across the schema upgrade")
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("supply at least one preview host")
    outcomes = []
    if args.held_successor and (args.predecessor_native_bin or args.predecessor_worker_config
                                or args.expect_red or args.ontology_compat):
        parser.error("--held-successor selects positive fresh cases on qualified hosts")
    package = HELD_SUCCESSOR_PACKAGE if args.held_successor else WORKING_ROLE_PACKAGE
    signer = args.signer.resolve(strict=True) if args.signer else build_signer()
    with TemporaryDirectory(prefix="staged-builder-hold-") as temp:
        root = Path(temp)
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED="false", CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          WRANGLER_LOG_PATH=str(root / "logs"))
        for host, key, preview, predecessor, default in (
            (native, "executable", args.native_bin, args.predecessor_native_bin, args.default_native_bin),
            (worker, "config", args.worker_config, args.predecessor_worker_config, args.default_worker_config),
        ):
            if preview is None:
                continue
            scenarios = ("automatic", "ack", "no-progress", "expire", "force") if args.scenario == "all" else (args.scenario,)
            if args.ontology_compat:
                if predecessor is None:
                    parser.error("--ontology-compat requires the schema 64 predecessor for each host")
                check_ontology_compat(host, root, key, predecessor, preview, signer)
            results = []
            for scenario in scenarios:
                started = monotonic()
                state = root / f"{host.__name__}-{scenario}"
                original = predecessor if scenario == "automatic" and predecessor else preview
                with host(state, **{key: original, "crash_on_exit": True}) as origin:
                    send = request(origin, signer)
                    case = prepare(send, scenario in ("automatic", "expire"), package)
                    if scenario == "automatic":
                        held = automatic_expiry(send, case)
                        if args.expect_red:
                            body = command(case, "builder-hold-unconfirmed", 6, "resume-builder-1")
                            body["hold_event_id"] = held["event_id"]
                            send("POST", case["workflow"] + "/working-builder-hold/resume", body, actor=7, status=404)
                            print(f"{host.__name__}: signed resume after automatic expiry returned 404", flush=True)
                            continue
                    else:
                        held = explicit_hold(send, case, scenario, args.expect_red, state)
                        if args.expect_red:
                            print(f"{host.__name__}: signed explicit hold request returned 404", flush=True)
                            continue
                if original != preview:
                    with closing(sqlite3.connect(project_db(state))) as db:
                        assert schema_version(db) == 64
                with host(state, **{key: preview, "crash_on_exit": True}) as origin:
                    send = request(origin, signer)
                    replay, result, fresh_case = resume_and_claim(
                        send, case, held, state, next_lease_seconds=12 if scenario == "ack" else 60,
                    )
                    replays = [replay]
                    if scenario == "ack":
                        expired = explicit_hold(send, fresh_case, "expire", False, state)
                        replay, result, _ = resume_and_claim(send, fresh_case, expired, state)
                        replays.append(replay)
                if default:
                    with host(state, **{key: default}) as origin:
                        send = request(origin, signer)
                        for route, body, _ in replays:
                            send("POST", route, body, actor=7, status=404)
                            send("POST", route, body, actor=1, status=404)
                with host(state, **{key: preview}) as origin:
                    send = request(origin, signer)
                    for route, body, actor, receipt in case["hold_replays"]:
                        assert send("POST", route, body, actor=actor, raw=True) == receipt
                    for route, body, receipt in replays:
                        assert send("POST", route, body, actor=7, raw=True) == receipt
                    send("POST", PROJECT + "/grants/builder-hold-control/revoke")
                    send("POST", route, body, actor=7, status=403)
                with closing(sqlite3.connect(project_db(state))) as db:
                    check_ledger(db, case["task"], scenario)
                print(f"{host.__name__}: {scenario} resume, fresh claim and restart replay passed "
                      f"({monotonic() - started:.2f}s)", flush=True)
                results.append(result)
            outcomes.append(results)
    if len(outcomes) == 2:
        assert outcomes[0] == outcomes[1]


def check_ontology_compat(host, root, key, predecessor, preview, signer):
    for resumed_before_upgrade in (False, True):
        state = root / f"{host.__name__}-ontology-{resumed_before_upgrade}"
        with host(state, **{key: predecessor, "crash_on_exit": True}) as origin:
            send = request(origin, signer)
            context = builder_to_independent_dispatch(send, reviews=True, resume_hold=True)
            if resumed_before_upgrade:
                snapshots, replays = resume_ontology_hold(send, None, **context)
            before = send("GET", context["workflow"])
        with closing(sqlite3.connect(project_db(state))) as db:
            assert schema_version(db) == 64
        with host(state, **{key: preview}) as origin:
            send = request(origin, signer)
            status = send("GET", context["workflow"])
            assert status == before
            if not resumed_before_upgrade:
                snapshots, replays = resume_ontology_hold(send, None, **context)
            for method, route, body, actor, response in replays:
                assert send(method, route, body, actor=actor, raw=True) == response
            assert len(snapshots[-1][1]) == len(send("GET", context["workflow"])["receipts"])
        with closing(sqlite3.connect(project_db(state))) as db:
            assert schema_version(db) == latest_schema_version()
            assert db.execute("SELECT COUNT(*) FROM workflow_working_builder_hold_proofs").fetchone() == (0,)
    print(f"{host.__name__}: schema 64 PR205 fresh resume and existing receipt replay passed after upgrade", flush=True)


def explicit_hold(send, case, scenario, red, state):
    workflow = case["workflow"]
    prefix = workflow + "/working-builder-hold"
    route = prefix + "/request"
    sequence = case["started"]["sequence"] + 1
    generation = case["lease"]["generation"]
    body = {**command(case, "in-progress", sequence, f"request-hold-{generation}"), "reason": "Pause builder"}
    if red:
        send("POST", route, body, actor=7, status=404)
        return None
    hint = step(send, case, "request-builder-hold", 7)
    assert hint["route"] == route.removeprefix(PROJECT), hint
    send("POST", route, {**body, "reason": " "}, actor=7, status=400)
    send("POST", route, {**body, "expected_sequence": sequence + 1}, actor=7, status=409)
    send("POST", route, {**body, "grant_id": "builder-self-hold"}, actor=3, status=403)
    raw = send("POST", route, body, actor=7, raw=True)
    assert send("POST", route, body, actor=7, raw=True) == raw
    replays = case.setdefault("hold_replays", [])
    replays.append((route, body, 7, raw))
    pending = json.loads(raw)
    assert pending["to_state"] == BUILD + "hold-requested"
    assert pending["lease_generation"] == case["lease"]["generation"]
    assert "fenced_generation" not in pending
    send("POST", route, {**body, "reason": "Different reason"}, actor=7, status=409)
    send("POST", workflow + "/leases", {**case["claim"], "expected_sequence": sequence + 1,
         "expected_generation": generation, "idempotency_key": f"claim-before-resolution-{generation}"},
         actor=3, status=409)
    reject_stale_builder(send, case, sequence + 1, pending=True)
    with closing(sqlite3.connect(project_db(state))) as db:
        assert db.execute(
            "SELECT active_until FROM workflow_working_lease_fences WHERE event_id = ?",
            (case["lease"]["event_id"],),
        ).fetchone() == (case["lease"]["expires_at"],)
    assert step(send, case, "builder-hold-expire", 7)["unavailable"] == "lease_active"
    resolution = {**command(case, "hold-requested", sequence + 1, f"resolve-hold-{generation}"),
                  "hold_event_id": pending["event_id"]}
    ack = {**resolution, "grant_id": case["grant"], "checkpoint": artifact(2)}
    send("POST", prefix + "/expire", resolution, actor=7, status=409)
    send("POST", prefix + "/ack", {**ack, "checkpoint": {**artifact(2), "sha256": "0" * 64}}, actor=3, status=400)
    if scenario in ("ack", "no-progress"):
        hint = step(send, case, "acknowledge-builder-hold", 3)
        assert hint["hold_event_id"] == pending["event_id"] and hint["route"] == (prefix + "/ack").removeprefix(PROJECT)
        send("POST", prefix + "/ack", ack, actor=7, status=403)
        if scenario == "no-progress":
            ack.pop("checkpoint")
            ack["no_progress"] = True
        action, body, actor = "ack", ack, 3
    else:
        if scenario == "expire":
            wait_for_expiry(case["lease"])
            send("POST", prefix + "/ack", ack, actor=3, status=409)
            send("POST", prefix + "/force", resolution, actor=7, status=409)
        action, body, actor = scenario, resolution, 7
    route = prefix + "/" + action
    raw = send("POST", route, body, actor=actor, raw=True)
    assert send("POST", route, body, actor=actor, raw=True) == raw
    replays.append((route, body, actor, raw))
    held = json.loads(raw)
    assert held["to_state"] == BUILD + ("on-hold" if action == "ack" else "builder-hold-unconfirmed")
    assert held["hold_event_id"] == pending["event_id"]
    assert held["fenced_generation"] == case["lease"]["generation"]
    assert held["no_progress"] == (scenario == "no-progress")
    assert held["checkpoint_event_id"] == (
        held["event_id"] if scenario == "ack" else case.get("checkpoint_event_id")
    )
    return held


def check_ledger(db, task, scenario):
    assert schema_version(db) == latest_schema_version()
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    proofs = db.execute(
        "SELECT proof.action FROM workflow_working_builder_hold_proofs proof "
        "JOIN workflow_working_role_events event USING (task_id, event_id) "
        "WHERE proof.task_id = ? ORDER BY event.sequence", (task,),
    ).fetchall()
    expected = ["resume"] if scenario == "automatic" else [
        "request", "ack" if scenario == "no-progress" else scenario, "resume"
    ]
    if scenario == "ack":
        expected += ["request", "expire", "resume"]
    assert proofs == [(action,) for action in expected], proofs
    assert db.execute("SELECT count(*) FROM workflow_working_builder_hold_proofs WHERE task_id = ?",
                      (task,)).fetchone() == (len(expected),)
    assert db.execute(
        "SELECT count(*) FROM workflow_working_role_events event LEFT JOIN workflow_handoff_notifications notice "
        "ON notice.event_id = event.event_id WHERE event.task_id = ? GROUP BY event.event_id HAVING count(notice.event_id) <> 1",
        (task,),
    ).fetchall() == []
    assert db.execute(
        "SELECT generation FROM workflow_working_role_leases WHERE task_id = ? ORDER BY generation", (task,),
    ).fetchall() == ([(1,), (2,), (3,)] if scenario == "ack" else [(1,), (2,)])


if __name__ == "__main__":
    main()
