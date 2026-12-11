"""Exercise signed explicit integration holds with disposable local hosts.

Set PYTHONPATH to crates/native/scripts. Supply prebuilt qualification hosts
and the fixture signer. Use --expect-red on the schema 78 predecessor. The
successor matrix is opt-in and uses local pull request evidence fixtures.
"""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory
from time import sleep, time, time_ns
import tomllib
from traceback import print_exc
from unittest.mock import patch

from rdf_revision_index import project_db, schema_version
from run import native, worker
from test_workflow_integration_hold_schema import (
    applied_catalog, check_sealed_capabilities, check_signed_intake_scope, compare_applied_catalog, migrate_before_hold,
)
from workflow_hold_preview import DELEGATOR
from workflow_rework_profile import signed
from workflow_staged_changed_head import integrate_replacement, replace_artifact
from workflow_staged_changed_head import observation as changed_head
from workflow_staged_closeout import projection, reject_notification
from workflow_staged_integration import (
    INTEGRATOR, TARGET, approve_and_claim, check_schema, designate, prepare, request, step, without_reply,
)
from workflow_staged_integrator_recovery import (
    BUILD, CLOSER, CONTROLLER, HELD, PROJECT, hold_designation, prepare_hold, snapshot,
)
from workflow_staged_working_roles import DIGEST, WORKING_ROLE_PACKAGE, WorkingRolePackage
from workflow_technical_hold_resume import worker_config

ACTIVE = BUILD + "integrating"
PENDING = BUILD + "integrating-hold-requested"
READY = BUILD + "ready-to-push"
REWORK = BUILD + "rework-enrollment"
CONTROLLER_GRANT = "explicit-integration-hold-controller"
CONTROLLER_ACTOR = 11
SUCCESSOR_GRANT = "post-hold-integrator"
DISQUALIFICATION_GRANT = "independent-disqualification-maintainer"
WORKFLOW_SCOPE = ("workflow_digest", "expected_revision", "expected_sequence", "lease_event_id",
                  "lease_generation", "authorization_event_id", "approval_digest")


def isolated_config(config, directory):
    directory.mkdir()
    main = Path(tomllib.loads(config.read_text())["main"])
    if main.is_absolute() or len(main.parts) < 2 or ".." in main.parts:
        raise ValueError("Workerd shim must be in a relative build directory")
    (directory / main.parts[0]).symlink_to(config.parent / main.parts[0], target_is_directory=True)
    result = directory / "wrangler.toml"
    result.write_bytes(config.read_bytes())
    return result


def durable_digest(state, task):
    path = project_db(state).resolve().as_uri()
    with closing(sqlite3.connect(path + "?mode=ro", uri=True)) as db:
        tables = db.execute("""
            SELECT name FROM sqlite_schema
            WHERE type = 'table' AND (name GLOB 'workflow_*' OR name = 'task_workflow_pins')
              AND EXISTS (SELECT 1 FROM pragma_table_info(sqlite_schema.name) WHERE name = 'task_id')
            ORDER BY name
        """).fetchall()
        rows = []
        for (name,) in tables:
            quoted = '"' + name.replace('"', '""') + '"'
            entries = sorted(map(repr, db.execute(f"SELECT * FROM {quoted} WHERE task_id = ?", (task,))))
            if entries:
                rows.append((name, entries))
    return sha256(repr(rows).encode()).hexdigest()


def active_integration(send, state, *, lease_seconds=60, package=None, intake_setup=None):
    case = prepare(send, package=package, intake_setup=intake_setup)
    task, workflow, *_ = case
    hold_designation(send, task, CONTROLLER_GRANT, CONTROLLER)
    if package:
        designate(send, task, "integrator", DELEGATOR, SUCCESSOR_GRANT)
        designate(send, task, "maintainer", CLOSER, DISQUALIFICATION_GRANT)
    integration = approve_and_claim(send, case, state, lease_seconds=lease_seconds)
    claim = json.loads(integration["claim"][-1])
    assert claim["state"] == ACTIVE and claim["expires_at"] > time_ns() // 1000
    body = {field: integration["merge"][field] for field in WORKFLOW_SCOPE}
    body.update({field: integration["approval"][1][field] for field in ("artifact_event_id", "technical_event_id")})
    body.update(expected_state=ACTIVE, grant_id=CONTROLLER_GRANT, reason="Pause integration",
                idempotency_key="request-explicit-integration-hold")
    return task, workflow, integration, body


def predecessor_request(host, options, state, signer, *, expect_red, schema, check_applied):
    failure = None
    with host(state, **options) as origin:
        send = request(origin, signer)
        task, workflow, integration, body = active_integration(send, state)
        check_schema(state, schema)
        assert body["workflow_digest"] == DIGEST
        if check_applied:
            source = project_db(state).resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(source, uri=True)) as persisted, closing(sqlite3.connect(":memory:")) as db:
                persisted.backup(db)
                db.execute("PRAGMA foreign_keys = ON")
                with closing(sqlite3.connect(":memory:")) as baseline:
                    migrate_before_hold(baseline)
                    compare_applied_catalog(applied_catalog(baseline), applied_catalog(db))
                check_sealed_capabilities(db)
                check_signed_intake_scope(db, task, body["authorization_event_id"], body["lease_event_id"])
            print(f"{host.__name__}: applied catalog preserves guard order, capability seal and exact signed intake",
                  flush=True)
        before = send("GET", workflow, actor=CONTROLLER_ACTOR, raw=True)
        view = json.loads(before)
        assert view["workflow"]["state"] == ACTIVE
        hint, = [row for row in view["steps"] if row["transition"] == BUILD + "integrating-hold-request-transition"]
        assert hint["unavailable"] == "missing_adapter" and "route" not in hint, hint
        durable = snapshot(state, task)
        before_digest = durable_digest(state, task)
        route = workflow + "/working-integration-hold/request"
        if expect_red:
            try:
                send("POST", route, body, actor=CONTROLLER_ACTOR)
            except AssertionError as error:
                method, failed_route, expected, actual, reply = error.args[0]
                assert (method, failed_route, expected, actual) == ("POST", route, 200, 404)
                failure = error
            else:
                raise AssertionError(f"schema {schema} unexpectedly accepted the signed integration hold")
        else:
            reply = send("POST", route, body, actor=CONTROLLER_ACTOR, status=404)
        assert reply == {"error": "route not found"}, reply
        assert send("GET", workflow, actor=CONTROLLER_ACTOR, raw=True) == before
        assert snapshot(state, task) == durable
        assert durable_digest(state, task) == before_digest, "refusal changed scoped workflow rows"
        print(json.dumps({
            "host": host.__name__, "schema": schema, "route": route, "actor": CONTROLLER_ACTOR,
            "request": body, "expected_status": 200 if expect_red else 404, "actual_status": 404,
            "response": reply, "state": ACTIVE, "workflow_rows_sha256": before_digest,
            "role_events": len(durable[1]), "leases": len(durable[2]), "notifications": len(durable[3]),
        }), flush=True)
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert send("GET", workflow, actor=CONTROLLER_ACTOR, raw=True) == before
        for endpoint, payload, actor, raw in (integration["approval"], integration["claim"]):
            assert send("POST", endpoint, payload, actor=actor, raw=True) == raw
        assert snapshot(state, task) == durable
        assert durable_digest(state, task) == before_digest, "restart or replay changed scoped workflow rows"
    print(f"{host.__name__}: state and existing approval and claim bytes identical after restart", flush=True)
    if failure:
        raise failure


def provider_request(integration, scope, *, kind, grant=None):
    if kind == "merged":
        observed = {"kind": "merged", "draft": False, "proof": integration["merge"]["proof"]}
    else:
        pull = changed_head(integration)["pull_request"]
        if kind == "open":
            pull["head"] = json.loads(integration["approval"][-1])["pull_request"]["head"]
        observed = {"kind": "open", "pull_request": pull}
    return {
        "scope": scope, "grant_id": grant or integration["maintainer"],
        "idempotency_key": "observe-integration-hold", "observed_at": time_ns() // 1000,
        "observation": observed,
    }


def legacy_receipts(host, options, state, signer, *, kind, schema, predecessor, check_applied,
                    package=None, intake_setup=None):
    with host(state, **(predecessor or options)) as origin:
        send = request(origin, signer)
        task, workflow, integration, expiry, hold = prepare_hold(send, state, repeated=False, package=package, intake_setup=intake_setup)
        with closing(sqlite3.connect(project_db(state))) as db:
            recorded_schema = schema_version(db)
        scope = {field: integration["merge"][field] for field in WORKFLOW_SCOPE}
        scope.update(hold_event_id=hold["event_id"], expected_sequence=hold["sequence"] + 1)
        claim_route, old_claim, *_ = integration["claim"]
        claim = {**old_claim, "grant_id": "recovery-integrator", "idempotency_key": "claim-while-held",
                 "expected_sequence": scope["expected_sequence"], "expected_generation": hold["generation"]}
        observe_route = workflow + "/working-integrator-observation"
        resume_route = workflow + "/working-integrator-resume"
        resume = {"scope": scope, "hold_grant_id": "recovery-controller",
                  "idempotency_key": "resume-automatic-integration-hold", "observation_event_id": "0" * 64}
        before = snapshot(state, task)
        before_digest = durable_digest(state, task)
        assert before[0] == [(HELD,)]
        send("POST", claim_route, claim, actor=9, status=409)
        send("POST", resume_route, resume, actor=CONTROLLER_ACTOR, status=409)
        send("POST", observe_route, provider_request(integration, scope, kind="changed"), actor=7, status=409)
        invalidation = {**changed_head(integration), "expected_sequence": scope["expected_sequence"],
                        "workflow_digest": scope["workflow_digest"]}
        send("POST", workflow + "/attempts/1/integration-invalidations", invalidation, actor=7, status=409)
        assert snapshot(state, task) == before and durable_digest(state, task) == before_digest
        observed = provider_request(integration, scope, kind=kind)
        observation_raw = send("POST", observe_route, observed, actor=7, raw=True)
        resume["observation_event_id"] = json.loads(observation_raw)["event_id"]
        hint = step(send, workflow, "integrating-hold-resume-unconfirmed", CONTROLLER_ACTOR)
        assert hint["route"] == resume_route.removeprefix(PROJECT)
        assert hint["observation_event_id"] == resume["observation_event_id"]
        resume_raw = send("POST", resume_route, resume, actor=CONTROLLER_ACTOR, raw=True)
        assert json.loads(resume_raw)["to_state"] == BUILD + "ready-to-push"
        replays = (
            (expiry[0], expiry[1], 1, expiry[2]),
            (observe_route, observed, 7, observation_raw),
            (resume_route, resume, CONTROLLER_ACTOR, resume_raw),
        )
        after = snapshot(state, task)
        after_digest = durable_digest(state, task)
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert send("GET", workflow)["workflow"]["state"] == BUILD + "ready-to-push"
        check_schema(state, schema)
        if check_applied:
            source = project_db(state).resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(source, uri=True)) as db:
                pinned = db.execute(
                    "SELECT proof FROM workflow_working_pinned_integration_merges "
                    "WHERE task_id = ? AND authorization_event_id = ?",
                    (task, scope["authorization_event_id"]),
                ).fetchall()
            expected = [json.loads(observation_raw)["observation"]["proof"]] if kind == "merged" else []
            assert [json.loads(proof) for (proof,) in pinned] == expected
        assert snapshot(state, task) == after and durable_digest(state, task) == after_digest
        for route, body, actor, raw in replays:
            assert send("POST", route, body, actor=actor, raw=True) == raw
        assert snapshot(state, task) == after and durable_digest(state, task) == after_digest
    profile = "successor" if package else "legacy"
    print(f"{host.__name__}: {profile} automatic {kind} recovery {recorded_schema}->{schema} used the legacy resume route "
          "and rejected four stale or non-ready writes (409)", flush=True)
    for route, _, _, raw in replays:
        print(json.dumps({"host": host.__name__, "legacy_case": kind, "profile": profile, "route": route,
                          "recorded_schema": recorded_schema, "replayed_schema": schema,
                          "after_restart": "byte-identical", "receipt": raw.decode(),
                          "workflow_rows_sha256": after_digest}), flush=True)


def close_recovered_integration(send, state, task, workflow, digest, merged, result):
    closer = designate(send, task, "integrator", CLOSER, "held-successor-closer")
    route = workflow + "/attempts/1/closeout"
    closeout = {
        "workflow_digest": digest, "expected_revision": merged["work_revision"],
        "expected_sequence": merged["sequence"] + 1, "grant_id": closer,
        "idempotency_key": "closeout-after-explicit-hold", "integration_event_id": merged["event_id"],
        "approval_digest": merged["approval_digest"], "integration_target": TARGET,
        "merge_commit": merged["proof"]["merge_commit"], "reviewed_head": merged["proof"]["head"],
        "lease_event_id": result["lease_event_id"], "lease_generation": result["lease_generation"],
    }
    hint = step(send, workflow, "closeout", 12)
    assert hint["route"] == route.removeprefix(PROJECT)
    for field in ("integration_event_id", "approval_digest", "integration_target", "merge_commit",
                  "reviewed_head", "lease_event_id", "lease_generation", "expected_sequence"):
        assert hint[field] == closeout[field], (field, hint)
    before = durable_digest(state, task)
    send("POST", route, closeout, actor=9, status=403)
    send("POST", route, {**closeout, "reviewed_head": "0" * 40}, actor=12, status=409)
    assert durable_digest(state, task) == before
    with reject_notification(state):
        send("POST", route, closeout, actor=12, status=500)
        assert durable_digest(state, task) == before
        assert projection(state, task) == (1, None, 0, 0, 0)
    raw = send("POST", route, closeout, actor=12, raw=True)
    receipt = json.loads(raw)
    assert receipt["state"] == BUILD + "done" and receipt["integration_event_id"] == merged["event_id"]
    assert projection(state, task) == (0, receipt["recorded_at"] // 1_000_000, 1, 1, 1)
    return route, closeout, raw, durable_digest(state, task)


def explicit_case(host, options, state, signer, package, *, outcome, kind, schema=None, through_rework=False,
                  intake_setup=None):
    with host(state, **options) as origin:
        send = request(origin, signer)
        task, workflow, integration, body = active_integration(
            send, state, lease_seconds=12 if outcome == "expire" else 60, package=package, intake_setup=intake_setup,
        )
        assert body["workflow_digest"] == package.digest
        if schema is not None:
            check_schema(state, schema)
        base = workflow + "/working-integration-hold"
        replays = []

        def record(action, payload, actor, *, lose_reply=False):
            route = base + "/" + action
            signed_event = None
            if lose_reply:
                signed_event = without_reply(origin, signer, route, payload, actor=actor, confirm_delivery=True)
            raw = send("POST", route, payload, actor=actor, raw=True)
            replays.append((route, payload, actor, raw))
            event = json.loads(raw)["event_id"]
            if signed_event:
                assert event == signed_event
            return event

        def transition(action, payload, actor, destination, *, lose_reply=False):
            prior = snapshot(state, task)
            event = record(action, payload, actor, lose_reply=lose_reply)
            pins, roles, _, notifications, *_ = snapshot(state, task)
            assert pins == [(destination,)]
            assert send("GET", workflow)["workflow"]["state"] == destination
            sequence, edge, recorded = roles[-1]
            assert roles[:-1] == prior[1]
            assert (sequence, recorded) == (payload["expected_sequence"], event)
            assert notifications.count((edge, event)) == 1
            return event

        proof = integration["merge"]["proof"]
        proof["reported_merged_at"] = integration["approval_at"] // 1_000_000 + 1
        sleep(max(0, proof["reported_merged_at"] - time() + 0.02))
        hold_event = transition("request", body, CONTROLLER_ACTOR, PENDING)
        send("POST", base + "/request", {**body, "reason": "Different hold body"},
             actor=CONTROLLER_ACTOR, status=409)
        pending = {**body, "expected_state": PENDING, "expected_sequence": body["expected_sequence"] + 1,
                   "hold_event_id": hold_event, "idempotency_key": "resolve-explicit-integration-hold"}
        del pending["reason"]
        notes = "Integration paused after checking the approved pull request."
        checkpoint = {"notes": notes, "sha256": sha256(notes.encode()).hexdigest()}
        ack = {**pending, "grant_id": integration["integrator"], "checkpoint": checkpoint}
        force = {**pending, "reason": "Retire the stopped integration lease"}
        merge_while_pending = {**integration["merge"], "expected_sequence": pending["expected_sequence"]}
        send("POST", integration["merge_route"], merge_while_pending, actor=8, status=409)
        send("POST", base + "/expire", pending, actor=CONTROLLER_ACTOR, status=409)
        if outcome == "ack":
            tampered = {**ack, "checkpoint": {**checkpoint, "sha256": "0" * 64}}
            send("POST", base + "/ack", tampered, actor=8, status=400)
            resolved = BUILD + "integrating-hold-confirmed"
            resolution = transition("ack", ack, 8, resolved)
        else:
            if outcome == "expire":
                sleep(max(0, integration["expires_at"] / 1_000_000 - time() + 0.02))
                send("POST", base + "/ack", ack, actor=8, status=409)
                send("POST", base + "/force", force, actor=CONTROLLER_ACTOR, status=409)
            resolved = HELD
            resolution = transition(outcome, force if outcome == "force" else pending, CONTROLLER_ACTOR, resolved)
        if outcome == "ack":
            send("POST", base + "/force", {**force, "idempotency_key": "competing-force"},
                 actor=CONTROLLER_ACTOR, status=409)
        else:
            send("POST", base + "/ack", {**ack, "idempotency_key": "competing-ack"}, actor=8, status=409)

        scope = {key: body[key] for key in WORKFLOW_SCOPE}
        scope.update(expected_sequence=pending["expected_sequence"] + 1, hold_event_id=hold_event)
        claim_route, old_claim, *_ = integration["claim"]
        claim = {**old_claim, "grant_id": SUCCESSOR_GRANT, "idempotency_key": "claim-after-explicit-hold",
                 "expected_sequence": scope["expected_sequence"], "expected_generation": body["lease_generation"]}
        send("POST", claim_route, claim, actor=9, status=409)
        if kind == "changed":
            send("POST", PROJECT + f"/grants/{integration['maintainer']}/revoke")
        observer = 12 if kind == "changed" else 7
        observed = provider_request(integration, scope, kind=kind,
                                    grant=DISQUALIFICATION_GRANT if kind == "changed" else None)
        observed["resolution_event_id"] = resolution
        offer = send("GET", base + "/observation/" + observed["grant_id"], actor=observer)
        assert offer["scope"] == scope and offer["resolution_event_id"] == resolution
        assert offer["route"] == (base + "/observation").removeprefix(PROJECT)
        before = snapshot(state, task)
        before_digest = durable_digest(state, task)
        for invalid in (
            {"resolution_event_id": "0" * 64},
            {"scope": {**scope, "lease_event_id": "0" * 64}},
            {"observed_at": 1},
            {"observed_at": time_ns() // 1000 + 60_000_000},
        ):
            send("POST", base + "/observation", {**observed, **invalid}, actor=observer, status=409)
        assert durable_digest(state, task) == before_digest
        observation_event = record("observation", observed, observer)
        assert snapshot(state, task) == before
        held_digest = durable_digest(state, task)
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert snapshot(state, task) == before and durable_digest(state, task) == held_digest
        # Revoking the original authorization can affect replay of the
        # earlier hold commands. The disqualification actor remains live.
        held_replays = replays[-1:] if kind == "changed" else replays
        for route, payload, actor, raw in held_replays:
            assert send("POST", route, payload, actor=actor, raw=True) == raw
        assert snapshot(state, task) == before and durable_digest(state, task) == held_digest
        resolve = {**pending, "expected_state": resolved, "expected_sequence": scope["expected_sequence"],
                   "resolution_event_id": resolution, "observation_event_id": observation_event}
        resume = {**resolve, "idempotency_key": "resume-explicit-integration-hold"}
        if kind == "changed":
            send("POST", base + "/resume", resume, actor=CONTROLLER_ACTOR, status=403)
            assert snapshot(state, task) == before
            invalidation = {**resolve, "grant_id": DISQUALIFICATION_GRANT, "idempotency_key": "invalidate-held-head"}
            invalidation_event = transition("invalidate", invalidation, observer, REWORK, lose_reply=True)
            signed(origin, signer, "POST", claim_route, {**claim, "expected_sequence": scope["expected_sequence"] + 1},
                   actor=9, expect=(403, 409))
        else:
            send("POST", base + "/resume", {**resume, "observation_event_id": "0" * 64},
                 actor=CONTROLLER_ACTOR, status=409)
            transition("resume", resume, CONTROLLER_ACTOR, READY, lose_reply=True)
        final = snapshot(state, task)
        durable = durable_digest(state, task)
    with host(state, **options) as origin:
        send = request(origin, signer)
        assert snapshot(state, task) == final and durable_digest(state, task) == durable
        route, payload, actor, raw = replays[-1]
        assert send("POST", route, payload, actor=actor, raw=True) == raw
        assert snapshot(state, task) == final and durable_digest(state, task) == durable
        if kind == "changed" and through_rework:
            cause = {
                "event_id": invalidation_event, "artifact_event_id": body["artifact_event_id"],
                "work_revision": body["expected_revision"], "rework_round": 1,
            }
            events, patch = replace_artifact(
                send, task, workflow, cause, digest=package.digest, excluded_assignees=(CLOSER, INTEGRATOR),
            )
            old_route, old_body, _, old_raw = integration["approval"]
            carried = {**integration, "approval": (
                old_route, {**old_body, "grant_id": DISQUALIFICATION_GRANT}, 12, old_raw,
            )}
            fresh, next_lease = integrate_replacement(
                send, origin, signer, workflow, carried, events, patch, digest=package.digest,
            )
            assert fresh["event_id"] != body["authorization_event_id"]
            assert next_lease["generation"] > body["lease_generation"]
            print(f"{host.__name__}: successor {outcome}/{kind} rebuilt, obtained new authority, and closed out",
                  flush=True)
        if kind != "changed":
            claim["expected_sequence"] += 1
            lease = send("POST", claim_route, claim, actor=9)
            assert lease["generation"] == scope["lease_generation"] + 1
            result = {**integration["merge"], "expected_sequence": lease["sequence"] + 1,
                      "grant_id": SUCCESSOR_GRANT, "lease_event_id": lease["event_id"],
                      "lease_generation": lease["generation"]}
            if kind == "open":
                result["proof"] = {**proof, "reported_merged_at": int(time())}
            else:
                tampered = {**result, "proof": {**proof, "merge_commit": "7" * 40}}
                send("POST", integration["merge_route"], tampered, actor=9, status=409)
                invalidation = changed_head({**integration, "claim": [json.dumps(lease)]})
                invalidation["workflow_digest"] = package.digest
                send("POST", workflow + "/attempts/1/integration-invalidations", invalidation, actor=7, status=409)
            recorded = send("POST", integration["merge_route"], result, actor=9)
            assert recorded["proof"] == result["proof"]
            assert recorded["state"] == BUILD + "closeout-ready"
            closeout_replay = close_recovered_integration(
                send, state, task, workflow, package.digest, recorded, result,
            )
    if kind != "changed":
        route, body, raw, durable = closeout_replay
        with host(state, **options) as origin:
            send = request(origin, signer)
            assert send("GET", workflow)["workflow"]["state"] == BUILD + "done"
            assert durable_digest(state, task) == durable
            assert send("POST", route, body, actor=12, raw=True) == raw
            assert durable_digest(state, task) == durable
        print(f"{host.__name__}: successor {outcome}/{kind} closeout and notification rollback passed", flush=True)
    print(f"{host.__name__}: successor {outcome}/{kind} with {len(held_replays) + 1} exact restart replays", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path, required=True)
    parser.add_argument("--worker-config", type=worker_config, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--schema", type=int, default=78, help="expected schema of the selected cold hosts")
    parser.add_argument("--check-applied-hold-schema", action="store_true",
                        help="probe capability and intake guards against copies of the selected hosts")
    parser.add_argument("--predecessor-native-bin", type=Path, help="legacy receipt source for an actual upgrade")
    parser.add_argument("--predecessor-worker-config", type=worker_config)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--expect-red", action="store_true", help="expect HTTP 200 on the schema 78 predecessor")
    mode.add_argument("--successor-package", type=Path,
                      help="run the opt-in matrix on an admitted ungated predetermined successor")
    parser.add_argument("--successor-digest", help="canonical workflow digest of the supplied successor")
    parser.add_argument("--through-rework", action="store_true",
                        help="continue the changed-head successor cases through a fresh round and closeout")
    parser.add_argument("--with-automatic", action="store_true",
                        help="also run automatic expiry and recovery on the same exact successor")
    args = parser.parse_args()
    if bool(args.predecessor_native_bin) != bool(args.predecessor_worker_config):
        parser.error("supply both legacy receipt source hosts")
    if args.predecessor_native_bin and (args.successor_package or args.expect_red):
        parser.error("legacy receipt upgrade checks use cold mode")
    if args.check_applied_hold_schema and (args.successor_package or args.expect_red):
        parser.error("applied hold schema probes use cold mode")
    if bool(args.successor_package) != bool(args.successor_digest):
        parser.error("supply both the successor package and its canonical digest")
    if (args.through_rework or args.with_automatic) and not args.successor_package:
        parser.error("additional successor cases require an exact successor package")
    package = None
    if args.successor_package:
        source = args.successor_package.resolve(strict=True)
        versions = re.findall(r'\bw:version\s+"([^"]+)"', source.read_text())
        if len(versions) != 1 or not re.fullmatch("[0-9a-f]{64}", args.successor_digest):
            parser.error("supply a single versioned successor package and a lowercase 64-digit digest")
        if args.successor_digest == DIGEST or source.read_bytes() == WORKING_ROLE_PACKAGE.source.read_bytes():
            parser.error("the immutable working predecessor is only for the cold and RED cases")
        package = WorkingRolePackage(args.successor_digest, source, versions[0],
                                     WORKING_ROLE_PACKAGE.technical_transition)
    signer = args.signer.resolve(strict=True)
    executable = args.native_bin.resolve(strict=True)
    failed = []
    for host in (native, worker):
        with TemporaryDirectory(prefix="integrating-holds-") as temporary:
            root = Path(temporary)
            environment = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
            environment.update(XDG_CONFIG_HOME=temporary, XDG_STATE_HOME=temporary,
                               CLOUDFLARE_CF_FETCH_ENABLED="false", npm_config_offline="true",
                               CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                               WRANGLER_LOG_PATH=str(root / "wrangler.log"))
            options = ({"executable": executable} if host is native
                       else {"config": isolated_config(args.worker_config, root / "config")})
            predecessor = None
            if args.predecessor_native_bin:
                predecessor = ({"executable": args.predecessor_native_bin.resolve(strict=True)} if host is native
                               else {"config": isolated_config(args.predecessor_worker_config, root / "prior-config")})
            with patch.dict(os.environ, environment, clear=True):
                try:
                    if package:
                        for outcome, kind in (("ack", "open"), ("force", "open"), ("ack", "merged"),
                                              ("expire", "merged"), ("ack", "changed"), ("force", "changed")):
                            explicit_case(host, options, root / f"{outcome}-{kind}", signer, package,
                                          outcome=outcome, kind=kind, schema=args.schema, through_rework=args.through_rework)
                        if args.with_automatic:
                            for kind in ("open", "merged"):
                                legacy_receipts(host, options, root / f"automatic-{kind}", signer, kind=kind,
                                                schema=args.schema, predecessor=None, check_applied=False, package=package)
                    else:
                        predecessor_request(host, options, root / "project", signer,
                                            expect_red=args.expect_red, schema=args.schema,
                                            check_applied=args.check_applied_hold_schema)
                        if not args.expect_red:
                            for kind in ("open", "merged"):
                                legacy_receipts(host, options, root / kind, signer, kind=kind,
                                                schema=args.schema, predecessor=predecessor,
                                                check_applied=args.check_applied_hold_schema)
                except AssertionError as error:
                    print(f"{host.__name__}: FAIL {error!r}", flush=True)
                    print_exc()
                    failed.append(host.__name__)
    if failed:
        raise SystemExit("Failed: " + ", ".join(failed))


if __name__ == "__main__":
    main()
