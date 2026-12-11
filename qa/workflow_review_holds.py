"""Exercise signed staged review holds against disposable SQLite and workerd."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import sleep, time_ns
from unittest.mock import patch

from rdf_revision_index import project_db
from run import native, worker
from workflow_lifecycle_first_event import BUILD, PROJECT, request
from workflow_hold_preview import CONTROLLER
from workflow_rework_profile import ONTOLOGY, TECHNICAL
from workflow_staged_working_roles import DIGEST, builder_to_independent_dispatch
from workflow_technical_hold_resume import (
    durable, exercise as recover_automatic_review, grant_controller, prepare_after_ontology_resume, worker_config,
)


def active_review(send, stage, outcome):
    return builder_to_independent_dispatch(
        send, reviews=True, pause_ontology=stage == "ontology", pause_technical=stage == "technical",
        ontology_lease_seconds=12 if outcome == "expire" else 60,
        technical_lease_seconds=12 if outcome == "expire" else 60,
    )


def exercise(send, state, stage, outcome, expect_missing, *, prior_review=None, previous_checkpoint=None):
    endpoint, review = prior_review or active_review(send, stage, outcome)
    repeat = outcome == "repeat"
    if repeat:
        outcome = "ack"
    workflow = endpoint.removesuffix("/attempts/1/reviews")
    task = workflow.split("/")[-2]
    route = workflow + "/working-review-hold/" + stage
    if previous_checkpoint is None:
        grant_controller(send, task, "explicit-hold-controller", CONTROLLER)
        grant_controller(send, task, "interested-hold-controller", ONTOLOGY if stage == "ontology" else TECHNICAL)
    generation = review["lease_generation"]
    body = {key: review[key] for key in ("expected_state", "expected_revision", "expected_sequence",
                                         "lease_generation", "lease_event_id")}
    body.update(workflow_digest=DIGEST, artifact_event_id=review["review"]["artifact_event_id"],
                grant_id="explicit-hold-controller", reason="Pause review", idempotency_key=f"explicit-review-request-{generation}")
    if stage == "technical":
        body["ontology_event_id"] = review["review"]["ontology_event_id"]
    before = send("GET", workflow, actor=7)
    rows = durable(state, task)
    edge = BUILD + stage + "-in-review-hold-request-transition"
    hint, = [row for row in before["steps"] if row["transition"] == edge]
    if expect_missing:
        assert hint["unavailable"] == "missing_adapter" and "route" not in hint, hint
        reply = send("POST", route + "/request", body, actor=7, status=404)
        assert send("GET", workflow, actor=7) == before and durable(state, task) == rows
        return f"signed request refused ({reply['error']}), unchanged rows", ()

    def post(action, payload, actor, status=200):
        return send("POST", route + "/" + action, payload, actor=actor, status=status, raw=status == 200)

    def fence():
        with closing(sqlite3.connect(project_db(state))) as db:
            return db.execute(
                "SELECT active_until, effective_expires_at, retired_at FROM workflow_working_lease_fences "
                "WHERE event_id = ?", (body["lease_event_id"],),
            ).fetchone()

    reviewer = 4 if stage == "ontology" else 5
    stage_prefix = BUILD + stage + "-in-review"
    pending = stage_prefix + "-hold-requested"
    ordinal = body["expected_sequence"]
    if hint.get("route"):
        for changed in ({"lease_generation": generation + 1}, {"expected_revision": 2}, {"artifact_event_id": "0" * 64}):
            post("request", {**body, **changed}, 7, 409)
        post("request", {**body, "grant_id": "interested-hold-controller"}, reviewer, 403)
        assert durable(state, task) == rows
    opened_raw = post("request", body, 7)
    opened = json.loads(opened_raw)
    assert hint["route"] == (route + "/request").removeprefix(PROJECT) and hint["unavailable"] is None
    assert (opened["to_state"], opened["sequence"]) == (pending, ordinal)
    active_until, deadline, retired = fence()
    assert active_until == deadline and retired is None
    assert post("request", body, 7) == opened_raw
    post("request", {**body, "reason": "A different request"}, 7, 409)
    send("POST", endpoint, {**review, "expected_sequence": ordinal + 1}, actor=reviewer, status=409)

    resolve = {key: body[key] for key in (
        "workflow_digest", "expected_revision", "lease_generation", "lease_event_id", "artifact_event_id",
    )}
    if stage == "technical":
        resolve["ontology_event_id"] = body["ontology_event_id"]
    resolve.update(expected_state=pending, expected_sequence=ordinal + 1, hold_event_id=opened["event_id"],
                   idempotency_key=f"resolve-review-hold-{generation}", grant_id=body["grant_id"])
    notes = "Inspection paused before submitting the review."
    checkpoint = {"notes": notes, "sha256": sha256(notes.encode()).hexdigest()}
    ack = {**resolve, "grant_id": review["review_grant_id"], "checkpoint": checkpoint}
    force = {**resolve, "reason": "Force the stopped reviewer"}
    post("expire", resolve, 7, 409)
    if outcome == "ack":
        post("ack", {**ack, "checkpoint": {**checkpoint, "sha256": "0" * 64}}, reviewer, 400)
        post("ack", ack, 7, 403)
        resolution, actor = ack, reviewer
    elif outcome == "expire":
        sleep(max(0, (deadline - time_ns() // 1_000) / 1_000_000) + 0.02)
        post("ack", ack, reviewer, 409)
        post("force", force, 7, 409)
        resolution, actor = resolve, 7
    else:
        resolution, actor = force, 7
    settled_raw = post(outcome, resolution, actor)
    settled = json.loads(settled_raw)
    destination = stage_prefix + ("-hold-confirmed" if outcome == "ack" else "-hold-unconfirmed")
    assert (settled["to_state"], settled["sequence"], settled["hold_event_id"]) == (
        destination, ordinal + 1, opened["event_id"],
    )
    assert settled.get("checkpoint") == (checkpoint if outcome == "ack" else None)
    checkpoint_event = settled["event_id"] if outcome == "ack" else previous_checkpoint
    assert settled.get("checkpoint_event_id") == checkpoint_event, settled
    active_until, _, retired = fence()
    assert active_until <= settled["recorded_at"]
    if outcome != "expire":
        assert retired == settled["recorded_at"]
    assert post(outcome, resolution, actor) == settled_raw
    if outcome == "ack":
        post("force", {**force, "idempotency_key": "after-ack-force"}, 7, 409)
    else:
        post("ack", {**ack, "idempotency_key": "after-unconfirmed-ack"}, reviewer, 409)

    resume = {**resolve, "expected_state": destination, "expected_sequence": ordinal + 2,
              "resolution_event_id": settled["event_id"], "idempotency_key": f"resume-explicit-hold-{generation}"}
    settled_view = send("GET", workflow, actor=7)
    resume_step, = [row for row in settled_view["steps"]
                    if row["event"] == BUILD + "resume-role-hold"]
    assert resume_step["route"] == (route + "/resume").removeprefix(PROJECT)
    assert resume_step["unavailable"] is None and resume_step["resolution_event_id"] == settled["event_id"]
    post("resume", {**resume, "resolution_event_id": "0" * 64}, 7, 409)
    resumed_raw = post("resume", resume, 7)
    ready = BUILD + ("ontology-ready" if stage == "ontology" else "technical-review-ready")
    assert json.loads(resumed_raw)["to_state"] == ready
    assert json.loads(resumed_raw).get("checkpoint_event_id") == checkpoint_event
    claim_route = workflow + "/review-leases"
    claim = {
        "workflow_digest": DIGEST, "expected_revision": body["expected_revision"], "expected_state": ready,
        "expected_sequence": ordinal + 3, "attempt": 1, "role": review["role"],
        "review_grant_id": review["review_grant_id"], "artifact_event_id": body["artifact_event_id"],
        "enrollment_event_id": review["enrollment_event_id"], "expected_generation": body["lease_generation"],
        "lease_seconds": 60, "idempotency_key": resume["idempotency_key"],
    }
    if stage == "technical":
        claim["ontology_event_id"] = body["ontology_event_id"]
    send("POST", claim_route, claim, actor=reviewer, status=409)
    claim["idempotency_key"] = f"claim-after-explicit-review-hold-{generation}"
    lease_raw = send("POST", claim_route, claim, actor=reviewer, raw=True)
    lease = json.loads(lease_raw)
    assert lease["generation"] == body["lease_generation"] + 1
    decision = {**review, "expected_sequence": ordinal + 4}
    send("POST", endpoint, decision, actor=reviewer, status=409)
    decision.update(lease_generation=lease["generation"], lease_event_id=lease["event_id"])
    begin = ((route + "/request", body, 7, opened_raw),
             (route + "/" + outcome, resolution, actor, settled_raw),
             (route + "/resume", resume, 7, resumed_raw), (claim_route, claim, reviewer, lease_raw))
    if repeat:
        decision["idempotency_key"] = "approve-after-second-explicit-hold"
        _, continued = exercise(send, state, stage, "force", False, prior_review=(endpoint, decision),
                                previous_checkpoint=checkpoint_event)
        return "forced second hold carried the original verified checkpoint", (*begin, *continued)
    approval = send("POST", endpoint, decision, actor=reviewer, raw=True)
    final = BUILD + ("technical-review-ready" if stage == "ontology" else "ready-to-push")
    assert send("GET", workflow)["workflow"]["state"] == final
    return f"{outcome} fenced the exact generation and fresh lease approved", (*begin, (endpoint, decision, reviewer, approval))


def preserve_automatic_receipts(host, key, predecessor, current, state, signer):
    with host(state, **{key: predecessor}) as origin:
        send = request(origin, signer)
        context, ontology_replay = prepare_after_ontology_resume(send, state)
        _, replays = recover_automatic_review(send, state, context, expect_stranded=False,
                                              ontology_resume=ontology_replay)
    workflow = context[0]
    task = workflow.split("/")[-2]
    before = durable(state, task)
    assert before[0] == 76
    with host(state, **{key: current}) as origin:
        send = request(origin, signer)
        assert send("GET", workflow)["workflow"]["state"] == BUILD + "ready-to-push"
        for route, body, actor, raw in (ontology_replay, *replays):
            assert send("POST", route, body, actor=actor, raw=True) == raw
    after = durable(state, task)
    assert after[0] == 77 and after[1:] == before[1:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path, required=True)
    parser.add_argument("--worker-config", type=worker_config, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--stage", action="append", choices=("ontology", "technical"))
    parser.add_argument("--expect-missing", action="store_true")
    parser.add_argument("--outcome", action="append", choices=("ack", "expire", "force", "repeat"))
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=worker_config)
    args = parser.parse_args()
    if bool(args.predecessor_native_bin) != bool(args.predecessor_worker_config):
        parser.error("supply both predecessor hosts")
    signer = args.signer.resolve(strict=True)
    failed = []
    hosts = (
        ("sqlite", native, "executable", args.native_bin.resolve(strict=True), args.predecessor_native_bin),
        ("workerd", worker, "config", args.worker_config, args.predecessor_worker_config),
    )
    for label, host, key, current, predecessor in hosts:
        options = {key: current}
        selected_stages = args.stage or (("ontology", "technical") if args.expect_missing else ("ontology",))
        outcomes = args.outcome or (("ack",) if args.expect_missing else ("ack", "expire", "force", "repeat"))
        cases = [(stage, outcome, False) for stage in selected_stages for outcome in outcomes]
        if predecessor and not args.expect_missing:
            cases.append(("ontology", "ack", True))
        for stage, outcome, upgrade in cases:
            name = f"{label} {stage} {outcome}" + (" upgrade 76 → 77" if upgrade else "")
            with TemporaryDirectory(prefix="explicit-review-hold-") as temp:
                root = Path(temp)
                env = {key: val for key, val in os.environ.items() if not key.startswith("TIXOLOGY_")}
                env.update(XDG_CONFIG_HOME=temp, XDG_STATE_HOME=temp, CLOUDFLARE_CF_FETCH_ENABLED="false",
                           CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"), npm_config_offline="true")
                state = root / "project"
                try:
                    with patch.dict(os.environ, env, clear=True):
                        prior_review = None
                        if upgrade:
                            with host(state, **{key: predecessor.resolve(strict=True)}) as origin:
                                prior_review = active_review(request(origin, signer), stage, outcome)
                            workflow = prior_review[0].removesuffix("/attempts/1/reviews")
                            task = workflow.split("/")[-2]
                            retained = durable(state, task)
                            assert retained[0] == 76
                        with host(state, **options) as origin:
                            send = request(origin, signer)
                            if upgrade:
                                assert send("GET", workflow)["workflow"]["state"] == BUILD + "ontology-in-review"
                                migrated = durable(state, task)
                                assert migrated[0] == 77 and migrated[1:] == retained[1:]
                            result, replays = exercise(send, state, stage, outcome, args.expect_missing, prior_review=prior_review)
                        if replays:
                            task = replays[0][0].split("/tasks/", 1)[1].split("/", 1)[0]
                            before = durable(state, task)
                            with host(state, **options) as origin:
                                send = request(origin, signer)
                                for route, body, actor, raw in replays:
                                    assert send("POST", route, body, actor=actor, raw=True) == raw
                                resume_route, resume_body, resume_actor, _ = replays[2]
                                send("POST", PROJECT + "/grants/explicit-hold-controller/revoke")
                                send("POST", resume_route, resume_body, actor=resume_actor, status=404)
                            assert durable(state, task) == before
                            result += f"; {len(replays)} identical signed replies, revoked replay refused after restart"
                        if upgrade:
                            preserve_automatic_receipts(host, key, predecessor.resolve(strict=True), current,
                                                        root / "old-automatic-receipts", signer)
                            result += "; five pre-upgrade automatic receipts identical"
                except AssertionError as error:
                    print(f"{name}: FAIL {error!r}", flush=True)
                    failed.append(name)
                else:
                    print(f"{name}: {result}", flush=True)
    if failed:
        raise SystemExit("Failed: " + ", ".join(failed))


if __name__ == "__main__":
    main()
