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
from workflow_staged_working_roles import DIGEST, builder_to_independent_dispatch
from workflow_technical_hold_resume import durable, grant_controller, worker_config


def exercise(send, state, stage, outcome, expect_missing):
    endpoint, review = builder_to_independent_dispatch(
        send, reviews=True, pause_ontology=stage == "ontology", pause_technical=stage == "technical",
        ontology_lease_seconds=12 if outcome == "expire" else 60,
        technical_lease_seconds=12 if outcome == "expire" else 60,
    )
    workflow = endpoint.removesuffix("/attempts/1/reviews")
    task = workflow.split("/")[-2]
    route = workflow + "/working-review-hold/" + stage
    grant_controller(send, task, "explicit-hold-controller", CONTROLLER)
    body = {key: review[key] for key in ("expected_state", "expected_revision", "expected_sequence",
                                         "lease_generation", "lease_event_id")}
    body.update(workflow_digest=DIGEST, artifact_event_id=review["review"]["artifact_event_id"],
                grant_id="explicit-hold-controller", reason="Pause review", idempotency_key="explicit-review-request")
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
        for changed in ({"lease_generation": 2}, {"expected_revision": 2}, {"artifact_event_id": "0" * 64}):
            post("request", {**body, **changed}, 7, 409)
        post("request", body, reviewer, 403)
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
                   idempotency_key="resolve-review-hold", grant_id=body["grant_id"])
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
    active_until, _, retired = fence()
    assert active_until <= settled["recorded_at"]
    if outcome != "expire":
        assert retired == settled["recorded_at"]
    assert post(outcome, resolution, actor) == settled_raw

    resume = {**resolve, "expected_state": destination, "expected_sequence": ordinal + 2,
              "resolution_event_id": settled["event_id"], "idempotency_key": "resume-explicit-hold"}
    post("resume", {**resume, "resolution_event_id": "0" * 64}, 7, 409)
    resumed_raw = post("resume", resume, 7)
    ready = BUILD + ("ontology-ready" if stage == "ontology" else "technical-review-ready")
    assert json.loads(resumed_raw)["to_state"] == ready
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
    claim["idempotency_key"] = "claim-after-explicit-review-hold"
    lease_raw = send("POST", claim_route, claim, actor=reviewer, raw=True)
    lease = json.loads(lease_raw)
    assert lease["generation"] == body["lease_generation"] + 1
    decision = {**review, "expected_sequence": ordinal + 4}
    send("POST", endpoint, decision, actor=reviewer, status=409)
    decision.update(lease_generation=lease["generation"], lease_event_id=lease["event_id"])
    approval = send("POST", endpoint, decision, actor=reviewer, raw=True)
    final = BUILD + ("technical-review-ready" if stage == "ontology" else "ready-to-push")
    assert send("GET", workflow)["workflow"]["state"] == final
    return f"{outcome} fenced the exact generation and fresh lease approved", (
        (route + "/request", body, 7, opened_raw), (route + "/" + outcome, resolution, actor, settled_raw),
        (route + "/resume", resume, 7, resumed_raw), (claim_route, claim, reviewer, lease_raw),
        (endpoint, decision, reviewer, approval),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path, required=True)
    parser.add_argument("--worker-config", type=worker_config, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--stage", action="append", choices=("ontology", "technical"))
    parser.add_argument("--expect-missing", action="store_true")
    parser.add_argument("--outcome", action="append", choices=("ack", "expire", "force"))
    args = parser.parse_args()
    signer = args.signer.resolve(strict=True)
    failed = []
    for label, host, options in (("sqlite", native, {"executable": args.native_bin.resolve(strict=True)}),
                                 ("workerd", worker, {"config": args.worker_config})):
        selected_stages = args.stage or (("ontology", "technical") if args.expect_missing else ("ontology",))
        outcomes = args.outcome or (("ack",) if args.expect_missing else ("ack", "expire", "force"))
        for stage, outcome in ((stage, outcome) for stage in selected_stages for outcome in outcomes):
            with TemporaryDirectory(prefix="explicit-review-hold-") as temp:
                root = Path(temp)
                env = {key: val for key, val in os.environ.items() if not key.startswith("TIXOLOGY_")}
                env.update(XDG_CONFIG_HOME=temp, XDG_STATE_HOME=temp, CLOUDFLARE_CF_FETCH_ENABLED="false",
                           CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"), npm_config_offline="true")
                state = root / "project"
                try:
                    with patch.dict(os.environ, env, clear=True):
                        with host(state, **options) as origin:
                            result, replays = exercise(request(origin, signer), state, stage, outcome, args.expect_missing)
                        if replays:
                            with host(state, **options) as origin:
                                send = request(origin, signer)
                                for route, body, actor, raw in replays:
                                    assert send("POST", route, body, actor=actor, raw=True) == raw
                            result += f"; {len(replays)} byte-identical signed replies after restart"
                except AssertionError as error:
                    print(f"{label} {stage} {outcome}: FAIL {error!r}", flush=True)
                    failed.append(f"{label} {stage}")
                else:
                    print(f"{label} {stage} {outcome}: {result}", flush=True)
    if failed:
        raise SystemExit("Failed: " + ", ".join(failed))


if __name__ == "__main__":
    main()
