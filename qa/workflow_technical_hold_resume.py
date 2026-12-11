"""Exercise signed technical-review expiry and resumption on both local hosts.

Supply prebuilt workflow-role-preview hosts with working roles, the synthetic
QUALIFICATION from workflow_lifecycle_first_event, and a disposable signer.
The Workerd config must point to an existing shim and omit the build command.
Use --expect-stranded only with the predecessor that lacks technical resumption.
"""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time_ns
import tomllib
from unittest.mock import patch

from rdf_revision_index import project_db, schema_version
from run import native, worker
from workflow_hold_preview import CONTROLLER, DELEGATOR, cli_hold
from workflow_lifecycle_first_event import BRANCH, BUILD, PROJECT, request
from workflow_rework_profile import ONTOLOGY, TECHNICAL
from workflow_staged_working_roles import DIGEST, builder_to_independent_dispatch, resume_ontology_hold

HELD = BUILD + "technical-in-review-hold-unconfirmed"
RESUME = BUILD + "technical-in-review-hold-resume-unconfirmed-transition"
READY = BUILD + "technical-review-ready"
ACTIVE = BUILD + "technical-in-review"
ROLE = BUILD + "technical-reviewer"
CLAIM = BUILD + "claim-technical-review-transition"
CONTROLLER_GRANT = "active-technical-hold-controller"
TABLES = (
    "workflow_working_role_events", "workflow_working_role_leases", "workflow_working_unconfirmed_holds",
    "workflow_working_reviews", "workflow_handoff_notifications", "task_workflow_pins",
)


def durable(state, task):
    path = project_db(state)
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db:
        db.execute("PRAGMA query_only = ON")
        db.execute("BEGIN")
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        version = schema_version(db)
        rows = tuple(db.execute(
            f"SELECT rowid, * FROM {table} WHERE task_id = ? ORDER BY rowid", (task,),
        ).fetchall() for table in TABLES)
        edges = db.execute(
            "SELECT from_state, to_state, role, lease_rule, artifact_rule "
            "FROM workflow_working_role_transitions WHERE transition = ?", (RESUME,),
        ).fetchall()
        return version, rows, edges


def grant_controller(send, task, grant, principal):
    send("POST", PROJECT + "/grants", {
        "id": grant, "parent_id": "root-task", "recipient": principal,
        "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    send("POST", PROJECT + "/workflow/hold-authority", {"task": task, "grant": grant})


def prepare(send, state):
    review_route, review = builder_to_independent_dispatch(
        send, reviews=True, pause_technical=True, technical_lease_seconds=4,
    )
    assert review["expected_sequence"] == 10
    return record_expiry(send, state, review_route, review)


def prepare_after_ontology_resume(send, state):
    ontology = builder_to_independent_dispatch(send, reviews=True, resume_hold=True)
    _, replays = resume_ontology_hold(send, None, **ontology)
    ontology_resume = next((route, body, actor, raw) for _, route, body, actor, raw in replays
                           if route.endswith("/working-role-resume"))
    workflow = ontology["workflow"]
    ready = send("GET", workflow, actor=5)
    (hint,) = [step for step in ready["steps"] if step["transition"] == CLAIM]
    claim = {
        "workflow_digest": DIGEST, "expected_revision": ready["work_revision"], "expected_state": READY,
        "expected_sequence": hint["expected_sequence"], "attempt": 1, "role": ROLE,
        "review_grant_id": hint["grant_id"], "enrollment_event_id": hint["enrollment_event_id"],
        "artifact_event_id": hint["artifact_event_id"], "ontology_event_id": hint["ontology_event_id"],
        "expected_generation": hint["expected_generation"], "lease_seconds": 4,
        "idempotency_key": "claim-technical-after-ontology-resume",
    }
    lease = send("POST", workflow + "/review-leases", claim, actor=5)
    proof = {**ontology["review"]["review"], "ontology_event_id": claim["ontology_event_id"]}
    review = {
        "workflow_digest": DIGEST, "expected_revision": claim["expected_revision"],
        "expected_state": ACTIVE, "expected_sequence": lease["sequence"] + 1,
        "role": ROLE, "transition": BUILD + "approve-technical-transition",
        "review_grant_id": claim["review_grant_id"], "lease_generation": lease["generation"],
        "lease_event_id": lease["event_id"], "enrollment_event_id": claim["enrollment_event_id"],
        "review": proof, "idempotency_key": "submit-technical-after-ontology-resume",
    }
    context = record_expiry(send, state, workflow + "/attempts/1/reviews", review)
    return context, ontology_resume


def record_expiry(send, state, review_route, review):
    workflow = review_route.removesuffix("/attempts/1/reviews")
    task = workflow.split("/")[-2]
    assert (review["expected_revision"], review["lease_generation"]) == (1, 1)
    for grant, principal in (
        (CONTROLLER_GRANT, CONTROLLER), ("ontology-hold-controller", ONTOLOGY),
        ("technical-hold-controller", TECHNICAL), ("revoked-hold-controller", DELEGATOR),
    ):
        grant_controller(send, task, grant, principal)
    send("POST", PROJECT + "/grants/revoked-hold-controller/revoke")

    expiry = {field: review[field] for field in (
        "workflow_digest", "expected_revision", "expected_state", "expected_sequence",
        "lease_generation", "lease_event_id",
    )}
    expiry_route = workflow + "/working-role-expiry"
    with closing(sqlite3.connect(project_db(state))) as db:
        deadline, = db.execute(
            "SELECT effective_expires_at FROM workflow_working_effective_leases WHERE event_id = ?",
            (review["lease_event_id"],),
        ).fetchone()
    sleep(max(0, (deadline - time_ns() // 1_000) / 1_000_000) + 0.02)
    send("POST", review_route, review, actor=5, status=409)
    raw = send("POST", expiry_route, expiry, raw=True)
    receipt = json.loads(raw)
    assert (receipt["transition"], receipt["to_state"], receipt["sequence"]) == (
        BUILD + "technical-in-review-expire-working-role-transition", HELD, review["expected_sequence"],
    )
    assert receipt["actor"] == "system:staged-working-role-expiry"
    assert send("POST", expiry_route, expiry, raw=True) == raw
    send("POST", review_route, review, actor=5, status=409)
    artifact_route = workflow + "/attempts/1/artifact/" + review["review"]["sha256"]
    artifact = send("GET", artifact_route, actor=5, raw=True)
    assert json.loads(artifact)["event_id"] == review["review"]["artifact_event_id"]
    return workflow, review_route, review, receipt, (expiry_route, expiry, 1, raw), (artifact_route, artifact)


def held_resume_request(review, receipt):
    return dict(sorted({
        "workflow_digest": DIGEST, "expected_revision": review["expected_revision"],
        "expected_state": HELD, "expected_sequence": receipt["sequence"] + 1,
        "hold_grant_id": CONTROLLER_GRANT, "hold_event_id": receipt["event_id"],
        "lease_generation": review["lease_generation"], "artifact_event_id": review["review"]["artifact_event_id"],
        "idempotency_key": "resume-exact-technical-hold",
    }.items()))


def exercise(send, state, context, *, expect_stranded, ontology_resume=None, run_cli=None):
    workflow, review_route, review, expiry, expiry_replay, (artifact_route, artifact) = context
    task = workflow.split("/")[-2]
    route = workflow + "/working-role-resume"
    body = held_resume_request(review, expiry)
    sequence = body["expected_sequence"]
    before = send("GET", workflow, actor=7)
    before_store = durable(state, task)
    assert before["workflow"]["state"] == HELD
    assert [event["sequence"] for event in before["receipts"]] == list(range(1, sequence))
    assert send("GET", PROJECT + "/tasks/ready") == []
    (step,) = [step for step in before["steps"] if step["transition"] == RESUME]
    if expect_stranded:
        assert step["unavailable"] == "missing_adapter" and "route" not in step, step
        reply = send("POST", route, body, actor=7, status=409)
        assert reply == {"error": "workflow attempt, digest, state or revision is stale"}, reply
        assert before_store[2] == []
        assert durable(state, task) == before_store
        assert send("GET", workflow, actor=7) == before
        return "signed technical expiry stranded at the declared but unavailable resume edge", ()

    assert step["unavailable"] is None and step.get("route") == route.removeprefix(PROJECT), step
    assert step["role"] == BUILD + "hold-controller" and step["event"] == BUILD + "resume-role-hold"
    assert step["required_evidence"] == ["resolvedHold"] and step["expected_sequence"] == sequence
    assert step["grant_id"] == CONTROLLER_GRANT and step["resume_role"] == ROLE
    for key in ("hold_event_id", "lease_generation", "artifact_event_id"):
        assert step[key] == body[key], step
    assert step["ontology_event_id"] == review["review"]["ontology_event_id"]
    assert before_store[2] == [(HELD, READY, None, "authority", "latest")]
    for actor, grant, status in (
        (1, CONTROLLER_GRANT, 403), (4, "ontology-hold-controller", 403),
        (5, "technical-hold-controller", 403),
    ):
        denied = next(item for item in send("GET", workflow, actor=actor)["steps"] if item["transition"] == RESUME)
        assert denied["unavailable"] == "independent_hold_controller_required", denied
        assert {"route", "hold_event_id", "grant_id", "artifact_event_id", "ontology_event_id"}.isdisjoint(denied)
        send("POST", route, {**body, "hold_grant_id": grant}, actor=actor, status=status)
    send("POST", route, {**body, "hold_grant_id": "revoked-hold-controller"}, actor=9, status=404)
    for changes in (
        {"expected_sequence": sequence - 1}, {"expected_revision": 2}, {"lease_generation": 2},
        {"hold_event_id": "0" * 64}, {"artifact_event_id": "0" * 64},
    ):
        send("POST", route, {**body, **changes}, actor=7, status=409)
    generic = {key: body[key] for key in (
        "idempotency_key", "workflow_digest", "expected_revision", "expected_state", "expected_sequence",
    )}
    send("POST", workflow + "/events", {**generic, "transition": RESUME}, actor=7, status=409)
    assert send("GET", workflow, actor=7) == before
    assert durable(state, task) == before_store
    if ontology_resume:
        previous_route, previous_body, actor, previous_raw = ontology_resume
        conflict = send("POST", route, {**body, "idempotency_key": previous_body["idempotency_key"]},
                        actor=actor, status=409)
        assert conflict == {"error": "workflow operation key was used for different input"}, conflict
        assert send("POST", previous_route, previous_body, actor=actor, raw=True) == previous_raw
        assert durable(state, task) == before_store

    if run_cli:
        cli_receipt = run_cli(
            7, "hold", "resume-technical", "--task", task, "--key", body["idempotency_key"],
            "--work-revision", str(body["expected_revision"]), "--expected-sequence", str(sequence),
            "--hold-grant", body["hold_grant_id"], "--hold-event", body["hold_event_id"],
            "--lease-generation", str(body["lease_generation"]), "--artifact-event", body["artifact_event_id"],
        )
    raw = send("POST", route, body, actor=7, raw=True)
    resume = json.loads(raw)
    if run_cli:
        assert resume == cli_receipt
    assert (resume["transition"], resume["to_state"], resume["sequence"], resume["actor"]) == (
        RESUME, READY, sequence, CONTROLLER,
    )
    assert resume["resume_role"] == ROLE and resume["fenced_generation"] == body["lease_generation"]
    assert resume["hold_event_id"] == body["hold_event_id"] and resume["artifact_event_id"] == body["artifact_event_id"]
    assert resume["ontology_event_id"] == review["review"]["ontology_event_id"]
    assert send("POST", route, body, actor=7, raw=True) == raw
    send("POST", route, {**body, "expected_sequence": sequence + 1}, actor=7, status=409)
    send("POST", route, {**body, "idempotency_key": "second-technical-resume"}, actor=7, status=409)
    after = send("GET", workflow, actor=5)
    assert after["workflow"]["state"] == READY and after["work_revision"] == 1
    assert [event["sequence"] for event in after["receipts"]] == list(range(1, sequence + 1))
    assert send("GET", PROJECT + "/tasks/ready") == []
    assert send("GET", artifact_route, actor=5, raw=True) == artifact
    (claim_step,) = [item for item in after["steps"] if item["transition"] == CLAIM]
    lease_route = workflow + "/review-leases"
    assert claim_step["route"] == lease_route.removeprefix(PROJECT) and claim_step["unavailable"] is None
    assert claim_step["expected_generation"] == 1 and claim_step["expected_sequence"] == sequence + 1
    assert claim_step["ontology_event_id"] == review["review"]["ontology_event_id"]
    assert claim_step["artifact_event_id"] == review["review"]["artifact_event_id"]
    assert claim_step["enrollment_event_id"] == review["enrollment_event_id"]
    claim = {
        "workflow_digest": DIGEST, "expected_revision": 1, "expected_state": READY,
        "expected_sequence": sequence + 1, "attempt": 1, "role": ROLE, "review_grant_id": review["review_grant_id"],
        "enrollment_event_id": review["enrollment_event_id"], "artifact_event_id": body["artifact_event_id"],
        "ontology_event_id": review["review"]["ontology_event_id"], "expected_generation": 1,
        "lease_seconds": 60, "idempotency_key": "claim-after-technical-resume",
    }
    send("POST", lease_route, {**claim, "expected_generation": 0}, actor=5, status=409)
    send("POST", lease_route, {**claim, "ontology_event_id": "0" * 64}, actor=5, status=409)
    fresh_raw = send("POST", lease_route, claim, actor=5, raw=True)
    fresh = json.loads(fresh_raw)
    assert (fresh["generation"], fresh["sequence"], fresh["state"]) == (2, sequence + 1, ACTIVE)
    assert fresh["event_id"] != review["lease_event_id"]
    next_review = {**review, "expected_sequence": sequence + 2}
    send("POST", review_route, next_review, actor=5, status=409)
    next_review.update(lease_generation=2, lease_event_id=fresh["event_id"])
    send("POST", review_route, {**next_review, "transition": BUILD + "approve-technical-with-gate-transition"},
         actor=5, status=409)
    approved_raw = send("POST", review_route, next_review, actor=5, raw=True)
    final = send("GET", workflow)
    assert final["workflow"]["state"] == BUILD + "ready-to-push" and final["work_revision"] == 1
    assert [event["sequence"] for event in final["receipts"]] == list(range(1, sequence + 3))
    return "exact controller resumed revision 1 and approved through technical lease generation 2", (
        expiry_replay, (route, body, 7, raw), (lease_route, claim, 5, fresh_raw),
        (review_route, next_review, 5, approved_raw),
    )


def worker_config(raw):
    path = Path(raw).resolve(strict=True)
    settings = tomllib.loads(path.read_text())
    if "build" in settings or not (path.parent / settings["main"]).is_file():
        raise argparse.ArgumentTypeError("Workerd config needs a prebuilt local shim and no [build]")
    return path


def run_case(host, options, state, signer, *, expect_stranded, predecessor=None, cross_stage=False, cli=None):
    ontology_resume = None
    with host(state, **(predecessor or options)) as origin:
        send = request(origin, signer)
        if cross_stage:
            context, ontology_resume = prepare_after_ontology_resume(send, state)
        else:
            context = prepare(send, state)
    task = context[0].split("/")[-2]
    if predecessor:
        prior = durable(state, task)
        assert prior[0] == 75 and not prior[2]
        with host(state, **predecessor) as origin:
            exercise(request(origin, signer), state, context, expect_stranded=True)
        with host(state, **options) as origin:
            send = request(origin, signer)
            assert send("GET", context[0])["workflow"]["state"] == HELD
            migrated = durable(state, task)
            assert migrated[0] == 76 and migrated[1] == prior[1]
    with host(state, **options) as origin:
        def run_cli(actor, *args):
            return cli_hold(cli, origin, state.parent, actor, *args, project=PROJECT)

        summary, replays = exercise(request(origin, signer), state, context,
                                    expect_stranded=expect_stranded, ontology_resume=ontology_resume,
                                    run_cli=run_cli if cli else None)
    if replays:
        before = durable(state, task)
        with host(state, **options) as origin:
            send = request(origin, signer)
            for route, body, actor, raw in replays:
                assert send("POST", route, body, actor=actor, raw=True) == raw
            resume_route, resume_body, resume_actor, _ = replays[1]
            send("POST", PROJECT + f"/grants/{CONTROLLER_GRANT}/revoke")
            send("POST", resume_route, resume_body, actor=resume_actor, status=403 if cross_stage else 404)
        assert durable(state, task) == before
        summary += f"; {len(replays)} byte-identical signed replays after restart, revoked replay refused"
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path, required=True)
    parser.add_argument("--worker-config", type=worker_config, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--expect-stranded", action="store_true")
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=worker_config)
    parser.add_argument("--cli-bin", type=Path, help="use the preview CLI for the signed resume")
    args = parser.parse_args()
    if bool(args.predecessor_native_bin) != bool(args.predecessor_worker_config):
        parser.error("supply both predecessor builds")
    if args.expect_stranded and args.predecessor_native_bin:
        parser.error("--expect-stranded runs only against the supplied baseline")
    signer = args.signer.resolve(strict=True)
    cli = args.cli_bin.resolve(strict=True) if args.cli_bin else None
    hosts = (
        ("sqlite", native, "executable", args.native_bin.resolve(strict=True), args.predecessor_native_bin),
        ("workerd", worker, "config", args.worker_config, args.predecessor_worker_config),
    )
    failures = []
    for name, host, key, current, predecessor in hosts:
        cases = ("stranded",) if args.expect_stranded else ("fresh", "cross-stage")
        if predecessor:
            cases += ("persisted 75",)
        for case in cases:
            label = f"{name} {case}"
            started = monotonic()
            with TemporaryDirectory(prefix="technical-hold-resume-") as temporary:
                state = Path(temporary) / "project"
                environment = {k: v for k, v in os.environ.items() if not k.startswith("TIXOLOGY_")}
                environment.update(
                    XDG_CONFIG_HOME=temporary, XDG_STATE_HOME=temporary, CLOUDFLARE_CF_FETCH_ENABLED="false",
                    CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(temporary) / "registry"),
                    WRANGLER_LOG_PATH=str(Path(temporary) / "wrangler.log"), npm_config_offline="true",
                )
                try:
                    with patch.dict(os.environ, environment, clear=True):
                        result = run_case(
                            host, {key: current}, state, signer, expect_stranded=args.expect_stranded,
                            predecessor={key: predecessor.resolve(strict=True)} if case == "persisted 75" else None,
                            cross_stage=case == "cross-stage", cli=cli,
                        )
                except AssertionError as error:
                    print(f"{label}: FAIL {error!r}", flush=True)
                    failures.append(label)
                else:
                    print(f"{label}: {result} ({monotonic() - started:.2f}s)", flush=True)
    if failures:
        raise SystemExit("Technical hold resume failures: " + ", ".join(failures))


if __name__ == "__main__":
    main()
