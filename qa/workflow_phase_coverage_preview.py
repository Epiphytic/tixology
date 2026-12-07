"""Exercise signed coverage of exactly named reviewed phase children."""

import argparse
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from signing import OPERATOR

from run import native, worker
from workflow_build_dispatch_preview import actor_race
from workflow_changed_head_preview import record_body
from workflow_hold_preview import DELEGATOR, cli_hold as workflow_cli
from workflow_integration_preview import INTEGRATOR, MAINTAINER, TARGET, designate
from workflow_phase_child_preview import node, phase
from workflow_rework_profile import (
    BRANCH, BUILD, BUILDER, ISSUER, ONTOLOGY, PHASE_REVIEWER, PROJECT, TECHNICAL, bootstrap, signed,
)
from workflow_role_preview import CURRENT_PREVIEW_SCHEMA, PHASE_CHILD_PREVIEW_DIGEST, check_schema_version
from workflow_squash_integration_preview import review_accepted_attempt, squash_fixture

PHASE = "release"
PHASE_REVISION = "a" * 40
GRANT = "phase-coverage-reviewer"
ACTOR = 9


def phase_progress(send, owner, *, expected=None, revision=PHASE_REVISION, stage="review_approved"):
    return send("POST", owner + "/progress", {
        "expected_revision": expected, "revision": revision, "stage": stage,
        "evidence": "Exact phase review revision",
    })


def coverage_grant(send, owner, *, grant=GRANT, recipient=DELEGATOR, cli=None, directory=None):
    send("POST", PROJECT + "/grants", {
        "id": grant, "parent_id": "root-task", "recipient": recipient,
        "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
    }, expect=201)
    if cli:
        executable, origin = cli
        designated = workflow_cli(executable, origin, directory, 1,
                                  "phase-coverage", "designate", PHASE, "--grant", grant)
    else:
        designated = send("POST", owner + "/coverage-authority", {"grant_id": grant})
    assert designated["phase"] == PHASE and designated["grant_id"] == grant
    assert designated == send("POST", owner + "/coverage-authority", {"grant_id": grant})
    return designated


def coverage_body(scope, children, key, *, grant=GRANT):
    return {"phase_revision": scope["phase_revision"], "phase_epoch": scope["phase_epoch"],
            "grant_id": grant, "idempotency_key": key, "children": children}


def accept_reviewed_child(send, task):
    path = node(send, task)
    send("POST", path + "/accept", {
        "workflow_digest": PHASE_CHILD_PREVIEW_DIGEST, "enrollment_issuer": ISSUER,
        "integration_target": TARGET, "owning_phase_id": PHASE,
    })
    return path


def prepare_reviewed_child_closeout(send, task, artifact, objects):
    digest = PHASE_CHILD_PREVIEW_DIGEST
    accept_reviewed_child(send, task)
    route, revision, (artifact_event, ontology, technical) = review_accepted_attempt(send, task, digest, artifact)
    maintainer = designate(send, task, "maintainer", MAINTAINER)
    integrator = designate(send, task, "integrator", INTEGRATOR)
    pull = {
        "id": "9007199254740995", "number": "7", "base_repository_id": TARGET["repository_id"],
        "head_repository_id": TARGET["repository_id"], "target_ref": TARGET["ref"],
        "base": artifact["base"], "head": artifact["head"], "state": "open",
    }
    authorization = send("POST", route + "/integration-authorizations", {
        "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
        "idempotency_key": "authorize-phase-child", "artifact_event_id": artifact_event,
        "ontology_event_id": ontology, "technical_event_id": technical, "pull_request": pull,
    }, actor=7)
    lease = send("POST", route + "/integration-leases", {
        "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
        "authorization_event_id": authorization["event_id"], "lease_seconds": 60,
        "expected_generation": 0, "idempotency_key": "claim-phase-child",
    }, actor=8)
    result = record_body(digest, revision, integrator, pull, authorization, lease, objects, "integrated-phase-child")
    integrated = send("POST", route + "/integrations", result, actor=8)
    closeout = {
        "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
        "integration_event_id": integrated["event_id"], "merge_commit": objects["merge_commit"],
        "idempotency_key": "close-phase-child",
    }
    return route, closeout


def finish_reviewed_child(send, task, artifact, objects):
    route, closeout = prepare_reviewed_child_closeout(send, task, artifact, objects)
    closed = send("POST", route + "/closeout", closeout, actor=8)
    assert closed["to_state"] == BUILD + "done"
    child = {"task_id": task, "attempt": 1, "work_revision": closeout["expected_revision"],
             "integration_event_id": closeout["integration_event_id"], "closeout_event_id": closed["event_id"]}
    return child, route, closeout, closed


def exercise(host, options, signer, *, cli=None):
    with TemporaryDirectory(prefix="workflow-phase-coverage-") as state:
        directory = Path(state)
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=PHASE_CHILD_PREVIEW_DIGEST, phase=False)
            owner = phase(send, PHASE, BRANCH)
            producer = phase_progress(send, owner)
            assert producer["stage"] == "review_approved"
            scope_route = owner + "/coverage-scope"
            scope = send("GET", scope_route)
            assert scope["phase_revision"] == PHASE_REVISION and scope["phase_epoch"] > 0
            assert scope["max_children"] == 32
            coverage_grant(send, owner, cli=(cli, origin) if cli else None, directory=directory)
            send("POST", owner + "/coverage-authority", {"grant_id": "phase-reviewer"}, expect=409)
            send("POST", PROJECT + "/phases/authority", {"grant": GRANT}, expect=409)
            send("POST", PROJECT + "/phases", {"id": PHASE, "path": BRANCH}, expect=409)
            if cli:
                assert workflow_cli(cli, origin, directory, ACTOR, "phase-coverage", "scope", PHASE) == scope
            consumer = phase(send, "consumer", "/task/require-verified-phase/")
            send("POST", consumer + "/prerequisites", {"phase": PHASE}, expect=201)
            node(send, "waiting-for-phase-proof", "/task/require-verified-phase/waiting/")
            send("POST", consumer + "/accept", {"tasks": ["waiting-for-phase-proof"]})

            artifact, objects = squash_fixture(directory / "proof")
            target, _, _, _ = finish_reviewed_child(send, "declared-child", artifact, objects)
            withheld_path = accept_reviewed_child(send, "withheld-child")
            withheld = {**target, "task_id": "withheld-child",
                        "work_revision": send("GET", withheld_path + "/workflow")["work_revision"]}
            endpoint = owner + "/coverage"
            send("POST", endpoint, coverage_body(scope, [target, target], "duplicate"), actor=ACTOR, expect=400)
            send("POST", endpoint, coverage_body(scope, [withheld], "unfinished"), actor=ACTOR, expect=409)
            send("POST", endpoint, coverage_body(scope, [{**target, "task_id": "outside"}], "outside"),
                 actor=ACTOR, expect=404)
            send("POST", endpoint, coverage_body(scope, [{**target, "closeout_event_id": "1" * 64}], "wrong"),
                 actor=ACTOR, expect=409)
            for role, actor, recipient in [
                ("acceptance", 1, OPERATOR),
                ("intake-dispatch", 2, PHASE_REVIEWER),
                ("builder", 3, BUILDER),
                ("ontology", 4, ONTOLOGY),
                ("technical", 5, TECHNICAL),
                ("issuer", 6, ISSUER),
                ("maintainer", 7, MAINTAINER),
                ("integrator", 8, INTEGRATOR),
            ]:
                overlap = f"same-as-{role}"
                coverage_grant(send, owner, grant=overlap, recipient=recipient)
                send("POST", endpoint, coverage_body(scope, [target], "self-review", grant=overlap),
                     actor=actor, expect=403)
            before = {row["id"] for row in send("GET", PROJECT + "/tasks/ready")}
            assert "waiting-for-phase-proof" not in before

            key, receipt = actor_race(lambda key: send("POST", endpoint, coverage_body(scope, [target], key),
                                                       actor=ACTOR, expect=(200, 409)))
            request = coverage_body(scope, [target], key)
            assert receipt["phase_epoch"] == scope["phase_epoch"]
            assert len(receipt["children"]) == 1
            assert all(receipt["children"][0][field] == value for field, value in target.items())
            assert receipt["children"][0]["merge_commit"] == objects["merge_commit"]
            assert {row["id"] for row in send("GET", PROJECT + "/tasks/ready")} == before
            assert send("GET", scope_route)["stage"] == "review_approved"
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            lookup = owner + f"/coverage-receipts/{GRANT}/{key}"
            assert send("POST", endpoint, request, actor=ACTOR) == receipt
            assert send("GET", lookup, actor=ACTOR) == receipt
            send("GET", lookup, actor=8, expect=403)
            send("GET", lookup, actor=10, expect=404)
            send("POST", endpoint, {**request, "children": [withheld]}, actor=ACTOR, expect=409)
            phase_progress(send, owner, expected=PHASE_REVISION, stage="suspended")
            phase_progress(send, owner, expected=PHASE_REVISION)
            current = send("GET", scope_route, actor=ACTOR)
            assert current["phase_revision"] == PHASE_REVISION and current["phase_epoch"] > scope["phase_epoch"]
            send("POST", endpoint, coverage_body(scope, [target], "stale-fresh-epoch"), actor=ACTOR, expect=409)
            assert send("POST", endpoint, request, actor=ACTOR) == receipt
            if cli:
                manifest = directory / "declared-children.json"
                manifest.write_text(json.dumps([target]))
                new = workflow_cli(
                    cli, origin, directory, ACTOR, "phase-coverage", "attest", PHASE,
                    "--revision", PHASE_REVISION, "--epoch", str(current["phase_epoch"]), "--grant", GRANT,
                    "--key", "new-epoch", "--manifest", str(manifest),
                )
            else:
                new = send("POST", endpoint, coverage_body(current, [target], "new-epoch"), actor=ACTOR)
            assert new["phase_epoch"] == current["phase_epoch"] and new["event_id"] != receipt["event_id"]
        with host(state, **options) as origin:
            if cli:
                assert workflow_cli(cli, origin, directory, ACTOR, "phase-coverage", "receipt", PHASE,
                                    "--grant", GRANT, "--key", "new-epoch") == new
            else:
                assert signed(origin, signer, "GET", owner + f"/coverage-receipts/{GRANT}/new-epoch", actor=ACTOR) == new
            assert signed(origin, signer, "GET", lookup, actor=ACTOR) == receipt
            assert "waiting-for-phase-proof" not in {
                row["id"] for row in signed(origin, signer, "GET", PROJECT + "/tasks/ready")
            }
            signed(origin, signer, "POST", PROJECT + "/grants", {
                "id": "phase-read-after-revocation", "parent_id": "root-task", "recipient": DELEGATOR,
                "branch": BRANCH, "actions": ["read"], "delegable": False,
            }, expect=201)
            signed(origin, signer, "POST", PROJECT + f"/grants/{GRANT}/revoke")
            assert signed(origin, signer, "GET", scope_route, actor=ACTOR)["phase_epoch"] == current["phase_epoch"]
            signed(origin, signer, "GET", lookup, actor=ACTOR, expect=403)
            signed(origin, signer, "POST", endpoint, request, actor=ACTOR, expect=403)
    print("One signed subset won, archived replay survived two host deaths, and no phase dependent was released")


def previous_phase(host, options, signer, previous):
    with TemporaryDirectory(prefix="phase-coverage-v36-upgrade-") as state:
        with host(state, crash_on_exit=True, **previous) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=PHASE_CHILD_PREVIEW_DIGEST, phase=False)
            owner = phase(send, PHASE, BRANCH)
            phase_progress(send, owner)
            artifact, objects = squash_fixture(Path(state) / "historical-proof")
            child, route, closeout, archived = finish_reviewed_child(send, "previous-phase-child", artifact, objects)
        check_schema_version(state, 36)
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("POST", route + "/closeout", closeout, actor=8) == archived
            current = send("GET", owner + "/coverage-scope")
            assert current["phase_epoch"] > 0 and current["phase_revision"] == PHASE_REVISION
            coverage_grant(send, owner)
            receipt = send("POST", owner + "/coverage", coverage_body(current, [child], "after-upgrade"), actor=ACTOR)
            assert receipt["children"][0]["closeout_event_id"] == archived["event_id"]
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print("Schema 36 to 37 retained the exact child closeout and scoped coverage could use its evidence")


def profile(host, options, signer, children):
    samples = []
    with TemporaryDirectory(prefix="profile-declared-phase-coverage-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=PHASE_CHILD_PREVIEW_DIGEST, phase=False)
        owner = phase(send, PHASE, BRANCH)
        phase_progress(send, owner)
        coverage_grant(send, owner)
        artifact, objects = squash_fixture(Path(state) / "proof", padding=32_000)
        manifest = [finish_reviewed_child(send, f"batch-child-{i:03}", artifact, objects)[0] for i in range(children)]
        for index in range(8):
            phase_progress(send, owner, expected=PHASE_REVISION)
            scope = send("GET", owner + "/coverage-scope", actor=ACTOR)
            body = coverage_body(scope, manifest, f"profile-{index}")
            start = perf_counter_ns()
            receipt = send("POST", owner + "/coverage", body, actor=ACTOR)
            samples.append((perf_counter_ns() - start) / 1_000_000)
            assert len(receipt["children"]) == children
    print(json.dumps({"children": children, "patch_bytes": len(artifact["patch"].encode()),
                      "timed_batches": len(samples), "p95_ms": sorted(samples)[math.ceil(.95 * len(samples)) - 1]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("--previous-config", type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--profile", type=int, metavar="CHILDREN")
    args = parser.parse_args()
    cfg = args.host_config.resolve()
    host, options = {"native": (native, {"executable": cfg}), "worker": (worker, {"config": cfg})}[args.host]
    signer = args.signer.resolve()
    if args.profile is not None:
        if not 1 <= args.profile <= 32:
            parser.error("--profile requires 1 to 32 children")
        profile(host, options, signer, args.profile)
    else:
        exercise(host, options, signer, cli=args.cli.resolve() if args.cli else None)
        if args.previous_config:
            (option,) = options
            previous_phase(host, options, signer, {option: args.previous_config.resolve()})
