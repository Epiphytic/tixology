"""Qualify exact accepted phase-child ownership for reviewed workflow pins."""

import argparse
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from run import native, worker
from workflow_changed_head_preview import new_pr_head, record_body, setup_authorized_attempt
from workflow_hold_preview import DELEGATOR, cli_hold as workflow_cli
from workflow_integration_preview import (
    INTEGRATOR, MAINTAINER, TARGET, cli_integration, designate, fixture_provider,
)
from workflow_rework_profile import BRANCH, BUILD, ISSUER, PROJECT, bootstrap, signed
from workflow_role_preview import CHANGED_HEAD_PREVIEW_DIGEST, CURRENT_PREVIEW_SCHEMA, check_schema_version
from workflow_squash_integration_preview import review_accepted_attempt, squash_fixture


def node(send, task, path=None):
    send("POST", PROJECT + "/nodes", {
        "id": task, "path": path or BRANCH + task + "/", "title": task,
    }, expect=201)
    return PROJECT + "/tasks/" + task


def phase(send, name, path, *, accept=True):
    route = PROJECT + "/phases"
    send("POST", route, {"id": name, "path": path}, expect=201)
    path = route + "/" + name
    if accept:
        send("POST", path + "/accept", {"tasks": []})
    return path


def set_prerequisite(send, consumer, producer):
    send("POST", consumer + "/prerequisites", {"phase": producer.rsplit("/", 1)[-1]}, expect=201)
    revision = None

    def progress(*, approved, override=True):
        nonlocal revision
        next_revision = (str(int(revision[0]) + 1) if revision is not None else "1") * 40
        send("POST", producer + "/progress", {
            "expected_revision": revision, "revision": next_revision,
            "stage": "review_approved" if approved else "suspended",
            "evidence": "Revision-specific phase qualification",
        })
        revision = next_revision
        if approved and override:
            send("POST", consumer + "/prerequisites/" + producer.rsplit("/", 1)[-1] + "/override", {
                "revision": revision, "reason": "Allow the current reviewed producer revision",
            })
        return revision

    return progress


def exercise(host, options, signer, digest, *, legacy_request=False, cli=None):
    task = "owned-phase-child"
    with TemporaryDirectory(prefix="reviewed-phase-child-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest, phase=False)
            owner = phase(send, "release", BRANCH, accept=False)
            path = node(send, task)
            accept = {"workflow_digest": digest, "enrollment_issuer": ISSUER, "integration_target": TARGET}
            if legacy_request:
                send("POST", owner + "/accept", {"tasks": []})
                send("POST", path + "/accept", accept)
                return
            send("POST", path + "/accept", {**accept, "owning_phase_id": "release"}, expect=409)
            send("POST", owner + "/accept", {"tasks": []})
            send("POST", path + "/accept", accept, expect=409)
            accept["owning_phase_id"] = "release"
            repo = Path(state) / "git"
            artifact, objects = squash_fixture(repo)
            if cli:
                accepted = workflow_cli(
                    cli, origin, repo, 1, "accept", task, "--digest", digest, "--enrollment-issuer", ISSUER,
                    "--github-repository", TARGET["owner"] + "/" + TARGET["repository"],
                    "--github-repository-id", TARGET["repository_id"], "--target-ref", TARGET["ref"],
                    "--owning-phase", "release",
                )
            else:
                accepted = send("POST", path + "/accept", accept)
            assert accepted["workflow"]["owning_phase"]["id"] == "release"
            assert accepted == send("POST", path + "/accept", accept)
            send("POST", PROJECT + "/grants", {
                "id": "child-only-reader", "parent_id": "root-task", "recipient": DELEGATOR,
                "branch": BRANCH + task + "/", "actions": ["read"], "delegable": False,
            }, expect=201)
            narrow = send("GET", path + "/workflow", actor=9)["workflow"]["owning_phase"]
            assert narrow == {"id": "release", "path": BRANCH}
            send("POST", path + "/accept", {**accept, "owning_phase_id": "other"}, expect=409)
            send("POST", PROJECT + "/phases", {"id": "cannot-enclose", "path": BRANCH + task + "/"}, expect=409)

            nested = phase(send, "nested", BRANCH + "nested/")
            nested_child = node(send, "nested-child", BRANCH + "nested/child/")
            send("POST", nested_child + "/accept", accept, expect=409)
            nearest = send("POST", nested_child + "/accept", {**accept, "owning_phase_id": "nested"})
            assert nearest["workflow"]["owning_phase"]["path"] == BRANCH + "nested/"
            ordinary_member = node(send, "ordinary-nested", BRANCH + "nested/ordinary/")
            send("POST", nested + "/accept", {"tasks": ["ordinary-nested"]})
            send("POST", ordinary_member + "/accept", {**accept, "owning_phase_id": "nested"}, expect=409)
            standalone = node(send, "standalone", "/task/standalone-reviewed/")
            ordinary = send("POST", standalone + "/accept", {k: v for k, v in accept.items() if k != "owning_phase_id"})
            assert "owning_phase" not in ordinary["workflow"]

            producer = phase(send, "producer", "/task/other-phase/")
            progress = set_prerequisite(send, owner, producer)
            workflow = path + "/workflow"
            revision = send("GET", workflow)["work_revision"]
            send("POST", workflow + "/events", {
                "workflow_digest": digest, "expected_revision": revision, "idempotency_key": "phase-intake",
                "expected_state": BUILD + "phase-dependency-review", "transition": BUILD + "accept-phase-transition",
            }, actor=2, expect=409)
            progress(approved=True)
            route, revision, events = review_accepted_attempt(send, task, digest, artifact,
                                                               client=(cli, origin, repo) if cli else None)
            maintainer = designate(send, task, "maintainer", MAINTAINER)
            integrator = designate(send, task, "integrator", INTEGRATOR)
            pull = {
                "id": "9007199254740995", "number": "7", "base_repository_id": TARGET["repository_id"],
                "head_repository_id": TARGET["repository_id"], "target_ref": TARGET["ref"],
                "base": artifact["base"], "head": artifact["head"], "state": "open",
            }
            authorization = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "idempotency_key": "phase-child-authorize", "artifact_event_id": events[0],
                "ontology_event_id": events[1], "technical_event_id": events[2], "pull_request": pull,
            }
            progress(approved=False)
            send("POST", route + "/integration-authorizations", authorization, actor=7, expect=409)
            progress(approved=True)
            if cli:
                provider = fixture_provider(state, artifact, objects)
                approved = cli_integration(cli, origin, provider, repo, 7, "authorize", task,
                                           maintainer, "phase-child-authorize")
            else:
                approved = send("POST", route + "/integration-authorizations", authorization, actor=7)
            lease = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "authorization_event_id": approved["event_id"], "lease_seconds": 60,
                "expected_generation": 0, "idempotency_key": "phase-child-claim",
            }
            progress(approved=False)
            send("POST", route + "/integration-leases", lease, actor=8, expect=409)
            progress(approved=True)
            claimed = send("POST", route + "/integration-leases", lease, actor=8)
            result = record_body(digest, revision, integrator, pull, approved, claimed, objects, "phase-child-result")
            progress(approved=False)
            send("POST", route + "/integrations", result, actor=8, expect=409)
            progress(approved=True)
            if cli:
                fixture_provider(state, artifact, objects, merged_at=result["proof"]["reported_merged_at"])
                record_args = ("--authorization-event", approved["event_id"],
                               "--lease-generation", str(claimed["generation"]), "--repo", str(repo))
                integrated = cli_integration(cli, origin, provider, repo, 8, "record", task,
                                             integrator, "phase-child-result", *record_args)
            else:
                integrated = send("POST", route + "/integrations", result, actor=8)
            assert integrated["to_state"] == BUILD + "closeout-ready"
            node(send, "dependent-child", "/task/dependent-child/")
            send("POST", PROJECT + "/edges", {"from_id": "dependent-child", "to_id": task, "kind": "depends_on"}, expect=201)
            closeout = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "integration_event_id": integrated["event_id"], "merge_commit": objects["merge_commit"],
                "idempotency_key": "phase-child-closeout",
            }
            progress(approved=False)
            send("POST", route + "/closeout", closeout, actor=8, expect=409)
            assert "dependent-child" not in {row["id"] for row in send("GET", PROJECT + "/tasks/ready")}
            progress(approved=True)
            send("POST", route + "/closeout", {**closeout, "workflow_digest": CHANGED_HEAD_PREVIEW_DIGEST},
                 actor=8, expect=409)
            send("POST", route + "/closeout", {**closeout, "expected_revision": revision + 1},
                 actor=8, expect=409)
            if cli:
                closeout_args = (
                    "integration", "closeout", task, "--attempt", "1", "--grant", integrator,
                    "--operation-key", "phase-child-closeout", "--work-revision", str(revision),
                    "--integration-event", integrated["event_id"], "--merge-commit", objects["merge_commit"],
                )
                closed = workflow_cli(cli, origin, repo, 8, *closeout_args)
            else:
                closed = send("POST", route + "/closeout", closeout, actor=8)
            assert closed["to_state"] == BUILD + "done"
            assert closed["workflow_digest"] == digest

        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            if cli:
                provider_reads = (provider / "requests").read_text()
                assert cli_integration(cli, origin, provider, repo, 8, "record", task,
                                       integrator, "phase-child-result", *record_args) == integrated
                assert (provider / "requests").read_text() == provider_reads
                assert workflow_cli(cli, origin, repo, 8, *closeout_args) == closed
                assert workflow_cli(cli, origin, repo, 8, *closeout_args, "--workflow-digest", digest) == closed
            else:
                assert send("POST", route + "/closeout", closeout, actor=8) == closed
                assert send("POST", route + "/integrations", result, actor=8) == integrated
            assert send("GET", workflow)["workflow"]["owning_phase"] == accepted["workflow"]["owning_phase"]
            assert sum(row["id"] == "dependent-child" for row in send("GET", PROJECT + "/tasks/ready")) == 1
    print("Signed phase child retained exact ownership through prerequisite changes, integration and terminal replay")


def invalidate_while_blocked(host, options, signer, digest):
    task = "blocked-phase-child-invalidation"
    with TemporaryDirectory(prefix="phase-child-revocation-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest, phase=False)
            owner = phase(send, "release", BRANCH)
            producer = phase(send, "producer", "/task/producer-scope/")
            progress = set_prerequisite(send, owner, producer)
            path = node(send, task)
            send("POST", path + "/accept", {
                "workflow_digest": digest, "enrollment_issuer": ISSUER,
                "integration_target": TARGET, "owning_phase_id": "release",
            })
            progress(approved=True)
            repo = Path(state) / "git"
            artifact, _ = squash_fixture(repo)
            route, revision, (artifact_event, ontology, technical) = review_accepted_attempt(send, task, digest, artifact)
            maintainer = designate(send, task, "maintainer", MAINTAINER)
            pull = {
                "id": "9007199254740995", "number": "7", "base_repository_id": TARGET["repository_id"],
                "head_repository_id": TARGET["repository_id"], "target_ref": TARGET["ref"],
                "base": artifact["base"], "head": artifact["head"], "state": "open",
            }
            auth = send("POST", route + "/integration-authorizations", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "idempotency_key": "authorize-before-suspension", "artifact_event_id": artifact_event,
                "ontology_event_id": ontology, "technical_event_id": technical, "pull_request": pull,
            }, actor=7)
            progress(approved=False)
            endpoint = route + "/integration-invalidations"
            observation = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "authorization_event_id": auth["event_id"], "idempotency_key": "revoke-while-blocked",
                "pull_request": {**pull, "head": new_pr_head(repo), "draft": False, "merged": False},
            }
            invalidated = send("POST", endpoint, observation, actor=7)
            assert invalidated["to_state"] == BUILD + "rework-enrollment"
        with host(state, **options) as origin:
            assert signed(origin, signer, "POST", endpoint, observation, actor=7) == invalidated
    print("A scoped changed-head invalidation still fences the prior authorization while phase advancement is blocked")


def previous_standalone(host, options, signer, previous):
    task = "standalone-previous-schema"
    with TemporaryDirectory(prefix="phase-child-v35-upgrade-") as state:
        with host(state, crash_on_exit=True, **previous) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            digest = CHANGED_HEAD_PREVIEW_DIGEST
            bootstrap(send, digest=digest, phase=False)
            repo = Path(state) / "git"
            artifact, _ = squash_fixture(repo)
            route, revision, maintainer, _, pull, authorization, _ = setup_authorized_attempt(send, task, digest, artifact)
            endpoint = route + "/integration-invalidations"
            request = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "authorization_event_id": authorization["event_id"], "idempotency_key": "archived-invalidation",
                "pull_request": {**pull, "head": new_pr_head(repo), "draft": False, "merged": False},
            }
            archived = send("POST", endpoint, request, actor=7)
        check_schema_version(state, 35)
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("POST", endpoint, request, actor=7) == archived
            result = send("GET", route.rsplit("/attempts/", 1)[0])
            assert result["workflow"]["state"] == BUILD + "rework-enrollment"
            assert "owning_phase" not in result["workflow"]
            send("POST", PROJECT + "/phases", {"id": "cannot-rebind", "path": BRANCH + task + "/"}, expect=409)
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print("Schema 35 to 36 preserved the exact preview.10 invalidation and its standalone ownership")


def profile(host, options, signer, digest, tasks):
    elapsed = []
    depth = 4
    with TemporaryDirectory(prefix="phase-child-profile-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=digest, phase=False)
        branch = BRANCH
        for index in range(depth):
            owner = f"phase-{index}"
            branch += owner + "/"
            phase(send, owner, branch)
        acceptance = {"workflow_digest": digest, "enrollment_issuer": ISSUER, "integration_target": TARGET,
                      "owning_phase_id": owner}
        for index in range(tasks):
            task = f"phase-child-{index:03}"
            endpoint = node(send, task, branch + task + "/") + "/accept"
            start = perf_counter_ns()
            receipt = send("POST", endpoint, acceptance)
            elapsed.append((perf_counter_ns() - start) / 1_000_000)
            assert receipt["workflow"]["owning_phase"]["id"] == owner
    print(json.dumps({"tasks": tasks, "timed_signed_acceptances": len(elapsed), "enclosing_phases": depth,
                      "p95_ms": sorted(elapsed)[math.ceil(.95 * len(elapsed)) - 1]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("digest")
    parser.add_argument("--legacy-request", action="store_true")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--previous-config", type=Path)
    parser.add_argument("--profile", type=int, metavar="TASKS")
    args = parser.parse_args()
    config = args.host_config.resolve()
    host, options = {"native": (native, {"executable": config}), "worker": (worker, {"config": config})}[args.host]
    signer = args.signer.resolve()
    if args.profile is not None:
        if not 1 <= args.profile <= 32:
            parser.error("--profile requires 1 to 32 tasks")
        profile(host, options, signer, args.digest, args.profile)
    else:
        exercise(host, options, signer, args.digest, legacy_request=args.legacy_request,
                 cli=args.cli.resolve() if args.cli else None)
        if not args.legacy_request:
            invalidate_while_blocked(host, options, signer, args.digest)
        if args.previous_config:
            (option,) = options
            previous_standalone(host, options, signer, {option: args.previous_config.resolve()})
