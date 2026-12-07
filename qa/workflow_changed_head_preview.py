"""Qualify signed invalidation of an exact integration authorization on local hosts."""

import argparse
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns, sleep, time

from run import native, worker
from workflow_build_dispatch_preview import actor_race, claim_body, commit_body, dispatch_body, start_body
from workflow_closeout_preview import prepare_closeout
from workflow_hold_preview import DELEGATOR
from workflow_integration_preview import (
    INTEGRATOR, MAINTAINER, TARGET, cli_integration, designate, fixture_provider, git,
)
from workflow_rework_profile import BRANCH, BUILD, PROJECT, bootstrap, grant_request, review_request, signed
from workflow_role_preview import CLOSEOUT_PREVIEW_DIGEST, CURRENT_PREVIEW_SCHEMA, check_schema_version
from workflow_squash_integration_preview import VERIFICATION, approved_attempt, squash_fixture


def setup_authorized_attempt(send, task, digest, artifact, *, lease_seconds=60):
    route, revision, events = approved_attempt(send, task, digest, artifact)
    maintainer = designate(send, task, "maintainer", MAINTAINER)
    integrator = designate(send, task, "integrator", INTEGRATOR)
    pull = {
        "id": "9007199254740995",
        "number": "7",
        "base_repository_id": TARGET["repository_id"],
        "head_repository_id": TARGET["repository_id"],
        "target_ref": TARGET["ref"],
        "base": artifact["base"],
        "head": artifact["head"],
        "state": "open",
    }
    authorization = send("POST", route + "/integration-authorizations", {
        "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
        "idempotency_key": "authorize", "artifact_event_id": events[0],
        "ontology_event_id": events[1], "technical_event_id": events[2], "pull_request": pull,
    }, actor=7)
    claim = send("POST", route + "/integration-leases", {
        "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
        "authorization_event_id": authorization["event_id"], "lease_seconds": lease_seconds,
        "expected_generation": 0, "idempotency_key": "claim",
    }, actor=8)
    return route, revision, maintainer, integrator, pull, authorization, claim


def record_body(digest, revision, integrator, pull, authorization, claim, objects, key):
    merged_at = authorization["recorded_at"] // 1_000_000 + 1
    sleep(max(0, merged_at - time() + .02))
    return {
        "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
        "authorization_event_id": authorization["event_id"], "lease_generation": claim["generation"],
        "idempotency_key": key, "proof": {
            **objects, "pull_request_id": pull["id"], "pull_request_number": pull["number"],
            "base_repository_id": pull["base_repository_id"], "head_repository_id": pull["head_repository_id"],
            "target_ref": pull["target_ref"], "head": pull["head"],
            "verification": VERIFICATION, "reported_merged_at": merged_at,
        },
    }


def replace_and_review(send, task, route, revision, digest, artifact, invalidation):
    path = route.rsplit("/attempts/", 1)[0]
    replacement = path + "/attempts/2"
    provision = grant_request(task, revision, digest=digest)
    basis = provision.pop("workflow_enrollment")
    basis.update(invalidated_attempt=1, invalidation_event_id=invalidation["event_id"],
                 next_attempt=2, expected_binding_generation=0)
    provision.update(workflow_rework=basis, idempotency_key="changed-head-replacement-provision")
    granted = send("POST", PROJECT + "/tasks/provision", provision, actor=6, expect=201)
    assert send("POST", PROJECT + "/tasks/provision", provision, actor=6, expect=201) == granted
    grant = next(grant["id"] for grant in granted["grants"] if grant["actions"] == ["claim"])
    enrollment = {
        "workflow_digest": digest, "expected_revision": revision,
        "expected_state": BUILD + "rework-enrollment", "enrollment_grant_id": grant,
        "invalidated_attempt": 1, "invalidation_event_id": invalidation["event_id"],
        "idempotency_key": "changed-head-replacement-enrollment",
    }
    send("POST", replacement + "/enroll", {**enrollment, "rejected_attempt": 1}, actor=3, expect=400)
    enrolled = send("POST", replacement + "/enroll", enrollment, actor=3)
    assert enrolled["invalidation_event_id"] == invalidation["event_id"]
    assert "rejection_event_id" not in enrolled
    assert send("POST", replacement + "/enroll", enrollment, actor=3) == enrolled

    lease = send("POST", path + "/leases", claim_body(digest, revision, grant, 2, 0, "replacement-lease"), actor=3)
    send("POST", replacement + "/start", start_body(digest, revision, grant, lease, "replacement-start"), actor=3)
    built = send("POST", replacement + "/events",
                 commit_body(digest, revision, grant, lease, artifact, "replacement-commit"), actor=3)
    send("POST", replacement + "/dispatch",
         dispatch_body(digest, revision, built, artifact, "replacement-dispatch"), actor=2)
    assert send("GET", path)["workflow"]["state"] == BUILD + "ontology-ready"
    actor, body = review_request(send, path, revision, 2, enrolled, artifact, built, digest=digest)
    ontology = send("POST", replacement + "/reviews", body, actor=actor)
    actor, body = review_request(send, path, revision, 2, enrolled, artifact, built, ontology=ontology, digest=digest)
    technical = send("POST", replacement + "/reviews", body, actor=actor)
    assert technical["to_state"] == BUILD + "integration-ready"
    return replacement, (built["event_id"], ontology["event_id"], technical["event_id"])


def new_pr_head(repo):
    git(repo, "switch", "--quiet", "reviewed")
    changed = repo / "artifact.txt"
    changed.write_text(changed.read_text() + "Changed after approval\n")
    git(repo, "commit", "--quiet", "-am", "replace approved head")
    return git(repo, "rev-parse", "HEAD").decode().strip()


def exercise(host, options, signer, digest, *, cli=None):
    task = "changed-reviewed-head"
    with TemporaryDirectory(prefix="workflow-head-change-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest, phase=False)
            repo = Path(state) / "git"
            artifact, objects = squash_fixture(repo)
            route, revision, maintainer, integrator, pull, authorization, claim = (
                setup_authorized_attempt(send, task, digest, artifact)
            )
            observed_head = new_pr_head(repo)
            assert observed_head != artifact["head"]
            endpoint = route + "/integration-invalidations"
            observation = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "authorization_event_id": authorization["event_id"], "idempotency_key": "observed",
                "pull_request": {**pull, "head": observed_head, "draft": False, "merged": False},
            }
            for patch in [
                {"head": artifact["head"]}, {"base": "f" * 40}, {"state": "closed"}, {"merged": True},
                {"draft": True}, {"head_repository_id": "3"}, {"target_ref": "refs/heads/elsewhere"},
                {"number": "8"}, {"id": "19"},
            ]:
                wrong = {**observation, "pull_request": {**observation["pull_request"], **patch}}
                send("POST", endpoint, wrong, actor=7, expect=409)
            send("POST", endpoint, {**observation, "grant_id": integrator}, actor=8, expect=403)
            if cli:
                fixture = fixture_provider(state, {**artifact, "head": observed_head}, objects)
                provider_pull = fixture / "pr.json"
                provider_pull.write_text(json.dumps({**json.loads(provider_pull.read_text()), "draft": False}))
                inspected = cli_integration(
                    cli, origin, fixture, repo, 8, "inspect", task, integrator, None,
                    "--authorization-event", authorization["event_id"])
                assert inspected["status"] == "open_changed" and inspected["observed_head"] == observed_head
                assert send("GET", route.rsplit("/attempts/", 1)[0])["integration_invalidations"] == []
                cli_args = ("--authorization-event", authorization["event_id"], "--observed-head", observed_head)
                receipt = cli_integration(cli, origin, fixture, repo, 7, "invalidate-head", task,
                                          maintainer, "observed", *cli_args)
            else:
                key, receipt = actor_race(lambda key: send("POST", endpoint,
                    {**observation, "idempotency_key": key}, actor=7, expect=(200, 409)))
                observation["idempotency_key"] = key
            assert receipt["to_state"] == BUILD + "rework-enrollment"
            assert receipt["old_head"] == artifact["head"] and receipt["observed_head"] == observed_head
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            if cli:
                provider_requests = (fixture / "requests").read_text()
                assert cli_integration(cli, origin, fixture, repo, 7, "invalidate-head", task,
                                       maintainer, "observed", *cli_args) == receipt
                assert (fixture / "requests").read_text() == provider_requests
            else:
                assert send("POST", endpoint, observation, actor=7) == receipt
            lookup = route + f"/integration-invalidation-receipts/{maintainer}/{observation['idempotency_key']}"
            assert send("GET", lookup, actor=7) == receipt
            send("GET", lookup, actor=8, expect=403)
            send("POST", endpoint, {**observation, "pull_request": {**observation["pull_request"], "head": "a" * 40}},
                 actor=7, expect=409)
            unavailable = send("POST", route + "/integration-leases", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "authorization_event_id": authorization["event_id"], "lease_seconds": 60,
                "expected_generation": claim["generation"], "idempotency_key": "claim-after-invalidation",
            }, actor=8, expect=409)
            assert unavailable.get("error")
            old_result = record_body(digest, revision, integrator, pull, authorization, claim, objects, "old-result")
            send("POST", route + "/integrations", old_result, actor=8, expect=409)
            path = route.rsplit("/attempts/", 1)[0]
            assert send("GET", path)["workflow"]["state"] == BUILD + "rework-enrollment"
            assert send("GET", path)["integration_invalidations"] == [receipt]
            replacement, events = replace_and_review(send, task, route, revision, digest, artifact, receipt)
            new_approval = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "idempotency_key": "approve-reviewed-return", "artifact_event_id": events[0],
                "ontology_event_id": events[1], "technical_event_id": events[2], "pull_request": pull,
            }
            send("POST", replacement + "/integration-authorizations",
                 {**new_approval, "technical_event_id": authorization["technical_event_id"]}, actor=7, expect=409)
            fresh = send("POST", replacement + "/integration-authorizations", new_approval, actor=7)
            lease_input = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "authorization_event_id": fresh["event_id"], "lease_seconds": 60, "expected_generation": 0,
                "idempotency_key": "claim-reviewed-return",
            }
            send("POST", replacement + "/integration-leases",
                 {**lease_input, "authorization_event_id": authorization["event_id"]}, actor=8, expect=409)
            latest = send("POST", replacement + "/integration-leases", lease_input, actor=8)
            apply = record_body(digest, revision, integrator, pull, fresh, latest, objects, "new-result")
            integrated = send("POST", replacement + "/integrations", apply, actor=8)
            assert integrated["to_state"] == BUILD + "closeout-ready"
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)
            send("POST", replacement + "/integration-invalidations",
                 {**observation, "authorization_event_id": fresh["event_id"], "idempotency_key": "after-integration"},
                 actor=7, expect=409)
            assert send("POST", replacement + "/integrations", apply, actor=8) == integrated
            terminal = send("POST", replacement + "/closeout", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "integration_event_id": integrated["event_id"], "merge_commit": objects["merge_commit"],
                "idempotency_key": "replacement-complete",
            }, actor=8)
            assert terminal["to_state"] == BUILD + "done"
    print("CLI observed and replayed the changed-head attestation without another provider call" if cli else
          "One changed-head attestation won, fenced the old integration and required fresh review of the returning SHA")


def result_race(host, options, signer, digest):
    with TemporaryDirectory(prefix="changed-head-result-race-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest, phase=False)
            repo = Path(state) / "git"
            artifact, objects = squash_fixture(repo)
            route, revision, maintainer, integrator, pull, authorization, claim = (
                setup_authorized_attempt(send, "race-head-with-merge", digest, artifact)
            )
            observation = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "authorization_event_id": authorization["event_id"], "idempotency_key": "racing-observation",
                "pull_request": {**pull, "head": new_pr_head(repo), "draft": False, "merged": False},
            }
            record = record_body(digest, revision, integrator, pull, authorization, claim, objects, "racing-result")
            attempts = {
                "first-delivery": (route + "/integration-invalidations", observation, 7),
                "second-delivery": (route + "/integrations", record, 8),
            }

            def deliver(key):
                endpoint, body, actor = attempts[key]
                return send("POST", endpoint, body, actor=actor, expect=(200, 409))

            key, winner = actor_race(deliver)
        with host(state, **options) as origin:
            endpoint, body, actor = attempts[key]
            assert signed(origin, signer, "POST", endpoint, body, actor=actor) == winner
            other = "second-delivery" if key == "first-delivery" else "first-delivery"
            endpoint, body, actor = attempts[other]
            signed(origin, signer, "POST", endpoint, body, actor=actor, expect=409)
    print("Concurrent changed-head and verified integration submissions produced one durable state advance")


def recover_existing_merge(host, options, signer, digest, cli):
    task, standby = "recover-merged-head", "standby-integration-recovery"
    with TemporaryDirectory(prefix="changed-head-merge-recovery-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest, phase=False)
            repo = Path(state) / "git"
            artifact, objects = squash_fixture(repo)
            route, revision, _, integrator, _, authorization, lease = setup_authorized_attempt(
                send, task, digest, artifact, lease_seconds=1)
            send("POST", PROJECT + "/grants", {
                "id": standby, "parent_id": "root-task", "recipient": DELEGATOR,
                "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
            }, expect=201)
            send("POST", PROJECT + "/workflow/integration-authority", {
                "task": task, "grant": standby, "kind": "integrator",
            })
            fixture = fixture_provider(state, artifact, objects)
            provider_pull = fixture / "pr.json"
            provider_pull.write_text(json.dumps({**json.loads(provider_pull.read_text()), "draft": False}))
            authorization_args = ("--authorization-event", authorization["event_id"])
            unchanged = cli_integration(cli, origin, fixture, repo, 8, "inspect", task, integrator, None, *authorization_args)
            assert unchanged["status"] == "open_unchanged"
        merge_second = authorization["recorded_at"] // 1_000_000 + 1
        sleep(max(0, merge_second - time() + .02, lease["expires_at"] / 1_000_000 - time() + .02))
        fixture_provider(state, artifact, objects, merged_at=merge_second)
        provider_pull.write_text(json.dumps({**json.loads(provider_pull.read_text()), "draft": False}))
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            inspected = cli_integration(cli, origin, fixture, repo, 9, "inspect", task, standby, None, *authorization_args)
            assert inspected["status"] == "merged_record_required"
            assert inspected["merge_commit"] == objects["merge_commit"]
            renewed = send("POST", route + "/integration-leases", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": standby,
                "authorization_event_id": authorization["event_id"], "lease_seconds": 60,
                "expected_generation": lease["generation"], "idempotency_key": "recover-expired-integration",
            }, actor=9)
            assert renewed["generation"] == lease["generation"] + 1
            cli_args = (*authorization_args, "--lease-generation", str(renewed["generation"]), "--repo", str(repo))
            integrated = cli_integration(cli, origin, fixture, repo, 9, "record", task,
                                         standby, "recovered-provider-merge", *cli_args)
            assert integrated["proof"]["merge_commit"] == objects["merge_commit"]
        with host(state, **options) as origin:
            requests = (fixture / "requests").read_text()
            assert cli_integration(cli, origin, fixture, repo, 9, "record", task,
                                   standby, "recovered-provider-merge", *cli_args) == integrated
            assert (fixture / "requests").read_text() == requests
    print("A standby inspected a provider-reported merge, claimed the next expired generation, verified Git and replayed")


def previous_closeout(host, options, signer, previous):
    with TemporaryDirectory(prefix="changed-head-v34-upgrade-") as state:
        task, dependent = "closed-on-v34", "dependent-on-v34"
        with host(state, crash_on_exit=True, **previous) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=CLOSEOUT_PREVIEW_DIGEST, phase=False)
            artifact, objects = squash_fixture(Path(state) / "git")
            route, revision, _, applied, closeout, _, _ = prepare_closeout(
                send, task, dependent, CLOSEOUT_PREVIEW_DIGEST, artifact, objects)
            endpoint = route + "/closeout"
            closed = send("POST", endpoint, closeout, actor=9)
        check_schema_version(state, 34)
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("POST", endpoint, closeout, actor=9) == closed
            completion = send("GET", PROJECT + f"/tasks/{task}/revision/{revision}")["completion"]
            assert completion["closeout_event_id"] == closed["event_id"]
            assert completion["integration_event_id"] == applied["event_id"]
            assert sum(node["id"] == dependent for node in send("GET", PROJECT + "/tasks/ready")) == 1
            workflow = send("GET", route.rsplit("/attempts/", 1)[0])
            assert workflow["workflow"]["state"] == BUILD + "done"
            assert "integration_invalidations" not in workflow
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print("Schema 34 to 35 preserves the exact preview.9 closeout receipt, completion and direct readiness")


def profile(host, options, signer, digest, tasks):
    elapsed = []
    with TemporaryDirectory(prefix="changed-head-profile-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=digest, phase=False)
        repo = Path(state) / "git"
        artifact, _ = squash_fixture(repo, padding=32_000)
        changed_head = new_pr_head(repo)
        patch_bytes = len(artifact["patch"].encode())
        assert 32_000 < patch_bytes <= 32 * 1024
        for index in range(tasks):
            route, revision, maintainer, _, pull, authorization, _ = setup_authorized_attempt(
                send, f"changed-head-{index:03}", digest, artifact)
            body = {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "authorization_event_id": authorization["event_id"], "idempotency_key": "profile-observation",
                "pull_request": {**pull, "head": changed_head, "draft": False, "merged": False},
            }
            start = perf_counter_ns()
            row = send("POST", route + "/integration-invalidations", body, actor=7)
            elapsed.append((perf_counter_ns() - start) / 1_000_000)
            assert row["to_state"] == BUILD + "rework-enrollment"
    print(json.dumps({"tasks": tasks, "timed_signed_invalidations": len(elapsed), "patch_bytes": patch_bytes,
                      "p95_ms": sorted(elapsed)[math.ceil(len(elapsed) * .95) - 1]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("digest")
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
        exercise(host, options, signer, args.digest)
        result_race(host, options, signer, args.digest)
        if args.cli:
            cli = args.cli.resolve()
            exercise(host, options, signer, args.digest, cli=cli)
            recover_existing_merge(host, options, signer, args.digest, cli)
        if args.previous_config:
            (option,) = options
            previous_closeout(host, options, signer, {option: args.previous_config.resolve()})
