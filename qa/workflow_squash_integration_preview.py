"""Use a real Git squash fixture against a signed local workflow host."""

import argparse
import hashlib
import json
import math
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns, sleep, time

from run import native, worker
from workflow_build_dispatch_preview import (
    actor_race, claim_body, commit_body, create_task as create_build_task, dispatch_body, start_body,
)
from workflow_hold_preview import DELEGATOR, cli_hold as workflow_cli
import workflow_integration_preview as classic
from workflow_integration_preview import INTEGRATOR, MAINTAINER, TARGET, cli_integration, designate, fixture_provider, git
from workflow_rework_profile import (
    BRANCH, BUILD, ISSUER, PHASE_REVIEWER, PROJECT, WORKFLOW, bootstrap, enroll_initial_attempt, review_request, signed,
)
from workflow_role_preview import CURRENT_PREVIEW_SCHEMA, check_schema_version

BUILD_DISPATCH_DIGEST = "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254"
VERIFICATION = "githubSingleParentReviewedTreeAttestation"


def squash_fixture(repo, *, padding=0):
    repo.mkdir()
    git(repo, "init", "--quiet", "--object-format=sha1", "--initial-branch=main")
    file = repo / "artifact.txt"
    file.write_text("Base work\n")
    git(repo, "add", "artifact.txt")
    git(repo, "commit", "--quiet", "-m", "base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    git(repo, "switch", "--quiet", "-c", "reviewed")
    file.write_text("Base work\nReviewed first change\n")
    git(repo, "commit", "--quiet", "-am", "reviewed first")
    file.write_text("Base work\nReviewed first change\nReviewed second change\n" + ("x" * padding + "\n" if padding else ""))
    git(repo, "commit", "--quiet", "-am", "reviewed second")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    reviewed_tree = git(repo, "rev-parse", "HEAD^{tree}").decode().strip()
    patch = git(repo, "diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
                "--no-color", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", base, head, "--")
    git(repo, "switch", "--quiet", "main")
    git(repo, "merge", "--quiet", "--squash", "reviewed")
    git(repo, "commit", "--quiet", "-m", "synthetic provider squash")
    squash = git(repo, "rev-parse", "HEAD").decode().strip()
    tree = git(repo, "rev-parse", "HEAD^{tree}").decode().strip()
    assert squash != head and tree == reviewed_tree
    assert git(repo, "rev-list", "--parents", "-n", "1", squash).decode().split() == [squash, base]
    git(repo, "commit", "--quiet", "--allow-empty", "-m", "later target tip")
    tip = git(repo, "rev-parse", "HEAD").decode().strip()
    artifact = {"base": base, "head": head, "patch": patch.decode(), "sha256": hashlib.sha256(patch).hexdigest()}
    proof = {"merge_commit": squash, "first_parent": base, "merge_parent_count": 1, "merge_tree": tree,
             "reviewed_head_tree": reviewed_tree, "target_tip": tip, "target_contains_merge": True}
    return artifact, proof


def approved_attempt(send, task, digest, artifact, *, client=None):
    base = PROJECT + "/tasks/" + task
    send("POST", PROJECT + "/nodes", {"id": task, "path": BRANCH + task + "/", "title": "Reviewed squash"}, expect=201)
    accept = {"workflow_digest": digest, "enrollment_issuer": ISSUER}
    send("POST", base + "/accept", accept, expect=400)
    send("POST", base + "/accept", {"workflow_digest": digest, "integration_target": TARGET}, expect=400)
    accepted = send("POST", base + "/accept", {**accept, "integration_target": TARGET})
    assert accepted["workflow"]["integration_target"] == TARGET
    return review_accepted_attempt(send, task, digest, artifact, client=client)


def review_accepted_attempt(send, task, digest, artifact, *, client=None):
    path, revision, grant, enrolled = enroll_initial_attempt(send, task, digest=digest)
    claim = send("POST", path + "/leases", claim_body(digest, revision, grant, 1, 0, "build-lease"), actor=3)
    route = path + "/attempts/1"
    if client:
        cli, origin, repo = client
        workflow_cli(cli, origin, repo, 3, "build", "start", "--task", task, "--attempt", "1",
                     "--grant", grant, "--work-revision", str(revision), "--lease-generation",
                     str(claim["generation"]), "--lease-event", claim["event_id"], "--key", "start",
                     "--workflow-digest", digest)
    else:
        send("POST", route + "/start", start_body(digest, revision, grant, claim, "start"), actor=3)
    built = send("POST", route + "/events", commit_body(digest, revision, grant, claim, artifact, "commit"), actor=3)
    assert built["to_state"] == BUILD + "artifact-committed"
    if client:
        dispatched = workflow_cli(cli, origin, repo, 2, "build", "dispatch", "--task", task, "--attempt", "1",
                                  "--grant", "phase-reviewer", "--work-revision", str(revision),
                                  "--artifact-event", built["event_id"], "--artifact-sha256", artifact["sha256"],
                                  "--key", "dispatch", "--workflow-digest", digest)
        assert dispatched["artifact_event"] == built["event_id"]
    else:
        send("POST", route + "/dispatch", dispatch_body(digest, revision, built, artifact, "dispatch"), actor=2)
    actor, body = review_request(send, path, revision, 1, enrolled, artifact, built, digest=digest)
    ontology = send("POST", route + "/reviews", body, actor=actor)
    actor, body = review_request(send, path, revision, 1, enrolled, artifact, built, ontology=ontology, digest=digest)
    technical = send("POST", route + "/reviews", body, actor=actor)
    assert technical["to_state"] == BUILD + "integration-ready"
    assert "task_authorization" not in send("GET", path)
    return route, revision, (built["event_id"], ontology["event_id"], technical["event_id"])


def exercise(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-reviewed-squash-") as state:
        task = "reviewed-squash"
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest, phase=False)
            artifact, git_proof = squash_fixture(Path(state) / "local-objects")
            route, revision, events = approved_attempt(send, task, digest, artifact)
            maintainer = designate(send, task, "maintainer", MAINTAINER)
            integrator = designate(send, task, "integrator", INTEGRATOR)
            pull = {"id": "9007199254740995", "number": "7", "base_repository_id": TARGET["repository_id"],
                    "head_repository_id": TARGET["repository_id"], "target_ref": TARGET["ref"],
                    "base": artifact["base"], "head": artifact["head"], "state": "open"}
            auth_body = {"workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                         "idempotency_key": "approve-reviewed-squash", "artifact_event_id": events[0],
                         "ontology_event_id": events[1], "technical_event_id": events[2], "pull_request": pull}
            delegated_phase = "dispatcher-delegable-approve"
            send("POST", PROJECT + "/grants", {
                "id": delegated_phase, "parent_id": "root-task", "recipient": PHASE_REVIEWER,
                "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": True,
            }, expect=201)
            related = {}
            for kind in ("maintainer", "integrator"):
                grant = f"dispatchers-delegated-{kind}"
                send("POST", PROJECT + "/grants", {
                    "id": grant, "parent_id": delegated_phase, "recipient": DELEGATOR,
                    "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
                }, actor=2, expect=201)
                send("POST", PROJECT + "/workflow/integration-authority", {"task": task, "grant": grant, "kind": kind})
                related[kind] = grant
                send("GET", route + f"/integration-context/{kind}/{grant}", actor=9, expect=403)
            send("POST", route + "/integration-authorizations",
                 {**auth_body, "grant_id": related["maintainer"], "idempotency_key": "related-auth-denied"},
                 actor=9, expect=403)
            dispatcher_claim = f"{task}-dispatchers-integrator-leaf"
            send("POST", PROJECT + "/grants", {"id": dispatcher_claim, "parent_id": "root-task",
                 "recipient": PHASE_REVIEWER, "branch": BRANCH + task + "/",
                 "actions": ["read", "approve"], "delegable": False}, expect=201)
            send("POST", PROJECT + "/workflow/integration-authority",
                 {"task": task, "grant": dispatcher_claim, "kind": "integrator"})
            auth = send("POST", route + "/integration-authorizations", auth_body, actor=7)
            claim_body = {"workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                          "authorization_event_id": auth["event_id"], "lease_seconds": 30,
                          "expected_generation": 0, "idempotency_key": "integrator-squash-lease"}
            send("POST", route + "/integration-leases",
                 {**claim_body, "grant_id": dispatcher_claim, "idempotency_key": "dispatcher-lease-denied"},
                 actor=2, expect=403)
            send("POST", route + "/integration-leases",
                 {**claim_body, "grant_id": related["integrator"], "idempotency_key": "related-lease-denied"},
                 actor=9, expect=403)
            path = route.rsplit("/attempts/", 1)[0]
            [dispatch] = send("GET", path)["artifact_dispatches"]
            scoped = send("GET", route + f"/integration-context/integrator/{integrator}", actor=8)
            assert scoped["dispatch_event_id"] == dispatch["event_id"]
            lease_key, lease = actor_race(lambda key: send("POST", route + "/integration-leases",
                {**claim_body, "idempotency_key": key}, actor=8, expect=(200, 409)))
            claim_body["idempotency_key"] = lease_key
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("POST", route + "/integration-authorizations", auth_body, actor=7) == auth
            assert send("POST", route + "/integration-leases", claim_body, actor=8) == lease
            merged_at = auth["recorded_at"] // 1_000_000 + 1
            sleep(max(0, merged_at - time() + 0.02))
            proof = {**git_proof, "pull_request_id": pull["id"], "pull_request_number": pull["number"],
                     "base_repository_id": pull["base_repository_id"], "head_repository_id": pull["head_repository_id"],
                     "target_ref": pull["target_ref"], "head": pull["head"], "verification": VERIFICATION,
                     "reported_merged_at": merged_at}
            result = {"workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                      "authorization_event_id": auth["event_id"], "lease_generation": lease["generation"],
                      "idempotency_key": "verified-squash", "proof": proof}
            endpoint = route + "/integrations"
            send("POST", endpoint, {**result, "grant_id": related["integrator"], "idempotency_key": "related-result"},
                 actor=9, expect=403)
            send("POST", endpoint, {**result, "proof": {**proof, "second_parent": None}}, actor=8, expect=400)
            send("POST", endpoint, {**result, "proof": {**proof, "merge_parent_count": 2}}, actor=8, expect=400)
            send("POST", endpoint, {**result, "proof": {**proof, "verification": "githubMergeCommitAttestation",
                                                       "merge_parent_count": 2, "second_parent": proof["head"]}},
                 actor=8, expect=400)
            for duplicate in (proof["head"], proof["first_parent"]):
                send("POST", endpoint, {**result, "proof": {**proof, "merge_commit": duplicate}}, actor=8, expect=400)
            send("POST", endpoint, {**result, "proof": {**proof, "head": "e" * 40}}, actor=8, expect=409)
            send("POST", endpoint, {**result, "proof": {**proof, "target_ref": "refs/heads/different"}}, actor=8, expect=409)
            send("POST", endpoint, {**result, "proof": {**proof, "first_parent": "c" * 40}}, actor=8, expect=409)
            result_key, receipt = actor_race(lambda key: send("POST", endpoint,
                {**result, "idempotency_key": key}, actor=8, expect=(200, 409)))
            result["idempotency_key"] = result_key
            assert receipt["to_state"] == BUILD + "closeout-ready"
            assert receipt["proof"]["merge_commit"] == git_proof["merge_commit"]
            assert "second_parent" not in receipt["proof"]
            assert receipt["proof"]["verification"] == VERIFICATION
        with host(state, **options) as origin:
            assert signed(origin, signer, "POST", endpoint, result, actor=8) == receipt
            lookup = route + f"/integration-receipts/integrator/{integrator}/{result_key}"
            assert signed(origin, signer, "GET", lookup, actor=8) == receipt
            assert signed(origin, signer, "GET", route.rsplit("/attempts/", 1)[0])["workflow"]["state"] == BUILD + "closeout-ready"

    print("Signed reviewed single-parent evidence composed start, dispatch, independent reviews and merge observation")
    print("Competing integration claims and receipt submissions had one winner each")


def blocked_dependency(host, options, signer, digest):
    with TemporaryDirectory(prefix="single-parent-dependency-") as state:
        task = "blocked-single-parent"
        dependency = "open-required-work"
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest, phase=False)
            send("POST", PROJECT + "/nodes",
                 {"id": dependency, "path": BRANCH + dependency + "/", "title": "Still open"}, expect=201)
            artifact, objects = squash_fixture(Path(state) / "objects")
            route, revision, events = approved_attempt(send, task, digest, artifact)
            maintainer = designate(send, task, "maintainer", MAINTAINER)
            integrator = designate(send, task, "integrator", INTEGRATOR)
            pull = {"id": "11", "number": "7",
                    "base_repository_id": TARGET["repository_id"], "head_repository_id": TARGET["repository_id"],
                    "target_ref": TARGET["ref"], "base": artifact["base"], "head": artifact["head"], "state": "open"}
            auth = send("POST", route + "/integration-authorizations", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "idempotency_key": "authorize", "artifact_event_id": events[0],
                "ontology_event_id": events[1], "technical_event_id": events[2], "pull_request": pull,
            }, actor=7)
            lease = send("POST", route + "/integration-leases", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "authorization_event_id": auth["event_id"], "lease_seconds": 120,
                "expected_generation": 0, "idempotency_key": "lease",
            }, actor=8)
        # Inject an inconsistent prerequisite in this disposable database to model
        # authority changing after consent. Normal reviewed node edits are fenced.
        paths = set(Path(state).rglob("*.sqlite")) | set(Path(state).rglob("*.sqlite3"))
        for database in paths:
            with closing(sqlite3.connect(database)) as db:
                if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='workflow_attempt_single_parent_integration_receipts'").fetchone():
                    continue
                db.execute("PRAGMA foreign_keys = ON")
                db.execute("INSERT INTO edges(from_id,to_id,kind) VALUES(?,?,'depends_on')", (task, dependency))
                db.commit()
                break
        else:
            raise AssertionError("Could not find the integration project database")
        merged_at = auth["recorded_at"] // 1_000_000 + 1
        sleep(max(0, merged_at - time() + .02))
        proof = {**objects, "pull_request_id": pull["id"], "pull_request_number": pull["number"],
                 "base_repository_id": pull["base_repository_id"], "head_repository_id": pull["head_repository_id"],
                 "target_ref": pull["target_ref"], "head": pull["head"], "verification": VERIFICATION,
                 "reported_merged_at": merged_at}
        body = {"workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "authorization_event_id": auth["event_id"], "lease_generation": lease["generation"],
                "idempotency_key": "same-result-after-repair", "proof": proof}
        with host(state, crash_on_exit=True, **options) as origin:
            rejection = signed(origin, signer, "POST", route + "/integrations", body, actor=8, expect=409)
            assert rejection["error"] == "workflow phase or task prerequisite is blocked"
            status = signed(origin, signer, "GET", route.rsplit("/attempts/", 1)[0])
            integration = next(step for step in status["steps"] if step["transition"] == BUILD + "integrate-transition")
            assert integration["unavailable"] == "prerequisite_blocked"
        with closing(sqlite3.connect(database)) as db:
            db.execute("DELETE FROM edges WHERE from_id=? AND to_id=?", (task, dependency))
            db.commit()
        with host(state, **options) as origin:
            result = signed(origin, signer, "POST", route + "/integrations", body, actor=8)
            assert result["to_state"] == BUILD + "closeout-ready"
    print("The signed result was blocked while its prerequisite was incomplete and applied on exact retry")



def signed_cli(host, options, signer, digest, cli):
    task = "single-parent-cli"
    with TemporaryDirectory(prefix="workflow-single-parent-cli-") as state:
        repo = Path(state) / "repo"
        artifact, objects = squash_fixture(repo)
        fixture = fixture_provider(state, artifact, objects)
        requests = fixture / "requests"
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest, phase=False)
            route, revision, _ = approved_attempt(send, task, digest, artifact, client=(cli, origin, repo))
            maintainer = designate(send, task, "maintainer", MAINTAINER)
            integrator = designate(send, task, "integrator", INTEGRATOR)
            authorization = cli_integration(cli, origin, fixture, repo, 7, "authorize", task, maintainer,
                                            "single-parent-cli-authorization")
            assert authorization["workflow_digest"] == digest
            lease = send("POST", route + "/integration-leases", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "authorization_event_id": authorization["event_id"], "lease_seconds": 60,
                "expected_generation": 0, "idempotency_key": "single-parent-cli-lease"}, actor=8)
        with host(state, crash_on_exit=True, **options) as origin:
            seen = requests.read_text()
            assert cli_integration(cli, origin, fixture, repo, 7, "authorize", task, maintainer,
                                   "single-parent-cli-authorization") == authorization
            assert requests.read_text() == seen
            merged_at = authorization["recorded_at"] // 1_000_000 + 1
            sleep(max(0, merged_at - time() + .02))
            fixture_provider(state, artifact, objects, merged_at)
            args = ("--authorization-event", authorization["event_id"],
                    "--lease-generation", str(lease["generation"]), "--repo", str(repo))
            receipt = cli_integration(cli, origin, fixture, repo, 8, "record", task, integrator,
                                      "single-parent-cli-result", *args)
            assert receipt["proof"]["merge_commit"] == objects["merge_commit"]
            assert receipt["proof"]["verification"] == VERIFICATION
            assert "second_parent" not in receipt["proof"]
        with host(state, **options) as origin:
            seen = requests.read_text()
            assert cli_integration(cli, origin, fixture, repo, 8, "record", task, integrator,
                                   "single-parent-cli-result", *args) == receipt
            assert requests.read_text() == seen
    print("Real CLI signed preview.8 build start and dispatch, then verified local Git and simulated read-only GitHub evidence")
    print("Real CLI replayed original authorization and merge evidence after both host deaths")


def check_upgrade(host, options, old_options, signer, digest):
    with TemporaryDirectory(prefix="single-parent-integration-upgrade-") as state:
        with host(state, crash_on_exit=True, **old_options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=classic.DIGEST, phase=False)
            artifact, objects = classic.git_fixture(Path(state) / "classic-objects")
            old_task = "classic-pinned-before-v33"
            route, revision, *events = classic.approved_attempt(send, old_task, artifact)
            maintainer = designate(send, old_task, "maintainer", MAINTAINER)
            integrator = designate(send, old_task, "integrator", INTEGRATOR)
            _, auth = classic.authorize(send, route, revision, events, artifact, maintainer)
            _, lease = classic.claim(send, route, revision, integrator, auth)
            sleep(max(0, auth["recorded_at"] // 1_000_000 + 1 - time() + .02))
            classic_body = classic.result_body(revision, integrator, auth, lease, objects)
            old_result = send("POST", route + "/integrations", classic_body, actor=8)
            send("POST", PROJECT + "/workflow/activations",
                 {"workflow": WORKFLOW, "digest": BUILD_DISPATCH_DIGEST, "expected_generation": 1,
                  "idempotency_key": "keep-an-active-v32-build"})
            send("POST", PROJECT + "/phases",
                 {"id": "upgrade-build", "path": BRANCH + "active-before-v33/"}, expect=201)
            path, revision, grant, _ = create_build_task(send, "active-before-v33", BUILD_DISPATCH_DIGEST)
            claim = send("POST", path + "/leases",
                         claim_body(BUILD_DISPATCH_DIGEST, revision, grant, 1, 0, "active-v32-lease"), actor=3)
            start = start_body(BUILD_DISPATCH_DIGEST, revision, grant, claim, "active-v32-start")
            target = path + "/attempts/1"
            prior_start = send("POST", target + "/start", start, actor=3)
            prior_status = send("GET", path)
        check_schema_version(state, 32)
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("GET", path) == prior_status
            assert send("POST", target + "/start", start, actor=3) == prior_start
            assert send("POST", route + "/integrations", classic_body, actor=8) == old_result
            assert old_result["proof"]["second_parent"] == artifact["head"]
            send("POST", PROJECT + "/workflow/activations",
                 {"workflow": WORKFLOW, "digest": digest, "expected_generation": 2,
                  "idempotency_key": "activate-single-parent-preview"})
            assert send("GET", path) == prior_status
            status = send("POST", target + "/events",
                          commit_body(BUILD_DISPATCH_DIGEST, revision, grant, claim, artifact, "active-v32-commit"),
                          actor=3)
            assert status["to_state"] == BUILD + "artifact-committed"
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print(f"Schema v32→{CURRENT_PREVIEW_SCHEMA} preserved the exact classic proof and an active preview.7 builder")


def profile(host, options, signer, digest):
    count = 16
    samples = {name: [] for name in ("authorize", "claim", "record")}
    with TemporaryDirectory(prefix="single-parent-integration-profile-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        def timed(name, endpoint, body, actor):
            started = perf_counter_ns()
            response = send("POST", endpoint, body, actor=actor)
            samples[name].append((perf_counter_ns() - started) / 1_000_000)
            return response

        bootstrap(send, digest=digest, phase=False)
        artifact, objects = squash_fixture(Path(state) / "profile-objects")
        waiting = []
        for number in range(count):
            task = f"single-parent-profile-{number}"
            route, revision, events = approved_attempt(send, task, digest, artifact)
            maintainer = designate(send, task, "maintainer", MAINTAINER)
            integrator = designate(send, task, "integrator", INTEGRATOR)
            pull = {"id": str(9007199254740995 + number), "number": str(7 + number),
                    "base_repository_id": TARGET["repository_id"], "head_repository_id": TARGET["repository_id"],
                    "target_ref": TARGET["ref"], "base": artifact["base"], "head": artifact["head"], "state": "open"}
            auth = timed("authorize", route + "/integration-authorizations", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": maintainer,
                "idempotency_key": "profile-authorize", "artifact_event_id": events[0],
                "ontology_event_id": events[1], "technical_event_id": events[2], "pull_request": pull}, actor=7)
            lease = timed("claim", route + "/integration-leases", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "authorization_event_id": auth["event_id"], "lease_seconds": 300,
                "expected_generation": 0, "idempotency_key": "profile-lease"}, actor=8)
            assert lease["expires_at"] - lease["recorded_at"] == 300_000_000
            waiting.append((route, revision, integrator, pull, auth, lease))
        merged_at = max(item[4]["recorded_at"] // 1_000_000 for item in waiting) + 1
        sleep(max(0, merged_at - time() + .02))
        for route, revision, integrator, pull, auth, lease in waiting:
            proof = {**objects, "pull_request_id": pull["id"], "pull_request_number": pull["number"],
                     "base_repository_id": pull["base_repository_id"], "head_repository_id": pull["head_repository_id"],
                     "target_ref": pull["target_ref"], "head": pull["head"], "verification": VERIFICATION,
                     "reported_merged_at": merged_at}
            timed("record", route + "/integrations", {
                "workflow_digest": digest, "expected_revision": revision, "grant_id": integrator,
                "authorization_event_id": auth["event_id"], "lease_generation": lease["generation"],
                "idempotency_key": "profile-record", "proof": proof}, actor=8)
    print(json.dumps({"tasks": count, "signed_operations": count * 3, "seconds_per_lease": 300,
                      "p95_ms": {name: sorted(values)[math.ceil(.95 * count) - 1]
                                 for name, values in samples.items()}}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("digest")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--previous-host-config", type=Path)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    cfg = args.host_config.resolve()
    choices = {"native": (native, {"executable": cfg}), "worker": (worker, {"config": cfg})}
    host, options = choices[args.host]
    signer = args.signer.resolve()
    exercise(host, options, signer, args.digest)
    blocked_dependency(host, options, signer, args.digest)
    if args.cli:
        signed_cli(host, options, signer, args.digest, args.cli.resolve())
    if args.previous_host_config:
        old_options = {next(iter(options)): args.previous_host_config.resolve()}
        check_upgrade(host, options, old_options, signer, args.digest)
    if args.profile:
        profile(host, options, signer, args.digest)
