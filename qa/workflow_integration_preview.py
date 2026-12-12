"""Run scoped integration evidence against a disposable signed-request host."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import sqlite3
import subprocess
from pathlib import Path
import tempfile
from threading import Barrier
import time

from run import native, worker
from workflow_role_preview import CURRENT_PREVIEW_SCHEMA, check_schema_version
from workflow_rework_profile import (
    BRANCH, BUILD, ISSUER, PROJECT, TECHNICAL, bootstrap, build_artifact, enroll_initial_attempt,
    enrollment_request, grant_request, initial_attempt, review_request, signed,
)


DIGEST = "40930aaffd1e6581b77c3e8d1dc90795ff029de67830e57132f38de1e430f524"
TARGET = {
    "provider": "github",
    "host": "github.com",
    "owner": "integration-fixtures",
    "repository": "classic",
    "repository_id": "9007199254740993",
    "ref": "refs/heads/main",
}


def admit(send, task="classic-merge"):
    base = PROJECT + "/tasks/" + task
    send("POST", PROJECT + "/nodes",
         {"id": task, "path": BRANCH + task + "/", "title": "Classic merge"}, expect=201)
    acceptance = {"workflow_digest": DIGEST, "enrollment_issuer": ISSUER}
    send("POST", base + "/accept", acceptance, expect=400)
    send("POST", base + "/accept",
         {**acceptance, "integration_target": {**TARGET, "ref": "refs/tags/main"}}, expect=400)
    accepted = send("POST", base + "/accept", {**acceptance, "integration_target": TARGET})
    assert accepted["workflow"]["digest"] == DIGEST
    assert accepted["workflow"]["integration_target"] == TARGET
    replay = send("POST", base + "/accept", {**acceptance, "integration_target": TARGET})
    assert replay["workflow"] == accepted["workflow"]
    send("POST", base + "/accept",
         {**acceptance, "integration_target": {**TARGET, "ref": "refs/heads/other"}}, expect=409)
    return base


MAINTAINER = "5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc"
INTEGRATOR = "2f01e5e15cca351daff3843fb70f3c2f0a1bdd05e5af888a67784ef3e10a2a01"


def git(repo, *args):
    env = {
        "PATH": os.environ["PATH"], "LC_ALL": "C", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_ATTR_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Fixture", "GIT_COMMITTER_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+00:00", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+00:00",
    }
    return subprocess.check_output(["git", "--no-pager", "-C", str(repo),
                                    "-c", "core.quotePath=true", "-c", "diff.suppressBlankEmpty=false",
                                    *args], env=env)


def git_fixture(repo):
    repo.mkdir()
    git(repo, "init", "--quiet", "--object-format=sha1", "--initial-branch=main")
    (repo / "file.txt").write_text("Base\n")
    git(repo, "add", "file.txt")
    git(repo, "commit", "--quiet", "-m", "base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    git(repo, "switch", "--quiet", "-c", "reviewed")
    (repo / "file.txt").write_text("Base\nReviewed\n")
    git(repo, "add", "file.txt")
    git(repo, "commit", "--quiet", "-m", "reviewed")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    patch = git(repo, "diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
                "--no-color", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", base, head, "--")
    git(repo, "switch", "--quiet", "main")
    git(repo, "merge", "--quiet", "--no-ff", "--no-edit", "reviewed")
    merge = git(repo, "rev-parse", "HEAD").decode().strip()
    tree = git(repo, "rev-parse", "HEAD^{tree}").decode().strip()
    git(repo, "commit", "--quiet", "--allow-empty", "-m", "advance target")
    tip = git(repo, "rev-parse", "HEAD").decode().strip()
    artifact = {"base": base, "head": head, "patch": patch.decode(), "sha256": hashlib.sha256(patch).hexdigest()}
    return artifact, {"merge_commit": merge, "first_parent": base, "second_parent": head,
                      "merge_parent_count": 2, "merge_tree": tree, "reviewed_head_tree": tree,
                      "target_tip": tip, "target_contains_merge": True}


def approved_attempt(send, task, artifact):
    admit(send, task)
    path, revision, grant, enrolled = enroll_initial_attempt(send, task, digest=DIGEST)
    artifact, built = build_artifact(send, path, revision, grant, 1, digest=DIGEST, artifact=artifact)
    route = path + "/attempts/1"
    actor, body = review_request(send, path, revision, 1, enrolled, artifact, built, digest=DIGEST)
    ontology = send("POST", route + "/reviews", body, actor=actor)
    actor, body = review_request(send, path, revision, 1, enrolled, artifact, built, digest=DIGEST,
                                 ontology=ontology)
    technical = send("POST", route + "/reviews", body, actor=actor)
    assert technical["to_state"] == BUILD + "integration-ready"
    return route, revision, built["event_id"], ontology["event_id"], technical["event_id"]


def designate(send, task, kind, recipient):
    grant = f"{task}-{kind}"
    send("POST", PROJECT + "/grants",
         {"id": grant, "parent_id": "root-task", "recipient": recipient, "branch": BRANCH + task + "/",
          "actions": ["read", "approve"], "delegable": False}, expect=201)
    assignment = {"task": task, "grant": grant, "kind": kind}
    send("POST", PROJECT + "/workflow/integration-authority?unexpected=1", assignment, expect=404)
    original = send("POST", PROJECT + "/workflow/integration-authority", assignment)
    assert send("POST", PROJECT + "/workflow/integration-authority", assignment) == original
    return grant


def durable_snapshot(state, task):
    paths = set(Path(state).rglob("*.sqlite")) | set(Path(state).rglob("*.sqlite3"))
    for path in paths:
        with sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True) as db:
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'workflow_task_integration_targets'").fetchone():
                continue
            return {
                "task": db.execute("SELECT id, task_open, accepted_at, accepted_by FROM nodes WHERE id = ?",
                                   (task,)).fetchall(),
                "phases": db.execute("SELECT * FROM workflow_phases ORDER BY id").fetchall(),
                "members": db.execute("SELECT * FROM workflow_phase_members ORDER BY phase_id, task_id").fetchall(),
                "prerequisites": db.execute("SELECT * FROM workflow_phase_prerequisites ORDER BY consumer_id, producer_id").fetchall(),
                "queue": db.execute("SELECT * FROM task_queue_dirty ORDER BY task_id").fetchall(),
            }
    raise AssertionError("Missing project SQLite database")


def authorize(send, route, revision, events, artifact, maintainer):
    auth = {"workflow_digest": DIGEST, "expected_revision": revision, "grant_id": maintainer,
            "idempotency_key": "allow-exact-pr", "artifact_event_id": events[0],
            "ontology_event_id": events[1], "technical_event_id": events[2],
            "pull_request": {"id": "9007199254740995", "number": "7",
                             "base_repository_id": TARGET["repository_id"],
                             "head_repository_id": TARGET["repository_id"], "target_ref": TARGET["ref"],
                             "base": artifact["base"], "head": artifact["head"], "state": "open"}}
    endpoint = route + "/integration-authorizations"
    send("POST", endpoint, {**auth, "grant_id": "root-task"}, expect=403)
    send("POST", endpoint, auth, actor=8, expect=403)
    send("POST", endpoint, {**auth, "technical_event_id": events[1]}, actor=7, expect=409)
    for field, value, status in [
        ("state", "closed", 400), ("id", "09", 400), ("id", "18446744073709551616", 400),
        ("base_repository_id", "9007199254740992", 409), ("head_repository_id", "2", 409),
        ("target_ref", "refs/heads/other", 409), ("head", "f" * 40, 409),
    ]:
        send("POST", endpoint, {**auth, "pull_request": {**auth["pull_request"], field: value}},
             actor=7, expect=status)
    send("POST", endpoint + "?unexpected=1", auth, actor=7, expect=404)
    approved = send("POST", endpoint, auth, actor=7)
    assert approved["pull_request"] == auth["pull_request"]
    assert approved["technical_event_id"] == events[2]
    assert send("POST", endpoint, auth, actor=7) == approved
    send("POST", endpoint, {**auth, "idempotency_key": "second-authorization"}, actor=7, expect=409)
    return auth, approved


def claim(send, route, revision, integrator, auth):
    body = {"workflow_digest": DIGEST, "expected_revision": revision, "grant_id": integrator,
            "authorization_event_id": auth["event_id"], "lease_seconds": 30,
            "expected_generation": 0, "idempotency_key": "observe-merge"}
    endpoint = route + "/integration-leases"
    send("POST", endpoint, {**body, "authorization_event_id": "wrong-event"}, actor=8, expect=409)
    send("POST", endpoint, {**body, "expected_generation": 1}, actor=8, expect=409)
    send("POST", endpoint + "?unexpected=1", body, actor=8, expect=404)
    lease = send("POST", endpoint, body, actor=8)
    assert lease["generation"] == 1
    assert lease["expires_at"] - lease["recorded_at"] == 30_000_000
    assert send("POST", endpoint, body, actor=8) == lease
    send("POST", endpoint, {**body, "idempotency_key": "competing-lease"}, actor=8, expect=409)
    return body, lease


def result_body(revision, integrator, auth, lease, objects):
    pr = auth["pull_request"]
    return {"workflow_digest": DIGEST, "expected_revision": revision, "grant_id": integrator,
            "authorization_event_id": auth["event_id"], "lease_generation": lease["generation"],
            "idempotency_key": "record-merge",
            "proof": {**objects, "pull_request_id": pr["id"], "pull_request_number": pr["number"],
                      "base_repository_id": pr["base_repository_id"], "head_repository_id": pr["head_repository_id"],
                      "target_ref": pr["target_ref"], "head": pr["head"],
                      "reported_merged_at": int(time.time()), "verification": "githubMergeCommitAttestation"}}


def exercise(host, options, signer):
    with tempfile.TemporaryDirectory(prefix="workflow-integration-preview-") as state:
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=DIGEST, phase=False)
            task = "classic-merge"
            artifact, objects = git_fixture(Path(state) / "git")
            route, revision, *events = approved_attempt(send, task, artifact)
            maintainer = designate(send, task, "maintainer", MAINTAINER)
            integrator = designate(send, task, "integrator", INTEGRATOR)
            send("POST", PROJECT + "/workflow/review-authority",
                 {"grant": integrator, "stage": "technical"}, expect=409)
            overlapping = "overlapping-integrator"
            send("POST", PROJECT + "/grants",
                 {"id": overlapping, "parent_id": "root-task", "recipient": TECHNICAL,
                  "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False},
                 expect=201)
            send("POST", PROJECT + "/workflow/integration-authority",
                 {"task": task, "grant": overlapping, "kind": "integrator"})
            error = send("GET", route + f"/integration-context/integrator/{overlapping}", actor=5, expect=403)
            assert error["error"] == "integration scope is not independent of prior handoff roles"
            context = route + f"/integration-context/integrator/{integrator}"
            lookup = route + "/integration-receipts"
            send("GET", context, actor=7, expect=403)
            send("GET", context + "?unexpected=1", actor=8, expect=404)
            assert send("GET", context, actor=8)["authorization"] is None
            assert send("GET", f"{lookup}/integrator/{integrator}/record-merge", actor=8, expect=404) == {
                "error": "integration receipt does not exist"
            }
            auth_body, auth = authorize(send, route, revision, events, artifact, maintainer)
            send("GET", f"{lookup}/maintainer/{maintainer}/allow-exact-pr?unexpected=1",
                 actor=7, expect=404)
            assert send("GET", f"{lookup}/maintainer/{maintainer}/allow-exact-pr", actor=7) == auth
            assert send("GET", context, actor=8)["authorization"] == auth
            lease_body, lease = claim(send, route, revision, integrator, auth)
            prior_second = auth["recorded_at"] // 1_000_000
            time.sleep(max(0, prior_second + 1 - time.time() + 0.02))
            result = result_body(revision, integrator, auth, lease, objects)
            endpoint = route + "/integrations"
            send("POST", endpoint, result, actor=7, expect=403)
            for field, value, status in [
                ("merge_parent_count", 1, 400), ("first_parent", "a" * 40, 409),
                ("head", "b" * 40, 409), ("target_contains_merge", False, 400),
                ("merge_tree", "c" * 40, 400), ("reported_merged_at", prior_second, 409),
                ("target_ref", "refs/heads/other", 409), ("pull_request_id", "2", 409),
            ]:
                send("POST", endpoint, {**result, "proof": {**result["proof"], field: value}},
                     actor=8, expect=status)
            before = durable_snapshot(state, task)
            send("POST", endpoint + "?unexpected=1", result, actor=8, expect=404)
            recorded = send("POST", endpoint, result, actor=8)
            assert recorded["to_state"] == BUILD + "closeout-ready"
            assert recorded["artifact_event_id"] == events[0]
            assert recorded["technical_event_id"] == events[2]
            assert recorded["proof"] == result["proof"]
            assert send("POST", endpoint, result, actor=8) == recorded
            assert send("GET", f"{lookup}/integrator/{integrator}/record-merge", actor=8) == recorded
            send("GET", f"{lookup}/integrator/{integrator}/observe-merge", actor=8, expect=409)
            send("POST", endpoint, {**result, "idempotency_key": "duplicate-result"}, actor=8, expect=409)
            assert durable_snapshot(state, task) == before
            print("Scoped authorization, integrator lease and classic merge attestation passed")



def fixture_provider(state, artifact, objects, merged_at=None, *, pr_number=7):
    fixture = Path(state) / "provider"
    fixture.mkdir(exist_ok=True)
    executable = fixture / "gh"
    executable.write_text("""#!/bin/sh
set -eu
[ "$1" = api ] && [ "$2" = --hostname ] && [ "$3" = github.com ]
[ "$4" = --method ] && [ "$5" = GET ]
for last do :; done
printf '%s\n' "$last" >> "$HOME/requests"
case "$last" in
  repos/integration-fixtures/classic) name=repo;;
  repos/integration-fixtures/classic/pulls/7) name=pr;;
  repos/integration-fixtures/classic/git/ref/heads/main) name=ref;;
  *) exit 42;;
esac
exec cat "$HOME/$name.json"
""")
    if pr_number != 7:
        executable.write_text(executable.read_text().replace("/pulls/7)", f"/pulls/{pr_number})"))
    executable.chmod(0o755)
    repo = {"id": int(TARGET["repository_id"]), "full_name": "integration-fixtures/classic"}
    merged = merged_at is not None
    timestamp = datetime.fromtimestamp(merged_at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if merged else None
    pull = {"id": 9007199254740995, "number": pr_number, "state": "closed" if merged else "open",
            "merged": merged, "merged_at": timestamp, "merge_commit_sha": objects["merge_commit"],
            "base": {"ref": "main", "sha": objects["target_tip"] if merged else artifact["base"], "repo": repo},
            "head": {"ref": "reviewed", "sha": artifact["head"], "repo": repo}}
    reference = {"ref": TARGET["ref"], "object": {"type": "commit", "sha": objects["target_tip"]},
                 "url": "https://api.github.com/repos/integration-fixtures/classic/git/refs/heads/main"}
    for name, value in {"repo": repo, "pr": pull, "ref": reference}.items():
        (fixture / f"{name}.json").write_text(json.dumps(value))
    return fixture


def cli_integration(cli, origin, fixture, repo, actor, action, task, grant, key, *extra, error=None):
    env = {
        **os.environ,
        "HOME": str(fixture),
        "PATH": str(fixture) + os.pathsep + os.environ["PATH"],
        "XDG_CONFIG_HOME": str(fixture / "config"),
        "XDG_STATE_HOME": str(fixture / "state"),
        "TIXOLOGY_SECRET_KEY": f"{actor:064x}",
    }
    operation_key = () if key is None else ("--operation-key", key)
    completed = subprocess.run(
        [str(cli), "--origin", origin, "--project", PROJECT.rsplit("/", 1)[-1],
         "workflow", "integration", action, task, "--attempt", "1", "--grant", grant,
         *operation_key, "--pr", "7", *extra],
        env=env, cwd=repo, text=True, capture_output=True, timeout=25,
    )
    if error is not None:
        assert completed.returncode != 0 and error in completed.stderr, completed
        return None
    assert completed.returncode == 0, completed
    return json.loads(completed.stdout)


def cli_case(host, options, signer, cli):
    task = "verified-through-cli"
    with tempfile.TemporaryDirectory(prefix="workflow-integration-cli-") as state:
        repo = Path(state) / "git"
        artifact, objects = git_fixture(repo)
        fixture = fixture_provider(state, artifact, objects)
        requests = fixture / "requests"

        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=DIGEST, phase=False)
            route, revision, *events = approved_attempt(send, task, artifact)
            maintainer = designate(send, task, "maintainer", MAINTAINER)
            integrator = designate(send, task, "integrator", INTEGRATOR)
            authorization = cli_integration(cli, origin, fixture, repo, 7, "authorize", task, maintainer,
                                            "exact-cli-authorization")
            assert authorization["artifact_event_id"] == events[0]
            assert authorization["pull_request"]["base_repository_id"] == TARGET["repository_id"]
            assert requests.read_text().splitlines() == [
                "repos/integration-fixtures/classic",
                "repos/integration-fixtures/classic/pulls/7",
                "repos/integration-fixtures/classic",
            ]

        with host(state, crash_on_exit=True, **options) as origin:
            prior_requests = requests.read_text()
            assert cli_integration(cli, origin, fixture, repo, 7, "authorize", task, maintainer,
                                   "exact-cli-authorization") == authorization
            assert requests.read_text() == prior_requests
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            _, lease = claim(send, route, revision, integrator, authorization)
            prior_second = authorization["recorded_at"] // 1_000_000
            time.sleep(max(0, prior_second + 1 - time.time() + 0.02))
            reported = int(time.time())
            fixture_provider(state, artifact, {**objects, "target_tip": artifact["head"]}, reported)
            args = ("--authorization-event", authorization["event_id"],
                    "--lease-generation", str(lease["generation"]), "--repo", str(repo))
            cli_integration(cli, origin, fixture, repo, 8, "record", task, integrator, "exact-cli-result",
                            *args, error="does not contain")
            send("GET", route + f"/integration-receipts/integrator/{integrator}/exact-cli-result", actor=8,
                 expect=404)

        with host(state, crash_on_exit=True, **options) as origin:
            fixture_provider(state, artifact, objects, reported)
            recorded = cli_integration(cli, origin, fixture, repo, 8, "record", task, integrator,
                                       "exact-cli-result", *args)
            assert recorded["proof"]["merge_commit"] == objects["merge_commit"]
            assert recorded["proof"]["target_tip"] == objects["target_tip"]
            assert recorded["authorization_event_id"] == authorization["event_id"]
            calls = requests.read_text()
            (fixture / "gh").unlink()

        with host(state, **options) as origin:
            assert cli_integration(cli, origin, fixture, repo, 8, "record", task, integrator,
                                   "exact-cli-result", *args) == recorded
            assert requests.read_text() == calls
            assert signed(origin, signer, "GET", f"{PROJECT}/tasks/{task}/workflow")["workflow"]["state"] == (
                BUILD + "closeout-ready"
            )
    print("Real CLI verified a classic merge and recovered exact receipts after three host deaths")


def rework_case(send, artifact):
    task = "replacement"
    admit(send, task)
    path, revision, grant, enrollment = enroll_initial_attempt(send, task, digest=DIGEST)
    first, submitted = build_artifact(send, path, revision, grant, 1, digest=DIGEST)
    actor, changes = review_request(send, path, revision, 1, enrollment, first, submitted,
                                    digest=DIGEST, request_changes=True)
    rejected = send("POST", path + "/attempts/1/reviews", changes, actor=actor)
    assert rejected["to_state"] == BUILD + "rework-enrollment"
    provision = grant_request(task, revision, rejected, digest=DIGEST)
    granted = send("POST", PROJECT + "/tasks/provision", provision, actor=6, expect=201)
    grant = granted["grants"][0]["id"]
    enrolled = send("POST", path + "/attempts/2/enroll",
                    {**enrollment_request(revision, rejected, grant), "workflow_digest": DIGEST}, actor=3)
    artifact, built = build_artifact(send, path, revision, grant, 2, digest=DIGEST, artifact=artifact)
    route = path + "/attempts/2"
    actor, body = review_request(send, path, revision, 2, enrolled, artifact, built, digest=DIGEST)
    ontology = send("POST", route + "/reviews", body, actor=actor)
    actor, body = review_request(send, path, revision, 2, enrolled, artifact, built, digest=DIGEST,
                                 ontology=ontology)
    technical = send("POST", route + "/reviews", body, actor=actor)
    maintainer = designate(send, task, "maintainer", MAINTAINER)
    integrator = designate(send, task, "integrator", INTEGRATOR)
    send("GET", path + f"/attempts/1/integration-context/maintainer/{maintainer}", actor=7, expect=409)
    assert send("GET", route + f"/integration-context/maintainer/{maintainer}", actor=7)["artifact_event_id"] == (
        built["event_id"]
    )
    auth_body, auth = authorize(send, route, revision,
                                [built["event_id"], ontology["event_id"], technical["event_id"]],
                                artifact, maintainer)
    send("POST", path + "/attempts/1/integration-authorizations", auth_body, actor=7, expect=409)
    return route, revision, maintainer, integrator, auth


def contention_and_revocation(host, options, signer):
    with tempfile.TemporaryDirectory(prefix="workflow-integration-fences-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=DIGEST, phase=False)
        artifact, objects = git_fixture(Path(state) / "git")
        route, revision, maintainer, integrator, auth = rework_case(send, artifact)
        context = route + f"/integration-context/integrator/{integrator}"
        skeleton = {"workflow_digest": DIGEST, "expected_revision": revision, "grant_id": integrator,
                    "authorization_event_id": auth["event_id"], "lease_seconds": 1,
                    "expected_generation": 0}
        endpoint = route + "/integration-leases"
        start = Barrier(2)

        def contender(key):
            start.wait(timeout=5)
            return send("POST", endpoint, {**skeleton, "idempotency_key": key}, actor=8, expect=(200, 409))

        with ThreadPoolExecutor(max_workers=2) as pool:
            race = list(pool.map(contender, ["contender-one", "contender-two"]))
        winners = [row for row in race if "generation" in row]
        assert len(winners) == 1, race
        old = winners[0]
        assert old["generation"] == 1
        time.sleep(max(0, old["expires_at"] / 1_000_000 - time.time() + 0.02))
        body = result_body(revision, integrator, auth, old, objects)
        send("POST", route + "/integrations", body, actor=8, expect=409)
        send("POST", endpoint, {**skeleton, "lease_seconds": 30, "expected_generation": 1,
                                "idempotency_key": "reacquired"}, actor=8)
        send("POST", PROJECT + f"/grants/{maintainer}/revoke")
        assert send("GET", context, actor=8, expect=403)["error"] == "integration authorization is no longer live"
        send("POST", route + "/integrations", {**body, "lease_generation": 2}, actor=8, expect=403)
        assert send("GET", route.split("/attempts/")[0])["workflow"]["state"] == BUILD + "integration-ready"
    print("Latest rework attempt, one-winner contention, lease expiry and maintainer revocation passed")


def upgrade_case(host, options, old_options, signer):
    with tempfile.TemporaryDirectory(prefix="workflow-integration-upgrade-") as state:
        task = "legacy-28"
        with host(state, crash_on_exit=True, **old_options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send)
            path, revision, grant, enrollment = initial_attempt(send, task)
            artifact, built = build_artifact(send, path, revision, grant, 1)
            route = path + "/attempts/1"
            actor, body = review_request(send, path, revision, 1, enrollment, artifact, built)
            ontology = send("POST", route + "/reviews", body, actor=actor)
            actor, body = review_request(send, path, revision, 1, enrollment, artifact, built, ontology=ontology)
            technical = send("POST", route + "/reviews", body, actor=actor)
            before = send("GET", path)
        check_schema_version(state, 28)
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("GET", path) == before
            assert send("POST", route + "/reviews", body, actor=actor) == technical
            proof = send("GET", route + "/artifact/" + artifact["sha256"], actor=4)
            assert proof["event_id"] == built["event_id"]
            send("POST", route + "/integration-authorizations",
                 {"workflow_digest": DIGEST, "expected_revision": revision, "grant_id": "root-task",
                  "idempotency_key": "invalid-legacy", "artifact_event_id": built["event_id"],
                  "ontology_event_id": ontology["event_id"], "technical_event_id": technical["event_id"],
                  "pull_request": {"id": "7", "number": "7", "base_repository_id": TARGET["repository_id"],
                                   "head_repository_id": TARGET["repository_id"], "target_ref": TARGET["ref"],
                                   "base": artifact["base"], "head": artifact["head"], "state": "open"}},
                 expect=409)
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print(f"Signed v28→{CURRENT_PREVIEW_SCHEMA} upgrade kept prior preview.3 bytes and disallowed new integration")


def profile(host, options, signer):
    samples = {key: [] for key in ("authorize", "claim", "record")}
    quantity = 16
    with tempfile.TemporaryDirectory(prefix="workflow-integration-profile-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        def timed(action, request):
            start = time.perf_counter_ns()
            result = request()
            samples[action].append((time.perf_counter_ns() - start) / 1_000_000)
            return result

        bootstrap(send, digest=DIGEST, phase=False)
        artifact, objects = git_fixture(Path(state) / "git")
        tasks = []
        for index in range(quantity):
            task = f"proof-profile-{index}"
            route, revision, *events = approved_attempt(send, task, artifact)
            maintainer = designate(send, task, "maintainer", MAINTAINER)
            integrator = designate(send, task, "integrator", INTEGRATOR)
            auth_body = {
                "workflow_digest": DIGEST, "expected_revision": revision, "grant_id": maintainer,
                "idempotency_key": "profile-authorize", "artifact_event_id": events[0],
                "ontology_event_id": events[1], "technical_event_id": events[2],
                "pull_request": {"id": str(9007199254741000 + index), "number": str(index + 1),
                                 "base_repository_id": TARGET["repository_id"],
                                 "head_repository_id": TARGET["repository_id"], "target_ref": TARGET["ref"],
                                 "base": artifact["base"], "head": artifact["head"], "state": "open"},
            }
            auth = timed("authorize", lambda: send("POST", route + "/integration-authorizations", auth_body, actor=7))
            tasks.append((route, revision, integrator, auth))
        last_second = tasks[-1][-1]["recorded_at"] // 1_000_000
        time.sleep(max(0, last_second + 1 - time.time() + 0.02))
        for route, revision, integrator, auth in tasks:
            claim_body = {
                "workflow_digest": DIGEST, "expected_revision": revision, "grant_id": integrator,
                "authorization_event_id": auth["event_id"], "lease_seconds": 300,
                "expected_generation": 0, "idempotency_key": "profile-claim",
            }
            lease = timed("claim", lambda: send("POST", route + "/integration-leases", claim_body, actor=8))
            assert lease["expires_at"] - lease["recorded_at"] == 300_000_000
            body = result_body(revision, integrator, auth, lease, objects)
            receipt = timed("record", lambda: send("POST", route + "/integrations", body, actor=8))
            assert receipt["to_state"] == BUILD + "closeout-ready"
        p95 = {phase: sorted(values)[math.ceil(.95 * len(values)) - 1] for phase, values in samples.items()}
        print(json.dumps({"tasks": quantity, "samples_each": quantity, "lease_seconds": 300,
                          "signed_operations": quantity * len(p95), "p95_ms": p95}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--prior-host-config", type=Path)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    config = args.host_config.resolve()
    host, options = ((native, {"executable": config}) if args.host == "native"
                     else (worker, {"config": config}))
    signer = args.signer.resolve()
    exercise(host, options, signer)
    contention_and_revocation(host, options, signer)
    if args.cli:
        cli_case(host, options, signer, args.cli.resolve())
    if args.prior_host_config:
        old_options = dict.fromkeys(options, args.prior_host_config.resolve())
        upgrade_case(host, options, old_options, signer)
    if args.profile:
        profile(host, options, signer)
