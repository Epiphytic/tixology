"""Run one scoped phased-coordinator pilot in disposable signed hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time
from urllib.parse import urlsplit
from unittest.mock import patch

from rdf_revision_index import latest_schema_version
from run import native, worker
from workflow_integration_preview import INTEGRATOR, TARGET
from workflow_lifecycle_first_event import BRANCH, BUILD, PROJECT, QUALIFICATION, request
from workflow_phased_coordinator import PACKAGE
from workflow_rework_profile import BUILDER, ISSUER, grant_request
from workflow_schedule import RELEASE, policy, seed
from workflow_squash_integration_preview import VERIFICATION
from workflow_staged_integration import approve_and_claim, check_schema, designate, prepare
from workflow_staged_integrator_recovery import CLOSER

TASK = "pilot-implementation"
WORKFLOW = f"{PROJECT}/tasks/{TASK}/workflow"
COMPANION = "pilot-prerequisite"
COMPANION_ROUTE = f"{PROJECT}/tasks/{COMPANION}"
PHASE_STATUS = f"{PROJECT}/phases/release/status"
REQUIRED_OBSERVATION = 1800


class PilotStop(RuntimeError):
    """Stop a pilot without taking another action."""


class Progress:
    def __init__(self, *, start, limit, now=monotonic, unchanged_limit=2):
        self.deadline = start + limit
        self.now = now
        self.unchanged_limit = unchanged_limit
        self.unchanged = 0
        self.reason = None

    def check(self):
        if self.reason is not None:
            raise PilotStop(self.reason)
        if self.now() >= self.deadline:
            self.reason = "pilot deadline reached"
            raise PilotStop(self.reason)

    def attempt(self, label, before, after):
        self.check()
        self.unchanged = self.unchanged + 1 if before == after else 0
        if self.unchanged >= self.unchanged_limit:
            self.reason = f"no progress after {self.unchanged} attempts at {label}"
            raise PilotStop(self.reason)


def observation(guard, read, *, seconds, interval, wait=sleep, record=None):
    started = guard.now()
    guard.check()
    stable = read()
    samples = 0
    while True:
        guard.check()
        elapsed = guard.now() - started
        samples += 1
        if record:
            record({"elapsed_seconds": round(elapsed, 3), "sample": samples,
                    "evidence_sha256": evidence_digest(stable), "kind": "read_only"})
        if elapsed >= seconds:
            return {"elapsed_seconds": round(elapsed, 3), "samples": samples, "stable": True}
        wait(min(interval, seconds - elapsed, guard.deadline - guard.now()))
        guard.check()
        if read() != stable:
            raise PilotStop("retained evidence changed during observation")


def evidence_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def git(repo, *argv):
    # This fixture makes actual commits at the current wall clock time.
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_ATTR_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "Pilot Builder", "GIT_AUTHOR_EMAIL": "builder@example.invalid",
           "GIT_COMMITTER_NAME": "Pilot Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
    return subprocess.check_output(["git", "-C", str(repo), *argv], env=env, timeout=10,
                                   stderr=subprocess.DEVNULL)


def proposed_patch(repo):
    repo.mkdir()
    git(repo, "init", "-q", "--object-format=sha1", "--initial-branch=main")
    document = repo / "artifact.txt"
    document.write_text("Before the pilot\n")
    git(repo, "add", "artifact.txt")
    git(repo, "commit", "-qm", "Fixture base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    git(repo, "switch", "-qc", "reviewed")
    document.write_text("Before the pilot\nReviewed repair\n")
    git(repo, "commit", "-qam", "Implement the verified pilot repair")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    data = patch_bytes(repo, base, head)
    return {"base": base, "head": head, "patch": data.decode(), "sha256": hashlib.sha256(data).hexdigest()}


def patch_bytes(repo, base, head):
    return git(repo, "diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv",
               "--no-color", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", base, head, "--")


def verify_artifact(repo, artifact):
    data = patch_bytes(repo, artifact["base"], artifact["head"])
    assert data == artifact["patch"].encode()
    assert hashlib.sha256(data).hexdigest() == artifact["sha256"]
    return git(repo, "rev-parse", artifact["head"] + "^{tree}").decode().strip()


def squash_reviewed(repo, artifact, authorization, guard):
    # The API compares the whole-second proof time with the authorization
    # receipt. Wait until the first eligible real wall-clock second.
    after = authorization // 1_000_000 + 1
    delay = max(0, after - time()) + 0.02
    if guard.now() + delay >= guard.deadline:
        raise PilotStop("deadline before integration can be observed")
    sleep(delay)
    guard.check()
    git(repo, "switch", "-q", "main")
    assert git(repo, "rev-parse", "HEAD").decode().strip() == artifact["base"]
    git(repo, "merge", "-q", "--squash", artifact["head"])
    git(repo, "commit", "-qm", "Simulated provider integration after signed approval")
    merge, parent = git(repo, "rev-list", "--parents", "-n", "1", "HEAD").decode().split()
    merged_at = int(git(repo, "show", "-s", "--format=%ct", merge))
    assert parent == artifact["base"] and merge != artifact["head"] and merged_at >= after
    tree = git(repo, "rev-parse", merge + "^{tree}").decode().strip()
    assert tree == verify_artifact(repo, artifact)
    git(repo, "merge-base", "--is-ancestor", merge, "refs/heads/main")
    return {"merge_commit": merge, "merge_parent_count": 1, "first_parent": parent,
            "target_tip": merge, "target_contains_merge": True, "merge_tree": tree,
            "reviewed_head_tree": tree, "reported_merged_at": merged_at, "verification": VERIFICATION}


def lint(cli, origin, directory, expected):
    env = {"PATH": os.defpath, "HOME": str(directory), "XDG_CONFIG_HOME": str(directory / "config"),
           "XDG_STATE_HOME": str(directory / "state"), "TIXOLOGY_ORIGIN": origin,
           "TIXOLOGY_PROJECT": PROJECT.split("/")[-1], "TIXOLOGY_SECRET_KEY": f"{3:064x}"}
    result = subprocess.run([cli, "lint", TASK], cwd=directory, env=env, capture_output=True, timeout=15)
    assert result.returncode == expected, ("lint status", result.returncode)
    return json.loads(result.stdout)


def capture(send, cli, origin, directory, record):
    document = {"issue_type": "bug", "draft": False, "reproduction": ["Read the fixture before the repair"],
                "expected_behavior": "The reviewed repair is present in the local integration"}
    original = send("POST", PROJECT + "/nodes",
                    {"id": TASK, "path": BRANCH + TASK + "/", "title": "Pilot bug repair", "document": document},
                    status=201)
    issue = lint(cli, origin, directory, 4)
    assert [(finding["field"], finding["code"]) for finding in issue["findings"]] == [
        ("actual_behavior", "missing")]
    record("capture_detected_missing_evidence", {"ticket": TASK, "finding": "actual_behavior"})
    document["actual_behavior"] = "The base revision has no reviewed repair"
    updated = send("PUT", PROJECT + "/nodes/" + TASK,
                   {"expected_version": original["version"], "document": document})
    assert updated["version"] == original["version"] + 1
    assert lint(cli, origin, directory, 0)["findings"] == []
    send("POST", WORKFLOW.removesuffix("/workflow") + "/accept", {
        "workflow_digest": PACKAGE.digest, "enrollment_issuer": ISSUER,
    })
    record("lint_repaired_and_workflow_pinned", {"ticket_revision": updated["version"], "package": PACKAGE.digest})


def graph_and_wait(send, guard, record):
    send("POST", PROJECT + "/nodes", {"id": COMPANION, "path": BRANCH + COMPANION + "/",
                                     "title": "Pilot prerequisite"}, status=201)
    send("POST", COMPANION_ROUTE + "/accept", {})
    send("POST", PROJECT + "/grants", {
        "id": "pilot-companion-worker", "parent_id": "root-task", "recipient": BUILDER,
        "branch": BRANCH + COMPANION + "/", "actions": ["read", "claim"], "delegable": False,
    }, status=201)
    forward = {"from_id": TASK, "to_id": COMPANION, "kind": "depends_on"}
    send("POST", PROJECT + "/edges", forward, status=201)
    before = send("POST", PROJECT + "/graph/check", {})["current"]
    reverse = {**forward, "from_id": COMPANION, "to_id": TASK}
    # Bound this rejected decision separately from the overall pilot.
    retry = Progress(start=guard.now(), limit=guard.deadline - guard.now(), now=guard.now)
    for index in range(2):
        guard.check()
        denial = send("POST", PROJECT + "/edges", reverse, status=409)
        after = send("POST", PROJECT + "/graph/check", {})["current"]
        assert isinstance(denial.get("error"), str) and after == before
        try:
            retry.attempt("impossible edge", before, after)
        except PilotStop as error:
            assert index == 1 and "no progress" in str(error)
            break
    else:
        raise AssertionError("repeated impossible graph edits did not stop")
    # The operator accepts the original feasible plan and opens a new bounded
    # step. The stopped retry detector remains latched.
    record("impossible_graph_unchanged_and_retries_stopped",
           {"attempts": 2, "graph_sha256": evidence_digest(before)})
    until = int(time()) + 8
    wait_command = {"until": until, "operation_key": "pilot-defer", "expected_sequence": 0,
                    "reason": "Wait for the simulated human readiness check"}
    wait_receipt = send("POST", COMPANION_ROUTE + "/defer", wait_command)
    assert wait_receipt["deferred_until"] == until
    send("POST", COMPANION_ROUTE + "/claim", {"lease_seconds": 60}, actor=3, status=409)
    assert send("GET", COMPANION_ROUTE + "/deferral", actor=3)["deferred_until"] == until
    report = send("POST", PROJECT + "/graph/check", {})["current"]
    witness = next(item for item in report["findings"] if item["milestone"] == f"task/{COMPANION}/completed")
    assert witness["outcome"] == "conditional"
    record("signed_timed_wait", {"until": until, "state": "deferred", "builder_claimed": False})
    delay = max(0, until - time()) + 0.05
    if guard.now() + delay >= guard.deadline:
        raise PilotStop("deadline before signed wait expires")
    sleep(delay)
    guard.check()
    assert time() >= until
    assert send("GET", COMPANION_ROUTE + "/deferral", actor=3)["deferred_until"] is None
    lease = send("POST", COMPANION_ROUTE + "/claim", {"lease_seconds": 60}, actor=3)
    send("POST", COMPANION_ROUTE + "/complete", {"token": lease["token"]}, actor=3)
    assert send("GET", COMPANION_ROUTE + "/status", actor=3)["status"] == "completed"
    record("wait_expired_and_prerequisite_completed", {"claim_generation": lease["generation"]})


def enroll_captured(send, package):
    revision = send("GET", WORKFLOW)["work_revision"]
    send("POST", WORKFLOW + "/events", {
        "idempotency_key": "pilot-phase-intake", "workflow_digest": package.digest,
        "transition": BUILD + "accept-phase-transition", "expected_state": BUILD + "design-scoped",
        "expected_revision": revision, "expected_sequence": 1,
    }, actor=2)
    provision = grant_request(TASK, revision, digest=package.digest)
    for row in provision["grants"]:
        row["branch"] = BRANCH + TASK + "/"
    grants = send("POST", PROJECT + "/tasks/provision", provision, actor=6, status=201)
    grant = grants["grants"][0]["id"]
    enrollment = send("POST", WORKFLOW + "/events", {
        "idempotency_key": "pilot-enrollment", "workflow_digest": package.digest,
        "transition": BUILD + "enroll-transition", "expected_state": BUILD + "enrollment",
        "expected_revision": revision, "expected_sequence": 2, "enrollment_grant_id": grant,
    }, actor=3)
    return TASK, revision, grant, enrollment


def execute_delivery(signed, state, repo, guard, record):
    artifact = {}
    snapshots = {}

    def send(method, route, body=None, *, actor=1, status=200, raw=False):
        guard.check()
        if method == "POST" and route.endswith("/dispatch") and actor == 2:
            actor = 1
            body = {**body, "dispatch_grant_id": "root-task"}
        if (method == "POST" and route.endswith("/reviews") and actor in (4, 5)
                and status == 200 and body.get("review")):
            proof = body["review"]
            assert verify_artifact(repo, artifact)
            assert all(proof[key] == artifact[key] for key in ("base", "head", "sha256"))
        result = signed(method, route, body, actor=actor, status=status, raw=raw)
        guard.check()
        if method == "POST" and route == WORKFLOW + "/attempts/1/start" and actor == 3 and status == 200 and not artifact:
            event = json.loads(result) if raw else result
            artifact.update(proposed_patch(repo))
            record("scoped_builder_started_and_committed_local_patch",
                   {"start_receipt": event["event_id"], "head": artifact["head"]})
        return result

    def after_commit(workflow, event, _grant):
        recorded = send("GET", workflow + "/attempts/1/artifact/" + artifact["sha256"], actor=2)
        assert recorded["event_id"] == event["event_id"]
        assert all(recorded[name] == artifact[name] for name in artifact)
        snapshots["artifact"] = recorded["event_id"]
        record("artifact_verified_against_git", {"sha256": artifact["sha256"], "receipt": recorded["event_id"]})

    case = prepare(send, package=PACKAGE, intake_setup=enroll_captured, artifact_override=artifact,
                   after_commit=after_commit)
    task, workflow, review_view, events, _ = case
    assert task == TASK and workflow == WORKFLOW
    reviews = {name: events[BUILD + f"approve-{name}-transition"] for name in ("ontology", "technical")}
    record("independent_reviews_approved", reviews)
    authorized = approve_and_claim(send, case, state, artifact_override=artifact)
    merge = authorized["merge"]
    objects = squash_reviewed(repo, artifact, authorized["approval_at"], guard)
    merge["proof"].update(objects)
    assert merge["proof"]["head"] == artifact["head"]
    merge_receipt = send("POST", authorized["merge_route"], merge, actor=8)
    assert merge_receipt["proof"] == merge["proof"]
    record("integration_exact_local_squash", {"merge": objects["merge_commit"], "reviewed_tree": objects["reviewed_head_tree"],
                                              "receipt": merge_receipt["event_id"]})
    closeout = {
        "workflow_digest": PACKAGE.digest, "expected_revision": merge_receipt["work_revision"],
        "expected_sequence": merge_receipt["sequence"] + 1, "grant_id": authorized["integrator"],
        "idempotency_key": "pilot-closeout", "integration_event_id": merge_receipt["event_id"],
        "approval_digest": merge_receipt["approval_digest"], "integration_target": TARGET,
        "merge_commit": objects["merge_commit"], "reviewed_head": artifact["head"],
        "lease_event_id": merge["lease_event_id"], "lease_generation": merge["lease_generation"],
    }
    endpoint = workflow + "/attempts/1/closeout"
    send("POST", endpoint, closeout, actor=8, status=403)
    closeout["grant_id"] = designate(send, task, "integrator", CLOSER, "pilot-closeout-signature")
    closed = send("POST", endpoint, closeout, actor=12)
    assert closed["to_state"] == BUILD + "done"
    snapshots.update(reviews, integration=merge_receipt["event_id"], closeout=closed["event_id"])
    assert len(set(snapshots.values())) == len(snapshots)
    record("independent_closeout", {"receipt": closed["event_id"]})
    return snapshots, artifact, objects


def checkpoint(send, repo, snapshots, artifact, objects):
    view = send("GET", WORKFLOW, actor=2)
    assert view["workflow"]["digest"] == PACKAGE.digest and view["workflow"]["state"] == BUILD + "done"
    receipt_ids = [row["event_id"] for row in view["receipts"]]
    assert set(snapshots.values()) <= set(receipt_ids) and len(receipt_ids) == len(set(receipt_ids))
    assert receipt_ids[-1] == snapshots["closeout"]
    proof = send("GET", WORKFLOW + "/attempts/1/artifact/" + artifact["sha256"], actor=4)
    assert proof["event_id"] == snapshots["artifact"]
    assert all(proof[name] == artifact[name] for name in artifact)
    assert verify_artifact(repo, artifact) == objects["reviewed_head_tree"]
    git(repo, "merge-base", "--is-ancestor", objects["merge_commit"], "refs/heads/main")
    phase = send("GET", PHASE_STATUS, actor=2)
    queues = send("GET", RELEASE, actor=2)
    assert queues["occupancy"] == {"active": 0, "build": 0, "review": 0, "integration": 0}
    assert queues["ready"] == []
    assert phase["workers"] == {"verified": 0, "unknown": 0}
    assert all(stage["ready"] == 0 for stage in phase["stages"].values())
    return {"receipts": receipt_ids, "artifact": artifact["sha256"], "merge": objects["merge_commit"],
            "phase": phase["stages"], "occupancy": queues["occupancy"]}


def run_pilot(label, host, config, root, args, output):
    root.mkdir()
    home = root / "cli"
    home.mkdir()
    state = root / "server"
    repo = root / "artifact"
    started = monotonic()
    guard = Progress(start=started, limit=args.hard_seconds)

    def record(step, details):
        output({"host": label, "step": step, "pilot_elapsed_seconds": round(monotonic() - started, 3), **details})

    with host(state, **config) as origin:
        if urlsplit(origin).hostname != "127.0.0.1":
            raise PilotStop("pilot requires disposable loopback host")
        signed = request(origin, args.signer)

        def send(*positional, **kwargs):
            guard.check()
            reply = signed(*positional, **kwargs)
            guard.check()
            return reply

        seed(send, PACKAGE)
        policy(send, parallelism=1, build=1, review=1, integration=1, retries=1)
        record("qualified_package_and_one_worker_budget", {"package": PACKAGE.digest, "build_limit": 1})
        capture(send, args.cli, origin, home, record)
        graph_and_wait(send, guard, record)
        snapshots, artifact, objects = execute_delivery(send, state, repo, guard, record)
        record("release_evidence_before_observation", {
            "profile": "signed disposable pilot", "contains_reviewed_tree": True,
            "artifact_sha256": artifact["sha256"], "ready_for_rollout": False,
        })
        result = observation(
            guard, lambda: checkpoint(send, repo, snapshots, artifact, objects),
            seconds=args.observe_seconds, interval=args.interval_seconds,
            record=lambda checkpoint: record("retained_checkpoint", checkpoint),
        )
    check_schema(state, latest_schema_version())
    record("host_stopped_and_schema_verified", {"schema": latest_schema_version()})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-bin", "worker-config", "cli", "signer"):
        parser.add_argument("--" + name, required=True, type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--observe-seconds", type=int, default=REQUIRED_OBSERVATION)
    parser.add_argument("--interval-seconds", type=int, default=60)
    parser.add_argument("--hard-seconds", type=int, default=2100)
    args = parser.parse_args()
    if (not 0 <= args.observe_seconds <= REQUIRED_OBSERVATION or not 1 <= args.interval_seconds <= 60
            or not args.observe_seconds + 20 <= args.hard_seconds <= 2400):
        parser.error("invalid observation window or hard time budget")
    emit = partial(print_json, flush=True)
    with TemporaryDirectory(prefix="tix-workflow-pilot-") as directory:
        root = Path(directory).resolve()
        env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG") if key in os.environ}
        env.update({
            "XDG_CONFIG_HOME": str(root / "config"), "XDG_STATE_HOME": str(root / "state"),
            "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"), "CLOUDFLARE_CF_FETCH_ENABLED": "false",
            "WRANGLER_SEND_METRICS": "false", "npm_config_offline": "true", "npm_config_logs_max": "0",
            "TIXOLOGY_LIFECYCLE_WORKING_ROLES": "1", "TIXOLOGY_LIFECYCLE_PHASED_COORDINATOR": PACKAGE.digest,
            "TIXOLOGY_LIFECYCLE_HARNESS_REVISION": QUALIFICATION["harness_revision"],
            "TIXOLOGY_LIFECYCLE_HARNESS_SHA256": QUALIFICATION["harness_sha256"],
            "TIXOLOGY_LIFECYCLE_ENGINE_REVISION": QUALIFICATION["engine_revision"],
        })
        with patch.dict(os.environ, env, clear=True), ThreadPoolExecutor(max_workers=2) as threads:
            pairs = (("sqlite", native, {"executable": args.native_bin}),
                     ("workerd", worker, {"config": args.worker_config}))
            running = {label: threads.submit(run_pilot, label, host, options, root / label, args, emit)
                       for label, host, options in pairs}
            summaries = {label: job.result() for label, job in running.items()}
    emit({"step": "fixtures_removed", "hosts": summaries,
          "qualification": "observed" if all(t["elapsed_seconds"] >= REQUIRED_OBSERVATION for t in summaries.values())
          else "smoke_only", "scaled": False})


def print_json(row, *, flush):
    print(json.dumps(row, sort_keys=True), flush=flush)


if __name__ == "__main__":
    main()
