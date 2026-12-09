"""Signed local qualification of a builder start and an explicit review dispatch."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter_ns, sleep, time
import argparse
import hashlib
import json
import math
import sqlite3
import http.client
from contextlib import closing
from urllib.parse import urlsplit

from run import native, worker
from signing import authorize
from workflow_rework_profile import (
    BASE, BRANCH, BUILD, ISSUER, PATCH, PROJECT, WORKFLOW, bootstrap, enrollment_request,
    enroll_initial_attempt, grant_request, review_request, signed,
)
from workflow_hold_preview import cli_hold as workflow_cli
from workflow_role_preview import CURRENT_PREVIEW_SCHEMA, check_schema_version
from workflow_task_authorization_preview import (
    create_task as create_authorization_task, decision_input, offer_input, phase_input,
)

AUTHORIZATION_DIGEST = "726214fb63c1e52a4bbe0e010c8349dac6baf5e7e6437ab9f334dece72589e91"


def create_task(send, task, digest):
    send("POST", PROJECT + "/nodes",
         {"id": task, "path": BRANCH + task + "/", "title": "Build handoff"}, expect=201)
    send("POST", PROJECT + f"/tasks/{task}/accept", {"workflow_digest": digest}, expect=400)
    send("POST", PROJECT + f"/tasks/{task}/accept", {"workflow_digest": digest, "enrollment_issuer": ISSUER})
    return enroll_initial_attempt(send, task, digest=digest)


def artifact(attempt):
    patch = f"{PATCH:<32768}" if attempt == 1 else PATCH + "\n"
    return {"base": BASE, "head": f"{attempt:040x}", "patch": patch,
            "sha256": hashlib.sha256(patch.encode()).hexdigest()}


def claim_body(digest, revision, grant, attempt, expected, key, seconds=300):
    return {"workflow_digest": digest, "expected_revision": revision,
            "expected_state": BUILD + "artifact-ready", "role": BUILD + "builder",
            "attempt": attempt, "enrollment_grant_id": grant,
            "expected_generation": expected, "idempotency_key": key, "lease_seconds": seconds}


def start_body(digest, revision, grant, claim, key):
    return {"workflow_digest": digest, "expected_revision": revision,
            "expected_state": BUILD + "artifact-ready", "enrollment_grant_id": grant,
            "lease_generation": claim["generation"], "lease_event_id": claim["event_id"], "idempotency_key": key}


def commit_body(digest, revision, grant, claim, patch, key):
    return {"workflow_digest": digest, "expected_revision": revision,
            "expected_state": BUILD + "artifact-ready", "transition": BUILD + "submit-transition",
            "role": BUILD + "builder", "enrollment_grant_id": grant, "lease_generation": claim["generation"],
            "artifact": patch, "idempotency_key": key}


def dispatch_body(digest, revision, commit, patch, key):
    return {"workflow_digest": digest, "expected_revision": revision,
            "expected_state": BUILD + "artifact-committed", "dispatch_grant_id": "phase-reviewer",
            "artifact_event_id": commit["event_id"], "artifact_sha256": patch["sha256"], "idempotency_key": key}


def actor_race(command):
    barrier = Barrier(2)

    def contender(key):
        barrier.wait(timeout=5)
        return key, command(key)

    with ThreadPoolExecutor(max_workers=2) as pool:
        contenders = list(pool.map(contender, ["first-delivery", "second-delivery"]))
    results = [(key, value) for key, value in contenders if "event_id" in value]
    assert len(results) == 1, contenders
    return results[0]



def step_blocker(status, transition):
    return next(step["unavailable"] for step in status["steps"] if step["transition"] == BUILD + transition)


def reject_unsigned(origin, route, body):
    target = urlsplit(origin)
    with closing(http.client.HTTPConnection(target.hostname, target.port, timeout=5)) as conn:
        conn.request("POST", route, json.dumps(body).encode(), {"Content-Type": "application/json"})
        response = conn.getresponse()
        response.read()
        assert response.status == 401, (route, response.status)


def builder_queue(send):
    return send("GET", PROJECT + "/workflow/builder-ready?limit=10", actor=3)["tasks"]


def start_and_dispatch(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-build-dispatch-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest)
            [active] = send("GET", PROJECT + "/workflow/activations")
            assert BUILD + "start-build-transition" not in active["unadapted_transitions"]
            assert BUILD + "dispatch-artifact-transition" not in active["unadapted_transitions"]
            path, revision, grant, enrollment = create_task(send, "build-lifecycle", digest)
            assert "task_authorization" not in send("GET", path)
            assert send("GET", path)["build_execution"]["stage"] == "ready"
            # The builder-ready projection admits phase-child pins only.
            assert builder_queue(send) == []
            claim = send("POST", path + "/leases", claim_body(digest, revision, grant, 1, 0, "first-lease"), actor=3)
            assert builder_queue(send) == []
            assert send("GET", path)["build_execution"]["stage"] == "claimed"
            target = path + "/attempts/1"
            start = start_body(digest, revision, grant, claim, "activate-build")
            patch = artifact(1)
            commit = commit_body(digest, revision, grant, claim, patch, "commit-build")
            send("POST", target + "/events", commit, actor=3, expect=409)
            assert step_blocker(send("GET", path, actor=3), "submit-transition") == "start_required"
            reject_unsigned(origin, target + "/start", start)
            send("POST", target + "/start?unexpected=1", start, actor=3, expect=404)
            send("POST", target + "/start", start, actor=2, expect=403)
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            send("POST", target + "/start", {**start, "lease_event_id": "other-claim"}, actor=3, expect=409)
            start_receipt = send("POST", target + "/start", start, actor=3, raw=True)
            started = json.loads(start_receipt)
            status = send("GET", path)
            assert started["transition"] == BUILD + "start-build-transition"
            assert started["state"] == status["workflow"]["state"] == BUILD + "artifact-ready"
            assert started["role"] == BUILD + "builder"
            assert started["workflow_digest"] == digest and started["lease_event"] == claim["event_id"]
            assert status["build_starts"] == [started]
            assert status["build_execution"]["stage"] == "in_progress"
            assert builder_queue(send) == []
            assert step_blocker(send("GET", path, actor=3), "start-build-transition") == "build_already_started"
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("POST", target + "/start", start, actor=3, raw=True) == start_receipt
            committed = send("POST", target + "/events", commit, actor=3)
            assert committed["transition"] == BUILD + "submit-transition"
            assert committed["from_state"] == started["state"]
            assert committed["to_state"] == BUILD + "artifact-committed"
            assert builder_queue(send) == []
            assert send("GET", path)["build_execution"]["stage"] == "committed"
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("POST", target + "/events", commit, actor=3) == committed
            located = send("GET", target + "/artifact/" + patch["sha256"], actor=4)
            assert located["event_id"] == committed["event_id"] and located["patch"] == patch["patch"]
            send("POST", path + "/review-leases",
                 {"workflow_digest": digest, "expected_revision": revision, "expected_state": BUILD + "ontology-ready",
                  "role": BUILD + "ontology-reviewer", "review_grant_id": "ontology-review", "attempt": 1,
                  "enrollment_event_id": enrollment["event_id"], "artifact_event_id": committed["event_id"],
                  "expected_generation": 0, "lease_seconds": 300, "idempotency_key": "early-review"},
                 actor=4, expect=409)
            dispatch = dispatch_body(digest, revision, committed, patch, "dispatch-build")
            reject_unsigned(origin, target + "/dispatch", dispatch)
            send("POST", target + "/dispatch", dispatch, actor=3, expect=403)
            send("POST", PROJECT + "/phases/authority", {"grant": "ontology-review"}, expect=201)
            send("POST", target + "/dispatch", {**dispatch, "dispatch_grant_id": "ontology-review"},
                 actor=4, expect=403)
            assert step_blocker(send("GET", path, actor=4), "dispatch-artifact-transition") == "permission_denied"
            send("POST", PROJECT + "/grants", {
                "id": "builder-issuer-phase", "parent_id": "root-task", "recipient": ISSUER,
                "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
            }, expect=201)
            send("POST", PROJECT + "/phases/authority", {"grant": "builder-issuer-phase"}, expect=201)
            send("POST", target + "/dispatch", {**dispatch, "dispatch_grant_id": "builder-issuer-phase"},
                 actor=6, expect=403)
            assert step_blocker(send("GET", path, actor=6), "dispatch-artifact-transition") == "not_independent"
            send("POST", target + "/dispatch", {**dispatch, "artifact_sha256": "f" * 64}, actor=2, expect=409)
            key, dispatched = actor_race(lambda key: send("POST", target + "/dispatch",
                {**dispatch, "idempotency_key": key}, actor=2, expect=(200, 409)))
            assert dispatched["to_state"] == BUILD + "ontology-ready"
            send("POST", PROJECT + "/workflow/review-authority",
                 {"grant": "phase-reviewer", "stage": "technical"}, expect=201)
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("POST", target + "/dispatch", {**dispatch, "idempotency_key": key}, actor=2) == dispatched
            assert send("POST", target + "/events", commit, actor=3) == committed
            assert send("GET", path)["workflow"]["state"] == BUILD + "ontology-ready"
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print("Signed start, exact artifact commit and independent dispatch survived all four host deaths")


def stored_start_state(directory, task, *, legacy_projection=False):
    root = Path(directory)
    for path in sorted(set(root.rglob("*.sqlite")) | set(root.rglob("*.sqlite3"))):
        # A stopped workerd can leave the database in WAL mode without sidecar files.
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db:
            db.execute("PRAGMA query_only = ON")
            pin_table = db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name = 'task_workflow_pins'"
            ).fetchone()
            if pin_table:
                start_fields = "*"
                if legacy_projection:
                    columns = [column[1] for column in db.execute("PRAGMA table_info(workflow_attempt_build_starts)")]
                    if "transition" in columns:
                        assert not db.execute(
                            "SELECT 1 FROM workflow_attempt_build_starts WHERE task_id = ? AND transition IS NOT NULL",
                            (task,),
                        ).fetchone()
                        columns.remove("transition")
                    start_fields = ", ".join(columns)
                return (
                    db.execute("SELECT digest, migration_generation FROM task_workflow_pins WHERE task_id = ?",
                               (task,)).fetchone(),
                    db.execute(f"SELECT {start_fields} FROM workflow_attempt_build_starts WHERE task_id = ? ORDER BY attempt, generation",
                               (task,)).fetchall(),
                    db.execute("SELECT * FROM workflow_pin_migrations WHERE task_id = ? ORDER BY generation",
                               (task,)).fetchall(),
                )
    raise AssertionError("workflow project database is missing")


def recover_expired_generation(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-build-dispatch-expiry-") as state:
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest)
            task = "build-generation-expiry"
            path, revision, grant, _ = create_task(send, task, digest)
            target = path + "/attempts/1"
            skipped = send("POST", path + "/leases",
                           claim_body(digest, revision, grant, 1, 0, "unstarted-lease", seconds=1), actor=3)
            sleep(max(0, skipped["expires_at"] / 1_000_000 - time() + 0.01))
            lease = send("POST", path + "/leases",
                         claim_body(digest, revision, grant, 1, skipped["generation"],
                                    "short-builder-lease", seconds=5), actor=3)
            start = start_body(digest, revision, grant, lease, "short-start")
            route = target + "/start"
            send("POST", route, {**start, "expected_sequence": 2}, actor=3, expect=409)
            send("POST", route, {**start, "expected_sequence": None}, actor=3, expect=400)
            send("POST", route, {**start, "expected_sequence": 0}, actor=3, expect=400)
            send("POST", route, {**start, "expected_revision": revision + 1,
                                 "expected_sequence": 1}, actor=3, expect=409)
            assert send("GET", path)["build_starts"] == []
            start["expected_sequence"] = 1
            payload = json.dumps(start, separators=(",", ":")).encode()
            headers = {"Content-Type": "application/json",
                       "Authorization": authorize(signer, origin, "POST", route, payload, f"{3:064x}")}
            address = urlsplit(origin)
            with closing(http.client.HTTPConnection(address.hostname, address.port, timeout=5)) as conn:
                conn.request("POST", route, payload, headers)
            deadline = perf_counter_ns() + 2_000_000_000
            while not (starts := send("GET", path)["build_starts"]):
                assert perf_counter_ns() < deadline, "start was not persisted after the client disconnected"
                sleep(0.02)
            [started] = starts
            before = send("GET", path)
            assert before["build_execution"]["stage"] == "in_progress"
            stored_before = stored_start_state(state, task)
            assert stored_before[0] == (digest, 0) and len(stored_before[1]) == 1 and stored_before[2] == []
            rejected = send("POST", path + "/migrate", {
                "expected_workflow_digest": digest,
                "expected_work_revision": revision,
                "expected_state": before["workflow"]["state"],
                "expected_migration_generation": before.get("pin_migration_generation", 0),
                "expected_activation_generation": 1,
                "target_workflow_digest": AUTHORIZATION_DIGEST,
                "target_state": before["workflow"]["state"],
                "idempotency_key": "migration-after-start",
            }, expect=409)
            assert rejected["error"] == "workflow pin is missing or has work in progress"
            assert send("GET", path) == before
            assert send("POST", route, start, actor=3) == started
            assert stored_start_state(state, task) == stored_before
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            sleep(max(0, lease["expires_at"] / 1_000_000 - time() + 0.01))
            assert send("GET", path)["build_execution"]["stage"] == "ready"
            assert send("POST", target + "/start", start, actor=3) == started
            send("POST", target + "/start", {**start, "idempotency_key": "late-restart"}, actor=3, expect=409)
            next_claim = send("POST", path + "/leases",
                              claim_body(digest, revision, grant, 1, lease["generation"], "next-lease"), actor=3)
            assert next_claim["generation"] == lease["generation"] + 1
            assert send("GET", path)["build_execution"]["stage"] == "claimed"
            patch = artifact(1)
            new_commit = commit_body(digest, revision, grant, next_claim, patch, "next-commit")
            send("POST", target + "/events", new_commit, actor=3, expect=409)
            send("POST", target + "/events", {**new_commit, "lease_generation": lease["generation"]},
                 actor=3, expect=409)
            next_start = start_body(digest, revision, grant, next_claim, "fresh-start")
            send("POST", route, {**start, "expected_sequence": 2}, actor=3, expect=409)
            send("POST", route, {**next_start, "expected_sequence": 1}, actor=3, expect=409)
            _, won = actor_race(lambda key: send("POST", route,
                {**next_start, "expected_sequence": 2, "idempotency_key": key}, actor=3, expect=(200, 409)))
            assert send("POST", route, start, actor=3) == started
            assert send("GET", path)["build_starts"] == [started, won]
            assert won["generation"] == next_claim["generation"]
            saved = send("POST", target + "/events", new_commit, actor=3)
            assert saved["to_state"] == BUILD + "artifact-committed"
            send("POST", PROJECT + f"/grants/{grant}/revoke")
            send("POST", target + "/events", new_commit, actor=3, expect=403)
            completed = send("POST", target + "/dispatch",
                             dispatch_body(digest, revision, saved, patch, "dispatch-after-revoke"), actor=2)
            assert completed["artifact_event"] == saved["event_id"]
    print("Expired builders needed a fresh start; committed artifacts remained dispatchable after builder revocation")


def inherited_rework(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-build-dispatch-rework-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        def build_and_dispatch(attempt, grant):
            route = path + f"/attempts/{attempt}"
            claim = send("POST", path + "/leases",
                         claim_body(digest, revision, grant, attempt, 0, f"claim-{attempt}"), actor=3)
            start = start_body(digest, revision, grant, claim, f"start-{attempt}")
            send("POST", route + "/start", {**start, "expected_sequence": 1}, actor=3)
            patch = artifact(attempt)
            commit = send("POST", route + "/events",
                          commit_body(digest, revision, grant, claim, patch, f"commit-{attempt}"), actor=3)
            dispatch = send("POST", route + "/dispatch",
                            dispatch_body(digest, revision, commit, patch, f"dispatch-{attempt}"), actor=2)
            assert dispatch["artifact_event"] == commit["event_id"]
            return patch, commit

        bootstrap(send, digest=digest)
        task = "dispatch-rework"
        path, revision, grant, enrollment = create_task(send, task, digest)
        patch, commit = build_and_dispatch(1, grant)
        actor, request = review_request(send, path, revision, 1, enrollment, patch, commit,
                                        request_changes=True, digest=digest)
        rejected = send("POST", path + "/attempts/1/reviews", request, actor=actor)
        replacement = send("POST", PROJECT + "/tasks/provision",
                           grant_request(task, revision, rejected, digest=digest), actor=6, expect=201)
        grant = replacement["grants"][0]["id"]
        enrollment = send("POST", path + "/attempts/2/enroll",
                          {**enrollment_request(revision, rejected, grant), "workflow_digest": digest}, actor=3)
        assert send("GET", path)["build_execution"]["stage"] == "ready"
        patch, commit = build_and_dispatch(2, grant)
        actor, approval = review_request(send, path, revision, 2, enrollment, patch, commit, digest=digest)
        ontology = send("POST", path + "/attempts/2/reviews", approval, actor=actor)
        actor, approval = review_request(send, path, revision, 2, enrollment, patch, commit,
                                         ontology=ontology, digest=digest)
        assert send("POST", path + "/attempts/2/reviews", approval, actor=actor)["to_state"] == BUILD + "integration-ready"
        current = send("GET", path)
        assert len(current["build_starts"]) == 2 and len(current["artifact_dispatches"]) == 2
        assert "task_authorization" not in current
    print("A replacement attempt required its own build start, dispatch and independent reviews")


def recover_cli(host, options, signer, digest, cli):
    with TemporaryDirectory(prefix="workflow-build-dispatch-cli-") as state:
        directory = Path(state)
        task = "build-dispatch-cli"
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest)
            path, revision, grant, _ = create_task(send, task, digest)
            target = path + "/attempts/1"
            claim = send("POST", path + "/leases", claim_body(digest, revision, grant, 1, 0, "cli-claim"), actor=3)
            start_args = ("build", "start", "--task", task, "--attempt", "1",
                          "--grant", grant, "--work-revision", str(revision),
                          "--lease-generation", str(claim["generation"]), "--lease-event", claim["event_id"],
                          "--key", "cli-start", "--expected-sequence", "1")
            started = workflow_cli(cli, origin, directory, 3, *start_args)
        with host(state, crash_on_exit=True, **options) as origin:
            assert workflow_cli(cli, origin, directory, 3, *start_args) == started
            patch = artifact(1)
            commit = signed(origin, signer, "POST", target + "/events",
                            commit_body(digest, revision, grant, claim, patch, "cli-commit"), actor=3)
            dispatch_args = ("build", "dispatch", "--task", task, "--attempt", "1",
                             "--grant", "phase-reviewer", "--work-revision", str(revision),
                             "--artifact-event", commit["event_id"], "--artifact-sha256", patch["sha256"],
                             "--key", "cli-dispatch")
            dispatched = workflow_cli(cli, origin, directory, 2, *dispatch_args)
        with host(state, **options) as origin:
            assert workflow_cli(cli, origin, directory, 2, *dispatch_args) == dispatched
            assert dispatched["artifact_event"] == commit["event_id"]
    print("Actual CLI signed start and explicit dispatch and returned original receipts after each crash")


def check_upgrade(host, options, old_options, signer, digest):
    with TemporaryDirectory(prefix="workflow-build-dispatch-upgrade-") as state:
        with host(state, crash_on_exit=True, **old_options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=AUTHORIZATION_DIGEST)
            base, owner_grant, approver_grant = create_authorization_task(send, "old-authorization", AUTHORIZATION_DIGEST)
            path = base + "/workflow"
            route = path + "/authorization-requests"
            revision = send("GET", path)["work_revision"]
            offer = send("POST", route, offer_input(AUTHORIZATION_DIGEST, revision, owner_grant, 0, "initial"), actor=6)
            decision_body = decision_input(AUTHORIZATION_DIGEST, revision, approver_grant, offer, "approve", "approved")
            decision = send("POST", route + "/1/decision", decision_body, actor=7)
            before = send("GET", path)
        check_schema_version(state, 31)
        with host(state, **options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            assert send("GET", path) == before
            assert send("POST", route + "/1/decision", decision_body, actor=7) == decision
            send("POST", PROJECT + "/workflow/activations",
                 {"workflow": WORKFLOW, "digest": digest, "expected_generation": 1,
                  "idempotency_key": "activate-build-dispatch"})
            after = send("POST", path + "/events", phase_input(AUTHORIZATION_DIGEST, revision, "legacy-intake"), actor=2)
            assert after["to_state"] == BUILD + "enrollment"
            old = send("GET", path)
            assert "build_execution" not in old and old["task_authorization"]["status"] == "approved"
            send("POST", path + "/attempts/1/dispatch", {
                "workflow_digest": digest, "expected_revision": revision, "expected_state": BUILD + "artifact-committed",
                "dispatch_grant_id": "phase-reviewer", "artifact_event_id": "legacy", "artifact_sha256": "a" * 64,
                "idempotency_key": "legacy-dispatch-denied"}, actor=2, expect=409)
            new_work, _, _, _ = create_task(send, "new-build-after-upgrade", digest)
            assert send("GET", new_work)["build_execution"]["stage"] == "ready"
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print(f"Real schema v31→{CURRENT_PREVIEW_SCHEMA} upgrade preserved exact .6 authorization and applied the new build lifecycle only to new .7 pins")


def replay_legacy_start(host, options, old_options, signer, digest, old_schema=None):
    with TemporaryDirectory(prefix="workflow-build-start-legacy-") as state:
        with host(state, crash_on_exit=True, **old_options) as origin:
            def send(*parts, **kwargs):
                return signed(origin, signer, *parts, **kwargs)

            bootstrap(send, digest=digest)
            task = "prior-server-build-start"
            path, revision, grant, _ = create_task(send, task, digest)
            lease = send("POST", path + "/leases",
                         claim_body(digest, revision, grant, 1, 0, "legacy-lease", seconds=2), actor=3)
            route = path + "/attempts/1/start"
            start = start_body(digest, revision, grant, lease, "legacy-start")
            receipt = send("POST", route, start, actor=3, raw=True)
            assert "transition" not in json.loads(receipt)
        if old_schema is not None:
            check_schema_version(state, old_schema)
        before = stored_start_state(state, task, legacy_projection=True)
        assert len(before[1]) == 1
        with host(state, **options) as origin:
            assert signed(origin, signer, "POST", route, start, actor=3, raw=True) == receipt
            assert signed(origin, signer, "GET", path)["build_starts"] == [json.loads(receipt)]
            signed(origin, signer, "POST", route, {**start, "expected_sequence": 1}, actor=3, expect=409)
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
        assert stored_start_state(state, task, legacy_projection=True) == before
        sleep(max(0, lease["expires_at"] / 1_000_000 - time() + 0.05))
        with host(state, crash_on_exit=True, **options) as origin:
            next_lease = signed(origin, signer, "POST", path + "/leases",
                                claim_body(digest, revision, grant, 1, lease["generation"], "next-lease"), actor=3)
            next_start = start_body(digest, revision, grant, next_lease, "next-start")
            stale = signed(origin, signer, "POST", route, {**next_start, "expected_sequence": 1},
                           actor=3, expect=409)
            assert stale["error"] == "workflow build start sequence is stale", stale
            current = {**next_start, "expected_sequence": 2}
            next_receipt = signed(origin, signer, "POST", route, current, actor=3, raw=True)
            assert json.loads(next_receipt)["transition"] == BUILD + "start-build-transition"
        with host(state, **options) as origin:
            assert signed(origin, signer, "POST", route, current, actor=3, raw=True) == next_receipt
            assert signed(origin, signer, "POST", route, start, actor=3, raw=True) == receipt
            assert signed(origin, signer, "GET", path)["build_starts"] == [
                json.loads(receipt), json.loads(next_receipt),
            ]
    version = f" from schema {old_schema}" if old_schema is not None else ""
    print(f"A legacy start receipt replayed after upgrading{version} to schema {CURRENT_PREVIEW_SCHEMA}")


def profile(host, options, signer, digest):
    count = 16
    samples = {name: [] for name in ("claim", "start", "commit", "dispatch")}
    with TemporaryDirectory(prefix="workflow-build-dispatch-profile-") as state, host(state, **options) as origin:
        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        def timed(name, route, body, actor):
            start = perf_counter_ns()
            response = send("POST", route, body, actor=actor)
            samples[name].append((perf_counter_ns() - start) / 1_000_000)
            return response

        bootstrap(send, digest=digest)
        for index in range(count):
            path, revision, grant, _ = create_task(send, f"build-profile-{index}", digest)
            target = path + "/attempts/1"
            claim = timed("claim", path + "/leases", claim_body(digest, revision, grant, 1, 0, "claim"), actor=3)
            assert claim["expires_at"] - claim["recorded_at"] == 300_000_000
            patch = artifact(1)
            assert len(patch["patch"].encode()) == 32768
            start = start_body(digest, revision, grant, claim, "start")
            timed("start", target + "/start", {**start, "expected_sequence": 1}, actor=3)
            commit = timed("commit", target + "/events",
                           commit_body(digest, revision, grant, claim, patch, "commit"), actor=3)
            timed("dispatch", target + "/dispatch",
                  dispatch_body(digest, revision, commit, patch, "dispatch"), actor=2)
    print(json.dumps({"tasks": count, "signed_operations": count * 4, "seconds_per_lease": 300,
                      "bytes_per_patch": 32768, "p95_ms": {
                          name: sorted(times)[math.ceil(.95 * count) - 1] for name, times in samples.items()
                      }}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("digest")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--previous-host-config", type=Path)
    parser.add_argument("--legacy-start-host-config", type=Path)
    parser.add_argument("--legacy-start-schema", type=int)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    if args.legacy_start_schema is not None and not args.legacy_start_host_config:
        parser.error("--legacy-start-schema requires --legacy-start-host-config")
    cfg = args.host_config.resolve()
    choices = {"native": (native, {"executable": cfg}), "worker": (worker, {"config": cfg})}
    host, options = choices[args.host]
    signer = args.signer.resolve()
    start_and_dispatch(host, options, signer, args.digest)
    recover_expired_generation(host, options, signer, args.digest)
    inherited_rework(host, options, signer, args.digest)
    if args.cli:
        recover_cli(host, options, signer, args.digest, args.cli.resolve())
    if args.previous_host_config:
        old_options = {next(iter(options)): args.previous_host_config.resolve()}
        check_upgrade(host, options, old_options, signer, args.digest)
    if args.legacy_start_host_config:
        old_options = {next(iter(options)): args.legacy_start_host_config.resolve()}
        replay_legacy_start(host, options, old_options, signer, args.digest, args.legacy_start_schema)
    if args.profile:
        profile(host, options, signer, args.digest)
