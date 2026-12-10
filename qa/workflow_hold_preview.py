"""Check the opt-in builder hold lifecycle with signed local HTTP."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
import time

from run import native, worker
from workflow_role_preview import CURRENT_PREVIEW_SCHEMA, check_schema_version
import workflow_integration_preview as integration
from workflow_rework_profile import BRANCH, BUILD, ISSUER, PATCH, PROJECT, bootstrap, enroll_initial_attempt, signed


CONTROLLER = "5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc"
DELEGATOR = "acd484e2f0c7f65309ad178a9f559abde09796974c57e714c35f110dfc27ccbe"


def admitted(send, task, digest, *, nominate=True):
    send("POST", PROJECT + "/nodes",
         {"id": task, "path": BRANCH + task + "/", "title": "Builder hold"}, expect=201)
    send("POST", PROJECT + f"/tasks/{task}/accept",
         {"workflow_digest": digest, "enrollment_issuer": ISSUER})
    path, revision, enrollment_grant, _ = enroll_initial_attempt(send, task, digest=digest)
    control = f"{task}-hold-control"
    send("POST", PROJECT + "/grants",
         {"id": control, "parent_id": "root-task", "recipient": CONTROLLER,
          "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False},
         expect=201)
    assignment = {"task": task, "grant": control}
    if nominate:
        send("POST", PROJECT + "/workflow/hold-authority?unexpected=1", assignment, expect=404)
        receipt = send("POST", PROJECT + "/workflow/hold-authority", assignment)
        assert send("POST", PROJECT + "/workflow/hold-authority", assignment) == receipt
    return path, revision, enrollment_grant, control


def lease_request(digest, revision, grant, generation, key, seconds=300):
    return {
        "workflow_digest": digest, "expected_revision": revision, "expected_state": BUILD + "artifact-ready",
        "role": BUILD + "builder", "attempt": 1, "enrollment_grant_id": grant,
        "expected_generation": generation, "idempotency_key": key, "lease_seconds": seconds,
    }


def hold_request(digest, revision, control, generation, active, key):
    return {
        "workflow_digest": digest, "expected_revision": revision, "hold_grant_id": control,
        "expected_generation": generation, "expected_active": active, "idempotency_key": key,
        "reason": "Wait for fixture input",
    }


def artifact():
    return {"base": "a" * 40, "head": "b" * 40, "patch": PATCH,
            "sha256": hashlib.sha256(PATCH.encode()).hexdigest()}


def resume_request(digest, revision, control, key):
    return {"workflow_digest": digest, "expected_revision": revision,
            "hold_grant_id": control, "idempotency_key": key}


def idle_then_acknowledged(send, digest):
    path, revision, grant, control = admitted(send, "checkpoint", digest)
    attempt = path + "/attempts/1"
    base = attempt + "/holds"
    request = hold_request(digest, revision, control, 0, False, "pause-while-idle")
    send("POST", base, request, actor=3, expect=403)
    send("POST", base, {**request, "expected_active": True}, actor=7, expect=409)
    send("POST", base + "?unexpected=1", request, actor=7, expect=404)
    first = send("POST", base, request, actor=7)
    assert first["status"] == "held" and first["resolution"] == "idle"
    assert send("POST", base, request, actor=7) == first
    lease = lease_request(digest, revision, grant, 0, "builder-after-idle")
    send("POST", path + "/leases", lease, actor=3, expect=409)
    send("POST", f"{base}/{first['sequence']}/resume",
         resume_request(digest, revision, control, "resume-idle"), actor=7)
    running = send("POST", path + "/leases", lease, actor=3)
    generation = running["generation"]
    assert generation == 1
    request = hold_request(digest, revision, control, generation, True, "pause-active-builder")
    pending = send("POST", base, request, actor=7)
    assert pending["status"] == "pending"
    assert pending["deadline_micros"] == running["expires_at"]
    hold = f"{base}/{pending['sequence']}"
    send("POST", hold + "/resume", resume_request(digest, revision, control, "too-early"), actor=7, expect=409)
    handoff = {
        "workflow_digest": digest, "expected_revision": revision, "expected_state": BUILD + "artifact-ready",
        "role": BUILD + "builder", "transition": BUILD + "submit-transition", "enrollment_grant_id": grant,
        "lease_generation": generation, "artifact": artifact(), "idempotency_key": "late-submit",
    }
    send("POST", attempt + "/events", handoff, actor=3, expect=409)
    checkpoint = {
        "workflow_digest": digest, "expected_revision": revision, "enrollment_grant_id": grant,
        "lease_generation": generation, "idempotency_key": "save-checkpoint", "checkpoint": artifact(),
    }
    send("POST", hold + "/ack", {**checkpoint, "lease_generation": generation + 1}, actor=3, expect=409)
    send("POST", hold + "/ack",
         {**checkpoint, "checkpoint": {**artifact(), "sha256": "0" * 64}}, actor=3, expect=400)
    send("POST", hold + "/ack?unexpected=1", checkpoint, actor=3, expect=404)
    acknowledged = send("POST", hold + "/ack", checkpoint, actor=3)
    assert acknowledged["status"] == "held" and acknowledged["resolution"] == "acknowledged"
    assert send("POST", hold + "/ack", checkpoint, actor=3) == acknowledged
    send("GET", hold + "/checkpoint?unexpected=1", actor=4, expect=404)
    assert send("GET", hold + "/checkpoint", actor=4)["checkpoint"] == artifact()
    resume = resume_request(digest, revision, control, "resume-checkpoint")
    send("POST", hold + "/resume?unexpected=1", resume, actor=7, expect=404)
    resumed = send("POST", hold + "/resume", resume, actor=7)
    assert resumed["status"] == "resumed"
    assert send("POST", hold + "/resume", resume, actor=7) == resumed
    send("POST", attempt + "/events", handoff, actor=3, expect=409)
    stale = lease_request(digest, revision, grant, 0, "stale-after-resume")
    send("POST", path + "/leases", stale, actor=3, expect=409)
    next_lease = send("POST", path + "/leases",
                      lease_request(digest, revision, grant, generation, "claim-resumed"), actor=3)
    assert next_lease["generation"] == generation + 1
    second = send("POST", base,
                  hold_request(digest, revision, control, next_lease["generation"], True, "pause-again"), actor=7)
    second_route = f"{base}/{second['sequence']}"
    no_progress = {**checkpoint, "lease_generation": next_lease["generation"], "idempotency_key": "no-progress"}
    no_progress.pop("checkpoint")
    send("POST", second_route + "/ack", {**no_progress, "no_progress": True}, actor=3)
    assert send("GET", second_route + "/checkpoint", actor=4)["source_sequence"] == pending["sequence"]
    send("POST", second_route + "/resume", resume_request(digest, revision, control, "resume-second"), actor=7)
    generation = next_lease["generation"]
    idle = send("POST", base, hold_request(digest, revision, control, generation, False, "pause-fenced"), actor=7)
    idle_route = f"{base}/{idle['sequence']}"
    assert idle["resolution"] == "idle"
    assert send("GET", idle_route + "/checkpoint", actor=4)["source_sequence"] == pending["sequence"]
    send("POST", idle_route + "/resume", resume_request(digest, revision, control, "resume-fenced"), actor=7)
    ready = Barrier(2)

    def race(key):
        ready.wait(timeout=5)
        return send("POST", path + "/leases", lease_request(digest, revision, grant, generation, key),
                    actor=3, expect=(200, 409))

    with ThreadPoolExecutor(max_workers=2) as pool:
        leases = list(pool.map(race, ("final-builder-one", "final-builder-two")))
    winners = [value for value in leases if "generation" in value]
    assert len(winners) == 1, leases
    [final_lease] = winners
    completed = send("POST", attempt + "/events",
                     {**handoff, "lease_generation": final_lease["generation"]}, actor=3)
    assert completed["to_state"] == BUILD + "ontology-ready"


def wait_for_expiry(state, task, sequence):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        paths = set(Path(state).rglob("*.sqlite")) | set(Path(state).rglob("*.sqlite3"))
        for path in paths:
            try:
                db = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=.1)
            except sqlite3.OperationalError as error:
                if error.sqlite_errorcode & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_CANTOPEN):
                    continue
                raise
            with closing(db) as db:
                exists = db.execute(
                    "SELECT 1 FROM sqlite_schema WHERE name = 'workflow_attempt_hold_resolutions'"
                ).fetchone()
                if exists:
                    value = db.execute(
                        "SELECT kind, fenced_generation, deadline_micros, recorded_at "
                        "FROM workflow_attempt_hold_resolutions WHERE task_id=? AND hold_sequence=?",
                        (task, sequence),
                    ).fetchone()
                    if value:
                        return value
        time.sleep(.05)
    raise AssertionError("expiry was not materialized by host maintenance without a task request")


def expired_during_restart(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-hold-restart-") as state:
        task = "hold-expiry"
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*args, **kwargs):
                return signed(origin, signer, *args, **kwargs)

            bootstrap(send, digest=digest)
            path, revision, grant, control = admitted(send, task, digest)
            lease = send("POST", path + "/leases",
                         lease_request(digest, revision, grant, 0, "expiring-lease", seconds=4), actor=3)
            hold = send("POST", path + "/attempts/1/holds",
                        hold_request(digest, revision, control, lease["generation"], True, "pause-unconfirmed"),
                        actor=7)
            assert hold["status"] == "pending"
        with host(state, **options) as origin:
            resolution = wait_for_expiry(state, task, hold["sequence"])
            assert resolution[:3] == ("expired_unconfirmed", lease["generation"], lease["expires_at"])
            assert resolution[3] >= lease["expires_at"]
            hold_route = path + f"/attempts/1/holds/{hold['sequence']}"
            late = {"workflow_digest": digest, "expected_revision": revision, "enrollment_grant_id": grant,
                    "lease_generation": lease["generation"], "idempotency_key": "late-checkpoint",
                    "checkpoint": artifact()}
            signed(origin, signer, "POST", hold_route + "/ack", late, actor=3, expect=409)
            resume = resume_request(digest, revision, control, "resume-after-expiry")
            recorded = signed(origin, signer, "POST", hold_route + "/resume", resume, actor=7)
            assert recorded["status"] == "resumed"
            assert recorded["last_verified_checkpoint_sequence"] is None
            assert signed(origin, signer, "POST", hold_route + "/resume", resume, actor=7) == recorded
            next_lease = signed(
                origin, signer, "POST", path + "/leases",
                lease_request(digest, revision, grant, lease["generation"], "claim-after-expiry"), actor=3,
            )
            assert next_lease["generation"] == lease["generation"] + 1


def resume_due_without_prior_alarm(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-hold-due-resume-") as state, host(state, **options) as origin:
        def send(*args, **kwargs):
            return signed(origin, signer, *args, **kwargs)

        bootstrap(send, digest=digest)
        path, revision, grant, control = admitted(send, "due-resume", digest)
        lease = send("POST", path + "/leases",
                     lease_request(digest, revision, grant, 0, "due-resume-lease", seconds=3), actor=3)
        base = path + "/attempts/1/holds"
        hold = send("POST", base,
                    hold_request(digest, revision, control, lease["generation"], True, "due-resume-hold"),
                    actor=7)
        time.sleep(max(0, lease["expires_at"] / 1_000_000 - time.time() + 0.02))
        resume = send("POST", f"{base}/{hold['sequence']}/resume",
                      resume_request(digest, revision, control, "due-resume-key"), actor=7)
        assert resume["status"] == "resumed"
        resolution = wait_for_expiry(state, "due-resume", hold["sequence"])
        assert resolution[:3] == ("expired_unconfirmed", lease["generation"], lease["expires_at"])


def cli_hold(cli, origin, directory, actor, *args, project=PROJECT):
    env = {
        **os.environ, "TIXOLOGY_SECRET_KEY": f"{actor:064x}",
        "XDG_CONFIG_HOME": str(directory / "cli-config"),
        "XDG_STATE_HOME": str(directory / "cli-state"),
    }
    proc = subprocess.run(
        [str(cli), "--origin", origin, "--project", project.rsplit("/", 1)[-1], "workflow", *args],
        env=env, cwd=directory, capture_output=True, text=True, timeout=20,
    )
    assert proc.returncode == 0, proc
    return json.loads(proc.stdout)


def signed_cli_recovery(host, options, signer, digest, cli):
    with TemporaryDirectory(prefix="workflow-hold-cli-") as state:
        directory = Path(state)
        task = "cli-keeper"
        scope = ("--task", task, "--attempt", "1")
        with host(state, crash_on_exit=True, **options) as origin:
            def send(*args, **kwargs):
                return signed(origin, signer, *args, **kwargs)

            bootstrap(send, digest=digest)
            path, revision, grant, control = admitted(send, task, digest, nominate=False)
            cli_hold(cli, origin, directory, 1, "hold-authority", "--task", task, "--grant", control)
            lease = send("POST", path + "/leases",
                         lease_request(digest, revision, grant, 0, "builder-cli"), actor=3)
            request = ("hold", "request", *scope, "--work-revision", str(revision), "--hold-grant", control,
                       "--key", "open-hold-cli", "--expected-generation", str(lease["generation"]),
                       "--expected-active", "true", "--reason", "Hold the CLI checkpoint")
            pending = cli_hold(cli, origin, directory, 7, *request)
            assert pending["status"] == "pending"

        with host(state, crash_on_exit=True, **options) as origin:
            assert cli_hold(cli, origin, directory, 7, *request) == pending
            seq = ("--sequence", str(pending["sequence"]))
            patch = directory / "checkpoint.json"
            patch.write_text(json.dumps(artifact()))
            acknowledge = ("hold", "ack", *scope, *seq, "--work-revision", str(revision),
                           "--enrollment-grant", grant, "--lease-generation", str(lease["generation"]),
                           "--key", "ack-hold-cli", "--checkpoint", str(patch))
            ack = cli_hold(cli, origin, directory, 3, *acknowledge)
            assert ack["resolution"] == "acknowledged"

        with host(state, crash_on_exit=True, **options) as origin:
            assert cli_hold(cli, origin, directory, 3, *acknowledge) == ack
            proof = cli_hold(cli, origin, directory, 4, "hold", "checkpoint", *scope, *seq)
            assert proof["checkpoint"] == artifact()
            resume = ("hold", "resume", *scope, *seq, "--work-revision", str(revision),
                      "--hold-grant", control, "--key", "resume-hold-cli")
            resumed = cli_hold(cli, origin, directory, 7, *resume)
            assert resumed["status"] == "resumed"

        with host(state, **options) as origin:
            assert cli_hold(cli, origin, directory, 7, *resume) == resumed
            fresh = signed(origin, signer, "POST", path + "/leases", lease_request(
                digest, revision, grant, lease["generation"], "claim-cli-resumed",
            ), actor=3)
            assert fresh["generation"] == lease["generation"] + 1
    print("Signed CLI retained the original checkpoint and receipts across three host deaths")


def revocation_keeps_the_hold(send, digest):
    task = "revoked-controller"
    path, revision, builder, _ = admitted(send, task, digest, nominate=False)
    branch = BRANCH + task + "/"
    parent = "controller-ancestor"
    control = "controller-descendant"
    send("POST", PROJECT + "/grants",
         {"id": parent, "parent_id": "root-task", "recipient": DELEGATOR,
          "branch": branch, "actions": ["read", "approve"], "delegable": True}, expect=201)
    send("POST", PROJECT + "/grants",
         {"id": control, "parent_id": parent, "recipient": CONTROLLER,
          "branch": branch, "actions": ["read", "approve"], "delegable": False}, actor=9, expect=201)
    send("POST", PROJECT + "/workflow/hold-authority", {"task": task, "grant": control})
    base = path + "/attempts/1/holds"
    held = send("POST", base, hold_request(digest, revision, control, 0, False, "hold-revoked"), actor=7)
    assert held["status"] == "held"
    send("POST", PROJECT + f"/grants/{parent}/revoke")
    route = f"{base}/{held['sequence']}/resume"
    send("POST", route, resume_request(digest, revision, control, "cannot-resume"), actor=7, expect=403)
    # The independently retained READ grant still lets the original holder observe the hold.
    assert send("GET", path, actor=7)["hold"]["status"] == "held"
    send("POST", path + "/leases", lease_request(digest, revision, builder, 0, "blocked-claim"),
         actor=3, expect=409)


def exercise(host, options, signer, digest):
    with TemporaryDirectory(prefix="workflow-hold-preview-") as state, host(state, **options) as origin:
        def send(*args, **kwargs):
            return signed(origin, signer, *args, **kwargs)

        bootstrap(send, digest=digest)
        idle_then_acknowledged(send, digest)
        revocation_keeps_the_hold(send, digest)


def upgrade_29(host, options, old_options, signer, digest):
    with TemporaryDirectory(prefix="workflow-hold-upgrade-") as state:
        task = "integration-before-hold"
        directory = Path(state)
        with host(state, crash_on_exit=True, **old_options) as origin:
            def send(*args, **kwargs):
                return signed(origin, signer, *args, **kwargs)

            integration.bootstrap(send, digest=integration.DIGEST, phase=False)
            artifact_value, objects = integration.git_fixture(directory / "git")
            route, revision, *events = integration.approved_attempt(send, task, artifact_value)
            maintainer = integration.designate(send, task, "maintainer", integration.MAINTAINER)
            integrator = integration.designate(send, task, "integrator", integration.INTEGRATOR)
            _, auth = integration.authorize(send, route, revision, events, artifact_value, maintainer)
            _, lease = integration.claim(send, route, revision, integrator, auth)
            time.sleep(max(0, auth["recorded_at"] // 1_000_000 + 1 - time.time() + .02))
            result = integration.result_body(revision, integrator, auth, lease, objects)
            proof = send("POST", route + "/integrations", result, actor=8)
            pin = send("GET", route.rsplit("/attempts/", 1)[0])
        check_schema_version(state, 29)
        with host(state, **options) as origin:
            def send(*args, **kwargs):
                return signed(origin, signer, *args, **kwargs)

            assert send("GET", route.rsplit("/attempts/", 1)[0]) == pin
            assert send("POST", route + "/integrations", result, actor=8) == proof
            assert send("GET", route + f"/integration-receipts/integrator/{integrator}/record-merge",
                        actor=8) == proof
            sends = [
                ("/holds", hold_request(digest, revision, "legacy", 0, False, "legacy-open")),
                ("/holds/1/ack", {"workflow_digest": digest, "expected_revision": revision,
                                 "enrollment_grant_id": "legacy", "lease_generation": 1,
                                 "idempotency_key": "legacy-checkpoint", "checkpoint": artifact_value}),
                ("/holds/1/resume", resume_request(digest, revision, "legacy", "legacy-resume")),
            ]
            for suffix, body in sends:
                send("POST", route + suffix, body, expect=409)
            send("GET", route + "/holds/1/checkpoint", expect=409)
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)
    print(f"Real signed schema 29→{CURRENT_PREVIEW_SCHEMA} upgrade retained exact .4 integration proof and refused hold routes")


def profile(host, options, signer, digest):
    count = 16
    samples = {key: [] for key in ("request", "checkpoint", "resume")}
    with TemporaryDirectory(prefix="workflow-hold-profile-") as state, host(state, **options) as origin:
        def send(*args, **kwargs):
            return signed(origin, signer, *args, **kwargs)

        def timed(name, command):
            before = time.perf_counter_ns()
            answer = command()
            samples[name].append((time.perf_counter_ns() - before) / 1_000_000)
            return answer

        bootstrap(send, digest=digest)
        for index in range(count):
            path, revision, grant, control = admitted(send, f"hold-profile-{index}", digest)
            active = send("POST", path + "/leases", lease_request(digest, revision, grant, 0, "profile-lease"), actor=3)
            assert (active["expires_at"] - active["recorded_at"]) == 300_000_000
            base = path + "/attempts/1/holds"
            opened = timed("request", lambda: send("POST", base,
                hold_request(digest, revision, control, active["generation"], True, "profile-hold"), actor=7))
            route = f"{base}/{opened['sequence']}"
            patch = f"{PATCH:<32768}"
            payload = {"workflow_digest": digest, "expected_revision": revision,
                       "enrollment_grant_id": grant, "lease_generation": active["generation"],
                       "idempotency_key": "profile-checkpoint",
                       "checkpoint": {**artifact(), "patch": patch,
                                      "sha256": hashlib.sha256(patch.encode()).hexdigest()}}
            if index == 0:
                excessive = patch + "x"
                send("POST", route + "/ack", {**payload, "checkpoint": {
                    **payload["checkpoint"], "patch": excessive,
                    "sha256": hashlib.sha256(excessive.encode()).hexdigest(),
                }}, actor=3, expect=413)
            ack = timed("checkpoint", lambda: send("POST", route + "/ack", payload, actor=3))
            assert ack["checkpoint"]["bytes"] == 32768
            resumed = timed("resume", lambda: send("POST", route + "/resume",
                resume_request(digest, revision, control, "profile-resume"), actor=7))
            assert resumed["status"] == "resumed"
        p95 = {name: sorted(values)[math.ceil(.95 * len(values)) - 1] for name, values in samples.items()}
        print(json.dumps({"tasks": count, "signed_operations": count * len(p95), "p95_ms": p95,
                          "samples_each": count, "lease_seconds": 300, "checkpoint_bytes": 32768}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("digest")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--prior-host-config", type=Path)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    config = args.host_config.resolve()
    host, options = ((native, {"executable": config}) if args.host == "native"
                     else (worker, {"config": config}))
    exercise(host, options, args.signer.resolve(), args.digest)
    expired_during_restart(host, options, args.signer.resolve(), args.digest)
    resume_due_without_prior_alarm(host, options, args.signer.resolve(), args.digest)
    if args.cli:
        signed_cli_recovery(host, options, args.signer.resolve(), args.digest, args.cli.resolve())
    if args.prior_host_config:
        prior = dict.fromkeys(options, args.prior_host_config.resolve())
        upgrade_29(host, options, prior, args.signer.resolve(), args.digest)
    if args.profile:
        profile(host, options, args.signer.resolve(), args.digest)
