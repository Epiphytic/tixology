"""Qualify staged phase dispatch, signed wakeups and cursor replay on local hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic, sleep, time
import tomllib
from unittest.mock import patch

from rdf_revision_index import project_db, schema_version
from run import native, worker
from workflow_lifecycle_first_event import BRANCH, BUILD, PROJECT, request
from workflow_phased_coordinator import PACKAGE, enroll
from workflow_schedule import policy, seed, wait_until
from workflow_staged_integration import approve_and_claim, prepare

QUEUE = PROJECT + "/workflow/dispatch?phase=release&stage=build"
CLAIM = PROJECT + "/workflow/dispatch/claim"
REVIEWER = "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"


def call_body(key, task="visible", stage="build"):
    return {
        "phase": "release", "stage": stage, "task": task, "lease_seconds": 180,
        "operation_key": key,
    }


@contextmanager
def cli_watch(cli, origin, root):
    environment = {
        "PATH": os.environ["PATH"],
        "XDG_CONFIG_HOME": str(root),
        "XDG_STATE_HOME": str(root),
        "TIXOLOGY_SECRET_KEY": f"{4:064x}",
    }
    process = subprocess.Popen(
        [cli, "--origin", origin, "--project", PROJECT.rsplit("/", 1)[-1],
         "watch", "--stage", "build", "--phase", "release"],
        cwd=root, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
    )
    try:
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
        process.communicate(timeout=10)


def next_frame(process):
    readable, _, _ = select.select([process.stdout, process.stderr], [], [], 10)
    assert readable, "dispatch watch did not respond to a committed workflow handoff"
    if process.stdout not in readable:
        raise AssertionError(process.stderr.readline().decode())
    frame = process.stdout.readline()
    assert frame, f"watch exited with status {process.poll()}"
    return json.loads(frame)


def exercise(host, root, signer, cli):
    state = root / "state"
    with host(state, crash_on_exit=True) as origin:
        api = request(origin, signer)
        seed(api)
        policy(api)
        enroll(api, "visible")
        api("POST", PROJECT + "/grants", {
            "id": "visible-only", "parent_id": "root-task", "recipient": REVIEWER,
            "branch": BRANCH + "visible/", "actions": ["read"], "delegable": False,
        }, status=201)
        assert api("GET", QUEUE, actor=4)["tasks"] == []
        why = QUEUE.replace("/dispatch?", "/dispatch/why?") + "&task=visible"
        blocked = QUEUE.replace("/dispatch?", "/dispatch/blocked?")
        builder = api("GET", why, actor=3)
        assert builder["eligible"] and builder["stage"] == "build", builder
        scoped = api("GET", why, actor=4)
        assert not scoped["eligible"] and scoped["blockers"], scoped
        assert {row["id"] for row in api("GET", blocked, actor=4)["tasks"]} == {"visible"}
        with cli_watch(cli, origin, root) as listener:
            initial = next_frame(listener)
            assert initial["type"] == "snapshot" and initial["tasks"] == []
            assert initial["live"] == []
            cursor = initial["cursor"]
            enroll(api, "hidden")
            assert {row["task_id"] for row in api("GET", QUEUE, actor=3)["tasks"]} == {"hidden", "visible"}
            api("GET", QUEUE + "&cursor=" + cursor, actor=3, status=400)

            barrier = Barrier(2)

            def contend(key):
                barrier.wait(timeout=5)
                return key, api("POST", CLAIM, call_body(key), actor=3)

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(contend, ["eligible-claim-a", "eligible-claim-b"]))
            assert sorted(reply["resumed"] for _, reply in results) == [False, True], results
            key, claimed = next((key, reply) for key, reply in results if not reply["resumed"])
            assert claimed["task_id"] == "visible"
            assert claimed["lease"]["generation"] == 1
            resumed_why = api("GET", why, actor=3)
            assert resumed_why["resumable"] and not resumed_why["eligible"]
            assert resumed_why["lease"]["expires_at_micros"] == claimed["lease"]["expires_at"]
            explained = api("GET", QUEUE.replace("/dispatch?", "/dispatch/explain?"), actor=3)
            live, = explained["live"]
            assert live["task"]["task_id"] == "visible" and live["explanation"]["resumable"]
            observer = api("GET", why, actor=4)
            assert not observer["eligible"] and not observer["resumable"]
            assert observer["role"] == claimed["role"], observer
            assert observer["lease"] == {"expires_at_micros": claimed["lease"]["expires_at"], "held_by_caller": False}
            assert "active_role_lease" in {reason["code"] for reason in observer["blockers"]}
            api("GET", why.replace("task=visible", "task=hidden"), actor=4, status=404)
            assert all(reply["lease"]["event_id"] == claimed["lease"]["event_id"] for _, reply in results)

            while True:
                frame = next_frame(listener)
                assert frame["type"] == "replay", frame
                if frame["events"]:
                    break
            assert len(frame["events"]) == 1, frame
            event, = frame["events"]
            assert event["task_id"] == "visible" and event["event_id"] == claimed["lease"]["event_id"]
            assert api("GET", QUEUE + "&cursor=" + frame["cursor"], actor=4)["events"] == []
            assert api("GET", QUEUE, actor=3)["live"][0]["event_id"] == claimed["lease"]["event_id"]
            assert api("GET", QUEUE, actor=3)["tasks"] == []
            api("POST", CLAIM, {**call_body(key), "lease_seconds": 2}, actor=3, status=409)
            api("POST", CLAIM, call_body("outside"), actor=4, status=200)
            repair = PROJECT + "/tasks/visible/workflow/dispatch-repair"
            evidence = {
                "reason": "worker_exited", "workflow_digest": claimed["workflow_digest"],
                "work_revision": claimed["work_revision"], "role": claimed["role"],
                "lease_event_id": claimed["lease"]["event_id"],
                "lease_generation": claimed["lease"]["generation"], "operation_key": "repair-visible",
            }
            api("POST", repair, evidence, actor=4, status=403)
            api("POST", PROJECT + "/tasks/visible/comment", {"comment": "not authorized"}, actor=3, status=403)
            api("POST", repair, {**evidence, "reason": "expiry_limit"}, actor=3, status=409)
            api("POST", repair, {**evidence, "reason": "arbitrary"}, actor=3, status=400)
            api("POST", repair, {**evidence, "lease_generation": 2}, actor=3, status=403)
            recorded = api("POST", repair, evidence, actor=3)
            assert recorded["reason"] == "worker_exited" and recorded["task_id"] == "visible"
            assert api("POST", repair, evidence, actor=3) == recorded
            api("POST", repair, {**evidence, "operation_key": "repair-duplicate"}, actor=3, status=409)
            api("POST", repair, {**evidence, "reason": "stale_workflow_step"}, actor=3, status=409)
            assert api("GET", repair, actor=4)["repairs"] == [recorded]

    with host(state) as origin:
        api = request(origin, signer)
        assert api("GET", repair, actor=3)["repairs"] == [recorded]
        assert api("POST", CLAIM, call_body(key), actor=3) == claimed
        replay = api("GET", QUEUE + "&cursor=" + cursor, actor=4)
        assert replay["events"] == [event]
        api("POST", PROJECT + "/grants/visible-only/revoke")
        api("GET", QUEUE + "&cursor=" + cursor, actor=4, status=403)
        builder_cursor = api("GET", QUEUE, actor=3)["cursor"]

    # Advance the journal in disposable storage without thousands of fixture
    # requests. The inserted row copies an already validated handoff shape.
    with closing(sqlite3.connect(project_db(state))) as db, db:
        assert schema_version(db) >= 89
        assert db.execute("SELECT COUNT(*) FROM workflow_working_role_leases").fetchone() == (1,)
        db.execute("""
            INSERT INTO workflow_handoff_notifications (
                sequence, task_id, workflow_digest, attempt, work_revision, kind, transition,
                from_state, to_state, actor, request_id, event_id, recorded_at, lease_role, lease_generation
            )
            SELECT sequence + 2049, task_id, workflow_digest, attempt, work_revision, kind, transition,
                from_state, to_state, actor, 'fixture-old-cursor', 'fixture-old-cursor',
                recorded_at, lease_role, lease_generation
            FROM workflow_handoff_notifications ORDER BY sequence DESC LIMIT 1
        """)

    with host(state) as origin:
        api = request(origin, signer)
        renewed = api("GET", QUEUE + "&cursor=" + builder_cursor, actor=3)
        assert renewed["type"] == "resync_required"
        assert renewed["cursor"] != builder_cursor
        assert renewed["live"][0]["event_id"] == claimed["lease"]["event_id"]


def timed_policy_parity(host, root, signer):
    with host(root / "timed-policy") as origin:
        api = request(origin, signer)
        seed(api)
        policy(api)
        enroll(api, "governed")
        api("POST", PROJECT + "/rules/dispatch-explain/promote", {
            "expected_revision": 0, "selector": {"ticket": "governed"},
            "lifecycle": {"required_skills": ["release"]},
        }, status=201)
        task = PROJECT + "/tasks/governed"
        api("POST", task + "/accept", {})
        until = int(time()) + 4
        api("POST", task + "/defer", {"until": until, "reason": "Wait for maintenance",
            "expected_sequence": 0, "operation_key": "defer-managed"})
        queue = QUEUE + "&task=governed"
        why = queue.replace("/dispatch?", "/dispatch/why?")
        before = api("GET", why, actor=3)
        assert [row["code"] for row in before["blockers"]] == ["deferred", "lifecycle_policy"]
        assert before["role"] == BUILD + "builder"
        assert api("GET", queue, actor=3)["tasks"] == []
        assert api("POST", CLAIM, call_body("before-expiry", task="governed"), actor=3)["task_id"] is None
        sleep(max(0, until - time()) + 0.1)
        assert [row["code"] for row in api("GET", why, actor=3)["blockers"]] == ["lifecycle_policy"]
        schedule = api("GET", PROJECT + "/phases/release/schedule", actor=3)
        assert [row["task_id"] for row in schedule["ready"]] == ["governed"], schedule
        assert api("GET", queue, actor=3)["tasks"] == []
        assert api("POST", CLAIM, call_body("after-expiry", task="governed"), actor=3)["task_id"] is None


def expired_repair(host, root, signer):
    with host(root / "expiry") as origin:
        api = request(origin, signer)
        seed(api)
        policy(api, retries=1)
        enroll(api, "expiry")
        claim = api("POST", CLAIM, {
            **call_body("expiring-lease", task="expiry"), "lease_seconds": 4,
        }, actor=3)
        lease = claim["lease"]
        resume_request = call_body("resume-expiring-lease", task="expiry")
        resumed = api("POST", CLAIM, resume_request, actor=3)
        assert resumed["resumed"] and resumed["lease"]["event_id"] == lease["event_id"]
        wait_until(lease["expires_at"])
        assert api("POST", CLAIM, resume_request, actor=3) == resumed
        repair = PROJECT + "/tasks/expiry/workflow/dispatch-repair"
        evidence = {
            "reason": "expiry_limit", "workflow_digest": claim["workflow_digest"],
            "work_revision": claim["work_revision"], "role": claim["role"],
            "lease_event_id": lease["event_id"], "lease_generation": lease["generation"],
            "operation_key": "expiry-repair",
        }
        api("POST", repair, {**evidence, "reason": "worker_exited"}, actor=3, status=403)
        alert = api("GET", QUEUE, actor=3)["expiry_alerts"]
        assert len(alert) == 1 and alert[0]["task_id"] == "expiry", alert
        row = api("POST", repair, evidence, actor=3)
        assert row["reason"] == "expiry_limit" and row["lease_event_id"] == lease["event_id"]
        assert api("GET", repair, actor=3)["repairs"] == [row]
        policy(api, retries=2)
        replacement = api("POST", CLAIM, call_body("replace-expired-lease", task="expiry"), actor=3)
        assert replacement["lease"]["generation"] == lease["generation"] + 1
        assert api("POST", repair, evidence, actor=3) == row
        assert api("POST", CLAIM, resume_request, actor=3) == resumed
        api("POST", PROJECT + "/grants/" + row["grant_id"] + "/revoke")
        api("POST", repair, evidence, actor=3, status=403)
        assert api("GET", repair, actor=3)["repairs"] == [row]


def other_roles(host, root, signer):
    state = root / "roles"
    with host(state) as origin:
        api = request(origin, signer)
        seed(api)
        policy(api)
        claims = []

        def send(method, route, body=None, *, actor=1, status=200, raw=False):
            if method == "POST" and route.endswith("/dispatch") and actor == 2:
                body, actor = {**body, "dispatch_grant_id": "root-task"}, 1
            stage = next((
                name for name in ("review", "integration") if route.endswith(f"/{name}-leases")
            ), None)
            if method != "POST" or status != 200 or stage is None:
                return api(method, route, body, actor=actor, status=status, raw=raw)
            task = route.split("/tasks/", 1)[1].split("/", 1)[0]
            before = api("GET", QUEUE.removesuffix("build") + stage + "&task=" + task, actor=actor)
            planned, = before["tasks"]
            assert planned["step"]["route"] == route.removeprefix(PROJECT)
            why = QUEUE.removesuffix("build").replace("/dispatch?", "/dispatch/why?") + stage + "&task=" + task
            explanation = api("GET", why, actor=actor)
            assert explanation["eligible"] and explanation["role"] == planned["claim_role"], explanation
            assert explanation["work_revision"] == planned["work_revision"]
            explain = why.replace("/dispatch/why?", "/dispatch/explain?")
            assert api("GET", explain, actor=actor)["tasks"][0]["task"] == planned
            input = call_body(f"dispatch-{body['idempotency_key']}", task, stage)
            stage_builders = []
            if not claims or stage == "integration":
                serial = len(claims)
                api("POST", PROJECT + "/phases/release/schedule", {
                    "parallelism": 1, "build_limit": 1, "review_limit": 1,
                    "integration_limit": 1, "aging_seconds": 1, "expiry_retry_limit": 3,
                })
                for prefix in ("blocker", "newer"):
                    stage_builders.append(enroll(api, f"{prefix}-{serial}")[2])
                first = api("POST", CLAIM, {
                    **call_body(f"take-before-wait-{serial}", task=f"blocker-{serial}"),
                    "lease_seconds": 6,
                }, actor=3)
                assert first["task_id"] == f"blocker-{serial}", first
                if not claims:
                    with closing(sqlite3.connect(project_db(state))) as db:
                        assert db.execute("SELECT count(*) FROM workflow_dispatch_waiters").fetchone() == (0,)
                        assert api("GET", QUEUE.removesuffix("build") + stage, actor=actor)["tasks"] == []
                        assert db.execute("SELECT count(*) FROM workflow_dispatch_waiters").fetchone() == (0,)
                # Stage-only polling registers the eligible downstream worker
                # even though the live build lease currently occupies the slot.
                waiting = api("POST", CLAIM, {**input, "task": None}, actor=actor)
                assert waiting == {"task_id": None, "lease": None}, waiting
                if not claims:
                    # The exact same worker can express demand through a
                    # nested scope without overwriting the enclosing scope.
                    nested_wait = api("POST", CLAIM, {**input, "phase": "nested", "task": None}, actor=actor)
                    assert nested_wait == waiting
                    with closing(sqlite3.connect(project_db(state))) as db:
                        assert db.execute(
                            "SELECT phase_id FROM workflow_dispatch_waiters ORDER BY phase_id",
                        ).fetchall() == [("nested",), ("release",)]
                wait_until(first["lease"]["expires_at"])
                assert api("GET", QUEUE, actor=3)["tasks"] == []
                if not claims:
                    # Simulate the stored demand deadline passing while the
                    # role and task remain eligible. GET must release the slot.
                    with closing(sqlite3.connect(project_db(state))) as db:
                        deadlines = db.execute(
                            "SELECT expires_at, phase_id FROM workflow_dispatch_waiters WHERE task_id = ?", (task,),
                        ).fetchall()
                        with db:
                            db.execute("UPDATE workflow_dispatch_waiters SET expires_at = 0 WHERE task_id = ?", (task,))
                        assert api("GET", QUEUE, actor=3)["tasks"]
                        with db:
                            db.executemany(
                                "UPDATE workflow_dispatch_waiters SET expires_at = ? WHERE phase_id = ? AND task_id = ?",
                                [(deadline, phase, task) for deadline, phase in deadlines],
                            )
                attempt = api("POST", CLAIM, call_body(f"arriving-{serial}", task=None), actor=3)
                assert attempt == {"task_id": None, "lease": None}, attempt
                named = api("POST", CLAIM, call_body(f"named-arrival-{serial}", task=f"newer-{serial}"), actor=3)
                assert named == attempt, named
            claimed = api("POST", CLAIM, input, actor=actor)
            assert claimed["task_id"] == task and claimed["stage"] == stage, (stage, actor, claimed)
            assert claimed["role"] == planned["claim_role"]
            assert claimed["resumed"] is False
            for grant in stage_builders:
                api("POST", PROJECT + f"/grants/{grant}/revoke")
            assert api("POST", CLAIM, input, actor=actor, raw=True) == api(
                "POST", CLAIM, input, actor=actor, raw=True,
            )
            claims.append((stage, claimed["role"]))
            return json.dumps(claimed["lease"], separators=(",", ":")).encode() if raw else claimed["lease"]

        api("POST", PROJECT + "/phases", {"id": "nested", "path": BRANCH + "other-roles/"}, status=201)
        api("POST", PROJECT + "/phases/nested/accept", {"tasks": []})
        policy(api, PROJECT + "/phases/nested/schedule")
        case = prepare(send, package=PACKAGE, intake_setup=lambda client, _: enroll(client, "other-roles"))
        approve_and_claim(send, case, state)
        assert claims == [
            ("review", "https://tixology.dev/workflows/reviewed-build#ontology-reviewer"),
            ("review", "https://tixology.dev/workflows/reviewed-build#technical-reviewer"),
            ("integration", "https://tixology.dev/workflows/reviewed-build#integrator"),
        ], claims



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("provide a prebuilt preview host")
    cli = args.cli.resolve(strict=True)
    signer = args.signer.resolve(strict=True)
    hosts = {}
    if args.native_bin:
        hosts["sqlite"] = lambda state, **options: native(
            state, executable=args.native_bin.resolve(strict=True), **options,
        )
    if args.worker_config:
        config = args.worker_config.resolve(strict=True)
        settings = tomllib.loads(config.read_text())
        if "build" in settings or not (config.parent / settings["main"]).is_file():
            parser.error("Worker config must reference a prebuilt local shim and omit [build]")
        hosts["workerd"] = lambda state, **options: worker(state, config=config, **options)
    for label, host in hosts.items():
        started = monotonic()
        with TemporaryDirectory(prefix=f"workflow-dispatch-{label}-") as directory:
            root = Path(directory)
            with patch.dict(os.environ, {
                "PATH": os.environ["PATH"],
                "XDG_CONFIG_HOME": directory,
                "XDG_STATE_HOME": directory,
                "CLOUDFLARE_CF_FETCH_ENABLED": "false",
                "CLOUDFLARE_DEV_REGISTRY_PATH": str(root / "registry"),
                "npm_config_cache": os.environ.get("npm_config_cache", str(Path.home() / ".npm")),
                "npm_config_offline": "true",
            }, clear=True):
                exercise(host, root, signer, cli)
                other_roles(host, root, signer)
                expired_repair(host, root, signer)
                timed_policy_parity(host, root, signer)
        print(f"{label}: dispatch, retained claim, wake, scoped replay, resync and lease repair passed in {monotonic() - started:.2f}s")


if __name__ == "__main__":
    main()
