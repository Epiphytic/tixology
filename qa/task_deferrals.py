"""Qualify signed task deferrals and watch deadlines on disposable local hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter, time
from urllib.parse import urlsplit

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import ROOT, native, suite_worker
from signing import OPERATOR
from workflow_dispatch import CLAIM, QUEUE, call_body
from workflow_lifecycle_first_event import PROJECT as WORKFLOW_PROJECT, request
from workflow_phased_coordinator import enroll
from workflow_rework_profile import BUILDER, signed
from workflow_schedule import policy, seed
from workflow_staged_builder_claim import claim_new_package

PROJECT = "/projects/au26"
DUE = "2099-06-04"

spec = importlib.util.spec_from_file_location("deferral_watch", ROOT / "crates/worker/tests/local.py")
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


def command(until, operation, sequence=0, reason="Waiting for a decision"):
    return dict(until=until, operation_key=operation, expected_sequence=sequence, reason=reason)


def exercise(host, directory, signer, cli):
    def call(method, route, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, PROJECT + route, body, actor=actor, expect=expect)

    def ready():
        return [task["id"] for task in call("GET", "/tasks/ready")]

    def create(id, priority=1):
        call("POST", "/nodes", {"id": id, "path": f"/task/{id}/", "title": id,
                               "priority": priority, "document": {"due_date": DUE}}, expect=201)
        call("POST", f"/tasks/{id}/accept", {})

    def change(id, body, *, actor=1, expect=200):
        return call("POST", f"/tasks/{id}/defer", body, actor=actor, expect=expect)

    def complete(id, lease):
        call("POST", f"/tasks/{id}/complete", {"token": lease["token"], "revision": lease["revision"]})

    with host(directory) as origin:
        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        create("high", 250)
        create("low")
        call("POST", "/grants", {"id": "deferral-reader", "parent_id": "root-task",
                               "recipient": BUILDER, "branch": "/task/high/", "actions": ["read"]},
             expect=201)
        assert ready() == ["high", "low"]
        retained = call("GET", "/nodes/high")
        change("high", command(int(time()), "elapsed"), expect=400)
        change("high", command(int(time()) + 90, "no-write"), actor=3, expect=403)
        change("high", command(int(time()) + 90, "too-long", reason="x" * 1025), expect=400)
        until = int(time()) + 8
        original = command(until, "defer-high")
        port = urlsplit(origin).port
        with watch.watch_socket(port, PROJECT + "/watch?task=high", signer) as (task_socket, stream):
            task_socket.settimeout(16)
            with watch.watch_socket(port, PROJECT + "/watch?queue=tasks", signer) as (queue_socket, queue):
                queue_socket.settimeout(16)
                receipt = change("high", original)
                watch.check_watch_frame(stream, "high", "/task/high/", "deferred")
                assert receipt["sequence"] == 1 and receipt["deferred_until"] == until
                assert change("high", original) == receipt
                change("high", original | {"reason": "Changed payload"}, expect=409)
                change("high", original | {"operation_key": "stale"}, expect=409)
                assert ready() == ["low"]
                assert call("GET", "/tasks/high/status")["deferral_reason"] == original["reason"]
                assert call("GET", "/tasks/high/deferral", actor=3)["deferred_until"] == until
                call("POST", "/tasks/high/claim", {"lease_seconds": 30}, expect=409)
                call("POST", "/tasks/high/force", {"lease_seconds": 30}, expect=409)
                listing = call("POST", "/tasks/list", {"status": "deferred"})
                assert listing["total"] == 1, listing
                graph = call("POST", "/graph/check", {})["current"]
                finding = next(row for row in graph["findings"] if row["milestone"] == "task/high/completed")
                assert finding["outcome"] == "conditional"
                assert finding["witness"]["assumptions"][0]["kind"] == "deferred"
                # No request may advance the timer between these readbacks.
                watch.check_watch_frame(stream, "high", "/task/high/", "open")
                watch.check_watch_frame(queue, "high", "/task/high/", "open")
                watch.check_watch_frame(queue, "high", "/task/high/", "ready")
                assert int(time()) >= until
        assert ready() == ["high", "low"]
        assert change("high", original) == receipt
        assert call("GET", "/nodes/high") == retained
        assert call("GET", "/tasks/high/deferral")["deferred_until"] is None

        active = call("POST", "/tasks/claim-next", {"lease_seconds": 90})
        assert active["task"]["id"] == "high"
        change("high", command(int(time()) + 70, "during-claim", 1), expect=409)
        renewed = call("POST", "/tasks/high/heartbeat", {"lease_seconds": 90, "token": active["token"]})
        assert renewed["generation"] == active["generation"]
        complete("high", active)
        change("high", command(int(time()) + 90, "after-complete", 1), expect=409)

        create("dependent", 90)
        call("POST", "/edges", {"from_id": "dependent", "to_id": "low", "kind": "depends_on"}, expect=201)
        manual = command(int(time()) + 90, "before-manual", reason="x" * 1024)
        second = change("dependent", manual)
        assert second["sequence"] == 1
        change("dependent", command(int(time()) + 95, "extend", 1))
        stop = dict(expected_sequence=2, operation_key="manual", reason="Dependency remains")
        with watch.watch_socket(port, PROJECT + "/watch?queue=tasks", signer) as (_, queue):
            current = call("POST", "/tasks/dependent/undefer", stop)
            # Preserve the existing open wake, even when dependency checks
            # keep a task out of the claim queue.
            watch.check_watch_frame(queue, "dependent", "/task/dependent/", "open")
        assert current["deferred_until"] is None and current["sequence"] == 3
        assert call("POST", "/tasks/dependent/undefer", stop) == current
        assert ready() == ["low"]
        lease = call("POST", "/tasks/low/claim", {"lease_seconds": 30})
        complete("low", lease)
        assert ready() == ["dependent"]

        create("race")
        starting = Barrier(2)

        def defer_race():
            starting.wait(timeout=5)
            return change("race", command(int(time()) + 40, "race"), expect=(200, 409))

        def claim_race():
            starting.wait(timeout=5)
            return call("POST", "/tasks/race/claim", {"lease_seconds": 30}, expect=(200, 409))

        with ThreadPoolExecutor(2) as pool:
            a = pool.submit(defer_race)
            b = pool.submit(claim_race)
            deferred, claimed = a.result(), b.result()
        assert ("error" in deferred) != ("error" in claimed), (deferred, claimed)

        if cli:
            create("cli")
            home = directory / "cli-home"
            home.mkdir()
            env = {"HOME": str(home), "PATH": os.environ["PATH"], "TIXOLOGY_SECRET_KEY": f"{1:064x}"}
            base = [cli, "--origin", origin, "--project", "au26"]
            target = datetime.fromtimestamp(int(time()) + 80, timezone.utc).isoformat()
            result = json.loads(subprocess.check_output(
                [*base, "defer", "cli", "--until", target, "--reason", "CLI check"], cwd=home, env=env))
            assert result["sequence"] == 1
            result = json.loads(subprocess.check_output(
                [*base, "undefer", "cli", "--reason", "Resume"], cwd=home, env=env))
            assert result["sequence"] == 2 and result["deferred_until"] is None

        samples = []
        for i in range(24):
            create(f"profile-{i:02}")
            started = perf_counter()
            change(f"profile-{i:02}", command(int(time()) + 600, "profile", reason="x" * 1024))
            samples.append((perf_counter() - started) * 1000)
        queue_samples = []
        for _ in samples:
            started = perf_counter()
            assert all(not id.startswith("profile-") for id in ready())
            queue_samples.append((perf_counter() - started) * 1000)
        print(f"24 signed deferrals at 1,024 reason bytes: median {median(samples):.2f} ms. "
              f"24 signed ready reads: median {median(queue_samples):.2f} ms.")

    with closing(sqlite3.connect(project_db(directory))) as db, db:
        assert schema_version(db) == latest_schema_version()
        db.executescript((ROOT / "qa/fixtures/restore_task_deferral_schema_120.sql").read_text())
        if db.execute("SELECT 1 FROM sqlite_schema WHERE name='tixology_schema'").fetchone():
            db.execute("UPDATE tixology_schema SET version=120")
        else:
            db.execute("PRAGMA user_version = 120")
        assert schema_version(db) == 120
    with host(directory) as origin:
        assert call("GET", "/nodes/high")["document"]["due_date"] == DUE
        assert call("GET", "/tasks/high/status")["status"] == "completed"
        assert call("GET", "/tasks/dependent/deferral") == {
            "task_id": "dependent", "sequence": 0, "deferred_until": None, "reason": None}
        assert "dependent" in ready()
    with closing(sqlite3.connect(project_db(directory))) as db:
        assert schema_version(db) == latest_schema_version()


def dispatch(host, directory, signer):
    with host(directory) as origin:
        send = request(origin, signer)
        seed(send)
        policy(send)
        enroll(send, "visible")
        task = WORKFLOW_PROJECT + "/tasks/visible"
        def queued():
            return [row["task_id"] for row in signed(origin, signer, "GET", QUEUE, actor=3)["tasks"]]
        assert queued() == ["visible"]
        reply = signed(origin, signer, "POST", task + "/defer", command(int(time()) + 90, "dispatch"))
        assert reply["sequence"] == 1
        assert queued() == []
        result = signed(origin, signer, "POST", CLAIM, call_body("while-deferred"), actor=3)
        assert result.get("task_id") is None, result
        signed(origin, signer, "POST", task + "/undefer",
               {"operation_key": "dispatch-back", "expected_sequence": 1, "reason": "Ready for build"})
        assert queued() == ["visible"]
        receipt = signed(origin, signer, "POST", CLAIM, call_body("acquire"), actor=3)
        assert receipt["task_id"] == "visible"
        signed(origin, signer, "POST", task + "/defer", command(int(time()) + 90, "busy", 2), expect=409)



def legacy_staged_claim(host, directory, signer):
    with host(directory) as origin:
        api = request(origin, signer)
        tested = False

        def send(method, route, body=None, *, actor=1, status=200, raw=False):
            nonlocal tested
            if not tested and method == "POST" and route.endswith("/workflow/leases") and status == 200:
                tested = True
                task = route.removesuffix("/workflow/leases")
                api("POST", task + "/defer", command(int(time()) + 90, "legacy-defer"))
                denied = api(method, route, body, actor=actor, status=409)
                assert denied["error"] == "task is deferred"
                workflow = api("GET", task + "/workflow", actor=actor)
                assert "builder_claim" not in workflow
                assert any(step["unavailable"] == "deferred" for step in workflow["steps"])
                api("POST", task + "/undefer", {
                    "operation_key": "legacy-release", "expected_sequence": 1, "reason": "Resume"})
                lease = api(method, route, body, actor=actor, status=status, raw=raw)
                denied = api("POST", task + "/defer", command(int(time()) + 90, "legacy-busy", 2), status=409)
                assert denied["error"] == "task has an active lease"
                return lease
            return api(method, route, body, actor=actor, status=status, raw=raw)

        claim_new_package(send, directory)
        assert tested

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    hosts = parser.add_mutually_exclusive_group(required=True)
    hosts.add_argument("--native", type=Path)
    hosts.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", required=True, type=Path)
    parser.add_argument("--cli", type=Path)
    args = parser.parse_args()
    if args.native:
        def launch(state):
            environment = {key: value for key, value in os.environ.items()
                           if key in {"PATH", "TMPDIR", "LANG"}}
            return native(state, executable=args.native, environment=environment)
    else:
        worker = suite_worker()
        def launch(state):
            return worker(state, config=args.worker_config)
    with TemporaryDirectory(prefix="tix-task-deferrals-") as scratch:
        directory = Path(scratch).resolve()
        state, staged, legacy = (directory / name for name in ("state", "staged", "legacy"))
        for path in (state, staged, legacy):
            path.mkdir()
        exercise(launch, state, args.signer, args.cli)
        dispatch(launch, staged, args.signer)
        legacy_staged_claim(launch, legacy, args.signer)


if __name__ == "__main__":
    main()
