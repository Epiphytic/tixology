"""Exercise phase status with signed requests on disposable loopback hosts."""

import argparse
import json
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter, sleep, time, time_ns

from run import native, worker
from signing import OPERATOR
from workflow_rework_profile import signed
from workflow_lifecycle_first_event import PROJECT, request
from workflow_phased_coordinator import PACKAGE, enroll
from workflow_schedule import policy, seed
from workflow_staged_integration import approve_and_claim, prepare
from unittest.mock import patch


def exercise(host, cli, signer):
    project = "phase-status-fixture"
    with TemporaryDirectory(prefix="tix-phase-status-") as temporary, host(temporary) as origin:
        def call(method, route, body=None, *, actor=1, expect=200):
            return signed(origin, signer, method, f"/projects/{project}{route}",
                          body, actor=actor, expect=expect)

        def cli_status():
            env = {"PATH": "/usr/bin:/bin", "HOME": temporary,
                   "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": project,
                   "TIXOLOGY_SECRET_KEY": f"{1:064x}"}
            return json.loads(subprocess.check_output(
                [cli, "phase", "status", "delivery"], env=env, cwd=temporary, timeout=10,
            ))

        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        route = "/phases/delivery"
        report = route + "/status"
        call("POST", "/phases", {"id": "delivery", "path": "/task/delivery/"}, expect=201)
        call("POST", route + "/accept", {"tasks": []})
        empty = call("GET", report)
        assert empty["format"] == "phase-status-v1" and empty["visibility"] == "complete", empty
        assert empty["stages"]["build"]["ready"] == 0 and empty["workers"]["verified"] == 0, empty
        assert cli_status()["stages"] == empty["stages"]
        call("POST", route + "/schedule", {
            "parallelism": 1, "build_limit": 1, "review_limit": 1, "integration_limit": 1,
            "aging_seconds": 60, "expiry_retry_limit": 3,
        })
        for task in ("one", "two"):
            call("POST", "/nodes", {"id": task, "path": f"/task/delivery/{task}/", "title": task},
                 expect=201)
            call("POST", f"/tasks/{task}/accept", {})
        lease = call("POST", "/tasks/one/claim", {"lease_seconds": 120})
        before = call("GET", report)
        assert before["workers"] == {"verified": 0, "unknown": 1}, before
        assert before["stages"]["build"]["available_slots"] == 0, before
        assert before["stages"]["build"]["blocked"] == 1, before
        assert any(row["code"] == "schedule_capacity" for row in before["bottlenecks"]), before

        now = time_ns() // 1_000_000
        run_id = f"{now:012x}70008000000000000001"
        call("POST", "/tasks/one/actions/runs", {
            "project": project, "task": "one", "generation": lease["generation"],
            "run_id": run_id, "worktree_id": "3" * 32, "host": "codex",
        })
        assert call("GET", report)["workers"] == before["workers"]
        call("POST", "/tasks/one/actions", {"run_id": run_id, "events": [{
            "event_id": "test-result", "observed_at": now // 1000, "type": "command_execution",
            "version": 1, "payload": {"command": "true", "completed_at_ms": now, "exit_code": 0},
        }]})
        assert call("GET", report)["workers"] == before["workers"]
        call("POST", "/tasks/one/actions", {"run_id": run_id, "events": [{
            "event_id": "file-change", "observed_at": now // 1000, "type": "file_batch",
            "version": 1, "payload": {"changes": [{"operation": "modify", "path": "example.txt"}]},
        }]})
        after = call("GET", report)
        assert after["workers"] == {"verified": 1, "unknown": 0}, after

        replacement = call("POST", "/tasks/one/force", {"lease_seconds": 120})
        assert replacement["generation"] != lease["generation"]
        assert call("GET", report)["workers"] == before["workers"]
        now = time_ns() // 1_000_000
        run_id = f"{now:012x}70008000000000000002"
        call("POST", "/tasks/one/actions/runs", {
            "project": project, "task": "one", "generation": replacement["generation"],
            "run_id": run_id, "worktree_id": "3" * 32, "host": "codex",
        })
        call("POST", "/tasks/one/actions", {"run_id": run_id, "events": [{
            "event_id": "stale-result", "observed_at": now // 1000 - 301, "type": "file_batch",
            "version": 1, "payload": {"changes": [{"operation": "modify", "path": "example.txt"}]},
        }]})
        assert call("GET", report)["workers"] == before["workers"]
        future = now + 10_000
        call("POST", "/tasks/one/actions", {"run_id": run_id, "events": [{
            "event_id": "future-result", "observed_at": future // 1000, "type": "file_batch",
            "version": 1, "payload": {"changes": [{"operation": "modify", "path": "example.txt"}]},
        }]})
        assert call("GET", report)["workers"] == before["workers"]

        public = subprocess.check_output([signer, "pubkey"], text=True, env={
            "TIXOLOGY_SECRET_KEY": f"{2:064x}",
        }).strip()
        call("POST", "/grants", {"id": "partial", "parent_id": "root-task", "recipient": public,
             "branch": "/task/delivery/two/", "actions": ["read"]}, expect=201)
        partial = call("GET", report, actor=2)
        assert partial["visibility"] == "incomplete" and partial["stages"] is None, partial
        assert partial["workers"] is None and partial["bottlenecks"] == [], partial
        call("POST", "/grants/partial/revoke")
        call("GET", report, actor=2, expect=404)
        call("POST", "/grants", {"id": "other-reporter", "parent_id": "root-task",
             "recipient": public, "branch": "/task/delivery/one/", "actions": ["read"]}, expect=201)
        mismatch = call("POST", "/tasks/one/actions", {"run_id": run_id, "events": [{
            "event_id": "foreign-reporter", "observed_at": now // 1000, "type": "file_batch",
            "version": 1, "payload": {"changes": [{"operation": "modify", "path": "example.txt"}]},
        }]}, actor=2, expect=409)
        assert mismatch["code"] == "action_reporter_mismatch", mismatch
        assert call("GET", report)["workers"] == before["workers"]

        commit_lease = call("POST", "/tasks/one/force", {"lease_seconds": 120})
        now = time_ns() // 1_000_000
        run_id = f"{now:012x}70008000000000000003"
        call("POST", "/tasks/one/actions/runs", {
            "project": project, "task": "one", "generation": commit_lease["generation"],
            "run_id": run_id, "worktree_id": "3" * 32, "host": "codex",
        })
        assert call("GET", report)["workers"] == before["workers"]
        for event, outcome, head, expected in (
            ("failed-commit", "failure", "a" * 40, before["workers"]),
            ("commit-without-head", "success", None, before["workers"]),
            ("commit-with-head", "success", "a" * 40, after["workers"]),
        ):
            payload = {"operation": "commit", "outcome": outcome, "elapsed_ms": 10}
            if head is not None:
                payload["head"] = head
            call("POST", "/tasks/one/actions", {"run_id": run_id, "events": [{
                "event_id": event, "observed_at": time_ns() // 1_000_000_000,
                "type": "git_command", "version": 1, "payload": payload,
            }]})
            current = call("GET", report)
            assert current["workers"] == expected, (event, current)

        samples = []
        for _ in range(12):
            start = perf_counter()
            assert call("GET", report)["stages"] == after["stages"]
            samples.append((perf_counter() - start) * 1000)
        expiry = call("POST", "/tasks/one/force", {"lease_seconds": 1})["expires_at"]
        sleep(max(0, expiry - time()) + 0.05)
        expired = call("GET", report)
        assert expired["workers"] == {"verified": 0, "unknown": 0}, expired
        assert expired["stages"]["build"]["active"] == 0, expired
        print(f"12 phase status reads, two tasks and one lease: median {median(samples):.2f} ms")
        for index in range(127):
            task = f"bulk-{index}"
            call("POST", "/nodes", {"id": task, "path": f"/task/delivery/{task}/", "title": task},
                 expect=201)
            call("POST", f"/tasks/{task}/accept", {})
            if index == 125:
                samples = []
                for _ in range(12):
                    start = perf_counter()
                    snapshot = call("GET", report)
                    assert snapshot["visibility"] == "complete", snapshot
                    assert snapshot["stages"]["build"]["ready"] == 128, snapshot
                    samples.append((perf_counter() - start) * 1000)
                print(f"12 phase status reads, 128 tasks: median {median(samples):.2f} ms")
        bounded = call("GET", report)
        assert bounded["visibility"] == "incomplete" and bounded["stages"] is None, bounded
        assert bounded["reason"] == "examination_limit", bounded


def exercise_staged(host, signer):
    with TemporaryDirectory(prefix="tix-phase-status-staged-") as temporary, host(temporary) as origin:
        api = request(origin, signer)
        seed(api)
        policy(api)
        report = PROJECT + "/phases/release/status"

        def send(method, route, body=None, *, actor=1, status=200, raw=False):
            if method == "POST" and route.endswith("/dispatch") and actor == 2:
                body, actor = {**body, "dispatch_grant_id": "root-task"}, 1
            result = api(method, route, body, actor=actor, status=status, raw=raw)
            for stage in ("review", "integration"):
                if method == "POST" and status == 200 and route.endswith(f"/{stage}-leases"):
                    snapshot = api("GET", report)
                    assert snapshot["stages"][stage]["active"] == 1, snapshot
                    assert sum(counts["active"] for counts in snapshot["stages"].values()) == 1, snapshot
                    assert snapshot["workers"] == {"verified": 0, "unknown": 1}, snapshot
            return result

        case = prepare(send, package=PACKAGE, intake_setup=lambda client, _: enroll(client, "staged"))
        # The reused setup helper also has a native-only direct SQL probe.
        with patch("workflow_staged_integration.reject_orphan_lease"):
            approve_and_claim(send, case, temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--native", type=Path)
    source.add_argument("--worker-config", type=Path)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    args = parser.parse_args()
    if args.native:
        def host(state):
            return native(state, executable=args.native)
    else:
        def host(state):
            return worker(state, config=args.worker_config)
    exercise(host, args.cli, args.signer)
    exercise_staged(host, args.signer)


if __name__ == "__main__":
    main()
