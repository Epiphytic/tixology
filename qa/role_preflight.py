"""Exercise read-only, role-scoped preflight on disposable signed hosts."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import sqlite3
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
import threading
from time import perf_counter, time

from rdf_revision_index import project_db
from run import native, suite_worker
from signing import OPERATOR
from workflow_lifecycle_first_event import PROJECT as WORKFLOW_PROJECT, request
from workflow_phased_coordinator import PACKAGE, enroll
from workflow_rework_profile import BUILDER, signed
from workflow_schedule import policy, seed
from workflow_staged_integration import approve_and_claim, prepare

PROJECT = "/projects/au11"


def durable_snapshot(state):
    """Compare the complete Tix storage, excluding workerd-private tables."""
    with closing(sqlite3.connect(project_db(state), timeout=5)) as db:
        names = [row[0] for row in db.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\'"
        ) if not row[0].startswith("sqlite_")]
        return {name: sha256(repr(db.execute(f'SELECT * FROM "{name}"').fetchall()).encode()).digest()
                for name in names}


def checks(report):
    assert report["format"] == "role-preflight-v1"
    result = {item["check"]: (item["status"], item["code"]) for item in report["checks"]}
    assert len(result) == len(report["checks"])
    assert all(item["action"] for item in report["checks"] if item["status"] != "pass")
    return result


def ordinary(host, state, workspace, signer, cli):
    def api(method, route, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, PROJECT + route, body, actor=actor, expect=expect)

    def create(id):
        api("POST", "/nodes", {"id": id, "path": f"/task/{id}/", "title": id}, expect=201)
        api("POST", f"/tasks/{id}/accept", {})

    def read(id="job", role="builder", revision=1, actor=1):
        task = f"/tasks/{id}/preflight?role={role}&revision={revision}"
        return api("GET", task, actor=actor)

    state.mkdir()
    env = {"PATH": os.environ["PATH"], "HOME": str(workspace.parent),
           "TIXOLOGY_SECRET_KEY": f"{1:064x}", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    workspace.mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", workspace], env=env, check=True)
    (workspace / "tracked").write_text("initial\n")
    subprocess.run(["git", "add", "tracked"], cwd=workspace, env=env, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "--no-gpg-sign", "-qm", "fixture"], cwd=workspace, env=env, check=True)
    index = workspace / ".git/index"
    index_before = index.read_bytes(), index.stat().st_mtime_ns

    with host(state) as origin:
        api("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        for id in ("job", "deferred", "blocked", "pending", "closed", "handoff"):
            create(id)
        api("POST", "/grants", {"id": "fixture-reader", "parent_id": "root-task", "recipient": BUILDER,
                                "branch": "/task/job/", "actions": ["read"]}, expect=201)
        api("POST", "/edges", {"from_id": "blocked", "to_id": "job", "kind": "depends_on"}, expect=201)
        api("POST", "/tasks/deferred/defer", {"expected_sequence": 0, "until": int(time()) + 300,
                                            "operation_key": "hold", "reason": "Waiting for fixture"})
        api("POST", "/grants", {"id": "fixture-worker", "parent_id": "root-task", "recipient": BUILDER,
                                "branch": "/task/pending/", "actions": ["read", "claim", "write"]}, expect=201)
        pending = api("POST", "/tasks/pending/claim", {"lease_seconds": 300}, actor=3)
        revised = api("PATCH", "/nodes/pending", {"revision": pending["revision"],
                                                  "title": "Revised during claim"})
        assert revised["pending_revision"]["revision"] == 2
        assert pending["revision"] == 1
        lease = api("POST", "/tasks/closed/claim", {"lease_seconds": 60})
        api("POST", "/tasks/closed/complete", {"token": lease["token"], "revision": lease["revision"]})
        handoff = api("POST", "/tasks/handoff/claim", {"lease_seconds": 300})
        witness = {key: handoff[key] for key in ("token", "claim_id", "generation", "revision")}
        api("POST", "/tasks/handoff/detached-review/checkpoint", {
            **witness, "operation_id": "preflight-handoff",
            "progress": {"expected_sequence": 0, "completed": ["Checked fixture"], "remaining": [],
                         "next_action": "Read fixture evidence", "failed_attempts": [], "blockers": [],
                         "verification": [], "state": {"dirty": False}},
        })

        before = durable_snapshot(state)
        initial = checks(read())
        assert all(status == "pass" for status, _ in initial.values()), initial
        wrong = checks(read(actor=3))
        assert wrong["authority"] == ("failed", "claim_grant_required")
        assert checks(read(revision=2))["revision"] == ("failed", "revision_mismatch")
        assert checks(read("pending"))["revision"] == ("failed", "revision_mismatch")
        for id, blocker in [("blocked", "prerequisite_blocked"), ("deferred", "task_deferred"),
                            ("closed", "task_closed")]:
            report = checks(read(id))
            assert report["prerequisites"] == ("failed", blocker)
            assert report["evidence"][0] == "unavailable"
        assert checks(read(role="technical-reviewer"))["authority"][0] == "unavailable"
        assert checks(read("handoff"))["handoff"] == ("pass", "handoff_current")
        assert durable_snapshot(state) == before

        def cli_read(*args, url=origin, role="builder", **extra):
            return subprocess.run([cli, "--origin", url, "--project", "au11", "preflight", "job",
                                   "--role", role, "--revision", "1", "--json", *args],
                                  env={**env, **extra}, cwd=workspace, capture_output=True, text=True,
                                  timeout=8)

        answer = cli_read()
        assert answer.returncode == 0, answer
        assert checks(json.loads(answer.stdout))["cleanup"] == ("pass", "worktree_clean")
        assert cli_read(role="reviewer").returncode == 2
        (workspace / "untracked").write_text("preserve me\n")
        dirty = cli_read()
        assert dirty.returncode == 1
        assert checks(json.loads(dirty.stdout))["cleanup"] == ("failed", "worktree_dirty")
        assert (workspace / "untracked").read_text() == "preserve me\n"
        (workspace / "untracked").unlink()
        assert (index.read_bytes(), index.stat().st_mtime_ns) == index_before
        offline = cli_read("--offline", url="http://127.0.0.1:1")
        assert offline.returncode == 4
        assert checks(json.loads(offline.stdout))["service"] == ("unavailable", "offline")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            release = threading.Event()

            def stall():
                with listener.accept()[0]:
                    release.wait(6)

            thread = threading.Thread(target=stall)
            thread.start()
            try:
                timeout = cli_read(url=f"http://127.0.0.1:{listener.getsockname()[1]}")
                assert timeout.returncode == 4
                assert checks(json.loads(timeout.stdout))["service"][0] == "unavailable"
            finally:
                release.set()
                thread.join(7)
        assert durable_snapshot(state) == before
        samples = []
        for _ in range(16):
            start = perf_counter()
            assert checks(read())["authority"][0] == "pass"
            samples.append(1000 * (perf_counter() - start))
        print(f"16 signed ordinary role preflights: median {median(samples):.2f} ms")


def staged(host, state, signer):
    state.mkdir()
    names = {"/leases": "builder", "/dispatch": "coordinator", "/integration-leases": "integrator"}
    observed = set()
    samples = []
    with host(state) as origin:
        api = request(origin, signer)
        seed(api)
        policy(api)

        def send(method, route, body=None, *, actor=1, status=200, raw=False):
            if method == "POST" and route.endswith("/dispatch") and actor == 2:
                body, actor = {**body, "dispatch_grant_id": "root-task"}, 1
            if method == "POST" and status == 200 and "/tasks/fixture/" in route:
                role = names.get("/" + route.rsplit("/", 1)[-1])
                if route.endswith("/review-leases"):
                    role = body["role"].rsplit("#", 1)[1]
                if role and role not in observed:
                    revision = body["expected_revision"]
                    endpoint = WORKFLOW_PROJECT + f"/tasks/fixture/preflight?role={role}&revision={revision}"
                    before = durable_snapshot(state)
                    start = perf_counter()
                    report = api("GET", endpoint, actor=actor)
                    samples.append(1000 * (perf_counter() - start))
                    result = checks(report)
                    assert result["authority"][0] == result["handoff"][0] == "pass", (role, result)
                    if role != "builder":
                        assert isinstance(report["artifact_head"], str), (role, report)
                    unscoped = checks(api("GET", endpoint, actor=6))
                    assert unscoped["authority"][0] != "pass", (role, unscoped)
                    if role == "builder":
                        other = checks(api("GET", endpoint.replace("role=builder", "role=integrator"), actor=actor))
                        assert other["handoff"] == ("unavailable", "role_step_missing"), other
                    assert durable_snapshot(state) == before
                    observed.add(role)
            return api(method, route, body, actor=actor, status=status, raw=raw)

        case = prepare(send, package=PACKAGE, intake_setup=lambda client, _: enroll(client, "fixture"))
        approve_and_claim(send, case, state)
        assert observed == {"builder", "coordinator", "ontology-reviewer", "technical-reviewer", "integrator"}, observed
        print(f"5 signed scoped workflow role preflights: median {median(samples):.2f} ms")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    host = parser.add_mutually_exclusive_group(required=True)
    host.add_argument("--native", type=Path)
    host.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    if args.native:
        def launch(state):
            env = {key: value for key, value in os.environ.items() if key in {"PATH", "TMPDIR", "LANG"}}
            return native(state, executable=args.native, environment=env)
    else:
        worker = suite_worker()

        def launch(state):
            return worker(state, config=args.worker_config)
    with TemporaryDirectory(prefix="tix-role-preflight-") as directory:
        root = Path(directory).resolve()
        ordinary(launch, root / "ordinary", root / "checkout", args.signer, args.cli)
        staged(launch, root / "staged", args.signer)


if __name__ == "__main__":
    main()
