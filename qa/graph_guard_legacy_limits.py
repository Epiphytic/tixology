"""Check recovery of a legacy graph above the write bound on a disposable host."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from run import native, suite_worker

PROJECT = "graph-legacy-bound"


def seed(state):
    for path in sorted(set(state.rglob("*.sqlite")) | set(state.rglob("*.sqlite3"))):
        with closing(sqlite3.connect(path)) as db:
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'workflow_phases'").fetchone():
                continue
            db.executescript("""
                PRAGMA foreign_keys = ON;
                BEGIN;
                WITH RECURSIVE seq(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM seq WHERE i<4099)
                INSERT INTO nodes(id,path,title,task_open,accepted_at)
                SELECT 'legacy-' || i, '/task/legacy-' || i || '/', 'Legacy task', 1, 1 FROM seq;
                INSERT INTO edges(from_id,to_id,kind) VALUES ('legacy-2','legacy-1','depends_on');
                WITH RECURSIVE past(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM past WHERE i<513)
                INSERT INTO workflow_phases(id,path,revision,merge_commit,stage)
                SELECT 'past-' || i, '/task/past-' || i || '/',
                       'revision', 'merge', 'verified_integration' FROM past;
                COMMIT;
            """)
            return path
    raise AssertionError("The host did not create a project database")


def exercise(open_host, state, cli):
    def send(origin, method, route, body=None, code=0):
        env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
        env.update(HOME=str(state), XDG_CONFIG_HOME=str(state / "config"),
                   XDG_STATE_HOME=str(state / "state"), TIXOLOGY_ORIGIN=origin,
                   TIXOLOGY_PROJECT=PROJECT, TIXOLOGY_SECRET_KEY=f"{1:064x}",
                   TIXOLOGY_RECOVERY_BUDGET_MS="0")
        args = [cli, "request", method, route]
        if body is not None:
            args.extend(("--json", "-"))
        result = subprocess.run(args, cwd=state, env=env, text=True, capture_output=True,
                                input=json.dumps(body) if body is not None else None, timeout=30)
        assert result.returncode == code, (route, result.returncode, result.stdout, result.stderr)
        if code:
            assert "409" in result.stderr and "cannot establish graph solvability" in result.stderr
            return
        return json.loads(result.stdout)

    with open_host(state) as origin:
        recipient = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        send(origin, "POST", "/bootstrap", {"recipient": recipient})
    path = seed(state)
    with open_host(state) as origin:
        extra = {"id": "extra", "path": "/task/extra/", "title": "Extra"}
        send(origin, "POST", "/nodes", extra, code=1)
        send(origin, "POST", "/tasks/legacy-1/resolve", {
            "outcome": "obsolete", "expected_version": 1, "reason": "Fixture",
            "evidence": ["urn:fixture:legacy"],
        }, code=1)
        assert not send(origin, "GET", "/tasks/legacy-1/resolution")["history"]
        samples = []
        for index in range(1, 5):
            prefix = f"/tasks/legacy-{index}"
            lease = send(origin, "POST", prefix + "/claim", {"lease_seconds": 60})
            started = perf_counter()
            send(origin, "POST", prefix + "/complete",
                 {"token": lease["token"], "revision": lease["revision"]})
            samples.append(round((perf_counter() - started) * 1000, 2))
        assert send(origin, "POST", "/nodes", extra)["id"] == "extra"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM nodes WHERE task_open=1").fetchone() == (4096,)
        assert db.execute("SELECT count(*) FROM nodes WHERE task_open=0").fetchone() == (4,)
        assert db.execute("SELECT count(*) FROM workflow_phases").fetchone() == (513,)
        assert db.execute("SELECT count(*) FROM task_resolution_events").fetchone() == (0,)
    print(f"legacy tasks=4099 verified_phases=513 completion_ms={samples} final_open=4096")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    worker = suite_worker()
    if args.host == "native":
        def host(state):
            return native(state, executable=args.native)
    else:
        def host(state):
            return worker(state, config=args.worker_config)
    with TemporaryDirectory(prefix="tix-graph-legacy-") as directory:
        exercise(host, Path(directory), args.cli.resolve())


if __name__ == "__main__":
    main()
