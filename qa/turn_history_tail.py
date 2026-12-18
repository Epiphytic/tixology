"""Check bounded signed task history against native SQLite and local workerd."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter
from urllib.error import HTTPError
from urllib.request import urlopen

from run import ROOT, cargo_target, native, worker

PROJECT = "turn-history-tail"
TASK = "visible"
ROOT_KEY = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
COUNT = 1_400


def sqlite_path(state):
    for path in state.rglob("*"):
        if path.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='task_turn_updates'").fetchone():
                return path
    raise AssertionError("missing disposable project database")


def seed_bulk_history(path):
    with closing(sqlite3.connect(path)) as db, db:
        params = [
            (task, ROOT_KEY, f"fixture-{index}", f"text {index}")
            for index in range(COUNT)
            for task in (TASK, "private")
        ]
        params += [("large", ROOT_KEY, f"fixture-large-{index}", "\x00" * 16_384) for index in range(100)]
        db.executemany(
            """INSERT INTO task_turn_updates (task_id, owner, claim_id, turn_id,
                      request_digest, comment, recorded_at, kind)
               VALUES (?, ?, '', ?, '', ?, unixepoch(), 'comment')""", params,
        )


def verify_plan(path):
    with closing(sqlite3.connect(path)) as db:
        sql = """EXPLAIN QUERY PLAN SELECT rowid FROM task_turn_updates
                 WHERE task_id=? AND rowid > ? {} ORDER BY rowid DESC LIMIT ?"""
        for predicate, index in [("", "task_turn_updates_task"),
                                 ("AND kind='turn_update'", "task_turn_updates_turns")]:
            _, _, _, plan = db.execute(sql.format(predicate), (TASK, 0, 20)).fetchone()
            assert index in plan and "SCAN" not in plan, plan


def exercise(host, cli, state):
    with host(state) as origin:
        scratch = state / "cli"
        scratch.mkdir(mode=0o700)
        env = dict(HOME=str(scratch), PATH=os.environ["PATH"],
                   XDG_CONFIG_HOME=str(scratch / "config"), XDG_STATE_HOME=str(scratch / "state"),
                   TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=PROJECT)

        def call(*args, actor=1, data=None, status=0):
            run = subprocess.run(
                [cli, *args], cwd=scratch, env={**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"},
                input=json.dumps(data) if data is not None else None, text=True,
                capture_output=True, timeout=12,
            )
            assert run.returncode == status, (args, run.returncode, run.stderr)
            if status:
                assert not run.stdout, "error returned partial data"
                return run.stderr
            return json.loads(run.stdout)

        def send(method, route, data=None, *, actor=1, status=0):
            args = ("--json", "-") if data is not None else ()
            return call("request", method, route, *args, actor=actor, data=data, status=status)

        reader = subprocess.check_output(
            [cli, "pubkey"], cwd=scratch, env={**env, "TIXOLOGY_SECRET_KEY": f"{2:064x}"}, text=True,
        ).strip()
        send("POST", "/bootstrap", {"recipient": ROOT_KEY})
        for task in (TASK, "private", "large"):
            send("POST", "/nodes", {"id": task, "path": f"/task/{task}/", "title": task})
        send("POST", "/grants", {
            "id": "reader", "parent_id": "root-task", "recipient": reader,
            "branch": f"/task/{TASK}/", "actions": ["read"],
        })
        claim = send("POST", f"/tasks/{TASK}/claim", {"lease_seconds": 120})
        report = send("POST", f"/tasks/{TASK}/turn", {
            "token": claim["token"], "claim": claim["claim_id"],
            "turn_id": "first-report", "comment": "Signed report.",
        })
        assert report["turn_id"] == "first-report"
        path = sqlite_path(state)
        seed_bulk_history(path)

        route = f"/tasks/{TASK}/turns"
        assert "401" in unauthenticated(origin, route + "?latest=1")
        denied = send("GET", "/tasks/private/turns?latest=1", actor=2, status=1)
        unknown = send("GET", "/tasks/unknown/turns?latest=1", actor=2, status=1)
        assert denied == unknown and "404" in denied
        for query in ("latest=0", "latest=101", "latest=1&latest=2", "latest=1&after=-1",
                      "latest=1&kind=comment", "after=0&kind=turn_update"):
            assert "400" in send("GET", f"{route}?{query}", actor=2, status=1)

        started = perf_counter()
        tail = send("GET", f"{route}?latest=3&after=0", actor=2)
        assert tail["mode"] == "latest" and tail["next_cursor"] is None and tail["kind"] is None
        assert [row["comment"] for row in tail["updates"]] == [f"text {i}" for i in range(COUNT - 3, COUNT)]
        numbers = [row["sequence"] for row in tail["updates"]]
        assert tail["cursor"] == numbers[-1] and all(b - a == 2 for a, b in zip(numbers, numbers[1:]))
        assert send("GET", f"{route}?latest=3&after={numbers[-2]}", actor=2)["updates"] == tail["updates"][-1:]
        old_page = call("comments", TASK, "--after", "0", actor=2)
        assert len(old_page["updates"]) == 20 and old_page["next_cursor"] is not None
        assert old_page["updates"][0]["turn_id"] == "first-report"
        assert old_page["updates"][0]["kind"] == "turn_update"
        reports = call("comments", TASK, "--latest", "2", "--turns-only", actor=2)
        assert reports["cursor"] == tail["cursor"] and reports["next_cursor"] is None
        assert [row["turn_id"] for row in reports["updates"]] == ["first-report"]
        assert call("comments", TASK, "--latest", "2", "--turns-only", "--after", str(numbers[-1]),
                    actor=2) == {"updates": [], "cursor": numbers[-1], "next_cursor": None}
        assert "413" in send("GET", "/tasks/large/turns?latest=100", status=1)
        verify_plan(path)

        times = []
        for _ in range(5):
            start = perf_counter()
            cli_page = call("comments", TASK, "--latest", "3", actor=2)
            times.append((perf_counter() - start) * 1000)
            assert cli_page == {key: tail[key] for key in ("updates", "cursor", "next_cursor")}
        print(f"history_rows={COUNT + 1} tail_rows=3 sparse_reports=1 runs=5 "
              f"mean_ms={sum(times) / 5:.2f} checks_ms={(perf_counter() - started) * 1000:.2f}")


def unauthenticated(origin, route):
    try:
        with urlopen(f"{origin}/projects/{PROJECT}{route}", timeout=5) as reply:
            raise AssertionError(f"unauthenticated read returned {reply.status}")
    except HTTPError as error:
        return str(error.code)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("sqlite", "workerd"), default="sqlite")
    args = parser.parse_args()
    manifest = ROOT / "crates/cli/Cargo.toml"
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", manifest, "--bin", "tix"], check=True)
    cli = cargo_target(manifest) / "debug/tix"
    with TemporaryDirectory(prefix="tix-turn-tail-") as directory:
        exercise(native if args.host == "sqlite" else worker, cli, Path(directory))


if __name__ == "__main__":
    main()
