"""Check the workflow experiment's queue and projection assumptions on signed disposable hosts."""

import argparse
from contextlib import closing
import json
import sqlite3
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, suite_worker, worker

PROJECT = "workflow-benchmark"
TERM = "recoverybenchmark"
EXPECTED = {"demo-11", "demo-12", "demo-14"}


def exercise(cli, home, origin):
    config = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / "config"),
              "XDG_STATE_HOME": str(home / "state"), "PATH": "/usr/bin:/bin",
              "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": PROJECT,
              "TIXOLOGY_SECRET_KEY": f"{1:064x}"}

    def invoke(*args, body=None):
        r = subprocess.run([cli, *args], cwd=home, env=config, capture_output=True, timeout=15,
                           input=json.dumps(body).encode() if body is not None else None)
        if r.returncode:
            raise ValueError(f"signed fixture failed at {args[0]} with {r.returncode}")
        return r.stdout

    def call(route, body):
        return json.loads(invoke("request", "POST", route, "--json", "-", body=body))

    invoke("bootstrap")
    ids = ("demo-11", "demo-12", "demo-13", "demo-14")
    for ticket in ids:
        call("/nodes", {"id": ticket, "path": f"/task/{ticket}/", "title": "Synthetic ticket"})
        call(f"/tasks/{ticket}/accept", {})
    call("/edges", {"from_id": "demo-12", "to_id": "demo-11", "kind": "depends_on"})
    call("/tasks/demo-11/claim", {"lease_seconds": 600})
    finished = call("/tasks/demo-13/claim", {"lease_seconds": 600})
    call("/tasks/demo-13/complete", {"token": finished["token"]})
    for index in range(1, 7):
        invoke("learn", "record", f"evidence-{index:02}", f"Synthetic {TERM} verification {index}.",
               "--confidence", "verification", "--evidence", "test:replay", "--publish", "--json")

    reads = {}
    for name, args in (
        ("queue_default", ("list", "--json")),
        ("queue_control", ("list", "--include-completed", "--json")),
        ("compact_default", ("search", TERM, "--fields", "id,kind")),
        ("compact_control", ("search", TERM, "--json")),
    ):
        start = perf_counter()
        payload = invoke(*args)
        reads[name] = (json.loads(payload), len(payload), round((perf_counter() - start) * 1000, 2))
    default, control = (reads[key][0]["items"] for key in ("queue_default", "queue_control"))
    assert {row["id"] for row in default} == EXPECTED
    assert {row["id"] for row in control} == set(ids)
    assert [row for row in control if row["status"] != "completed"] == default
    brief, full = (reads[key][0] for key in ("compact_default", "compact_control"))
    assert brief["hits"] == [{key: row[key] for key in ("id", "kind")} for row in full["hits"][:5]]
    assert brief["total"] == full["total"] == 6 and brief["next_offset"] == 5 and full["next_offset"] is None
    return {key: {"stdout_bytes": row[1], "elapsed_ms": row[2]} for key, row in reads.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    worker_source = parser.add_mutually_exclusive_group()
    worker_source.add_argument("--worker-config", type=Path)
    worker_source.add_argument("--reuse-worker", action="store_true")
    args = parser.parse_args()
    worker_host = suite_worker()
    if args.worker_config or args.reuse_worker:
        def worker_host(state):
            return worker(state, config=args.worker_config, _build=lambda *_: None)
    targets = {"sqlite": lambda state: native(state, executable=args.native), "workerd": worker_host}
    for label, start in targets.items():
        with TemporaryDirectory(prefix="tix-workflow-cli-") as temp:
            root = Path(temp).resolve()
            home = root / "client"
            home.mkdir()
            state = root / "server"
            with start(state) as origin:
                reads = exercise(args.cli, home, origin)
            database = project_db(state)
            with closing(sqlite3.connect(f"{database.as_uri()}?mode=rw", uri=True)) as db:
                version = schema_version(db)
            assert version == latest_schema_version()
            print(json.dumps({"host": label, "reads": reads, "schema": version}, sort_keys=True))


if __name__ == "__main__":
    main()
