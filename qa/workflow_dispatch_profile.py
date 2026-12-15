"""Measure a queue wake, ranked claim and cursor replay on disposable hosts."""

import argparse
from contextlib import closing
import sqlite3
from concurrent.futures import ThreadPoolExecutor
import json
import math
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic_ns
import tomllib


def query_steps(db, statement, phase, size):
    steps = 0

    def tick():
        nonlocal steps
        steps += 1
        return 0

    db.set_progress_handler(tick, 1)
    try:
        rows = db.execute(statement, (phase, 513, None, False, 0)).fetchall()
    finally:
        db.set_progress_handler(None, 0)
    if len(rows) != size:
        raise ValueError("candidate count differs from the seeded queue")
    return steps


def candidate_steps(state, phase, size):
    from rdf_revision_index import project_db
    source = Path(__file__).resolve().parents[1] / "crates/domain/src/workflow_schedule/preview.rs"
    function = source.read_text().split("fn schedule_candidate_rows(", 1)[1]
    statement = function.split('let rows = self.query(', 1)[1].split('"', 2)[1]
    with closing(sqlite3.connect(project_db(state).resolve().as_uri() + "?mode=ro", uri=True)) as db:
        return query_steps(db, statement, phase, size)


def measure(claim, expected):
    barrier = Barrier(2)

    def race(index):
        barrier.wait(timeout=15)
        result = claim(index)
        return result, monotonic_ns()

    with ThreadPoolExecutor(2) as pool:
        replies = list(pool.map(race, range(2)))
    if any(row["task_id"] != expected for row, _ in replies):
        raise ValueError("claim differs from the first ranked candidate")
    leases = {row["lease"]["event_id"] for row, _ in replies}
    winners = [stop for row, stop in replies if row["resumed"] is False]
    if len(winners) != 1 or len(leases) != 1 or not any(row["resumed"] is True for row, _ in replies):
        raise ValueError("expected one lease and one resumption")
    return winners[0], leases.pop()


def summarize(records):
    samples = len(records) - 1
    if samples < 20:
        raise ValueError("need one warmup and at least 20 measured samples")
    summary = dict(samples=samples)
    for name in ("wake_ms", "claim_ms"):
        values = sorted(row[name] for row in records[1:])
        for pct in (50, 95):
            summary[f"p{pct}_{name}"] = round(values[math.ceil(pct * samples / 100) - 1], 2)
    return summary


def profile(host, options, signer, size, samples):
    from workflow_dispatch import CLAIM, QUEUE, call_body, enroll, request, seed
    from workflow_schedule import subphase

    phase = "sample"
    queue = QUEUE.replace("release", phase)
    with TemporaryDirectory(prefix="workflow-queue-") as scratch:
        template = Path(scratch) / "template"
        with host(template, **options) as origin:
            send = request(origin, signer)
            seed(send)
            branch = subphase(send, phase)
            for index in range(size - 1):
                enroll(send, f"{phase}-t{index}", branch)

        # Copy only stopped, synthetic service storage. Each sample runs the
        # same database state with an independent service and fresh requests.
        for _ in range(samples + 1):
            with TemporaryDirectory(dir=scratch) as path:
                state = shutil.copytree(template, Path(path) / "db")
                with host(state, **options) as origin:
                    send = request(origin, signer)
                    cursor = send("GET", queue, actor=3)["cursor"]
                    enroll(send, f"{phase}-final", branch)
                    start = monotonic_ns()
                    wake = send("GET", queue + "&cursor=" + cursor, actor=3)
                    assert wake["events"]
                    snapshot = send("GET", queue, actor=3)
                    assert len(snapshot["tasks"]) == size
                    expected = snapshot["tasks"][0]["task_id"]

                    def claim(index):
                        body = call_body(f"{phase}-k{index}", None)
                        body["phase"] = phase
                        return send("POST", CLAIM, body, actor=3)

                    before_claim = monotonic_ns()
                    stop, event = measure(claim, expected)
                    replay = send("GET", queue + "&cursor=" + snapshot["cursor"], actor=3)
                    assert [row["event_id"] for row in replay["events"]] == [event]
                    assert not send("GET", queue + "&cursor=" + replay["cursor"], actor=3)["events"]
                    current = send("GET", queue, actor=3)
                    assert [row["event_id"] for row in current["live"]] == [event]
                    assert not current["tasks"]
                yield dict(candidate_steps=candidate_steps(state, phase, size),
                           wake_ms=(stop - start) / 1e6, claim_ms=(stop - before_claim) / 1e6)


def main():
    from run import native, worker

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("--sizes", nargs="+", type=int, default=[1, 8, 32])
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("supply at least one prebuilt host")
    if args.samples < 20 or any(not 1 <= n <= 512 for n in args.sizes):
        parser.error("supply at least 20 samples and queue sizes from 1 through 512")
    hosts = []
    if args.native_bin:
        hosts.append((native, dict(executable=args.native_bin.resolve(strict=True))))
    if args.worker_config:
        config = args.worker_config.resolve(strict=True)
        settings = tomllib.loads(config.read_text())
        if "build" in settings or not (config.parent / settings["main"]).is_file():
            parser.error("use a prebuilt local worker configuration")
        hosts.append((worker, dict(config=config)))
    for host, options in hosts:
        for size in args.sizes:
            records = list(profile(host, options, args.signer.resolve(strict=True), size, args.samples))
            steps = [row["candidate_steps"] for row in records[1:]]
            print(json.dumps(dict(host=host.__name__, size=size, sqlite=sqlite3.sqlite_version,
                                  candidate_steps=[min(steps), max(steps)], **summarize(records))),
                  flush=True)


if __name__ == "__main__":
    main()
