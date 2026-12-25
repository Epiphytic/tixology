"""Collect public GitHub timing observations. No runner names or free text."""
import argparse
import concurrent.futures
import csv
import json
import math
import re
import statistics
import subprocess
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUTCOMES = {"success", "failure", "skipped", "cancelled", "timed_out", "neutral",
            "action_required", "startup_failure", "stale"}
ROWS = {"lint", "unit-tests", "lean", "parity", "profile", "install", "smoke",
        "conformance-native", "conformance-worker", "preview-native", "preview-worker",
        "handoffs", "x86_64-apple-darwin", "aarch64-apple-darwin",
        "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"}


def number(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid count")
    return value


def timestamp(value):
    if value is None:
        return None
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").strftime("%Y-%m-%dT%H:%M:%SZ")


def common(item):
    if item["conclusion"] not in OUTCOMES:
        raise ValueError("unrecognized outcome")
    return dict(run=number(item.get("run_id", item["id"])), attempt=number(item["run_attempt"]),
                outcome=item["conclusion"], created=timestamp(item["created_at"]))


def job_row(job):
    labels = {s.lower() for s in job["labels"]}
    pools = ("linux-arm64", "linux-x64", "macos-arm64", "macos-x64")
    pool = next((p for p in pools if set(p.split("-")) <= labels), "unknown")
    name = job["name"]
    stage = name.split(" ")[0]
    if stage not in ("select", "build", "publish"):
        stage = "checks"
    leaf = name.split(" / ")[-1]
    kind, _, params = leaf.partition(" (")
    key = params.split(",")[0].rstrip(")") or kind
    if key not in ROWS and not (kind == "codex-native" and re.fullmatch(r"0\.\d{1,3}\.\d", key)):
        key = "other"
    return dict(**common(job), job=number(job["id"]), pool=pool, stage=stage, row=key,
                start=timestamp(job["started_at"]), end=timestamp(job["completed_at"]))


def seconds(start, end):
    if not start or not end or start > end:
        return None
    return int((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds())


def cancellation_row(job):
    runner = job["runner_id"]
    if not isinstance(job["steps"], list):
        raise ValueError("missing step evidence")
    assigned = int(runner is not None and number(runner) > 0)
    steps = len(job["steps"])
    if bool(assigned) != bool(steps):
        raise ValueError("ambiguous cancellation evidence")
    return dict(run=number(job["run_id"]), attempt=number(job["run_attempt"]),
                job=number(job["id"]), assigned=assigned, steps=steps)


def duration(row):
    if row["outcome"] == "cancelled" and row.get("assigned") != 1:
        return None
    if row["outcome"] != "skipped":
        return seconds(row["start"], row["end"])


def distribution(values):
    data = sorted(x for x in values if x is not None)
    if data:
        return len(data), statistics.median(data), data[math.ceil(len(data)*.95)-1], data[-1]
    return 0, None, None, None


def api(path):
    return json.loads(subprocess.check_output(
        ["gh", "api", "repos/Epiphytic/tixology/actions/runs/" + path]))


def collect(spec):
    lane, run, count = spec
    attempts, jobs, cancellations = [], [], []
    timing = api(f"{run}/timing")
    for index in range(1, count+1):
        path = f"{run}/attempts/{index}"
        item = api(path)
        if (item["id"] != run or item["run_attempt"] != index or
                not re.fullmatch("[0-9a-f]{40}", item["head_sha"])):
            raise ValueError("attempt mismatch")
        attempts.append(dict(**common(item), lane=lane, head=item["head_sha"],
                             start=timestamp(item["run_started_at"]), end=timestamp(item["updated_at"]),
                             billable_ms=sum(number(x["total_ms"]) for x in timing["billable"].values())
                             if index == count and timing["billable"] else None))
        batch = api(path + "/jobs?per_page=100")
        if batch["total_count"] != len(batch["jobs"]):
            raise ValueError("truncated jobs")
        for job in batch["jobs"]:
            if job["run_id"] != run or job["run_attempt"] != index:
                raise ValueError("job mismatch")
            jobs.append(job_row(job))
            if job["conclusion"] == "cancelled":
                cancellations.append(cancellation_row(job))
    return attempts, jobs, cancellations


def export(directory):
    specs = []
    for lane, source in (("release", "runs.tsv"), ("pr", "prs.tsv")):
        for line in (HERE / source).read_text().splitlines():
            run, count = map(int, line.split())
            specs.append((lane, run, count))
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        results = list(pool.map(collect, specs))
    directory.mkdir(exist_ok=False)
    for i, name in enumerate(("attempts", "jobs", "cancellations")):
        rows = [row for result in results for row in result[i]]
        with (directory / (name + ".csv")).open("x", newline="") as stream:
            fields = list(rows[0]) if rows else ["run", "attempt", "job", "assigned", "steps"]
            writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    export(parser.parse_args().destination)
