"""Summarize the frozen observation tables without network access."""
import csv
from collections import Counter, defaultdict

from baseline import HERE, seconds, duration, distribution


def occupancy(rows):
    """Union seconds, aggregate slot seconds and peak simultaneous jobs."""
    events = Counter()
    for row in rows:
        if duration(row):
            events[row["start"]] += 1
            events[row["end"]] -= 1
    previous = None
    busy = total = live = peak = 0
    for when in sorted(events):
        if live:
            span = seconds(previous, when)
            busy += span
            total += span * live
        live += events[when]
        peak = max(peak, live)
        previous = when
    return busy, total, peak


def critical(rows):
    """Last finishing predecessor for each barrier of the pinned release DAG."""
    path = []
    previous = None
    for stage in ("select", "checks", "build", "publish"):
        group = [r for r in rows if r["stage"] == stage and r["outcome"] != "skipped"]
        if not group or any(duration(r) is None or r["outcome"] != "success"
                            or (previous and r["start"] < previous) for r in group):
            return None
        last = max(group, key=lambda r: (r["end"], r["job"]))
        previous = last["end"]
        path.append(last["job"])
    return path


def read(name):
    with (HERE / "historical" / (name + ".csv")).open() as stream:
        return list(csv.DictReader(stream))


def executions(attempts, jobs):
    """Partial reruns reuse prior timestamps under fresh job IDs."""
    starts = {(a["run"], a["attempt"]): a["start"] for a in attempts}
    producers = {}
    actual = []
    for job in sorted(jobs, key=lambda j: int(j["attempt"])):
        if job["outcome"] == "skipped":
            continue
        key = tuple(job[k] for k in ("run", "stage", "row", "pool", "start", "end", "outcome"))
        start = starts[job["run"], job["attempt"]]
        if job["start"] and start and job["start"] < start:
            if key not in producers or int(producers[key]) >= int(job["attempt"]):
                raise ValueError("no earlier producer for retained job")
            continue
        producers[key] = job["attempt"]
        actual.append(job)
    return actual


def report():
    attempts = read("attempts")
    jobs = read("jobs")
    groups = defaultdict(list)
    for job in jobs:
        groups[job["run"], job["attempt"]].append(job)
    print("jobs", len(jobs), "unique", len({j["job"] for j in jobs}))
    print("invalid durations", Counter(j["outcome"] for j in jobs if duration(j) is None))
    actual = executions(attempts, jobs)
    for lane in ("pr", "release"):
        batch = [a for a in attempts if a["lane"] == lane]
        final = {a["run"]: a for a in batch}
        print(lane, len(batch), "attempts", Counter(a["outcome"] for a in batch))
        print("run billable ms", Counter(a["billable_ms"] for a in final.values()))
        for status in sorted({r["outcome"] for r in final.values()}):
            print(status, distribution([seconds(a["created"], a["end"])
                                        for a in final.values() if a["outcome"] == status]))
        rows = [j for j in actual if j["run"] in final]
        for pool in sorted({r["pool"] for r in rows}):
            subset = [r for r in rows if r["pool"] == pool]
            print(pool, occupancy(subset), "combined wait",
                  distribution([seconds(r["created"], r["start"]) for r in subset if duration(r)]))
    for run in ("51494735589", "51505053660"):
        rows = groups[run, "1"]
        path = critical(rows)
        print(run, path)
        for r in sorted(rows, key=lambda j: j["end"]):
            if r["outcome"] == "failure" or r["job"] in (path or []):
                print(r["job"], r["stage"], r["row"], r["start"], r["end"], duration(r))


if __name__ == "__main__":
    report()
