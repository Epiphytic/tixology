"""Compare private, matched run cohorts after verified harness adoption."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import retrospective_findings as filing
from retrospective_history import Gap, OPERATIONS, number

METRICS = ("commands", "failures", "elapsed_ms", "interventions", "tokens")
ARMS = ("before", "after")


def require(value):
    if not value:
        raise ValueError("Invalid or overlapping measurement evidence")


def pull_request(n):
    raw = subprocess.check_output(
        [
            "gh",
            "pr",
            "view",
            str(n),
            "--repo",
            "Epiphytic/tixology",
            "--json",
            "mergedAt,mergeCommit",
        ],
        timeout=30,
    )
    data = json.loads(raw)
    require(data["mergedAt"])
    return dict(
        merge=data["mergeCommit"]["oid"],
        merged_us=int(
            datetime.fromisoformat(data["mergedAt"].replace("Z", "+00:00")).timestamp()
            * 1000000
        ),
    )


def compare(cohorts, key, incomplete):
    stats = {}
    for arm, runs in cohorts.items():
        values = [r[key] for r in runs if r[key] is not None]
        stats[arm] = dict(
            n=len(values),
            total=sum(values) if values else None,
            rate=sum(values) / len(values) if values else None,
            coverage=len(values) / len(runs) if runs else None,
        )
    difference = None
    outcome = "insufficient_data"
    if min(s["n"] for s in stats.values()) >= 3:
        difference = stats["before"]["rate"] - stats["after"]["rate"]
        if incomplete or any(s["coverage"] != 1 for s in stats.values()):
            outcome = "estimate"
        elif difference > 0:
            outcome = "measured_reduction"
        elif difference < 0:
            outcome = "regression"
        else:
            outcome = "no_improvement"
    return dict(stats, outcome=outcome, difference_per_attempt=difference)


def sample(fix, run, events, excluded, ends):
    if run["workload"] != fix["workload"]:
        excluded["workload"] += 1
        return
    starts = [e for e in events if e["kind"] == "run_start"]
    stops = [e for e in events if e["kind"] == "run_end"]
    if len(starts) != 1 or len(stops) > 1:
        excluded["boundaries"] += 1
        return
    start = number(starts[0]["time_us"])
    if stops:
        source = "server"
        stop = number(stops[0]["time_us"])
    elif run.get("local_end_us") is not None and run.get("local_outcome") in (
        "success",
        "failure",
        "failed",
        "interrupted",
        "cancelled",
        "abandoned",
    ):
        source = "local"
        stop = number(run["local_end_us"])
    else:
        excluded["missing_end"] += 1
        return
    require(stop >= start)
    if not isinstance(run.get("version"), str) or not run["version"].strip():
        excluded["missing_version"] += 1
        return
    if stop < fix["adopted_us"] and run.get("version") == fix["before"]:
        arm = "before"
    elif start >= fix["adopted_us"] and run.get("version") == fix["version"]:
        arm = "after"
    else:
        excluded["version_or_window"] += 1
        return
    ends[source] += 1
    metrics = {k: None for k in METRICS}
    metrics["elapsed_ms"] = (stop - start) / 1000
    for key in ("tokens", "interventions"):
        if run.get(key) is not None:
            metrics[key] = number(run[key])
    op = fix["problem"].split("/")[0]
    commands = [e for e in events if e["kind"] == "command_execution"]
    if (
        op in OPERATIONS
        and run.get("command_capture") is True
        and run.get("collector")
        and not any(e.get("operation") == "tix" for e in commands)
    ):
        observed = [e for e in commands if e.get("operation") == op]
        metrics["commands"] = len(observed)
        if all(e["outcome"] in ("failed", "success") for e in observed):
            metrics["failures"] = sum(e["outcome"] == "failed" for e in observed)
    return arm, metrics


def reroute(fix, batches, after, route):
    selected = []
    for batch in batches:
        findings = []
        for row in batch["report"]["findings"]:
            if row["operation"] + "/" + row["category"] != fix["problem"]:
                continue
            evidence = [e for e in row["evidence"] if (e["task"], e["ref"]) in after]
            if evidence and (
                row["category"] != "retry"
                or any(e["role"] == "repeat" for e in evidence)
            ):
                findings.append(dict(row, evidence=evidence))
        if findings:
            selected.append(dict(batch=batch["batch"], report=dict(findings=findings)))
    if not selected:
        return []
    return route(
        selected,
        {fix["problem"]: dict(target=fix["ticket"], fixed_at_us=fix["adopted_us"])},
    )


def evaluate(fix, events, gaps, batches, pr, route):
    require(number(fix["pr"]) > 0 and fix["review"] and fix["workload"])
    merged = pr(fix["pr"])
    require(re.fullmatch("[a-f0-9]{40}", merged["merge"]))
    output = {
        k: fix[k]
        for k in (
            "ticket",
            "problem",
            "pr",
            "review",
            "workload",
            "before",
            "version",
            "adopted_us",
            "deployment",
        )
    }
    output.update(
        merged,
        pr_url=f"https://github.com/Epiphytic/tixology/pull/{fix['pr']}",
        samples=len(fix["attempts"]),
        metrics={},
        follow_up=[],
    )
    if fix["adopted_us"] is None or not fix["deployment"] or not fix["version"]:
        return dict(output, status="awaiting_adoption")
    require(
        number(fix["adopted_us"]) >= number(merged["merged_us"])
        and fix["before"]
        and fix["before"] != fix["version"]
    )
    excluded, ends = Counter(), Counter()
    cohorts = {arm: [] for arm in ARMS}
    after = set()
    for run in fix["attempts"]:
        task = run["task"]
        if task not in gaps or any(
            g.startswith("actions:") or g in ("history:unenriched", "status_changed")
            for g in gaps[task]
        ):
            excluded["coverage"] += 1
            continue
        rows = events[task, run["attempt"]]
        result = sample(fix, run, rows, excluded, ends)
        if result:
            arm, values = result
            cohorts[arm].append(values)
            if arm == "after":
                after.update(
                    (task, e["ref"]) for e in rows if e["time_us"] > fix["adopted_us"]
                )
                comments = events[task, "claim", run.get("claim")]
                after.update(
                    (task, e["ref"])
                    for e in comments
                    if e["time_us"] > fix["adopted_us"]
                )
    incomplete = any(
        excluded[k]
        for k in ("missing_end", "missing_version", "boundaries", "coverage")
    )
    metrics = {k: compare(cohorts, k, incomplete) for k in METRICS}
    try:
        follow = reroute(fix, batches, after, route)
    except (Gap, ValueError):
        follow = [
            dict(action="unavailable", reason="incomplete or invalid filing evidence")
        ]
    output.update(
        eligible={k: len(v) for k, v in cohorts.items()},
        excluded=dict(excluded),
        ends=dict(ends),
        metrics=metrics,
        follow_up=follow,
        symptoms=(
            "unmeasured"
            if not fix["problem"].endswith("/retry")
            else "command_failures"
        ),
        status=(
            "compared"
            if any(m["outcome"] != "insufficient_data" for m in metrics.values())
            else "insufficient_data"
        ),
    )
    return output


def measure(fixes, snapshots, batches, pr, route):
    unique = {}
    for b in batches:
        require(
            re.fullmatch("[a-f0-9]{64}", b["batch"])
            and unique.setdefault(b["batch"], b) == b
        )
    costs = list(unique.values())
    cost = dict(
        batches=len(costs),
        calls=sum(number(b["model_calls"]) for b in costs),
        tokens=None,
    )
    if costs and all(b.get("review_tokens") is not None for b in costs):
        cost["tokens"] = sum(number(b["review_tokens"]) for b in costs)
    events = defaultdict(list)
    gaps = {}
    for s in snapshots:
        task = s["task"]
        require(task not in gaps)
        gaps[task] = s["gaps"]
        seen = set()
        for e in s["events"]:
            if e["source"] == "actions":
                require(e["ref"] not in seen)
                seen.add(e["ref"])
                events[task, e["attempt"]].append(e)
            elif e["source"] == "comments" and e.get("attempt"):
                events[task, "claim", e["attempt"]].append(e)
    attempts = [r["attempt"] for f in fixes for r in f["attempts"]]
    require(
        len(attempts) == len(set(attempts))
        and all(re.fullmatch("[a-f0-9]{64}", a) for a in attempts)
    )
    claims = Counter(
        (r["task"], r["claim"]) for f in fixes for r in f["attempts"] if r.get("claim")
    )
    for key, n in claims.items():
        if n != 1:
            events[key[0], "claim", key[1]] = []
    results = [evaluate(f, events, gaps, costs, pr, route) for f in fixes]
    net = cost["tokens"]
    if net is not None:
        net = -net
        for result in results:
            row = result["metrics"].get("tokens")
            if (
                not row
                or row["outcome"] in ("estimate", "insufficient_data")
                or row["before"]["n"] != row["after"]["n"]
            ):
                net = None
                break
            net += row["before"]["total"] - row["after"]["total"]
    return dict(
        results=results,
        cost=cost,
        net_tokens=net,
        assumptions=[
            "Rates use observed attempts per metric. Positive differences indicate reductions.",
            "Elapsed time uses run boundaries with about one second precision.",
            "Net tokens require balanced cohorts and complete review and attempt usage. Differences do not prove causality.",
        ],
    )


def preview(batches, policy, parent, read, load):
    return filing.process(batches, parent, read, load, policy=policy, apply=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--signer", required=True)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("batches", type=Path, nargs="*")
    args = parser.parse_args()
    scope, read = filing.client(args.profile, args.signer)
    items = filing.catalog(read, args.parent)
    manifest = filing.private(args.manifest)
    fixes = manifest["fixes"]
    tasks = {r["task"] for f in fixes for r in f["attempts"]}
    require(fixes and len(tasks) <= 50 and tasks <= items.keys())
    require(all(f["ticket"] in items for f in fixes))
    batches = []
    for path in args.batches:
        batch = filing.private(path)
        require(path.name == "batch-" + batch["batch"] + ".json")
        batch["review_tokens"] = manifest.get("review_tokens", {}).get(batch["batch"])
        batches.append(batch)

    def load(task):
        return filing.snapshot(scope, read, task)

    def route(selected, policy):
        return preview(selected, policy, args.parent, read, load)

    result = measure(
        fixes, [load(t) for t in sorted(tasks)], batches, pull_request, route
    )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
