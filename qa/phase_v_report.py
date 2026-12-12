"""Summarize a fixed, sanitized CLI and reviewed-build receipt collection."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re

PIN = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
IRI = "https://tixology.dev/workflows/reviewed-build#"
NORMAL = (
    ("accept-phase", "enrollment"), ("enroll", "ready"), ("claim-build", "claimed"),
    ("start-build", "in-progress"), ("submit", "committed"),
    ("dispatch-artifact", "ontology-ready"), ("claim-ontology-review", "ontology-in-review"),
    ("approve-ontology", "technical-review-ready"), ("claim-technical-review", "technical-in-review"),
    ("approve-technical", "ready-to-push"), ("claim-integration", "integrating"),
    ("integrate", "closeout-ready"), ("closeout", "done"),
)
SUCCESSOR = NORMAL[:11] + NORMAL[10:]
PREFIXES = ("phase-j-", "rdf-e1-", "rdf-", "q18-", "schema-v1-", "p9l-",
            "repository-", "workflow-", "pool-", "signing-")
FIELDS = {"event_id", "task_id", "sequence", "recorded_at", "transition",
          "to_state", "workflow_digest", "work_revision"}
COMMANDS = ("claim", "comment", "complete", "help", "import", "init", "pubkey",
            "read", "ready", "request", "status", "version")
HOSTS = ("native", "workerd", "dev", "unknown")


def require(ok):
    if not ok:
        raise ValueError("invalid or incomplete report inputs")


def number(value):
    require(type(value) is int and 0 <= value < 2**63)
    return value


def stats(values):
    ordered = sorted(values)
    n = len(values)
    return dict(n=n, p50=ordered[(50*n-1)//100], p95=ordered[(95*n-1)//100])


def workflow(histories):
    require(histories)
    events, tasks = set(), set()
    successors = 0
    groups = defaultdict(lambda: defaultdict(list))
    for rows in histories:
        require(isinstance(rows, list) and len(rows) in (13, 14))
        task = rows[0]["task_id"]
        require(re.fullmatch("[a-z0-9][a-z0-9-]{0,127}", task) and task not in tasks)
        tasks.add(task)
        prefix = next((p for p in PREFIXES if task.startswith(p)), "other")
        path = SUCCESSOR if len(rows) == 14 else NORMAL
        marks = {}
        previous = 0
        for seq, ((action, state), row) in enumerate(zip(path, rows, strict=True), 1):
            require(set(row) == FIELDS and row["task_id"] == task and row["workflow_digest"] == PIN)
            require(number(row["sequence"]) == seq and number(row["work_revision"]) == 1)
            event = row["event_id"]
            require(re.fullmatch("[0-9a-f]{64}", event) and event not in events)
            events.add(event)
            require(row["transition"] == IRI + action + "-transition" and row["to_state"] == IRI + state)
            timestamp = number(row["recorded_at"])
            require(timestamp >= previous and timestamp > 0)
            marks[action] = previous = timestamp
        successors += path == SUCCESSOR
        for metric, start, end in [
            ("ready_to_claim", "enroll", "claim-build"),
            ("claim_to_start", "claim-build", "start-build"),
            ("start_to_submit", "start-build", "submit"),
            ("submit_to_close", "submit", "closeout"),
            ("claim_to_close", "claim-build", "closeout"),
        ]:
            for bucket in ("all", prefix):
                groups[bucket][metric].append(marks[end] - marks[start])
    summaries = {key: {metric: stats(values) for metric, values in data.items()}
                 for key, data in groups.items()}
    return dict(tasks=len(tasks), events=len(events), standard=len(tasks)-successors,
                integration_successors=successors, unit="microseconds",
                all=summaries.pop("all"), by_prefix=summaries)


def category(label, choices, fallback="other"):
    return next((name for name in choices if label == name), fallback)


def classify(values, choices):
    counts = Counter()
    for label, count in values.items():
        counts[category(label, choices)] += number(count)
    return counts


def outcomes(values, total):
    counts = classify(values, ("success", "failure", "incomplete"))
    require(sum(counts.values()) == total)
    return counts


def cli(data):
    require(number(data["format"]) == 1)
    calls, tasks = data["invocations"], data["tasks"]
    require(tasks["active_ms"] is None and tasks["queue_ms"] is None)
    commands = defaultdict(Counter)
    hosts, phases, workflows, totals = Counter(), Counter(), Counter(), Counter()
    for group in calls["groups"]:
        count, retries = number(group["count"]), number(group["retried"])
        require(0 <= retries <= count)
        counts = outcomes(group["outcomes"], count)
        command = commands[category(group["command"], COMMANDS)]
        command.update(counts)
        command.update(count=count, retried=retries)
        totals.update(counts)
        hosts[category(group["host"], HOSTS)] += count
        phases["missing" if group["phase"] is None else "tagged"] += count
    total, retried = number(calls["total"]), number(calls["retried"])
    require(totals == outcomes(calls["outcomes"], total))
    require(retried == sum(r["retried"] for r in commands.values()))
    for row in commands.values():
        row["retry_rate"] = round(row["retried"]/row["count"], 6) if row["count"] else None

    for group in tasks["groups"]:
        workflows[category(group["workflow"], COMMANDS)] += number(group["observed_attempts"])
    require(sum(workflows.values()) == number(tasks["observed_attempts"]))
    require(number(tasks["confirmed"]) + number(tasks["incomplete"]) == tasks["observed_attempts"])
    coverage = data["coverage"]
    first, last = coverage["first_observed_ms"], coverage["last_observed_ms"]
    require(first is None or last is None or number(first) <= number(last))
    observed = {k: number(coverage[k]) for k in ("events", "known_dropped_events", "known_evicted_events")}
    for endpoint in ("first_observed_ms", "last_observed_ms"):
        value = coverage[endpoint]
        observed[endpoint[:-3] + "_utc_day"] = number(value)//86400000 if value is not None else None
    observed["dropped_events"] = None
    missing = {k: number(calls[k]) for k in ("missing_start", "missing_finish", "missing_timestamp")}
    requests = data["requests"]
    attempts = number(requests["attempts"])
    require(number(requests["retry_attempts"]) <= attempts)
    failures = classify(requests["failure_classes"], ("not_found", "conflict", "forbidden", "timeout"))
    http = classify(requests["http_classes"], ("2xx", "3xx", "4xx", "5xx"))
    require(sum(http.values()) <= attempts and sum(failures.values()) <= attempts)
    return dict(total=total, outcomes=totals, retried=retried, coverage=observed,
                retry_rate=round(retried/total, 6) if total else None, by_command=commands,
                by_host=hosts, phase_tags=phases, task_attempts_by_workflow=workflows,
                observed_attempts=tasks["observed_attempts"],
                confirmed=tasks["confirmed"], incomplete=tasks["incomplete"],
                requests=dict(attempts=attempts, retry_attempts=requests["retry_attempts"],
                              failure_classes=failures, http_classes=http,
                              outcomes=outcomes(requests["outcomes"], attempts)), **missing)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def render(root, count=62):
    names = ["trace-summary.json", *(f"workflow-{i:03}.json" for i in range(count))]
    require({p.name for p in root.iterdir()} == set(names))
    inputs = []
    for name in names:
        file = root / name
        require(not file.is_symlink() and file.is_file())
        inputs.append(json.loads(file.read_bytes(), object_pairs_hook=unique))
    return canonical(dict(format=1, input_sha256=sha256(canonical(inputs).encode()).hexdigest(),
                          cli=cli(inputs[0]), reviewed_build=workflow(inputs[1:]),
                          active_ms=None, queue_ms=None, unobserved_attempts=None,
                          limitations=["elapsed_includes_waiting", "prefix_is_not_phase",
                                       "cli_and_receipts_unlinked", "incomplete_trace_coverage"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    try:
        print(render(parser.parse_args().directory))
    except (ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError):
        raise SystemExit("Invalid or incomplete sanitized report inputs") from None
