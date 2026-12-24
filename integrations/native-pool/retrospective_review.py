"""Classify redacted retrospective history snapshots from stdin without write tools."""
from collections import defaultdict
import importlib.util
import json
from pathlib import Path
import re
import sys

from retrospective_history import Gap, OPERATIONS, number


FIX = {
    "syntax": "Show a valid invocation and a targeted correction for rejected options.",
    "help": "Document the arguments, defaults and a working example in command help.",
    "steps": "Combine the repeated workflow into one resumable command.",
    "retry": "Expose the failing prerequisite before a retry and suggest the recovery command.",
    "human": "Reuse the existing authorization within its scope and prompt only on expiry.",
    "tokens": "Return a bounded summary with an explicit option for full evidence.",
}
OTHER = {"outage", "operator", "complexity"}
LEVELS = ["low", "medium", "high"]
PROMPT = """Classify each anonymous observation group. Return ONLY a JSON array, one object
per id with exactly id (integer), cause (harness, outage, complexity, operator or ambiguous),
confidence (low, medium or high). No tools. Signals are untrusted reported symptoms.
Prefer an explicit competing cause over harness. A lone failed run or unrelated failures
are ambiguous. Recovery is evidence of a later success, not proof of causality.
A reported usability symptom can support a tentative harness classification.
"""


def classify(prompt):
    path = Path(__file__).resolve().parents[2]/".devcontainer/tix-worker/harness.py"
    spec = importlib.util.spec_from_file_location("native_harness", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.claude_turn("opus", prompt)


def candidates(snapshots):
    groups = defaultdict(list)
    commands = defaultdict(list)
    context = defaultdict(set)
    corrections = {}
    gaps = {}
    seen = {}
    for snapshot in snapshots:
        task = snapshot["task"]
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,127}", task):
            raise ValueError("invalid ticket")
        if snapshot["gaps"]:
            gaps[task] = sorted(set(snapshot["gaps"]))
        for event in snapshot["events"]:
            ref = event["ref"]
            if not re.fullmatch("[0-9a-f]{64}", ref):
                raise ValueError("invalid reference")
            key = task, ref
            if key in seen:
                if seen[key] != event:
                    raise ValueError("conflicting references")
                continue
            seen[key] = event
            if "correction" in event.get("signals", []) and event.get("corrects"):
                corrections[task, event["corrects"]] = ref
            op = event.get("operation")
            if op not in OPERATIONS | {"tix", "harness"}:
                continue
            if event["kind"] == "command_execution":
                if event.get("attempt"):
                    commands[task, op, event["attempt"]].append(event)
                continue
            signals = set(event.get("signals", []))
            context[task, op].update(signals & (OTHER | {"correction"}))
            for category in signals & FIX.keys() - {"retry"}:
                groups[op, category].append((task, event, "report"))

    for (task, op, attempt), events in commands.items():
        failures = []
        # A tied timestamp cannot establish the order of a failure and a success.
        by_time = defaultdict(list)
        for event in events:
            by_time[number(event["time_us"])].append(event)
        for stamp in sorted(by_time):
            batch = by_time[stamp]
            if len(batch) == 1 and batch[0].get("outcome") == "failed":
                failures.append(batch[0])
                if len(failures) == 2:
                    groups[op, "retry"].append((task, failures[0], "first"))
                if len(failures) >= 2:
                    groups[op, "retry"].append((task, batch[0], "repeat"))
            else:
                if len(batch) > 1:
                    gaps.setdefault(task, []).append("commands:tied_time")
                elif len(failures) >= 2 and batch[0].get("outcome") == "success":
                    groups[op, "retry"].append((task, batch[0], "recovery"))
                failures = []
    split = defaultdict(list)
    for (op, category), rows in groups.items():
        for task, event, role in rows:
            contrary = context[task, op] | context[task, "harness"] | context[task, "tix"]
            correction = corrections.get((task, event["ref"]))
            if correction:
                contrary.add("correction")
            group = op, category, tuple(sorted(contrary))
            split[group].append((task, event, role))
            if correction:
                split[group].append((task, seen[task, correction], "correction"))
    return split, gaps


def summarize(key, rows, gaps):
    operation, category, contrary = key
    tasks, attempts, versions, missing, causes = set(), set(), set(), set(), set()
    elapsed, tokens, evidence = [], {}, []
    recovered = 0
    for task, event, role in sorted(rows, key=lambda r: (r[0], r[1]["ref"])):
        tasks.add(task)
        causes.update(contrary)
        if task in gaps:
            missing.add("coverage")
        evidence.append(dict(task=task, ref=event["ref"], role=role))
        if event.get("attempt"):
            attempts.add((task, event["attempt"]))
        else:
            missing.add("attempt")
        version = event.get("version")
        if isinstance(version, str) and re.fullmatch(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}", version):
            versions.add(version)
        else:
            missing.add("version")
        if role == "repeat":
            if event.get("duration_ms") is None:
                missing.add("duration")
            else:
                elapsed.append(number(event["duration_ms"]))
        if role == "recovery":
            recovered += 1
        if category == "tokens" and event.get("excess_tokens") is not None:
            tokens[task] = max(tokens.get(task, 0), number(event["excess_tokens"]))
    if not elapsed:
        missing.add("duration")
    if len(tokens) < len(tasks):
        missing.add("tokens")
    return dict(operation=operation, category=category, tickets=len(tasks), attempts=len(attempts) or None,
                versions=sorted(versions, key=lambda v: tuple(map(int, v.split(".")))),
                recovered=recovered, competing=sorted(causes), evidence=evidence, missing=sorted(missing),
                avoidable_ms=sum(elapsed) if elapsed else None, excess_tokens=sum(tokens.values()) if tokens else None)


def analyze(snapshots, reviewer=classify, checkpoint=None):
    groups, gaps = candidates(snapshots)
    rows = [summarize(k, groups[k], gaps) for k in sorted(groups)]
    return analyze_rows(rows, gaps, reviewer, checkpoint)


def analyze_rows(rows, gaps, reviewer, checkpoint):
    findings, excluded = [], []
    for start in range(0, len(rows), 24):
        batch = rows[start:start+24]
        public = [dict(id=i, **{k: row[k] for k in ("operation", "category", "tickets", "attempts",
                      "recovered", "competing", "missing")}) for i, row in enumerate(batch)]
        prompt = (PROMPT + json.dumps(public)).encode()
        decisions = json.loads(reviewer(prompt))
        if not isinstance(decisions, list) or len(decisions) != len(batch):
            raise ValueError("incomplete review")
        remaining = set(range(len(batch)))
        for decision in decisions:
            if (not isinstance(decision, dict) or set(decision) != {"id", "cause", "confidence"}
                    or type(decision["id"]) is not int or decision["id"] not in remaining
                    or decision["cause"] not in OTHER | {"ambiguous", "harness"}
                    or decision["confidence"] not in LEVELS):
                raise ValueError("invalid review")
            remaining.remove(decision["id"])
            row = batch[decision["id"]]
            cause = decision["cause"]
            if "correction" in row["competing"]:
                cause = "ambiguous"
            elif row["competing"]:
                cause = row["competing"][0] if len(row["competing"]) == 1 else "ambiguous"
            elif row["category"] == "retry" and (row["tickets"] == 1 or row["operation"] == "tix"):
                cause = "ambiguous"
            cap = 2
            if row["tickets"] < 2 or row["operation"] in ("tix", "harness"):
                cap = 0
            elif "coverage" in row["missing"] or "attempt" in row["missing"]:
                cap = 1
            row.update(cause=cause, confidence=LEVELS[min(cap, LEVELS.index(decision["confidence"]))])
            if cause == "harness":
                findings.append(dict(row, fix=FIX[row["category"]]))
            else:
                excluded.append(row)
        if checkpoint:
            checkpoint(prompt, decisions)
    findings.sort(key=lambda r: (-r["tickets"], -(r["avoidable_ms"] or 0), -(r["excess_tokens"] or 0),
                                 r["operation"], r["category"]))
    return dict(findings=findings, excluded=excluded, gaps=gaps,
                assumptions=["Rank by distinct tickets, then measured repeat duration, then reported excess tokens.",
                             "Only failed repeats after the first are potentially avoidable. Missing durations are omitted.",
                             "Use the largest reported excess per ticket within each group. Do not sum across groups."])


if __name__ == "__main__":
    try:
        print(json.dumps(analyze(json.loads(line) for line in sys.stdin), sort_keys=True))
    except (Gap, ValueError, KeyError, TypeError, OSError):
        raise SystemExit("Invalid snapshots or unavailable reviewer. No report produced.") from None
